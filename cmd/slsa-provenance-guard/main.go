package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/jun122277/aegis-zero-trust-platform/internal/quarantine"
	"github.com/jun122277/aegis-zero-trust-platform/internal/slsa"
)

func main() {
	mode := flag.String("mode", "verify", "Execution mode: 'keygen' (emit P-256 keypair JSON), 'attest' (sign SLSA v1.0 DSSE JSON), or 'verify' (verify DSSE JSON from stdin)")
	keyDir := flag.String("key-dir", "", "Directory confining public/private PEM key files")
	pubKeyFile := flag.String("pub-key-file", "pub.pem", "Trusted PKIX public key PEM filename inside -key-dir")
	privKeyFile := flag.String("priv-key-file", "priv.pem", "Signer PKCS#8 private key PEM filename inside -key-dir")
	imageRef := flag.String("image", "", "Digest-pinned OCI image reference (registry/repo@sha256:...)")
	allowedRegistries := flag.String("allowed-registries", "", "Comma-separated allowlist of OCI registries")
	sourceRepo := flag.String("source-repo", "https://github.com/jun122277/aegis-zero-trust-platform", "Expected canonical Git repository URI")
	allowedRefs := flag.String("allowed-refs", "refs/heads/main,refs/tags/v", "Comma-separated allowed Git ref prefixes")
	builderID := flag.String("builder-id", "https://github.com/actions/runner/github-hosted", "SLSA builder.id URI used in -mode=attest")
	gitRef := flag.String("git-ref", "refs/heads/main", "Workflow Git ref recorded in -mode=attest")
	workflowPath := flag.String("workflow-path", ".github/workflows/ci.yml", "Workflow path recorded in -mode=attest")
	gitCommit := flag.String("git-commit", "", "40-char lowercase hex Git commit SHA recorded in -mode=attest")
	invocationID := flag.String("invocation-id", "ci-invocation-001", "Build invocation identifier recorded in -mode=attest")
	maxAge := flag.Duration("max-age", 24*time.Hour, "Maximum allowed SLSA provenance age in -mode=verify")
	flag.Parse()

	switch strings.ToLower(strings.TrimSpace(*mode)) {
	case "keygen":
		privPEM, pubPEM, keyID, err := slsa.GenerateP256KeyPairPEM()
		if err != nil {
			fmt.Fprintf(os.Stderr, "slsa-provenance-guard keygen failed: %v\n", err)
			os.Exit(1)
		}
		emitJSON(map[string]string{
			"key_id":          keyID,
			"private_key_pem": string(privPEM),
			"public_key_pem":  string(pubPEM),
		})

	case "attest":
		rawPriv, err := quarantine.ReadConfinedFile(*keyDir, *privKeyFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "slsa-provenance-guard failed to read private key: %v\n", err)
			os.Exit(1)
		}
		signer, _, err := slsa.ParseSignerPrivateKeyPEM(rawPriv)
		if err != nil {
			fmt.Fprintf(os.Stderr, "slsa-provenance-guard invalid private key: %v\n", err)
			os.Exit(1)
		}
		stmt, err := slsa.BuildProvenanceStatement(*imageRef, *builderID, *sourceRepo, *gitRef, *workflowPath, *gitCommit, *invocationID, time.Now().UTC())
		if err != nil {
			fmt.Fprintf(os.Stderr, "slsa-provenance-guard statement error: %v\n", err)
			os.Exit(1)
		}
		stmtBytes, err := json.Marshal(stmt)
		if err != nil {
			os.Exit(1)
		}
		env, err := slsa.SignDSSEEnvelope(slsa.InTotoPayloadType, stmtBytes, signer)
		if err != nil {
			fmt.Fprintf(os.Stderr, "slsa-provenance-guard DSSE sign error: %v\n", err)
			os.Exit(1)
		}
		emitJSON(env)

	case "verify":
		rawPub, err := quarantine.ReadConfinedFile(*keyDir, *pubKeyFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "slsa-provenance-guard failed to read public key bundle: %v\n", err)
			os.Exit(1)
		}
		bundle, err := slsa.ParseTrustedPublicKeysPEM(rawPub)
		if err != nil {
			fmt.Fprintf(os.Stderr, "slsa-provenance-guard trust bundle error: %v\n", err)
			os.Exit(1)
		}
		report, err := slsa.VerifyImageProvenance(*imageRef, os.Stdin, bundle, slsa.ProvenancePolicy{
			AllowedRegistries:        splitCSV(*allowedRegistries),
			ExpectedSourceRepository: *sourceRepo,
			AllowedRefPrefixes:       splitCSV(*allowedRefs),
			MaxProvenanceAge:         *maxAge,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "slsa-provenance-guard verification failed: %v\n", err)
			os.Exit(1)
		}
		emitJSON(report)

	default:
		fmt.Fprintf(os.Stderr, "unsupported -mode %q (expected 'keygen', 'attest', or 'verify')\n", *mode)
		os.Exit(1)
	}
}

func splitCSV(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	return strings.Split(raw, ",")
}

func emitJSON(v interface{}) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		os.Exit(1)
	}
}
