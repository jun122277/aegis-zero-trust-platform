package slsa

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	testImageA = "ghcr.io/jun122277/aegis/order-api@sha256:1111111111111111111111111111111111111111111111111111111111111111"
	testImageB = "ghcr.io/jun122277/aegis/order-api@sha256:2222222222222222222222222222222222222222222222222222222222222222"
	testRepo   = "https://github.com/jun122277/aegis-zero-trust-platform"
	testCommit = "977626ee64aa2ab0ffe003100d34b1cf7d0b5907"
)

func TestDSSEMultiKeyRotationAndPAETamperRejection(t *testing.T) {
	t.Parallel()

	p256PrivPEM, p256PubPEM, p256KID, err := GenerateP256KeyPairPEM()
	if err != nil {
		t.Fatalf("GenerateP256KeyPairPEM: %v", err)
	}
	p256Signer, parsedKID, err := ParseSignerPrivateKeyPEM(p256PrivPEM)
	if err != nil || parsedKID != p256KID {
		t.Fatalf("ParseSignerPrivateKeyPEM: err=%v kid=%s want=%s", err, parsedKID, p256KID)
	}

	p384Priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey P384: %v", err)
	}
	p384SPKI, _ := x509.MarshalPKIXPublicKey(&p384Priv.PublicKey)
	p384PubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: p384SPKI})

	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey Ed25519: %v", err)
	}
	edSPKI, _ := x509.MarshalPKIXPublicKey(edPub)
	edPubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: edSPKI})

	rotatedPEM := append(append([]byte{}, p256PubPEM...), p384PubPEM...)
	rotatedPEM = append(rotatedPEM, edPubPEM...)

	bundle, err := ParseTrustedPublicKeysPEM(rotatedPEM)
	if err != nil {
		t.Fatalf("ParseTrustedPublicKeysPEM: %v", err)
	}

	samplePayload := []byte(`{"_type":"https://in-toto.io/Statement/v1"}`)

	for _, tc := range []struct {
		name      string
		env       func() *DSSEEnvelope
		clearKID  bool
		wantError error
	}{
		{
			name: "ecdsa_p256_verified",
			env: func() *DSSEEnvelope {
				e, _ := SignDSSEEnvelope(InTotoPayloadType, samplePayload, p256Signer)
				return e
			},
		},
		{
			name: "ecdsa_p384_verified_without_keyid_hint",
			env: func() *DSSEEnvelope {
				e, _ := SignDSSEEnvelope(InTotoPayloadType, samplePayload, p384Priv)
				return e
			},
			clearKID: true,
		},
		{
			name: "ed25519_verified",
			env: func() *DSSEEnvelope {
				e, _ := SignDSSEEnvelope(InTotoPayloadType, samplePayload, edPriv)
				return e
			},
		},
		{
			name: "tampered_payload_rejected",
			env: func() *DSSEEnvelope {
				e, _ := SignDSSEEnvelope(InTotoPayloadType, samplePayload, p256Signer)
				e.Payload = base64.StdEncoding.EncodeToString([]byte(`{"_type":"https://in-toto.io/Forged/v1"}`))
				return e
			},
			wantError: ErrInvalidDSSESignature,
		},
		{
			name: "wrong_payload_type_rejected",
			env: func() *DSSEEnvelope {
				e, _ := SignDSSEEnvelope("text/plain", samplePayload, p256Signer)
				return e
			},
			wantError: ErrUnexpectedPayloadType,
		},
		{
			name: "rogue_untrusted_signer_rejected",
			env: func() *DSSEEnvelope {
				roguePriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				e, _ := SignDSSEEnvelope(InTotoPayloadType, samplePayload, roguePriv)
				return e
			},
			wantError: ErrInvalidDSSESignature,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := tc.env()
			if tc.clearKID {
				e.Signatures[0].KeyID = ""
			}
			raw, _ := json.Marshal(e)
			gotPayload, gotKID, verifyErr := VerifyDSSEEnvelope(raw, InTotoPayloadType, bundle)
			if tc.wantError != nil {
				if !errors.Is(verifyErr, tc.wantError) {
					t.Fatalf("got err=%v, want %v", verifyErr, tc.wantError)
				}
				return
			}
			if verifyErr != nil || !bytes.Equal(gotPayload, samplePayload) || gotKID == "" {
				t.Fatalf("unexpected verify failure: err=%v kid=%s", verifyErr, gotKID)
			}
		})
	}

	// Weak P-224 curve must be rejected.
	weakKey, _ := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	if _, err := ComputePublicKeyID(&weakKey.PublicKey); !errors.Is(err, ErrUnsupportedKeyType) {
		t.Fatalf("expected ErrUnsupportedKeyType for P-224, got %v", err)
	}
}

func TestVerifyImageProvenanceAttackScenarios(t *testing.T) {
	t.Parallel()

	fixedNow := time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC)
	privPEM, pubPEM, _, err := GenerateP256KeyPairPEM()
	if err != nil {
		t.Fatalf("GenerateP256KeyPairPEM: %v", err)
	}
	signer, _, err := ParseSignerPrivateKeyPEM(privPEM)
	if err != nil {
		t.Fatalf("ParseSignerPrivateKeyPEM: %v", err)
	}
	bundle, err := ParseTrustedPublicKeysPEM(pubPEM)
	if err != nil {
		t.Fatalf("ParseTrustedPublicKeysPEM: %v", err)
	}

	signStmt := func(t *testing.T, stmt *InTotoStatementV1) []byte {
		t.Helper()
		stmtBytes, mErr := json.Marshal(stmt)
		if mErr != nil {
			t.Fatalf("Marshal statement: %v", mErr)
		}
		env, sErr := SignDSSEEnvelope(InTotoPayloadType, stmtBytes, signer)
		if sErr != nil {
			t.Fatalf("SignDSSEEnvelope: %v", sErr)
		}
		out, _ := json.Marshal(env)
		return out
	}

	basePolicy := ProvenancePolicy{
		AllowedRegistries:        []string{"ghcr.io"},
		ExpectedSourceRepository: testRepo,
		MaxProvenanceAge:         24 * time.Hour,
		NowFunc:                  func() time.Time { return fixedNow },
	}

	cases := []struct {
		name      string
		targetImg string
		mutate    func(*InTotoStatementV1)
		wantErr   error
	}{
		{
			name:      "valid_github_actions_slsa_v1_provenance_passes",
			targetImg: testImageA,
			mutate:    func(_ *InTotoStatementV1) {},
		},
		{
			name:      "attestation_digest_swap_attack_rejected",
			targetImg: testImageB,
			mutate:    func(_ *InTotoStatementV1) {},
			wantErr:   ErrSubjectDigestMismatch,
		},
		{
			name:      "rogue_local_laptop_builder_rejected",
			targetImg: testImageA,
			mutate: func(s *InTotoStatementV1) {
				s.Predicate.RunDetails.Builder.ID = "https://docker-desktop.local/developer-laptop"
			},
			wantErr: ErrUntrustedBuilderID,
		},
		{
			name:      "untrusted_fork_repository_rejected",
			targetImg: testImageA,
			mutate: func(s *InTotoStatementV1) {
				s.Predicate.BuildDefinition.ExternalParameters.Workflow.Repository = "https://github.com/evil-fork/aegis-zero-trust-platform"
			},
			wantErr: ErrUntrustedSourceRepo,
		},
		{
			name:      "unreviewed_feature_branch_ref_rejected",
			targetImg: testImageA,
			mutate: func(s *InTotoStatementV1) {
				s.Predicate.BuildDefinition.ExternalParameters.Workflow.Ref = "refs/heads/feat/backdoor"
			},
			wantErr: ErrDisallowedSourceRef,
		},
		{
			name:      "unconfined_workflow_path_traversal_rejected",
			targetImg: testImageA,
			mutate: func(s *InTotoStatementV1) {
				s.Predicate.BuildDefinition.ExternalParameters.Workflow.Path = ".github/workflows/../../hack.yml"
			},
			wantErr: ErrUnconfinedWorkflowPath,
		},
		{
			name:      "missing_resolved_git_commit_rejected",
			targetImg: testImageA,
			mutate: func(s *InTotoStatementV1) {
				s.Predicate.BuildDefinition.ResolvedDependencies = nil
			},
			wantErr: ErrMissingResolvedCommit,
		},
		{
			name:      "expired_stale_provenance_timestamp_rejected",
			targetImg: testImageA,
			mutate: func(s *InTotoStatementV1) {
				s.Predicate.RunDetails.Metadata.FinishedOn = fixedNow.Add(-72 * time.Hour).Format(time.RFC3339)
			},
			wantErr: ErrStaleBuildProvenance,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			stmt, bErr := BuildProvenanceStatement(
				testImageA,
				"https://github.com/actions/runner/github-hosted",
				testRepo,
				"refs/heads/main",
				".github/workflows/ci.yml",
				testCommit,
				"https://github.com/jun122277/aegis-zero-trust-platform/actions/runs/52636827420",
				fixedNow.Add(-5*time.Minute),
			)
			if bErr != nil {
				t.Fatalf("BuildProvenanceStatement: %v", bErr)
			}
			tc.mutate(stmt)
			rawEnv := signStmt(t, stmt)

			rep, vErr := VerifyImageProvenance(tc.targetImg, bytes.NewReader(rawEnv), bundle, basePolicy)
			if tc.wantErr != nil {
				if !errors.Is(vErr, tc.wantErr) {
					t.Fatalf("got err=%v, want %v", vErr, tc.wantErr)
				}
				return
			}
			if vErr != nil {
				t.Fatalf("unexpected verification error: %v", vErr)
			}
			if rep.ResolvedGitCommit != testCommit || !strings.HasPrefix(rep.SourceRef, "refs/heads/main") {
				t.Fatalf("unexpected ProvenanceReport: %+v", rep)
			}
		})
	}

	// Concurrent verification race safety across 16 goroutines.
	validStmt, _ := BuildProvenanceStatement(
		testImageA,
		"https://github.com/actions/runner/github-hosted",
		testRepo,
		"refs/tags/v1.4.0",
		".github/workflows/ci.yml",
		testCommit,
		"run-concurrent-1",
		fixedNow,
	)
	validEnv := signStmt(t, validStmt)

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, cErr := VerifyImageProvenance(testImageA, bytes.NewReader(validEnv), bundle, basePolicy); cErr != nil {
				t.Errorf("concurrent VerifyImageProvenance failed: %v", cErr)
			}
		}()
	}
	wg.Wait()
}
