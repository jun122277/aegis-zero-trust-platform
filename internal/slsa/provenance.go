package slsa

import (
	"crypto/hmac"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/jun122277/aegis-zero-trust-platform/internal/supplychain"
)

const (
	InTotoStatementTypeV1     = "https://in-toto.io/Statement/v1"
	SLSAProvenancePredicateV1 = "https://slsa.dev/provenance/v1"
	GitHubWorkflowBuildTypeV1 = "https://slsa-framework.github.io/github-actions-buildtypes/workflow/v1"
)

var (
	ErrInvalidStatementSchema = errors.New("slsa: statement must use Statement/v1 and SLSA provenance/v1 predicate")
	ErrSubjectDigestMismatch  = errors.New("slsa: signed provenance subject sha256 does not match deployed image digest")
	ErrUntrustedBuilderID     = errors.New("slsa: provenance builder.id is not an approved hermetic CI runner")
	ErrUntrustedSourceRepo    = errors.New("slsa: provenance workflow repository does not match expected source repository")
	ErrDisallowedSourceRef    = errors.New("slsa: provenance Git ref is outside protected release branches/tags")
	ErrUnconfinedWorkflowPath = errors.New("slsa: provenance workflow path must reside under .github/workflows/")
	ErrMissingResolvedCommit  = errors.New("slsa: provenance lacks a pinned 40-char Git commit in resolvedDependencies")
	ErrStaleBuildProvenance   = errors.New("slsa: provenance finishedOn timestamp is missing or outside freshness window")
)

var defaultTrustedBuilderPrefixes = []string{
	"https://github.com/actions/runner/",
	"https://github.com/slsa-framework/slsa-github-generator/",
}

var defaultAllowedRefPrefixes = []string{
	"refs/heads/main",
	"refs/tags/v",
}

// SubjectDescriptor binds an artifact name to its cryptographic digests.
type SubjectDescriptor struct {
	Name   string            `json:"name"`
	Digest map[string]string `json:"digest"`
}

// ResourceDescriptor records an immutable build input dependency (e.g., Git commit SHA).
type ResourceDescriptor struct {
	URI    string            `json:"uri"`
	Digest map[string]string `json:"digest"`
}

// WorkflowRef identifies the CI workflow repository, Git ref, and entrypoint path.
type WorkflowRef struct {
	Repository string `json:"repository"`
	Ref        string `json:"ref"`
	Path       string `json:"path"`
}

// ExternalParameters captures top-level user/trigger inputs in SLSA v1.0 provenance.
type ExternalParameters struct {
	Workflow WorkflowRef `json:"workflow"`
}

// BuildDefinition models the SLSA v1.0 buildDefinition block.
type BuildDefinition struct {
	BuildType            string               `json:"buildType"`
	ExternalParameters   ExternalParameters   `json:"externalParameters"`
	ResolvedDependencies []ResourceDescriptor `json:"resolvedDependencies"`
}

// BuilderDescriptor identifies the trusted build service that generated the provenance.
type BuilderDescriptor struct {
	ID string `json:"id"`
}

// BuildMetadata captures build invocation identity and timestamps.
type BuildMetadata struct {
	InvocationID string `json:"invocationId"`
	StartedOn    string `json:"startedOn,omitempty"`
	FinishedOn   string `json:"finishedOn"`
}

// RunDetails models the SLSA v1.0 runDetails block.
type RunDetails struct {
	Builder  BuilderDescriptor `json:"builder"`
	Metadata BuildMetadata     `json:"metadata"`
}

// ProvenancePredicateV1 models the https://slsa.dev/provenance/v1 predicate schema.
type ProvenancePredicateV1 struct {
	BuildDefinition BuildDefinition `json:"buildDefinition"`
	RunDetails      RunDetails      `json:"runDetails"`
}

// InTotoStatementV1 models an https://in-toto.io/Statement/v1 JSON attestation payload.
type InTotoStatementV1 struct {
	Type          string                `json:"_type"`
	Subject       []SubjectDescriptor   `json:"subject"`
	PredicateType string                `json:"predicateType"`
	Predicate     ProvenancePredicateV1 `json:"predicate"`
}

// ProvenancePolicy defines zero-trust supply-chain rules enforced on signed SLSA v1.0 attestations.
type ProvenancePolicy struct {
	AllowedRegistries        []string
	AllowedBuilderIDPrefixes []string
	ExpectedSourceRepository string
	AllowedRefPrefixes       []string
	RequiredWorkflowPrefix   string
	MaxProvenanceAge         time.Duration
	NowFunc                  func() time.Time
}

// ProvenanceReport summarizes a cryptographically verified SLSA v1.0 image provenance check.
type ProvenanceReport struct {
	Image             supplychain.PinnedImage `json:"image"`
	MatchedKeyID      string                  `json:"matched_key_id"`
	BuilderID         string                  `json:"builder_id"`
	SourceRepository  string                  `json:"source_repository"`
	SourceRef         string                  `json:"source_ref"`
	WorkflowPath      string                  `json:"workflow_path"`
	ResolvedGitCommit string                  `json:"resolved_git_commit"`
	InvocationID      string                  `json:"invocation_id"`
	FinishedOn        string                  `json:"finished_on"`
}

// BuildProvenanceStatement constructs a canonical SLSA v1.0 in-toto statement bound to imageRef.
func BuildProvenanceStatement(imageRef string, builderID string, repo string, gitRef string, workflowPath string, gitCommit string, invocationID string, finishedAt time.Time) (*InTotoStatementV1, error) {
	pinned, err := supplychain.ParseAndVerifyImageRef(imageRef, nil)
	if err != nil {
		return nil, err
	}
	cleanCommit := strings.ToLower(strings.TrimSpace(gitCommit))
	if !isLowerHex(cleanCommit, 40) {
		return nil, ErrMissingResolvedCommit
	}
	digestHex := strings.TrimPrefix(pinned.Digest, "sha256:")
	cleanRepo := normalizeRepoURI(repo)

	return &InTotoStatementV1{
		Type: InTotoStatementTypeV1,
		Subject: []SubjectDescriptor{
			{
				Name:   pinned.Registry + "/" + pinned.Repository,
				Digest: map[string]string{"sha256": digestHex},
			},
		},
		PredicateType: SLSAProvenancePredicateV1,
		Predicate: ProvenancePredicateV1{
			BuildDefinition: BuildDefinition{
				BuildType: GitHubWorkflowBuildTypeV1,
				ExternalParameters: ExternalParameters{
					Workflow: WorkflowRef{
						Repository: cleanRepo,
						Ref:        strings.TrimSpace(gitRef),
						Path:       strings.TrimSpace(workflowPath),
					},
				},
				ResolvedDependencies: []ResourceDescriptor{
					{
						URI:    "git+" + cleanRepo + "@" + strings.TrimSpace(gitRef),
						Digest: map[string]string{"gitCommit": cleanCommit},
					},
				},
			},
			RunDetails: RunDetails{
				Builder: BuilderDescriptor{ID: strings.TrimSpace(builderID)},
				Metadata: BuildMetadata{
					InvocationID: strings.TrimSpace(invocationID),
					FinishedOn:   finishedAt.UTC().Format(time.RFC3339),
				},
			},
		},
	}, nil
}

// VerifyImageProvenance authenticates the DSSEv1 signature on envelopeReader and enforces
// OCI @sha256 subject binding, trusted CI builder IDs, repository/ref confinement, and commit pinning.
func VerifyImageProvenance(imageRef string, envelopeReader io.Reader, bundle *TrustBundle, policy ProvenancePolicy) (*ProvenanceReport, error) {
	pinned, err := supplychain.ParseAndVerifyImageRef(imageRef, policy.AllowedRegistries)
	if err != nil {
		return nil, err
	}
	if envelopeReader == nil {
		return nil, ErrMalformedEnvelope
	}

	rawEnv, err := io.ReadAll(io.LimitReader(envelopeReader, MaxEnvelopeBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformedEnvelope, err)
	}
	if int64(len(rawEnv)) > MaxEnvelopeBytes {
		return nil, ErrEnvelopeTooLarge
	}

	stmtBytes, keyID, err := VerifyDSSEEnvelope(rawEnv, InTotoPayloadType, bundle)
	if err != nil {
		return nil, err
	}

	var stmt InTotoStatementV1
	if err := json.Unmarshal(stmtBytes, &stmt); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidStatementSchema, err)
	}
	if stmt.Type != InTotoStatementTypeV1 || stmt.PredicateType != SLSAProvenancePredicateV1 {
		return nil, ErrInvalidStatementSchema
	}

	expectedDigestHex := strings.TrimPrefix(pinned.Digest, "sha256:")
	if !matchesSubjectSHA256(stmt.Subject, expectedDigestHex) {
		return nil, ErrSubjectDigestMismatch
	}

	builderPrefixes := policy.AllowedBuilderIDPrefixes
	if len(builderPrefixes) == 0 {
		builderPrefixes = defaultTrustedBuilderPrefixes
	}
	builderID := strings.TrimSpace(stmt.Predicate.RunDetails.Builder.ID)
	if !hasAllowedPrefix(builderID, builderPrefixes) {
		return nil, fmt.Errorf("%w: %q", ErrUntrustedBuilderID, builderID)
	}

	wf := stmt.Predicate.BuildDefinition.ExternalParameters.Workflow
	actualRepo := normalizeRepoURI(wf.Repository)
	expectedRepo := normalizeRepoURI(policy.ExpectedSourceRepository)
	if actualRepo == "" || (expectedRepo != "" && !strings.EqualFold(actualRepo, expectedRepo)) {
		return nil, fmt.Errorf("%w: got %q", ErrUntrustedSourceRepo, wf.Repository)
	}

	refPrefixes := policy.AllowedRefPrefixes
	if len(refPrefixes) == 0 {
		refPrefixes = defaultAllowedRefPrefixes
	}
	gitRef := strings.TrimSpace(wf.Ref)
	if strings.Contains(gitRef, "..") || !hasAllowedPrefix(gitRef, refPrefixes) {
		return nil, fmt.Errorf("%w: %q", ErrDisallowedSourceRef, gitRef)
	}

	wfPrefix := strings.TrimSpace(policy.RequiredWorkflowPrefix)
	if wfPrefix == "" {
		wfPrefix = ".github/workflows/"
	}
	wfPath := strings.TrimSpace(wf.Path)
	if strings.Contains(wfPath, "..") || !strings.HasPrefix(wfPath, wfPrefix) {
		return nil, fmt.Errorf("%w: %q", ErrUnconfinedWorkflowPath, wfPath)
	}

	commitSHA := extractResolvedGitCommit(stmt.Predicate.BuildDefinition.ResolvedDependencies, actualRepo)
	if commitSHA == "" {
		return nil, ErrMissingResolvedCommit
	}

	invocationID := strings.TrimSpace(stmt.Predicate.RunDetails.Metadata.InvocationID)
	finishedRaw := strings.TrimSpace(stmt.Predicate.RunDetails.Metadata.FinishedOn)
	finishedAt, err := time.Parse(time.RFC3339, finishedRaw)
	if err != nil || invocationID == "" {
		return nil, ErrStaleBuildProvenance
	}

	nowFn := policy.NowFunc
	if nowFn == nil {
		nowFn = time.Now
	}
	nowUTC := nowFn().UTC()
	if finishedAt.After(nowUTC.Add(5 * time.Minute)) {
		return nil, ErrStaleBuildProvenance
	}
	if policy.MaxProvenanceAge > 0 && nowUTC.Sub(finishedAt) > policy.MaxProvenanceAge {
		return nil, ErrStaleBuildProvenance
	}

	return &ProvenanceReport{
		Image:             pinned,
		MatchedKeyID:      keyID,
		BuilderID:         builderID,
		SourceRepository:  actualRepo,
		SourceRef:         gitRef,
		WorkflowPath:      wfPath,
		ResolvedGitCommit: commitSHA,
		InvocationID:      invocationID,
		FinishedOn:        finishedAt.UTC().Format(time.RFC3339),
	}, nil
}

func matchesSubjectSHA256(subjects []SubjectDescriptor, expectedHex string) bool {
	want := []byte(strings.ToLower(expectedHex))
	for _, sub := range subjects {
		got := strings.ToLower(strings.TrimSpace(sub.Digest["sha256"]))
		if len(got) == 64 && hmac.Equal([]byte(got), want) {
			return true
		}
	}
	return false
}

func extractResolvedGitCommit(deps []ResourceDescriptor, normalizedRepo string) string {
	for _, dep := range deps {
		uriLower := strings.ToLower(strings.TrimSpace(dep.URI))
		if normalizedRepo != "" && !strings.Contains(uriLower, strings.ToLower(normalizedRepo)) {
			continue
		}
		for _, key := range []string{"gitCommit", "sha1"} {
			candidate := strings.ToLower(strings.TrimSpace(dep.Digest[key]))
			if isLowerHex(candidate, 40) {
				return candidate
			}
		}
	}
	return ""
}

func normalizeRepoURI(raw string) string {
	trimmed := strings.TrimSuffix(strings.TrimSpace(raw), "/")
	return strings.TrimSuffix(trimmed, ".git")
}

func hasAllowedPrefix(val string, prefixes []string) bool {
	for _, p := range prefixes {
		trimmed := strings.TrimSpace(p)
		if trimmed != "" && strings.HasPrefix(val, trimmed) {
			return true
		}
	}
	return false
}

func isLowerHex(s string, exactLen int) bool {
	if len(s) != exactLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if !((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f')) {
			return false
		}
	}
	return true
}
