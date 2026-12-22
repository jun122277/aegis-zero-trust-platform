// Package supplychain enforces immutable container digest pinning and SPDX SBOM
// attack-surface policies for Distroless Zero-Trust workloads.
package supplychain

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

const (
	// MaxSBOMBytes bounds in-memory SPDX JSON parsing against oversized inputs (32 MiB).
	MaxSBOMBytes = 32 * 1024 * 1024
	// SHA256HexLength is the exact hex character length of a valid OCI sha256 digest.
	SHA256HexLength = 64
)

var (
	ErrMutableOrUnpinnedImage  = errors.New("supplychain: image reference must be pinned by @sha256 digest without :latest")
	ErrImplicitRegistryHost    = errors.New("supplychain: image reference must specify an explicit registry hostname")
	ErrUntrustedRegistry       = errors.New("supplychain: image registry is not in the approved allowlist")
	ErrMalformedDigest         = errors.New("supplychain: image digest must be @sha256:<64 lowercase hex chars>")
	ErrSBOMTooLarge            = errors.New("supplychain: SPDX SBOM exceeds 32 MiB safety limit")
	ErrInvalidSPDXDocument     = errors.New("supplychain: malformed or unsupported SPDX-2.x JSON document")
	ErrStaleSBOMTimestamp      = errors.New("supplychain: SPDX creation timestamp outside allowed freshness window")
	ErrEmptyPackageInventory   = errors.New("supplychain: SPDX SBOM contains zero packages")
	ErrMissingExpectedWorkload = errors.New("supplychain: SPDX SBOM does not contain expected workload component")
	ErrForbiddenRuntimePackage = errors.New("supplychain: prohibited shell, downloader, or package manager found in runtime SBOM")
)

// defaultForbiddenRuntimePackages lists shells, package managers, and network transfer
// tools that must never exist in a Distroless production container (MITRE ATT&CK T1059).
var defaultForbiddenRuntimePackages = []string{
	"apk-tools",
	"apt",
	"ash",
	"bash",
	"busybox",
	"curl",
	"dash",
	"ncat",
	"netcat",
	"netcat-openbsd",
	"netcat-traditional",
	"openssh-client",
	"openssh-server",
	"sh",
	"socat",
	"wget",
	"zsh",
}

// PinnedImage represents a parsed, digest-pinned OCI container image reference.
type PinnedImage struct {
	Raw        string `json:"raw"`
	Registry   string `json:"registry"`
	Repository string `json:"repository"`
	Digest     string `json:"digest"`
}

// Policy defines supply-chain verification constraints for an image and its SPDX SBOM.
type Policy struct {
	AllowedRegistries          []string
	RequiredComponent          string
	ExtraForbiddenPackageNames []string
	MaxSBOMAge                 time.Duration
	MaxFutureSkew              time.Duration
	NowFunc                    func() time.Time
}

// SPDXCreationInfo models the creationInfo block of an SPDX-2.x JSON document.
type SPDXCreationInfo struct {
	Created  string   `json:"created"`
	Creators []string `json:"creators"`
}

// SPDXPackage models an individual package entry inside an SPDX-2.x JSON document.
type SPDXPackage struct {
	Name        string `json:"name"`
	SPDXID      string `json:"SPDXID"`
	VersionInfo string `json:"versionInfo"`
}

// SPDXDocument models the required fields of an SPDX-2.2 / SPDX-2.3 JSON SBOM.
type SPDXDocument struct {
	SPDXVersion       string           `json:"spdxVersion"`
	DataLicense       string           `json:"dataLicense"`
	SPDXID            string           `json:"SPDXID"`
	Name              string           `json:"name"`
	DocumentNamespace string           `json:"documentNamespace"`
	CreationInfo      SPDXCreationInfo `json:"creationInfo"`
	Packages          []SPDXPackage    `json:"packages"`
}

// VerificationReport summarizes a passing image digest and SPDX SBOM evaluation.
type VerificationReport struct {
	Image         PinnedImage `json:"image"`
	SPDXVersion   string      `json:"spdx_version"`
	DocumentName  string      `json:"document_name"`
	CreatedAt     string      `json:"created_at"`
	TotalPackages int         `json:"total_packages"`
}

// ParseAndVerifyImageRef validates that ref uses an explicit registry, omits :latest,
// and pins an exact @sha256:<64-lowercase-hex> immutable digest.
func ParseAndVerifyImageRef(ref string, allowedRegistries []string) (PinnedImage, error) {
	trimmed := strings.TrimSpace(ref)
	if trimmed == "" || strings.ContainsAny(trimmed, " \t\r\n") {
		return PinnedImage{}, ErrMutableOrUnpinnedImage
	}

	atIdx := strings.Index(trimmed, "@")
	if atIdx <= 0 {
		return PinnedImage{}, ErrMutableOrUnpinnedImage
	}

	namePart := trimmed[:atIdx]
	digestPart := trimmed[atIdx+1:]

	// Reject any mutable :latest tag even if paired with a digest, and reject bare tag-only refs.
	slashIdx := strings.Index(namePart, "/")
	if slashIdx <= 0 || slashIdx == len(namePart)-1 {
		return PinnedImage{}, ErrImplicitRegistryHost
	}

	registry := namePart[:slashIdx]
	repoAndOptionalTag := namePart[slashIdx+1:]

	if !isExplicitRegistryHost(registry) {
		return PinnedImage{}, ErrImplicitRegistryHost
	}

	repository := repoAndOptionalTag
	if colonIdx := strings.Index(repoAndOptionalTag, ":"); colonIdx >= 0 {
		tag := repoAndOptionalTag[colonIdx+1:]
		if tag == "" || strings.EqualFold(tag, "latest") {
			return PinnedImage{}, ErrMutableOrUnpinnedImage
		}
		repository = repoAndOptionalTag[:colonIdx]
	}
	if repository == "" {
		return PinnedImage{}, ErrMutableOrUnpinnedImage
	}

	if !isValidSHA256Digest(digestPart) {
		return PinnedImage{}, ErrMalformedDigest
	}

	if len(allowedRegistries) > 0 && !isAllowedRegistry(registry, allowedRegistries) {
		return PinnedImage{}, fmt.Errorf("%w: %s", ErrUntrustedRegistry, registry)
	}

	return PinnedImage{
		Raw:        trimmed,
		Registry:   registry,
		Repository: repository,
		Digest:     digestPart,
	}, nil
}

// VerifyImageAndSBOM validates both the digest-pinned OCI image reference and the
// SPDX-2.x JSON SBOM read from sbomReader against policy.
func VerifyImageAndSBOM(imageRef string, sbomReader io.Reader, policy Policy) (*VerificationReport, error) {
	pinned, err := ParseAndVerifyImageRef(imageRef, policy.AllowedRegistries)
	if err != nil {
		return nil, err
	}
	if sbomReader == nil {
		return nil, ErrInvalidSPDXDocument
	}

	raw, err := io.ReadAll(io.LimitReader(sbomReader, MaxSBOMBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidSPDXDocument, err)
	}
	if int64(len(raw)) > MaxSBOMBytes {
		return nil, ErrSBOMTooLarge
	}

	var doc SPDXDocument
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidSPDXDocument, err)
	}

	if !strings.HasPrefix(doc.SPDXVersion, "SPDX-2.") || doc.DataLicense != "CC0-1.0" || doc.SPDXID != "SPDXRef-DOCUMENT" {
		return nil, ErrInvalidSPDXDocument
	}
	if strings.TrimSpace(doc.Name) == "" {
		return nil, ErrInvalidSPDXDocument
	}

	createdAt, err := time.Parse(time.RFC3339, strings.TrimSpace(doc.CreationInfo.Created))
	if err != nil {
		return nil, fmt.Errorf("%w: invalid creationInfo.created timestamp", ErrInvalidSPDXDocument)
	}

	nowFn := policy.NowFunc
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn().UTC()

	maxFuture := policy.MaxFutureSkew
	if maxFuture <= 0 {
		maxFuture = 5 * time.Minute
	}
	if createdAt.After(now.Add(maxFuture)) {
		return nil, ErrStaleSBOMTimestamp
	}
	if policy.MaxSBOMAge > 0 && now.Sub(createdAt) > policy.MaxSBOMAge {
		return nil, ErrStaleSBOMTimestamp
	}

	if len(doc.Packages) == 0 {
		return nil, ErrEmptyPackageInventory
	}

	forbidden := buildForbiddenSet(policy.ExtraForbiddenPackageNames)
	requiredSub := strings.ToLower(strings.TrimSpace(policy.RequiredComponent))
	componentMatched := requiredSub == ""

	for _, pkg := range doc.Packages {
		normalizedPkg := strings.ToLower(strings.TrimSpace(pkg.Name))
		if normalizedPkg == "" {
			return nil, ErrInvalidSPDXDocument
		}
		if _, blocked := forbidden[normalizedPkg]; blocked {
			return nil, fmt.Errorf("%w: %s", ErrForbiddenRuntimePackage, pkg.Name)
		}
		if !componentMatched && strings.Contains(normalizedPkg, requiredSub) {
			componentMatched = true
		}
	}

	if !componentMatched {
		return nil, fmt.Errorf("%w: %s", ErrMissingExpectedWorkload, policy.RequiredComponent)
	}

	return &VerificationReport{
		Image:         pinned,
		SPDXVersion:   doc.SPDXVersion,
		DocumentName:  doc.Name,
		CreatedAt:     createdAt.UTC().Format(time.RFC3339),
		TotalPackages: len(doc.Packages),
	}, nil
}

func buildForbiddenSet(extra []string) map[string]struct{} {
	out := make(map[string]struct{}, len(defaultForbiddenRuntimePackages)+len(extra))
	for _, name := range defaultForbiddenRuntimePackages {
		out[name] = struct{}{}
	}
	for _, name := range extra {
		trimmed := strings.ToLower(strings.TrimSpace(name))
		if trimmed != "" {
			out[trimmed] = struct{}{}
		}
	}
	return out
}

func isExplicitRegistryHost(host string) bool {
	if host == "localhost" {
		return true
	}
	return strings.Contains(host, ".") || strings.Contains(host, ":")
}

func isAllowedRegistry(registry string, allowed []string) bool {
	lower := strings.ToLower(strings.TrimSpace(registry))
	for _, candidate := range allowed {
		trimmed := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(candidate), "/"))
		if trimmed != "" && lower == trimmed {
			return true
		}
	}
	return false
}

func isValidSHA256Digest(digest string) bool {
	const prefix = "sha256:"
	if !strings.HasPrefix(digest, prefix) {
		return false
	}
	hexPart := strings.TrimPrefix(digest, prefix)
	if len(hexPart) != SHA256HexLength {
		return false
	}
	for i := 0; i < len(hexPart); i++ {
		ch := hexPart[i]
		isLowerHex := (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f')
		if !isLowerHex {
			return false
		}
	}
	return true
}
