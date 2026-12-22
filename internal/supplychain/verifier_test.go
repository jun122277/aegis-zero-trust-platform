package supplychain_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jun122277/aegis-zero-trust-platform/internal/supplychain"
)

const validDigest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func TestParseAndVerifyImageRef(t *testing.T) {
	allowed := []string{"127.0.0.1:5000", "ghcr.io"}

	tests := []struct {
		name     string
		ref      string
		wantRepo string
		wantErr  error
	}{
		{
			name:     "accept digest-pinned loopback OCI registry reference",
			ref:      "127.0.0.1:5000/aegis/order-api@" + validDigest,
			wantRepo: "aegis/order-api",
			wantErr:  nil,
		},
		{
			name:     "accept digest-pinned ghcr reference with immutable version tag",
			ref:      "ghcr.io/jun122277/aegis-order-api:v1.0.0@" + validDigest,
			wantRepo: "jun122277/aegis-order-api",
			wantErr:  nil,
		},
		{
			name:    "reject mutable :latest tag without digest",
			ref:     "ghcr.io/jun122277/aegis-order-api:latest",
			wantErr: supplychain.ErrMutableOrUnpinnedImage,
		},
		{
			name:    "reject mutable semver tag without @sha256 digest",
			ref:     "ghcr.io/jun122277/aegis-order-api:v1.0.0",
			wantErr: supplychain.ErrMutableOrUnpinnedImage,
		},
		{
			name:    "reject :latest tag even when paired with a digest",
			ref:     "ghcr.io/jun122277/aegis-order-api:latest@" + validDigest,
			wantErr: supplychain.ErrMutableOrUnpinnedImage,
		},
		{
			name:    "reject implicit Docker Hub shortname missing explicit registry host",
			ref:     "order-api@" + validDigest,
			wantErr: supplychain.ErrImplicitRegistryHost,
		},
		{
			name:    "reject implicit single-segment org without registry domain",
			ref:     "aegis/order-api@" + validDigest,
			wantErr: supplychain.ErrImplicitRegistryHost,
		},
		{
			name:    "reject truncated sha256 digest",
			ref:     "ghcr.io/jun122277/aegis-order-api@sha256:012345",
			wantErr: supplychain.ErrMalformedDigest,
		},
		{
			name:    "reject uppercase hex in sha256 digest",
			ref:     "ghcr.io/jun122277/aegis-order-api@sha256:0123456789ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef",
			wantErr: supplychain.ErrMalformedDigest,
		},
		{
			name:    "reject unapproved external registry",
			ref:     "docker.io/jun122277/aegis-order-api@" + validDigest,
			wantErr: supplychain.ErrUntrustedRegistry,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := supplychain.ParseAndVerifyImageRef(tc.ref, allowed)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("ParseAndVerifyImageRef(%q) error = %v, want %v", tc.ref, err, tc.wantErr)
			}
			if tc.wantErr != nil {
				return
			}
			if got.Repository != tc.wantRepo {
				t.Errorf("Repository = %q, want %q", got.Repository, tc.wantRepo)
			}
			if got.Digest != validDigest {
				t.Errorf("Digest = %q, want %q", got.Digest, validDigest)
			}
		})
	}
}

func TestVerifyImageAndSBOM(t *testing.T) {
	fixedNow := time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC)
	pinnedRef := "127.0.0.1:5000/aegis/order-api@" + validDigest

	basePolicy := supplychain.Policy{
		AllowedRegistries:          []string{"127.0.0.1:5000"},
		RequiredComponent:          "aegis-zero-trust-platform",
		ExtraForbiddenPackageNames: []string{"gdb"},
		MaxSBOMAge:                 24 * time.Hour,
		NowFunc:                    func() time.Time { return fixedNow },
	}

	validDistrolessSBOM := `{
		"spdxVersion": "SPDX-2.3",
		"dataLicense": "CC0-1.0",
		"SPDXID": "SPDXRef-DOCUMENT",
		"name": "127.0.0.1:5000/aegis/order-api",
		"documentNamespace": "https://aquasecurity.github.io/trivy/container_image/order-api",
		"creationInfo": {
			"created": "2026-12-22T23:45:00Z",
			"creators": ["Tool: trivy-0.77.0"]
		},
		"packages": [
			{"name": "base-files", "SPDXID": "SPDXRef-Pkg-1", "versionInfo": "12.4+deb12u8"},
			{"name": "ca-certificates", "SPDXID": "SPDXRef-Pkg-2", "versionInfo": "20230311"},
			{"name": "tzdata", "SPDXID": "SPDXRef-Pkg-3", "versionInfo": "2024b-0+deb12u1"},
			{"name": "github.com/jun122277/aegis-zero-trust-platform", "SPDXID": "SPDXRef-Pkg-4", "versionInfo": "devel"},
			{"name": "stdlib", "SPDXID": "SPDXRef-Pkg-5", "versionInfo": "v1.26.12"}
		]
	}`

	tests := []struct {
		name      string
		imageRef  string
		sbomJSON  string
		wantCount int
		wantErr   error
	}{
		{
			name:      "pass minimal Distroless SPDX-2.3 SBOM with Go 1.26 binary",
			imageRef:  pinnedRef,
			sbomJSON:  validDistrolessSBOM,
			wantCount: 5,
			wantErr:   nil,
		},
		{
			name:     "block shell package busybox smuggled into runtime image (T1059)",
			imageRef: pinnedRef,
			sbomJSON: strings.Replace(validDistrolessSBOM, `"tzdata"`, `"busybox"`, 1),
			wantErr:  supplychain.ErrForbiddenRuntimePackage,
		},
		{
			name:     "block bash shell in runtime image",
			imageRef: pinnedRef,
			sbomJSON: strings.Replace(validDistrolessSBOM, `"tzdata"`, `"bash"`, 1),
			wantErr:  supplychain.ErrForbiddenRuntimePackage,
		},
		{
			name:     "block curl network downloader in runtime image",
			imageRef: pinnedRef,
			sbomJSON: strings.Replace(validDistrolessSBOM, `"tzdata"`, `"curl"`, 1),
			wantErr:  supplychain.ErrForbiddenRuntimePackage,
		},
		{
			name:     "block custom extra forbidden debugger package gdb",
			imageRef: pinnedRef,
			sbomJSON: strings.Replace(validDistrolessSBOM, `"tzdata"`, `"gdb"`, 1),
			wantErr:  supplychain.ErrForbiddenRuntimePackage,
		},
		{
			name:     "reject stale replayed SBOM older than 24h window",
			imageRef: pinnedRef,
			sbomJSON: strings.Replace(validDistrolessSBOM, `"2026-12-22T23:45:00Z"`, `"2026-12-10T00:00:00Z"`, 1),
			wantErr:  supplychain.ErrStaleSBOMTimestamp,
		},
		{
			name:     "reject future-skewed SBOM timestamp",
			imageRef: pinnedRef,
			sbomJSON: strings.Replace(validDistrolessSBOM, `"2026-12-22T23:45:00Z"`, `"2026-12-23T02:00:00Z"`, 1),
			wantErr:  supplychain.ErrStaleSBOMTimestamp,
		},
		{
			name:     "reject unsupported SPDX version",
			imageRef: pinnedRef,
			sbomJSON: strings.Replace(validDistrolessSBOM, `"SPDX-2.3"`, `"SPDX-1.2"`, 1),
			wantErr:  supplychain.ErrInvalidSPDXDocument,
		},
		{
			name:     "reject SBOM missing expected workload Go module",
			imageRef: pinnedRef,
			sbomJSON: strings.Replace(validDistrolessSBOM, `"github.com/jun122277/aegis-zero-trust-platform"`, `"github.com/other/service"`, 1),
			wantErr:  supplychain.ErrMissingExpectedWorkload,
		},
		{
			name:     "reject empty package list",
			imageRef: pinnedRef,
			sbomJSON: `{
				"spdxVersion": "SPDX-2.3",
				"dataLicense": "CC0-1.0",
				"SPDXID": "SPDXRef-DOCUMENT",
				"name": "127.0.0.1:5000/aegis/order-api",
				"creationInfo": {"created": "2026-12-22T23:45:00Z"},
				"packages": []
			}`,
			wantErr: supplychain.ErrEmptyPackageInventory,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			report, err := supplychain.VerifyImageAndSBOM(tc.imageRef, strings.NewReader(tc.sbomJSON), basePolicy)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("VerifyImageAndSBOM() error = %v, want %v", err, tc.wantErr)
			}
			if tc.wantErr != nil {
				return
			}
			if report.TotalPackages != tc.wantCount {
				t.Errorf("TotalPackages = %d, want %d", report.TotalPackages, tc.wantCount)
			}
			if report.SPDXVersion != "SPDX-2.3" {
				t.Errorf("SPDXVersion = %q, want SPDX-2.3", report.SPDXVersion)
			}
		})
	}
}
