package quarantine

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

const (
	// MaxForensicSpoolFileBytes bounds individual spooled forensic JSON artifacts (512 KiB).
	MaxForensicSpoolFileBytes = 512 * 1024
)

// WormFailureMode governs behavior when the primary cross-account S3 WORM sink is unreachable.
type WormFailureMode string

const (
	WormFailureStrictAbort WormFailureMode = "strict_abort"
	WormFailureSpoolOutbox WormFailureMode = "spool_outbox"
)

var (
	ErrNilPrimaryWormSink        = errors.New("quarantine: primary WORM ForensicSink must not be nil")
	ErrMissingOutboxSpoolSink    = errors.New("quarantine: spool_outbox mode requires a non-nil DirectoryWormSink")
	ErrUnsupportedWormFailMode   = errors.New("quarantine: unsupported WORM failure mode")
	ErrForensicIntegrityMismatch = errors.New("quarantine: forensic record SHA-256 integrity digest mismatch")
)

var reSpoolFileName = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?--[A-Za-z0-9][A-Za-z0-9._-]{2,120}\.json$`)

// VerifyForensicRecordIntegrity recomputes the canonical unsigned SHA-256 digest of rec
// and rejects any tampered or malformed forensic bundle before WORM archival or replay.
func VerifyForensicRecordIntegrity(rec ForensicRecord) error {
	if !reSafeObjectKey.MatchString(strings.TrimSpace(rec.IncidentID)) {
		return ErrInvalidIncidentObject
	}
	expectedHex := strings.ToLower(strings.TrimSpace(rec.IntegritySHA256))
	if len(expectedHex) != 64 {
		return fmt.Errorf("%w: missing 64-char hex digest on %q", ErrForensicIntegrityMismatch, rec.IncidentID)
	}

	unsigned := rec
	unsigned.IntegritySHA256 = ""
	unsignedBytes, err := json.Marshal(unsigned)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(unsignedBytes)
	computedHex := hex.EncodeToString(sum[:])

	if !hmac.Equal([]byte(expectedHex), []byte(computedHex)) {
		return fmt.Errorf("%w: incident %q", ErrForensicIntegrityMismatch, rec.IncidentID)
	}
	return nil
}

// TieredWormSink pairs a primary cross-account WORM sink (e.g., S3 Object Lock)
// with a local write-once (O_EXCL) Dead-Letter Outbox so transient S3 outages
// neither lose forensic evidence (RPO=0) nor leave compromised Pods unisolated.
type TieredWormSink struct {
	primary ForensicSink
	outbox  *DirectoryWormSink
	mode    WormFailureMode
}

// NewTieredWormSink validates primary/outbox wiring and returns a TieredWormSink.
func NewTieredWormSink(primary ForensicSink, outbox *DirectoryWormSink, mode WormFailureMode) (*TieredWormSink, error) {
	if primary == nil {
		return nil, ErrNilPrimaryWormSink
	}
	resolvedMode := mode
	if resolvedMode == "" {
		if outbox != nil {
			resolvedMode = WormFailureSpoolOutbox
		} else {
			resolvedMode = WormFailureStrictAbort
		}
	}
	switch resolvedMode {
	case WormFailureStrictAbort:
	case WormFailureSpoolOutbox:
		if outbox == nil {
			return nil, ErrMissingOutboxSpoolSink
		}
	default:
		return nil, fmt.Errorf("%w: %q", ErrUnsupportedWormFailMode, resolvedMode)
	}

	return &TieredWormSink{
		primary: primary,
		outbox:  outbox,
		mode:    resolvedMode,
	}, nil
}

// Preserve verifies record's SHA-256 digest, attempts primary WORM archival, and in
// spool_outbox mode falls back to write-once local spooling prefixed with SpoolDLQKeyPrefix.
func (t *TieredWormSink) Preserve(ctx context.Context, record ForensicRecord) (string, error) {
	if err := VerifyForensicRecordIntegrity(record); err != nil {
		return "", err
	}
	key, primaryErr := t.primary.Preserve(ctx, record)
	if primaryErr == nil {
		return key, nil
	}
	if t.mode != WormFailureSpoolOutbox || t.outbox == nil {
		return "", primaryErr
	}
	localKey, spoolErr := t.outbox.Preserve(ctx, record)
	if spoolErr != nil {
		return "", errors.Join(primaryErr, spoolErr)
	}
	return SpoolDLQKeyPrefix + localKey, nil
}

// ReplayReport summarizes a cryptographic spool audit and optional WORM replay run.
type ReplayReport struct {
	SpoolDir        string   `json:"spool_dir"`
	DryRun          bool     `json:"dry_run"`
	InspectedFiles  int      `json:"inspected_files"`
	VerifiedRecords int      `json:"verified_records"`
	ReplayedRecords int      `json:"replayed_records"`
	UploadedKeys    []string `json:"uploaded_keys,omitempty"`
	TamperedFiles   []string `json:"tampered_files,omitempty"`
	UploadFailures  []string `json:"upload_failures,omitempty"`
}

// HasFailures reports whether any spooled artifact failed SHA-256 verification or primary upload.
func (r *ReplayReport) HasFailures() bool {
	return len(r.TamperedFiles) > 0 || len(r.UploadFailures) > 0
}

// AuditAndReplaySpool inspects all forensic JSON artifacts in spoolDir via os.DirFS confinement,
// verifies every record's canonical IntegritySHA256, and optionally replays valid artifacts to targetSink.
func AuditAndReplaySpool(ctx context.Context, spoolDir string, targetSink ForensicSink, removeReplayed bool) (*ReplayReport, error) {
	cleanDir := filepath.Clean(strings.TrimSpace(spoolDir))
	if cleanDir == "" || cleanDir == "." {
		return nil, errors.New("quarantine: spool directory must not be empty")
	}
	info, err := os.Stat(cleanDir)
	if err != nil || !info.IsDir() {
		return nil, fmt.Errorf("quarantine: invalid spool directory %q", cleanDir)
	}

	dirFS := os.DirFS(cleanDir)
	entries, err := fs.ReadDir(dirFS, ".")
	if err != nil {
		return nil, err
	}

	var names []string
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		names = append(names, entry.Name())
	}
	sort.Strings(names)

	report := &ReplayReport{
		SpoolDir: cleanDir,
		DryRun:   targetSink == nil,
	}

	for _, name := range names {
		report.InspectedFiles++
		if !reSpoolFileName.MatchString(name) {
			report.TamperedFiles = append(report.TamperedFiles, name)
			continue
		}
		fInfo, statErr := fs.Stat(dirFS, name)
		if statErr != nil || fInfo.Size() <= 0 || fInfo.Size() > MaxForensicSpoolFileBytes {
			report.TamperedFiles = append(report.TamperedFiles, name)
			continue
		}
		raw, readErr := fs.ReadFile(dirFS, name)
		if readErr != nil {
			report.TamperedFiles = append(report.TamperedFiles, name)
			continue
		}

		var rec ForensicRecord
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if decErr := dec.Decode(&rec); decErr != nil {
			report.TamperedFiles = append(report.TamperedFiles, name)
			continue
		}
		if verErr := VerifyForensicRecordIntegrity(rec); verErr != nil {
			report.TamperedFiles = append(report.TamperedFiles, name)
			continue
		}
		report.VerifiedRecords++

		if targetSink == nil {
			continue
		}
		uploadedKey, upErr := targetSink.Preserve(ctx, rec)
		if upErr != nil {
			report.UploadFailures = append(report.UploadFailures, fmt.Sprintf("%s: %v", name, upErr))
			continue
		}
		report.ReplayedRecords++
		report.UploadedKeys = append(report.UploadedKeys, uploadedKey)
		if removeReplayed {
			_ = os.Remove(filepath.Join(cleanDir, name))
		}
	}

	return report, nil
}
