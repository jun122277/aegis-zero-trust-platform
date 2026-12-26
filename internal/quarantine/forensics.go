package quarantine

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jun122277/aegis-zero-trust-platform/internal/bedrockguard"
	"github.com/jun122277/aegis-zero-trust-platform/internal/policy"
)

const (
	// DefaultWormRetentionDays aligns forensic Object Lock retention with security-audit WORM vaults.
	DefaultWormRetentionDays = 90
)

var (
	ErrInvalidIAMRoleARN     = errors.New("quarantine: workload role ARN must match arn:aws:iam::<12-digits>:role/<name>")
	ErrInvalidWormS3Config   = errors.New("quarantine: S3 WORM sink requires endpoint, region, bucket, KMS key ARN, and AWS credentials")
	ErrWormObjectOverwrite   = errors.New("quarantine: WORM forensic sink forbids overwriting an existing evidence object")
	ErrInvalidIncidentObject = errors.New("quarantine: forensic record missing safe incident_id")
)

var (
	reIAMRoleARN    = regexp.MustCompile(`^arn:aws:iam::([0-9]{12}):role/[A-Za-z0-9+=,.@_/-]{1,512}$`)
	reSafeObjectKey = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{2,120}$`)
)

// STSDenyCondition invalidates STS temporary credentials issued before aws:TokenIssueTime.
type STSDenyCondition struct {
	DateLessThan map[string]string `json:"DateLessThan"`
}

// IAMStatement represents a single IAM policy statement.
type IAMStatement struct {
	Sid       string           `json:"Sid"`
	Effect    string           `json:"Effect"`
	Action    string           `json:"Action"`
	Resource  string           `json:"Resource"`
	Condition STSDenyCondition `json:"Condition"`
}

// IAMPolicyDocument represents an AWS IAM inline policy document used for immediate STS revocation.
type IAMPolicyDocument struct {
	Version       string         `json:"Version"`
	TargetRoleARN string         `json:"TargetRoleARN"`
	Statement     []IAMStatement `json:"Statement"`
}

// GenerateSTSSessionRevokePolicy constructs an AWS DOP-C02 explicit-Deny IAM policy
// conditioned on DateLessThan aws:TokenIssueTime so all pre-breach STS / IMDSv2 tokens
// for roleARN become immediately unusable across AWS APIs.
func GenerateSTSSessionRevokePolicy(roleARN string, revokeBefore time.Time) (IAMPolicyDocument, error) {
	trimmedARN := strings.TrimSpace(roleARN)
	if !reIAMRoleARN.MatchString(trimmedARN) {
		return IAMPolicyDocument{}, fmt.Errorf("%w: %q", ErrInvalidIAMRoleARN, roleARN)
	}
	cutoffUTC := revokeBefore.UTC().Format(time.RFC3339)

	return IAMPolicyDocument{
		Version:       "2012-10-17",
		TargetRoleARN: trimmedARN,
		Statement: []IAMStatement{
			{
				Sid:      "AegisRevokePreBreachSTSSessions",
				Effect:   "Deny",
				Action:   "*",
				Resource: "*",
				Condition: STSDenyCondition{
					DateLessThan: map[string]string{
						"aws:TokenIssueTime": cutoffUTC,
					},
				},
			},
		},
	}, nil
}

// ForensicRecord represents the immutable, PII-tokenized incident evidence bundle
// archived to cross-account S3 Object Lock (COMPLIANCE WORM) storage.
type ForensicRecord struct {
	IncidentID           string                          `json:"incident_id"`
	CapturedAt           string                          `json:"captured_at"`
	Action               policy.Action                   `json:"action"`
	MitreTechnique       string                          `json:"mitre_technique"`
	TriggerRule          string                          `json:"trigger_rule"`
	Priority             string                          `json:"priority"`
	SanitizedFalcoOutput string                          `json:"sanitized_falco_output"`
	Redactions           []bedrockguard.RedactionSummary `json:"redactions,omitempty"`
	Pod                  PodSnapshot                     `json:"pod"`
	STSRevokePolicy      *IAMPolicyDocument              `json:"sts_revoke_policy,omitempty"`
	IntegritySHA256      string                          `json:"integrity_sha256"`
}

// BuildForensicRecord constructs a tamper-evident, PII-tokenized ForensicRecord ready for WORM archival.
func BuildForensicRecord(incidentID string, capturedAt time.Time, decision policy.Decision, priority string, rule string, rawFalcoOutput string, pod PodSnapshot, workloadRoleARN string) (ForensicRecord, error) {
	cleanID := strings.TrimSpace(incidentID)
	if !reSafeObjectKey.MatchString(cleanID) {
		return ForensicRecord{}, fmt.Errorf("%w: %q", ErrInvalidIncidentObject, incidentID)
	}

	sanitizedOutput, redactions := bedrockguard.AnonymizeForensicInput(strings.TrimSpace(rawFalcoOutput))

	var revokeDoc *IAMPolicyDocument
	if strings.TrimSpace(workloadRoleARN) != "" {
		doc, err := GenerateSTSSessionRevokePolicy(workloadRoleARN, capturedAt)
		if err != nil {
			return ForensicRecord{}, err
		}
		revokeDoc = &doc
	}

	rec := ForensicRecord{
		IncidentID:           cleanID,
		CapturedAt:           capturedAt.UTC().Format(time.RFC3339),
		Action:               decision.Action,
		MitreTechnique:       decision.MitreTechnique,
		TriggerRule:          strings.TrimSpace(rule),
		Priority:             strings.TrimSpace(priority),
		SanitizedFalcoOutput: sanitizedOutput,
		Redactions:           redactions,
		Pod:                  cloneSnapshot(pod),
		STSRevokePolicy:      revokeDoc,
	}

	unsignedBytes, err := json.Marshal(rec)
	if err != nil {
		return ForensicRecord{}, err
	}
	sum := sha256.Sum256(unsignedBytes)
	rec.IntegritySHA256 = hex.EncodeToString(sum[:])
	return rec, nil
}

// ForensicSink persists immutable ForensicRecord bundles to WORM storage.
type ForensicSink interface {
	Preserve(ctx context.Context, record ForensicRecord) (objectKey string, err error)
}

// DirectoryWormSink writes write-once (O_EXCL) forensic JSON artifacts into a local spool directory.
type DirectoryWormSink struct {
	baseDir string
}

// NewDirectoryWormSink creates baseDir (0750) if needed and returns a write-once DirectoryWormSink.
func NewDirectoryWormSink(baseDir string) (*DirectoryWormSink, error) {
	cleaned := filepath.Clean(strings.TrimSpace(baseDir))
	if cleaned == "" || cleaned == "." {
		return nil, errors.New("quarantine: forensic spool directory must not be empty")
	}
	if err := os.MkdirAll(cleaned, 0o750); err != nil {
		return nil, fmt.Errorf("create forensic spool dir: %w", err)
	}
	return &DirectoryWormSink{baseDir: cleaned}, nil
}

// Preserve writes record once using O_CREATE|O_EXCL (0600) so existing forensic files cannot be overwritten.
func (d *DirectoryWormSink) Preserve(_ context.Context, record ForensicRecord) (string, error) {
	if !reSafeObjectKey.MatchString(record.IncidentID) {
		return "", ErrInvalidIncidentObject
	}
	if err := ValidateK8sIdentifier(record.Pod.Namespace); err != nil {
		return "", err
	}

	fileName := record.Pod.Namespace + "--" + record.IncidentID + ".json"
	fullPath := filepath.Join(d.baseDir, fileName)

	encoded, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		return "", err
	}
	encoded = append(encoded, '\n')

	// #nosec G304 -- fileName is strictly validated against RFC-1123 namespace and reSafeObjectKey without path separators.
	f, err := os.OpenFile(fullPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return "", fmt.Errorf("%w: %s", ErrWormObjectOverwrite, fileName)
		}
		return "", err
	}
	_, writeErr := f.Write(encoded)
	closeErr := f.Close()
	if writeErr != nil {
		return "", writeErr
	}
	if closeErr != nil {
		return "", closeErr
	}
	return "forensics/" + record.Pod.Namespace + "/" + record.IncidentID + ".json", nil
}

// S3WormConfig configures pure-Go AWS SigV4 uploads to cross-account S3 Object Lock (COMPLIANCE WORM).
type S3WormConfig struct {
	EndpointURL   string
	Region        string
	Bucket        string
	KeyPrefix     string
	KMSKeyARN     string
	RetentionDays int
	AccessKeyID   string
	SecretKey     string
	SessionCred   string
	NowFunc       func() time.Time
	Timeout       time.Duration
}

// S3SigV4WormSink uploads forensic bundles to S3 with AWS4-HMAC-SHA256 signing,
// KMS server-side encryption, SHA-256 integrity checksums, and COMPLIANCE Object Lock headers.
type S3SigV4WormSink struct {
	scheme        string
	hostHeader    string
	region        string
	bucket        string
	keyPrefix     string
	kmsKeyARN     string
	retentionDays int
	accessKeyID   string
	secretKey     string
	sessionCred   string
	nowFunc       func() time.Time
	httpClient    *http.Client
}

// NewS3SigV4WormSink validates S3 WORM parameters and builds a pure-Go SigV4 S3 uploader.
func NewS3SigV4WormSink(cfg S3WormConfig) (*S3SigV4WormSink, error) {
	parsed, err := url.Parse(strings.TrimSpace(cfg.EndpointURL))
	if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Host == "" {
		return nil, ErrInvalidWormS3Config
	}
	region := strings.TrimSpace(cfg.Region)
	bucket := strings.TrimSpace(cfg.Bucket)
	kmsARN := strings.TrimSpace(cfg.KMSKeyARN)
	akid := strings.TrimSpace(cfg.AccessKeyID)
	skey := strings.TrimSpace(cfg.SecretKey)
	if region == "" || bucket == "" || kmsARN == "" || akid == "" || skey == "" {
		return nil, ErrInvalidWormS3Config
	}
	if err := ValidateK8sIdentifier(bucket); err != nil {
		return nil, fmt.Errorf("%w: invalid bucket %q", ErrInvalidWormS3Config, bucket)
	}

	host := parsed.Hostname()
	portStr := parsed.Port()
	if portStr == "" {
		if parsed.Scheme == "https" {
			portStr = "443"
		} else {
			portStr = "80"
		}
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum < 1 || portNum > 65535 {
		return nil, ErrInvalidWormS3Config
	}

	prefix := strings.Trim(strings.TrimSpace(cfg.KeyPrefix), "/")
	if prefix == "" {
		prefix = "forensics"
	}
	retDays := cfg.RetentionDays
	if retDays <= 0 {
		retDays = DefaultWormRetentionDays
	}
	nowFn := cfg.NowFunc
	if nowFn == nil {
		nowFn = time.Now
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}

	dialTarget := net.JoinHostPort(host, strconv.Itoa(portNum))
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
		DialContext: func(dialCtx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(dialCtx, "tcp", dialTarget)
		},
	}

	return &S3SigV4WormSink{
		scheme:        parsed.Scheme,
		hostHeader:    parsed.Host,
		region:        region,
		bucket:        bucket,
		keyPrefix:     prefix,
		kmsKeyARN:     kmsARN,
		retentionDays: retDays,
		accessKeyID:   akid,
		secretKey:     skey,
		sessionCred:   strings.TrimSpace(cfg.SessionCred),
		nowFunc:       nowFn,
		httpClient: &http.Client{
			Transport: transport,
			Timeout:   timeout,
		},
	}, nil
}

// Preserve signs and uploads record to S3 Object Lock (COMPLIANCE mode) with aws:kms encryption.
func (s *S3SigV4WormSink) Preserve(ctx context.Context, record ForensicRecord) (string, error) {
	if !reSafeObjectKey.MatchString(record.IncidentID) {
		return "", ErrInvalidIncidentObject
	}
	if err := ValidateK8sIdentifier(record.Pod.Namespace); err != nil {
		return "", err
	}

	payload, err := json.Marshal(record)
	if err != nil {
		return "", err
	}

	nowUTC := s.nowFunc().UTC()
	amzDate := nowUTC.Format("20060102T150405Z")
	dateStamp := nowUTC.Format("20060102")
	retainUntil := nowUTC.AddDate(0, 0, s.retentionDays).Format(time.RFC3339)

	sum := sha256.Sum256(payload)
	payloadHex := hex.EncodeToString(sum[:])
	payloadB64 := base64.StdEncoding.EncodeToString(sum[:])

	objectKey := fmt.Sprintf("%s/%s/%s/%s.json", s.keyPrefix, dateStamp, record.Pod.Namespace, record.IncidentID)
	canonicalURI := "/" + s.bucket + "/" + objectKey

	headersToSign := map[string]string{
		"content-type":                                "application/json",
		"host":                                        s.hostHeader,
		"x-amz-checksum-sha256":                       payloadB64,
		"x-amz-content-sha256":                        payloadHex,
		"x-amz-date":                                  amzDate,
		"x-amz-object-lock-mode":                      "COMPLIANCE",
		"x-amz-object-lock-retain-until-date":         retainUntil,
		"x-amz-sdk-checksum-algorithm":                "SHA256",
		"x-amz-server-side-encryption":                "aws:kms",
		"x-amz-server-side-encryption-aws-kms-key-id": s.kmsKeyARN,
	}
	if s.sessionCred != "" {
		headersToSign["x-amz-security-token"] = s.sessionCred
	}

	authHeader := computeSigV4Authorization(
		http.MethodPut,
		canonicalURI,
		headersToSign,
		payloadHex,
		amzDate,
		dateStamp,
		s.region,
		"s3",
		s.accessKeyID,
		s.secretKey,
	)

	req, err := http.NewRequestWithContext(ctx, http.MethodPut, "https://127.0.0.1/", bytes.NewReader(payload))
	if err != nil {
		return "", err
	}
	req.URL.Scheme = s.scheme
	req.Host = s.hostHeader
	req.URL.Host = s.hostHeader
	req.URL.Path = canonicalURI
	for k, v := range headersToSign {
		if k != "host" {
			req.Header.Set(k, v)
		}
	}
	req.Header.Set("Authorization", authHeader)

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer func() {
		_ = resp.Body.Close()
	}()

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return "", fmt.Errorf("quarantine: S3 WORM PUT failed with HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(errBody)))
	}
	return objectKey, nil
}

func computeSigV4Authorization(method string, canonicalURI string, headers map[string]string, payloadHex string, amzDate string, dateStamp string, region string, service string, accessKeyID string, secretKey string) string {
	keys := make([]string, 0, len(headers))
	for k := range headers {
		keys = append(keys, strings.ToLower(k))
	}
	sort.Strings(keys)

	var canonicalHeaders strings.Builder
	for _, k := range keys {
		canonicalHeaders.WriteString(k)
		canonicalHeaders.WriteByte(':')
		canonicalHeaders.WriteString(strings.TrimSpace(headers[k]))
		canonicalHeaders.WriteByte('\n')
	}
	signedHeaders := strings.Join(keys, ";")

	canonicalReq := strings.Join([]string{
		method,
		canonicalURI,
		"",
		canonicalHeaders.String(),
		signedHeaders,
		payloadHex,
	}, "\n")

	reqHash := sha256.Sum256([]byte(canonicalReq))
	credentialScope := fmt.Sprintf("%s/%s/%s/aws4_request", dateStamp, region, service)
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		credentialScope,
		hex.EncodeToString(reqHash[:]),
	}, "\n")

	kDate := hmacSHA256([]byte("AWS4"+secretKey), dateStamp)
	kRegion := hmacSHA256(kDate, region)
	kService := hmacSHA256(kRegion, service)
	kSigning := hmacSHA256(kService, "aws4_request")
	signature := hex.EncodeToString(hmacSHA256(kSigning, stringToSign))

	return fmt.Sprintf(
		"AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		accessKeyID,
		credentialScope,
		signedHeaders,
		signature,
	)
}

func hmacSHA256(key []byte, data string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(data))
	return mac.Sum(nil)
}
