// Package policy implements replay-safe webhook verification and blast-radius
// quarantine safety guards for the Aegis Zero-Trust runtime controller.
package policy

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Action represents the automated remediation decision for a runtime security alert.
type Action string

const (
	ActionObserveOnly         Action = "OBSERVE_ONLY"
	ActionEscalateOnly        Action = "ESCALATE_ONLY"
	ActionSkipAlreadyIsolated Action = "SKIP_ALREADY_ISOLATED"
	ActionQuarantine          Action = "QUARANTINE"
)

const (
	LabelQuarantine          = "security.aegis.io/quarantine"
	LabelTrafficState        = "security.aegis.io/traffic"
	AnnotationQuarantinedAt  = "security.aegis.io/quarantined-at"
	AnnotationMitreTechnique = "security.aegis.io/mitre-technique"
	AnnotationTriggerRule    = "security.aegis.io/trigger-rule"

	QuarantineValueIsolated = "isolated"
	TrafficValueDrained     = "drained"

	MinWebhookSecretBytes = 16
	DefaultMaxClockSkew   = 5 * time.Minute
	SignaturePrefix       = "sha256="
)

var (
	ErrWeakWebhookSecret  = errors.New("policy: webhook secret must be at least 16 bytes")
	ErrInvalidSignature   = errors.New("policy: webhook HMAC-SHA256 signature mismatch")
	ErrMalformedSignature = errors.New("policy: signature header must start with sha256=")
	ErrInvalidTimestamp   = errors.New("policy: invalid unix timestamp header")
	ErrReplayWindowSkew   = errors.New("policy: webhook timestamp outside allowed replay window")
	ErrMissingPodTarget   = errors.New("policy: alert event missing namespace or pod name")
)

// immutableSystemNamespaces defines control-plane and security namespaces that
// must never be auto-quarantined to prevent self-inflicted cluster DoS.
var immutableSystemNamespaces = []string{
	"kube-system",
	"kube-public",
	"kube-node-lease",
	"cilium",
	"cilium-secrets",
	"falco",
	"aegis-system",
	"gatekeeper-system",
}

// AlertEvent represents a normalized Falco runtime security event targeting a Pod.
type AlertEvent struct {
	Rule        string
	Priority    string
	Namespace   string
	PodName     string
	ContainerID string
	OccurredAt  time.Time
	PodLabels   map[string]string
}

// Decision describes the exact non-destructive remediation and forensic actions to take.
type Decision struct {
	Action                Action
	Reason                string
	MitreTechnique        string
	PatchLabels           map[string]string
	PatchAnnotations      map[string]string
	PreserveForensicsWORM bool
}

// Guard enforces webhook authenticity and blast-radius safety rules before Pod isolation.
type Guard struct {
	protectedNamespaces map[string]struct{}
	maxClockSkew        time.Duration
	nowFunc             func() time.Time
}

// NewGuard creates a Guard initialized with immutable control-plane namespace protections
// plus any additional operator-specified protected namespaces.
func NewGuard(extraProtectedNamespaces []string, nowFunc func() time.Time) *Guard {
	protected := make(map[string]struct{}, len(immutableSystemNamespaces)+len(extraProtectedNamespaces))
	for _, ns := range immutableSystemNamespaces {
		protected[ns] = struct{}{}
	}
	for _, ns := range extraProtectedNamespaces {
		trimmed := strings.TrimSpace(strings.ToLower(ns))
		if trimmed != "" {
			protected[trimmed] = struct{}{}
		}
	}
	if nowFunc == nil {
		nowFunc = time.Now
	}
	return &Guard{
		protectedNamespaces: protected,
		maxClockSkew:        DefaultMaxClockSkew,
		nowFunc:             nowFunc,
	}
}

// SignWebhookPayload computes the replay-bound HMAC-SHA256 header ("sha256=<hex>")
// over "<unixTimestamp>.<payload>" so the timestamp cannot be altered in transit.
func SignWebhookPayload(secret []byte, timestampHeader string, payload []byte) (string, error) {
	if len(secret) < MinWebhookSecretBytes {
		return "", ErrWeakWebhookSecret
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(timestampHeader))
	mac.Write([]byte("."))
	mac.Write(payload)
	return SignaturePrefix + hex.EncodeToString(mac.Sum(nil)), nil
}

// VerifyWebhookSignature validates the timestamp replay window and performs a
// constant-time HMAC-SHA256 comparison against "<unixTimestamp>.<payload>".
func (g *Guard) VerifyWebhookSignature(secret []byte, timestampHeader string, signatureHeader string, payload []byte) error {
	if len(secret) < MinWebhookSecretBytes {
		return ErrWeakWebhookSecret
	}
	if !strings.HasPrefix(signatureHeader, SignaturePrefix) {
		return ErrMalformedSignature
	}
	providedHex := strings.TrimPrefix(signatureHeader, SignaturePrefix)
	providedMAC, err := hex.DecodeString(providedHex)
	if err != nil {
		return ErrMalformedSignature
	}

	tsUnix, err := strconv.ParseInt(strings.TrimSpace(timestampHeader), 10, 64)
	if err != nil {
		return ErrInvalidTimestamp
	}
	sentAt := time.Unix(tsUnix, 0)
	skew := g.nowFunc().Sub(sentAt)
	if skew < -g.maxClockSkew || skew > g.maxClockSkew {
		return ErrReplayWindowSkew
	}

	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(strings.TrimSpace(timestampHeader)))
	mac.Write([]byte("."))
	mac.Write(payload)
	expectedMAC := mac.Sum(nil)

	if !hmac.Equal(providedMAC, expectedMAC) {
		return ErrInvalidSignature
	}
	return nil
}

// IsProtectedNamespace returns true if automated network isolation is forbidden in ns.
func (g *Guard) IsProtectedNamespace(ns string) bool {
	_, ok := g.protectedNamespaces[strings.ToLower(strings.TrimSpace(ns))]
	return ok
}

// Evaluate determines the safe remediation action for a verified Falco AlertEvent.
func (g *Guard) Evaluate(ev AlertEvent) (Decision, error) {
	ns := strings.TrimSpace(ev.Namespace)
	pod := strings.TrimSpace(ev.PodName)
	if ns == "" || pod == "" {
		return Decision{}, ErrMissingPodTarget
	}

	mitreID := classifyMitreTechnique(ev.Rule)

	if !isQuarantineSeverity(ev.Priority) {
		return Decision{
			Action:         ActionObserveOnly,
			Reason:         fmt.Sprintf("priority %q below quarantine threshold", ev.Priority),
			MitreTechnique: mitreID,
		}, nil
	}

	if g.IsProtectedNamespace(ns) {
		return Decision{
			Action:                ActionEscalateOnly,
			Reason:                fmt.Sprintf("namespace %q is protected by blast-radius guardrail", ns),
			MitreTechnique:        mitreID,
			PreserveForensicsWORM: true,
		}, nil
	}

	if ev.PodLabels != nil && ev.PodLabels[LabelQuarantine] == QuarantineValueIsolated {
		return Decision{
			Action:         ActionSkipAlreadyIsolated,
			Reason:         "pod already carries quarantine=isolated label",
			MitreTechnique: mitreID,
		}, nil
	}

	quarantinedAt := g.nowFunc().UTC().Format(time.RFC3339)
	return Decision{
		Action:         ActionQuarantine,
		Reason:         fmt.Sprintf("high-severity runtime threat %q detected in workload pod", ev.Rule),
		MitreTechnique: mitreID,
		PatchLabels: map[string]string{
			LabelQuarantine:   QuarantineValueIsolated,
			LabelTrafficState: TrafficValueDrained,
		},
		PatchAnnotations: map[string]string{
			AnnotationQuarantinedAt:  quarantinedAt,
			AnnotationMitreTechnique: mitreID,
			AnnotationTriggerRule:    ev.Rule,
		},
		PreserveForensicsWORM: true,
	}, nil
}

func isQuarantineSeverity(priority string) bool {
	switch strings.ToLower(strings.TrimSpace(priority)) {
	case "emergency", "alert", "critical", "error", "warning":
		return true
	default:
		return false
	}
}

func classifyMitreTechnique(rule string) string {
	lower := strings.ToLower(rule)
	switch {
	case strings.Contains(lower, "metadata") || strings.Contains(lower, "169.254.169.254") || strings.Contains(lower, "imds"):
		return "T1552.005"
	case strings.Contains(lower, "/dev/mem") || strings.Contains(lower, "/dev/kmem") || strings.Contains(lower, "escape") || strings.Contains(lower, "privileged"):
		return "T1611"
	case strings.Contains(lower, "shadow") || strings.Contains(lower, "sensitive file") || strings.Contains(lower, "secret"):
		return "T1003"
	case strings.Contains(lower, "shell") || strings.Contains(lower, "terminal"):
		return "T1059"
	default:
		return "T1204"
	}
}
