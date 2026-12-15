package policy_test

import (
	"errors"
	"strconv"
	"testing"
	"time"

	"github.com/jun122277/aegis-zero-trust-platform/internal/policy"
)

func TestVerifyWebhookSignature(t *testing.T) {
	fixedNow := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	guard := policy.NewGuard(nil, func() time.Time { return fixedNow })

	validSecret := []byte("0123456789abcdef-super-secret-key")
	payload := []byte(`{"rule":"Terminal shell in container","priority":"Warning"}`)
	validTS := strconv.FormatInt(fixedNow.Add(-30*time.Second).Unix(), 10)

	validSig, err := policy.SignWebhookPayload(validSecret, validTS, payload)
	if err != nil {
		t.Fatalf("SignWebhookPayload failed: %v", err)
	}

	expiredTS := strconv.FormatInt(fixedNow.Add(-10*time.Minute).Unix(), 10)
	expiredSig, err := policy.SignWebhookPayload(validSecret, expiredTS, payload)
	if err != nil {
		t.Fatalf("SignWebhookPayload for expiredTS failed: %v", err)
	}

	futureTS := strconv.FormatInt(fixedNow.Add(10*time.Minute).Unix(), 10)
	futureSig, err := policy.SignWebhookPayload(validSecret, futureTS, payload)
	if err != nil {
		t.Fatalf("SignWebhookPayload for futureTS failed: %v", err)
	}

	tests := []struct {
		name      string
		secret    []byte
		tsHeader  string
		sigHeader string
		body      []byte
		wantErr   error
	}{
		{
			name:      "valid HMAC signature within replay window",
			secret:    validSecret,
			tsHeader:  validTS,
			sigHeader: validSig,
			body:      payload,
			wantErr:   nil,
		},
		{
			name:      "reject tampered body payload",
			secret:    validSecret,
			tsHeader:  validTS,
			sigHeader: validSig,
			body:      []byte(`{"rule":"Terminal shell in container","priority":"Notice"}`),
			wantErr:   policy.ErrInvalidSignature,
		},
		{
			name:      "reject timestamp header swap against bound MAC",
			secret:    validSecret,
			tsHeader:  strconv.FormatInt(fixedNow.Unix(), 10),
			sigHeader: validSig,
			body:      payload,
			wantErr:   policy.ErrInvalidSignature,
		},
		{
			name:      "reject replayed old payload outside 5m window",
			secret:    validSecret,
			tsHeader:  expiredTS,
			sigHeader: expiredSig,
			body:      payload,
			wantErr:   policy.ErrReplayWindowSkew,
		},
		{
			name:      "reject future-skewed timestamp",
			secret:    validSecret,
			tsHeader:  futureTS,
			sigHeader: futureSig,
			body:      payload,
			wantErr:   policy.ErrReplayWindowSkew,
		},
		{
			name:      "reject weak secret below 16 bytes",
			secret:    []byte("too-short"),
			tsHeader:  validTS,
			sigHeader: validSig,
			body:      payload,
			wantErr:   policy.ErrWeakWebhookSecret,
		},
		{
			name:      "reject malformed signature header without sha256 prefix",
			secret:    validSecret,
			tsHeader:  validTS,
			sigHeader: "md5=deadbeef",
			body:      payload,
			wantErr:   policy.ErrMalformedSignature,
		},
		{
			name:      "reject non-numeric timestamp",
			secret:    validSecret,
			tsHeader:  "not-a-timestamp",
			sigHeader: validSig,
			body:      payload,
			wantErr:   policy.ErrInvalidTimestamp,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := guard.VerifyWebhookSignature(tc.secret, tc.tsHeader, tc.sigHeader, tc.body)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("VerifyWebhookSignature() error = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

func TestEvaluateQuarantinePolicy(t *testing.T) {
	fixedNow := time.Date(2026, 12, 16, 12, 30, 0, 0, time.UTC)
	guard := policy.NewGuard([]string{"monitoring"}, func() time.Time { return fixedNow })

	tests := []struct {
		name           string
		event          policy.AlertEvent
		wantAction     policy.Action
		wantMitre      string
		wantWORM       bool
		wantErr        error
		expectIsolated bool
	}{
		{
			name: "quarantine compromised workload pod spawning shell",
			event: policy.AlertEvent{
				Rule:      "Terminal shell in container",
				Priority:  "Warning",
				Namespace: "prod-orders",
				PodName:   "order-api-7c9f8b6d4-x2k9p",
			},
			wantAction:     policy.ActionQuarantine,
			wantMitre:      "T1059",
			wantWORM:       true,
			expectIsolated: true,
		},
		{
			name: "quarantine IMDS credential theft attempt",
			event: policy.AlertEvent{
				Rule:      "Contact EC2 Instance Metadata Service From Container",
				Priority:  "Critical",
				Namespace: "prod-orders",
				PodName:   "order-api-7c9f8b6d4-m8v1q",
			},
			wantAction:     policy.ActionQuarantine,
			wantMitre:      "T1552.005",
			wantWORM:       true,
			expectIsolated: true,
		},
		{
			name: "classify /etc/shadow read and /dev/mem escape accurately",
			event: policy.AlertEvent{
				Rule:      "Read sensitive file untrusted (/etc/shadow)",
				Priority:  "Error",
				Namespace: "payments",
				PodName:   "ledger-5d4b9-z91la",
			},
			wantAction:     policy.ActionQuarantine,
			wantMitre:      "T1003",
			wantWORM:       true,
			expectIsolated: true,
		},
		{
			name: "block auto-quarantine on kube-system to prevent self-inflicted DoS",
			event: policy.AlertEvent{
				Rule:      "Access /dev/mem or /dev/kmem",
				Priority:  "Critical",
				Namespace: "kube-system",
				PodName:   "kube-apiserver-cp1",
			},
			wantAction: policy.ActionEscalateOnly,
			wantMitre:  "T1611",
			wantWORM:   true,
		},
		{
			name: "block auto-quarantine on custom protected namespace",
			event: policy.AlertEvent{
				Rule:      "Terminal shell in container",
				Priority:  "Warning",
				Namespace: "monitoring",
				PodName:   "prometheus-0",
			},
			wantAction: policy.ActionEscalateOnly,
			wantMitre:  "T1059",
			wantWORM:   true,
		},
		{
			name: "idempotently skip pod already carrying quarantine=isolated",
			event: policy.AlertEvent{
				Rule:      "Terminal shell in container",
				Priority:  "Warning",
				Namespace: "prod-orders",
				PodName:   "order-api-7c9f8b6d4-x2k9p",
				PodLabels: map[string]string{
					policy.LabelQuarantine: policy.QuarantineValueIsolated,
				},
			},
			wantAction: policy.ActionSkipAlreadyIsolated,
			wantMitre:  "T1059",
			wantWORM:   false,
		},
		{
			name: "observe-only for low-severity informational event",
			event: policy.AlertEvent{
				Rule:      "Outbound connection notice",
				Priority:  "Notice",
				Namespace: "prod-orders",
				PodName:   "order-api-7c9f8b6d4-x2k9p",
			},
			wantAction: policy.ActionObserveOnly,
			wantMitre:  "T1204",
			wantWORM:   false,
		},
		{
			name: "reject malformed event missing pod name",
			event: policy.AlertEvent{
				Rule:      "Terminal shell in container",
				Priority:  "Critical",
				Namespace: "prod-orders",
				PodName:   "   ",
			},
			wantErr: policy.ErrMissingPodTarget,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := guard.Evaluate(tc.event)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("Evaluate() error = %v, want %v", err, tc.wantErr)
			}
			if tc.wantErr != nil {
				return
			}
			if got.Action != tc.wantAction {
				t.Errorf("Action = %q, want %q", got.Action, tc.wantAction)
			}
			if got.MitreTechnique != tc.wantMitre {
				t.Errorf("MitreTechnique = %q, want %q", got.MitreTechnique, tc.wantMitre)
			}
			if got.PreserveForensicsWORM != tc.wantWORM {
				t.Errorf("PreserveForensicsWORM = %v, want %v", got.PreserveForensicsWORM, tc.wantWORM)
			}
			if tc.expectIsolated {
				if got.PatchLabels[policy.LabelQuarantine] != policy.QuarantineValueIsolated {
					t.Errorf("PatchLabels[%q] = %q, want %q", policy.LabelQuarantine, got.PatchLabels[policy.LabelQuarantine], policy.QuarantineValueIsolated)
				}
				if got.PatchLabels[policy.LabelTrafficState] != policy.TrafficValueDrained {
					t.Errorf("PatchLabels[%q] = %q, want %q", policy.LabelTrafficState, got.PatchLabels[policy.LabelTrafficState], policy.TrafficValueDrained)
				}
				if got.PatchAnnotations[policy.AnnotationQuarantinedAt] != "2026-12-16T12:30:00Z" {
					t.Errorf("AnnotationQuarantinedAt = %q, want RFC3339 timestamp", got.PatchAnnotations[policy.AnnotationQuarantinedAt])
				}
			}
		})
	}
}
