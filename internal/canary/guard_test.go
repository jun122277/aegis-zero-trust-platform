package canary_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jun122277/aegis-zero-trust-platform/internal/canary"
)

const validGatewayAndCanaryBundle = `{
  "apiVersion": "v1",
  "kind": "List",
  "items": [
    {
      "apiVersion": "gateway.networking.k8s.io/v1",
      "kind": "Gateway",
      "metadata": {"name": "aegis-edge-gateway", "namespace": "aegis"},
      "spec": {
        "gatewayClassName": "aegis-cilium",
        "listeners": [
          {
            "name": "https",
            "protocol": "HTTPS",
            "port": 443,
            "tls": {
              "mode": "Terminate",
              "certificateRefs": [{"name": "aegis-edge-tls"}],
              "options": {"aegis.io/min-tls-version": "TLSv1.3"}
            },
            "allowedRoutes": {
              "namespaces": {"from": "Same"}
            }
          }
        ]
      }
    },
    {
      "apiVersion": "gateway.networking.k8s.io/v1",
      "kind": "HTTPRoute",
      "metadata": {"name": "order-api-canary", "namespace": "aegis"},
      "spec": {
        "parentRefs": [{"name": "aegis-edge-gateway"}],
        "rules": [
          {
            "matches": [{"path": {"type": "PathPrefix", "value": "/v1/orders"}}],
            "backendRefs": [
              {"name": "order-api-stable", "port": 8080, "weight": 90},
              {"name": "order-api-canary", "port": 8080, "weight": 10}
            ]
          }
        ]
      }
    }
  ]
}`

func TestAuditGatewayCanaryBundle(t *testing.T) {
	t.Run("accept TLSv1.3 Same-namespace Gateway and 90/10 canary HTTPRoute", func(t *testing.T) {
		rep, err := canary.AuditGatewayCanaryBundle(strings.NewReader(validGatewayAndCanaryBundle), "aegis", 25)
		if err != nil {
			t.Fatalf("AuditGatewayCanaryBundle() unexpected error: %v", err)
		}
		if rep.StableWeight != 90 || rep.CanaryWeight != 10 {
			t.Fatalf("weights = %d/%d, want 90/10", rep.StableWeight, rep.CanaryWeight)
		}
		if rep.StableBackend != "order-api-stable" || rep.CanaryBackend != "order-api-canary" {
			t.Fatalf("backends = %s / %s", rep.StableBackend, rep.CanaryBackend)
		}
	})

	negatives := []struct {
		name    string
		mutated string
		wantErr error
	}{
		{
			name:    "reject plaintext HTTP Gateway listener",
			mutated: strings.Replace(validGatewayAndCanaryBundle, `"protocol": "HTTPS"`, `"protocol": "HTTP"`, 1),
			wantErr: canary.ErrInsecureGatewayListener,
		},
		{
			name:    "reject TLSv1.2 downgrade when TLSv1.3 required",
			mutated: strings.Replace(validGatewayAndCanaryBundle, `"TLSv1.3"`, `"TLSv1.2"`, 1),
			wantErr: canary.ErrInsecureGatewayListener,
		},
		{
			name:    "reject Gateway allowing routes from All namespaces",
			mutated: strings.Replace(validGatewayAndCanaryBundle, `"from": "Same"`, `"from": "All"`, 1),
			wantErr: canary.ErrUnrestrictedRouteNamespaces,
		},
		{
			name: "reject reckless 50/50 canary blast radius above 25% cap",
			mutated: strings.Replace(
				strings.Replace(validGatewayAndCanaryBundle, `"weight": 90`, `"weight": 50`, 1),
				`"weight": 10`, `"weight": 50`, 1,
			),
			wantErr: canary.ErrExcessiveCanaryWeight,
		},
		{
			name:    "reject HTTPRoute weights not summing to 100",
			mutated: strings.Replace(validGatewayAndCanaryBundle, `"weight": 10`, `"weight": 20`, 1),
			wantErr: canary.ErrInvalidWeightSum,
		},
	}

	for _, tc := range negatives {
		t.Run(tc.name, func(t *testing.T) {
			_, err := canary.AuditGatewayCanaryBundle(strings.NewReader(tc.mutated), "aegis", 25)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("AuditGatewayCanaryBundle() error = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

func TestEvaluateCanaryHealthAndRollbackPatch(t *testing.T) {
	nowUnix := int64(1798400000)
	baseHealthy := canary.TelemetrySnapshot{
		Window5mTotal:     5000,
		Window5mErrors:    1, // 0.02% error rate -> 0.2x burn against 99.9% SLO
		Window1hTotal:     60000,
		Window1hErrors:    12,
		Window30mTotal:    30000,
		Window30mErrors:   6,
		Window6hTotal:     360000,
		Window6hErrors:    72,
		HeartbeatPresent:  true,
		LastHeartbeatUnix: nowUnix - 15,
		EvaluatedAtUnix:   nowUnix,
	}

	tests := []struct {
		name        string
		mutate      func(s *canary.TelemetrySnapshot)
		wantVerdict canary.Verdict
		wantTrigger string
	}{
		{
			name:        "hold healthy canary when burn rates and heartbeat are nominal",
			mutate:      func(_ *canary.TelemetrySnapshot) {},
			wantVerdict: canary.VerdictHealthy,
			wantTrigger: canary.TriggerNone,
		},
		{
			name: "ignore single-window transient spike when 1h burn is still low (multi-window noise suppression)",
			mutate: func(s *canary.TelemetrySnapshot) {
				s.Window5mErrors = 100 // 2.0% -> 20x in 5m, but 1h is still 0.2x
			},
			wantVerdict: canary.VerdictHealthy,
			wantTrigger: canary.TriggerNone,
		},
		{
			name: "rollback immediately on 14.4x multi-window fast burn (1h + 5m)",
			mutate: func(s *canary.TelemetrySnapshot) {
				s.Window5mErrors = 90   // 1.8% -> 18.0x
				s.Window1hErrors = 1000 // 1.67% -> 16.67x
			},
			wantVerdict: canary.VerdictRollback,
			wantTrigger: canary.TriggerFastBurnRate14x4,
		},
		{
			name: "rollback on 6.0x multi-window sustained slow burn (6h + 30m)",
			mutate: func(s *canary.TelemetrySnapshot) {
				s.Window30mErrors = 210 // 0.7% -> 7.0x
				s.Window6hErrors = 2520 // 0.7% -> 7.0x
			},
			wantVerdict: canary.VerdictRollback,
			wantTrigger: canary.TriggerSlowBurnRate6x0,
		},
		{
			name: "rollback when heartbeat is absent (DOP TreatMissingData=breaching)",
			mutate: func(s *canary.TelemetrySnapshot) {
				s.HeartbeatPresent = false
			},
			wantVerdict: canary.VerdictRollback,
			wantTrigger: canary.TriggerMissingHeartbeat,
		},
		{
			name: "rollback when heartbeat is stale beyond 90s silence threshold",
			mutate: func(s *canary.TelemetrySnapshot) {
				s.LastHeartbeatUnix = nowUnix - 125
			},
			wantVerdict: canary.VerdictRollback,
			wantTrigger: canary.TriggerMissingHeartbeat,
		},
		{
			name: "rollback immediately when Falco/quarantine-controller isolates a canary pod",
			mutate: func(s *canary.TelemetrySnapshot) {
				s.CanaryQuarantinedPods = 1
			},
			wantVerdict: canary.VerdictRollback,
			wantTrigger: canary.TriggerQuarantineSpikeBreach,
		},
		{
			name: "rollback immediately on FIS Stop Condition alert in protected namespace",
			mutate: func(s *canary.TelemetrySnapshot) {
				s.ProtectedNamespaceAlert = true
			},
			wantVerdict: canary.VerdictRollback,
			wantTrigger: canary.TriggerFISStopCondition,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			snap := baseHealthy
			tc.mutate(&snap)

			got, err := canary.EvaluateCanaryHealth(canary.SLOPolicy{}, snap)
			if err != nil {
				t.Fatalf("EvaluateCanaryHealth() error: %v", err)
			}
			if got.Verdict != tc.wantVerdict {
				t.Fatalf("Verdict = %q, want %q (reason: %s)", got.Verdict, tc.wantVerdict, got.Reason)
			}
			if got.Trigger != tc.wantTrigger {
				t.Fatalf("Trigger = %q, want %q", got.Trigger, tc.wantTrigger)
			}
		})
	}

	t.Run("generate 100/0 zero-canary HTTPRoute JSON Merge Patch on breach", func(t *testing.T) {
		rawRoute := []byte(`{
			"apiVersion": "gateway.networking.k8s.io/v1",
			"kind": "HTTPRoute",
			"metadata": {"name": "order-api-canary", "namespace": "aegis"},
			"spec": {
				"rules": [
					{
						"matches": [{"path": {"type": "PathPrefix", "value": "/v1/orders"}}],
						"backendRefs": [
							{"name": "order-api-stable", "port": 8080, "weight": 90},
							{"name": "order-api-canary", "port": 8080, "weight": 10}
						]
					}
				]
			}
		}`)

		breachDecision := canary.RollbackDecision{
			Verdict: canary.VerdictRollback,
			Trigger: canary.TriggerFastBurnRate14x4,
		}
		fixedTime := time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC)

		patchBytes, err := canary.BuildHTTPRouteRollbackPatch(rawRoute, breachDecision, fixedTime)
		if err != nil {
			t.Fatalf("BuildHTTPRouteRollbackPatch() error: %v", err)
		}

		var decoded struct {
			Metadata struct {
				Annotations map[string]string `json:"annotations"`
			} `json:"metadata"`
			Spec struct {
				Rules []struct {
					BackendRefs []struct {
						Name   string `json:"name"`
						Weight int    `json:"weight"`
					} `json:"backendRefs"`
				} `json:"rules"`
			} `json:"spec"`
		}
		if err := json.Unmarshal(patchBytes, &decoded); err != nil {
			t.Fatalf("Unmarshal patch failed: %v", err)
		}
		if decoded.Metadata.Annotations[canary.AnnotationCanaryState] != "rolled-back" {
			t.Fatalf("canary-state annotation = %q", decoded.Metadata.Annotations[canary.AnnotationCanaryState])
		}
		if decoded.Metadata.Annotations[canary.AnnotationRollbackTrigger] != canary.TriggerFastBurnRate14x4 {
			t.Fatalf("rollback-trigger annotation = %q", decoded.Metadata.Annotations[canary.AnnotationRollbackTrigger])
		}
		refs := decoded.Spec.Rules[0].BackendRefs
		if refs[0].Name != "order-api-stable" || refs[0].Weight != 100 || refs[1].Name != "order-api-canary" || refs[1].Weight != 0 {
			t.Fatalf("unexpected rollback weights: %+v", refs)
		}
	})
}
