package netpolicy_test

import (
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/jun122277/aegis-zero-trust-platform/internal/netpolicy"
)

func baselineManifestItems() []map[string]any {
	return []map[string]any{
		{
			"apiVersion": "v1",
			"kind":       "Service",
			"metadata": map[string]any{
				"name":      "order-api",
				"namespace": "aegis",
			},
			"spec": map[string]any{
				"selector": map[string]any{
					"app.kubernetes.io/name":    "order-api",
					"security.aegis.io/traffic": "active",
				},
			},
		},
		{
			"apiVersion": "networking.k8s.io/v1",
			"kind":       "NetworkPolicy",
			"metadata": map[string]any{
				"name":      "aegis-default-deny-all",
				"namespace": "aegis",
			},
			"spec": map[string]any{
				"podSelector": map[string]any{},
				"policyTypes": []string{"Ingress", "Egress"},
			},
		},
		{
			"apiVersion": "cilium.io/v2",
			"kind":       "CiliumNetworkPolicy",
			"metadata": map[string]any{
				"name":      "aegis-imds-egress-deny",
				"namespace": "aegis",
			},
			"spec": map[string]any{
				"endpointSelector": map[string]any{},
				"egressDeny": []map[string]any{
					{
						"toCIDR": []string{
							"169.254.169.254/32",
							"fd00:ec2::254/128",
						},
					},
				},
			},
		},
		{
			"apiVersion": "cilium.io/v2",
			"kind":       "CiliumNetworkPolicy",
			"metadata": map[string]any{
				"name":      "aegis-quarantine-hard-isolation",
				"namespace": "aegis",
			},
			"spec": map[string]any{
				"endpointSelector": map[string]any{
					"matchLabels": map[string]any{
						"security.aegis.io/quarantine": "isolated",
					},
				},
				"ingressDeny": []map[string]any{
					{"fromEntities": []string{"all"}},
				},
				"egressDeny": []map[string]any{
					{"toEntities": []string{"all"}},
				},
			},
		},
		{
			"apiVersion": "cilium.io/v2",
			"kind":       "CiliumNetworkPolicy",
			"metadata": map[string]any{
				"name":      "order-api-l7-http-guard",
				"namespace": "aegis",
			},
			"spec": map[string]any{
				"endpointSelector": map[string]any{
					"matchLabels": map[string]any{
						"app.kubernetes.io/name": "order-api",
					},
					"matchExpressions": []map[string]any{
						{
							"key":      "security.aegis.io/quarantine",
							"operator": "NotIn",
							"values":   []string{"isolated"},
						},
					},
				},
				"ingress": []map[string]any{
					{
						"toPorts": []map[string]any{
							{
								"ports": []map[string]any{
									{"port": "8080", "protocol": "TCP"},
								},
								"rules": map[string]any{
									"http": []map[string]any{
										{"method": "^GET$", "path": "^/healthz$"},
										{"method": "^POST$", "path": "^/v1/orders$"},
									},
								},
							},
						},
					},
				},
			},
		},
	}
}

func encodeManifestList(t *testing.T, items []map[string]any) string {
	t.Helper()
	payload := map[string]any{
		"apiVersion": "v1",
		"kind":       "List",
		"items":      items,
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("json.Marshal failed: %v", err)
	}
	return string(encoded)
}

func TestAuditManifestBundle(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func([]map[string]any) []map[string]any
		wantErr error
	}{
		{
			name: "valid zero-trust Cilium L7 + IMDS deny + no-kill quarantine bundle",
			mutate: func(items []map[string]any) []map[string]any {
				return items
			},
			wantErr: nil,
		},
		{
			name: "reject Service selector missing security.aegis.io/traffic=active drain label",
			mutate: func(items []map[string]any) []map[string]any {
				items[0]["spec"] = map[string]any{
					"selector": map[string]any{
						"app.kubernetes.io/name": "order-api",
					},
				}
				return items
			},
			wantErr: netpolicy.ErrServiceSelectorIgnoresDrain,
		},
		{
			name: "reject missing Egress in default-deny NetworkPolicy",
			mutate: func(items []map[string]any) []map[string]any {
				items[1]["spec"] = map[string]any{
					"podSelector": map[string]any{},
					"policyTypes": []string{"Ingress"},
				}
				return items
			},
			wantErr: netpolicy.ErrMissingDefaultDenyPolicy,
		},
		{
			name: "reject IMDS egressDeny missing IPv6 fd00:ec2::254/128",
			mutate: func(items []map[string]any) []map[string]any {
				items[2]["spec"] = map[string]any{
					"endpointSelector": map[string]any{},
					"egressDeny": []map[string]any{
						{"toCIDR": []string{"169.254.169.254/32"}},
					},
				}
				return items
			},
			wantErr: netpolicy.ErrMissingIMDSEgressDeny,
		},
		{
			name: "reject quarantine policy missing egressDeny toEntities all",
			mutate: func(items []map[string]any) []map[string]any {
				items[3]["spec"] = map[string]any{
					"endpointSelector": map[string]any{
						"matchLabels": map[string]any{
							"security.aegis.io/quarantine": "isolated",
						},
					},
					"ingressDeny": []map[string]any{
						{"fromEntities": []string{"all"}},
					},
				}
				return items
			},
			wantErr: netpolicy.ErrMissingQuarantineHardDeny,
		},
		{
			name: "reject allow policy omitting quarantine NotIn isolated exclusion",
			mutate: func(items []map[string]any) []map[string]any {
				spec := items[4]["spec"].(map[string]any)
				spec["endpointSelector"] = map[string]any{
					"matchLabels": map[string]any{
						"app.kubernetes.io/name": "order-api",
					},
				}
				return items
			},
			wantErr: netpolicy.ErrAllowPolicyBypassesQuarantine,
		},
		{
			name: "reject wildcard .* L7 HTTP method and path rule",
			mutate: func(items []map[string]any) []map[string]any {
				items[4]["spec"] = map[string]any{
					"endpointSelector": map[string]any{
						"matchLabels": map[string]any{
							"app.kubernetes.io/name": "order-api",
						},
						"matchExpressions": []map[string]any{
							{
								"key":      "security.aegis.io/quarantine",
								"operator": "NotIn",
								"values":   []string{"isolated"},
							},
						},
					},
					"ingress": []map[string]any{
						{
							"toPorts": []map[string]any{
								{
									"ports": []map[string]any{
										{"port": "8080", "protocol": "TCP"},
									},
									"rules": map[string]any{
										"http": []map[string]any{
											{"method": ".*", "path": ".*"},
										},
									},
								},
							},
						},
					},
				}
				return items
			},
			wantErr: netpolicy.ErrWildcardL7Rule,
		},
		{
			name: "reject L4-only NetworkPolicy shadowing Cilium L7 HTTP filter on port 8080",
			mutate: func(items []map[string]any) []map[string]any {
				shadowingPolicy := map[string]any{
					"apiVersion": "networking.k8s.io/v1",
					"kind":       "NetworkPolicy",
					"metadata": map[string]any{
						"name":      "order-api-l4-shadow-bug",
						"namespace": "aegis",
					},
					"spec": map[string]any{
						"podSelector": map[string]any{
							"matchLabels": map[string]any{
								"app.kubernetes.io/name": "order-api",
							},
							"matchExpressions": []map[string]any{
								{
									"key":      "security.aegis.io/quarantine",
									"operator": "NotIn",
									"values":   []string{"isolated"},
								},
							},
						},
						"ingress": []map[string]any{
							{
								"ports": []map[string]any{
									{"port": 8080, "protocol": "TCP"},
								},
							},
						},
					},
				}
				return append(items, shadowingPolicy)
			},
			wantErr: netpolicy.ErrL4RuleShadowsL7Policy,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			bundleJSON := encodeManifestList(t, tc.mutate(baselineManifestItems()))
			report, err := netpolicy.AuditManifestBundle(strings.NewReader(bundleJSON), "aegis")
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("AuditManifestBundle() error = %v, want %v", err, tc.wantErr)
			}
			if tc.wantErr == nil {
				if report.EvaluatedResources != 5 || report.DefaultDenyPolicy != "aegis-default-deny-all" {
					t.Fatalf("unexpected AuditReport: %+v", report)
				}
			}
		})
	}
}

func TestAuditManifestBundleConcurrentSafety(t *testing.T) {
	validJSON := encodeManifestList(t, baselineManifestItems())
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := netpolicy.AuditManifestBundle(strings.NewReader(validJSON), "aegis"); err != nil {
				t.Errorf("concurrent AuditManifestBundle failed: %v", err)
			}
		}()
	}
	wg.Wait()
}
