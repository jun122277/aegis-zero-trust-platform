package tfplan

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
)

func TestAuditPlanLifecycleZeroDestroyAndDrift(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name     string
		doc      PlanDocument
		pol      Policy
		wantPass bool
		wantRule string
	}{
		{
			name: "zero_destroy_state_split_migration_passes",
			doc: PlanDocument{
				FormatVersion: "1.2",
				ResourceChanges: []ResourceChange{
					{Address: "aws_vpc.workload", Mode: "managed", Type: "aws_vpc", Change: ChangeRepresentation{Actions: []string{"no-op"}}},
					{Address: "data.aws_ssm_parameter.vpc_id", Mode: "data", Type: "aws_ssm_parameter", Change: ChangeRepresentation{Actions: []string{"read"}}},
				},
			},
			pol:      Policy{RequireZeroDestroy: true, BlockOnResourceDrift: true},
			wantPass: true,
		},
		{
			name: "replace_on_worm_s3_bucket_blocked_by_zero_destroy_and_crown_jewel",
			doc: PlanDocument{
				FormatVersion: "1.2",
				ResourceChanges: []ResourceChange{
					{
						Address: "module.worm.aws_s3_bucket.audit",
						Type:    "aws_s3_bucket",
						Change: ChangeRepresentation{
							Actions: []string{"delete", "create"},
							After:   map[string]interface{}{"force_destroy": false},
						},
					},
				},
			},
			pol:      Policy{RequireZeroDestroy: true},
			wantPass: false,
			wantRule: RuleCrownJewelDestruction,
		},
		{
			name: "break_glass_permits_crown_jewel_replace_when_not_zero_destroy",
			doc: PlanDocument{
				FormatVersion: "1.2",
				ResourceChanges: []ResourceChange{
					{
						Address: "aws_kms_key.rotated_cmk",
						Type:    "aws_kms_key",
						Change: ChangeRepresentation{
							Actions: []string{"create", "delete"},
							After:   map[string]interface{}{"enable_key_rotation": true, "deletion_window_in_days": 30},
						},
					},
				},
			},
			pol:      Policy{BreakGlassApproved: true},
			wantPass: true,
		},
		{
			name: "destructive_blast_radius_budget_exceeded",
			doc: PlanDocument{
				FormatVersion: "1.2",
				ResourceChanges: []ResourceChange{
					{Address: "aws_subnet.a", Type: "aws_subnet", Change: ChangeRepresentation{Actions: []string{"delete"}}},
					{Address: "aws_subnet.b", Type: "aws_subnet", Change: ChangeRepresentation{Actions: []string{"delete"}}},
				},
			},
			pol:      Policy{MaxDestructiveChanges: 1},
			wantPass: false,
			wantRule: RuleBlastRadiusExceeded,
		},
		{
			name: "out_of_band_console_drift_blocked",
			doc: PlanDocument{
				FormatVersion: "1.2",
				ResourceDrift: []ResourceChange{
					{Address: "aws_security_group.workload", Type: "aws_security_group", Change: ChangeRepresentation{Actions: []string{"update"}}},
				},
			},
			pol:      Policy{BlockOnResourceDrift: true},
			wantPass: false,
			wantRule: RuleUnexpectedResourceDrift,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			raw, _ := json.Marshal(tc.doc)
			rep, err := AuditPlan(bytes.NewReader(raw), tc.pol)
			if err != nil {
				t.Fatalf("AuditPlan unexpected error: %v", err)
			}
			if rep.Passed != tc.wantPass {
				t.Fatalf("Passed=%v, want %v (violations=%+v)", rep.Passed, tc.wantPass, rep.Violations)
			}
			if tc.wantRule != "" && !containsViolationRule(rep.Violations, tc.wantRule) {
				t.Fatalf("expected rule %q in violations %+v", tc.wantRule, rep.Violations)
			}
		})
	}
}

func TestAuditPlanAWSDataPerimeterAndBedrockControls(t *testing.T) {
	t.Parallel()

	compliantDoc := PlanDocument{
		FormatVersion: "1.2",
		ResourceChanges: []ResourceChange{
			{
				Address: "aws_subnet.private_a",
				Type:    "aws_subnet",
				Change:  ChangeRepresentation{Actions: []string{"create"}, After: map[string]interface{}{"map_public_ip_on_launch": false}},
			},
			{
				Address: "aws_instance.workload",
				Type:    "aws_instance",
				Change: ChangeRepresentation{
					Actions: []string{"create"},
					After: map[string]interface{}{
						"associate_public_ip_address": false,
						"metadata_options": []interface{}{
							map[string]interface{}{"http_tokens": "required", "http_put_response_hop_limit": float64(1)},
						},
					},
				},
			},
			{
				Address: "aws_vpc_security_group_egress_rule.vpce_tls",
				Type:    "aws_vpc_security_group_egress_rule",
				Change:  ChangeRepresentation{Actions: []string{"create"}, After: map[string]interface{}{"cidr_ipv4": "10.20.0.0/16"}},
			},
			{
				Address: "aws_s3_bucket.worm",
				Type:    "aws_s3_bucket",
				Change:  ChangeRepresentation{Actions: []string{"create"}, After: map[string]interface{}{"force_destroy": false}},
			},
			{
				Address: "aws_s3_bucket_object_lock_configuration.worm",
				Type:    "aws_s3_bucket_object_lock_configuration",
				Change: ChangeRepresentation{
					Actions: []string{"create"},
					After: map[string]interface{}{
						"rule": []interface{}{
							map[string]interface{}{
								"default_retention": []interface{}{
									map[string]interface{}{"mode": "COMPLIANCE", "days": float64(365)},
								},
							},
						},
					},
				},
			},
			{
				Address: "aws_kms_key.worm_cmk",
				Type:    "aws_kms_key",
				Change:  ChangeRepresentation{Actions: []string{"create"}, After: map[string]interface{}{"enable_key_rotation": true, "deletion_window_in_days": float64(30)}},
			},
			{
				Address: "aws_vpc_endpoint.bedrock_runtime",
				Type:    "aws_vpc_endpoint",
				Change:  ChangeRepresentation{Actions: []string{"create"}, After: map[string]interface{}{"service_name": "com.amazonaws.us-east-1.bedrock-runtime"}},
			},
			{
				Address: "aws_organizations_policy.guardrail_scp",
				Type:    "aws_organizations_policy",
				Change:  ChangeRepresentation{Actions: []string{"create"}, After: map[string]interface{}{"type": "SERVICE_CONTROL_POLICY", "content": `{"Version":"2012-10-17","Statement":[]}`}},
			},
		},
	}

	rawCompliant, _ := json.Marshal(compliantDoc)
	rep, err := AuditPlan(bytes.NewReader(rawCompliant), Policy{})
	if err != nil || !rep.Passed {
		t.Fatalf("expected compliant multi-account plan to pass: err=%v violations=%+v", err, rep.Violations)
	}

	negatives := []struct {
		name     string
		rc       ResourceChange
		wantRule string
	}{
		{
			name:     "internet_gateway_blocked",
			rc:       ResourceChange{Address: "aws_internet_gateway.igw", Type: "aws_internet_gateway", Change: ChangeRepresentation{Actions: []string{"create"}}},
			wantRule: RuleClosedVPCBreach,
		},
		{
			name:     "wildcard_sg_ingress_blocked",
			rc:       ResourceChange{Address: "aws_security_group.open", Type: "aws_security_group", Change: ChangeRepresentation{Actions: []string{"create"}, After: map[string]interface{}{"ingress": []interface{}{map[string]interface{}{"cidr_blocks": []interface{}{"0.0.0.0/0"}}}}}},
			wantRule: RuleClosedVPCBreach,
		},
		{
			name:     "imdsv1_optional_tokens_blocked",
			rc:       ResourceChange{Address: "aws_instance.imdsv1", Type: "aws_instance", Change: ChangeRepresentation{Actions: []string{"create"}, After: map[string]interface{}{"metadata_options": []interface{}{map[string]interface{}{"http_tokens": "optional"}}}}},
			wantRule: RuleIMDSv2Required,
		},
		{
			name:     "worm_force_destroy_blocked",
			rc:       ResourceChange{Address: "aws_s3_bucket.bad_worm", Type: "aws_s3_bucket", Change: ChangeRepresentation{Actions: []string{"update"}, After: map[string]interface{}{"force_destroy": true}}},
			wantRule: RuleWormComplianceRequired,
		},
		{
			name:     "worm_governance_mode_blocked",
			rc:       ResourceChange{Address: "aws_s3_bucket_object_lock_configuration.gov", Type: "aws_s3_bucket_object_lock_configuration", Change: ChangeRepresentation{Actions: []string{"create"}, After: map[string]interface{}{"rule": []interface{}{map[string]interface{}{"default_retention": []interface{}{map[string]interface{}{"mode": "GOVERNANCE", "days": float64(90)}}}}}}},
			wantRule: RuleWormComplianceRequired,
		},
		{
			name:     "kms_unrotated_or_short_window_blocked",
			rc:       ResourceChange{Address: "aws_kms_key.weak", Type: "aws_kms_key", Change: ChangeRepresentation{Actions: []string{"create"}, After: map[string]interface{}{"enable_key_rotation": false, "deletion_window_in_days": float64(3)}}},
			wantRule: RuleKMSHardeningRequired,
		},
		{
			name:     "bedrock_control_plane_vpce_blocked",
			rc:       ResourceChange{Address: "aws_vpc_endpoint.bedrock_cp", Type: "aws_vpc_endpoint", Change: ChangeRepresentation{Actions: []string{"create"}, After: map[string]interface{}{"service_name": "com.amazonaws.us-east-1.bedrock"}}},
			wantRule: RuleBedrockControlPlaneVPCE,
		},
		{
			name:     "bedrock_agent_control_plane_vpce_blocked",
			rc:       ResourceChange{Address: "aws_vpc_endpoint.bedrock_agent_cp", Type: "aws_vpc_endpoint", Change: ChangeRepresentation{Actions: []string{"create"}, After: map[string]interface{}{"service_name": "com.amazonaws.us-east-1.bedrock-agent"}}},
			wantRule: RuleBedrockControlPlaneVPCE,
		},
		{
			name:     "scp_exceeding_5120_bytes_blocked",
			rc:       ResourceChange{Address: "aws_organizations_policy.huge", Type: "aws_organizations_policy", Change: ChangeRepresentation{Actions: []string{"create"}, After: map[string]interface{}{"content": `{"Version":"2012-10-17","Sid":"` + strings.Repeat("A", 5200) + `"}`}}},
			wantRule: RuleSCPQuotaExceeded,
		},
	}

	for _, tc := range negatives {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			raw, _ := json.Marshal(PlanDocument{FormatVersion: "1.2", ResourceChanges: []ResourceChange{tc.rc}})
			got, aErr := AuditPlan(bytes.NewReader(raw), Policy{})
			if aErr != nil {
				t.Fatalf("unexpected error: %v", aErr)
			}
			if got.Passed || !containsViolationRule(got.Violations, tc.wantRule) {
				t.Fatalf("expected failure with rule %q, got %+v", tc.wantRule, got)
			}
		})
	}
}

func TestParsePlanErrorsAndConcurrency(t *testing.T) {
	t.Parallel()

	if _, err := ParsePlanDocument(nil); !errors.Is(err, ErrEmptyPlanJSON) {
		t.Fatalf("expected ErrEmptyPlanJSON, got %v", err)
	}
	if _, err := ParsePlanDocument(strings.NewReader(`{"format_version":"0.2"}`)); !errors.Is(err, ErrUnsupportedPlanFormat) {
		t.Fatalf("expected ErrUnsupportedPlanFormat, got %v", err)
	}
	if _, err := AuditPlan(strings.NewReader(`{"format_version":"1.2","resource_changes":[{"address":"x","type":"y","change":{"actions":["bogus"]}}]}`), Policy{}); !errors.Is(err, ErrInvalidChangeActions) {
		t.Fatalf("expected ErrInvalidChangeActions, got %v", err)
	}

	validJSON := []byte(`{"format_version":"1.2","resource_changes":[{"address":"aws_vpc.main","type":"aws_vpc","change":{"actions":["no-op"]}}]}`)
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rep, err := AuditPlan(bytes.NewReader(validJSON), Policy{RequireZeroDestroy: true})
			if err != nil || !rep.Passed {
				t.Errorf("concurrent AuditPlan failed: err=%v rep=%+v", err, rep)
			}
		}()
	}
	wg.Wait()
}

func containsViolationRule(violations []Violation, want string) bool {
	for _, v := range violations {
		if v.Rule == want {
			return true
		}
	}
	return false
}
