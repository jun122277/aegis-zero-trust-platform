package tfplan

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

// AWS SAP / DOP-C02 / AIP-C01 planned attribute rule identifiers.
const (
	RuleClosedVPCBreach         = "CLOSED_VPC_INTERNET_EXPOSURE"
	RuleIMDSv2Required          = "IMDSV2_HOP1_REQUIRED"
	RuleWormComplianceRequired  = "WORM_OBJECT_LOCK_COMPLIANCE_REQUIRED"
	RuleKMSHardeningRequired    = "KMS_ROTATION_AND_WINDOW_REQUIRED"
	RuleBedrockControlPlaneVPCE = "BEDROCK_CONTROL_PLANE_VPCE_FORBIDDEN"
	RuleSCPQuotaExceeded        = "SCP_QUOTA_5120B_EXCEEDED"
)

// AuditReport summarizes combined lifecycle and AWS data-perimeter plan verification.
type AuditReport struct {
	Passed     bool        `json:"passed"`
	Summary    PlanSummary `json:"summary"`
	Violations []Violation `json:"violations,omitempty"`
}

// AuditPlan parses a Terraform show -json stream and evaluates both lifecycle and perimeter policies.
func AuditPlan(r io.Reader, pol Policy) (*AuditReport, error) {
	doc, err := ParsePlanDocument(r)
	if err != nil {
		return nil, err
	}
	summary, violations, err := EvaluateLifecycle(doc, pol)
	if err != nil {
		return nil, err
	}
	violations = append(violations, EvaluatePerimeter(doc, pol)...)
	return &AuditReport{
		Passed:     len(violations) == 0,
		Summary:    summary,
		Violations: violations,
	}, nil
}

// EvaluatePerimeter inspects post-change (change.after) attributes across planned creations,
// updates, and replacements for closed-VPC, IMDSv2, WORM, KMS, Bedrock 4-plane, and SCP invariants.
func EvaluatePerimeter(doc *PlanDocument, pol Policy) []Violation {
	if doc == nil {
		return nil
	}
	minWormDays := pol.MinWormRetentionDays
	if minWormDays <= 0 {
		minWormDays = DefaultMinWormRetentionDays
	}

	var violations []Violation
	for _, rc := range doc.ResourceChanges {
		kind, err := ClassifyActions(rc.Mode, rc.Change.Actions)
		if err != nil || kind == ActionNoOp || kind == ActionRead || kind == ActionDelete {
			continue
		}
		resType := strings.ToLower(strings.TrimSpace(rc.Type))
		after := rc.Change.After

		switch resType {
		case "aws_internet_gateway", "aws_egress_only_internet_gateway", "aws_nat_gateway":
			violations = append(violations, Violation{
				Rule:         RuleClosedVPCBreach,
				Address:      rc.Address,
				ResourceType: resType,
				Detail:       fmt.Sprintf("closed-VPC architecture forbids provisioning %s", resType),
			})

		case "aws_subnet":
			if boolField(after, "map_public_ip_on_launch") {
				violations = append(violations, Violation{
					Rule:         RuleClosedVPCBreach,
					Address:      rc.Address,
					ResourceType: resType,
					Detail:       "subnet sets map_public_ip_on_launch=true inside private workload boundary",
				})
			}

		case "aws_instance":
			if boolField(after, "associate_public_ip_address") {
				violations = append(violations, Violation{
					Rule:         RuleClosedVPCBreach,
					Address:      rc.Address,
					ResourceType: resType,
					Detail:       "EC2 instance sets associate_public_ip_address=true",
				})
			}
			violations = append(violations, checkIMDSv2MetadataOptions(rc.Address, resType, after)...)

		case "aws_launch_template":
			violations = append(violations, checkIMDSv2MetadataOptions(rc.Address, resType, after)...)

		case "aws_security_group":
			if hasUnrestrictedSGRuleBlock(after, "ingress") || hasUnrestrictedSGRuleBlock(after, "egress") {
				violations = append(violations, Violation{
					Rule:         RuleClosedVPCBreach,
					Address:      rc.Address,
					ResourceType: resType,
					Detail:       "security group allows unrestricted 0.0.0.0/0 or ::/0 CIDR traffic",
				})
			}

		case "aws_security_group_rule", "aws_vpc_security_group_ingress_rule", "aws_vpc_security_group_egress_rule":
			if hasWildcardCIDRAttribute(after) {
				violations = append(violations, Violation{
					Rule:         RuleClosedVPCBreach,
					Address:      rc.Address,
					ResourceType: resType,
					Detail:       "security group rule allows unrestricted 0.0.0.0/0 or ::/0 CIDR traffic",
				})
			}

		case "aws_s3_bucket":
			if boolField(after, "force_destroy") {
				violations = append(violations, Violation{
					Rule:         RuleWormComplianceRequired,
					Address:      rc.Address,
					ResourceType: resType,
					Detail:       "S3 bucket enables force_destroy=true, undermining immutable WORM retention",
				})
			}

		case "aws_s3_bucket_object_lock_configuration":
			violations = append(violations, checkWormObjectLock(rc.Address, resType, after, minWormDays)...)

		case "aws_kms_key":
			if !boolField(after, "enable_key_rotation") {
				violations = append(violations, Violation{
					Rule:         RuleKMSHardeningRequired,
					Address:      rc.Address,
					ResourceType: resType,
					Detail:       "customer-managed KMS key must set enable_key_rotation=true",
				})
			}
			if win, ok := intField(after, "deletion_window_in_days"); ok && win < DefaultMinKMSDeletionWindowDays {
				violations = append(violations, Violation{
					Rule:         RuleKMSHardeningRequired,
					Address:      rc.Address,
					ResourceType: resType,
					Detail:       fmt.Sprintf("KMS deletion_window_in_days (%d) below %d-day safety floor", win, DefaultMinKMSDeletionWindowDays),
				})
			}

		case "aws_vpc_endpoint":
			violations = append(violations, checkBedrockVPCEndpoint(rc.Address, resType, after)...)

		case "aws_organizations_policy":
			violations = append(violations, checkOrganizationsSCP(rc.Address, resType, after)...)
		}
	}
	return violations
}

func checkIMDSv2MetadataOptions(addr string, resType string, after map[string]interface{}) []Violation {
	opts := firstObjectBlock(after, "metadata_options")
	if opts == nil {
		return []Violation{{
			Rule:         RuleIMDSv2Required,
			Address:      addr,
			ResourceType: resType,
			Detail:       "compute resource omits metadata_options enforcing IMDSv2",
		}}
	}
	if !strings.EqualFold(stringField(opts, "http_tokens"), "required") {
		return []Violation{{
			Rule:         RuleIMDSv2Required,
			Address:      addr,
			ResourceType: resType,
			Detail:       fmt.Sprintf("metadata_options.http_tokens=%q (must be \"required\")", stringField(opts, "http_tokens")),
		}}
	}
	if hop, ok := intField(opts, "http_put_response_hop_limit"); ok && hop > 1 {
		return []Violation{{
			Rule:         RuleIMDSv2Required,
			Address:      addr,
			ResourceType: resType,
			Detail:       fmt.Sprintf("http_put_response_hop_limit=%d exceeds container-safe hop limit 1", hop),
		}}
	}
	return nil
}

func checkWormObjectLock(addr string, resType string, after map[string]interface{}, minDays int) []Violation {
	ruleObj := firstObjectBlock(after, "rule")
	retObj := firstObjectBlock(ruleObj, "default_retention")
	if retObj == nil {
		return []Violation{{
			Rule:         RuleWormComplianceRequired,
			Address:      addr,
			ResourceType: resType,
			Detail:       "object lock configuration lacks rule.default_retention block",
		}}
	}
	mode := strings.ToUpper(stringField(retObj, "mode"))
	days, hasDays := intField(retObj, "days")
	if mode != "COMPLIANCE" || !hasDays || days < minDays {
		return []Violation{{
			Rule:         RuleWormComplianceRequired,
			Address:      addr,
			ResourceType: resType,
			Detail:       fmt.Sprintf("WORM Object Lock requires mode=COMPLIANCE and days>=%d (got mode=%q days=%d)", minDays, mode, days),
		}}
	}
	return nil
}

func checkBedrockVPCEndpoint(addr string, resType string, after map[string]interface{}) []Violation {
	svc := strings.ToLower(stringField(after, "service_name"))
	if strings.HasSuffix(svc, ".bedrock") || strings.HasSuffix(svc, ".bedrock-agent") {
		return []Violation{{
			Rule:         RuleBedrockControlPlaneVPCE,
			Address:      addr,
			ResourceType: resType,
			Detail:       fmt.Sprintf("control-plane Bedrock endpoint %q is forbidden in workload VPCs (only bedrock-runtime and bedrock-agent-runtime permitted)", svc),
		}}
	}
	return nil
}

func checkOrganizationsSCP(addr string, resType string, after map[string]interface{}) []Violation {
	polType := strings.ToUpper(stringField(after, "type"))
	if polType != "" && polType != "SERVICE_CONTROL_POLICY" {
		return nil
	}
	content := stringField(after, "content")
	if content == "" {
		return nil
	}
	if len(content) > AWSOrganizationsSCPMaxBytes {
		return []Violation{{
			Rule:         RuleSCPQuotaExceeded,
			Address:      addr,
			ResourceType: resType,
			Detail:       fmt.Sprintf("SCP document length %d bytes exceeds AWS 5,120-byte hard limit", len(content)),
		}}
	}
	var parsed map[string]interface{}
	if err := json.Unmarshal([]byte(content), &parsed); err != nil {
		return []Violation{{
			Rule:         RuleSCPQuotaExceeded,
			Address:      addr,
			ResourceType: resType,
			Detail:       "SCP content is not valid IAM policy JSON",
		}}
	}
	return nil
}

func hasUnrestrictedSGRuleBlock(after map[string]interface{}, field string) bool {
	raw, ok := after[field]
	if !ok || raw == nil {
		return false
	}
	items, ok := raw.([]interface{})
	if !ok {
		return false
	}
	for _, item := range items {
		m, ok := item.(map[string]interface{})
		if ok && hasWildcardCIDRAttribute(m) {
			return true
		}
	}
	return false
}

func hasWildcardCIDRAttribute(m map[string]interface{}) bool {
	for _, key := range []string{"cidr_ipv4", "cidr_ipv6"} {
		v := stringField(m, key)
		if v == "0.0.0.0/0" || v == "::/0" {
			return true
		}
	}
	for _, listKey := range []string{"cidr_blocks", "ipv6_cidr_blocks"} {
		if arr, ok := m[listKey].([]interface{}); ok {
			for _, elem := range arr {
				if s, ok := elem.(string); ok {
					trimmed := strings.TrimSpace(s)
					if trimmed == "0.0.0.0/0" || trimmed == "::/0" {
						return true
					}
				}
			}
		}
	}
	return false
}

func firstObjectBlock(m map[string]interface{}, key string) map[string]interface{} {
	if m == nil {
		return nil
	}
	raw, ok := m[key]
	if !ok || raw == nil {
		return nil
	}
	if obj, ok := raw.(map[string]interface{}); ok {
		return obj
	}
	if arr, ok := raw.([]interface{}); ok && len(arr) > 0 {
		if obj, ok := arr[0].(map[string]interface{}); ok {
			return obj
		}
	}
	return nil
}

func stringField(m map[string]interface{}, key string) string {
	if m == nil {
		return ""
	}
	if s, ok := m[key].(string); ok {
		return strings.TrimSpace(s)
	}
	return ""
}

func boolField(m map[string]interface{}, key string) bool {
	if m == nil {
		return false
	}
	b, _ := m[key].(bool)
	return b
}

func intField(m map[string]interface{}, key string) (int, bool) {
	if m == nil {
		return 0, false
	}
	switch v := m[key].(type) {
	case float64:
		return int(v), true
	case int:
		return v, true
	default:
		return 0, false
	}
}
