// Package tfplan evaluates HashiCorp Terraform machine-readable plan JSON
// (terraform show -json, format_version 1.x) against Zero-Destroy state-split
// invariants, Crown-Jewel WORM/KMS destruction blocks, AWS closed-VPC data
// perimeters, Bedrock 4-plane PrivateLink isolation, and SCP quota guardrails.
package tfplan

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

const (
	// MaxPlanJSONBytes bounds terraform show -json inputs against memory exhaustion (32 MiB).
	MaxPlanJSONBytes = 32 * 1024 * 1024
	// AWSOrganizationsSCPMaxBytes is the hard AWS Organizations SCP document character/byte limit.
	AWSOrganizationsSCPMaxBytes = 5120
	// DefaultMinWormRetentionDays enforces >= 90-day S3 Object Lock COMPLIANCE retention.
	DefaultMinWormRetentionDays = 90
	// DefaultMinKMSDeletionWindowDays enforces >= 7-day KMS CMK pending deletion window.
	DefaultMinKMSDeletionWindowDays = 7
)

// Lifecycle rule violation identifiers.
const (
	RuleZeroDestroyViolation    = "ZERO_DESTROY_VIOLATION"
	RuleCrownJewelDestruction   = "CROWN_JEWEL_DESTRUCTION_BLOCKED"
	RuleBlastRadiusExceeded     = "BLAST_RADIUS_BUDGET_EXCEEDED"
	RuleUnexpectedResourceDrift = "UNEXPECTED_RESOURCE_DRIFT"
)

var (
	ErrEmptyPlanJSON         = errors.New("tfplan: plan JSON payload is empty")
	ErrPlanJSONTooLarge      = errors.New("tfplan: plan JSON exceeds 32 MiB safety limit")
	ErrMalformedPlanJSON     = errors.New("tfplan: malformed Terraform plan JSON document")
	ErrUnsupportedPlanFormat = errors.New("tfplan: format_version must be 1.x (terraform show -json)")
	ErrInvalidChangeActions  = errors.New("tfplan: unrecognized resource_changes.change.actions tuple")
)

var immutableCrownJewelTypes = []string{
	"aws_kms_key",
	"aws_organizations_policy",
	"aws_s3_bucket",
	"aws_s3_bucket_object_lock_configuration",
	"aws_vpc",
}

// ActionKind classifies a Terraform resource_changes action tuple.
type ActionKind string

const (
	ActionNoOp               ActionKind = "no-op"
	ActionRead               ActionKind = "read"
	ActionCreate             ActionKind = "create"
	ActionUpdate             ActionKind = "update"
	ActionReplaceCreateFirst ActionKind = "replace-create-before-destroy"
	ActionReplaceDeleteFirst ActionKind = "replace-delete-before-create"
	ActionDelete             ActionKind = "delete"
)

// ChangeRepresentation models the change block inside a Terraform plan resource_change.
type ChangeRepresentation struct {
	Actions []string               `json:"actions"`
	Before  map[string]interface{} `json:"before,omitempty"`
	After   map[string]interface{} `json:"after,omitempty"`
}

// ResourceChange models an entry in resource_changes or resource_drift.
type ResourceChange struct {
	Address string               `json:"address"`
	Mode    string               `json:"mode,omitempty"`
	Type    string               `json:"type"`
	Name    string               `json:"name,omitempty"`
	Change  ChangeRepresentation `json:"change"`
}

// PlanDocument models the canonical HashiCorp terraform show -json v1.x schema.
type PlanDocument struct {
	FormatVersion    string           `json:"format_version"`
	TerraformVersion string           `json:"terraform_version,omitempty"`
	ResourceChanges  []ResourceChange `json:"resource_changes"`
	ResourceDrift    []ResourceChange `json:"resource_drift,omitempty"`
}

// Policy configures Zero-Destroy, blast-radius, drift, WORM, and AWS perimeter constraints.
type Policy struct {
	RequireZeroDestroy    bool     `json:"require_zero_destroy"`
	BlockOnResourceDrift  bool     `json:"block_on_resource_drift"`
	BreakGlassApproved    bool     `json:"break_glass_approved"`
	MaxDestructiveChanges int      `json:"max_destructive_changes"`
	MaxTotalMutations     int      `json:"max_total_mutations"`
	ExtraProtectedTypes   []string `json:"extra_protected_types,omitempty"`
	MinWormRetentionDays  int      `json:"min_worm_retention_days"`
}

// Violation describes a single deterministic policy breach in a Terraform plan.
type Violation struct {
	Rule         string `json:"rule"`
	Address      string `json:"address"`
	ResourceType string `json:"resource_type"`
	Detail       string `json:"detail"`
}

// PlanSummary aggregates planned resource mutation counts across the evaluated plan.
type PlanSummary struct {
	FormatVersion    string `json:"format_version"`
	Creates          int    `json:"creates"`
	Updates          int    `json:"updates"`
	Replaces         int    `json:"replaces"`
	Deletes          int    `json:"deletes"`
	NoOps            int    `json:"no_ops"`
	DriftedResources int    `json:"drifted_resources"`
}

// ParsePlanDocument reads and validates a Terraform show -json v1.x document from r.
func ParsePlanDocument(r io.Reader) (*PlanDocument, error) {
	if r == nil {
		return nil, ErrEmptyPlanJSON
	}
	raw, err := io.ReadAll(io.LimitReader(r, MaxPlanJSONBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformedPlanJSON, err)
	}
	if int64(len(raw)) > MaxPlanJSONBytes {
		return nil, ErrPlanJSONTooLarge
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, ErrEmptyPlanJSON
	}

	var doc PlanDocument
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformedPlanJSON, err)
	}
	fv := strings.TrimSpace(doc.FormatVersion)
	if fv != "1.0" && fv != "1.1" && fv != "1.2" && !strings.HasPrefix(fv, "1.") {
		return nil, fmt.Errorf("%w: got %q", ErrUnsupportedPlanFormat, doc.FormatVersion)
	}
	return &doc, nil
}

// ClassifyActions maps Terraform's change.actions array into a normalized ActionKind.
func ClassifyActions(mode string, actions []string) (ActionKind, error) {
	if strings.EqualFold(strings.TrimSpace(mode), "data") {
		return ActionRead, nil
	}
	switch len(actions) {
	case 1:
		switch strings.TrimSpace(actions[0]) {
		case "no-op":
			return ActionNoOp, nil
		case "read":
			return ActionRead, nil
		case "create":
			return ActionCreate, nil
		case "update":
			return ActionUpdate, nil
		case "delete":
			return ActionDelete, nil
		}
	case 2:
		a0, a1 := strings.TrimSpace(actions[0]), strings.TrimSpace(actions[1])
		if a0 == "create" && a1 == "delete" {
			return ActionReplaceCreateFirst, nil
		}
		if a0 == "delete" && a1 == "create" {
			return ActionReplaceDeleteFirst, nil
		}
	}
	return "", fmt.Errorf("%w: %v", ErrInvalidChangeActions, actions)
}

// EvaluateLifecycle audits resource_changes and resource_drift for Zero-Destroy,
// Crown-Jewel WORM/KMS protection, blast-radius budgets, and out-of-band drift.
func EvaluateLifecycle(doc *PlanDocument, pol Policy) (PlanSummary, []Violation, error) {
	if doc == nil {
		return PlanSummary{}, nil, ErrEmptyPlanJSON
	}
	protected := buildProtectedTypeSet(pol.ExtraProtectedTypes)
	summary := PlanSummary{FormatVersion: strings.TrimSpace(doc.FormatVersion)}
	var violations []Violation

	for _, rc := range doc.ResourceChanges {
		kind, err := ClassifyActions(rc.Mode, rc.Change.Actions)
		if err != nil {
			return PlanSummary{}, nil, fmt.Errorf("%s: %w", rc.Address, err)
		}
		resType := strings.ToLower(strings.TrimSpace(rc.Type))
		isDestructive := false

		switch kind {
		case ActionNoOp, ActionRead:
			summary.NoOps++
		case ActionCreate:
			summary.Creates++
		case ActionUpdate:
			summary.Updates++
		case ActionReplaceCreateFirst, ActionReplaceDeleteFirst:
			summary.Replaces++
			isDestructive = true
		case ActionDelete:
			summary.Deletes++
			isDestructive = true
		}

		if !isDestructive {
			continue
		}
		if pol.RequireZeroDestroy {
			violations = append(violations, Violation{
				Rule:         RuleZeroDestroyViolation,
				Address:      rc.Address,
				ResourceType: resType,
				Detail:       fmt.Sprintf("zero-destroy mode forbids %s (%v)", kind, rc.Change.Actions),
			})
		}
		if _, isCrownJewel := protected[resType]; isCrownJewel && !pol.BreakGlassApproved {
			violations = append(violations, Violation{
				Rule:         RuleCrownJewelDestruction,
				Address:      rc.Address,
				ResourceType: resType,
				Detail:       fmt.Sprintf("crown-jewel resource cannot undergo %s without explicit break-glass approval", kind),
			})
		}
	}

	totalDestructive := summary.Deletes + summary.Replaces
	if pol.MaxDestructiveChanges > 0 && totalDestructive > pol.MaxDestructiveChanges {
		violations = append(violations, Violation{
			Rule:         RuleBlastRadiusExceeded,
			Address:      "plan.resource_changes",
			ResourceType: "plan_budget",
			Detail:       fmt.Sprintf("destructive changes (%d) exceed max_destructive_changes (%d)", totalDestructive, pol.MaxDestructiveChanges),
		})
	}

	totalMutations := summary.Creates + summary.Updates + summary.Replaces + summary.Deletes
	if pol.MaxTotalMutations > 0 && totalMutations > pol.MaxTotalMutations {
		violations = append(violations, Violation{
			Rule:         RuleBlastRadiusExceeded,
			Address:      "plan.resource_changes",
			ResourceType: "plan_budget",
			Detail:       fmt.Sprintf("total mutations (%d) exceed max_total_mutations (%d)", totalMutations, pol.MaxTotalMutations),
		})
	}

	for _, drift := range doc.ResourceDrift {
		kind, err := ClassifyActions(drift.Mode, drift.Change.Actions)
		if err != nil || kind == ActionNoOp || kind == ActionRead {
			continue
		}
		summary.DriftedResources++
		if pol.BlockOnResourceDrift {
			violations = append(violations, Violation{
				Rule:         RuleUnexpectedResourceDrift,
				Address:      drift.Address,
				ResourceType: strings.ToLower(strings.TrimSpace(drift.Type)),
				Detail:       fmt.Sprintf("out-of-band infrastructure drift detected (%v)", drift.Change.Actions),
			})
		}
	}

	return summary, violations, nil
}

func buildProtectedTypeSet(extra []string) map[string]struct{} {
	set := make(map[string]struct{}, len(immutableCrownJewelTypes)+len(extra))
	for _, t := range immutableCrownJewelTypes {
		set[t] = struct{}{}
	}
	for _, t := range extra {
		trimmed := strings.ToLower(strings.TrimSpace(t))
		if trimmed != "" {
			set[trimmed] = struct{}{}
		}
	}
	return set
}
