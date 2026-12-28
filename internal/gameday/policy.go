// Package gameday orchestrates deterministic Assumed-Breach chaos drills gated
// by AWS FIS-style StopConditions and verifies quantitative MTTR, RPO=0 WORM
// archival, No-Kill container containment, and human-gated GenAI triage SLAs.
package gameday

import (
	"errors"
	"fmt"
	"strings"

	"github.com/jun122277/aegis-zero-trust-platform/internal/canary"
	"github.com/jun122277/aegis-zero-trust-platform/internal/policy"
)

const (
	// MaxDrillSpecBytes bounds JSON ExperimentSpec inputs read by CLI/API callers (1 MiB).
	MaxDrillSpecBytes = 1 * 1024 * 1024

	DefaultMaxContainmentMillis    int64 = 2000
	DefaultMaxCanaryRollbackMillis int64 = 3000
	DefaultMaxTriageMillis         int64 = 1500
	DefaultMaxTotalDrillMillis     int64 = 5000
)

// DrillVerdict classifies the outcome of an Assumed-Breach GameDay execution.
type DrillVerdict string

const (
	VerdictPassedAllSLAs        DrillVerdict = "PASSED_ALL_SLAS"
	VerdictAbortedStopCondition DrillVerdict = "ABORTED_STOP_CONDITION"
	VerdictFailedSLABreach      DrillVerdict = "FAILED_SLA_BREACH"
)

// FIS-style StopCondition abort trigger identifiers.
const (
	AbortNone                 = "NONE"
	AbortManualKillSwitch     = "FIS_OPERATOR_KILL_SWITCH"
	AbortMidDrillAlarm        = "FIS_MID_DRILL_EXTERNAL_ALARM"
	AbortProtectedBlastRadius = "FIS_PROTECTED_NAMESPACE_BLAST_RADIUS"
	AbortBaselineHealthBreach = "FIS_BASELINE_SLO_OR_HEARTBEAT_BREACH"
)

var (
	ErrEmptyExperimentID = errors.New("gameday: experiment_id must not be empty")
	ErrEmptyDrillSpec    = errors.New("gameday: experiment specification JSON is empty")
	ErrDrillSpecTooLarge = errors.New("gameday: experiment specification exceeds 1 MiB limit")
	ErrInvalidMTTRBudget = errors.New("gameday: SLA latency budgets must be non-negative")
)

// DrillSLAPolicy defines quantitative latency, No-Kill, WORM RPO, and human-gate invariants.
type DrillSLAPolicy struct {
	MaxContainmentMillis    int64 `json:"max_containment_millis"`
	MaxCanaryRollbackMillis int64 `json:"max_canary_rollback_millis"`
	MaxTriageMillis         int64 `json:"max_triage_millis"`
	MaxTotalDrillMillis     int64 `json:"max_total_drill_millis"`
	AllowContainerRestarts  bool  `json:"allow_container_restarts,omitempty"`
	SkipWormVerification    bool  `json:"skip_worm_verification,omitempty"`
	SkipHumanApprovalGate   bool  `json:"skip_human_approval_gate,omitempty"`
}

// StopConditionInput captures pre-flight and continuous AWS FIS-style safety signals.
type StopConditionInput struct {
	OperatorKillSwitch       bool                     `json:"operator_kill_switch,omitempty"`
	ExternalStopAlarmActive  bool                     `json:"external_stop_alarm_active,omitempty"`
	TargetNamespace          string                   `json:"target_namespace"`
	ExtraProtectedNamespaces []string                 `json:"extra_protected_namespaces,omitempty"`
	SLOPolicy                canary.SLOPolicy         `json:"slo_policy"`
	BaselineTelemetry        canary.TelemetrySnapshot `json:"baseline_telemetry"`
}

// StopConditionDecision reports whether chaos fault injection must abort immediately.
type StopConditionDecision struct {
	Abort             bool   `json:"abort"`
	Trigger           string `json:"trigger"`
	UnderlyingTrigger string `json:"underlying_trigger,omitempty"`
	Reason            string `json:"reason"`
}

// StageMetrics records observed stage latencies and post-drill zero-trust invariants.
type StageMetrics struct {
	ContainmentMillis      int64  `json:"containment_millis"`
	CanaryRollbackMillis   int64  `json:"canary_rollback_millis"`
	TriageMillis           int64  `json:"triage_millis"`
	TotalDrillMillis       int64  `json:"total_drill_millis"`
	PreDrillPodUID         string `json:"pre_drill_pod_uid,omitempty"`
	PostDrillPodUID        string `json:"post_drill_pod_uid,omitempty"`
	PostDrillPodPhase      string `json:"post_drill_pod_phase,omitempty"`
	ContainerRestartDelta  int    `json:"container_restart_delta"`
	PodQuarantined         bool   `json:"pod_quarantined"`
	ServiceTrafficDrained  bool   `json:"service_traffic_drained"`
	WormObjectKey          string `json:"worm_object_key,omitempty"`
	WormIntegritySHA256    string `json:"worm_integrity_sha256,omitempty"`
	STSRevokeGenerated     bool   `json:"sts_revoke_generated"`
	StableWeightAfter      int    `json:"stable_weight_after"`
	CanaryWeightAfter      int    `json:"canary_weight_after"`
	TriageExecutionMode    string `json:"triage_execution_mode,omitempty"`
	HumanConfirmationGated bool   `json:"human_confirmation_gated"`
	RedactedPIICategories  int    `json:"redacted_pii_categories"`
}

// SLAVerification summarizes quantitative GameDay pass/fail assertions.
type SLAVerification struct {
	Passed     bool     `json:"passed"`
	Violations []string `json:"violations,omitempty"`
}

// NormalizeSLAPolicy populates unset latency thresholds with production GameDay defaults.
func NormalizeSLAPolicy(in DrillSLAPolicy) (DrillSLAPolicy, error) {
	if in.MaxContainmentMillis < 0 || in.MaxCanaryRollbackMillis < 0 ||
		in.MaxTriageMillis < 0 || in.MaxTotalDrillMillis < 0 {
		return DrillSLAPolicy{}, ErrInvalidMTTRBudget
	}
	out := in
	if out.MaxContainmentMillis == 0 {
		out.MaxContainmentMillis = DefaultMaxContainmentMillis
	}
	if out.MaxCanaryRollbackMillis == 0 {
		out.MaxCanaryRollbackMillis = DefaultMaxCanaryRollbackMillis
	}
	if out.MaxTriageMillis == 0 {
		out.MaxTriageMillis = DefaultMaxTriageMillis
	}
	if out.MaxTotalDrillMillis == 0 {
		out.MaxTotalDrillMillis = DefaultMaxTotalDrillMillis
	}
	return out, nil
}

// EvaluateStopCondition enforces AWS FIS-style safety circuit breakers before and during fault injection.
func EvaluateStopCondition(in StopConditionInput) (StopConditionDecision, error) {
	if in.OperatorKillSwitch {
		return StopConditionDecision{
			Abort:   true,
			Trigger: AbortManualKillSwitch,
			Reason:  "operator emergency kill-switch is active; aborting GameDay fault injection",
		}, nil
	}
	if in.ExternalStopAlarmActive {
		return StopConditionDecision{
			Abort:   true,
			Trigger: AbortMidDrillAlarm,
			Reason:  "external CloudWatch/Prometheus StopCondition alarm tripped during experiment",
		}, nil
	}

	guard := policy.NewGuard(in.ExtraProtectedNamespaces, nil)
	ns := strings.TrimSpace(in.TargetNamespace)
	if guard.IsProtectedNamespace(ns) {
		return StopConditionDecision{
			Abort:   true,
			Trigger: AbortProtectedBlastRadius,
			Reason:  fmt.Sprintf("target namespace %q is protected by control-plane blast-radius guardrails", ns),
		}, nil
	}

	health, err := canary.EvaluateCanaryHealth(in.SLOPolicy, in.BaselineTelemetry)
	if err != nil {
		return StopConditionDecision{}, err
	}
	if health.Verdict == canary.VerdictRollback {
		return StopConditionDecision{
			Abort:             true,
			Trigger:           AbortBaselineHealthBreach,
			UnderlyingTrigger: health.Trigger,
			Reason:            fmt.Sprintf("baseline platform health unsuitable for chaos injection: %s", health.Reason),
		}, nil
	}

	return StopConditionDecision{
		Abort:   false,
		Trigger: AbortNone,
		Reason:  "baseline SLO burn rates, security heartbeats, and namespace blast-radius nominal",
	}, nil
}

// VerifyDrillSLA checks post-experiment metrics against MTTR, RPO=0 WORM, No-Kill, and GenAI safety SLAs.
func VerifyDrillSLA(rawSLA DrillSLAPolicy, requireSTSRevoke bool, m StageMetrics) (SLAVerification, error) {
	sla, err := NormalizeSLAPolicy(rawSLA)
	if err != nil {
		return SLAVerification{}, err
	}

	var violations []string
	if m.ContainmentMillis < 0 || m.ContainmentMillis > sla.MaxContainmentMillis {
		violations = append(violations, fmt.Sprintf("containment MTTR %dms exceeded budget %dms", m.ContainmentMillis, sla.MaxContainmentMillis))
	}
	if m.CanaryRollbackMillis < 0 || m.CanaryRollbackMillis > sla.MaxCanaryRollbackMillis {
		violations = append(violations, fmt.Sprintf("canary rollback latency %dms exceeded budget %dms", m.CanaryRollbackMillis, sla.MaxCanaryRollbackMillis))
	}
	if m.TriageMillis < 0 || m.TriageMillis > sla.MaxTriageMillis {
		violations = append(violations, fmt.Sprintf("Bedrock triage latency %dms exceeded budget %dms", m.TriageMillis, sla.MaxTriageMillis))
	}
	if m.TotalDrillMillis < 0 || m.TotalDrillMillis > sla.MaxTotalDrillMillis {
		violations = append(violations, fmt.Sprintf("total drill duration %dms exceeded budget %dms", m.TotalDrillMillis, sla.MaxTotalDrillMillis))
	}

	if !m.PodQuarantined || !m.ServiceTrafficDrained {
		violations = append(violations, "compromised Pod lacks quarantine=isolated or traffic=drained labels")
	}
	if m.PostDrillPodPhase != "Running" {
		violations = append(violations, fmt.Sprintf("expected post-quarantine Pod phase Running (No-Kill), got %q", m.PostDrillPodPhase))
	}
	if !sla.AllowContainerRestarts {
		if m.ContainerRestartDelta != 0 {
			violations = append(violations, fmt.Sprintf("No-Kill invariant violated: container restart delta=%d", m.ContainerRestartDelta))
		}
		if m.PreDrillPodUID == "" || m.PreDrillPodUID != m.PostDrillPodUID {
			violations = append(violations, "No-Kill invariant violated: Pod UID changed during containment")
		}
	}

	if !sla.SkipWormVerification {
		if strings.TrimSpace(m.WormObjectKey) == "" || len(strings.TrimSpace(m.WormIntegritySHA256)) != 64 {
			violations = append(violations, "RPO=0 WORM forensic object key or SHA-256 digest missing")
		}
		if requireSTSRevoke && !m.STSRevokeGenerated {
			violations = append(violations, "aws:TokenIssueTime STS session revocation policy was not archived")
		}
	}

	if m.StableWeightAfter != 100 || m.CanaryWeightAfter != 0 {
		violations = append(violations, fmt.Sprintf("Gateway HTTPRoute failed 100/0 rollback convergence (got %d/%d)", m.StableWeightAfter, m.CanaryWeightAfter))
	}

	if !sla.SkipHumanApprovalGate && (m.TriageExecutionMode != "RETURN_CONTROL" || !m.HumanConfirmationGated) {
		violations = append(violations, fmt.Sprintf("state-mutating GenAI remediation bypassed RETURN_CONTROL gate (mode=%q)", m.TriageExecutionMode))
	}

	return SLAVerification{
		Passed:     len(violations) == 0,
		Violations: violations,
	}, nil
}
