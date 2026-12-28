package gameday

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/jun122277/aegis-zero-trust-platform/internal/canary"
)

func TestEvaluateStopCondition(t *testing.T) {
	t.Parallel()

	base := DefaultExperimentSpec().StopCondition

	cases := []struct {
		name           string
		mutate         func(*StopConditionInput)
		wantAbort      bool
		wantTrigger    string
		wantUnderlying string
		wantErr        bool
	}{
		{
			name:        "nominal_baseline_allows_drill",
			mutate:      func(_ *StopConditionInput) {},
			wantAbort:   false,
			wantTrigger: AbortNone,
		},
		{
			name: "operator_kill_switch_aborts",
			mutate: func(in *StopConditionInput) {
				in.OperatorKillSwitch = true
			},
			wantAbort:   true,
			wantTrigger: AbortManualKillSwitch,
		},
		{
			name: "external_stop_alarm_aborts",
			mutate: func(in *StopConditionInput) {
				in.ExternalStopAlarmActive = true
			},
			wantAbort:   true,
			wantTrigger: AbortMidDrillAlarm,
		},
		{
			name: "protected_kube_system_aborts",
			mutate: func(in *StopConditionInput) {
				in.TargetNamespace = "kube-system"
			},
			wantAbort:   true,
			wantTrigger: AbortProtectedBlastRadius,
		},
		{
			name: "custom_protected_namespace_aborts",
			mutate: func(in *StopConditionInput) {
				in.TargetNamespace = "payments-pci"
				in.ExtraProtectedNamespaces = []string{"payments-pci"}
			},
			wantAbort:   true,
			wantTrigger: AbortProtectedBlastRadius,
		},
		{
			name: "missing_heartbeat_treat_missing_data_breaching_aborts",
			mutate: func(in *StopConditionInput) {
				in.BaselineTelemetry.HeartbeatPresent = false
			},
			wantAbort:      true,
			wantTrigger:    AbortBaselineHealthBreach,
			wantUnderlying: canary.TriggerMissingHeartbeat,
		},
		{
			name: "active_fast_burn_14x4_aborts",
			mutate: func(in *StopConditionInput) {
				in.BaselineTelemetry.Window5mErrors = 120
				in.BaselineTelemetry.Window1hErrors = 1440
			},
			wantAbort:      true,
			wantTrigger:    AbortBaselineHealthBreach,
			wantUnderlying: canary.TriggerFastBurnRate14x4,
		},
		{
			name: "invalid_slo_policy_returns_error",
			mutate: func(in *StopConditionInput) {
				in.SLOPolicy.TargetAvailability = 0.50
			},
			wantErr: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			in := base
			tc.mutate(&in)
			got, err := EvaluateStopCondition(in)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got.Abort != tc.wantAbort || got.Trigger != tc.wantTrigger {
				t.Fatalf("got abort=%v trigger=%q, want abort=%v trigger=%q", got.Abort, got.Trigger, tc.wantAbort, tc.wantTrigger)
			}
			if tc.wantUnderlying != "" && got.UnderlyingTrigger != tc.wantUnderlying {
				t.Fatalf("got underlying=%q, want %q", got.UnderlyingTrigger, tc.wantUnderlying)
			}
		})
	}
}

func TestRunBreachExperimentScenarios(t *testing.T) {
	t.Parallel()

	t.Run("default_assumed_breach_passes_all_slas", func(t *testing.T) {
		t.Parallel()
		rep, err := RunBreachExperiment(context.Background(), DefaultExperimentSpec())
		if err != nil {
			t.Fatalf("RunBreachExperiment error: %v", err)
		}
		if rep.Verdict != VerdictPassedAllSLAs || !rep.SLA.Passed {
			t.Fatalf("expected PASSED_ALL_SLAS, got verdict=%s violations=%v", rep.Verdict, rep.SLA.Violations)
		}
		if rep.Metrics.ContainerRestartDelta != 0 || rep.Metrics.PreDrillPodUID != rep.Metrics.PostDrillPodUID {
			t.Fatalf("No-Kill invariant broken: %+v", rep.Metrics)
		}
		if !rep.Metrics.PodQuarantined || !rep.Metrics.ServiceTrafficDrained {
			t.Fatalf("expected isolated + drained Pod, got %+v", rep.Metrics)
		}
		if rep.Metrics.StableWeightAfter != 100 || rep.Metrics.CanaryWeightAfter != 0 {
			t.Fatalf("expected 100/0 canary rollback, got %d/%d", rep.Metrics.StableWeightAfter, rep.Metrics.CanaryWeightAfter)
		}
		if len(rep.Metrics.WormIntegritySHA256) != 64 || !rep.Metrics.STSRevokeGenerated {
			t.Fatalf("expected WORM SHA-256 + STS revocation, got %+v", rep.Metrics)
		}
		if rep.Metrics.TriageExecutionMode != "RETURN_CONTROL" || rep.Metrics.RedactedPIICategories != 2 {
			t.Fatalf("expected RETURN_CONTROL and 2 redacted PII categories, got %+v", rep.Metrics)
		}
	})

	t.Run("preflight_protected_namespace_aborts_before_mutation", func(t *testing.T) {
		t.Parallel()
		spec := DefaultExperimentSpec()
		spec.TargetNamespace = "kube-system"
		spec.StopCondition.TargetNamespace = "kube-system"
		rep, err := RunBreachExperiment(context.Background(), spec)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if rep.Verdict != VerdictAbortedStopCondition || rep.StopCondition.Trigger != AbortProtectedBlastRadius {
			t.Fatalf("expected protected blast-radius abort, got %+v", rep)
		}
	})

	t.Run("mid_drill_external_alarm_aborts_remaining_stages", func(t *testing.T) {
		t.Parallel()
		spec := DefaultExperimentSpec()
		spec.MidDrillStopAlarm = true
		rep, err := RunBreachExperiment(context.Background(), spec)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if rep.Verdict != VerdictAbortedStopCondition || rep.StopCondition.Trigger != AbortMidDrillAlarm {
			t.Fatalf("expected mid-drill alarm abort, got %+v", rep)
		}
	})

	t.Run("worm_failure_preserves_failsafe_and_flags_sla_breach", func(t *testing.T) {
		t.Parallel()
		spec := DefaultExperimentSpec()
		spec.ForceWormFailure = true
		rep, err := RunBreachExperiment(context.Background(), spec)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if rep.Verdict != VerdictFailedSLABreach || rep.Metrics.PodQuarantined {
			t.Fatalf("expected WORM fail-safe to prevent Pod mutation and fail SLA, got %+v", rep)
		}
	})

	t.Run("simulated_latency_exceeding_mttr_budget_fails_sla", func(t *testing.T) {
		t.Parallel()
		spec := DefaultExperimentSpec()
		spec.SimulatedStageDelayMillis = 2500
		spec.SLA.MaxContainmentMillis = 1000
		rep, err := RunBreachExperiment(context.Background(), spec)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if rep.Verdict != VerdictFailedSLABreach || len(rep.SLA.Violations) == 0 {
			t.Fatalf("expected MTTR SLA failure, got %+v", rep)
		}
	})
}

func TestVerifyDrillSLAViolationsAndReaderBounds(t *testing.T) {
	t.Parallel()

	if _, err := NormalizeSLAPolicy(DrillSLAPolicy{MaxContainmentMillis: -1}); !errors.Is(err, ErrInvalidMTTRBudget) {
		t.Fatalf("expected ErrInvalidMTTRBudget, got %v", err)
	}

	res, err := VerifyDrillSLA(DrillSLAPolicy{}, true, StageMetrics{
		ContainmentMillis:     3500,
		CanaryRollbackMillis:  4000,
		TriageMillis:          2000,
		TotalDrillMillis:      9000,
		PreDrillPodUID:        "uid-a",
		PostDrillPodUID:       "uid-b",
		PostDrillPodPhase:     "Terminating",
		ContainerRestartDelta: 1,
		StableWeightAfter:     90,
		CanaryWeightAfter:     10,
		TriageExecutionMode:   "READ_ONLY_ADVISORY",
	})
	if err != nil {
		t.Fatalf("VerifyDrillSLA error: %v", err)
	}
	if res.Passed || len(res.Violations) < 8 {
		t.Fatalf("expected comprehensive SLA violations, got %+v", res)
	}

	if _, err := RunFromReader(context.Background(), nil); !errors.Is(err, ErrEmptyDrillSpec) {
		t.Fatalf("expected ErrEmptyDrillSpec on nil reader, got %v", err)
	}
	if _, err := RunFromReader(context.Background(), strings.NewReader("   ")); !errors.Is(err, ErrEmptyDrillSpec) {
		t.Fatalf("expected ErrEmptyDrillSpec on blank reader, got %v", err)
	}
	oversized := bytes.Repeat([]byte("a"), MaxDrillSpecBytes+2)
	if _, err := RunFromReader(context.Background(), bytes.NewReader(oversized)); !errors.Is(err, ErrDrillSpecTooLarge) {
		t.Fatalf("expected ErrDrillSpecTooLarge, got %v", err)
	}

	rawSpec, err := json.Marshal(DefaultExperimentSpec())
	if err != nil {
		t.Fatalf("marshal default spec: %v", err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rep, runErr := RunFromReader(context.Background(), bytes.NewReader(rawSpec))
			if runErr != nil || rep.Verdict != VerdictPassedAllSLAs {
				t.Errorf("concurrent RunFromReader failed: err=%v rep=%+v", runErr, rep)
			}
		}()
	}
	wg.Wait()
}
