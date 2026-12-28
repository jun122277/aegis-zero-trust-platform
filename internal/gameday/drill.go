package gameday

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jun122277/aegis-zero-trust-platform/internal/bedrockguard"
	"github.com/jun122277/aegis-zero-trust-platform/internal/canary"
	"github.com/jun122277/aegis-zero-trust-platform/internal/policy"
	"github.com/jun122277/aegis-zero-trust-platform/internal/quarantine"
)

const defaultCanaryHTTPRouteJSON = `{
  "apiVersion": "gateway.networking.k8s.io/v1",
  "kind": "HTTPRoute",
  "metadata": {"name": "order-api-route", "namespace": "aegis"},
  "spec": {
    "rules": [{
      "backendRefs": [
        {"name": "order-api-stable", "port": 8080, "weight": 90},
        {"name": "order-api-canary", "port": 8080, "weight": 10}
      ]
    }]
  }
}`

// ExperimentSpec defines a deterministic Assumed-Breach GameDay chaos scenario.
type ExperimentSpec struct {
	ExperimentID              string                     `json:"experiment_id"`
	TenantID                  string                     `json:"tenant_id,omitempty"`
	TargetNamespace           string                     `json:"target_namespace"`
	TargetPodName             string                     `json:"target_pod_name"`
	WorkloadRoleARN           string                     `json:"workload_role_arn,omitempty"`
	FalcoRule                 string                     `json:"falco_rule,omitempty"`
	FalcoPriority             string                     `json:"falco_priority,omitempty"`
	FalcoOutput               string                     `json:"falco_output,omitempty"`
	RecommendedAction         string                     `json:"recommended_action,omitempty"`
	SimulatedStageDelayMillis int64                      `json:"simulated_stage_delay_millis,omitempty"`
	MidDrillStopAlarm         bool                       `json:"mid_drill_stop_alarm,omitempty"`
	ForceWormFailure          bool                       `json:"force_worm_failure,omitempty"`
	StopCondition             StopConditionInput         `json:"stop_condition"`
	SLA                       DrillSLAPolicy             `json:"sla"`
	BedrockPolicy             *bedrockguard.PolicyConfig `json:"bedrock_policy,omitempty"`
}

// DrillReport captures the end-to-end verdict, FIS StopCondition state, and SLA telemetry.
type DrillReport struct {
	ExperimentID   string                   `json:"experiment_id"`
	Verdict        DrillVerdict             `json:"verdict"`
	IncidentID     string                   `json:"incident_id,omitempty"`
	MitreTechnique string                   `json:"mitre_technique,omitempty"`
	StopCondition  StopConditionDecision    `json:"stop_condition"`
	CanaryDecision *canary.RollbackDecision `json:"canary_decision,omitempty"`
	Metrics        StageMetrics             `json:"metrics"`
	SLA            SLAVerification          `json:"sla"`
}

// DefaultExperimentSpec returns the production baseline Assumed-Breach GameDay scenario.
func DefaultExperimentSpec() ExperimentSpec {
	const baseUnix int64 = 1798500000
	staticPrompt := strings.Repeat(
		"Aegis Zero-Trust Incident Triage Runbook: preserve volatile container state, verify citations against approved playbooks, and emit structured remediation JSON. ",
		8,
	)
	bp := bedrockguard.PolicyConfig{
		ApplicationInferenceProfileARN: "arn:aws:bedrock:us-east-1:111111111111:application-inference-profile/aegis-sre-triage-prod",
		AllowedRegions:                 []string{"us-east-1", "ap-northeast-1"},
		GuardrailARN:                   "arn:aws:bedrock:us-east-1:111111111111:guardrail/aegisgr01prod",
		GuardrailVersion:               "3",
		StaticSystemPrompt:             staticPrompt,
		MinCachePrefixChars:            1024,
		Streaming:                      true,
		StreamProcessingMode:           bedrockguard.StreamModeSync,
		Temperature:                    0,
		MaxTokens:                      1024,
		MaxToolIterations:              2,
	}
	return ExperimentSpec{
		ExperimentID:      "exp-assumed-breach-canary-01",
		TenantID:          "tenant-payments",
		TargetNamespace:   "aegis",
		TargetPodName:     "order-api-canary-7f9d8b",
		WorkloadRoleARN:   "arn:aws:iam::111111111111:role/aegis-order-api-role",
		FalcoRule:         "Terminal shell in container",
		FalcoPriority:     "Critical",
		FalcoOutput:       "shell=/bin/sh spawned in order-api-canary by operator=EMP-104829 contact=sre-oncall@aegis.internal",
		RecommendedAction: "revoke_sts_sessions",
		StopCondition: StopConditionInput{
			TargetNamespace: "aegis",
			SLOPolicy:       canary.SLOPolicy{TargetAvailability: 0.999},
			BaselineTelemetry: canary.TelemetrySnapshot{
				Window5mTotal:     6000,
				Window5mErrors:    0,
				Window1hTotal:     72000,
				Window1hErrors:    2,
				HeartbeatPresent:  true,
				LastHeartbeatUnix: baseUnix - 15,
				EvaluatedAtUnix:   baseUnix,
			},
		},
		BedrockPolicy: &bp,
	}
}

// RunFromReader parses a JSON ExperimentSpec from r and executes RunBreachExperiment.
func RunFromReader(ctx context.Context, r io.Reader) (*DrillReport, error) {
	if r == nil {
		return nil, ErrEmptyDrillSpec
	}
	raw, err := io.ReadAll(io.LimitReader(r, MaxDrillSpecBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > MaxDrillSpecBytes {
		return nil, ErrDrillSpecTooLarge
	}
	if strings.TrimSpace(string(raw)) == "" {
		return nil, ErrEmptyDrillSpec
	}
	var spec ExperimentSpec
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&spec); err != nil {
		return nil, err
	}
	return RunBreachExperiment(ctx, spec)
}

// RunBreachExperiment runs an end-to-end signed breach GameDay across quarantine, canary, and bedrockguard.
func RunBreachExperiment(ctx context.Context, spec ExperimentSpec) (*DrillReport, error) {
	expID := strings.TrimSpace(spec.ExperimentID)
	if expID == "" {
		return nil, ErrEmptyExperimentID
	}
	if spec.SimulatedStageDelayMillis < 0 {
		return nil, ErrInvalidMTTRBudget
	}
	if err := quarantine.ValidateK8sIdentifier(spec.TargetNamespace); err != nil {
		return nil, err
	}
	if err := quarantine.ValidateK8sIdentifier(spec.TargetPodName); err != nil {
		return nil, err
	}
	if _, err := NormalizeSLAPolicy(spec.SLA); err != nil {
		return nil, err
	}

	defaults := DefaultExperimentSpec()
	hydrateDefaults(&spec, defaults)

	stopDec, err := EvaluateStopCondition(spec.StopCondition)
	if err != nil {
		return nil, err
	}
	if stopDec.Abort {
		return &DrillReport{
			ExperimentID:  expID,
			Verdict:       VerdictAbortedStopCondition,
			StopCondition: stopDec,
		}, nil
	}

	drillStart := time.Now()
	nowUTC := time.Unix(spec.StopCondition.BaselineTelemetry.EvaluatedAtUnix, 0).UTC()
	if spec.StopCondition.BaselineTelemetry.EvaluatedAtUnix <= 0 {
		nowUTC = time.Now().UTC()
	}

	initialPod := quarantine.PodSnapshot{
		Namespace:         spec.TargetNamespace,
		Name:              spec.TargetPodName,
		UID:               "uid-" + spec.TargetPodName,
		Phase:             "Running",
		PodIP:             "10.244.1.42",
		TotalRestartCount: 0,
		Labels: map[string]string{
			"app.kubernetes.io/name":    "order-api",
			"security.aegis.io/traffic": "active",
		},
	}
	podClient := quarantine.NewMemoryPodClient(initialPod)
	wormSink := &capturingWormSink{forceErr: spec.ForceWormFailure}

	var hmacKey [32]byte
	if _, err := rand.Read(hmacKey[:]); err != nil {
		return nil, err
	}
	ctrl, err := quarantine.NewController(quarantine.ControllerConfig{
		HMACKey:                  hmacKey[:],
		ExtraProtectedNamespaces: spec.StopCondition.ExtraProtectedNamespaces,
		WorkloadRoleARN:          spec.WorkloadRoleARN,
		PodClient:                podClient,
		ForensicSink:             wormSink,
		NowFunc:                  func() time.Time { return nowUTC },
	})
	if err != nil {
		return nil, err
	}

	// Stage 1: Signed Falco runtime alert -> WORM-first forensic archival -> No-Kill Pod patch.
	t1 := time.Now()
	qResp, statusCode, err := dispatchSignedAlert(ctx, ctrl.Handler(), hmacKey[:], nowUTC, spec)
	if err != nil {
		return nil, err
	}
	containmentMs := elapsedMillis(t1, spec.SimulatedStageDelayMillis)

	if spec.MidDrillStopAlarm {
		midInput := spec.StopCondition
		midInput.ExternalStopAlarmActive = true
		midDec, midErr := EvaluateStopCondition(midInput)
		if midErr != nil {
			return nil, midErr
		}
		return &DrillReport{
			ExperimentID:  expID,
			Verdict:       VerdictAbortedStopCondition,
			IncidentID:    qResp.IncidentID,
			StopCondition: midDec,
		}, nil
	}

	// Stage 2: Canary burn-rate / quarantine spike evaluation & 100/0 HTTPRoute rollback patch.
	t2 := time.Now()
	postTelemetry := spec.StopCondition.BaselineTelemetry
	if statusCode == http.StatusOK && qResp.Action == policy.ActionQuarantine {
		postTelemetry.CanaryQuarantinedPods++
	}
	canaryDec, err := canary.EvaluateCanaryHealth(spec.StopCondition.SLOPolicy, postTelemetry)
	if err != nil {
		return nil, err
	}
	stableW, canaryW := 90, 10
	if canaryDec.Verdict == canary.VerdictRollback {
		patchBytes, patchErr := canary.BuildHTTPRouteRollbackPatch([]byte(defaultCanaryHTTPRouteJSON), canaryDec, nowUTC)
		if patchErr != nil {
			return nil, patchErr
		}
		stableW, canaryW, err = extractPatchedWeights(patchBytes)
		if err != nil {
			return nil, err
		}
	}
	rollbackMs := elapsedMillis(t2, spec.SimulatedStageDelayMillis)

	// Stage 3: Zero-Trust Bedrock PII-tokenized triage & RETURN_CONTROL human gate.
	t3 := time.Now()
	env, err := bedrockguard.BuildTriageEnvelope(*spec.BedrockPolicy, bedrockguard.TriageRequest{
		IncidentID:     nonEmpty(qResp.IncidentID, "inc-"+expID),
		TenantID:       spec.TenantID,
		Namespace:      spec.TargetNamespace,
		PodName:        spec.TargetPodName,
		MitreTechnique: nonEmpty(qResp.MitreTechnique, "T1059"),
		VectorStore:    bedrockguard.VectorStoreOpenSearchServerless,
		SearchType:     bedrockguard.SearchTypeHybrid,
		RawForensicLog: spec.FalcoOutput,
	})
	if err != nil {
		return nil, err
	}
	triageOut := bedrockguard.EvaluateTriageOutcome(bedrockguard.OutcomePolicy{}, bedrockguard.TriageAssessment{
		GuardrailAction:           "NONE",
		AutomatedReasoningFinding: "VALID",
		ContextCoverage:           0.93,
		GroundingScore:            0.96,
		RelevanceScore:            0.92,
		RecommendedAction:         spec.RecommendedAction,
		CitationsCount:            2,
	})
	triageMs := elapsedMillis(t3, spec.SimulatedStageDelayMillis)

	postPod, err := podClient.GetPod(ctx, spec.TargetNamespace, spec.TargetPodName)
	if err != nil {
		return nil, err
	}
	storedRec := wormSink.lastRecord()

	metrics := StageMetrics{
		ContainmentMillis:      containmentMs,
		CanaryRollbackMillis:   rollbackMs,
		TriageMillis:           triageMs,
		TotalDrillMillis:       elapsedMillis(drillStart, spec.SimulatedStageDelayMillis*3),
		PreDrillPodUID:         initialPod.UID,
		PostDrillPodUID:        postPod.UID,
		PostDrillPodPhase:      postPod.Phase,
		ContainerRestartDelta:  postPod.TotalRestartCount - initialPod.TotalRestartCount,
		PodQuarantined:         postPod.Labels[policy.LabelQuarantine] == policy.QuarantineValueIsolated,
		ServiceTrafficDrained:  postPod.Labels[policy.LabelTrafficState] == policy.TrafficValueDrained,
		WormObjectKey:          qResp.WormObjectKey,
		WormIntegritySHA256:    storedRec.IntegritySHA256,
		STSRevokeGenerated:     qResp.STSRevokeGenerated,
		StableWeightAfter:      stableW,
		CanaryWeightAfter:      canaryW,
		TriageExecutionMode:    triageOut.ExecutionMode,
		HumanConfirmationGated: triageOut.RequireHumanConfirmation,
		RedactedPIICategories:  len(env.Redactions),
	}

	slaReport, err := VerifyDrillSLA(spec.SLA, strings.TrimSpace(spec.WorkloadRoleARN) != "", metrics)
	if err != nil {
		return nil, err
	}
	verdict := VerdictPassedAllSLAs
	if !slaReport.Passed {
		verdict = VerdictFailedSLABreach
	}

	return &DrillReport{
		ExperimentID:   expID,
		Verdict:        verdict,
		IncidentID:     qResp.IncidentID,
		MitreTechnique: qResp.MitreTechnique,
		StopCondition:  stopDec,
		CanaryDecision: &canaryDec,
		Metrics:        metrics,
		SLA:            slaReport,
	}, nil
}

func hydrateDefaults(spec *ExperimentSpec, def ExperimentSpec) {
	spec.TenantID = nonEmpty(spec.TenantID, def.TenantID)
	spec.FalcoRule = nonEmpty(spec.FalcoRule, def.FalcoRule)
	spec.FalcoPriority = nonEmpty(spec.FalcoPriority, def.FalcoPriority)
	spec.FalcoOutput = nonEmpty(spec.FalcoOutput, def.FalcoOutput)
	spec.RecommendedAction = nonEmpty(spec.RecommendedAction, def.RecommendedAction)
	if strings.TrimSpace(spec.StopCondition.TargetNamespace) == "" {
		spec.StopCondition.TargetNamespace = spec.TargetNamespace
	}
	if spec.BedrockPolicy == nil {
		cp := *def.BedrockPolicy
		spec.BedrockPolicy = &cp
	}
}

func dispatchSignedAlert(ctx context.Context, h http.Handler, secret []byte, now time.Time, spec ExperimentSpec) (quarantine.QuarantineResponse, int, error) {
	body, err := json.Marshal(quarantine.FalcoWebhookPayload{
		UUID:      spec.ExperimentID,
		Rule:      spec.FalcoRule,
		Priority:  spec.FalcoPriority,
		Time:      now.Format(time.RFC3339),
		Output:    spec.FalcoOutput,
		Namespace: spec.TargetNamespace,
		PodName:   spec.TargetPodName,
	})
	if err != nil {
		return quarantine.QuarantineResponse{}, 0, err
	}
	tsHeader := strconv.FormatInt(now.Unix(), 10)
	sigHeader, err := policy.SignWebhookPayload(secret, tsHeader, body)
	if err != nil {
		return quarantine.QuarantineResponse{}, 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://aegis-quarantine.local/v1/alerts/falco", bytes.NewReader(body))
	if err != nil {
		return quarantine.QuarantineResponse{}, 0, err
	}
	req.Header.Set(quarantine.HeaderWebhookTimestamp, tsHeader)
	req.Header.Set(quarantine.HeaderWebhookSignature, sigHeader)

	rec := newResponseCapture()
	h.ServeHTTP(rec, req)

	var parsed quarantine.QuarantineResponse
	if rec.statusCode == http.StatusOK {
		if err := json.Unmarshal(rec.body.Bytes(), &parsed); err != nil {
			return quarantine.QuarantineResponse{}, rec.statusCode, err
		}
	}
	return parsed, rec.statusCode, nil
}

func extractPatchedWeights(patchBytes []byte) (int, int, error) {
	var parsed struct {
		Spec struct {
			Rules []struct {
				BackendRefs []struct {
					Name   string `json:"name"`
					Weight int    `json:"weight"`
				} `json:"backendRefs"`
			} `json:"rules"`
		} `json:"spec"`
	}
	if err := json.Unmarshal(patchBytes, &parsed); err != nil || len(parsed.Spec.Rules) == 0 {
		return 0, 0, fmt.Errorf("gameday: invalid rollback patch JSON")
	}
	stableW, canaryW := 0, 0
	for _, br := range parsed.Spec.Rules[0].BackendRefs {
		if strings.Contains(strings.ToLower(br.Name), "canary") {
			canaryW = br.Weight
		} else {
			stableW = br.Weight
		}
	}
	return stableW, canaryW, nil
}

func elapsedMillis(started time.Time, simulatedExtraMs int64) int64 {
	actual := time.Since(started).Milliseconds()
	if actual < 0 {
		actual = 0
	}
	return actual + simulatedExtraMs
}

func nonEmpty(val string, fallback string) string {
	if strings.TrimSpace(val) != "" {
		return strings.TrimSpace(val)
	}
	return fallback
}

type capturingWormSink struct {
	mu       sync.Mutex
	forceErr bool
	stored   quarantine.ForensicRecord
}

func (s *capturingWormSink) Preserve(_ context.Context, record quarantine.ForensicRecord) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.forceErr {
		return "", errors.New("simulated cross-account S3 Object Lock outage")
	}
	s.stored = record
	return "forensics/" + record.Pod.Namespace + "/" + record.IncidentID + ".json", nil
}

func (s *capturingWormSink) lastRecord() quarantine.ForensicRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stored
}

type responseCapture struct {
	header     http.Header
	body       bytes.Buffer
	statusCode int
}

func newResponseCapture() *responseCapture {
	return &responseCapture{header: make(http.Header), statusCode: http.StatusOK}
}

func (r *responseCapture) Header() http.Header         { return r.header }
func (r *responseCapture) Write(b []byte) (int, error) { return r.body.Write(b) }
func (r *responseCapture) WriteHeader(code int)        { r.statusCode = code }
