// Package canary enforces Kubernetes Gateway API TLS/blast-radius guardrails
// and evaluates Multi-Window, Multi-Burn-Rate SLOs, missing-heartbeat silence
// detection (AWS DOP-C02 TreatMissingData: breaching), and AWS FIS-style Stop
// Conditions to drive automated zero-canary (100/0) rollbacks.
package canary

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
	"time"
)

const (
	// MaxGatewayBundleBytes bounds Kubernetes Gateway/HTTPRoute JSON bundles (8 MiB).
	MaxGatewayBundleBytes = 8 * 1024 * 1024

	DefaultTargetNamespace        = "aegis"
	DefaultMaxInitialCanaryWeight = 25
	DefaultTargetAvailability     = 0.999
	DefaultFastBurnThreshold      = 14.4
	DefaultSlowBurnThreshold      = 6.0
	DefaultMaxHeartbeatAgeSeconds = 90

	AnnotationCanaryState     = "security.aegis.io/canary-state"
	AnnotationRollbackTrigger = "security.aegis.io/rollback-trigger"
	AnnotationRolledBackAt    = "security.aegis.io/rolled-back-at"

	OptionMinTLSVersion = "aegis.io/min-tls-version"
)

// Verdict classifies the automated canary rollout health decision.
type Verdict string

const (
	VerdictHealthy  Verdict = "HOLD_OR_PROMOTE"
	VerdictRollback Verdict = "ROLLBACK_TO_STABLE"
)

// Trigger identifies the exact SRE / security guardrail that caused a rollback.
const (
	TriggerNone                  = "NONE"
	TriggerFISStopCondition      = "FIS_STOP_CONDITION_BREACH"
	TriggerMissingHeartbeat      = "HEARTBEAT_OR_TELEMETRY_MISSING_BREACH"
	TriggerFastBurnRate14x4      = "SLO_FAST_BURN_14_4X"
	TriggerSlowBurnRate6x0       = "SLO_SLOW_BURN_6_0X"
	TriggerQuarantineSpikeBreach = "RUNTIME_QUARANTINE_SPIKE_BREACH"
)

var (
	ErrEmptyGatewayBundle          = errors.New("canary: Gateway API manifest bundle is empty or malformed")
	ErrGatewayBundleTooLarge       = errors.New("canary: Gateway API manifest bundle exceeds 8 MiB limit")
	ErrMissingHardenedGateway      = errors.New("canary: namespace lacks a TLS-terminating Gateway resource")
	ErrInsecureGatewayListener     = errors.New("canary: Gateway listener must enforce HTTPS Terminate with TLSv1.3 and certificateRefs")
	ErrUnrestrictedRouteNamespaces = errors.New("canary: Gateway listener must not allow routes from All namespaces")
	ErrMissingCanaryHTTPRoute      = errors.New("canary: namespace lacks a weighted stable/canary HTTPRoute")
	ErrInvalidWeightSum            = errors.New("canary: HTTPRoute backendRefs weights must be non-negative and sum to 100")
	ErrExcessiveCanaryWeight       = errors.New("canary: HTTPRoute initial canary weight exceeds blast-radius cap")
	ErrInvalidSLOPolicy            = errors.New("canary: SLO target availability must be in [0.90, 0.99999]")
	ErrMalformedHTTPRoute          = errors.New("canary: HTTPRoute JSON missing rules or stable/canary backendRefs")
)

// ManifestAuditReport summarizes a verified Kubernetes Gateway API TLS & canary bundle.
type ManifestAuditReport struct {
	Namespace        string   `json:"namespace"`
	VerifiedGateways []string `json:"verified_gateways"`
	CanaryRoutes     []string `json:"canary_routes"`
	StableBackend    string   `json:"stable_backend"`
	CanaryBackend    string   `json:"canary_backend"`
	StableWeight     int      `json:"stable_weight"`
	CanaryWeight     int      `json:"canary_weight"`
}

type k8sEnvelope struct {
	APIVersion string            `json:"apiVersion"`
	Kind       string            `json:"kind"`
	Metadata   k8sMeta           `json:"metadata"`
	Items      []json.RawMessage `json:"items"`
	Spec       json.RawMessage   `json:"spec"`
}

type k8sMeta struct {
	Name        string            `json:"name"`
	Namespace   string            `json:"namespace"`
	Annotations map[string]string `json:"annotations,omitempty"`
}

type gatewaySpec struct {
	GatewayClassName string            `json:"gatewayClassName"`
	Listeners        []gatewayListener `json:"listeners"`
}

type gatewayListener struct {
	Name          string               `json:"name"`
	Protocol      string               `json:"protocol"`
	Port          int                  `json:"port"`
	TLS           *gatewayTLSConfig    `json:"tls"`
	AllowedRoutes *gatewayAllowedRoute `json:"allowedRoutes"`
}

type gatewayTLSConfig struct {
	Mode            string            `json:"mode"`
	CertificateRefs []json.RawMessage `json:"certificateRefs"`
	Options         map[string]string `json:"options"`
}

type gatewayAllowedRoute struct {
	Namespaces *gatewayNamespaceFrom `json:"namespaces"`
}

type gatewayNamespaceFrom struct {
	From string `json:"from"`
}

type httpRouteSpec struct {
	ParentRefs []json.RawMessage `json:"parentRefs,omitempty"`
	Hostnames  []string          `json:"hostnames,omitempty"`
	Rules      []httpRouteRule   `json:"rules"`
}

type httpRouteRule struct {
	Matches     []json.RawMessage `json:"matches,omitempty"`
	Filters     []json.RawMessage `json:"filters,omitempty"`
	BackendRefs []httpBackendRef  `json:"backendRefs,omitempty"`
}

type httpBackendRef struct {
	Group     *string `json:"group,omitempty"`
	Kind      *string `json:"kind,omitempty"`
	Name      string  `json:"name"`
	Namespace *string `json:"namespace,omitempty"`
	Port      *int    `json:"port,omitempty"`
	Weight    *int    `json:"weight,omitempty"`
}

// AuditGatewayCanaryBundle parses a Kubernetes List or resource bundle and enforces
// TLSv1.3 edge termination, namespace route confinement, and bounded canary weights.
func AuditGatewayCanaryBundle(r io.Reader, targetNamespace string, maxCanaryWeight int) (*ManifestAuditReport, error) {
	if r == nil {
		return nil, ErrEmptyGatewayBundle
	}
	ns := strings.TrimSpace(targetNamespace)
	if ns == "" {
		ns = DefaultTargetNamespace
	}
	if maxCanaryWeight <= 0 || maxCanaryWeight >= 100 {
		maxCanaryWeight = DefaultMaxInitialCanaryWeight
	}

	raw, err := io.ReadAll(io.LimitReader(r, MaxGatewayBundleBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrEmptyGatewayBundle, err)
	}
	if int64(len(raw)) > MaxGatewayBundleBytes {
		return nil, ErrGatewayBundleTooLarge
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return nil, ErrEmptyGatewayBundle
	}

	items, err := unpackBundleItems(raw)
	if err != nil {
		return nil, err
	}

	report := &ManifestAuditReport{
		Namespace: ns,
	}

	for _, itemRaw := range items {
		var env k8sEnvelope
		if err := json.Unmarshal(itemRaw, &env); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrEmptyGatewayBundle, err)
		}
		itemNS := strings.TrimSpace(env.Metadata.Namespace)
		if itemNS == "" {
			itemNS = DefaultTargetNamespace
		}
		if itemNS != ns {
			continue
		}
		name := strings.TrimSpace(env.Metadata.Name)

		switch env.Kind {
		case "Gateway":
			var spec gatewaySpec
			if err := json.Unmarshal(env.Spec, &spec); err != nil {
				return nil, fmt.Errorf("%w: Gateway %s: %v", ErrEmptyGatewayBundle, name, err)
			}
			if err := validateHardenedGateway(name, spec); err != nil {
				return nil, err
			}
			report.VerifiedGateways = append(report.VerifiedGateways, name)

		case "HTTPRoute":
			var spec httpRouteSpec
			if err := json.Unmarshal(env.Spec, &spec); err != nil {
				return nil, fmt.Errorf("%w: HTTPRoute %s: %v", ErrEmptyGatewayBundle, name, err)
			}
			stableName, canaryName, stableW, canaryW, err := validateCanaryHTTPRoute(name, spec, maxCanaryWeight)
			if err != nil {
				return nil, err
			}
			report.CanaryRoutes = append(report.CanaryRoutes, name)
			report.StableBackend = stableName
			report.CanaryBackend = canaryName
			report.StableWeight = stableW
			report.CanaryWeight = canaryW
		}
	}

	if len(report.VerifiedGateways) == 0 {
		return nil, ErrMissingHardenedGateway
	}
	if len(report.CanaryRoutes) == 0 {
		return nil, ErrMissingCanaryHTTPRoute
	}
	return report, nil
}

func validateHardenedGateway(name string, spec gatewaySpec) error {
	if len(spec.Listeners) == 0 {
		return fmt.Errorf("%w: Gateway %q defines 0 listeners", ErrInsecureGatewayListener, name)
	}
	for _, l := range spec.Listeners {
		if strings.ToUpper(strings.TrimSpace(l.Protocol)) != "HTTPS" {
			return fmt.Errorf("%w: Gateway %q listener %q uses non-HTTPS protocol %q", ErrInsecureGatewayListener, name, l.Name, l.Protocol)
		}
		if l.TLS == nil || strings.TrimSpace(l.TLS.Mode) != "Terminate" || len(l.TLS.CertificateRefs) == 0 {
			return fmt.Errorf("%w: Gateway %q listener %q lacks TLS Terminate certificateRefs", ErrInsecureGatewayListener, name, l.Name)
		}
		minVer := ""
		if l.TLS.Options != nil {
			minVer = strings.TrimSpace(l.TLS.Options[OptionMinTLSVersion])
		}
		if minVer != "TLSv1.3" {
			return fmt.Errorf("%w: Gateway %q listener %q must enforce %s=TLSv1.3 (got %q)", ErrInsecureGatewayListener, name, l.Name, OptionMinTLSVersion, minVer)
		}
		if l.AllowedRoutes != nil && l.AllowedRoutes.Namespaces != nil {
			from := strings.TrimSpace(l.AllowedRoutes.Namespaces.From)
			if strings.EqualFold(from, "All") {
				return fmt.Errorf("%w: Gateway %q listener %q sets allowedRoutes.namespaces.from=All", ErrUnrestrictedRouteNamespaces, name, l.Name)
			}
		}
	}
	return nil
}

func validateCanaryHTTPRoute(name string, spec httpRouteSpec, maxCanaryWeight int) (string, string, int, int, error) {
	if len(spec.Rules) == 0 {
		return "", "", 0, 0, fmt.Errorf("%w: HTTPRoute %q defines 0 rules", ErrMalformedHTTPRoute, name)
	}

	var stableSvc string
	var canarySvc string
	stableWeight := 0
	canaryWeight := 0

	for _, rule := range spec.Rules {
		if len(rule.BackendRefs) < 2 {
			return "", "", 0, 0, fmt.Errorf("%w: HTTPRoute %q rule must split traffic across stable and canary backendRefs", ErrMalformedHTTPRoute, name)
		}
		sum := 0
		ruleStable := ""
		ruleCanary := ""
		ruleStableW := 0
		ruleCanaryW := 0

		for _, br := range rule.BackendRefs {
			if br.Weight == nil || *br.Weight < 0 {
				return "", "", 0, 0, fmt.Errorf("%w: HTTPRoute %q backend %q missing explicit weight", ErrInvalidWeightSum, name, br.Name)
			}
			w := *br.Weight
			sum += w
			bName := strings.TrimSpace(br.Name)
			if strings.Contains(strings.ToLower(bName), "canary") {
				ruleCanary = bName
				ruleCanaryW = w
			} else {
				ruleStable = bName
				ruleStableW = w
			}
		}

		if sum != 100 || ruleStable == "" || ruleCanary == "" {
			return "", "", 0, 0, fmt.Errorf("%w: HTTPRoute %q weights sum to %d (require stable + canary = 100)", ErrInvalidWeightSum, name, sum)
		}
		if ruleCanaryW > maxCanaryWeight {
			return "", "", 0, 0, fmt.Errorf("%w: HTTPRoute %q canary weight %d exceeds cap %d", ErrExcessiveCanaryWeight, name, ruleCanaryW, maxCanaryWeight)
		}

		stableSvc = ruleStable
		canarySvc = ruleCanary
		stableWeight = ruleStableW
		canaryWeight = ruleCanaryW
	}

	return stableSvc, canarySvc, stableWeight, canaryWeight, nil
}

func unpackBundleItems(raw []byte) ([]json.RawMessage, error) {
	var top k8sEnvelope
	if err := json.Unmarshal(raw, &top); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrEmptyGatewayBundle, err)
	}
	if strings.HasSuffix(top.Kind, "List") {
		if len(top.Items) == 0 {
			return nil, ErrEmptyGatewayBundle
		}
		return top.Items, nil
	}
	if strings.TrimSpace(top.Kind) == "" {
		return nil, ErrEmptyGatewayBundle
	}
	return []json.RawMessage{raw}, nil
}

// SLOPolicy defines Multi-Window Burn-Rate thresholds, DOP heartbeat silence bounds,
// and FIS-style Stop Conditions governing automated canary rollback.
type SLOPolicy struct {
	TargetAvailability     float64 `json:"target_availability"`
	FastBurnThreshold      float64 `json:"fast_burn_threshold"`
	SlowBurnThreshold      float64 `json:"slow_burn_threshold"`
	MaxHeartbeatAgeSeconds int64   `json:"max_heartbeat_age_seconds"`
	MaxActiveQuarantines   int     `json:"max_active_quarantines"`
}

// TelemetrySnapshot holds multi-window request/error counts, agent liveness heartbeats,
// and runtime security signals evaluated during a canary rollout or GameDay experiment.
type TelemetrySnapshot struct {
	Window5mTotal           int64 `json:"window_5m_total"`
	Window5mErrors          int64 `json:"window_5m_errors"`
	Window1hTotal           int64 `json:"window_1h_total"`
	Window1hErrors          int64 `json:"window_1h_errors"`
	Window30mTotal          int64 `json:"window_30m_total"`
	Window30mErrors         int64 `json:"window_30m_errors"`
	Window6hTotal           int64 `json:"window_6h_total"`
	Window6hErrors          int64 `json:"window_6h_errors"`
	HeartbeatPresent        bool  `json:"heartbeat_present"`
	LastHeartbeatUnix       int64 `json:"last_heartbeat_unix"`
	EvaluatedAtUnix         int64 `json:"evaluated_at_unix"`
	CanaryQuarantinedPods   int   `json:"canary_quarantined_pods"`
	ProtectedNamespaceAlert bool  `json:"protected_namespace_alert"`
}

// RollbackDecision reports computed burn rates and whether traffic must immediately
// roll back to 100% stable / 0% canary.
type RollbackDecision struct {
	Verdict       Verdict `json:"verdict"`
	Trigger       string  `json:"trigger"`
	Reason        string  `json:"reason"`
	BurnRate5m    float64 `json:"burn_rate_5m"`
	BurnRate1h    float64 `json:"burn_rate_1h"`
	BurnRate30m   float64 `json:"burn_rate_30m"`
	BurnRate6h    float64 `json:"burn_rate_6h"`
	HeartbeatAgeS int64   `json:"heartbeat_age_seconds"`
}

// NormalizeSLOPolicy fills unset policy fields with Google SRE / DOP production defaults.
func NormalizeSLOPolicy(in SLOPolicy) (SLOPolicy, error) {
	out := in
	if out.TargetAvailability == 0 {
		out.TargetAvailability = DefaultTargetAvailability
	}
	if out.TargetAvailability < 0.90 || out.TargetAvailability > 0.99999 {
		return SLOPolicy{}, fmt.Errorf("%w: %.5f", ErrInvalidSLOPolicy, out.TargetAvailability)
	}
	if out.FastBurnThreshold <= 0 {
		out.FastBurnThreshold = DefaultFastBurnThreshold
	}
	if out.SlowBurnThreshold <= 0 {
		out.SlowBurnThreshold = DefaultSlowBurnThreshold
	}
	if out.MaxHeartbeatAgeSeconds <= 0 {
		out.MaxHeartbeatAgeSeconds = DefaultMaxHeartbeatAgeSeconds
	}
	if out.MaxActiveQuarantines < 0 {
		out.MaxActiveQuarantines = 0
	}
	return out, nil
}

// EvaluateCanaryHealth evaluates FIS Stop Conditions, DOP missing-heartbeat silence
// (TreatMissingData: breaching), and Google SRE Multi-Window Burn-Rate alerts.
func EvaluateCanaryHealth(rawPolicy SLOPolicy, snap TelemetrySnapshot) (RollbackDecision, error) {
	pol, err := NormalizeSLOPolicy(rawPolicy)
	if err != nil {
		return RollbackDecision{}, err
	}

	errorBudget := 1.0 - pol.TargetAvailability
	burn5m := computeBurnRate(snap.Window5mErrors, snap.Window5mTotal, errorBudget)
	burn1h := computeBurnRate(snap.Window1hErrors, snap.Window1hTotal, errorBudget)
	burn30m := computeBurnRate(snap.Window30mErrors, snap.Window30mTotal, errorBudget)
	burn6h := computeBurnRate(snap.Window6hErrors, snap.Window6hTotal, errorBudget)

	heartbeatAge := snap.EvaluatedAtUnix - snap.LastHeartbeatUnix
	if heartbeatAge < 0 {
		heartbeatAge = 0
	}

	base := RollbackDecision{
		BurnRate5m:    burn5m,
		BurnRate1h:    burn1h,
		BurnRate30m:   burn30m,
		BurnRate6h:    burn6h,
		HeartbeatAgeS: heartbeatAge,
	}

	// 1. AWS FIS-style Stop Condition: immediate abort on critical namespace alert or canary quarantine.
	if snap.ProtectedNamespaceAlert {
		base.Verdict = VerdictRollback
		base.Trigger = TriggerFISStopCondition
		base.Reason = "FIS Stop Condition tripped: critical security alert detected in protected namespace"
		return base, nil
	}
	if snap.CanaryQuarantinedPods > pol.MaxActiveQuarantines {
		base.Verdict = VerdictRollback
		base.Trigger = TriggerQuarantineSpikeBreach
		base.Reason = fmt.Sprintf("runtime quarantine triggered on %d canary pod(s) (allowed=%d)", snap.CanaryQuarantinedPods, pol.MaxActiveQuarantines)
		return base, nil
	}

	// 2. AWS DOP-C02 TreatMissingData: breaching — dead agents or absent metric scrapes must never fail-open.
	if !snap.HeartbeatPresent || snap.LastHeartbeatUnix <= 0 || (snap.EvaluatedAtUnix-snap.LastHeartbeatUnix) > pol.MaxHeartbeatAgeSeconds {
		base.Verdict = VerdictRollback
		base.Trigger = TriggerMissingHeartbeat
		base.Reason = fmt.Sprintf("security/SLO heartbeat missing or stale (%ds > %ds; TreatMissingData=breaching)", snap.EvaluatedAtUnix-snap.LastHeartbeatUnix, pol.MaxHeartbeatAgeSeconds)
		return base, nil
	}
	if snap.Window5mTotal <= 0 || snap.Window1hTotal <= 0 {
		base.Verdict = VerdictRollback
		base.Trigger = TriggerMissingHeartbeat
		base.Reason = "request SLI sample count is zero across active evaluation window (TreatMissingData=breaching)"
		return base, nil
	}

	// 3. Multi-Window Fast Burn (1h long + 5m short >= 14.4x error budget burn).
	if burn5m >= pol.FastBurnThreshold && burn1h >= pol.FastBurnThreshold {
		base.Verdict = VerdictRollback
		base.Trigger = TriggerFastBurnRate14x4
		base.Reason = fmt.Sprintf("multi-window fast error-budget burn (5m=%.2fx, 1h=%.2fx >= %.1fx)", burn5m, burn1h, pol.FastBurnThreshold)
		return base, nil
	}

	// 4. Multi-Window Slow Burn (6h long + 30m short >= 6.0x error budget burn).
	if snap.Window30mTotal > 0 && snap.Window6hTotal > 0 && burn30m >= pol.SlowBurnThreshold && burn6h >= pol.SlowBurnThreshold {
		base.Verdict = VerdictRollback
		base.Trigger = TriggerSlowBurnRate6x0
		base.Reason = fmt.Sprintf("multi-window sustained error-budget burn (30m=%.2fx, 6h=%.2fx >= %.1fx)", burn30m, burn6h, pol.SlowBurnThreshold)
		return base, nil
	}

	base.Verdict = VerdictHealthy
	base.Trigger = TriggerNone
	base.Reason = "all multi-window SLO burn rates, security heartbeats, and quarantine guards nominal"
	return base, nil
}

// BuildHTTPRouteRollbackPatch generates a deterministic Kubernetes JSON Merge Patch
// shifting 100% of HTTPRoute traffic back to the stable Service (canary weight = 0)
// without deleting canary Pods so profiling/forensic state remains inspectable.
func BuildHTTPRouteRollbackPatch(rawHTTPRoute []byte, decision RollbackDecision, now time.Time) ([]byte, error) {
	var env struct {
		Kind string        `json:"kind"`
		Spec httpRouteSpec `json:"spec"`
	}
	if err := json.Unmarshal(rawHTTPRoute, &env); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformedHTTPRoute, err)
	}
	if env.Kind != "HTTPRoute" || len(env.Spec.Rules) == 0 {
		return nil, ErrMalformedHTTPRoute
	}

	updatedRules := make([]httpRouteRule, 0, len(env.Spec.Rules))
	for _, rule := range env.Spec.Rules {
		if len(rule.BackendRefs) < 2 {
			return nil, ErrMalformedHTTPRoute
		}
		newBackends := make([]httpBackendRef, 0, len(rule.BackendRefs))
		sawStable := false
		sawCanary := false

		for _, br := range rule.BackendRefs {
			cp := br
			if strings.Contains(strings.ToLower(strings.TrimSpace(br.Name)), "canary") {
				zero := 0
				cp.Weight = &zero
				sawCanary = true
			} else {
				hundred := 100
				cp.Weight = &hundred
				sawStable = true
			}
			newBackends = append(newBackends, cp)
		}
		if !sawStable || !sawCanary {
			return nil, ErrMalformedHTTPRoute
		}
		rule.BackendRefs = newBackends
		updatedRules = append(updatedRules, rule)
	}

	patch := struct {
		Metadata struct {
			Annotations map[string]string `json:"annotations"`
		} `json:"metadata"`
		Spec struct {
			Rules []httpRouteRule `json:"rules"`
		} `json:"spec"`
	}{}
	patch.Metadata.Annotations = map[string]string{
		AnnotationCanaryState:     "rolled-back",
		AnnotationRollbackTrigger: decision.Trigger,
		AnnotationRolledBackAt:    now.UTC().Format(time.RFC3339),
	}
	patch.Spec.Rules = updatedRules

	return json.Marshal(patch)
}

func computeBurnRate(errorsCount int64, totalCount int64, errorBudget float64) float64 {
	if totalCount <= 0 || errorsCount <= 0 || errorBudget <= 0 {
		return 0
	}
	rate := (float64(errorsCount) / float64(totalCount)) / errorBudget
	return math.Round(rate*100) / 100
}
