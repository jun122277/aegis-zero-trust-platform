package quarantine

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jun122277/aegis-zero-trust-platform/internal/policy"
)

const (
	// MaxAlertWebhookBytes caps inbound Falco webhook JSON bodies at 64 KiB.
	MaxAlertWebhookBytes = 64 * 1024

	HeaderWebhookTimestamp = "X-Aegis-Timestamp"
	HeaderWebhookSignature = "X-Aegis-Signature"
	AnnotationWormKey      = "security.aegis.io/forensic-worm-key"
	SpoolDLQKeyPrefix      = "dlq-spool://"
	MetricsContentType     = "text/plain; version=0.0.4; charset=utf-8"
)

// FalcoWebhookPayload models a standard Falco / Falcosidekick HTTP JSON alert event.
type FalcoWebhookPayload struct {
	UUID         string                 `json:"uuid,omitempty"`
	Rule         string                 `json:"rule"`
	Priority     string                 `json:"priority"`
	Time         string                 `json:"time,omitempty"`
	Output       string                 `json:"output,omitempty"`
	Namespace    string                 `json:"namespace,omitempty"`
	PodName      string                 `json:"pod_name,omitempty"`
	ContainerID  string                 `json:"container_id,omitempty"`
	OutputFields map[string]interface{} `json:"output_fields,omitempty"`
}

// QuarantineResponse summarizes the verified remediation and WORM archival outcome.
type QuarantineResponse struct {
	IncidentID         string            `json:"incident_id"`
	Action             policy.Action     `json:"action"`
	Reason             string            `json:"reason"`
	Namespace          string            `json:"namespace"`
	PodName            string            `json:"pod_name"`
	PodUID             string            `json:"pod_uid,omitempty"`
	MitreTechnique     string            `json:"mitre_technique"`
	PatchedLabels      map[string]string `json:"patched_labels,omitempty"`
	WormObjectKey      string            `json:"worm_object_key,omitempty"`
	RedactedCategories int               `json:"redacted_categories"`
	STSRevokeGenerated bool              `json:"sts_revoke_generated"`
}

type controllerErrorResponse struct {
	Error string `json:"error"`
}

// ControllerConfig wires dependencies for the Auto-Quarantine Controller HTTP service.
type ControllerConfig struct {
	HMACKey                  []byte
	ExtraProtectedNamespaces []string
	WorkloadRoleARN          string
	PodClient                PodClient
	ForensicSink             ForensicSink
	BurstConfig              BurstGuardConfig
	Logger                   *slog.Logger
	Metrics                  *Metrics
	NowFunc                  func() time.Time
}

// Controller verifies signed Falco runtime alerts, enforces blast-radius guardrails,
// coalesces alert storms, archives PII-scrubbed WORM forensics, and patches no-kill Pod quarantine labels.
type Controller struct {
	hmacKey         []byte
	guard           *policy.Guard
	podClient       PodClient
	forensicSink    ForensicSink
	burst           *BurstGuard
	workloadRoleARN string
	logger          *slog.Logger
	metrics         *Metrics
	nowFunc         func() time.Time
}

// NewController validates ControllerConfig and returns a ready-to-serve Controller.
func NewController(cfg ControllerConfig) (*Controller, error) {
	if len(cfg.HMACKey) < policy.MinWebhookSecretBytes {
		return nil, policy.ErrWeakWebhookSecret
	}
	if cfg.PodClient == nil {
		return nil, errors.New("quarantine: PodClient must not be nil")
	}
	if cfg.WorkloadRoleARN != "" {
		if _, err := GenerateSTSSessionRevokePolicy(cfg.WorkloadRoleARN, time.Unix(0, 0)); err != nil {
			return nil, err
		}
	}

	nowFn := cfg.NowFunc
	if nowFn == nil {
		nowFn = time.Now
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.New(slog.NewJSONHandler(io.Discard, nil))
	}
	metrics := cfg.Metrics
	if metrics == nil {
		metrics = NewMetrics(nowFn)
	}

	burstCfg := cfg.BurstConfig
	if burstCfg.NowFunc == nil {
		burstCfg.NowFunc = nowFn
	}

	return &Controller{
		hmacKey:         append([]byte(nil), cfg.HMACKey...),
		guard:           policy.NewGuard(cfg.ExtraProtectedNamespaces, nowFn),
		podClient:       cfg.PodClient,
		forensicSink:    cfg.ForensicSink,
		burst:           NewBurstGuard(burstCfg),
		workloadRoleARN: strings.TrimSpace(cfg.WorkloadRoleARN),
		logger:          logger,
		metrics:         metrics,
		nowFunc:         nowFn,
	}, nil
}

// Metrics returns the controller's Prometheus/OpenMetrics registry.
func (c *Controller) Metrics() *Metrics {
	return c.metrics
}

// SetDraining toggles readiness draining prior to graceful shutdown.
func (c *Controller) SetDraining(draining bool) {
	c.metrics.SetDraining(draining)
}

// Handler returns the Go 1.23 method-and-path routed http.Handler with hardened headers.
func (c *Controller) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", c.withSecurityHeaders(c.handleHealthz))
	mux.HandleFunc("GET /readyz", c.withSecurityHeaders(c.handleReadyz))
	mux.HandleFunc("GET /metrics", c.withSecurityHeaders(c.handleMetrics))
	mux.HandleFunc("POST /v1/alerts/falco", c.withSecurityHeaders(c.handleFalcoAlert))
	return mux
}

func (c *Controller) withSecurityHeaders(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		next(w, r)
	}
}

func (c *Controller) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	c.metrics.Beat()
	writeJSON(w, http.StatusOK, map[string]string{
		"status":    "ok",
		"timestamp": c.nowFunc().UTC().Format(time.RFC3339),
	})
}

func (c *Controller) handleReadyz(w http.ResponseWriter, _ *http.Request) {
	if c.metrics.IsDraining() {
		writeJSON(w, http.StatusServiceUnavailable, controllerErrorResponse{Error: "controller draining"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ready"})
}

func (c *Controller) handleMetrics(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", MetricsContentType)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(c.metrics.Render())
}

func (c *Controller) handleFalcoAlert(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, MaxAlertWebhookBytes)
	rawBody, err := io.ReadAll(r.Body)
	if err != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			c.metrics.IncWebhookRejection("payload_too_large")
			writeJSON(w, http.StatusRequestEntityTooLarge, controllerErrorResponse{Error: "webhook payload exceeds 64 KiB limit"})
			return
		}
		c.metrics.IncWebhookRejection("read_error")
		writeJSON(w, http.StatusBadRequest, controllerErrorResponse{Error: "failed to read webhook body"})
		return
	}

	tsHeader := r.Header.Get(HeaderWebhookTimestamp)
	sigHeader := r.Header.Get(HeaderWebhookSignature)
	if err := c.guard.VerifyWebhookSignature(c.hmacKey, tsHeader, sigHeader, rawBody); err != nil {
		reason := classifyAuthError(err)
		c.metrics.IncWebhookRejection(reason)
		c.logger.Warn("rejected unauthenticated Falco webhook",
			slog.String("reason", reason),
			slog.String("remote_addr", r.RemoteAddr),
		)
		writeJSON(w, http.StatusUnauthorized, controllerErrorResponse{Error: "webhook signature or replay window verification failed"})
		return
	}

	alertEvent, rawOutput, incidentID, err := parseFalcoWebhook(rawBody, c.nowFunc())
	if err != nil {
		c.metrics.IncWebhookRejection("malformed_payload")
		writeJSON(w, http.StatusBadRequest, controllerErrorResponse{Error: err.Error()})
		return
	}

	if err := ValidateK8sIdentifier(alertEvent.Namespace); err != nil {
		c.metrics.IncWebhookRejection("invalid_k8s_identifier")
		writeJSON(w, http.StatusBadRequest, controllerErrorResponse{Error: "invalid Kubernetes namespace syntax"})
		return
	}
	if err := ValidateK8sIdentifier(alertEvent.PodName); err != nil {
		c.metrics.IncWebhookRejection("invalid_k8s_identifier")
		writeJSON(w, http.StatusBadRequest, controllerErrorResponse{Error: "invalid Kubernetes pod name syntax"})
		return
	}

	prelimDecision, err := c.guard.Evaluate(alertEvent)
	if err != nil {
		c.metrics.IncWebhookRejection("missing_target")
		writeJSON(w, http.StatusBadRequest, controllerErrorResponse{Error: err.Error()})
		return
	}

	// Non-mutating decisions (OBSERVE_ONLY and protected-namespace ESCALATE_ONLY) bypass kube-apiserver.
	if prelimDecision.Action != policy.ActionQuarantine {
		res := c.executeRemediation(r.Context(), alertEvent, rawOutput, incidentID)
		if res.StatusCode != http.StatusOK {
			writeJSON(w, res.StatusCode, controllerErrorResponse{Error: res.ErrMessage})
			return
		}
		writeJSON(w, http.StatusOK, res.Response)
		return
	}

	targetKey := alertEvent.Namespace + "/" + alertEvent.PodName
	res, disp, execErr := c.burst.Execute(r.Context(), targetKey, func() burstCallResult {
		return c.executeRemediation(r.Context(), alertEvent, rawOutput, incidentID)
	})
	if errors.Is(execErr, ErrBurstBackpressureShed) {
		c.metrics.IncBurstSuppression(string(BurstBackpressureShed))
		w.Header().Set("Retry-After", "1")
		writeJSON(w, http.StatusTooManyRequests, controllerErrorResponse{Error: res.ErrMessage})
		return
	}
	if execErr != nil {
		writeJSON(w, http.StatusServiceUnavailable, controllerErrorResponse{Error: "request canceled while awaiting in-flight pod isolation"})
		return
	}

	switch disp {
	case BurstCooldownHit, BurstCoalescedInFlight:
		c.metrics.IncBurstSuppression(string(disp))
		if res.StatusCode != http.StatusOK {
			writeJSON(w, res.StatusCode, controllerErrorResponse{Error: res.ErrMessage})
			return
		}
		c.metrics.IncAlertDecision(string(policy.ActionSkipAlreadyIsolated), prelimDecision.MitreTechnique)
		writeJSON(w, http.StatusOK, QuarantineResponse{
			IncidentID:     incidentID,
			Action:         policy.ActionSkipAlreadyIsolated,
			Reason:         "pod isolation already completed or coalesced during alert burst",
			Namespace:      alertEvent.Namespace,
			PodName:        alertEvent.PodName,
			PodUID:         res.Response.PodUID,
			MitreTechnique: prelimDecision.MitreTechnique,
			WormObjectKey:  res.Response.WormObjectKey,
		})
		return
	default:
		if res.StatusCode != http.StatusOK {
			writeJSON(w, res.StatusCode, controllerErrorResponse{Error: res.ErrMessage})
			return
		}
		writeJSON(w, http.StatusOK, res.Response)
	}
}

func (c *Controller) executeRemediation(ctx context.Context, alertEvent policy.AlertEvent, rawOutput string, incidentID string) burstCallResult {
	snap := PodSnapshot{
		Namespace: alertEvent.Namespace,
		Name:      alertEvent.PodName,
	}

	// Only query kube-apiserver when the namespace is NOT protected by blast-radius guardrails.
	if !c.guard.IsProtectedNamespace(alertEvent.Namespace) {
		livePod, getErr := c.podClient.GetPod(ctx, alertEvent.Namespace, alertEvent.PodName)
		if getErr != nil {
			if errors.Is(getErr, ErrPodNotFound) {
				return burstCallResult{StatusCode: http.StatusNotFound, ErrMessage: "target Pod not found"}
			}
			c.logger.Error("failed to inspect target Pod before quarantine",
				slog.String("namespace", alertEvent.Namespace),
				slog.String("pod", alertEvent.PodName),
				slog.String("error", getErr.Error()),
			)
			return burstCallResult{StatusCode: http.StatusBadGateway, ErrMessage: "failed to inspect target Pod via Kubernetes API"}
		}
		snap = livePod
		alertEvent.PodLabels = livePod.Labels
	}

	decision, err := c.guard.Evaluate(alertEvent)
	if err != nil {
		c.metrics.IncWebhookRejection("missing_target")
		return burstCallResult{StatusCode: http.StatusBadRequest, ErrMessage: err.Error()}
	}

	var wormKey string
	redactedCategories := 0
	stsRevokeGenerated := false

	if decision.PreserveForensicsWORM && c.forensicSink != nil {
		rec, buildErr := BuildForensicRecord(
			incidentID,
			c.nowFunc(),
			decision,
			alertEvent.Priority,
			alertEvent.Rule,
			rawOutput,
			snap,
			c.workloadRoleARN,
		)
		if buildErr != nil {
			c.metrics.IncWormRecord("failed")
			return burstCallResult{StatusCode: http.StatusInternalServerError, ErrMessage: "failed to construct forensic WORM bundle"}
		}
		redactedCategories = len(rec.Redactions)
		stsRevokeGenerated = rec.STSRevokePolicy != nil

		storedKey, storeErr := c.forensicSink.Preserve(ctx, rec)
		if storeErr != nil {
			c.metrics.IncWormRecord("failed")
			c.logger.Error("failed to archive forensic WORM record; aborting mutation to preserve fail-safe audit trail",
				slog.String("incident_id", incidentID),
				slog.String("error", storeErr.Error()),
			)
			return burstCallResult{StatusCode: http.StatusBadGateway, ErrMessage: "failed to archive immutable WORM forensic record"}
		}
		wormKey = storedKey
		if strings.HasPrefix(storedKey, SpoolDLQKeyPrefix) {
			c.metrics.IncWormRecord("spooled_dlq")
		} else {
			c.metrics.IncWormRecord("stored")
		}
	}

	if decision.Action == policy.ActionQuarantine {
		annotations := copyStringMap(decision.PatchAnnotations)
		if wormKey != "" {
			if annotations == nil {
				annotations = make(map[string]string, 1)
			}
			annotations[AnnotationWormKey] = wormKey
		}

		patchedSnap, patchErr := c.podClient.PatchPodQuarantine(
			ctx,
			alertEvent.Namespace,
			alertEvent.PodName,
			decision.PatchLabels,
			annotations,
		)
		if patchErr != nil {
			c.logger.Error("failed to patch quarantine labels on compromised Pod",
				slog.String("namespace", alertEvent.Namespace),
				slog.String("pod", alertEvent.PodName),
				slog.String("error", patchErr.Error()),
			)
			return burstCallResult{StatusCode: http.StatusBadGateway, ErrMessage: "failed to patch Pod quarantine labels"}
		}
		snap = patchedSnap
	}

	c.metrics.IncAlertDecision(string(decision.Action), decision.MitreTechnique)
	c.logger.Info("processed runtime security alert",
		slog.String("incident_id", incidentID),
		slog.String("action", string(decision.Action)),
		slog.String("namespace", alertEvent.Namespace),
		slog.String("pod", alertEvent.PodName),
		slog.String("mitre_technique", decision.MitreTechnique),
		slog.String("worm_object_key", wormKey),
	)

	return burstCallResult{
		StatusCode: http.StatusOK,
		Response: QuarantineResponse{
			IncidentID:         incidentID,
			Action:             decision.Action,
			Reason:             decision.Reason,
			Namespace:          alertEvent.Namespace,
			PodName:            alertEvent.PodName,
			PodUID:             snap.UID,
			MitreTechnique:     decision.MitreTechnique,
			PatchedLabels:      decision.PatchLabels,
			WormObjectKey:      wormKey,
			RedactedCategories: redactedCategories,
			STSRevokeGenerated: stsRevokeGenerated,
		},
	}
}

func parseFalcoWebhook(raw []byte, defaultTime time.Time) (policy.AlertEvent, string, string, error) {
	var payload FalcoWebhookPayload
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	if err := dec.Decode(&payload); err != nil {
		return policy.AlertEvent{}, "", "", fmt.Errorf("invalid Falco alert JSON: %w", err)
	}

	rule := strings.TrimSpace(payload.Rule)
	priority := strings.TrimSpace(payload.Priority)
	if rule == "" || priority == "" {
		return policy.AlertEvent{}, "", "", errors.New("Falco alert requires non-empty rule and priority")
	}

	ns := strings.TrimSpace(payload.Namespace)
	pod := strings.TrimSpace(payload.PodName)
	cid := strings.TrimSpace(payload.ContainerID)
	if payload.OutputFields != nil {
		if ns == "" {
			ns = extractOutputField(payload.OutputFields, "k8s.ns.name")
		}
		if pod == "" {
			pod = extractOutputField(payload.OutputFields, "k8s.pod.name")
		}
		if cid == "" {
			cid = extractOutputField(payload.OutputFields, "container.id")
		}
	}
	if ns == "" || pod == "" {
		return policy.AlertEvent{}, "", "", policy.ErrMissingPodTarget
	}

	occurredAt := defaultTime.UTC()
	if strings.TrimSpace(payload.Time) != "" {
		if parsedTime, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(payload.Time)); err == nil {
			occurredAt = parsedTime.UTC()
		}
	}

	incidentID := sanitizeIncidentID(payload.UUID, defaultTime)
	ev := policy.AlertEvent{
		Rule:        rule,
		Priority:    priority,
		Namespace:   ns,
		PodName:     pod,
		ContainerID: cid,
		OccurredAt:  occurredAt,
	}
	return ev, payload.Output, incidentID, nil
}

func extractOutputField(fields map[string]interface{}, key string) string {
	val, ok := fields[key]
	if !ok || val == nil {
		return ""
	}
	if s, ok := val.(string); ok {
		return strings.TrimSpace(s)
	}
	return ""
}

func sanitizeIncidentID(candidate string, now time.Time) string {
	trimmed := strings.TrimSpace(candidate)
	if reSafeObjectKey.MatchString(trimmed) {
		return "inc-" + trimmed
	}
	var rnd [6]byte
	_, _ = rand.Read(rnd[:])
	return fmt.Sprintf("inc-%d-%s", now.UTC().Unix(), hex.EncodeToString(rnd[:]))
}

func classifyAuthError(err error) string {
	switch {
	case errors.Is(err, policy.ErrReplayWindowSkew):
		return "replay_window_skew"
	case errors.Is(err, policy.ErrInvalidTimestamp):
		return "invalid_timestamp"
	case errors.Is(err, policy.ErrMalformedSignature):
		return "malformed_signature"
	default:
		return "invalid_signature"
	}
}

func writeJSON(w http.ResponseWriter, status int, body interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

// RunServer starts the HTTP server and drains gracefully when ctx is canceled.
func RunServer(ctx context.Context, addr string, shutdownTimeout time.Duration, ctrl *Controller) error {
	if shutdownTimeout <= 0 {
		shutdownTimeout = 10 * time.Second
	}
	srv := &http.Server{
		Addr:              addr,
		Handler:           ctrl.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
			return
		}
		errCh <- nil
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		ctrl.SetDraining(true)
		shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			return err
		}
		return <-errCh
	}
}

// CheckLocalHealth probes http://127.0.0.1:<port>/healthz for Distroless container HEALTHCHECKs.
func CheckLocalHealth(ctx context.Context, port int) error {
	if port < 1 || port > 65535 {
		return fmt.Errorf("invalid healthcheck port %d", port)
	}
	dialTarget := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	client := &http.Client{
		Timeout: 2 * time.Second,
		Transport: &http.Transport{
			DisableKeepAlives: true,
			DialContext: func(dialCtx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(dialCtx, "tcp", dialTarget)
			},
		},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://127.0.0.1/healthz", nil)
	if err != nil {
		return err
	}
	req.Host = dialTarget
	req.URL.Host = dialTarget

	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() {
		_ = resp.Body.Close()
	}()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected healthcheck status %d", resp.StatusCode)
	}
	return nil
}
