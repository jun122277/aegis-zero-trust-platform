package quarantine

import (
	"bytes"
	"fmt"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

type alertMetricKey struct {
	action         string
	mitreTechnique string
}

// Metrics collects thread-safe OpenMetrics counters and DOP liveness heartbeats
// for the Auto-Quarantine Controller (compatible with OSS Prometheus and AWS AMP).
type Metrics struct {
	nowFunc                func() time.Time
	draining               atomic.Int64
	lastHeartbeatUnix      atomic.Int64
	mu                     sync.Mutex
	alertsTotal            map[alertMetricKey]int64
	rejectionsTotal        map[string]int64
	wormRecordsTotal       map[string]int64
	burstSuppressionsTotal map[string]int64
}

// NewMetrics constructs an initialized quarantine controller Metrics registry.
func NewMetrics(nowFunc func() time.Time) *Metrics {
	if nowFunc == nil {
		nowFunc = time.Now
	}
	m := &Metrics{
		nowFunc:                nowFunc,
		alertsTotal:            make(map[alertMetricKey]int64),
		rejectionsTotal:        make(map[string]int64),
		wormRecordsTotal:       make(map[string]int64),
		burstSuppressionsTotal: make(map[string]int64),
	}
	m.Beat()
	return m
}

// Beat updates the controller heartbeat timestamp gauge for silent-impairment detection (T1562).
func (m *Metrics) Beat() {
	m.lastHeartbeatUnix.Store(m.nowFunc().UTC().Unix())
}

// SetDraining updates the graceful-shutdown readiness drain gauge.
func (m *Metrics) SetDraining(draining bool) {
	if draining {
		m.draining.Store(1)
		return
	}
	m.draining.Store(0)
}

// IsDraining reports whether the controller has entered shutdown draining.
func (m *Metrics) IsDraining() bool {
	return m.draining.Load() == 1
}

// IncAlertDecision increments the processed runtime alert counter by action and MITRE technique.
func (m *Metrics) IncAlertDecision(action string, mitreTechnique string) {
	m.mu.Lock()
	m.alertsTotal[alertMetricKey{action: action, mitreTechnique: mitreTechnique}]++
	m.mu.Unlock()
}

// IncWebhookRejection increments the rejected webhook counter categorized by guardrail reason.
func (m *Metrics) IncWebhookRejection(reason string) {
	m.mu.Lock()
	m.rejectionsTotal[reason]++
	m.mu.Unlock()
}

// IncWormRecord increments the forensic WORM archival counter by outcome status ("stored", "spooled_dlq", or "failed").
func (m *Metrics) IncWormRecord(status string) {
	m.mu.Lock()
	m.wormRecordsTotal[status]++
	m.mu.Unlock()
}

// IncBurstSuppression increments the alert-storm deduplication/backpressure counter by mode.
func (m *Metrics) IncBurstSuppression(mode string) {
	m.mu.Lock()
	m.burstSuppressionsTotal[mode]++
	m.mu.Unlock()
}

// Render formats all quarantine controller metrics in deterministic Prometheus 0.0.4 text format.
func (m *Metrics) Render() []byte {
	m.Beat()

	var buf bytes.Buffer

	buf.WriteString("# HELP aegis_quarantine_controller_heartbeat_timestamp_seconds Unix timestamp of the most recent quarantine controller heartbeat.\n")
	buf.WriteString("# TYPE aegis_quarantine_controller_heartbeat_timestamp_seconds gauge\n")
	fmt.Fprintf(&buf, "aegis_quarantine_controller_heartbeat_timestamp_seconds %d\n", m.lastHeartbeatUnix.Load())

	buf.WriteString("# HELP aegis_quarantine_controller_draining Whether the quarantine controller is draining connections prior to shutdown (1=draining, 0=ready).\n")
	buf.WriteString("# TYPE aegis_quarantine_controller_draining gauge\n")
	fmt.Fprintf(&buf, "aegis_quarantine_controller_draining %d\n", m.draining.Load())

	m.mu.Lock()
	alertKeys := make([]alertMetricKey, 0, len(m.alertsTotal))
	for k := range m.alertsTotal {
		alertKeys = append(alertKeys, k)
	}
	sort.Slice(alertKeys, func(i, j int) bool {
		if alertKeys[i].action != alertKeys[j].action {
			return alertKeys[i].action < alertKeys[j].action
		}
		return alertKeys[i].mitreTechnique < alertKeys[j].mitreTechnique
	})

	buf.WriteString("# HELP aegis_quarantine_controller_alerts_total Total verified Falco runtime alerts evaluated by action and MITRE ATT&CK technique.\n")
	buf.WriteString("# TYPE aegis_quarantine_controller_alerts_total counter\n")
	for _, k := range alertKeys {
		fmt.Fprintf(
			&buf,
			"aegis_quarantine_controller_alerts_total{action=%q,mitre_technique=%q} %d\n",
			k.action,
			k.mitreTechnique,
			m.alertsTotal[k],
		)
	}

	reasons := make([]string, 0, len(m.rejectionsTotal))
	for r := range m.rejectionsTotal {
		reasons = append(reasons, r)
	}
	sort.Strings(reasons)

	buf.WriteString("# HELP aegis_quarantine_controller_webhook_rejections_total Total Falco webhook requests rejected by HMAC, replay, size, or schema guardrails.\n")
	buf.WriteString("# TYPE aegis_quarantine_controller_webhook_rejections_total counter\n")
	for _, r := range reasons {
		fmt.Fprintf(&buf, "aegis_quarantine_controller_webhook_rejections_total{reason=%q} %d\n", r, m.rejectionsTotal[r])
	}

	statuses := make([]string, 0, len(m.wormRecordsTotal))
	for s := range m.wormRecordsTotal {
		statuses = append(statuses, s)
	}
	sort.Strings(statuses)

	buf.WriteString("# HELP aegis_quarantine_controller_worm_records_total Total forensic evidence records processed for WORM archival by status.\n")
	buf.WriteString("# TYPE aegis_quarantine_controller_worm_records_total counter\n")
	for _, s := range statuses {
		fmt.Fprintf(&buf, "aegis_quarantine_controller_worm_records_total{status=%q} %d\n", s, m.wormRecordsTotal[s])
	}

	modes := make([]string, 0, len(m.burstSuppressionsTotal))
	for mode := range m.burstSuppressionsTotal {
		modes = append(modes, mode)
	}
	sort.Strings(modes)

	buf.WriteString("# HELP aegis_quarantine_controller_burst_suppressions_total Total Falco burst alerts coalesced in-flight, served from isolation cooldown cache, or shed by backpressure.\n")
	buf.WriteString("# TYPE aegis_quarantine_controller_burst_suppressions_total counter\n")
	for _, mode := range modes {
		fmt.Fprintf(&buf, "aegis_quarantine_controller_burst_suppressions_total{mode=%q} %d\n", mode, m.burstSuppressionsTotal[mode])
	}
	m.mu.Unlock()

	return buf.Bytes()
}
