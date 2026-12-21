// Package orderapi implements a zero-trust hardened order microservice with
// structured security audit logging and portable OpenMetrics instrumentation.
package orderapi

import (
	"bytes"
	"fmt"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

var defaultLatencyBuckets = []float64{
	0.005,
	0.01,
	0.025,
	0.05,
	0.1,
	0.25,
	0.5,
	1.0,
	2.5,
}

type requestKey struct {
	method string
	route  string
	status int
}

type histogramSeries struct {
	bounds  []float64
	buckets []int64
	count   int64
	sum     float64
}

// Metrics collects thread-safe HTTP SLI and security counters rendered in
// Prometheus text exposition format (0.0.4) compatible with OSS Prometheus and AWS AMP.
type Metrics struct {
	nowFunc            func() time.Time
	ordersCreated      atomic.Int64
	idempotentReplays  atomic.Int64
	draining           atomic.Int64
	lastHeartbeatUnix  atomic.Int64
	mu                 sync.Mutex
	requestsTotal      map[requestKey]int64
	securityRejections map[string]int64
	durationByRoute    map[string]*histogramSeries
}

// NewMetrics initializes a Metrics registry using nowFunc for heartbeat timestamps.
func NewMetrics(nowFunc func() time.Time) *Metrics {
	if nowFunc == nil {
		nowFunc = time.Now
	}
	m := &Metrics{
		nowFunc:            nowFunc,
		requestsTotal:      make(map[requestKey]int64),
		securityRejections: make(map[string]int64),
		durationByRoute:    make(map[string]*histogramSeries),
	}
	m.Beat()
	return m
}

// Beat updates the liveness heartbeat gauge used for DOP-C02 missing-data silence detection.
func (m *Metrics) Beat() {
	m.lastHeartbeatUnix.Store(m.nowFunc().UTC().Unix())
}

// SetDraining sets the readiness drain state gauge (1 when draining, 0 when serving).
func (m *Metrics) SetDraining(draining bool) {
	if draining {
		m.draining.Store(1)
		return
	}
	m.draining.Store(0)
}

// IsDraining reports whether the service has entered graceful shutdown draining.
func (m *Metrics) IsDraining() bool {
	return m.draining.Load() == 1
}

// IncOrdersCreated increments the successfully created orders counter.
func (m *Metrics) IncOrdersCreated() {
	m.ordersCreated.Add(1)
}

// IncIdempotentReplays increments the deduplicated idempotent order replay counter.
func (m *Metrics) IncIdempotentReplays() {
	m.idempotentReplays.Add(1)
}

// IncSecurityRejection records a blocked request categorized by security guardrail reason.
func (m *Metrics) IncSecurityRejection(reason string) {
	m.mu.Lock()
	m.securityRejections[reason]++
	m.mu.Unlock()
}

// ObserveHTTPRequest records HTTP request status and latency into SLI series.
func (m *Metrics) ObserveHTTPRequest(method string, route string, status int, duration time.Duration) {
	sec := duration.Seconds()
	if sec < 0 {
		sec = 0
	}

	m.mu.Lock()
	m.requestsTotal[requestKey{method: method, route: route, status: status}]++

	hist, ok := m.durationByRoute[route]
	if !ok {
		bounds := make([]float64, len(defaultLatencyBuckets))
		copy(bounds, defaultLatencyBuckets)
		hist = &histogramSeries{
			bounds:  bounds,
			buckets: make([]int64, len(bounds)),
		}
		m.durationByRoute[route] = hist
	}
	for i, upper := range hist.bounds {
		if sec <= upper {
			hist.buckets[i]++
		}
	}
	hist.count++
	hist.sum += sec
	m.mu.Unlock()
}

// Render formats all registered metrics in deterministic Prometheus 0.0.4 text format.
func (m *Metrics) Render() []byte {
	m.Beat()

	var buf bytes.Buffer

	buf.WriteString("# HELP aegis_order_api_heartbeat_timestamp_seconds Unix timestamp of the most recent service heartbeat.\n")
	buf.WriteString("# TYPE aegis_order_api_heartbeat_timestamp_seconds gauge\n")
	fmt.Fprintf(&buf, "aegis_order_api_heartbeat_timestamp_seconds %d\n", m.lastHeartbeatUnix.Load())

	buf.WriteString("# HELP aegis_order_api_draining Whether the instance is draining connections prior to shutdown (1=draining, 0=ready).\n")
	buf.WriteString("# TYPE aegis_order_api_draining gauge\n")
	fmt.Fprintf(&buf, "aegis_order_api_draining %d\n", m.draining.Load())

	buf.WriteString("# HELP aegis_order_api_orders_created_total Total number of new orders accepted.\n")
	buf.WriteString("# TYPE aegis_order_api_orders_created_total counter\n")
	fmt.Fprintf(&buf, "aegis_order_api_orders_created_total %d\n", m.ordersCreated.Load())

	buf.WriteString("# HELP aegis_order_api_idempotent_replays_total Total number of duplicate order submissions safely replayed.\n")
	buf.WriteString("# TYPE aegis_order_api_idempotent_replays_total counter\n")
	fmt.Fprintf(&buf, "aegis_order_api_idempotent_replays_total %d\n", m.idempotentReplays.Load())

	m.mu.Lock()
	reqKeys := make([]requestKey, 0, len(m.requestsTotal))
	for k := range m.requestsTotal {
		reqKeys = append(reqKeys, k)
	}
	sort.Slice(reqKeys, func(i, j int) bool {
		if reqKeys[i].route != reqKeys[j].route {
			return reqKeys[i].route < reqKeys[j].route
		}
		if reqKeys[i].method != reqKeys[j].method {
			return reqKeys[i].method < reqKeys[j].method
		}
		return reqKeys[i].status < reqKeys[j].status
	})

	buf.WriteString("# HELP aegis_order_api_http_requests_total Total HTTP requests processed by method, route pattern, and status code.\n")
	buf.WriteString("# TYPE aegis_order_api_http_requests_total counter\n")
	for _, k := range reqKeys {
		fmt.Fprintf(
			&buf,
			"aegis_order_api_http_requests_total{method=%q,route=%q,status=%q} %d\n",
			k.method,
			k.route,
			strconv.Itoa(k.status),
			m.requestsTotal[k],
		)
	}

	reasons := make([]string, 0, len(m.securityRejections))
	for r := range m.securityRejections {
		reasons = append(reasons, r)
	}
	sort.Strings(reasons)

	buf.WriteString("# HELP aegis_order_api_security_rejections_total Total requests rejected by input, size, or SSRF guardrails.\n")
	buf.WriteString("# TYPE aegis_order_api_security_rejections_total counter\n")
	for _, r := range reasons {
		fmt.Fprintf(&buf, "aegis_order_api_security_rejections_total{reason=%q} %d\n", r, m.securityRejections[r])
	}

	routes := make([]string, 0, len(m.durationByRoute))
	for route := range m.durationByRoute {
		routes = append(routes, route)
	}
	sort.Strings(routes)

	buf.WriteString("# HELP aegis_order_api_http_request_duration_seconds HTTP request latency distributions by route pattern.\n")
	buf.WriteString("# TYPE aegis_order_api_http_request_duration_seconds histogram\n")
	for _, route := range routes {
		hist := m.durationByRoute[route]
		for i, upper := range hist.bounds {
			fmt.Fprintf(
				&buf,
				"aegis_order_api_http_request_duration_seconds_bucket{route=%q,le=%q} %d\n",
				route,
				strconv.FormatFloat(upper, 'f', -1, 64),
				hist.buckets[i],
			)
		}
		fmt.Fprintf(&buf, "aegis_order_api_http_request_duration_seconds_bucket{route=%q,le=\"+Inf\"} %d\n", route, hist.count)
		fmt.Fprintf(&buf, "aegis_order_api_http_request_duration_seconds_sum{route=%q} %.6f\n", route, hist.sum)
		fmt.Fprintf(&buf, "aegis_order_api_http_request_duration_seconds_count{route=%q} %d\n", route, hist.count)
	}
	m.mu.Unlock()

	return buf.Bytes()
}
