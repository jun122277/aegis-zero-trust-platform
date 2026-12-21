package orderapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jun122277/aegis-zero-trust-platform/internal/orderapi"
)

func newTestHarness() (*orderapi.Service, http.Handler, *bytes.Buffer) {
	fixedNow := time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC)
	var logBuf bytes.Buffer
	logger := orderapi.NewAuditLogger(&logBuf)
	nowFn := func() time.Time { return fixedNow }
	svc := orderapi.NewService(logger, orderapi.NewMetrics(nowFn), nowFn)
	return svc, svc.Handler(), &logBuf
}

func TestOrderLifecycleAndIdempotency(t *testing.T) {
	_, handler, logBuf := newTestHarness()

	validBody := `{"customer_id":"cust_enterprise_01","sku":"aegis-sensor-pro","quantity":3,"unit_price_cents":4500,"currency":"USD","payment_token":"tok_live_ultra_secret_987654","callback_url":"https://hooks.example.com/orders"}`

	req := httptest.NewRequest(http.MethodPost, "/v1/orders", strings.NewReader(validBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(orderapi.HeaderRequestID, "req-audit-trace-0001")
	req.Header.Set(orderapi.HeaderIdempotency, "idem-order-key-0001")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /v1/orders status = %d, want %d; body=%s", rec.Code, http.StatusCreated, rec.Body.String())
	}
	if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("X-Content-Type-Options = %q, want nosniff", got)
	}
	if got := rec.Header().Get(orderapi.HeaderRequestID); got != "req-audit-trace-0001" {
		t.Errorf("X-Request-ID = %q, want req-audit-trace-0001", got)
	}
	if strings.Contains(rec.Body.String(), "tok_live_ultra_secret_987654") {
		t.Fatal("API response leaked raw payment_token")
	}

	var created orderapi.Order
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatalf("unmarshal created order: %v", err)
	}
	if !strings.HasPrefix(created.ID, "ord_") {
		t.Errorf("Order.ID = %q, want ord_ prefix", created.ID)
	}
	if created.TotalCents != 13500 {
		t.Errorf("Order.TotalCents = %d, want 13500", created.TotalCents)
	}

	// Verify audit logs scrubbed payment_token to [REDACTED].
	logs := logBuf.String()
	if strings.Contains(logs, "tok_live_ultra_secret_987654") {
		t.Fatal("structured audit log leaked raw payment_token")
	}
	if !strings.Contains(logs, orderapi.RedactedPlaceholder) {
		t.Errorf("expected %s placeholder in audit log, got: %s", orderapi.RedactedPlaceholder, logs)
	}
	if !strings.Contains(logs, `"event_type":"order.created"`) {
		t.Errorf("expected order.created audit event in log: %s", logs)
	}

	// Exact idempotent replay must return 200 OK with the original Order.ID.
	replayReq := httptest.NewRequest(http.MethodPost, "/v1/orders", strings.NewReader(validBody))
	replayReq.Header.Set(orderapi.HeaderIdempotency, "idem-order-key-0001")
	replayRec := httptest.NewRecorder()
	handler.ServeHTTP(replayRec, replayReq)

	if replayRec.Code != http.StatusOK {
		t.Fatalf("idempotent replay status = %d, want %d", replayRec.Code, http.StatusOK)
	}
	var replayed orderapi.Order
	if err := json.Unmarshal(replayRec.Body.Bytes(), &replayed); err != nil {
		t.Fatalf("unmarshal replayed order: %v", err)
	}
	if replayed.ID != created.ID {
		t.Errorf("replayed Order.ID = %q, want %q", replayed.ID, created.ID)
	}

	// Reusing the same Idempotency-Key with a mutated body must return 409 Conflict.
	mutatedBody := strings.Replace(validBody, `"quantity":3`, `"quantity":99`, 1)
	clashReq := httptest.NewRequest(http.MethodPost, "/v1/orders", strings.NewReader(mutatedBody))
	clashReq.Header.Set(orderapi.HeaderIdempotency, "idem-order-key-0001")
	clashRec := httptest.NewRecorder()
	handler.ServeHTTP(clashRec, clashReq)

	if clashRec.Code != http.StatusConflict {
		t.Fatalf("idempotency clash status = %d, want %d", clashRec.Code, http.StatusConflict)
	}

	// Retrieve the order via GET /v1/orders/{id}.
	getReq := httptest.NewRequest(http.MethodGet, "/v1/orders/"+created.ID, nil)
	getRec := httptest.NewRecorder()
	handler.ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET /v1/orders/{id} status = %d, want %d", getRec.Code, http.StatusOK)
	}

	// Unknown valid-format order ID returns 404.
	missingReq := httptest.NewRequest(http.MethodGet, "/v1/orders/ord_0000000000000000", nil)
	missingRec := httptest.NewRecorder()
	handler.ServeHTTP(missingRec, missingReq)
	if missingRec.Code != http.StatusNotFound {
		t.Fatalf("GET missing order status = %d, want %d", missingRec.Code, http.StatusNotFound)
	}

	// Malformed order ID characters return 400.
	badIDReq := httptest.NewRequest(http.MethodGet, "/v1/orders/bad$id!", nil)
	badIDRec := httptest.NewRecorder()
	handler.ServeHTTP(badIDRec, badIDReq)
	if badIDRec.Code != http.StatusBadRequest {
		t.Fatalf("GET malformed order ID status = %d, want %d", badIDRec.Code, http.StatusBadRequest)
	}
}

func TestSecurityGuardrailsAndSSRFDefense(t *testing.T) {
	_, handler, logBuf := newTestHarness()

	oversizedFiller := strings.Repeat("a", orderapi.MaxOrderBodyBytes+128)

	tests := []struct {
		name       string
		body       string
		wantStatus int
		wantReason string
	}{
		{
			name:       "block AWS IMDSv1/v2 IPv4 SSRF callback (T1552.005)",
			body:       `{"customer_id":"cust_01","sku":"sku_01","quantity":1,"unit_price_cents":100,"currency":"USD","payment_token":"tok_12345678","callback_url":"https://169.254.169.254/latest/meta-data/"}`,
			wantStatus: http.StatusBadRequest,
			wantReason: "ssrf_blocked",
		},
		{
			name:       "block AWS IMDS IPv6 fd00:ec2::254 SSRF callback",
			body:       `{"customer_id":"cust_01","sku":"sku_01","quantity":1,"unit_price_cents":100,"currency":"USD","payment_token":"tok_12345678","callback_url":"https://[fd00:ec2::254]/latest/api/token"}`,
			wantStatus: http.StatusBadRequest,
			wantReason: "ssrf_blocked",
		},
		{
			name:       "block RFC1918 internal VPC lateral SSRF callback",
			body:       `{"customer_id":"cust_01","sku":"sku_01","quantity":1,"unit_price_cents":100,"currency":"USD","payment_token":"tok_12345678","callback_url":"https://10.40.10.15:8443/internal"}`,
			wantStatus: http.StatusBadRequest,
			wantReason: "ssrf_blocked",
		},
		{
			name:       "block loopback localhost SSRF callback",
			body:       `{"customer_id":"cust_01","sku":"sku_01","quantity":1,"unit_price_cents":100,"currency":"USD","payment_token":"tok_12345678","callback_url":"https://localhost/admin"}`,
			wantStatus: http.StatusBadRequest,
			wantReason: "ssrf_blocked",
		},
		{
			name:       "block cleartext HTTP callback scheme",
			body:       `{"customer_id":"cust_01","sku":"sku_01","quantity":1,"unit_price_cents":100,"currency":"USD","payment_token":"tok_12345678","callback_url":"http://hooks.example.com/cb"}`,
			wantStatus: http.StatusBadRequest,
			wantReason: "ssrf_blocked",
		},
		{
			name:       "reject unknown injected JSON field",
			body:       `{"customer_id":"cust_01","sku":"sku_01","quantity":1,"unit_price_cents":100,"currency":"USD","payment_token":"tok_12345678","role":"cluster-admin"}`,
			wantStatus: http.StatusBadRequest,
			wantReason: "invalid_json",
		},
		{
			name:       "reject unapproved currency",
			body:       `{"customer_id":"cust_01","sku":"sku_01","quantity":1,"unit_price_cents":100,"currency":"BTC","payment_token":"tok_12345678"}`,
			wantStatus: http.StatusBadRequest,
			wantReason: "validation_failed",
		},
		{
			name:       "reject oversized body above 16 KiB DoS ceiling",
			body:       `{"customer_id":"` + oversizedFiller + `"}`,
			wantStatus: http.StatusRequestEntityTooLarge,
			wantReason: "payload_too_large",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			logBuf.Reset()
			req := httptest.NewRequest(http.MethodPost, "/v1/orders", strings.NewReader(tc.body))
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d; body=%s", rec.Code, tc.wantStatus, rec.Body.String())
			}
			if !strings.Contains(logBuf.String(), `"security_reason":"`+tc.wantReason+`"`) {
				t.Errorf("expected audit log security_reason=%q, got: %s", tc.wantReason, logBuf.String())
			}
		})
	}
}

func TestProbesDrainingAndOpenMetricsExposition(t *testing.T) {
	svc, handler, _ := newTestHarness()

	// Liveness probe (/healthz) returns 200 OK.
	healthRec := httptest.NewRecorder()
	handler.ServeHTTP(healthRec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if healthRec.Code != http.StatusOK {
		t.Fatalf("GET /healthz status = %d, want %d", healthRec.Code, http.StatusOK)
	}

	// Readiness probe (/readyz) transitions 200 -> 503 when draining starts.
	readyRec := httptest.NewRecorder()
	handler.ServeHTTP(readyRec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if readyRec.Code != http.StatusOK {
		t.Fatalf("GET /readyz initial status = %d, want %d", readyRec.Code, http.StatusOK)
	}

	svc.SetDraining(true)
	drainRec := httptest.NewRecorder()
	handler.ServeHTTP(drainRec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if drainRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("GET /readyz draining status = %d, want %d", drainRec.Code, http.StatusServiceUnavailable)
	}

	// Trigger one SSRF rejection to verify security metric series rendering.
	ssrfBody := `{"customer_id":"cust_01","sku":"sku_01","quantity":1,"unit_price_cents":100,"currency":"JPY","payment_token":"tok_12345678","callback_url":"https://169.254.169.254/latest/meta-data/"}`
	handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/v1/orders", strings.NewReader(ssrfBody)))

	metricsRec := httptest.NewRecorder()
	handler.ServeHTTP(metricsRec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if metricsRec.Code != http.StatusOK {
		t.Fatalf("GET /metrics status = %d, want %d", metricsRec.Code, http.StatusOK)
	}
	if ct := metricsRec.Header().Get("Content-Type"); ct != orderapi.MetricsContentType {
		t.Errorf("Content-Type = %q, want %q", ct, orderapi.MetricsContentType)
	}

	rendered := metricsRec.Body.String()
	expectedSnippets := []string{
		"aegis_order_api_heartbeat_timestamp_seconds 1797897600",
		"aegis_order_api_draining 1",
		`aegis_order_api_security_rejections_total{reason="ssrf_blocked"} 1`,
		`aegis_order_api_http_requests_total{method="GET",route="GET /readyz",status="503"} 1`,
		`aegis_order_api_http_request_duration_seconds_bucket{route="POST /v1/orders",le="+Inf"} 1`,
	}
	for _, snippet := range expectedSnippets {
		if !strings.Contains(rendered, snippet) {
			t.Errorf("metrics output missing %q:\n%s", snippet, rendered)
		}
	}
}

func TestConcurrentRequestsRaceSafety(t *testing.T) {
	_, handler, _ := newTestHarness()

	const workers = 20
	var wg sync.WaitGroup
	wg.Add(workers)

	for i := 0; i < workers; i++ {
		workerID := i
		go func() {
			defer wg.Done()
			payload := `{"customer_id":"cust_race_` + strconv.Itoa(workerID) + `","sku":"sku_sensor","quantity":2,"unit_price_cents":500,"currency":"JPY","payment_token":"tok_concurrent_secret"}`
			postReq := httptest.NewRequest(http.MethodPost, "/v1/orders", strings.NewReader(payload))
			postRec := httptest.NewRecorder()
			handler.ServeHTTP(postRec, postReq)
			if postRec.Code != http.StatusCreated {
				t.Errorf("worker %d POST status = %d, want 201", workerID, postRec.Code)
				return
			}

			var ord orderapi.Order
			if err := json.Unmarshal(postRec.Body.Bytes(), &ord); err != nil {
				t.Errorf("worker %d unmarshal: %v", workerID, err)
				return
			}

			getRec := httptest.NewRecorder()
			handler.ServeHTTP(getRec, httptest.NewRequest(http.MethodGet, "/v1/orders/"+ord.ID, nil))
			if getRec.Code != http.StatusOK {
				t.Errorf("worker %d GET status = %d, want 200", workerID, getRec.Code)
			}

			metricsRec := httptest.NewRecorder()
			handler.ServeHTTP(metricsRec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
			if metricsRec.Code != http.StatusOK {
				t.Errorf("worker %d /metrics status = %d, want 200", workerID, metricsRec.Code)
			}
		}()
	}

	wg.Wait()
}

func TestRunServerHealthcheckAndGracefulShutdown(t *testing.T) {
	if err := orderapi.CheckLocalHealth(context.Background(), 0); err == nil {
		t.Fatal("expected error for invalid port 0")
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	readyCh := make(chan string, 1)
	errCh := make(chan error, 1)
	var logBuf bytes.Buffer

	go func() {
		errCh <- orderapi.RunServer(ctx, orderapi.Config{
			Addr:            "127.0.0.1:0",
			ShutdownTimeout: 3 * time.Second,
		}, &logBuf, readyCh)
	}()

	var boundAddr string
	select {
	case boundAddr = <-readyCh:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for server to bind ephemeral port")
	}

	_, portStr, err := net.SplitHostPort(boundAddr)
	if err != nil {
		t.Fatalf("SplitHostPort(%q): %v", boundAddr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("Atoi(%q): %v", portStr, err)
	}

	probeCtx, probeCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer probeCancel()
	if err := orderapi.CheckLocalHealth(probeCtx, port); err != nil {
		t.Fatalf("CheckLocalHealth(%d) failed: %v", port, err)
	}

	cancel()

	select {
	case runErr := <-errCh:
		if runErr != nil {
			t.Fatalf("RunServer graceful shutdown returned error: %v", runErr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for graceful shutdown")
	}
}
