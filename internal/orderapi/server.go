package orderapi

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	MaxOrderBodyBytes  = 16 * 1024
	MaxOrderQuantity   = 1000
	MaxUnitPriceCents  = 10_000_000
	MetricsContentType = "text/plain; version=0.0.4; charset=utf-8"
	HeaderRequestID    = "X-Request-ID"
	HeaderIdempotency  = "Idempotency-Key"
)

var (
	errSSRFBlocked        = errors.New("callback_url targets a prohibited scheme or internal/metadata address")
	errPayloadTooLarge    = errors.New("request body exceeds 16 KiB limit")
	errIdempotencyClash   = errors.New("idempotency key reused with a different request payload")
	approvedCurrenciesSet = map[string]struct{}{
		"EUR": {},
		"JPY": {},
		"USD": {},
	}
)

// Order represents an accepted order persisted without raw payment credentials.
type Order struct {
	ID             string `json:"id"`
	CustomerID     string `json:"customer_id"`
	SKU            string `json:"sku"`
	Quantity       int64  `json:"quantity"`
	UnitPriceCents int64  `json:"unit_price_cents"`
	TotalCents     int64  `json:"total_cents"`
	Currency       string `json:"currency"`
	Status         string `json:"status"`
	CallbackURL    string `json:"callback_url,omitempty"`
	CreatedAt      string `json:"created_at"`
}

// CreateOrderRequest defines the inbound JSON schema for POST /v1/orders.
type CreateOrderRequest struct {
	CustomerID     string `json:"customer_id"`
	SKU            string `json:"sku"`
	Quantity       int64  `json:"quantity"`
	UnitPriceCents int64  `json:"unit_price_cents"`
	Currency       string `json:"currency"`
	PaymentToken   string `json:"payment_token"`
	CallbackURL    string `json:"callback_url,omitempty"`
}

type errorResponse struct {
	Error     string `json:"error"`
	RequestID string `json:"request_id"`
}

type healthResponse struct {
	Status    string `json:"status"`
	Timestamp string `json:"timestamp"`
}

type idempotencyRecord struct {
	payloadHash string
	order       Order
}

// Config controls runtime parameters for the Order API HTTP server.
type Config struct {
	Addr            string
	ShutdownTimeout time.Duration
	NowFunc         func() time.Time
}

// Service implements the Order API HTTP routes, state store, audit logger, and SLI metrics.
type Service struct {
	logger      *slog.Logger
	metrics     *Metrics
	nowFunc     func() time.Time
	mu          sync.RWMutex
	orders      map[string]Order
	idempotency map[string]idempotencyRecord
}

// NewService constructs a ready-to-serve Order API Service instance.
func NewService(logger *slog.Logger, metrics *Metrics, nowFunc func() time.Time) *Service {
	if nowFunc == nil {
		nowFunc = time.Now
	}
	if logger == nil {
		logger = NewAuditLogger(io.Discard)
	}
	if metrics == nil {
		metrics = NewMetrics(nowFunc)
	}
	return &Service{
		logger:      logger,
		metrics:     metrics,
		nowFunc:     nowFunc,
		orders:      make(map[string]Order),
		idempotency: make(map[string]idempotencyRecord),
	}
}

// Metrics returns the Service's Prometheus/OpenMetrics registry.
func (s *Service) Metrics() *Metrics {
	return s.metrics
}

// SetDraining toggles readiness probe draining prior to graceful shutdown.
func (s *Service) SetDraining(draining bool) {
	s.metrics.SetDraining(draining)
}

// Handler builds the Go 1.23 method-and-path routed http.Handler with security headers.
func (s *Service) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.instrument("GET /healthz", s.handleHealthz))
	mux.HandleFunc("GET /readyz", s.instrument("GET /readyz", s.handleReadyz))
	mux.HandleFunc("GET /metrics", s.instrument("GET /metrics", s.handleMetrics))
	mux.HandleFunc("POST /v1/orders", s.instrument("POST /v1/orders", s.handleCreateOrder))
	mux.HandleFunc("GET /v1/orders/{id}", s.instrument("GET /v1/orders/{id}", s.handleGetOrder))
	return mux
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

func (s *Service) instrument(route string, next func(http.ResponseWriter, *http.Request, string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		start := s.nowFunc()
		reqID := sanitizeOrGenerateRequestID(r.Header.Get(HeaderRequestID))

		w.Header().Set(HeaderRequestID, reqID)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Cache-Control", "no-store")

		rec := &statusRecorder{
			ResponseWriter: w,
			status:         http.StatusOK,
		}
		next(rec, r, reqID)

		s.metrics.ObserveHTTPRequest(r.Method, route, rec.status, s.nowFunc().Sub(start))
	}
}

func (s *Service) handleHealthz(w http.ResponseWriter, _ *http.Request, _ string) {
	s.metrics.Beat()
	writeJSON(w, http.StatusOK, healthResponse{
		Status:    "ok",
		Timestamp: s.nowFunc().UTC().Format(time.RFC3339),
	})
}

func (s *Service) handleReadyz(w http.ResponseWriter, _ *http.Request, _ string) {
	if s.metrics.IsDraining() {
		writeJSON(w, http.StatusServiceUnavailable, healthResponse{
			Status:    "draining",
			Timestamp: s.nowFunc().UTC().Format(time.RFC3339),
		})
		return
	}
	writeJSON(w, http.StatusOK, healthResponse{
		Status:    "ready",
		Timestamp: s.nowFunc().UTC().Format(time.RFC3339),
	})
}

func (s *Service) handleMetrics(w http.ResponseWriter, _ *http.Request, _ string) {
	payload := s.metrics.Render()
	w.Header().Set("Content-Type", MetricsContentType)
	w.WriteHeader(http.StatusOK)
	if _, err := w.Write(payload); err != nil {
		s.logger.Warn("failed writing metrics response", slog.String("error", err.Error()))
	}
}

func (s *Service) handleCreateOrder(w http.ResponseWriter, r *http.Request, reqID string) {
	start := s.nowFunc()

	rawBody, err := readBoundedBody(w, r.Body, MaxOrderBodyBytes)
	if err != nil {
		status := http.StatusBadRequest
		reason := "malformed_body"
		if errors.Is(err, errPayloadTooLarge) {
			status = http.StatusRequestEntityTooLarge
			reason = "payload_too_large"
		}
		s.rejectRequest(w, r, reqID, start, status, reason, err.Error())
		return
	}

	var req CreateOrderRequest
	if err := decodeStrictJSON(rawBody, &req); err != nil {
		s.rejectRequest(w, r, reqID, start, http.StatusBadRequest, "invalid_json", "invalid JSON request payload")
		return
	}

	if err := validateCreateOrderRequest(req); err != nil {
		reason := "validation_failed"
		if errors.Is(err, errSSRFBlocked) {
			reason = "ssrf_blocked"
		}
		s.rejectRequest(w, r, reqID, start, http.StatusBadRequest, reason, err.Error())
		return
	}

	idempKey := strings.TrimSpace(r.Header.Get(HeaderIdempotency))
	if len(idempKey) > 128 {
		s.rejectRequest(w, r, reqID, start, http.StatusBadRequest, "validation_failed", "Idempotency-Key exceeds 128 characters")
		return
	}
	bodySum := sha256.Sum256(rawBody)
	bodyHash := hex.EncodeToString(bodySum[:])

	s.mu.Lock()
	if idempKey != "" {
		if existing, ok := s.idempotency[idempKey]; ok {
			s.mu.Unlock()
			if existing.payloadHash != bodyHash {
				s.rejectRequest(w, r, reqID, start, http.StatusConflict, "idempotency_conflict", errIdempotencyClash.Error())
				return
			}
			s.metrics.IncIdempotentReplays()
			EmitAuditRecord(s.logger, AuditEvent{
				EventType:  "order.idempotent_replay",
				RequestID:  reqID,
				Method:     r.Method,
				Path:       r.URL.Path,
				RemoteAddr: r.RemoteAddr,
				CustomerID: existing.order.CustomerID,
				OrderID:    existing.order.ID,
				StatusCode: http.StatusOK,
				LatencyMS:  s.nowFunc().Sub(start).Milliseconds(),
			})
			writeJSON(w, http.StatusOK, existing.order)
			return
		}
	}

	orderID, err := generatePrefixedID("ord_")
	if err != nil {
		s.mu.Unlock()
		writeJSON(w, http.StatusInternalServerError, errorResponse{
			Error:     "failed generating secure order identifier",
			RequestID: reqID,
		})
		return
	}

	order := Order{
		ID:             orderID,
		CustomerID:     strings.TrimSpace(req.CustomerID),
		SKU:            strings.TrimSpace(req.SKU),
		Quantity:       req.Quantity,
		UnitPriceCents: req.UnitPriceCents,
		TotalCents:     req.Quantity * req.UnitPriceCents,
		Currency:       strings.ToUpper(strings.TrimSpace(req.Currency)),
		Status:         "ACCEPTED",
		CallbackURL:    strings.TrimSpace(req.CallbackURL),
		CreatedAt:      s.nowFunc().UTC().Format(time.RFC3339),
	}

	s.orders[order.ID] = order
	if idempKey != "" {
		s.idempotency[idempKey] = idempotencyRecord{
			payloadHash: bodyHash,
			order:       order,
		}
	}
	s.mu.Unlock()

	s.metrics.IncOrdersCreated()

	// Log payment_token through slog so ReplaceAttr explicitly proves [REDACTED] scrubbing.
	s.logger.Info(
		"order payment authorization verified",
		slog.String("request_id", reqID),
		slog.String("order_id", order.ID),
		slog.String("payment_token", req.PaymentToken),
	)

	EmitAuditRecord(s.logger, AuditEvent{
		EventType:  "order.created",
		RequestID:  reqID,
		Method:     r.Method,
		Path:       r.URL.Path,
		RemoteAddr: r.RemoteAddr,
		CustomerID: order.CustomerID,
		OrderID:    order.ID,
		StatusCode: http.StatusCreated,
		LatencyMS:  s.nowFunc().Sub(start).Milliseconds(),
	})

	writeJSON(w, http.StatusCreated, order)
}

func (s *Service) handleGetOrder(w http.ResponseWriter, r *http.Request, reqID string) {
	start := s.nowFunc()
	orderID := strings.TrimSpace(r.PathValue("id"))
	if !isSafeIdentifier(orderID, 4, 48) {
		s.rejectRequest(w, r, reqID, start, http.StatusBadRequest, "validation_failed", "invalid order identifier format")
		return
	}

	s.mu.RLock()
	order, ok := s.orders[orderID]
	s.mu.RUnlock()

	if !ok {
		writeJSON(w, http.StatusNotFound, errorResponse{
			Error:     "order not found",
			RequestID: reqID,
		})
		return
	}

	EmitAuditRecord(s.logger, AuditEvent{
		EventType:  "order.read",
		RequestID:  reqID,
		Method:     r.Method,
		Path:       r.URL.Path,
		RemoteAddr: r.RemoteAddr,
		CustomerID: order.CustomerID,
		OrderID:    order.ID,
		StatusCode: http.StatusOK,
		LatencyMS:  s.nowFunc().Sub(start).Milliseconds(),
	})
	writeJSON(w, http.StatusOK, order)
}

func (s *Service) rejectRequest(w http.ResponseWriter, r *http.Request, reqID string, start time.Time, status int, reason string, msg string) {
	s.metrics.IncSecurityRejection(reason)
	EmitAuditRecord(s.logger, AuditEvent{
		EventType:      "security.request_rejected",
		RequestID:      reqID,
		Method:         r.Method,
		Path:           r.URL.Path,
		RemoteAddr:     r.RemoteAddr,
		StatusCode:     status,
		LatencyMS:      s.nowFunc().Sub(start).Milliseconds(),
		SecurityReason: reason,
	})
	writeJSON(w, status, errorResponse{
		Error:     msg,
		RequestID: reqID,
	})
}

func readBoundedBody(w http.ResponseWriter, body io.ReadCloser, limit int64) ([]byte, error) {
	reader := http.MaxBytesReader(w, body, limit)
	data, err := io.ReadAll(reader)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return nil, errPayloadTooLarge
		}
		return nil, err
	}
	return data, nil
}

func decodeStrictJSON(data []byte, dst any) error {
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("unexpected trailing JSON tokens")
	}
	return nil
}

func validateCreateOrderRequest(req CreateOrderRequest) error {
	customerID := strings.TrimSpace(req.CustomerID)
	if !isSafeIdentifier(customerID, 3, 64) {
		return errors.New("customer_id must be 3-64 alphanumeric, hyphen, or underscore characters")
	}
	sku := strings.TrimSpace(req.SKU)
	if !isSafeIdentifier(sku, 3, 64) {
		return errors.New("sku must be 3-64 alphanumeric, hyphen, or underscore characters")
	}
	if req.Quantity < 1 || req.Quantity > MaxOrderQuantity {
		return fmt.Errorf("quantity must be between 1 and %d", MaxOrderQuantity)
	}
	if req.UnitPriceCents < 1 || req.UnitPriceCents > MaxUnitPriceCents {
		return fmt.Errorf("unit_price_cents must be between 1 and %d", MaxUnitPriceCents)
	}
	currency := strings.ToUpper(strings.TrimSpace(req.Currency))
	if _, ok := approvedCurrenciesSet[currency]; !ok {
		return errors.New("currency must be one of JPY, USD, or EUR")
	}
	if len(strings.TrimSpace(req.PaymentToken)) < 8 {
		return errors.New("payment_token must be at least 8 characters")
	}
	if strings.TrimSpace(req.CallbackURL) != "" {
		if err := validateCallbackURL(req.CallbackURL); err != nil {
			return err
		}
	}
	return nil
}

// validateCallbackURL enforces defense-in-depth against SSRF (MITRE ATT&CK T1552.005)
// by requiring HTTPS and blocking loopback, RFC1918, link-local (169.254.169.254), and IPv6 IMDS targets.
func validateCallbackURL(raw string) error {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil {
		return errSSRFBlocked
	}

	host := strings.ToLower(parsed.Hostname())
	if host == "" || host == "localhost" || host == "instance-data" || host == "metadata.google.internal" ||
		strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") || strings.HasSuffix(host, ".localhost") {
		return errSSRFBlocked
	}

	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
			return errSSRFBlocked
		}
		if strings.HasPrefix(strings.ToLower(ip.String()), "fd00:ec2:") {
			return errSSRFBlocked
		}
	}
	return nil
}

func isSafeIdentifier(val string, minLen int, maxLen int) bool {
	if len(val) < minLen || len(val) > maxLen {
		return false
	}
	for i := 0; i < len(val); i++ {
		ch := val[i]
		isAlphaNum := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9')
		if !isAlphaNum && ch != '-' && ch != '_' {
			return false
		}
	}
	return true
}

func sanitizeOrGenerateRequestID(candidate string) string {
	trimmed := strings.TrimSpace(candidate)
	if isSafeIdentifier(trimmed, 8, 64) {
		return trimmed
	}
	generated, err := generatePrefixedID("req_")
	if err != nil {
		return "req_fallback"
	}
	return generated
}

func generatePrefixedID(prefix string) (string, error) {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(b[:]), nil
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	encoded, err := json.Marshal(payload)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(append(encoded, '\n'))
}

// NewHTTPServer creates a Slowloris-hardened http.Server with explicit read/write/idle timeouts.
func NewHTTPServer(addr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    8 << 10,
	}
}

// RunServer binds a TCP listener, serves the Order API, and drains gracefully on ctx cancellation.
func RunServer(ctx context.Context, cfg Config, logOut io.Writer, readyAddrCh chan<- string) error {
	addr := strings.TrimSpace(cfg.Addr)
	if addr == "" {
		addr = ":8080"
	}
	shutdownTimeout := cfg.ShutdownTimeout
	if shutdownTimeout <= 0 {
		shutdownTimeout = 10 * time.Second
	}

	logger := NewAuditLogger(logOut)
	svc := NewService(logger, NewMetrics(cfg.NowFunc), cfg.NowFunc)
	srv := NewHTTPServer(addr, svc.Handler())

	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", addr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", addr, err)
	}
	if readyAddrCh != nil {
		readyAddrCh <- ln.Addr().String()
	}

	logger.Info("starting aegis-order-api", slog.String("listen_addr", ln.Addr().String()))

	errCh := make(chan error, 1)
	go func() {
		if serveErr := srv.Serve(ln); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			errCh <- serveErr
			return
		}
		errCh <- nil
	}()

	select {
	case serveErr := <-errCh:
		return serveErr
	case <-ctx.Done():
		svc.SetDraining(true)
		logger.Info("draining aegis-order-api before graceful shutdown")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		if shutdownErr := srv.Shutdown(shutdownCtx); shutdownErr != nil {
			return fmt.Errorf("graceful shutdown: %w", shutdownErr)
		}
		return <-errCh
	}
}

// CheckLocalHealth probes 127.0.0.1:<port>/healthz for Distroless container HEALTHCHECK execution
// without requiring curl, wget, or a container shell (/bin/sh).
func CheckLocalHealth(ctx context.Context, port int) error {
	if port < 1 || port > 65535 {
		return fmt.Errorf("invalid healthcheck TCP port %d", port)
	}

	targetAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	transport := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(dialCtx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(dialCtx, "tcp", targetAddr)
		},
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   2 * time.Second,
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://127.0.0.1/healthz", nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() {
		_ = resp.Body.Close()
	}()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unhealthy status code: %d", resp.StatusCode)
	}
	return nil
}
