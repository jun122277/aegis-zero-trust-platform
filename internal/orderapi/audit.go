package orderapi

import (
	"io"
	"log/slog"
	"strings"
)

// RedactedPlaceholder replaces sensitive credential or payment attributes in audit logs.
const RedactedPlaceholder = "[REDACTED]"

var sensitiveLogKeys = map[string]struct{}{
	"api_key":       {},
	"authorization": {},
	"cookie":        {},
	"password":      {},
	"payment_token": {},
	"secret":        {},
	"token":         {},
}

// AuditEvent captures normalized security and business fields emitted for every order transaction.
type AuditEvent struct {
	EventType      string
	RequestID      string
	Method         string
	Path           string
	RemoteAddr     string
	CustomerID     string
	OrderID        string
	StatusCode     int
	LatencyMS      int64
	SecurityReason string
}

// NewAuditLogger constructs a structured JSON slog.Logger that automatically scrubs
// sensitive credential or payment fields before serialization (CWE-532 protection).
func NewAuditLogger(out io.Writer) *slog.Logger {
	if out == nil {
		out = io.Discard
	}
	opts := &slog.HandlerOptions{
		Level:       slog.LevelInfo,
		ReplaceAttr: redactSensitiveAttr,
	}
	return slog.New(slog.NewJSONHandler(out, opts)).With(
		slog.String("service", "aegis-order-api"),
	)
}

func redactSensitiveAttr(_ []string, a slog.Attr) slog.Attr {
	normalized := strings.ToLower(strings.TrimSpace(a.Key))
	if _, exists := sensitiveLogKeys[normalized]; exists {
		return slog.String(a.Key, RedactedPlaceholder)
	}
	return a
}

// EmitAuditRecord writes a structured audit trail entry at Info level for normal
// operations and Warn level when a security guardrail rejects a request.
func EmitAuditRecord(logger *slog.Logger, ev AuditEvent) {
	if logger == nil {
		return
	}

	attrs := []any{
		slog.String("event_type", ev.EventType),
		slog.String("request_id", ev.RequestID),
		slog.String("http_method", ev.Method),
		slog.String("http_path", ev.Path),
		slog.Int("status_code", ev.StatusCode),
		slog.Int64("latency_ms", ev.LatencyMS),
	}
	if ev.RemoteAddr != "" {
		attrs = append(attrs, slog.String("remote_addr", ev.RemoteAddr))
	}
	if ev.CustomerID != "" {
		attrs = append(attrs, slog.String("customer_id", ev.CustomerID))
	}
	if ev.OrderID != "" {
		attrs = append(attrs, slog.String("order_id", ev.OrderID))
	}
	if ev.SecurityReason != "" {
		attrs = append(attrs, slog.String("security_reason", ev.SecurityReason))
		logger.Warn("security guardrail rejected order request", attrs...)
		return
	}
	logger.Info("order api audit event", attrs...)
}
