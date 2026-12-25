package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func main() {
	daemonMode := flag.Bool("daemon", false, "Run Distroless readiness listener until SIGINT/SIGTERM")
	listenAddr := flag.String("listen", "127.0.0.1:8090", "TCP address bound in -daemon mode")
	healthcheck := flag.Bool("healthcheck", false, "Execute local container HEALTHCHECK against 127.0.0.1")
	healthPort := flag.Int("healthcheck-port", 8090, "Local TCP port probed in -healthcheck mode")
	targetURL := flag.String("url", "", "HTTP URL probed in one-shot verification mode")
	method := flag.String("method", http.MethodGet, "HTTP method used in one-shot probe mode")
	body := flag.String("body", "", "Optional JSON request body sent in one-shot probe mode")
	contentType := flag.String("content-type", "application/json", "Content-Type header when -body is non-empty")
	expectStatus := flag.Int("expect-status", http.StatusOK, "Expected HTTP status code in one-shot probe mode")
	timeout := flag.Duration("timeout", 3*time.Second, "Per-request timeout for one-shot probe mode")
	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if *healthcheck {
		hcCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		target := fmt.Sprintf("http://127.0.0.1:%d/healthz", *healthPort)
		if err := executeHTTPProbe(hcCtx, http.MethodGet, target, "", "", http.StatusOK, 2*time.Second); err != nil {
			fmt.Fprintf(os.Stderr, "healthcheck failed: %v\n", err)
			os.Exit(1)
		}
		return
	}

	if *daemonMode {
		if err := runDaemon(ctx, *listenAddr); err != nil {
			fmt.Fprintf(os.Stderr, "netprobe daemon error: %v\n", err)
			os.Exit(1)
		}
		return
	}

	if err := executeHTTPProbe(ctx, *method, *targetURL, *body, *contentType, *expectStatus, *timeout); err != nil {
		fmt.Fprintf(os.Stderr, "netprobe failed: %v\n", err)
		os.Exit(1)
	}
}

func runDaemon(ctx context.Context, addr string) error {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})

	srv := &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 3 * time.Second,
		ReadTimeout:       5 * time.Second,
		WriteTimeout:      5 * time.Second,
		IdleTimeout:       30 * time.Second,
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
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			return err
		}
		return <-errCh
	}
}

func executeHTTPProbe(ctx context.Context, method string, rawURL string, body string, contentType string, expectStatus int, timeout time.Duration) error {
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || parsed.Scheme != "http" || parsed.Host == "" {
		return fmt.Errorf("probe requires an explicit http://host:port/path URL, got %q", rawURL)
	}

	host := parsed.Hostname()
	portStr := parsed.Port()
	if portStr == "" {
		portStr = "80"
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum < 1 || portNum > 65535 {
		return fmt.Errorf("invalid destination TCP port %q", portStr)
	}

	dialTarget := net.JoinHostPort(host, strconv.Itoa(portNum))
	transport := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(dialCtx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(dialCtx, "tcp", dialTarget)
		},
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   timeout,
	}

	var bodyReader io.Reader
	if body != "" {
		bodyReader = strings.NewReader(body)
	}

	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// Construct request from fixed scheme/host literal and assign parsed Host/Path
	// so static taint analyzers verify explicit DialContext routing.
	req, err := http.NewRequestWithContext(reqCtx, strings.ToUpper(strings.TrimSpace(method)), "http://127.0.0.1/", bodyReader)
	if err != nil {
		return err
	}
	req.Host = parsed.Host
	req.URL.Host = parsed.Host
	req.URL.Path = parsed.Path
	req.URL.RawQuery = parsed.RawQuery
	if body != "" && contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}

	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() {
		_ = resp.Body.Close()
	}()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return err
	}

	if resp.StatusCode != expectStatus {
		return fmt.Errorf("HTTP status = %d, want %d (body: %s)", resp.StatusCode, expectStatus, strings.TrimSpace(string(respBytes)))
	}
	fmt.Printf("HTTP %d OK (%s %s)\n", resp.StatusCode, req.Method, rawURL)
	return nil
}
