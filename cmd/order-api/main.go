package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/jun122277/aegis-zero-trust-platform/internal/orderapi"
)

func main() {
	defaultAddr := strings.TrimSpace(os.Getenv("ORDER_API_ADDR"))
	if defaultAddr == "" {
		defaultAddr = ":8080"
	}

	addr := flag.String("addr", defaultAddr, "TCP listen address for aegis-order-api")
	healthcheck := flag.Bool("healthcheck", false, "Probe local /healthz and exit (for Distroless HEALTHCHECK)")
	healthPort := flag.Int("healthcheck-port", 8080, "Local TCP port probed when -healthcheck is set")
	flag.Parse()

	if *healthcheck {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := orderapi.CheckLocalHealth(ctx, *healthPort); err != nil {
			fmt.Fprintf(os.Stderr, "healthcheck failed: %v\n", err)
			os.Exit(1)
		}
		return
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	cfg := orderapi.Config{
		Addr:            *addr,
		ShutdownTimeout: 10 * time.Second,
	}
	if err := orderapi.RunServer(ctx, cfg, os.Stdout, nil); err != nil {
		fmt.Fprintf(os.Stderr, "aegis-order-api error: %v\n", err)
		os.Exit(1)
	}
}
