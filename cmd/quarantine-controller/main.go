package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/jun122277/aegis-zero-trust-platform/internal/quarantine"
)

func main() {
	defaultAddr := strings.TrimSpace(os.Getenv("QUARANTINE_CONTROLLER_ADDR"))
	if defaultAddr == "" {
		defaultAddr = ":8095"
	}

	addr := flag.String("addr", defaultAddr, "TCP listen address for quarantine-controller")
	healthcheck := flag.Bool("healthcheck", false, "Probe local /healthz and exit (for Distroless HEALTHCHECK)")
	healthPort := flag.Int("healthcheck-port", 8095, "Local TCP port probed when -healthcheck is set")
	hmacKeyDir := flag.String("hmac-key-dir", "/var/run/aegis/hmac", "Directory containing the Falco webhook HMAC key file")
	hmacKeyFile := flag.String("hmac-key-file", "key", "Filename inside -hmac-key-dir holding the >=16-byte webhook HMAC key")
	saDir := flag.String("sa-dir", "/var/run/aegis/sa", "Directory containing projected Kubernetes ServiceAccount CA and JWT")
	saCAFile := flag.String("sa-ca-file", "ca.crt", "Kubernetes Root CA filename inside -sa-dir")
	saJWTFile := flag.String("sa-jwt-file", "jwt", "Projected ServiceAccount JWT filename inside -sa-dir")
	k8sAPIURL := flag.String("k8s-api-url", strings.TrimSpace(os.Getenv("KUBERNETES_API_URL")), "Optional https://host:port override for kube-apiserver")
	forensicSpoolDir := flag.String("forensic-spool-dir", "/var/spool/aegis-forensics", "Write-once local forensic spool directory")
	workloadRoleARN := flag.String("workload-role-arn", strings.TrimSpace(os.Getenv("AEGIS_WORKLOAD_ROLE_ARN")), "Optional AWS IAM Role ARN for aws:TokenIssueTime STS revocation policy generation")
	extraProtected := flag.String("extra-protected-ns", strings.TrimSpace(os.Getenv("AEGIS_EXTRA_PROTECTED_NAMESPACES")), "Comma-separated extra namespaces protected from auto-quarantine")
	maxInFlight := flag.Int("max-inflight-mutations", quarantine.DefaultMaxInFlightMutations, "Maximum concurrent kube-apiserver + WORM mutations before HTTP 429 shedding")
	isolationCooldown := flag.Duration("isolation-cooldown", quarantine.DefaultIsolationCooldown, "Post-isolation per-Pod cache TTL suppressing duplicate kube-apiserver GETs")
	flag.Parse()

	if *healthcheck {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := quarantine.CheckLocalHealth(ctx, *healthPort); err != nil {
			fmt.Fprintf(os.Stderr, "healthcheck failed: %v\n", err)
			os.Exit(1)
		}
		return
	}

	rawKey, err := quarantine.ReadConfinedFile(*hmacKeyDir, *hmacKeyFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "quarantine-controller failed to load webhook HMAC key: %v\n", err)
		os.Exit(1)
	}
	trimmedKey := []byte(strings.TrimSpace(string(rawKey)))

	kubeClient, err := quarantine.NewInClusterKubePodClient(*k8sAPIURL, *saDir, *saCAFile, *saJWTFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "quarantine-controller failed to initialize Kubernetes REST patcher: %v\n", err)
		os.Exit(1)
	}

	var sink quarantine.ForensicSink
	if strings.TrimSpace(*forensicSpoolDir) != "" {
		dirSink, sinkErr := quarantine.NewDirectoryWormSink(*forensicSpoolDir)
		if sinkErr != nil {
			fmt.Fprintf(os.Stderr, "quarantine-controller failed to initialize forensic WORM spool: %v\n", sinkErr)
			os.Exit(1)
		}
		sink = dirSink
	}

	var extraNS []string
	if strings.TrimSpace(*extraProtected) != "" {
		extraNS = strings.Split(*extraProtected, ",")
	}

	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	ctrl, err := quarantine.NewController(quarantine.ControllerConfig{
		HMACKey:                  trimmedKey,
		ExtraProtectedNamespaces: extraNS,
		WorkloadRoleARN:          *workloadRoleARN,
		PodClient:                kubeClient,
		ForensicSink:             sink,
		BurstConfig: quarantine.BurstGuardConfig{
			MaxInFlight:       *maxInFlight,
			IsolationCooldown: *isolationCooldown,
		},
		Logger: logger,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "quarantine-controller configuration error: %v\n", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := quarantine.RunServer(ctx, *addr, 10*time.Second, ctrl); err != nil {
		fmt.Fprintf(os.Stderr, "quarantine-controller runtime error: %v\n", err)
		os.Exit(1)
	}
}
