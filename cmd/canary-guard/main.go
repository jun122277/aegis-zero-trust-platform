package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/jun122277/aegis-zero-trust-platform/internal/canary"
)

type evaluationInput struct {
	Policy    canary.SLOPolicy         `json:"policy"`
	Telemetry canary.TelemetrySnapshot `json:"telemetry"`
	HTTPRoute json.RawMessage          `json:"httproute,omitempty"`
}

type evaluationOutput struct {
	Decision      canary.RollbackDecision `json:"decision"`
	RollbackPatch json.RawMessage         `json:"rollback_patch,omitempty"`
}

func main() {
	mode := flag.String("mode", "audit", "Execution mode: 'audit' (Gateway/HTTPRoute manifest bundle) or 'evaluate' (SLO/Heartbeat rollback check)")
	namespace := flag.String("namespace", canary.DefaultTargetNamespace, "Target Kubernetes namespace audited in -mode=audit")
	maxCanaryWeight := flag.Int("max-canary-weight", canary.DefaultMaxInitialCanaryWeight, "Maximum allowed initial canary weight percentage in -mode=audit")
	failOnRollback := flag.Bool("fail-on-rollback", false, "Exit with code 2 when -mode=evaluate decides ROLLBACK_TO_STABLE")
	flag.Parse()

	switch strings.ToLower(strings.TrimSpace(*mode)) {
	case "audit":
		report, err := canary.AuditGatewayCanaryBundle(os.Stdin, *namespace, *maxCanaryWeight)
		if err != nil {
			fmt.Fprintf(os.Stderr, "canary-guard audit failed: %v\n", err)
			os.Exit(1)
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			os.Exit(1)
		}

	case "evaluate":
		raw, err := io.ReadAll(io.LimitReader(os.Stdin, canary.MaxGatewayBundleBytes))
		if err != nil {
			fmt.Fprintf(os.Stderr, "canary-guard read error: %v\n", err)
			os.Exit(1)
		}
		var input evaluationInput
		if err := json.Unmarshal(raw, &input); err != nil {
			fmt.Fprintf(os.Stderr, "canary-guard invalid evaluation JSON: %v\n", err)
			os.Exit(1)
		}
		decision, err := canary.EvaluateCanaryHealth(input.Policy, input.Telemetry)
		if err != nil {
			fmt.Fprintf(os.Stderr, "canary-guard policy error: %v\n", err)
			os.Exit(1)
		}

		out := evaluationOutput{Decision: decision}
		if decision.Verdict == canary.VerdictRollback && len(input.HTTPRoute) > 0 {
			patchBytes, patchErr := canary.BuildHTTPRouteRollbackPatch(input.HTTPRoute, decision, time.Now().UTC())
			if patchErr != nil {
				fmt.Fprintf(os.Stderr, "canary-guard rollback patch error: %v\n", patchErr)
				os.Exit(1)
			}
			out.RollbackPatch = patchBytes
		}

		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(out); err != nil {
			os.Exit(1)
		}
		if *failOnRollback && decision.Verdict == canary.VerdictRollback {
			os.Exit(2)
		}

	default:
		fmt.Fprintf(os.Stderr, "unsupported -mode %q (expected 'audit' or 'evaluate')\n", *mode)
		os.Exit(1)
	}
}
