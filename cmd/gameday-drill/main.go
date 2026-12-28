package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/jun122277/aegis-zero-trust-platform/internal/gameday"
)

func main() {
	mode := flag.String("mode", "default", "Execution mode: 'default' (baseline E2E breach drill), 'run' (JSON spec on stdin), or 'stop-check' (StopCondition JSON on stdin)")
	targetNS := flag.String("target-namespace", "", "Optional target namespace override in -mode=default")
	simDelayMs := flag.Int64("simulate-delay-ms", 0, "Optional synthetic per-stage latency in milliseconds in -mode=default")
	maxContainMs := flag.Int64("max-containment-ms", 0, "Optional containment MTTR SLA budget override in milliseconds in -mode=default")
	killSwitch := flag.Bool("kill-switch", false, "Activate FIS operator emergency kill-switch in -mode=default")
	flag.Parse()

	ctx := context.Background()

	switch strings.ToLower(strings.TrimSpace(*mode)) {
	case "default":
		spec := gameday.DefaultExperimentSpec()
		if ns := strings.TrimSpace(*targetNS); ns != "" {
			spec.TargetNamespace = ns
			spec.StopCondition.TargetNamespace = ns
		}
		if *simDelayMs != 0 {
			spec.SimulatedStageDelayMillis = *simDelayMs
		}
		if *maxContainMs != 0 {
			spec.SLA.MaxContainmentMillis = *maxContainMs
		}
		if *killSwitch {
			spec.StopCondition.OperatorKillSwitch = true
		}
		report, err := gameday.RunBreachExperiment(ctx, spec)
		if err != nil {
			fmt.Fprintf(os.Stderr, "gameday-drill execution error: %v\n", err)
			os.Exit(1)
		}
		emitReportAndExit(report)

	case "run":
		report, err := gameday.RunFromReader(ctx, os.Stdin)
		if err != nil {
			fmt.Fprintf(os.Stderr, "gameday-drill spec error: %v\n", err)
			os.Exit(1)
		}
		emitReportAndExit(report)

	case "stop-check":
		raw, err := io.ReadAll(io.LimitReader(os.Stdin, gameday.MaxDrillSpecBytes+1))
		if err != nil || int64(len(raw)) > gameday.MaxDrillSpecBytes {
			fmt.Fprintf(os.Stderr, "gameday-drill failed to read stop-condition input\n")
			os.Exit(1)
		}
		var input gameday.StopConditionInput
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&input); err != nil {
			fmt.Fprintf(os.Stderr, "gameday-drill invalid stop-condition JSON: %v\n", err)
			os.Exit(1)
		}
		decision, err := gameday.EvaluateStopCondition(input)
		if err != nil {
			fmt.Fprintf(os.Stderr, "gameday-drill stop-condition policy error: %v\n", err)
			os.Exit(1)
		}
		writeIndentedJSON(decision)
		if decision.Abort {
			os.Exit(2)
		}

	default:
		fmt.Fprintf(os.Stderr, "unsupported -mode %q (expected 'default', 'run', or 'stop-check')\n", *mode)
		os.Exit(1)
	}
}

func emitReportAndExit(report *gameday.DrillReport) {
	writeIndentedJSON(report)
	switch report.Verdict {
	case gameday.VerdictPassedAllSLAs:
		return
	case gameday.VerdictAbortedStopCondition:
		os.Exit(2)
	default:
		os.Exit(3)
	}
}

func writeIndentedJSON(v interface{}) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		os.Exit(1)
	}
}
