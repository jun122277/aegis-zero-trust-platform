package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/jun122277/aegis-zero-trust-platform/internal/tfplan"
)

func main() {
	requireZeroDestroy := flag.Bool("require-zero-destroy", false, "Forbid any resource deletion or replacement (delete/create) across the plan")
	blockOnDrift := flag.Bool("block-on-drift", true, "Fail when out-of-band console resource_drift is present in the plan JSON")
	breakGlass := flag.Bool("break-glass", false, "Explicit break-glass approval permitting Crown-Jewel stateful replacement")
	maxDestructive := flag.Int("max-destructive", 0, "Optional cap (>0) on combined deletes + replacements")
	maxMutations := flag.Int("max-mutations", 0, "Optional cap (>0) on total resource mutations")
	minWormDays := flag.Int("min-worm-days", tfplan.DefaultMinWormRetentionDays, "Minimum S3 Object Lock COMPLIANCE retention days")
	extraProtected := flag.String("extra-protected-types", "", "Comma-separated extra Terraform resource types protected as Crown Jewels")
	flag.Parse()

	var extraTypes []string
	if strings.TrimSpace(*extraProtected) != "" {
		extraTypes = strings.Split(*extraProtected, ",")
	}

	report, err := tfplan.AuditPlan(os.Stdin, tfplan.Policy{
		RequireZeroDestroy:    *requireZeroDestroy,
		BlockOnResourceDrift:  *blockOnDrift,
		BreakGlassApproved:    *breakGlass,
		MaxDestructiveChanges: *maxDestructive,
		MaxTotalMutations:     *maxMutations,
		ExtraProtectedTypes:   extraTypes,
		MinWormRetentionDays:  *minWormDays,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "tfplan-guard parse/schema error: %v\n", err)
		os.Exit(1)
	}

	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(report); err != nil {
		os.Exit(1)
	}
	if !report.Passed {
		os.Exit(2)
	}
}
