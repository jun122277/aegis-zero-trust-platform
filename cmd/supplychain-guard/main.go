package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/jun122277/aegis-zero-trust-platform/internal/supplychain"
)

func main() {
	imageRef := flag.String("image", "", "Immutable @sha256-pinned OCI image reference to verify")
	allowedRegs := flag.String("allowed-registries", "", "Comma-separated list of approved OCI registries")
	requireComp := flag.String("require-component", "order-api", "Expected workload module or binary substring in SPDX SBOM")
	maxAge := flag.Duration("max-age", 24*time.Hour, "Maximum allowed age of the SPDX SBOM creationInfo.created timestamp")
	flag.Parse()

	var registries []string
	for _, entry := range strings.Split(*allowedRegs, ",") {
		trimmed := strings.TrimSpace(entry)
		if trimmed != "" {
			registries = append(registries, trimmed)
		}
	}

	policy := supplychain.Policy{
		AllowedRegistries: registries,
		RequiredComponent: *requireComp,
		MaxSBOMAge:        *maxAge,
	}

	report, err := supplychain.VerifyImageAndSBOM(*imageRef, os.Stdin, policy)
	if err != nil {
		fmt.Fprintf(os.Stderr, "supplychain-guard verification failed: %v\n", err)
		os.Exit(1)
	}

	encoded, err := json.Marshal(report)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed encoding verification report: %v\n", err)
		os.Exit(1)
	}
	fmt.Println(string(encoded))
}
