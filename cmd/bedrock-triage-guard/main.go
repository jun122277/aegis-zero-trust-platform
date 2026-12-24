package main

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/jun122277/aegis-zero-trust-platform/internal/bedrockguard"
)

func main() {
	report, err := bedrockguard.VerifyBundleFromReader(os.Stdin)
	if err != nil {
		fmt.Fprintf(os.Stderr, "bedrock-triage-guard verification failed: %v\n", err)
		os.Exit(1)
	}

	encoded, err := json.Marshal(report)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed encoding bedrock triage verification report: %v\n", err)
		os.Exit(1)
	}
	fmt.Println(string(encoded))
}
