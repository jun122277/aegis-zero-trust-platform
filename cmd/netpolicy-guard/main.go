package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/jun122277/aegis-zero-trust-platform/internal/netpolicy"
)

func main() {
	namespace := flag.String("namespace", netpolicy.DefaultTargetNamespace, "Target Kubernetes namespace to audit for zero-trust network invariants")
	flag.Parse()

	report, err := netpolicy.AuditManifestBundle(os.Stdin, *namespace)
	if err != nil {
		fmt.Fprintf(os.Stderr, "netpolicy-guard verification failed: %v\n", err)
		os.Exit(1)
	}

	encoded, err := json.Marshal(report)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed encoding netpolicy audit report: %v\n", err)
		os.Exit(1)
	}
	fmt.Println(string(encoded))
}
