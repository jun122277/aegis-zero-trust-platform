package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/jun122277/aegis-zero-trust-platform/internal/policy"
	"github.com/jun122277/aegis-zero-trust-platform/internal/quarantine"
)

func main() {
	mode := flag.String("mode", "audit", "Execution mode: 'audit' (SHA-256 spool verification), 'replay' (verify & drain to target WORM sink), or 'seed-sample' (write sealed test record)")
	spoolDir := flag.String("spool-dir", "", "Local Dead-Letter WORM spool directory to inspect or seed")
	targetSpoolDir := flag.String("target-spool-dir", "", "Optional target write-once directory sink for local/CI -mode=replay")
	s3Endpoint := flag.String("s3-endpoint", strings.TrimSpace(os.Getenv("AEGIS_WORM_S3_ENDPOINT")), "Target S3 endpoint URL for cross-account WORM -mode=replay")
	s3Region := flag.String("s3-region", strings.TrimSpace(os.Getenv("AWS_REGION")), "Target S3 AWS region for -mode=replay")
	s3Bucket := flag.String("s3-bucket", strings.TrimSpace(os.Getenv("AEGIS_WORM_S3_BUCKET")), "Target S3 Object Lock bucket name for -mode=replay")
	kmsKeyARN := flag.String("kms-key-arn", strings.TrimSpace(os.Getenv("AEGIS_WORM_KMS_KEY_ARN")), "Target cross-account KMS CMK ARN for -mode=replay")
	removeReplayed := flag.Bool("remove-replayed", false, "Delete verified local spool files after confirmed target WORM archival")
	flag.Parse()

	if strings.TrimSpace(*spoolDir) == "" {
		fmt.Fprintln(os.Stderr, "worm-spool-replayer: -spool-dir is required")
		os.Exit(1)
	}

	ctx := context.Background()

	switch strings.ToLower(strings.TrimSpace(*mode)) {
	case "seed-sample":
		sink, err := quarantine.NewDirectoryWormSink(*spoolDir)
		if err != nil {
			fmt.Fprintf(os.Stderr, "worm-spool-replayer spool init error: %v\n", err)
			os.Exit(1)
		}
		rec, err := quarantine.BuildForensicRecord(
			"inc-spool-verify-001",
			time.Date(2026, 12, 30, 8, 0, 0, 0, time.UTC),
			policy.Decision{Action: policy.ActionQuarantine, MitreTechnique: "T1059"},
			"Critical",
			"Terminal shell in container",
			"shell=/bin/sh spawned in order-api by operator=EMP-204810",
			quarantine.PodSnapshot{Namespace: "aegis", Name: "order-api-a", UID: "uid-seed-001", Phase: "Running"},
			"arn:aws:iam::111111111111:role/aegis-order-api-role",
		)
		if err != nil {
			fmt.Fprintf(os.Stderr, "worm-spool-replayer build record error: %v\n", err)
			os.Exit(1)
		}
		key, err := sink.Preserve(ctx, rec)
		if err != nil {
			fmt.Fprintf(os.Stderr, "worm-spool-replayer seed write error: %v\n", err)
			os.Exit(1)
		}
		writeJSONAndCheck(map[string]string{"seeded_key": key, "integrity_sha256": rec.IntegritySHA256})

	case "audit":
		report, err := quarantine.AuditAndReplaySpool(ctx, *spoolDir, nil, false)
		if err != nil {
			fmt.Fprintf(os.Stderr, "worm-spool-replayer audit error: %v\n", err)
			os.Exit(1)
		}
		writeJSONAndCheck(report)
		if report.HasFailures() || report.VerifiedRecords == 0 {
			os.Exit(2)
		}

	case "replay":
		targetSink, err := buildReplayTargetSink(*targetSpoolDir, *s3Endpoint, *s3Region, *s3Bucket, *kmsKeyARN)
		if err != nil {
			fmt.Fprintf(os.Stderr, "worm-spool-replayer target sink error: %v\n", err)
			os.Exit(1)
		}
		report, err := quarantine.AuditAndReplaySpool(ctx, *spoolDir, targetSink, *removeReplayed)
		if err != nil {
			fmt.Fprintf(os.Stderr, "worm-spool-replayer replay error: %v\n", err)
			os.Exit(1)
		}
		writeJSONAndCheck(report)
		if report.HasFailures() {
			os.Exit(2)
		}

	default:
		fmt.Fprintf(os.Stderr, "unsupported -mode %q (expected 'audit', 'replay', or 'seed-sample')\n", *mode)
		os.Exit(1)
	}
}

func buildReplayTargetSink(targetDir string, endpoint string, region string, bucket string, kmsARN string) (quarantine.ForensicSink, error) {
	if strings.TrimSpace(targetDir) != "" {
		return quarantine.NewDirectoryWormSink(targetDir)
	}
	return quarantine.NewS3SigV4WormSink(quarantine.S3WormConfig{
		EndpointURL: endpoint,
		Region:      region,
		Bucket:      bucket,
		KMSKeyARN:   kmsARN,
		AccessKeyID: os.Getenv("AWS_ACCESS_KEY_ID"),
		SecretKey:   os.Getenv("AWS_SECRET_ACCESS_KEY"),
		SessionCred: os.Getenv("AWS_SESSION_TOKEN"),
	})
}

func writeJSONAndCheck(v interface{}) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		os.Exit(1)
	}
}
