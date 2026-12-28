# ADR-0011: AWS FIS-Style `StopCondition` Assumed-Breach GameDay Orchestrator and Quantitative MTTR / RPO=0 SLAs

- **Status:** Accepted
- **Date:** 2026-12-29
- **Technical Domain:** AWS DOP-C02 & SAP-C02 (AWS Fault Injection Service `StopCondition` Guardrails, MTTR/RPO Resilience Verification) / CKS & SRE (No-Kill Containment, Canary `100/0` Convergence) / AIP-C01 (`RETURN_CONTROL` Human Gate)

## Context

Individual unit tests and isolated cluster scripts verify single components (`quarantine-controller`, `canary-guard`, or `bedrockguard`), but two production failure modes remain unless the full incident loop is continuously exercised as a system:

1. **Unsafe Chaos Injection into Degraded Systems:** Running fault-injection or breach drills while error budgets are already burning (`14.4x` / `6.0x`), telemetry heartbeats are silent (`TreatMissingData: breaching`), or the target resides in a control-plane namespace (`kube-system`, `cilium`) turns a verification drill into a self-inflicted outage.
2. **Qualitative "It Worked" Claims Without Quantitative MTTR / RPO Bounds:** Senior SRE and security reviews require measurable invariants — bounded containment MTTR, `0` container restarts (preserving PID/socket forensics), `RPO = 0` tamper-evident WORM archival (`SHA-256` + `aws:TokenIssueTime` STS revocation), `100/0` canary rollback convergence, and human-gated (`RETURN_CONTROL`) GenAI remediation.

## Decision

1. **Enforce Pre-Flight & Continuous AWS FIS-Style `StopCondition` Circuit-Breakers (`internal/gameday`):**
   - `gameday.EvaluateStopCondition` halts fault injection immediately (`ABORTED_STOP_CONDITION`) before touching any Pod — and aborts remaining stages mid-drill — whenever an operator kill-switch or external alarm fires, the target namespace is protected by `policy.Guard`, or `canary.EvaluateCanaryHealth` detects active Multi-Window SLO burn or missing heartbeats (`TreatMissingData: breaching`).

2. **Continuously Verify Quantitative End-to-End Breach SLAs via `cmd/gameday-drill` in CI:**
   - `gameday.RunBreachExperiment` drives a replay-signed (`<timestamp>.<payload>` HMAC-SHA256) Falco alert through the real `quarantine.Controller`, `canary` rollback patcher, and `bedrockguard` PII-tokenizing triage engine.
   - `gameday.VerifyDrillSLA` fails the CI gate (`FAILED_SLA_BREACH`) if containment/rollback/triage latency exceeds budget, container restart delta `!= 0`, Pod UID changes, WORM `IntegritySHA256` or STS revocation is absent (including verifying fail-safe non-mutation on simulated S3 WORM outages), `HTTPRoute` weights fail `100/0` convergence, or state-mutating GenAI output bypasses `RETURN_CONTROL`.

## Consequences

- **Safe-by-Default Chaos Engineering:** Fault injection is mathematically prevented when baseline observability is blind or error budgets are depleted.
- **Deterministic End-to-End Contract:** Cross-package regressions between runtime quarantine, progressive canary rollback, WORM forensics, and Bedrock guardrails fail Shift-Left CI in `< 1s` without external dependencies.
