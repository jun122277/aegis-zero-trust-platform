# ADR-0010: Kubernetes Gateway API v1 Canary Delivery, Multi-Window Burn-Rate Rollbacks, and `TreatMissingData: breaching` Heartbeats

- **Status:** Accepted
- **Date:** 2026-12-28
- **Technical Domain:** CKA & SRE (Kubernetes Gateway API v1, Google SRE Multi-Window Burn-Rate SLOs) / AWS SAP & DOP-C02 (Alarm-Driven Progressive Delivery, `TreatMissingData: breaching`, AWS FIS-style `StopCondition`)

## Context

Progressive delivery (canary rollouts) and runtime chaos/breach verification require a deterministic traffic-splitting plane paired with an automated circuit breaker. Two common anti-patterns cause production outages and silent security blind spots:

1. **Legacy `Ingress` controller vendor annotations & cross-namespace route hijacking:** Standard Kubernetes `networking.k8s.io/v1` `Ingress` lacks native weighted traffic splitting, forcing teams to rely on controller-specific string annotations that cannot be portably validated in CI and often lack namespace route-attachment boundaries.
2. **Single-window error thresholds & fail-open missing telemetry (`MITRE ATT&CK T1562`):** Simple percentage alerts over a single 1-minute window flap on transient noise, whereas 30-minute averages react too slowly during an outage. Worse, if a bad deployment crashes the metrics endpoint or an attacker impairs the security agent (`T1562: Impair Defenses`), naive alerts treat absent metrics as `0` errors ("green") and continue promoting a broken or compromised canary.

## Decision

1. **Adopt Kubernetes `Gateway API v1` (`Gateway` + weighted `HTTPRoute`) enforced by `canary-guard`:**
   - `deploy/kubernetes/gateway/00-gateway-tls.yaml` defines an edge `Gateway` (`aegis-edge-gateway`) enforcing `HTTPS` `Terminate` with `aegis.io/min-tls-version: TLSv1.3` and `allowedRoutes.namespaces.from: Same` so workloads outside `aegis` cannot attach routes to the TLS listener.
   - `deploy/kubernetes/gateway/10-httproute-canary.yaml` splits traffic across drain-aware `order-api-stable` (`weight: 90`) and `order-api-canary` (`weight: 10`) Services (both requiring `security.aegis.io/traffic: active`).
   - `internal/canary` (`cmd/canary-guard -mode=audit`) statically and dynamically audits live `Gateway` / `HTTPRoute` resources in CI, rejecting plaintext listeners, `from: All` route attachment, weight sums `!= 100`, or initial canary blast-radius weights `> 25%`.

2. **Enforce Multi-Window Burn-Rate SLOs, `TreatMissingData: breaching`, and FIS-style `StopCondition` auto-rollback:**
   - `deploy/observability/prometheus-amp-slo-rules.yaml` and `canary.EvaluateCanaryHealth` pair Google SRE Workbook multi-window error-budget burn alerts against a `99.9%` availability target (`14.4x` fast burn across `1h` AND `5m`; `6.0x` sustained burn across `6h` AND `30m`).
   - Missing or stale telemetry (`absent_over_time(...[2m]) == 1`, heartbeat age `> 90s`, or zero SLI sample count) is evaluated identically to AWS CloudWatch **`TreatMissingData: breaching`**, immediately halting rollout rather than failing open.
   - Any runtime `QUARANTINE` or protected-namespace `ESCALATE_ONLY` event acts as an **AWS FIS-style `StopCondition`**, emitting a zero-canary (`100` stable / `0` canary) `HTTPRoute` JSON Merge Patch while keeping canary Pods alive (`0` deletions) for post-incident debugging.

## Consequences

- **1-to-1 Architecture-to-Code Parity:** Every control-plane and data-plane component in the top-level architecture diagram (`Gateway API Canary`, `Multi-Window SLO`, `Heartbeat TreatMissingData: breaching`, `Cilium L7`, `Falco`, `Go Auto-Quarantine`, `Bedrock Triage`, `Multi-Account WORM`) is backed by committed manifests/code and exercised in GitHub Actions CI.
- **No-Kill Canary Rollback:** Shifting `HTTPRoute` weights to `100/0` drains user traffic away from a faulty or compromised canary in seconds while preserving live container state for root-cause inspection.
