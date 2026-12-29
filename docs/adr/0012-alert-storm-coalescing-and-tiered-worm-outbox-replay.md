# ADR-0012: Falco Alert-Storm Singleflight Coalescing, Backpressure Shedding, and Tiered WORM Outbox Replay

- **Status:** Accepted
- **Date:** 2026-12-30
- **Technical Domain:** CKA & SRE (1,000-Node `kube-apiserver` QPS Protection, Singleflight Coalescing, Bounded Backpressure) / AWS SAP & DOP-C02 (Tiered S3 Object Lock Failover Outbox, Cryptographic `RPO = 0` Replay) / CKS (Tamper-Evident Forensics)

## Context

Two production scale and availability tradeoffs arise in synchronous runtime auto-quarantine controllers (`ADR-0009`):

1. **Alert-Storm Amplification Against `kube-apiserver` and S3:** A compromised container executing a shell/reconnaissance loop can trigger hundreds of identical Falco webhook events per second for the same `namespace/pod`. If every HTTP webhook independently executes `GetPod` -> `S3 WORM PUT` -> `PatchPodQuarantine`, an attacker or noisy rule can exhaust `kube-apiserver` client QPS budgets and controller memory.
2. **Cross-Account S3 WORM Outage vs. Active Lateral Movement:** Strict fail-safe WORM-first aborts Pod isolation (`HTTP 502`) when the cross-account S3 endpoint suffers transient latency or regional degradation, leaving an attacker free to move laterally. Conversely, isolating without durable forensics violates `RPO = 0` audit integrity (`MITRE ATT&CK T1070`).

## Decision

1. **Enforce Per-Pod Singleflight Coalescing, Bounded Cooldown Caching, and Semaphore Backpressure (`internal/quarantine/burst_guard.go`):**
   - After HMAC-SHA256 and replay-window verification (`401` on invalid auth), `BurstGuard.Execute` coalesces concurrent in-flight alerts for the same `namespace/pod` onto a single leader execution (`1` `kube-apiserver` GET/PATCH + `1` WORM write), returning `SKIP_ALREADY_ISOLATED` to coalesced followers.
   - Recently isolated Pods are cached in a FIFO-bounded TTL table (`DefaultMaxCooldownEntries = 4096`, `DefaultIsolationCooldown = 60s`) to eliminate post-isolation `kube-apiserver` GET traffic, while a global concurrency semaphore sheds cluster-wide multi-Pod storms with `HTTP 429` (`Retry-After: 1`) rather than overloading `kube-apiserver`.

2. **Adopt a Tiered Write-Once WORM Outbox with Cryptographic SHA-256 Replay (`internal/quarantine/outbox.go`, `cmd/worm-spool-replayer`):**
   - `TieredWormSink` (`spool_outbox` mode) attempts primary cross-account `S3SigV4WormSink` archival first; on transient S3 failure, it atomically persists the `ForensicRecord` to a local write-once (`O_CREATE|O_EXCL`, `0600`) Dead-Letter Outbox (`dlq-spool://...`), records `worm_records_total{status="spooled_dlq"}`, and proceeds immediately with No-Kill Pod isolation.
   - `AuditAndReplaySpool` (`cmd/worm-spool-replayer`) reads spooled files under `os.DirFS` confinement and recomputes the canonical unsigned `IntegritySHA256` via constant-time comparison before replaying records to S3 Object Lock, quarantining any tampered file on disk (`exit 2`) so forged evidence never enters the immutable audit vault.

## Consequences

- **`O(1)` Control-Plane Load per Compromised Pod:** Concurrent and sustained single-Pod alert bursts collapse into a single `kube-apiserver` mutation while preserving full OpenMetrics visibility (`aegis_quarantine_controller_burst_suppressions_total`).
- **Zero-Lateral-Movement + `RPO = 0` Audit Integrity:** Transient S3 outages no longer block Pod containment, and cryptographic SHA-256 verification prevents local disk tampering prior to S3 WORM reconciliation.
