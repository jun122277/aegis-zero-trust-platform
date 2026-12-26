# ADR-0009: Pure-Go Falco Auto-Quarantine Controller, Least-Privilege No-Delete RBAC, and Fail-Safe WORM Forensics

- **Status:** Accepted
- **Date:** 2026-12-27
- **Technical Domain:** CKS & CKA (Runtime Security, Least-Privilege RBAC, Projected ServiceAccount Tokens) / AWS SAP, DOP-C02 & AIP-C01 (Cross-Account S3 WORM, `aws:TokenIssueTime` STS Revocation, Pre-FM PII Redaction) / Go Security Engineering

## Context

In [ADR-0001](0001-multi-account-worm-audit-and-no-kill-quarantine.md) and [ADR-0008](0008-cilium-ebpf-l7-zero-trust-and-no-kill-quarantine.md), we established that compromised Pods must **never** be terminated via `kubectl delete` during initial incident containment: terminating a container destroys volatile process memory, `/proc/<pid>`, and open socket descriptors (`T1070`), while `ReplicaSet` controllers immediately respawn identical vulnerable pods. Instead, runtime containment must patch `security.aegis.io/quarantine=isolated` (triggering Cilium eBPF `ingressDeny`/`egressDeny`) and `security.aegis.io/traffic=drained` (draining the Pod from `EndpointSlice` routing).

Turning that policy model into an always-on, in-cluster automated response controller introduces three high-severity architectural risks:

1. **Compromised-controller privilege escalation & cluster self-DoS:** Many SOAR / remediation operators mount a `ClusterRole` with `pods/*` (including `delete`, `create`, `exec`) or `secrets/get` across all namespaces. If an attacker forges an alert or exploits the controller itself, a cluster-wide role turns the defense agent into a cluster-destroying weapon.
2. **Transitive dependency supply-chain surface:** Pulling in full SDKs (`k8s.io/client-go` and `aws-sdk-go-v2`) adds over 100 transitive Go modules for an agent that only executes two narrow REST operations (`GET`/`PATCH` on a single Pod resource and SigV4 `PUT` of a JSON forensic object).
3. **PII / credential leakage into downstream AI triage and STS session persistence:** Runtime process command lines captured by Falco frequently contain leaked AWS keys, `Bearer` tokens, or operator emails. Archiving or forwarding raw strings unsanitized risks secondary exposure (`OWASP LLM02`), while isolating a Pod alone does not invalidate AWS STS / IMDSv2 temporary credentials already exfiltrated seconds before isolation (`T1552.005` / `T1078.004`).

## Decision

1. **Implement `internal/quarantine` and `cmd/quarantine-controller` using 100% Go 1.26 standard library (`0` external dependencies):**
   - `KubeRESTPodClient` (`internal/quarantine/k8s_patcher.go`) authenticates directly to `kube-apiserver` over TLS 1.2+ pinned to the cluster Root CA (`ca.crt`) and reloads a short-lived projected ServiceAccount JWT (`expirationSeconds: 3600`) from disk on every request so hourly kubelet token rotation works without restarts.
   - `PatchPodQuarantine` sends `PATCH /api/v1/namespaces/{ns}/pods/{pod}?fieldManager=aegis-quarantine-controller` (`application/merge-patch+json`) touching strictly `metadata.labels` and `metadata.annotations`, after validating RFC-1123 DNS identifiers to prevent URL path traversal. No `DELETE` method exists in the client.
   - `S3SigV4WormSink` (`internal/quarantine/forensics.go`) signs `PUT` requests with pure-Go `AWS4-HMAC-SHA256`, `aws:kms` server-side encryption headers, `SHA256` flexible checksums (`x-amz-checksum-sha256` — avoiding weak `crypto/md5`), and `x-amz-object-lock-mode: COMPLIANCE`, paired with `DirectoryWormSink` (`O_WRONLY|O_CREATE|O_EXCL` write-once local spooling for kind CI).

2. **Enforce dual-layer blast-radius containment (Application Policy + Namespace-Scoped Kubernetes RBAC):**
   - **Application layer (`internal/policy`):** Verifies `<UnixTimestamp>.<Payload>` with constant-time `hmac.Equal`, enforces a `±5m` replay window, and downgrades alerts targeting `immutableSystemNamespaces` (`kube-system`, `cilium`, `falco`, `aegis-system`, etc.) to `ESCALATE_ONLY` without querying `kube-apiserver`.
   - **Kubernetes RBAC layer (`deploy/kubernetes/quarantine-controller/00-namespace-and-rbac.yaml`):** Runs `quarantine-controller` in dedicated `PSA restricted` namespace `aegis-system` (`automountServiceAccountToken: false`, Distroless UID `65532:65532`, `readOnlyRootFilesystem: true`) bound exclusively via a **namespace-scoped `Role` in `aegis`** granting `verbs: ["get", "patch"]` on `resources: ["pods"]`. `kubectl auth can-i` assertions in CI verify that `delete pods`, `get secrets`, and `patch pods -n kube-system` are all denied by the API server.

3. **Couple fail-safe WORM archival with `bedrockguard` PII tokenization and `aws:TokenIssueTime` STS revocation:**
   - Before applying the Pod quarantine patch, `BuildForensicRecord` scrubs raw Falco outputs through `bedrockguard.AnonymizeForensicInput` (`[AWS_KEY_ID-1]`, `[EMAIL-1]`, `[AUTH_HEADER-1]`), computes an `integrity_sha256` digest, and generates an AWS DOP-C02 inline `Deny` policy conditioned on `DateLessThan: {"aws:TokenIssueTime": "<captured_at_utc>"}` to revoke pre-breach STS sessions immediately.
   - If WORM persistence fails, the controller aborts mutation (`502 Bad Gateway`) and increments `aegis_quarantine_controller_worm_records_total{status="failed"}` rather than mutating cluster state without an immutable audit trail.

## Consequences

- **Zero external Go CVE surface:** `go.mod` remains completely free of third-party dependencies (`govulncheck` and `gosec` clean), while delivering real TLS-authenticated Kubernetes patching and SigV4 S3 Object Lock uploads.
- **Mathematically bounded blast radius:** Even under full Compromise of the `quarantine-controller` container, there is no shell (`/bin/sh` absent), root filesystem is immutable, Cilium eBPF restricts egress strictly to `kube-apiserver` and `kube-dns` (blocking Cloud IMDS `169.254.169.254/32`), and Kubernetes RBAC refuses Pod deletion, Secret access, and cross-namespace mutation.
- **End-to-end live verification in CI:** `.github/scripts/verify-cilium-zero-trust.sh` exercises forged webhook rejection (`401`), `kube-system` DoS prevention (`ESCALATE_ONLY`), RBAC `can-i` negative controls, and live signed-webhook quarantine (`EndpointSlice` drain + Cilium eBPF isolation + `restarts=0` + `forensic-worm-key` annotation) on every pull request.
