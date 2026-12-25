# ADR-0008: Cilium eBPF/L7 Zero-Trust Network Policies, Explicit IMDS Egress Deny, and No-Kill Label Quarantine

- **Status:** Accepted
- **Date:** 2026-12-26
- **Issue:** [#24](https://github.com/jun122277/aegis-zero-trust-platform/issues/24)
- **Technical Domain:** CKA & CKS (Zero-Trust Pod Networking & eBPF Runtime Containment) / Go Policy Auditing

## Context

[ADR-0001](0001-multi-account-worm-audit-and-no-kill-quarantine.md) established the core incident-response invariant of `aegis-zero-trust-platform`: when Falco detects runtime compromise inside a workload Pod, the Go Quarantine Controller must **never delete or restart the Pod** (which would destroy volatile memory and `/proc` forensic artifacts and trigger ReplicaSet respawns of the same vulnerable image), and instead isolate it in place via labels (`security.aegis.io/quarantine=isolated` and `security.aegis.io/traffic=drained`).

Implementing label-based quarantine and SSRF metadata containment on Kubernetes exposes three subtle production pitfalls:

1. **Additive-Only Union in Standard Kubernetes `NetworkPolicy`:** `networking.k8s.io/v1` `NetworkPolicy` has **no `Deny` action**—effective permissions are the additive union of every policy selecting a Pod. If an `order-api` allow policy selects `app.kubernetes.io/name: order-api` without excluding `security.aegis.io/quarantine=isolated`, attaching a second `NetworkPolicy` targeting `security.aegis.io/quarantine=isolated` with empty `ingress: []` / `egress: []` does **not** revoke the first policy's allow rules, leaving the compromised Pod reachable.
2. **L4-Only Rules Shadowing Cilium L7 Envoy Filters:** In Cilium, combining an L4-only ingress allow rule on TCP port `8080` (such as a standard `NetworkPolicy`) with a `CiliumNetworkPolicy` L7 HTTP rule (`rules.http`) from the same peer causes Cilium to synthesize a wildcard L7 HTTP rule (`*`), silently bypassing method and path restrictions.
3. **Cloud IMDS Egress Drift:** Relying solely on `default-deny` to block `169.254.169.254/32` (`MITRE ATT&CK T1552.005`) fails as soon as a workload requires broad outbound HTTPS egress unless an explicit `Deny` rule overrides permissive `Allow` CIDRs.

## Decision

1. **Combine Portable `default-deny` with Cilium eBPF Explicit `Deny` and L7 HTTP Policies (`deploy/kubernetes/network/`):**
   - Enforce namespace-wide `Ingress` and `Egress` default-deny via `00-default-deny.yaml` (`podSelector: {}`).
   - Enforce explicit eBPF `egressDeny` against both IPv4 (`169.254.169.254/32`) and IPv6 (`fd00:ec2::254/128`) Cloud IMDS across all endpoints in `aegis`, and explicit `ingressDeny` (`fromEntities: ["all"]`) + `egressDeny` (`toEntities: ["all"]`) on `security.aegis.io/quarantine: isolated` (`20-cilium-imds-and-quarantine-deny.yaml`). Because Cilium evaluates `Deny` rules ahead of `Allow` rules, quarantine and IMDS blocks hold even if permissive egress policies are added later.
   - Express `order-api` port `8080/TCP` ingress exclusively through `CiliumNetworkPolicy` L7 HTTP rules (`30-cilium-zero-trust-l7.yaml`, allowing only `GET /healthz`, `GET /readyz`, `GET /metrics`, `POST /v1/orders`, and `GET /v1/orders/<id>` from `aegis-gateway`) while also excluding `security.aegis.io/quarantine NotIn ["isolated"]` on every allow selector.
   - Require `security.aegis.io/traffic: active` in `order-api`'s `Service` selector (`10-order-api-service.yaml`) so patching `security.aegis.io/traffic=drained` atomically drains the compromised replica from `EndpointSlice` load balancing.
2. **Audit Manifest Invariants Mechanically in Go (`internal/netpolicy` + `cmd/netpolicy-guard`):**
   - Validate in CI that `default-deny` covers `Ingress` + `Egress`, every `Service` requires `security.aegis.io/traffic: active`, every allow policy excludes `quarantine NotIn ["isolated"]`, IMDS IPv4/IPv6 `egressDeny` and `quarantine=isolated` `all`-entity deny rules exist, and no L4-only rule shadows an L7-protected port.
3. **Verify Live eBPF, Envoy L7, and No-Kill Quarantine on Cilium + Kubernetes 1.32 in CI:**
   - `.github/scripts/verify-cilium-zero-trust.sh` boots `kind` (`disableDefaultCNI: true`) with Cilium `1.16.5`, deploys digest-pinned Distroless `order-api` and `netprobe` Pods under `ValidatingAdmissionPolicy` (CEL) and PSA `restricted`, proves L7 HTTP `200`/`201` allow vs. `403` deny, lateral drop, and IMDS drop, and patches `order-api-a` with `quarantine=isolated` + `traffic=drained`—asserting `EndpointSlice` drain, direct Pod-IP packet drop, uninterrupted Service traffic via `order-api-b`, and `Running` phase with `0` container restarts.

## Tradeoffs & Consequences

- **L7 Envoy Latency & Memory vs. Endpoint-Local Method/Path Filtering:** Enabling Cilium L7 `rules.http` routes matching port `8080` flows through Cilium's node-local Envoy proxy without injecting per-Pod sidecar containers, trading a sub-millisecond local proxy hop for blocking unexpected HTTP verbs and admin/debug paths before requests reach application memory.
- **CNI Dependency:** `ingressDeny`, `egressDeny`, and L7 `rules.http` rely on `cilium.io/v2` CRDs (standard on Cilium and AWS EKS Hybrid / Anywhere Cilium dataplanes). Portable `00-default-deny.yaml` and `NotIn: ["isolated"]` selector exclusions remain active as defense-in-depth on any CNI.
