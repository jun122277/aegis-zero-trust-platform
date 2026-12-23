# ADR-0006: Kubernetes Native Admission Guardrails

- **Status:** Accepted
- **Date:** 2026-12-24

## Context

The platform needs a cluster entry gate that rejects mutable container references and pod settings that weaken isolation. The existing supply-chain CI verifies image digests, signatures, and SPDX SBOMs before publication. Admission should add a cluster-side guard without introducing an always-on policy webhook into the API request path.

## Decision

Use Kubernetes `ValidatingAdmissionPolicy` with CEL and `failurePolicy: Fail`, bound to the `aegis` namespace. Enforce the Pod Security Standards `restricted` profile with namespace labels. The CEL policy requires fully qualified `@sha256` image references, rejects host namespaces and `hostPath`, and requires non-root, non-privileged containers with privilege escalation disabled, a read-only root filesystem, all capabilities dropped, and no unconfined seccomp profile.

The policy targets Pods because controllers ultimately create Pods. The GitHub Actions admission job applies the manifests to a disposable Kubernetes cluster and runs server-side dry-run positive and negative cases against the API server.

## Tradeoffs

- Native admission policies are evaluated by the API server and avoid a network call to a separately operated webhook, reducing another availability dependency.
- CEL is suitable for object-local checks, but it cannot verify Cosign signatures or inspect SBOM attestations. Those checks remain in the existing supply-chain CI. A future signature-aware admission requirement would need an image verification controller or webhook and an explicit failure-mode and availability design.
- Native policy availability depends on a Kubernetes release that supports `ValidatingAdmissionPolicy` (`admissionregistration.k8s.io/v1`, Kubernetes 1.30 or later). The CI fixture uses Kubernetes 1.32 and the namespace pins the corresponding PSA version.
- Namespace labels are an administrative boundary. Cluster RBAC must prevent workload teams from changing or removing these labels.

## Consequences

The `aegis` namespace denies Pods that do not meet the profile. New workload requirements such as writable paths must be handled through explicit, narrow volume mounts while preserving the read-only root filesystem requirement. Workloads in other namespaces are not covered by this binding and need their own namespace assignment or policy binding.
