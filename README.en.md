# Aegis Zero-Trust Platform

**[🇯🇵 日本語](README.md)** | 🇺🇸 English

[![CI Security & Go Verification](https://github.com/jun122277/aegis-zero-trust-platform/actions/workflows/ci.yml/badge.svg)](https://github.com/jun122277/aegis-zero-trust-platform/actions/workflows/ci.yml)
![Certified](https://img.shields.io/badge/Certified-AWS%20SAP%20%7C%20CKS%20%7C%20CKA-16a34a?logo=kubernetes&logoColor=white)
![Architecture Aligned](https://img.shields.io/badge/Architecture%20Aligned-AWS%20DOP--C02%20%26%20AIP--C01-FF9900?logo=amazonwebservices&logoColor=white)
![Go Version](https://img.shields.io/badge/Go-1.26+%20(0%20External%20Deps)-00ADD8?logo=go&logoColor=white)
![Terraform](https://img.shields.io/badge/Terraform-1.10+-844FBA?logo=terraform&logoColor=white)

**Multi-Account AWS Security & GenAI Governance × Zero-Destroy Terraform Operations × Hardened Kubernetes Runtime (CEL / Gateway API Canary / Cilium eBPF) & Pure-Go Quarantine / Bedrock Triage Controllers**  
*(Earned Certifications: **AWS Solutions Architect Professional (SAP), CKS, CKA** ｜ Architecture-Aligned Domains: **AWS DOP-C02 & AIP-C01**)*

> **Design Philosophy**: Rather than a static "deploy-and-forget" infrastructure showcase, this repository models an **Assumed Breach** production platform anchored to **MITRE ATT&CK (Containers & Cloud)** and **MITRE ATLAS / OWASP LLM**. Every defensive layer — **Shift-Left Supply-Chain & IaC Gates → Zero-Destroy Multi-Account Terraform & Gateway API Progressive Delivery → Non-Destructive Pod Quarantine (`restarts=0`) & Zero-Trust Amazon Bedrock Incident Triage backed by Cross-Account S3 Object Lock (WORM)** — is codified in pure **Go 1.26 (`0` external dependencies)** and **Terraform 1.10**, and mechanically verified on every Pull Request using disposable **LocalStack** (`ENFORCE_IAM=1`) and **kind (Kubernetes 1.32 + Cilium 1.16 + Gateway API v1.2)** clusters.

---

## Architecture Overview

```mermaid
flowchart TB
    subgraph CI["1. Shift-Left Supply Chain, IaC & GenAI Policy Gates (GitHub Actions OIDC)"]
        GHA["gosec / govulncheck / Trivy / Cosign SPDX SBOM / slsa-provenance-guard / tfplan-guard / bedrock-triage-guard / netpolicy-guard / canary-guard"]
        TFT["terraform test (27 runs / 18 expect_failures) & Live 0-Destroy Split Proof"]
    end

    subgraph AWS["2. Multi-Account AWS & Bedrock Foundation (LocalStack Verified)"]
        subgraph WL["Workload Account (111111111111)"]
            NET["workload-network State: Private VPC + PrivateLink SSM (0 IGW/NAT)"]
            SSM["SSM Parameter Store Contracts (/aegis/workload/network/* & /aegis/genai/governance/*)"]
            CMP["workload-platform State: aws:SourceVpce IAM + IMDSv2 EC2"]
            GEN["genai-governance State: Data-Plane Bedrock PrivateLink + Guardrail-Pinned IAM"]
            NET -->|Publish IDs| SSM
            SSM -->|Loose-Coupled Read| CMP
            SSM -->|Loose-Coupled Read| GEN
        end
        subgraph SEC["Security Audit Account (222222222222)"]
            WORM["S3 Object Lock (WORM) + Encrypt-Only Cross-Account KMS CMK"]
        end
    end

    subgraph K8S["3. Hardened Kubernetes Runtime, Canary Resilience & GenAI Triage (kind + Cilium Verified)"]
        ADM["ValidatingAdmissionPolicy (CEL) + PSA restricted"]
        GW["Gateway API v1 Canary (90/10) + Multi-Window SLO Auto-Rollback (100/0)"]
        CIL["Cilium L7 NetPol (default-deny + 169.254.169.254 block)"]
        FAL["Falco Custom Rules + Heartbeat Missing-Data Guard (TreatMissingData: breaching)"]
        QCTRL["Go Auto-Quarantine Controller (HMAC + Least-Privilege No-Kill Patch)"]
        AIGUARD["Go Bedrock Triage Guard (Pre-FM PII Redact + cachePoint + guardContent)"]
    end

    CI -->|Keyless OIDC AssumeRole| AWS
    CMP -.->|Immutable Audit & Forensic JSON| WORM
    ADM --> GW --> CIL --> FAL
    FAL -->|Signed Webhook| QCTRL
    FAL -.->|Burn-Rate / Heartbeat Breach| GW
    QCTRL -->|1. Patch quarantine=isolated & Drain Service| CIL
    QCTRL -->|2. Preserve Pod Forensics & STS Revoke Policy| WORM
    QCTRL -->|3. Sanitized Evidence| AIGUARD
    AIGUARD -->|bedrock-runtime / bedrock-agent-runtime VPCE| GEN
    GEN -.->|Bedrock Model Invocation Logging (Full Prompt/Completion WORM)| WORM
```

## Key Engineering Highlights

1. **No-Kill Container Containment & Volatile Forensic Preservation (`CKS × Cilium eBPF/L7 × Pure Go`)**
   - Deleting a compromised Pod via `kubectl delete` destroys volatile `/proc`, memory, and open-socket forensics (`MITRE ATT&CK T1070`) while allowing `ReplicaSet` controllers to respawn identical vulnerable pods.
   - Our Distroless pure-Go **`quarantine-controller`** runs under a namespace-scoped `Role` granting strictly `verbs: ["get", "patch"]` on `pods` in `aegis` (**zero `delete`, zero `secrets`, zero `ClusterRole`** — verified via `kubectl auth can-i` in CI). After constant-time `<timestamp>.<payload>` HMAC-SHA256 verification and `kube-system` self-DoS protection, it patches `security.aegis.io/traffic=drained` (draining the Pod from `EndpointSlice` routing with zero service downtime) and `security.aegis.io/quarantine=isolated` (triggering Cilium eBPF `ingressDeny`/`egressDeny`), keeping the container **`Running` with `0` restarts**, archiving PII-tokenized forensics to WORM storage, and generating an `aws:TokenIssueTime` explicit-`Deny` IAM policy to revoke pre-breach STS sessions immediately.
2. **Gateway API v1 Progressive Canary & `TreatMissingData: breaching` Auto-Rollback (`CKA × SRE`)**
   - Enforces `TLSv1.3` termination and `allowedRoutes.namespaces.from: Same` on `Gateway` plus bounded `90/10` weighted `HTTPRoute` splits audited by **`canary-guard`**.
   - Evaluates Google SRE **Multi-Window, Multi-Burn-Rate SLOs** (`14.4x` `1h`+`5m` fast burn and `6.0x` `6h`+`30m` slow burn against `99.9%` availability), treats missing or stale agent heartbeats (`absent_over_time` / `>90s`) as **`breaching`** (`MITRE ATT&CK T1562`), and trips an **AWS FIS-style `StopCondition`** on any runtime quarantine event — patching `HTTPRoute` weights to **`100/0`** on the live `kind` cluster in CI.
3. **Zero-Trust Amazon Bedrock Incident Triage & 4-Plane PrivateLink Separation (`GenAI Security × Go × Terraform`)**
   - Exposes strictly Data-Plane PrivateLink endpoints (`bedrock-runtime` and `bedrock-agent-runtime`) to runtime VPCs while rejecting Control-Plane (`bedrock` / `bedrock-agent`) endpoints via `terraform test` `expect_failures`.
   - Enforces cost-attributed **Application Inference Profile ARNs** and pinned numeric **`bedrock:GuardrailIdentifier`** versions (`DRAFT` prohibited), archives full prompt/completion payloads (absent from CloudTrail) via **Bedrock Model Invocation Logging** to cross-account S3 WORM, and enforces pre-FM context-preserving PII tokenization (`[EMAIL-1]`), `cachePoint` static-prefix hygiene, `guardContent` prompt-attack isolation, `streamProcessingMode: "sync"`, OpenSearch/`pgvector` RAG filter validation, and `RETURN_CONTROL` human approval gates in Go (`internal/bedrockguard`).
4. **Asymmetric Cross-Account S3 Object Lock (WORM) & Encrypt-Only KMS (`AWS SAP`)**
   - Isolates CloudTrail, Kubernetes Audit, Pod forensics, and Bedrock invocation logs in dedicated account `222222222222` using **S3 Object Lock (`COMPLIANCE` mode)** and a customer-managed KMS key granting Workload principals `kms:Encrypt` / `kms:GenerateDataKey*` (guarded by `aws:SourceAccount` Confused-Deputy conditions) with **zero `kms:Decrypt`** permissions.
5. **Live-Verified Zero-Destroy (`0 to destroy`) Terraform State Split via SSM Contracts**
   - Splits a live monolithic state into `workload-network` and `workload-platform` using declarative `import`, `removed { lifecycle { destroy = false } }`, and `moved` blocks — proving in every CI run that **EC2 Instance IDs, ENIs, and VPC IDs remain unchanged (`0 destroyed`)** while exchanging cross-stack IDs via **SSM Parameter Store** contracts rather than exposing raw `.tfstate` files via `terraform_remote_state`.
6. **Closed-VPC PrivateLink SSM, Sigstore Cosign SPDX SBOM Attestation & Native CEL Admission**
   - Operates a zero-IGW, zero-NAT, zero-SSH VPC with custom least-privilege Session Manager IAM (eliminating `AmazonSSMManagedInstanceCore`'s broad `ssm:GetParameter*` grant) locked down by `aws:SourceVpce` Data Perimeter conditions.
   - Builds zero-shell Distroless (`65532:65532`) images attested with **Sigstore Cosign** (`@sha256`) and audited by Go `supplychain-guard`, paired with in-process Kubernetes 1.32 **`ValidatingAdmissionPolicy` (CEL) + PSA `restricted`** (`failurePolicy: Fail` with zero external Admission Webhook SPOF).

## Continuous Verification Matrix (Every Pull Request)

All 5 CI jobs run automatically on GitHub Actions in ~3.5 minutes at `$0` cloud runtime cost:

- **Go Security & Race Suite**: `gofmt -s`, `go vet`, `go test -race -cover`, `gosec`, `govulncheck` (`0` external dependencies in `go.mod` → `0` transitive CVEs), plus positive/negative CLI gates for `slsa-provenance-guard`, `tfplan-guard` (`terraform show -json` Zero-Destroy & AWS/Bedrock perimeter guard), `bedrock-triage-guard`, `netpolicy-guard`, `canary-guard`, `gameday-drill`, and `worm-spool-replayer`.
- **Container Supply-Chain Gate**: Hardened Docker runtime smoke test (`--read-only --cap-drop=ALL --security-opt=no-new-privileges`), `trivy image`, SPDX-2.3 SBOM generation, `cosign sign` & `cosign attest` verification, and `supplychain-guard` zero-shell enforcement.
- **Live Kubernetes 1.32 + Cilium 1.16 + Gateway API v1.2 E2E**: CEL Admission (1 allow + 8 rejections), RBAC `can-i` negative checks (`delete=no`, `kube-system=no`, `secrets=no`), Cilium Envoy L7 (`403 Forbidden` on unapproved routes), Cloud IMDS `169.254.169.254/32` drop, signed Falco webhook → live Go `quarantine-controller` No-Kill Pod isolation (`restarts=0`), and live `HTTPRoute` `90/10` → `100/0` auto-rollback.
- **Multi-Account Terraform & LocalStack (`ENFORCE_IAM=1`)**: `terraform fmt`, `trivy config` (`infra/` & `apps/`), **27 `terraform test` runs (18 negative `expect_failures`)**, live monolith-to-split `0 to destroy` migration proof, Organizations member-account SCP allow/deny verification, and zero-drift `terraform plan -detailed-exitcode`.

## Architecture Decision Records (ADRs)

- [Threat Model (MITRE ATT&CK / ATLAS & OWASP LLM Coverage Matrix)](docs/threat-model.md)
- [ADR-0014: Pure-Go Terraform Plan-JSON (`show -json`) Zero-Destroy, Crown-Jewel WORM, and AWS Data-Perimeter Guard](docs/adr/0014-terraform-plan-json-zero-destroy-and-perimeter-guard.md)
- [ADR-0013: In-Toto DSSEv1 Pre-Authentication Cryptographic Verification and SLSA v1.0 Provenance Digest Binding](docs/adr/0013-slsa-v1-dsse-provenance-and-digest-binding.md)
- [ADR-0012: Falco Alert-Storm Singleflight Coalescing, Backpressure Shedding, and Tiered WORM Outbox Replay](docs/adr/0012-alert-storm-coalescing-and-tiered-worm-outbox-replay.md)
- [ADR-0011: AWS FIS-Style `StopCondition` Assumed-Breach GameDay Orchestrator and Quantitative MTTR / RPO=0 SLAs](docs/adr/0011-fis-stop-condition-breach-gameday-and-mttr-sla.md)
- [ADR-0010: Kubernetes Gateway API v1 Canary Delivery, Multi-Window Burn-Rate Rollbacks, and `TreatMissingData: breaching` Heartbeats](docs/adr/0010-gateway-api-canary-burn-rate-rollback-and-heartbeat-breach.md)
- [ADR-0009: Pure-Go Falco Auto-Quarantine Controller, Least-Privilege No-Delete RBAC, and Fail-Safe WORM Forensics](docs/adr/0009-go-quarantine-controller-least-privilege-rbac-and-worm-forensics.md)
- [ADR-0008: Cilium eBPF/L7 zero-trust network policies, explicit IMDS egress deny, and no-kill label quarantine](docs/adr/0008-cilium-ebpf-l7-zero-trust-and-no-kill-quarantine.md)
- [ADR-0007: Zero-Trust Amazon Bedrock incident triage, 4-plane PrivateLink separation, and GenAI guardrails](docs/adr/0007-bedrock-genai-privatelink-guardrails-and-triage.md)
- [ADR-0006: Kubernetes native CEL admission guardrails and webhook availability tradeoffs](docs/adr/0006-kubernetes-native-admission-policy.md)
- [ADR-0005: Portable OpenMetrics/PromQL in CI and ADOT → AMP/AMG production observability](docs/adr/0005-openmetrics-ci-and-amp-amg-production-observability.md)
- [ADR-0004: Zero-destroy Network/Compute state split and SSM Parameter Store loose-coupling contract](docs/adr/0004-zero-destroy-state-split-and-ssm-parameter-contract.md)
- [ADR-0003: PrivateLink SSM administration path, scoped VPC egress, and custom node IAM](docs/adr/0003-privatelink-ssm-admin-and-scoped-egress.md)
- [ADR-0002: Private Workload VPC and IMDSv2-only compute](docs/adr/0002-private-workload-vpc-and-imdsv2.md)
- [ADR-0001: Multi-account WORM audit isolation and no-kill network quarantine architecture](docs/adr/0001-multi-account-worm-audit-and-no-kill-quarantine.md)
