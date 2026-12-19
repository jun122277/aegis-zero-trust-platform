# Aegis Zero-Trust Platform

[![CI Security & Go Verification](https://github.com/jun122277/aegis-zero-trust-platform/actions/workflows/ci.yml/badge.svg)](https://github.com/jun122277/aegis-zero-trust-platform/actions/workflows/ci.yml)
![Go Version](https://img.shields.io/badge/Go-1.23+-00ADD8?logo=go&logoColor=white)
![Terraform](https://img.shields.io/badge/Terraform-1.9+-844FBA?logo=terraform&logoColor=white)
![Kubernetes](https://img.shields.io/badge/Kubernetes-Zero--Trust%20(CKA%2FCKS)-326CE5?logo=kubernetes&logoColor=white)

**Multi-Account AWS Cloud Security (SAP) × Non-Destructive Terraform Operations × Hardened Kubernetes Runtime & Automated Go Quarantine Controller**

> **設計コンセプト**: 「構築して終わり」のインフラではなく、**MITRE ATT&CK（Containers & Cloud）** の脅威モデルを起点に、**事前防御（Shift-Left / Admission）→ 被害封じ込め（Zero-Trust Network / IMDS遮断）→ 異常検知とフォレンジック証跡を消さない自動隔離（Falco + Go Quarantine Controller + Cross-Account S3 WORM）** までを一気通貫でコード化・自動実証（GameDay）するリポジトリです。

---

## Architecture Overview

```mermaid
flowchart TB
    subgraph CI["1. Shift-Left Supply Chain (GitHub Actions OIDC)"]
        GHA["gosec / govulncheck / Trivy / SPDX SBOM"]
        TFT["terraform test (expect_failures) & 0-Destroy Check"]
    end

    subgraph AWS["2. Multi-Account AWS Foundation (Pure HCL / LocalStack Ready)"]
        subgraph WL["Workload Account (111111111111)"]
            NET["Single state: private VPC + PrivateLink SSM + IMDSv2 EC2 (split planned next)"]
        end
        subgraph SEC["Security Audit Account (222222222222)"]
            WORM["S3 Object Lock (WORM) + Cross-Account KMS CMK"]
        end
    end

    subgraph K8S["3. Hardened Kubernetes Runtime (Defense-in-Depth)"]
        ADM["ValidatingAdmissionPolicy (CEL) + PSA restricted"]
        CIL["Cilium L7 NetPol (default-deny + 169.254.169.254 block)"]
        FAL["Falco Runtime Detection (/etc/shadow, /dev/mem, shell)"]
        QCTRL["Go Auto-Quarantine Controller (HMAC + No-Kill Label Patch)"]
    end

    CI -->|OIDC AssumeRole| AWS
    WL -.->|Immutable Audit & Forensic JSON| WORM
    ADM --> CIL --> FAL
    FAL -->|Signed Webhook| QCTRL
    QCTRL -->|1. Patch quarantine=isolated| CIL
    QCTRL -->|2. Preserve Pod Forensics| WORM
```

## Key Security & SRE Highlights

1. **Podを「Kill」せず通信だけ即座に遮断する自動隔離設計（Go + `client-go`）**
   - 侵害された Pod を即 `delete` すると、メモリや `/proc` 上の揮発性フォレンジック証跡が失われ侵入経路の特定が困難になります。
   - 本基盤の Go 製 Controller は、HMAC-SHA256 署名検証と `kube-system` 等の誤隔離防止ガードを通過後、対象 Pod に `security.aegis.io/quarantine=isolated` ラベルを付与して Cilium NetworkPolicy で全通信を即座に遮断しつつ、Pod メタデータとイベント証跡を別アカウントの WORM バケットへ退避します。
2. **Workload アカウント侵害時にも証跡を消せないマルチアカウント WORM 監査隔離（AWS SAP）**
   - CloudTrail・Kubernetes Audit Log・隔離時のフォレンジック証跡を `security-audit` アカウント（`222222222222`）の S3 Object Lock（WORM）＋ Confused Deputy 対策済み KMS キーへ分離保管します。
3. **無停止 State 分割（`0 to destroy`）と Policy-as-Code（Terraform）**
   - LocalStack マルチアカウント環境と実 AWS の双方で `.tf` を1行も書き換えずに動作する純粋な HCL 構成を取り、`moved` / `removed` / `check` ブロックおよび `terraform test` で非破壊運用を保証します。
4. **初期Workload基盤のネットワーク境界・IMDSv2強制・PrivateLink SSM管理経路**
   - Internet Gateway・NAT・default route・inbound SSHを持たないprivate VPC上に、専用private ENI経由のEC2（IMDSv2必須・hop limit 1・暗号化root volume）とSystems Manager Session Manager用の3つのInterface VPC Endpoint（`ssm` / `ssmmessages` / `ec2messages`）を構成します。
   - EgressはVPC内private subnet向けの`TCP 443`のみに限定し（`0.0.0.0/0`やVPC外CIDRは`terraform test`と`precondition`で拒否）、`AmazonSSMManagedInstanceCore`（`ssm:GetParameter*`を含む）を使わず`aws:SourceVpce`条件付きの最小権限Instance Profileを付与しています。次の段階でこの単一StateをNetworkとWorkloadへ無停止分割（`0 to destroy`）します。

## Repository Structure

```text
aegis-zero-trust-platform/
├── docs/
│   ├── threat-model.md               # MITRE ATT&CK (Containers & Cloud) 多層防御マトリクス
│   └── adr/                          # Architecture Decision Records (ADR-0001〜)
├── infra/
│   ├── modules/
│   │   ├── worm-audit-vault/         # 一方向暗号化 KMS + S3 Object Lock (WORM) + terraform test
│   │   ├── org-iam-guardrails/       # SCP + GitHub OIDC + 権限昇格防止 Boundary
│   │   └── workload-foundation/      # private VPC + PrivateLink SSM + IMDSv2 EC2 + scoped 443 egress
│   └── envs/
│       ├── security-audit/           # 監査専用アカウント (222222222222) ルート環境 & check アサーション
│       ├── org-governance/           # Workload ガバナンス & SCP 5,120B 上限 check
│       └── workload-platform/        # 単一State: private VPC + PrivateLink SSM + IMDSv2 EC2 baseline
└── internal/
    └── policy/                       # Go: リプレイ耐性 HMAC 検証 & Critical Namespace 誤隔離防止ガード
```

## Documentation & Design Records

- [Threat Model (MITRE ATT&CK Coverage Matrix)](docs/threat-model.md)
- [ADR-0001: マルチアカウント WORM 監査ログ隔離と「Pod を殺さない」自動ネットワーク隔離アーキテクチャ](docs/adr/0001-multi-account-worm-audit-and-no-kill-quarantine.md)
- [ADR-0002: Private Workload VPC and IMDSv2-only compute](docs/adr/0002-private-workload-vpc-and-imdsv2.md)
- [ADR-0003: PrivateLink SSM administration path, scoped VPC egress, and custom node IAM](docs/adr/0003-privatelink-ssm-admin-and-scoped-egress.md)
