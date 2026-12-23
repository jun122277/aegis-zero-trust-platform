# Aegis Zero-Trust Platform

[![CI Security & Go Verification](https://github.com/jun122277/aegis-zero-trust-platform/actions/workflows/ci.yml/badge.svg)](https://github.com/jun122277/aegis-zero-trust-platform/actions/workflows/ci.yml)
![AWS SAP & DOP](https://img.shields.io/badge/AWS-SAP%20%26%20DOP--C02-FF9900?logo=amazonwebservices&logoColor=white)
![Go Version](https://img.shields.io/badge/Go-1.26+-00ADD8?logo=go&logoColor=white)
![Terraform](https://img.shields.io/badge/Terraform-1.9+-844FBA?logo=terraform&logoColor=white)
![Kubernetes](https://img.shields.io/badge/Kubernetes-Zero--Trust%20(CKA%2FCKS)-326CE5?logo=kubernetes&logoColor=white)

**Multi-Account AWS Security & DevOps (SAP / DOP) × Zero-Destroy Terraform Operations × Hardened Kubernetes Runtime & Automated Go Quarantine Controller**

> **設計コンセプト**: 「構築して終わり」のインフラではなく、**MITRE ATT&CK（Containers & Cloud）** の脅威モデルを起点に、**事前防御（Shift-Left / Admission / SCP & Data Perimeter）→ 疎結合・無停止な基盤運用（SSM Parameter Store 契約 / `0 to destroy` State 分割 / Canary 自動切り戻し）→ 異常検知とフォレンジック証跡を消さない自動封じ込め（Falco + Go Quarantine Controller + Cross-Account S3 WORM + `aws:TokenIssueTime` セッション即時失効）** までを一気通貫でコード化・自動実証（FIS 型 Stop-Condition 付き GameDay）するリポジトリです。

---

## Architecture Overview

```mermaid
flowchart TB
    subgraph CI["1. Shift-Left Supply Chain & IaC Gates (GitHub Actions OIDC)"]
        GHA["gosec / govulncheck / Trivy Image / Cosign Attested SPDX SBOM"]
        TFT["terraform test (13 expect_failures) & Live 0-Destroy Split Proof"]
    end

    subgraph AWS["2. Multi-Account AWS Foundation (SAP × DOP-C02 / LocalStack Verified)"]
        subgraph WL["Workload Account (111111111111)"]
            NET["workload-network State: Private VPC + PrivateLink SSM (0 IGW/NAT)"]
            SSM["SSM Parameter Store Contract (/aegis/workload/network/*)"]
            CMP["workload-platform State: aws:SourceVpce IAM + IMDSv2 EC2"]
            NET -->|Publish IDs| SSM -->|Loose-Coupled Read| CMP
        end
        subgraph SEC["Security Audit Account (222222222222)"]
            WORM["S3 Object Lock (WORM) + Encrypt-Only Cross-Account KMS CMK"]
        end
    end

    subgraph K8S["3. Hardened Kubernetes Runtime & DOP Resilience"]
        ADM["ValidatingAdmissionPolicy (CEL) + PSA restricted"]
        GW["Gateway API Canary + Alarm-Driven Auto-Rollback"]
        CIL["Cilium L7 NetPol (default-deny + 169.254.169.254 block)"]
        FAL["Falco Runtime Detection + Heartbeat (TreatMissingData: breaching)"]
        QCTRL["Go Auto-Quarantine Controller (HMAC + No-Kill Label Patch)"]
    end

    CI -->|Keyless OIDC AssumeRole| AWS
    CMP -.->|Immutable Audit & Forensic JSON| WORM
    ADM --> GW --> CIL --> FAL
    FAL -->|Signed Webhook| QCTRL
    QCTRL -->|1. Patch quarantine=isolated & Drain Service| CIL
    QCTRL -->|2. Preserve Pod Forensics| WORM
```

## Key Security, DevOps & SRE Highlights

1. **Pod / EC2 を「Kill / Terminate」せず証跡を温存して即座に封じ込めるインシデント初動（CKS × AWS DOP Domain 5 × Go）**
   - 侵害された Pod や EC2 を即削除（`delete` / `Terminate`）すると、メモリや `/proc` 上の揮発性フォレンジック証跡が消滅し、ReplicaSet / ASG が同じ脆弱性を持つ代替機を再起動し続けるだけで侵入経路が特定できません。
   - Go 製 Quarantine Controller は、定数時間 HMAC-SHA256 署名検証と `kube-system` 等の誤隔離防止ガードを通過後、対象 Pod に `security.aegis.io/quarantine=isolated` ラベルを付与して Cilium NetworkPolicy で通信を遮断＆Service から切り離しつつ、別アカウントの WORM バケットへ証跡を即時退避します。さらに IAM 一時クレデンシャル漏洩時は `aws:TokenIssueTime` 条件付き明示的 `Deny` により発行済み STS セッションまで即時失効させる設計を採ります。
2. **Workload アカウント侵害時にも証跡を消せないマルチアカウント WORM 監査隔離（AWS SAP × DOP Domain 6）**
   - CloudTrail・Kubernetes Audit Log・隔離時のフォレンジック証跡を `security-audit` アカウント（`222222222222`）の S3 Object Lock（COMPLIANCE モード WORM）＋クロスアカウント共有可能なカスタマーマネージド KMS キー（CMK：Confused Deputy 対策 `aws:SourceAccount` & Encrypt-Only 制約付き）へ分離保管します。
3. **無停止 State 分割（`0 to destroy` 実証）と SSM Parameter Store 疎結合契約（Terraform Pro × AWS DOP Domain 2）**
   - 単一モノリス State で構築した稼働中リソース群を、`import` / `removed (destroy = false)` / `moved` ブロックを用いて **1リソースも破壊・再作成せず（`0 to destroy`・EC2 Instance ID 不変）** `workload-network` と `workload-platform` に分割し、その移行プロセス自体を毎回の CI（LocalStack Student）で自動証明しています。
   - State 間の値受け渡しには `Export`/`ImportValue`（強結合ロック）や `terraform_remote_state`（生 `.tfstate` 全体の S3 読み取り権限露出）を使わず、**SSM Parameter Store（`/aegis/workload/network/*`）** を契約インターフェースとする DOP ベストプラクティスを採用しています。
4. **閉域 PrivateLink SSM 管理経路と Data Perimeter（`aws:SourceVpce` / `aws:PrincipalAccount`）**
   - Internet Gateway・NAT・default route・inbound SSH（`22/tcp`）を一切持たない閉域 VPC 上に Session Manager 用 Interface VPC Endpoint（`ssm` / `ssmmessages` / `ec2messages`）を構成。
   - `ssm:GetParameter*` を含む AWS 管理ポリシー `AmazonSSMManagedInstanceCore` を排除し、Session Manager チャネル維持のみを許可したうえで `aws:SourceVpce` 条件により **VPC 外からの盗難 IMDSv2 トークン悪用（外部リプレイ）を拒否**しています。
5. **Cosign 署名・SPDX SBOM 攻撃面ポリシー強制とイベント駆動レジリエンス（CKS × AWS DOP）**
   - コンテナビルド後に `--read-only --cap-drop=ALL --security-opt=no-new-privileges` で実動スモーク検証を行い、Trivy でイメージ CVE 検査と `SPDX-2.3` SBOM 生成を実施。不変の `@sha256` ダイジェストに対して **Sigstore Cosign** で署名および in-toto SPDX アテステーションを付与し、自作 Go 製 **`supplychain-guard`** が検証済みアテステーションから直接 SBOM を検査してシェルやパッケージマネージャ混入（`T1059`）および `:latest` タグを拒否します。
   - 監視・運用面ではエージェント無力化を検知するハートビート監視（`TreatMissingData: breaching`）・Composite Alarm 設計、Gateway API カナリア自動ロールバック、AWS FIS の `Stop Condition` 思想を取り入れた安全停止機能付き Breach GameDay を統合しています。

## Repository Structure

```text
aegis-zero-trust-platform/
├── .github/
│   ├── workflows/ci.yml              # Go SAST/Race + Cosign/SBOM Supply-Chain + LocalStack 0-Destroy CI
│   └── scripts/
│       ├── verify-container-supply-chain.sh  # CKS restricted 実動スモーク + Trivy + Cosign SBOM 署名実証
│       ├── verify-scp-enforcement.sh         # Organizations メンバーアカウントでの SCP 許可/拒否実証
│       └── verify-zero-destroy-state-split.sh # モノリス→2 State 無停止分割 (0 destroy) & SSM 契約実証
├── apps/
│   └── order-api/Dockerfile          # Distroless non-root (65532:65532) マルチステージコンテナ定義
├── cmd/
│   ├── order-api/                    # Go: Order API エントリポイント & 内蔵 Distroless ヘルスチェック
│   └── supplychain-guard/            # Go: @sha256 ダイジェスト固定 & SPDX SBOM 攻撃面ポリシー検証 CLI
├── docs/
│   ├── threat-model.md               # MITRE ATT&CK × AWS SAP/DOP × CKS 多層防御マトリクス
│   └── adr/                          # Architecture Decision Records (ADR-0001〜0005)
├── infra/
│   ├── modules/
│   │   ├── worm-audit-vault/         # 一方向暗号化 KMS CMK + S3 Object Lock (WORM) + terraform test
│   │   ├── org-iam-guardrails/       # SCP (5,120B 検証) + GitHub OIDC + 権限昇格防止 Boundary
│   │   ├── workload-network/         # 閉域 VPC + PrivateLink SSM + SSM Parameter Store 契約公開
│   │   └── workload-compute/         # aws:SourceVpce 最小権限 Node IAM + 専用 ENI + IMDSv2 EC2
│   └── envs/
│       ├── security-audit/           # 監査専用アカウント (222222222222) ルート環境 & check アサーション
│       ├── org-governance/           # Workload ガバナンス & SCP / Boundary check
│       ├── workload-network/         # 分割後 Network State (imports.tf による無停止取り込み対応)
│       └── workload-platform/        # 分割後 Compute State (SSM 契約参照 & migrations.tf 無停止分割)
└── internal/
    ├── orderapi/                     # Go: セキュア Order API (slog 機密マスク監査ログ / OpenMetrics / SSRF 防御)
    ├── policy/                       # Go: リプレイ耐性 HMAC 検証 & Critical Namespace 誤隔離防止ガード
    └── supplychain/                  # Go: OCI @sha256 ダイジェスト検証 & SPDX-2.x SBOM 禁止パッケージ検査
```

## Documentation & Design Records

- [ADR-0006: Kubernetes native CEL admission guardrails and webhook availability tradeoffs](docs/adr/0006-kubernetes-native-admission-policy.md)
- [Threat Model (MITRE ATT&CK & AWS DOP Operational Coverage Matrix)](docs/threat-model.md)
- [ADR-0001: マルチアカウント WORM 監査ログ隔離と「Pod を殺さない」自動ネットワーク隔離アーキテクチャ](docs/adr/0001-multi-account-worm-audit-and-no-kill-quarantine.md)
- [ADR-0002: Private Workload VPC and IMDSv2-only compute](docs/adr/0002-private-workload-vpc-and-imdsv2.md)
- [ADR-0003: PrivateLink SSM administration path, scoped VPC egress, and custom node IAM](docs/adr/0003-privatelink-ssm-admin-and-scoped-egress.md)
- [ADR-0004: Zero-destroy Network/Compute state split and SSM Parameter Store loose-coupling contract](docs/adr/0004-zero-destroy-state-split-and-ssm-parameter-contract.md)
- [ADR-0005: Portable OpenMetrics/PromQL in CI and ADOT → AMP/AMG production observability](docs/adr/0005-openmetrics-ci-and-amp-amg-production-observability.md)
