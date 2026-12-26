# Aegis Zero-Trust Platform

[![CI Security & Go Verification](https://github.com/jun122277/aegis-zero-trust-platform/actions/workflows/ci.yml/badge.svg)](https://github.com/jun122277/aegis-zero-trust-platform/actions/workflows/ci.yml)
![AWS SAP, DOP & AIP-C01](https://img.shields.io/badge/AWS-SAP%20%7C%20DOP--C02%20%7C%20AIP--C01-FF9900?logo=amazonwebservices&logoColor=white)
![Go Version](https://img.shields.io/badge/Go-1.26+-00ADD8?logo=go&logoColor=white)
![Terraform](https://img.shields.io/badge/Terraform-1.9+-844FBA?logo=terraform&logoColor=white)
![Kubernetes](https://img.shields.io/badge/Kubernetes-Zero--Trust%20(CKA%2FCKS)-326CE5?logo=kubernetes&logoColor=white)

**Multi-Account AWS Security, DevOps & GenAI Governance (SAP / DOP-C02 / AIP-C01) × Zero-Destroy Terraform Operations × Hardened Kubernetes Runtime & Go Quarantine / Bedrock Triage Controllers**

> **設計コンセプト**: 「構築して終わり」のインフラではなく、**MITRE ATT&CK（Containers & Cloud）および MITRE ATLAS / OWASP LLM** の脅威モデルを起点に、**事前防御（Shift-Left / CEL Admission / SCP & Data Perimeter / Bedrock Guardrails 強制）→ 疎結合・無停止な基盤運用（SSM Parameter Store 契約 / `0 to destroy` State 分割 / Application Inference Profile FinOps）→ 異常検知とフォレンジック証跡を消さない自動封じ込め＆ゼロトラスト生成 AI トリアージ（Falco + Go Quarantine Controller + Bedrock 4-Plane PrivateLink 分離 + PII 事前トークナイズ & Grounding 検証 + Cross-Account S3 WORM）** までを一気通貫でコード化・CI 自動実証するリポジトリです。

---

## Architecture Overview

```mermaid
flowchart TB
    subgraph CI["1. Shift-Left Supply Chain, IaC & GenAI Policy Gates (GitHub Actions OIDC)"]
        GHA["gosec / govulncheck / Trivy / Cosign SPDX SBOM / bedrock-triage-guard / netpolicy-guard"]
        TFT["terraform test (27 runs / 18 expect_failures) & Live 0-Destroy Split Proof"]
    end

    subgraph AWS["2. Multi-Account AWS & Bedrock Foundation (SAP × DOP-C02 × AIP-C01 / LocalStack Verified)"]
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

    subgraph K8S["3. Hardened Kubernetes Runtime, DOP Resilience & AIP-C01 Triage"]
        ADM["ValidatingAdmissionPolicy (CEL) + PSA restricted"]
        GW["Gateway API Canary + Alarm-Driven Auto-Rollback"]
        CIL["Cilium L7 NetPol (default-deny + 169.254.169.254 block)"]
        FAL["Falco Runtime Detection + Heartbeat (TreatMissingData: breaching)"]
        QCTRL["Go Auto-Quarantine Controller (HMAC + No-Kill Label Patch)"]
        AIGUARD["Go Bedrock Triage Guard (Pre-FM PII Redact + cachePoint + guardContent)"]
    end

    CI -->|Keyless OIDC AssumeRole| AWS
    CMP -.->|Immutable Audit & Forensic JSON| WORM
    ADM --> GW --> CIL --> FAL
    FAL -->|Signed Webhook| QCTRL
    QCTRL -->|1. Patch quarantine=isolated & Drain Service| CIL
    QCTRL -->|2. Preserve Pod Forensics| WORM
    QCTRL -->|3. Sanitized Evidence| AIGUARD
    AIGUARD -->|bedrock-runtime / bedrock-agent-runtime VPCE| GEN
    GEN -.->|Bedrock Model Invocation Logging (Full Prompt/Completion WORM)| WORM
```

## Key Security, DevOps, SRE & GenAI Highlights

1. **Pod / EC2 を「Kill / Terminate」せず証跡を温存して即座に封じ込めるインシデント初動（CKS × Cilium eBPF/L7 × AWS DOP Domain 5 × Go）**
   - 侵害された Pod や EC2 を即削除（`delete` / `Terminate`）すると、メモリや `/proc` 上の揮発性フォレンジック証跡が消滅し、ReplicaSet / ASG が同じ脆弱性を持つ代替機を再起動し続けるだけで侵入経路が特定できません。
   - Go 製 Quarantine Controller は、定数時間 HMAC-SHA256 署名検証と `kube-system` 等の誤隔離防止ガードを通過後、対象 Pod に `security.aegis.io/quarantine=isolated` および `security.aegis.io/traffic=drained` ラベルを付与。**Cilium `CiliumNetworkPolicy`（`ingressDeny` / `egressDeny` + L7 Envoy HTTP フィルタ + IMDS `169.254.169.254/32` & `fd00:ec2::254/128` 遮断）** と Service `EndpointSlice` ドレインが連動し、**コンテナ再起動 0 回のまま通信を完全遮断＆無停止フェイルオーバーする動作を CI 上の kind + Cilium 実クラスタで毎回実証**しています。さらに Go 製 **`netpolicy-guard`** が「K8s 標準 NetworkPolicy の加算 Allow による隔離バイパス」や「L4 ルール混在による Cilium L7 無効化」を機械的に拒否します。
2. **ゼロトラスト生成 AI インシデントトリアージと Bedrock 4-Plane ガバナンス（AWS AIP-C01 Domains 1–5 × Go × Terraform）**
   - **4 種 PrivateLink の Data / Control Plane 分離**: Amazon Bedrock の 4 系統エンドポイントのうち、ランタイム VPC 層には実行系の **`bedrock-runtime`** と **`bedrock-agent-runtime`** のみを公開し、管理系の `bedrock` / `bedrock-agent` を `terraform test` レベルで排除して侵害ワークロードからの Guardrail 改ざんやログ停止を遮断します。
   - **予防的 IAM / SCP・FinOps・WORM 全文監査**: 生の基盤モデル ARN 直叩きや `DRAFT` ガードレール参照を禁止し、コスト配分タグ付きの **Application Inference Profile ARN** と `bedrock:GuardrailIdentifier`（承認済み数値バージョン固定）を IAM `Condition` で強制。CloudTrail には一切記録されないプロンプト・応答全文を **Bedrock Model Invocation Logging** で別アカウント S3 WORM（`bedrock-invocations/*`）へ一方向暗号化保管します。
   - **Go 製 `bedrockguard` による AI 特有攻撃の多層防御**: FM 投入前の文脈維持 PII・認証情報トークナイズ（`[EMAIL-1]` 等）、静的 Runbook プレフィックスへの動的時刻混入を拒否する **Prompt Caching（`cachePoint`）** 規律、間接プロンプトインジェクションを隔離検査する **`guardContent`** ラッピング、未検証チャンク漏出を防ぐ **`streamProcessingMode: "sync"`**、ベクトル DB 互換性検証付きサーバー側マルチテナント RAG 事前フィルタ（OpenSearch `HYBRID` vs `pgvector` `SEMANTIC`）、Action Group 専用の **`sessionAttributes`** と `promptSessionAttributes` の厳格分離、**Contextual Grounding**（検索不足による安全な回答棄権 vs 生成層ハルシネーション診断）・**Automated Reasoning** 検証、および状態変更アクションに対する **`RETURN_CONTROL` 人間承認ゲート**を実装しています。
3. **Workload アカウント侵害時にも証跡を消せないマルチアカウント WORM 監査隔離（AWS SAP × DOP Domain 6 × AIP Domain 3）**
   - CloudTrail・Kubernetes Audit Log・隔離時のフォレンジック証跡・Bedrock Model Invocation Logs を `security-audit` アカウント（`222222222222`）の S3 Object Lock（COMPLIANCE モード WORM）＋クロスアカウント共有可能なカスタマーマネージド KMS キー（CMK：Confused Deputy 対策 `aws:SourceAccount` & Encrypt-Only 制約付き）へ分離保管します。
4. **無停止 State 分割（`0 to destroy` 実証）と SSM Parameter Store 疎結合契約（Terraform Pro × AWS DOP Domain 2）**
   - 単一モノリス State で構築した稼働中リソース群を、`import` / `removed (destroy = false)` / `moved` ブロックを用いて **1リソースも破壊・再作成せず（`0 to destroy`・EC2 Instance ID 不変）** `workload-network` と `workload-platform` に分割し、その移行プロセス自体を毎回の CI（LocalStack Student）で自動証明しています。
   - State 間の値受け渡しには `Export`/`ImportValue`（強結合ロック）や `terraform_remote_state`（生 `.tfstate` 全体の S3 読み取り権限露出）を使わず、**SSM Parameter Store（`/aegis/workload/network/*`）** を契約インターフェースとして採用し、`genai-governance` State もこの SSM 契約経由で既存 VPC へ無修正プラグインしています。
5. **閉域 PrivateLink SSM 管理経路と Data Perimeter（`aws:SourceVpce` / `aws:PrincipalAccount`）**
   - Internet Gateway・NAT・default route・inbound SSH（`22/tcp`）を一切持たない閉域 VPC 上に Session Manager 用 Interface VPC Endpoint（`ssm` / `ssmmessages` / `ec2messages`）を構成。
   - `ssm:GetParameter*` を含む AWS 管理ポリシー `AmazonSSMManagedInstanceCore` を排除し、Session Manager チャネル維持のみを許可したうえで `aws:SourceVpce` 条件により **VPC 外からの盗難 IMDSv2 トークン悪用（外部リプレイ）を拒否**しています。
6. **Cosign 署名・SPDX SBOM・Kubernetes CEL Admission とイベント駆動レジリエンス（CKS × CKA × AWS DOP）**
   - コンテナビルド後に `--read-only --cap-drop=ALL --security-opt=no-new-privileges` で実動スモーク検証を行い、Trivy でイメージ CVE 検査と `SPDX-2.3` SBOM 生成を実施。`@sha256` ダイジェストへの **Sigstore Cosign** 署名＆SPDX アテステーション検証、自作 Go 製 **`supplychain-guard`** によるシェル／パッケージマネージャ混入拒否に加え、クラスタ入口では外部 Webhook 障害点を持たない Kubernetes 標準 **`ValidatingAdmissionPolicy`（CEL）＋ PSA `restricted`** で違反 Pod を API Server 層で即時拒否します。

## Repository Structure

```text
aegis-zero-trust-platform/
├── .github/
│   ├── workflows/ci.yml              # Go SAST/Race + Cosign/SBOM + kind Cilium L7/Quarantine + LocalStack CI
│   └── scripts/
│       ├── verify-cilium-zero-trust.sh        # kind K8s 1.32 + Cilium 1.16 L7 (403) / IMDS遮断 / 無殺傷隔離実証
│       ├── verify-container-supply-chain.sh   # CKS restricted 実動スモーク + Trivy + Cosign SBOM 署名実証
│       ├── verify-kubernetes-admission.sh     # kind K8s 1.32 上での CEL Admission & PSA 許可/拒否8件実証
│       ├── verify-scp-enforcement.sh          # Organizations メンバーアカウントでの SCP 許可/拒否実証
│       └── verify-zero-destroy-state-split.sh # モノリス→2 State 無停止分割 (0 destroy) & SSM 契約実証
├── apps/
│   ├── netprobe/Dockerfile               # Distroless non-root (65532:65532) ゼロシェル L7/IMDS/HMAC 検証プローブ
│   ├── order-api/Dockerfile              # Distroless non-root (65532:65532) マルチステージコンテナ定義
│   └── quarantine-controller/Dockerfile  # Distroless non-root (65532:65532) Go 自動隔離 & WORM 保全コントローラ
├── cmd/
│   ├── bedrock-triage-guard/         # Go: AWS AIP-C01 Bedrock トリアージ安全ポリシー & Grounding 検証 CLI
│   ├── netpolicy-guard/              # Go: Cilium L7 シャドウ化・隔離バイパス防止ネットワーク監査 CLI
│   ├── netprobe/                     # Go: Distroless Pod 内 E2E 通信・HMAC Webhook 署名検証バイナリ
│   ├── order-api/                    # Go: Order API エントリポイント & 内蔵 Distroless ヘルスチェック
│   ├── quarantine-controller/        # Go: Falco Webhook 署名検証・Projected SA 無殺傷 Patch・WORM 保全サーバ
│   └── supplychain-guard/            # Go: @sha256 ダイジェスト固定 & SPDX SBOM 攻撃面ポリシー検証 CLI
├── deploy/
│   └── kubernetes/
│       ├── admission/                # Kubernetes ValidatingAdmissionPolicy (CEL) + PSA restricted & 検証 fixtures
│       ├── falco/                    # CKS カスタム Falco ランタイム検知ルール (T1059 / T1003 / T1611 / T1552.005)
│       ├── network/                  # Cilium eBPF IMDS/Quarantine Deny + L7 HTTP Filter + Drain-aware Service
│       └── quarantine-controller/    # aegis-system 最小権限 RBAC (pods get/patch のみ・delete 不可) & Cilium 制御
├── docs/
│   ├── threat-model.md               # MITRE ATT&CK / ATLAS × AWS SAP/DOP/AIP × CKS 多層防御マトリクス
│   └── adr/                          # Architecture Decision Records (ADR-0001〜0009)
├── infra/
│   ├── modules/
│   │   ├── worm-audit-vault/         # 一方向暗号化 KMS CMK + S3 Object Lock (WORM: Forensics & Bedrock Logs)
│   │   ├── org-iam-guardrails/       # SCP (5,120B 検証・Bedrock ログ/Guardrail 保護) + OIDC + Boundary
│   │   ├── workload-network/         # 閉域 VPC + PrivateLink SSM + SSM Parameter Store 契約公開
│   │   ├── workload-compute/         # aws:SourceVpce 最小権限 Node IAM + 専用 ENI + IMDSv2 EC2
│   │   └── genai-bedrock-governance/ # Bedrock Data-Plane PrivateLink + Guardrail 固定 IAM + SSM 契約
│   └── envs/
│       ├── security-audit/           # 監査専用アカウント (222222222222) ルート環境 & check アサーション
│       ├── org-governance/           # Workload ガバナンス & SCP / Boundary check
│       ├── workload-network/         # 分割後 Network State (imports.tf による無停止取り込み対応)
│       ├── workload-platform/        # 分割後 Compute State (SSM 契約参照 & migrations.tf 無停止分割)
│       └── genai-governance/         # Bedrock GenAI 統制 State (SSM 契約経由で Workload VPC へ疎結合接続)
└── internal/
    ├── bedrockguard/                 # Go: PII 事前トークナイズ / cachePoint / guardContent / RAG & Grounding 検証
    ├── netpolicy/                    # Go: 加算 Allow 隔離バイパス・L4/L7 シャドウ化・IMDS Deny 静的監査
    ├── orderapi/                     # Go: セキュア Order API (slog 機密マスク監査ログ / OpenMetrics / SSRF 防御)
    ├── policy/                       # Go: リプレイ耐性 HMAC 検証 & Critical Namespace 誤隔離防止ガード
    ├── quarantine/                   # Go: Projected SA TLS Pod Patcher / SigV4 S3 WORM / STS TokenIssueTime 失効
    └── supplychain/                  # Go: OCI @sha256 ダイジェスト検証 & SPDX-2.x SBOM 禁止パッケージ検査
```

## Documentation & Design Records

- [ADR-0009: Pure-Go Falco Auto-Quarantine Controller, Least-Privilege No-Delete RBAC, and Fail-Safe WORM Forensics](docs/adr/0009-go-quarantine-controller-least-privilege-rbac-and-worm-forensics.md)
- [ADR-0008: Cilium eBPF/L7 zero-trust network policies, explicit IMDS egress deny, and no-kill label quarantine](docs/adr/0008-cilium-ebpf-l7-zero-trust-and-no-kill-quarantine.md)
- [ADR-0007: Zero-Trust Amazon Bedrock incident triage, 4-plane PrivateLink separation, and AIP-C01 guardrails](docs/adr/0007-bedrock-genai-privatelink-guardrails-and-triage.md)
- [ADR-0006: Kubernetes native CEL admission guardrails and webhook availability tradeoffs](docs/adr/0006-kubernetes-native-admission-policy.md)
- [Threat Model (MITRE ATT&CK / ATLAS & AWS SAP / DOP / AIP-C01 Coverage Matrix)](docs/threat-model.md)
- [ADR-0001: マルチアカウント WORM 監査ログ隔離と「Pod を殺さない」自動ネットワーク隔離アーキテクチャ](docs/adr/0001-multi-account-worm-audit-and-no-kill-quarantine.md)
- [ADR-0002: Private Workload VPC and IMDSv2-only compute](docs/adr/0002-private-workload-vpc-and-imdsv2.md)
- [ADR-0003: PrivateLink SSM administration path, scoped VPC egress, and custom node IAM](docs/adr/0003-privatelink-ssm-admin-and-scoped-egress.md)
- [ADR-0004: Zero-destroy Network/Compute state split and SSM Parameter Store loose-coupling contract](docs/adr/0004-zero-destroy-state-split-and-ssm-parameter-contract.md)
- [ADR-0005: Portable OpenMetrics/PromQL in CI and ADOT → AMP/AMG production observability](docs/adr/0005-openmetrics-ci-and-amp-amg-production-observability.md)
