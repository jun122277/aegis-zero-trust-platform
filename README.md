# Aegis Zero-Trust Platform

🇯🇵 日本語 | **[🇺🇸 English](README.en.md)**

[![CI Security & Go Verification](https://github.com/jun122277/aegis-zero-trust-platform/actions/workflows/ci.yml/badge.svg)](https://github.com/jun122277/aegis-zero-trust-platform/actions/workflows/ci.yml)
![Certified](https://img.shields.io/badge/Certified-AWS%20SAP%20%7C%20CKS%20%7C%20CKA-16a34a?logo=kubernetes&logoColor=white)
![Architecture Aligned](https://img.shields.io/badge/Architecture%20Aligned-AWS%20DOP--C02%20%26%20AIP--C01-FF9900?logo=amazonwebservices&logoColor=white)
![Go Version](https://img.shields.io/badge/Go-1.26+%20(0%20External%20Deps)-00ADD8?logo=go&logoColor=white)
![Terraform](https://img.shields.io/badge/Terraform-1.10+-844FBA?logo=terraform&logoColor=white)

**Multi-Account AWS Security & GenAI Governance × Zero-Destroy Terraform Operations × Hardened Kubernetes Runtime (CEL / Gateway API Canary / Cilium eBPF) & Pure-Go Quarantine / Bedrock Triage Controllers**  
*(保有資格: **AWS SAP / CKS / CKA** ｜ 設計準拠ドメイン: **AWS DOP-C02 / AIP-C01**)*

> **設計コンセプト**: 「構築して終わり」のインフラではなく、**MITRE ATT&CK（Containers & Cloud）および MITRE ATLAS / OWASP LLM** の脅威モデルを起点に、**事前防御（Shift-Left / CEL Admission / SCP & Data Perimeter / Bedrock Guardrails 強制）→ 疎結合・無停止な基盤運用（SSM Parameter Store 契約 / `0 to destroy` State 分割 / Gateway API 重み付きカナリア & Multi-Window SLO 自動切り戻し）→ 異常検知とフォレンジック証跡を消さない自動封じ込め＆ゼロトラスト生成 AI トリアージ（Falco + Go Quarantine Controller + Bedrock 4-Plane PrivateLink 分離 + PII 事前トークナイズ & Grounding 検証 + Cross-Account S3 WORM）** までを一気通貫でコード化・CI 自動実証するリポジトリです。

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

## Key Security, DevOps, SRE & GenAI Highlights

1. **Pod / EC2 を「Kill / Terminate」せず証跡を温存して即座に封じ込めるインシデント初動（CKS × Cilium eBPF/L7 × Go）**
   - 侵害された Pod や EC2 を即削除（`delete` / `Terminate`）すると、メモリや `/proc` 上の揮発性フォレンジック証跡が消滅し、ReplicaSet / ASG が同じ脆弱性を持つ代替機を再起動し続けるだけで侵入経路が特定できません。
   - 純粋 Go 製 **`quarantine-controller`**（`aegis` Namespace の `pods` に対する `get`/`patch` のみを持つ最小権限 RBAC・**`delete` 権限ゼロ**）は、定数時間 HMAC-SHA256 署名検証と `kube-system` 等の誤隔離防止ガードを通過後、対象 Pod に `security.aegis.io/quarantine=isolated` および `security.aegis.io/traffic=drained` ラベルを付与。**Cilium `CiliumNetworkPolicy`（`ingressDeny` / `egressDeny` + L7 Envoy HTTP `403` フィルタ + IMDS `169.254.169.254/32` 遮断）** と Service `EndpointSlice` ドレインが連動し、**コンテナ再起動 0 回のまま通信を完全遮断＆無停止フェイルオーバーする動作を CI 上の kind + Cilium 実クラスタで毎回実証**しています。あわせて `aws:TokenIssueTime` 明示的 `Deny` による既存 STS セッション即時失効ポリシーを生成し、WORM スプールへ保全します。
2. **Gateway API v1 重み付きカナリアと Multi-Window Burn-Rate / Heartbeat 欠損連動の自動切り戻し（CKA × SRE × DOP パターン）**
   - `Gateway`（TLSv1.3 終端・`allowedRoutes.namespaces.from: Same` による他 Namespace からのルート乗っ取り防止）と重み付き `HTTPRoute`（`90/10` 分割）を構成し、Go 製 **`canary-guard`** で非 HTTPS リスナーや初期カナリア重み上限超過（`> 25%`）を事前ブロックします。
   - Google SRE 式 **Multi-Window, Multi-Burn-Rate SLO**（`99.9%` 可用性目標に対する `14.4x` 急速消費・`6.0x` 持続消費）、エージェント無応答を正常扱いしない **`TreatMissingData: breaching` 相当の Heartbeat 欠損検知（`absent_over_time` / 90秒超過）**、およびランタイム隔離発火をトリガーとする **FIS 型 `StopCondition`** を評価し、異常時は Pod を消さずに `HTTPRoute` 重みを即座に **`100/0`（ゼロカナリア）** へ自動ロールバックすることを実クラスタ上で検証しています。
3. **ゼロトラスト生成 AI インシデントトリアージと Bedrock 4-Plane ガバナンス（AIP パターン × Go × Terraform）**
   - **4 種 PrivateLink の Data / Control Plane 分離**: Amazon Bedrock の 4 系統エンドポイントのうち、ランタイム VPC 層には実行系の **`bedrock-runtime`** と **`bedrock-agent-runtime`** のみを公開し、管理系の `bedrock` / `bedrock-agent` を `terraform test` レベルで排除して侵害ワークロードからの Guardrail 改ざんやログ停止を遮断します。
   - **予防的 IAM / SCP・FinOps・WORM 全文監査**: 生の基盤モデル ARN 直叩きや `DRAFT` ガードレール参照を禁止し、コスト配分タグ付きの **Application Inference Profile ARN** と `bedrock:GuardrailIdentifier`（承認済み数値バージョン固定）を IAM `Condition` で強制。CloudTrail には一切記録されないプロンプト・応答全文を **Bedrock Model Invocation Logging** で別アカウント S3 WORM（`bedrock-invocations/*`）へ一方向暗号化保管します。
   - **Go 製 `bedrockguard` による AI 特有攻撃の多層防御**: FM 投入前の文脈維持 PII・認証情報トークナイズ（`[EMAIL-1]` 等）、静的 Runbook プレフィックスへの動的時刻混入を拒否する **Prompt Caching（`cachePoint`）** 規律、間接プロンプトインジェクションを隔離検査する **`guardContent`** ラッピング、未検証チャンク漏出を防ぐ **`streamProcessingMode: "sync"`**、ベクトル DB 互換性検証付きサーバー側マルチテナント RAG 事前フィルタ（OpenSearch `HYBRID` vs `pgvector` `SEMANTIC`）、Action Group 専用の **`sessionAttributes`** 分離、**Contextual Grounding / Automated Reasoning** 検証、および状態変更アクションに対する **`RETURN_CONTROL` 人間承認ゲート**を実装しています。
4. **Workload アカウント侵害時にも証跡を消せないマルチアカウント WORM 監査隔離（AWS SAP）**
   - CloudTrail・Kubernetes Audit Log・隔離時のフォレンジック証跡・Bedrock Model Invocation Logs を `security-audit` アカウント（`222222222222`）の S3 Object Lock（COMPLIANCE モード WORM）＋クロスアカウント共有可能なカスタマーマネージド KMS キー（CMK：Confused Deputy 対策 `aws:SourceAccount` & `kms:Decrypt` 非付与の Encrypt-Only 制約付き）へ分離保管します。
5. **無停止 State 分割（`0 to destroy` 実証）と SSM Parameter Store 疎結合契約（Terraform × DOP パターン）**
   - 単一モノリス State で構築した稼働中リソース群を、`import` / `removed (destroy = false)` / `moved` ブロックを用いて **1リソースも破壊・再作成せず（`0 to destroy`・EC2 Instance ID 不変）** `workload-network` と `workload-platform` に分割し、その移行プロセス自体を毎回の CI（LocalStack Student）で自動証明しています。
   - State 間の値受け渡しには `Export`/`ImportValue`（強結合ロック）や `terraform_remote_state`（生 `.tfstate` 全体の S3 読み取り権限露出）を使わず、**SSM Parameter Store（`/aegis/workload/network/*`）** を契約インターフェースとして採用しています。
6. **閉域 PrivateLink SSM・Cosign SPDX SBOM 署名検証・Kubernetes CEL Admission（AWS SAP × CKS × CKA）**
   - Internet Gateway・NAT・inbound SSH（`22/tcp`）を一切持たない閉域 VPC 上で `AmazonSSMManagedInstanceCore`（過剰な `ssm:GetParameter*` 含む）を排除した最小権限 IAM ＋ `aws:SourceVpce` Data Perimeter を構成。
   - コンテナは Distroless non-root（`65532:65532`）でビルド後、`@sha256` ダイジェストへの **Sigstore Cosign** 署名＆SPDX SBOM アテステーション検証、Go 製 **`supplychain-guard`** によるシェル／`curl` 混入拒否に加え、クラスタ入口では外部 Webhook SPOF を持たない Kubernetes 標準 **`ValidatingAdmissionPolicy`（CEL）＋ PSA `restricted`** で違反 Pod を即時拒否します。

## Repository Structure

```text
aegis-zero-trust-platform/
├── .github/
│   ├── workflows/ci.yml              # Go SAST/Race + Cosign/SBOM + kind Cilium/Gateway/Quarantine + LocalStack CI
│   └── scripts/
│       ├── verify-cilium-zero-trust.sh        # kind K8s 1.32 + Cilium 1.16 + Gateway Canary Rollback + Go Quarantine E2E
│       ├── verify-container-supply-chain.sh   # CKS restricted 実動スモーク + Trivy + Cosign SBOM 署名実証
│       ├── verify-kubernetes-admission.sh     # kind K8s 1.32 上での CEL Admission & PSA 許可/拒否8件実証
│       ├── verify-scp-enforcement.sh          # Organizations メンバーアカウントでの SCP 許可/拒否実証
│       └── verify-zero-destroy-state-split.sh # モノリス→2 State 無停止分割 (0 destroy) & SSM 契約実証
├── apps/
│   ├── netprobe/Dockerfile               # Distroless non-root (65532:65532) ゼロシェル L7/IMDS/HMAC 検証プローブ
│   ├── order-api/Dockerfile              # Distroless non-root (65532:65532) マルチステージコンテナ定義
│   └── quarantine-controller/Dockerfile  # Distroless non-root (65532:65532) Go 自動隔離 & WORM 保全コントローラ
├── cmd/
│   ├── bedrock-triage-guard/         # Go: Bedrock トリアージ安全ポリシー & Grounding 検証 CLI
│   ├── canary-guard/                 # Go: Gateway API TLS/重み監査 & Multi-Window SLO/Heartbeat 自動切戻し CLI
│   ├── gameday-drill/                # Go: AWS FIS 型 StopCondition 連動 E2E Breach GameDay & MTTR SLA 検証 CLI
│   ├── netpolicy-guard/              # Go: Cilium L7 シャドウ化・隔離バイパス防止ネットワーク監査 CLI
│   ├── netprobe/                     # Go: Distroless Pod 内 E2E 通信・HMAC Webhook 署名検証バイナリ
│   ├── order-api/                    # Go: Order API エントリポイント & 内蔵 Distroless ヘルスチェック
│   ├── quarantine-controller/        # Go: Falco Webhook 署名検証・Singleflight バースト制御・無殺傷 Patch サーバ
│   ├── slsa-provenance-guard/        # Go: in-toto DSSEv1 PAE 署名検証 & SLSA v1.0 Provenance ダイジェスト束縛 CLI
│   ├── supplychain-guard/            # Go: @sha256 ダイジェスト固定 & SPDX SBOM 攻撃面ポリシー検証 CLI
│   ├── tfplan-guard/                 # Go: terraform show -json Zero-Destroy・WORM 保護・閉域/Bedrock VPCE 検査 CLI
│   └── worm-spool-replayer/          # Go: ローカル WORM Outbox の SHA-256 改ざん検査 & S3 Object Lock 再送 CLI
├── deploy/
│   ├── kubernetes/
│   │   ├── admission/                # Kubernetes ValidatingAdmissionPolicy (CEL) + PSA restricted & 検証 fixtures
│   │   ├── falco/                    # CKS カスタム Falco ランタイム検知ルール (T1059 / T1003 / T1611 / T1552.005)
│   │   ├── gateway/                  # Gateway API v1 TLSv1.3 Gateway + 90/10 Canary HTTPRoute & Drain Services
│   │   ├── network/                  # Cilium eBPF IMDS/Quarantine Deny + L7 HTTP Filter + Drain-aware Service
│   │   └── quarantine-controller/    # aegis-system 最小権限 RBAC (pods get/patch のみ・delete 不可) & Cilium 制御
│   └── observability/
│       └── prometheus-amp-slo-rules.yaml # Prometheus / AWS AMP 互換 Multi-Window SLO & Heartbeat 欠損アラートルール
├── docs/
│   ├── threat-model.md               # MITRE ATT&CK / ATLAS 多層防御マトリクス
│   └── adr/                          # Architecture Decision Records (ADR-0001〜0014)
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
    ├── canary/                       # Go: Gateway API 監査 & Multi-Window Burn-Rate / Heartbeat Rollback エンジン
    ├── gameday/                      # Go: FIS StopCondition 回路遮断 & 定量 MTTR / RPO=0 WORM / No-Kill 検証
    ├── netpolicy/                    # Go: 加算 Allow 隔離バイパス・L4/L7 シャドウ化・IMDS Deny 静的監査
    ├── orderapi/                     # Go: セキュア Order API (slog 機密マスク監査ログ / OpenMetrics / SSRF 防御)
    ├── policy/                       # Go: リプレイ耐性 HMAC 検証 & Critical Namespace 誤隔離防止ガード
    ├── quarantine/                   # Go: Projected SA TLS Pod Patcher / SigV4 S3 WORM / Singleflight & Outbox
    ├── slsa/                         # Go: DSSEv1 PAE (ECDSA/Ed25519) 検証 & SLSA v1.0 Provenance エンジン
    ├── supplychain/                  # Go: OCI @sha256 ダイジェスト検証 & SPDX-2.x SBOM 禁止パッケージ検査
    └── tfplan/                       # Go: Terraform Plan JSON Zero-Destroy・閉域境界・Bedrock VPCE・SCP 検査
```

## Documentation, Technical Articles & Design Records

- **Zenn 解説記事（連載）**:
  1. [【Terraform】AWS課金0円でマルチアカウントWORM監査隔離とDestroy 0のState分割をCIで自動証明する](https://zenn.dev/jun1222/articles/terraform-worm-audit-zero-destroy-ci)
  2. [【Kubernetes×Go】侵害Podをdeleteせず隔離する：CEL AdmissionとCilium L7無殺傷封じ込め](https://zenn.dev/jun1222/articles/k8s-cilium-no-kill-pod-quarantine-go)
- [Threat Model (MITRE ATT&CK / ATLAS Coverage Matrix)](docs/threat-model.md)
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
