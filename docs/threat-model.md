# Threat Model & MITRE ATT&CK Coverage Matrix

本ドキュメントは、`aegis-zero-trust-platform` における脅威モデリング（**Assumed Breach：侵入前提**）と、各攻撃フェーズに対する多層防御（Prevent / Contain / Detect / Respond）のマッピングを定義します。

---

## 1. 前提条件（Assumed Breach）と保護対象資産（Crown Jewels）

インターネット公開されるマイクロサービスにおいて、未知の脆弱性や依存ライブラリのゼロデイによって **「アプリケーション Pod 内で任意コード実行（RCE）や SSRF が発生する可能性はゼロにできない」** という前提に立ちます。

単一防御の突破を許容したうえで、攻撃者が最終目的を達成する前に封じ込めるべき **3つの最重要資産（Crown Jewels）** を以下に定めます。

1. **クラウド IAM 権限と他テナント／アカウントへの横展開経路**（EC2 IMDS クレデンシャル、過剰な ServiceAccount トークン、静的 IAM キー）
2. **ワーカーノードのホストカーネルおよび Kubernetes Control Plane**（`kube-apiserver`、`etcd`、`containerd.sock`）
3. **インシデント調査の根拠となる監査ログと揮発性フォレンジック証跡の完全性（Integrity）**

---

## 2. Trust Boundaries（信頼境界）

```mermaid
flowchart LR
    EXT["Untrusted Internet"] -->|TB-1: TLSv1.3 / Gateway API| POD["App Pod (Assumed Breach Zone)"]
    POD -.->|TB-2: Cilium eBPF & NetPol| IMDS["Cloud IMDS (169.254.169.254) / K8s API"]
    POD -.->|TB-3: PSA restricted / Seccomp / RO-RootFS| NODE["Worker Host Kernel & containerd"]
    FALCO["Falco + Go Quarantine Controller"] -->|TB-4: Cross-Account IAM & KMS| AUDIT["Security Audit Account (222222222222) S3 WORM"]
    FALCO -->|TB-5: Data-Plane PrivateLink + bedrockguard| BEDROCK["Amazon Bedrock Triage (Guardrails + Runbook KB)"]
    BEDROCK -->|Invocation Logging (KMS Encrypt-Only)| AUDIT
```

| 信頼境界 | 境界をまたぐ通信・操作 | 適用する主要セキュリティ制御 |
|---|---|---|
| **TB-1: Edge → Cluster** | 外部 HTTPS トラフィック | Gateway API TLS 終端、カナリア重み制御、最小公開ポート |
| **TB-2: Pod → Network / Cloud API** | Pod からの東西通信・外向き通信・IMDS / K8s API 呼び出し | Cilium `default-deny`、`169.254.169.254/32` 遮断、AWS IMDSv2（hop-limit 1）、`automountServiceAccountToken: false` |
| **TB-3: Container → Host Kernel** | システムコール・ファイルシステム・特権昇格試行 | PSA `restricted`、`runAsNonRoot`、`readOnlyRootFilesystem: true`、`capabilities.drop: ["ALL"]`、`seccompProfile: RuntimeDefault` |
| **TB-4: Workload → Security Audit** | 監査ログ・隔離時フォレンジック証跡の退避 | AWS マルチアカウント分離、S3 Object Lock (WORM)、クロスアカウント KMS（Confused Deputy 対策条件付き） |
| **TB-5: Triage → Amazon Bedrock** | 汚染された可能性のあるフォレンジックログの AI 解析・Runbook RAG 検索 | Data Plane 専用 PrivateLink（`bedrock-runtime` / `bedrock-agent-runtime` のみ公開）、`aws:SourceVpce`、`bedrock:GuardrailIdentifier` 固定バージョン強制、FM 投入前 PII トークナイゼーション、`guardContent` 分離、`streamProcessingMode: "sync"` |

---

## 3. MITRE ATT&CK (Containers & Cloud) 防御マトリクス

| ATT&CK ID | 脅威シナリオ | Prevent（事前阻止） | Contain（被害封じ込め） | Detect & Respond（検知・自動隔離・証跡保全） |
|---|---|---|---|---|
| **T1610 / T1525**<br>Deploy Container / Implant Image | GitHub Actions で `gosec` / `govulncheck` / Trivy 検査、**Cosign** `@sha256` 署名＆SPDX SBOM 検証、Go 製 **`supplychain-guard`** による SBOM 内シェル／パッケージマネージャ混入拒否。Kubernetes **`ValidatingAdmissionPolicy` (CEL)** で fully qualified digest 参照と Pod 実行制約を API Server 入口で拒否 | `aegis` Namespace の PSA `restricted` enforce。VAP は `hostNetwork` / `hostPID` / `hostIPC` / `hostPath`、root、特権昇格、capability 追加、read-write root filesystem を拒否 | Kubernetes Audit Log で拒否・変更イベントを記録 |
| **T1552.005 / T1528**<br>Cloud Instance Metadata API / Token Theft | SSRF 経由での EC2 IMDS クレデンシャル窃取、Pod 内 SA トークン悪用 | EC2 で IMDSv2 強制（`http_tokens = required`）、public IPなしのprivate subnet、encrypted root volume。Node IAM Role は `AmazonSSMManagedInstanceCore`（`ssm:GetParameter*` 含む）を排除した最小 Session Manager 権限に絞り `aws:SourceVpce` で VPC 外リプレイを拒否。Terraform negative testでIMDSv1設定とVPC外Egressを拒否。デフォルト SA の `automountServiceAccountToken: false` | Workload SG は inbound 0・outbound も VPC 内 PrivateLink SSM Endpoint 向け `TCP 443` のみに制限。**Cilium `CiliumNetworkPolicy` (`egressDeny`)** で `169.254.169.254/32` および `fd00:ec2::254/128` を明示拒否し、L7 HTTP ルール（未許可パス `403`）と Go 製 `netpolicy-guard` で加算 Allow バイパスを阻止 | kind + Cilium 実クラスタ CI で IMDS 遮断・横展開遮断・`quarantine=isolated` 無殺傷隔離（再起動 0 回・Service 自動ドレイン）を毎 PR 実証 |
| **T1059 / T1003**<br>Exec in Container / Credential Access | RCE によるシェル起動、`/etc/shadow` 等の機密ファイル読み取り、マルウェア設置 | Distroless ベースイメージ採用（シェル非同梱） | `readOnlyRootFilesystem: true` によりバイナリ設置・改ざんを阻止 | **Falco** がシェル起動・機密読取をミリ秒検知 → **Go 製 Quarantine Controller** が Pod を削除せず `quarantine=isolated` ラベルを付与し通信を即時遮断 |
| **T1611**<br>Escape to Host | 特権コンテナや `/dev/mem`・ランタイムソケット悪用によるホスト脱出 | `privileged: false`、`allowPrivilegeEscalation: false`、hostPath 禁止、`containerd.sock` `root:root` 権限固定 | 全 Linux Capabilities Drop ＋ `RuntimeDefault` Seccomp | Falco ルールで `/dev/mem` アクセスや異常 syscall を Critical 検知し即時ネットワーク隔離 |
| **T1070**<br>Indicator Removal | 侵入後に攻撃者が監査ログや Pod / EC2 痕跡を削除、または監視エージェントを停止して証拠隠滅を図る | Organizations **SCP** で CloudTrail / Config / GuardDuty 停止・ログ削除を禁止 | 侵害 Pod / EC2 を即 `delete` / `Terminate` せずラベル・SG 隔離するためメモリ・`/proc` 証跡が温存される | 隔離と同時にスナップショット JSON を別アカウント（`222222222222`）の **S3 Object Lock (WORM)** へ退避。エージェント生存監視は **`TreatMissingData: breaching`** でサイレント停止を即時検知（DOP Domain 4） |
| **T1078.004**<br>Cloud Accounts / Static Key & STS Session Abuse | CI/CD からの長期 IAM キー漏洩、発行済み STS 一時セッション悪用、クロスアカウント Confused Deputy、`.tfstate` 横断露出 | 静的 IAM キー完全廃止（GitHub Actions **OIDC Federation**）。State 間連携は `terraform_remote_state` を避け **SSM Parameter Store（`/aegis/workload/network/*`, `/aegis/genai/governance/*`）** の読み取りのみに最小化（DOP Domain 2） | IAM Role Permission Boundary ＋ KMS CMK Key Policy で `aws:SourceAccount` を強制。ロール侵害時は **`aws:TokenIssueTime` 条件付き明示的 `Deny`** で既存 STS トークンも即時失効（DOP Domain 5/6） | EventBridge イベント駆動監査（ポーリング廃止）＋ `terraform test` (`expect_failures`) ＆ CI 無停止分割（`0 to destroy`）検証によるポリシー逸脱ブロック |
| **AML.T0051 / OWASP LLM01, LLM02, LLM06, LLM08**<br>Indirect Prompt Injection / PII Leak / Excessive Agency / Cross-Tenant RAG | 攻撃者が HTTP ヘッダや標準出力ログにプロンプト攻撃を埋め込み、AI トリアージ経由で Guardrail 無効化・ノード停止・他テナント情報漏洩・PII 流出を誘発 | Go 製 **`bedrockguard`** が FM 呼び出し前に AWS キー・Bearer・PII を文脈維持トークナイズ（`[EMAIL-1]` 等）し、IAM `Condition` **`bedrock:GuardrailIdentifier`** で承認済み数値バージョン（`DRAFT` 禁止）と **Application Inference Profile ARN** を予防的強制。`cachePoint` 先頭への動的文字列混入や `pgvector` での非対応 `HYBRID` 指定を事前拒否 | ランタイム VPC には Bedrock 4 クライアント中 **Data Plane 2 種（`bedrock-runtime` / `bedrock-agent-runtime`）の PrivateLink のみ**を公開し Control Plane（`bedrock` / `bedrock-agent`）を遮断。外部証跡は `guardContent` で分離、RAG はサーバー側 `tenant_id` / `namespace` 事前フィルタを強制、認証スコープは `sessionAttributes`（Action Group 専用）に隔離し `streamProcessingMode: "sync"` で未検証チャンク漏出を阻止 | CloudTrail が記録しないプロンプト・応答全文を **Bedrock Model Invocation Logging** で別アカウント S3 WORM（`bedrock-invocations/*`）へ一方向暗号化保管（SCP で停止禁止）。**Contextual Grounding**（検索不足による安全な回答棄権 vs 生成ハルシネーションの切り分け）＋ **Automated Reasoning** 論理検証通過後も、状態変更操作は **`RETURN_CONTROL` 人間承認**を必須化 |

---

## 4. セキュリティ自動化の「悪用・誤爆（Self-Inflicted DoS）」とカオス検証（AWS DOP / FIS 原則）に対する脅威分析

自動隔離機構（SOAR / Auto-Remediation）やカナリアリリース・GameDay 障害注入・生成 AI エージェント連携を導入する際、**「攻撃者が偽のアラートや間接プロンプトインジェクションを送りつけて本番の正常 Pod やシステムコンポーネントをすべて隔離・破壊させ、サービス全断（DoS）を引き起こすリスク」** および **「検証実験や不良デプロイが本番 SLO を破壊するリスク」** が新たな攻撃面になります。

本プラットフォームでは、`internal/policy` および `internal/bedrockguard` パッケージ（Go）と運用パイプラインで以下の多層セーフティガードを強制します。

1. **定数時間 HMAC-SHA256 署名検証（`crypto/hmac.Equal`）**: 共有シークレットを知らない第三者や侵害済み一般 Pod からの偽装 Webhook を拒否し、タイミング攻撃を防止。
2. **タイムスタンプ・リプレイウィンドウ検査（±5分）**: 過去にキャプチャされた正規 Webhook ペイロードの再送（Replay Attack）を拒否。
3. **Blast-Radius Critical Namespace 保護リスト**: `kube-system`、`kube-public`、`kube-node-lease`、`cilium`、`falco`、`aegis-system`、`gatekeeper-system` に対する自動隔離をコードレベルでハードブロックし、クラスタ自身の自壊を防止（Critical アラート記録のみ実行）。
4. **AWS FIS 型 `Stop Condition`（安全停止条件）と Canary 自動ロールバック（DOP Domain 1 & 3）**: カナリアトラフィック移行時および GameDay 侵害・障害注入テスト実行時は常に SLO / 保護領域の健全性を監視し、停止条件（Stop Condition）に抵触した瞬間に実験中止・直前の正常リビジョンへ即時自動切り戻しを行う。
5. **エージェンティック AI の暴走遮断と人間承認ゲート（AWS AIP-C01 Domain 2 & 3 & 5）**: AI トリアージは `temperature: 0`・最大ツール反復回数制限・強制 `toolChoice` スキーマで決定論的に拘束し、Contextual Grounding / Automated Reasoning チェックを通過した場合でも STS セッション失効やカナリア切り戻し等の状態変更アクションは自律実行せず `RETURN_CONTROL`（人間による明示的承認）へ強制フォールバックさせる。
