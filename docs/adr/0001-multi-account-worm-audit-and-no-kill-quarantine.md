# ADR-0001: マルチアカウント WORM 監査ログ隔離と「Pod を殺さない」自動ネットワーク隔離アーキテクチャ

- **Status**: Accepted
- **Date**: 2026-12-16
- **Deciders**: Platform & Cloud Security Engineering (`jun122277`)
- **Technical Domain**: AWS SAP (Multi-Account Security) / CKS & CKA (Runtime Incident Response) / Go Controller Design

---

## 1. Context & Problem Statement

クラウドネイティブ環境におけるインシデント対応では、以下の **2つの相反する課題** が頻繁に発生する。

1. **ワークロード環境侵害時のログ改ざんリスク**:
   単一 AWS アカウント内に本番ワークロードと監査ログ保管庫（S3）が同居していると、万が一 IAM 権限昇格や管理ロール奪取が発生した際、攻撃者に CloudTrail やコンテナフォレンジック証跡まで削除・改ざんされる（MITRE ATT&CK `T1070`）。
2. **ランタイム検知後の「即 Pod 削除」によるフォレンジック証跡の喪失**:
   Falco 等でコンテナ内の不審挙動（シェル起動、`/etc/shadow` 読取等）を検知した際、単純に `kubectl delete pod` を自動実行すると、攻撃プロセスのメモリ空間・`/proc/<pid>`・確立済みソケット・一時ファイル等の揮発性証跡が即座に消滅する。さらに Deployment 配下では新しい Pod が同じ脆弱性を抱えたまま再起動するだけで、根本原因（侵入経路）が特定できない。

一方で、不審な Pod をそのまま放置すれば C2 通信やクラスタ内横展開（Lateral Movement）が進行し、また誤検知や偽装アラートでシステム Pod まで隔離してしまえば大規模障害（自己 DoS）につながる。

---

## 2. Decision Drivers

- **Forensic Integrity（証跡完全性）**: Workload アカウントが完全侵害されても監査証跡が削除不能であること、および侵害コンテナの揮発性状態を調査可能に保つこと。
- **Immediate Containment & Zero User Downtime（即時封じ込めとサービス継続の両立）**: 数秒以内に攻撃通信を遮断しつつ、正常なユーザーリクエストが隔離 Pod に吸い込まれないこと。
- **Blast-Radius Safety（誤爆・悪用耐性）**: 偽装 Webhook や Falco ルール誤検知によって Control Plane / CNI / 監視基盤が自壊しないこと。
- **Zero-Cost Reproducibility（再現コスト ¥0）**: 本番 AWS と同一の純粋な Terraform HCL でありながら、LocalStack マルチアカウント＋Kind 上で毎日 CI 自動検証できること。

---

## 3. Considered Options & Decisions

### 決定 A：監査ログ・フォレンジック証跡の保管先

| 選択肢 | 評価 | 採否 |
|---|---|---|
| 同一 AWS アカウント内の専用 S3 バケット（バケットポリシー制限のみ） | アカウント内の強権限ロール奪取時にポリシー変更や削除を防ぎきれない | 不採用 |
| **独立した `security-audit` AWS アカウント（`222222222222`）＋ S3 Object Lock (WORM) ＋ Cross-Account KMS CMK** | `workload` アカウント（`111111111111`）の管理者権限でも保持期間内のオブジェクト削除・上書きが不可能。KMS キーポリシーで `aws:SourceAccount` を絞り Confused Deputy も防止できる | **採用** |

### 決定 B：Falco Critical/Warning 検知時の自動レスポンス方式

| 選択肢 | 評価 | 採否 |
|---|---|---|
| Slack / PagerDuty 通知のみ（手動対応） | 深夜休日の初動が数十分遅れ、IMDS 探索やデータ持ち出しが完了してしまう | 不採用 |
| 対象 Pod の即時削除（`DeletePod`） | 揮発性フォレンジック証跡が消滅し、RCE の侵入経路特定が不可能になる | 不採用 |
| **Go 製 Quarantine Controller による「ラベル隔離（No-Kill Isolation）」＋ Service 切り離し ＋ S3 WORM 証跡退避** | ① `security.aegis.io/quarantine=isolated` ラベルを付与し高優先度 Cilium NetworkPolicy で Ingress/Egress を完全遮断。<br>② 同時に Service セレクタ用ラベルを退避させることで、ユーザー通信から即座に外しつつ **ReplicaSet に正常な代替 Pod を自動補充させる**。<br>③ 隔離された Pod は「通信不能な生きた標本」としてノード上に残り、`crictl` / `strace` 調査が可能。同時に Pod 状態 JSON を `security-audit` アカウントの WORM バケットへ保存する | **採用** |

### 決定 C：Webhook 認証と誤爆防止ガードレール

- Webhook 受信時は **定数時間 HMAC-SHA256 検証** と **±5分のタイムスタンプ検証** を必須とし、偽装・リプレイ攻撃を排除する。
- `kube-system`、`cilium`、`falco`、`aegis-system` 等のシステム Namespace は Go コード内のイミュータブルな保護セット（`internal/policy`）でハードブロックし、万が一システム Pod でアラートが発火しても自動通信遮断は行わず `EscalateOnly`（証跡記録と即時エスカレーション）に倒す。

---

## 4. Consequences

### Positive
- **セキュリティと SRE の両立**: 侵害 Pod の通信を秒単位で封じ込めながら、ReplicaSet による正常 Pod 補充でサービス SLO を維持し、かつメモリ・プロセス証跡を100%温存できる。
- **面接・監査での説明可能性**: AWS Well-Architected Framework（Security Pillar）のマルチアカウントログ隔離ベストプラクティスと合致し、LocalStack のマルチアカウント機能でローカル／CI 上でも完全再現できる。

### Negative & Mitigations
- **隔離された標本 Pod がノードリソース（メモリ/CPU）を占有し続けるリスク**:
  - *対策*: 隔離ラベル付与時にアノテーション `security.aegis.io/quarantined-at`（RFC3339 タイムスタンプ）を記録し、Runbook に基づくフォレンジック取得完了後（または最大 TTL 経過・隔離 Pod 上限超過時）にクリーンアップする運用ルールを設ける。
