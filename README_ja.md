<p align="center">
  <a href="README.md">English</a> |
  <a href="README_cn.md">简体中文</a> |
  <a href="README_hk.md">繁體中文 (香港)</a> |
  <a href="README_tw.md">繁體中文 (台灣)</a> |
  <a href="README_fr.md">Français</a> |
  <b>日本語</b> |
  <a href="README_ko.md">한국어</a> |
  <a href="README_es.md">Español</a>
</p>

# OpAudit (`op-audit`) — クロスプラットフォーム・カーネル運用監査 & ゼロトラスト踏み台システム

約 **22 MB の単一静的バイナリ**（`CGO_ENABLED=0`、React 管理画面を内蔵）で、**Linux** および **FreeBSD / OpenBSD / NetBSD**（管理サーバー・ホスト Agent 双方）にてネイティブ動作。Docker・Python・Redis などの外部依存は不要です。

> 全46章の運用・構築・`rules.yaml` リファレンス：[docs/GUIDE.md](docs/GUIDE.md) · [docs/GUIDE.html](docs/GUIDE.html) · [docs/GUIDE.pdf](docs/GUIDE.pdf)

---

## 1. 主な機能（要点）

### 1.1 カーネル層バイパス防止 & クロスプラットフォーム `HostSensor`
- **Linux（`eBPF CO-RE + BPF LSM`）**：実行前同期 `-EPERM` 遮断（`lsm/bprm_check_security`）、VFS 重要ファイル保護（`file_open`・`path_unlink`/`rmdir`・`inode_rename`）、カーネル TTY 録画（`fentry/pty_write`・`tty_do_resize`）、ダブルバッファ BPF Map 無停止ホットリロード。踏み台を経由しない直接 SSH やリバースシェルも漏れなく遮断・録画。
- **FreeBSD / OpenBSD / NetBSD（純 Go・`.ko` カーネルモジュール不要）**：
  - **L1（全 BSD 共通）**：NAT 越えリバース SSH トンネル（`yamux`/WebSocket）、`sshd ForceCommand` PTY ラッパーによる実行前同期遮断（終了コード `126`）＋ `SO_PEERCRED`/`LOCAL_PEERCRED` 検証済み Unix ブリッジ、インジェクション耐性のある `pf(4)` 踏み台限定ルール生成。
  - **L2（FreeBSD 高度監査）**：純 Go OpenBSM パーサーによる `/dev/auditpipe` リアルタイム監視（`execve`・VFS・任意 `SIGKILL`）および `snp(4)` カーネル TTY 録画。

### 1.2 BSD / Linux ネイティブ中央管理サーバー & 8言語対応 Web UI
- **FreeBSD / FreeBSD Jail / OpenBSD / NetBSD および Linux 上で単一バイナリ稼働**（Linux `systemd`・BSD `rc.d`・POSIX `sh` 対話式インストーラー完備）。
- **8言語ブラウザ自動適応コンソール**：ブラウザ言語に応じて自動切替（`zh-CN`, `zh-HK`, `zh-TW`, `en`, `fr`, `ja`, `ko`, `es`）、手動切替時は永続保存。

### 1.3 マルチプロトコル踏み台 & 運用自動化
- **WebSSH & `:2222` ネイティブ SSH ゲートウェイ**：フルスクリーン、メニュー収納、明暗16テーマ、フォント拡大縮小、動的透かし、リアルタイム監視・強制切断、SFTP（アップロード/ダウンロード/削除）別権限制御と監査。
- **DB SQL ファイアウォール（MySQL / PostgreSQL / Redis）**、**Kubernetes Pod Exec**（`.cast.gz` 録画）、**Windows RDP（`guacd` `.guac.gz`）& Linux VNC（`.rfb.gz`）**。
- **一括コマンド実行**（実行前 `rules.yaml` サーキットブレーカー）＆ **SSH パスワード / Ed25519 鍵自動ローテーション**（新認証情報の疎通確認後にのみ DB を原子更新）。

### 1.4 外部検索エンジン不要の全録画画面横断検索（0.1秒ジャンプ再生）
- **SQLite FTS5 (`trigram`)**（標準）および **MySQL 8.0 `FULLTEXT (ngram)`** 転置インデックスにより、コマンド・eBPF イベント・SQL ログ・全録画の画面出力をミリ秒検索。
- ANSI/OSC 制御文字を非同期クレンジングし、ローカル保存・S3/MinIO アーカイブ双方の録画からエラーコードや IP を横断検索して該当秒へ即ジャンプ再生可能。

### 1.5 WireGuard ゼロトラスト VPN 監査 & 企業ガバナンス
- Curve25519 + PSK 鍵発行・オフライン QR（**クライアント秘密鍵はサーバーに一切保存しない**）、**Linux (`nftables`)**・**BSD (`if_wg`/`wg(4)` + `pf(4)`)** ネイティブ同期、`conntrack`/`pfctl -ss` フローと録画の自動紐付け。
- **認証・ストレージ**：TOTP MFA（30秒リプレイ防止・8個の使い捨てリカバリコード・オフライン QR）、LDAP/AD、OIDC SSO、個人 SSH 公開鍵、きめ細かい RBAC。導入時に `SQLite (FTS5) + Local` / `MySQL (ngram) + Local` / `MySQL (ngram) + S3/MinIO` から選択可能。

---

## 2. JumpServer オープンソース版（CE）との比較

| 比較項目 | OpAudit (`op-audit`) | JumpServer OSS (CE) | 評価 |
| :--- | :--- | :--- | :--- |
| **構成・リソース消費** | **単一 ~22 MB 静的バイナリ**、Docker/Python/Redis 不要、メモリ <100 MB | 8〜10コンテナ構成、最低 4〜8 GB RAM | **OpAudit が圧倒的に軽量** |
| **ホストカーネル層バイパス防止** | **Linux eBPF + BPF LSM (`-EPERM`)**・**FreeBSD OpenBSM + `snp(4)`** | **なし**（プロキシ専用のため直接接続を検知不可） | **OpAudit 独自の強み** |
| **BSD ネイティブ管理台 & Agent** | **FreeBSD / OpenBSD / NetBSD 両面ネイティブ対応**（`wg(4)` + `pf(4)`） | **非対応** | **OpAudit 独自の強み** |
| **全録画画面の横断検索** | **外部依存ゼロ FTS5 `trigram` / MySQL `ngram`**、0.1秒精度ジャンプ | コマンド表中心（大規模時は外部 ES 必須、画面全文検索なし） | **OpAudit が優位** |
| **WireGuard VPN 監査** | **標準内蔵**（`nftables`/`pf(4)` ゼロトラスト＋録画自動紐付け） | **なし** | **OpAudit 独自の強み** |
| **企業 SSO・承認ワークフロー** | MFA + LDAP/AD + OIDC + 細粒度 RBAC | SAML2/CAS 等＋**ログイン・高危コマンド承認フロー** | **JumpServer が充実** |
| **DB プロキシ・GUI ブラウザ再生** | DB SQL コンソール + K8s + RDP/VNC 録画保存 | Oracle/MSSQL 直接プロキシ＋**Web Canvas RDP 再生** | **JumpServer が広範** |

---

## 3. クイックスタート

```bash
make build                               # ローカルビルド ./op-audit
sh deploy/bsd/build-bsd-release.sh       # Linux + FreeBSD/OpenBSD/NetBSD 6ターゲット一括ビルド
./op-audit -mode server -web-addr :8080 -ssh-gateway-addr :2222 -db ./audit.db -rules ./rules.yaml -records ./records
sudo bash deploy/install.sh              # Linux インストーラー (systemd)
sudo sh deploy/bsd/install-bsd.sh        # BSD インストーラー (rc.d)
# 手動起動・停止スクリプトおよび自動起動マスク：
sudo systemctl mask op-audit-server.service op-audit-agent.service
./scripts/op-audit-ctl.sh start all      # または start server / status / logs server / stop all
```

- **Web コンソール**：`http://<サーバーIP>:8080`（初期アカウント：`admin / Admin@123456`、`viewer / Viewer@123456`）
- **詳細マニュアル**：[docs/GUIDE.md](docs/GUIDE.md) | [docs/GUIDE.html](docs/GUIDE.html) | [docs/GUIDE.pdf](docs/GUIDE.pdf)
