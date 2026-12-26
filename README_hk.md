<p align="center">
  <a href="README.md">English</a> |
  <a href="README_cn.md">简体中文</a> |
  <b>繁體中文 (香港)</b> |
  <a href="README_tw.md">繁體中文 (台灣)</a> |
  <a href="README_fr.md">Français</a> |
  <a href="README_ja.md">日本語</a> |
  <a href="README_ko.md">한국어</a> |
  <a href="README_es.md">Español</a>
</p>

# OpAudit (`op-audit`) — 跨平台核心級維運審計與零信任堡壘機系統

單一約 22 MB 靜態執行檔（`CGO_ENABLED=0`，內嵌 React 管理後台），原生支援 **Linux** 及 **FreeBSD / OpenBSD / NetBSD**（中控伺服器與主機 Agent 均全原生運行），毋須依賴 Docker、Python 或 Redis。

> 完整 46 章節部署、設定、API 與 `rules.yaml` 規則參考手冊：[docs/GUIDE.md](docs/GUIDE.md) · [docs/GUIDE.html](docs/GUIDE.html) · [docs/GUIDE.pdf](docs/GUIDE.pdf)

---

## 一、核心功能提煉

### 1. 主機核心防繞過與跨平台 `HostSensor` 架構
- **Linux 節點（`eBPF CO-RE + BPF LSM`）**：
  - 核心層同步 `-EPERM` 高危指令封鎖（`lsm/bprm_check_security`）與 VFS 敏感檔案防護（`file_open`、`path_unlink`/`rmdir`、`inode_rename`），即使有人繞過堡壘機直連 SSH、反彈 Shell 或於容器內操作，仍會即時封鎖並錄影。
  - 無侵入終端錄影（`fentry/pty_write`、`tty_do_resize`），支援雙緩衝 BPF Map 原子熱更新（`SIGHUP` 或後台統一推送）。
- **BSD 節點（FreeBSD / OpenBSD / NetBSD，純 Go 零 `.ko` 核心模組）**：
  - **L1（全 BSD 通用）**：Agent 反向 SSH 隧道穿透 NAT、`sshd ForceCommand` PTY 包裝器同步封鎖高危指令（退出碼 `126`）並以 `SO_PEERCRED`/`LOCAL_PEERCRED` 驗證本機 Socket 身份、一鍵輸出防注入 `pf(4)` 禁直連規則。
  - **L2（FreeBSD 深度審計）**：純 Go OpenBSM 解析器即時讀取 `/dev/auditpipe`（追蹤全系統 `execve` 與敏感檔案改動），配合 FreeBSD 原生 `snp(4)` 核心 TTY 旁路錄影。

### 2. 原生 BSD + Linux 雙平台中控後台
- **直接運行於 FreeBSD / FreeBSD Jail / OpenBSD / NetBSD 及 Linux**：無須容器引擎，配套 Linux `systemd`、三套 BSD `rc.d` 服務腳本及 POSIX `sh` 一鍵安裝精靈。
- **8 語種瀏覽器自適應界面**：自動跟隨瀏覽器語言（簡中 / 繁中香港 / 繁中台灣 / 英 / 法 / 日 / 韓 / 西），並支援用戶隨時切換儲存。

### 3. 多協議堡壘機與批量維運自動化
- **WebSSH 與 `:2222` 原生 SSH 網關**：全屏終端、可隱藏選單、16 款明暗配色、即時字體縮放、防洩密水印、實時同屏監控與強踢、SFTP 上載/下載/刪除獨立權限與審計。
- **數據庫 SQL 防火牆 / K8s Pod Exec / 遠端桌面**：支援 MySQL、PostgreSQL、Redis SQL 攔截、Kubernetes Pod 終端錄影（`.cast.gz`）、Windows RDP（`guacd` `.guac.gz`）與 Linux VNC（`.rfb.gz`）。
- **多機批量指令與自動改密**：執行前先經 `rules.yaml` 熔斷檢查；支援 SSH 密碼及 Ed25519 密鑰輪換，**先實測新憑證連線成功才原子寫庫**。

### 4. 零依賴全局全文檢索與跨錄影搜屏直跳
- 內置 **SQLite FTS5 (`trigram`)**（預設）與 **MySQL 8.0 `FULLTEXT (WITH PARSER ngram)`** 聯合倒排索引，毫秒級檢索指令、eBPF 事件、SQL 日誌及全站錄影畫面文字。
- **跨錄影搜屏直跳 `0.1s`**：後台自動清除 ANSI/OSC 控制碼，同時兼容本地磁碟與 S3/MinIO 歸檔錄影，一鍵跳轉至對應秒數高亮回放。

### 5. WireGuard 零信任 VPN 審計與錄影歸因
- Curve25519 + PSK 密鑰簽發與離線二維碼（**伺服器絕不儲存客戶端私鑰**）。
- 原生同步 **Linux（`wg0` + `nftables`）** 與 **FreeBSD / OpenBSD / NetBSD（`if_wg`/`wg(4)` + `pf(4)`）**；自動採集 `conntrack` 及 BSD `pfctl -ss` 流量日誌並關聯對應錄影。

### 6. 企業安全治理與三檔存儲方案
- 支援 RFC 6238 TOTP MFA（防重放 + 8 組恢復碼 + 離線二維碼）、LDAP/AD、OIDC SSO、個人 SSH 公鑰、爆破鎖定及細粒度用戶組/時間窗 RBAC。
- 安裝時可選：`1) SQLite (FTS5) + 本地磁碟`、`2) MySQL (ngram) + 本地磁碟`、`3) MySQL (ngram) + S3/MinIO 對象存儲`。

---

## 二、與 JumpServer 開源版（CE）對照

| 對比項目 | OpAudit (`op-audit`) | JumpServer 開源版（CE） | 評價 |
| :--- | :--- | :--- | :--- |
| **部署架構與資源** | **單檔 ~22 MB 靜態二進制**，零 Docker/Python/Redis，<100 MB RAM | 8–10 個容器，起步需 4–8 GB RAM | **OpAudit 極致輕量** |
| **主機核心防繞過** | **Linux eBPF + BPF LSM (`-EPERM`)**；**FreeBSD OpenBSM + `snp(4)`** | **無**（純代理模式，直連主機無法察覺） | **OpAudit 獨有優勢** |
| **BSD 原生後台與 Agent** | **FreeBSD / OpenBSD / NetBSD 伺服器與 Agent 全原生支援** | **不支援** | **OpAudit 獨有優勢** |
| **跨錄影全文搜屏** | **零依賴內置 FTS5 `trigram` / MySQL `ngram`**，毫秒級直跳 `0.1s` | 需外接 ES，開源版無零依賴跨錄影搜屏 | **OpAudit 領先** |
| **WireGuard VPN 審計** | **原生內置**（`nftables`/`pf(4)` 零信任 + 流量歸因錄影） | **無** | **OpAudit 獨有優勢** |
| **企業 SSO 與工單審批** | MFA + LDAP/AD + OIDC + 細粒度 RBAC | 支援 SAML2/CAS/企微釘釘飛書掃碼及**工單審批流** | **JumpServer 流程更全** |
| **多協議與圖形回放** | DB SQL 控制台 + K8s + RDP/VNC 錄屏歸檔下載 | 覆蓋 Oracle/MSSQL 原生代理及 **Web 端圖形播放** | **JumpServer 生態更廣** |

---

## 三、快速部署

```bash
make build                               # 本地編譯 ./op-audit
sh deploy/bsd/build-bsd-release.sh       # 交叉編譯 Linux + FreeBSD/OpenBSD/NetBSD 6 平台發行檔
./op-audit -mode server -web-addr :8080 -ssh-gateway-addr :2222 -db ./audit.db -rules ./rules.yaml -records ./records
sudo bash deploy/install.sh              # Linux 一鍵安裝精靈 (systemd)
sudo sh deploy/bsd/install-bsd.sh        # FreeBSD / OpenBSD / NetBSD 一鍵安裝精靈 (rc.d)
# 按需手動啟停與開機屏蔽：
sudo systemctl mask op-audit-server.service op-audit-agent.service
./scripts/op-audit-ctl.sh start all      # 或 start server / status / logs server / stop all
```

- 預設登入帳號：`admin / Admin@123456`、`viewer / Viewer@123456`（請於首次登入後即時更改）。
- 完整參考手冊：[docs/GUIDE.md](docs/GUIDE.md) | [docs/GUIDE.html](docs/GUIDE.html) | [docs/GUIDE.pdf](docs/GUIDE.pdf)
