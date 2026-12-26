<p align="center">
  <a href="README.md">English</a> |
  <a href="README_cn.md">简体中文</a> |
  <a href="README_hk.md">繁體中文 (香港)</a> |
  <b>繁體中文 (台灣)</b> |
  <a href="README_fr.md">Français</a> |
  <a href="README_ja.md">日本語</a> |
  <a href="README_ko.md">한국어</a> |
  <a href="README_es.md">Español</a>
</p>

# OpAudit (`op-audit`) — 跨平台核心層維運稽核與零信任堡壘機系統

單一約 22 MB 靜態執行檔（`CGO_ENABLED=0`，內嵌 React 管理主控台），原生運行於 **Linux** 與 **FreeBSD / OpenBSD / NetBSD**（中控伺服器與主機 Agent 皆完整支援），無須安裝 Docker、Python 或 Redis。

> 完整 46 章節部署、設定、API 與 `rules.yaml` 原則參考手冊：[docs/GUIDE.md](docs/GUIDE.md) · [docs/GUIDE.html](docs/GUIDE.html) · [docs/GUIDE.pdf](docs/GUIDE.pdf)

---

## 一、核心功能提煉

### 1. 主機核心防繞過與跨平台 `HostSensor` 架構
- **Linux 節點（`eBPF CO-RE + BPF LSM`）**：
  - 核心層同步 `-EPERM` 高危指令阻斷（`lsm/bprm_check_security`）與 VFS 敏感檔案防護（`file_open`、`path_unlink`/`rmdir`、`inode_rename`），即使繞過堡壘機直連 SSH、反彈 Shell 或容器內操作，仍同步阻斷並錄影。
  - 無侵入終端錄影（`fentry/pty_write`、`tty_do_resize`），支援雙緩衝 BPF Map 原子熱更新（`SIGHUP` 或主控台統一推送）。
- **BSD 節點（FreeBSD / OpenBSD / NetBSD，純 Go 零 `.ko` 核心模組）**：
  - **L1（全 BSD 通用）**：Agent 反向 SSH 隧道穿透 NAT、`sshd ForceCommand` PTY 包裝器同步阻斷高危指令（退出碼 `126`）並以 `SO_PEERCRED`/`LOCAL_PEERCRED` 驗證本機 Socket 身分、一鍵產生防注入 `pf(4)` 禁直連錨點。
  - **L2（FreeBSD 深度稽核）**：純 Go OpenBSM 解析器即時讀取 `/dev/auditpipe`（追蹤全系統 `execve` 與敏感檔案異動），搭配 FreeBSD 原生 `snp(4)` 核心 TTY 旁路錄影。

### 2. 原生 BSD + Linux 雙平台中控後台
- **直接運行於 FreeBSD / FreeBSD Jail / OpenBSD / NetBSD 與 Linux**：單一執行檔即涵蓋所有後端與前端，提供 Linux `systemd`、三套 BSD `rc.d` 服務腳本與 POSIX `sh` 一鍵安裝精靈。
- **8 語系瀏覽器自適應主控台**：預設自動偵測瀏覽器語系（簡中 / 繁中香港 / 繁中台灣 / 英 / 法 / 日 / 韓 / 西），並支援使用者手動切換與持久化記憶。

### 3. 多協定堡壘機與批次維運自動化
- **WebSSH 與 `:2222` 原生 SSH 閘道**：全螢幕終端機、可收合側邊選單、16 套明暗配色、即時字體縮放、防外洩浮水印、即時同屏監控與強制中斷、SFTP 上傳/下載/刪除獨立權限與稽核。
- **資料庫 SQL 防火牆 / K8s Pod Exec / 遠端桌面**：支援 MySQL、PostgreSQL、Redis SQL 阻斷、Kubernetes Pod 終端錄影（`.cast.gz`）、Windows RDP（`guacd` `.guac.gz`）與 Linux VNC（`.rfb.gz`）。
- **多主機批次作業與自動改密**：執行前先經 `rules.yaml` 熔斷檢查；支援 SSH 密碼與 Ed25519 金鑰輪換，**先實測新憑證連線成功才原子寫入資料庫**。

### 4. 零相依全域全文搜尋與跨錄影搜畫面直跳
- 內建 **SQLite FTS5 (`trigram`)**（預設）與 **MySQL 8.0 `FULLTEXT (WITH PARSER ngram)`** 聯合倒排索引，毫秒級檢索指令、eBPF 事件、SQL 日誌與全站錄影畫面文字。
- **跨錄影搜畫面直跳 `0.1s`**：背景非同步清除 ANSI/OSC 控制碼，同時相容本機磁碟與 S3/MinIO 歸檔錄影，一鍵跳轉至對應秒數高亮回放。

### 5. WireGuard 零信任 VPN 稽核與錄影歸因
- Curve25519 + PSK 金鑰簽發與離線 QR 碼（**伺服器絕不儲存用戶端私鑰**）。
- 原生同步 **Linux（`wg0` + `nftables`）** 與 **FreeBSD / OpenBSD / NetBSD（`if_wg`/`wg(4)` + `pf(4)`）**；自動收集 `conntrack` 及 BSD `pfctl -ss` 連線狀態並自動連結至對應錄影。

### 6. 企業安全治理與三檔儲存架構
- 支援 RFC 6238 TOTP MFA（防重放 + 8 組備援還原碼 + 離線 QR 碼）、LDAP/AD、OIDC SSO、個人 SSH 公鑰、暴力破解鎖定與細粒度群組/時段 RBAC。
- 安裝時可選擇：`1) SQLite (FTS5) + 本機磁碟`、`2) MySQL (ngram) + 本機磁碟`、`3) MySQL (ngram) + S3/MinIO 物件儲存`。

---

## 二、與 JumpServer 開源版（CE）客觀對照

| 比較項目 | OpAudit (`op-audit`) | JumpServer 開源版（CE） | 評比 |
| :--- | :--- | :--- | :--- |
| **部署架構與資源** | **單檔 ~22 MB 靜態執行檔**，零 Docker/Python/Redis，<100 MB RAM | 8–10 個容器，起步需 4–8 GB RAM | **OpAudit 極致輕量** |
| **主機核心防繞過** | **Linux eBPF + BPF LSM (`-EPERM`)**；**FreeBSD OpenBSM + `snp(4)`** | **無**（純代理模式，直連主機無法偵測） | **OpAudit 獨有優勢** |
| **BSD 原生後台與 Agent** | **FreeBSD / OpenBSD / NetBSD 中控與 Agent 全原生支援** | **不支援** | **OpAudit 獨有優勢** |
| **跨錄影全文搜尋** | **零相依內建 FTS5 `trigram` / MySQL `ngram`**，毫秒級直跳 `0.1s` | 需外接 ES，開源版無零相依跨錄影搜畫面 | **OpAudit 領先** |
| **WireGuard VPN 稽核** | **原生內建**（`nftables`/`pf(4)` 零信任 + 流量歸因錄影） | **無** | **OpAudit 獨有優勢** |
| **企業 SSO 與工單簽核** | MFA + LDAP/AD + OIDC + 細粒度 RBAC | 支援 SAML2/CAS/企業通訊掃碼與**工單簽核流程** | **JumpServer 流程更全** |
| **多協定與圖形回放** | DB SQL 主控台 + K8s + RDP/VNC 錄影歸檔下載 | 涵蓋 Oracle/MSSQL 原生代理與 **Web 端圖形播放** | **JumpServer 生態更廣** |

---

## 三、快速開始

```bash
make build                               # 本機編譯 ./op-audit
sh deploy/bsd/build-bsd-release.sh       # 交叉編譯 Linux + FreeBSD/OpenBSD/NetBSD 6 平台發行檔
./op-audit -mode server -web-addr :8080 -ssh-gateway-addr :2222 -db ./audit.db -rules ./rules.yaml -records ./records
sudo bash deploy/install.sh              # Linux 一鍵安裝精靈 (systemd)
sudo sh deploy/bsd/install-bsd.sh        # FreeBSD / OpenBSD / NetBSD 一鍵安裝精靈 (rc.d)
# 按需手動啟停與開機封鎖：
sudo systemctl mask op-audit-server.service op-audit-agent.service
./scripts/op-audit-ctl.sh start all      # 或 start server / status / logs server / stop all
```

- 預設登入帳號：`admin / Admin@123456`、`viewer / Viewer@123456`（請於首次登入後立即變更）。
- 完整技術手冊：[docs/GUIDE.md](docs/GUIDE.md) | [docs/GUIDE.html](docs/GUIDE.html) | [docs/GUIDE.pdf](docs/GUIDE.pdf)
