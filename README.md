<p align="center">
  <b>English</b> |
  <a href="README_cn.md">简体中文</a> |
  <a href="README_hk.md">繁體中文 (香港)</a> |
  <a href="README_tw.md">繁體中文 (台灣)</a> |
  <a href="README_fr.md">Français</a> |
  <a href="README_ja.md">日本語</a> |
  <a href="README_ko.md">한국어</a> |
  <a href="README_es.md">Español</a>
</p>

# OpAudit (`op-audit`)

**Cross-Platform Kernel-Level Operations Audit & Zero-Trust Bastion Platform**  
Single ~22 MB static binary (`CGO_ENABLED=0`, embedded React SPA) running natively on **Linux** and **FreeBSD / OpenBSD / NetBSD** (both Central Server and Host Agents) — with zero Docker, Python, or Redis runtime dependencies.

> Full 46-section Operations, Configuration & `rules.yaml` Reference Handbook: [docs/GUIDE.md](docs/GUIDE.md) · [docs/GUIDE.html](docs/GUIDE.html) · [docs/GUIDE.pdf](docs/GUIDE.pdf)

---

## 1. Core Capabilities (Distilled)

### 1.1 Host-Level Anti-Bypass & Cross-Platform `HostSensor`
- **Linux (`eBPF CO-RE + BPF LSM`)**:
  - Synchronous `-EPERM` pre-execution command blocking (`lsm/bprm_check_security`) and VFS object protection (`file_open`, `path_unlink`/`rmdir`, `inode_rename`), preventing bypass via direct SSH, reverse shells, or container escapes.
  - Non-intrusive kernel TTY recording (`fentry/pty_write`, `tty_do_resize`) with token-bucket rate limiting and automatic `.cast.gz` archival.
  - Atomic double-buffered BPF map hot-reloading (`SIGHUP` or centralized push from Web UI).
- **FreeBSD / OpenBSD / NetBSD (`HostSensor` L1 + L2, pure Go, zero `.ko` kernel modules)**:
  - **L1 (All BSDs)**: NAT-traversing reverse SSH tunnel (`yamux` over WebSocket), `sshd ForceCommand` PTY wrapper with synchronous pre-execution blocking (`exit 126`) + kernel `SO_PEERCRED`/`LOCAL_PEERCRED`-verified Unix bridge, and injection-safe `pf(4)` bastion-only hardening generator.
  - **L2 (FreeBSD Deep Audit)**: Native pure-Go OpenBSM binary stream parser (`/dev/auditpipe`) for `execve` + VFS auditing (with optional async `SIGKILL`), plus FreeBSD `snp(4)` kernel TTY snoop recording.

### 1.2 Native BSD & Linux Central Management Server
- **Runs natively on FreeBSD / FreeBSD Jail / OpenBSD / NetBSD and Linux** using a single 21–23 MB binary (`systemd` on Linux, native `rc.d` on FreeBSD/OpenBSD/NetBSD).
- **8-Language Auto-Adaptive Web Console**: Automatically detects browser language (`zh-CN`, `zh-HK`, `zh-TW`, `en`, `fr`, `ja`, `ko`, `es`) with persistent one-click user override.

### 1.3 Multi-Protocol Bastion & Ops Automation
- **WebSSH & Native `:2222` SSH Gateway**: Fullscreen xterm.js terminal, collapsible sidebar, 16 light/dark themes, live font scaling, dynamic anti-leak watermark, real-time session watching & force-kick, and per-action SFTP (upload/download/delete) auditing.
- **Database Firewall & Web SQL Console**: MySQL, PostgreSQL, and Redis query auditing and dangerous statement blocking.
- **Kubernetes Pod Exec**: `v4.channel.k8s.io` audited sessions reusing `.cast.gz` playback and high-risk command blocking.
- **Windows RDP & Linux VNC**: RDP via Apache Guacamole `guacd` (`.guac.gz` archival) and pure-Go VNC RFB proxy (`.rfb.gz`).
- **Batch Ops & Credential Rotation**: Multi-host concurrent command/script execution with pre-flight `rules.yaml` circuit breaker; automated SSH password (`chpasswd` via stdin) and Ed25519 key rotation with **verify-before-commit** atomicity.

### 1.4 Zero-Dependency Global Full-Text & Cross-Recording Screen Search
- **SQLite FTS5 (`trigram`)** (default, zero external services) and **MySQL 8.0 `FULLTEXT (WITH PARSER ngram)`** unified inverted indexes for commands, eBPF events, SQL logs, and recording text chunks.
- **Cross-Recording Screen Search with `0.1s` Playback Jump**: Strips ANSI/OSC control codes and carriage-return overwrites asynchronously, indexing both local and S3/MinIO-archived `.cast.gz` files so auditors can find any error code, IP, or keyword in milliseconds and jump straight to the exact playback second with highlighted transcript context.

### 1.5 WireGuard Zero-Trust VPN Audit & Recording Attribution
- Curve25519 + PSK key lifecycle with one-time client `.conf` & offline QR provisioning (**server never stores client private keys**).
- Native kernel sync on **Linux (`wg0` + `nftables`)**, **FreeBSD (`if_wg` + `pf(4)`)**, **OpenBSD (built-in `wg(4)` + `pf(4)`)**, and **NetBSD (`wg(4)` + `pf(4)`)**.
- Collects L3/L4 VPN flows from Linux `/proc/net/nf_conntrack` and BSD `pfctl -ss`, automatically correlating flows to playable SSH, eBPF TTY, and Desktop recordings.

### 1.6 Enterprise Security Governance & Flexible Storage
- **Auth & RBAC**: RFC 6238 TOTP MFA (30s anti-replay, 8 single-use SHA-256 recovery codes, offline QR), LDAP/AD (`EscapeFilter`), OIDC SSO (CSRF state + 60s single-use code exchange), personal SSH public keys (rejects DSA & <2048-bit RSA), brute-force login lockout, and user-group time-windowed RBAC.
- **3 Selectable Storage Profiles**: `1) SQLite (FTS5) + Local`, `2) MySQL (ngram) + Local`, `3) MySQL (ngram) + S3/MinIO` (SHA-256 verified archival + transparent playback & search).

---

## 2. Comparison vs JumpServer Open Source (CE)

| Dimension | OpAudit (`op-audit`) | JumpServer Open Source (CE) | Verdict |
| :--- | :--- | :--- | :--- |
| **Deployment Footprint** | **Single ~22 MB static binary**, zero Docker/Python/Redis, <100 MB RAM (SQLite default) | 8–10 containers (Core/Koko/Lion/Chen/Celery/MySQL/Redis/Nginx), 4–8 GB RAM baseline | **OpAudit far lighter** |
| **Host Anti-Bypass (Kernel Level)** | **Linux eBPF + BPF LSM (`-EPERM`) + TTY capture**; **FreeBSD OpenBSM + `snp(4)`**; catches direct SSH & reverse shells | **None** (gateway proxy only; blind if hosts are accessed directly) | **OpAudit unique moat** |
| **Native BSD Server & Agent** | **First-class FreeBSD / OpenBSD / NetBSD** native Server (`wg(4)` + `pf(4)`) & L1/L2 Agents | **Unsupported** (Linux Docker stack required) | **OpAudit unique moat** |
| **Cross-Recording Screen Search** | **Built-in zero-dependency FTS5 `trigram` / MySQL `ngram`** with **0.1s playback jump** (local & S3) | Command table search (requires external ES at scale; no zero-dep full-text screen search) | **OpAudit leads** |
| **WireGuard Zero-Trust VPN Audit** | **Built-in** (`nftables` / `pf(4)` zero-trust drop + `conntrack`/`pfctl -ss` flow-to-recording attribution) | **None** | **OpAudit unique moat** |
| **SSH Bastion & NAT Traversal** | WebSSH (16 themes, watermark) + `:2222` gateway + SFTP + **Agent reverse SSH tunnel** | WebSSH + `:2222` gateway + SFTP + Zone Gateway jump hosts | **Parity** (OpAudit NAT traversal simpler) |
| **Auth, MFA & Enterprise SSO** | TOTP MFA + recovery codes + LDAP/AD + OIDC + personal SSH keys | TOTP MFA + LDAP/AD + OIDC + **SAML2 / CAS / RADIUS / WeCom·DingTalk·Feishu QR** | **JumpServer broader SSO** |
| **Approval Workflows & Multi-Org** | Fine-grained RBAC (groups, time windows, SFTP action separation) | RBAC + **Login/Command Ticket Approval workflow** + Multi-Org (partial CE) | **JumpServer stronger workflows** |
| **Multi-Protocol & Graphical Replay** | MySQL/PG/Redis Web SQL console + K8s Exec + RDP (`guacd`) / VNC archival & download | Broad native DB wire-proxies (Oracle/MSSQL/MongoDB/CK) + **Web Canvas RDP/VNC player** | **JumpServer broader DB & RDP player** |
| **Automation & Clustering** | Batch ops (`rules.yaml` breaker) + atomic SSH cred rotation; single-node or MySQL+S3 | **Ansible playbook engine**, scheduled Cron jobs, mature multi-node HA cluster | **JumpServer stronger at massive HA** |

**Summary**: OpAudit delivers deeper **defense-in-depth** (kernel anti-bypass + bastion + WireGuard VPN + millisecond cross-recording search + native BSD Server/Agent) at **1/20th the footprint** of JumpServer CE. Remaining gaps vs JumpServer CE are primarily enterprise ticket-approval workflows, browser Canvas playback for `.guac.gz`/`.rfb.gz`, native DB wire-protocol proxies (Navicat/Oracle/MSSQL), and scheduled Ansible/Cron orchestration.

---

## 3. Quick Start

```bash
# 1. Build locally (uses embedded web/dist; no Node required unless editing UI)
make build

# 2. Cross-compile all 6 Linux + FreeBSD/OpenBSD/NetBSD (amd64/arm64) release binaries
sh deploy/bsd/build-bsd-release.sh

# 3. Run Central Management Server (SQLite FTS5 default, Web :8080, SSH Gateway :2222)
./op-audit -mode server -web-addr :8080 -ssh-gateway-addr :2222 -db ./audit.db -rules ./rules.yaml -records ./records

# 4. Guided Production Installers (choose sqlite | mysql | mysql-s3)
sudo bash deploy/install.sh              # Linux (systemd)
sudo sh deploy/bsd/install-bsd.sh        # FreeBSD / OpenBSD / NetBSD (rc.d)

# 5. On-Demand Start/Stop Script & Disable Boot Auto-Start (optional)
sudo systemctl mask op-audit-server.service op-audit-agent.service   # mask systemd auto-start on boot
./scripts/op-audit-ctl.sh start all      # start server (:8080/:2222) + local eBPF Agent (or: start server)
./scripts/op-audit-ctl.sh status         # inspect PIDs, listening ports, and systemd mask state
./scripts/op-audit-ctl.sh stop all       # graceful stop (detaches BPF LSM hooks & archives sessions)

# 6. Generate BSD pf(4) bastion-only anchor + sshd ForceCommand snippet
./op-audit -mode print-bsd-setup -bastion-ips 10.0.0.10/32 -ssh-port 22
```

- **Web Console**: `http://<server-ip>:8080` (default initial accounts: `admin / Admin@123456`, `viewer / Viewer@123456` — change immediately).
- **Native SSH Gateway**: `ssh <web_user>@<server-ip> -p 2222`
- **Detailed Documentation**: [docs/GUIDE.md](docs/GUIDE.md) | [docs/GUIDE.html](docs/GUIDE.html) | [docs/GUIDE.pdf](docs/GUIDE.pdf)
