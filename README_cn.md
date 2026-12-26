<p align="center">
  <a href="README.md">English</a> |
  <b>简体中文</b> |
  <a href="README_hk.md">繁體中文 (香港)</a> |
  <a href="README_tw.md">繁體中文 (台灣)</a> |
  <a href="README_fr.md">Français</a> |
  <a href="README_ja.md">日本語</a> |
  <a href="README_ko.md">한국어</a> |
  <a href="README_es.md">Español</a>
</p>

# OpAudit (`op-audit`) — 跨平台内核级运维审计与零信任堡垒机系统

单文件 ~22 MB 静态二进制（`CGO_ENABLED=0`，内嵌 React 管理后台），原生运行于 **Linux** 与 **FreeBSD / OpenBSD / NetBSD**（管理端与主机 Agent 均全原生支持），零 Docker / Python / Redis 外置依赖。

> 完整 46 章节部署、配置、API 与 `rules.yaml` 规则参考手册：[docs/GUIDE.md](docs/GUIDE.md) · [docs/GUIDE.html](docs/GUIDE.html) · [docs/GUIDE.pdf](docs/GUIDE.pdf)

---

## 一、核心功能提炼

### 1. 主机内核防绕过与跨平台 `HostSensor` 架构
- **Linux 节点（`eBPF CO-RE + BPF LSM`）**：
  - 内核级同步 `-EPERM` 高危命令拦截（`lsm/bprm_check_security`）与 VFS 敏感文件对象防护（`file_open`、`path_unlink`/`rmdir`、`inode_rename`），即便绕过堡垒机直连 SSH、反弹 Shell 或容器内操作依然同步拦截并录像。
  - 无侵入内核 TTY 录像（`fentry/pty_write`、`tty_do_resize`），带令牌桶限流与 `.cast.gz` 自动归档；双缓冲 BPF Map 原子热更新（`SIGHUP` 或后台统一下发）。
- **BSD 节点（FreeBSD / OpenBSD / NetBSD，纯 Go 零 `.ko` 内核模块）**：
  - **L1（全 BSD 通用）**：Agent 反向 SSH 隧道（`yamux`/WebSocket 穿透 NAT）、`sshd ForceCommand` PTY 包装器同步拦截高危命令（退出码 `126`）并经 `SO_PEERCRED`/`LOCAL_PEERCRED` 验权 Unix Socket 实时回传、一键生成防注入 `pf(4)` 禁直连锚点。
  - **L2（FreeBSD 深度内核审计）**：纯 Go 大端 OpenBSM 解析器实时消费 `/dev/auditpipe`（捕获全系统 `execve` 与 VFS 删改，支持可选异步 `SIGKILL`），并集成 FreeBSD 原生 `snp(4)` 内核 TTY 旁路录像。

### 2. 原生 BSD + Linux 双平台中心管理后台
- **零容器直接跑在 FreeBSD / FreeBSD Jail / OpenBSD / NetBSD 与 Linux**：仅 1 个 ~22 MB 二进制，配套 Linux `systemd` 与三 BSD `rc.d` 服务脚本及 POSIX `sh` 一键安装向导。
- **8 语种浏览器自适应 Web 控制台**：自动识别浏览器语言（简中 / 繁中香港 / 繁中台湾 / 英 / 法 / 日 / 韩 / 西），支持随时手动切换并持久记忆。

### 3. 多协议堡垒机与批量运维自动化
- **WebSSH 与 `:2222` 原生 SSH 网关**：支持全屏、折叠菜单、16 套明暗配色、实时字体缩放、防泄密动态水印、在线同屏监控与强踢、SFTP 上传/下载/删除细粒度审计。
- **数据库 SQL 防火墙与 Web 控制台**：支持 MySQL / PostgreSQL / Redis 查询审计与高危语句阻断。
- **Kubernetes Pod Exec**：`v4.channel.k8s.io` 复用 `.cast.gz` 录像与高危命令拦截。
- **Windows RDP & Linux VNC**：RDP 通过 `guacd` 代理并归档 `.guac.gz`；VNC 纯 Go RFB 代理归档 `.rfb.gz`。
- **批量运维与自动改密**：多机并发执行命令/脚本（执行前过 `rules.yaml` 熔断）；SSH 密码（`chpasswd` stdin）与 Ed25519 密钥自动轮换，**新凭据实测连通后才原子落库**。

### 4. 零外置依赖全局全文检索与跨录像搜屏直跳
- **SQLite FTS5 (`trigram`)**（默认，零外置组件）与 **MySQL 8.0 `FULLTEXT (WITH PARSER ngram)`** 联合倒排索引，覆盖命令日志、eBPF 事件、SQL 审计与录像屏幕文本切片。
- **毫秒级跨全站录像搜屏 + `0.1s` 精确跳秒高亮**：后台异步清洗 ANSI/OSC/回车覆写，同时兼容本地磁盘与纯 S3/MinIO 归档录像，一键定位历史报错码/IP/密钥并直跳录像对应秒数回放。

### 5. WireGuard 零信任 VPN 审计与录像自动归因
- Curve25519 + PSK 密钥管理，一次性签发客户端 `.conf` 与离线二维码（**服务端绝不落盘客户端私钥**）。
- 原生内核联动 **Linux（`wg0` + `nftables`）**、**FreeBSD（`if_wg` + `pf(4)`）**、**OpenBSD（内置 `wg(4)` + `pf(4)`）**、**NetBSD（`wg(4)` + `pf(4)`）**。
- 自动采集 Linux `/proc/net/nf_conntrack` 与 BSD `pfctl -ss` 状态表，将 VPN 五元组流自动绑定至可回放的 SSH / eBPF TTY / 桌面录像。

### 6. 企业安全治理与三档可选存储
- **身份与权限**：RFC 6238 TOTP MFA（30s 防重放 + 8 组一次性恢复码 + 离线 QR）、LDAP/AD（防注入转义）、OIDC SSO（CSRF state + 60s 一次性码换取）、个人 SSH 公钥（拒绝 DSA 与 <2048-bit RSA）、登录爆破锁定、用户组 ↔ 时间窗/协议细粒度 RBAC。
- **安装时自选存储方案**：`1) SQLite (FTS5) + 本地盘`（默认）、`2) MySQL (ngram) + 本地盘`、`3) MySQL (ngram) + S3/MinIO 对象存储`（SHA-256 校验归档与透明回放检索）。

---

## 二、与 JumpServer 开源版（CE）客观对照

| 对比维度 | OpAudit (`op-audit`) | JumpServer 开源版（CE） | 结论 |
| :--- | :--- | :--- | :--- |
| **部署架构与资源开销** | **单文件 ~22 MB 静态二进制**，零 Docker/Python/Redis，内存 <100 MB | 8–10 个容器（Core/Koko/Lion/Chen/Celery/MySQL/Redis/Nginx），4–8 GB 起步 | **OpAudit 极致轻量** |
| **主机内核防绕过** | **Linux eBPF + BPF LSM (`-EPERM`) + TTY 录像**；**FreeBSD OpenBSM + `snp(4)`**；防直连与反弹 Shell | **无**（纯网关代理；绕过堡垒机直连宿主机即失明） | **OpAudit 独有护城河** |
| **BSD 原生服务端与 Agent** | **FreeBSD / OpenBSD / NetBSD 服务端与 Agent 全原生支持**（含 `wg(4)` + `pf(4)`） | **不支持**（强依赖 Linux 容器栈） | **OpAudit 独有护城河** |
| **跨录像全文搜屏** | **内置零依赖 FTS5 `trigram` / MySQL `ngram`**，0–1ms 搜屏直跳 `0.1s`（兼容 S3） | 默认面向命令表（大库需外接 ES，无零依赖跨全站搜屏） | **OpAudit 明显领先** |
| **WireGuard 零信任 VPN 审计** | **原生内置**（`nftables` / `pf(4)` 默认禁直连 + 流日志自动关联录像） | **无** | **OpAudit 独有护城河** |
| **SSH 堡垒机与 NAT 穿透** | WebSSH（16 配色/水印）+ `:2222` 网关 + SFTP + **Agent 反向隧道穿透 NAT** | WebSSH + `:2222` 网关 + SFTP + 网域跳板机 | **持平**（OpAudit 穿透更简） |
| **企业认证与 SSO** | TOTP MFA + 恢复码 + LDAP/AD + OIDC + 个人 SSH 公钥 | TOTP MFA + LDAP/AD + OIDC + **SAML2 / CAS / RADIUS / 企微·钉钉·飞书扫码** | **JumpServer 更全** |
| **审批流与多组织** | 细粒度 RBAC（用户组、时间窗、SFTP 动作分离） | RBAC + **登录/高危命令工单审批流** + 多组织 | **JumpServer 审批流更强** |
| **多协议与图形回放** | MySQL/PG/Redis Web 控制台 + K8s Exec + RDP (`guacd`) / VNC 录屏归档下载 | 覆盖更多原生 DB 客户端直连代理（Oracle/MSSQL/MongoDB）+ **Web 图形在线播放** | **JumpServer 协议与播放更成熟** |
| **编排调度与大集群 HA** | 多机批量执行（`rules.yaml` 熔断）+ 原子改密；单中心 + MySQL/S3 | **Ansible Playbook 引擎**、Cron 定时任务、多节点 HA 集群 | **JumpServer 更适合超大集群** |

**总结**：OpAudit 在不到 JumpServer 1/20 的资源占用下，提供了 **内核防绕过 + 堡垒机 + WireGuard VPN + 跨录像毫秒搜屏 + 原生 BSD 管理端/Agent** 的纵深能力；当前相对 JumpServer CE 仍可补齐的方向集中在工单审批流、RDP/VNC 浏览器 Canvas 在线播放器、原生数据库端口代理及定时任务编排。

---

## 三、快速开始

```bash
# 1. 本地编译（已内置 web/dist，未改前端时无需安装 Node）
make build

# 2. 一键交叉编译 Linux + FreeBSD/OpenBSD/NetBSD (amd64/arm64) 全部静态包
sh deploy/bsd/build-bsd-release.sh

# 3. 启动中心管理后台（SQLite FTS5 默认模式，Web :8080 + 原生 SSH 网关 :2222）
./op-audit -mode server -web-addr :8080 -ssh-gateway-addr :2222 -db ./audit.db -rules ./rules.yaml -records ./records

# 4. 生产一键安装向导（交互或命令行选择 sqlite / mysql / mysql-s3）
sudo bash deploy/install.sh              # Linux (systemd)
sudo sh deploy/bsd/install-bsd.sh        # FreeBSD / OpenBSD / NetBSD (rc.d)

# 5. 按需手动启停脚本与开机屏蔽（可选：禁用开机自启，临时手动启停）
sudo systemctl mask op-audit-server.service op-audit-agent.service   # 屏蔽 systemd 开机自启（恢复用 unmask）
./scripts/op-audit-ctl.sh start all      # 一键启动中心后台 + 本机 eBPF Agent（仅后台用 start server）
./scripts/op-audit-ctl.sh status         # 查看进程、端口监听与开机屏蔽状态
./scripts/op-audit-ctl.sh stop all       # 优雅停止（先停 Agent 卸载 BPF 钩子并归档，再停 Server）

# 6. 生成 BSD pf(4) 禁直连锚点与 sshd ForceCommand 配置片段
./op-audit -mode print-bsd-setup -bastion-ips 10.0.0.10/32 -ssh-port 22
```

- **Web 管理台**：`http://<服务端IP>:8080`（首次默认账号：`admin / Admin@123456`、`viewer / Viewer@123456`，请及时修改）。
- **原生 SSH 网关**：`ssh <平台用户名>@<服务端IP> -p 2222`
- **完整技术手册**：[docs/GUIDE.md](docs/GUIDE.md) | [docs/GUIDE.html](docs/GUIDE.html) | [docs/GUIDE.pdf](docs/GUIDE.pdf)
