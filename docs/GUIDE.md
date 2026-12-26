# OpAudit (`op-audit`) — 跨平台内核级运维审计与零信任堡垒机系统

> 仓库地址：[https://github.com/jacklaoz/OpAuditSystem](https://github.com/jacklaoz/OpAuditSystem) · 单文件静态二进制（`CGO_ENABLED=0`），原生支持 **Linux + FreeBSD / OpenBSD / NetBSD** 管理端与主机 Agent

**OpAudit (`op-audit`)** 是集**主机内核防绕过审计（Linux eBPF + BPF LSM / FreeBSD OpenBSM + `snp(4)` / 全 BSD `ForceCommand` PTY）**、**多协议堡垒机（WebSSH / `:2222` SSH 网关 / SFTP / MySQL·PG·Redis / K8s Pod Exec / Windows RDP·Linux VNC）**、**WireGuard 零信任 VPN 审计（Linux `nftables` + BSD `pf(4)`）** 与 **毫秒级跨录像全文搜屏（SQLite FTS5 `trigram` / MySQL `ngram`）** 于一体的极简运维审计平台。

- **零外部依赖开箱即用**：1 个 ~22MB 静态文件内嵌完整 React 管理后台，默认 SQLite（内置 FTS5 倒排索引）+ 本地盘；支持安装时一键切换 **MySQL 8.0（`FULLTEXT ngram`）** 与 **S3 / MinIO 对象存储透明归档回放**。
- **真正跨平台（服务端 + Agent 均原生支持 BSD）**：
  - **Linux**：eBPF CO-RE + BPF LSM 同步 `-EPERM` 阻断 + VFS 对象防绕过 + `fentry` 终端录像 + `nftables` WireGuard 零信任隔离。
  - **FreeBSD / OpenBSD / NetBSD**：管理端原生跑在 BSD（零 Docker/Python/Redis，原生驱动 `if_wg(4)`/`wg(4)` + `pf(4)` 锚点与 `pfctl -ss` 流量审计）；Agent 端提供 **L1（通用反向 SSH 隧道 + `ForceCommand` PTY 同步拦截 + `pf(4)` 防绕过）** 与 **L2（FreeBSD 原生 `/dev/auditpipe` OpenBSM + `snp(4)` 旁路录像）**。
- **企业安全与治理完备**：RFC 6238 TOTP MFA（防重放 + 8 组恢复码 + 离线 QR）、LDAP/AD、OIDC SSO、细粒度 RBAC（用户组 ↔ 时间窗与 SSH/SFTP 上传·下载·删除分离鉴权）、个人 SSH 公钥登录、多机批量命令熔断、SSH 密码/Ed25519 密钥验证后原子轮换、跨全站录像搜屏并精确到 `0.1s` 直跳回放高亮。

> 本文档同时提供带左侧交互章节索引的离线 HTML（[GUIDE.html](GUIDE.html)）与带书签大纲和页码目录的 PDF（[GUIDE.pdf](GUIDE.pdf)）；修改 `README.md` 后运行 `make docs` 即可同步重编。

### 快速构建与部署速查

```bash
# 1. 本地编译（无需安装 Node 若使用已打包 web/dist）
make build                              # 生成 ./op-audit

# 2. 一键交叉编译 Linux + FreeBSD/OpenBSD/NetBSD (amd64/arm64) 全部静态发行包
sh deploy/bsd/build-bsd-release.sh      # 输出至 dist/op-audit-*

# 3. 启动中心管理后台（SQLite FTS5 零依赖模式，监听 Web :8080 + 原生 SSH 网关 :2222）
./op-audit -mode server -web-addr :8080 -ssh-gateway-addr :2222 -db ./audit.db -rules ./rules.yaml -records ./records

# 4. Linux / BSD 一键安装向导（支持 sqlite / mysql / mysql-s3 三档存储方案）
sudo bash deploy/install.sh             # Linux (systemd)
sudo sh deploy/bsd/install-bsd.sh       # FreeBSD / OpenBSD / NetBSD (rc.d)

# 5. 生成 BSD pf(4) 防绕过规则 + sshd ForceCommand 同步审计配置片段
./op-audit -mode print-bsd-setup -bastion-ips 10.0.0.10/32 -ssh-port 22
```

---

## 目录

1. [项目概述与系统架构](#1-项目概述与系统架构)
2. [核心功能详解](#2-核心功能详解)
3. [项目目录结构](#3-项目目录结构)
4. [环境要求与编译构建](#4-环境要求与编译构建)
5. [部署指南](#5-部署指南)
6. [配置参考（命令行、配置文件与环境变量）](#6-配置参考命令行配置文件与环境变量)
7. [策略规则参考（`rules.yaml` 完整规范）](#7-策略规则参考rulesyaml-完整规范)
8. [日常使用与运维手册](#8-日常使用与运维手册)
9. [REST API、Agent 协议与数据模型速查](#9-rest-apiagent-协议与数据模型速查)
10. [功能验证与常见问题排查（FAQ）](#10-功能验证与常见问题排查faq)

---

## 1. 项目概述与系统架构

### 1.1 技术栈

| 层级 | 技术选型 | 说明 |
| :--- | :--- | :--- |
| Linux 主机内核传感 | C + eBPF CO-RE (`vmlinux.h` / `bpf2go`) + BPF LSM | `fentry` 录像、`tracepoint` 参数解析、`lsm` 同步 `-EPERM` 拦截与 VFS 对象防护 |
| BSD 主机传感 (`HostSensor`) | 纯 Go OpenBSM (`/dev/auditpipe`) + `snp(4)` + `ForceCommand` PTY + `pf(4)` | 零 C 内核模块支持 FreeBSD / OpenBSD / NetBSD 主机审计、同步阻断与反向隧道 |
| 用户态引擎与服务端 | Go (`cilium/ebpf` + Gin + GORM + SQLite FTS5 / MySQL `ngram` + MinIO SDK) | `CGO_ENABLED=0` 单文件静态编译，支持 SQLite/MySQL 与本地/S3-MinIO 透明归档 |
| Web 管理后台前端 | React + TypeScript + Tailwind CSS + `xterm.js` + `asciinema-player` | 通过 `//go:embed all:web/dist` 内嵌进二进制，零外部静态资源依赖 |
| 配置与服务托管 | `.conf`/`.yaml` 配置加载器 + `systemd` (Linux) / `rc.d` (FreeBSD·OpenBSD·NetBSD) | 支持 `-c xxx.conf` 与 `SIGHUP` 无撕裂热更新 |

### 1.2 运行模式对比

同一个二进制文件 `op-audit` 通过 `-mode`（或配置文件 `mode = ...`）切换角色：

| 模式 | 需要 `root` | 加载内核传感 | 启动 Web/DB | 典型场景 |
| :--- | :---: | :---: | :---: | :--- |
| `server` | 否（WireGuard 内核同步需 root） | 否 | 是 | **多机集群中心管理后台**（支持 Linux 与 FreeBSD/OpenBSD/NetBSD 原生运行） |
| `agent` | 是（Linux eBPF / FreeBSD auditpipe） | 是 | 否 | **被管主机守护进程**，零监听端口，主动出向连接中心 Server 并建立反向 SSH 隧道 |
| `all-in-one` | 是 | 是 | 是 | **单机一体化**，本机审计防护 + 内置 Web 后台（同时也可接收远端 Agent） |
| `pty-wrapper` | 否（由 `sshd ForceCommand` 调用） | 否 | 否 | **BSD/Linux 通用直连 SSH 同步拦截与 PTY 录像包装器**，经本地 Unix Socket 回传 Agent |
| `print-bsd-setup` | 否 | 否 | 否 | 一键输出防注入的 BSD `pf(4)` 零信任锚点与 `sshd_config ForceCommand` 配置片段 |

### 1.3 系统架构拓扑

```text
+---------------------------------- 被管 Linux 主机 (Agent × N) ----------------------------------+
|  内核态 eBPF / BPF LSM                                                                          |
|  ├─ fentry/pty_write, tty_do_resize ──► 令牌桶限流 (512KB/s, 1MB突发) ──┐                       |
|  ├─ tp/sys_enter_execve(at) ──► 两阶段参数解析 + CWD/路径规范化 ───────┼──► RingBuf            |
|  ├─ lsm/bprm_check_security ──► 同步 -EPERM 阻断高危命令 ───────────────┤       │               |
|  └─ lsm/file_open, path_unlink/rmdir, inode_rename ──► VFS 防绕过 ──────┘       ▼               |
|                                                                                                 |
|  用户态 Agent (op-audit -mode agent -c /etc/op-audit/agent.conf)                    |
|  ├─ SessionManager：UTF-8 跨片修复、流式写 .cast.gz、空闲/退出自动归档、注入阻断横幅            |
|  ├─ RuleSyncer：4 张双缓冲 BPF Map 原子切换（支持中心下发与 SIGHUP 本地热更新）                 |
|  └─ AgentClient + Spool：心跳、批量事件、会话元数据、SHA-256 录像上传、策略拉取、断网本地缓冲   |
+-----------------------------------------------│-------------------------------------------------+
                                                │ 主动出向 HTTP / HTTPS (/api/v1/agent/*)
                                                │ 认证：X-Agent-ID + Bearer <agent_token>
                                                ▼
+---------------------------------- 中心管理服务器 (Server × 1) ----------------------------------+
|  op-audit -mode server -c /etc/op-audit/server.conf (低权限用户 op-audit)         |
|  ├─ Gin REST API + JWT(24h) + RBAC (admin / viewer)                                             |
|  ├─ SQLite (audit.db, WAL)：users / agents / policy_versions / tty_sessions / audit_events ...  |
|  ├─ 集中录像归档：records/<agent_id>/<YYYY-MM>/*.cast.gz                                        |
|  └─ 内嵌 React SPA 管理台：安全态势 / 主机节点 / 录像回放 / 审计检索 / 策略下发 / 账号与操作审计|
+-------------------------------------------------------------------------------------------------+
```

---

## 2. 核心功能详解

### 2.1 无侵入内核态终端录像
- **采集点**：挂载 `fentry/pty_write` 与 `fentry/tty_do_resize`，完整捕获终端输出与行列尺寸变更。
- **身份穿透与容器隔离**：
  - 自动读取 `task->loginuid`，即使用户执行 `su` / `sudo -i` 切为 `root`，仍可精准追踪原始登录账号。
  - 会话唯一键包含 `mnt_ns_inum`（Mount Namespace ID）与 `tty_name`，严格区分宿主机与不同容器的同名 `pts/0`。
- **高吞吐防护与保真归档**：
  - 内核态单会话令牌桶限流（速率 `512 KB/s`，突发 `1 MB`，单次 `pty_write` 最多切分 `8 KB`），超限时发送 `TRUNCATED` 事件防止刷屏打爆 RingBuf 与磁盘。
  - 用户态自动处理多字节 UTF-8 字符跨分片截断，避免回放乱码。
  - 实时流式压缩写入 `.cast.gz`；空闲超过 `idle_timeout`（默认 `10m`）或收到 `SIGTERM`/`SIGINT` 时自动完整归档。
  - 支持在录像流中自动注入醒目的阻断/告警横幅（`inject_tty_banner: true`），回放时直观可见。

### 2.2 渐进式混合 BPF LSM 纵深拦截
1. **命令级精准拦截（对抗参数与路径绕过）**：
   - 同时覆盖 `execve` 与 `execveat` 系统调用。
   - 检查前 `15` 个参数（`argv[1..15]`），支持任意选项重排（如 `rm /data -rf`）、合并短选项（`-rf`）、`--` 参数分隔符以及 `dd` 的 `of=<path>` 提取。
   - 在内核态执行路径规范化（消除多余 `/`、`.` 与 `..`，如 `/tmp/../data` → `/data`）并自动沿 `dentry` 向上拼接当前工作目录（CWD，最多 10 层），封堵 `cd / && rm -rf data` 或 `cd /data && rm -rf .` 绕过。
   - BPF LSM 激活时，由 `lsm/bprm_check_security` 在新程序执行前同步返回 `-EPERM`（`Permission denied`），无异步竞争窗口。
2. **VFS 内核对象级防绕过（对抗脚本/重定向/改名二进制）**：
   - `lsm/file_open`：拦截以写/追加/截断模式打开受保护文件或块设备（如 `python3 -c 'open("/etc/shadow","a")'`、`echo > /dev/sda`）。
   - `lsm/path_unlink` + `lsm/path_rmdir`：拦截对受保护文件/目录的删除调用（若内核未开启 `CONFIG_SECURITY_PATH`，自动回退到 `lsm/inode_unlink` + `lsm/inode_rmdir`）。
   - `lsm/inode_rename`：拦截通过 `mv` / `rename()` 移走或覆写受保护目标。
   - 支持作用域分级（`tty_only` / `login_or_tty` / `all`）与进程名白名单豁免（`exempt_comms`，如 `passwd`、`visudo`、`useradd`），避免误杀合法系统维护工具。
3. **自动探测与平滑降级**：
   - 启动时读取 `/sys/kernel/security/lsm` 与内核 BTF；未启用 `bpf` LSM 的内核（在 `lsm.mode: auto` 下）自动裁剪 LSM 程序并降级为 Tracepoint + `SIGKILL`，零改造开箱运行。
4. **双缓冲原子热更新**：
   - `cmd_rules_map`、`target_rules_map`、`vfs_rules_map`、`exempt_comms_map` 均采用双缓冲槽（`bank 0 / bank 1`）；更新规则时先写入非活跃槽，再原子翻转 `runtime_cfg_map.active_bank`，全程零中断、无撕裂。

### 2.3 多机汇总与断网续传
- **安全接入模型**：
  - 中心生成或指定集群注册密钥 `enroll_token`；Agent 首次启动注册后换取每机独立 `agent_token`，并持久化在 `<spool-dir>/agent_cred.json`。
  - 服务端数据库仅存储 `agent_token` 的 SHA-256 哈希；管理员在后台禁用某主机后，其凭证立即返回 `403` 失效。
- **数据流与可靠性**：
  - **高危事件即时上报**：`BLOCKED` 与 `CRITICAL` 事件毫秒级触发批量上报（单批最多 500 条），通过全局 `event_uid` 幂等去重。
  - **会话同步与录像上传**：活跃会话按 `flush_interval` 同步进度，归档后自动计算 SHA-256 并通过 `PUT /api/v1/agent/sessions/:uid/upload` 流式上传（单文件上限 `100 MB`），中心按 `records/<agent_id>/<YYYY-MM>/` 归档。
  - **离线 Spool 队列**：中心不可达时，Agent 自动将失败的事件、会话更新、待传录像写入 `<spool-dir>/{events,sessions,uploads}/`，后台定时重试补传（事件/会话每 10s，录像上传每 3s），优雅退出时尝试排空并保留未完成任务。
  - **离线状态检测**：服务端超过 `90s` 未收到心跳即自动将主机标记为 `offline`。
- **中心化策略版本分发**：
  - 管理员在 Web 后台保存 `rules.yaml` 后，服务端自动生成递增版本号写入 `policy_versions` 表。
  - 各在线 Agent 通过心跳发现版本号落后时，自动拉取最新 YAML、校验并缓存到 `<spool-dir>/rules_synced.yaml`、原子热更新内核 BPF Map，并回传 `ack` 状态。

### 2.4 Web 安全审计管理后台与 RBAC 权限

Web 后台内置 8 大功能页面：

| 页面 | 核心能力 |
| :--- | :--- |
| **安全态势大屏** (`DashboardPage`) | 集群在线节点数、最新策略版本、会话/阻断/告警统计、7 日趋势图、严重度与拦截来源分布、Top 规则/命令/主机排行、支持按主机筛选 |
| **主机节点管理** (`AgentsPage`) | 查看所有 Agent 状态、内核/OS 信息、BPF LSM 与挂载 Hook、策略版本同步进度、Spool 积压数；支持分组/禁用/删除、复制接入命令、轮换注册密钥 |
| **终端会话与录像** (`SessionsPage`) | 按主机、用户名、TTY、状态、仅含告警、时间段检索会话；内嵌 `asciinema-player` 支持倍速、空闲跳过、**安全事件时间轴跳转**与**录像全文关键词检索** |
| **安全审计事件** (`EventsPage`) | 全维度搜索（主机/类型/级别/来源/规则/命令/路径/处置状态/时间范围）、事件处置流转与备注、一键跳转到对应会话录像时间点、CSV 导出 |
| **策略规则中心** (`RulesPage`) | 表单化与 YAML 双模式编辑录像/LSM/命令规则/VFS 规则/告警联动，查看全局策略发布历史与集群版本同步状态，一键保存并全网热生效 |
| **分级账号管理** (`UsersPage`) | 创建/启用/禁用/改密/调整角色/删除账号，支持最后管理员保护（防误锁） |
| **后台操作审计** (`OpLogsPage`) | 全量记录登录、改密、规则修改、事件处置、节点管理、用户变更等后台操作及客户端 IP |
| **个人账户与登录** (`LoginPage`) | JWT (HS256, 24h) 认证、实时查库校验禁用/降级状态、支持自助修改密码 |

**分级角色（RBAC）权限矩阵**：

| 功能模块 / 操作 | `admin`（管理员） | `viewer`（普通只读查看用户） |
| :--- | :---: | :---: |
| 态势大屏、主机列表、策略版本、规则查看 | 允许 | 允许 |
| 会话检索、在线录像回放、录像全文检索 | 允许 | 允许 |
| 审计日志检索与 CSV 导出 | 允许 | 允许 |
| 后台操作审计日志查看 | 允许 | 允许（受限视角） |
| 修改本人登录密码 | 允许 | 允许 |
| 审计事件处置（确认/解决/误报 + 备注） | 允许 | 禁止 (`403`) |
| 删除录像会话 / 重扫磁盘录像索引 | 允许 | 禁止 (`403`) |
| 编辑并下发策略规则 / 手动重载规则 | 允许 | 禁止 (`403`) |
| 查看与轮换 `enroll_token`、编辑分组、禁用/删除主机 | 允许 | 禁止 (`403`) |
| 用户增删改、角色调整与重置密码 | 允许 | 禁止 (`403`) |

---

## 3. 项目目录结构

```text
op-audit/
├── bpf/
│   ├── tty_rec.h                 # 内核与用户态共享结构体与规则容量常量
│   └── tty_rec.bpf.c             # eBPF 内核态程序 (录像 + 多命令解析 + BPF LSM 同步拦截与 VFS 防护)
├── internal/
│   ├── config/                   # -c / -config 配置文件加载器（支持 .conf 与 .yaml，命令行优先覆盖）
│   ├── rules/                    # YAML 策略解析、编译、路径归一化与内核 LSM/BTF 探测
│   ├── store/                    # GORM + Pure-Go SQLite 模型（用户/节点/策略版本/会话/事件/操作日志）
│   ├── web/                      # Gin REST API、JWT+RBAC、Agent 通讯协议接口与内嵌 SPA 托管
│   └── agentclient/              # Agent 远程注册、心跳、事件批量上报、断网 Spool、录像上传与策略拉取
├── deploy/
│   ├── config/                   # server.conf / agent.conf 运行配置文件模板
│   ├── systemd/                  # op-audit-server.service / op-audit-agent.service
│   └── install.sh                # 一键安装 systemd 服务、op-audit 系统用户与目录权限脚本
├── scripts/
│   └── op-audit-ctl.sh           # 按需手动启停/状态/日志控制脚本（配合开机屏蔽使用，免硬编码密钥）
├── docs/
│   ├── GUIDE.md                  # 完整独立版 Markdown 手册
│   ├── GUIDE.html                # 带左侧交互章节索引与检索的离线 HTML 手册
│   ├── GUIDE.pdf                 # 带书签大纲树与页码目录的 A4 PDF 手册
│   └── build_docs.py             # 一键同步 Markdown 并生成 HTML / PDF 手册的脚本
├── web/                          # React + TypeScript + Tailwind + asciinema-player 管理后台源码
├── web_embed.go                  # //go:embed all:web/dist 嵌入静态前端
├── main.go                       # all-in-one / server / agent 三模式统一入口
├── rules.yaml                    # 默认录像、BPF LSM、多命令与 VFS 防护策略
└── Makefile                      # 一键构建 vmlinux.h、eBPF、React 前端与静态 Go 单二进制
```

---

## 4. 环境要求与编译构建

### 4.1 运行环境要求

| 角色 | 系统与内核要求 | 说明 |
| :--- | :--- | :--- |
| **中心 Server** | 任意 Linux x86_64/arm64（无特殊内核要求） | 无需 `root`，无需 eBPF/BTF，建议预留足够磁盘存放 SQLite 与 `.cast.gz` |
| **主机 Agent** | Linux `5.8+` 且开启 `CONFIG_DEBUG_INFO_BTF=y` (`/sys/kernel/btf/vmlinux`) | 需 `root`（或 `CAP_BPF` + `CAP_PERFMON` + `CAP_SYS_ADMIN`）与 `LimitMEMLOCK=infinity` |
| **开启 BPF LSM（强烈推荐）** | 内核编译开启 `CONFIG_BPF_LSM=y`，且 `/sys/kernel/security/lsm` 包含 `bpf` | 未开启时自动降级为 Tracepoint + `SIGKILL` |

**检查宿主机 BPF LSM 状态**：
```bash
# 1. 检查内核 BTF 是否存在
ls -l /sys/kernel/btf/vmlinux

# 2. 检查当前激活的 LSM 列表是否包含 bpf
cat /sys/kernel/security/lsm
# 期望输出示例：landlock,lockdown,yama,integrity,apparmor,bpf
```

**若输出中不含 `bpf`，如何在 GRUB 中开启（以 Ubuntu/Debian 为例）**：
```bash
# 编辑 /etc/default/grub，在 GRUB_CMDLINE_LINUX_DEFAULT 中追加 lsm 列表（保留原有 LSM 并在末尾加上 ,bpf）
# 例如：GRUB_CMDLINE_LINUX_DEFAULT="quiet splash lsm=landlock,lockdown,yama,integrity,apparmor,bpf"
sudo update-grub
sudo reboot
```

### 4.2 编译依赖与构建命令

编译机需安装：`go >= 1.22`、`clang`、`llvm-strip`（或 `llvm-strip-*`）、`bpftool`、`libbpf` 头文件（或内核 headers）、`node >= 18` 与 `npm`。

```bash
# 1. 拉取 Go 依赖
go mod tidy

# 2. 一键全量构建：生成 vmlinux.h -> 编译 eBPF (bpf2go) -> 构建 React 前端 -> 编译静态单二进制
make all

# 3. 运行全量单元测试（包含 ABI 对齐、配置解析、RBAC 与多机 E2E 协议测试）
make test
```

> 说明：[Makefile](../Makefile) 已自动兼容缺失 `/usr/include/bpf/bpf_helpers.h`（自动回退 `/usr/src/linux-headers-$(uname -r)/tools/bpf/resolve_btfids/libbpf/include`）及缺失无版本号 `llvm-strip`（自动探测 `/usr/bin/llvm-strip-*`）的环境。

常用 `make` 子目标：
- `make vmlinux`：导出本机内核 `bpf/vmlinux.h`
- `make generate`：执行 `go generate .` 生成 `bpf_bpfel.go` / `bpf_bpfel.o`
- `make frontend`：编译 `web/` 前端至 `web/dist/`
- `make build`：编译静态二进制 `op-audit`（`CGO_ENABLED=0`）
- `make clean`：清理构建产物

---

## 5. 部署指南

### 5.1 方式一：多机集群生产部署（`systemd` + `.conf`，推荐）

使用项目内置的 [deploy/install.sh](../deploy/install.sh) 可自动完成二进制安装、目录与最小权限配置以及 `systemd` 注册。

#### 第一步：在中心管理机部署 Server

```bash
# 1. 安装 Server 二进制、op-audit 系统用户、配置模板与 systemd 单元
sudo ./deploy/install.sh server

# 2. 编辑中心配置（修改初始密码、监听地址或自定义 enroll_token）
sudo vim /etc/op-audit/server.conf

# 3. 启动并设置开机自启
sudo systemctl enable --now op-audit-server
sudo systemctl status op-audit-server
sudo journalctl -u op-audit-server -f
```

浏览器登录 `http://<server-ip>:8080`（默认 `admin` / `Admin@123456`，普通只读账号 `viewer` / `Viewer@123456`）：
1. 首次登录后立即修改默认管理员与查看用户密码。
2. 进入「**主机节点管理 → 接入新主机**」，获取集群注册密钥 `enroll_token`。

#### 第二步：在每台被管主机部署 Agent

将编译产物 `op-audit`、默认 `rules.yaml` 与 `deploy/` 目录拷贝到目标主机后执行：

```bash
# 1. 安装 Agent 二进制、数据目录、配置模板与 systemd 单元
sudo ./deploy/install.sh agent

# 2. 配置中心地址、enroll_token 与主机分组（权限自动锁定为 0600 root:root）
sudo vim /etc/op-audit/agent.conf

# 3. 启动并设置开机自启
sudo systemctl enable --now op-audit-agent
sudo systemctl status op-audit-agent
sudo journalctl -u op-audit-agent -f
```

> 同机同时部署 Server 与 Agent：执行 `sudo ./deploy/install.sh all`。

#### 第三步：生产环境 HTTPS 反向代理建议（Nginx）

中心后台默认明文 HTTP 监听，**强烈建议生产环境前置 Nginx/SLB 终止 TLS**，并在 `server.conf` 中设置 `web_addr = "127.0.0.1:8080"`：

```nginx
server {
    listen 443 ssl http2;
    server_name audit.example.com;

    ssl_certificate     /etc/nginx/ssl/audit.crt;
    ssl_certificate_key /etc/nginx/ssl/audit.key;

    # 匹配单个录像上传上限（100MB）
    client_max_body_size 110M;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_read_timeout 120s;
    }
}
```

若使用内网自签证书，在 Agent 侧 `agent.conf` 中配置 `ca_cert = "/etc/op-audit/ca.pem"`（生产请勿开启 `tls_skip_verify = true`）。

### 5.2 方式二：单机一体化模式（`all-in-one`）

适合单台核心服务器快速启用本机审计阻断 + Web 控制台（同时仍支持其他机器以 Agent 接入）：

```bash
sudo ./op-audit \
  -mode all-in-one \
  -web-addr :8080 \
  -rules ./rules.yaml \
  -db ./audit.db \
  -records ./records
```

### 5.3 方式三：快速演示模式（免 `root`）

仅启动中心后台并自动写入 3 台模拟主机、多段可播放 `.cast.gz` 演示录像与多类型审计事件（仅在空库时注入）：

```bash
./op-audit -mode server -seed-demo -web-addr :8080 -db ./demo.db -rules ./rules.yaml -records ./demo_records
```

### 5.4 标准安装目录与权限规划

| 路径 | 属主与权限 | 用途 |
| :--- | :--- | :--- |
| `/usr/local/bin/op-audit` | `root:root` `0755` | 静态主程序二进制 |
| `/etc/op-audit/` | `root:op-audit` `0770`（装 Server 时） | 配置与策略目录（允许 Server Web 后台原子保存 `rules.yaml`） |
| `/etc/op-audit/rules.yaml` | `root:op-audit` `0660` | 审计与阻断策略规则文件 |
| `/etc/op-audit/server.conf` | `root:op-audit` `0640` | 中心 Server 运行配置文件 |
| `/etc/op-audit/agent.conf` | `root:root` `0600` | Agent 运行配置文件（含敏感 `enroll_token`） |
| `/var/lib/op-audit/server/` | `op-audit:op-audit` `0750` | Server SQLite 数据库（`audit.db`）与集中录像目录（`records/`） |
| `/var/lib/op-audit/agent/` | `root:root` `0750` | Agent 本地录像（`records/`）与断网缓冲（`spool/`） |
| `/etc/systemd/system/op-audit-server.service` | `root:root` `0644` | Server systemd 单元（启用 `ProtectSystem=strict` 等沙箱加固） |
| `/etc/systemd/system/op-audit-agent.service` | `root:root` `0644` | Agent systemd 单元（`LimitMEMLOCK=infinity`、`OOMScoreAdjust=-500`、`ExecReload=HUP`） |

### 5.5 方式四：按需手动启停脚本与开机屏蔽（非自启模式）

在开发验证机或只需临时开启审计的主机上，可通过 `systemd` 屏蔽开机自启，并使用项目内置脚本 `scripts/op-audit-ctl.sh` 按需手动启停（日志与 PID 保存在 `/var/tmp/op-audit-run/`，启动 Agent 时会自动从本地 `audit.db` 读取 `enroll_token` 或读取环境变量 `OP_AUDIT_ENROLL_TOKEN`，不硬编码任何密钥）：

```bash
# 1. 屏蔽 systemd 开机自启（软链至 /dev/null，防止重启或意外触发自启）
sudo systemctl stop op-audit-agent.service op-audit-server.service 2>/dev/null || true
sudo systemctl mask op-audit-server.service op-audit-agent.service
systemctl is-enabled op-audit-server.service op-audit-agent.service   # 输出 masked

# 2. 按需一键启动 / 停止 / 查看状态与日志
./scripts/op-audit-ctl.sh start all      # 同时启动中心后台 (:8080 / :2222) 与本机 root eBPF Agent
./scripts/op-audit-ctl.sh start server   # 仅启动 Web 后台与堡垒机（不加载 eBPF/LSM，无需 root）
./scripts/op-audit-ctl.sh start agent    # 仅启动本机 eBPF/BPF LSM Agent（需 root）
./scripts/op-audit-ctl.sh status         # 查看 Server/Agent PID、端口监听与 systemd 屏蔽状态
./scripts/op-audit-ctl.sh logs server    # 实时查看 Server 日志（或 logs agent）
./scripts/op-audit-ctl.sh stop all       # 优雅停止（先停 Agent 卸载 BPF 钩子并归档，再停 Server）
./scripts/op-audit-ctl.sh restart all    # 平滑重启全部服务
```

脚本支持通过环境变量临时覆盖端口与路径（如 `OP_AUDIT_WEB_ADDR=:9080 OP_AUDIT_SSH_GATEWAY_ADDR=:2223 ./scripts/op-audit-ctl.sh start server`）。

若未来需要恢复为 `systemd` 开机托管部署，先解除屏蔽再按 5.1 节启用：

```bash
sudo systemctl unmask op-audit-server.service op-audit-agent.service
sudo bash deploy/install.sh server   # 或 agent / all
```

> **提示**：优雅停止 Agent 后（`SIGTERM`），内核会自动卸载全部 `op-audit` eBPF/BPF LSM 钩子，可通过 `sudo bpftool prog list | grep -E 'lsm_|trace_pty|trace_tty'` 核验无残留。

---

## 6. 配置参考（命令行、配置文件与环境变量）

### 6.1 配置文件格式与优先级

程序支持通过 `-c <path>` 或 `-config <path>` 加载运行时配置文件，支持两种格式：
1. **`.conf` 格式（默认）**：`key = value`，支持 `#` 或 `;` 注释、单/双引号包裹值、可选 INI `[section]` 节头（如 `[server]` / `[agent]`）。
2. **`.yaml` / `.yml` 格式**：标准平铺键值映射。

**关键特性**：
- **键名归一化**：自动忽略大小写，并将下划线 `_` 与中划线 `-` 视为等价（如 `server_url` 等价于 `server-url`）。
- **严格校验**：遇到未知配置项或非法值会在启动阶段立即报错退出，避免拼写错误静默失效。
- **四级生效优先级（从高到低）**：**命令行显式参数 > `-c` 配置文件 > 环境变量 > 程序默认值**

示例（以配置文件为基础，临时覆盖监听端口）：
```bash
./op-audit -c /etc/op-audit/server.conf -web-addr 127.0.0.1:9090
```

### 6.2 全量运行时参数对照表

| 命令行参数 | `.conf` 推荐键名 | 环境变量 | 默认值 | 适用模式 | 说明 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `-c` / `-config` | — | — | `""` | 全部 | 指定运行时配置文件路径（`.conf` 或 `.yaml`） |
| `-mode` | `mode` | — | `all-in-one` | 全部 | 运行模式：`all-in-one` \| `server` \| `agent` |
| `-rules` | `rules` | — | `./rules.yaml` | 全部 | YAML 策略文件路径 |
| `-records` | `records` | — | `""`（取 `rules.yaml`） | 全部 | 覆盖录像存储目录（空值时使用 `recording.output_dir`，再回退 `./records`） |
| `-lsm-mode` | `lsm_mode` | — | `""`（取 `rules.yaml`） | `agent` / `all-in-one` | 覆盖 BPF LSM 模式：`auto` \| `enforce` \| `disabled` |
| `-web-addr` | `web_addr` | — | `:8080` | `server` / `all-in-one` | Web 后台监听地址（`all-in-one` 设为空可关闭 Web） |
| `-web-only` | `web_only` | — | `false` | `server` | `-mode=server` 的兼容别名 |
| `-web-dist` | `web_dist` | — | `""`（内嵌前端） | `server` / `all-in-one` | 开发调试用：指定外部前端静态目录覆盖内嵌资源 |
| `-db` | `db` | — | `./audit.db` | `server` / `all-in-one` | SQLite 数据库文件路径 |
| `-seed-demo` | `seed_demo` | — | `false` | `server` / `all-in-one` | 空库首次启动时是否写入 3 台模拟节点与可播放演示录像 |
| `-admin-pass` | `admin_pass` | `OP_AUDIT_ADMIN_PASS` | `Admin@123456` | `server` / `all-in-one` | 首次建库时初始化的管理员 `admin` 密码 |
| `-viewer-pass` | `viewer_pass` | `OP_AUDIT_VIEWER_PASS` | `Viewer@123456` | `server` / `all-in-one` | 首次建库时初始化的查看用户 `viewer` 密码 |
| `-jwt-secret` | `jwt_secret` | `OP_AUDIT_JWT_SECRET` | `""`（自动生成持久化） | `server` / `all-in-one` | JWT 签名密钥；留空则首次随机生成并存于 SQLite `system_settings` |
| `-enroll-token` | `enroll_token` | `OP_AUDIT_ENROLL_TOKEN` | `""`（Server 自动生成） | 全部 | Server：预设集群注册密钥；Agent：注册用集群密钥 |
| `-server-url` | `server_url` | `OP_AUDIT_SERVER_URL` | `""` | `agent`（必填） | 中心管理后台地址（如 `https://audit.example.com`） |
| `-agent-id` | `agent_id` | `OP_AUDIT_AGENT_ID` | `""`（自动派生） | `agent` | 节点唯一 ID；留空则基于 `/etc/machine-id` 派生并持久化 |
| `-group` | `group` | `OP_AUDIT_GROUP` | `default` | `agent` / `all-in-one` | 主机资产分组名称（如 `prod-db`、`k8s-worker`） |
| `-spool-dir` | `spool_dir` | — | `./spool` | `agent` | 本地断网缓存目录（存放未传数据、`agent_cred.json` 与 `rules_synced.yaml`） |
| `-heartbeat-sec` | `heartbeat_sec` | — | `15` | `agent` | 心跳上报与策略版本探测间隔（秒，需小于服务端 90s 离线阈值） |
| `-keep-local-records` | `keep_local_records` | — | `true` | `agent` | 录像上传至中心并校验通过后，是否保留本机 `.cast.gz` 副本 |
| `-tls-skip-verify` | `tls_skip_verify` | — | `false` | `agent` | 连接 HTTPS 中心时是否跳过证书校验（仅测试用，生产勿开） |
| `-ca-cert` | `ca_cert` | — | `""` | `agent` | 连接自签 HTTPS 中心时指定的自定义 CA 证书 PEM 路径 |

### 6.3 配置文件模板示例

完整模板见 [deploy/config/server.conf](../deploy/config/server.conf) 与 [deploy/config/agent.conf](../deploy/config/agent.conf)。

**中心后台 `/etc/op-audit/server.conf` 生产示例**：
```ini
[server]
mode = server
web_addr = "127.0.0.1:8080"
rules = /etc/op-audit/rules.yaml
db = /var/lib/op-audit/server/audit.db
records = /var/lib/op-audit/server/records
admin_pass = "ChangeMe_StrongAdminPass!2026"
viewer_pass = "ChangeMe_StrongViewerPass!2026"
seed_demo = false
```

**主机 Agent `/etc/op-audit/agent.conf` 生产示例**：
```ini
[agent]
mode = agent
server_url = "https://audit.example.com"
enroll_token = "op_audit_enroll_xxxxxxxxxxxxxxxxxxxx"
group = "prod-web"
rules = /etc/op-audit/rules.yaml
records = /var/lib/op-audit/agent/records
spool_dir = /var/lib/op-audit/agent/spool
lsm_mode = "auto"
heartbeat_sec = 15
keep_local_records = false
tls_skip_verify = false
ca_cert = "/etc/op-audit/ca.pem"
```

---

## 7. 策略规则参考（`rules.yaml` 完整规范）

策略文件默认位于 [rules.yaml](../rules.yaml)（生产路径 `/etc/op-audit/rules.yaml`），包含 5 个核心配置段：`recording`、`lsm`、`command_rules`、`vfs_rules`、`alerting`。

### 7.1 `recording` 终端录像配置

| 字段 | 类型 | 默认值 | 支持热更新 | 说明 |
| :--- | :--- | :--- | :---: | :--- |
| `enabled` | `bool` | `true` | 是 | 全局录像开关（关闭后即时暂停内核 `pty_write` 采集） |
| `output_dir` | `string` | `./records` | 否（重启生效） | 本地录像输出目录（会被命令行/配置文件中的 `records` 覆盖） |
| `format` | `string` | `asciinema-v2-gzip` | — | 录像格式标识（输出 `.cast.gz`） |
| `idle_timeout` | `duration` | `10m` | 否（重启生效） | 会话无输出空闲超时后自动封口归档并触发上传 |
| `flush_interval` | `duration` | `30s` | 否（重启生效） | 活跃会话定期刷盘与向中心同步进度的周期 |

### 7.2 `lsm` BPF LSM 全局配置

| 字段 | 类型 | 可选值 / 默认值 | 支持热更新 | 说明 |
| :--- | :--- | :--- | :---: | :--- |
| `mode` | `string` | `auto`（默认）\| `enforce` \| `disabled` | 否（启动决定挂载） | `auto`：自动探测，支持则用 BPF LSM，否则降级 Tracepoint；`enforce`：强制要求 BPF LSM 否则退出；`disabled`：禁用 LSM |
| `vfs_protection` | `bool` | `true` | 是 | 是否开启 VFS 文件/目录/设备级对象防护 |
| `scope` | `string` | `tty_only` \| `login_or_tty`（默认）\| `all` | 是 | VFS 防护作用域（见下说明） |
| `exempt_comms` | `[]string` | 默认含 `passwd`、`visudo` 等 10 项 | 是 | VFS 防护豁免进程名列表（匹配内核 `task->comm`，超过 15 字节自动截断） |

**`lsm.scope` 作用域选择建议**：
- `tty_only`：仅拦截关联交互终端（TTY）的进程，风险最低，但无法防 `cron`/Webshell/无 TTY 后台脚本。
- `login_or_tty`（**推荐默认**）：拦截交互终端或拥有有效 `loginuid` 的登录会话衍生进程，同时放行无 `loginuid` 的系统守护进程（如 `systemd`、`logrotate`），兼顾安全与稳定性。
- `all`：全主机所有进程无差别拦截（最严格，开启前务必核对 `exempt_comms` 避免误拦正常系统服务）。

### 7.3 `command_rules` 高危命令规则规范

用于匹配 `execve` / `execveat` 调用，编译后写入内核 `cmd_rules_map` 与 `target_rules_map`。

| 字段 | 类型 | 必填 | 说明 |
| :--- | :--- | :---: | :--- |
| `id` | `string` | 是 | 规则唯一编号（如 `RULE-RM-001`，最大有效长度 `23` 字节） |
| `name` | `string` | 建议 | 规则中文说明（用于 Web 后台展示与审计研判） |
| `enabled` | `bool` | 是 | 是否启用该规则 |
| `binary` | `string` | 二选一 | 单个目标命令 basename（如 `"rm"`），末尾带 `*` 自动转为前缀匹配（如 `"mkfs.*"`） |
| `binaries` | `[]string` | 二选一 | 多个目标命令列表（如 `["chmod", "chown"]`、`["mkfs", "mkfs.*", "wipefs"]`），可与 `binary` 同用并自动去重 |
| `binary_match` | `string` | 否 | 命令名匹配方式：`exact`（默认）或 `prefix`；若名称以 `*` 结尾则自动按 `prefix` 处理 |
| `require_recursive_flag` | `bool` | 否 | 要求命令行携带递归选项（`-r` / `-R` / `--recursive`） |
| `require_force_flag` | `bool` | 否 | 要求命令行携带强制选项（`-f` / `--force`） |
| `require_flush_flag` | `bool` | 否 | 要求命令行携带清空选项（`-F` / `--flush` 或子命令 `flush`，适用于 `iptables`/`nft`） |
| `match_dd_of` | `bool` | 否 | 专为 `dd` 设计：仅从参数中提取 `of=<path>` 作为目标路径进行匹配 |
| `action` | `string` | 是 | `KILL`（同义词 `BLOCK`/`DENY`/`EPERM`：LSM 下返回 `-EPERM`，降级下发 `SIGKILL`）；`ALERT`（同义词 `AUDIT`/`WARN`：仅记录告警不阻断） |
| `severity` | `string` | 否 | `CRITICAL` \| `HIGH`（默认）\| `MEDIUM` \| `LOW` |
| `targets` | `[]Target` | 否 | 受保护路径列表；**留空则表示匹配任意目标**（命中命令与必需标志即触发，如 `reboot`/`iptables -F`） |

**`targets[].match_mode` 三种路径匹配模式对比**：

| `match_mode` | 匹配语义 | 示例规则 `path` | 会命中 | 不会误杀 |
| :--- | :--- | :--- | :--- | :--- |
| `exact` | 精确匹配规范化路径及其 `/*` 展开 | `"/"`、`"/etc/shadow"` | `/`、`/*`、`/etc/shadow` | `/tmp`、`/etc/shadow-` |
| `prefix`（默认） | 路径边界前缀匹配（自动防同前缀误杀） | `"/data"` | `/data`、`/data/app`、`/data/db/1` | `/database`、`/data_bak` |
| `raw_prefix` | 纯字符串前缀匹配（专用于块设备名族） | `"/dev/sd"` | `/dev/sda`、`/dev/sda1`、`/dev/sdb` | `/dev/null`、`/dev/vd0` |

> 注意：当 `path: "/"` 且未显式指定 `match_mode` 时，编译器会自动将其收敛为 `exact`，防止误拦截所有绝对路径。

### 7.4 `vfs_rules` BPF LSM VFS 对象级防护规则规范

仅在 BPF LSM 激活且 `lsm.vfs_protection: true` 时生效。直接基于内核 VFS 对象路径裁决，**不依赖命令行名称**，可彻底阻断 Python/Perl/C/Go 脚本、Shell 重定向（`> /etc/shadow`）、改名后的 `rm` 等绕过手段。

| 字段 | 类型 | 必填 | 说明 |
| :--- | :--- | :---: | :--- |
| `id` | `string` | 是 | 规则唯一编号（如 `LSM-AUTH-001`，最大 `23` 字节） |
| `name` | `string` | 建议 | 规则说明 |
| `enabled` | `bool` | 是 | 是否启用 |
| `ops` | `[]string` | 是 | 拦截操作类型列表，支持：`write`（同义 `open`/`open_write`）、`unlink`（同义 `rmdir`/`delete`/`rm`）、`rename`（同义 `move`/`mv`）、`all` / `*` |
| `action` | `string` | 是 | `KILL`（同步返回 `-EPERM`）或 `ALERT`（仅告警审计） |
| `severity` | `string` | 否 | `CRITICAL` \| `HIGH`（默认）\| `MEDIUM` \| `LOW` |
| `targets` | `[]Target` | 是 | 受保护对象路径列表（支持 `exact` / `prefix` / `raw_prefix`） |

**`ops` 与内核 LSM Hook 映射**：
- `write` → `lsm/file_open`（检测写/追加/截断标志位，原生 `bpf_d_path` 解析绝对路径）
- `unlink` → `lsm/path_unlink` + `lsm/path_rmdir`（自动回退 `lsm/inode_unlink` + `lsm/inode_rmdir`）
- `rename` → `lsm/inode_rename`（同时校验源路径与目标路径，防止移走保护对象或用临时文件覆写保护对象）

### 7.5 `alerting` 告警与录像联动配置

| 字段 | 类型 | 默认值 | 支持热更新 | 说明 |
| :--- | :--- | :--- | :---: | :--- |
| `inject_tty_banner` | `bool` | `true` | 是 | 触发阻断或告警时，在对应会话的 `.cast.gz` 录像中插入醒目横幅 |
| `log_non_tty_blocks` | `bool` | `true` | 是 | 非交互进程（如定时任务、后台脚本）触发拦截时是否记录日志（非 TTY 始终不创建录像文件） |

### 7.6 内置默认规则一览

默认 [rules.yaml](../rules.yaml) 开箱内置 9 条命令规则与 3 条 VFS 对象防护规则：

| 规则 ID | 类型 | 目标命令 / VFS 操作 | 保护目标 | 动作 | 级别 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `RULE-RM-001` | 命令 | `rm`（需 `-r`） | `/` (`exact`) | `KILL` | `CRITICAL` |
| `RULE-RM-002` | 命令 | `rm`（需 `-r`） | `/data`, `/etc`, `/boot`, `/usr`, `/var`, `/bin`, `/sbin`, `/lib`, `/lib64` (`prefix`) | `KILL` | `HIGH` |
| `RULE-RM-003` | 命令 | `rm` | `/etc/passwd`, `/etc/shadow`, `/etc/sudoers`, `/etc/fstab` (`exact`) | `KILL` | `CRITICAL` |
| `RULE-DISK-001` | 命令 | `mkfs`, `mkfs.*`, `mke2fs`, `wipefs` | `/dev` (`prefix`) | `KILL` | `CRITICAL` |
| `RULE-DD-001` | 命令 | `dd`（`of=` 参数） | `/dev/sd*`, `/dev/vd*`, `/dev/nvme*`, `/dev/xvd*`, `/dev/hd*`, `/dev/md*`, `/dev/mapper` | `KILL` | `CRITICAL` |
| `RULE-SHRED-001` | 命令 | `shred` | `/dev/sd*`, `/dev/vd*`, `/dev/nvme*`, `/etc/shadow`, `/etc/passwd` | `KILL` | `CRITICAL` |
| `RULE-PERM-001` | 命令 | `chmod`, `chown`（需 `-R`） | `/`, `/etc`, `/usr`, `/bin`, `/sbin`, `/boot`, `/lib`, `/lib64` | `KILL` | `HIGH` |
| `RULE-POWER-001` | 命令 | `shutdown`, `reboot`, `poweroff`, `halt` | 任意目标 | `ALERT` | `HIGH` |
| `RULE-FW-001` | 命令 | `iptables`, `ip6tables`, `nft`（需 `-F`/`flush`） | 任意目标 | `ALERT` | `MEDIUM` |
| `LSM-DEV-001` | VFS | `write`, `unlink`, `rename` | `/dev/sd*`, `/dev/vd*`, `/dev/nvme*`, `/dev/xvd*`, `/dev/hd*`, `/dev/md*`, `/dev/mapper` | `KILL` | `CRITICAL` |
| `LSM-AUTH-001` | VFS | `write`, `unlink`, `rename` | `/etc/shadow`, `/etc/passwd`, `/etc/sudoers`, `/etc/fstab` | `KILL` | `CRITICAL` |
| `LSM-ROOT-001` | VFS | `unlink`, `rename` | `/data`, `/etc`, `/boot`, `/usr`, `/var`, `/bin`, `/sbin`, `/lib`, `/lib64` (`exact`) | `KILL` | `CRITICAL` |

### 7.7 自定义规则扩展示例

```yaml
command_rules:
  # 示例 1：审计清空定时任务（crontab -r）
  - id: "RULE-CRON-001"
    name: "审计删除当前用户定时任务"
    enabled: true
    binary: "crontab"
    require_recursive_flag: true   # 复用 -r 标志检测
    action: "ALERT"
    severity: "MEDIUM"

vfs_rules:
  # 示例 2：锁定核心业务生产数据目录，禁止任何脚本或命令删除/移动
  - id: "LSM-BIZ-001"
    name: "锁定生产核心数据目录树"
    enabled: true
    ops: ["unlink", "rename"]
    action: "KILL"
    severity: "HIGH"
    targets:
      - path: "/data/prod/mysql"
        match_mode: "prefix"
```

### 7.8 内核态规则容量与边界限制

受 eBPF 校验器与定长 Map 结构约束（定义于 [bpf/tty_rec.h](../bpf/tty_rec.h)），编写规则时需注意以下上限（超出部分会输出 `[WARN]` 日志并跳过/截断）：

| 常量 | 上限值 | 说明 |
| :--- | :---: | :--- |
| `MAX_CMD_RULES` | `32` | 编译展开后的内核命令规则槽总数（多 `binaries` 会分别占用槽位） |
| `MAX_TARGET_RULES` | `64` | 每套缓冲槽内目标路径规则总数 |
| `MAX_TARGETS_PER_RULE` | `16` | 单条内核命令规则关联目标上限（超过 16 个目标时 Go 编译器自动拆分） |
| `MAX_VFS_RULES` | `32` | 编译展开后的内核 VFS 规则总数（每个 `target` 占 1 条） |
| `MAX_EXEMPT_COMMS` | `16` | VFS 豁免进程名总数；单个进程名最长 `15` 字节（`TASK_COMM_LEN - 1`） |
| `MAX_ARG_LEN` | `64` | 单条目标路径最大长度（`< 64` 字节） |
| `MAX_BIN_LEN` | `32` | 单个命令名最大长度（`< 32` 字节） |
| `MAX_RULE_ID_LEN` | `24` | 规则 ID 最大长度（`< 24` 字节） |
| `MAX_ARGS_CHECK` | `16` | `execve/execveat` 检查前 `15` 个参数（`argv[1..15]`） |
| `MAX_CWD_DEPTH` | `10` | 内核态向上拼接 CWD 的 `dentry` 最大深度 |
| `MAX_JOINED_PATH` | `128` | 拼接后的可执行文件路径 / CWD / VFS 路径最大解析长度 |

### 7.9 规则热更新的 3 种方式

1. **Web 后台统一下发（推荐多机集群）**：管理员在「策略规则中心」保存 → Server 自动写入 `rules.yaml` 并生成新 `policy_versions` 版本 → 所有在线 Agent 在下一次心跳（默认 ≤ 15s）自动拉取、原子切换 BPF Map 并回传 `ack`。
2. **本机 `systemd` 热重载**：修改 `/etc/op-audit/rules.yaml` 后执行 `sudo systemctl reload op-audit-agent`（向 Agent 发送 `SIGHUP`）。
3. **单机手动信号热重载**：`sudo kill -HUP $(pidof op-audit)`。

---

## 8. 日常使用与运维手册

### 8.1 上线初始化安全检查清单
1. **修改默认口令**：首次登录 Web 后台后立即修改 `admin` 和 `viewer` 密码。
2. **核验 BPF LSM 状态**：在「主机节点管理」确认重点主机已显示 `BPF LSM (Exec + VFS)` 绿色徽章；若显示降级，按第 4.1 节排查 GRUB 内核启动参数。
3. **保护密钥文件权限**：确认被管主机 `/etc/op-audit/agent.conf` 为 `0600 root:root`；批量接入完成后可按需在后台「轮换注册密钥」（已注册节点的 `agent_token` 不受影响）。
4. **演练豁免列表**：开启 `lsm.scope: all` 前，先在测试机验证定时备份、配置管理工具（Ansible/Salt）是否需加入 `exempt_comms`。

### 8.2 常用运维命令速查

```bash
# 查看服务状态与实时日志（systemd 托管部署）
sudo systemctl status op-audit-server op-audit-agent
sudo journalctl -u op-audit-server -n 100 -f
sudo journalctl -u op-audit-agent -n 100 -f

# 停止服务并彻底屏蔽开机自启（或解除屏蔽）
sudo systemctl stop op-audit-agent op-audit-server
sudo systemctl mask op-audit-server.service op-audit-agent.service
# 如需恢复 systemd 自启:
# sudo systemctl unmask op-audit-server.service op-audit-agent.service && sudo systemctl enable --now op-audit-server

# 按需手动启停脚本（非 systemd 托管模式）
./scripts/op-audit-ctl.sh start all      # 或 start server / start agent
./scripts/op-audit-ctl.sh status         # 查看进程、端口与开机屏蔽状态
./scripts/op-audit-ctl.sh logs server    # 或 logs agent
./scripts/op-audit-ctl.sh stop all       # 先停 Agent 卸载 BPF 钩子，再停 Server

# 热重载 Agent 本地策略（零重启、不中断现有终端会话录像）
sudo systemctl reload op-audit-agent

# 检查 Agent 断网缓冲队列积压情况
ls -la /var/lib/op-audit/agent/spool/{events,sessions,uploads}

# 中心数据安全备份（SQLite WAL 热备建议使用 sqlite3 .backup）
sqlite3 /var/lib/op-audit/server/audit.db ".backup '/backup/audit-$(date +%F).db'"
tar -czf /backup/records-$(date +%F).tar.gz -C /var/lib/op-audit/server records

# 平滑升级二进制（避免覆盖正在运行的文件）
sudo install -m 0755 ./op-audit /usr/local/bin/op-audit.new
sudo mv /usr/local/bin/op-audit.new /usr/local/bin/op-audit
sudo systemctl restart op-audit-server   # 或 op-audit-agent
```

### 8.3 安全事件处置流程
1. 在「安全审计事件」筛选 `状态 = 待处置 (open)` 且 `级别 = CRITICAL / HIGH` 的事件。
2. 点击事件行的「回放」直接定位到对应 `.cast.gz` 录像的 `rel_sec` 时间戳，还原上下文操作过程。
3. 管理员将事件流转标记为 `acknowledged`（已确认）、`resolved`（已解决）或 `false_positive`（误报）并填写处置备注；需要离线留档时点击「导出 CSV」。

---

## 9. REST API、Agent 协议与数据模型速查

### 9.1 Web 后台 REST API（`/api/v1`）

**认证方式**：登录获取 JWT（有效期 24 小时，每次请求均实时查库核验账号启用状态与最新角色），请求头携带 `Authorization: Bearer <jwt>`。

| 权限级别 | 方法与路径 | 说明 |
| :--- | :--- | :--- |
| 公开 | `GET /api/v1/health` | 健康检查与基础状态 |
| 公开 | `POST /api/v1/auth/login` | 登录换取 JWT |
| 登录用户（`admin`/`viewer`） | `GET /api/v1/auth/me`、`POST /api/v1/auth/password`、`POST /api/v1/auth/logout` | 当前用户信息、改密、登出审计 |
| 登录用户 | `GET /api/v1/dashboard/stats` | 态势大屏聚合统计（支持 `?agent_id=`） |
| 登录用户 | `GET /api/v1/agents`、`GET /api/v1/policies/versions` | 主机节点列表与全局策略版本历史 |
| 登录用户 | `GET /api/v1/sessions`、`GET /api/v1/sessions/:id` | 会话检索与详情 |
| 登录用户 | `GET /api/v1/sessions/:id/cast`、`GET /api/v1/sessions/:id/transcript` | 下载/流式播放 `.cast` 录像、提取录像纯文本与关键词检索 |
| 登录用户 | `GET /api/v1/events`、`GET /api/v1/events/export` | 审计事件多维检索与 CSV 导出 |
| 登录用户 | `GET /api/v1/rules`、`GET /api/v1/oplogs` | 获取当前策略配置、查看后台操作审计日志 |
| 仅 `admin` | `PUT /api/v1/events/:id/status` | 处置事件状态与备注 |
| 仅 `admin` | `DELETE /api/v1/sessions/:id`、`POST /api/v1/sessions/resync` | 删除录像会话、重扫本地磁盘索引 |
| 仅 `admin` | `PUT /api/v1/rules`、`POST /api/v1/rules/reload` | 保存策略并生成新版本下发全网、触发重载 |
| 仅 `admin` | `GET /api/v1/agents/enroll`、`POST /api/v1/agents/enroll/rotate` | 获取与轮换集群注册密钥 |
| 仅 `admin` | `PUT /api/v1/agents/:id`、`DELETE /api/v1/agents/:id` | 修改主机分组/启用禁用、删除主机记录 |
| 仅 `admin` | `GET/POST /api/v1/users`、`PUT/DELETE /api/v1/users/:id` | 分级账号管理 |

### 9.2 Agent 出向通讯协议（`/api/v1/agent/*`）

- 注册接口鉴权：`X-Enroll-Token: <enroll_token>`（或 `Authorization: Bearer <enroll_token>`）。
- 业务接口鉴权：`X-Agent-ID: <agent_id>` + `Authorization: Bearer <agent_token>`。

| 方法与路径 | 说明 |
| :--- | :--- |
| `POST /api/v1/agent/register` | 节点注册（上报 OS/内核/LSM/Hooks），下发每机独立 `agent_token` 与当前策略版本 |
| `POST /api/v1/agent/heartbeat` | 定时心跳（上报活跃会话数、Spool 积压、当前规则版本），返回中心最新 `latest_rules_version` |
| `POST /api/v1/agent/events/batch` | 批量上报安全事件（单批 ≤ 500 条，`event_uid` 幂等去重） |
| `POST /api/v1/agent/sessions/upsert` | 上报/更新会话元数据（`session_uid` 幂等 Upsert） |
| `PUT /api/v1/agent/sessions/:uid/upload` | 流式上传归档 `.cast.gz`（支持 `X-Content-SHA256` 完整性校验，单文件 ≤ 100 MB） |
| `GET /api/v1/agent/rules` | 拉取中心最新策略 YAML 与版本号 |
| `POST /api/v1/agent/rules/ack` | 回传策略热更新生效结果（成功版本号或失败原因） |

### 9.3 SQLite 核心数据表（`audit.db`）

| 表名 | 核心用途 |
| :--- | :--- |
| `users` | 分级管理账号（`admin` / `viewer`）、bcrypt 哈希、启用状态与最近登录 IP |
| `agents` | 接入主机资产、分组、内核/LSM 能力、Hooks、`token_hash`、规则版本、心跳与在线状态 |
| `policy_versions` | 中心策略版本历史（递增 `version`、`raw_yaml`、`sha256`、发布人） |
| `tty_sessions` | 多机汇总终端会话元数据（`session_uid` 唯一键、录像归档路径、统计计数） |
| `audit_events` | 多机汇总阻断/告警/截断事件（`event_uid` 唯一去重键、关联会话与处置流转） |
| `operation_logs` | Web 管理后台操作审计日志 |
| `system_settings` | 系统持久化内部键（自动生成的 `jwt_secret`、`enroll_token`） |

---

## 10. 功能验证与常见问题排查（FAQ）

### 10.1 安全无破坏性验证用例

在已启动 Agent（且 BPF LSM 激活）的测试终端中执行以下验证命令（均会在内核执行前被同步拦截并提示 `Permission denied`，不会破坏文件）：

```bash
# 1. 验证参数重排阻断 (RULE-RM-002 -> lsm:bprm_check(EPERM))
rm /data -rf

# 2. 验证相对路径/路径穿越归一化阻断 (RULE-RM-002 -> lsm:bprm_check(EPERM))
rm -rf /tmp/../data

# 3. 验证 dd of= 块设备阻断 (RULE-DD-001 -> lsm:bprm_check(EPERM))
dd if=/dev/zero of=/dev/sda bs=1 count=1

# 4. 验证 VFS 对象级防脚本绕过 (LSM-AUTH-001 -> lsm:file_open(EPERM))
sudo python3 -c 'open("/etc/shadow", "a")'
```

预期现象：
- 终端立即返回 `Permission denied`（或 Python 抛出 `PermissionError: [Errno 13] Permission denied`）。
- 1 秒内在 Web 后台「安全审计事件」中出现对应的 `BLOCKED` 记录，标注触发来源（如 `lsm:bprm_check(EPERM)` / `lsm:file_open(EPERM)`）。
- 会话空闲归档后，在「终端会话与录像」可播放刚才的全过程，且画面中可见自动注入的拦截横幅。

### 10.2 常见问题排查（FAQ）

**Q1：Agent 启动日志提示 `BPF LSM unavailable ... falling back to Tracepoint(SIGKILL) mode`？**
- 原因：宿主机 `/sys/kernel/security/lsm` 未包含 `bpf`。
- 处理：检查内核配置 `grep CONFIG_BPF_LSM /boot/config-$(uname -r)` 确认是否为 `y`，并按 [第 4.1 节](#41-运行环境要求) 在 GRUB 启动参数追加 `bpf` 后重启；若老内核无法开启，可保持 `lsm_mode = "auto"` 继续以 Tracepoint + `SIGKILL` 模式运行。

**Q2：Web 后台保存策略时报 `permission denied` 无法写入 `/etc/op-audit/rules.yaml`？**
- 原因：Server 以非 root 用户 `op-audit` 运行，目录或文件属组权限不足。
- 处理：执行以下命令修复，并确认 `op-audit-server.service` 中包含 `ReadWritePaths=/var/lib/op-audit/server /etc/op-audit`：
  ```bash
  sudo chown root:op-audit /etc/op-audit /etc/op-audit/rules.yaml
  sudo chmod 0770 /etc/op-audit
  sudo chmod 0660 /etc/op-audit/rules.yaml
  ```

**Q3：Agent 日志报 `401 invalid agent credentials` 或 `403 agent is disabled`？**
- 原因：该节点在中心后台被管理员禁用，或中心重建了数据库导致旧 `agent_token` 失效。
- 处理：若被禁用请在后台「主机节点管理」重新启用；若重建了中心库，在 Agent 节点删除缓存凭证后重启即可用 `enroll_token` 重新注册：
  ```bash
  sudo rm -f /var/lib/op-audit/agent/spool/agent_cred.json
  sudo systemctl restart op-audit-agent
  ```

**Q4：修改了 `server.conf` 中的 `admin_pass`，重启 Server 后登录密码为什么没变？**
- 原因：`admin_pass` / `viewer_pass` 仅在首次空库（`users` 表为空）初始化时生效，防止日常重启意外覆盖已修改的生产密码。
- 处理：请在 Web 后台右上角（修改个人密码）或「分级账号管理」中重置密码。

**Q5：网络中断期间的审计事件和终端录像会丢失吗？**
- 不会。Agent 侧本地采集与内核阻断完全独立于中心 Server；断网期间事件、会话元数据与 `.cast.gz` 上传任务会自动持久化到 `spool_dir`，网络恢复后按序补传并由服务端依据 `event_uid`/`session_uid` 自动去重。

**Q6：编译时报错 `bpf_helpers.h: No such file or directory` 或 `llvm-strip: executable file not found`？**
- 确认已安装当前内核对应的 `linux-headers-$(uname -r)`（或 `libbpf-dev`）及 `llvm`，并使用根目录的 `make all` 构建（`Makefile` 会自动探测并设置 `BPF2GO_CFLAGS` 与 `BPF2GO_STRIP`）。
