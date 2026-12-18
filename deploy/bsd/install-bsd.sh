#!/bin/sh
# ==============================================================================
# OpAudit BSD 原生一键安装向导 (POSIX sh，兼容 FreeBSD / OpenBSD / NetBSD)
# 支持部署：
#   1) server : 零依赖 BSD 原生中心管理后台 (SQLite FTS5 / MySQL ngram / MySQL + S3-MinIO)
#   2) agent  : BSD 主机审计代理 (FreeBSD L1+L2 OpenBSM+snp / OpenBSD·NetBSD L1 PTY+Tunnel)
#
# 示例：
#   sh install-bsd.sh server --profile sqlite
#   sh install-bsd.sh server --profile mysql-s3 --db-host 10.0.0.5 --db-user audit --db-pass '***' --db-name audit --s3-endpoint 10.0.0.6:9000 --s3-bucket recs --s3-access-key ak --s3-secret-key sk
#   sh install-bsd.sh agent --server-url http://10.0.0.10:8080 --enroll-token op_audit_enroll_xxx --group bsd-prod
# ==============================================================================
set -eu

OS_NAME=$(uname -s)
ARCH_RAW=$(uname -m)
case "${ARCH_RAW}" in
    amd64|x86_64) ARCH="amd64" ;;
    arm64|aarch64) ARCH="arm64" ;;
    *) ARCH="${ARCH_RAW}" ;;
esac

case "${OS_NAME}" in
    FreeBSD)
        CONF_DIR="/usr/local/etc/op-audit"
        RCD_DIR="/usr/local/etc/rc.d"
        OS_SLUG="freebsd"
        ;;
    OpenBSD)
        CONF_DIR="/etc/op-audit"
        RCD_DIR="/etc/rc.d"
        OS_SLUG="openbsd"
        ;;
    NetBSD)
        CONF_DIR="/usr/pkg/etc/op-audit"
        RCD_DIR="/etc/rc.d"
        OS_SLUG="netbsd"
        ;;
    *)
        echo "[ERR] 本脚本面向 FreeBSD / OpenBSD / NetBSD，当前系统: ${OS_NAME}" >&2
        exit 1
        ;;
esac

BIN_DEST="/usr/local/bin/op-audit"
DATA_DIR="/var/db/op-audit"
RUN_DIR="/var/run/op-audit"
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)

ROLE="${1:-}"
if [ -n "${ROLE}" ]; then
    shift
else
    echo "============================================================"
    echo " OpAudit BSD 原生部署向导 (${OS_NAME} ${ARCH})"
    echo "============================================================"
    printf "请选择部署角色 [1=中心管理后台(server) / 2=主机审计代理(agent)] (默认 1): "
    read -r ans || ans="1"
    if [ "${ans}" = "2" ]; then
        ROLE="agent"
    else
        ROLE="server"
    fi
fi

PROFILE=""
WEB_ADDR=":8080"
SSH_GW=":2222"
DB_HOST="127.0.0.1"
DB_PORT="3306"
DB_USER="op_audit"
DB_PASS=""
DB_NAME="op_audit"
S3_ENDPOINT=""
S3_BUCKET="op-audit-recordings"
S3_AK=""
S3_SK=""
S3_SSL="false"
S3_DELETE_LOCAL="false"
SERVER_URL=""
ENROLL_TOKEN=""
GROUP_NAME="${OS_SLUG}-prod"
BIN_SRC=""
NON_INTERACTIVE="0"

while [ "$#" -gt 0 ]; do
    case "$1" in
        --bin) BIN_SRC="$2"; shift 2 ;;
        --profile) PROFILE="$2"; NON_INTERACTIVE="1"; shift 2 ;;
        --web-addr) WEB_ADDR="$2"; shift 2 ;;
        --ssh-gateway) SSH_GW="$2"; shift 2 ;;
        --db-host) DB_HOST="$2"; shift 2 ;;
        --db-port) DB_PORT="$2"; shift 2 ;;
        --db-user) DB_USER="$2"; shift 2 ;;
        --db-pass) DB_PASS="$2"; shift 2 ;;
        --db-name) DB_NAME="$2"; shift 2 ;;
        --s3-endpoint) S3_ENDPOINT="$2"; shift 2 ;;
        --s3-bucket) S3_BUCKET="$2"; shift 2 ;;
        --s3-access-key) S3_AK="$2"; shift 2 ;;
        --s3-secret-key) S3_SK="$2"; shift 2 ;;
        --s3-ssl) S3_SSL="$2"; shift 2 ;;
        --s3-delete-local) S3_DELETE_LOCAL="$2"; shift 2 ;;
        --server-url) SERVER_URL="$2"; NON_INTERACTIVE="1"; shift 2 ;;
        --enroll-token) ENROLL_TOKEN="$2"; shift 2 ;;
        --group) GROUP_NAME="$2"; shift 2 ;;
        *) echo "[WARN] 忽略未知参数: $1" >&2; shift ;;
    esac
done

if [ "$(id -u)" -ne 0 ]; then
    echo "[ERR] 请使用 root 权限执行安装脚本 (su / sudo / doas)" >&2
    exit 1
fi

# 定位二进制文件
if [ -z "${BIN_SRC}" ]; then
    for cand in \
        "${SCRIPT_DIR}/../../dist/op-audit-${OS_SLUG}-${ARCH}" \
        "${SCRIPT_DIR}/op-audit-${OS_SLUG}-${ARCH}" \
        "${SCRIPT_DIR}/op-audit" \
        "${BIN_DEST}"; do
        if [ -f "${cand}" ]; then
            BIN_SRC="${cand}"
            break
        fi
    done
fi
if [ -z "${BIN_SRC}" ] || [ ! -f "${BIN_SRC}" ]; then
    echo "[ERR] 未找到 ${OS_SLUG}-${ARCH} 二进制，请使用 --bin /path/to/op-audit-${OS_SLUG}-${ARCH}" >&2
    exit 1
fi

mkdir -p /usr/local/bin "${CONF_DIR}" "${DATA_DIR}/records" "${DATA_DIR}/spool" "${RUN_DIR}"
chmod 0750 "${CONF_DIR}" "${DATA_DIR}" "${DATA_DIR}/records" "${DATA_DIR}/spool"
chmod 0755 "${RUN_DIR}"

if [ "${BIN_SRC}" != "${BIN_DEST}" ]; then
    install -m 0755 "${BIN_SRC}" "${BIN_DEST}"
fi

# 复制默认 rules.yaml（不覆盖已有规则）
if [ ! -f "${CONF_DIR}/rules.yaml" ]; then
    if [ -f "${SCRIPT_DIR}/../../rules.yaml" ]; then
        install -m 0640 "${SCRIPT_DIR}/../../rules.yaml" "${CONF_DIR}/rules.yaml"
    else
        cat > "${CONF_DIR}/rules.yaml" <<'EOF'
version: "3.0"
recording:
  enabled: true
lsm:
  mode: auto
  scope: login_or_tty
command_rules: []
vfs_rules: []
EOF
        chmod 0640 "${CONF_DIR}/rules.yaml"
    fi
fi

if [ "${ROLE}" = "server" ]; then
    if [ -z "${PROFILE}" ]; then
        echo ""
        echo "请选择中心后台数据库与录像归档方案："
        echo "  1) SQLite (默认，内置 FTS5 trigram 全文搜屏) + 本地磁盘录像"
        echo "  2) MySQL 8.0 (内置 FULLTEXT ngram) + 本地磁盘录像"
        echo "  3) MySQL 8.0 + S3/MinIO 对象存储归档"
        printf "请输入选项 [1/2/3] (默认 1): "
        read -r p_ans || p_ans="1"
        case "${p_ans}" in
            2) PROFILE="mysql" ;;
            3) PROFILE="mysql-s3" ;;
            *) PROFILE="sqlite" ;;
        esac
    fi

    if [ "${NON_INTERACTIVE}" = "0" ] && [ "${PROFILE}" != "sqlite" ]; then
        printf "MySQL 主机 (默认 %s): " "${DB_HOST}"; read -r v || v=""; [ -n "$v" ] && DB_HOST="$v"
        printf "MySQL 端口 (默认 %s): " "${DB_PORT}"; read -r v || v=""; [ -n "$v" ] && DB_PORT="$v"
        printf "MySQL 用户名 (默认 %s): " "${DB_USER}"; read -r v || v=""; [ -n "$v" ] && DB_USER="$v"
        printf "MySQL 密码: "; stty -echo 2>/dev/null || true; read -r DB_PASS || DB_PASS=""; stty echo 2>/dev/null || true; echo ""
        printf "MySQL 数据库名 (默认 %s): " "${DB_NAME}"; read -r v || v=""; [ -n "$v" ] && DB_NAME="$v"
    fi
    if [ "${NON_INTERACTIVE}" = "0" ] && [ "${PROFILE}" = "mysql-s3" ]; then
        printf "S3/MinIO Endpoint (如 127.0.0.1:9000): "; read -r S3_ENDPOINT || S3_ENDPOINT=""
        printf "S3 Bucket (默认 %s): " "${S3_BUCKET}"; read -r v || v=""; [ -n "$v" ] && S3_BUCKET="$v"
        printf "S3 AccessKey: "; read -r S3_AK || S3_AK=""
        printf "S3 SecretKey: "; stty -echo 2>/dev/null || true; read -r S3_SK || S3_SK=""; stty echo 2>/dev/null || true; echo ""
    fi

    CONF_FILE="${CONF_DIR}/server-bsd.conf"
    cat > "${CONF_FILE}" <<EOF
mode = server
web-addr = ${WEB_ADDR}
ssh-gateway-addr = ${SSH_GW}
rules = ${CONF_DIR}/rules.yaml
records = ${DATA_DIR}/records
EOF

    if [ "${PROFILE}" = "sqlite" ]; then
        cat >> "${CONF_FILE}" <<EOF
db-type = sqlite
db = ${DATA_DIR}/audit.db
storage-backend = local
EOF
    else
        cat >> "${CONF_FILE}" <<EOF
db-type = mysql
db-host = ${DB_HOST}
db-port = ${DB_PORT}
db-user = ${DB_USER}
db-pass = ${DB_PASS}
db-name = ${DB_NAME}
db-tls = preferred
EOF
        if [ "${PROFILE}" = "mysql-s3" ]; then
            cat >> "${CONF_FILE}" <<EOF
storage-backend = s3
s3-endpoint = ${S3_ENDPOINT}
s3-bucket = ${S3_BUCKET}
s3-access-key = ${S3_AK}
s3-secret-key = ${S3_SK}
s3-use-ssl = ${S3_SSL}
s3-path-style = true
s3-auto-create = true
s3-delete-local = ${S3_DELETE_LOCAL}
EOF
        else
            echo "storage-backend = local" >> "${CONF_FILE}"
        fi
    fi
    chmod 0640 "${CONF_FILE}"

    RC_SRC="${SCRIPT_DIR}/${OS_SLUG}-rc.d-op-audit-server"
    install -m 0555 "${RC_SRC}" "${RCD_DIR}/op_audit_server"

    case "${OS_NAME}" in
        FreeBSD)
            sysrc op_audit_server_enable="YES"
            sysrc op_audit_server_conf="${CONF_FILE}"
            service op_audit_server restart || service op_audit_server start
            ;;
        OpenBSD)
            rcctl enable op_audit_server
            rcctl restart op_audit_server
            ;;
        NetBSD)
            grep -q "^op_audit_server=" /etc/rc.conf 2>/dev/null || echo "op_audit_server=YES" >> /etc/rc.conf
            /etc/rc.d/op_audit_server restart || /etc/rc.d/op_audit_server start
            ;;
    esac

    echo ""
    echo "[OK] BSD 原生中心管理后台 (${OS_NAME} ${ARCH}, profile=${PROFILE}) 安装启动完成！"
    echo "  - 配置文件 : ${CONF_FILE}"
    echo "  - Web 后台 : http://<本机IP>${WEB_ADDR}"
    echo "  - SSH 网关 : ssh <web_user>@<本机IP> -p ${SSH_GW#:}"
    echo "  - WireGuard: 后台 [WireGuard VPN 审计] 可直接同步至内核 wg0 + BSD pf(4) 锚点"
else
    if [ "${NON_INTERACTIVE}" = "0" ]; then
        printf "中心管理后台 URL (如 http://10.0.0.10:8080): "; read -r SERVER_URL || SERVER_URL=""
        printf "集群接入令牌 (Enroll Token): "; read -r ENROLL_TOKEN || ENROLL_TOKEN=""
        printf "主机分组名 (默认 %s): " "${GROUP_NAME}"; read -r v || v=""; [ -n "$v" ] && GROUP_NAME="$v"
    fi
    if [ -z "${SERVER_URL}" ] || [ -z "${ENROLL_TOKEN}" ]; then
        echo "[ERR] Agent 模式必须提供 --server-url 与 --enroll-token" >&2
        exit 1
    fi

    CONF_FILE="${CONF_DIR}/agent-bsd.conf"
    cat > "${CONF_FILE}" <<EOF
mode = agent
server-url = ${SERVER_URL}
enroll-token = ${ENROLL_TOKEN}
group = ${GROUP_NAME}
heartbeat-sec = 15
rules = ${CONF_DIR}/rules.yaml
spool-dir = ${DATA_DIR}/spool
records = ${DATA_DIR}/records
keep-local-records = false
pty-socket = ${RUN_DIR}/pty.sock
bsd-auditpipe = /dev/auditpipe
bsd-snp = true
bsd-kill = false
EOF
    chmod 0640 "${CONF_FILE}"

    if [ "${OS_NAME}" = "FreeBSD" ]; then
        install -m 0555 "${SCRIPT_DIR}/freebsd-rc.d-op-audit-agent" "${RCD_DIR}/op_audit"
        sysrc auditd_enable="YES"
        service auditd status >/dev/null 2>&1 || service auditd start || true
        kldload -n snp 2>/dev/null || true
        sysrc op_audit_enable="YES"
        sysrc op_audit_conf="${CONF_FILE}"
        service op_audit restart || service op_audit start
    elif [ "${OS_NAME}" = "OpenBSD" ]; then
        install -m 0555 "${SCRIPT_DIR}/openbsd-rc.d-op-audit-agent" "${RCD_DIR}/op_audit"
        rcctl enable op_audit
        rcctl restart op_audit
    fi

    echo ""
    echo "[OK] BSD 主机审计 Agent (${OS_NAME} ${ARCH}) 安装启动完成！"
    echo "  - 查看 sshd ForceCommand + pf(4) 加固片段："
    echo "    ${BIN_DEST} -mode print-bsd-setup -bastion-ips <中心后台IP> -ssh-port 22"
fi
