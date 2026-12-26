#!/usr/bin/env bash
set -euo pipefail

# OpAudit 本地手动启停脚本（配合 systemd 开机屏蔽，按需手动启动）
# 用法:
#   ./scripts/op-audit-ctl.sh start [all|server|agent]    # 启动服务（默认 all：中心后台 + 本机 eBPF Agent）
#   ./scripts/op-audit-ctl.sh stop  [all|server|agent]    # 优雅停止服务（默认 all）
#   ./scripts/op-audit-ctl.sh restart [all|server|agent]  # 重启服务
#   ./scripts/op-audit-ctl.sh status                      # 查看运行状态、监听端口与开机屏蔽状态
#   ./scripts/op-audit-ctl.sh logs  [server|agent]        # 查看最近日志（默认 server）

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
BIN_PATH="${OP_AUDIT_BIN:-$REPO_DIR/op-audit}"

RUN_DIR="${OP_AUDIT_RUN_DIR:-/var/tmp/op-audit-run}"
SERVER_PID="$RUN_DIR/server.pid"
SERVER_LOG="$RUN_DIR/server.log"
AGENT_PID="$RUN_DIR/agent.pid"
AGENT_LOG="$RUN_DIR/agent.log"

WEB_ADDR="${OP_AUDIT_WEB_ADDR:-:8080}"
SSH_GW_ADDR="${OP_AUDIT_SSH_GATEWAY_ADDR:-:2222}"
DB_PATH="${OP_AUDIT_DB:-$REPO_DIR/audit.db}"
RULES_PATH="${OP_AUDIT_RULES:-$REPO_DIR/rules.yaml}"
RECORDS_DIR="${OP_AUDIT_RECORDS:-$REPO_DIR/records}"
SERVER_URL="${OP_AUDIT_SERVER_URL:-http://127.0.0.1:8080}"
AGENT_GROUP="${OP_AUDIT_GROUP:-local-verify}"
AGENT_SPOOL="${OP_AUDIT_AGENT_SPOOL:-/var/tmp/op-audit-agent/spool}"
AGENT_RECORDS="${OP_AUDIT_AGENT_RECORDS:-/var/tmp/op-audit-agent/records}"
HEARTBEAT_SEC="${OP_AUDIT_HEARTBEAT_SEC:-10}"

mkdir -p "$RUN_DIR"

pid_alive() {
  local pid="$1"
  [[ -n "$pid" && "$pid" =~ ^[0-9]+$ ]] && kill -0 "$pid" 2>/dev/null
}

read_pid() {
  local f="$1"
  if [[ -r "$f" ]]; then
    tr -d '[:space:]' < "$f" 2>/dev/null || true
  elif [[ -f "$f" ]]; then
    sudo cat "$f" 2>/dev/null | tr -d '[:space:]' || true
  fi
}

find_running_pid() {
  local role="$1"
  local pf="$SERVER_PID"
  [[ "$role" == "agent" ]] && pf="$AGENT_PID"
  local p
  p="$(read_pid "$pf")"
  if pid_alive "$p"; then
    echo "$p"
    return 0
  fi
  pgrep -f "op-audit -mode ${role}" 2>/dev/null | head -n1 || true
}

resolve_enroll_token() {
  if [[ -n "${OP_AUDIT_ENROLL_TOKEN:-}" ]]; then
    printf '%s' "$OP_AUDIT_ENROLL_TOKEN"
    return 0
  fi
  if [[ -f "$DB_PATH" ]] && command -v python3 >/dev/null 2>&1; then
    python3 - "$DB_PATH" <<'PY' 2>/dev/null || true
import sqlite3, sys
conn = sqlite3.connect(sys.argv[1])
row = conn.execute("SELECT value FROM system_settings WHERE key='enroll_token'").fetchone()
if row and row[0]:
    sys.stdout.write(row[0].strip())
PY
  fi
}

ensure_bin() {
  if [[ ! -x "$BIN_PATH" ]]; then
    echo "错误: 未找到可执行文件 $BIN_PATH"
    echo "请先在项目根目录执行: CGO_ENABLED=0 go build -trimpath -ldflags=\"-s -w\" -o op-audit ."
    exit 1
  fi
}

start_server() {
  ensure_bin
  local existing
  existing="$(find_running_pid server)"
  if [[ -n "$existing" ]]; then
    echo "[server] 已在运行 (PID=$existing, Web=$WEB_ADDR, SSH=$SSH_GW_ADDR)"
    return 0
  fi

  mkdir -p "$RECORDS_DIR"
  echo "[server] 正在启动中心管理后台 ($WEB_ADDR / SSH $SSH_GW_ADDR)..."
  (
    cd "$REPO_DIR"
    nohup "$BIN_PATH" -mode server \
      -web-addr "$WEB_ADDR" \
      -ssh-gateway-addr "$SSH_GW_ADDR" \
      -db "$DB_PATH" \
      -rules "$RULES_PATH" \
      -records "$RECORDS_DIR" \
      </dev/null >>"$SERVER_LOG" 2>&1 &
    echo $! > "$SERVER_PID"
  )

  local pid
  pid="$(read_pid "$SERVER_PID")"
  local health_url="${SERVER_URL%/}/api/v1/health"
  for _ in $(seq 1 20); do
    if ! pid_alive "$pid"; then
      echo "[server] 启动失败，最近日志如下："
      tail -n 20 "$SERVER_LOG" || true
      exit 1
    fi
    if curl -fsS --max-time 1 "$health_url" >/dev/null 2>&1; then
      echo "[server] 启动成功 (PID=$pid) -> $SERVER_URL"
      echo "         日志: $SERVER_LOG"
      return 0
    fi
    sleep 0.5
  done
  echo "[server] 进程已启动 (PID=$pid)，但健康检查超时，请查看日志: $SERVER_LOG"
}

start_agent() {
  ensure_bin
  local existing
  existing="$(find_running_pid agent)"
  if [[ -n "$existing" ]]; then
    echo "[agent]  已在运行 (PID=$existing)"
    return 0
  fi

  local token
  token="$(resolve_enroll_token)"
  if [[ -z "$token" ]]; then
    echo "[agent]  错误: 未获取到 enroll_token。请先启动 server 生成数据库，或设置环境变量 OP_AUDIT_ENROLL_TOKEN。"
    exit 1
  fi

  echo "[agent]  正在以 root 权限启动本机 eBPF/BPF LSM Agent (需要 sudo)..."
  sudo mkdir -p "$AGENT_SPOOL" "$AGENT_RECORDS" "$RUN_DIR"
  sudo env \
    BIN_PATH="$BIN_PATH" \
    REPO_DIR="$REPO_DIR" \
    SERVER_URL="$SERVER_URL" \
    ENROLL_TOKEN="$token" \
    AGENT_GROUP="$AGENT_GROUP" \
    HEARTBEAT_SEC="$HEARTBEAT_SEC" \
    AGENT_SPOOL="$AGENT_SPOOL" \
    AGENT_RECORDS="$AGENT_RECORDS" \
    RULES_PATH="$RULES_PATH" \
    AGENT_LOG="$AGENT_LOG" \
    AGENT_PID="$AGENT_PID" \
    bash -c '
      cd "$REPO_DIR"
      nohup "$BIN_PATH" -mode agent \
        -server-url "$SERVER_URL" \
        -enroll-token "$ENROLL_TOKEN" \
        -group "$AGENT_GROUP" \
        -heartbeat-sec "$HEARTBEAT_SEC" \
        -spool-dir "$AGENT_SPOOL" \
        -records "$AGENT_RECORDS" \
        -rules "$RULES_PATH" \
        </dev/null >>"$AGENT_LOG" 2>&1 &
      echo $! > "$AGENT_PID"
    '

  sleep 1.5
  local pid
  pid="$(read_pid "$AGENT_PID")"
  if [[ -n "$pid" ]] && sudo kill -0 "$pid" 2>/dev/null; then
    echo "[agent]  启动成功 (PID=$pid) -> 上报至 $SERVER_URL"
    echo "         日志: $AGENT_LOG"
  else
    echo "[agent]  启动失败，最近日志如下："
    sudo tail -n 20 "$AGENT_LOG" 2>/dev/null || true
    exit 1
  fi
}

stop_role() {
  local role="$1"
  local use_sudo="false"
  local pf="$SERVER_PID"
  if [[ "$role" == "agent" ]]; then
    use_sudo="true"
    pf="$AGENT_PID"
  fi

  local pid
  pid="$(find_running_pid "$role")"
  if [[ -z "$pid" ]]; then
    echo "[$role] 未在运行"
    if [[ "$use_sudo" == "true" ]]; then
      sudo rm -f "$pf" 2>/dev/null || true
    else
      rm -f "$pf" 2>/dev/null || true
    fi
    return 0
  fi

  echo "[$role] 正在优雅停止 (PID=$pid)..."
  if [[ "$use_sudo" == "true" ]]; then
    sudo kill -TERM "$pid" 2>/dev/null || true
  else
    kill -TERM "$pid" 2>/dev/null || true
  fi

  for _ in $(seq 1 20); do
    if [[ "$use_sudo" == "true" ]]; then
      sudo kill -0 "$pid" 2>/dev/null || break
    else
      kill -0 "$pid" 2>/dev/null || break
    fi
    sleep 0.5
  done

  if [[ "$use_sudo" == "true" ]]; then
    if sudo kill -0 "$pid" 2>/dev/null; then
      sudo kill -KILL "$pid" 2>/dev/null || true
    fi
    sudo rm -f "$pf" 2>/dev/null || true
  else
    if kill -0 "$pid" 2>/dev/null; then
      kill -KILL "$pid" 2>/dev/null || true
    fi
    rm -f "$pf" 2>/dev/null || true
  fi
  echo "[$role] 已停止"
}

show_status() {
  local sp ap
  sp="$(find_running_pid server)"
  ap="$(find_running_pid agent)"

  echo "=== OpAudit 运行状态 ==="
  if [[ -n "$sp" ]]; then
    echo "  Server : RUNNING (PID=$sp, Web=$WEB_ADDR, SSH=$SSH_GW_ADDR)"
  else
    echo "  Server : STOPPED"
  fi
  if [[ -n "$ap" ]]; then
    echo "  Agent  : RUNNING (PID=$ap, eBPF/BPF LSM active)"
  else
    echo "  Agent  : STOPPED"
  fi

  echo "=== 开机自启状态 (systemd) ==="
  for unit in op-audit-server.service op-audit-agent.service; do
    local st
    st="$(systemctl is-enabled "$unit" 2>/dev/null || true)"
    echo "  $unit : ${st:-not-installed}"
  done

  echo "=== 监听端口 ==="
  ss -tlnp 2>/dev/null | grep -E ':8080 |:2222 ' || echo "  (无 8080/2222 监听)"
  echo "=== 日志路径 ==="
  echo "  Server log : $SERVER_LOG"
  echo "  Agent  log : $AGENT_LOG"
}

show_logs() {
  local target="${1:-server}"
  if [[ "$target" == "agent" ]]; then
    sudo tail -n 50 -f "$AGENT_LOG"
  else
    tail -n 50 -f "$SERVER_LOG"
  fi
}

ACTION="${1:-status}"
TARGET="${2:-all}"

case "$ACTION" in
  start)
    case "$TARGET" in
      server) start_server ;;
      agent)  start_agent ;;
      all)    start_server; start_agent ;;
      *)      echo "未知目标: $TARGET (可选: all | server | agent)"; exit 1 ;;
    esac
    ;;
  stop)
    case "$TARGET" in
      server) stop_role server ;;
      agent)  stop_role agent ;;
      all)    stop_role agent; stop_role server ;;
      *)      echo "未知目标: $TARGET (可选: all | server | agent)"; exit 1 ;;
    esac
    ;;
  restart)
    "$0" stop "$TARGET"
    "$0" start "$TARGET"
    ;;
  status)
    show_status
    ;;
  logs)
    show_logs "${2:-server}"
    ;;
  *)
    echo "用法: $0 {start|stop|restart|status|logs} [all|server|agent]"
    exit 1
    ;;
esac
