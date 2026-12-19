package web

import (
	"crypto/subtle"
	"fmt"
	"net"
	"net/http"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
)

func (s *Server) registerMetricsRoute() {
	s.router.GET("/metrics", s.handlePrometheusMetrics)
}

func promEscapeLabel(v string) string {
	r := strings.NewReplacer(`\`, `\\`, "\n", `\n`, `"`, `\"`)
	return r.Replace(v)
}

func isLoopbackRequest(c *gin.Context) bool {
	// 优先检查真实套接字远端地址（避免客户端伪造 X-Forwarded-For 绕过本地校验）
	host, _, err := net.SplitHostPort(strings.TrimSpace(c.Request.RemoteAddr))
	if err != nil {
		host = strings.TrimSpace(c.Request.RemoteAddr)
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (s *Server) extractMetricsToken(c *gin.Context) string {
	auth := strings.TrimSpace(c.GetHeader("Authorization"))
	if strings.HasPrefix(auth, "Bearer ") {
		return strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
	}
	return strings.TrimSpace(c.Query("token"))
}

func (s *Server) isValidSessionJWT(raw string) bool {
	if raw == "" || len(s.jwtSecret) == 0 || s.opts.Store == nil {
		return false
	}
	var claims authClaims
	tok, err := jwt.ParseWithClaims(raw, &claims, func(token *jwt.Token) (any, error) {
		if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method")
		}
		return s.jwtSecret, nil
	})
	if err != nil || !tok.Valid || claims.Scope == "mfa" {
		return false
	}
	u, err := s.opts.Store.GetUserByID(claims.UserID)
	return err == nil && u != nil && u.Enabled
}

func (s *Server) authorizeMetricsRequest(c *gin.Context) bool {
	provided := s.extractMetricsToken(c)
	want := strings.TrimSpace(s.opts.MetricsToken)
	if want != "" {
		if provided != "" && subtle.ConstantTimeCompare([]byte(provided), []byte(want)) == 1 {
			return true
		}
		return s.isValidSessionJWT(provided)
	}
	if s.isValidSessionJWT(provided) {
		return true
	}
	return isLoopbackRequest(c)
}

func (s *Server) handlePrometheusMetrics(c *gin.Context) {
	if !s.authorizeMetricsRequest(c) {
		c.Header("WWW-Authenticate", `Bearer realm="op-audit-metrics"`)
		c.String(http.StatusUnauthorized, "# unauthorized: supply Bearer OP_AUDIT_METRICS_TOKEN or valid session JWT\n")
		return
	}

	var b strings.Builder
	b.Grow(4096)

	st := s.engineStatus()
	dbDriver := "sqlite"
	ftsEngine := "like_fallback"
	if s.opts.Store != nil {
		dbDriver = s.opts.Store.DBDriver()
		ftsEngine = s.opts.Store.FTSEngine()
	}

	b.WriteString("# HELP op_audit_info OpAudit server build and runtime metadata.\n")
	b.WriteString("# TYPE op_audit_info gauge\n")
	fmt.Fprintf(&b, "op_audit_info{os=\"%s\",arch=\"%s\",db_driver=\"%s\",fts_engine=\"%s\",firewall_backend=\"%s\"} 1\n",
		promEscapeLabel(runtime.GOOS),
		promEscapeLabel(runtime.GOARCH),
		promEscapeLabel(dbDriver),
		promEscapeLabel(ftsEngine),
		promEscapeLabel(st.FirewallBackend),
	)

	startRef := s.startedAt
	if !st.StartedAt.IsZero() {
		startRef = st.StartedAt
	}
	uptime := time.Since(startRef).Seconds()
	if uptime < 0 {
		uptime = 0
	}
	b.WriteString("# HELP op_audit_uptime_seconds Process uptime in seconds.\n")
	b.WriteString("# TYPE op_audit_uptime_seconds gauge\n")
	fmt.Fprintf(&b, "op_audit_uptime_seconds %.3f\n", uptime)

	tunnelsOnline := 0
	if s.tunnelHub != nil {
		tunnelsOnline = len(s.tunnelHub.OnlineAgentIDs())
	}
	b.WriteString("# HELP op_audit_reverse_tunnels_online Number of connected Agent WebSocket/yamux reverse tunnels.\n")
	b.WriteString("# TYPE op_audit_reverse_tunnels_online gauge\n")
	fmt.Fprintf(&b, "op_audit_reverse_tunnels_online %d\n", tunnelsOnline)

	if s.opts.Store != nil {
		cnt := s.opts.Store.GetPrometheusCounts()
		fts := s.opts.Store.GetSearchIndexStatus()

		b.WriteString("# HELP op_audit_agents_total Total registered host agents.\n")
		b.WriteString("# TYPE op_audit_agents_total gauge\n")
		fmt.Fprintf(&b, "op_audit_agents_total %d\n", cnt.AgentsTotal)

		b.WriteString("# HELP op_audit_agents_online Currently online host agents.\n")
		b.WriteString("# TYPE op_audit_agents_online gauge\n")
		fmt.Fprintf(&b, "op_audit_agents_online %d\n", cnt.AgentsOnline)

		b.WriteString("# HELP op_audit_agents_lsm_exec_active Online agents with BPF LSM exec blocking active.\n")
		b.WriteString("# TYPE op_audit_agents_lsm_exec_active gauge\n")
		fmt.Fprintf(&b, "op_audit_agents_lsm_exec_active %d\n", cnt.AgentsLSMExecActive)

		b.WriteString("# HELP op_audit_agents_lsm_vfs_active Online agents with BPF LSM VFS file protection active.\n")
		b.WriteString("# TYPE op_audit_agents_lsm_vfs_active gauge\n")
		fmt.Fprintf(&b, "op_audit_agents_lsm_vfs_active %d\n", cnt.AgentsLSMVFSActive)

		b.WriteString("# HELP op_audit_events_total Total security audit events grouped by event_type.\n")
		b.WriteString("# TYPE op_audit_events_total counter\n")
		fmt.Fprintf(&b, "op_audit_events_total{event_type=\"BLOCKED\"} %d\n", cnt.EventsBlocked)
		fmt.Fprintf(&b, "op_audit_events_total{event_type=\"ALERT\"} %d\n", cnt.EventsAlert)

		b.WriteString("# HELP op_audit_events_critical_total Total CRITICAL severity security events.\n")
		b.WriteString("# TYPE op_audit_events_critical_total counter\n")
		fmt.Fprintf(&b, "op_audit_events_critical_total %d\n", cnt.EventsCritical)

		b.WriteString("# HELP op_audit_events_open Unacknowledged open security events.\n")
		b.WriteString("# TYPE op_audit_events_open gauge\n")
		fmt.Fprintf(&b, "op_audit_events_open %d\n", cnt.EventsOpen)

		b.WriteString("# HELP op_audit_tty_sessions_total Total host TTY audit sessions.\n")
		b.WriteString("# TYPE op_audit_tty_sessions_total counter\n")
		fmt.Fprintf(&b, "op_audit_tty_sessions_total %d\n", cnt.TTYSessionsTotal)

		b.WriteString("# HELP op_audit_tty_sessions_active Currently active host TTY sessions.\n")
		b.WriteString("# TYPE op_audit_tty_sessions_active gauge\n")
		fmt.Fprintf(&b, "op_audit_tty_sessions_active %d\n", cnt.TTYSessionsActive)

		b.WriteString("# HELP op_audit_ssh_sessions_total Total Web/Native SSH bastion sessions.\n")
		b.WriteString("# TYPE op_audit_ssh_sessions_total counter\n")
		fmt.Fprintf(&b, "op_audit_ssh_sessions_total %d\n", cnt.SSHSessionsTotal)

		b.WriteString("# HELP op_audit_ssh_sessions_active Currently active SSH bastion sessions.\n")
		b.WriteString("# TYPE op_audit_ssh_sessions_active gauge\n")
		fmt.Fprintf(&b, "op_audit_ssh_sessions_active %d\n", cnt.SSHSessionsActive)

		b.WriteString("# HELP op_audit_ssh_commands_total Total recorded SSH/K8s commands.\n")
		b.WriteString("# TYPE op_audit_ssh_commands_total counter\n")
		fmt.Fprintf(&b, "op_audit_ssh_commands_total %d\n", cnt.SSHCommandsTotal)

		b.WriteString("# HELP op_audit_ssh_assets_total Total managed SSH assets.\n")
		b.WriteString("# TYPE op_audit_ssh_assets_total gauge\n")
		fmt.Fprintf(&b, "op_audit_ssh_assets_total %d\n", cnt.SSHAssetsTotal)

		b.WriteString("# HELP op_audit_db_audit_logs_total Total SQL database audit log entries.\n")
		b.WriteString("# TYPE op_audit_db_audit_logs_total counter\n")
		fmt.Fprintf(&b, "op_audit_db_audit_logs_total %d\n", cnt.DBAuditLogsTotal)

		b.WriteString("# HELP op_audit_db_assets_total Total managed database assets.\n")
		b.WriteString("# TYPE op_audit_db_assets_total gauge\n")
		fmt.Fprintf(&b, "op_audit_db_assets_total %d\n", cnt.DBAssetsTotal)

		b.WriteString("# HELP op_audit_wg_peers_total Total configured WireGuard VPN peers.\n")
		b.WriteString("# TYPE op_audit_wg_peers_total gauge\n")
		fmt.Fprintf(&b, "op_audit_wg_peers_total %d\n", cnt.WGPeersTotal)

		b.WriteString("# HELP op_audit_wg_peers_online Currently online WireGuard VPN peers.\n")
		b.WriteString("# TYPE op_audit_wg_peers_online gauge\n")
		fmt.Fprintf(&b, "op_audit_wg_peers_online %d\n", cnt.WGPeersOnline)

		b.WriteString("# HELP op_audit_users_total Total platform user accounts.\n")
		b.WriteString("# TYPE op_audit_users_total gauge\n")
		fmt.Fprintf(&b, "op_audit_users_total %d\n", cnt.UsersTotal)

		b.WriteString("# HELP op_audit_recording_storage_bytes Total archived recording bytes across TTY and SSH sessions.\n")
		b.WriteString("# TYPE op_audit_recording_storage_bytes gauge\n")
		fmt.Fprintf(&b, "op_audit_recording_storage_bytes %d\n", cnt.RecordingStorageBytes)

		b.WriteString("# HELP op_audit_search_indexed_recordings Total recordings indexed into FTS5/ngram screen search.\n")
		b.WriteString("# TYPE op_audit_search_indexed_recordings gauge\n")
		fmt.Fprintf(&b, "op_audit_search_indexed_recordings %d\n", fts.IndexedRecordings)

		b.WriteString("# HELP op_audit_search_pending_recordings Recordings pending FTS screen indexing.\n")
		b.WriteString("# TYPE op_audit_search_pending_recordings gauge\n")
		fmt.Fprintf(&b, "op_audit_search_pending_recordings %d\n", fts.PendingRecordings)

		b.WriteString("# HELP op_audit_search_text_chunks_total Total screen transcript text chunks indexed.\n")
		b.WriteString("# TYPE op_audit_search_text_chunks_total gauge\n")
		fmt.Fprintf(&b, "op_audit_search_text_chunks_total %d\n", fts.TotalTextChunks)
	}

	b.WriteString("# HELP op_audit_siem_exported_total SIEM export delivery counts by sink and status.\n")
	b.WriteString("# TYPE op_audit_siem_exported_total counter\n")
	if s.siemExp != nil {
		snap := s.siemExp.StatsSnapshot()
		sinks := make([]string, 0, len(snap))
		for k := range snap {
			sinks = append(sinks, k)
		}
		sort.Strings(sinks)
		for _, k := range sinks {
			sc := snap[k]
			fmt.Fprintf(&b, "op_audit_siem_exported_total{sink=\"%s\",status=\"ok\"} %d\n", promEscapeLabel(k), sc.OK)
			fmt.Fprintf(&b, "op_audit_siem_exported_total{sink=\"%s\",status=\"error\"} %d\n", promEscapeLabel(k), sc.Error)
		}
	}

	b.WriteString("# HELP op_audit_notify_sent_total Alert notification dispatch counts by channel type and status.\n")
	b.WriteString("# TYPE op_audit_notify_sent_total counter\n")
	if s.notifier != nil {
		snap := s.notifier.StatsSnapshot()
		chs := make([]string, 0, len(snap))
		for k := range snap {
			chs = append(chs, k)
		}
		sort.Strings(chs)
		for _, k := range chs {
			nc := snap[k]
			fmt.Fprintf(&b, "op_audit_notify_sent_total{channel=\"%s\",status=\"ok\"} %d\n", promEscapeLabel(k), nc.OK)
			fmt.Fprintf(&b, "op_audit_notify_sent_total{channel=\"%s\",status=\"error\"} %d\n", promEscapeLabel(k), nc.Error)
		}
	}

	c.Data(http.StatusOK, "text/plain; version=0.0.4; charset=utf-8", []byte(b.String()))
}
