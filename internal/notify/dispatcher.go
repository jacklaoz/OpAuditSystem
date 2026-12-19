package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/smtp"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"op-audit/internal/store"
)

const DefaultPagerDutyEndpoint = "https://events.pagerduty.com/v2/enqueue"

// AlertMessage 统一的实时安全告警负载
type AlertMessage struct {
	EventType  string    `json:"event_type"` // BLOCKED | ALERT
	Severity   string    `json:"severity"`   // CRITICAL | HIGH | MEDIUM | LOW
	Source     string    `json:"source"`
	RuleID     string    `json:"rule_id"`
	Hostname   string    `json:"hostname"`
	HostIP     string    `json:"host_ip"`
	Username   string    `json:"username"`
	Binary     string    `json:"binary"`
	Target     string    `json:"target"`
	Detail     string    `json:"detail"`
	OccurredAt time.Time `json:"occurred_at"`
}

type ChannelCounters struct {
	OK    int64
	Error int64
}

// Dispatcher 异步非阻塞通知分发器：
// 支持国内（飞书 / 钉钉 / 企业微信）+ 欧美主流（Slack / Microsoft Teams / PagerDuty / Discord / SMTP Email）+ 通用 Webhook
// 同时支持注册 SIEM 外发 Hook（Syslog CEF / Splunk HEC / Datadog）
type Dispatcher struct {
	store  *store.Store
	client *http.Client
	ch     chan AlertMessage
	stopCh chan struct{}

	hookMu   sync.RWMutex
	siemHook func(AlertMessage)

	statMu sync.RWMutex
	stats  map[string]*ChannelCounters
}

func NewDispatcher(st *store.Store) *Dispatcher {
	d := &Dispatcher{
		store: st,
		client: &http.Client{
			Timeout: 6 * time.Second,
		},
		ch:     make(chan AlertMessage, 256),
		stopCh: make(chan struct{}),
		stats:  make(map[string]*ChannelCounters),
	}
	for i := 0; i < 2; i++ {
		go d.worker()
	}
	return d
}

func (d *Dispatcher) SetSIEMHook(fn func(AlertMessage)) {
	if d == nil {
		return
	}
	d.hookMu.Lock()
	d.siemHook = fn
	d.hookMu.Unlock()
}

func (d *Dispatcher) StatsSnapshot() map[string]ChannelCounters {
	out := make(map[string]ChannelCounters)
	if d == nil {
		return out
	}
	d.statMu.RLock()
	for k, v := range d.stats {
		out[k] = *v
	}
	d.statMu.RUnlock()
	return out
}

func (d *Dispatcher) incStat(chType string, ok bool) {
	if d == nil {
		return
	}
	k := strings.ToLower(strings.TrimSpace(chType))
	if k == "" {
		k = "webhook"
	}
	d.statMu.Lock()
	c, exists := d.stats[k]
	if !exists {
		c = &ChannelCounters{}
		d.stats[k] = c
	}
	if ok {
		c.OK++
	} else {
		c.Error++
	}
	d.statMu.Unlock()
}

func (d *Dispatcher) Close() {
	if d == nil {
		return
	}
	select {
	case <-d.stopCh:
	default:
		close(d.stopCh)
	}
}

// Dispatch 非阻塞入队一条审计告警（同时镜像推送至 SIEM 异步导出器）
func (d *Dispatcher) Dispatch(msg AlertMessage) {
	if d == nil || d.store == nil {
		return
	}
	if msg.OccurredAt.IsZero() {
		msg.OccurredAt = time.Now()
	}
	d.hookMu.RLock()
	hook := d.siemHook
	d.hookMu.RUnlock()
	if hook != nil {
		hook(msg)
	}
	select {
	case d.ch <- msg:
	default:
		log.Printf("[NOTIFY WARN] alert queue full, dropping event rule=%s host=%s", msg.RuleID, msg.Hostname)
	}
}

func (d *Dispatcher) DispatchAuditEvent(ev *store.AuditEvent) {
	if d == nil || ev == nil {
		return
	}
	if ev.EventType != "BLOCKED" && ev.EventType != "ALERT" {
		return
	}
	d.Dispatch(AlertMessage{
		EventType:  ev.EventType,
		Severity:   ev.Severity,
		Source:     ev.Source,
		RuleID:     ev.RuleID,
		Hostname:   ev.Hostname,
		HostIP:     ev.HostIP,
		Username:   ev.Username,
		Binary:     ev.Binary,
		Target:     ev.Target,
		OccurredAt: ev.OccurredAt,
	})
}

func (d *Dispatcher) worker() {
	for {
		select {
		case <-d.stopCh:
			return
		case msg := <-d.ch:
			d.deliverAll(msg)
		}
	}
}

func (d *Dispatcher) deliverAll(msg AlertMessage) {
	channels, err := d.store.ListEnabledNotifyChannels()
	if err != nil || len(channels) == 0 {
		return
	}
	for _, ch := range channels {
		if !matchChannelFilter(ch, msg) {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		sendErr := d.SendToChannel(ctx, ch, msg)
		cancel()
		if sendErr != nil {
			d.incStat(ch.Type, false)
			d.store.RecordNotifySendResult(ch.ID, "failed", truncateStr(sendErr.Error(), 480))
		} else {
			d.incStat(ch.Type, true)
			d.store.RecordNotifySendResult(ch.ID, "success", "")
		}
	}
}

func severityOrder(s string) int {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "CRITICAL":
		return 4
	case "HIGH":
		return 3
	case "MEDIUM":
		return 2
	case "LOW":
		return 1
	default:
		return 0
	}
}

func matchChannelFilter(ch store.NotifyChannel, msg AlertMessage) bool {
	if severityOrder(msg.Severity) < severityOrder(ch.MinSeverity) {
		return false
	}
	evTypes := strings.TrimSpace(ch.EventTypes)
	if evTypes == "" || evTypes == "*" {
		return true
	}
	for _, part := range strings.Split(evTypes, ",") {
		if strings.EqualFold(strings.TrimSpace(part), msg.EventType) {
			return true
		}
	}
	return false
}

// SendToChannel 按渠道类型构造规范负载并投递（飞书/钉钉/企微 + Slack/Teams/PagerDuty/Discord/Email + Webhook）
func (d *Dispatcher) SendToChannel(ctx context.Context, ch store.NotifyChannel, msg AlertMessage) error {
	chType := strings.ToLower(strings.TrimSpace(ch.Type))
	if msg.OccurredAt.IsZero() {
		msg.OccurredAt = time.Now()
	}

	if chType == "email" || chType == "smtp" {
		return sendSMTPEmail(ctx, ch.WebhookURL, ch.Secret, msg)
	}

	targetURL := strings.TrimSpace(ch.WebhookURL)
	if chType == "pagerduty" && targetURL == "" {
		targetURL = DefaultPagerDutyEndpoint
	}
	if targetURL == "" {
		return fmt.Errorf("empty webhook_url")
	}

	title := fmt.Sprintf("[%s/%s] OpAudit Security Alert", msg.EventType, msg.Severity)
	bodyText := formatMarkdownBody(msg)
	hostStr := formatHost(msg)
	cmdStr := formatCmdTarget(msg)

	var payload any
	switch chType {
	case "slack":
		// Slack Incoming Webhook Block Kit + 左侧严重级别色条
		fields := []any{
			map[string]any{"type": "mrkdwn", "text": fmt.Sprintf("*Host:*\n`%s`", hostStr)},
			map[string]any{"type": "mrkdwn", "text": fmt.Sprintf("*User:*\n`%s`", emptyDash(msg.Username))},
			map[string]any{"type": "mrkdwn", "text": fmt.Sprintf("*Rule:*\n`%s`", emptyDash(msg.RuleID))},
			map[string]any{"type": "mrkdwn", "text": fmt.Sprintf("*Source:*\n`%s`", emptyDash(msg.Source))},
		}
		blocks := []any{
			map[string]any{
				"type": "header",
				"text": map[string]any{"type": "plain_text", "text": title, "emoji": true},
			},
			map[string]any{
				"type":   "section",
				"fields": fields,
			},
		}
		if cmdStr != "" {
			blocks = append(blocks, map[string]any{
				"type": "section",
				"text": map[string]any{"type": "mrkdwn", "text": fmt.Sprintf("*Command / Target:*\n```%s```", cmdStr)},
			})
		}
		if msg.Detail != "" {
			blocks = append(blocks, map[string]any{
				"type": "section",
				"text": map[string]any{"type": "mrkdwn", "text": fmt.Sprintf("*Detail:* %s", msg.Detail)},
			})
		}
		blocks = append(blocks, map[string]any{
			"type": "context",
			"elements": []any{
				map[string]any{"type": "mrkdwn", "text": fmt.Sprintf("OpAudit · %s", msg.OccurredAt.UTC().Format(time.RFC3339))},
			},
		})
		payload = map[string]any{
			"text": title,
			"attachments": []any{
				map[string]any{
					"color":  severityHexColor(msg.Severity, msg.EventType),
					"blocks": blocks,
				},
			},
		}

	case "teams":
		// Microsoft Teams Power Automate Workflow Webhook (Adaptive Card v1.4)
		facts := []any{
			map[string]any{"title": "Severity", "value": fmt.Sprintf("%s / %s", msg.EventType, msg.Severity)},
			map[string]any{"title": "Host", "value": hostStr},
			map[string]any{"title": "User", "value": emptyDash(msg.Username)},
			map[string]any{"title": "Rule", "value": emptyDash(msg.RuleID)},
			map[string]any{"title": "Source", "value": emptyDash(msg.Source)},
			map[string]any{"title": "Time (UTC)", "value": msg.OccurredAt.UTC().Format(time.RFC3339)},
		}
		if cmdStr != "" {
			facts = append(facts, map[string]any{"title": "Command / Target", "value": cmdStr})
		}
		if msg.Detail != "" {
			facts = append(facts, map[string]any{"title": "Detail", "value": msg.Detail})
		}
		payload = map[string]any{
			"type": "message",
			"attachments": []any{
				map[string]any{
					"contentType": "application/vnd.microsoft.card.adaptive",
					"content": map[string]any{
						"$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
						"type":    "AdaptiveCard",
						"version": "1.4",
						"body": []any{
							map[string]any{
								"type":   "TextBlock",
								"size":   "Medium",
								"weight": "Bolder",
								"color":  teamsAccentColor(msg.Severity, msg.EventType),
								"text":   title,
							},
							map[string]any{
								"type":  "FactSet",
								"facts": facts,
							},
						},
					},
				},
			},
		}

	case "pagerduty":
		// PagerDuty Events API v2 (routing_key 存放于 secret 字段，防明文回显)
		routingKey := strings.TrimSpace(ch.Secret)
		if routingKey == "" {
			return fmt.Errorf("pagerduty routing_key (secret) is required")
		}
		dedup := fmt.Sprintf("op-audit:%s:%s:%s", msg.RuleID, msg.Hostname, msg.Username)
		summary := fmt.Sprintf("[%s/%s] %s on %s by %s", msg.EventType, msg.Severity, emptyDash(msg.RuleID), hostStr, emptyDash(msg.Username))
		if cmdStr != "" {
			summary = truncateStr(summary+" — "+cmdStr, 1020)
		}
		payload = map[string]any{
			"routing_key":  routingKey,
			"event_action": "trigger",
			"dedup_key":    dedup,
			"payload": map[string]any{
				"summary":   summary,
				"source":    hostStr,
				"severity":  pagerDutySeverity(msg.Severity, msg.EventType),
				"timestamp": msg.OccurredAt.UTC().Format(time.RFC3339),
				"component": emptyDash(msg.Source),
				"group":     "op-audit",
				"class":     emptyDash(msg.RuleID),
				"custom_details": map[string]any{
					"event_type": msg.EventType,
					"severity":   msg.Severity,
					"username":   msg.Username,
					"host_ip":    msg.HostIP,
					"binary":     msg.Binary,
					"target":     msg.Target,
					"detail":     msg.Detail,
				},
			},
		}

	case "discord":
		embedFields := []any{
			map[string]any{"name": "Host", "value": "`" + hostStr + "`", "inline": true},
			map[string]any{"name": "User", "value": "`" + emptyDash(msg.Username) + "`", "inline": true},
			map[string]any{"name": "Rule", "value": "`" + emptyDash(msg.RuleID) + "`", "inline": true},
			map[string]any{"name": "Source", "value": "`" + emptyDash(msg.Source) + "`", "inline": true},
		}
		if cmdStr != "" {
			embedFields = append(embedFields, map[string]any{"name": "Command / Target", "value": "```" + cmdStr + "```", "inline": false})
		}
		if msg.Detail != "" {
			embedFields = append(embedFields, map[string]any{"name": "Detail", "value": msg.Detail, "inline": false})
		}
		payload = map[string]any{
			"embeds": []any{
				map[string]any{
					"title":     title,
					"color":     discordDecColor(msg.Severity, msg.EventType),
					"fields":    embedFields,
					"timestamp": msg.OccurredAt.UTC().Format(time.RFC3339),
					"footer":    map[string]any{"text": "OpAudit Operations Audit"},
				},
			},
		}

	case "feishu":
		cnTitle := fmt.Sprintf("[%s/%s] OpAudit 安全通知", msg.EventType, msg.Severity)
		p := map[string]any{
			"msg_type": "interactive",
			"card": map[string]any{
				"header": map[string]any{
					"title":    map[string]any{"tag": "plain_text", "content": cnTitle},
					"template": feishuColor(msg.Severity, msg.EventType),
				},
				"elements": []any{
					map[string]any{
						"tag":     "markdown",
						"content": bodyText,
					},
				},
			},
		}
		if sec := strings.TrimSpace(ch.Secret); sec != "" {
			ts := strconv.FormatInt(time.Now().Unix(), 10)
			sign, err := feishuSign(sec, ts)
			if err == nil {
				p["timestamp"] = ts
				p["sign"] = sign
			}
		}
		payload = p

	case "dingtalk":
		cnTitle := fmt.Sprintf("[%s/%s] OpAudit 安全通知", msg.EventType, msg.Severity)
		if sec := strings.TrimSpace(ch.Secret); sec != "" {
			ts := strconv.FormatInt(time.Now().UnixMilli(), 10)
			sign := dingtalkSign(sec, ts)
			sep := "?"
			if strings.Contains(targetURL, "?") {
				sep = "&"
			}
			targetURL = fmt.Sprintf("%s%stimestamp=%s&sign=%s", targetURL, sep, ts, url.QueryEscape(sign))
		}
		payload = map[string]any{
			"msgtype": "markdown",
			"markdown": map[string]any{
				"title": cnTitle,
				"text":  "### " + cnTitle + "\n\n" + bodyText,
			},
		}

	case "wecom":
		cnTitle := fmt.Sprintf("[%s/%s] OpAudit 安全通知", msg.EventType, msg.Severity)
		payload = map[string]any{
			"msgtype": "markdown",
			"markdown": map[string]any{
				"content": "### " + cnTitle + "\n" + bodyText,
			},
		}

	default: // generic JSON webhook
		payload = map[string]any{
			"title":   title,
			"message": bodyText,
			"event":   msg,
		}
	}

	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	if chType == "webhook" && strings.TrimSpace(ch.Secret) != "" {
		mac := hmac.New(sha256.New, []byte(strings.TrimSpace(ch.Secret)))
		mac.Write(raw)
		req.Header.Set("X-Audit-Signature", "sha256="+fmt.Sprintf("%x", mac.Sum(nil)))
	}

	resp, err := d.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}
	return nil
}

// sendSMTPEmail 通过纯 Go SMTP / STARTTLS / SMTPS 发送告警邮件（兼容 Amazon SES / SendGrid / Postmark / Office 365）
// URL 格式: smtp://smtp.sendgrid.net:587?from=alerts@corp.com&to=sec@corp.com,ops@corp.com&user=apikey&tls=starttls
// 或 smtps://email-smtp.us-east-1.amazonaws.com:465?from=...&to=...&user=...
func sendSMTPEmail(ctx context.Context, rawURL, password string, msg AlertMessage) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || (u.Scheme != "smtp" && u.Scheme != "smtps") {
		return fmt.Errorf("invalid email SMTP URL (expected smtp:// or smtps://)")
	}
	host := u.Hostname()
	port := u.Port()
	if host == "" {
		return fmt.Errorf("missing SMTP host")
	}
	if port == "" {
		if u.Scheme == "smtps" {
			port = "465"
		} else {
			port = "587"
		}
	}
	q := u.Query()
	from := sanitizeMailHeader(q.Get("from"))
	rawTo := q.Get("to")
	user := strings.TrimSpace(q.Get("user"))
	if user == "" && u.User != nil {
		user = u.User.Username()
	}
	if password == "" && u.User != nil {
		password, _ = u.User.Password()
	}
	tlsMode := strings.ToLower(strings.TrimSpace(q.Get("tls")))
	skipVerify := q.Get("skip_verify") == "1" || strings.EqualFold(q.Get("skip_verify"), "true")

	if from == "" || strings.TrimSpace(rawTo) == "" {
		return fmt.Errorf("SMTP URL requires ?from=sender@domain&to=rcpt@domain")
	}
	var rcpts []string
	for _, r := range strings.Split(rawTo, ",") {
		r = sanitizeMailHeader(r)
		if r != "" && strings.Contains(r, "@") {
			rcpts = append(rcpts, r)
		}
	}
	if len(rcpts) == 0 {
		return fmt.Errorf("no valid recipient emails in ?to=")
	}

	addr := net.JoinHostPort(host, port)
	dialer := &net.Dialer{Timeout: 6 * time.Second}
	tlsCfg := &tls.Config{ServerName: host, InsecureSkipVerify: skipVerify} //nolint:gosec

	var conn net.Conn
	if u.Scheme == "smtps" {
		rawConn, dErr := dialer.DialContext(ctx, "tcp", addr)
		if dErr != nil {
			return fmt.Errorf("dial smtps %s: %w", addr, dErr)
		}
		tConn := tls.Client(rawConn, tlsCfg)
		if hErr := tConn.HandshakeContext(ctx); hErr != nil {
			_ = rawConn.Close()
			return fmt.Errorf("smtps handshake: %w", hErr)
		}
		conn = tConn
	} else {
		rawConn, dErr := dialer.DialContext(ctx, "tcp", addr)
		if dErr != nil {
			return fmt.Errorf("dial smtp %s: %w", addr, dErr)
		}
		conn = rawConn
	}
	defer conn.Close()

	c, err := smtp.NewClient(conn, host)
	if err != nil {
		return fmt.Errorf("smtp client init: %w", err)
	}
	defer c.Close()

	if u.Scheme == "smtp" && tlsMode != "none" && tlsMode != "false" {
		if ok, _ := c.Extension("STARTTLS"); ok {
			if err := c.StartTLS(tlsCfg); err != nil {
				return fmt.Errorf("smtp starttls: %w", err)
			}
		} else if tlsMode == "starttls" || tlsMode == "required" {
			return fmt.Errorf("smtp server does not support STARTTLS")
		}
	}

	if user != "" && password != "" {
		if ok, _ := c.Extension("AUTH"); ok {
			if err := c.Auth(smtp.PlainAuth("", user, password, host)); err != nil {
				return fmt.Errorf("smtp auth failed: %w", err)
			}
		}
	}

	if err := c.Mail(from); err != nil {
		return fmt.Errorf("smtp MAIL FROM: %w", err)
	}
	for _, r := range rcpts {
		if err := c.Rcpt(r); err != nil {
			return fmt.Errorf("smtp RCPT TO %s: %w", r, err)
		}
	}
	wc, err := c.Data()
	if err != nil {
		return fmt.Errorf("smtp DATA: %w", err)
	}
	subject := sanitizeMailHeader(fmt.Sprintf("[OpAudit %s/%s] %s on %s", msg.EventType, msg.Severity, emptyDash(msg.RuleID), formatHost(msg)))
	mailBody := fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\nOpAudit Security Alert\r\n======================\r\nEvent:    %s\r\nSeverity: %s\r\nTime:     %s\r\nHost:     %s\r\nUser:     %s\r\nSource:   %s\r\nRule ID:  %s\r\nCommand:  %s\r\nDetail:   %s\r\n",
		from, strings.Join(rcpts, ", "), subject, msg.OccurredAt.UTC().Format(time.RFC1123Z),
		msg.EventType, msg.Severity, msg.OccurredAt.UTC().Format(time.RFC3339),
		formatHost(msg), emptyDash(msg.Username), emptyDash(msg.Source), emptyDash(msg.RuleID),
		emptyDash(formatCmdTarget(msg)), emptyDash(msg.Detail),
	)
	if _, err := io.WriteString(wc, mailBody); err != nil {
		_ = wc.Close()
		return err
	}
	if err := wc.Close(); err != nil {
		return err
	}
	return c.Quit()
}

// sanitizeMailHeader 剔除 CR/LF 防止 SMTP 邮件头注入漏洞
func sanitizeMailHeader(s string) string {
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.ReplaceAll(s, "\n", "")
	return strings.TrimSpace(s)
}

func formatHost(m AlertMessage) string {
	if m.HostIP != "" && m.HostIP != m.Hostname && m.Hostname != "" {
		return fmt.Sprintf("%s (%s)", m.Hostname, m.HostIP)
	}
	if m.Hostname != "" {
		return m.Hostname
	}
	if m.HostIP != "" {
		return m.HostIP
	}
	return "-"
}

func formatCmdTarget(m AlertMessage) string {
	if m.Binary != "" && m.Target != "" {
		return fmt.Sprintf("%s -> %s", m.Binary, m.Target)
	}
	if m.Binary != "" {
		return m.Binary
	}
	return m.Target
}

func emptyDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

func formatMarkdownBody(m AlertMessage) string {
	lines := []string{
		fmt.Sprintf("- **时间**：%s", m.OccurredAt.Format("2006-01-02 15:04:05")),
		fmt.Sprintf("- **主机**：%s", formatHost(m)),
		fmt.Sprintf("- **用户**：%s", emptyDash(m.Username)),
		fmt.Sprintf("- **事件 / 级别**：%s / **%s**", m.EventType, m.Severity),
		fmt.Sprintf("- **来源 / 规则**：`%s` / `%s`", emptyDash(m.Source), emptyDash(m.RuleID)),
	}
	if m.Binary != "" || m.Target != "" {
		lines = append(lines, fmt.Sprintf("- **命令 / 目标**：`%s` → `%s`", m.Binary, m.Target))
	}
	if m.Detail != "" {
		lines = append(lines, fmt.Sprintf("- **说明**：%s", m.Detail))
	}
	return strings.Join(lines, "\n")
}

func severityHexColor(sev, evType string) string {
	if evType == "BLOCKED" || strings.EqualFold(sev, "CRITICAL") {
		return "#dc2626"
	}
	if strings.EqualFold(sev, "HIGH") {
		return "#ea580c"
	}
	if strings.EqualFold(sev, "MEDIUM") {
		return "#f59e0b"
	}
	return "#2563eb"
}

func discordDecColor(sev, evType string) int {
	if evType == "BLOCKED" || strings.EqualFold(sev, "CRITICAL") {
		return 0xdc2626
	}
	if strings.EqualFold(sev, "HIGH") {
		return 0xea580c
	}
	if strings.EqualFold(sev, "MEDIUM") {
		return 0xf59e0b
	}
	return 0x2563eb
}

func teamsAccentColor(sev, evType string) string {
	if evType == "BLOCKED" || strings.EqualFold(sev, "CRITICAL") {
		return "Attention"
	}
	if strings.EqualFold(sev, "HIGH") || strings.EqualFold(sev, "MEDIUM") {
		return "Warning"
	}
	return "Accent"
}

func pagerDutySeverity(sev, evType string) string {
	if evType == "BLOCKED" || strings.EqualFold(sev, "CRITICAL") {
		return "critical"
	}
	switch strings.ToUpper(strings.TrimSpace(sev)) {
	case "HIGH":
		return "error"
	case "MEDIUM":
		return "warning"
	default:
		return "info"
	}
}

func feishuColor(sev, evType string) string {
	if evType == "BLOCKED" || strings.EqualFold(sev, "CRITICAL") {
		return "red"
	}
	if strings.EqualFold(sev, "HIGH") {
		return "orange"
	}
	return "blue"
}

func feishuSign(secret, timestamp string) (string, error) {
	stringToSign := timestamp + "\n" + secret
	h := hmac.New(sha256.New, []byte(stringToSign))
	_, err := h.Write(nil)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(h.Sum(nil)), nil
}

func dingtalkSign(secret, timestampMs string) string {
	stringToSign := timestampMs + "\n" + secret
	h := hmac.New(sha256.New, []byte(secret))
	h.Write([]byte(stringToSign))
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

func truncateStr(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max]
}
