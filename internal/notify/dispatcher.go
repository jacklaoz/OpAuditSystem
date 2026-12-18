package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"op-audit/internal/store"
)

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

// Dispatcher 异步非阻塞 Webhook 告警分发器（支持飞书 / 钉钉 / 企业微信 / 通用 Webhook）
type Dispatcher struct {
	store  *store.Store
	client *http.Client
	ch     chan AlertMessage
	stopCh chan struct{}
}

func NewDispatcher(st *store.Store) *Dispatcher {
	d := &Dispatcher{
		store: st,
		client: &http.Client{
			Timeout: 6 * time.Second,
		},
		ch:     make(chan AlertMessage, 256),
		stopCh: make(chan struct{}),
	}
	for i := 0; i < 2; i++ {
		go d.worker()
	}
	return d
}

func (d *Dispatcher) Close() {
	select {
	case <-d.stopCh:
	default:
		close(d.stopCh)
	}
}

// Dispatch 非阻塞入队一条审计告警（队列满时静默丢弃，绝不阻塞主业务链路）
func (d *Dispatcher) Dispatch(msg AlertMessage) {
	if d == nil || d.store == nil {
		return
	}
	if msg.OccurredAt.IsZero() {
		msg.OccurredAt = time.Now()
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
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		sendErr := d.SendToChannel(ctx, ch, msg)
		cancel()
		if sendErr != nil {
			d.store.RecordNotifySendResult(ch.ID, "failed", truncateStr(sendErr.Error(), 480))
		} else {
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

// SendToChannel 按渠道类型构造规范负载并投递
func (d *Dispatcher) SendToChannel(ctx context.Context, ch store.NotifyChannel, msg AlertMessage) error {
	targetURL := strings.TrimSpace(ch.WebhookURL)
	if targetURL == "" {
		return fmt.Errorf("empty webhook_url")
	}

	title := fmt.Sprintf("[%s/%s] OpAudit 安全通知", msg.EventType, msg.Severity)
	bodyText := formatMarkdownBody(msg)

	var payload any
	switch strings.ToLower(strings.TrimSpace(ch.Type)) {
	case "feishu":
		p := map[string]any{
			"msg_type": "interactive",
			"card": map[string]any{
				"header": map[string]any{
					"title":    map[string]any{"tag": "plain_text", "content": title},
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
				"title": title,
				"text":  "### " + title + "\n\n" + bodyText,
			},
		}

	case "wecom":
		payload = map[string]any{
			"msgtype": "markdown",
			"markdown": map[string]any{
				"content": "### " + title + "\n" + bodyText,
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
	if strings.ToLower(strings.TrimSpace(ch.Type)) == "webhook" && strings.TrimSpace(ch.Secret) != "" {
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

func formatMarkdownBody(m AlertMessage) string {
	hostStr := m.Hostname
	if m.HostIP != "" && m.HostIP != m.Hostname {
		hostStr = fmt.Sprintf("%s (%s)", m.Hostname, m.HostIP)
	}
	lines := []string{
		fmt.Sprintf("- **时间**：%s", m.OccurredAt.Format("2006-01-02 15:04:05")),
		fmt.Sprintf("- **主机**：%s", hostStr),
		fmt.Sprintf("- **用户**：%s", m.Username),
		fmt.Sprintf("- **事件 / 级别**：%s / **%s**", m.EventType, m.Severity),
		fmt.Sprintf("- **来源 / 规则**：`%s` / `%s`", m.Source, m.RuleID),
	}
	if m.Binary != "" || m.Target != "" {
		lines = append(lines, fmt.Sprintf("- **命令 / 目标**：`%s` → `%s`", m.Binary, m.Target))
	}
	if m.Detail != "" {
		lines = append(lines, fmt.Sprintf("- **说明**：%s", m.Detail))
	}
	return strings.Join(lines, "\n")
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
