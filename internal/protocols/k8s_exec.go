package protocols

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"op-audit/internal/notify"
	"op-audit/internal/rules"
	"op-audit/internal/sshbastion"
	"op-audit/internal/storage"
	"op-audit/internal/store"

	"github.com/gorilla/websocket"
	"gopkg.in/yaml.v3"
)

// ==================== 纯 Go 轻量 Kubeconfig 解析与 K8s Pod Exec 审计录像引擎 ====================

type ParsedKubeConfig struct {
	Server    string
	Token     string
	TLSConfig *tls.Config
}

type kubeYAML struct {
	CurrentContext string `yaml:"current-context"`
	Clusters       []struct {
		Name    string `yaml:"name"`
		Cluster struct {
			Server                   string `yaml:"server"`
			CertificateAuthorityData string `yaml:"certificate-authority-data"`
			InsecureSkipTLSVerify    bool   `yaml:"insecure-skip-tls-verify"`
		} `yaml:"cluster"`
	} `yaml:"clusters"`
	Contexts []struct {
		Name    string `yaml:"name"`
		Context struct {
			Cluster string `yaml:"cluster"`
			User    string `yaml:"user"`
		} `yaml:"context"`
	} `yaml:"contexts"`
	Users []struct {
		Name string `yaml:"name"`
		User struct {
			Token                 string `yaml:"token"`
			ClientCertificateData string `yaml:"client-certificate-data"`
			ClientKeyData         string `yaml:"client-key-data"`
		} `yaml:"user"`
	} `yaml:"users"`
}

func ParseKubeconfig(rawYAML, overrideServer string) (*ParsedKubeConfig, error) {
	var kc kubeYAML
	if err := yaml.Unmarshal([]byte(rawYAML), &kc); err != nil {
		return nil, fmt.Errorf("解析 kubeconfig YAML 失败: %w", err)
	}
	if len(kc.Clusters) == 0 {
		return nil, errors.New("kubeconfig 中未找到集群配置")
	}

	clusterName := kc.Clusters[0].Name
	userName := ""
	if len(kc.Users) > 0 {
		userName = kc.Users[0].Name
	}
	if kc.CurrentContext != "" {
		for _, ctx := range kc.Contexts {
			if ctx.Name == kc.CurrentContext {
				if ctx.Context.Cluster != "" {
					clusterName = ctx.Context.Cluster
				}
				if ctx.Context.User != "" {
					userName = ctx.Context.User
				}
				break
			}
		}
	}

	var server, caB64 string
	var insecure bool
	for _, c := range kc.Clusters {
		if c.Name == clusterName {
			server = strings.TrimRight(strings.TrimSpace(c.Cluster.Server), "/")
			caB64 = c.Cluster.CertificateAuthorityData
			insecure = c.Cluster.InsecureSkipTLSVerify
			break
		}
	}
	if strings.TrimSpace(overrideServer) != "" {
		server = strings.TrimRight(strings.TrimSpace(overrideServer), "/")
	}
	if server == "" {
		return nil, errors.New("kubeconfig 缺少 cluster.server 地址")
	}
	u, err := url.Parse(server)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, errors.New("无效的 Kubernetes API Server URL")
	}

	tlsCfg := &tls.Config{InsecureSkipVerify: insecure}
	if caB64 != "" {
		if caPEM, decErr := base64.StdEncoding.DecodeString(caB64); decErr == nil {
			pool := x509.NewCertPool()
			if pool.AppendCertsFromPEM(caPEM) {
				tlsCfg.RootCAs = pool
			}
		}
	}

	var token string
	for _, usr := range kc.Users {
		if usr.Name == userName {
			token = strings.TrimSpace(usr.User.Token)
			if usr.User.ClientCertificateData != "" && usr.User.ClientKeyData != "" {
				certPEM, err1 := base64.StdEncoding.DecodeString(usr.User.ClientCertificateData)
				keyPEM, err2 := base64.StdEncoding.DecodeString(usr.User.ClientKeyData)
				if err1 == nil && err2 == nil {
					if cert, cErr := tls.X509KeyPair(certPEM, keyPEM); cErr == nil {
						tlsCfg.Certificates = []tls.Certificate{cert}
					}
				}
			}
			break
		}
	}

	return &ParsedKubeConfig{
		Server:    server,
		Token:     token,
		TLSConfig: tlsCfg,
	}, nil
}

func (k *ParsedKubeConfig) doGET(ctx context.Context, apiPath string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, k.Server+apiPath, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if k.Token != "" {
		req.Header.Set("Authorization", "Bearer "+k.Token)
	}
	cli := &http.Client{
		Timeout:   10 * time.Second,
		Transport: &http.Transport{TLSClientConfig: k.TLSConfig},
	}
	resp, err := cli.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("K8s API HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return body, nil
}

type K8sPodSummary struct {
	Name       string   `json:"name"`
	Namespace  string   `json:"namespace"`
	Phase      string   `json:"phase"`
	PodIP      string   `json:"pod_ip"`
	NodeName   string   `json:"node_name"`
	Containers []string `json:"containers"`
}

func ListK8sNamespaces(ctx context.Context, rawKubeconfig, overrideServer string) ([]string, error) {
	kc, err := ParseKubeconfig(rawKubeconfig, overrideServer)
	if err != nil {
		return nil, err
	}
	raw, err := kc.doGET(ctx, "/api/v1/namespaces")
	if err != nil {
		return nil, err
	}
	var doc struct {
		Items []struct {
			Metadata struct {
				Name string `json:"name"`
			} `json:"metadata"`
		} `json:"items"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(doc.Items))
	for _, it := range doc.Items {
		if it.Metadata.Name != "" {
			out = append(out, it.Metadata.Name)
		}
	}
	return out, nil
}

func ListK8sPods(ctx context.Context, rawKubeconfig, overrideServer, namespace string) ([]K8sPodSummary, error) {
	kc, err := ParseKubeconfig(rawKubeconfig, overrideServer)
	if err != nil {
		return nil, err
	}
	ns := strings.TrimSpace(namespace)
	if ns == "" {
		ns = "default"
	}
	raw, err := kc.doGET(ctx, "/api/v1/namespaces/"+url.PathEscape(ns)+"/pods")
	if err != nil {
		return nil, err
	}
	var doc struct {
		Items []struct {
			Metadata struct {
				Name      string `json:"name"`
				Namespace string `json:"namespace"`
			} `json:"metadata"`
			Spec struct {
				NodeName   string `json:"nodeName"`
				Containers []struct {
					Name string `json:"name"`
				} `json:"containers"`
			} `yaml:"spec" json:"spec"`
			Status struct {
				Phase string `json:"phase"`
				PodIP string `json:"podIP"`
			} `json:"status"`
		} `json:"items"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	out := make([]K8sPodSummary, 0, len(doc.Items))
	for _, it := range doc.Items {
		cs := make([]string, 0, len(it.Spec.Containers))
		for _, c := range it.Spec.Containers {
			cs = append(cs, c.Name)
		}
		out = append(out, K8sPodSummary{
			Name:       it.Metadata.Name,
			Namespace:  it.Metadata.Namespace,
			Phase:      it.Status.Phase,
			PodIP:      it.Status.PodIP,
			NodeName:   it.Spec.NodeName,
			Containers: cs,
		})
	}
	return out, nil
}

type K8sExecParams struct {
	Cluster        *store.K8sCluster
	RawKubeconfig  string
	Namespace      string
	Pod            string
	Container      string
	Shell          string
	WebUserID      uint
	WebUsername    string
	ClientIP       string
	Cols           int
	Rows           int
	RecordsDir     string
	RulesPath      string
	Store          *store.Store
	StorageMgr     *storage.Manager
	Notifier       *notify.Dispatcher
}

// BridgeK8sPodExecWS 建立 WebSocket <-> K8s v4.channel.k8s.io Exec 审计通道（复用 .cast.gz 全程录像 + 高危命令预拦截）
func BridgeK8sPodExecWS(ws *websocket.Conn, p K8sExecParams) {
	defer ws.Close()
	var wsMu sync.Mutex
	sendWS := func(msg map[string]any) {
		wsMu.Lock()
		defer wsMu.Unlock()
		_ = ws.SetWriteDeadline(time.Now().Add(10 * time.Second))
		_ = ws.WriteJSON(msg)
	}

	kc, err := ParseKubeconfig(p.RawKubeconfig, p.Cluster.APIServer)
	if err != nil {
		sendWS(map[string]any{"type": "status", "state": "error", "message": err.Error()})
		return
	}

	if p.Cols <= 0 {
		p.Cols = 120
	}
	if p.Rows <= 0 {
		p.Rows = 36
	}
	shell := strings.TrimSpace(p.Shell)
	if shell == "" {
		shell = "/bin/sh"
	}

	wsBase := kc.Server
	if strings.HasPrefix(wsBase, "https://") {
		wsBase = "wss://" + strings.TrimPrefix(wsBase, "https://")
	} else if strings.HasPrefix(wsBase, "http://") {
		wsBase = "ws://" + strings.TrimPrefix(wsBase, "http://")
	}
	q := url.Values{}
	q.Set("stdin", "1")
	q.Set("stdout", "1")
	q.Set("stderr", "1")
	q.Set("tty", "1")
	q.Add("command", shell)
	if strings.TrimSpace(p.Container) != "" {
		q.Set("container", strings.TrimSpace(p.Container))
	}
	targetURL := fmt.Sprintf("%s/api/v1/namespaces/%s/pods/%s/exec?%s",
		wsBase, url.PathEscape(p.Namespace), url.PathEscape(p.Pod), q.Encode())

	dialer := websocket.Dialer{
		TLSClientConfig:  kc.TLSConfig,
		HandshakeTimeout: 10 * time.Second,
		Subprotocols:     []string{"v4.channel.k8s.io"},
	}
	hdr := http.Header{}
	if kc.Token != "" {
		hdr.Set("Authorization", "Bearer "+kc.Token)
	}
	upConn, resp, err := dialer.Dial(targetURL, hdr)
	if err != nil {
		msg := fmt.Sprintf("连接 K8s Pod Exec 失败: %v", err)
		if resp != nil {
			msg = fmt.Sprintf("连接 K8s Pod Exec 失败 (HTTP %d): %v", resp.StatusCode, err)
		}
		sendWS(map[string]any{"type": "status", "state": "error", "message": msg})
		return
	}
	defer upConn.Close()

	now := time.Now()
	rnd, _ := store.RandomHex(5)
	sessUID := fmt.Sprintf("k8s-%d-%s", now.Unix(), rnd)
	fileName := fmt.Sprintf("k8s_%s_%s_%s.cast.gz", p.WebUsername, p.Pod, sessUID)
	finalPath := filepath.Join(p.RecordsDir, "k8s", now.Format("2006-01"), fileName)

	dbSess := &store.SSHSession{
		SessionUID:  sessUID,
		AssetName:   fmt.Sprintf("[K8s] %s/%s/%s", p.Cluster.Name, p.Namespace, p.Pod),
		Host:        kc.Server,
		Port:        443,
		RemoteUser:  p.Container,
		WebUserID:   p.WebUserID,
		WebUsername: p.WebUsername,
		ClientIP:    p.ClientIP,
		Cols:        p.Cols,
		Rows:        p.Rows,
		Status:      store.SSHSessionActive,
		FileName:    fileName,
		FilePath:    finalPath,
		StartedAt:   now,
	}
	if err := p.Store.CreateSSHSession(dbSess); err != nil {
		sendWS(map[string]any{"type": "status", "state": "error", "message": "创建 K8s 审计会话失败"})
		return
	}

	rec, err := sshbastion.NewCastRecorder(finalPath, p.Cols, p.Rows,
		fmt.Sprintf("K8s %s/%s/%s (%s)", p.Cluster.Name, p.Namespace, p.Pod, p.WebUsername), now)
	if err != nil {
		sendWS(map[string]any{"type": "status", "state": "error", "message": "初始化 K8s 录像失败"})
		return
	}
	rec.WriteBanner(fmt.Sprintf("\x1b[36m[K8S EXEC AUDIT] 平台用户=%s | 集群=%s | Pod=%s/%s | 全程录像已开启\x1b[0m\r\n",
		p.WebUsername, p.Cluster.Name, p.Namespace, p.Pod))
	rec.Flush()

	sendWS(map[string]any{
		"type":            "meta",
		"session_uid":     sessUID,
		"session_id":      dbSess.ID,
		"asset_name":      dbSess.AssetName,
		"host":            p.Namespace + "/" + p.Pod,
		"remote_user":     p.Container,
		"web_username":    p.WebUsername,
		"recording":       true,
		"block_dangerous": p.Cluster.BlockDangerous,
	})
	sendWS(map[string]any{"type": "status", "state": "connected", "message": "已接入 K8s 容器终端（全程录像与高危拦截生效）"})

	var upMu sync.Mutex
	writeUp := func(channelByte byte, payload []byte) error {
		upMu.Lock()
		defer upMu.Unlock()
		frame := make([]byte, 1+len(payload))
		frame[0] = channelByte
		copy(frame[1:], payload)
		return upConn.WriteMessage(websocket.BinaryMessage, frame)
	}
	// 发送初始窗口大小（K8s channel 4 = resize JSON）
	resizeBytes, _ := json.Marshal(map[string]int{"Width": p.Cols, "Height": p.Rows})
	_ = writeUp(4, resizeBytes)

	parser := sshbastion.NewLineAuditParser()

	defer func() {
		closedPath, fSize, durSec, outBytes, _ := rec.Close()
		end := time.Now()
		_ = p.Store.UpdateSSHSession(sessUID, map[string]any{
			"status":       store.SSHSessionClosed,
			"file_size":    fSize,
			"duration_sec": durSec,
			"output_bytes": outBytes,
			"ended_at":     &end,
		})
		if closedPath != "" {
			go func(path string) {
				if p.Store != nil {
					if sess, err := p.Store.GetSSHSessionByUID(sessUID); err == nil && sess != nil {
						_, _ = p.Store.IndexRecordingFile(store.RecordingTypeSSH, sess.ID, path)
					}
				}
				if p.StorageMgr != nil && p.StorageMgr.IsS3Enabled() {
					relKey := fmt.Sprintf("k8s/%s/%s", now.Format("2006-01"), filepath.Base(fileName))
					p.StorageMgr.EnqueueArchive(storage.ArchiveJob{
						ObjectKey: relKey,
						LocalPath: path,
						OnArchived: func(fullKey string, sz int64, _ string) {
							_ = p.Store.UpdateSSHSessionStorageByUID(sessUID, store.StorageBackendS3, fullKey, sz)
						},
					})
				}
			}(closedPath)
		}
	}()

	// K8s stdout/stderr -> 录像 + 前端 WebSocket
	doneCh := make(chan struct{})
	go func() {
		defer close(doneCh)
		for {
			_, msg, err := upConn.ReadMessage()
			if err != nil {
				return
			}
			if len(msg) <= 1 {
				continue
			}
			chID := msg[0]
			data := msg[1:]
			if chID == 1 || chID == 2 {
				parser.ObserveStdout(data)
				text := rec.WriteOutput(data)
				if text != "" {
					sendWS(map[string]any{"type": "output", "data": text})
				}
			}
		}
	}()

	// 前端键盘输入 -> 命令审计/高危拦截 -> K8s stdin (channel 0)
	for {
		var clientMsg struct {
			Type string `json:"type"`
			Data string `json:"data"`
			Cols int    `json:"cols"`
			Rows int    `json:"rows"`
		}
		if err := ws.ReadJSON(&clientMsg); err != nil {
			break
		}
		switch clientMsg.Type {
		case "resize":
			if clientMsg.Cols > 0 && clientMsg.Rows > 0 {
				rb, _ := json.Marshal(map[string]int{"Width": clientMsg.Cols, "Height": clientMsg.Rows})
				_ = writeUp(4, rb)
				rec.WriteResize(clientMsg.Cols, clientMsg.Rows)
			}
		case "input":
			if clientMsg.Data == "" {
				continue
			}
			rec.WriteInput(clientMsg.Data)
			inBytes := []byte(clientMsg.Data)
			var forward []byte
			for _, b := range inBytes {
				if b == '\r' || b == '\n' {
					parsedList := parser.FeedInput(string([]byte{b}))
					blockedThisLine := false
					for _, pc := range parsedList {
						cmdLine := pc.Command
						if cmdLine == "" {
							continue
						}
						cfg, _ := rules.LoadConfig(p.RulesPath)
						ev := sshbastion.EvaluateCommand(cmdLine, p.Cluster.BlockDangerous, cfg)
						if pc.Redacted {
							ev = sshbastion.CommandVerdict{RiskLevel: store.SSHRiskNormal, Action: store.SSHCmdActionAllow}
						}
						if ev.Action == store.SSHCmdActionBlock && p.Cluster.BlockDangerous {
							blockedThisLine = true
							_ = p.Store.CreateSSHCommandLog(&store.SSHCommandLog{
								SessionID:   dbSess.ID,
								SessionUID:  sessUID,
								AssetName:   dbSess.AssetName,
								Host:        p.Namespace + "/" + p.Pod,
								RemoteUser:  p.Container,
								WebUsername: p.WebUsername,
								Command:     cmdLine,
								RiskLevel:   ev.RiskLevel,
								MatchedRule: ev.MatchedRule,
								Action:      store.SSHCmdActionBlock,
								RelSec:      rec.RelSec(),
							})
							banner := fmt.Sprintf("\r\n\x1b[41;37m[K8S BASTION BLOCKED] 高危命令已拦截 (rule=%s, cmd=%q)\x1b[0m\r\n", ev.MatchedRule, cmdLine)
							rec.WriteBanner(banner)
							sendWS(map[string]any{"type": "output", "data": banner})
							sendWS(map[string]any{"type": "audit", "action": "BLOCK", "rule_id": ev.MatchedRule, "command": cmdLine, "risk_level": ev.RiskLevel})
							if p.Notifier != nil {
								p.Notifier.DispatchAuditEvent(&store.AuditEvent{
									EventUID:  fmt.Sprintf("k8s-%d", time.Now().UnixNano()),
									AgentID:   "k8s-bastion",
									Hostname:  dbSess.AssetName,
									EventType: "BLOCKED",
									Source:    "k8s:exec(BLOCK)",
									RuleID:    ev.MatchedRule,
									Severity:  ev.RiskLevel,
									Action:    "KILL",
									Username:  p.WebUsername,
									Target:    cmdLine,
								})
							}
							if len(forward) > 0 {
								_ = writeUp(0, forward)
								forward = forward[:0]
							}
							_ = writeUp(0, []byte{0x03})
							continue
						}
						_ = p.Store.CreateSSHCommandLog(&store.SSHCommandLog{
							SessionID:   dbSess.ID,
							SessionUID:  sessUID,
							AssetName:   dbSess.AssetName,
							Host:        p.Namespace + "/" + p.Pod,
							RemoteUser:  p.Container,
							WebUsername: p.WebUsername,
							Command:     cmdLine,
							RiskLevel:   ev.RiskLevel,
							MatchedRule: ev.MatchedRule,
							Action:      ev.Action,
							RelSec:      rec.RelSec(),
						})
					}
					if !blockedThisLine {
						forward = append(forward, b)
					}
				} else {
					parser.FeedInput(string([]byte{b}))
					forward = append(forward, b)
				}
			}
			if len(forward) > 0 {
				if err := writeUp(0, forward); err != nil {
					return
				}
			}
		}
	}
	_ = upConn.Close()
	<-doneCh
}
