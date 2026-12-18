package sshbastion

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"op-audit/internal/security"
	"op-audit/internal/store"

	"golang.org/x/crypto/ssh"
)

// GatewayServer 原生 SSH 代理网关（如 :2222），支持 Xshell / FinalShell / iTerm2 / ssh 直连堡垒机
type GatewayServer struct {
	mgr    *Manager
	ln     net.Listener
	sshCfg *ssh.ServerConfig
	stopCh chan struct{}
}

func (m *Manager) StartGateway(listenAddr string) (*GatewayServer, error) {
	pemBytes, err := m.store.GetOrCreateSSHGatewayHostKey()
	if err != nil {
		return nil, fmt.Errorf("init ssh gateway host key: %w", err)
	}
	hostSigner, err := ssh.ParsePrivateKey(pemBytes)
	if err != nil {
		return nil, fmt.Errorf("parse ssh gateway host key: %w", err)
	}

	verifyUserMFA := func(u *store.User, otp string) bool {
		if !u.MFAEnabled {
			return true
		}
		otp = strings.TrimSpace(otp)
		if otp == "" {
			return false
		}
		if secret, decErr := security.DecryptSecret(m.vaultKey, u.MFASecretEnc); decErr == nil && secret != "" {
			if ok, step := security.VerifyTOTP(secret, otp, time.Now(), u.LastTOTPStep); ok {
				_ = m.store.UpdateUserLastTOTPStep(u.ID, step)
				return true
			}
		}
		if ok, nextJSON := security.ConsumeRecoveryCode(otp, u.MFARecoveryHashes); ok {
			_ = m.store.UpdateUserRecoveryHashes(u.ID, nextJSON)
			return true
		}
		return false
	}

	makePerms := func(u *store.User, targetHint, authMethod string, mfaVerified bool) *ssh.Permissions {
		mfaStr := "false"
		if mfaVerified {
			mfaStr = "true"
		}
		return &ssh.Permissions{
			Extensions: map[string]string{
				"web_user_id":   strconv.FormatUint(uint64(u.ID), 10),
				"web_username":  u.Username,
				"web_user_role": u.Role,
				"target_hint":   targetHint,
				"auth_method":   authMethod,
				"mfa_verified":  mfaStr,
			},
		}
	}

	authenticatePassAndOptionalLDAP := func(webUser, password string) (*store.User, error) {
		u, err := m.store.AuthenticateUser(webUser, password)
		if err == nil {
			return u, nil
		}
		authCfg := m.store.GetAuthSecuritySettings()
		if authCfg.LDAP.Enabled {
			bindPass, _ := security.DecryptSecret(m.vaultKey, authCfg.LDAP.BindPasswordEnc)
			if extID, lErr := security.AuthenticateLDAP(authCfg.LDAP, bindPass, webUser, password); lErr == nil {
				return m.store.UpsertExternalUser(extID.Username, extID.DisplayName, extID.Role, "ldap")
			}
		}
		return nil, errors.New("平台账号或密码错误")
	}

	cfg := &ssh.ServerConfig{
		ServerVersion: "SSH-2.0-OpAudit-Bastion",
		PublicKeyCallback: func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			webUser, targetHint := splitGatewayLogin(c.User())
			u, err := m.store.GetUserByUsername(webUser)
			if err != nil || !u.Enabled {
				return nil, errors.New("用户不存在或已禁用")
			}
			fp := ssh.FingerprintSHA256(key)
			if _, err := m.store.MatchUserSSHKey(u.ID, fp); err != nil {
				return nil, errors.New("未匹配的个人 SSH 公钥")
			}
			clientIP, _, _ := net.SplitHostPort(c.RemoteAddr().String())
			m.store.RecordOpLog(u.ID, u.Username, u.Role, "SSH_GW_PUBKEY_AUTH", "ssh-gateway",
				"SSH 公钥免密认证成功 (fp="+fp+")", clientIP, "success")
			return makePerms(u, targetHint, "publickey", false), nil
		},
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			webUser, targetHint := splitGatewayLogin(c.User())
			rawPass := string(pass)
			u, err := authenticatePassAndOptionalLDAP(webUser, rawPass)
			if err != nil {
				// 兼容开启 MFA 时使用 "密码:6位动态码" 拼接直连
				if idx := strings.LastIndex(rawPass, ":"); idx > 0 {
					candPass := rawPass[:idx]
					candOTP := rawPass[idx+1:]
					if u2, err2 := authenticatePassAndOptionalLDAP(webUser, candPass); err2 == nil {
						if u2.MFAEnabled && verifyUserMFA(u2, candOTP) {
							return makePerms(u2, targetHint, "password+mfa", true), nil
						}
					}
				}
				return nil, errors.New("平台账号或密码错误")
			}
			if u.MFAEnabled {
				return nil, errors.New("该账号已开启双因子认证，请使用 keyboard-interactive 或在密码后拼接 :6位动态码")
			}
			return makePerms(u, targetHint, "password", true), nil
		},
		KeyboardInteractiveCallback: func(c ssh.ConnMetadata, client ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
			webUser, targetHint := splitGatewayLogin(c.User())
			ans, err := client(c.User(), "OpAudit 堡垒机身份验证", []string{"平台登录密码: "}, []bool{false})
			if err != nil || len(ans) == 0 {
				return nil, errors.New("authentication cancelled")
			}
			u, err := authenticatePassAndOptionalLDAP(webUser, ans[0])
			if err != nil {
				return nil, err
			}
			if u.MFAEnabled {
				otpAns, otpErr := client(c.User(), "双因子动态验证 (MFA)", []string{"请输入 6 位 TOTP 验证码或应急恢复码: "}, []bool{false})
				if otpErr != nil || len(otpAns) == 0 || !verifyUserMFA(u, otpAns[0]) {
					return nil, errors.New("双因子验证码错误")
				}
			}
			return makePerms(u, targetHint, "keyboard-interactive", true), nil
		},
	}
	cfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return nil, fmt.Errorf("listen ssh gateway %s: %w", listenAddr, err)
	}

	gw := &GatewayServer{
		mgr:    m,
		ln:     ln,
		sshCfg: cfg,
		stopCh: make(chan struct{}),
	}
	go gw.acceptLoop()
	log.Printf("[SSH-GATEWAY] native SSH proxy bastion listening on %s (usage: ssh <user>@<host> -p %d)",
		ln.Addr().String(), ln.Addr().(*net.TCPAddr).Port)
	return gw, nil
}

func (g *GatewayServer) Addr() string {
	if g == nil || g.ln == nil {
		return ""
	}
	return g.ln.Addr().String()
}

func (g *GatewayServer) Close() error {
	if g == nil {
		return nil
	}
	select {
	case <-g.stopCh:
	default:
		close(g.stopCh)
	}
	if g.ln != nil {
		return g.ln.Close()
	}
	return nil
}

// splitGatewayLogin 解析 "admin" | "admin#3" | "admin@prod-db" | "admin@10.0.12.11"
func splitGatewayLogin(raw string) (webUser, targetHint string) {
	raw = strings.TrimSpace(raw)
	if idx := strings.IndexByte(raw, '#'); idx > 0 {
		return raw[:idx], strings.TrimSpace(raw[idx+1:])
	}
	if idx := strings.IndexByte(raw, '@'); idx > 0 {
		return raw[:idx], strings.TrimSpace(raw[idx+1:])
	}
	return raw, ""
}

func (g *GatewayServer) acceptLoop() {
	for {
		conn, err := g.ln.Accept()
		if err != nil {
			select {
			case <-g.stopCh:
				return
			default:
				continue
			}
		}
		go g.handleConn(conn)
	}
}

func (g *GatewayServer) handleConn(rawConn net.Conn) {
	defer rawConn.Close()
	sConn, chans, reqs, err := ssh.NewServerConn(rawConn, g.sshCfg)
	if err != nil {
		return
	}
	defer sConn.Close()
	go ssh.DiscardRequests(reqs)

	clientIP, _, _ := net.SplitHostPort(rawConn.RemoteAddr().String())
	if clientIP == "" {
		clientIP = rawConn.RemoteAddr().String()
	}

	ext := sConn.Permissions.Extensions
	uid64, _ := strconv.ParseUint(ext["web_user_id"], 10, 64)
	webUserID := uint(uid64)
	webUsername := ext["web_username"]
	webRole := ext["web_user_role"]
	targetHint := ext["target_hint"]
	authMethod := ext["auth_method"]
	mfaVerified := ext["mfa_verified"] == "true"

	for newCh := range chans {
		if newCh.ChannelType() != "session" {
			_ = newCh.Reject(ssh.UnknownChannelType, "only interactive session channels are supported")
			continue
		}
		ch, requests, err := newCh.Accept()
		if err != nil {
			continue
		}
		go g.handleSessionChannel(ch, requests, webUserID, webUsername, webRole, clientIP, targetHint, authMethod, mfaVerified)
	}
}

func parsePtyDims(payload []byte) (cols, rows int) {
	cols, rows = 120, 36
	if len(payload) < 4 {
		return
	}
	termLen := int(binary.BigEndian.Uint32(payload[0:4]))
	off := 4 + termLen
	if len(payload) >= off+8 {
		c := int(binary.BigEndian.Uint32(payload[off : off+4]))
		r := int(binary.BigEndian.Uint32(payload[off+4 : off+8]))
		if c > 0 && c <= 500 {
			cols = c
		}
		if r > 0 && r <= 200 {
			rows = r
		}
	}
	return
}

func parseWindowChangeDims(payload []byte) (cols, rows int) {
	if len(payload) < 8 {
		return 0, 0
	}
	c := int(binary.BigEndian.Uint32(payload[0:4]))
	r := int(binary.BigEndian.Uint32(payload[4:8]))
	return c, r
}

func (g *GatewayServer) handleSessionChannel(
	ch ssh.Channel,
	requests <-chan *ssh.Request,
	webUserID uint,
	webUsername, webRole, clientIP, targetHint, authMethod string,
	mfaVerified bool,
) {
	defer ch.Close()

	cols, rows := 120, 36
	shellReady := make(chan struct{})
	winCh := make(chan [2]int, 8)

	go func() {
		shellStarted := false
		for req := range requests {
			switch req.Type {
			case "pty-req":
				cols, rows = parsePtyDims(req.Payload)
				_ = req.Reply(true, nil)
			case "window-change":
				c, r := parseWindowChangeDims(req.Payload)
				if c > 0 && r > 0 {
					cols, rows = c, r
					select {
					case winCh <- [2]int{c, r}:
					default:
					}
				}
				_ = req.Reply(true, nil)
			case "shell":
				_ = req.Reply(true, nil)
				if !shellStarted {
					shellStarted = true
					close(shellReady)
				}
			case "env":
				_ = req.Reply(true, nil)
			default:
				_ = req.Reply(false, nil)
			}
		}
	}()

	select {
	case <-shellReady:
	case <-time.After(15 * time.Second):
		return
	}

	// 若通过公钥认证接入且账号开启了 MFA + 网关要求 MFA 二次校验，则在放行资产前交互校验 TOTP
	if authMethod == "publickey" && !mfaVerified {
		authCfg := g.mgr.store.GetAuthSecuritySettings()
		if u, uErr := g.mgr.store.GetUserByID(webUserID); uErr == nil && u.MFAEnabled && authCfg.RequireMFAGateway {
			passed := false
			for attempt := 0; attempt < 3; attempt++ {
				_, _ = fmt.Fprintf(ch, "\r\n\x1b[33m[MFA]\x1b[0m 请输入 6 位双因子动态验证码（或应急恢复码）: ")
				otp, ok := readTerminalLine(ch, false)
				if !ok {
					return
				}
				if secret, decErr := security.DecryptSecret(g.mgr.vaultKey, u.MFASecretEnc); decErr == nil && secret != "" {
					if vok, step := security.VerifyTOTP(secret, otp, time.Now(), u.LastTOTPStep); vok {
						_ = g.mgr.store.UpdateUserLastTOTPStep(u.ID, step)
						passed = true
						break
					}
				}
				if rok, nextJSON := security.ConsumeRecoveryCode(otp, u.MFARecoveryHashes); rok {
					_ = g.mgr.store.UpdateUserRecoveryHashes(u.ID, nextJSON)
					passed = true
					break
				}
				_, _ = fmt.Fprintf(ch, "\x1b[31m验证码错误，请重试。\x1b[0m\r\n")
			}
			if !passed {
				_, _ = fmt.Fprintf(ch, "\x1b[31m双因子校验失败次数过多，连接断开。\x1b[0m\r\n")
				return
			}
		}
	}

	assets, _, err := g.mgr.store.ListAccessibleSSHAssets(webUserID, webRole, store.SSHAssetQuery{})
	if err != nil {
		_, _ = fmt.Fprintf(ch, "\r\n\x1b[31m加载资产清单失败: %v\x1b[0m\r\n", err)
		return
	}
	if len(assets) == 0 {
		_, _ = fmt.Fprintf(ch, "\r\n\x1b[33m当前账号 (%s) 尚无已授权的 SSH 服务器资产，请联系管理员配置。\x1b[0m\r\n", webUsername)
		return
	}

	// 若登录用户名中指定了目标（如 admin#1 或 admin@prod-db），直接匹配并登录
	var selected *store.SSHAsset
	if targetHint != "" {
		selected = matchAssetByHint(assets, targetHint)
		if selected == nil {
			_, _ = fmt.Fprintf(ch, "\r\n\x1b[31m未找到匹配的授权资产 %q，进入资产选择菜单...\x1b[0m\r\n", targetHint)
		}
	}

	if selected == nil {
		selected = g.runInteractiveMenu(ch, assets, webUserID, webUsername, webRole)
		if selected == nil {
			return
		}
	}

	perms := g.mgr.store.EvaluateAssetAccess(webUserID, webRole, selected)
	if !perms.Allowed || !perms.AllowSSH {
		_, _ = fmt.Fprintf(ch, "\r\n\x1b[31m当前账号未获授权登录资产 %s（或临时授权已过期）。\x1b[0m\r\n", selected.Name)
		return
	}

	g.proxyGatewayToAsset(ch, winCh, selected, perms, webUserID, webUsername, webRole, clientIP, cols, rows)
}

func matchAssetByHint(assets []store.SSHAsset, hint string) *store.SSHAsset {
	h := strings.TrimSpace(hint)
	if id, err := strconv.ParseUint(h, 10, 64); err == nil {
		for i := range assets {
			if uint64(assets[i].ID) == id {
				return &assets[i]
			}
		}
	}
	hl := strings.ToLower(h)
	for i := range assets {
		if strings.ToLower(assets[i].Name) == hl || strings.ToLower(assets[i].Host) == hl {
			return &assets[i]
		}
	}
	for i := range assets {
		if strings.Contains(strings.ToLower(assets[i].Name), hl) || strings.Contains(strings.ToLower(assets[i].Host), hl) {
			return &assets[i]
		}
	}
	return nil
}

func (g *GatewayServer) runInteractiveMenu(ch ssh.Channel, initial []store.SSHAsset, webUserID uint, webUsername, webRole string) *store.SSHAsset {
	assets := initial
	filter := ""

	for {
		var shown []store.SSHAsset
		for _, a := range assets {
			if filter == "" ||
				strings.Contains(strings.ToLower(a.Name), filter) ||
				strings.Contains(strings.ToLower(a.Host), filter) ||
				strings.Contains(strings.ToLower(a.GroupName), filter) {
				shown = append(shown, a)
			}
		}

		_, _ = fmt.Fprintf(ch, "\r\n\x1b[1;36m╔══════════════════════════════════════════════════════════════════════╗\x1b[0m\r\n")
		_, _ = fmt.Fprintf(ch, "\x1b[1;36m║\x1b[0m  \x1b[1;37mOpAudit SSH 堡垒机网关\x1b[0m   当前用户: \x1b[32m%s\x1b[0m   (全程录像审计)  \x1b[1;36m║\x1b[0m\r\n", webUsername)
		_, _ = fmt.Fprintf(ch, "\x1b[1;36m╚══════════════════════════════════════════════════════════════════════╝\x1b[0m\r\n")
		_, _ = fmt.Fprintf(ch, "  \x1b[90m%-4s %-20s %-24s %-12s %-10s\x1b[0m\r\n", "序号", "资产名称", "SSH 目标", "分组", "连接方式")
		_, _ = fmt.Fprintf(ch, "  \x1b[90m%s\x1b[0m\r\n", strings.Repeat("─", 72))

		for idx, a := range shown {
			modeTag := "直连"
			if a.UseAgentTunnel && a.AgentID != "" {
				if g.mgr.tunnelHub != nil && g.mgr.tunnelHub.IsOnline(a.AgentID) {
					modeTag = "\x1b[32m隧道在线\x1b[0m"
				} else {
					modeTag = "\x1b[33m隧道离线\x1b[0m"
				}
			}
			targetStr := fmt.Sprintf("%s@%s:%d", a.Username, a.Host, a.Port)
			_, _ = fmt.Fprintf(ch, "  \x1b[1;33m[%-2d]\x1b[0m %-20s %-24s %-12s %s\r\n",
				idx+1, trimMenuCol(a.Name, 19), trimMenuCol(targetStr, 23), trimMenuCol(a.GroupName, 11), modeTag)
		}
		if len(shown) == 0 {
			_, _ = fmt.Fprintf(ch, "  \x1b[33m(无匹配资产，输入 r 重置筛选)\x1b[0m\r\n")
		}

		_, _ = fmt.Fprintf(ch, "\r\n请输入 \x1b[1;33m序号\x1b[0m 登录，\x1b[36m/关键词\x1b[0m 筛选，\x1b[36mr\x1b[0m 刷新，\x1b[36mq\x1b[0m 退出 > ")
		line, ok := readTerminalLine(ch, true)
		if !ok {
			return nil
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.EqualFold(line, "q") || strings.EqualFold(line, "exit") {
			_, _ = fmt.Fprintf(ch, "再见！\r\n")
			return nil
		}
		if strings.EqualFold(line, "r") {
			filter = ""
			if fresh, _, err := g.mgr.store.ListAccessibleSSHAssets(webUserID, webRole, store.SSHAssetQuery{}); err == nil {
				assets = fresh
			}
			continue
		}
		if strings.HasPrefix(line, "/") {
			filter = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(line, "/")))
			continue
		}
		if n, err := strconv.Atoi(line); err == nil && n >= 1 && n <= len(shown) {
			picked := shown[n-1]
			return &picked
		}
		if m := matchAssetByHint(shown, line); m != nil {
			return m
		}
		_, _ = fmt.Fprintf(ch, "\x1b[31m无效选择：%s\x1b[0m\r\n", line)
	}
}

func trimMenuCol(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max-1]) + "…"
}

func readTerminalLine(ch ssh.Channel, echo bool) (string, bool) {
	var buf []byte
	one := make([]byte, 1)
	for {
		n, err := ch.Read(one)
		if err != nil || n == 0 {
			return "", false
		}
		b := one[0]
		switch b {
		case 0x03: // Ctrl+C
			_, _ = ch.Write([]byte("^C\r\n"))
			return "q", true
		case 0x04: // Ctrl+D
			return "", false
		case '\r', '\n':
			_, _ = ch.Write([]byte("\r\n"))
			return string(buf), true
		case 0x7f, 0x08: // Backspace
			if len(buf) > 0 {
				buf = buf[:len(buf)-1]
				if echo {
					_, _ = ch.Write([]byte("\b \b"))
				}
			}
		default:
			if b >= 0x20 && len(buf) < 256 {
				buf = append(buf, b)
				if echo {
					_, _ = ch.Write([]byte{b})
				}
			}
		}
	}
}

func (g *GatewayServer) proxyGatewayToAsset(
	clientCh ssh.Channel,
	winCh <-chan [2]int,
	asset *store.SSHAsset,
	perms store.EffectiveAssetPerms,
	webUserID uint,
	webUsername, webRole, clientIP string,
	cols, rows int,
) {
	remoteUser := asset.Username
	authType := asset.AuthType
	var secret, passphrase string
	var err error

	if authType == store.SSHAuthManual || !asset.HasSecret {
		_, _ = fmt.Fprintf(clientCh, "\x1b[36m[%s]\x1b[0m 请输入目标主机 SSH 用户名 [默认: %s]: ", asset.Name, remoteUser)
		inUser, ok := readTerminalLine(clientCh, true)
		if !ok {
			return
		}
		if strings.TrimSpace(inUser) != "" {
			remoteUser = strings.TrimSpace(inUser)
		}
		_, _ = fmt.Fprintf(clientCh, "\x1b[36m[%s]\x1b[0m 请输入 %s@%s 登录密码: ", asset.Name, remoteUser, asset.Host)
		inPass, ok := readTerminalLine(clientCh, false)
		if !ok {
			return
		}
		authType = store.SSHAuthPassword
		secret = inPass
	} else {
		secret, err = g.mgr.Decrypt(asset.EncryptedSecret)
		if err != nil {
			_, _ = fmt.Fprintf(clientCh, "\x1b[31m解密托管凭证失败: %v\x1b[0m\r\n", err)
			return
		}
		if asset.EncryptedPassphrase != "" {
			passphrase, _ = g.mgr.Decrypt(asset.EncryptedPassphrase)
		}
	}

	now := time.Now()
	rnd, _ := store.RandomHex(5)
	sessionUID := fmt.Sprintf("sshgw-%d-%s", now.Unix(), rnd)
	fileName := fmt.Sprintf("%s_%s_%s.cast.gz", sanitizeFilePart(webUsername), sanitizeFilePart(asset.Host), sessionUID)
	finalPath := filepath.Join(g.mgr.recordsDir, "webssh", now.Format("2006-01"), fileName)

	aid := asset.ID
	dbSess := &store.SSHSession{
		SessionUID:  sessionUID,
		AssetID:     &aid,
		AssetName:   asset.Name + " (SSH网关)",
		Host:        asset.Host,
		Port:        asset.Port,
		RemoteUser:  remoteUser,
		WebUserID:   webUserID,
		WebUsername: webUsername,
		ClientIP:    clientIP,
		Cols:        cols,
		Rows:        rows,
		Status:      store.SSHSessionActive,
		FileName:    fileName,
		FilePath:    finalPath,
		StartedAt:   now,
	}
	if err := g.mgr.store.CreateSSHSession(dbSess); err != nil {
		_, _ = fmt.Fprintf(clientCh, "\x1b[31m创建审计记录失败: %v\x1b[0m\r\n", err)
		return
	}

	fail := func(msg string) {
		end := time.Now()
		_ = g.mgr.store.UpdateSSHSession(sessionUID, map[string]any{
			"status":       store.SSHSessionFailed,
			"error_msg":    msg,
			"ended_at":     &end,
			"duration_sec": end.Sub(now).Seconds(),
		})
		g.mgr.store.RecordOpLog(webUserID, webUsername, webRole, "SSH_GW_LOGIN", fmt.Sprintf("%s@%s:%d", remoteUser, asset.Host, asset.Port), msg, clientIP, "failed")
		_, _ = fmt.Fprintf(clientCh, "\r\n\x1b[31m[连接失败] %s\x1b[0m\r\n", msg)
	}

	_, _ = fmt.Fprintf(clientCh, "\x1b[90m正在连接 %s@%s:%d ...\x1b[0m\r\n", remoteUser, asset.Host, asset.Port)

	var hostFP string
	sshCfg, err := buildSSHClientConfig(remoteUser, authType, secret, passphrase, &hostFP)
	secret, passphrase = "", ""
	if err != nil {
		fail(err.Error())
		return
	}

	dialCtx, cancel := context.WithTimeout(context.Background(), sshDialTimeout+5*time.Second)
	targetConn, via, err := g.mgr.dialSSH(dialCtx, asset.Host, asset.Port, asset.AgentID, asset.UseAgentTunnel, sshCfg)
	cancel()
	if err != nil {
		fail(err.Error())
		return
	}

	targetSess, err := targetConn.NewSession()
	if err != nil {
		_ = targetConn.Close()
		fail("创建远端 SSH 会话失败: " + err.Error())
		return
	}

	modes := ssh.TerminalModes{
		ssh.ECHO:          1,
		ssh.TTY_OP_ISPEED: 14400,
		ssh.TTY_OP_OSPEED: 14400,
	}
	if err := targetSess.RequestPty("xterm-256color", rows, cols, modes); err != nil {
		_ = targetSess.Close()
		_ = targetConn.Close()
		fail("申请远端 PTY 失败: " + err.Error())
		return
	}

	stdinPipe, err := targetSess.StdinPipe()
	if err != nil {
		_ = targetSess.Close()
		_ = targetConn.Close()
		fail("打开 stdin 失败: " + err.Error())
		return
	}
	stdoutPipe, err := targetSess.StdoutPipe()
	if err != nil {
		_ = targetSess.Close()
		_ = targetConn.Close()
		fail("打开 stdout 失败: " + err.Error())
		return
	}
	stderrPipe, err := targetSess.StderrPipe()
	if err != nil {
		_ = targetSess.Close()
		_ = targetConn.Close()
		fail("打开 stderr 失败: " + err.Error())
		return
	}

	castTitle := fmt.Sprintf("SSH-Gateway %s -> %s@%s:%d", webUsername, remoteUser, asset.Host, asset.Port)
	rec, err := NewCastRecorder(finalPath, cols, rows, castTitle, now)
	if err != nil {
		_ = targetSess.Close()
		_ = targetConn.Close()
		fail("初始化录像失败: " + err.Error())
		return
	}

	if err := targetSess.Shell(); err != nil {
		_, _, _, _, _ = rec.Close()
		_ = targetSess.Close()
		_ = targetConn.Close()
		fail("启动远端 Shell 失败: " + err.Error())
		return
	}

	_ = g.mgr.store.TouchSSHAssetConnected(asset.ID, hostFP, now)
	g.mgr.store.RecordOpLog(
		webUserID, webUsername, webRole,
		"SSH_GW_LOGIN", fmt.Sprintf("%s@%s:%d", remoteUser, asset.Host, asset.Port),
		fmt.Sprintf("SSH 网关登录成功 (asset=%s, via=%s, session=%s)", asset.Name, via, sessionUID),
		clientIP, "success",
	)

	startBanner := fmt.Sprintf(
		"\x1b[36m[SSH-GATEWAY AUDIT] 平台用户=%s | 目标=%s (%s@%s:%d) | 通道=%s | 全程录像已开启\x1b[0m\r\n",
		webUsername, asset.Name, remoteUser, asset.Host, asset.Port, via,
	)
	rec.WriteBanner(startBanner)
	rec.Flush()
	_, _ = clientCh.Write([]byte(startBanner))

	ls := &liveSession{
		sessionID:      dbSess.ID,
		sessionUID:     sessionUID,
		assetID:        &aid,
		assetName:      dbSess.AssetName,
		host:           asset.Host,
		port:           asset.Port,
		remoteUser:     remoteUser,
		webUserID:      webUserID,
		webUsername:    webUsername,
		clientIP:       clientIP,
		startedAt:         now,
		blockDangerous:    asset.BlockDangerous || perms.ForceBlockDanger,
		allowSFTPUpload:   perms.AllowSFTPUpload,
		allowSFTPDownload: perms.AllowSFTPDownload,
		allowSFTPDelete:   perms.AllowSFTPDelete,
		cols:              cols,
		rows:           rows,
		recorder:       rec,
		parser:         NewLineAuditParser(),
		sshConn:        targetConn,
		sshSess:        targetSess,
		sshIn:          stdinPipe,
		rawOut:         clientCh,
		rawClose:       func() { _ = clientCh.Close() },
		watchers:       make(map[chan string]struct{}),
	}

	g.mgr.sessMu.Lock()
	g.mgr.sessions[sessionUID] = ls
	g.mgr.sessMu.Unlock()

	defer func() {
		g.mgr.sessMu.Lock()
		delete(g.mgr.sessions, sessionUID)
		g.mgr.sessMu.Unlock()

		ls.closeWatchers()
		ls.sftpMu.Lock()
		if ls.sftpClient != nil {
			_ = ls.sftpClient.Close()
			ls.sftpClient = nil
		}
		ls.sftpMu.Unlock()
		_ = targetSess.Close()
		_ = targetConn.Close()

		closedPath, fSize, durSec, outBytes, _ := rec.Close()
		ls.metaMu.RLock()
		kickedBy := ls.kickedBy
		ls.metaMu.RUnlock()

		finalStatus := store.SSHSessionClosed
		if kickedBy != "" {
			finalStatus = store.SSHSessionKicked
		}
		end := time.Now()
		_ = g.mgr.store.UpdateSSHSession(sessionUID, map[string]any{
			"status":       finalStatus,
			"file_size":    fSize,
			"duration_sec": durSec,
			"output_bytes": outBytes,
			"kicked_by":    kickedBy,
			"ended_at":     &end,
		})
		g.mgr.enqueueRecordingArchive(sessionUID, now.Format("2006-01"), fileName, closedPath)
	}()

	// 定时 3s 刷盘与窗口变化转发
	done := make(chan struct{})
	defer close(done)
	go func() {
		t := time.NewTicker(3 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case dims := <-winCh:
				ls.metaMu.Lock()
				ls.cols, ls.rows = dims[0], dims[1]
				ls.metaMu.Unlock()
				_ = targetSess.WindowChange(dims[1], dims[0])
				rec.WriteResize(dims[0], dims[1])
			case <-t.C:
				rec.Flush()
				_ = g.mgr.store.UpdateSSHSession(sessionUID, map[string]any{
					"file_size":    rec.CurrentFileSize(),
					"duration_sec": time.Since(now).Seconds(),
					"output_bytes": rec.OutputBytes(),
				})
			}
		}
	}()

	var outWG sync.WaitGroup
	pumpOut := func(r io.Reader) {
		defer outWG.Done()
		buf := make([]byte, 8192)
		for {
			n, rErr := r.Read(buf)
			if n > 0 {
				chunk := buf[:n]
				ls.parser.ObserveStdout(chunk)
				text := rec.WriteOutput(chunk)
				if text != "" {
					ls.broadcastOutput(text)
					if wErr := ls.sendWS(wsServerMsg{Type: "output", Data: text}); wErr != nil {
						return
					}
				}
			}
			if rErr != nil {
				return
			}
		}
	}
	outWG.Add(2)
	go pumpOut(stdoutPipe)
	go pumpOut(stderrPipe)

	sshDone := make(chan struct{})
	go func() {
		_ = targetSess.Wait()
		outWG.Wait()
		close(sshDone)
		_ = clientCh.Close()
	}()

	// 读取原生 SSH 客户端按键流 -> 复用同一套命令审计与高危拦截引擎
	inBuf := make([]byte, 4096)
	for {
		n, rErr := clientCh.Read(inBuf)
		if n > 0 {
			if !g.mgr.handleClientInput(ls, stdinPipe, string(inBuf[:n])) {
				break
			}
		}
		if rErr != nil {
			break
		}
	}

	_ = stdinPipe.Close()
	_ = targetSess.Close()
	select {
	case <-sshDone:
	case <-time.After(2 * time.Second):
	}
}
