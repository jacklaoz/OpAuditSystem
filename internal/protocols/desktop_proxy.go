package protocols

import (
	"bufio"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"op-audit/internal/storage"
	"op-audit/internal/store"

	"github.com/gorilla/websocket"
)

// ==================== 图形桌面代理：Windows RDP via guacd (方案 A) + VNC 纯 Go 内置 ====================

// EncodeGuacInstruction 按标准 Apache Guacamole 线协议编码指令：<len>.<elem>,<len>.<elem>;
func EncodeGuacInstruction(opcode string, args ...string) string {
	var b strings.Builder
	writeElem := func(s string) {
		b.WriteString(strconv.Itoa(len([]rune(s))))
		b.WriteByte('.')
		b.WriteString(s)
	}
	writeElem(opcode)
	for _, a := range args {
		b.WriteByte(',')
		writeElem(a)
	}
	b.WriteByte(';')
	return b.String()
}

// ReadGuacInstruction 从 guacd TCP 流解析完整一条 Guacamole 指令
func ReadGuacInstruction(r *bufio.Reader) (raw string, opcode string, args []string, err error) {
	var rawBuf strings.Builder
	var elems []string
	for {
		lenStr, err := r.ReadString('.')
		if err != nil {
			return "", "", nil, err
		}
		rawBuf.WriteString(lenStr)
		runeCount, err := strconv.Atoi(strings.TrimSuffix(strings.TrimSpace(lenStr), "."))
		if err != nil || runeCount < 0 || runeCount > 16<<20 {
			return "", "", nil, fmt.Errorf("invalid guac element length %q", lenStr)
		}
		var elemBuf strings.Builder
		for i := 0; i < runeCount; i++ {
			ch, _, rErr := r.ReadRune()
			if rErr != nil {
				return "", "", nil, rErr
			}
			elemBuf.WriteRune(ch)
		}
		rawBuf.WriteString(elemBuf.String())
		elems = append(elems, elemBuf.String())

		sep, err := r.ReadByte()
		if err != nil {
			return "", "", nil, err
		}
		rawBuf.WriteByte(sep)
		if sep == ';' {
			break
		}
		if sep != ',' {
			return "", "", nil, fmt.Errorf("unexpected guac delimiter %q", sep)
		}
	}
	if len(elems) == 0 {
		return rawBuf.String(), "", nil, nil
	}
	return rawBuf.String(), elems[0], elems[1:], nil
}

type DesktopBridgeParams struct {
	Asset          *store.DesktopAsset
	PlainPassword  string
	DefaultGuacd   string
	WebUsername    string
	ClientIP       string
	Width          int
	Height         int
	RecordsDir     string
	Store          *store.Store
	StorageMgr     *storage.Manager
}

// BridgeGuacdRDPWS 通过 guacd (方案A) 代理 Windows RDP 并将全部 Guacamole 显示帧压缩录制为 .guac.gz
func BridgeGuacdRDPWS(ctx context.Context, ws *websocket.Conn, p DesktopBridgeParams) {
	defer ws.Close()

	guacdAddr := strings.TrimSpace(p.Asset.GuacdAddr)
	if guacdAddr == "" {
		guacdAddr = strings.TrimSpace(p.DefaultGuacd)
	}
	if guacdAddr == "" {
		guacdAddr = "127.0.0.1:4822"
	}

	now := time.Now()
	rnd, _ := store.RandomHex(5)
	sessUID := fmt.Sprintf("rdp-%d-%s", now.Unix(), rnd)
	recDir := filepath.Join(p.RecordsDir, "desktop", now.Format("2006-01"))
	_ = os.MkdirAll(recDir, 0750)
	recPath := filepath.Join(recDir, sessUID+".guac.gz")

	sess := &store.DesktopSession{
		SessionUID:    sessUID,
		AssetID:       p.Asset.ID,
		AssetName:     p.Asset.Name,
		Protocol:      "rdp",
		Host:          p.Asset.Host,
		Port:          p.Asset.Port,
		WebUsername:   p.WebUsername,
		ClientIP:      p.ClientIP,
		Status:        "active",
		RecordingPath: recPath,
		StartedAt:     now,
	}
	_ = p.Store.CreateDesktopSession(sess)

	fail := func(msg string) {
		end := time.Now()
		_ = p.Store.UpdateDesktopSession(sessUID, map[string]any{
			"status":       "failed",
			"error_msg":    msg,
			"ended_at":     &end,
			"duration_sec": end.Sub(now).Seconds(),
		})
		_ = ws.WriteMessage(websocket.TextMessage, []byte(EncodeGuacInstruction("error", msg, "519")))
	}

	dialer := &net.Dialer{Timeout: 8 * time.Second}
	gConn, err := dialer.DialContext(ctx, "tcp", guacdAddr)
	if err != nil {
		fail(fmt.Sprintf("连接 guacd (%s) 失败，请先启动 deploy/guacd-docker-compose.yml: %v", guacdAddr, err))
		return
	}
	defer gConn.Close()

	// 1. Guacamole 标准协议握手：select -> args -> size/audio/video/image/connect -> ready
	if _, err := io.WriteString(gConn, EncodeGuacInstruction("select", "rdp")); err != nil {
		fail("guacd select 失败: " + err.Error())
		return
	}
	br := bufio.NewReaderSize(gConn, 64*1024)
	_, op, argNames, err := ReadGuacInstruction(br)
	if err != nil || op != "args" {
		fail(fmt.Sprintf("guacd 握手异常 (op=%q err=%v)", op, err))
		return
	}

	w, h := p.Width, p.Height
	if w <= 0 {
		w = 1280
	}
	if h <= 0 {
		h = 800
	}
	paramMap := map[string]string{
		"hostname":    p.Asset.Host,
		"port":        strconv.Itoa(p.Asset.Port),
		"username":    p.Asset.Username,
		"password":    p.PlainPassword,
		"domain":      p.Asset.Domain,
		"security":    p.Asset.SecurityMode,
		"ignore-cert": "true",
		"width":       strconv.Itoa(w),
		"height":      strconv.Itoa(h),
		"dpi":         "96",
		"resize-method": "display-update",
	}
	connectVals := make([]string, len(argNames))
	for i, k := range argNames {
		connectVals[i] = paramMap[k]
	}

	handshake := EncodeGuacInstruction("size", strconv.Itoa(w), strconv.Itoa(h), "96") +
		EncodeGuacInstruction("audio") +
		EncodeGuacInstruction("video") +
		EncodeGuacInstruction("image", "image/png", "image/jpeg", "image/webp") +
		EncodeGuacInstruction("connect", connectVals...)
	if _, err := io.WriteString(gConn, handshake); err != nil {
		fail("guacd connect 发送失败: " + err.Error())
		return
	}

	// 打开压缩录屏文件记录所有服务端下行 Guacamole 帧
	recFile, err := os.OpenFile(recPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0640)
	if err != nil {
		fail("创建 RDP 录屏文件失败: " + err.Error())
		return
	}
	gz := gzip.NewWriter(recFile)
	var recMu sync.Mutex

	defer func() {
		recMu.Lock()
		_ = gz.Close()
		_ = recFile.Close()
		recMu.Unlock()
		var sz int64
		if st, sErr := os.Stat(recPath); sErr == nil {
			sz = st.Size()
		}
		end := time.Now()
		_ = p.Store.UpdateDesktopSession(sessUID, map[string]any{
			"status":         "closed",
			"recording_size": sz,
			"ended_at":       &end,
			"duration_sec":   end.Sub(now).Seconds(),
		})
		if p.StorageMgr != nil && p.StorageMgr.IsS3Enabled() && sz > 0 {
			relKey := fmt.Sprintf("desktop/%s/%s.guac.gz", now.Format("2006-01"), sessUID)
			p.StorageMgr.EnqueueArchive(storage.ArchiveJob{
				ObjectKey: relKey,
				LocalPath: recPath,
				OnArchived: func(fullKey string, fSize int64, _ string) {
					_ = p.Store.UpdateDesktopSession(sessUID, map[string]any{
						"storage_backend": store.StorageBackendS3,
						"storage_key":     fullKey,
						"recording_size":  fSize,
					})
				},
			})
		}
	}()

	// guacd -> 录屏文件 + 浏览器 WebSocket
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			raw, _, _, rErr := ReadGuacInstruction(br)
			if rErr != nil {
				return
			}
			recMu.Lock()
			_, _ = gz.Write([]byte(raw))
			recMu.Unlock()
			if wErr := ws.WriteMessage(websocket.TextMessage, []byte(raw)); wErr != nil {
				return
			}
		}
	}()

	// 浏览器鼠标/键盘指令 -> guacd
	for {
		_, data, rErr := ws.ReadMessage()
		if rErr != nil {
			break
		}
		if _, wErr := gConn.Write(data); wErr != nil {
			break
		}
	}
	_ = gConn.Close()
	<-done
}

// BridgeVNCWS 纯 Go 内置 RFB/VNC WebSocket 代理（零外部依赖，兼容 noVNC 并录制 RFB 帧流）
func BridgeVNCWS(ctx context.Context, ws *websocket.Conn, p DesktopBridgeParams) {
	defer ws.Close()
	now := time.Now()
	rnd, _ := store.RandomHex(5)
	sessUID := fmt.Sprintf("vnc-%d-%s", now.Unix(), rnd)
	recDir := filepath.Join(p.RecordsDir, "desktop", now.Format("2006-01"))
	_ = os.MkdirAll(recDir, 0750)
	recPath := filepath.Join(recDir, sessUID+".rfb.gz")

	sess := &store.DesktopSession{
		SessionUID:    sessUID,
		AssetID:       p.Asset.ID,
		AssetName:     p.Asset.Name,
		Protocol:      "vnc",
		Host:          p.Asset.Host,
		Port:          p.Asset.Port,
		WebUsername:   p.WebUsername,
		ClientIP:      p.ClientIP,
		Status:        "active",
		RecordingPath: recPath,
		StartedAt:     now,
	}
	_ = p.Store.CreateDesktopSession(sess)

	dialer := &net.Dialer{Timeout: 8 * time.Second}
	vConn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(p.Asset.Host, strconv.Itoa(p.Asset.Port)))
	if err != nil {
		end := time.Now()
		_ = p.Store.UpdateDesktopSession(sessUID, map[string]any{
			"status":       "failed",
			"error_msg":    err.Error(),
			"ended_at":     &end,
			"duration_sec": end.Sub(now).Seconds(),
		})
		return
	}
	defer vConn.Close()

	recFile, err := os.OpenFile(recPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0640)
	if err != nil {
		return
	}
	gz := gzip.NewWriter(recFile)
	var recMu sync.Mutex

	defer func() {
		recMu.Lock()
		_ = gz.Close()
		_ = recFile.Close()
		recMu.Unlock()
		var sz int64
		if st, sErr := os.Stat(recPath); sErr == nil {
			sz = st.Size()
		}
		end := time.Now()
		_ = p.Store.UpdateDesktopSession(sessUID, map[string]any{
			"status":         "closed",
			"recording_size": sz,
			"ended_at":       &end,
			"duration_sec":   end.Sub(now).Seconds(),
		})
	}()

	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 32*1024)
		for {
			n, rErr := vConn.Read(buf)
			if n > 0 {
				recMu.Lock()
				_, _ = gz.Write(buf[:n])
				recMu.Unlock()
				if wErr := ws.WriteMessage(websocket.BinaryMessage, buf[:n]); wErr != nil {
					return
				}
			}
			if rErr != nil {
				return
			}
		}
	}()

	for {
		_, data, rErr := ws.ReadMessage()
		if rErr != nil {
			break
		}
		if _, wErr := vConn.Write(data); wErr != nil {
			break
		}
	}
	_ = vConn.Close()
	<-done
}

// ValidateGuacdAddr 防止 SSRF 攻击，仅允许合法的 host:port 格式
func ValidateGuacdAddr(addr string) error {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return nil
	}
	h, p, err := net.SplitHostPort(addr)
	if err != nil || h == "" {
		return errors.New("guacd_addr 格式必须为 host:port（如 127.0.0.1:4822）")
	}
	pn, err := strconv.Atoi(p)
	if err != nil || pn <= 0 || pn > 65535 {
		return errors.New("guacd_addr 端口无效")
	}
	return nil
}
