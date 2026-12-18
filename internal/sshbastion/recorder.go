package sshbastion

import (
	"bufio"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
	"unicode/utf8"
)

// CastRecorder 线程安全的 asciinema v2 (.cast.gz) 实时流式录制器
type CastRecorder struct {
	mu          sync.Mutex
	tmpPath     string
	finalPath   string
	file        *os.File
	bw          *bufio.Writer
	gz          *gzip.Writer
	startedAt   time.Time
	lastRelSec  float64
	outputBytes int64
	pendingUTF8 []byte
	closed      bool
}

type castHeader struct {
	Version   int               `json:"version"`
	Width     int               `json:"width"`
	Height    int               `json:"height"`
	Timestamp int64             `json:"timestamp"`
	Title     string            `json:"title,omitempty"`
	Env       map[string]string `json:"env,omitempty"`
}

func NewCastRecorder(finalPath string, cols, rows int, title string, startedAt time.Time) (*CastRecorder, error) {
	if err := os.MkdirAll(filepath.Dir(finalPath), 0750); err != nil {
		return nil, err
	}
	if cols <= 0 {
		cols = 120
	}
	if rows <= 0 {
		rows = 36
	}
	tmpPath := finalPath + ".tmp"
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0640)
	if err != nil {
		return nil, err
	}
	bw := bufio.NewWriterSize(f, 32*1024)
	gz, err := gzip.NewWriterLevel(bw, gzip.BestSpeed)
	if err != nil {
		_ = f.Close()
		return nil, err
	}

	hdr := castHeader{
		Version:   2,
		Width:     cols,
		Height:    rows,
		Timestamp: startedAt.Unix(),
		Title:     title,
		Env: map[string]string{
			"TERM": "xterm-256color",
		},
	}
	hdrBytes, _ := json.Marshal(hdr)
	hdrBytes = append(hdrBytes, '\n')
	if _, err := gz.Write(hdrBytes); err != nil {
		_ = gz.Close()
		_ = f.Close()
		return nil, err
	}
	_ = gz.Flush()
	_ = bw.Flush()

	return &CastRecorder{
		tmpPath:   tmpPath,
		finalPath: finalPath,
		file:      f,
		bw:        bw,
		gz:        gz,
		startedAt: startedAt,
	}, nil
}

func splitUTF8Tail(data []byte) (complete, pending []byte) {
	n := len(data)
	if n == 0 {
		return nil, nil
	}
	maxCheck := 4
	if n < maxCheck {
		maxCheck = n
	}
	for tail := 1; tail <= maxCheck; tail++ {
		idx := n - tail
		b := data[idx]
		if b < 0x80 {
			return data, nil
		}
		if (b & 0xC0) == 0xC0 {
			var expected int
			switch {
			case (b & 0xE0) == 0xC0:
				expected = 2
			case (b & 0xF0) == 0xE0:
				expected = 3
			case (b & 0xF8) == 0xF0:
				expected = 4
			default:
				return data, nil
			}
			if tail < expected {
				return data[:idx], append([]byte(nil), data[idx:]...)
			}
			return data, nil
		}
	}
	return data, nil
}

func (r *CastRecorder) relSecLocked(now time.Time) float64 {
	rel := now.Sub(r.startedAt).Seconds()
	if rel < 0 {
		rel = 0
	}
	if rel < r.lastRelSec {
		rel = r.lastRelSec
	}
	r.lastRelSec = rel
	return rel
}

func (r *CastRecorder) RelSec() float64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	rel := time.Since(r.startedAt).Seconds()
	if rel < 0 {
		return 0
	}
	return rel
}

func (r *CastRecorder) writeFrameLocked(rel float64, kind, payload string) {
	if r.closed {
		return
	}
	frame := []any{rel, kind, payload}
	b, err := json.Marshal(frame)
	if err != nil {
		return
	}
	b = append(b, '\n')
	_, _ = r.gz.Write(b)
}

func (r *CastRecorder) WriteOutput(data []byte) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed || len(data) == 0 {
		return ""
	}
	buf := data
	if len(r.pendingUTF8) > 0 {
		buf = append(r.pendingUTF8, data...)
		r.pendingUTF8 = nil
	}
	complete, pending := splitUTF8Tail(buf)
	if len(pending) > 0 {
		r.pendingUTF8 = pending
	}
	if len(complete) == 0 {
		return ""
	}
	text := string(complete)
	if !utf8.ValidString(text) {
		text = string([]rune(text))
	}
	r.outputBytes += int64(len(complete))
	r.writeFrameLocked(r.relSecLocked(time.Now()), "o", text)
	return text
}

func (r *CastRecorder) WriteBanner(text string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed || text == "" {
		return
	}
	r.outputBytes += int64(len(text))
	r.writeFrameLocked(r.relSecLocked(time.Now()), "o", text)
}

// WriteInput 记录非敏感用户键盘输入帧（标准 asciinema v2 "i" 帧，密码提示期间不调用）
func (r *CastRecorder) WriteInput(text string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed || text == "" {
		return
	}
	r.writeFrameLocked(r.relSecLocked(time.Now()), "i", text)
}

func (r *CastRecorder) WriteResize(cols, rows int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed || cols <= 0 || rows <= 0 {
		return
	}
	r.writeFrameLocked(r.relSecLocked(time.Now()), "r", fmt.Sprintf("%dx%d", cols, rows))
}

func (r *CastRecorder) Flush() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return
	}
	_ = r.gz.Flush()
	_ = r.bw.Flush()
}

func (r *CastRecorder) OutputBytes() int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.outputBytes
}

func (r *CastRecorder) CurrentFileSize() int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	p := r.finalPath
	if !r.closed {
		p = r.tmpPath
	}
	if st, err := os.Stat(p); err == nil {
		return st.Size()
	}
	return 0
}

func (r *CastRecorder) Close() (finalPath string, fileSize int64, durationSec float64, outputBytes int64, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		st, _ := os.Stat(r.finalPath)
		var sz int64
		if st != nil {
			sz = st.Size()
		}
		return r.finalPath, sz, r.lastRelSec, r.outputBytes, nil
	}
	if len(r.pendingUTF8) > 0 {
		text := string([]rune(string(r.pendingUTF8)))
		r.pendingUTF8 = nil
		r.writeFrameLocked(r.relSecLocked(time.Now()), "o", text)
	}
	r.closed = true
	dur := time.Since(r.startedAt).Seconds()
	if dur < r.lastRelSec {
		dur = r.lastRelSec
	}
	err1 := r.gz.Close()
	err2 := r.bw.Flush()
	err3 := r.file.Close()
	if err1 != nil {
		err = err1
	} else if err2 != nil {
		err = err2
	} else if err3 != nil {
		err = err3
	}
	if renameErr := os.Rename(r.tmpPath, r.finalPath); renameErr != nil && err == nil {
		err = renameErr
	}
	if st, statErr := os.Stat(r.finalPath); statErr == nil {
		fileSize = st.Size()
	}
	return r.finalPath, fileSize, dur, r.outputBytes, err
}
