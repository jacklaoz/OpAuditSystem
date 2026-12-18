//go:build freebsd

package sensor

import (
	"context"
	"log"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// FreeBSD <sys/snoop.h> 常量: SNPSTTY = _IOW('T', 90, int)
const freebsdSNPSTTY uintptr = 0x8004545a

// freebsdSnpWatcher 利用 FreeBSD 原生内核驱动 snp(4) (/dev/snp) 实现宿主机 TTY 旁路录像
type freebsdSnpWatcher struct {
	onEvent func(*Event)
	matcher *RuleMatcher

	mu      sync.Mutex
	active  map[string]context.CancelFunc
	avail   bool
	logged  bool
	wg      sync.WaitGroup
}

func newFreeBSDSnpWatcher(matcher *RuleMatcher, onEvent func(*Event)) *freebsdSnpWatcher {
	return &freebsdSnpWatcher{
		onEvent: onEvent,
		matcher: matcher,
		active:  make(map[string]context.CancelFunc),
	}
}

func (w *freebsdSnpWatcher) Available() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.avail
}

func (w *freebsdSnpWatcher) Start(ctx context.Context) {
	if _, err := os.Stat("/dev/snp"); err != nil {
		log.Printf("[BSD-SNP] /dev/snp unavailable (%v); hint: run 'kldload snp' on FreeBSD to enable host TTY snoop recording", err)
		return
	}
	w.mu.Lock()
	w.avail = true
	w.mu.Unlock()
	log.Printf("[BSD-SNP] FreeBSD snp(4) kernel TTY snoop watcher enabled (/dev/snp -> /dev/pts/*)")

	w.wg.Add(1)
	go func() {
		defer w.wg.Done()
		w.scanOnce(ctx)
		t := time.NewTicker(1500 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				w.stopAll()
				return
			case <-t.C:
				w.scanOnce(ctx)
			}
		}
	}()
}

func (w *freebsdSnpWatcher) Wait() {
	w.wg.Wait()
}

func (w *freebsdSnpWatcher) stopAll() {
	w.mu.Lock()
	cancels := make([]context.CancelFunc, 0, len(w.active))
	for k, c := range w.active {
		cancels = append(cancels, c)
		delete(w.active, k)
	}
	w.mu.Unlock()
	for _, c := range cancels {
		c()
	}
}

func (w *freebsdSnpWatcher) scanOnce(ctx context.Context) {
	entries, err := os.ReadDir("/dev/pts")
	if err != nil {
		return
	}
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		ttyName := "pts/" + ent.Name()
		devPath := filepath.Join("/dev/pts", ent.Name())

		w.mu.Lock()
		_, exists := w.active[ttyName]
		w.mu.Unlock()
		if exists {
			continue
		}

		subCtx, cancel := context.WithCancel(ctx)
		w.mu.Lock()
		w.active[ttyName] = cancel
		w.mu.Unlock()

		w.wg.Add(1)
		go func(name, path string, cctx context.Context, cfn context.CancelFunc) {
			defer w.wg.Done()
			defer func() {
				cfn()
				w.mu.Lock()
				delete(w.active, name)
				w.mu.Unlock()
			}()
			w.snoopOneTTY(cctx, name, path)
		}(ttyName, devPath, subCtx, cancel)
	}
}

func (w *freebsdSnpWatcher) snoopOneTTY(ctx context.Context, ttyName, devPath string) {
	snpFile, err := os.OpenFile("/dev/snp", os.O_RDWR, 0)
	if err != nil {
		return
	}
	defer snpFile.Close()

	ttyFile, err := os.OpenFile(devPath, os.O_RDONLY|unix.O_NONBLOCK|unix.O_NOCTTY, 0)
	if err != nil {
		return
	}
	var uid uint32
	if fi, sErr := ttyFile.Stat(); sErr == nil {
		if st, ok := fi.Sys().(*syscall.Stat_t); ok {
			uid = st.Uid
		}
	}

	ttyFD := int32(ttyFile.Fd())
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, snpFile.Fd(), freebsdSNPSTTY, uintptr(unsafe.Pointer(&ttyFD)))
	_ = ttyFile.Close()
	if errno != 0 {
		return
	}

	go func() {
		<-ctx.Done()
		_ = snpFile.Close()
	}()

	buf := make([]byte, 4096)
	for {
		n, rErr := snpFile.Read(buf)
		if n > 0 && w.onEvent != nil && (w.matcher == nil || w.matcher.RecordingEnabled()) {
			chunk := append([]byte(nil), buf[:n]...)
			w.onEvent(&Event{
				TsNs:     uint64(time.Now().UnixNano()),
				Type:     EventOutput,
				LoginUID: uid,
				TTYName:  ttyName,
				Data:     chunk,
			})
		}
		if rErr != nil {
			return
		}
	}
}
