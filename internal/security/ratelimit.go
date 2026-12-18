package security

import (
	"fmt"
	"sync"
	"time"
)

// LoginGuard 登录暴力破解防护：按账号+来源 IP 统计失败次数，达到阈值后触发临时锁定
type LoginGuard struct {
	mu          sync.Mutex
	maxAttempts int
	window      time.Duration
	lockout     time.Duration
	entries     map[string]*loginAttemptState
}

type loginAttemptState struct {
	fails       int
	windowStart time.Time
	lockedUntil time.Time
}

func NewLoginGuard(maxAttempts int, window, lockout time.Duration) *LoginGuard {
	if maxAttempts <= 0 {
		maxAttempts = 6
	}
	if window <= 0 {
		window = 5 * time.Minute
	}
	if lockout <= 0 {
		lockout = 60 * time.Second
	}
	return &LoginGuard{
		maxAttempts: maxAttempts,
		window:      window,
		lockout:     lockout,
		entries:     make(map[string]*loginAttemptState),
	}
}

func (g *LoginGuard) Check(key string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := time.Now()
	st, ok := g.entries[key]
	if !ok {
		return nil
	}
	if !st.lockedUntil.IsZero() && now.Before(st.lockedUntil) {
		remain := int(time.Until(st.lockedUntil).Seconds()) + 1
		return fmt.Errorf("连续登录失败过多，请 %d 秒后重试", remain)
	}
	if now.Sub(st.windowStart) > g.window {
		delete(g.entries, key)
	}
	return nil
}

func (g *LoginGuard) RecordFailure(key string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := time.Now()
	if len(g.entries) > 4096 {
		for k, v := range g.entries {
			if now.Sub(v.windowStart) > g.window && now.After(v.lockedUntil) {
				delete(g.entries, k)
			}
		}
	}
	st, ok := g.entries[key]
	if !ok || now.Sub(st.windowStart) > g.window {
		st = &loginAttemptState{windowStart: now}
		g.entries[key] = st
	}
	st.fails++
	if st.fails >= g.maxAttempts {
		st.lockedUntil = now.Add(g.lockout)
	}
}

func (g *LoginGuard) Reset(key string) {
	g.mu.Lock()
	delete(g.entries, key)
	g.mu.Unlock()
}
