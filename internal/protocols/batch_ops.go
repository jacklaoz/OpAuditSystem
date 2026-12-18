package protocols

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"op-audit/internal/notify"
	"op-audit/internal/rules"
	"op-audit/internal/sshbastion"
	"op-audit/internal/store"

	"golang.org/x/crypto/ssh"
)

const maxBatchOutputBytes = 64 * 1024

// ValidateBatchContent 在批量下发前逐行校验 rules.yaml 高危规则，命中 KILL/BLOCK 立即全任务熔断拒绝
func ValidateBatchContent(rulesPath, content string) (blockedLine, ruleID, severity string, blocked bool) {
	cfg, _ := rules.LoadConfig(rulesPath)
	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		ev := sshbastion.EvaluateCommand(line, true, cfg)
		if ev.Action == store.SSHCmdActionBlock {
			return line, ev.MatchedRule, ev.RiskLevel, true
		}
	}
	return "", "", "", false
}

// RunBatchJob 并发批量执行受控命令或脚本（自动走托管凭证与 Agent 反向隧道）
func RunBatchJob(
	ctx context.Context,
	st *store.Store,
	sshMgr *sshbastion.Manager,
	notifier *notify.Dispatcher,
	job *store.BatchJob,
	assets []store.SSHAsset,
) {
	var okCnt, failCnt atomic.Int32
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup

	for i := range assets {
		asset := assets[i]
		wg.Add(1)
		go func(a store.SSHAsset) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			t0 := time.Now()
			hostCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
			defer cancel()

			res := &store.BatchJobResult{
				JobID:      job.ID,
				AssetID:    a.ID,
				AssetName:  a.Name,
				Host:       a.Host,
				ExecutedAt: time.Now(),
			}

			cli, _, err := sshMgr.DialAssetSSH(hostCtx, &a)
			if err != nil {
				res.Status = "failed"
				res.ExitCode = -1
				res.Stderr = err.Error()
				res.DurationMs = time.Since(t0).Milliseconds()
				_ = st.CreateBatchJobResult(res)
				failCnt.Add(1)
				return
			}
			defer cli.Close()

			sess, err := cli.NewSession()
			if err != nil {
				res.Status = "failed"
				res.ExitCode = -1
				res.Stderr = err.Error()
				res.DurationMs = time.Since(t0).Milliseconds()
				_ = st.CreateBatchJobResult(res)
				failCnt.Add(1)
				return
			}
			defer sess.Close()

			var outBuf, errBuf limitedBuffer
			outBuf.max = maxBatchOutputBytes
			errBuf.max = maxBatchOutputBytes
			sess.Stdout = &outBuf
			sess.Stderr = &errBuf

			// 若为多行脚本则通过 stdin 喂给 /bin/sh 避免 shell 参数转义与 ps 暴露
			runErr := func() error {
				if job.JobType == "script" || strings.Contains(job.Content, "\n") {
					sess.Stdin = strings.NewReader(job.Content + "\n")
					return sess.Run("/bin/sh -s")
				}
				return sess.Run(job.Content)
			}()

			res.Stdout = outBuf.String()
			res.Stderr = errBuf.String()
			res.DurationMs = time.Since(t0).Milliseconds()
			if runErr != nil {
				res.Status = "failed"
				var exitErr *ssh.ExitError
				if errors.As(runErr, &exitErr) {
					res.ExitCode = exitErr.ExitStatus()
				} else {
					res.ExitCode = -1
					if res.Stderr == "" {
						res.Stderr = runErr.Error()
					}
				}
				failCnt.Add(1)
			} else {
				res.Status = "success"
				res.ExitCode = 0
				okCnt.Add(1)
			}
			_ = st.CreateBatchJobResult(res)
		}(asset)
	}
	wg.Wait()

	end := time.Now()
	status := "completed"
	if okCnt.Load() == 0 && failCnt.Load() > 0 {
		status = "failed"
	}
	_ = st.UpdateBatchJob(job.ID, map[string]any{
		"success_count": int(okCnt.Load()),
		"failed_count":  int(failCnt.Load()),
		"status":        status,
		"finished_at":   &end,
	})
	_ = notifier
}

type limitedBuffer struct {
	buf bytes.Buffer
	max int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if l.buf.Len() < l.max {
		rem := l.max - l.buf.Len()
		if len(p) > rem {
			l.buf.Write(p[:rem])
		} else {
			l.buf.Write(p)
		}
	}
	return len(p), nil
}

func (l *limitedBuffer) String() string {
	s := l.buf.String()
	if l.buf.Len() >= l.max {
		return s + "\n...[truncated at 64KB]"
	}
	return s
}

func FormatBatchBlockedMessage(line, ruleID string) string {
	return fmt.Sprintf("批量作业触发高危命令熔断策略 (rule=%s, cmd=%q)，已拒绝下发至任何目标主机", ruleID, line)
}
