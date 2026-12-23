//go:build linux

package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unsafe"

	"op-audit/internal/rules"
	"op-audit/internal/store"

	"github.com/cilium/ebpf"
)

func TestStructSizesMatchBPF(t *testing.T) {
	if got := unsafe.Sizeof(rules.RuntimeConfig{}); got != 24 {
		t.Fatalf("RuntimeConfig size = %d, want 24", got)
	}
	if got := unsafe.Sizeof(rules.CmdRule{}); got != 72 {
		t.Fatalf("CmdRule size = %d, want 72", got)
	}
	if got := unsafe.Sizeof(rules.TargetRule{}); got != 72 {
		t.Fatalf("TargetRule size = %d, want 72", got)
	}
	if got := unsafe.Sizeof(rules.VFSRule{}); got != 96 {
		t.Fatalf("VFSRule size = %d, want 96", got)
	}
	if got := unsafe.Sizeof(rules.ExemptComm{}); got != 20 {
		t.Fatalf("ExemptComm size = %d, want 20", got)
	}
	if got := unsafe.Sizeof(rules.ExecExemption{}); got != 168 {
		t.Fatalf("ExecExemption size = %d, want 168", got)
	}

	spec, err := loadBpf()
	if err != nil {
		t.Fatalf("loadBpf spec failed: %v", err)
	}
	checkMap := func(name string, wantMax, wantVal uint32) {
		t.Helper()
		m, ok := spec.Maps[name]
		if !ok {
			t.Fatalf("missing BPF map %q", name)
		}
		if m.MaxEntries != wantMax {
			t.Fatalf("map %q max_entries = %d, want %d", name, m.MaxEntries, wantMax)
		}
		if m.ValueSize != wantVal {
			t.Fatalf("map %q value_size = %d, want %d", name, m.ValueSize, wantVal)
		}
	}

	checkMap("runtime_cfg_map", 1, uint32(unsafe.Sizeof(rules.RuntimeConfig{})))
	checkMap("cmd_rules_map", 2*rules.MaxCmdRules, uint32(unsafe.Sizeof(rules.CmdRule{})))
	checkMap("target_rules_map", 2*rules.MaxTargetRules, uint32(unsafe.Sizeof(rules.TargetRule{})))
	checkMap("vfs_rules_map", 2*rules.MaxVFSRules, uint32(unsafe.Sizeof(rules.VFSRule{})))
	checkMap("exempt_comms_map", 2*rules.MaxExemptComms, uint32(unsafe.Sizeof(rules.ExemptComm{})))
	checkMap("exec_exemptions_map", 2*rules.MaxExecExemptions, uint32(unsafe.Sizeof(rules.ExecExemption{})))

	wantLSMProgs := map[string]string{
		"lsm_bprm_check":   "bprm_check_security",
		"lsm_file_open":    "file_open",
		"lsm_path_unlink":  "path_unlink",
		"lsm_path_rmdir":   "path_rmdir",
		"lsm_inode_unlink": "inode_unlink",
		"lsm_inode_rmdir":  "inode_rmdir",
		"lsm_inode_rename": "inode_rename",
	}
	for _, prog := range []string{"trace_pty_write", "trace_tty_resize", "trace_execve_guard", "trace_execveat_guard"} {
		if _, ok := spec.Programs[prog]; !ok {
			t.Fatalf("missing BPF program %q", prog)
		}
	}
	for prog, wantHook := range wantLSMProgs {
		p, ok := spec.Programs[prog]
		if !ok {
			t.Fatalf("missing BPF LSM program %q", prog)
		}
		if p.Type != ebpf.LSM || p.AttachType != ebpf.AttachLSMMac || p.AttachTo != wantHook {
			t.Fatalf("unexpected LSM program %q spec: type=%v attachType=%v attachTo=%q (want hook %q)",
				prog, p.Type, p.AttachType, p.AttachTo, wantHook)
		}
	}
}

func TestPrepareBPFSpecPruning(t *testing.T) {
	specNoLSM, err := loadBpf()
	if err != nil {
		t.Fatalf("loadBpf: %v", err)
	}
	rules.PrepareBPFSpec(specNoLSM, false, false)
	for name := range specNoLSM.Programs {
		if strings.HasPrefix(name, "lsm_") {
			t.Fatalf("expected all lsm_* pruned, found %q", name)
		}
	}
	if len(specNoLSM.Programs) != 4 {
		t.Fatalf("expected 4 non-LSM programs, got %d", len(specNoLSM.Programs))
	}

	specPath, err := loadBpf()
	if err != nil {
		t.Fatalf("loadBpf: %v", err)
	}
	rules.PrepareBPFSpec(specPath, true, true)
	if _, ok := specPath.Programs["lsm_path_unlink"]; !ok {
		t.Fatalf("expected lsm_path_unlink retained")
	}
	if _, ok := specPath.Programs["lsm_inode_unlink"]; ok {
		t.Fatalf("expected lsm_inode_unlink pruned when hasPathHooks=true")
	}

	specInode, err := loadBpf()
	if err != nil {
		t.Fatalf("loadBpf: %v", err)
	}
	rules.PrepareBPFSpec(specInode, true, false)
	if _, ok := specInode.Programs["lsm_inode_unlink"]; !ok {
		t.Fatalf("expected lsm_inode_unlink retained when hasPathHooks=false")
	}
	if _, ok := specInode.Programs["lsm_path_unlink"]; ok {
		t.Fatalf("expected lsm_path_unlink pruned when hasPathHooks=false")
	}
}

func TestLoadAndCompileDefaultRulesYAML(t *testing.T) {
	cfg, err := rules.LoadConfig("./rules.yaml")
	if err != nil {
		t.Fatalf("LoadConfig failed: %v", err)
	}
	cmdRules, targetRules, w1 := rules.CompileRules(cfg)
	if len(w1) != 0 {
		t.Fatalf("unexpected cmd warnings: %v", w1)
	}
	vfsRules, exempts, w2 := rules.CompileVFSRules(cfg)
	if len(w2) != 0 {
		t.Fatalf("unexpected vfs warnings: %v", w2)
	}
	execExempts, w3 := rules.CompileExecExemptions(cfg)
	if len(w3) != 0 {
		t.Fatalf("unexpected exec exemption warnings: %v", w3)
	}
	if len(cmdRules) == 0 || len(targetRules) == 0 || len(vfsRules) == 0 || len(exempts) == 0 || len(execExempts) == 0 {
		t.Fatalf("expected non-empty compiled rules, got cmd=%d target=%d vfs=%d exempt=%d exec_exempt=%d",
			len(cmdRules), len(targetRules), len(vfsRules), len(exempts), len(execExempts))
	}
}

func TestSessionMonotonicTimestampOnUTF8Archive(t *testing.T) {
	dir := t.TempDir()
	startNs := uint64(10_000_000_000)
	sess, err := newSession(dir, "1_pts0_1000", startNs, 1, "pts0", 1000)
	if err != nil {
		t.Fatalf("newSession failed: %v", err)
	}

	sess.WriteOutput(startNs+1_000_000_000, []byte("hello "))
	sess.WriteOutput(startNs+2_500_000_000, []byte{0xE4, 0xB8})

	if err := sess.CloseAndArchive(); err != nil {
		t.Fatalf("CloseAndArchive failed: %v", err)
	}

	f, err := os.Open(sess.finalPath)
	if err != nil {
		t.Fatalf("open archived file failed: %v", err)
	}
	defer f.Close()

	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatalf("gzip reader failed: %v", err)
	}
	defer gz.Close()

	sc := bufio.NewScanner(gz)
	if !sc.Scan() {
		t.Fatalf("missing header line")
	}

	var prevTs float64
	var eventCount int
	for sc.Scan() {
		var row []json.RawMessage
		if err := json.Unmarshal(sc.Bytes(), &row); err != nil {
			t.Fatalf("unmarshal cast line %q: %v", sc.Text(), err)
		}
		var ts float64
		_ = json.Unmarshal(row[0], &ts)
		if eventCount > 0 && ts < prevTs {
			t.Fatalf("timestamp regressed: prev=%f curr=%f", prevTs, ts)
		}
		prevTs = ts
		eventCount++
	}
	if eventCount != 2 || prevTs < 2.4 {
		t.Fatalf("unexpected events=%d prevTs=%f", eventCount, prevTs)
	}
}

func makeRawCmdEvent(evType uint32, tty string, p CmdEventPayload) []byte {
	raw := make([]byte, rules.HeaderSize+rules.CmdEventPayloadSize)
	binary.LittleEndian.PutUint64(raw[0:8], 5_000_000_000)
	binary.LittleEndian.PutUint32(raw[8:12], evType)
	binary.LittleEndian.PutUint32(raw[12:16], 4321)
	binary.LittleEndian.PutUint32(raw[16:20], 1000)
	binary.LittleEndian.PutUint32(raw[20:24], 4026531840)
	copy(raw[24:56], tty)
	binary.LittleEndian.PutUint32(raw[60:64], rules.CmdEventPayloadSize)

	payload := raw[rules.HeaderSize:]
	copy(payload[0:24], p.RuleID)
	copy(payload[24:56], p.Binary)
	copy(payload[56:120], p.Target)
	payload[120] = p.Action
	payload[121] = p.Severity
	payload[122] = p.Source
	return raw
}

func TestSessionManagerPersistsToSQLite(t *testing.T) {
	dir := t.TempDir()
	dbStore, err := store.Open(filepath.Join(dir, "audit.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer dbStore.Close()

	recDir := filepath.Join(dir, "records")
	_ = os.MkdirAll(recDir, 0750)

	mgr := NewSessionManager(recDir, time.Minute, true, true, true, dbStore, nil)

	var ev TTYEvent
	raw := makeRawCmdEvent(rules.EventCmdBlocked, "pts0", CmdEventPayload{
		RuleID:   "LSM-AUTH-001",
		Binary:   "python3",
		Target:   "/etc/shadow",
		Action:   rules.ActionKill,
		Severity: rules.SevCritical,
		Source:   rules.SrcLSMVFSOpen,
	})
	if err := parseEvent(raw, &ev); err != nil {
		t.Fatalf("parseEvent: %v", err)
	}
	mgr.HandleEvent(&ev)
	mgr.CloseAll()

	sessions, totalSess, err := dbStore.ListSessions(store.SessionQuery{})
	if err != nil || totalSess != 1 || sessions[0].Status != store.SessionStatusArchived {
		t.Fatalf("expected 1 archived session in sqlite, got total=%d err=%v sess=%+v", totalSess, err, sessions)
	}

	events, totalEv, err := dbStore.ListAuditEvents(store.EventQuery{RuleID: "LSM-AUTH-001"})
	if err != nil || totalEv != 1 || events[0].SessionID == nil || *events[0].SessionID != sessions[0].ID {
		t.Fatalf("expected 1 linked audit event, got total=%d err=%v ev=%+v", totalEv, err, events)
	}

	f, err := os.Open(sessions[0].FilePath)
	if err != nil {
		t.Fatalf("open archived cast: %v", err)
	}
	defer f.Close()
	gz, _ := gzip.NewReader(f)
	defer gz.Close()
	var buf bytes.Buffer
	_, _ = buf.ReadFrom(gz)
	if !strings.Contains(buf.String(), "[SECURITY BLOCKED] [LSM-AUTH-001/CRITICAL|lsm:file_open(EPERM)]") {
		t.Fatalf("unexpected cast content: %s", buf.String())
	}
}
