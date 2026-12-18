package config

import (
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseConfAndPriority(t *testing.T) {
	dir := t.TempDir()
	confPath := filepath.Join(dir, "agent.conf")
	content := `
# Agent runtime config
[agent]
mode = agent
server_url = "https://audit.example.com:8443" # inline comment
enroll_token = 'tok#with#hash'
group = prod-db ; semicolon comment
heartbeat_sec = 20
keep_local_records = false
web_addr = ""
`
	if err := os.WriteFile(confPath, []byte(content), 0640); err != nil {
		t.Fatalf("write conf: %v", err)
	}

	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	mode := fs.String("mode", "all-in-one", "")
	serverURL := fs.String("server-url", "", "")
	enrollTok := fs.String("enroll-token", "", "")
	group := fs.String("group", "default", "")
	hb := fs.Int("heartbeat-sec", 15, "")
	keepLocal := fs.Bool("keep-local-records", true, "")
	webAddr := fs.String("web-addr", ":8080", "")

	// 命令行显式覆盖 group 和 heartbeat-sec，其余从 conf 加载
	if err := fs.Parse([]string{"-group", "cli-override", "-heartbeat-sec", "5"}); err != nil {
		t.Fatalf("parse args: %v", err)
	}
	if err := ApplyToFlagSet(fs, confPath); err != nil {
		t.Fatalf("ApplyToFlagSet failed: %v", err)
	}

	if *mode != "agent" {
		t.Fatalf("mode = %q, want agent", *mode)
	}
	if *serverURL != "https://audit.example.com:8443" {
		t.Fatalf("server-url = %q", *serverURL)
	}
	if *enrollTok != "tok#with#hash" {
		t.Fatalf("enroll-token = %q, want tok#with#hash", *enrollTok)
	}
	if *group != "cli-override" {
		t.Fatalf("CLI flag should override config: group = %q, want cli-override", *group)
	}
	if *hb != 5 {
		t.Fatalf("CLI flag should override config: hb = %d, want 5", *hb)
	}
	if *keepLocal != false {
		t.Fatalf("keep-local-records = %v, want false", *keepLocal)
	}
	if *webAddr != "" {
		t.Fatalf("web-addr = %q, want empty", *webAddr)
	}
}

func TestParseYAMLConfigAndUnknownKeyError(t *testing.T) {
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "server.yaml")
	_ = os.WriteFile(yamlPath, []byte("mode: server\nweb_addr: ':9090'\nseed_demo: true\n"), 0640)

	fs := flag.NewFlagSet("test-yaml", flag.ContinueOnError)
	mode := fs.String("mode", "all-in-one", "")
	webAddr := fs.String("web-addr", ":8080", "")
	seedDemo := fs.Bool("seed-demo", false, "")
	_ = fs.Parse(nil)

	if err := ApplyToFlagSet(fs, yamlPath); err != nil {
		t.Fatalf("ApplyToFlagSet yaml failed: %v", err)
	}
	if *mode != "server" || *webAddr != ":9090" || !*seedDemo {
		t.Fatalf("unexpected yaml config values: mode=%q webAddr=%q seedDemo=%v", *mode, *webAddr, *seedDemo)
	}

	badPath := filepath.Join(dir, "bad.conf")
	_ = os.WriteFile(badPath, []byte("nonexistent_flag = 123\n"), 0640)
	err := ApplyToFlagSet(fs, badPath)
	if err == nil || !strings.Contains(err.Error(), "unknown config option") {
		t.Fatalf("expected unknown config option error, got %v", err)
	}
}
