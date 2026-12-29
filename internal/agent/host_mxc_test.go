package agent

import (
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestHostMXCRequest(t *testing.T) {
	a := &AgentRun{StateDir: t.TempDir(), Place: "p1", Cores: 2, MemoryMB: 1024}
	p := hostMXCProvider{}
	job := p.jobDir(a)
	l := p.launch(a)
	if l.Hook != filepath.Join(job, "guard", "fork-guard.sh") ||
		!strings.Contains(l.Guard, filepath.Join(job, "guard", "runner-up")) {
		t.Fatal("guard must run only staged runner-up")
	}
	t.Setenv("UNRELATED_HOST_SECRET", "not-a-real-secret")
	b, err := mxcRequest(job, l, "synthetic-registration")
	if err != nil {
		t.Fatal(err)
	}
	var r struct {
		Version, Containment string
		Process              struct {
			CommandLine, Cwd  string
			Env               []string
			InheritDefaultEnv bool
		}
		Filesystem struct{ ReadonlyPaths, ReadwritePaths []string }
		Network    struct{ Egress, Ingress map[string]string }
		Seatbelt   map[string]json.RawMessage
	}
	if err := json.Unmarshal(b, &r); err != nil {
		t.Fatal(err)
	}
	if r.Version != "1.0.0" || r.Containment != "seatbelt" || r.Process.InheritDefaultEnv || r.Process.Cwd != filepath.Join(job, "runner") {
		t.Fatalf("unexpected native request")
	}
	if !strings.Contains(r.Process.CommandLine, "run.sh") || strings.Contains(r.Process.CommandLine, "synthetic-registration") ||
		strings.Contains(string(b), "not-a-real-secret") {
		t.Fatal("registration or parent env leaked")
	}
	want := map[string]string{registrationVar: "synthetic-registration", "HOME": filepath.Join(job, "home"), "TMPDIR": filepath.Join(job, "tmp"), "PATH": mxcSystemPath, "RUNNER_TOOL_CACHE": filepath.Join(job, "tool-cache")}
	for _, entry := range r.Process.Env {
		k, v, ok := strings.Cut(entry, "=")
		if ok && want[k] == v {
			delete(want, k)
		}
	}
	if len(want) != 0 {
		t.Fatal("missing private workspace environment")
	}
	if len(r.Filesystem.ReadonlyPaths) != 1 || r.Filesystem.ReadonlyPaths[0] != job || len(r.Filesystem.ReadwritePaths) != 4 {
		t.Fatal("unexpected filesystem scope")
	}
	for _, path := range r.Filesystem.ReadwritePaths {
		rel, err := filepath.Rel(job, path)
		if err != nil || strings.HasPrefix(rel, "..") || rel == "." {
			t.Fatal("write scope escapes job")
		}
	}
	if r.Network.Egress["default"] != "allow" || r.Network.Ingress["default"] != "deny" || r.Network.Ingress["hostLoopback"] != "deny" {
		t.Fatal("unexpected network envelope")
	}
	if len(r.Seatbelt) != 4 || string(r.Seatbelt["keychainAccess"]) != "false" ||
		string(r.Seatbelt["guiAccess"]) != "false" || string(r.Seatbelt["nestedPty"]) != "false" {
		t.Fatal("native extra capabilities enabled or unknown policy fields")
	}
	var lookups []string
	if err := json.Unmarshal(r.Seatbelt["extraMachLookups"], &lookups); err != nil ||
		!slices.Equal(lookups, []string{"com.apple.SecurityServer", "com.apple.trustd.agent"}) {
		t.Fatal("unexpected native TLS trust-service scope")
	}
	t.Setenv("PATH", t.TempDir())
	if p.ready() == "ok" {
		t.Fatal("missing native executor must not be admitted")
	}
}
