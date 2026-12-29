//go:build darwin

package agent

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// This opt-in test is offline at the runner-fixture layer. It never downloads
// the actual Actions runner or enrolls a runner. The only token-shaped value
// is the fixed dummy below, consumed by the synthetic local run.sh.
func TestHostMXCNativeFixture(t *testing.T) {
	source := os.Getenv("RUNNER_UP_TEST_MXC_EXEC")
	if source == "" {
		t.Skip("requires exact pinned native MXC fixture executable")
	}
	if !filepath.IsAbs(source) {
		t.Fatal("fixture executable must use an absolute path")
	}
	contents, err := os.ReadFile(source)
	if err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	binary := filepath.Join(bin, "mxc-exec-mac")
	if err := os.WriteFile(binary, contents, 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+":"+mxcSystemPath)
	t.Setenv("SYNTHETIC_PARENT_SENTINEL", "not-a-real-secret")
	resolved, err := filepath.EvalSymlinks(bin)
	if err != nil {
		t.Fatal(err)
	}
	binary = filepath.Join(resolved, filepath.Base(binary))
	verified, err := mxcExecutor()
	if err != nil || verified != binary {
		t.Fatalf("exact source-built fixture identity failed: %v", err)
	}
	if err := os.Chmod(bin, 0777); err != nil {
		t.Fatal(err)
	}
	if _, err := mxcExecutor(); err == nil {
		t.Fatal("writable executor parent accepted")
	}
	if err := os.Chmod(bin, 0700); err != nil {
		t.Fatal(err)
	}
	p := hostMXCProvider{}
	if msg := p.ready(); msg != "ok" {
		t.Fatalf("exact source-built fixture not ready: %s", msg)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	const fakeJIT = "synthetic-registration"
	const preflight = `#!/bin/sh
set -eu
[ "$ACTIONS_RUNNER_INPUT_JITCONFIG" = synthetic-registration ]
unset ACTIONS_RUNNER_INPUT_JITCONFIG
[ -z "${SYNTHETIC_PARENT_SENTINEL+x}" ]
[ -d "$HOME" ] && [ -d "$TMPDIR" ] && [ -d "$RUNNER_TOOL_CACHE" ]
[ -x "$ACTIONS_RUNNER_HOOK_JOB_STARTED" ]
`
	makeRun := func(t *testing.T, body string) (*AgentRun, string) {
		t.Helper()
		a := &AgentRun{StateDir: t.TempDir(), Place: "fixture", Cores: 2, MemoryMB: 1024, Self: self}
		if err := os.MkdirAll(a.Dir(), 0700); err != nil {
			t.Fatal(err)
		}
		archive := filepath.Join(t.TempDir(), "runner-fixture.tar.gz")
		file, err := os.OpenFile(archive, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			t.Fatal(err)
		}
		zipped := gzip.NewWriter(file)
		tw := tar.NewWriter(zipped)
		script := []byte(preflight + body)
		if err := tw.WriteHeader(&tar.Header{Name: "run.sh", Mode: 0700, Size: int64(len(script)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(script); err != nil {
			t.Fatal(err)
		}
		for _, closer := range []io.Closer{tw, zipped, file} {
			if err := closer.Close(); err != nil {
				t.Fatal(err)
			}
		}
		return a, archive
	}
	cleanup := func(t *testing.T, a *AgentRun) {
		t.Helper()
		if err := p.clean(context.Background(), a); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Lstat(p.jobDir(a)); !os.IsNotExist(err) {
			t.Fatal("job directory was not cleaned")
		}
	}
	t.Run("successful anonymous registration and cleanup", func(t *testing.T) {
		a, archive := makeRun(t, "printf 'native fixture complete\\n'\nprintf complete > fixture-completed\n")
		var out bytes.Buffer
		if err := p.runWithTarball(context.Background(), a, verified, archive, fakeJIT, &out); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), "native fixture complete") || strings.Contains(out.String(), fakeJIT) {
			t.Fatal("synthetic runner output mismatch")
		}
		if _, err := os.Stat(filepath.Join(p.jobDir(a), "runner", "fixture-completed")); err != nil {
			t.Fatal(err)
		}
		cleanup(t, a)
	})
	t.Run("runner ancestor enumeration and sibling isolation", func(t *testing.T) {
		a, archive := makeRun(t, `
[ -z "${MXC_RUNNER_UP_CWD_ANCESTORS+x}" ]
d="$(pwd -P)"
while :; do
  /bin/ls -a "$d" >/dev/null
  [ "$d" = / ] && break
  d="${d%/*}"
  [ -n "$d" ] || d=/
done
if /bin/cat ../../outside-synthetic.txt >/dev/null 2>&1; then
  exit 13
fi
if (printf unsafe > ../../outside-written.txt) 2>/dev/null; then
  exit 14
fi
printf 'ancestor listing passed, sibling denied\n'
`)
		outside := filepath.Join(a.Dir(), "outside-synthetic.txt")
		if err := os.WriteFile(outside, []byte("dummy outside content"), 0600); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		if err := p.runWithTarball(context.Background(), a, verified, archive, fakeJIT, &out); err != nil {
			t.Fatalf("ancestor fixture failed: %v", err)
		}
		if !strings.Contains(out.String(), "ancestor listing passed, sibling denied") {
			t.Fatal("missing ancestor isolation success marker")
		}
		if got, err := os.ReadFile(outside); err != nil || string(got) != "dummy outside content" {
			t.Fatal("sibling fixture changed")
		}
		if _, err := os.Lstat(filepath.Join(a.Dir(), "outside-written.txt")); !os.IsNotExist(err) {
			t.Fatal("write escaped job directory")
		}
		cleanup(t, a)
	})
	t.Run("nonzero exit propagated and cleanup", func(t *testing.T) {
		a, archive := makeRun(t, "exit 7\n")
		var out bytes.Buffer
		err := p.runWithTarball(context.Background(), a, verified, archive, fakeJIT, &out)
		if err == nil || !strings.Contains(err.Error(), "status 7") {
			t.Fatalf("nonzero fixture result: %v", err)
		}
		if strings.Contains(out.String(), fakeJIT) {
			t.Fatal("dummy registration leaked")
		}
		cleanup(t, a)
	})
	t.Run("normal cancellation prevents completion and cleanup", func(t *testing.T) {
		a, archive := makeRun(t, "printf started > fixture-started\n/bin/sleep 2\nprintf complete > fixture-completed\n")
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := make(chan error, 1)
		var out bytes.Buffer
		go func() { done <- p.runWithTarball(ctx, a, verified, archive, fakeJIT, &out) }()
		started := filepath.Join(p.jobDir(a), "runner", "fixture-started")
		deadline := time.NewTimer(10 * time.Second)
		tick := time.NewTicker(10 * time.Millisecond)
		defer deadline.Stop()
		defer tick.Stop()
		waiting := true
		for waiting {
			select {
			case <-tick.C:
				if _, err := os.Stat(started); err == nil {
					waiting = false
				}
			case err := <-done:
				t.Fatalf("fixture ended before cancellation: %v", err)
			case <-deadline.C:
				cancel()
				t.Fatal("fixture did not start")
			}
		}
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("normal cancellation: %v", err)
			}
		case <-time.After(35 * time.Second):
			t.Fatal("native cancellation did not finish")
		}
		time.Sleep(2200 * time.Millisecond)
		if _, err := os.Stat(filepath.Join(p.jobDir(a), "runner", "fixture-completed")); !os.IsNotExist(err) {
			t.Fatal("cancelled synthetic fixture continued")
		}
		if strings.Contains(out.String(), fakeJIT) {
			t.Fatal("dummy registration leaked")
		}
		cleanup(t, a)
	})
	t.Run("uncertain active place refuses cleanup", func(t *testing.T) {
		a, _ := makeRun(t, "exit 0\n")
		if err := os.Mkdir(p.jobDir(a), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p.marker(a), []byte("synthetic unresolved state\n"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := p.clean(context.Background(), a); err == nil {
			t.Fatal("uncertain place should remain held")
		}
		if _, err := os.Stat(p.marker(a)); err != nil {
			t.Fatal("active marker was removed")
		}
	})
}
