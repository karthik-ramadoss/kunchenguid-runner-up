//go:build darwin

package agent

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Exact local arm64 candidate built from GitHub-verified Microsoft commit
// 4fc94718fdc1233229be5c2b206a7bed4fff27f8 (PR #1973), Rust 1.93.0,
// Cargo.lock SHA-256 ea952306930bb526eeef5ace3df6add8d3ce3f858937c7828f39dac9721e663e.
// Local ancestor-listing patch SHA-256 14c62bc1746b4fd53c9d2b4dd5078056b1cad857da80fabb1c56ee5bd838bebb.
// The source build has an ad hoc native signature, not Microsoft's release
// signature. The dedicated patch permits literal ancestor directory listing,
// not recursive reads; no such opt-in is inherited by the workload.
// The signed v1.3.0 artifact failed cancellation and must not be admitted.
const mxcArm64SHA256 = "ea00160d1cfb07bc0a8d025a15df6b0cb235d7d447cd746b231f94bdd4406ae2"

func mxcExecutor() (string, error) {
	if runtime.GOARCH != "arm64" {
		return "", fmt.Errorf("host-mxc is qualified only for Apple Silicon")
	}
	path, err := exec.LookPath("mxc-exec-mac")
	if err != nil {
		return "", fmt.Errorf("mxc-exec-mac is not installed on PATH")
	}
	if !filepath.IsAbs(path) {
		return "", fmt.Errorf("mxc-exec-mac path is not absolute")
	}
	resolved, err := filepath.EvalSymlinks(filepath.Dir(path))
	if err != nil {
		return "", fmt.Errorf("resolving native executor directory: %w", err)
	}
	for dir := resolved; ; dir = filepath.Dir(dir) {
		info, err := os.Lstat(dir)
		if err != nil || !info.IsDir() {
			return "", fmt.Errorf("untrusted native executor directory")
		}
		owner, ok := info.Sys().(*syscall.Stat_t)
		if !ok || (owner.Uid != 0 && int(owner.Uid) != os.Getuid()) ||
			(info.Mode().Perm()&0022 != 0 && !(owner.Uid == 0 && info.Mode()&os.ModeSticky != 0)) {
			return "", fmt.Errorf("untrusted native executor directory ownership or permissions")
		}
		if filepath.Dir(dir) == dir {
			break
		}
	}
	path = filepath.Join(resolved, filepath.Base(path))
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0022 != 0 {
		return "", fmt.Errorf("mxc-exec-mac must be a regular non-group/world-writable executable")
	}
	owner, ok := st.Sys().(*syscall.Stat_t)
	if !ok || int(owner.Uid) != os.Getuid() {
		return "", fmt.Errorf("mxc-exec-mac must be owned by the CI user")
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	held, err := f.Stat()
	if err != nil || !os.SameFile(st, held) {
		return "", fmt.Errorf("mxc-exec-mac changed during verification")
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	if fmt.Sprintf("%x", h.Sum(nil)) != mxcArm64SHA256 {
		return "", fmt.Errorf("mxc-exec-mac does not match the exact pinned source-built candidate digest")
	}
	return path, nil
}

func (hostMXCProvider) ready() string {
	if msg := hostReady(); msg != "ok" {
		return msg
	}
	if _, err := mxcExecutor(); err != nil {
		return err.Error()
	}
	return "ok"
}

func (p hostMXCProvider) run(ctx context.Context, a *AgentRun, jit string, out io.Writer) error {
	if a.AllowForks {
		return fmt.Errorf("host-mxc does not admit fork jobs")
	}
	if a.ToolCache != "" {
		return fmt.Errorf("host-mxc uses a private per-job tool cache")
	}
	if msg := p.ready(); msg != "ok" {
		return fmt.Errorf("%s", msg)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	binary, err := mxcExecutor()
	if err != nil {
		return err
	}
	tarball, err := runnerTarball(ctx, filepath.Join(a.StateDir, "cache"))
	if err != nil {
		return err
	}
	return p.runWithTarball(ctx, a, binary, tarball, jit, out)
}

// runWithTarball is the same place preparation and launch path for a real
// runner archive or an authorized native synthetic fixture. It cannot enroll
// anything by itself: that behavior belongs to the archive's run.sh.
func (p hostMXCProvider) runWithTarball(ctx context.Context, a *AgentRun, binary, tarball, jit string, out io.Writer) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	job := p.jobDir(a)
	// A stale/uncertain place never gets reused, even if pre-clean merely logged
	// an error. The agent's normal place lock serializes these paths.
	if err := os.Mkdir(job, 0700); err != nil {
		return fmt.Errorf("making fresh host-mxc job: %w", err)
	}
	for _, d := range []string{"runner", "home", "tmp", "tool-cache", "guard"} {
		if err := os.Mkdir(filepath.Join(job, d), 0700); err != nil {
			return err
		}
	}
	runner := filepath.Join(job, "runner")
	if b, err := exec.CommandContext(ctx, "tar", "xzf", tarball, "-C", runner).CombinedOutput(); err != nil {
		return fmt.Errorf("unpacking runner: %s", FirstLine(string(b), err))
	}
	l := p.launch(a)
	if l.Hook != "" {
		if strings.ContainsAny(l.Hook, " \t\n") {
			return fmt.Errorf("host-mxc fork guard path must not contain whitespace")
		}
		src, err := os.Open(a.Self)
		if err != nil {
			return err
		}
		dst, err := os.OpenFile(filepath.Join(job, "guard", "runner-up"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0700)
		if err != nil {
			src.Close()
			return err
		}
		_, copyErr := io.Copy(dst, src)
		closeErr := dst.Close()
		src.Close()
		if copyErr != nil {
			return copyErr
		}
		if closeErr != nil {
			return closeErr
		}
		if err := os.WriteFile(l.Hook, []byte(l.Guard), 0700); err != nil {
			return err
		}
	}
	request, err := mxcRequest(job, l, jit)
	if err != nil {
		return err
	}
	return p.runRequest(ctx, a, binary, request, out)
}

func (p hostMXCProvider) marker(a *AgentRun) string {
	return filepath.Join(p.jobDir(a), "active")
}

func (p hostMXCProvider) runRequest(ctx context.Context, a *AgentRun, binary string, request []byte, out io.Writer) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	job := p.jobDir(a)
	read, write, err := os.Pipe()
	if err != nil {
		return err
	}
	defer read.Close()
	defer write.Close()
	cmd := exec.Command(binary, "--config", "/dev/fd/3")
	cmd.Dir = job
	// Opt in only for the dedicated patched executor. The inner request does not
	// inherit the outer environment, so this is not a workload policy switch.
	cmd.Env = []string{"PATH=" + mxcSystemPath, "HOME=" + filepath.Join(job, "home"), "TMPDIR=" + filepath.Join(job, "tmp"), "LC_ALL=C", "MXC_RUNNER_UP_CWD_ANCESTORS=1"}
	cmd.ExtraFiles = []*os.File{read}
	cmd.Stdout, cmd.Stderr = out, out
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.WaitDelay = 5 * time.Second
	// A crash during launch must not make the place look safe to reuse.
	if err := os.WriteFile(p.marker(a), []byte("starting\n"), 0600); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		if removeErr := os.Remove(p.marker(a)); removeErr != nil {
			return removeErr
		}
		return err
	}
	verified, err := mxcExecutor()
	if err != nil || verified != binary {
		if removeErr := os.Remove(p.marker(a)); removeErr != nil {
			return removeErr
		}
		return fmt.Errorf("native executor changed or is no longer qualified before launch")
	}
	if err := ctx.Err(); err != nil {
		if removeErr := os.Remove(p.marker(a)); removeErr != nil {
			return removeErr
		}
		return err
	}
	if err := cmd.Start(); err != nil {
		os.Remove(p.marker(a))
		return fmt.Errorf("starting native executor: %w", err)
	}
	read.Close()
	pgid := cmd.Process.Pid
	markerErr := os.WriteFile(p.marker(a), []byte(strconv.Itoa(pgid)+"\n"), 0600)
	// The writer can unblock on exit even when the native executor rejects JSON.
	sent := make(chan error, 1)
	go func() {
		_, e := write.Write(request)
		write.Close()
		sent <- e
	}()
	if markerErr != nil {
		cmd.Process.Signal(syscall.SIGTERM)
	}
	// Give the qualified native executor its own termination signal first, so
	// vendor cleanup can run. Preserve Runner-Up's bounded process-group cleanup.
	stopRequested := false
	waitErr := waitOrStop(ctx, cmd, func() {
		stopRequested = true
		cmd.Process.Signal(syscall.SIGTERM)
	}, 30*time.Second)
	write.Close()
	sendErr := <-sent
	groupErr := syscall.Kill(-pgid, syscall.SIGKILL)
	if groupErr != nil && groupErr != syscall.ESRCH {
		return fmt.Errorf("native executor process group cleanup uncertain")
	}
	if markerErr != nil || sendErr != nil {
		return fmt.Errorf("native executor launch incomplete; preserve place for reconciliation")
	}
	// A forced/unknown stop is not proof of descendant cleanup. The active
	// marker intentionally survives and blocks reuse until reconciliation.
	if stopRequested {
		if waitErr != nil && ExitCode(waitErr) != 143 {
			return fmt.Errorf("native cancellation cleanup unconfirmed")
		}
	} else if waitErr != nil && ExitCode(waitErr) < 0 {
		return fmt.Errorf("native executor interrupted; cleanup unconfirmed")
	}
	if err := os.Remove(p.marker(a)); err != nil {
		return err
	}
	if stopRequested {
		return nil
	}
	if waitErr != nil {
		return fmt.Errorf("native executor ended with status %d", ExitCode(waitErr))
	}
	return nil
}

func (p hostMXCProvider) clean(_ context.Context, a *AgentRun) error {
	if _, err := os.Lstat(p.marker(a)); err == nil {
		// The kernel does not establish a unique whole-job process namespace.
		// Never guess that a stale PID is safe to kill, or erase its evidence.
		return fmt.Errorf("host-mxc has unreconciled active marker; preserve place")
	} else if !os.IsNotExist(err) {
		return err
	}
	return os.RemoveAll(p.jobDir(a))
}
