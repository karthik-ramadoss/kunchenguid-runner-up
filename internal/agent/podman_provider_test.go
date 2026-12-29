//go:build linux

package agent

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPodmanContainerProviderDispatch(t *testing.T) {
	dir := t.TempDir()
	argsFile := filepath.Join(dir, "args")
	stdinFile := filepath.Join(dir, "stdin")
	const script = `#!/bin/sh
printf '%s\n' "${0##*/}" > "$RUNNER_UP_TEST_ENGINE"
printf '%s\n' "$@" > "$RUNNER_UP_TEST_ARGS"
if [ "$1" = --remote=false ]; then shift; fi
if [ "$1" = info ]; then
    printf '%s\n' "$RUNNER_UP_TEST_ROOTLESS"
    exit 0
fi
if [ "$1" = container ]; then
    case "$2" in
    exists) exit "$RUNNER_UP_TEST_EXISTS_RC" ;;
    inspect) printf '%s\n' "$RUNNER_UP_TEST_INSPECT"; exit "$RUNNER_UP_TEST_INSPECT_RC" ;;
    *) exit 125 ;;
    esac
fi
if [ "$1" = run ]; then
    IFS= read -r fixture
    printf '%s\n' "$fixture" > "$RUNNER_UP_TEST_STDIN"
fi
printf '%s\n' "$RUNNER_UP_TEST_DIAG" >&2
exit "$RUNNER_UP_TEST_RC"
`
	for _, engine := range []string{"docker", "podman"} {
		if err := os.WriteFile(filepath.Join(dir, engine), []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir)
	t.Setenv("RUNNER_UP_TEST_ARGS", argsFile)
	engineFile := filepath.Join(dir, "engine")
	t.Setenv("RUNNER_UP_TEST_ENGINE", engineFile)
	t.Setenv("RUNNER_UP_TEST_ROOTLESS", "true")
	const containerID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	t.Setenv("RUNNER_UP_TEST_EXISTS_RC", "0")
	t.Setenv("RUNNER_UP_TEST_INSPECT_RC", "0")
	t.Setenv("RUNNER_UP_TEST_INSPECT", containerID+" fixture")
	t.Setenv("RUNNER_UP_TEST_STDIN", stdinFile)
	t.Setenv("RUNNER_UP_TEST_DIAG", "")
	t.Setenv("RUNNER_UP_TEST_RC", "0")
	p := dockerProvider{podman: true}
	if p.executable() != "podman" || (dockerProvider{}).executable() != "docker" {
		t.Fatal("wrong engine selection")
	}
	a := &AgentRun{Place: "fixture", Cores: 1, MemoryMB: 256, Image: "fixture-image", StateDir: dir, Self: "/fixture/runner-up"}
	if err := os.MkdirAll(a.Dir(), 0o700); err != nil {
		t.Fatal(err)
	}
	read := func(path string) string {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	const fixture = "synthetic-registration-not-secret"
	if err := p.run(context.Background(), a, fixture, io.Discard); err != nil {
		t.Fatal(err)
	}
	got := read(argsFile)
	if read(engineFile) != "podman\n" || !strings.HasPrefix(got, "--remote=false\n") {
		t.Fatal("Podman did not use local native engine")
	}
	for _, want := range []string{"run\n--rm\n-i\n--name\nrunner-up-fixture\n", "--cpus\n1\n--memory\n256m\n", "/fixture/runner-up:/opt/runner-up/runner-up:ro\n", filepath.Join(a.Dir(), "fork-guard.sh") + ":/opt/runner-up/fork-guard.sh:ro\n", "--entrypoint\n/bin/sh\nfixture-image\n-c\n", "/home/runner/run.sh\n"} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing expected argument sequence %q", want)
		}
	}
	if strings.Contains(got, fixture) || read(stdinFile) != fixture+"\n" {
		t.Fatal("synthetic registration was not confined to stdin")
	}
	if _, err := os.Stat(filepath.Join(a.Dir(), "fork-guard.sh")); err != nil {
		t.Fatal("fork guard was not written")
	}
	if err := p.clean(context.Background(), a); err != nil {
		t.Fatal(err)
	}
	if got := read(argsFile); got != "--remote=false\nrm\n-f\n--ignore\n"+containerID+"\n" {
		t.Fatalf("Podman clean argv = %q", got)
	}
	// Absent is idempotent; a colliding name or failed inspection is never removed.
	t.Setenv("RUNNER_UP_TEST_EXISTS_RC", "1")
	if err := p.clean(context.Background(), a); err != nil || strings.Contains(read(argsFile), "rm\n") {
		t.Fatalf("absent cleanup = %v", err)
	}
	t.Setenv("RUNNER_UP_TEST_EXISTS_RC", "125")
	if err := p.clean(context.Background(), a); err == nil || strings.Contains(read(argsFile), "rm\n") {
		t.Fatalf("exists failure cleanup = %v", err)
	}
	t.Setenv("RUNNER_UP_TEST_EXISTS_RC", "0")
	for _, identity := range []string{containerID + " unrelated", containerID, "not-a-valid-id fixture"} {
		t.Setenv("RUNNER_UP_TEST_INSPECT", identity)
		if err := p.clean(context.Background(), a); err == nil || strings.Contains(read(argsFile), "rm\n") {
			t.Fatalf("unsafe identity %q cleanup = %v", identity, err)
		}
	}
	t.Setenv("RUNNER_UP_TEST_INSPECT", containerID+" fixture")
	t.Setenv("RUNNER_UP_TEST_INSPECT_RC", "125")
	if err := p.clean(context.Background(), a); err == nil || strings.Contains(read(argsFile), "rm\n") {
		t.Fatalf("inspect failure cleanup = %v", err)
	}
	t.Setenv("RUNNER_UP_TEST_INSPECT_RC", "0")
	t.Setenv("RUNNER_UP_TEST_ROOTLESS", "false")
	if err := p.run(context.Background(), a, fixture, io.Discard); err == nil || !strings.Contains(err.Error(), "not rootless") {
		t.Fatalf("rootful Podman admitted: %v", err)
	}
	if err := p.clean(context.Background(), a); err == nil || !strings.Contains(err.Error(), "not rootless") {
		t.Fatalf("rootful cleanup admitted: %v", err)
	}
	t.Setenv("RUNNER_UP_TEST_ROOTLESS", "true")
	t.Setenv("RUNNER_UP_TEST_RC", "125")
	t.Setenv("RUNNER_UP_TEST_DIAG", "synthetic engine failure")
	if err := p.run(context.Background(), a, fixture, io.Discard); err == nil || !strings.Contains(err.Error(), "podman could not start") {
		t.Fatalf("expected Podman failure, got %v", err)
	}
	if err := p.clean(context.Background(), a); err == nil || !strings.Contains(err.Error(), "podman rm") {
		t.Fatalf("expected Podman cleanup failure, got %v", err)
	}
	t.Setenv("RUNNER_UP_TEST_RC", "1")
	t.Setenv("RUNNER_UP_TEST_DIAG", "No such container")
	if err := (dockerProvider{}).clean(context.Background(), a); err != nil {
		t.Fatalf("legacy Docker missing container handling changed: %v", err)
	}
	if read(engineFile) != "docker\n" {
		t.Fatal("legacy Docker switched engine")
	}
	if got := read(argsFile); got != "rm\n-f\nrunner-up-fixture\n" {
		t.Fatalf("Docker clean argv = %q", got)
	}
}

// Cancellation of a running place must use the same explicit native Podman
// engine and idempotent cleanup path as normal cleanup. Only a fake engine is used.
func TestPodmanCancellationRemovesItsOwnContainer(t *testing.T) {
	for _, label := range []string{"fixture", "unrelated"} {
		t.Run(label, func(t *testing.T) { testPodmanCancellation(t, label) })
	}
}

func testPodmanCancellation(t *testing.T, label string) {
	dir := t.TempDir()
	started, stopped, args := filepath.Join(dir, "started"), filepath.Join(dir, "stopped"), filepath.Join(dir, "cleanup-args")
	const script = `#!/bin/sh
[ "$1" = --remote=false ] || exit 125
shift
case "$1" in
info) printf 'true\n'; exit 0 ;;
container) case "$2" in exists) exit 0 ;; inspect) printf '%s %s\n' "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" "$RUNNER_UP_TEST_LABEL"; [ "$RUNNER_UP_TEST_LABEL" = fixture ] || : > "$RUNNER_UP_TEST_STOPPED"; exit 0 ;; *) exit 125 ;; esac ;;
run) IFS= read -r fixture; [ "$fixture" = synthetic ] || exit 125
     : > "$RUNNER_UP_TEST_STARTED"
     while [ ! -e "$RUNNER_UP_TEST_STOPPED" ]; do /bin/sleep .02; done ;;
rm) printf '%s\n' "$@" > "$RUNNER_UP_TEST_CLEANUP"
    : > "$RUNNER_UP_TEST_STOPPED" ;;
*) exit 125 ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "podman"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	t.Setenv("RUNNER_UP_TEST_STARTED", started)
	t.Setenv("RUNNER_UP_TEST_STOPPED", stopped)
	t.Setenv("RUNNER_UP_TEST_CLEANUP", args)
	t.Setenv("RUNNER_UP_TEST_LABEL", label)
	t.Cleanup(func() { _ = os.WriteFile(stopped, nil, 0o600) })
	p := dockerProvider{podman: true}
	a := &AgentRun{Place: "fixture", Cores: 1, MemoryMB: 256, StateDir: dir, AllowForks: true}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- p.run(ctx, a, "synthetic", io.Discard) }()
	deadline := time.After(3 * time.Second)
	for {
		if _, err := os.Stat(started); err == nil {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("runner ended before cancellation: %v", err)
		case <-deadline:
			t.Fatal("fake runner did not start")
		case <-time.After(10 * time.Millisecond):
		}
	}
	cancel()
	select {
	case err := <-done:
		if label == "fixture" && err != nil {
			t.Fatal(err)
		}
		if label != "fixture" && (err == nil || !strings.Contains(err.Error(), "not owned")) {
			t.Fatalf("collision cancellation = %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("cancel did not stop the fake Podman run")
	}
	if label != "fixture" {
		if _, err := os.Stat(args); !os.IsNotExist(err) {
			t.Fatalf("unrelated container was removed: %v", err)
		}
		return
	}
	b, err := os.ReadFile(args)
	if err != nil || string(b) != "rm\n-f\n--ignore\naaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n" {
		t.Fatalf("cancel cleanup = %q, %v", b, err)
	}
}

// A cancellation while the native engine readiness probe is in flight must
// not start a container even when the probe eventually succeeds.
func TestPodmanCancellationDuringReadinessDoesNotLaunch(t *testing.T) {
	dir := t.TempDir()
	ready, release, launched := filepath.Join(dir, "ready"), filepath.Join(dir, "release"), filepath.Join(dir, "launched")
	const script = `#!/bin/sh
[ "$1" = --remote=false ] || exit 125
shift
if [ "$1" = info ]; then
 : > "$RUNNER_UP_TEST_READY"
 while [ ! -e "$RUNNER_UP_TEST_RELEASE" ]; do /bin/sleep .02; done
 printf 'true\n'; exit 0
fi
: > "$RUNNER_UP_TEST_LAUNCHED"
exit 125
`
	if err := os.WriteFile(filepath.Join(dir, "podman"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	t.Setenv("RUNNER_UP_TEST_READY", ready)
	t.Setenv("RUNNER_UP_TEST_RELEASE", release)
	t.Setenv("RUNNER_UP_TEST_LAUNCHED", launched)
	t.Cleanup(func() { _ = os.WriteFile(release, nil, 0o600) })
	p := dockerProvider{podman: true}
	a := &AgentRun{Place: "fixture", StateDir: dir, AllowForks: true}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- p.run(ctx, a, "synthetic", io.Discard) }()
	deadline := time.After(3 * time.Second)
	for {
		if _, err := os.Stat(ready); err == nil {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("ended before readiness: %v", err)
		case <-deadline:
			t.Fatal("readiness did not start")
		case <-time.After(10 * time.Millisecond):
		}
	}
	cancel()
	if err := os.WriteFile(release, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("run returned %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("cancel did not finish")
	}
	if _, err := os.Stat(launched); !os.IsNotExist(err) {
		t.Fatal("container launch was attempted after cancellation")
	}
}

// Cancellation can precede creation. The first remove sees no container,
// the fake local engine creates it before exiting, and the final remove must
// inspect and delete that immutable owned ID after waiting.
func TestPodmanCancellationCatchesLateContainerCreation(t *testing.T) {
	dir := t.TempDir()
	started, first, created, removed := filepath.Join(dir, "started"), filepath.Join(dir, "first"), filepath.Join(dir, "created"), filepath.Join(dir, "removed")
	const id = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	const script = `#!/bin/sh
[ "$1" = --remote=false ] || exit 125
shift
case "$1" in
info) printf 'true\n'; exit 0 ;;
run) IFS= read -r fixture; [ "$fixture" = synthetic ] || exit 125
     : > "$RUNNER_UP_TEST_STARTED"
     while [ ! -e "$RUNNER_UP_TEST_FIRST" ]; do /bin/sleep .02; done
     : > "$RUNNER_UP_TEST_CREATED" ;;
container) case "$2" in
 exists) if [ -e "$RUNNER_UP_TEST_CREATED" ]; then exit 0; fi
         : > "$RUNNER_UP_TEST_FIRST"; exit 1 ;;
 inspect) [ -e "$RUNNER_UP_TEST_CREATED" ] || exit 125
          printf '%s fixture\n' "$RUNNER_UP_TEST_ID" ;;
 *) exit 125 ;; esac ;;
rm) printf '%s\n' "$@" > "$RUNNER_UP_TEST_REMOVED" ;;
*) exit 125 ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "podman"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	t.Setenv("RUNNER_UP_TEST_STARTED", started)
	t.Setenv("RUNNER_UP_TEST_FIRST", first)
	t.Setenv("RUNNER_UP_TEST_CREATED", created)
	t.Setenv("RUNNER_UP_TEST_REMOVED", removed)
	t.Setenv("RUNNER_UP_TEST_ID", id)
	t.Cleanup(func() { _ = os.WriteFile(first, nil, 0o600) })
	p := dockerProvider{podman: true}
	a := &AgentRun{Place: "fixture", StateDir: dir, AllowForks: true}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- p.run(ctx, a, "synthetic", io.Discard) }()
	deadline := time.After(3 * time.Second)
	for {
		if _, err := os.Stat(started); err == nil {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("ended before cancel: %v", err)
		case <-deadline:
			t.Fatal("fake runner did not start")
		case <-time.After(10 * time.Millisecond):
		}
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("cancel did not finish")
	}
	b, err := os.ReadFile(removed)
	if err != nil || string(b) != "rm\n-f\n--ignore\n"+id+"\n" {
		t.Fatalf("late creation cleanup = %q, %v", b, err)
	}
}
