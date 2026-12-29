package agent

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// DefaultDockerImage is GitHub's own runner image, pinned to the runner
// version every place uses.
const DefaultDockerImage = "ghcr.io/actions/actions-runner:" + runnerVersion

// dockerProvider runs each job in a new container, removed after the job. The
// container is the place: one runner, one job, nothing kept.
type dockerProvider struct{ podman bool }

func (p dockerProvider) executable() string {
	if p.podman {
		return "podman"
	}
	return "docker"
}

// commandArgs pins Podman to the local engine even if a remote default is configured.
func (p dockerProvider) commandArgs(args ...string) []string {
	if p.podman {
		return append([]string{"--remote=false"}, args...)
	}
	return args
}

// removePodman removes only a container marked as belonging to this place.
// Remove the inspected immutable ID, never the name, which may be reused.
func (p dockerProvider) removePodman(ctx context.Context, place string) error {
	name := containerName(place)
	out, err := exec.CommandContext(ctx, p.executable(), p.commandArgs("container", "exists", name)...).CombinedOutput()
	if err != nil {
		if ExitCode(err) == 1 {
			return nil // documented absent result
		}
		return fmt.Errorf("podman container exists: %s", FirstLine(string(out), err))
	}
	out, err = exec.CommandContext(ctx, p.executable(), p.commandArgs("container", "inspect", "--format", `{{.Id}} {{index .Config.Labels "runner-up.place"}}`, name)...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("podman container inspect: %s", FirstLine(string(out), err))
	}
	fields := strings.Fields(string(out))
	if len(fields) != 2 || fields[1] != place || len(fields[0]) != 64 {
		return fmt.Errorf("podman refuses to remove a container not owned by place %s", place)
	}
	if _, err := hex.DecodeString(fields[0]); err != nil {
		return fmt.Errorf("podman refuses to remove a container with invalid ID for place %s", place)
	}
	out, err = exec.CommandContext(ctx, p.executable(), p.commandArgs("rm", "-f", "--ignore", fields[0])...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("podman rm: %s", FirstLine(string(out), err))
	}
	return nil
}

func containerName(place string) string { return "runner-up-" + place }

// dockerEntry starts the runner inside the container: it reads the
// registration from standard input and gives it only to the runner, in the
// one variable the runner reads it from. The runner removes it from its
// environment before any job starts.
const dockerEntry = `read -r ` + registrationVar + ` && export ` + registrationVar + ` && exec "$@"`

func (p dockerProvider) run(ctx context.Context, a *AgentRun, jit string, out io.Writer) error {
	if p.podman {
		if err := ctx.Err(); err != nil {
			return err
		}
		if status := p.ready(); status != "ok" {
			return fmt.Errorf("podman: %s", status)
		}
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	l := p.launch(a)
	hook := filepath.Join(a.Dir(), "fork-guard.sh")
	if l.Hook != "" {
		if err := os.WriteFile(hook, []byte(l.Guard), 0o755); err != nil {
			return err
		}
	}
	cmd := exec.Command(p.executable(), p.commandArgs(dockerArgs(a, l, hook)...)...)
	cmd.Stdin = strings.NewReader(jit + "\n")
	cmd.Stdout, cmd.Stderr = out, out
	if p.podman {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("%s: %w", p.executable(), err)
	}
	var stopErr error
	stop := func() {
		c, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		if p.podman {
			stopErr = p.removePodman(c, a.Place)
		} else {
			exec.CommandContext(c, "docker", "rm", "-f", containerName(a.Place)).Run()
		}
	}
	err := waitOrStop(ctx, cmd, stop, time.Minute)
	if ctx.Err() != nil {
		if p.podman {
			// A cancel may arrive before the container exists. Once the local
			// engine command has ended, repeat ownership-safe removal to catch
			// a container created after the first stop check.
			c, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			return errors.Join(stopErr, p.removePodman(c, a.Place))
		}
		return stopErr
	}
	if code := ExitCode(err); code == 125 {
		// docker's own failure, such as a missing image: no runner ran.
		return fmt.Errorf("%s could not start the container", p.executable())
	}
	return nil
}

// dockerArgs run the place's container, with the fork guard's hook file,
// written on the machine at hook, mounted where l names it. -i keeps the
// container's standard input open: the registration arrives there, never in
// docker's arguments or environment, so the container's settings (docker
// inspect) never hold it.
func dockerArgs(a *AgentRun, l runnerLaunch, hook string) []string {
	image := a.Image
	if image == "" {
		image = DefaultDockerImage
	}
	args := []string{"run", "--rm", "-i", "--name", containerName(a.Place), "--label", "runner-up.place=" + a.Place,
		"--cpus", strconv.Itoa(a.Cores), "--memory", strconv.Itoa(a.MemoryMB) + "m"}
	if l.Hook != "" {
		args = append(args, "-v", a.Self+":"+dockerGuest+"/runner-up:ro", "-v", hook+":"+l.Hook+":ro")
	}
	for _, env := range l.Env {
		args = append(args, "-e", env)
	}
	if a.Network != "" {
		args = append(args, "--network", a.Network)
	}
	return append(args, "--entrypoint", "/bin/sh", image, "-c", dockerEntry, "runner-up", "/home/runner/run.sh")
}

func (p dockerProvider) clean(ctx context.Context, a *AgentRun) error {
	if p.podman {
		if status := p.ready(); status != "ok" {
			return fmt.Errorf("podman: %s", status)
		}
		return p.removePodman(ctx, a.Place)
	}
	out, err := exec.CommandContext(ctx, "docker", "rm", "-f", containerName(a.Place)).CombinedOutput()
	if err != nil && !strings.Contains(string(out), "No such container") {
		return fmt.Errorf("docker rm: %s", FirstLine(string(out), err))
	}
	return nil
}
