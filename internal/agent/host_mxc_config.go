package agent

import (
	"encoding/json"
	"path/filepath"

	"github.com/kunchenguid/runner-up/internal/quote"
)

// hostMXCProvider is an explicit opt-in native macOS provider with an exact
// native executor digest. It never falls back to the ordinary host provider.
type hostMXCProvider struct{}

func (hostMXCProvider) jobDir(a *AgentRun) string {
	return filepath.Join(a.Dir(), "host-mxc")
}

func (p hostMXCProvider) launch(a *AgentRun) runnerLaunch {
	guard := filepath.Join(p.jobDir(a), "guard")
	return a.launch(filepath.Join(guard, "fork-guard.sh"), ForkGuardHook(filepath.Join(guard, "runner-up")))
}

const mxcSystemPath = "/usr/bin:/bin:/usr/sbin:/sbin"

// The 1.0.0 stable request is passed through an inherited anonymous fd, not a
// file or argument. The caller's environment is never copied. Network egress
// is broad (Seatbelt has no per-host allowlist); this is trusted private CI
// only, not a public-fork or multi-tenant isolation boundary.
func mxcRequest(job string, l runnerLaunch, jit string) ([]byte, error) {
	runner := filepath.Join(job, "runner")
	home := filepath.Join(job, "home")
	tmp := filepath.Join(job, "tmp")
	tools := filepath.Join(job, "tool-cache")
	env := []string{"PATH=" + mxcSystemPath, "HOME=" + home, "TMPDIR=" + tmp, "LC_ALL=C"}
	env = append(env, l.Env...)
	env = append(env, registrationVar+"="+jit, "RUNNER_TOOL_CACHE="+tools)
	return json.Marshal(map[string]any{
		"version":     "1.0.0",
		"containment": "seatbelt",
		"process": map[string]any{
			"commandLine": "exec " + quote.ShQuote(filepath.Join(runner, "run.sh")),
			"cwd":         runner, "env": env, "inheritDefaultEnv": false,
		},
		"filesystem": map[string]any{
			"readonlyPaths":  []string{job},
			"readwritePaths": []string{runner, home, tmp, tools},
		},
		"network": map[string]any{
			"egress":  map[string]any{"default": "allow"},
			"ingress": map[string]any{"default": "deny", "hostLoopback": "deny"},
		},
		// The native .NET Secure Transport handshake needs these two exact
		// system services for standard TLS validation. SecurityServer also
		// serves legacy file-based keychains: this narrow exception is only
		// for a dedicated credential-free CI user, not a Keychain boundary.
		"seatbelt": map[string]any{
			"keychainAccess": false, "guiAccess": false, "nestedPty": false,
			"extraMachLookups": []string{"com.apple.SecurityServer", "com.apple.trustd.agent"},
		},
	})
}
