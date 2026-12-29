package agent

import (
	"encoding/json"
	"errors"
	"regexp"
	"strings"
)

// Local source-built Windows x64 MXC v1.3.0, non-routed build. The service
// cache is its normal SYSTEM/Administrators-owned read-only-to-jobs root.
const accountMXCBinarySHA256 = "30ba6c4ef5624238942b42c2052d4ca3280ff0e5a0df6eb889c712abeef34e37"
const accountMXCBinarySize = 7321600
const accountMXCPolicyFile = "mxc-account-policy.json"

// accountMXCStartSpec is service-owned. No JobRequest path, command, or
// registration is accepted here. Actual mode is experimental; offline fixture
// is separate and cannot register a real GitHub runner.
type accountMXCStartSpec struct {
	Application string
	CommandLine string
	PolicyPath  string
	Policy      []byte
}

var accountMXCRoot = regexp.MustCompile(`(?i)^[a-z]:\\runner-up$`)
var accountMXCJobName = regexp.MustCompile(`^rujob-[0-9a-f]{8}$`)

func safeAccountMXCPath(p string) bool {
	if len(p) < 4 || !((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')) || p[1:3] != `:\` || strings.ContainsAny(p[3:], "/:\"\r\n\x00") {
		return false
	}
	for _, segment := range strings.Split(p[3:], `\`) {
		if segment == "" || segment == "." || segment == ".." || strings.TrimRight(segment, " .") != segment {
			return false
		}
	}
	return true
}

// makeAccountMXCStartSpec uses only existing service-owned paths. PSEC's
// container-isolated UI mode retains Win32k for console-shell initialization
// without granting external UI handles/atoms, clipboard, input, desktop or
// system settings. Only a service-owned fixture selects offline; real trusted
// account jobs allow broad egress and deny ingress/host loopback; there is no
// per-destination allowlist here.
// The existing account start script and its JIT-on-stdin contract are reused;
// no credential is serialized in this policy or its command line.
func makeAccountMXCStartSpec(root, folder, powershell, runnerZip, program, programFiles, programFilesX86 string, offline bool) (accountMXCStartSpec, error) {
	if !accountMXCRoot.MatchString(root) || !strings.HasPrefix(folder, root+`\jobs\`) || !accountMXCJobName.MatchString(strings.TrimPrefix(folder, root+`\jobs\`)) {
		return accountMXCStartSpec{}, errors.New("invalid service-owned account job folder")
	}
	for _, p := range []string{powershell, runnerZip, program, programFiles, programFilesX86} {
		if !safeAccountMXCPath(p) {
			return accountMXCStartSpec{}, errors.New("invalid service-owned account launch path")
		}
	}
	if runnerZip != root+`\cache\`+runnerZipName("x64") {
		return accountMXCStartSpec{}, errors.New("invalid service-owned runner archive path")
	}
	const powershellSuffix = `\System32\WindowsPowerShell\v1.0\powershell.exe`
	if !strings.HasSuffix(powershell, powershellSuffix) {
		return accountMXCStartSpec{}, errors.New("unexpected Windows PowerShell path")
	}
	systemRoot := strings.TrimSuffix(powershell, powershellSuffix)
	if !safeAccountMXCPath(systemRoot) {
		return accountMXCStartSpec{}, errors.New("invalid Windows system root")
	}
	// A controlled normal Windows environment is required for cmd.exe and the
	// Runner-Up startup script. Baseline synthetic execution with a partial
	// block falsely exited zero without running its mock child. Explicitly
	// keep scratch/profile/temp relative to this job; no service environment or
	// registration is copied. The PSEC backend may replace LOCALAPPDATA.
	env := []string{
		"SYSTEMROOT=" + systemRoot, "WINDIR=" + systemRoot, "SYSTEMDRIVE=" + systemRoot[:2],
		"LOCALAPPDATA=" + folder, "APPDATA=" + folder, "USERPROFILE=" + folder,
		"TEMP=" + folder, "TMP=" + folder, "ProgramData=" + folder,
		"PATH=" + systemRoot + `\System32;` + systemRoot + `;` + systemRoot + `\System32\WindowsPowerShell\v1.0`,
		"PATHEXT=.COM;.EXE;.BAT;.CMD", "COMSPEC=" + systemRoot + `\System32\cmd.exe`,
		"ProgramFiles=" + programFiles, "ProgramFiles(x86)=" + programFilesX86,
	}
	app := root + `\cache\wxc-exec.exe`
	policyPath := folder + `\` + accountMXCPolicyFile
	egress, timeout := "allow", 0
	if offline {
		egress, timeout = "deny", 15000
	}
	policy := map[string]any{
		"version": "1.0.0", "containment": "processcontainer",
		"process":          map[string]any{"commandLine": jobCommandLine(powershell, folder), "cwd": folder, "timeout": timeout, "env": env},
		"filesystem":       map[string]any{"readwritePaths": []string{folder}, "readonlyPaths": []string{runnerZip, program}},
		"network":          map[string]any{"egress": map[string]any{"default": egress}, "ingress": map[string]any{"default": "deny", "hostLoopback": "deny"}},
		"ui":               map[string]any{"disable": false, "clipboard": "none", "injection": false},
		"processContainer": map[string]any{"ui": map[string]any{"isolation": "container", "desktopSystemControl": false, "systemSettings": "none", "ime": false}},
	}
	body, err := json.Marshal(policy)
	if err != nil {
		return accountMXCStartSpec{}, err
	}
	return accountMXCStartSpec{Application: app, CommandLine: `"` + app + `" "` + policyPath + `"`, PolicyPath: policyPath, Policy: body}, nil
}
