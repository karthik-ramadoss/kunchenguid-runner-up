package agent

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestAccountMXCStaticOfflineLaunchSpec(t *testing.T) {
	root := `C:\runner-up`
	folder := root + `\jobs\rujob-0123abcd`
	powershell := `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
	zip := root + `\cache\` + runnerZipName("x64")
	program := `C:\Program Files\runner-up\runner-up.exe`
	programFiles, programFilesX86 := `C:\Program Files`, `C:\Program Files (x86)`
	spec, err := makeAccountMXCStartSpec(root, folder, powershell, zip, program, programFiles, programFilesX86, true)
	if err != nil {
		t.Fatal(err)
	}
	if spec.Application != root+`\cache\wxc-exec.exe` || spec.PolicyPath != folder+`\`+accountMXCPolicyFile || spec.CommandLine != `"`+spec.Application+`" "`+spec.PolicyPath+`"` {
		t.Fatalf("invalid fixed launch: %+v", spec)
	}
	var policy map[string]any
	if err := json.Unmarshal(spec.Policy, &policy); err != nil {
		t.Fatal(err)
	}
	process := policy["process"].(map[string]any)
	if process["commandLine"] != jobCommandLine(powershell, folder) || process["cwd"] != folder {
		t.Fatalf("wrong contained launch: %v", process)
	}
	env := process["env"].([]any)
	wanted := []string{`SYSTEMROOT=C:\Windows`, `WINDIR=C:\Windows`, `SYSTEMDRIVE=C:`, "LOCALAPPDATA=" + folder, "APPDATA=" + folder, "USERPROFILE=" + folder, "TEMP=" + folder, "TMP=" + folder, "ProgramData=" + folder, `PATH=C:\Windows\System32;C:\Windows;C:\Windows\System32\WindowsPowerShell\v1.0`, `PATHEXT=.COM;.EXE;.BAT;.CMD`, `COMSPEC=C:\Windows\System32\cmd.exe`, "ProgramFiles=" + programFiles, "ProgramFiles(x86)=" + programFilesX86}
	if len(env) != len(wanted) {
		t.Fatalf("unexpected environment length %d", len(env))
	}
	for i, w := range wanted {
		if env[i] != w {
			t.Fatalf("environment entry %d: %v", i, env[i])
		}
	}
	filesystem := policy["filesystem"].(map[string]any)
	rw := filesystem["readwritePaths"].([]any)
	ro := filesystem["readonlyPaths"].([]any)
	if len(rw) != 1 || rw[0] != folder || len(ro) != 2 || ro[0] != zip || ro[1] != program {
		t.Fatalf("wrong filesystem grants: %v", filesystem)
	}
	if policy["version"] != "1.0.0" || policy["containment"] != "processcontainer" {
		t.Fatal("wrong native contract")
	}
	network := policy["network"].(map[string]any)
	ingress := network["ingress"].(map[string]any)
	egress := network["egress"].(map[string]any)
	if ingress["default"] != "deny" || ingress["hostLoopback"] != "deny" || egress["default"] != "deny" {
		t.Fatal("offline policy changed")
	}
	ui := policy["ui"].(map[string]any)
	inner := policy["processContainer"].(map[string]any)["ui"].(map[string]any)
	if ui["disable"] != false || ui["clipboard"] != "none" || ui["injection"] != false || inner["isolation"] != "container" || inner["desktopSystemControl"] != false || inner["systemSettings"] != "none" || inner["ime"] != false {
		t.Fatal("container-isolated UI policy changed")
	}
	if strings.Contains(string(spec.Policy), "ACTIONS_RUNNER_INPUT_JITCONFIG") || strings.Contains(spec.CommandLine, "JIT") {
		t.Fatal("registration must not be in launch spec")
	}
	for _, bad := range []string{`C:\runner-up\jobs\..\rujob-0123abcd`, `D:\runner-up\jobs\rujob-0123abcd`, `C:\runner-up\jobs\other`} {
		if _, err := makeAccountMXCStartSpec(root, bad, powershell, zip, program, programFiles, programFilesX86, true); err == nil {
			t.Fatalf("accepted foreign folder %s", bad)
		}
	}
	if _, err := makeAccountMXCStartSpec(root, folder, powershell, `C:\other\runner.zip`, program, programFiles, programFilesX86, true); err == nil {
		t.Fatal("accepted arbitrary archive")
	}
	live, err := makeAccountMXCStartSpec(root, folder, powershell, zip, program, programFiles, programFilesX86, false)
	if err != nil {
		t.Fatal(err)
	}
	var realPolicy map[string]any
	if err := json.Unmarshal(live.Policy, &realPolicy); err != nil {
		t.Fatal(err)
	}
	liveProcess := realPolicy["process"].(map[string]any)
	liveNetwork := realPolicy["network"].(map[string]any)
	if liveProcess["timeout"] != float64(0) || liveNetwork["egress"].(map[string]any)["default"] != "allow" || liveNetwork["ingress"].(map[string]any)["default"] != "deny" || liveNetwork["ingress"].(map[string]any)["hostLoopback"] != "deny" {
		t.Fatal("production public egress / outer job deadline contract changed")
	}

}
