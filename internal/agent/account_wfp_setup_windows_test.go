package agent

import (
	"encoding/base64"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/kunchenguid/runner-up/internal/testrun"
)

// Parse the exact embedded setup in native Windows PowerShell. Execute only
// its two pure guard function definitions, against synthetic values. No part
// of setup itself, SCM, BFE, registry or firewall is invoked.
func TestAccountWFPSetupNativeGuards(t *testing.T) {
	const driver = `
$ErrorActionPreference = 'Stop'
$src = [Console]::In.ReadToEnd()
$tok=$null; $errs=$null
$ast=[System.Management.Automation.Language.Parser]::ParseInput($src,[ref]$tok,[ref]$errs)
if ($errs.Count -ne 0) { throw "setup parser failure: $($errs[0].Message)" }
foreach ($name in @('Read-RunnerUpPriorSettings','Assert-RunnerUpWfpStartReady','Invoke-RunnerUpWfpTransition')) {
    $nodes=@($ast.FindAll({param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq $name},$true))
    if ($nodes.Count -ne 1) { throw 'expected one exact pure guard' }
    . ([scriptblock]::Create($nodes[0].Extent.Text))
}
function Check([string]$name,[scriptblock]$call,[bool]$want) {
    $worked=$false
    try { & $call | Out-Null; $worked=$true } catch {}
    if ($worked -ne $want) { throw "$name guard regression" }
    "PASS $name"
}
Check 'legacy-settings' { $s=Read-RunnerUpPriorSettings '{"user":"ci"}'; if ($null -ne $s.accountWFP) { throw 'legacy changed' } } $true
Check 'enabled-settings' { $s=Read-RunnerUpPriorSettings '{"user":"ci","accountWFP":true}'; if ($s.accountWFP -ne $true) { throw 'opt-in lost' } } $true
Check 'null-settings' { Read-RunnerUpPriorSettings 'null' } $false
Check 'array-settings' { Read-RunnerUpPriorSettings '[{"user":"ci"}]' } $false
Check 'missing-user' { Read-RunnerUpPriorSettings '{"accountWFP":true}' } $false
Check 'null-wfp' { Read-RunnerUpPriorSettings '{"user":"ci","accountWFP":null}' } $false
Check 'wrong-wfp-type' { Read-RunnerUpPriorSettings '{"user":"ci","accountWFP":"true"}' } $false
$expected='{"user":"ci","accountWFP":true}'
$good=[pscustomobject]@{PathName='new-compatible service';StartMode='Auto';StartName='LocalSystem'}
$old=[pscustomobject]@{PathName='old-unqualified service';StartMode='Auto';StartName='LocalSystem'}
$wrongUser=[pscustomobject]@{PathName='new-compatible service';StartMode='Auto';StartName='not-system'}
Check 'matched-program-config' { Assert-RunnerUpWfpStartReady $good $expected 'new-compatible service' $expected } $true
Check 'old-program' { Assert-RunnerUpWfpStartReady $old $expected 'new-compatible service' $expected } $false
Check 'wrong-service-user' { Assert-RunnerUpWfpStartReady $wrongUser $expected 'new-compatible service' $expected } $false
Check 'stale-config' { Assert-RunnerUpWfpStartReady $good '{"user":"ci"}' 'new-compatible service' $expected } $false
Check 'missing-config' { Assert-RunnerUpWfpStartReady $good '' 'new-compatible service' $expected } $false
$disabled=[pscustomobject]@{PathName='new-compatible service';StartMode='Disabled';StartName='LocalSystem'}
Check 'disabled-compatible-before-enable' { Assert-RunnerUpWfpStartReady $disabled $expected 'new-compatible service' $expected 'Disabled' } $true
Check 'premature-auto-before-enable' { Assert-RunnerUpWfpStartReady $good $expected 'new-compatible service' $expected 'Disabled' } $false

# A synthetic SCM survives "reboot" by retaining its StartMode. This tests
# the exact production transition function's ordered callbacks and failure
# branch, without touching any actual service.
function VerifyTransition([string]$fault) {
    $st=[pscustomobject]@{Mode='Auto';Program='old';Config='legacy';Calls=[Collections.Generic.List[string]]::new()}
    $worked=$false
    try {
        Invoke-RunnerUpWfpTransition {
            $st.Calls.Add('disable') | Out-Null
            if ($fault -eq 'disable') { throw 'disable failed' }
            $st.Mode='Disabled'
        } {
            if ($st.Mode -ne 'Disabled') { throw 'published to auto-start service' }
            $st.Calls.Add('publish') | Out-Null
            if ($fault -eq 'config') { throw 'settings write failed' }
            $st.Config='wfp'
            if ($fault -eq 'program') { throw 'SCM change failed' }
            $st.Program='new'
        } {
            param($mode)
            $st.Calls.Add("verify-$mode") | Out-Null
            if ($st.Mode -ne $mode -or $st.Program -ne 'new' -or $st.Config -ne 'wfp' -or $fault -eq "verify-$mode") {
                throw 'postimage mismatch'
            }
        } {
            $st.Calls.Add('enable') | Out-Null
            $st.Mode='Auto'
            if ($fault -eq 'enable') { throw 'auto write uncertain' }
        } {
            $st.Calls.Add('failure-disable') | Out-Null
            $st.Mode='Disabled'
        }
        $worked=$true
    } catch {}
    if ($fault -eq 'none') {
        if (-not $worked -or $st.Mode -ne 'Auto' -or $st.Program -ne 'new' -or $st.Config -ne 'wfp' -or
            ($st.Calls -join ',') -cne 'disable,publish,verify-Disabled,enable,verify-Auto') { throw 'valid transition order differs' }
    } else {
        if ($worked -or $st.Mode -ne 'Disabled' -or $st.Calls[$st.Calls.Count-1] -ne 'failure-disable') { throw 'failed transition could restart on reboot' }
        if ($fault -eq 'disable' -and $st.Calls.Contains('publish')) { throw 'published without disable' }
    }
}
foreach($fault in @('none','disable','config','program','verify-Disabled','enable','verify-Auto')) {
    Check "transition-$fault" { VerifyTransition $fault } $true
}
`
	u := utf16.Encode([]rune(driver))
	b := make([]byte, 2*len(u))
	for i, r := range u {
		binary.LittleEndian.PutUint16(b[i*2:], r)
	}
	ps := filepath.Join(os.Getenv("SystemRoot"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
	cmd := testrun.Command(t, ps, "-NoProfile", "-NonInteractive", "-EncodedCommand", base64.StdEncoding.EncodeToString(b))
	cmd.Stdin = strings.NewReader(setupScript("synthetic.exe", setupOptions{User: "ci", AccountWFP: true}))
	out, err := cmd.CombinedOutput()
	if err != nil || strings.Count(string(out), "PASS ") != 21 {
		t.Fatalf("native pure setup checks: %v\n%s", err, out)
	}
	t.Logf("%s", out)
}
