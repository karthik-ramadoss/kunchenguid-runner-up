# VM-free runner qualification

This is an opt-in extension of Runner-Up v0.1.13
(`70397f62f400b25c8635f27302298e77f0b77664`), not a replacement of its
default provider selection. The coordinator remains a single process;
workers remain ordinary SSH agents on Linux and macOS and the existing
Windows account service. Provider/client configuration stays separate from
credentials. Do not commit host config, enrollment values, service account
secrets, real workflow data or private network details.

## Linux: Podman

Select `--provider podman` on Linux, and supply a qualified runner image
via `--image`. Local rootless Podman only: no Docker alias, no remote
engine fallback. The existing Docker default is unchanged. The provider
uses native immutable-ID cleanup with exact place label matching and
handles late-create cancellation. Existing provider inputs and fork guard
are preserved. The actual qualification used Podman 5.4.2 and a synthetic
runner-shaped offline image. Readiness, matching/absent/colliding cleanup,
offline synthetic JIT stdin and normal run, and active cancellation
passed. The fake engine tests additionally exercise early/late cancellation.
A subsequent connected trusted private GitHub Actions Linux shell/file-lifecycle
job passed registration, execution and cleanup (18 s job duration). The
qualified runner was rootless Podman 5.4.2 with a pinned official runner image.

First deployment: one authorized dedicated Linux worker identity and
private storage, rootless network capability with intended egress only,
positive/negative resource and cleanup checks, qualified runner image.
Keep the coordinator credential out of the worker; do not reuse a
pre-existing CI worker or launch on a hypervisor merely for convenience.
Check actual account/subordinate UID allocation, TUN/rootless network,
storage and capacity locally. If admission fails, do not switch to host
network as an implicit workaround.

## macOS: native Seatbelt

Select `--provider host-mxc` explicitly on Apple Silicon; no image or
external tool cache. Keep `allowForkPullRequests: false`. The qualifying
native executor is source-built from Microsoft MXC merge
`4fc94718fdc1233229be5c2b206a7bed4fff27f8` (PR #1973), using Rust 1.93.0 and
Cargo.lock SHA-256 `ea952306930bb526eeef5ace3df6add8d3ce3f858937c7828f39dac9721e663e`.
Local [ancestor-directory enumeration patch](../patches/mxc-cwd-ancestor-list.patch)
([Microsoft MIT license](../patches/LICENSE-mxc.md)) SHA-256
`14c62bc1746b4fd53c9d2b4dd5078056b1cad857da80fabb1c56ee5bd838bebb`
(explicit outer executor opt-in, only literal ancestor directory listing).
Verified upstream source archive SHA-256
`efb705442b501511d6eee260df3f6086c9092573739b74070fdd8a2f2f54fa23`.
Exact arm64 executable SHA-256
`ea00160d1cfb07bc0a8d025a15df6b0cb235d7d447cd746b231f94bdd4406ae2`.
The signed v1.3.0 release cannot substitute: its executor's direct
termination did not cancel the synthetic child. The fixed local ad-hoc
signed source build addresses cancellation and the ancestor enumeration
failure. Pin exact digest and trusted owner/root parent paths; expose the
binary by the CI user's PATH.

Initial offline macOS tests passed native readiness, private job staging,
fork guard, anonymous descriptor synthetic JIT, exit status, group
cancellation and cleanup, writable-parent rejection, stale marker refusal.
The initial real private GitHub run exposed a missing directory-listing permission:
Runner.Listener enumerates the runner directory and all ancestors before
command-line parsing; ordinary read-only subpaths do not grant parent listing.
The corrected native policy allows only exact directory entry enumeration of
validated cwd ancestors, not reading siblings or their descendants. The
corrected native Go fixture passed all five lifecycle/ancestor/negative
isolation tests (test executable SHA-256
`df12801c098668b832df8fcaa3720413b8bb163c3acf976b822a0707fb7ec721`). The
coordinator also applies its existing failed-start backoff when the pinned
runner wrapper reports a terminated listener but returns success before job
pickup (normal clean no-assignment and intentional stop remain unchanged).
The provider isolates per-job directories and refuses fork jobs, but
Seatbelt egress is broad and no comprehensive adversarial/multi-tenant
boundary is claimed. Use only trusted private workflows. No GUI or general
Keychain setting, ambient parent environment, or ordinary-host fallback. The
native .NET listener requires Apple trust evaluation: allow exactly
`com.apple.SecurityServer` and `com.apple.trustd.agent` via stable
`extraMachLookups`, with `keychainAccess: false`. The earlier connected
startup exposed certificate validation failure; this narrow policy admits
normal system trust evaluation, not a TLS verification bypass.
SecurityServer also serves legacy file-based keychains; this exact IPC
exception does not guarantee all same-user Keychain operations are denied.
No securityd-family grant or general Keychain access is enabled. The
version-matched .NET 8.0.32 HTTPS test passes with only this exact pair,
with standard certificate checking. A dedicated CI account synthetic
file-based Keychain control confirmed the dummy item was readable outside
the sandbox, but both its direct file read and dummy-item RPC read were
denied under the baseline and corrected policies. This is a scoped
regression, not proof of blanket Keychain isolation. Use only a dedicated,
credential-free CI account and trusted jobs.
This is not a VM. The placed binary needs explicit host-owner approval. One
connected trusted private GitHub Actions native ARM64 compile/file-lifecycle
job passed (9 s job duration), using the exact tested executor and dedicated
credential-free account; runner and job resources were subsequently removed.

## Windows: native ProcessContainer

The native MXC v1.3.0 source was built with Rust 1.93.1 and no telemetry
routing, exact Microsoft commit
`6ed7dd96129b1acce9abcf612a353e5ef93cf20c`. Local built executable
SHA-256 `30ba6c4ef5624238942b42c2052d4ca3280ff0e5a0df6eb889c712abeef34e37`.
ProcessContainer capability is not sufficient readiness. Ordinary-user
offline native console and nested Job Object synthetic PowerShell/STDIN
and runner-staging proofs passed with the tested restricted policy. Actual
service-owned disposable account integration, scoped profile and
direct launch, job cleanup, and connected registration must be separately
qualified. Actual service-owned disposable-account launch failed with
`STATUS_DLL_INIT_FAILED` (0xC0000142); the ordinary-user synthetic proof did
not qualify this route. Keep `account-mxc` disabled for production. Select
`--provider account-mxc` only for separately authorized qualification after
explicit owner admission of the protected `service.json` setting
`"accountMXC": true` and exact service-owned cache executable. The static
probe proves explicit opt-in and artifact/ACL requirements only, not a
working GitHub runner; the actual disposable-account service qualification
and connected job remain outstanding. Broad outbound network access is
not a destination allowlist; no public-fork or multi-tenant claim. The
existing Windows account provider remains unchanged by default.

The service-owned WFP integration candidate is a separate local opt-in
for ordinary account jobs, not account-mxc. The narrow previous native
synthetic proof established that exact per-SID filtering can deny a
single IPv4 TCP endpoint without changing Bitdefender or the Defender
rule category ownership, while the two SYSTEM controls succeed. The
same actual test verified the assigned native sublayer weight and
exact filter and account teardown. This does not establish the entire
production prefix scope, IPv6, all protocols, or connected Windows CI.
The integrated source reproduces the original internet-only policy
contract in setup, preserving DNS Client and loopback. Actual
representative integrated policy and real trusted private job acceptance
remain required before enabling production. No broader isolation or
host firewall change is implied.

## Shared acceptance

All complete local short Go tests and Linux amd64, Darwin arm64,
Windows amd64 vet checks passed for the combined Linux/macOS/Windows source.
Go 1.27.3; pinned GitHub Actions runner 2.338.1. Source-only validation,
offline synthetic lifecycle and a real connected job are distinct.
Connected qualification used one owner-authorized private test repository,
explicit pool labels, trusted same-repository workflows, and a separately
scoped coordinator identity. Exactly one Linux and one Mac workflow run
completed successfully. The Mac run succeeded on its third attempt of the
same run: a stale assignment after startup failures and an offline rerun
were reconciled before a controlled same-run rerun with both listeners
online. Do not blindly retry stale acquired or taken-back jobs; confirm
terminal state, runner inventory and active listeners before a retry. Final
readback showed zero registered runners, both scale sets offline and the
coordinator stopped gracefully. No persistent coordinator GitHub token was
left on the host or worker. This is bounded connected qualification, not
production service, general workload, public-fork, or Windows acceptance.
No raw logs, private repository identifiers, host configuration or credentials
are included in this source publication.
