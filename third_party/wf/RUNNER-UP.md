# Pinned Windows Filtering Platform dependency

Runtime source subset of https://github.com/tailscale/wf at
a7e78b7e39687777e93de0121f66bf43179e5ac6
(v0.0.0-20261217075928-a7e78b7e3968).
BSD license and authors are retained. The upstream runtime files are unmodified;
standalone tools, upstream tests and generation helpers are omitted.
The only Runner-Up extension, exact_windows.go, adds exact-key readback,
object security-descriptor readback and protected block/sublayer creation,
using the upstream bindings. The exact-key path rejects malformed raw IPv4
masks before upstream prefix decoding. It is not a new service or runtime.
