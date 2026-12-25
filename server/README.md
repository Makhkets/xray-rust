# xray-rust-server

Experimental Linux server adapter for [xray-rust](https://github.com/aimalygin/xray-rust).
Develop this package on the downstream **server** branch. The client and mobile
projects continue to use their existing binaries and workspace.

The server owns VLESS authentication, listeners, accounting and local management.
It uses the original Rust core for sniffing, route and balancer selection,
outbound streams, probes and connection timeouts. The feature-gated adapters
in this directory are the only code compiled inside the client core. The
server workspace and its dependency lock are independent.

Version 0.1.7 fixes direct TCP on servers where the first DNS address
is unreachable. The server checks the first address and one alternate
from the other IP family from the same lookup. It starts the alternate
after 300 ms or immediately on connection failure. Both attempts use
the same outbound, port, address policy and handshake deadline. Only
the winning connection receives client data. UDP is unchanged.

Release 0.1.0 uses in-process TLS targets only. Version 0.1.1 adds
WebSocket over TLS, opt-in separate TLS services, local PROXY listeners,
TCP Fast Open, IP source binding and port-only re-dispatch. Upgrading
the source tree does not replace a running executable. Match each
binary to the documentation from its own tag. Version 0.1.2 accepts
multi-record ClientHello messages and adds host-side capacity settings.
Version 0.1.3 adds an opt-in [mixed profile](#mixed-profile) mode.
Version 0.1.4 checks file limits and accepts the managed blocker in mixed mode.
Version 0.1.5 adds an opt-in handshake limit and [local counters](#aggregate-diagnostics).
Version 0.1.6 counts authenticated TCP payload read during sniffing and decoded
UDP payload at ingress, including requests denied later by routing. Outbound
upload counts successful writes. A stats reset between sniffing and forwarding
will not charge the same bytes twice. User counters exclude transport and
protocol overhead. Input read sizes can differ from Go Xray on failed requests.
Authenticated gRPC connections may remain idle for the configured connection
timeout, capped at five minutes. Rejected requests do not extend the deadline.

## Build and test

Run from the root of the fork on Linux. Use the Rust toolchain pinned in
[../rust-toolchain.toml](../rust-toolchain.toml), a C toolchain, CMake,
protobuf compiler, OpenSSL, Python 3.11+ and Node.js 24+ with npm. Set
<code>XRAY_REFERENCE</code> to the official Xray-core 26.11.9 executable for
the interop test. Test keys, identities and certificates are generated in a
private temporary directory. The test only connects to loopback and abstract
Unix sockets.

~~~sh
cargo test --locked --manifest-path server/Cargo.toml
bash server/tools/build-release.sh
npm ci --prefix server/tools/sdk --ignore-scripts --no-audit --no-fund
python3 server/tools/interop.py --binary server/target/release/xray-rust-server --sdk --stress 60
python3 server/tools/mixed-interop.py --binary server/target/release/xray-rust-server
~~~

The release script strips symbols and checks for embedded local build paths.
If you set <code>CARGO_TARGET_DIR</code>, use the binary from its release
directory. Set <code>XRAY_LOCATION_ASSET</code> to a trusted directory for
profiles with geoip.dat or geosite.dat.

~~~sh
bin=server/target/release/xray-rust-server
"$bin" version
"$bin" run -test -config /path/to/isolated-test.json -format json
"$bin" run -config /path/to/isolated-test.json -format json
~~~

Use a test namespace, synthetic accounts, private key file permissions and a
dedicated service identity. Do not mount production profiles into CI or pass
credentials on the command line. The adapter understands the single-use
abstract socket form of <code>-config</code> supplied by remnanode. Keep the
node's process namespace private. A local process with the same UID or root
can access its management socket.

## Linux and XanMod

The same amd64 executable runs on stock Linux and XanMod. It inherits the
network namespace's TCP congestion control. To see the kernel release,
the default algorithm read from a real socket and the available
algorithms, run <code>xray-rust-server platform</code> in the same container
and as the same user as the service. Kernel selection and sysctls stay
under host administration.

An inbound can explicitly select a TCP algorithm and set a user timeout
in milliseconds in <code>streamSettings.sockopt</code>. For example,
<code>{"tcpCongestion":"bbr","tcpUserTimeout":30000}</code> applies to
that TCP listener. Both settings are optional. If an algorithm is requested
the server checks the namespace's available list and tries the socket
option in <code>run -test</code>. Missing or disallowed algorithms fail
before binding. Keepalive durations are in seconds. Outbound options use
the original Rust core. TCP congestion control does not set UDP policy.

An optional listener <code>tcpFastOpen</code> accepts a boolean or queue
length. True requests 256, false and -1 request zero. The kernel
and network namespace determine whether a peer actually uses TFO.
The [Linux TCP socket options](https://man7.org/linux/man-pages/man7/tcp.7.html)
are applied without changing sysctls.

Use <code>acceptProxyProtocol: true</code> exclusively behind a trusted
local TCP proxy. The listener must bind to loopback and every accepted
connection must start with an address header. The supported subset of
the [PROXY protocol](https://www.haproxy.org/download/2.9/doc/proxy-protocol.txt)
is v1 and v2 TCP4 or TCP6 with no TLVs. UNKNOWN, LOCAL, truncated frames
and invalid addresses are rejected. The original source is used for
routing and accounting. Isolate that listener from untrusted local
processes, which could otherwise supply their own headers.

The [XanMod guest lab](tools/xanmod-lab/README.md) boots pinned LTS and
mainline kernels without installing them on the host. It checks TCP
algorithms on established inbound and outbound connections, default BBR,
VLESS, management, UDP and concurrent users. Run this in the update gate
with <code>--xanmod</code> or enable it for every preview and apply in
this checkout with <code>git config --local xray.verifyXanmod true</code>.

## Remnawave Node integration

[The node lab](tools/node-lab/run.sh) runs a pinned Remnawave Node
Linux amd64 image on loopback only. The merge gate tests versions 3.4.6,
3.4.5, 3.4.4 and 3.4.1. The default for an individual run is 3.4.6. It creates a disposable CA, mTLS and
JWT keys, starts the original node through s6 and serves the candidate
binary over a private HTTPS endpoint. It checks rejection of an incorrect
digest, installation, node health, TLS and REALITY transfers to an isolated
SOCKS server, REST user changes, traffic accounting, a restart without
downloading again, coexisting RAW, gRPC and XHTTP listeners, and a return
to the bundled Go binary with a new transfer. The synthetic node request
uses the panel's inbound-level flow and minimal per-user ID and email.

~~~sh
bash server/tools/node-lab/run.sh server/target/release/xray-rust-server 3.4.6
~~~

Use Docker in an isolated builder. A rootless runner can instead set
<code>XRAY_NODE_LAB_RUNNER</code> to a trusted executable accepting the
temporary fixture directory. It must use node-image and node-version
from that directory to select the pinned image by digest. Mount the
directory read-only at /lab in a disposable copy of that image, run /bin/sh /lab/entry.sh as PID 1
with an isolated network and propagate the exit status. Never mount a
Docker socket or production files inside the node.

For a one-node trial on a shared profile, also exercise the read-only
bind and the subsequent container recreation. This test takes the pinned
Go client from <code>XRAY_REFERENCE</code>.

~~~sh
bash server/tools/node-lab/run.sh "$bin" 3.4.6 --bind-canary
~~~

The runner starts two fresh containers. For a custom runner, read
<code>node-mode</code> from the fixture directory. Only when its value is
<code>mounted</code> bind the fixture's candidate read-only over
<code>/usr/local/bin/xray</code> in that disposable container. The
<code>restored</code> and <code>loader</code> cases require the stock image
with no such bind. The probe checks the mount flags, file digest, node
health and data after each restart. The bind case does not use a download.

In an authorized trial, pin the current node image by digest. Verify the
candidate file on the target before adding that single read-only file
mount to the selected service. This requires recreating that service and
disconnects its current sessions. Keep the existing Compose settings,
volumes, environment, profile and inbound assignments. Do not mix this
mode with <code>CUSTOM_CORE_URL</code> or a profile core. Roll back by
recreating just that service from the original definition and image
without the mount. A restart of the core alone retains the mount.

The node's custom core configuration is a <code>geodata.core</code>
object with an HTTPS <code>url</code> to the raw Linux binary and the
lowercase hex <code>sha256</code> of that binary. Use an isolated profile
and a URL pinned to a verified build. Keep all other geodata entries.
A failed download or checksum can leave the old core serving normally.
Confirm the active version, binary hash, direct traffic and management
after each change. Removing only the core entry and restarting restores
the bundled binary in the tested image. Recheck the version and traffic.
A shared profile can change multiple nodes at once.

## Scope of the test

| Capability | Coverage |
| --- | --- |
| Inbound | VLESS v0, UUID, level 0, decryption none, TCP/RAW over TLS or REALITY, optional xtls-rprx-vision |
| HTTP/2 | VLESS without Vision over gRPC Tun and TunMulti, XHTTP stream-one and the default REALITY auto client with no split download settings |
| WebSocket | VLESS without Vision over TLS and HTTP/1.1, binary messages, Xray early data, TCP and UDP |
| TLS | Multiple PEM file or inline key pairs, SNI selection, optional strict SAN checking, ALPN and local fallbacks, one-minute or SIGHUP reload |
| REALITY | Explicit SNI list and short IDs, X25519, local TLS target and opt-in dedicated TLS services |
| Data | TCP, native UDP and UDP-only XUDP associations with bounded destinations. Direct connections reject nonpublic addresses |
| Routing | Native client router and balancers, ordered vlessRoute filters, per-user rules, sniffing and local rule removal |
| Control | Node config via HTTP on an abstract Unix socket, local Xray gRPC user updates, online and traffic counters, system health, routing queries, local rule notifications and blocker removal |
| Verification | Go Xray client, TLS trust and name checks, binary payload comparison both ways, UDP echo, credential denial, revocation in flight, certificate rotation, SDK, managed startup and rollback |

Local traffic tests require an explicit <code>--test-loopback</code> flag. It
requires all listeners to be local and is rejected with a managed config
source. It is never a deployment option.

## WebSocket over TLS

Set network to <code>ws</code>, security to <code>tls</code> and supply
<code>wsSettings</code>. An empty settings object selects the root path.
An example is <code>{"path":"/socket","host":"server.example"}</code>.
Use a simple absolute path and an optional literal DNS host without a
port. The HTTP Host check accepts the same name with an optional port.
The listener negotiates HTTP/1.1. Use a valid TLS certificate for the
client SNI. The TLS serverName field is client metadata. It does not
override certificate selection or rejectUnknownSni.

The [WebSocket handshake](https://docs.rs/tokio-tungstenite/0.30.0/tokio_tungstenite/fn.accept_hdr_async_with_config.html)
has an 8 KiB request limit and a four-second deadline within the normal
handshake budget. [RFC 6455](https://www.rfc-editor.org/rfc/rfc6455.html)
masking, fragmentation, ping and close handling use tungstenite. Messages
are binary and limited to 128 KiB. Up to 2,048 WS connections share the
normal session budget. A client may supply up to 4 KiB of initial VLESS
bytes as one unpadded base64url subprotocol token. Only the client uses
the Xray path option <code>?ed=2048</code>. Keep the server path literal.
This listener ignores forwarded HTTP address headers. It rejects
Vision, HTTP fallbacks, custom extensions in wsSettings and cleartext.

## Separate TLS services

The default REALITY target is an explicit loopback RAW TLS inbound of
the same process. This supports existing TLS users on the same public
port, including original peer attribution. It needs no additional
configuration. Use a valid local certificate and explicit DNS name.
An existing RAW TLS wildcard listener of the same address family can
also accept that loopback connection. Keep internal sites on loopback.

An existing RAW client configured with an IP literal can send an empty
SNI. To opt in on a paired TLS listener, set
<code>XRAY_SERVER_LEGACY_IPV4</code> on the host. The server name list
must include that literal IPv4 address, an empty entry and a DNS name.
This only enables absent SNI. It cannot verify the address the client
typed. Unlisted DNS names are still rejected for REALITY. No key or
short ID checks change. Prefer an explicit DNS name for new clients.

An older gRPC listener bound to loopback can specify a single empty
short ID. Go encodes this as eight zero bytes. The library still checks
the full ID. This form is rejected on publicly bound, RAW and other
listeners and in a list containing additional IDs.

Sites managed by a different service require an independent opt-in on
the host. Set <code>XRAY_SERVER_REALITY_TARGETS</code> in the server
process environment to a JSON array containing only the exact approved
target strings. For example, an isolated Compose service can declare
<code>XRAY_SERVER_REALITY_TARGETS: '["127.0.0.1:16443"]'</code>. Set this
on the node service itself, outside the downloaded profile, then verify
the managed process received it. A changed Compose environment requires
recreating that service. Never grant a list of arbitrary user destinations.
Without an exact match the server rejects the profile before listening.

* Standalone TCP sites may listen on 127.0.0.1 or ::1 on 443 or 16443,
  or a fixed private RFC 1918 IPv4 address on 443. Only designate a
  dedicated TLS site, never a service that grants trust to the proxy IP.
* DNS targets require an explicit name on port 443, also present in
  serverNames. Only a client offering that same SNI can reach the site.
  Resolution rejects empty, mixed private/public and local answers.
  Connections use the validated addresses directly.
* A fixed public IP requires exactly one DNS name in serverNames and
  an approval of the form <code>name@IP:port</code> in the same list.
  An IP address alone cannot authorize it. The port must be 443 or
  at least 1024. The destination must be remote and the offered SNI
  must match the name. Authorize only a dedicated TLS service after
  independently checking its address, port and certificate. The forwarder
  passes TLS through to the site without terminating that connection.
* For a local Unix TLS site use an absolute canonical .sock path and
  xver 1. The dedicated origin receives a PROXY v1 address header.
  Mount only the intended site socket or protected site directory.
  The directory must be protected against group and world writes and its
  owner and the socket owner must be root or the server UID. The socket
  peer UID must match the file owner. Use an application-specific
  socket and never authorize a management or container runtime socket.
* Some legacy RAW listeners have a serverNames array containing only
  one empty string. This is accepted exclusively for approved Unix TLS
  sites with an explicit host variable
  <code>XRAY_SERVER_LEGACY_CERT_NAME</code> containing the site's DNS
  name. Only an absent SNI matches this legacy input. A named client
  cannot use it. An empty element in a mixed list is ignored by default.
  Keep named listeners for all new connections. The same REALITY library
  validates the client in both cases.

Separate sites are limited to 256 simultaneous fallback connections.
Optional <code>limitFallbackUpload</code> and
<code>limitFallbackDownload</code> set independent per-connection byte
budgets. The first afterBytes pass freely, then bytesPerSec controls
the refill rate and burstBytesPerSec sets the bucket capacity, at
least one second of traffic. Both directions count the forwarded TLS
records. The rate settings apply only to fallback traffic.

## Server-specific outbound options

Give each of the following outbound and loopback entries a unique tag
without leading or trailing whitespace. The server rejects ambiguous
bindings before it loads the routing table.

* A tagged, plain freedom outbound can specify its own literal, assigned IP
  in sendThrough. Use individual sources only in direct and blackhole profiles without
  custom DNS, detours or extra socket options. Both TCP and UDP bind to
  the address. Resolution is constrained to its family. The server
  checks the local interfaces at startup and keeps finalRules in force.
  A missing source or failed bind never falls back to another address.
* A profile with SOCKS or RAW/TCP VLESS over TLS can set the same IPv4
  sendThrough on every outbound except blackhole. This includes any
  freedom entries. Keep SOCKS on its default transport. The server
  installs the binding on the core's dialer, including health probes,
  and also binds the SOCKS UDP relay before it announces its port.
  Mixed sources, missing sources, custom DNS, reverse, mux and detours
  are rejected in this mode. Direct entries may use UseIPv4 or ForceIPv4,
  finalRules, tcpFastOpen and tcpNoDelay. Check both the TCP source and
  the UDP relay at the receiving end before deployment.
* A non-default freedom outbound with a port-only redirect such as
  <code>:443</code> can point its sockopt.dialerProxy to a tagged loopback
  outbound. For TCP, the server re-evaluates the new port using the
  loopback inboundTag and the same routing policy revision. It caps
  repeated redirects at eight hops. Other redirect shapes and UDP on
  this path are rejected.

Individual source policies and port redirects cannot act as transport
dialers or probe subjects. The common IPv4 policy permits probes.
The normal client parser and client dialers remain unchanged.

## Load and routing checks

With the SDK installed as above, use a clean network namespace and
synthetic users. The first command checks registry size, traffic resets,
online attribution on both direct and legacy connections, certificate
reload with active sessions, and disconnect accounting. The second keeps
real Vision connections open through Go Xray and compares a second round
of payloads after all connections have been established.

~~~sh
python3 server/tools/load.py --binary "$bin" --users 60000 --active 1024
python3 server/tools/vision-load.py --binary "$bin" --mode reality --active 256
~~~

Use <code>--mode tls</code> or <code>--mode legacy</code> to exercise the other
entry points. <code>--stock</code> runs the Go server as a control.
For a mixed run, add <code>--users 60000 --plain-percent 25 --rounds 3 --size 8192</code>.
The Vision driver uses one active user from each configured roster. The
registry driver uses a distinct user for every active connection.
More than 512 Vision sessions require a network namespace with only
loopback. Check file descriptor and ephemeral port limits before scaling.
The resident memory report covers just the server. It excludes kernel
socket memory, the load generator, management services and clients.
Do not use loopback results as an estimate of Internet throughput.

A profile with an explicit <code>vlessRoute</code> condition uses the two
routing bytes of the VLESS wire ID as a user-selectable label. These
labels cannot authorize access. Users differing only in those bytes
are rejected in that mode. With no such rule the full UUID is required.
At most 129 interval starts can be compiled per profile.

The defaults bound concurrent accepted sockets at 32768, handshakes at
1024 and outgoing UDP associations at 8192, with a 16 MiB budget for
queued UDP payloads. While handshakes are full each listener waits with
at most one pending socket. The TCP listen queue requests 65535 slots,
subject to the namespace's somaxconn. A legacy forwarded connection occupies two accepted
sockets. Size a canary against the actual mix of connections, client
registries, DNS and egress routes. Watch failures and memory headroom.
Check file-backed certificate rotation by sending SIGHUP to the core and
opening a new verified TLS connection. If a new key pair is invalid the
entire old set stays in service.

To retain an existing dual-stack socket on Linux, set
<code>XRAY_SERVER_DUAL_PORTS</code> to a comma-separated list such as
<code>443,8443</code> only after checking both address families and the
firewall. Each port must belong to exactly one wildcard IPv4 inbound.
The default keeps the address family from the profile. Explicit IPs and
local services cannot be widened by this option.

For larger hosts, <code>XRAY_SERVER_MAX_SESSIONS</code> accepts 32768
through 196608. It also sets the UDP association limit to one quarter
of that value. The queued UDP byte budget stays fixed. A separate
loopback or Unix TLS service has its own sublimit of 256. Set
<code>XRAY_SERVER_LOCAL_TLS_SESSIONS</code> from 256 to the lesser of
65536 and the overall session limit to increase it. Remote services
stay capped at 256. Raising either limit requires a soft file descriptor
limit of at least four times the overall session limit plus 2048.
Check available memory, ephemeral ports for local forwarding and
traffic under expected load first. Run the config check in the same
container with the same environment and resource limits as the service.

A running Go core may already have raised its soft file limit. Check
the limits inherited from the launcher in a fresh container. With no
override the server preserves them. To raise the soft limit in the
server process, set `XRAY_SERVER_NOFILE_SOFT` to a decimal floor from
133120 to 1048576. A higher existing limit is preserved. Values above
the inherited hard limit are rejected. The hard limit is never changed.
`xray-rust-server limits` prints NOFILE followed by the inherited soft,
effective soft, hard, total session and local TLS limits. The installer
checks the four-per-session budget plus 2048 even for default capacity.

The server admits up to 1024 simultaneous connection handshakes by
default. Slow starts can fill that budget while CPU and RSS stay low.
Track the receive queue and changes in Linux ListenDrops at peak load.
For a host with adequate memory and the file budget above, set
`XRAY_SERVER_MAX_HANDSHAKES` to an integer from 1024 through 16384.
This keeps session limits and timeouts in place. Check the effect in
isolation first with `tools/interop.py --binary PATH --pending 6200`
and the pinned Go reference. The test needs a soft NOFILE of 133120.

## Aggregate diagnostics

The existing local Node stats API exposes cumulative process counters
only for the exact query pattern `server>>>events>>>`. For example,
use a trusted Xray CLI that supports stats queries and the node's
abstract Unix socket name in the same network namespace.

~~~sh
xray-stock api statsquery --server="unix-abstract:${XTLS_API_SOCKET_PATH:?}" -pattern='server>>>events>>>'
~~~

Compare deltas over equal intervals. `capacity.handshake_wait` counts
accepts that saw no free handshake slot. `capacity.session_full` counts
rejections at the session cap. TLS, REALITY, VLESS request and TCP
relay counters cover different steps, so they do not represent unique
users. No client names, addresses or payloads are added. The query
rejects reset requests and ordinary user statistics omit these keys.

## Internet check on a test host

The offline suite never runs this step. On an authorized test host, run
the following unprivileged with the same pinned Go reference. Both
servers and the synthetic SOCKS client listen on loopback. Curl verifies
public HTTPS certificates and compares the exit address with a direct
IPv4 request. It checks five status responses, a page and a 1 MiB file
through TLS, REALITY and the legacy TLS path. This contacts ipify,
Cloudflare and example.com. It does not read live subscriptions.

~~~sh
python3 server/tools/egress.py --public-https --binary "$bin"
~~~

## Mixed profile

The default server only accepts VLESS. For an existing managed node that
also serves SS2022 TCP+UDP or Hysteria 2, version 0.1.3 can run the
previous Go Xray as a local helper. The Rust process owns the VLESS
listeners, the node API and user statistics. The helper owns only the
additional listeners. It uses a private Unix socket, receives its profile
through a pipe and stops with its supervisor. Losing the helper stops the
server so that the node cannot silently lose a protocol.

Set both <code>XRAY_SERVER_COMPAT_XRAY</code> (an absolute, read-only path
to the trusted Go executable) and <code>XRAY_SERVER_COMPAT_SHA256</code>
(its independently verified lowercase checksum). Keep both outside the
panel profile. Use a separate bind for the helper. Never point it at the
Rust binary. This mode requires the managed Handler and Stats services.

Supported additions are one Shadowsocks 2022 listener using
<code>2022-blake3-aes-256-gcm</code> and a nonempty multi-user list,
and one Hysteria 2 listener with TLS. Routing is static in mixed mode.
Each process maintains its own balancer and probes. Version 0.1.6 accepts
the single managed BitTorrent blocking notification bound to the local
socket and token used to fetch the profile. Both processes keep the rule.
The API forwards removal of the blocker outbound to the helper. Other
notifications and live rule removal are unsupported. Reload the profile
for changes to static rules. Check all transports,
user updates, usage and public exits before confirming a trial.

## Limits

This is a candidate for isolated integration tests. A successful config check
alone does not demonstrate feature parity or production reliability. VLESS
encryption, reverse mode, general TCP Mux, native Shadowsocks and Hysteria listeners,
arbitrary fallback destinations, public PROXY listeners and dynamic creation of
listeners are outside this package. The HTTP/2 adapter bounds gRPC
messages at 256 KiB and accepts simple service and method paths.
It handles bidirectional XHTTP on one HTTP/2 POST. Split uploads,
separate download connections and custom padding modes require a
different transport. Do not select this build if clients request them. The TLS adapter currently accepts an OCSP refresh interval as
profile metadata and does not fetch OCSP responses. REALITY uses the
[extracted server record implementation](vendor/shoes-reality/ORIGIN.md).
It does not implement every extension of the Go reference. Test your clients
and keep the stock core available for rollback.

This package uses the repository's MPL-2.0 license. The server record
dependency retains its [MIT notice](vendor/shoes-reality/LICENSE).

## Integrating changes from the parent project

Keep <code>main</code> as an upstream mirror. Work on <code>server</code>.
After cloning the fork, run the following from the root of a clean checkout.

~~~sh
git switch server
git config --local pull.ff only
git config --local remote.pushDefault origin
server/tools/sync-upstream.sh --check
~~~

The script fetches the parent main branch and prints its exact commit.
It builds the merge in a detached worktree and runs
[verify.sh](tools/verify.sh). If the preview succeeds, review the diff,
then run the command it prints with
<code>--apply --expect FULL_SHA --expect-tree TREE_SHA</code>.
These hashes bind both the parent revision and the full merged file tree,
including the result of any lockfile refresh.
That repeats verification and fast-forwards the local server branch only.
A conflict, an unexpected origin for upstream, new server files in upstream,
a failing check, or a changing local checkout prevents promotion. To exercise
the failure paths without network access, run <code>bash server/tests/sync-upstream.sh</code>.

If a dependency version changed, retry the preview with
<code>--refresh-lock</code> and inspect the server lockfile diff carefully.
That option applies only to the candidate. A release must build with both
lockfiles frozen. Manual conflict resolution belongs on a separate integration
branch followed by the same verification.

A detached checkout protects Git state. It still runs build scripts from
the parent. Use a disposable Linux build environment without production
credentials. For an isolated runner set <code>XRAY_VERIFY_WRAPPER</code>
to an executable that receives the absolute candidate directory followed by
<code>bash server/tools/verify.sh</code> and the optional <code>--xanmod</code>
argument. Pass through the arguments and propagate the check's exit status.
The default runner executes the command in the candidate directory.
Verification includes traffic tests, small synthetic load tests and the pinned node lab above. Use a clean loopback
network for tests. Run bulk Vision benchmarks separately from the client
tests because they share the Linux per-user pipe memory quota. The full
upstream integration suite also needs a route for documentation-only
addresses. A dummy interface inside a private namespace suffices. The client and server require separate build caches.
With <code>CARGO_TARGET_DIR</code> set, verification places client artifacts
in its parent/ subdirectory and server artifacts directly in it.

Inspect the verified branch before publishing. To advance both remote refs
together, confirm the mirror is an ancestor of your branch, then use an
atomic non-forced push to the fork.

~~~sh
git merge-base --is-ancestor upstream/main server &&
  git push --atomic origin server:server refs/remotes/upstream/main:refs/heads/main
~~~

No update script deploys, publishes a release or changes a node. Keep the
prior verified commit, release checksum and stock node image for rollback.
