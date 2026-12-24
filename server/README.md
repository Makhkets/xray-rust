# xray-rust-server

Experimental Linux server adapter for [xray-rust](https://github.com/aimalygin/xray-rust).
Develop this package on the downstream **server** branch. The client and mobile
projects continue to use their existing binaries and workspace.

The server owns VLESS authentication, listeners, accounting and local management.
It uses the original Rust core for sniffing, route and balancer selection,
outbound streams, probes and connection timeouts. The feature-gated adapters
in this directory are the only code compiled inside the client core. The
server workspace and its dependency lock are independent.

## Build and test

Run from the root of the fork on Linux. Use the Rust toolchain pinned in
[../rust-toolchain.toml](../rust-toolchain.toml), a C toolchain, CMake,
protobuf compiler, OpenSSL, Python 3.10+ and Node.js 24+ with npm. Set
<code>XRAY_REFERENCE</code> to the official Xray-core 26.11.9 executable for
the interop test. Test keys, identities and certificates are generated in a
private temporary directory. The test only connects to loopback and abstract
Unix sockets.

~~~sh
cargo test --locked --manifest-path server/Cargo.toml
cargo build --release --locked --manifest-path server/Cargo.toml
npm ci --prefix server/tools/sdk --ignore-scripts --no-audit --no-fund
python3 server/tools/interop.py --binary server/target/release/xray-rust-server --sdk --stress 60
~~~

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

## Remnawave Node integration

[The node lab](tools/node-lab/run.sh) runs the pinned Remnawave Node 3.4.6
Linux amd64 image on loopback only. It creates a disposable CA, mTLS and
JWT keys, starts the original node through s6 and serves the candidate
binary over a private HTTPS endpoint. It checks rejection of an incorrect
digest, installation, node health, TLS and REALITY transfers to an isolated
SOCKS server, REST user changes, traffic accounting, a restart without
downloading again, and a return to the bundled Go binary with a new transfer.

~~~sh
bash server/tools/node-lab/run.sh server/target/release/xray-rust-server
~~~

Use Docker in an isolated builder. A rootless runner can instead set
<code>XRAY_NODE_LAB_RUNNER</code> to a trusted executable accepting the
temporary fixture directory. It must mount it read-only at /lab in a
disposable copy of the exact image, run /bin/sh /lab/entry.sh as PID 1
with an isolated network and propagate the exit status. Never mount a
Docker socket or production files inside the node.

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
| TLS | PEM key and one certificate chain, supported cipher selection, ALPN and local HTTP fallbacks, refresh on a one-minute interval |
| REALITY | Explicit SNI list and short IDs, X25519, mandatory loopback TLS target on the same node, legacy TLS client compatibility |
| Data | TCP, native UDP and UDP-only XUDP associations with bounded destinations. Direct connections reject nonpublic addresses |
| Control | Node config via HTTP on an abstract Unix socket, local Xray gRPC user updates, online and traffic counters, system health, routing queries, local rule notifications and blocker removal |
| Verification | Go Xray client, TLS trust and name checks, binary payload comparison both ways, UDP echo, credential denial, revocation in flight, SDK and managed startup |

Local traffic tests require an explicit <code>--test-loopback</code> flag. It
requires all listeners to be local and is rejected with a managed config
source. It is never a deployment option.

## Limits

This is a candidate for isolated integration tests. A successful config check
alone does not demonstrate feature parity or production reliability. VLESS
encryption, reverse mode, general TCP Mux, non-RAW listeners, public fallback
destinations, PROXY headers and dynamic creation of listeners are outside
this package. The TLS adapter currently accepts an OCSP refresh interval as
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
<code>bash server/tools/verify.sh</code> and propagates the check's exit status.
The default runner executes the command in the candidate directory.
Verification includes the pinned node lab above. Use a clean loopback
network for tests. The client and server require separate build caches.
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
