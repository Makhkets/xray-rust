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

## Scope of the test

| Capability | Coverage |
| --- | --- |
| Inbound | VLESS v0, UUID, level 0, decryption none, TCP/RAW over TLS or REALITY, optional xtls-rprx-vision |
| TLS | PEM key and one certificate chain, supported cipher selection, ALPN and local HTTP fallbacks, refresh on a one-minute interval |
| REALITY | Explicit SNI list and short IDs, X25519, mandatory loopback TLS target on the same node, legacy TLS client compatibility |
| Data | TCP, native UDP and UDP-only XUDP associations with bounded destinations. Direct connections reject nonpublic addresses |
| Control | Node config via HTTP on an abstract Unix socket, local Xray gRPC user updates, online and traffic counters, system health and routing queries |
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
