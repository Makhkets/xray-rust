# XanMod guest compatibility

The lab boots unmodified x86-64-v2 kernels from the
[official XanMod APT repository](https://xanmod.org/#apt_repository)
in QEMU. The three release names, package digests and extracted kernel
digests are pinned in [packages.json](packages.json). The server uses
Linux socket options and the same executable for every run. No host
kernel, module, boot setting, route or sysctl is changed.

## Run

Use an unprivileged x86-64 Linux builder with KVM and an x86-64-v2 CPU.
Allow 6 GiB guest RAM, additional memory for the build and at least 2 GiB
of temporary storage. Install QEMU system x86 with its firmware, static
BusyBox with insmod and ip, bsdtar, GNU cpio, zstd, iproute2 with ss,
glibc with ldd, curl, OpenSSL, system Python 3.11+ and Node.js 24+.
Use the same pinned Go reference and clean SDK install as the ordinary
[server checks](../../README.md). Use a self-contained Node distribution
with its built-in modules bundled. Use only trusted executables and
dependencies. The builder uses ldd to stage their runtime libraries.

Run these commands from the fork root. The first step accesses the package
repository. Run it before moving the cache into an offline builder.

~~~sh
export XRAY_XANMOD_CACHE="$HOME/.cache/xray-server/xanmod"
python3 -BS server/tools/xanmod-lab/boot.py --cache "$XRAY_XANMOD_CACHE" --fetch-only
~~~

The following runs the kernel checks with a previously built candidate
and installed SDK. The two optional environment variables
<code>XRAY_BUSYBOX</code> and <code>XRAY_QEMU</code> point to the respective
executables when they are outside PATH. Supply <code>XRAY_REFERENCE</code>
or pass <code>--reference</code> with the path to the pinned Go executable.
Use <code>--release</code> to select one or more exact releases for a local
diagnostic run. The update gate always checks the entire list.

~~~sh
python3 -BS server/tools/xanmod-lab/boot.py --cache "$XRAY_XANMOD_CACHE" \
  --binary server/target/release/xray-rust-server
~~~

To require the lab for updates in your checkout, use the commands below.
A verification wrapper needs access to the same cache, software and KVM.
The check fails if a kernel, package digest, guest or test fails. The
printed apply command repeats the guest checks.

~~~sh
git config --local xray.verifyXanmod true
server/tools/sync-upstream.sh --check
~~~

For a single full verification use <code>bash server/tools/verify.sh --xanmod</code>.
For a single preview use <code>server/tools/sync-upstream.sh --check --xanmod</code>.

## Evidence and limits

The diskless guests receive an initramfs containing test tools, executables,
their libraries and the matching TCP diagnostics modules. They have only
loopback, no disk and no host filesystem mounts. The guest init loads the
diagnostic modules. A process running as UID 65534 checks the running kernel
name and namespace BBR default. It sets Reno on one inbound, BBR on the
other and Reno on a direct outbound. It transfers data and checks actual
established sockets with ss. An unknown algorithm must fail configuration
validation. The guest default must remain BBR.

Each boot also exercises the Go reference client, VLESS TLS, REALITY,
legacy TLS, Vision, UDP, HTTP/2, live management via the node SDK, a
10,000-account registry per listener, 128 distinct active users and
128 concurrent Vision streams. A successful QEMU exit alone is insufficient.
The serial log must contain the success marker for the exact release.
The separately pinned Remnawave container tests run on the builder.
This lab does not measure WAN speed, VM network drivers or packet loss.

## Refreshing the list

Review the [official release instructions](https://xanmod.org/) and the
signing key before changing the lock. The initial pins use the Noble
repository index dated 19 December 2026. Its InRelease signature was checked
against fingerprint <code>D38D7D1DA1349567ADED882D86F7D09EE734E623</code>.
For new pins verify the signed InRelease, match its SHA-256 for
main/binary-amd64/Packages.gz, read the exact linux-image package name
and digest from that file, then verify the package before extracting the
kernel and hashing it. Keep a verified offline cache of the old packages.
Retain deployed LTS releases in the matrix while they are in service.
