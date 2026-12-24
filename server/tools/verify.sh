#!/usr/bin/env bash
# Run from any directory. Fail on the first regression.
set -euo pipefail
umask 077
cd "$(dirname "$0")/../.."
case "$#:${1:-}" in
    0:) xanmod=no ;;
    1:--xanmod) xanmod=yes; : "${XRAY_XANMOD_CACHE:?set XRAY_XANMOD_CACHE to the verified offline .deb directory}" ;;
    *) echo 'Usage: server/tools/verify.sh [--xanmod]' >&2; exit 1 ;;
esac
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
[[ "$(uname -sm)" == "Linux x86_64" ]] || { echo "The reference is pinned to Linux amd64" >&2; exit 1; }
for tool in git cargo rustfmt node npm python3 protoc openssl sha256sum timeout; do
    command -v "$tool" >/dev/null || { echo "Missing $tool" >&2; exit 1; }
done

if [[ -z "${XRAY_REFERENCE:-}" ]]; then
    bash server/tools/reference.sh "$work/reference"
    export XRAY_REFERENCE="$work/reference/xray"
fi
export XRAY_REFERENCE="$(realpath "$XRAY_REFERENCE")"
export XRAY_LOCATION_ASSET="$(dirname "$XRAY_REFERENCE")"
(
    cd "$XRAY_LOCATION_ASSET"
    sha256sum --check - <<'SUM'
e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d  xray
283119b5c7679d3cc9a750e1b6da693ecfd42e5d5036b57f0c2d0505f76e36f4  geoip.dat
daaae9760ab5e687845817967257a6e9883d42ac9c09f4b774a32bd5cb39b4d7  geosite.dat
SUM
)
[[ "$XRAY_REFERENCE" == "$XRAY_LOCATION_ASSET/xray" ]] || { echo "Use the pinned file named xray" >&2; exit 1; }
bash server/tests/sync-upstream.sh
python3 -IB server/tests/test-remnanode.py
mkdir "$work/sdk"
cp server/tools/sdk/package*.json "$work/sdk/"
npm ci --prefix "$work/sdk" --ignore-scripts --no-audit --no-fund
export NODE_PATH="$work/sdk/node_modules"

# Keep the client build and its lockfile in the gate. Compiling only with
# server-adapter could hide breakage in the default client.
# gotatun produces an un-hashed rlib name in both workspaces. Reusing the
# same target dir for different feature sets can select the wrong library.
client_target="${CARGO_TARGET_DIR:+$CARGO_TARGET_DIR/parent}"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/server/target}"
(
    export CARGO_TARGET_DIR="${client_target:-$PWD/target}"
    packages=(-p xray-config -p xray-proxy -p xray-routing -p xray-core-rs --lib)
    cargo test --locked "${packages[@]}" --no-run
    timeout -k 30s 15m cargo test --locked "${packages[@]}" -- --test-threads=1
)
cargo fmt --manifest-path server/Cargo.toml -- --check
rustfmt --check --edition 2021 server/bridge.rs server/outbound_bridge.rs server/build.rs
cargo clippy --locked --manifest-path server/Cargo.toml --all-targets -- -D warnings
cargo test --locked --manifest-path server/Cargo.toml
bash server/tools/build-release.sh
bin="${CARGO_TARGET_DIR:-server/target}/release/xray-rust-server"
"$bin" version
"$bin" platform
timeout -k 15s 5m python3 server/tools/interop.py --binary "$bin" --sdk --stress 24
timeout -k 15s 3m python3 server/tools/mixed-interop.py --binary "$bin" --stock
timeout -k 15s 3m python3 server/tools/mixed-interop.py --binary "$bin"
timeout -k 15s 5m python3 server/tools/load.py --binary "$bin" --users 10000 --active 128
timeout -k 15s 5m python3 server/tools/vision-load.py --binary "$bin" --mode reality --active 128
for version in 3.4.6 3.4.5 3.4.4 3.4.1; do
    timeout -k 15s 5m bash server/tools/node-lab/run.sh "$bin" "$version"
done
timeout -k 15s 5m bash server/tools/node-lab/run.sh "$bin" 3.4.6 --bind-canary
if [[ "$xanmod" == yes ]]; then
    python3 -BS server/tools/xanmod-lab/boot.py --binary "$bin" --sdk "$NODE_PATH" --cache "$XRAY_XANMOD_CACHE"
fi
sha256sum "$bin"
