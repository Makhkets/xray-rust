#!/usr/bin/env bash
# Build the raw glibc Linux server. Keep local checkout, cache, target and
# toolchain paths out of public panic locations and debug source strings.
set -euo pipefail
cd "$(dirname "$0")/../.."
[[ "$(uname -sm)" == 'Linux x86_64' ]] || { echo 'Expected Linux amd64' >&2; exit 1; }
export CARGO_TARGET_DIR="$(realpath -m "${CARGO_TARGET_DIR:-server/target}")"
flags=(-Dwarnings)
map_path() {
    local dir
    dir="$(realpath -m "$1")"
    [[ -n "$dir" && "$dir" != / ]] || exit 1
    flags+=("--remap-path-prefix=$dir=$2")
}
# rustc applies the last matching prefix first.
map_path "${TMPDIR:-/tmp}" /build/tmp
map_path "$HOME" /build/home
map_path "$(rustc --print sysroot)" /build/rust
map_path "${CARGO_HOME:-$HOME/.cargo}" /build/cargo
map_path "$PWD" /build/source
map_path "$CARGO_TARGET_DIR" /build/target
printf -v CARGO_ENCODED_RUSTFLAGS '%s\037' "${flags[@]}"
export CARGO_ENCODED_RUSTFLAGS="${CARGO_ENCODED_RUSTFLAGS%$'\037'}"
cargo build --manifest-path server/Cargo.toml --release --locked --bin xray-rust-server
bin="$CARGO_TARGET_DIR/release/xray-rust-server"
for prefix in "$PWD/" "$HOME/" "$CARGO_TARGET_DIR/" "${CARGO_HOME:-$HOME/.cargo}/"; do
    if LC_ALL=C grep -aFq -- "$prefix" "$bin"; then
        echo 'A build directory is embedded in the binary' >&2
        exit 1
    fi
done
"$bin" version
sha256sum "$bin"
