#!/usr/bin/env bash
# Run only against an ephemeral container with no external network interfaces.
set -euo pipefail
umask 077
here="$(cd "$(dirname "$0")" && pwd)"
binary="$(realpath "$1")"
[[ -x "$binary" ]] || { echo "expected path to executable server" >&2; exit 1; }
version="${2:-3.4.6}"
mode="${3:-loader}"
[[ "$mode" == loader || "$mode" == --bind-canary ]] || { echo "Unsupported node lab mode" >&2; exit 1; }
case "$version" in
    3.4.6) digest=b39d118e07e31cff2e2396f8d635aebddc10d05057938f09eb6e7a398c55ae59 ;;
    3.4.5) digest=dada5476e1f5a48cd72cc1f3e587c698e4ff9c9d2285e0d9884a68d74d967229 ;;
    3.4.4) digest=8185ac6fc87319cfe8c72de8756476f37140b6cfbb4426f313876c30b818f015 ;;
    3.4.3) digest=793f4ac52289f680ea2b12be8047e93f68b710c22ca93b52b9448a6fef7eaaa6 ;;
    3.4.1) digest=c6e9c0851ac725b75a26bdc5b6208980a49ae65a7d605ab96a5ad1732ea4df1f ;;
    *) echo "Unsupported node image" >&2; exit 1 ;;
esac
image="ghcr.io/remnawave/node@sha256:$digest"
lab="$(mktemp -d)"
trap 'rm -rf -- "$lab"' EXIT
cd "$lab"
cp "$here"/{entry.sh,probe.cjs} .
printf '%s' "$version" >node-version
printf '%s' "$image" >node-image
install -m 755 "$binary" candidate
# Synthetic one-day mTLS trust root. No keys are accepted from the caller.
openssl req -new -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=Lab root' \
    -keyout ca.key -out ca.pem -addext 'basicConstraints=critical,CA:TRUE' 2>/dev/null
for role in server client; do
    openssl req -new -newkey rsa:2048 -nodes -subj "/CN=$role.example" \
        -keyout "$role.key" -out "$role.csr" 2>/dev/null
    printf 'subjectAltName=DNS:%s.example,IP:127.0.0.1\nextendedKeyUsage=serverAuth,clientAuth\n' "$role" > extensions
    openssl x509 -req -in "$role.csr" -CA ca.pem -CAkey ca.key -CAcreateserial \
        -days 1 -out "$role.pem" -extfile extensions 2>/dev/null
done
rm ca.key ca.srl extensions server.csr client.csr
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out jwt.key 2>/dev/null
openssl pkey -in jwt.key -pubout -out jwt.pub
run_node() {
    local -a mounts=()
    printf '%s' "$1" > node-mode
    if [[ "$1" == mounted ]]; then
        mounts+=(--mount "type=bind,src=$lab/candidate,dst=/usr/local/bin/xray,readonly")
    fi
    if [[ -n "${XRAY_NODE_LAB_RUNNER:-}" ]]; then
        "$XRAY_NODE_LAB_RUNNER" "$lab"
    else
        docker run --rm --network none --mount "type=bind,src=$lab,dst=/lab,readonly" \
            "${mounts[@]}" --entrypoint /bin/sh "$image" /lab/entry.sh
    fi
}
if [[ "$mode" == --bind-canary ]]; then
    # Keep a separate control client even when the image's stock executable
    # is covered by a read-only bind. No downloads or changes to the profile.
    install -m 755 "${XRAY_REFERENCE:?set XRAY_REFERENCE to the pinned Go client}" reference
    echo 'e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d  reference' | sha256sum --check -
    run_node mounted
    run_node restored
else
    run_node loader
fi
