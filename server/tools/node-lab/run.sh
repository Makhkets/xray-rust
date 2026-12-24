#!/usr/bin/env bash
# Run only against an ephemeral container with no external network interfaces.
set -euo pipefail
umask 077
here="$(cd "$(dirname "$0")" && pwd)"
binary="$(realpath "$1")"
[[ -x "$binary" ]] || { echo "expected path to executable server" >&2; exit 1; }
image=ghcr.io/remnawave/node@sha256:b39d118e07e31cff2e2396f8d635aebddc10d05057938f09eb6e7a398c55ae59
lab="$(mktemp -d)"
trap 'rm -rf -- "$lab"' EXIT
cd "$lab"
cp "$here"/{entry.sh,probe.cjs} .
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
if [[ -n "${XRAY_NODE_LAB_RUNNER:-}" ]]; then
    "$XRAY_NODE_LAB_RUNNER" "$lab"
else
    docker run --rm --network none --mount "type=bind,src=$lab,dst=/lab,readonly" \
        --entrypoint /bin/sh "$image" /lab/entry.sh
fi
