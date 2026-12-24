#!/bin/sh
set -eu
cd /opt/app
export SECRET_KEY="$(node /lab/probe.cjs payload)"
export NODE_PORT=23000 NODE_EXTRA_CA_CERTS=/lab/ca.pem
export NODE_ENV=production
export XRAY_JSON_STRICT=true S6_VERBOSITY=1
export XRAY_SERVER_REALITY_TARGETS='["127.0.0.1:16443"]'
exec /init /command/with-contenv /bin/sh -eu -c '
    node dist/main.js >/tmp/node-lab.log 2>&1 &
    pid=$!
    trap "kill -TERM $pid 2>/dev/null || true" EXIT
    node /lab/probe.cjs test
'
