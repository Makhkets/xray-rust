#!/usr/bin/env bash
# Fetch only the pinned Linux amd64 reference. Keep tests independent of PATH.
set -euo pipefail
umask 077
dir="$1"
mkdir -p "$dir"
archive="$dir/xray.zip"
url=https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-linux-64.zip
curl --proto '=https' --proto-redir '=https' -fLsS --retry 3 "$url" -o "$archive"
printf '%s  %s\n' b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82 "$archive" | sha256sum --check -
python3 - "$dir" <<'PY'
from pathlib import Path
import sys
import zipfile

dest = Path(sys.argv[1])
with zipfile.ZipFile(dest / "xray.zip") as archive:
    for name in ("xray", "geoip.dat", "geosite.dat"):
        with (dest / name).open("xb") as file:
            file.write(archive.read(name))
(dest / "xray").chmod(0o700)
PY
