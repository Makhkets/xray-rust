#!/usr/bin/env python3
"""Opt-in Internet check. Uses synthetic accounts, loopback listeners and verified public HTTPS."""
import argparse
from contextlib import ExitStack
from ipaddress import ip_address
import os
from pathlib import Path
import statistics
import subprocess as sp
import sys
import tempfile

sys.dont_write_bytecode = True
from interop import Lab, LOCAL, check, process

# All destinations are fixed. No user-supplied URLs, credentials or redirects.
PROBES = {
    "ip": ("https://api.ipify.org/", 200, None),
    "204": ("https://cp.cloudflare.com/generate_204", 204, 0),
    "page": ("https://example.com/", 200, None),
    "file": ("https://speed.cloudflare.com/__down?bytes=1048576", 200, 1048576),
}


def request(name, proxy=None):
    url, status, size = PROBES[name]
    cmd = ["curl", "-q", "--silent", "--show-error", "--fail", "--connect-timeout", "6",
           "--max-time", "20", "--max-filesize", "1048576", "--proto", "=https",
           "--write-out", "\\n%{http_code} %{time_total}"]
    if proxy is None:
        cmd.extend(["--noproxy", "*", "-4"])
    else:
        cmd.extend(["--noproxy", "", "--socks5-hostname", f"{LOCAL}:{proxy}"])
    env = {k: v for k, v in os.environ.items() if not k.lower().endswith("_proxy")}
    reply = sp.run(cmd + [url], env=env, capture_output=True, timeout=25)
    check(reply.returncode == 0, f"{name} curl exit code {reply.returncode}")
    body, trailer = reply.stdout.rsplit(b"\n", 1)
    code, seconds = trailer.split()
    check(int(code) == status and (size is None or size == len(body)), f"{name} HTTP response")
    if name == "page":
        check(b"Example Domain" in body, "unexpected HTML")
    return body.strip() if name == "ip" else len(body), round(float(seconds) * 1000)


def test(lab):
    # Keep egress constrained even for the short lifetime of the test key.
    cfg = lab.profile()
    cfg["routing"]["rules"][1:] = [
        dict(type="field", domain=["full:" + url.split("/")[2] for url, _, _ in PROBES.values()],
             network="tcp", port="443", outboundTag="DIRECT"),
        dict(type="field", network="tcp,udp", outboundTag="BLOCK"),
    ]
    cfg["outbounds"][0]["settings"] = dict(domainStrategy="UseIPv4")
    source = lab.save(cfg, "probe.json")
    direct_ip = ip_address(request("ip")[0].decode("ascii"))
    check(direct_ip.is_global, "expected public IP")
    baseline = [request(name)[1] for name in ("204", "page", "file")]
    print("READY direct IPv4, 204, verified page, 1 MiB file, ms", baseline, flush=True)
    with process([lab.server, "run", "-config", source], lab.tls, lab.log) as child:
        for port in (lab.tls, lab.reality):
            lab.fallback(port, "http/1.1", b"local-http1")
        for mode in ("tls", "reality", "legacy"):
            with lab.client(mode) as proxy:
                address = ip_address(request("ip", proxy)[0].decode("ascii"))
                check(address == direct_ip, f"{mode} egress address differs")
                timings = [request("204", proxy)[1] for _ in range(lab.args.repeat)]
                page, page_ms = request("page", proxy)
                size, download_ms = request("file", proxy)
                print("PASS", mode, "same IPv4,", len(timings), "x 204, median",
                      statistics.median(timings), "ms, page", page, "bytes", page_ms, "ms, file",
                      size, "bytes", download_ms, "ms", flush=True)
    check(child.returncode == 0, "core did not stop gracefully")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--public-https", action="store_true", required=True,
                        help="allow ipify, Cloudflare and example.com probes")
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--reference", type=Path, default=os.environ.get("XRAY_REFERENCE", "xray"))
    parser.add_argument("--repeat", type=int, default=5, choices=range(1, 21))
    args = parser.parse_args()
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as path, ExitStack() as stack:
        test(Lab(Path(path), args, stack))


if __name__ == "__main__":
    main()
