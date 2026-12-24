#!/usr/bin/env python3
"""Check real accepted TCP sockets, the Go client and node API in a private VM."""
from contextlib import ExitStack
import json
import os
from pathlib import Path
import re
import socket
import subprocess as sp
import sys
import tempfile
from types import SimpleNamespace

from interop import Lab, check, socks


def examine(port, field, algorithm):
    data = sp.check_output(["ss", "-tinH", "state", "established", field, "=", ":" + str(port)], text=True)
    check(re.search(r"\b" + algorithm + r"\b", data), f"expected {algorithm} on {field}")
    print("PASS established", field, "congestion", algorithm, flush=True)


def tcp_policy():
    profile = json.loads(sp.check_output(["/bin/core", "platform"]))
    check(profile["kernel"] == os.uname().release and profile["xanmod"], "kernel mismatch")
    check(profile["tcpCongestion"] == "bbr" and "reno" in profile["available"], "expected BBR and Reno")
    print("PASS", profile, flush=True)
    args = SimpleNamespace(binary=Path("/bin/core"), reference=Path("/bin/xray"))
    with tempfile.TemporaryDirectory() as work, ExitStack() as stack:
        lab = Lab(Path(work), args, stack)
        tls, reality = lab.cfg["inbounds"][1:]
        tls["streamSettings"]["sockopt"].update(tcpCongestion="reno", tcpUserTimeout=12000)
        reality["streamSettings"]["sockopt"] = dict(tcpCongestion="bbr", tcpUserTimeout=13000)
        lab.cfg["outbounds"][0]["streamSettings"] = dict(network="tcp", sockopt=dict(tcpCongestion="reno"))
        with lab.run():
            for mode, port, algo in (("tls", lab.tls, "reno"), ("reality", lab.reality, "bbr")):
                with lab.client(mode) as proxy, socks(proxy, lab.echo) as connection:
                    connection.sendall(b"hello")
                    check(connection.recv(5, socket.MSG_WAITALL) == b"hello", "payload")
                    examine(port, "sport", algo)
                    examine(lab.echo, "dport", "reno")
        reality["streamSettings"]["sockopt"]["tcpCongestion"] = "missing_cc"
        result = sp.run([lab.server, "run", "-test", "-config", "stdin:"],
                        input=json.dumps(lab.cfg).encode(), capture_output=True, timeout=15)
        check(result.returncode == 1 and b"tcpCongestion unavailable" in result.stderr,
              "unknown tcpCongestion must fail validation")
        check(Path("/proc/sys/net/ipv4/tcp_congestion_control").read_text().strip() == "bbr",
              "global setting changed")
        print("PASS missing algorithm rejected and guest BBR unchanged", flush=True)


def main():
    check(os.getpid() > 1 and os.getppid() == 1 and Path("/init").is_file(), "guest only")
    check({n for _, n in socket.if_nameindex()} == {"lo"}, "unexpected external network")
    os.setgroups([])
    os.setgid(65534)
    os.setuid(65534)
    os.umask(0o077)
    tcp_policy()
    for test, options in [
        ("interop.py", ["--sdk", "--stress", "12"]),
        ("load.py", ["--users", "10000", "--active", "128"]),
        ("vision-load.py", ["--active", "128", "--mode", "reality", "--plain-percent", "25"]),
    ]:
        sp.run([sys.executable, "-BSu", test, "--binary", "/bin/core", *options], check=True)


if __name__ == "__main__":
    main()
