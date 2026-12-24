#!/usr/bin/env python3
"""Loopback-only mixed profile test with a pinned Xray as protocol helper."""
import argparse
import base64
from contextlib import contextmanager, ExitStack
import hashlib
import os
from pathlib import Path
import subprocess as sp
import sys
import tempfile
import time
import uuid

sys.dont_write_bytecode = True
from interop import Lab, LOCAL, NAME, check, process, available, socks, exact


def key():
    return base64.b64encode(os.urandom(32)).decode()


@contextmanager
def proxy(lab, outbound):
    # 127.0.0.1 is intentionally excluded from online IPs in both servers.
    outbound["sendThrough"] = "127.0.0.2"
    port = available()
    data = dict(log=dict(loglevel="warning"), inbounds=[
        dict(protocol="socks", listen=LOCAL, port=port, settings=dict(auth="noauth", udp=True, ip=LOCAL))
    ], outbounds=[outbound])
    config = lab.save(data, f"extra-{port}.json")
    with process([lab.xray, "run", "-config", config], port, lab.path / "client.log"):
        yield port


class Mixed:
    def __init__(self, lab):
        self.lab = lab
        self.ss, self.hy = available(), available()
        self.server, self.psk, self.auth = key(), key(), str(uuid.uuid4())
        self.method = "2022-blake3-aes-256-gcm"
        self.cfg = self.lab.cfg
        # Stock Xray denies private targets by default. Allow only these test sockets.
        echo = [dict(action="allow", ip=["127.0.0.1/32"], network=network, port=port)
                for network, port in [("tcp", lab.echo), ("tcp", lab.encrypted), ("udp", lab.udp)]]
        self.cfg["outbounds"][0]["settings"] = dict(finalRules=echo + [dict(action="block", network="tcp,udp")])
        self.cfg["inbounds"].extend([
            dict(listen=LOCAL, port=self.ss, protocol="shadowsocks", tag="SS",
                 settings=dict(method=self.method, password=self.server, network="tcp,udp",
                               clients=[dict(email="user1", password=self.psk, level=0)]),
                 streamSettings=dict(network="raw")),
            dict(listen=LOCAL, port=self.hy, protocol="hysteria", tag="HY",
                 settings=dict(version=2, ignoreClientBandwidth=True,
                               clients=[dict(email="user1", auth=self.auth, level=0)]),
                 streamSettings=dict(network="hysteria", security="tls", hysteriaSettings=dict(version=2),
                                     tlsSettings=dict(alpn=["h3"], minVersion="1.3", certificates=[
                                         dict(certificateFile=str(lab.cert), keyFile=str(lab.key))])))
        ])

    def ss_client(self, secret):
        return proxy(self.lab, dict(protocol="shadowsocks", settings=dict(servers=[
            dict(address=LOCAL, port=self.ss, method=self.method, password=self.server + ":" + secret)])))

    def hy_client(self, auth):
        return proxy(self.lab, dict(protocol="hysteria", settings=dict(version=2, address=LOCAL, port=self.hy),
                                    streamSettings=dict(network="hysteria", security="tls",
                                        hysteriaSettings=dict(version=2, auth=auth),
                                        tlsSettings=dict(serverName=NAME, alpn=["h3"], disableSystemRoot=True,
                                                         certificates=[dict(certificateFile=str(self.lab.cert),
                                                                            usage="verify")]))))

    def dynamic(self):
        lab = self.lab
        fresh = dict(key=key(), uuid=str(uuid.uuid4()))
        lab.sdk("add", fresh["uuid"])
        lab.sdk("mixed-add", fresh)
        with ExitStack() as stack:
            flows = []
            entry = dict(id=fresh["uuid"], encryption="none")
            verify = dict(certificateFile=str(lab.cert), usage="verify")
            tls = dict(serverName=NAME, fingerprint="firefox", disableSystemRoot=True, certificates=[verify])
            vless = dict(protocol="vless", streamSettings=dict(network="raw", security="tls", tlsSettings=tls),
                         settings=dict(vnext=[dict(address=LOCAL, port=lab.tls, users=[entry])]))
            for name, client in [("TLS", proxy(lab, vless)), ("SS", self.ss_client(fresh["key"])),
                                 ("HY", self.hy_client(fresh["uuid"]))]:
                port = stack.enter_context(client)
                sock = stack.enter_context(socks(port, lab.echo))
                flows.append(sock)
                for conn in flows:
                    data = os.urandom(4096)
                    conn.sendall(data)
                    check(exact(conn, len(data)) == data, "SDK transfer")
                print("SDK stats", name)
                lab.sdk("mixed-stats", len(flows) * 4096)
        lab.sdk("mixed-remove")
        lab.sdk("remove")
        print("PASS SDK updates, shared user counters, online IPs and reset")

    def supervised(self, args, env):
        lab = self.lab
        bad = dict(env, XRAY_SERVER_COMPAT_SHA256="0" * 64)
        for settings in (bad, {k: v for k, v in env.items() if not k.startswith("XRAY_SERVER_COMPAT_")}):
            rejected = sp.run([*args, "-test"], env=settings, capture_output=True, timeout=30)
            check(rejected.returncode != 0, "accepted a missing or unverified helper")
        for stop_parent in (False, True):
            with sp.Popen(args, env=env, stdout=sp.DEVNULL, stderr=sp.DEVNULL) as parent:
                try:
                    with lab.client("tls") as port:
                        for _ in range(650):
                            if parent.poll() is not None:
                                raise AssertionError("early exit")
                            tasks = Path(f"/proc/{parent.pid}/task")
                            children = [int(p) for f in tasks.glob("*/children") for p in f.read_text().split()]
                            if children and Path(f"/proc/{children[0]}/exe").samefile(env["XRAY_SERVER_COMPAT_XRAY"]):
                                break
                            time.sleep(.04)
                        else:
                            raise AssertionError(f"helper not started, direct children: {len(children)}")
                        pid, = children
                        lab.exchange(port, False, 256)
                        if stop_parent:
                            parent.kill()
                        else:
                            os.kill(pid, 9)
                        check(parent.wait(timeout=12) != 0, "partial service remained available")
                        for _ in range(100):
                            try:
                                if Path(f"/proc/{pid}/stat").read_text().split()[2] == "Z":
                                    break
                            except FileNotFoundError:
                                break
                            time.sleep(.04)
                        else:
                            raise AssertionError("orphaned service")
                finally:
                    if parent.poll() is None:
                        parent.kill()
        print("PASS opt-in, helper checksum and coupled process lifetimes")

    def suite(self):
        lab = self.lab
        args = [lab.server, "run", "-config", lab.save(self.cfg, "mixed.json"), "--test-loopback"]
        go = (lab.args.helper or Path(lab.xray)).resolve()
        env = dict(os.environ, XRAY_SERVER_COMPAT_XRAY=str(go),
                   XRAY_SERVER_COMPAT_SHA256=hashlib.sha256(go.read_bytes()).hexdigest())
        if lab.args.stock:
            args = [str(go), "run", "-config", lab.save(self.cfg, "mixed.json")]
        sp.run([*args, "-test"], check=True, env=env, timeout=30)
        with process(args, lab.tls, lab.log, env=env) as child:
            if not lab.args.stock:
                lab.sdk("health")
            for name, client in [("REALITY", lab.client("reality")), ("TLS", lab.client("tls")),
                                 ("SS", self.ss_client(self.psk)), ("HY", self.hy_client(self.auth))]:
                if lab.args.stock and name in ("REALITY", "TLS"):
                    continue
                with client as local:
                    lab.exchange(local, False, 256)
                    print("TCP", name)
                    lab.exchange(local, True, 128 * 1024)
                    lab.datagrams(local)
                    print("TCP and UDP", name, "OK")
            if not lab.args.stock:
                self.dynamic()
        check(child.returncode == 0 or lab.args.stock, "graceful exit")
        if not lab.args.stock:
            self.supervised(args, env)
            lab.managed(self.cfg, env)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--helper", type=Path)
    parser.add_argument("--stock", action="store_true")
    parser.add_argument("--reference", type=Path, default=Path(os.environ.get("XRAY_REFERENCE", "xray")))
    args = parser.parse_args()
    with ExitStack() as stack:
        directory = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        lab = Lab(directory, args, stack)
        Mixed(lab).suite()
    print("PASS mixed profile")


if __name__ == "__main__":
    main()
