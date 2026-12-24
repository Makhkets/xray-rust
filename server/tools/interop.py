#!/usr/bin/env python3
"""Black-box Xray and Remnawave interop. All sockets and fixtures are local."""
import argparse
import copy
from contextlib import contextmanager, ExitStack
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import resource
import secrets
import select
import shutil
import signal
import socket
import socketserver
import ssl
import struct
import subprocess as sp
import sys
import tempfile
import threading
import time
import uuid

LOCAL = "127.0.0.1"
NAME = "server.example"
VISION = "xtls-rprx-vision"
HERE = Path(__file__).resolve().parent
CIPHERS = ":".join([
    "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256",
    "TLS_AES_128_GCM_SHA256", "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305",
    "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305",
])


def check(value, what):
    if not value:
        raise AssertionError(what)


def exact(sock, n):
    result = bytearray()
    while len(result) < n:
        part = sock.recv(n - len(result))
        if not part:
            raise EOFError(f"short read {len(result)} of {n}")
        result += part
    return bytes(result)


def connect(port):
    return socket.create_connection((LOCAL, port), timeout=6)


def available():
    with socket.socket() as sock:
        sock.bind((LOCAL, 0))
        return sock.getsockname()[1]


def ready(child, port, startup=10):
    for _ in range(50 * startup):
        if child.poll() is not None:
            raise RuntimeError(f"process exited with {child.returncode} during startup")
        try:
            with connect(port):
                return
        except ConnectionRefusedError:
            time.sleep(.02)
    raise TimeoutError("listener failed to start")


@contextmanager
def process(args, port, log, env=None, startup=10):
    with open(log, "ab") as out:
        child = sp.Popen(args, stdout=out, stderr=sp.STDOUT, env=env)
        try:
            ready(child, port, startup)
            yield child
            check(child.poll() is None, "process exited during test")
        finally:
            if child.poll() is None:
                child.terminate()
            try:
                child.wait(7)
            except sp.TimeoutExpired:
                child.kill()
                child.wait()
                raise


class Tcp(socketserver.ThreadingTCPServer):
    daemon_threads = True
    request_queue_size = 128
    context = None
    response = None

    def handle_error(self, request, client_address):
        import sys
        if not isinstance(sys.exc_info()[1], (OSError, EOFError)):
            super().handle_error(request, client_address)


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        if self.server.source and self.client_address[0] != self.server.source:
            return
        sock = self.request
        sock.settimeout(8)
        if self.server.context:
            sock = self.server.context.wrap_socket(sock, server_side=True)
        with sock:
            while data := sock.recv(16384):
                if self.server.response:
                    if data[0] == 0:
                        return
                    sock.sendall(self.server.response)
                    return
                sock.sendall(data)


class Datagram(socketserver.BaseRequestHandler):
    def handle(self):
        if self.server.source and self.client_address[0] != self.server.source:
            return
        data, sock = self.request
        sock.sendto(data, self.client_address)


@contextmanager
def endpoint(context=None, response=None, udp=False, source=None):
    factory, handler = (socketserver.UDPServer, Datagram) if udp else (Tcp, Echo)
    with factory((LOCAL, 0), handler) as server:
        server.response, server.context = response, context
        server.source = source
        worker = threading.Thread(target=server.serve_forever, args=(.03,), daemon=True)
        worker.start()
        try:
            yield server.server_address[1]
        finally:
            server.shutdown()
            worker.join(3)


def pump(a, b):
    pair = {a: b, b: a}
    while pair:
        reads = select.select(list(pair), [], [], 10)[0]
        if not reads:
            return
        for sock in reads:
            data = sock.recv(16384)
            if data:
                pair[sock].sendall(data)
            else:
                pair.pop(sock).shutdown(socket.SHUT_WR)


@contextmanager
def proxy_front(port, version=1):
    """Local load balancer for testing a PROXY-only listener."""
    check(version in (1, 2), "unsupported test PROXY version")

    class Front(socketserver.BaseRequestHandler):
        def handle(self):
            with connect(port) as core:
                src = self.client_address[1]
                if version == 1:
                    hdr = f"PROXY TCP4 192.0.2.5 192.0.2.6 {src} {port}\r\n".encode("ascii")
                else:
                    hdr = (b"\r\n\r\n\x00\r\nQUIT\n\x21\x11\x00\x0c" +
                           socket.inet_aton("192.0.2.5") + socket.inet_aton("192.0.2.6") +
                           struct.pack("!HH", src, port))
                core.sendall(hdr)
                self.request.settimeout(8)
                pump(self.request, core)

    with Tcp((LOCAL, 0), Front) as server:
        worker = threading.Thread(target=server.serve_forever, args=(.03,), daemon=True)
        worker.start()
        try:
            yield server.server_address[1]
        finally:
            server.shutdown()
            worker.join(3)


@contextmanager
def unix_site(path, backend):
    headers = []

    class Site(socketserver.BaseRequestHandler):
        def handle(self):
            self.request.settimeout(8)
            header = bytearray()
            while not header.endswith(b"\r\n"):
                check(len(header) < 107, "long PROXY header")
                header += exact(self.request, 1)
            fields = header.rstrip().split(b" ")
            check(len(fields) == 6 and fields[:4] == [b"PROXY", b"TCP4", b"127.0.0.1", b"127.0.0.1"],
                  "unexpected PROXY source")
            headers.append((int(fields[4]), int(fields[5])))
            with connect(backend) as svc:
                pump(self.request, svc)

    class Origin(Tcp):
        address_family = socket.AF_UNIX

    with Origin(str(path), Site) as site:
        worker = threading.Thread(target=site.serve_forever, args=(.03,), daemon=True)
        worker.start()
        try:
            yield headers
        finally:
            site.shutdown()
            worker.join(3)


class Lab:
    def __init__(self, path, args, stack):
        self.path, self.args = path, args
        self.server = str(args.binary.resolve())
        self.xray = shutil.which(str(args.reference))
        check(self.xray is not None, "reference executable not found")
        version = sp.check_output([self.xray, "version"], text=True).splitlines()[0]
        check(version.startswith("Xray 26.11.9 "), "reference version must be 26.11.9")
        print(version, flush=True)
        self.key, self.cert = path / "local.key", path / "local.pem"
        sp.run(["openssl", "req", "-x509", "-newkey", "ec",
                "-pkeyopt", "ec_paramgen_curve:secp384r1", "-nodes", "-days", "1",
                "-subj", "/CN=" + NAME, "-addext", "subjectAltName=DNS:" + NAME,
                "-keyout", self.key, "-out", self.cert], stderr=sp.DEVNULL, check=True)
        raw = sp.check_output([self.xray, "x25519"], text=True)
        fields = dict(line.split(": ", 1) for line in raw.splitlines() if ": " in line)
        self.secret, self.password = fields["PrivateKey"], fields["Password (PublicKey)"]
        self.sid = secrets.token_hex(8)
        self.uuid, self.plain_uuid = str(uuid.uuid4()), str(uuid.uuid4())
        self.api = "xtls-api-" + secrets.token_hex(12)
        self.ctx = ssl.create_default_context(cafile=str(self.cert))
        self.ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.minimum_version = ssl.TLSVersion.TLSv1_3
        tls.load_cert_chain(self.cert, self.key)
        self.echo = stack.enter_context(endpoint())
        self.encrypted = stack.enter_context(endpoint(tls))
        self.udp = stack.enter_context(endpoint(udp=True))
        self.http = stack.enter_context(endpoint(response=b"local-http1"))
        self.h2 = stack.enter_context(endpoint(response=b"local-h2"))
        self.tls, self.reality = available(), available()
        check(self.tls != self.reality, "duplicate ephemeral port")
        self.log = path / "server.log"
        self.cfg = self.profile()

    def profile(self):
        inbound = dict(listen=LOCAL, protocol="vless",
                       sniffing=dict(enabled=True, destOverride=["http", "tls", "quic"],
                                     routeOnly=True, metadataOnly=False))
        users = [dict(id=self.uuid, email="user1", level=0, flow=VISION)]
        return dict(
            log=dict(loglevel="warning"),
            api=dict(tag="REMNAWAVE_API", services=["HandlerService", "StatsService", "RoutingService"]),
            policy=dict(levels={"0": dict(statsUserOnline=True, statsUserUplink=True, statsUserDownlink=True)},
                        system=dict(statsInboundUplink=True, statsInboundDownlink=True,
                                    statsOutboundUplink=True, statsOutboundDownlink=True)),
            stats={},
            inbounds=[
                dict(protocol="tunnel", tag="REMNAWAVE_API_INBOUND", listen="@" + self.api),
                dict(**inbound, tag="TLS", port=self.tls,
                     settings=dict(decryption="none",
                                   clients=users + [dict(id=self.plain_uuid, email="plain", level=0)],
                                   fallbacks=[dict(dest=f"{LOCAL}:{self.http}", xver=0),
                                              dict(dest=f"{LOCAL}:{self.h2}", xver=0, alpn="h2")]),
                     streamSettings=dict(network="tcp", security="tls",
                                         sockopt=dict(tcpKeepAliveIdle=90, tcpKeepAliveInterval=30),
                                         tlsSettings=dict(
                                             certificates=[dict(certificateFile=str(self.cert), keyFile=str(self.key),
                                                                usage="encipherment", ocspStapling=3600)],
                                             alpn=["h2", "http/1.1"], minVersion="1.2", maxVersion="1.3",
                                             cipherSuites=CIPHERS, rejectUnknownSni=False))),
                dict(**inbound, tag="REALITY", port=self.reality,
                     settings=dict(decryption="none", flow=VISION, clients=users),
                     streamSettings=dict(network="raw", security="reality",
                                         realitySettings=dict(show=False, xver=0, target=f"{LOCAL}:{self.tls}",
                                                              privateKey=self.secret, shortIds=[self.sid],
                                                              serverNames=["", "192.0.2.1", NAME]))),
            ],
            outbounds=[dict(protocol="freedom", tag="DIRECT"), dict(protocol="blackhole", tag="BLOCK")],
            routing=dict(rules=[
                dict(inboundTag=["REMNAWAVE_API_INBOUND"], outboundTag="REMNAWAVE_API"),
                dict(type="field", network="tcp", port="25,465,587,2525", ruleTag="mail", outboundTag="BLOCK"),
                dict(type="field", domain=["full:deny.example"], outboundTag="BLOCK"),
                dict(type="field", inboundTag=["TLS", "REALITY"], outboundTag="DIRECT")]),
        )

    def save(self, data, name):
        p = self.path / name
        p.write_text(json.dumps(data))
        return str(p)

    @contextmanager
    def run(self, env=None):
        config = self.save(self.cfg, "server.json")
        args = [self.server, "run", "-config", config, "-format", "json", "--test-loopback"]
        sp.run([*args, "-test"], check=True, timeout=15, env=env)
        with process(args, self.tls, self.log, env=env) as child:
            ready(child, self.reality)
            yield
        check(child.returncode == 0, "server failed graceful shutdown")

    def pending(self, count):
        """Check interactive transfers alongside pending local client starts."""
        check(1024 < count < 16384, "invalid pending connection count")
        soft, _ = resource.getrlimit(resource.RLIMIT_NOFILE)
        check(soft == resource.RLIM_INFINITY or soft >= 133120, "raise the lab's soft NOFILE")
        env = dict(os.environ, XRAY_SERVER_MAX_HANDSHAKES=str(min(16384, count + 1024)))
        with self.run(env), ExitStack() as held:
            proxies = [held.enter_context(self.client(mode)) for mode in ("reality", "legacy", "tls")]
            clients = [held.enter_context(connect(self.reality)) for _ in range(count)]
            for proxy in proxies:
                self.exchange(proxy, True, 32768)
                self.datagrams(proxy)
            for sock in clients:
                sock.setblocking(False)
                try:
                    sock.recv(1)
                except BlockingIOError:
                    continue
                raise AssertionError("pending socket was closed or sent unexpected data")
        print("PASS TLS, REALITY, legacy and XUDP alongside", count, "pending starts", flush=True)

    @contextmanager
    def client(self, mode, user=None, flow=VISION, sid=None, idle=None, port_override=None, transport=None,
               server_name=NAME):
        port = available()
        security = "reality" if mode == "reality" else "tls"
        settings = dict(serverName=server_name, fingerprint="firefox")
        if security == "reality":
            if sid is None:
                sid = self.sid
            settings.update(password=self.password, shortId=sid)
        else:
            settings.update(disableSystemRoot=True, certificates=[dict(certificateFile=str(self.cert), usage="verify")])
        stream = dict(network="raw", security=security)
        stream[security + "Settings"] = settings
        if transport:
            stream.update(transport)
        target = port_override or (self.tls if mode == "tls" else self.reality)
        entry = dict(id=user or self.uuid, flow=flow, encryption="none")
        cfg = dict(log=dict(loglevel="warning"),
                   inbounds=[dict(protocol="socks", listen=LOCAL, port=port,
                                  settings=dict(auth="noauth", udp=True, ip=LOCAL))],
                   outbounds=[dict(protocol="vless", streamSettings=stream,
                                   settings=dict(vnext=[dict(address=LOCAL, port=target, users=[entry])]))])
        if idle is not None:
            cfg["policy"] = {"levels": {"0": {"connIdle": idle}}}
        config = self.save(cfg, f"client-{port}.json")
        env = dict(os.environ)
        with process([self.xray, "run", "-config", config], port, self.path / "client.log", env):
            yield port

    def fallback(self, port, protocol, expected):
        ctx = ssl.create_default_context(cafile=str(self.cert))
        ctx.set_alpn_protocols([protocol])
        with ctx.wrap_socket(connect(port), server_hostname=NAME) as sock:
            check(sock.selected_alpn_protocol() == protocol, "ALPN mismatch")
            sock.sendall(b"GET / HTTP/1.1\r\nHost: server.example\r\n\r\n")
            check(exact(sock, len(expected)) == expected, "fallback selected wrong destination")

    def exchange(self, proxy, encrypted, size):
        dest = self.encrypted if encrypted else self.echo
        with socks(proxy, dest) as raw:
            sock = self.ctx.wrap_socket(raw, server_hostname=NAME) if encrypted else raw
            with sock:
                data = os.urandom(size)
                for start in range(0, size, 65536):
                    part = data[start:start + 65536]
                    sock.sendall(part)
                    check(exact(sock, len(part)) == part, "corrupt TCP payload")
                if encrypted:
                    check(sock.version() == "TLSv1.3", "inner TLS version")

    def datagrams(self, proxy, port=None):
        with connect(proxy) as control, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(5)
            sock.bind((LOCAL, 0))
            relay = negotiate(control, sock.getsockname()[1], 3)
            for size in (32, 1137, 17):
                data = os.urandom(size)
                header = b"\0\0\0\x01" + socket.inet_aton(LOCAL) + struct.pack("!H", port or self.udp)
                sock.sendto(header + data, (LOCAL, relay))
                result = sock.recv(65535)
                check(result == header + data, "UDP response mismatch")

    def negative(self, proxy):
        try:
            self.exchange(proxy, False, 256)
        except (OSError, EOFError):
            return
        raise AssertionError("unauthorized exchange succeeded")

    def sdk(self, op, identity=""):
        args = dict(socket=self.api, op=op, id=identity, localPort=self.tls)
        sp.run(["node", HERE / "sdk" / "check.cjs"], input=json.dumps(args), text=True, timeout=12, check=True)

    def dynamic(self):
        self.sdk("health")
        identity = str(uuid.uuid4())
        self.sdk("add", identity)
        header = (b"\0" + uuid.UUID(identity).bytes + b"\0\x01" + struct.pack("!H", self.echo)
                  + b"\x01" + socket.inet_aton(LOCAL))
        for port in (self.tls, self.reality):
            raw = socket.create_connection((LOCAL, port), timeout=5, source_address=("127.0.0.2", 0))
            with self.ctx.wrap_socket(raw, server_hostname=NAME) as sock:
                data = os.urandom(4096)
                sock.sendall(header + data)
                check(exact(sock, 2) == b"\0\0", "SDK user refused")
                check(exact(sock, len(data)) == data, "SDK transfer")
                self.sdk("stats")
                self.sdk("remove")
                try:
                    sock.sendall(b"more")
                    check(not sock.recv(1), "revoked connection still active")
                except (ConnectionResetError, BrokenPipeError, ssl.SSLEOFError):
                    pass
            if port == self.tls:
                self.sdk("add", identity)
        print("PASS Remnawave SDK add, list, traffic, online, reset, revoke, legacy IP and routing", flush=True)

    def routed(self):
        # The route label is data supplied by a client. It can select an
        # egress in the profile and must never be treated as an access token.
        cfg = self.profile()
        cfg["routing"]["rules"][1:1] = [
            dict(ruleTag="routeA", vlessRoute="37-39,41", inboundTag=["TLS"],
                 network="tcp", localPort=str(self.tls), outboundTag="BLOCK"),
            dict(ruleTag="routeB", vlessRoute=44, outboundTag="BLOCK"),
        ]
        def identity(label):
            raw = bytearray(uuid.UUID(self.uuid).bytes)
            raw[6:8] = struct.pack("!H", label)
            return str(uuid.UUID(bytes=bytes(raw)))
        config = self.save(cfg, 'route.json')
        with process([self.server, '-config', config, '--test-loopback'], self.tls, self.log):
            for mode in ('tls', 'reality'):
                with self.client(mode, identity(40)) as proxy:
                    self.exchange(proxy, True, 82021)
                    self.datagrams(proxy)
            with self.client('tls', identity(38)) as proxy:
                self.negative(proxy)
                self.datagrams(proxy)
            with self.client('reality', identity(38)) as proxy:
                self.exchange(proxy, False, 1207)
            with self.client('reality', identity(44)) as proxy:
                self.negative(proxy)
            with self.client('tls', str(uuid.uuid4())) as proxy:
                self.negative(proxy)
            if self.args.sdk:
                self.sdk('routed')
                with self.client('tls', identity(38)) as proxy:
                    self.exchange(proxy, True, 17623)
                with self.client('tls', identity(44)) as proxy:
                    self.negative(proxy)
        cfg['inbounds'][1]['settings']['clients'].append(
            dict(id=identity(42), flow=VISION, email='ambiguous'))
        bad = self.save(cfg, 'ambiguous.json')
        result = sp.run([self.server, 'run', '-test', '-config', bad], timeout=10, capture_output=True)
        check(result.returncode == 1 and b'Duplicate' in result.stderr, 'ambiguous account accepted')
        print('PASS vlessRoute ranges, per-inbound and network conditions, Vision, XUDP and revocation', flush=True)

    def renew(self):
        def generate(name, base):
            key, cert = self.path / (base + '.key'), self.path / (base + '.pem')
            sp.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt',
                    'ec_paramgen_curve:secp384r1', '-nodes', '-days', '1',
                    '-subj', '/CN=' + name, '-addext', 'subjectAltName=DNS:' + name,
                    '-keyout', key, '-out', cert], stderr=sp.DEVNULL, check=True)
            return key, cert
        def handshake(port, name, trust):
            ctx = ssl.create_default_context(cafile=str(trust))
            with ctx.wrap_socket(connect(port), server_hostname=name) as sock:
                check(sock.getpeercert(binary_form=True) ==
                      ssl.PEM_cert_to_DER_cert(trust.read_text()), 'wrong certificate selected')

        second = 'alt.example'
        key, pem = generate(second, 'alt')
        new_key, new_pem = generate(NAME, 'next')
        live_key, live_pem = self.path / 'current.key', self.path / 'current.pem'
        shutil.copyfile(self.key, live_key)
        shutil.copyfile(self.cert, live_pem)
        cfg = self.profile()
        tls = cfg['inbounds'][1]['streamSettings']['tlsSettings']
        tls['rejectUnknownSni'] = True
        tls['certificates'] = [
            dict(certificateFile=str(live_pem), keyFile=str(live_key)),
            dict(certificate=pem.read_text().splitlines(), key=key.read_text().splitlines()),
        ]
        config = self.save(cfg, 'multi.json')
        args = [self.server, '-config', config, '--test-loopback']
        with process(args, self.tls, self.log) as child:
            handshake(self.tls, NAME, self.cert)
            handshake(self.tls, second, pem)
            handshake(self.reality, second, pem)
            # Omit SNI while leaving the trust anchor enabled. The strict
            # listener should refuse to present its default chain.
            context = ssl.create_default_context(cafile=str(self.cert))
            context.check_hostname = False
            for host in (None, 'unknown.example'):
                try:
                    with context.wrap_socket(connect(self.tls), server_hostname=host):
                        raise AssertionError('missing or unknown SNI accepted')
                except ssl.SSLCertVerificationError:
                    raise
                except (ssl.SSLError, ConnectionResetError):
                    pass
            with self.ctx.wrap_socket(connect(self.tls), server_hostname=NAME) as active:
                header = (b"\0" + uuid.UUID(self.plain_uuid).bytes + b"\0\x01" + struct.pack("!H", self.echo)
                          + b"\x01" + socket.inet_aton(LOCAL))
                active.sendall(header + b'first')
                check(exact(active, 7) == b'\0\0first', 'TLS before renewal')
                shutil.copyfile(new_key, live_key)
                child.send_signal(signal.SIGHUP)
                for _ in range(150):
                    if 'TLS renewal failed' in self.log.read_text():
                        break
                    time.sleep(.025)
                else:
                    raise AssertionError('bad renewal not detected')
                handshake(self.tls, NAME, self.cert)
                shutil.copyfile(new_pem, live_pem)
                child.send_signal(signal.SIGHUP)
                for _ in range(150):
                    try:
                        handshake(self.tls, NAME, new_pem)
                        break
                    except ssl.SSLCertVerificationError:
                        time.sleep(.025)
                else:
                    raise AssertionError('failed to renew matching key pair')
                handshake(self.reality, second, pem)
                active.sendall(b'still open')
                check(exact(active, 10) == b'still open', 'renewal interrupted a connection')
        print('PASS SNI selection, inline PEM, strict names, failed and successful reload, active stream', flush=True)

    def native_udp(self):
        with self.ctx.wrap_socket(connect(self.tls), server_hostname=NAME) as sock:
            header = (b"\0" + uuid.UUID(self.plain_uuid).bytes + b"\0\x02" + struct.pack("!H", self.udp)
                      + b"\x01" + socket.inet_aton(LOCAL))
            for byte in header:
                sock.sendall(bytes([byte]))
            check(exact(sock, 2) == b"\0\0", "fragmented VLESS header")
            for n in (16, 1400, 4073):
                packet = struct.pack("!H", n) + os.urandom(n)
                sock.sendall(packet[:1])
                sock.sendall(packet[1:])
                check(exact(sock, n + 2) == packet, "native UDP response mismatch")
        print("PASS fragmented VLESS header and native UDP framing", flush=True)

    def accounting(self):
        """Only authenticated, decoded payload contributes to the user total."""
        def traffic():
            raw = sp.check_output([self.xray, "api", "statsquery", "--server=unix-abstract:" + self.api,
                                   "-pattern=>>>traffic>>>", "--timeout=5"], timeout=8)
            stats = {v["name"]: int(v.get("value", 0)) for v in json.loads(raw).get("stat", [])}
            return [stats.get(prefix + ">>>traffic>>>" + direction, 0)
                    for prefix in ("user>>>plain", "outbound>>>DIRECT")
                    for direction in ("uplink", "downlink")]

        original = self.cfg
        self.cfg = self.profile()
        try:
            denied = available()
            self.cfg["routing"]["rules"].insert(1, dict(type="field", network="tcp,udp",
                                                        port=str(denied), outboundTag="BLOCK"))
            with self.run():
                for cmd, port in ((1, denied), (2, denied), (1, self.echo), (2, self.udp)):
                    before = traffic()
                    body = b"S" * 811
                    payload = body if cmd == 1 else struct.pack("!H", len(body)) + body
                    header = (b"\0" + uuid.UUID(self.plain_uuid).bytes + bytes([0, cmd]) + struct.pack("!H", port)
                              + b"\x01" + socket.inet_aton(LOCAL))
                    with self.ctx.wrap_socket(connect(self.tls), server_hostname=NAME) as sock:
                        sock.sendall(header + payload)
                        check(exact(sock, 2) == b"\0\0", "authenticated accounting request")
                        if port == denied:
                            check(not sock.recv(1), "routing denial")
                        else:
                            check(exact(sock, len(payload)) == payload, "echo payload")
                    expected = [len(body), 0, 0, 0] if port == denied else [len(body)] * 4
                    check([n - b for n, b in zip(traffic(), before)] == expected, "traffic boundary")
        finally:
            self.cfg = original
        print("PASS TCP and UDP accounting before routing, no duplicate upload", flush=True)

    def simulate_block(self):
        with self.ctx.wrap_socket(connect(self.tls), server_hostname=NAME) as sock:
            header = (b"\0" + uuid.UUID(self.plain_uuid).bytes + b"\0\x01" + struct.pack("!H", self.echo)
                      + b"\x01" + socket.inet_aton(LOCAL))
            sock.sendall(header + b"\x13BitTorrent protocol" + bytes(48))
            check(exact(sock, 2) == b"\0\0", "authentication failed before routing")
            check(not sock.recv(1), "blocked data reached client")

    def managed(self, mixed=None, env=None):
        # The real node passes a single-use endpoint in -config, not a file.
        name = "rwint-" + secrets.token_hex(10)
        token = secrets.token_hex(32)
        uri = "/internal/get-config?token=" + token
        cfg = self.profile() if mixed is None else copy.deepcopy(mixed)
        cfg["geodata"] = dict(core=dict(url="https://build.example/core", sha256="0" * 64))
        hook = "/internal/webhook?token=" + token
        cfg["outbounds"].append(dict(tag="RW_TB_OUTBOUND_BLOCK", protocol="blackhole"))
        cfg["routing"]["rules"].insert(1, dict(protocol=["bittorrent"], outboundTag="RW_TB_OUTBOUND_BLOCK",
                                                webhook=dict(url="@" + name + ":" + hook, deduplication=5)))
        body = json.dumps(cfg).encode()
        with socket.socket(socket.AF_UNIX) as server:
            server.settimeout(8)
            server.bind("\0" + name)
            server.listen()
            def provide():
                client, _ = server.accept()
                with client:
                    client.settimeout(4)
                    req = client.makefile("rb").readline()
                    check(req == f"GET {uri} HTTP/1.1\r\n".encode(), "unexpected node request")
                    client.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                                   b"Connection: close\r\nContent-Length: " + str(len(body)).encode()
                                   + b"\r\n\r\n" + body)
            def webhook():
                client, _ = server.accept()
                with client:
                    client.settimeout(4)
                    request = client.makefile("rb")
                    check(request.readline() == f"POST {hook} HTTP/1.1\r\n".encode(), "unexpected webhook")
                    headers = {}
                    for line in iter(request.readline, b""):
                        if line == b"\r\n":
                            break
                        key, val = line.decode().split(":", 1)
                        headers[key.lower()] = val.strip()
                    event = json.loads(request.read(int(headers["content-length"])))
                    check(event["outboundTag"] == "RW_TB_OUTBOUND_BLOCK" and event["email"] == "plain"
                          and event["protocol"] == "bittorrent", "incorrect rule notification")
                    client.sendall(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
            args = [self.server, "-config", "@" + name + ":" + uri, "-format", "json"]
            with ThreadPoolExecutor(max_workers=1) as pool:
                worker = pool.submit(provide)
                with process(args, self.tls, self.log, env=env):
                    worker.result(timeout=9)
                    if mixed is not None or self.args.sdk:
                        self.sdk("health")
                    self.fallback(self.reality, "http/1.1", b"local-http1")
                    event = pool.submit(webhook)
                    self.simulate_block()
                    event.result(timeout=9)
                    self.simulate_block()
                    server.settimeout(.3)
                    try:
                        duplicate, _ = server.accept()
                        duplicate.close()
                        raise AssertionError("webhook was not deduplicated")
                    except TimeoutError:
                        pass
                    if mixed is not None or self.args.sdk:
                        self.sdk("mixed-disable-blocker" if mixed is not None else "disable-blocker")
                    print("PASS local rule notification, deduplication and plugin shutdown", flush=True)
                    # Private egress stays forbidden even from local test clients.
                    with self.client("tls") as proxy:
                        self.negative(proxy)
        check(token not in self.log.read_text(), "config token reached log")
        print("PASS managed abstract socket, node CLI, private destination rejection", flush=True)

    def http2(self):
        original = self.cfg
        self.cfg = self.profile()
        methods = [
            ("tls", dict(network="grpc", grpcSettings=dict(serviceName="example"))),
            ("reality", dict(network="grpc", grpcSettings=dict(serviceName="example"))),
            ("reality", dict(network="grpc", grpcSettings=dict(serviceName="example", multiMode=True))),
            ("reality", dict(network="grpc", grpcSettings=dict(serviceName="/example/use"))),
            ("reality", dict(network="grpc")),
            ("reality", dict(network="xhttp", xhttpSettings=dict(path="/unit", mode="auto"))),
            ("tls", dict(network="xhttp", xhttpSettings=dict(path="/unit", mode="stream-one"))),
        ]
        ports = []
        for index, (mode, transport) in enumerate(methods):
            port = available()
            check(port not in ports and port not in (self.tls, self.reality), "duplicate test port")
            ports.append(port)
            inbound = copy.deepcopy(self.cfg["inbounds"][1 if mode == "tls" else 2])
            inbound.update(tag=f"web{index}", port=port, settings=dict(
                decryption="none", clients=[dict(id=self.plain_uuid, email="plain", level=0)]))
            inbound["streamSettings"].update(transport)
            self.cfg["inbounds"].append(inbound)
        try:
            with self.run():
                for (mode, transport), port in zip(methods, ports):
                    with self.client(mode, self.plain_uuid, "", port_override=port, transport=transport) as proxy:
                        self.exchange(proxy, False, 2 * 1024 * 1024 + 19)
                        self.exchange(proxy, True, 131081)
                        self.datagrams(proxy)
                        with ThreadPoolExecutor(max_workers=6) as pool:
                            jobs = [pool.submit(self.exchange, proxy, i % 2, 32779) for i in range(12)]
                            for job in jobs:
                                job.result()
                    print("PASS", mode, transport, "TCP, TLS, UDP and concurrent streams", flush=True)
                bad = dict(network="grpc", grpcSettings=dict(serviceName="unconfigured"))
                with self.client("tls", self.plain_uuid, "", port_override=ports[0], transport=bad) as proxy:
                    self.negative(proxy)
                with self.client("reality", str(uuid.uuid4()), "", port_override=ports[-2],
                                 transport=methods[-2][1]) as proxy:
                    self.negative(proxy)
                print("PASS HTTP/2 path and identity rejection", flush=True)
        finally:
            self.cfg = original

    def websocket(self):
        original = self.cfg
        self.cfg = self.profile()
        port = available()
        transport = dict(network="ws", wsSettings=dict(path="/socket", host=NAME))
        ws = copy.deepcopy(self.cfg["inbounds"][1])
        ws.update(tag="WS", port=port, settings=dict(
            decryption="none", clients=[dict(id=self.plain_uuid, email="plain")]))
        ws["streamSettings"].update(transport)
        ws["streamSettings"]["tlsSettings"].update(serverName=NAME)
        self.cfg["inbounds"].append(ws)
        try:
            with self.run():
                for path in ("/socket", "/socket?ed=2048"):
                    web = dict(network="ws", wsSettings=dict(path=path, host=NAME))
                    with self.client("tls", self.plain_uuid, "", port_override=port, transport=web) as proxy:
                        self.exchange(proxy, False, 2 * 1024 * 1024 + 39)
                        self.exchange(proxy, True, 131081)
                        self.datagrams(proxy)
                        with ThreadPoolExecutor(max_workers=6) as pool:
                            jobs = [pool.submit(self.exchange, proxy, i % 2, 32779) for i in range(12)]
                            for job in jobs:
                                job.result()
                    print("PASS TLS WebSocket", path, "TCP, TLS, UDP, concurrent streams", flush=True)
                for path, host, user in [("/unknown", NAME, self.plain_uuid),
                                         ("/socket", "else.example", self.plain_uuid),
                                         ("/socket", NAME, str(uuid.uuid4()))]:
                    web = dict(network="ws", wsSettings=dict(path=path, host=host))
                    with self.client("tls", user, "", port_override=port, transport=web) as proxy:
                        self.negative(proxy)
                print("PASS WS path, host and account rejection", flush=True)
            for update in ("flow", "alpn", "fallback", "settings"):
                cfg = copy.deepcopy(self.cfg)
                ib = cfg["inbounds"][-1]
                if update == "flow":
                    ib["settings"]["clients"][0]["flow"] = VISION
                elif update == "alpn":
                    ib["streamSettings"]["tlsSettings"]["alpn"] = ["h2"]
                elif update == "fallback":
                    ib["settings"]["fallbacks"] = [dict(dest=f"{LOCAL}:{self.http}")]
                else:
                    ib["streamSettings"]["network"] = "raw"
                cmd = [self.server, "run", "-test", "-config", self.save(cfg, "unsupported.json")]
                result = sp.run(cmd, capture_output=True, timeout=10)
                check(result.returncode == 1, "invalid WS transport accepted")
        finally:
            self.cfg = original

    def local_grpc(self):
        cfg = self.profile()
        inbound = cfg["inbounds"][2]
        inbound["settings"] = dict(decryption="none",clients=[dict(id=self.plain_uuid,email="plain")])
        stream = inbound["streamSettings"]
        transport = dict(network="grpc", grpcSettings=dict(serviceName="service"))
        stream.update(transport)
        stream["realitySettings"].update(shortIds=[""],serverNames=[NAME])
        cmd = [self.server, "run", "-config", self.save(cfg,"localgrpc.json"), "--test-loopback"]
        with process(cmd, self.reality, self.log):
            with self.client("reality",self.plain_uuid,"",sid="",transport=transport) as proxy:
                self.exchange(proxy,True,82033)
                self.datagrams(proxy)
            with self.client("reality",self.plain_uuid,"",sid="1111",transport=transport) as proxy:
                self.negative(proxy)
        # A local target may already be served on the matching wildcard
        # socket. Check the configuration only, never expose a test service.
        cfg["inbounds"][1]["listen"]="0.0.0.0"
        def verify(expected):
            args = [self.server,"run","-test","-config",self.save(cfg,"localgrpc.json")]
            result = sp.run(args,timeout=10,capture_output=True)
            check(result.returncode == expected,"legacy short ID policy")
        verify(0)
        inbound["listen"]="0.0.0.0"
        verify(1)
        inbound["listen"]=LOCAL
        stream["realitySettings"]["shortIds"]=["",self.sid]
        verify(1)
        stream["realitySettings"]["shortIds"]=[""]
        stream.pop("grpcSettings")
        stream["network"]="raw"
        verify(1)
        print("PASS local gRPC exact zero ID, wrong ID rejection and local-only enforcement",flush=True)

    def separate_tls(self):
        cfg = self.profile()
        inbound = cfg["inbounds"][2]
        stream = inbound["streamSettings"]
        dest = f"{LOCAL}:{self.encrypted}"
        cap = dict(afterBytes=4096, bytesPerSec=32768, burstBytesPerSec=32768)
        stream["realitySettings"].update(target=dest, limitFallbackUpload=cap, limitFallbackDownload=cap)
        stream["sockopt"] = dict(acceptProxyProtocol=True, tcpFastOpen=True, tcpUserTimeout=30000)
        args = [self.server, "run", "-config", self.save(cfg, "separate.json"), "--test-loopback"]
        env = dict(os.environ)
        key = "XRAY_SERVER_REALITY_TARGETS"
        env.pop(key, None)
        for item in (None, "*", f"{LOCAL}:443"):
            if item is not None:
                env[key] = json.dumps([item])
            result = sp.run([*args, "-test"], capture_output=True, timeout=10, env=env)
            check(result.returncode and b"separate REALITY target" in result.stderr, "target policy")
        env[key] = json.dumps([dest])
        sp.run([*args, "-test"], check=True, timeout=10, env=env)
        with process(args, self.reality, self.log, env):
            with self.client("reality") as proxy:
                self.negative(proxy)
            for version in (1, 2):
                with proxy_front(self.reality, version) as front:
                    with self.client("reality", port_override=front) as proxy:
                        self.exchange(proxy, True, 65536)
                        self.datagrams(proxy)
                    with self.ctx.wrap_socket(connect(front), server_hostname=NAME) as tls:
                        payload = os.urandom(49152)
                        start = time.monotonic()
                        tls.sendall(payload)
                        check(exact(tls, len(payload)) == payload, "separate TLS payload")
                        check(time.monotonic() - start > .28, "fallback limit missing")
                    # The echo certificate is trusted. The separate target
                    # should still get no connection on a mismatched SNI.
                    with connect(front) as sock:
                        try:
                            wrong = ssl.create_default_context(cafile=str(self.cert))
                            wrong.check_hostname = False
                            with wrong.wrap_socket(sock, server_hostname="different.example"):
                                raise AssertionError("independent target accepted an unrelated name")
                        except (OSError, EOFError):
                            pass
        print("PASS approved TLS service, PROXY v1/v2, TCP Fast Open, rate limits and mismatched SNI denial", flush=True)

    def unix_target(self):
        cfg = self.profile()
        path = self.path / "origin.sock"
        stream = cfg["inbounds"][2]["streamSettings"]
        stream["realitySettings"].update(target=str(path), serverNames=[""], xver=1)
        args = [self.server, "run", "-config", self.save(cfg, "unix.json"), "--test-loopback"]
        env = dict(os.environ, XRAY_SERVER_REALITY_TARGETS=json.dumps([str(path)]))
        env.pop("XRAY_SERVER_LEGACY_CERT_NAME", None)
        with unix_site(path, self.encrypted) as headers:
            denied = sp.run([*args, "-test"], env=env, capture_output=True, timeout=10)
            check(denied.returncode and b"legacy certificate name" in denied.stderr, "missing site opt-in")
            env["XRAY_SERVER_LEGACY_CERT_NAME"] = NAME
            with process(args, self.reality, self.log, env):
                with self.client("reality", server_name=LOCAL) as proxy:
                    self.exchange(proxy, True, 32768)
                    self.datagrams(proxy)
                with self.client("reality") as proxy:
                    self.negative(proxy)
                check(not headers, "unexpected fallback on named or authenticated connection")
                ctx = ssl.create_default_context(cafile=str(self.cert))
                ctx.check_hostname = False
                with ctx.wrap_socket(connect(self.reality), server_hostname=None) as sock:
                    check(sock.getpeercert(binary_form=True) == ssl.PEM_cert_to_DER_cert(self.cert.read_text()),
                          "wrong Unix origin certificate")
                    check(headers == [(sock.getsockname()[1], self.reality)], "wrong PROXY ports")
                    data = os.urandom(16384)
                    sock.sendall(data)
                    check(exact(sock, len(data)) == data, "Unix origin payload")
        print("PASS opt-in legacy Unix TLS site, PROXY address and port, Go client and strict name matching",
              flush=True)

    def egress_policy(self):
        def direct():
            cfg = self.profile()
            cfg["inbounds"] = [cfg["inbounds"][1]]
            cfg.pop("api")
            cfg["routing"]["rules"] = [dict(type="field", network="tcp,udp", outboundTag="DIRECT")]
            return cfg

        def server(cfg, stock):
            cmd = [self.xray if stock else self.server, "run", "-config", self.save(cfg, "egress.json")]
            if not stock:
                cmd.append("--test-loopback")
            return process(cmd, self.tls, self.log)

        def payload(proxy, port):
            with socks(proxy, port) as sock:
                data = os.urandom(16384)
                sock.sendall(data)
                check(exact(sock, len(data)) == data, "egress mismatch")

        def permits(*spec):
            return [dict(action="allow", ip=["127.0.0.1/32"], network=network, port=port)
                    for network, port in spec] + [dict(action="block", network="tcp,udp")]

        source = "127.0.0.2"
        with endpoint(source=source) as tcp, endpoint(udp=True, source=source) as udp:
            cfg = direct()
            cfg["outbounds"][0]["sendThrough"] = source
            cfg["outbounds"][0]["settings"] = dict(finalRules=permits(("tcp", tcp), ("udp", udp)))
            for stock in (True, False):
                with server(cfg, stock), self.client("tls") as proxy:
                    payload(proxy, tcp)
                    self.datagrams(proxy, udp)
            cfg["outbounds"][0]["settings"] = dict(finalRules=[dict(action="block", network="tcp,udp")])
            with server(cfg, False), self.client("tls") as proxy:
                self.negative(proxy)
        print("PASS direct sendThrough socket source on TCP and UDP, Go control and final rule denial", flush=True)

        cfg = direct()
        unused = available()
        cfg["outbounds"][0]["settings"] = dict(finalRules=permits(("tcp", self.echo)))
        cfg["outbounds"] += [
            dict(tag="BACK", protocol="loopback", settings=dict(inboundTag="REENTER")),
            dict(tag="PORT", protocol="freedom", settings=dict(redirect=f":{self.echo}"),
                 streamSettings=dict(sockopt=dict(dialerProxy="BACK"))),
        ]
        cfg["routing"]["rules"] = [
            dict(type="field", inboundTag=["TLS"], network="tcp", port=str(unused), outboundTag="PORT"),
            dict(type="field", inboundTag=["REENTER"], network="tcp", port=str(self.echo), outboundTag="DIRECT"),
            dict(type="field", network="tcp,udp", outboundTag="BLOCK"),
        ]
        for stock in (True, False):
            copy_cfg = copy.deepcopy(cfg)
            if stock:
                # The stock freedom also checks the intermediate loopback
                # hop's address before handing it to the internal dispatcher.
                copy_cfg["outbounds"][-1]["settings"]["finalRules"] = permits(
                    ("tcp", unused), ("tcp", self.echo))
            with server(copy_cfg, stock), self.client("tls") as proxy:
                payload(proxy, unused)
                self.negative(proxy)
        cfg["routing"]["rules"][1]["outboundTag"] = "PORT"
        with server(cfg, False), self.client("tls") as proxy:
            try:
                payload(proxy, unused)
                raise AssertionError("loopback cycle escaped")
            except (OSError, EOFError):
                pass
        print("PASS TCP port change and loopback route, Go control, direct rejection and loop guard", flush=True)

    def uniform_source(self):
        source = "127.0.0.2"
        tls_port, socks_port = available(), available()
        check(len({tls_port, socks_port, self.tls}) == 3, "duplicate test port")
        # A separate Go server refuses requests from every other IP. Its
        # listeners exercise the actual proxy dials, including SOCKS UDP.
        site = self.profile()["inbounds"][1]
        site["port"] = tls_port
        site["settings"].pop("fallbacks")
        allowed = [dict(action="allow", ip=[f"{LOCAL}/32"], network=net, port=p)
                   for net, p in (("tcp",self.echo),("tcp",self.encrypted),("udp", self.udp))]
        allowed.append(dict(action="block",network="tcp,udp"))
        backend = dict(inbounds=[site,dict(listen=LOCAL,port=socks_port,tag="SOCKS",protocol="socks",
                     settings=dict(auth="noauth",udp=True,ip=LOCAL))],
            outbounds=[dict(protocol="blackhole",tag="REJECT"),
                       dict(protocol="freedom",tag="IP_OK",settings=dict(finalRules=allowed))],
            routing=dict(rules=[dict(type="field", source=[f"{source}/32"], outboundTag="IP_OK")]))
        cert_pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(self.cert.read_text())).hexdigest()
        cfg = self.profile()
        cfg.pop("api")
        cfg["inbounds"] = [cfg["inbounds"][1]]
        cfg["outbounds"] = [
            dict(tag="DIRECT", protocol="freedom", sendThrough=source,
                 settings=dict(finalRules=allowed,domainStrategy="UseIPv4"),
                 streamSettings=dict(sockopt=dict(tcpNoDelay=True,tcpFastOpen=True))),
            dict(tag="PROXY", protocol="socks", sendThrough=source,
                 settings=dict(servers=[dict(address=LOCAL,port=socks_port)])),
            dict(tag="VLESS", protocol="vless", sendThrough=source, settings=dict(vnext=[
                 dict(address=LOCAL,port=tls_port,users=[dict(id=self.uuid,flow=VISION,encryption="none")])]),
                 streamSettings=dict(network="raw",security="tls",
                    tlsSettings=dict(serverName=NAME,fingerprint="firefox",pinnedPeerCertSha256=cert_pin))),
            dict(tag="BLOCK", protocol="blackhole"),
        ]
        with process([self.xray,"run","-config",self.save(backend,"peers.json")],tls_port,self.log):
            with endpoint(source=source) as tcp, endpoint(udp=True, source=source) as udp:
                cfg["outbounds"][0]["settings"]["finalRules"] = [
                    dict(action="allow", ip=[f"{LOCAL}/32"], network=net, port=p)
                    for net,p in (("tcp",tcp),("udp",udp))] + [dict(action="block",network="tcp,udp")]
                for tag in ("DIRECT","PROXY","VLESS"):
                    cfg["routing"]["rules"] = [dict(type="field",network="tcp,udp",outboundTag=tag)]
                    cmd = [self.server, "run", "--test-loopback", "-config", self.save(cfg,"source.json")]
                    with process(cmd, self.tls, self.log), self.client("tls") as proxy:
                        if tag == "DIRECT":
                            with socks(proxy,tcp) as remote:
                                remote.sendall(b"source")
                                check(exact(remote,6)==b"source", "direct IP mismatch")
                            self.datagrams(proxy,udp)
                            self.negative(proxy)
                        else:
                            self.exchange(proxy,True,32777)
                            self.datagrams(proxy)
                    print("PASS shared source on",tag,"TCP and UDP",flush=True)
            for ob in cfg["outbounds"][:-1]:
                ob["sendThrough"] = "127.0.0.3"
            for tag in ("PROXY","VLESS"):
                cfg["routing"]["rules"][0]["outboundTag"] = tag
                cmd = [self.server,"run","--test-loopback","-config",self.save(cfg,"source.json")]
                with process(cmd,self.tls,self.log), self.client("tls") as proxy:
                    self.negative(proxy)
        print("PASS control peer rejected a different source",flush=True)

        seen = threading.Event()
        class Health(socketserver.BaseRequestHandler):
            def handle(self):
                self.request.settimeout(4)
                line = self.request.recv(4096)
                if self.client_address[0] == expected and b"/ready" in line:
                    self.request.sendall(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                    seen.set()
        with Tcp((LOCAL,0),Health) as probe:
            port = probe.server_address[1]
            worker = threading.Thread(target=probe.serve_forever,args=(.02,),daemon=True)
            worker.start()
            try:
                # Direct probes must originate at source. For each proxy,
                # the backend itself only forwards probes from that IP.
                allowed.insert(0,dict(action="allow", ip=[f"{LOCAL}/32"], network="tcp", port=port))
                cfg["outbounds"][0]["settings"]["finalRules"] = allowed
                for ob in cfg["outbounds"][:-1]:
                    ob["sendThrough"] = source
                with process([self.xray,"run","-config",self.save(backend,"peers.json")],tls_port,self.log):
                    for tag in ("DIRECT","PROXY","VLESS"):
                        expected = source if tag == "DIRECT" else LOCAL
                        seen.clear()
                        cfg["observatory"]=dict(subjectSelector=[tag], probeInterval="30s",
                            probeURL=f"http://{LOCAL}:{port}/ready",enableConcurrency=True)
                        cmd = [self.server,"run","--test-loopback","-config",self.save(cfg,"source.json")]
                        with process(cmd,self.tls,self.log):
                            check(seen.wait(5),"missing source-bound probe " + tag)
                        print("PASS shared source on",tag,"health probe",flush=True)
            finally:
                probe.shutdown()
                worker.join(3)

    def legacy_ip(self):
        opts = [self.server, "run", "--test-loopback", "-config", self.save(self.cfg, "legacy.json")]
        denied = dict(os.environ, XRAY_SERVER_LEGACY_IPV4="192.0.2.2")
        check(sp.run(opts + ["-test"], env=denied, capture_output=True, timeout=10).returncode != 0,
              "unknown legacy address accepted")
        env = dict(os.environ, XRAY_SERVER_LEGACY_IPV4="192.0.2.1")
        with process(opts, self.tls, self.log, env):
            with self.client("reality", server_name="192.0.2.1") as port:
                self.exchange(port, True, 8192)
                self.datagrams(port)
            for args in (dict(server_name="unknown.example"),
                         dict(server_name="192.0.2.1", sid=secrets.token_hex(8))):
                with self.client("reality", **args) as port:
                    self.negative(port)
        print("PASS host opt-in for missing SNI, unrelated names and wrong IDs denied", flush=True)

    def suite(self):
        self.native_udp()
        for port in (self.tls, self.reality):
            self.fallback(port, "http/1.1", b"local-http1")
            self.fallback(port, "h2", b"local-h2")
        print("PASS certificate, SNI, ALPN and local TLS fallback on both ports", flush=True)
        for mode in ("tls", "legacy", "reality"):
            with self.client(mode) as proxy:
                self.exchange(proxy, False, 131077)
                print("PASS", mode, "Vision TCP", flush=True)
                self.exchange(proxy, True, 2 * 1024 * 1024 + 97)
                print("PASS", mode, "Vision TLS 1.3 bidirectional payload", flush=True)
                self.datagrams(proxy)
                print("PASS", mode, "XUDP", flush=True)
                if self.args.stress:
                    with ThreadPoolExecutor(max_workers=12) as pool:
                        jobs = [pool.submit(self.exchange, proxy, i % 2, 65538) for i in range(self.args.stress)]
                        for job in jobs:
                            job.result()
                    print("PASS", mode, self.args.stress, "concurrent transfers", flush=True)
        with self.client("tls", self.plain_uuid, "") as proxy:
            self.exchange(proxy, False, 30011)
        print("PASS plain VLESS over TLS", flush=True)
        # A standards-compliant ClientHello may span multiple TLS records.
        split = dict(finalmask=dict(tcp=[dict(type="fragment",
                     settings=dict(packets="tlshello", length="256-320", delay="0"))]))
        for mode in ("reality", "legacy"):
            with self.client(mode, transport=split) as proxy:
                self.exchange(proxy, True, 32769)
                self.datagrams(proxy)
        print("PASS multi-record ClientHello on REALITY and the TLS fallback", flush=True)
        with self.client("reality", server_name="192.0.2.1") as proxy:
            self.negative(proxy)
        for mode, opts in (("tls", dict(user=str(uuid.uuid4()))), ("tls", dict(flow="")),
                           ("reality", dict(sid=secrets.token_hex(8)))):
            with self.client(mode, **opts) as proxy:
                self.negative(proxy)
        print("PASS invalid account, missing flow, invalid short ID denied", flush=True)


def negotiate(sock, dest, cmd):
    sock.sendall(b"\x05\x01\x00")
    check(exact(sock, 2) == b"\x05\x00", "SOCKS authentication")
    sock.sendall(bytes([5, cmd, 0, 1]) + socket.inet_aton(LOCAL) + struct.pack("!H", dest))
    reply = exact(sock, 4)
    check(reply[:2] == b"\x05\x00", "SOCKS request")
    exact(sock, {1: 4, 4: 16}[reply[3]])
    return struct.unpack("!H", exact(sock, 2))[0]


def socks(proxy, dest):
    sock = connect(proxy)
    try:
        negotiate(sock, dest, 1)
        return sock
    except Exception:
        sock.close()
        raise


def nofile(binary):
    """Run each case in a fresh child so the test runner keeps both limits."""
    prior = resource.getrlimit(resource.RLIMIT_NOFILE)
    if prior[1] != resource.RLIM_INFINITY and prior[1] < 133120:
        print("SKIP raising soft limit: inherited hard limit below 133120")
        return
    small = """import os, resource, sys
resource.setrlimit(resource.RLIMIT_NOFILE, (1024, 133120))
os.execv(sys.argv[1], [sys.argv[1], 'limits'])
"""
    env = {k: v for k, v in os.environ.items() if not k.startswith("XRAY_SERVER_")}
    for floor, want in [(None, 1024), ("133120", 133120), ("133121", None)]:
        trial = env.copy()
        if floor:
            trial["XRAY_SERVER_NOFILE_SOFT"] = floor
        r = sp.run([sys.executable, "-IB", "-c", small, str(binary.resolve())],
                   env=trial, capture_output=True, timeout=15)
        if want:
            expected = f"NOFILE 1024 {want} 133120 32768 256"
            check(r.returncode == 0 and r.stdout.decode().strip() == expected, "soft NOFILE")
        else:
            check(r.returncode != 0 and b"inherited hard limit" in r.stderr, "hard NOFILE")
    check(resource.getrlimit(resource.RLIMIT_NOFILE) == prior, "parent file limits")
    print("PASS inherited, raised and rejected file descriptor limits", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--reference", type=Path, default=os.environ.get("XRAY_REFERENCE", "xray"))
    parser.add_argument("--stress", type=int, default=0, help="extra transfers per transport, 12 workers")
    parser.add_argument("--sdk", action="store_true", help="test the pinned Remnawave SDK")
    parser.add_argument("--pending", type=int, default=0, help="test 1025..16383 pending local connections")
    args = parser.parse_args()
    os.umask(0o077)
    nofile(args.binary)
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        lab = Lab(Path(tmp), args, stack)
        try:
            if args.pending:
                lab.pending(args.pending)
            with lab.run():
                if args.sdk:
                    lab.dynamic()
                lab.suite()
                if args.sdk:
                    lab.sdk("events")
                    print("PASS read-only aggregate service counters outside user accounting", flush=True)
            lab.accounting()
            lab.legacy_ip()
            lab.managed()
            lab.renew()
            lab.routed()
            lab.http2()
            lab.websocket()
            lab.local_grpc()
            lab.separate_tls()
            lab.unix_target()
            lab.egress_policy()
            lab.uniform_source()
        except BaseException:
            for log in (lab.log, lab.path / "client.log"):
                if log.exists():
                    text = log.read_text(errors="replace")[-1800:]
                    for token in [lab.secret, lab.password, lab.sid, lab.uuid, lab.plain_uuid, lab.api]:
                        text = text.replace(token, "[redacted]")
                    print(log.name, text)
            raise


if __name__ == "__main__":
    main()
