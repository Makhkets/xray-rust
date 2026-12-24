#!/usr/bin/env python3
"""Exercise real Go Xray Vision sessions in a private network namespace."""
import argparse
import asyncio
from contextlib import ExitStack, suppress
import os
from pathlib import Path
import resource
import socket
import ssl
import struct
import sys
import tempfile
import time
import uuid

sys.dont_write_bytecode = True
from interop import Lab, LOCAL, NAME, VISION, check, process
from load import echo, memory


class InnerTLS:
    """Let OpenSSL drive TLS over a stream without a large asyncio TLS slab per idle socket."""

    def __init__(self, context, reader, writer, server=False):
        self.reader, self.writer = reader, writer
        self.incoming, self.outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        self.ssl = context.wrap_bio(self.incoming, self.outgoing, server_side=server,
                                    server_hostname=None if server else NAME)

    async def flush(self):
        if self.outgoing.pending:
            self.writer.write(self.outgoing.read())
            await self.writer.drain()

    async def perform(self, operation, *args):
        while True:
            try:
                result = operation(*args)
            except ssl.SSLWantReadError:
                await self.flush()
                packet = await self.reader.read(32768)
                if not packet:
                    raise EOFError("inner TLS closed early")
                self.incoming.write(packet)
            else:
                await self.flush()
                return result

    async def send(self, data):
        offset = 0
        while offset < len(data):
            n = await self.perform(self.ssl.write, data[offset:])
            check(n > 0, "inner write made no progress")
            offset += n

    async def receive(self, size):
        result = bytearray()
        while len(result) < size:
            data = await self.perform(self.ssl.read, size - len(result))
            if not data:
                raise EOFError("short inner response")
            result.extend(data)
        return result

    async def finish(self):
        with suppress(ssl.SSLWantReadError):
            self.ssl.unwrap()
        await self.flush()


async def test(lab):
    args = lab.args
    cfg = lab.profile()
    # Both servers get the same client, echo services, profile and traffic.
    # No control-plane connections affect this measurement.
    cfg.pop("api")
    cfg["inbounds"].pop(0)
    cfg["routing"]["rules"].pop(0)
    cfg["inbounds"][1]["streamSettings"]["realitySettings"]["serverNames"] = [NAME]
    entries = [dict(id=str(uuid.uuid4()), email=f"other{i}", level=0, flow=VISION)
               for i in range(args.users - 1)]
    entries.append(dict(id=lab.uuid, email="user1", level=0, flow=VISION))
    for inbound in cfg["inbounds"]:
        inbound["settings"]["clients"] = entries
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(lab.cert, lab.key)

    async def tls_echo(reader, writer):
        peer = InnerTLS(context, reader, writer, server=True)
        try:
            await peer.perform(peer.ssl.do_handshake)
            while chunk := await peer.perform(peer.ssl.read, 16384):
                await peer.send(chunk)
            await peer.finish()
        except (OSError, EOFError):
            pass
        finally:
            writer.close()

    plain_server = await asyncio.start_server(echo, LOCAL, 0, backlog=256)
    secure_server = await asyncio.start_server(tls_echo, LOCAL, 0, backlog=256)
    ports = [server.sockets[0].getsockname()[1] for server in (plain_server, secure_server)]
    # Only the ephemeral echo services are legal targets.
    allowed = [dict(action="allow", ip=["127.0.0.1/32"], network="tcp", port=p) for p in ports]
    cfg["outbounds"][0]["settings"] = dict(finalRules=allowed + [dict(action="block", network="tcp,udp")])
    cfg["policy"]["levels"]["0"]["connIdle"] = 1200
    config = lab.save(cfg, 'vision-load.json')
    flags = [lab.xray if args.stock else lab.server, 'run', '-config', config]
    if not args.stock:
        flags.append('--test-loopback')
    sessions = []
    size = args.size
    percentage = 100 if args.plain else args.plain_percent

    async def open_one(proxy, i):
        encrypted = (i * 37) % 100 >= percentage
        port = ports[int(encrypted)]
        reader, writer = await asyncio.open_connection(LOCAL, proxy)
        secure = InnerTLS(lab.ctx, reader, writer) if encrypted else None
        pair = (reader, writer, secure)
        sessions.append(pair)
        writer.write(b"\x05\x01\x00")
        await writer.drain()
        check(await reader.readexactly(2) == b"\x05\0", "SOCKS negotiation")
        writer.write(b"\x05\x01\0\x01\x7f\0\0\x01" + struct.pack("!H", port))
        await writer.drain()
        header = await reader.readexactly(4)
        check(header[:2] == b"\x05\0", "SOCKS connect")
        await reader.readexactly({1: 6, 4: 18}[header[3]])
        if secure:
            await secure.perform(secure.ssl.do_handshake)
            check(secure.ssl.version() == "TLSv1.3", "wrong inner TLS version")
        await transfer(pair)

    async def transfer(pair):
        reader, writer, secure = pair
        data = os.urandom(size)
        if secure:
            await secure.send(data)
            result = await secure.receive(size)
        else:
            writer.write(data)
            await writer.drain()
            result = await reader.readexactly(size)
        check(result == data, "payload mismatch")

    async def close(pair):
        _, writer, secure = pair
        if secure:
            with suppress(OSError, TimeoutError):
                await asyncio.wait_for(secure.finish(), 5)
        with suppress(OSError, TimeoutError):
            writer.close()
            await asyncio.wait_for(writer.wait_closed(), 5)

    def usage():
        state = memory(child)
        state['fds'] = len(os.listdir(f'/proc/{child.pid}/fd'))
        return state

    def headroom():
        available = next(int(s.split()[1]) for s in Path("/proc/meminfo").read_text().splitlines()
                         if s.startswith("MemAvailable:"))
        check(available >= 4 * 1024 * 1024, 'host has less than four GiB free, stopping test')

    async with plain_server, secure_server:
        with process(flags, lab.tls, lab.log, startup=60) as child, lab.client(args.mode, idle=1200) as proxy:
            kind = "bundled Go" if args.stock else "candidate"
            print("READY", kind, args.mode, args.users, "users per listener,",
                  percentage, "% plain inner data, bytes per transfer", size, usage(), flush=True)
            t0 = time.monotonic()
            try:
                for start in range(0, args.active, args.workers):
                    headroom()
                    count = min(args.active-start, args.workers)
                    await asyncio.wait_for(asyncio.gather(
                        *(open_one(proxy, start+i) for i in range(count))), 30)
                    if len(sessions) % 512 < count or len(sessions) == args.active:
                        print("OPEN", len(sessions), "sessions", round(time.monotonic() - t0, 3),
                              "seconds", usage(), flush=True)
                for _ in range(1, args.rounds):
                    for start in range(0, args.active, args.workers):
                        await asyncio.wait_for(asyncio.gather(
                            *(transfer(s) for s in sessions[start:start+args.workers])), 30)
                print("PASS", len(sessions), "live Vision sessions,", args.rounds, "round trips",
                      usage(), flush=True)
            finally:
                for start in range(0, len(sessions), 128):
                    await asyncio.gather(*(close(s) for s in sessions[start:start+128]))
        check(child.returncode == 0, "server did not stop gracefully")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--reference", type=Path, default=os.environ.get("XRAY_REFERENCE", "xray"))
    parser.add_argument("--active", type=int, default=128)
    parser.add_argument("--users", type=int, default=1, help="roster on each listener, one account is active")
    parser.add_argument("--rounds", type=int, default=2)
    parser.add_argument("--size", type=int, default=4096, help="random bytes per round in each direction")
    parser.add_argument("--workers", type=int, default=16)
    parser.add_argument("--mode", choices=["tls", "legacy", "reality"], default="tls")
    mix = parser.add_mutually_exclusive_group()
    mix.add_argument("--plain", action="store_true", help="use a plaintext inner echo protocol")
    mix.add_argument("--plain-percent", type=int, default=0, help="percentage of sessions with plaintext inner data")
    parser.add_argument("--stock", action="store_true", help="measure the Go server with the same Go client")
    args = parser.parse_args()
    if sys.version_info < (3, 11):
        parser.error("Python 3.11+ is required")
    if not (1 <= args.active <= 26000 and 1 <= args.workers <= 128 and 1 <= args.users <= 100000):
        parser.error("Choose 1–26000 sessions, 1–128 workers and 1–100000 registered users")
    if not (0 <= args.plain_percent <= 100 and 2 <= args.rounds <= 50 and 1 <= args.size <= 65536):
        parser.error("Choose 0–100 percent, 2–50 rounds and 1–65536 bytes")
    if resource.getrlimit(resource.RLIMIT_NOFILE)[0] < args.active * (4 if args.mode == "legacy" else 2) + 128:
        parser.error("Increase the process file descriptor limit or reduce --active")
    if args.active > 512 and {name for _, name in socket.if_nameindex()} != {'lo'}:
        parser.error("Use a private network namespace with only loopback for larger tests")
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as path, ExitStack() as stack:
        asyncio.run(test(Lab(Path(path), args, stack)))


if __name__ == "__main__":
    main()
