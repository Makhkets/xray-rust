#!/usr/bin/env python3
"""Hold real Go Xray Vision sessions in a private network namespace. Requires Python 3.11+."""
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

sys.dont_write_bytecode = True
from interop import Lab, LOCAL, NAME, check, process
from load import echo, memory


async def test(lab):
    args = lab.args
    cfg = lab.profile()
    # Both servers get the same client, echo service, profile and traffic.
    # No control-plane connections affect this measurement.
    cfg.pop("api")
    cfg["inbounds"].pop(0)
    cfg["routing"]["rules"].pop(0)
    cfg["inbounds"][1]["streamSettings"]["realitySettings"]["serverNames"] = [NAME]
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(lab.cert, lab.key)
    server = await asyncio.start_server(echo, LOCAL, 0, ssl=None if args.plain else context, backlog=256)
    port = server.sockets[0].getsockname()[1]
    # The only legal target for either daemon is this ephemeral echo
    # service. Xray otherwise refuses server-side loopback destinations.
    cfg["outbounds"][0]["settings"] = dict(finalRules=[
        dict(action="allow", ip=["127.0.0.1/32"], network="tcp", port=port),
        dict(action="block", network="tcp,udp"),
    ])
    cfg["policy"]["levels"]["0"]["connIdle"] = 1200
    config = lab.save(cfg, 'vision-load.json')
    flags = [lab.xray if args.stock else lab.server, 'run', '-config', config]
    if not args.stock:
        flags.append('--test-loopback')
    sessions = []
    size = 4096

    async def open_one(proxy):
        reader, writer = await asyncio.open_connection(LOCAL, proxy)
        sessions.append((reader, writer))
        writer.write(b"\x05\x01\x00")
        await writer.drain()
        check(await reader.readexactly(2) == b"\x05\0", "SOCKS negotiation")
        writer.write(b"\x05\x01\0\x01\x7f\0\0\x01" + struct.pack("!H", port))
        await writer.drain()
        header = await reader.readexactly(4)
        check(header[:2] == b"\x05\0", "SOCKS connect")
        await reader.readexactly({1: 6, 4: 18}[header[3]])
        if not args.plain:
            await writer.start_tls(lab.ctx, server_hostname=NAME, ssl_handshake_timeout=15)
        await transfer((reader, writer))

    async def transfer(pair):
        reader, writer = pair
        data = os.urandom(size)
        writer.write(data)
        await writer.drain()
        check(await reader.readexactly(size) == data, "payload mismatch")

    async def close(writer):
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

    async with server:
        with process(flags, lab.tls, lab.log, startup=20) as child, lab.client(args.mode, idle=1200) as proxy:
            kind = "bundled Go" if args.stock else "candidate"
            print("READY", kind, args.mode, "plain" if args.plain else "TLS1.3", usage(), flush=True)
            t0 = time.monotonic()
            try:
                for start in range(0, args.active, args.workers):
                    headroom()
                    count = min(args.active-start, args.workers)
                    await asyncio.wait_for(asyncio.gather(*(open_one(proxy) for _ in range(count))), 30)
                    if len(sessions) % 512 < count or len(sessions) == args.active:
                        print("OPEN", len(sessions), "sessions", round(time.monotonic() - t0, 3),
                              "seconds", usage(), flush=True)
                for start in range(0, args.active, args.workers):
                    await asyncio.wait_for(asyncio.gather(
                        *(transfer(s) for s in sessions[start:start+args.workers])), 30)
                print("PASS", len(sessions), "live Vision sessions, two full round trips", usage(), flush=True)
            finally:
                for start in range(0, len(sessions), 128):
                    await asyncio.gather(*(close(w) for _, w in sessions[start:start+128]))
        check(child.returncode == 0, "server did not stop gracefully")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--reference", type=Path, default=os.environ.get("XRAY_REFERENCE", "xray"))
    parser.add_argument("--active", type=int, default=128)
    parser.add_argument("--workers", type=int, default=16)
    parser.add_argument("--mode", choices=["tls", "legacy", "reality"], default="tls")
    parser.add_argument("--plain", action="store_true", help="use a plaintext inner echo protocol")
    parser.add_argument("--stock", action="store_true", help="measure the Go server with the same Go client")
    args = parser.parse_args()
    if sys.version_info < (3, 11):
        parser.error("Python 3.11+ is required for StreamWriter.start_tls")
    if not (1 <= args.active <= 26000 and 1 <= args.workers <= 128):
        parser.error("Choose 1–26000 sessions and 1–128 workers")
    if resource.getrlimit(resource.RLIMIT_NOFILE)[0] < args.active * (4 if args.mode == "legacy" else 2) + 128:
        parser.error("Increase the process file descriptor limit or reduce --active")
    if args.active > 512 and {name for _, name in socket.if_nameindex()} != {'lo'}:
        parser.error("Use a private network namespace with only loopback for larger tests")
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as path, ExitStack() as stack:
        asyncio.run(test(Lab(Path(path), args, stack)))


if __name__ == "__main__":
    main()
