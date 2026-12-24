#!/usr/bin/env python3
"""Exercise large synthetic registries and active sessions entirely on loopback."""
import argparse
import asyncio
from contextlib import ExitStack, suppress
import json
import os
from pathlib import Path
import resource
import signal
import socket
import struct
import subprocess as sp
import sys
import tempfile
import time
import uuid

sys.dont_write_bytecode = True
from interop import Lab, LOCAL, NAME, HERE, check, process


async def echo(reader, writer):
    try:
        while chunk := await reader.read(16384):
            writer.write(chunk)
            await writer.drain()
    except OSError:
        pass
    finally:
        writer.close()


def sdk(lab, op):
    data = dict(socket=lab.api, op=op, users=lab.args.users, active=lab.args.active)
    sp.run(["node", HERE / "sdk" / "check.cjs"], input=json.dumps(data), text=True, timeout=60, check=True)


def memory(child):
    data = Path(f"/proc/{child.pid}/status").read_text()
    fields = {k: int(v.split()[0]) for k, v in (line.split(':', 1) for line in data.splitlines())
              if k in {"VmRSS", "VmHWM"}}
    return {k + "_MiB": round(v / 1024, 1) for k, v in fields.items()}


async def test(lab):
    args = lab.args
    entries = [dict(id=str(uuid.uuid4()), email=f"test{i}", level=0) for i in range(args.users)]
    cfg = lab.profile()
    for inbound in cfg["inbounds"][1:]:
        inbound["settings"]["clients"] = entries
    config = lab.save(cfg, 'load.json')
    flags = [lab.server, 'run', '-config', config, '--test-loopback']
    server = await asyncio.start_server(echo, LOCAL, 0, backlog=256)
    port = server.sockets[0].getsockname()[1]
    sessions = []
    limit = asyncio.Semaphore(args.workers)
    size = 4096
    started = time.monotonic()

    async def open_one(i):
        # Exercise a separate user per stream, including the legacy TLS path
        # through the REALITY listener. Real Vision frames run in interop.py.
        async with limit:
            reader, writer = await asyncio.open_connection(
                LOCAL, lab.tls if i % 2 == 0 else lab.reality,
                local_addr=("127.0.0.2", 0), ssl=lab.ctx, server_hostname=NAME,
                ssl_handshake_timeout=15)
            sessions.append((reader, writer))
            header = (b"\0" + uuid.UUID(entries[i]["id"]).bytes + b"\0\x01"
                      + struct.pack("!H", port) + b"\x01" + socket.inet_aton(LOCAL))
            data = os.urandom(size)
            writer.write(header + data)
            await writer.drain()
            check(await reader.readexactly(2 + size) == b"\0\0" + data, "wrong initial payload")

    async def transfer(pair):
        async with limit:
            reader, writer = pair
            data = os.urandom(size)
            writer.write(data)
            await writer.drain()
            check(await reader.readexactly(size) == data, "wrong repeated payload")

    async def close(writer):
        with suppress(OSError, TimeoutError):
            writer.close()
            await asyncio.wait_for(writer.wait_closed(), 5)

    async with server:
        with process(flags, lab.tls, lab.log, startup=60) as child:
            print("READY", args.users, "users on each listener", round(time.monotonic() - started, 3),
                  "seconds", memory(child), flush=True)
            t0 = time.monotonic()
            try:
                await asyncio.wait_for(asyncio.gather(*(open_one(i) for i in range(args.active))), 180)
                print("OPEN", len(sessions), "sessions", round(time.monotonic() - t0, 3),
                      "seconds", memory(child), flush=True)
                await asyncio.to_thread(sdk, lab, 'load')
                child.send_signal(signal.SIGHUP)
                await asyncio.wait_for(asyncio.gather(*(transfer(s) for s in sessions)), 120)
                await asyncio.to_thread(sdk, lab, 'load')
            finally:
                await asyncio.gather(*(close(w) for _, w in sessions))
            await asyncio.to_thread(sdk, lab, 'drained')
            print("PASS concurrent round trips, online attribution, exact resets, certificate reload and drain",
                  memory(child), flush=True)
        check(child.returncode == 0, "ungraceful exit")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--reference", type=Path, default=os.environ.get("XRAY_REFERENCE", "xray"))
    parser.add_argument("--users", type=int, default=10000)
    parser.add_argument("--active", type=int, default=128)
    parser.add_argument("--workers", type=int, default=16)
    args = parser.parse_args()
    if not (1 <= args.active <= min(4096, args.users) and args.users <= 100000 and 1 <= args.workers <= 128):
        parser.error("Choose 1–100000 users, up to 4096 active users, 1–128 workers")
    if resource.getrlimit(resource.RLIMIT_NOFILE)[0] < args.active * 4 + 128:
        parser.error("Increase the process file descriptor limit or reduce --active")
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as path, ExitStack() as stack:
        asyncio.run(test(Lab(Path(path), args, stack)))


if __name__ == "__main__":
    main()
