#!/usr/bin/env python3
"""Install or roll back one Remnawave Node using an image pin and a read-only bind.

Python 3.10+ and local Docker Compose. No panel token is needed.
Run this copy with python3 -I -B as root, from a trusted checkout.
"""
import argparse
import fcntl
import getpass
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import select
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time

TAG = "server-v0.1.6-rc.1"
SHA = "8a97cf002f7c23e375968240ccddb6bf36f230f8746db189078b8dbda25223b6"
URL = f"https://github.com/Makhkets/xray-rust/releases/download/{TAG}/xray-rust-server-linux-amd64"
PROJECT = Path("/opt/remnanode")
STORE = Path("/opt/xray-rust")
SERVICE = "remnanode"
BIND = "/usr/local/bin/xray"
COMPAT = "/usr/local/bin/xray-compat"
HELPER_PATH = "XRAY_SERVER_COMPAT_XRAY"
HELPER_SHA = "XRAY_SERVER_COMPAT_SHA256"
STOCK_346 = "e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d"
STOCK_344 = "cc4b84d3069569f297a61f04b914f2bb37e9d202fd7b84cb50def1fc30fd40e1"
STOCK_341 = "64d46afb80adea1bf97a0d467e83f4a9ac1ebd0995891e84bca3f1a1d1affb1d"
# Multi-arch index and corresponding Linux amd64 manifest.
NODE_346 = "b39d118e07e31cff2e2396f8d635aebddc10d05057938f09eb6e7a398c55ae59"
IMAGES = {
    NODE_346: STOCK_346,
    "3d5fde656a36920f53c5c080f2dc821df8318f453803b07c4e5242752a549d69": STOCK_346,
    "dada5476e1f5a48cd72cc1f3e587c698e4ff9c9d2285e0d9884a68d74d967229": STOCK_346,
    "8f5a41708dfa86acc2561a520c9b40e2ff30812a16c28cf6bba6c365ca0f7d65": STOCK_346,
    "8185ac6fc87319cfe8c72de8756476f37140b6cfbb4426f313876c30b818f015": STOCK_344,
    "19ca38195f699f59c0e5978489a18173234aca4b1bd29bab495b16e9d6423f70": STOCK_344,
    "793f4ac52289f680ea2b12be8047e93f68b710c22ca93b52b9448a6fef7eaaa6": STOCK_341,
    "b45a7003bd28b1fa0473455eb2025f9bc3e0f5939387f09ce3774d0d6c87751c": STOCK_341,
    "c6e9c0851ac725b75a26bdc5b6208980a49ae65a7d605ab96a5ad1732ea4df1f": STOCK_341,
    "0cdf386dd49f360fc885bb34bde21132e478e40f0deac62d616086ec0fa9257e": STOCK_341,
}
DUAL = "XRAY_SERVER_DUAL_PORTS"
NOFILE = "XRAY_SERVER_NOFILE_SOFT"
PENDING = "XRAY_SERVER_MAX_HANDSHAKES"
CONTROL = (DUAL, NOFILE, PENDING, "XRAY_SERVER_REALITY_TARGETS", "XRAY_SERVER_LEGACY_CERT_NAME",
           "XRAY_SERVER_LEGACY_IPV4", "XRAY_SERVER_MAX_SESSIONS", "XRAY_SERVER_LOCAL_TLS_SESSIONS")
FILES = ("compose.yaml", "compose.yml", "docker-compose.yml", "docker-compose.yaml")


class Stop(Exception):
    pass


def require(ok, message):
    if not ok:
        raise Stop(message)


def say(*args):
    print(*args, flush=True)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def encode(obj):
    return (json.dumps(obj, sort_keys=True, separators=(",", ":")) + "\n").encode()


def digest(path):
    h = hashlib.sha256()
    with open(path, "rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def secure(path, directory=False, private=False):
    mode = path.lstat()
    regular = stat.S_ISDIR(mode.st_mode) if directory else stat.S_ISREG(mode.st_mode)
    require(regular and path == path.resolve() and mode.st_uid == 0
            and not mode.st_mode & (0o077 if private else 0o022), "Unsafe owner, mode or symlink")
    return path


def write_new(path, data, mode=0o600):
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    with os.fdopen(os.open(path, flags, mode), "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def docker(*args, data=b"", cwd=None, timeout=35):
    # Hide Docker stderr and Compose output. Both may contain credentials.
    result = subprocess.run(["docker", *args], input=data, capture_output=True,
                            timeout=timeout, cwd=cwd)
    require(result.returncode == 0, "Docker command failed (" + args[0] + ")")
    return result.stdout


def inspect(*args):
    objects = json.loads(docker(*args))
    require(len(objects) == 1, "Ambiguous Docker resource")
    return objects[0]


def compose(*args, data=b"", timeout=35):
    return docker("compose", *args, data=data, cwd=PROJECT, timeout=timeout)


def config(*args, data=b""):
    return json.loads(compose(*args, "config", "--format", "json", data=data))


def names():
    secure(PROJECT, directory=True)
    found = [PROJECT / f for f in FILES if os.path.lexists(PROJECT / f)]
    require(len(found) == 1, "Expected exactly one Compose file in /opt/remnanode")
    base = secure(found[0])
    override = base.with_name(base.stem + ".override" + base.suffix)
    for filename in FILES:
        path = PROJECT / filename
        path = path.with_name(path.stem + ".override" + path.suffix)
        require(path == override or not os.path.lexists(path), "Another Compose override exists")
    return base, override


def init(args):
    require(not os.path.lexists(PROJECT), "New node needs an unused /opt/remnanode")
    require(1 <= args.node_port <= 65535, "Invalid Node API port")
    require(args.panel_only, "Restrict the API port to the panel first, then pass --panel-only")
    require(SERVICE not in docker("ps", "-a", "--format", "{{.Names}}").decode().splitlines(),
            "Container already exists")
    if args.secret_file:
        secret = secure(args.secret_file.absolute(), private=True).read_text().strip()
    else:
        require(sys.stdin.isatty(), "Use a terminal or a private --secret-file")
        secret = getpass.getpass("SECRET_KEY from the node wizard (hidden): ").strip()
    require(re.fullmatch(r"[a-zA-Z0-9._+/=-]{24,131072}", secret), "Expected raw SECRET_KEY, without quotes")
    image = "ghcr.io/remnawave/node@sha256:" + NODE_346
    docker("pull", image, timeout=300)
    # Bootstrap vanilla first. A healthy Go baseline is required for a trial.
    service = dict(image=image, container_name=SERVICE, hostname=SERVICE, restart="always",
                   network_mode="host", env_file=[".env"],
                   ulimits={"nofile": {"soft": 1048576, "hard": 1048576}})
    if args.certs:
        certs = secure(args.certs.absolute(), directory=True)
        require(certs not in (Path("/"), Path("/etc"), Path("/root"))
                and re.fullmatch(r"/[a-zA-Z0-9._/-]+", str(certs)), "Use a dedicated certificate directory")
        service["volumes"] = [dict(type="bind", source=str(certs), target="/opt/remnanode/certs",
                                   read_only=True, bind={"create_host_path": False})]
    PROJECT.mkdir(mode=0o700)
    write_new(PROJECT / ".env", f"NODE_PORT={args.node_port}\nSECRET_KEY={secret}\n".encode())
    write_new(PROJECT / "docker-compose.yml", encode({"services": {SERVICE: service}}))
    assert_service(config()["services"][SERVICE])
    compose("up", "-d", "--no-build", "--pull", "never", SERVICE, timeout=90)
    say("Stock node started. Verify panel, listeners and traffic before running plan.")


def assert_service(svc):
    env = svc.get("environment", {})
    require(svc.get("container_name") == SERVICE and svc.get("network_mode") == "host"
            and svc.get("restart") in ("always", "unless-stopped"), "Unsupported service settings")
    require(env.get("SECRET_KEY") and str(env.get("NODE_PORT", "")).isdigit(), "Node environment incomplete")
    require(not (svc.get("entrypoint") or svc.get("command") or svc.get("build")
                 or svc.get("privileged") or env.get("CUSTOM_CORE_URL")), "Custom command, image or loader")
    require(not set((*CONTROL, HELPER_PATH, HELPER_SHA)).intersection(env), "Base Compose already sets server overrides")
    require(all(v["target"] != COMPAT for v in svc.get("volumes", [])), "Helper mount already exists")


def image_pin(image, info):
    require(re.fullmatch(r"(?:ghcr.io/)?remnawave/node(?::[A-Za-z0-9_.-]+|@sha256:[0-9a-f]{64})?", image),
            "Expected a Remnawave Node image")
    require(info["Architecture"] == "amd64" and info["Os"] == "linux", "Expected Linux amd64")
    for item in info.get("RepoDigests") or ():
        repo, _, key = item.partition("@sha256:")
        if repo in ("remnawave/node", "ghcr.io/remnawave/node") and key in IMAGES:
            return item, IMAGES[key]
    raise Stop("Node image is outside the tested matrix")


def state():
    base, override = names()
    env = PROJECT / ".env"
    if os.path.lexists(env):
        secure(env)
        if env.stat().st_mode & 0o077:
            say("WARNING restrict the node environment file to its owner")
    cfg = config("-f", base.name)
    require(cfg.get("name") == SERVICE and list(cfg["services"]) == [SERVICE],
            "Expected a single remnanode service")
    svc = cfg["services"][SERVICE]
    assert_service(svc)
    image = inspect("image", "inspect", svc["image"])
    pin, stock = image_pin(svc["image"], image)
    require(inspect("image", "inspect", pin)["Id"] == image["Id"], "Image pin drift")
    guard = sha(encode([cfg, image["Id"], digest(base), digest(env) if env.exists() else None]))
    return base, override, cfg, image, pin, stock, guard


def mounts(svc):
    return [v for v in svc.get("volumes", []) if v["target"] == BIND]


def make_overlay(pin, core, settings, compat=None):
    require(re.fullmatch("[a-f0-9]{64}", core), "Invalid binary digest")
    source = str(STORE / core / "xray-rust-server")
    svc = dict(image=pin, volumes=[dict(type="bind", source=source, target=BIND, read_only=True,
                                        bind={"create_host_path": False})])
    if settings:
        require(set(settings) <= set(CONTROL) and all(
            isinstance(v, str) and 0 < len(v) <= 16384 and not any(ch in v for ch in "$\n\r\0")
            for v in settings.values()), "Invalid server settings")
        if NOFILE in settings:
            floor = settings[NOFILE]
            require(re.fullmatch(r"[0-9]{6,7}", floor) and 133120 <= int(floor) <= 1048576,
                    "Invalid XRAY_SERVER_NOFILE_SOFT")
        if PENDING in settings:
            count = settings[PENDING]
            require(re.fullmatch(r"[0-9]{4,5}", count) and 1024 <= int(count) <= 16384,
                    "Invalid XRAY_SERVER_MAX_HANDSHAKES")
        svc["environment"] = settings.copy()
    if compat:
        require(re.fullmatch(r"[a-f0-9]{64}", compat) and compat != core, "Invalid helper digest")
        svc.setdefault("environment", {}).update({HELPER_PATH: COMPAT, HELPER_SHA: compat})
        svc["volumes"].append(dict(type="bind", source=str(STORE / core / "xray-stock"), target=COMPAT,
                                   read_only=True, bind={"create_host_path": False}))
    return {"services": {SERVICE: svc}}


def check_diff(original, updated, overlay):
    expected = json.loads(encode(original))
    updated = json.loads(encode(updated))
    svc = expected["services"][SERVICE]
    patch = overlay["services"][SERVICE]
    svc["image"] = patch["image"]
    svc["environment"].update(patch.get("environment", {}))
    vols = [v for v in svc.get("volumes", []) if v["target"] != BIND]
    for wanted in patch["volumes"]:
        change = [v for v in updated["services"][SERVICE].get("volumes", []) if v["target"] == wanted["target"]]
        require(len(change) == 1 and change[0].get("type") == "bind" and change[0].get("read_only")
                and change[0].get("source") == wanted["source"]
                and not change[0].get("bind", {}).get("create_host_path"), "Read-only bind drift")
        vols.extend(change)
    svc["volumes"] = vols
    for tree in (expected, updated):
        tree["services"][SERVICE]["volumes"].sort(key=lambda target: target["target"])
    require(expected == updated, "Unrelated Compose changes")


def check_running(base, svc, info, image):
    labels = info["Config"]["Labels"]
    require(labels.get("com.docker.compose.project") == SERVICE
            and labels.get("com.docker.compose.service") == SERVICE
            and labels.get("com.docker.compose.project.config_files") == str(base), "Unexpected Compose labels")
    conf, host = info["Config"], info["HostConfig"]
    require(info["Image"] == image["Id"] and conf["Image"] == svc["image"], "Running image drift")
    require(host["NetworkMode"] == "host" and host["RestartPolicy"]["Name"] == svc["restart"],
            "Network or restart drift")
    current = dict(line.split("=", 1) for line in conf["Env"])
    expected = dict(line.split("=", 1) for line in image["Config"].get("Env") or ())
    expected.update(svc["environment"])
    require(current == expected, "Running environment differs from the Compose files")
    require(all(conf.get(k) == image["Config"].get(k) for k in ("Cmd", "Entrypoint")), "Command drift")
    volumes = sorted((v["target"], v["source"], bool(v.get("read_only"))) for v in svc.get("volumes", [])
                     if v["type"] == "bind")
    live = sorted((v["Destination"], v["Source"], not v["RW"]) for v in info["Mounts"])
    require(len(volumes) == len(svc.get("volumes", [])) and volumes == live, "Mount drift")
    service_hash = compose("-f", base.name, "config", "--hash", SERVICE).decode().split()[-1]
    if labels.get("com.docker.compose.config-hash") != service_hash:
        # Some Compose v2 builds hash the non-normalised service model.
        # Fail closed on any field outside the explicit comparison below.
        fields = {"image", "environment", "network_mode", "container_name", "restart", "volumes",
                  "cap_add", "hostname", "command", "entrypoint", "logging", "ulimits", "mem_limit",
                  "memswap_limit"}
        require(set(svc) <= fields, "Unverifiable service hash and extra fields")
        caps = lambda keys: sorted(k.removeprefix("CAP_") for k in keys or ())
        require(caps(svc.get("cap_add")) == caps(host["CapAdd"]) and not host["Privileged"]
                and not host["CapDrop"] and not host.get("SecurityOpt"), "Privilege drift")
        require(conf.get("Hostname") == svc.get("hostname", SERVICE), "Hostname drift")
        require(host.get("Memory", 0) == int(svc.get("mem_limit", 0))
                and host.get("MemorySwap", 0) == int(svc.get("memswap_limit", 0)), "Memory limit drift")
        limits = {u["Name"]: {"soft": u["Soft"], "hard": u["Hard"]} for u in host.get("Ulimits") or []}
        require(limits == svc.get("ulimits", {}), "Resource limit drift")
        if "logging" in svc:
            log = svc["logging"]
            require(host["LogConfig"]["Type"] == (log.get("driver") or docker("info", "--format", "{{.LoggingDriver}}").decode().strip())
                    and host["LogConfig"]["Config"] == log.get("options", {}), "Logging drift")


def owned_sockets(binary, transport, ports=None):
    require(transport in ("tcp", "udp"), "Unknown transport")
    option = "-ltnpe" if transport == "tcp" else "-lunpe"
    data = subprocess.run(["ss", "-H", option], check=True, capture_output=True, timeout=20).stdout
    owners = {}
    for line in data.decode().splitlines():
        addr = line.split()[3]
        if ports is not None and addr.rsplit(":", 1)[-1] not in ports:
            continue
        for item in re.findall(r"pid=(\d+)", line):
            try:
                if os.path.samefile(binary, f"/proc/{int(item)}/exe"):
                    if addr.startswith("*:"):
                        require("v6only:0" in line, "Cannot verify dual-stack wildcard")
                    owners.setdefault(item, []).append(addr)
            except FileNotFoundError:
                continue
    return owners


def extra_ports(cfg):
    entries = cfg.get("inbounds", [])
    require(isinstance(entries, list) and all(isinstance(item, dict) for item in entries),
            "Expected an inbound list")
    added = {}
    for item in entries:
        protocol = item.get("protocol")
        if protocol in ("tunnel", "vless"):
            continue
        require(protocol in ("shadowsocks", "hysteria") and protocol not in added,
                "Only one SS2022 and one Hysteria 2 listener can be delegated")
        port = item.get("port")
        require(type(port) is int and 1 <= port <= 65535
                and sum(other.get("port") == port for other in entries) == 1, "Use distinct helper ports")
        added[protocol] = str(port)
    require(added and any(item.get("protocol") == "vless" for item in entries),
            "Mixed mode requires VLESS and a second protocol")
    return added


def helper_plan(data, profile, expected):
    require(expected == data["stock"] and expected != SHA, "Previous executable does not match helper pin")
    ports = extra_ports(profile)
    pid = str(data["pid"])
    udp = owned_sockets(f"/proc/{pid}/exe", "udp", set(ports.values()))
    require(set(udp) == {pid} and sorted(a.rsplit(":", 1)[1] for a in udp[pid]) == sorted(ports.values()),
            "Missing UDP listener on the previous executable")
    tcp = [a for a in data["listeners"] if a.rsplit(":", 1)[1] == ports.get("shadowsocks")]
    require(len(tcp) == int("shadowsocks" in ports) and len(data["listeners"]) > len(tcp),
            "TCP port split differs from the profile")
    return dict(sha=expected, tcp=tcp, udp=sorted(udp[pid]))


def check_helper(pid, parent, helper):
    binary = f"/proc/{pid}/root{COMPAT}"
    ports = {addr.rsplit(":", 1)[1] for addr in helper["udp"]}
    udp = owned_sockets(binary, "udp", ports)
    require(len(udp) == 1, "Missing helper UDP process")
    child, addrs = next(iter(udp.items()))
    require(sorted(addrs) == helper["udp"], "Helper UDP listener drift")
    require(digest(f"/proc/{child}/exe") == helper["sha"], "Helper checksum mismatch")
    status = Path(f"/proc/{child}/status").read_text()
    require(re.search(rf"^PPid:\s+{int(parent)}$", status, re.MULTILINE), "Unexpected helper supervisor")
    tcp = owned_sockets(binary, "tcp")
    require(set(tcp) <= {child} and sorted(tcp.get(child, [])) == helper["tcp"], "Helper TCP listener drift")
    return helper["tcp"]


def sockets(info, required=None, expected=None, helper=None):
    pid = info["State"]["Pid"]
    require(info["State"]["Running"], "Node not running")
    if info["State"]["OOMKilled"]:
        require(not expected, "Container has been out of memory since trial")
        say("WARNING historical OOM flag, check cgroup events and memory headroom before trial")
    binary = f"/proc/{pid}/root{BIND}"
    link = docker("exec", SERVICE, "readlink", "/usr/local/bin/rw-core").decode().strip()
    require(link == BIND, "Unexpected active loader path")
    owner = owned_sockets(binary, "tcp")
    require(len(owner) == 1, "Expected a single core with TCP listeners")
    core, listeners = next(iter(owner.items()))
    if helper:
        if expected == SHA:
            listeners = listeners + check_helper(pid, core, helper)
        else:
            ports = {addr.rsplit(":", 1)[1] for addr in helper["udp"]}
            udp = owned_sockets(binary, "udp", ports)
            require(set(udp) == {core} and sorted(udp[core]) == helper["udp"], "Previous UDP listener drift")
    if required:
        require(sorted(listeners) == required, "Listener drift")
    current = digest(f"/proc/{core}/exe")
    if expected:
        require(current == expected, "Running core checksum mismatch")
    return current, sorted(listeners), core


def preserve_families(settings, listeners):
    settings = settings.copy()
    require(DUAL not in settings, "Dual-stack ports are inferred from the running node")
    ports = sorted(int(addr.split(":")[1]) for addr in listeners if addr.startswith("*:"))
    if ports:
        settings[DUAL] = ",".join(str(port) for port in ports)
    return settings


def preview(previous=None):
    base, override, cfg, image, pin, stock, guard = state()
    require(not os.path.lexists(override) and config() == cfg, "Existing override or default project drift")
    info = inspect("inspect", SERVICE)
    svc = cfg["services"][SERVICE]
    check_running(base, svc, info, image)
    current, listeners, pid = sockets(info)
    mounted = mounts(svc)
    if mounted:
        require(len(mounted) == 1 and current == previous and mounted[0]["type"] == "bind",
                "Existing core bind requires --previous-sha256 after independent verification")
        require(digest(secure(Path(mounted[0]["source"]))) == previous, "Previous mount does not match process")
    else:
        require(current == stock and previous is None, "Unexpected stock core")
    require(current != SHA, "This core is already running")
    say("BASE", current, "PORTS", ",".join(sorted(set(x.rsplit(":", 1)[-1] for x in listeners))))
    return dict(id=info["Id"], pid=pid, image=image["Id"], stock=current, pin=pin, original=guard,
                listeners=listeners, previous=previous, core=SHA, base=base.name)


def check_bundle(data):
    folder = secure(STORE / SHA, directory=True, private=True)
    file = secure(folder / "xray-rust-server")
    require(file.stat().st_mode & 0o111 and digest(file) == SHA, "Release checksum or mode mismatch")
    require(digest(secure(folder / "xray-stock")) == data["stock"], "Recovery file drift")
    return file


def stage(data, source=None):
    target = STORE / SHA
    require(re.fullmatch("[a-f0-9]{64}", SHA), "Missing server checksum")
    if os.path.lexists(target):
        return check_bundle(data)
    require(shutil.disk_usage(STORE).free >= 256 * 1024**2, "Less than 256 MiB available")
    temp = Path(tempfile.mkdtemp(dir=STORE, prefix=".stage-"))
    try:
        binary = temp / "xray-rust-server"
        if source:
            require(source.is_file(), "Local binary not found")
            shutil.copyfile(source, binary)
        else:
            subprocess.run(["curl", "-qfsSL", "--proto", "=https", "--proto-redir", "=https",
                            "--max-time", "180", "--retry", "2", "--max-filesize", "134217728",
                            "--output", str(binary), URL], timeout=580, check=True, capture_output=True)
        require(digest(binary) == SHA, "Release checksum mismatch")
        binary.chmod(0o755)
        current = docker("exec", SERVICE, "cat", BIND, timeout=60)
        require(sha(current) == data["stock"], "Stock binary changed")
        write_new(temp / "xray-stock", current, 0o700)
        write_new(temp / "remnanode.py", Path(__file__).read_bytes())
        temp.rename(target)
    finally:
        if temp.exists():
            shutil.rmtree(temp)
    return check_bundle(data)


def check_limits(line):
    match = re.fullmatch(rb"NOFILE ([0-9]+) ([0-9]+) ([0-9]+) ([0-9]+) ([0-9]+)", line.strip())
    require(match, "Unknown limits response")
    inherited, effective, hard, sessions, local = map(int, match.groups())
    require(0 < inherited <= effective <= hard and 256 <= local <= sessions <= 196608,
            "Invalid server limits")
    require(effective >= 4 * sessions + 2048,
            "Low NOFILE in candidate container. Review XRAY_SERVER_NOFILE_SOFT and hard limit.")
    say("NOFILE", inherited, "to", effective, "hard", hard, "sessions", sessions)


def test_image(data, settings, test_config=None):
    binary = check_bundle(data)
    entrypoint = "/usr/local/bin/check-core" if data.get("helper") else "/tmp/check-core"
    cmd = ["run", "--rm", "--pull", "never", "--network", "none", "--read-only",
           "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", "128",
           "--memory", "384m", "--cpus", "1", "--volumes-from", SERVICE + ":ro",
           "--mount", f"type=bind,source={binary},target={entrypoint},readonly"]
    if data.get("helper"):
        cmd += ["--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=16m,mode=1777",
                "--mount", f"type=bind,source={binary.parent / 'xray-stock'},target={COMPAT},readonly"]
    for entry in inspect("inspect", SERVICE)["HostConfig"].get("Ulimits") or []:
        if entry["Name"] == "nofile":
            cmd.extend(["--ulimit", f"nofile={entry['Soft']}:{entry['Hard']}"])
    for key, value in settings.items():
        cmd.extend(["-e", key + "=" + value])
    cmd.extend(["-i", "--entrypoint", entrypoint, data["pin"]])
    version = docker(*cmd, "version").decode().splitlines()[0]
    require(version.startswith("Xray-Rust-Server " + TAG.split("server-v")[1].split("-")[0] + " "),
            "Unexpected version")
    say("CANDIDATE", version)
    say(docker(*cmd, "platform").decode().strip())
    try:
        limits = docker(*cmd, "limits")
    except Stop as exc:
        raise Stop("Candidate limits check failed. Review NOFILE and session limits.") from exc
    check_limits(limits)
    if test_config is not None:
        payload = secure(test_config.absolute(), private=True).read_bytes()
        reply = docker(*cmd, "run", "-test", "-config", "stdin:", data=payload, timeout=90)
        require(b"Configuration OK." in reply, "Profile check failed")
        say("Profile accepted in isolated container")
    else:
        say("No profile supplied. Verify every active inbound and route before trial.")


def review(data, overlay):
    base, override, cfg, image, _, _, guard = state()
    require(data["original"] == guard and data["image"] == image["Id"], "Base definition changed")
    combined = config("-f", base.name, "-f", "-", data=encode(overlay))
    check_diff(cfg, combined, overlay)
    return base, override, combined


def plan(args):
    data = preview(args.previous_sha256)
    require(not os.path.lexists(STORE / "active.json"), "Review previous trial first")
    settings = {}
    if args.settings:
        settings = json.loads(secure(args.settings.absolute(), private=True).read_text())
        require(isinstance(settings, dict), "Expected an environment object")
    if args.compat_sha256 is not None:
        require(args.test_config, "Mixed mode requires a complete managed --test-config")
        cfg = json.loads(secure(args.test_config.absolute(), private=True).read_bytes())
        data["helper"] = helper_plan(data, cfg, args.compat_sha256)
    extra = data.get("helper", {}).get("tcp", [])
    settings = preserve_families(settings, [s for s in data["listeners"] if s not in extra])
    overlay = make_overlay(data["pin"], SHA, settings, args.compat_sha256)
    base, _, _ = review(data, overlay)
    stage(data, args.binary)
    test_image(data, overlay["services"][SERVICE].get("environment", {}), args.test_config)
    require({k: v for k, v in data.items() if k != "helper"} == preview(args.previous_sha256),
            "Node changed during preparation")
    data.update(overlay=overlay, created=int(time.time()), tool=digest(Path(__file__)))
    token = sha(encode(data))
    folder = STORE / "snapshots"
    folder.mkdir(mode=0o700, exist_ok=True)
    secure(folder, directory=True, private=True)
    snap = folder / token
    snap.mkdir(mode=0o700)
    write_new(snap / base.name, base.read_bytes())
    write_new(snap / "plan.json", encode(data))
    say("SNAPSHOT", snap)
    say("PLAN", token)
    say("Use trial --expect with the PLAN value within 30 minutes. Existing sessions will disconnect.")


def read_plan(token):
    require(re.fullmatch("[a-f0-9]{64}", token), "Invalid plan ID")
    snap = secure(STORE / "snapshots" / token, directory=True, private=True)
    raw = secure(snap / "plan.json", private=True).read_bytes()
    require(sha(raw) == token, "Plan changed")
    data = json.loads(raw)
    require(data["core"] == SHA and data["tool"] == digest(Path(__file__)),
            "Use the same installer revision as the plan")
    return data, snap


def check_overlay(data, override):
    require(secure(override, private=True).read_bytes() == encode(data["overlay"]),
            "Override changed, refusing to remove it")


def recreate():
    compose("up", "-d", "--force-recreate", "--no-deps", "--pull", "never", "--no-build",
            SERVICE, timeout=95)


def active(data, combined):
    info = inspect("inspect", SERVICE)
    require(info["Image"] == data["image"] and not info["RestartCount"], "Image drift or container restart")
    bind = [m for m in info["Mounts"] if m["Destination"] == BIND]
    require(len(bind) == 1 and not bind[0]["RW"] and bind[0]["Source"] == str(STORE / SHA / "xray-rust-server"),
            "Missing read-only core bind")
    if data.get("helper"):
        extra = [m for m in info["Mounts"] if m["Destination"] == COMPAT]
        require(len(extra) == 1 and not extra[0]["RW"] and extra[0]["Source"] == str(STORE / SHA / "xray-stock"),
                "Missing read-only helper bind")
    current = dict(line.split("=", 1) for line in info["Config"]["Env"])
    desired = combined["services"][SERVICE]["environment"]
    require(all(current.get(k) == v for k, v in desired.items()), "Environment drift")
    return info


def verify(data):
    _, override, combined = review(data, data["overlay"])
    check_overlay(data, override)
    check_bundle(data)
    require(config() == combined, "Default Compose command ignores or changes the override")
    return sockets(active(data, combined), data["listeners"], SHA, data.get("helper"))[2]


def restore(data, deployed=True):
    for sig in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, signal.SIG_IGN)
    base, override, cfg, image, _, _, guard = state()
    require(data["original"] == guard and data["image"] == image["Id"], "Original image or definition drift")
    check_overlay(data, override)
    if data["previous"]:
        require(digest(secure(Path(mounts(cfg["services"][SERVICE])[0]["source"]))) == data["stock"],
                "Previous core changed")
    override.unlink()
    require(config() == cfg, "Recovery definition differs")
    if deployed:
        recreate()
        wait_listener(data, stock=True, limit=120)
    (STORE / "active.json").unlink()
    say("STOCK DEFINITION RESTORED. Confirm panel, version and traffic.")


def wait_listener(data, stock=False, limit=110):
    start = time.monotonic()
    while time.monotonic() - start < limit:
        info = inspect("inspect", SERVICE)
        require(info["Image"] == data["image"] and not info["RestartCount"]
                and info["State"]["Running"] and not info["State"]["OOMKilled"], "Container not healthy")
        try:
            return sockets(info, data["listeners"], data["stock"] if stock else SHA, data.get("helper"))[2]
        except Stop:
            if not stock:
                require(not select.select([sys.stdin], [], [], 0)[0], "Control channel closed before readiness")
            time.sleep(2)
    raise Stop("Missing listeners or wrong executable")


def confirm(data, until):
    pid = wait_listener(data)
    require(verify(data) == pid, "Wrong core")
    ready = time.monotonic()
    say("LISTENING VERIFIED", SHA)
    say("Test panel, all transports and external traffic. After 20 s enter KEEP and the full core hash.")
    while time.monotonic() < until:
        if select.select([sys.stdin], [], [], 5)[0]:
            line = sys.stdin.readline().strip()
            require(line == "KEEP " + SHA, "Cancelled or lost control channel")
            require(time.monotonic() - ready >= 20, "Early confirmation")
            require(time.monotonic() < until and verify(data) == pid, "Late confirmation or core restarted")
            return
        info = inspect("inspect", SERVICE)
        require(not info["RestartCount"] and info["State"]["Running"] and not info["State"]["OOMKilled"]
                and sockets(info, data["listeners"], SHA, data.get("helper"))[2] == pid, "Core restarted")
        say("TRIAL", int(time.monotonic() - ready), "s")
    raise Stop("Trial timed out")


def trial(token):
    data, snap = read_plan(token)
    require(0 <= time.time() - data["created"] < 1800, "Expired plan")
    require(not (snap / "started").exists(), "Plan has already been used")
    base = preview(data["previous"])
    require(all(v == data[k] for k, v in base.items()), "Preview no longer matches")
    require(not select.select([sys.stdin], [], [], 0)[0], "A live control channel is required")
    _, override, combined = review(data, data["overlay"])
    check_bundle(data)
    write_new(snap / "started", str(int(time.time())).encode())
    pointer = STORE / "active.json"
    write_new(pointer, encode({"token": token}))
    installed = deployed = kept = False

    def stop(signum, frame):
        raise Stop("Control channel interrupted")

    interrupts = (signal.SIGHUP, signal.SIGINT, signal.SIGTERM)
    for sig in interrupts:
        signal.signal(sig, stop)
    try:
        write_new(override, encode(data["overlay"]))
        installed = True
        require(config() == combined, "Default Compose command ignores or changes the override")
        require(not select.select([sys.stdin], [], [], 0)[0], "Lost control channel before trial")
        deployed = True
        recreate()
        say("CONTAINER READY. Waiting for the panel to start the core.")
        confirm(data, time.monotonic() + 360)
        write_new(snap / "accepted", str(int(time.time())).encode())
        kept = True
        say("KEPT", SHA)
    finally:
        if not kept:
            if installed:
                restore(data, deployed)
            elif not os.path.lexists(override):
                pointer.unlink()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    ops = parser.add_subparsers(dest="op", required=True)
    new = ops.add_parser("init", help="Create a new stock node only")
    new.add_argument("--node-port", type=int, required=True)
    new.add_argument("--secret-file", type=Path)
    new.add_argument("--panel-only", action="store_true", help="Confirm firewall restricts Node API to the panel")
    new.add_argument("--certs", type=Path, help="Mount a dedicated certificate folder read-only")
    for action in ("audit", "plan"):
        cmd = ops.add_parser(action)
        cmd.add_argument("--previous-sha256", help="Expected checksum of an existing local core bind")
        if action == "plan":
            cmd.add_argument("--compat-sha256", help="Delegate SS2022 and Hysteria 2 to this trusted Go checksum")
            cmd.add_argument("--binary", type=Path, help="Local copy of the exact pinned release artifact")
            cmd.add_argument("--test-config", type=Path, help="Private JSON in the node's runtime format")
            cmd.add_argument("--settings", type=Path, help="Private JSON object of server environment options")
    ops.add_parser("trial").add_argument("--expect", required=True)
    ops.add_parser("status")
    ops.add_parser("rollback")
    args = parser.parse_args()
    require(os.geteuid() == 0 and platform.system() == "Linux" and platform.machine() == "x86_64",
            "Run as root on the intended Linux amd64 node")
    require(not any(k.startswith(("COMPOSE_", "DOCKER_")) for k in os.environ),
            "Remove Compose or Docker environment overrides first")
    os.environ.clear()
    os.environ.update(PATH="/usr/sbin:/usr/bin:/sbin:/bin", HOME="/root", LANG="C.UTF-8",
                      DOCKER_HOST="unix:///var/run/docker.sock")
    os.umask(0o077)
    secure(Path("/opt"), directory=True)
    docker("compose", "version", "--short")
    if args.op == "audit":
        preview(args.previous_sha256)
        return
    STORE.mkdir(exist_ok=True, mode=0o700)
    secure(STORE, directory=True, private=True)
    with os.fdopen(os.open(STORE / ".lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600), "r+") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if args.op == "init":
            init(args)
        elif args.op == "plan":
            plan(args)
        elif args.op == "trial":
            trial(args.expect)
        else:
            token = json.loads(secure(STORE / "active.json", private=True).read_bytes())["token"]
            data, _ = read_plan(token)
            if args.op == "rollback":
                restore(data)
            else:
                say("ACTIVE", SHA, "pid", verify(data))


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print("STOP", error if isinstance(error, Stop) else type(error).__name__, file=sys.stderr)
        sys.exit(1)
