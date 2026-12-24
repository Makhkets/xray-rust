#!/usr/bin/env python3
"""Boot pinned XanMod kernels in diskless QEMU guests. Never install a host package."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess as sp
import sys
import sysconfig
import tempfile

HERE = Path(__file__).resolve().parent
LOCK = json.loads((HERE / "packages.json").read_text())
GO_SHA256 = "e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d"


def check(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def verify(path, expected):
    with path.open("rb") as source:
        actual = hashlib.file_digest(source, "sha256").hexdigest()
    check(actual == expected, f"wrong SHA-256 for {path.name}")


def package(cache, release, fetch):
    info = LOCK[release]
    deb = cache / f"linux-image-{release}.deb"
    if not deb.is_file() and fetch:
        cache.mkdir(parents=True, exist_ok=True)
        name = info["filename"]
        check(re.fullmatch(r"pool/main/l/linux-upstream/linux-image-[a-zA-Z0-9._~+-]+_amd64\.deb", name)
              and ".." not in name, "invalid package name")
        with tempfile.NamedTemporaryFile(dir=cache, delete=False) as out:
            part = Path(out.name)
        try:
            sp.run(["curl", "-q", "--proto", "=https", "--proto-redir", "=https", "-fsSL",
                    "--max-time", "300", "--retry", "2", "--max-filesize", "150000000",
                    "-o", part, "https://deb.xanmod.org/" + name], check=True)
            verify(part, info["sha256"])
            part.replace(deb)
        finally:
            part.unlink(missing_ok=True)
    verify(deb, info["sha256"])
    print("Verified", release, flush=True)
    return deb


def extract(deb, release, root):
    files = sp.check_output(["bsdtar", "-tf", deb], text=True).splitlines()
    data, = [name for name in files if name in ("data.tar.xz", "data.tar.zst", "data.tar.gz")]
    modules = f"./lib/modules/{release}/kernel/net/ipv4/"
    kernel = f"./boot/vmlinuz-{release}"
    with sp.Popen(["bsdtar", "-xOf", deb, data], stdout=sp.PIPE) as archive:
        sp.run(["bsdtar", "--no-same-owner", "--no-same-permissions", "-C", root, "-xf", "-",
                kernel, modules + "inet_diag.ko", modules + "tcp_diag.ko"], stdin=archive.stdout, check=True)
        archive.stdout.close()
        check(archive.wait() == 0, "package extraction failed")
    image = root / kernel
    verify(image, LOCK[release]["kernel"])
    image.rename(root.parent / image.name)


def copy(source, target, executable=False):
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, target)
    target.chmod(0o755 if executable else 0o644)


def libraries(executables, root):
    seen = set()
    for path in executables:
        with path.open("rb") as obj:
            magic = obj.read(4)
        if magic != b"\x7fELF":
            continue
        result = sp.run(["ldd", path], capture_output=True, text=True, env={"PATH": os.defpath, "LC_ALL": "C"})
        output = result.stdout + result.stderr
        if "not a dynamic executable" in output or "statically linked" in output:
            continue
        check(not result.returncode and "not found" not in output, f"unresolved dependencies for {path.name}")
        for line in output.splitlines():
            # A merged /usr may cause ldd to show both the PT_INTERP
            # name and its resolved path. The kernel opens the first one.
            for name in re.findall(r"(?:=>\s+|^\s*)(/\S+)(?=\s+(?:=>|\(0x))", line):
                if name in seen:
                    continue
                seen.add(name)
                check(".." not in Path(name).parts, "unexpected library path")
                copy(name, root / name.lstrip("/"), executable=True)


def populate(args, root):
    for subdir in ("bin", "etc", "tmp", "sys", "dev", "proc", "usr/bin", "app/sdk"):
        (root / subdir).mkdir(parents=True, exist_ok=True)
    (root / "etc/hosts").write_text("127.0.0.1 localhost\n::1 localhost\n")
    (root / "etc/nsswitch.conf").write_text("hosts: files\n")
    (root / "etc/passwd").write_text("nobody:x:65534:65534:nobody:/tmp:/bin/false\n")
    (root / "etc/openssl.cnf").write_text("[req]\ndistinguished_name=dn\n[dn]\n")
    for name in ("interop.py", "load.py", "vision-load.py", "sdk/check.cjs"):
        copy(HERE.parent / name, root / "app" / name)
    copy(HERE / "init", root / "init", executable=True)
    copy(HERE / "guest.py", root / "app/guest.py")
    check((args.sdk / "@remnawave/xtls-sdk/package.json").is_file(), "install the pinned SDK first")
    shutil.copytree(args.sdk, root / "app/node_modules", symlinks=True,
                    ignore=shutil.ignore_patterns(".bin", ".cache", ".npmrc", ".env*"))
    verify(args.reference, GO_SHA256)
    files = {"bin/busybox": args.busybox, "bin/xray": args.reference, "bin/core": args.binary,
             "usr/bin/python3": Path(sys.executable)}
    for binary in ("ss", "node", "openssl"):
        command = shutil.which(binary)
        check(command, "missing " + binary)
        files["usr/bin/" + binary] = Path(command)
    for dest, source in files.items():
        copy(source, root / dest, executable=True)
    stdlib = Path(sysconfig.get_path("stdlib"))
    target = root / "usr/lib" / f"python{sys.version_info.major}.{sys.version_info.minor}"
    exclude = {"test", "tests", "__pycache__", "ensurepip", "site-packages", "dist-packages",
               "idlelib", "tkinter", "turtledemo", "venv", "lib2to3"}
    extensions = []
    for path, folders, filenames in os.walk(stdlib):
        folders[:] = [f for f in folders if f not in exclude]
        for name in filenames:
            if not name.endswith((".py", ".so")) or name.startswith(("_tkinter.", "sitecustomize.")):
                continue
            src = Path(path) / name
            if src.is_symlink():
                continue
            copy(src, target / src.relative_to(stdlib))
            if name.endswith(".so"):
                extensions.append(src)
    libraries([*files.values(), *extensions], root)


def initramfs(root):
    # File access inside the guest must be independent of the builder's umask.
    paths = sorted(root.rglob("*"))
    for path in paths:
        if path.is_symlink():
            continue
        if path.is_dir():
            path.chmod(0o755)
        elif stat.S_ISREG(path.stat().st_mode):
            path.chmod(0o755 if path.stat().st_mode & 0o111 else 0o644)
        else:
            raise RuntimeError("unexpected device or named pipe")
    names = b"".join(os.fsencode(p.relative_to(root)) + b"\0" for p in paths)
    image = root.parent / "image.cpio.zst"
    with tempfile.TemporaryFile() as listing, image.open("wb") as stream:
        listing.write(names)
        listing.seek(0)
        with sp.Popen(["cpio", "--null", "--create", "--quiet", "--format=newc", "--owner=0:0"],
                      stdin=listing, stdout=sp.PIPE, cwd=root) as archive:
            sp.run(["zstd", "-q", "-T2", "-1", "-c"], stdin=archive.stdout, stdout=stream, check=True)
            archive.stdout.close()
            check(archive.wait() == 0, "initramfs failed")
    return image

def boot(args, image, release):
    kernel = image.parent / ("vmlinuz-" + release)
    print("Starting", release, args.accel, flush=True)
    command = [args.qemu, "-no-user-config", "-nodefaults", "-nic", "none",
               "-display", "none", "-monitor", "none", "-serial", "stdio", "-no-reboot",
               "-sandbox", "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny",
               "-machine", "q35", "-accel", args.accel, "-cpu", "host" if args.accel == "kvm" else "max",
               "-smp", "2", "-m", "6144", "-kernel", kernel, "-initrd", image, "-append",
               "quiet loglevel=3 console=ttyS0,115200 panic=1 oops=panic rdinit=/init"]
    try:
        result = sp.run(command, stdin=sp.DEVNULL, stdout=sp.PIPE, stderr=sp.STDOUT, timeout=args.timeout)
    except sp.TimeoutExpired as e:
        print((e.stdout or b"").decode("utf-8", "replace"), flush=True)
        raise
    text = result.stdout.decode("utf-8", "replace")
    print(text, flush=True)
    check(result.returncode == 0 and ("XANMOD-GUEST-PASS " + release) in text.splitlines(),
          f"guest failed for {release}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", type=Path, required=True, help="directory of pinned linux-image-*.deb files")
    parser.add_argument("--release", action="append", choices=LOCK, help="repeat to select versions")
    parser.add_argument("--fetch-only", action="store_true", help="download and verify packages without booting")
    parser.add_argument("--binary", type=Path)
    parser.add_argument("--sdk", type=Path, default=HERE.parent / "sdk/node_modules")
    parser.add_argument("--reference", type=Path, default=os.environ.get("XRAY_REFERENCE"))
    parser.add_argument("--busybox", type=Path, default=os.environ.get("XRAY_BUSYBOX", shutil.which("busybox")))
    parser.add_argument("--qemu", default=os.environ.get("XRAY_QEMU", "qemu-system-x86_64"))
    parser.add_argument("--accel", choices=("kvm", "tcg"), default="kvm")
    parser.add_argument("--timeout", type=int, default=360)
    args = parser.parse_args()
    os.umask(0o077)
    releases = dict.fromkeys(args.release or LOCK)
    if args.fetch_only:
        for release in releases:
            package(args.cache, release, True)
        return
    check(os.uname().machine == "x86_64", "requires Linux x86_64")
    check(args.binary and args.busybox and args.reference, "need --binary, --busybox and --reference")
    check(os.geteuid() != 0, "use an unprivileged build user")
    with tempfile.TemporaryDirectory() as work:
        root = Path(work) / "root"
        root.mkdir()
        for release in releases:
            extract(package(args.cache, release, False), release, root)
        populate(args, root)
        image = initramfs(root)
        for release in releases:
            boot(args, image, release)


if __name__ == "__main__":
    main()
