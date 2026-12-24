"""Offline bootstrap smoke test. Never contacts a Docker daemon."""
import contextlib
import importlib.util
import io
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
from unittest.mock import patch

root = Path(__file__).resolve().parent
path = root.parent / "tools" / "remnanode.py"
spec = importlib.util.spec_from_file_location("installer", path if path.exists() else root / "remnanode.py")
app = importlib.util.module_from_spec(spec)
spec.loader.exec_module(app)


def test():
    os.umask(0o077)
    assert os.geteuid() == 0 and not os.path.exists("/var/run/docker.sock")
    render = app.docker
    calls = []

    def offline(*args, **kwargs):
        calls.append(args[:2])
        if args[0] == "compose" and "config" in args:
            return render(*args, **kwargs)
        assert args[0] in ("ps", "pull") or args[:2] == ("compose", "up")
        return b""

    for cert in (True, False):
        with tempfile.TemporaryDirectory() as work, patch.object(app, "docker", side_effect=offline):
            directory = Path(work)
            app.PROJECT = directory / "remnanode"
            app.STORE = directory / "store"
            certificates = directory / "certs"
            certificates.mkdir(mode=0o700)
            fixture = directory / "fixture"
            example = "fixture_" * 9
            app.write_new(fixture, example.encode())
            args = SimpleNamespace(node_port=5050, secret_file=fixture, panel_only=True,
                                   certs=certificates if cert else None)
            stream = io.StringIO()
            with contextlib.redirect_stdout(stream):
                app.init(args)
            assert example not in stream.getvalue()
            base, override = app.names()
            assert not override.exists()
            original = app.config()
            svc = original["services"]["remnanode"]
            app.assert_service(svc)
            assert svc["environment"]["SECRET_KEY"] == example
            assert svc["environment"]["NODE_PORT"] == "5050"
            assert original.get("name") == "remnanode"
            assert svc.get("network_mode") == "host"
            assert bool(svc.get("volumes")) == cert
            assert "SECRET_KEY" not in base.read_text()
            overlay = app.make_overlay(svc["image"], "a" * 64, {app.DUAL: "443"})
            combined = app.config("-f", base.name, "-f", "-", data=app.encode(overlay))
            app.check_diff(original, combined, overlay)
            app.write_new(override, app.encode(overlay))
            assert app.config() == combined
            assert app.config("-f", base.name) == original
            assert app.config("-f", base.name)["services"]["remnanode"]["ulimits"]["nofile"]["soft"] == 1048576
            override.unlink()
            assert app.config() == original
            mixed = app.make_overlay(svc["image"], "a" * 64, {app.DUAL: "443"}, "b" * 64)
            combined = app.config("-f", base.name, "-f", "-", data=app.encode(mixed))
            app.check_diff(original, combined, mixed)
            app.write_new(override, app.encode(mixed))
            assert app.config() == combined
            assert app.config("-f", base.name) == original
            override.unlink()
            assert app.config() == original
    assert calls.count(("compose", "up")) == 2
    print("PASS Docker Compose config, init with/without certificates, overlay and rollback. No daemon.")


if __name__ == "__main__":
    test()
