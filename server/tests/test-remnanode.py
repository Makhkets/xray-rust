"""Pure and temporary-directory tests. Never call the local Docker daemon."""
import contextlib
import copy
import importlib.util
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

root = Path(__file__).resolve().parent
path = root.parent / "tools" / "remnanode.py"
spec = importlib.util.spec_from_file_location("installer", path if path.exists() else root / "remnanode.py")
app = importlib.util.module_from_spec(spec)
spec.loader.exec_module(app)


class Installer(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.tmp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.store = self.tmp / "store"
        self.store.mkdir()
        self.project = self.tmp / "remnanode"
        stack.enter_context(patch.object(app, "STORE", self.store))
        stack.enter_context(patch.object(app, "PROJECT", self.project))
        stack.enter_context(patch.object(app, "SHA", "a" * 64))
        self.docker = stack.enter_context(patch.object(app, "docker", side_effect=AssertionError))
        self.stream = stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
        self.pin = "ghcr.io/remnawave/node@sha256:" + app.NODE_346
        self.svc = dict(container_name=app.SERVICE, network_mode="host", image="remnawave/node:3.4.6",
                        environment={"NODE_PORT": "2222", "SECRET_KEY": "fixture"}, restart="always",
                        volumes=[{"target": "/logs", "source": "/host/logs", "type": "bind"}])
        self.base = dict(name="remnanode", services={app.SERVICE: self.svc})
        self.overlay = app.make_overlay(self.pin, app.SHA, {"XRAY_SERVER_MAX_SESSIONS": "65536"})

    def merged(self):
        tree = copy.deepcopy(self.base)
        dest = tree["services"][app.SERVICE]
        overlay = self.overlay["services"][app.SERVICE]
        dest["environment"].update(overlay["environment"])
        dest["volumes"] = [dict(overlay["volumes"][0]), self.svc["volumes"][0].copy()]
        dest["image"] = self.pin
        return tree

    def test_process_nofile_setting(self):
        overlay = app.make_overlay(self.pin, app.SHA, {app.NOFILE: "524287"})
        service = overlay["services"][app.SERVICE]
        self.assertEqual(service["environment"], {app.NOFILE: "524287"})
        self.assertNotIn("ulimits", service)
        for value in ("133119", "1048577", "524288 ", "infinity", "٠١٣٣١٢٠", 524288):
            with self.assertRaises(app.Stop):
                app.make_overlay(self.pin, app.SHA, {app.NOFILE: value})

    def test_optional_handshake_limit(self):
        for value in ("1024", "8192", "16384"):
            result = app.make_overlay(self.pin, app.SHA, {app.PENDING: value})
            service, = result["services"].values()
            self.assertEqual(service["environment"], {app.PENDING: value})
        for value in ("1023", "16385", "+4096", "", " 1024", "8192\n", "4096.0"):
            with self.assertRaises(app.Stop):
                app.make_overlay(self.pin, app.SHA, {app.PENDING: value})

    def test_inherited_container_limits(self):
        app.check_limits(b"NOFILE 1024 524287 524288 65536 24576\n")
        app.check_limits(b"NOFILE 133120 133120 133120 32768 256")
        for bad in (b"", b"NOFILE 1024 1024 524288 32768 256", b"NOFILE 1024 133120 1024 32768 256",
                    b"NOFILE 524288 133120 524288 32768 256", b"NOFILE 1024 133120 524288 65536 256"):
            with self.assertRaises(app.Stop):
                app.check_limits(bad)

    def test_allowed_diff_preserves_original(self):
        tree = self.merged()
        original = copy.deepcopy(tree)
        app.check_diff(self.base, tree, self.overlay)
        self.assertEqual(tree, original)
        self.assertNotIn("XRAY_SERVER_MAX_SESSIONS", self.svc["environment"])

    def test_wrong_source_writable_and_extra_fields_are_rejected(self):
        for key, value in (("read_only", False), ("source", "/wrong"), ("bind", {"create_host_path": True})):
            tree = self.merged()
            tree["services"][app.SERVICE]["volumes"][0][key] = value
            with self.assertRaises(app.Stop):
                app.check_diff(self.base, tree, self.overlay)
        for key in ("privileged", "command", "build", "restart", "image"):
            tree = self.merged()
            tree["services"][app.SERVICE][key] = "changed"
            with self.assertRaises(app.Stop):
                app.check_diff(self.base, tree, self.overlay)

    def test_environment_and_mount_drift(self):
        for field in ("environment", "volumes"):
            tree = self.merged()
            entry = tree["services"][app.SERVICE][field]
            if field == "environment":
                entry["SECRET_KEY"] = "different"
            else:
                entry.pop()
            with self.assertRaises(app.Stop):
                app.check_diff(self.base, tree, self.overlay)

    def test_fails_closed_on_loader_and_unsafe_overrides(self):
        app.assert_service(self.svc)
        self.svc["environment"]["CUSTOM_CORE_URL"] = "custom"
        with self.assertRaises(app.Stop):
            app.assert_service(self.svc)
        for settings in ({"PATH": "x"}, {"XRAY_SERVER_LEGACY_IPV4": "$HOME"},
                         {"XRAY_SERVER_REALITY_TARGETS": "line\nbreak"}):
            with self.assertRaises(app.Stop):
                app.make_overlay(self.pin, app.SHA, settings)
        with self.assertRaises(app.Stop):
            app.make_overlay(self.pin, "../escape", {})

    def test_retain_dual_only_for_observed_wildcards(self):
        fixed = ["127.0.0.1:16443", "192.0.2.1:443", "0.0.0.0:80"]
        self.assertEqual(app.preserve_families({}, fixed), {})
        self.assertEqual(app.preserve_families({}, fixed + ["*:8443", "*:443"]),
                         {app.DUAL: "443,8443"})
        with self.assertRaises(app.Stop):
            app.preserve_families({app.DUAL: "16443"}, fixed)

    def test_protected_helper_binding_and_environment(self):
        overlay = app.make_overlay(self.pin, app.SHA, {}, "b" * 64)
        patch_service = overlay["services"][app.SERVICE]
        self.assertEqual(patch_service["environment"][app.HELPER_PATH], app.COMPAT)
        self.assertEqual(patch_service["environment"][app.HELPER_SHA], "b" * 64)
        tree = copy.deepcopy(self.base)
        dest = tree["services"][app.SERVICE]
        dest["environment"].update(patch_service["environment"])
        dest["image"] = self.pin
        dest["volumes"].extend(copy.deepcopy(patch_service["volumes"]))
        app.check_diff(self.base, tree, overlay)
        dest["volumes"][-1]["read_only"] = False
        with self.assertRaises(app.Stop):
            app.check_diff(self.base, tree, overlay)
        with self.assertRaises(app.Stop):
            app.make_overlay(self.pin, app.SHA, {}, app.SHA)
        with self.assertRaises(app.Stop):
            app.make_overlay(self.pin, app.SHA, {app.HELPER_PATH: "/other"})
        self.svc["environment"][app.HELPER_SHA] = "b" * 64
        with self.assertRaises(app.Stop):
            app.assert_service(self.svc)

    def test_helper_ports_and_original_udp(self):
        cfg = {"inbounds": [dict(protocol="vless", port=443), dict(protocol="shadowsocks", port=444),
                            dict(protocol="hysteria", port=445)]}
        data = dict(pid="1", stock="b" * 64, listeners=["*:443", "*:444"])
        with patch.object(app, "owned_sockets", return_value={"1": ["*:445", "*:444"]}):
            extra = app.helper_plan(data, cfg, data["stock"])
            self.assertEqual(extra, dict(sha=data["stock"], tcp=["*:444"], udp=["*:444", "*:445"]))
            with self.assertRaises(app.Stop):
                app.helper_plan(data, cfg, app.SHA)
        with patch.object(app, "owned_sockets", return_value={"1": ["*:445"]}):
            with self.assertRaises(app.Stop):
                app.helper_plan(data, cfg, data["stock"])
        for port in (443, 445, "444", None, 65536):
            cfg["inbounds"][1]["port"] = port
            with self.assertRaises(app.Stop):
                app.extra_ports(cfg)

    def test_decline_mixed_if_protocol_is_unavailable(self):
        for tags in (["hysteria"], ["vless"], ["vless", "unrelated"], ["vless", "hysteria", "hysteria"]):
            with self.assertRaises(app.Stop):
                app.extra_ports({"inbounds": [dict(protocol=tag, port=444+i) for i, tag in enumerate(tags)]})

    def test_image_pin(self):
        info = dict(Architecture="amd64", Os="linux", RepoDigests=[self.pin])
        self.assertEqual(app.image_pin(self.svc["image"], info), (self.pin, app.STOCK_346))
        for bad in (dict(Architecture="arm64"), dict(RepoDigests=["another/node@sha256:" + app.NODE_346])):
            with self.assertRaises(app.Stop):
                app.image_pin(self.svc["image"], dict(info, **bad))

    def test_exclusive_create_and_symlink(self):
        path = self.tmp / "existing"
        app.write_new(path, b"initial")
        link = self.tmp / "link"
        link.symlink_to(path)
        for p in (link, path):
            with self.assertRaises(FileExistsError):
                app.write_new(p, b"later")
        self.assertEqual(path.read_bytes(), b"initial")
        self.assertEqual(path.stat().st_mode & 0o077, 0)
        with self.assertRaises(app.Stop):
            app.secure(link)

    def test_staged_wrong_binary_never_executes(self):
        binary = self.tmp / "sample"
        binary.write_bytes(b"bad")
        with self.assertRaises(app.Stop):
            app.stage({"stock": "0"*64}, binary)
        self.assertFalse(any(self.store.iterdir()))
        self.docker.assert_not_called()

    def test_init_is_exclusive_and_hides_secret(self):
        from types import SimpleNamespace
        args = SimpleNamespace(node_port=5555, panel_only=True, certs=None, secret_file=None)
        example = "fixture" * 9
        with patch.object(app, "docker", return_value=b""), patch.object(app, "config", return_value=self.base), \
             patch.object(app.sys.stdin, "isatty", return_value=True), \
             patch.object(app.getpass, "getpass", return_value=example):
            app.init(args)
            with self.assertRaises(app.Stop):
                app.init(args)
        env = self.project / ".env"
        self.assertIn(example, env.read_text())
        self.assertEqual(env.stat().st_mode & 0o077, 0)
        text = (self.project / "docker-compose.yml").read_text()
        self.assertNotIn(example, text + self.stream.getvalue())
        self.assertEqual(json.loads(text)["services"]["remnanode"]["image"], self.pin)

    def test_panel_only_before_creation(self):
        from types import SimpleNamespace
        with self.assertRaises(app.Stop):
            app.init(SimpleNamespace(node_port=1234, panel_only=False))
        self.assertFalse(self.project.exists())
        self.docker.assert_not_called()

    def run_trial(self, failure, expected_restores):
        self.project.mkdir()
        override = self.project / "docker-compose.override.yml"
        data = dict(id="old", previous=None, overlay=self.overlay, created=app.time.time())
        combined = self.merged()
        with contextlib.ExitStack() as stack:
            for name, result in (("read_plan", (data, self.tmp)), ("preview", {"id": "old"}),
                                 ("review", (None, override, combined)), ("check_bundle", None),
                                 ("config", combined)):
                stack.enter_context(patch.object(app, name, return_value=result))
            stack.enter_context(patch.object(app.signal, "signal"))
            stack.enter_context(patch.object(app.select, "select", return_value=([], [], [])))
            restore = stack.enter_context(patch.object(app, "restore"))
            for fn in ("recreate", "confirm"):
                stack.enter_context(patch.object(app, fn, side_effect=app.Stop if fn == failure else None))
            if failure:
                with self.assertRaises(app.Stop):
                    app.trial("x")
            else:
                app.trial("x")
            self.assertEqual(restore.call_count, expected_restores)
            self.assertEqual((self.tmp / "accepted").exists(), not failure)

    def test_no_confirmation_rolls_back(self):
        self.run_trial("confirm", 1)

    def test_failed_recreation_rolls_back(self):
        self.run_trial("recreate", 1)

    def test_success_is_kept(self):
        self.run_trial(None, 0)

    def test_existing_operator_edits_are_never_removed(self):
        override = self.tmp / "override.yml"
        override.write_bytes(b"changed")
        with patch.object(app, "secure", return_value=override), self.assertRaises(app.Stop):
            app.check_overlay({"overlay": self.overlay}, override)
        self.assertEqual(override.read_bytes(), b"changed")

    def test_plan_cannot_escape_private_store(self):
        with self.assertRaises(app.Stop):
            app.read_plan("../escape")


if __name__ == "__main__":
    unittest.main()
