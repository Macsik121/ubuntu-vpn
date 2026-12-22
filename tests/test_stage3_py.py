"""Stage 3 unit tests for config, locale_sync, DNS bootstrap invariants, and sing-box check."""

from __future__ import annotations

import base64
import contextlib
import fcntl
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
LIB_DIR = REPO_ROOT / "lib"
if str(LIB_DIR) not in sys.path:
    sys.path.insert(0, str(LIB_DIR))

from ubuntu_vpn import builder, config, locale_sync
from ubuntu_vpn.parsers import singbox_json, uris, xray_json

DEFAULT_SING_BOX_BIN = "/home/dev/Downloads/ubuntu-vpn/.tools/sing-box"


def _find_sing_box() -> str:
    for cand in (os.environ.get("SING_BOX_BIN", ""), DEFAULT_SING_BOX_BIN):
        if cand and os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return ""


def _make_fake_zoneinfo(root: Path) -> Path:
    zi = root / "zoneinfo"
    for rel in ("UTC", "Europe/Berlin", "America/New_York", "Europe/Kyiv", "Asia/Tokyo"):
        p = zi / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(b"TZif2")
    alias = zi / "Europe" / "Kiev"
    os.symlink("Kyiv", alias)
    outside = root / "outside_secret"
    outside.write_text("secret\n", encoding="utf-8")
    escape = zi / "Evil" / "Escape"
    escape.parent.mkdir(parents=True, exist_ok=True)
    os.symlink(str(outside), escape)
    return zi


class TestStage3Config(unittest.TestCase):
    def test_allowed_env_keys_and_defaults(self) -> None:
        for key in (
            "VPN_SYNC_TIMEZONE",
            "VPN_SYNC_LOCALE",
            "VPN_GEOIP_API_URL",
            "VPN_TUN_AUTO_REDIRECT",
        ):
            self.assertIn(key, config.ALLOWED_VPN_ENV_KEYS)

        self.assertTrue(config.get_sync_timezone({}))
        self.assertFalse(config.get_sync_timezone({"VPN_SYNC_TIMEZONE": "0"}))
        self.assertFalse(config.get_sync_locale({}))
        self.assertTrue(config.get_sync_locale({"VPN_SYNC_LOCALE": "1"}))
        self.assertFalse(config.get_tun_auto_redirect({}))
        self.assertTrue(config.get_tun_auto_redirect({"VPN_TUN_AUTO_REDIRECT": "1"}))
        self.assertEqual(config.get_geoip_api_url({}), "https://ipinfo.io/json")
        self.assertEqual(
            config.get_geoip_api_url({"VPN_GEOIP_API_URL": "https://geo.example.com/json"}),
            "https://geo.example.com/json",
        )

    def test_vpn_env_example_documents_stage3_keys(self) -> None:
        text = (REPO_ROOT / "config" / "vpn.env.example").read_text(encoding="utf-8")
        self.assertIn("VPN_SYNC_TIMEZONE=1", text)
        self.assertIn("VPN_SYNC_LOCALE=0", text)
        self.assertIn("VPN_GEOIP_API_URL=https://ipinfo.io/json", text)
        self.assertIn("VPN_TUN_AUTO_REDIRECT=0", text)

    def test_is_ip_literal(self) -> None:
        self.assertTrue(config.is_ip_literal("93.184.216.34"))
        self.assertTrue(config.is_ip_literal(" 1.1.1.1 "))
        self.assertTrue(config.is_ip_literal("2001:db8::1"))
        self.assertTrue(config.is_ip_literal("[2001:db8::1]"))
        self.assertTrue(config.is_ip_literal("[::1]"))
        self.assertFalse(config.is_ip_literal("vpn.example.com"))
        self.assertFalse(config.is_ip_literal(""))
        self.assertFalse(config.is_ip_literal("[2001:db8::1"))
        self.assertFalse(config.is_ip_literal("[]"))
        self.assertFalse(config.is_ip_literal("[not-an-ip]"))


class TestLocaleSync(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.run_dir = self.root / "run"
        self.state_dir = self.root / "state"
        self.run_dir.mkdir()
        self.state_dir.mkdir()
        self.zi_dir = _make_fake_zoneinfo(self.root)
        self.etc_localtime = self.root / "localtime"
        os.symlink(str(self.zi_dir / "UTC"), self.etc_localtime)
        self.etc_timezone = self.root / "timezone"
        self.etc_timezone.write_text("UTC\n", encoding="utf-8")
        self.systemd_marker = self.root / "no-systemd"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _base_env(self, **extra: str) -> dict[str, str]:
        env = {
            "HOST_VPN_RUN_DIR": str(self.run_dir),
            "HOST_VPN_STATE_DIR": str(self.state_dir),
            "ZONEINFO_DIR": str(self.zi_dir),
            "VPN_MIXED_PORT": "2089",
            "VPN_SYNC_TIMEZONE": "1",
            "VPN_SYNC_LOCALE": "0",
            "VPN_LOCALE_SYNC_SKIP_GSETTINGS": "1",
        }
        env.update(extra)
        return env

    def _apply(self, env: dict[str, str]) -> int:
        return locale_sync.apply(
            run_dir=str(self.run_dir),
            state_dir=str(self.state_dir),
            zoneinfo_dir=str(self.zi_dir),
            etc_localtime=str(self.etc_localtime),
            etc_timezone=str(self.etc_timezone),
            systemd_marker=str(self.systemd_marker),
            env=env,
        )

    def _revert(self, env: dict[str, str]) -> int:
        return locale_sync.revert(
            run_dir=str(self.run_dir),
            state_dir=str(self.state_dir),
            zoneinfo_dir=str(self.zi_dir),
            etc_localtime=str(self.etc_localtime),
            etc_timezone=str(self.etc_timezone),
            systemd_marker=str(self.systemd_marker),
            env=env,
        )

    def test_validate_geoip_url_ssrf_and_https_only(self) -> None:
        for ok_url in (
            "https://ipinfo.io/json",
            "https://api.ipapi.is/",
            "https://geo.example.com:8443/v1/geo",
        ):
            ok, reason = locale_sync.validate_geoip_url(ok_url)
            self.assertTrue(ok, f"{ok_url} rejected unexpectedly: {reason}")

        for bad_url in (
            "",
            "http://ipinfo.io/json",
            "file:///etc/passwd",
            "ftp://ipinfo.io/json",
            "https://127.0.0.1/json",
            "https://[::1]/json",
            "https://169.254.169.254/latest/meta-data",
            "https://100.100.100.200/opc/v1",
            "https://10.0.0.1/json",
            "https://192.168.1.1/json",
            "https://localhost/json",
            "https://0x7f000001/json",
            "https://user:pass@ipinfo.io/json",
            "https://ipinfo.io/json\r\nX-Injected: 1",
        ):
            ok, _reason = locale_sync.validate_geoip_url(bad_url)
            self.assertFalse(ok, f"{bad_url} should be rejected")

    def test_validate_timezone_blocks_traversal_and_symlink_escape(self) -> None:
        self.assertTrue(locale_sync.validate_timezone("UTC", str(self.zi_dir)))
        self.assertTrue(locale_sync.validate_timezone("Europe/Berlin", str(self.zi_dir)))
        self.assertTrue(locale_sync.validate_timezone("Europe/Kiev", str(self.zi_dir)))
        for bad_tz in (
            "",
            "/etc/passwd",
            "../outside_secret",
            "Europe/../../outside_secret",
            "Europe/Berlin\n",
            "Europe/Berlin;id",
            "Europe/NonExistent",
            "Evil/Escape",
            "Europe\\Berlin",
            "./UTC",
        ):
            self.assertFalse(locale_sync.validate_timezone(bad_tz, str(self.zi_dir)), bad_tz)

    def test_country_locale_mapping_and_validation(self) -> None:
        self.assertEqual(locale_sync.map_country_to_locale("us"), "en_US.UTF-8")
        self.assertEqual(locale_sync.map_country_to_locale("GB"), "en_GB.UTF-8")
        self.assertEqual(locale_sync.map_country_to_locale("DE"), "de_DE.UTF-8")
        self.assertEqual(locale_sync.map_country_to_locale("FR"), "fr_FR.UTF-8")
        self.assertEqual(locale_sync.map_country_to_locale("NL"), "nl_NL.UTF-8")
        self.assertEqual(locale_sync.map_country_to_locale("FI"), "fi_FI.UTF-8")
        self.assertEqual(locale_sync.map_country_to_locale("SE"), "sv_SE.UTF-8")
        self.assertEqual(locale_sync.map_country_to_locale("ZZ"), "en_US.UTF-8")
        self.assertTrue(locale_sync.validate_locale("de_DE.UTF-8"))
        self.assertFalse(locale_sync.validate_locale("de_DE.utf8"))
        self.assertFalse(locale_sync.validate_locale("de_DE.UTF-8;id"))

    def test_direct_mode_and_dry_run_skip_network_and_writes(self) -> None:
        (self.run_dir / "mode").write_text("direct\n", encoding="utf-8")
        stderr = io.StringIO()
        with mock.patch("subprocess.run") as m_run, contextlib.redirect_stderr(stderr):
            rc = self._apply(self._base_env())
        self.assertEqual(rc, 0)
        m_run.assert_not_called()
        self.assertFalse((self.state_dir / "locale_sync.orig.json").exists())

        (self.run_dir / "mode").write_text("strict\n", encoding="utf-8")
        stderr_dry = io.StringIO()
        with mock.patch("subprocess.run") as m_run, contextlib.redirect_stderr(stderr_dry):
            rc = self._apply(self._base_env(VPN_ADAPTER_DRY_RUN="1"))
        self.assertEqual(rc, 0)
        m_run.assert_not_called()
        self.assertIn("[dry-run]", stderr_dry.getvalue())
        self.assertFalse((self.state_dir / "locale_sync.orig.json").exists())

    def test_apply_rejects_bad_geoip_url_without_calling_curl(self) -> None:
        for bad in ("http://ipinfo.io/json", "https://127.0.0.1/json", "https://169.254.169.254/latest"):
            stderr = io.StringIO()
            with mock.patch("subprocess.run") as m_run, contextlib.redirect_stderr(stderr):
                rc = self._apply(self._base_env(VPN_GEOIP_API_URL=bad))
            self.assertEqual(rc, 0)
            m_run.assert_not_called()
            self.assertIn("Rejected unsafe VPN_GEOIP_API_URL", stderr.getvalue())

    def test_apply_uses_socks5h_and_strips_proxy_env_and_falls_back(self) -> None:
        calls: list[tuple[list[str], dict[str, str] | None]] = []

        def fake_run(cmd, **kwargs):
            calls.append((list(cmd), kwargs.get("env")))
            url = cmd[-1]
            if url == "https://ipinfo.io/json":
                return subprocess.CompletedProcess(cmd, 28, stdout="", stderr="timeout")
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout=json.dumps({"location": {"timezone": "Europe/Berlin", "country_code": "DE"}}),
                stderr="",
            )

        env = self._base_env(
            HTTP_PROXY="http://evil:3128",
            HTTPS_PROXY="http://evil:3128",
            ALL_PROXY="socks5://evil:1080",
            http_proxy="http://evil:3128",
            https_proxy="http://evil:3128",
            all_proxy="socks5://evil:1080",
            NO_PROXY="*",
            no_proxy="*",
        )
        with mock.patch("shutil.which", side_effect=lambda name: "/usr/bin/curl" if name == "curl" else None), \
             mock.patch("subprocess.run", side_effect=fake_run):
            rc = self._apply(env)

        self.assertEqual(rc, 0)
        self.assertEqual(len(calls), 2)
        for cmd, call_env in calls:
            self.assertIn("--proxy", cmd)
            p_idx = cmd.index("--proxy")
            self.assertEqual(cmd[p_idx + 1], "socks5h://127.0.0.1:2089")
            self.assertIn("=https", cmd)
            self.assertNotIn("-L", cmd)
            self.assertNotIn("--noproxy", cmd)
            self.assertIsNotNone(call_env)
            for key in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy", "NO_PROXY", "no_proxy"):
                self.assertNotIn(key, call_env or {})
        self.assertEqual(calls[0][0][-1], "https://ipinfo.io/json")
        self.assertEqual(calls[1][0][-1], "https://api.ipapi.is/")
        self.assertEqual(os.readlink(self.etc_localtime), str(self.zi_dir / "Europe/Berlin"))

    def test_custom_geoip_url_failure_does_not_leak_to_fallback(self) -> None:
        calls: list[str] = []

        def fake_run(cmd, **_kwargs):
            calls.append(cmd[-1])
            return subprocess.CompletedProcess(cmd, 22, stdout="", stderr="500")

        stderr = io.StringIO()
        with mock.patch("shutil.which", side_effect=lambda name: "/usr/bin/curl" if name == "curl" else None), \
             mock.patch("subprocess.run", side_effect=fake_run), \
             contextlib.redirect_stderr(stderr):
            rc = self._apply(self._base_env(VPN_GEOIP_API_URL="https://geo.example.com/json"))

        self.assertEqual(rc, 0)
        self.assertEqual(calls, ["https://geo.example.com/json"])
        self.assertFalse((self.state_dir / "locale_sync.orig.json").exists())

    def test_fail_soft_on_bad_json_missing_tz_and_traversal_tz(self) -> None:
        payloads = [
            "not-json{",
            json.dumps({"country": "DE"}),
            json.dumps({"timezone": "../../etc/passwd", "country": "DE"}),
            json.dumps({"timezone": "Evil/Escape", "country": "DE"}),
        ]
        for body in payloads:
            stderr = io.StringIO()
            with mock.patch("shutil.which", side_effect=lambda name: "/usr/bin/curl" if name == "curl" else None), \
                 mock.patch(
                     "subprocess.run",
                     return_value=subprocess.CompletedProcess(["curl"], 0, stdout=body, stderr=""),
                 ), \
                 contextlib.redirect_stderr(stderr):
                rc = self._apply(self._base_env(VPN_GEOIP_API_URL="https://geo.example.com/json"))
            self.assertEqual(rc, 0)
            self.assertFalse((self.state_dir / "locale_sync.orig.json").exists())
            self.assertEqual(os.readlink(self.etc_localtime), str(self.zi_dir / "UTC"))

    def test_once_only_backup_across_node_switches_and_nonsystemd_revert(self) -> None:
        responses = iter([
            json.dumps({"timezone": "Europe/Berlin", "country": "DE"}),
            json.dumps({"timezone": "America/New_York", "country": "US"}),
        ])

        def fake_run(cmd, **_kwargs):
            return subprocess.CompletedProcess(cmd, 0, stdout=next(responses), stderr="")

        env = self._base_env(VPN_SYNC_LOCALE="1")
        with mock.patch("shutil.which", side_effect=lambda name: "/usr/bin/curl" if name == "curl" else None), \
             mock.patch("subprocess.run", side_effect=fake_run):
            self.assertEqual(self._apply(env), 0)
            backup_path = self.state_dir / "locale_sync.orig.json"
            self.assertTrue(backup_path.is_file())
            self.assertEqual(stat.S_IMODE(backup_path.stat().st_mode), 0o600)
            backup_v1 = json.loads(backup_path.read_text(encoding="utf-8"))
            self.assertEqual(backup_v1["schema_version"], 1)
            self.assertEqual(backup_v1["timezone"], "UTC")

            self.assertEqual(self._apply(env), 0)
            backup_v2 = json.loads(backup_path.read_text(encoding="utf-8"))
            self.assertEqual(backup_v2, backup_v1)

        self.assertEqual(os.readlink(self.etc_localtime), str(self.zi_dir / "America/New_York"))
        self.assertEqual(self.etc_timezone.read_text(encoding="utf-8"), "America/New_York\n")
        locale_env = self.run_dir / "locale.env"
        self.assertTrue(locale_env.is_file())
        self.assertEqual(stat.S_IMODE(locale_env.stat().st_mode), 0o644)
        self.assertIn("LANG=en_US.UTF-8", locale_env.read_text(encoding="utf-8"))
        state_file = self.run_dir / "locale_sync.json"
        self.assertEqual(stat.S_IMODE(state_file.stat().st_mode), 0o644)
        state = json.loads(state_file.read_text(encoding="utf-8"))
        self.assertTrue(state["active"])
        self.assertEqual(state["backend"], "fallback")
        self.assertEqual(state["locale_method"], "locale.env")

        self.assertEqual(self._revert(env), 0)
        self.assertEqual(os.readlink(self.etc_localtime), str(self.zi_dir / "UTC"))
        self.assertEqual(self.etc_timezone.read_text(encoding="utf-8"), "UTC\n")
        self.assertFalse(backup_path.exists())
        self.assertFalse(locale_env.exists())
        state_after = json.loads(state_file.read_text(encoding="utf-8"))
        self.assertFalse(state_after["active"])
        # Second revert is a clean no-op
        self.assertEqual(self._revert(env), 0)

    def test_backup_symlink_is_refused(self) -> None:
        target = self.root / "target.json"
        target.write_text('{"schema_version": 1, "timezone": "UTC"}\n', encoding="utf-8")
        os.symlink(str(target), self.state_dir / "locale_sync.orig.json")
        stderr = io.StringIO()
        with mock.patch("shutil.which", side_effect=lambda name: "/usr/bin/curl" if name == "curl" else None), \
             mock.patch(
                 "subprocess.run",
                 return_value=subprocess.CompletedProcess(
                     ["curl"], 0, stdout=json.dumps({"timezone": "Europe/Berlin", "country": "DE"}), stderr=""
                 ),
             ), \
             contextlib.redirect_stderr(stderr):
            self.assertEqual(self._apply(self._base_env()), 0)
        self.assertEqual(os.readlink(self.etc_localtime), str(self.zi_dir / "UTC"))

        stderr_rev = io.StringIO()
        with contextlib.redirect_stderr(stderr_rev):
            self.assertEqual(self._revert(self._base_env()), 0)
        self.assertTrue(target.exists())

    def test_systemd_apply_and_revert_installed_vs_missing_locale(self) -> None:
        self.systemd_marker.mkdir()
        cmds: list[list[str]] = []

        def fake_which(name: str):
            return f"/usr/bin/{name}" if name in {"curl", "timedatectl", "localectl", "locale"} else None

        def make_fake_run(installed_locales: str):
            def _run(cmd, **_kwargs):
                cmds.append(list(cmd))
                if cmd[0].endswith("curl"):
                    return subprocess.CompletedProcess(
                        cmd, 0, stdout=json.dumps({"timezone": "Europe/Berlin", "country": "DE"}), stderr=""
                    )
                if cmd[0].endswith("timedatectl") and "show" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, stdout="UTC\n", stderr="")
                if cmd[0].endswith("localectl") and "status" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, stdout="   System Locale: LANG=en_US.UTF-8\n", stderr="")
                if cmd[0].endswith("locale") and "-a" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, stdout=installed_locales, stderr="")
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            return _run

        env = self._base_env(VPN_SYNC_LOCALE="1")
        # Case 1: de_DE.utf8 missing -> writes locale.env instead of calling localectl set-locale
        with mock.patch("shutil.which", side_effect=fake_which), \
             mock.patch("subprocess.run", side_effect=make_fake_run("C\nen_US.utf8\n")):
            self.assertEqual(self._apply(env), 0)
        self.assertIn(["/usr/bin/timedatectl", "set-timezone", "Europe/Berlin"], cmds)
        self.assertFalse(any("set-locale" in c for c in cmds))
        self.assertIn("LANG=de_DE.UTF-8", (self.run_dir / "locale.env").read_text(encoding="utf-8"))

        # Reset and Case 2: de_DE.utf8 installed -> calls localectl set-locale and reverts both
        cmds.clear()
        (self.state_dir / "locale_sync.orig.json").unlink()
        (self.run_dir / "locale.env").unlink()
        with mock.patch("shutil.which", side_effect=fake_which), \
             mock.patch("subprocess.run", side_effect=make_fake_run("C\nen_US.utf8\nde_DE.utf8\n")):
            self.assertEqual(self._apply(env), 0)
            self.assertEqual(self._revert(env), 0)
        self.assertIn(["/usr/bin/localectl", "set-locale", "LANG=de_DE.UTF-8"], cmds)
        self.assertIn(["/usr/bin/timedatectl", "set-timezone", "UTC"], cmds)
        self.assertIn(["/usr/bin/localectl", "set-locale", "LANG=en_US.UTF-8"], cmds)

    def test_gnome_auto_timezone_warning(self) -> None:
        def fake_which(name: str):
            return f"/usr/bin/{name}" if name in {"curl", "gsettings"} else None

        def fake_run(cmd, **_kwargs):
            if cmd[0].endswith("gsettings"):
                return subprocess.CompletedProcess(cmd, 0, stdout="true\n", stderr="")
            return subprocess.CompletedProcess(
                cmd, 0, stdout=json.dumps({"timezone": "Europe/Berlin", "country": "DE"}), stderr=""
            )

        env = self._base_env(VPN_LOCALE_SYNC_SKIP_GSETTINGS="0")
        stderr = io.StringIO()
        stdout = io.StringIO()
        with mock.patch("shutil.which", side_effect=fake_which), \
             mock.patch("subprocess.run", side_effect=fake_run), \
             contextlib.redirect_stderr(stderr), \
             contextlib.redirect_stdout(stdout):
            self.assertEqual(self._apply(env), 0)
            self.assertEqual(
                locale_sync.status(
                    run_dir=str(self.run_dir),
                    state_dir=str(self.state_dir),
                    zoneinfo_dir=str(self.zi_dir),
                    etc_localtime=str(self.etc_localtime),
                    etc_timezone=str(self.etc_timezone),
                    systemd_marker=str(self.systemd_marker),
                    env=env,
                ),
                0,
            )
        self.assertIn("GNOME Automatic Time Zone", stderr.getvalue())
        self.assertIn("GNOME Conflict", stdout.getvalue())

    def test_ctl_py_isolated_cli_dispatch(self) -> None:
        empty_bin = self.root / "empty_bin"
        empty_bin.mkdir()
        env = {
            "PATH": str(empty_bin),
            "HOST_VPN_RUN_DIR": str(self.run_dir),
            "HOST_VPN_STATE_DIR": str(self.state_dir),
            "HOST_VPN_ETC_DIR": str(self.root / "etc"),
            "ZONEINFO_DIR": str(self.zi_dir),
            "VPN_ADAPTER_DRY_RUN": "1",
        }
        res_apply = subprocess.run(
            [sys.executable, "-E", "-s", "-S", str(LIB_DIR / "ubuntu_vpn" / "ctl.py"), "locale-sync", "apply"],
            capture_output=True,
            text=True,
            env=env,
            cwd="/tmp",
            timeout=10,
        )
        self.assertEqual(res_apply.returncode, 0, res_apply.stderr)
        self.assertIn("[dry-run]", res_apply.stderr)

        res_status = subprocess.run(
            [sys.executable, "-E", "-s", "-S", str(LIB_DIR / "ubuntu_vpn" / "ctl.py"), "locale-sync", "status"],
            capture_output=True,
            text=True,
            env=env,
            cwd="/tmp",
            timeout=10,
        )
        self.assertEqual(res_status.returncode, 0, res_status.stderr)
        self.assertIn("Locale Sync", res_status.stdout)

    def test_apply_rechecks_mode_and_state_inside_lock_after_geoip(self) -> None:
        for race_file, race_value, expect_msg in (
            ("mode", "direct\n", "mode is 'direct'"),
            ("state", "STOPPED\n", "state is 'STOPPED'"),
        ):
            with self.subTest(race_file=race_file):
                (self.run_dir / "mode").write_text("strict\n", encoding="utf-8")
                (self.run_dir / "state").write_text("UP\n", encoding="utf-8")

                def fake_fetch(_env, _rf=race_file, _rv=race_value):
                    (self.run_dir / _rf).write_text(_rv, encoding="utf-8")
                    return {"timezone": "Europe/Berlin", "country": "DE"}, "https://ipinfo.io/json", ""

                stderr = io.StringIO()
                with mock.patch.object(locale_sync, "_fetch_geoip", side_effect=fake_fetch), \
                     contextlib.redirect_stderr(stderr):
                    rc = self._apply(self._base_env())

                self.assertEqual(rc, 0)
                self.assertIn(expect_msg, stderr.getvalue())
                self.assertEqual(os.readlink(self.etc_localtime), str(self.zi_dir / "UTC"))
                self.assertFalse((self.state_dir / "locale_sync.orig.json").exists())
                self.assertFalse((self.run_dir / "locale_sync.json").exists())

    def test_flock_serialization_contention_and_concurrent_revert(self) -> None:
        # 1. Pre-held lock causes fail-soft timeout without mutating state
        lock_path = self.run_dir / "locale_sync.lock"
        fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            stderr = io.StringIO()
            with mock.patch.object(
                locale_sync,
                "_fetch_geoip",
                return_value=({"timezone": "Europe/Berlin", "country": "DE"}, "https://ipinfo.io/json", ""),
            ), contextlib.redirect_stderr(stderr):
                rc_apply = locale_sync.apply(
                    run_dir=str(self.run_dir),
                    state_dir=str(self.state_dir),
                    zoneinfo_dir=str(self.zi_dir),
                    etc_localtime=str(self.etc_localtime),
                    etc_timezone=str(self.etc_timezone),
                    systemd_marker=str(self.systemd_marker),
                    env=self._base_env(),
                    lock_timeout=0.05,
                )
                rc_rev = locale_sync.revert(
                    run_dir=str(self.run_dir),
                    state_dir=str(self.state_dir),
                    zoneinfo_dir=str(self.zi_dir),
                    etc_localtime=str(self.etc_localtime),
                    etc_timezone=str(self.etc_timezone),
                    systemd_marker=str(self.systemd_marker),
                    env=self._base_env(),
                    lock_timeout=0.05,
                )
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)
        self.assertEqual(rc_apply, 0)
        self.assertEqual(rc_rev, 0)
        self.assertIn("Could not acquire locale_sync lock", stderr.getvalue())
        self.assertEqual(os.readlink(self.etc_localtime), str(self.zi_dir / "UTC"))

        # 2. Symlinked lockfile is refused (O_NOFOLLOW) without falling back to state_dir
        lock_path.unlink()
        os.symlink(str(self.root / "outside_secret"), lock_path)
        stderr_sym = io.StringIO()
        with mock.patch.object(
            locale_sync,
            "_fetch_geoip",
            return_value=({"timezone": "Europe/Berlin", "country": "DE"}, "https://ipinfo.io/json", ""),
        ), contextlib.redirect_stderr(stderr_sym):
            rc_sym = self._apply(self._base_env())
        self.assertEqual(rc_sym, 0)
        self.assertIn("Could not acquire locale_sync lock", stderr_sym.getvalue())
        self.assertEqual(os.readlink(self.etc_localtime), str(self.zi_dir / "UTC"))
        self.assertFalse((self.state_dir / "locale_sync.lock").exists())
        lock_path.unlink()

        # 3. Concurrent revert() does not block on slow GeoIP fetch, and stale apply() sees direct mode
        (self.run_dir / "mode").write_text("strict\n", encoding="utf-8")
        (self.state_dir / "locale_sync.orig.json").write_text(
            json.dumps({"schema_version": 1, "timezone": "UTC", "locale": "en_US.UTF-8"}),
            encoding="utf-8",
        )
        os.chmod(self.state_dir / "locale_sync.orig.json", 0o600)
        os.unlink(self.etc_localtime)
        os.symlink(str(self.zi_dir / "America/New_York"), self.etc_localtime)

        in_fetch = threading.Event()
        release_fetch = threading.Event()
        apply_rc: list[int] = []

        def slow_fetch(_env):
            in_fetch.set()
            release_fetch.wait(timeout=5)
            return {"timezone": "Europe/Berlin", "country": "DE"}, "https://ipinfo.io/json", ""

        def run_stale_apply():
            with mock.patch.object(locale_sync, "_fetch_geoip", side_effect=slow_fetch), \
                 contextlib.redirect_stderr(io.StringIO()):
                apply_rc.append(self._apply(self._base_env()))

        t = threading.Thread(target=run_stale_apply)
        t.start()
        self.assertTrue(in_fetch.wait(timeout=2))
        (self.run_dir / "mode").write_text("direct\n", encoding="utf-8")
        # revert() must succeed immediately even while slow_fetch is blocked
        self.assertEqual(self._revert(self._base_env()), 0)
        self.assertEqual(os.readlink(self.etc_localtime), str(self.zi_dir / "UTC"))
        release_fetch.set()
        t.join(timeout=5)
        self.assertEqual(apply_rc, [0])
        self.assertEqual(os.readlink(self.etc_localtime), str(self.zi_dir / "UTC"))
        self.assertFalse((self.state_dir / "locale_sync.orig.json").exists())


class TestDnsAndBootstrapInvariants(unittest.TestCase):
    def _vless_node(self, tag: str, server: str) -> dict:
        return {
            "type": "vless",
            "tag": tag,
            "server": server,
            "server_port": 443,
            "uuid": "11111111-1111-1111-1111-111111111111",
            "flow": "xtls-rprx-vision",
            "tls": {
                "enabled": True,
                "server_name": "www.example.com",
                "utls": {"enabled": True, "fingerprint": "chrome"},
                "reality": {
                    "enabled": True,
                    "public_key": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE",
                    "short_id": "0123456789abcdef",
                },
            },
        }

    def test_uri_parsers_domain_vs_literal_ip_resolver(self) -> None:
        stats = {"skipped_invalid": 0, "skipped_ssrf": 0, "skipped_insecure": 0, "skipped_unsupported": 0}
        uuid = "11111111-1111-1111-1111-111111111111"
        pbk = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE"
        ss_cred = base64.urlsafe_b64encode(b"aes-256-gcm:secret").decode("ascii").rstrip("=")

        def vmess_uri(host: str) -> str:
            payload = json.dumps({"v": "2", "ps": "vm", "add": host, "port": "443", "id": uuid, "aid": "0", "net": "tcp", "tls": "tls"})
            return "vmess://" + base64.b64encode(payload.encode("utf-8")).decode("ascii")

        for fn, dom_u, ip4_u, ip6_u in (
            (
                uris.parse_vless_uri,
                f"vless://{uuid}@vpn.example.com:443?security=reality&sni=example.com&pbk={pbk}#v1",
                f"vless://{uuid}@93.184.216.34:443?security=reality&sni=example.com&pbk={pbk}#v2",
                f"vless://{uuid}@[2606:4700:4700::1111]:443?security=reality&sni=example.com&pbk={pbk}#v3",
            ),
            (
                uris.parse_hysteria2_uri,
                "hysteria2://pass@vpn.example.com:443?sni=example.com#h1",
                "hysteria2://pass@93.184.216.34:443?sni=example.com#h2",
                "hysteria2://pass@[2606:4700:4700::1111]:443?sni=example.com#h3",
            ),
            (
                uris.parse_trojan_uri,
                "trojan://pass@vpn.example.com:443?sni=example.com#t1",
                "trojan://pass@93.184.216.34:443?sni=example.com#t2",
                "trojan://pass@[2606:4700:4700::1111]:443?sni=example.com#t3",
            ),
            (
                uris.parse_shadowsocks_uri,
                f"ss://{ss_cred}@vpn.example.com:8388#s1",
                f"ss://{ss_cred}@93.184.216.34:8388#s2",
                f"ss://{ss_cred}@[2606:4700:4700::1111]:8388#s3",
            ),
            (
                uris.parse_vmess_uri,
                vmess_uri("vpn.example.com"),
                vmess_uri("93.184.216.34"),
                vmess_uri("2606:4700:4700::1111"),
            ),
            (
                uris.parse_tuic_uri,
                f"tuic://{uuid}:pass@vpn.example.com:443?sni=example.com#u1",
                f"tuic://{uuid}:pass@93.184.216.34:443?sni=example.com#u2",
                f"tuic://{uuid}:pass@[2606:4700:4700::1111]:443?sni=example.com#u3",
            ),
            (
                uris.parse_wireguard_uri,
                "wireguard://privkey@vpn.example.com:51820?publickey=pubkey#w1",
                "wireguard://privkey@93.184.216.34:51820?publickey=pubkey#w2",
                "wireguard://privkey@[2606:4700:4700::1111]:51820?publickey=pubkey#w3",
            ),
        ):
            ob_dom = fn(dom_u, False, dict(stats))
            ob_ip4 = fn(ip4_u, False, dict(stats))
            ob_ip6 = fn(ip6_u, False, dict(stats))
            self.assertIsNotNone(ob_dom, fn.__name__)
            self.assertIsNotNone(ob_ip4, fn.__name__)
            self.assertIsNotNone(ob_ip6, fn.__name__)
            self.assertEqual(ob_dom.get("domain_resolver"), "dns-direct", fn.__name__)
            self.assertNotIn("domain_resolver", ob_ip4, fn.__name__)
            self.assertNotIn("domain_resolver", ob_ip6, fn.__name__)

        wg_dom = uris.parse_wireguard_uri("wireguard://privkey@vpn.example.com:51820?publickey=pubkey#wd", False, dict(stats))
        wg_ip = uris.parse_wireguard_uri("wireguard://privkey@93.184.216.34:51820?publickey=pubkey#wi", False, dict(stats))
        self.assertEqual(uris._node_to_singbox_wireguard_endpoint(wg_dom)["domain_resolver"], "dns-direct")
        self.assertNotIn("domain_resolver", uris._node_to_singbox_wireguard_endpoint(wg_ip))

    def test_xray_and_singbox_parsers_domain_vs_literal_ip(self) -> None:
        stats = {"skipped_invalid": 0, "skipped_ssrf": 0, "skipped_insecure": 0, "skipped_unsupported": 0}
        for host, expect_resolver in (("vpn.example.com", True), ("93.184.216.34", False), ("2606:4700:4700::1111", False)):
            xr_vless = {
                "protocol": "vless",
                "tag": "xr",
                "settings": {"vnext": [{"address": host, "port": 443, "users": [{"id": "11111111-1111-1111-1111-111111111111"}]}]},
                "streamSettings": {"network": "tcp", "security": "tls", "tlsSettings": {"serverName": "example.com"}},
            }
            xr_ob = xray_json._convert_xray_outbound_to_singbox(xr_vless, "xr", False, dict(stats))
            self.assertIsNotNone(xr_ob)
            if expect_resolver:
                self.assertEqual(xr_ob.get("domain_resolver"), "dns-direct")
            else:
                self.assertNotIn("domain_resolver", xr_ob)

            sb_vless = {
                "type": "vless",
                "tag": "sb",
                "server": host,
                "server_port": 443,
                "uuid": "11111111-1111-1111-1111-111111111111",
                "domain_resolver": "dns-direct",
                "tls": {"enabled": True, "server_name": "example.com"},
            }
            sb_ob = singbox_json._normalize_singbox_outbound(sb_vless, False, dict(stats))
            self.assertIsNotNone(sb_ob)
            if expect_resolver:
                self.assertEqual(sb_ob.get("domain_resolver"), "dns-direct")
            else:
                self.assertNotIn("domain_resolver", sb_ob)

    def test_build_singbox_config_dns_and_auto_redirect(self) -> None:
        dom_node = self._vless_node("dom-primary", "vpn.example.com")
        dom_node["detour_chain"] = [
            {
                "type": "vless",
                "tag": "hop-ip",
                "server": "93.184.216.34",
                "server_port": 443,
                "uuid": "22222222-2222-2222-2222-222222222222",
                "domain_resolver": "dns-direct",  # stale value must be stripped
                "tls": {"enabled": True, "server_name": "example.com"},
            },
            {
                "type": "vless",
                "tag": "hop-dom",
                "server": "relay.example.com",
                "server_port": 443,
                "uuid": "33333333-3333-3333-3333-333333333333",
                "tls": {"enabled": True, "server_name": "example.com"},
            },
        ]
        ip_node = self._vless_node("ip-primary", "93.184.216.35")
        ip_node["domain_resolver"] = "dns-direct"  # stale value must be stripped

        with mock.patch.dict(os.environ, {"VPN_TUN_AUTO_REDIRECT": "0"}, clear=False):
            cfg = builder.build_singbox_config(
                [dom_node, ip_node],
                clash_secret="test-secret",
                upstream_proxy_url="http://proxy.corp.example:8080",
            )
        self.assertEqual(cfg["route"]["default_domain_resolver"], "dns-remote")
        for r in cfg["dns"].get("rules", []):
            self.assertFalse(str(r.get("server") or "").startswith("dns-direct"))

        by_tag = {ob["tag"]: ob for ob in cfg["outbounds"]}
        self.assertEqual(by_tag["dom-primary"]["domain_resolver"], "dns-direct")
        self.assertNotIn("domain_resolver", by_tag["ip-primary"])
        self.assertNotIn("domain_resolver", by_tag["__detour_0_0"])
        self.assertEqual(by_tag["__detour_0_1"]["domain_resolver"], "dns-direct")
        self.assertEqual(by_tag["upstream-proxy"]["domain_resolver"], "dns-direct")

        tun_in = next(ib for ib in cfg["inbounds"] if ib["tag"] == "tun-in")
        self.assertNotIn("auto_redirect", tun_in)

        with mock.patch.dict(os.environ, {"VPN_TUN_AUTO_REDIRECT": "1"}, clear=False):
            cfg_redir = builder.build_singbox_config(
                [self._vless_node("dom", "vpn.example.com")],
                clash_secret="test-secret",
                upstream_proxy_url="socks5://93.184.216.40:1080",
            )
        tun_redir = next(ib for ib in cfg_redir["inbounds"] if ib["tag"] == "tun-in")
        self.assertTrue(tun_redir["auto_redirect"])
        up_ip = next(ob for ob in cfg_redir["outbounds"] if ob["tag"] == "upstream-proxy")
        self.assertNotIn("domain_resolver", up_ip)

    def test_harden_static_config_invariants(self) -> None:
        raw_cfg = {
            "dns": {
                "servers": [{"tag": "dns-direct", "type": "https", "server": "1.1.1.1", "server_port": 443, "path": "/dns-query"}],
                "rules": [
                    {"domain_suffix": ["example.com"], "server": "dns-direct"},
                    {"domain_suffix": ["other.example"], "server": "dns-direct-2"},
                    {"domain_suffix": ["safe.example"], "server": "dns-remote"},
                ],
                "final": "dns-direct",
            },
            "inbounds": [
                {"type": "tun", "tag": "tun-in", "address": ["198.18.0.1/30"], "auto_redirect": True},
            ],
            "outbounds": [
                {"type": "selector", "tag": "proxy-select", "outbounds": ["auto-proxy", "dom", "ip", "direct"]},
                {"type": "urltest", "tag": "auto-proxy", "outbounds": ["dom", "ip"]},
                self._vless_node("dom", "vpn.example.com"),
                {**self._vless_node("ip", "93.184.216.34"), "domain_resolver": "dns-direct"},
                {"type": "direct", "tag": "direct"},
            ],
            "endpoints": [
                {"type": "wireguard", "tag": "wg-ip", "domain_resolver": "dns-direct", "peers": [{"address": "93.184.216.36", "port": 51820, "public_key": "k"}]},
                {"type": "wireguard", "tag": "wg-dom", "peers": [{"address": "wg.example.com", "port": 51820, "public_key": "k"}]},
            ],
            "route": {"default_domain_resolver": "dns-direct", "final": "direct"},
        }
        hardened = builder.harden_static_config(raw_cfg, clash_secret="sec")
        self.assertEqual(hardened["route"]["default_domain_resolver"], "dns-remote")
        for r in hardened["dns"].get("rules", []):
            self.assertFalse(str(r.get("server") or "").startswith("dns-direct"))
        by_tag = {ob["tag"]: ob for ob in hardened["outbounds"]}
        self.assertEqual(by_tag["dom"]["domain_resolver"], "dns-direct")
        self.assertNotIn("domain_resolver", by_tag["ip"])
        ep_by_tag = {ep["tag"]: ep for ep in hardened["endpoints"]}
        self.assertNotIn("domain_resolver", ep_by_tag["wg-ip"])
        self.assertEqual(ep_by_tag["wg-dom"]["domain_resolver"], "dns-direct")
        tun_in = next(ib for ib in hardened["inbounds"] if ib["tag"] == "tun-in")
        self.assertNotIn("auto_redirect", tun_in)

        hardened_ar = builder.harden_static_config(raw_cfg, clash_secret="sec", auto_redirect=True)
        tun_ar = next(ib for ib in hardened_ar["inbounds"] if ib["tag"] == "tun-in")
        self.assertTrue(tun_ar["auto_redirect"])

    def test_singbox_check_validates_example_and_generated_configs(self) -> None:
        sb_bin = _find_sing_box()
        if not sb_bin:
            self.skipTest("sing-box binary not found")

        res_ex = subprocess.run(
            [sb_bin, "check", "-c", str(REPO_ROOT / "config" / "config.json.example")],
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(res_ex.returncode, 0, res_ex.stderr or res_ex.stdout)

        with tempfile.TemporaryDirectory() as td:
            configs = {
                "open.json": builder.build_singbox_config(
                    [self._vless_node("dom", "vpn.example.com"), self._vless_node("ip4", "93.184.216.34"), self._vless_node("ip6", "2606:4700:4700::1111")],
                    clash_secret="test-secret",
                    cache_path=os.path.join(td, "cache.db"),
                    auto_redirect=False,
                ),
                "auto_redirect.json": builder.build_singbox_config(
                    [self._vless_node("dom", "vpn.example.com")],
                    clash_secret="test-secret",
                    cache_path=os.path.join(td, "cache.db"),
                    auto_redirect=True,
                ),
                "allowlist.json": builder.build_singbox_config(
                    [self._vless_node("dom", "vpn.example.com")],
                    clash_secret="test-secret",
                    cache_path=os.path.join(td, "cache.db"),
                    agent_policy="allowlist",
                    allow_presets="ai,git",
                ),
            }
            for name, cfg in configs.items():
                p = Path(td) / name
                p.write_text(json.dumps(cfg), encoding="utf-8")
                res = subprocess.run([sb_bin, "check", "-c", str(p)], capture_output=True, text=True, timeout=15)
                self.assertEqual(res.returncode, 0, f"{name}: {res.stderr or res.stdout}")


if __name__ == "__main__":
    unittest.main()
