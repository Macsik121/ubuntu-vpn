"""Unit tests for Stage 4A browser/host consistency verifier (stdlib only, zero live network)."""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "check-browser-consistency.sh"
VPN_CTL = ROOT / "lib" / "vpn-ctl.sh"
INSTALL_SH = ROOT / "install.sh"
DEFAULT_SINGBOX = ROOT / ".tools" / "sing-box"
CACHED_SINGBOX = Path("/home/dev/projects/ubuntu-vpn/.tools/sing-box")


def _find_singbox() -> Path | None:
    env_bin = os.environ.get("SING_BOX_BIN", "").strip()
    for cand in (Path(env_bin) if env_bin else None, DEFAULT_SINGBOX, CACHED_SINGBOX):
        if cand is not None and cand.is_file():
            return cand
    return None


def _write_exec(path: Path, body: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body, encoding="utf-8", newline="\n")
    os.chmod(path, 0o755)


def _valid_active_config(
    *,
    default_domain_resolver: str = "dns-remote",
    dns_final: str = "dns-remote",
    dns_strategy: str = "ipv4_only",
    include_hijack_dns: bool = True,
    include_v6_reject: bool = True,
    tun_addresses: list[str] | None = None,
) -> dict:
    rules: list[dict] = [{"action": "sniff"}]
    if include_hijack_dns:
        rules.append({"protocol": "dns", "action": "hijack-dns"})
    if include_v6_reject:
        rules.append({"ip_version": 6, "action": "reject"})
    return {
        "dns": {
            "servers": [{"tag": "dns-remote", "type": "https", "server": "1.1.1.1"}],
            "final": dns_final,
            "strategy": dns_strategy,
        },
        "inbounds": [
            {
                "type": "tun",
                "tag": "tun-in",
                "address": tun_addresses if tun_addresses is not None else ["198.18.0.1/30"],
            }
        ],
        "outbounds": [{"type": "direct", "tag": "direct"}],
        "route": {
            "default_domain_resolver": default_domain_resolver,
            "rules": rules,
            "final": "proxy-select",
        },
    }


def _make_sandbox(tmp: Path) -> dict[str, Path]:
    paths = {
        "etc": tmp / "etc",
        "run": tmp / "run",
        "state": tmp / "state",
        "mock_bin": tmp / "mock-bin",
        "curl_log": tmp / "curl.log",
        "curl_env_log": tmp / "curl.env",
        "curl_count": tmp / "curl.count",
    }
    for key in ("etc", "run", "state", "mock_bin"):
        paths[key].mkdir(parents=True, exist_ok=True)
    return paths


def _write_mock_timedatectl(mock_bin: Path, tz: str) -> None:
    _write_exec(
        mock_bin / "timedatectl",
        "#!/usr/bin/env bash\n"
        f"printf '%s\\n' {json.dumps(tz)}\n",
    )


def _write_mock_curl(
    paths: dict[str, Path],
    responses: list[tuple[int, str, str]],
) -> None:
    """Create a mock curl that logs args + proxy env vars and returns scripted responses."""
    resp_file = paths["mock_bin"] / "curl_responses.json"
    resp_file.write_text(json.dumps(responses), encoding="utf-8", newline="\n")
    _write_exec(
        paths["mock_bin"] / "curl",
        f"""#!/usr/bin/env python3
import json, os, sys
from pathlib import Path

args_log = Path({str(paths["curl_log"])!r})
env_log = Path({str(paths["curl_env_log"])!r})
count_file = Path({str(paths["curl_count"])!r})
resp_file = Path({str(resp_file)!r})

idx = int(count_file.read_text().strip()) if count_file.exists() else 0
count_file.write_text(str(idx + 1), encoding="utf-8")

with args_log.open("a", encoding="utf-8") as f:
    f.write(json.dumps(sys.argv[1:]) + "\\n")

proxy_keys = [
    "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
    "http_proxy", "https_proxy", "all_proxy", "no_proxy",
]
seen = {{k: os.environ[k] for k in proxy_keys if k in os.environ}}
with env_log.open("a", encoding="utf-8") as f:
    f.write(json.dumps(seen) + "\\n")

items = json.loads(resp_file.read_text(encoding="utf-8"))
rc, out, err = items[min(idx, len(items) - 1)]
if out:
    sys.stdout.write(out)
if err:
    sys.stderr.write(err)
raise SystemExit(rc)
""",
    )


def _base_env(paths: dict[str, Path], extra: dict[str, str] | None = None) -> dict[str, str]:
    env = os.environ.copy()
    env["PATH"] = f"{paths['mock_bin']}:{env.get('PATH', '/usr/bin:/bin')}"
    env["HOST_VPN_ETC_DIR"] = str(paths["etc"])
    env["HOST_VPN_ENV_FILE"] = str(paths["etc"] / "vpn.env")
    env["HOST_VPN_RUN_DIR"] = str(paths["run"])
    env["HOST_VPN_STATE_DIR"] = str(paths["state"])
    env["VPN_MIXED_PORT"] = "2288"
    env.pop("VPN_GEOIP_API_URL", None)
    env.pop("VPN_SYNC_LOCALE", None)
    env.pop("VPN_IPV6_MODE", None)
    env.pop("VPN_CONSISTENCY_BIN", None)
    env.pop("HOST_VPN_LIB_DIR", None)
    if extra:
        env.update(extra)
    return env


class TestStage4Consistency(unittest.TestCase):
    def test_permissions_line_endings_and_bash_syntax(self) -> None:
        self.assertTrue(SCRIPT.is_file(), f"Missing {SCRIPT}")
        self.assertTrue(os.access(SCRIPT, os.X_OK), f"Missing +x on {SCRIPT}")
        mode = stat.S_IMODE(SCRIPT.stat().st_mode)
        self.assertEqual(mode & 0o111, 0o111, f"Expected 0755-compatible exec bits, got {oct(mode)}")

        for path in (SCRIPT, VPN_CTL, INSTALL_SH):
            raw = path.read_bytes()
            self.assertNotIn(b"\r", raw, f"CRLF found in {path}")
            res = subprocess.run(["bash", "-n", str(path)], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, f"bash -n failed on {path}: {res.stderr}")

        ls = subprocess.run(
            ["git", "ls-files", "-s", "--", "scripts/check-browser-consistency.sh"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
        )
        if ls.returncode == 0 and ls.stdout.strip():
            self.assertTrue(
                ls.stdout.startswith("100755 "),
                f"Expected git index mode 100755, got: {ls.stdout.strip()}",
            )

    def test_help_and_unknown_option(self) -> None:
        for flag in ("-h", "--help"):
            r = subprocess.run([str(SCRIPT), flag], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("--json", r.stdout)
            self.assertIn("--dry-run", r.stdout)

        r_bad = subprocess.run([str(SCRIPT), "--definitely-invalid"], capture_output=True, text=True)
        self.assertEqual(r_bad.returncode, 2)
        self.assertIn("Unknown option", r_bad.stderr)

    def test_dry_run_exits_zero_without_calling_curl(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            paths = _make_sandbox(Path(tmp))
            _write_mock_curl(paths, [(0, "{}", "")])
            r = subprocess.run(
                [str(SCRIPT), "--dry-run"],
                env=_base_env(paths),
                capture_output=True,
                text=True,
            )
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("[dry-run]", r.stdout)
            self.assertFalse(paths["curl_log"].exists(), "curl must not be called in --dry-run")

    def test_direct_mode_refuses_geoip_probe(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            paths = _make_sandbox(Path(tmp))
            (paths["run"] / "mode").write_text("direct\n", encoding="utf-8")
            _write_mock_curl(paths, [(0, '{"ip":"1.2.3.4","country":"US","timezone":"UTC"}', "")])

            r_json = subprocess.run(
                [str(SCRIPT), "--json"],
                env=_base_env(paths),
                capture_output=True,
                text=True,
            )
            self.assertEqual(r_json.returncode, 1, r_json.stdout + r_json.stderr)
            data = json.loads(r_json.stdout)
            self.assertEqual(data["mode"], "direct")
            self.assertEqual(data["overall"], "MISMATCH")
            self.assertTrue(any("DIRECT" in w for w in data["warnings"]))
            self.assertFalse(paths["curl_log"].exists(), "curl must not be called in direct mode")

            r_txt = subprocess.run(
                [str(SCRIPT)],
                env=_base_env(paths),
                capture_output=True,
                text=True,
            )
            self.assertEqual(r_txt.returncode, 1)
            self.assertIn("MISMATCH", r_txt.stdout)
            self.assertIn("DIRECT", r_txt.stdout)
            self.assertFalse(paths["curl_log"].exists())

    def test_curl_uses_socks5h_https_and_strips_ambient_proxies(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            paths = _make_sandbox(Path(tmp))
            (paths["run"] / "mode").write_text("strict\n", encoding="utf-8")
            (paths["run"] / "locale.env").write_text("LANG=de_DE.UTF-8\n", encoding="utf-8")
            (paths["state"] / "config.active.json").write_text(
                json.dumps(_valid_active_config()), encoding="utf-8"
            )
            _write_mock_timedatectl(paths["mock_bin"], "Europe/Berlin")
            _write_mock_curl(
                paths,
                [(0, '{"ip":"203.0.113.42","country":"DE","timezone":"Europe/Berlin"}', "")],
            )
            env = _base_env(
                paths,
                {
                    "HTTP_PROXY": "http://127.0.0.1:9",
                    "HTTPS_PROXY": "http://127.0.0.1:9",
                    "ALL_PROXY": "socks5://127.0.0.1:9",
                    "NO_PROXY": "*",
                    "http_proxy": "http://127.0.0.1:9",
                    "https_proxy": "http://127.0.0.1:9",
                    "all_proxy": "socks5://127.0.0.1:9",
                    "no_proxy": "*",
                },
            )
            r = subprocess.run([str(SCRIPT), "--json"], env=env, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

            logged_args = json.loads(paths["curl_log"].read_text().splitlines()[0])
            self.assertIn("-4", logged_args)
            self.assertIn("-fsS", logged_args)
            self.assertNotIn("-L", logged_args)
            self.assertNotIn("--location", logged_args)
            p_idx = logged_args.index("--proxy")
            self.assertEqual(logged_args[p_idx + 1], "socks5h://127.0.0.1:2288")
            proto_idx = logged_args.index("--proto")
            self.assertEqual(logged_args[proto_idx + 1], "=https")
            mf_idx = logged_args.index("--max-filesize")
            self.assertEqual(logged_args[mf_idx + 1], "262144")

            logged_env = json.loads(paths["curl_env_log"].read_text().splitlines()[0])
            self.assertEqual(logged_env, {}, f"Ambient proxy env leaked to curl: {logged_env}")

    def test_rejects_http_and_ssrf_geoip_urls_before_curl(self) -> None:
        bad_urls = [
            "http://ipinfo.io/json",
            "https://169.254.169.254/json",
            "https://127.0.0.1/json",
            "https://10.0.0.1/json",
            "https://100.100.100.200/json",
        ]
        for bad_url in bad_urls:
            with self.subTest(url=bad_url), tempfile.TemporaryDirectory() as tmp:
                paths = _make_sandbox(Path(tmp))
                (paths["run"] / "mode").write_text("strict\n", encoding="utf-8")
                _write_mock_curl(paths, [(0, '{"ip":"1.2.3.4","country":"US","timezone":"UTC"}', "")])
                r = subprocess.run(
                    [str(SCRIPT), "--json"],
                    env=_base_env(paths, {"VPN_GEOIP_API_URL": bad_url}),
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(r.returncode, 1, f"{bad_url}: {r.stdout}\n{r.stderr}")
                data = json.loads(r.stdout)
                self.assertEqual(data["overall"], "MISMATCH")
                self.assertFalse(paths["curl_log"].exists(), f"curl should not run for {bad_url}")

    def test_full_match_json_and_human_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            paths = _make_sandbox(Path(tmp))
            (paths["run"] / "mode").write_text("strict\n", encoding="utf-8")
            (paths["run"] / "locale.env").write_text("LANG=de_DE.UTF-8\nLC_TIME=de_DE.UTF-8\n", encoding="utf-8")
            (paths["state"] / "config.active.json").write_text(
                json.dumps(_valid_active_config()), encoding="utf-8"
            )
            _write_mock_timedatectl(paths["mock_bin"], "Europe/Berlin")
            _write_mock_curl(
                paths,
                [(0, '{"ip":"203.0.113.42","country":"DE","timezone":"Europe/Berlin"}', "")],
            )
            r_json = subprocess.run(
                [str(SCRIPT), "--json"],
                env=_base_env(paths),
                capture_output=True,
                text=True,
            )
            self.assertEqual(r_json.returncode, 0, r_json.stdout + r_json.stderr)
            report = json.loads(r_json.stdout)
            self.assertEqual(
                set(report.keys()),
                {
                    "mode",
                    "exit_ip",
                    "exit_country",
                    "exit_timezone",
                    "host_timezone",
                    "timezone_status",
                    "host_locale",
                    "expected_locale",
                    "locale_status",
                    "dns_status",
                    "ipv6_mode",
                    "ipv6_status",
                    "overall",
                    "warnings",
                },
            )
            self.assertEqual(report["exit_ip"], "203.0.113.42")
            self.assertEqual(report["exit_country"], "DE")
            self.assertEqual(report["exit_timezone"], "Europe/Berlin")
            self.assertEqual(report["host_timezone"], "Europe/Berlin")
            self.assertEqual(report["timezone_status"], "MATCH")
            self.assertEqual(report["host_locale"], "de_DE.UTF-8")
            self.assertEqual(report["expected_locale"], "de_DE.UTF-8")
            self.assertEqual(report["locale_status"], "MATCH")
            self.assertEqual(report["dns_status"], "MATCH")
            self.assertEqual(report["ipv6_mode"], "block")
            self.assertEqual(report["ipv6_status"], "MATCH")
            self.assertEqual(report["overall"], "MATCH")
            self.assertEqual(report["warnings"], [])

            r_txt = subprocess.run(
                [str(SCRIPT)],
                env=_base_env(paths),
                capture_output=True,
                text=True,
            )
            self.assertEqual(r_txt.returncode, 0, r_txt.stdout + r_txt.stderr)
            for token in ("MATCH", "Intl.DateTimeFormat", "navigator.languages", "Geolocation", "WebRTC"):
                self.assertIn(token, r_txt.stdout)

    def test_timezone_mismatch_exits_one(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            paths = _make_sandbox(Path(tmp))
            (paths["run"] / "mode").write_text("strict\n", encoding="utf-8")
            (paths["run"] / "locale.env").write_text("LANG=de_DE.UTF-8\n", encoding="utf-8")
            (paths["state"] / "config.active.json").write_text(
                json.dumps(_valid_active_config()), encoding="utf-8"
            )
            _write_mock_timedatectl(paths["mock_bin"], "UTC")
            _write_mock_curl(
                paths,
                [(0, '{"ip":"203.0.113.42","country":"DE","timezone":"Europe/Berlin"}', "")],
            )
            r = subprocess.run([str(SCRIPT), "--json"], env=_base_env(paths), capture_output=True, text=True)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            report = json.loads(r.stdout)
            self.assertEqual(report["timezone_status"], "MISMATCH")
            self.assertEqual(report["overall"], "MISMATCH")
            joined = " ".join(report["warnings"])
            self.assertIn("locale-sync apply", joined)
            self.assertIn("GNOME Automatic Time Zone", joined)

    def test_locale_difference_sync_off_warn_sync_on_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            paths = _make_sandbox(Path(tmp))
            (paths["run"] / "mode").write_text("strict\n", encoding="utf-8")
            (paths["run"] / "locale.env").write_text("LANG=en_US.UTF-8\n", encoding="utf-8")
            (paths["state"] / "config.active.json").write_text(
                json.dumps(_valid_active_config()), encoding="utf-8"
            )
            _write_mock_timedatectl(paths["mock_bin"], "Europe/Berlin")
            _write_mock_curl(
                paths,
                [(0, '{"ip":"203.0.113.42","country":"DE","timezone":"Europe/Berlin"}', "")],
            )

            r_warn = subprocess.run(
                [str(SCRIPT), "--json"],
                env=_base_env(paths, {"VPN_SYNC_LOCALE": "0"}),
                capture_output=True,
                text=True,
            )
            self.assertEqual(r_warn.returncode, 0, r_warn.stdout + r_warn.stderr)
            rep_warn = json.loads(r_warn.stdout)
            self.assertEqual(rep_warn["expected_locale"], "de_DE.UTF-8")
            self.assertEqual(rep_warn["locale_status"], "WARN")
            self.assertEqual(rep_warn["overall"], "WARN")
            self.assertIn("Accept-Language", " ".join(rep_warn["warnings"]))
            self.assertIn("VPN_SYNC_LOCALE=1", " ".join(rep_warn["warnings"]))

            r_mis = subprocess.run(
                [str(SCRIPT), "--json"],
                env=_base_env(paths, {"VPN_SYNC_LOCALE": "1"}),
                capture_output=True,
                text=True,
            )
            self.assertEqual(r_mis.returncode, 1, r_mis.stdout + r_mis.stderr)
            rep_mis = json.loads(r_mis.stdout)
            self.assertEqual(rep_mis["locale_status"], "MISMATCH")
            self.assertEqual(rep_mis["overall"], "MISMATCH")

    def test_dns_mismatch_and_unreadable_config_warn(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            paths = _make_sandbox(Path(tmp))
            (paths["run"] / "mode").write_text("strict\n", encoding="utf-8")
            (paths["run"] / "locale.env").write_text("LANG=de_DE.UTF-8\n", encoding="utf-8")
            _write_mock_timedatectl(paths["mock_bin"], "Europe/Berlin")
            _write_mock_curl(
                paths,
                [(0, '{"ip":"203.0.113.42","country":"DE","timezone":"Europe/Berlin"}', "")],
            )

            # Missing config.active.json -> WARN (never false MATCH)
            r_miss = subprocess.run(
                [str(SCRIPT), "--json"],
                env=_base_env(paths),
                capture_output=True,
                text=True,
            )
            self.assertEqual(r_miss.returncode, 0, r_miss.stdout + r_miss.stderr)
            rep_miss = json.loads(r_miss.stdout)
            self.assertEqual(rep_miss["dns_status"], "WARN")
            self.assertEqual(rep_miss["ipv6_status"], "WARN")
            self.assertEqual(rep_miss["overall"], "WARN")
            self.assertIn("sudo", " ".join(rep_miss["warnings"]))

            # default_domain_resolver != dns-remote -> MISMATCH
            cfg_path = paths["state"] / "config.active.json"
            cfg_path.write_text(
                json.dumps(_valid_active_config(default_domain_resolver="dns-direct")),
                encoding="utf-8",
            )
            r_dns = subprocess.run(
                [str(SCRIPT), "--json"],
                env=_base_env(paths),
                capture_output=True,
                text=True,
            )
            self.assertEqual(r_dns.returncode, 1, r_dns.stdout + r_dns.stderr)
            rep_dns = json.loads(r_dns.stdout)
            self.assertEqual(rep_dns["dns_status"], "MISMATCH")
            self.assertEqual(rep_dns["overall"], "MISMATCH")

            # Missing hijack-dns -> MISMATCH
            cfg_path.write_text(
                json.dumps(_valid_active_config(include_hijack_dns=False)),
                encoding="utf-8",
            )
            r_hj = subprocess.run(
                [str(SCRIPT), "--json"],
                env=_base_env(paths),
                capture_output=True,
                text=True,
            )
            self.assertEqual(r_hj.returncode, 1)
            self.assertEqual(json.loads(r_hj.stdout)["dns_status"], "MISMATCH")

            # Unreadable (000) config as non-root -> WARN (not false MATCH)
            if os.geteuid() != 0:
                cfg_path.write_text(json.dumps(_valid_active_config()), encoding="utf-8")
                os.chmod(cfg_path, 0o000)
                try:
                    r_perm = subprocess.run(
                        [str(SCRIPT), "--json"],
                        env=_base_env(paths),
                        capture_output=True,
                        text=True,
                    )
                    self.assertEqual(r_perm.returncode, 0, r_perm.stdout + r_perm.stderr)
                    rep_perm = json.loads(r_perm.stdout)
                    self.assertEqual(rep_perm["dns_status"], "WARN")
                    self.assertEqual(rep_perm["ipv6_status"], "WARN")
                    self.assertEqual(rep_perm["overall"], "WARN")
                    self.assertIn("sudo", " ".join(rep_perm["warnings"]))
                finally:
                    os.chmod(cfg_path, 0o600)

    def test_ipv6_block_and_tunnel_checks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            paths = _make_sandbox(Path(tmp))
            (paths["run"] / "mode").write_text("strict\n", encoding="utf-8")
            (paths["run"] / "locale.env").write_text("LANG=de_DE.UTF-8\n", encoding="utf-8")
            _write_mock_timedatectl(paths["mock_bin"], "Europe/Berlin")
            _write_mock_curl(
                paths,
                [(0, '{"ip":"203.0.113.42","country":"DE","timezone":"Europe/Berlin"}', "")],
            )
            cfg_path = paths["state"] / "config.active.json"

            # block mode missing ip_version: 6 reject -> MISMATCH
            cfg_path.write_text(
                json.dumps(_valid_active_config(include_v6_reject=False)),
                encoding="utf-8",
            )
            r_blk = subprocess.run(
                [str(SCRIPT), "--json"],
                env=_base_env(paths, {"VPN_IPV6_MODE": "block"}),
                capture_output=True,
                text=True,
            )
            self.assertEqual(r_blk.returncode, 1)
            self.assertEqual(json.loads(r_blk.stdout)["ipv6_status"], "MISMATCH")

            # tunnel mode with IPv6 TUN address -> MATCH
            cfg_path.write_text(
                json.dumps(
                    _valid_active_config(
                        dns_strategy="prefer_ipv4",
                        include_v6_reject=False,
                        tun_addresses=["198.18.0.1/30", "fdfe:dcba:9876::1/126"],
                    )
                ),
                encoding="utf-8",
            )
            r_tun_ok = subprocess.run(
                [str(SCRIPT), "--json"],
                env=_base_env(paths, {"VPN_IPV6_MODE": "tunnel"}),
                capture_output=True,
                text=True,
            )
            self.assertEqual(r_tun_ok.returncode, 0, r_tun_ok.stdout + r_tun_ok.stderr)
            rep_tun_ok = json.loads(r_tun_ok.stdout)
            self.assertEqual(rep_tun_ok["ipv6_mode"], "tunnel")
            self.assertEqual(rep_tun_ok["ipv6_status"], "MATCH")
            self.assertEqual(rep_tun_ok["overall"], "MATCH")

            # tunnel mode without IPv6 TUN address -> MISMATCH
            cfg_path.write_text(
                json.dumps(_valid_active_config(dns_strategy="prefer_ipv4", include_v6_reject=False)),
                encoding="utf-8",
            )
            r_tun_bad = subprocess.run(
                [str(SCRIPT), "--json"],
                env=_base_env(paths, {"VPN_IPV6_MODE": "tunnel"}),
                capture_output=True,
                text=True,
            )
            self.assertEqual(r_tun_bad.returncode, 1)
            self.assertEqual(json.loads(r_tun_bad.stdout)["ipv6_status"], "MISMATCH")

    def test_default_fallback_and_ansi_sanitization_and_custom_no_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            paths = _make_sandbox(Path(tmp))
            (paths["run"] / "mode").write_text("strict\n", encoding="utf-8")
            (paths["run"] / "locale.env").write_text("LANG=de_DE.UTF-8\n", encoding="utf-8")
            (paths["state"] / "config.active.json").write_text(
                json.dumps(_valid_active_config()), encoding="utf-8"
            )
            _write_mock_timedatectl(paths["mock_bin"], "Europe/Berlin")
            _write_mock_curl(
                paths,
                [
                    (22, "", "curl: primary failed"),
                    (
                        0,
                        json.dumps(
                            {
                                "ip": "\x1b[31m203.0.113.99\x1b[0m",
                                "location": {
                                    "country_code": "\x1b[32mDE\x1b[0m",
                                    "timezone": "Europe/Berlin\x1b[0m",
                                },
                            }
                        ),
                        "",
                    ),
                ],
            )
            r_fb = subprocess.run([str(SCRIPT), "--json"], env=_base_env(paths), capture_output=True, text=True)
            self.assertEqual(r_fb.returncode, 0, r_fb.stdout + r_fb.stderr)
            rep_fb = json.loads(r_fb.stdout)
            self.assertEqual(rep_fb["exit_ip"], "203.0.113.99")
            self.assertEqual(rep_fb["exit_country"], "DE")
            self.assertEqual(rep_fb["exit_timezone"], "Europe/Berlin")
            self.assertNotIn("\x1b", r_fb.stdout)
            lines = paths["curl_log"].read_text().splitlines()
            self.assertEqual(len(lines), 2)
            self.assertIn("https://ipinfo.io/json", json.loads(lines[0]))
            self.assertIn("https://api.ipapi.is/", json.loads(lines[1]))

        with tempfile.TemporaryDirectory() as tmp:
            paths = _make_sandbox(Path(tmp))
            (paths["run"] / "mode").write_text("strict\n", encoding="utf-8")
            _write_mock_curl(paths, [(22, "", "custom failed")])
            r_cust = subprocess.run(
                [str(SCRIPT), "--json"],
                env=_base_env(paths, {"VPN_GEOIP_API_URL": "https://custom-geo.example.com/json"}),
                capture_output=True,
                text=True,
            )
            self.assertEqual(r_cust.returncode, 1)
            self.assertEqual(json.loads(r_cust.stdout)["overall"], "MISMATCH")
            self.assertEqual(len(paths["curl_log"].read_text().splitlines()), 1)

    def test_vpn_ctl_consistency_dispatch_and_install_staging(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            paths = _make_sandbox(Path(tmp))
            (paths["run"] / "mode").write_text("strict\n", encoding="utf-8")
            (paths["run"] / "locale.env").write_text("LANG=de_DE.UTF-8\n", encoding="utf-8")
            (paths["state"] / "config.active.json").write_text(
                json.dumps(_valid_active_config()), encoding="utf-8"
            )
            _write_mock_timedatectl(paths["mock_bin"], "Europe/Berlin")
            _write_mock_curl(
                paths,
                [(0, '{"ip":"203.0.113.42","country":"DE","timezone":"Europe/Berlin"}', "")],
            )
            env = _base_env(paths)
            r_help = subprocess.run(["bash", str(VPN_CTL), "--help"], env=env, capture_output=True, text=True)
            self.assertEqual(r_help.returncode, 0)
            self.assertIn("consistency [--json|--dry-run]", r_help.stdout)

            r_ctl = subprocess.run(
                ["bash", str(VPN_CTL), "consistency", "--json"],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(r_ctl.returncode, 0, r_ctl.stdout + r_ctl.stderr)
            self.assertEqual(json.loads(r_ctl.stdout)["overall"], "MATCH")

        sb_src = _find_singbox()
        if sb_src is None:
            self.skipTest("Pinned sing-box binary not present for install.sh staging test")

        with tempfile.TemporaryDirectory() as tmp:
            stage = Path(tmp)
            dirs = {
                "etc": stage / "etc",
                "lib": stage / "lib",
                "bin": stage / "bin",
                "state": stage / "state",
                "run": stage / "run",
                "log": stage / "log",
                "systemd": stage / "systemd",
                "openrc": stage / "openrc",
                "runit": stage / "runit-sv-defs",
                "runit_sv": stage / "runit-service",
                "runit_boot": stage / "runit-boot",
                "supervisor": stage / "supervisor",
                "polkit": stage / "polkit" / "actions",
                "nm": stage / "nm",
                "sleep": stage / "sleep" / "system-sleep",
                "elogind": stage / "elogind" / "system-sleep",
                "mock_bin": stage / "mock-bin",
            }
            for key in ("etc", "lib", "bin", "state", "run", "log", "openrc", "runit", "runit_sv", "runit_boot", "supervisor", "nm", "elogind", "mock_bin"):
                dirs[key].mkdir(parents=True, exist_ok=True)
            dirs["polkit"].parent.mkdir(parents=True, exist_ok=True)
            dirs["sleep"].parent.mkdir(parents=True, exist_ok=True)
            _write_exec(dirs["mock_bin"] / "nft", "#!/usr/bin/env bash\nexit 0\n")

            sb_dst = dirs["lib"] / "sing-box"
            shutil.copy2(sb_src, sb_dst)
            os.chmod(sb_dst, 0o755)

            install_env = os.environ.copy()
            install_env["PATH"] = f"{dirs['mock_bin']}:{install_env.get('PATH', '/usr/bin:/bin')}"
            install_env.update(
                {
                    "VPN_INSTALL_ALLOW_NONROOT": "1",
                    "VPN_INIT_BACKEND": "openrc",
                    "VPN_FW_BACKEND": "nftables-only",
                    "VPN_NFT_BIN": str(dirs["mock_bin"] / "nft"),
                    "HOST_VPN_ETC_DIR": str(dirs["etc"]),
                    "HOST_VPN_LIB_DIR": str(dirs["lib"]),
                    "HOST_VPN_BIN_DIR": str(dirs["bin"]),
                    "HOST_VPN_STATE_DIR": str(dirs["state"]),
                    "HOST_VPN_RUN_DIR": str(dirs["run"]),
                    "HOST_VPN_LOG_DIR": str(dirs["log"]),
                    "HOST_VPN_SYSTEMD_DIR": str(dirs["systemd"]),
                    "HOST_VPN_OPENRC_DIR": str(dirs["openrc"]),
                    "HOST_VPN_RUNIT_DIR": str(dirs["runit"]),
                    "HOST_VPN_RUNIT_SV_DIR": str(dirs["runit_sv"]),
                    "HOST_VPN_RUNIT_BOOT_DIR": str(dirs["runit_boot"]),
                    "HOST_VPN_SUPERVISOR_DIR": str(dirs["supervisor"]),
                    "HOST_VPN_POLKIT_DIR": str(dirs["polkit"]),
                    "HOST_VPN_NM_HOOK_DIR": str(dirs["nm"]),
                    "HOST_VPN_SLEEP_HOOK_DIR": str(dirs["sleep"]),
                    "HOST_VPN_ELOGIND_HOOK_DIR": str(dirs["elogind"]),
                }
            )
            r_inst = subprocess.run(
                ["bash", str(INSTALL_SH), "--skip-singbox-download", "--no-enable"],
                env=install_env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(r_inst.returncode, 0, r_inst.stdout + "\n" + r_inst.stderr)
            installed_script = dirs["lib"] / "check-browser-consistency.sh"
            self.assertTrue(installed_script.is_file())
            self.assertEqual(stat.S_IMODE(installed_script.stat().st_mode), 0o755)

            # Verify installed symlink vpn-ctl invokes installed check-browser-consistency.sh cleanly
            (dirs["run"] / "mode").write_text("strict\n", encoding="utf-8")
            (dirs["run"] / "locale.env").write_text("LANG=de_DE.UTF-8\n", encoding="utf-8")
            (dirs["state"] / "config.active.json").write_text(
                json.dumps(_valid_active_config()), encoding="utf-8"
            )
            _write_mock_timedatectl(dirs["mock_bin"], "Europe/Berlin")
            sb_paths = {
                "etc": dirs["etc"],
                "run": dirs["run"],
                "state": dirs["state"],
                "mock_bin": dirs["mock_bin"],
                "curl_log": stage / "curl.log",
                "curl_env_log": stage / "curl.env",
                "curl_count": stage / "curl.count",
            }
            _write_mock_curl(
                sb_paths,
                [(0, '{"ip":"203.0.113.42","country":"DE","timezone":"Europe/Berlin"}', "")],
            )
            r_staged = subprocess.run(
                [str(dirs["bin"] / "vpn-ctl"), "consistency", "--json"],
                env={
                    **install_env,
                    "HOST_VPN_ENV_FILE": str(dirs["etc"] / "vpn.env"),
                },
                capture_output=True,
                text=True,
            )
            self.assertEqual(r_staged.returncode, 0, r_staged.stdout + "\n" + r_staged.stderr)
            self.assertEqual(json.loads(r_staged.stdout)["overall"], "MATCH")


if __name__ == "__main__":
    unittest.main()
