import http.client
import importlib.util
import json
import os
import re
import stat
import subprocess
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent


def _load_module(name: str, rel_path: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel_path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestSecurityHardening(unittest.TestCase):
    def _make_exec(self, path: Path, content: str) -> Path:
        path.write_text(content, encoding="utf-8")
        os.chmod(path, 0o755)
        return path

    @unittest.skipIf(os.name == "nt", "POSIX shell test — run inside Docker container on Windows")
    def test_collect_logs_rejects_injected_lines_flag(self):
        with tempfile.TemporaryDirectory() as td:
            env_file = Path(td) / ".env"
            env_file.write_text("COMPOSE_PROJECT_NAME=sec-test\n", encoding="utf-8")
            res = subprocess.run(
                [
                    "bash",
                    str(ROOT / "collect-logs.sh"),
                    "--env-file",
                    str(env_file),
                    "--scope",
                    "vpn",
                    "--lines",
                    "50; id",
                ],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("--lines must be a positive integer", res.stderr)

    @unittest.skipIf(os.name == "nt", "POSIX shell test — run inside Docker container on Windows")
    def test_diag_env_rejects_injected_omniroute_port_and_lines(self):
        with tempfile.TemporaryDirectory() as td:
            env_file = Path(td) / ".env"
            env_file.write_text("OMNIROUTE_PORT=20128;id\n", encoding="utf-8")
            bin_dir = Path(td) / "bin"
            bin_dir.mkdir()
            self._make_exec(bin_dir / "docker", "#!/bin/sh\nexit 0\n")
            env = os.environ.copy()
            env["PATH"] = f"{bin_dir}:{env['PATH']}"

            res_port = subprocess.run(
                ["bash", str(ROOT / "diag-env.sh"), "--env-file", str(env_file)],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(res_port.returncode, 0)
            self.assertIn("Invalid OMNIROUTE_PORT", res_port.stderr)

            env_file.write_text("OMNIROUTE_PORT=20128\n", encoding="utf-8")
            res_lines = subprocess.run(
                ["bash", str(ROOT / "diag-env.sh"), "--env-file", str(env_file), "--lines", "10$(whoami)"],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(res_lines.returncode, 0)
            self.assertIn("--lines must be a positive integer", res_lines.stderr)

    def test_vpn_sub_updater_blocks_private_ips_redirects_and_hardcoded_secret(self):
        updater = _load_module("vpn_sub_updater_sec", "container/vpn-sub-updater.py")

        # 1. Private / reserved / link-local / loopback hosts are rejected
        for blocked in [
            "127.0.0.1",
            "10.0.0.1",
            "172.17.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "::1",
            "fc00::1",
            "localhost",
        ]:
            self.assertTrue(updater.is_ssrf_host(blocked), f"Expected blocked host: {blocked}")

        # Public IPs and external domains are allowed
        self.assertFalse(updater.is_ssrf_host("1.1.1.1"))
        self.assertFalse(updater.is_ssrf_host("sub.example.net"))

        # 2. Redirect handler blocks redirects to loopback/private or non-http schemes
        handler = updater._SafeRedirectHandler()
        dummy_req = updater.urllib.request.Request("https://sub.example.net/list")
        for bad_target in [
            "http://127.0.0.1:9090/proxies",
            "http://169.254.169.254/latest/meta-data/",
            "http://172.17.0.1:8080/",
            "file:///etc/passwd",
        ]:
            with self.assertRaises(ValueError):
                handler.redirect_request(dummy_req, None, 302, "Found", {}, bad_target)

        # 3. Resolved DNS pointing to private/loopback IP is blocked before socket.connect
        with mock.patch.object(
            updater.socket,
            "getaddrinfo",
            return_value=[(updater.socket.AF_INET, updater.socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))],
        ):
            with self.assertRaises(ValueError):
                updater._create_safe_connection(("rebind.example.net", 443))

        # 4. Clash secret is generated with high entropy (never hardcoded fallback) and mode 0600
        with tempfile.TemporaryDirectory() as td:
            sec1 = updater.ensure_clash_secret(td)
            self.assertNotEqual(sec1, "dev-infra-secret")
            self.assertGreaterEqual(len(sec1), 48)
            secret_file = Path(td) / "clash_secret"
            self.assertTrue(secret_file.is_file())
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(os.stat(secret_file).st_mode), 0o600)
            # Second call returns same persisted secret
            self.assertEqual(updater.ensure_clash_secret(td), sec1)

        src = (ROOT / "container" / "vpn-sub-updater.py").read_text(encoding="utf-8")
        self.assertNotIn("dev-infra-secret", src)

    def test_vpn_status_server_security_headers_escaping_and_log_redaction(self):
        mod = _load_module("vpn_status_server_sec", "container/vpn-status-server.py")

        # 1. Port sanitization prevents attribute breakout in OmniRoute href
        self.assertEqual(mod._safe_port("20128"), "20128")
        self.assertEqual(mod._safe_port('20128" onclick="alert(1)'), "20128")
        self.assertEqual(mod._safe_port("999999"), "20128")

        with mock.patch.dict(os.environ, {"OMNIROUTE_PORT": '20128" onclick="alert(1)'}):
            rendered = mod.render_html(
                {
                    "timestamp": "2026-12-01 00:00:00 UTC",
                    "mode": "strict",
                    "state": "UP",
                    "tun_iface": "sing-tun",
                    "tun_up": True,
                    "singbox_running": True,
                    "selector_now": "auto-proxy",
                    "active_node": "NL-1",
                    "delay_ms": 50,
                    "reachable_nodes": 1,
                    "total_nodes": 1,
                    "egress": {"ok": True, "ip": "1.1.1.1", "country": "NL", "org": "Test"},
                    "updater_summary": "",
                    "recent_errors": [],
                }
            )
        self.assertNotIn("onclick=", rendered)
        self.assertIn("http://127.0.0.1:20128", rendered)

        # 2. Log redaction scrubs URLs, Bearer tokens, and secret/password fields
        redacted = mod._redact_log_line(
            "ERROR auth failed Authorization: Bearer super_secret_tok password=my_pw https://sub.host/sub/abc123"
        )
        self.assertNotIn("super_secret_tok", redacted)
        self.assertNotIn("my_pw", redacted)
        self.assertNotIn("abc123", redacted)

        # 3. Live HTTP handler emits hardened security headers
        srv = HTTPServer(("127.0.0.1", 0), mod.StatusHandler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
            conn.request("GET", "/healthz")
            resp = conn.getresponse()
            resp.read()
            self.assertEqual(resp.status, 200)
            self.assertEqual(resp.getheader("X-Content-Type-Options"), "nosniff")
            self.assertEqual(resp.getheader("X-Frame-Options"), "DENY")
            self.assertEqual(resp.getheader("Referrer-Policy"), "no-referrer")
            csp = resp.getheader("Content-Security-Policy") or ""
            self.assertIn("default-src 'none'", csp)
            conn.close()
        finally:
            srv.shutdown()
            srv.server_close()

    @unittest.skipIf(os.name == "nt", "POSIX shell test — run inside Docker container on Windows")
    def test_start_claude_blocks_shell_injection_and_executes_quoted_args_safely(self):
        with tempfile.TemporaryDirectory() as td:
            bin_dir = Path(td) / "bin"
            bin_dir.mkdir()
            marker = Path(td) / "pwned"
            args_log = Path(td) / "claude_args.txt"

            self._make_exec(bin_dir / "omniroute", "#!/bin/sh\nexit 0\n")
            self._make_exec(bin_dir / "curl", "#!/bin/sh\nexit 0\n")
            self._make_exec(
                bin_dir / "claude",
                f'#!/bin/sh\nprintf "%s\\n" "$@" > "{args_log}"\nexit 0\n',
            )

            env = os.environ.copy()
            env.update(
                {
                    "PATH": f"{bin_dir}:{env['PATH']}",
                    "HOME": td,
                    "ANTHROPIC_AUTH_TOKEN": "test-token",
                    "OMNIROUTE_PORT": "20128",
                }
            )

            # 1. Shell injection payload in -c must be rejected and never create marker file
            bad = subprocess.run(
                ["bash", str(ROOT / "start-claude.sh"), "-m", "1", "-c", f"claude; touch {marker}"],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(bad.returncode, 0)
            self.assertFalse(marker.exists(), "Shell injection executed!")

            # 2. Legitimate quoted command passes exact tokenized arguments without eval
            good = subprocess.run(
                ["bash", str(ROOT / "start-claude.sh"), "-m", "1", "-c", 'claude --resume "session 42"'],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(good.returncode, 0, good.stderr + good.stdout)
            self.assertEqual(args_log.read_text(encoding="utf-8").splitlines(), ["--resume", "session 42"])

    @unittest.skipIf(os.name == "nt", "POSIX shell test — run inside Docker container on Windows")
    def test_vpn_ctl_bootstrap_allow_rejects_invalid_hostname(self):
        env = os.environ.copy()
        env["VPN_CTL_ALLOW_NONROOT_TEST"] = "1"
        res = subprocess.run(
            ["bash", str(ROOT / "container/vpn-ctl.sh"), "bootstrap-allow", "-bad;host"],
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("Invalid bootstrap host", res.stderr)

    def test_lite_dockerfile_pinning_privilege_drop_and_ports(self):
        df = (ROOT / "Dockerfile").read_text(encoding="utf-8")
        # Both amd64 and arm64 sing-box digests must be pinned as 64-hex-char SHA256
        self.assertRegex(df, r"(?m)^ARG SING_BOX_SHA256_AMD64=[0-9a-f]{64}$")
        self.assertRegex(df, r"(?m)^ARG SING_BOX_SHA256_ARM64=[0-9a-f]{64}$")
        # No live GitHub API TOFU fallback in Dockerfile or release workflow
        self.assertNotIn("api.github.com/repos/SagerNet/sing-box", df)
        rel_wf = (ROOT / ".github" / "workflows" / "release-images.yml").read_text(encoding="utf-8")
        self.assertNotIn("api.github.com/repos/SagerNet/sing-box", rel_wf)
        self.assertIn("SING_BOX_SHA256_ARM64", rel_wf)

        # Dedicated unprivileged system users for VNC and VPN status dashboard
        self.assertIn("useradd -r -s /usr/sbin/nologin", df)
        self.assertIn(" vnc", df)
        self.assertIn(" vpnstatus", df)
        self.assertIn("chromium-policy.json /etc/chromium/policies/managed/dev-infra-policy.json", df)

        # lite stage exposes ONLY port 6080 (no 8080 or 20128)
        idx_lite_start = df.index("FROM base-net AS lite")
        idx_full_start = df.index("FROM base-net AS full-deps")
        lite_section = df[idx_lite_start:idx_full_start]
        self.assertRegex(lite_section, r"(?m)^EXPOSE 6080\s*$")
        self.assertNotIn("EXPOSE 8080", lite_section)

    def test_supervisord_drops_root_for_gui_and_status_services(self):
        sup = (ROOT / "supervisord.conf").read_text(encoding="utf-8")

        def _section(name: str) -> str:
            m = re.search(rf"\[program:{re.escape(name)}\](.*?)(?=\n\[program:|\Z)", sup, re.S)
            self.assertIsNotNone(m, f"Missing [program:{name}] in supervisord.conf")
            return m.group(1)

        self.assertIn("user=vpnstatus", _section("vpn-status"))
        for gui_prog in ["xvfb", "x11vnc", "novnc"]:
            sec = _section(gui_prog)
            self.assertIn("user=vnc", sec, f"[program:{gui_prog}] must run as unprivileged user=vnc")
        self.assertIn("-nolisten tcp", _section("xvfb"))

    def test_chromium_managed_policy_disables_autofill_and_locks_vpn_dns(self):
        policy_path = ROOT / "container" / "chromium-policy.json"
        self.assertTrue(policy_path.is_file(), "Missing container/chromium-policy.json")
        policy = json.loads(policy_path.read_text(encoding="utf-8"))
        self.assertIs(policy.get("PasswordManagerEnabled"), False)
        self.assertIs(policy.get("AutofillCreditCardEnabled"), False)
        self.assertIs(policy.get("AutofillAddressEnabled"), False)
        self.assertIs(policy.get("SafeBrowsingEnabled"), True)
        self.assertEqual(policy.get("DnsOverHttpsMode"), "off")
        self.assertEqual(policy.get("WebRtcIPHandling"), "disable_non_proxied_udp")

    def test_lite_compose_overlay_x11_notice_and_ci_validation(self):
        lite_compose = (ROOT / "docker-compose.lite.yaml").read_text(encoding="utf-8")
        self.assertIn("ports: !override", lite_compose)
        self.assertIn(":6080", lite_compose)
        self.assertNotIn(":8080", lite_compose)
        self.assertNotIn(":20128", lite_compose)

        ci_text = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        self.assertIn("docker-compose.lite.yaml", ci_text)

        x11_compose = (ROOT / "docker-compose.x11.yaml").read_text(encoding="utf-8")
        self.assertIn("SECURITY NOTICE", x11_compose)
        self.assertIn("xhost -local:", x11_compose)

    @unittest.skipIf(os.name == "nt", "POSIX shell test — run inside Docker container on Windows")
    def test_entrypoint_lite_profile_omits_code_server_config_and_unsets_anthropic_token(self):
        with tempfile.TemporaryDirectory() as td:
            bin_dir = Path(td) / "bin"
            bin_dir.mkdir()
            fake_vnc = self._make_exec(bin_dir / "x11vnc", '#!/bin/sh\necho "OBF:$2" > "$3"\n')
            home_dir = Path(td) / "home"
            stale_cfg = home_dir / ".config" / "code-server" / "config.yaml"
            stale_cfg.parent.mkdir(parents=True, exist_ok=True)
            stale_cfg.write_text("password: stale-secret\n", encoding="utf-8")

            env = os.environ.copy()
            env.update(
                {
                    "DEV_INFRA_PROFILE": "lite",
                    "DEV_INFRA_RUN_DIR": str(Path(td) / "run"),
                    "DEV_INFRA_HOME_DIR": str(home_dir),
                    "DEV_INFRA_SINGBOX_STATE_DIR": str(Path(td) / "sb"),
                    "DEV_INFRA_SUPERVISOR_LOG_DIR": str(Path(td) / "logs"),
                    "DEV_INFRA_SKIP_CHOWN": "1",
                    "DEV_INFRA_SKIP_VPN_INIT": "1",
                    "DEV_INFRA_SKIP_RESOLV_BACKUP": "1",
                    "X11VNC_BIN": str(fake_vnc),
                    "DEV_INFRA_SUPERVISORD_CMD": "env",
                    "VNC_PASSWORD": "StrongVncPassword123!",
                    "CODE_SERVER_PASSWORD": "",
                    "ANTHROPIC_AUTH_TOKEN": "should-not-leak-in-lite",
                }
            )
            res = subprocess.run(
                ["bash", str(ROOT / "container/entrypoint.sh")],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertFalse(stale_cfg.exists(), "Stale code-server config.yaml must be removed in lite mode")
            self.assertNotIn("ANTHROPIC_AUTH_TOKEN=", res.stdout)
            self.assertNotIn("CODE_SERVER_PASSWORD=", res.stdout)
            self.assertNotIn("VNC_PASSWORD=", res.stdout)

    @unittest.skipIf(os.name == "nt", "POSIX shell test — run inside Docker container on Windows")
    def test_vpn_ctl_bootstrap_allow_scopes_uid_zero_owner_match(self):
        with tempfile.TemporaryDirectory() as td:
            bin_dir = Path(td) / "bin"
            run_dir = Path(td) / "run"
            bin_dir.mkdir()
            log_file = Path(td) / "ipt.log"
            self._make_exec(
                bin_dir / "iptables-nft",
                f'#!/bin/sh\necho "IPT4:$*" >> "{log_file}"\n[ "$1" = "-D" ] && exit 1\nexit 0\n',
            )
            self._make_exec(
                bin_dir / "ip6tables-nft",
                f'#!/bin/sh\necho "IPT6:$*" >> "{log_file}"\n[ "$1" = "-D" ] && exit 1\nexit 0\n',
            )
            self._make_exec(bin_dir / "ip", "#!/bin/sh\nexit 0\n")

            env = os.environ.copy()
            env["PATH"] = f"{bin_dir}:{env['PATH']}"
            env["VPN_CTL_ALLOW_NONROOT_TEST"] = "1"
            env["VPN_RUN_DIR"] = str(run_dir)
            res = subprocess.run(
                ["bash", str(ROOT / "container/vpn-ctl.sh"), "bootstrap-allow", "1.1.1.1"],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
            logged = log_file.read_text(encoding="utf-8")
            self.assertIn("-m owner --uid-owner 0 -d 127.0.0.11 -j ACCEPT", logged)
            self.assertIn("-m owner --uid-owner 0 -d 1.1.1.1 -p tcp --dport 443 -j ACCEPT", logged)

    @unittest.skipIf(os.name == "nt", "POSIX shell test — run inside Docker container on Windows")
    def test_run_env_blocks_non_loopback_bind_host_and_scopes_lite(self):
        with tempfile.TemporaryDirectory() as td:
            bin_dir = Path(td) / "bin"
            bin_dir.mkdir()
            self._make_exec(bin_dir / "docker", "#!/bin/sh\nexit 0\n")

            env_file = Path(td) / ".env"
            env_file.write_text(
                "BIND_HOST=0.0.0.0\nVNC_PASSWORD=StrongVncPass99!\nCODE_SERVER_PASSWORD=StrongCodePass99!\n",
                encoding="utf-8",
            )
            env = os.environ.copy()
            env["PATH"] = f"{bin_dir}:{env['PATH']}"

            # Non-loopback BIND_HOST without --allow-lan must fail closed
            res = subprocess.run(
                ["bash", str(ROOT / "run-env.sh"), "--profile", "lite", "--env-file", str(env_file), "--check-ports"],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("Refusing non-loopback BIND_HOST", res.stderr)

            # Loopback lite profile with weak/unset CODE_SERVER_PASSWORD and strong VNC_PASSWORD passes port check
            env_file.write_text(
                "BIND_HOST=127.0.0.1\nVNC_PASSWORD=StrongVncPass99!\nCODE_SERVER_PASSWORD=CHANGE_ME\nNOVNC_PORT=56901\n",
                encoding="utf-8",
            )
            res_ok = subprocess.run(
                ["bash", str(ROOT / "run-env.sh"), "--profile", "lite", "--env-file", str(env_file), "--check-ports"],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(res_ok.returncode, 0, res_ok.stderr + res_ok.stdout)
            self.assertIn("noVNC", res_ok.stdout)
            self.assertNotIn("code-server", res_ok.stdout)
            self.assertNotIn("OmniRoute", res_ok.stdout)

        # Verify PowerShell parity
        ps1 = (ROOT / "run-env.ps1").read_text(encoding="utf-8")
        self.assertIn("[switch]$AllowLan", ps1)
        self.assertIn("Refusing non-loopback BIND_HOST", ps1)
        self.assertIn("docker-compose.lite.yaml", ps1)

    @unittest.skipIf(os.name == "nt", "POSIX shell test — run inside Docker container on Windows")
    def test_run_env_clamps_cpus_to_docker_ncpu(self):
        with tempfile.TemporaryDirectory() as td:
            bin_dir = Path(td) / "bin"
            bin_dir.mkdir()
            log_file = Path(td) / "docker_env.log"
            self._make_exec(
                bin_dir / "docker",
                "#!/bin/sh\n"
                'if [ "$1" = "info" ] && [ "$2" = "--format" ]; then\n'
                "  echo 5\n"
                "  exit 0\n"
                "fi\n"
                'if [ "$1" = "compose" ] && [ "$2" != "version" ]; then\n'
                f'  printf "CPUS=%s ARGS=%s\\n" "${{CPUS:-UNSET}}" "$*" >> "{log_file}"\n'
                "  exit 0\n"
                "fi\n"
                "exit 0\n",
            )

            env_file = Path(td) / ".env"
            env_file.write_text(
                "BIND_HOST=127.0.0.1\n"
                "VNC_PASSWORD=StrongVncPass99!\n"
                "NOVNC_PORT=56902\n"
                f"WORKSPACE_DIR={Path(td) / 'ws'}\n"
                "CPUS=6\n",
                encoding="utf-8",
            )
            env = os.environ.copy()
            env.pop("CPUS", None)
            env["PATH"] = f"{bin_dir}:{env['PATH']}"

            res = subprocess.run(
                [
                    "bash",
                    str(ROOT / "run-env.sh"),
                    "--profile",
                    "lite",
                    "--env-file",
                    str(env_file),
                    "--no-build",
                    "--detach",
                ],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
            self.assertIn("auto-clamped CPUS=5", res.stdout)
            self.assertIn("CPUS=5 ARGS=", log_file.read_text(encoding="utf-8"))

            # Values <= NCPU must NOT be clamped
            log_file.write_text("", encoding="utf-8")
            env_file.write_text(
                "BIND_HOST=127.0.0.1\n"
                "VNC_PASSWORD=StrongVncPass99!\n"
                "NOVNC_PORT=56902\n"
                f"WORKSPACE_DIR={Path(td) / 'ws'}\n"
                "CPUS=4\n",
                encoding="utf-8",
            )
            res2 = subprocess.run(
                [
                    "bash",
                    str(ROOT / "run-env.sh"),
                    "--profile",
                    "lite",
                    "--env-file",
                    str(env_file),
                    "--no-build",
                    "--detach",
                ],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(res2.returncode, 0, res2.stderr + res2.stdout)
            self.assertNotIn("auto-clamped", res2.stdout)
            self.assertIn("CPUS=UNSET ARGS=", log_file.read_text(encoding="utf-8"))

        # Verify PowerShell parity
        ps1 = (ROOT / "run-env.ps1").read_text(encoding="utf-8")
        self.assertIn("docker info --format '{{.NCPU}}'", ps1)
        self.assertIn("auto-clamped CPUS=", ps1)

    def test_base_compose_drops_all_caps_and_allows_blank_code_pw_for_lite(self):
        base = (ROOT / "docker-compose.yaml").read_text(encoding="utf-8")
        self.assertIn("cap_drop:\n      - ALL", base)
        for required_cap in ["NET_ADMIN", "SETUID", "SETGID", "CHOWN", "DAC_OVERRIDE", "FOWNER", "KILL"]:
            self.assertIn(f"- {required_cap}", base)
        self.assertNotIn("- NET_RAW", base)
        self.assertIn("CODE_SERVER_PASSWORD=${CODE_SERVER_PASSWORD:-}", base)
        self.assertNotIn("CODE_SERVER_PASSWORD=${CODE_SERVER_PASSWORD:?", base)

    @unittest.skipIf(os.name == "nt", "POSIX shell test — run inside Docker container on Windows")
    def test_start_chromium_optimizes_shm_and_headless_flags(self):
        with tempfile.TemporaryDirectory() as td:
            bin_dir = Path(td) / "bin"
            prof_dir = Path(td) / "profile"
            bin_dir.mkdir()
            prof_dir.mkdir()

            detect = self._make_exec(bin_dir / "detect.sh", "#!/bin/sh\necho :99\n")
            chrome = self._make_exec(bin_dir / "chromium", '#!/bin/sh\nprintf "%s\\n" "$*"\n')
            self._make_exec(bin_dir / "pgrep", "#!/bin/sh\nexit 1\n")
            self._make_exec(bin_dir / "xdpyinfo", "#!/bin/sh\nexit 0\n")

            env = os.environ.copy()
            env.update(
                {
                    "PATH": f"{bin_dir}:{env['PATH']}",
                    "HOME": td,
                    "CHROMIUM_PROFILE_DIR": str(prof_dir),
                    "DISPLAY_DETECT_BIN": str(detect),
                    "CHROMIUM_BIN": str(chrome),
                    "DEV_INFRA_SHM_MB": "2048",
                    "DEV_INFRA_DRI_DIR": str(Path(td) / "no-dri"),
                }
            )
            # Headless :99 with 2GB /dev/shm and no /dev/dri
            out_headless = subprocess.check_output(
                ["bash", str(ROOT / "container/start-chromium.sh")], env=env, text=True
            ).strip()
            self.assertNotIn("--disable-dev-shm-usage", out_headless)
            self.assertNotIn("--disable-frame-rate-limit", out_headless)
            self.assertNotIn("--disable-gpu-vsync", out_headless)
            self.assertIn("--start-maximized", out_headless)
            self.assertIn("--disable-gpu", out_headless)
            self.assertNotIn("--disable-software-rasterizer", out_headless)

            # Small /dev/shm (64MB) re-enables --disable-dev-shm-usage fallback
            env["DEV_INFRA_SHM_MB"] = "64"
            out_small_shm = subprocess.check_output(
                ["bash", str(ROOT / "container/start-chromium.sh")], env=env, text=True
            ).strip()
            self.assertIn("--disable-dev-shm-usage", out_small_shm)

            # WSLg (:0) keeps frame-rate / vsync bypass flags and fixed window geometry
            self._make_exec(detect, "#!/bin/sh\necho :0\n")
            env["DEV_INFRA_SHM_MB"] = "2048"
            out_wslg = subprocess.check_output(
                ["bash", str(ROOT / "container/start-chromium.sh")], env=env, text=True
            ).strip()
            wslg_tokens = out_wslg.split()
            self.assertIn("--disable-frame-rate-limit", wslg_tokens)
            self.assertIn("--disable-gpu-vsync", wslg_tokens)
            self.assertIn("--window-size=1280,800", wslg_tokens)
            self.assertNotIn("--start-maximized", wslg_tokens)
            self.assertNotIn("--disable-gpu", wslg_tokens)

    def test_singbox_config_blocks_direct_in_selector_and_interrupts_connections(self):
        updater = _load_module("vpn_sub_updater_switch", "container/vpn-sub-updater.py")
        nodes = [
            {"type": "vless", "tag": "NL-1", "server": "203.0.113.10", "server_port": 443, "uuid": "11111111-1111-1111-1111-111111111111"},
            {"type": "vless", "tag": "DE-2", "server": "203.0.113.20", "server_port": 443, "uuid": "22222222-2222-2222-2222-222222222222"},
        ]
        cfg = updater.build_singbox_config(nodes, clash_secret="secret123")
        by_tag = {ob["tag"]: ob for ob in cfg["outbounds"]}
        self.assertNotIn("direct", by_tag["proxy-select"]["outbounds"])
        self.assertIs(by_tag["proxy-select"].get("interrupt_exist_connections"), True)
        self.assertIs(by_tag["auto-proxy"].get("interrupt_exist_connections"), True)

    @unittest.skipIf(os.name == "nt", "POSIX shell test — run inside Docker container on Windows")
    def test_vpn_ctl_select_blocks_direct_restarts_cleanly_and_rolls_back_dead_node(self):
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            run_dir = td_path / "run"
            vpn_dir = run_dir / "vpn"
            state_dir = td_path / "state"
            bin_dir = td_path / "bin"
            vpn_dir.mkdir(parents=True)
            state_dir.mkdir(parents=True)
            bin_dir.mkdir(parents=True)

            (vpn_dir / "clash_secret").write_text("test-secret-xyz\n", encoding="utf-8")
            (vpn_dir / "mode").write_text("strict\n", encoding="utf-8")
            cache_db = state_dir / "cache.db"
            cache_db.write_text("stale-cache", encoding="utf-8")

            cfg_path = state_dir / "config.active.json"
            cfg_path.write_text(
                json.dumps(
                    {
                        "outbounds": [
                            {"type": "selector", "tag": "proxy-select", "outbounds": ["auto-proxy", "NL-1", "DEAD-2"], "default": "auto-proxy"},
                            {"type": "urltest", "tag": "auto-proxy", "outbounds": ["NL-1", "DEAD-2"]},
                        ]
                    }
                ),
                encoding="utf-8",
            )

            sup_log = td_path / "supervisorctl.log"
            self._make_exec(bin_dir / "supervisorctl", f'#!/bin/sh\necho "$*" >> "{sup_log}"\nexit 0\n')
            self._make_exec(bin_dir / "iptables-nft", '#!/bin/sh\n[ "$1" = "-D" ] && exit 1\nexit 0\n')
            self._make_exec(bin_dir / "ip6tables-nft", '#!/bin/sh\n[ "$1" = "-D" ] && exit 1\nexit 0\n')
            self._make_exec(bin_dir / "ip", "#!/bin/sh\nexit 0\n")

            clash_events = []
            egress_state = {"ok": True, "ip": "198.51.100.42", "country": "NL", "org": "TestVPN"}

            class MockApiHandler(BaseHTTPRequestHandler):
                def log_message(self, format, *args):
                    return

                def do_GET(self):
                    if self.path == "/proxies":
                        body = json.dumps(
                            {
                                "proxies": {
                                    "proxy-select": {"now": "auto-proxy", "all": ["auto-proxy", "NL-1", "DEAD-2", "direct"]},
                                    "auto-proxy": {"now": "NL-1", "all": ["NL-1", "DEAD-2"]},
                                }
                            }
                        ).encode("utf-8")
                        self.send_response(200)
                        self.end_headers()
                        self.wfile.write(body)
                        return
                    if self.path.startswith("/api/status"):
                        clash_events.append(("STATUS", self.path))
                        body = json.dumps({"egress": egress_state}).encode("utf-8")
                        self.send_response(200)
                        self.end_headers()
                        self.wfile.write(body)
                        return
                    self.send_response(404)
                    self.end_headers()

                def do_DELETE(self):
                    clash_events.append(("DELETE", self.path))
                    self.send_response(204)
                    self.end_headers()

            srv = HTTPServer(("127.0.0.1", 0), MockApiHandler)
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                env = os.environ.copy()
                env.update(
                    {
                        "PATH": f"{bin_dir}:{env['PATH']}",
                        "DEV_INFRA_RUN_DIR": str(run_dir),
                        "DEV_INFRA_SINGBOX_STATE_DIR": str(state_dir),
                        "SING_BOX_BIN": str(td_path / "no-sing-box"),
                        "CLASH_API_URL": f"http://127.0.0.1:{port}",
                        "VPN_STATUS_URL": f"http://127.0.0.1:{port}",
                        "VPN_CTL_ALLOW_NONROOT_TEST": "1",
                        "VPN_CTL_SKIP_RESOLV": "1",
                        "VPN_CTL_SKIP_WAIT": "1",
                    }
                )

                # 1. Selecting 'direct' inside proxy-select MUST be rejected
                res_direct = subprocess.run(
                    ["bash", str(ROOT / "container/vpn-ctl.sh"), "select", "direct"],
                    env=env,
                    capture_output=True,
                    text=True,
                )
                self.assertNotEqual(res_direct.returncode, 0)
                self.assertIn("direct bypass inside proxy-select is blocked", res_direct.stderr)

                # 2. Selecting valid node '2' (NL-1) persists default, deletes cache.db, closes connections, restarts sing-box, verifies IP
                res_good = subprocess.run(
                    ["bash", str(ROOT / "container/vpn-ctl.sh"), "select", "2"],
                    env=env,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(res_good.returncode, 0, res_good.stderr + res_good.stdout)
                self.assertFalse(cache_db.exists(), "cache.db must be cleared on clean server switch")
                self.assertIn(("DELETE", "/connections"), clash_events)
                self.assertTrue(any(ev[0] == "STATUS" and "bust=1" in ev[1] for ev in clash_events))
                self.assertIn("restart sing-box", sup_log.read_text(encoding="utf-8"))
                self.assertIn("198.51.100.42 (NL)", res_good.stdout)
                updated_cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
                self.assertEqual(updated_cfg["outbounds"][0]["default"], "NL-1")
                self.assertIs(updated_cfg["outbounds"][0]["interrupt_exist_connections"], True)

                # 3. Selecting dead node '3' (DEAD-2) fails egress check and rolls back cleanly to NL-1
                egress_state.clear()
                egress_state.update({"ok": False, "error": "timeout"})
                res_dead = subprocess.run(
                    ["bash", str(ROOT / "container/vpn-ctl.sh"), "select", "3"],
                    env=env,
                    capture_output=True,
                    text=True,
                )
                self.assertNotEqual(res_dead.returncode, 0)
                self.assertIn("Rolling back cleanly to 'NL-1'", res_dead.stderr)
                rolled_cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
                self.assertEqual(rolled_cfg["outbounds"][0]["default"], "NL-1")
            finally:
                srv.shutdown()
                srv.server_close()

    def test_vpn_status_server_invalidates_geoip_cache_on_pid_change_and_bust(self):
        mod = _load_module("vpn_status_server_cache", "container/vpn-status-server.py")
        calls = []

        def fake_probe():
            n = len(calls) + 1
            calls.append(n)
            return {"ok": True, "ip": f"203.0.113.{n}", "country": "NL", "org": "VPN", "source": "api.ip.sb"}

        with mock.patch.object(mod, "_probe_egress_once", side_effect=fake_probe), \
             mock.patch.object(mod, "_probe_http_204", return_value=(True, "")):
            r1 = mod.probe_egress(force=False, active_node="NL-1", sb_pid="101", mode="strict")
            self.assertEqual(r1["ip"], "203.0.113.1")
            # Same node & same PID -> reuses cached GeoIP via 204 check
            r2 = mod.probe_egress(force=True, active_node="NL-1", sb_pid="101", mode="strict")
            self.assertEqual(r2["ip"], "203.0.113.1")
            # sing-box restarted (new PID) -> must invalidate cache and fetch fresh IP
            r3 = mod.probe_egress(force=False, active_node="NL-1", sb_pid="202", mode="strict")
            self.assertEqual(r3["ip"], "203.0.113.2")
            # Explicit bust_geoip=True -> must fetch fresh IP immediately
            r4 = mod.probe_egress(force=True, active_node="NL-1", bust_geoip=True, sb_pid="202", mode="strict")
            self.assertEqual(r4["ip"], "203.0.113.3")


if __name__ == "__main__":
    unittest.main()
