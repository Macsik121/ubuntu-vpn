import importlib.util
import json
import os
import stat
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def load_updater():
    spec = importlib.util.spec_from_file_location(
        "host_vpn_sub_updater", ROOT / "lib" / "vpn-sub-updater.py"
    )
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


class TestWave0DiagRedactionAndBundle(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_updater()

    def test_two_layer_redaction_strips_all_canary_secrets(self):
        canaries = {
            "url_no_sub": "CANARY_RAW_URL_PATH_991122",
            "url_query": "CANARY_QUERY_TOKEN_334455",
            "uuid": "a1b2c3d4-e5f6-4789-abcd-ef0123456789",
            "pbk": "CANARY_REALITY_PBK_VALUE_778899",
            "sid": "cafebabe87654321",
            "pass": "CANARY_PASSWORD_SUPER_SECRET",
            "hwid": "CANARY_HWID_HEX_9988776655443322",
            "clash": "CANARY_CLASH_API_SECRET_TOKEN",
            "bearer": "CANARY_BEARER_HEADER_JWT_XYZ987",
            "wg_priv": "CANARY_WG_PRIVATE_KEY_MATERIAL_11",
        }

        env_raw = (
            f"VPN_SUBSCRIPTION_URL=https://my-panel.example.org:8443/{canaries['url_no_sub']}?tok={canaries['url_query']}\n"
            f"VPN_SUB_HWID={canaries['hwid']}\n"
            f"VPN_UPSTREAM_PROXY=http://user:{canaries['pass']}@10.0.2.2:3128\n"
            "VPN_FAIL_MODE=strict\n"
        )
        red_env = self.mod.redact_env_content(env_raw)
        self.assertIn("VPN_FAIL_MODE=strict", red_env)
        for name, secret in canaries.items():
            self.assertNotIn(secret, red_env, f"Leaked {name} in redacted env: {red_env}")

        cfg_obj = {
            "outbounds": [
                {
                    "type": "vless",
                    "tag": "DE-Node",
                    "server": "de.example.com",
                    "uuid": canaries["uuid"],
                    "tls": {
                        "reality": {
                            "public_key": canaries["pbk"],
                            "short_id": canaries["sid"],
                        }
                    },
                },
                {
                    "type": "trojan",
                    "password": canaries["pass"],
                },
            ],
            "endpoints": [
                {
                    "type": "wireguard",
                    "private_key": canaries["wg_priv"],
                }
            ],
            "experimental": {
                "clash_api": {
                    "external_controller": "127.0.0.1:9090",
                    "secret": canaries["clash"],
                }
            },
        }
        red_json = self.mod.redact_json_content(json.dumps(cfg_obj))
        for name, secret in canaries.items():
            self.assertNotIn(secret, red_json, f"Leaked {name} in redacted JSON: {red_json}")

        free_log = (
            f"Fetching https://arbitrary-host.net/{canaries['url_no_sub']} "
            f"Authorization: Bearer {canaries['bearer']} "
            f"x-hwid: {canaries['hwid']} "
            f"uuid={canaries['uuid']} pbk={canaries['pbk']} sid={canaries['sid']} "
            f"clash_secret={canaries['clash']} password={canaries['pass']} "
            f"vless://{canaries['uuid']}@host.example.com:443?pbk={canaries['pbk']}#Tag"
        )
        red_log = self.mod.redact_text(free_log)
        for name, secret in canaries.items():
            self.assertNotIn(secret, red_log, f"Leaked {name} in redacted text: {red_log}")

    def test_vpn_diag_autosave_bundle_canary_rotation_and_fast_slo(self):
        canaries = [
            "CANARY_SUB_PATH_NO_SUB_882211",
            "deadbeef-1234-4567-89ab-cdef01234567",
            "CANARY_PBK_SECRET_KEY_VALUE_42",
            "fedcba9876543210",
            "CANARY_TROJAN_PASSWORD_9000",
            "CANARY_HWID_SLOT_TOKEN_776655",
            "CANARY_CLASH_SECRET_554433",
            "CANARY_BEARER_SECRET_998877",
            "CANARY_WG_PRIVATE_KEY_112233",
        ]

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            etc_dir = base / "etc"
            state_dir = base / "state"
            run_dir = base / "run"
            log_dir = base / "log"
            user_state = base / "user_state"
            mock_bin = base / "bin"
            for d in (etc_dir, state_dir, run_dir, log_dir, user_state, mock_bin):
                d.mkdir(parents=True)

            env_file = etc_dir / "vpn.env"
            env_file.write_text(
                f"VPN_SUBSCRIPTION_URL=https://custom.domain.tld/{canaries[0]}?key=xyz\n"
                f"VPN_SUB_HWID={canaries[5]}\n"
                "VPN_FAIL_MODE=strict\n",
                encoding="utf-8",
            )
            os.chmod(env_file, 0o600)

            (run_dir / "mode").write_text("strict\n", encoding="utf-8")
            (run_dir / "state").write_text("UP\n", encoding="utf-8")
            (run_dir / "clash_secret").write_text(canaries[6] + "\n", encoding="utf-8")
            (run_dir / "active_node.json").write_text(
                json.dumps({"tag": "DE-Test", "server": "de.example.com", "server_port": 443}),
                encoding="utf-8",
            )

            cfg_active = {
                "outbounds": [
                    {
                        "type": "vless",
                        "tag": "DE-Test",
                        "server": "de.example.com",
                        "server_port": 443,
                        "uuid": canaries[1],
                        "password": canaries[4],
                        "tls": {
                            "enabled": True,
                            "reality": {"enabled": True, "public_key": canaries[2], "short_id": canaries[3]},
                        },
                    }
                ],
                "endpoints": [{"type": "wireguard", "tag": "WG", "private_key": canaries[8]}],
                "experimental": {"clash_api": {"secret": canaries[6]}},
            }
            (state_dir / "config.active.json").write_text(json.dumps(cfg_active), encoding="utf-8")
            os.chmod(state_dir / "config.active.json", 0o600)

            # Fast mock tools so diag runs offline deterministically and emits canary logs in journalctl
            def write_mock(name: str, body: str) -> None:
                p = mock_bin / name
                p.write_text("#!/usr/bin/env bash\n" + body + "\n", encoding="utf-8")
                os.chmod(p, 0o755)

            write_mock(
                "journalctl",
                f'echo "2026-12-14T20:00:00Z unit=$* url=https://leak.host/{canaries[0]} '
                f'Authorization: Bearer {canaries[7]} x-hwid={canaries[5]} uuid={canaries[1]} pbk={canaries[2]}"',
            )
            write_mock(
                "curl",
                'if [[ "$*" == *"ipinfo.io"* ]]; then echo \'{"ip":"93.184.216.34","country":"DE"}\'; '
                'elif [[ "$*" == *"api64.ipify"* ]]; then exit 28; '
                'else printf "200 0.12s"; fi',
            )
            write_mock("dig", 'echo "93.184.216.34"')
            write_mock("ping", 'echo "4 packets transmitted, 4 received, 0% packet loss"')

            # Pre-create 12 old diag directories to verify rotation keeps last 10
            diag_root = user_state / "ubuntu-vpn" / "diag"
            diag_root.mkdir(parents=True)
            for i in range(12):
                old_d = diag_root / f"diag-20260101-0000{i:02d}"
                old_d.mkdir()
                (old_d / "diag-report.txt").write_text("old\n", encoding="utf-8")

            env = os.environ.copy()
            env.update(
                {
                    "HOST_VPN_ETC_DIR": str(etc_dir),
                    "HOST_VPN_ENV_FILE": str(env_file),
                    "HOST_VPN_STATE_DIR": str(state_dir),
                    "HOST_VPN_RUN_DIR": str(run_dir),
                    "HOST_VPN_LOG_DIR": str(log_dir),
                    "XDG_STATE_HOME": str(user_state),
                    "PATH": f"{mock_bin}:{env.get('PATH', '')}",
                }
            )

            import resource

            ru0 = resource.getrusage(resource.RUSAGE_CHILDREN)
            t0 = time.monotonic()
            res = subprocess.run(
                ["bash", str(ROOT / "lib" / "vpn-diag.sh")],
                env=env,
                capture_output=True,
                text=True,
            )
            elapsed = time.monotonic() - t0
            ru1 = resource.getrusage(resource.RUSAGE_CHILDREN)
            cpu_elapsed = (ru1.ru_utime - ru0.ru_utime) + (ru1.ru_stime - ru0.ru_stime)
            self.assertLess(cpu_elapsed, 5.0, f"vpn-diag --fast CPU time exceeded 5.0s SLO: {cpu_elapsed:.2f}s")
            try:
                diag_bound = 15.0 if os.getloadavg()[0] > 2.0 else 5.0
            except OSError:
                diag_bound = 5.0
            self.assertLess(elapsed, diag_bound, f"vpn-diag --fast exceeded {diag_bound:.1f}s bound: {elapsed:.2f}s")

            combined_out = res.stdout + "\n" + res.stderr
            latest_link = diag_root / "latest"
            self.assertTrue(latest_link.is_symlink(), f"Missing latest symlink; output:\n{combined_out}")
            report_file = latest_link.resolve() / "diag-report.txt"
            self.assertTrue(report_file.is_file(), "Missing saved diag-report.txt")

            mode_bits = stat.S_IMODE(report_file.stat().st_mode)
            self.assertEqual(mode_bits, 0o600, f"Expected 0600 on diag-report.txt, got {oct(mode_bits)}")

            report_text = report_file.read_text(encoding="utf-8")
            # Required sections in saved report
            for required in (
                "[1/7]",
                "[7/7]",
                "devinfra-sing-box",
                "devinfra-vpn-updater",
                "devinfra-vpn-watchdog",
                "devinfra-vpn-status",
                "vpn.env",
                "config.active.json",
            ):
                self.assertIn(required, report_text)

            # Canary check: ZERO secret leaks in stdout/stderr OR saved diag-report.txt
            for secret in canaries:
                self.assertNotIn(secret, combined_out, f"Canary leaked to stdout/stderr: {secret}")
                self.assertNotIn(secret, report_text, f"Canary leaked to diag-report.txt: {secret}")

            # Rotation check: 12 old + 1 new -> strictly 10 diag-* directories remain
            remaining = sorted(p.name for p in diag_root.iterdir() if p.is_dir() and p.name.startswith("diag-"))
            self.assertEqual(len(remaining), 10, f"Expected 10 rotated bundles, got {remaining}")

            # Verify --no-save creates no additional bundle directory
            before_set = set(p.name for p in diag_root.iterdir())
            res_nosave = subprocess.run(
                ["bash", str(ROOT / "lib" / "vpn-diag.sh"), "--no-save"],
                env=env,
                capture_output=True,
                text=True,
            )
            after_set = set(p.name for p in diag_root.iterdir())
            self.assertEqual(before_set, after_set)
            for secret in canaries:
                self.assertNotIn(secret, res_nosave.stdout)

            # Verify --out writes 0600 and refuses symlink overwrite (O_NOFOLLOW)
            custom_out = base / "custom-diag.txt"
            subprocess.run(
                ["bash", str(ROOT / "lib" / "vpn-diag.sh"), "--out", str(custom_out)],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertTrue(custom_out.is_file())
            self.assertEqual(stat.S_IMODE(custom_out.stat().st_mode), 0o600)

            victim = base / "victim.txt"
            victim.write_text("DO_NOT_OVERWRITE\n", encoding="utf-8")
            evil_link = base / "evil-link.txt"
            evil_link.symlink_to(victim)
            res_sym = subprocess.run(
                ["bash", str(ROOT / "lib" / "vpn-diag.sh"), "--out", str(evil_link)],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(res_sym.returncode, 0)
            self.assertEqual(victim.read_text(encoding="utf-8"), "DO_NOT_OVERWRITE\n")

    def test_vpn_ctl_logs_targets_redaction_and_save(self):
        canaries = [
            "CANARY_LOGS_URL_SECRET_7711",
            "12345678-9abc-4def-8123-456789abcdef",
            "CANARY_LOGS_HWID_889900",
            "CANARY_LOGS_BEARER_JWT_4433",
        ]
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            etc_dir = base / "etc"
            state_dir = base / "state"
            run_dir = base / "run"
            user_state = base / "user_state"
            mock_bin = base / "bin"
            for d in (etc_dir, state_dir, run_dir, user_state, mock_bin):
                d.mkdir(parents=True)

            mock_jctl = mock_bin / "journalctl"
            mock_jctl.write_text(
                "#!/usr/bin/env bash\n"
                f'echo "JCTL_ARGS: $*"\n'
                f'echo "line1 url=https://panel.secret.tld/{canaries[0]} uuid={canaries[1]} '
                f'x-hwid: {canaries[2]} Authorization: Bearer {canaries[3]}"\n',
                encoding="utf-8",
            )
            os.chmod(mock_jctl, 0o755)

            env = os.environ.copy()
            env.update(
                {
                    "HOST_VPN_ETC_DIR": str(etc_dir),
                    "HOST_VPN_STATE_DIR": str(state_dir),
                    "HOST_VPN_RUN_DIR": str(run_dir),
                    "XDG_STATE_HOME": str(user_state),
                    "PATH": f"{mock_bin}:{env.get('PATH', '')}",
                }
            )

            ctl = str(ROOT / "lib" / "vpn-ctl.sh")

            # 1. Default ('all', -n 100) queries all 4 units and redacts every canary
            r_all = subprocess.run(["bash", ctl, "logs"], env=env, capture_output=True, text=True)
            self.assertEqual(r_all.returncode, 0, r_all.stderr + r_all.stdout)
            for unit in (
                "devinfra-sing-box.service",
                "devinfra-vpn-updater.service",
                "devinfra-vpn-watchdog.service",
                "devinfra-vpn-status.service",
            ):
                self.assertIn(unit, r_all.stdout)
            for sec in canaries:
                self.assertNotIn(sec, r_all.stdout)

            # 2. Specific service + -n 25 + --save persists 0600 redacted log snapshot
            r_save = subprocess.run(
                ["bash", ctl, "logs", "updater", "-n", "25", "--save"],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(r_save.returncode, 0, r_save.stderr + r_save.stdout)
            self.assertIn("devinfra-vpn-updater.service", r_save.stdout)
            self.assertIn("-n 25", r_save.stdout)
            for sec in canaries:
                self.assertNotIn(sec, r_save.stdout)

            # V3-NEW-19: saved logs live in logs/vpn-logs-*.txt outside diag-* prefix
            saved_logs = sorted((user_state / "ubuntu-vpn" / "logs").glob("vpn-logs-*.txt"))
            self.assertEqual(len(saved_logs), 1, f"Expected 1 saved log file; stdout={r_save.stdout}")
            self.assertFalse((user_state / "ubuntu-vpn" / "diag" / "latest").exists())
            self.assertEqual(stat.S_IMODE(saved_logs[0].stat().st_mode), 0o600)
            saved_txt = saved_logs[0].read_text(encoding="utf-8")
            for sec in canaries:
                self.assertNotIn(sec, saved_txt)

            # 3. Follow flag (-f) passes -f through stream redactor (mock journalctl exits cleanly after 1 print)
            r_follow = subprocess.run(
                ["bash", ctl, "logs", "sing-box", "-n", "10", "-f"],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(r_follow.returncode, 0, r_follow.stderr + r_follow.stdout)
            self.assertIn("-f", r_follow.stdout)
            for sec in canaries:
                self.assertNotIn(sec, r_follow.stdout)

            # 4. Invalid service target fails cleanly
            r_bad = subprocess.run(
                ["bash", ctl, "logs", "unknown-unit"],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(r_bad.returncode, 0)


if __name__ == "__main__":
    unittest.main()
