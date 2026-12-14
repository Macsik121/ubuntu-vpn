import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CTL_SH = ROOT / "lib" / "vpn-ctl.sh"
CTL_PY = ROOT / "lib" / "ubuntu_vpn" / "ctl.py"


def run_ctl(*args: str, stdin: str = "", env=None) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-E", "-s", str(CTL_PY), *args],
        input=stdin,
        capture_output=True,
        text=True,
        env=env,
    )


class TestWave1ThinBashControlPlane(unittest.TestCase):
    def test_vpn_ctl_has_no_inline_python_heredocs_and_no_secret_in_argv(self):
        src = CTL_SH.read_text(encoding="utf-8")
        self.assertNotIn("python3 - <<", src)
        self.assertNotRegex(src, r"python3\s+-\s+\"")
        self.assertNotIn("<<'PYEOF'", src)
        # Clash API secret must never be passed as a process argument (visible in `ps`/`/proc/*/cmdline`)
        self.assertNotIn('-H "Authorization: Bearer ${secret}"', src)
        self.assertNotRegex(src, r"uvpn_ctl[^\n]*\"\$secret\"")
        self.assertTrue(CTL_PY.is_file())

    def test_set_default_node_and_sync_runtime(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "config.active.json"
            cfg = {
                "inbounds": [{"type": "direct", "tag": "dns-in", "listen": "0.0.0.0", "listen_port": 5353}],
                "outbounds": [
                    {"type": "selector", "tag": "proxy-select", "outbounds": ["auto-proxy", "DE-1"], "default": "auto-proxy"}
                ],
                "experimental": {"clash_api": {"secret": "restored-secret-xyz"}},
            }
            cfg_path.write_text(json.dumps(cfg), encoding="utf-8")

            r_ok = run_ctl("set-default-node", str(cfg_path), "DE-1")
            self.assertEqual(r_ok.returncode, 0, r_ok.stderr)
            saved = json.loads(cfg_path.read_text(encoding="utf-8"))
            self.assertEqual(saved["outbounds"][0]["default"], "DE-1")
            self.assertEqual(stat.S_IMODE(cfg_path.stat().st_mode), 0o600)

            r_missing = run_ctl("set-default-node", str(cfg_path), "Unknown-Node")
            self.assertEqual(r_missing.returncode, 2)

            secret_file = Path(tmp) / "clash_secret"
            r_sync = run_ctl("sync-runtime", str(cfg_path), str(secret_file), "1053")
            self.assertEqual(r_sync.returncode, 0, r_sync.stderr)
            synced = json.loads(cfg_path.read_text(encoding="utf-8"))
            self.assertEqual(synced["inbounds"][0]["listen"], "127.0.0.1")
            self.assertEqual(synced["inbounds"][0]["listen_port"], 1053)
            self.assertEqual(secret_file.read_text(encoding="utf-8").strip(), "restored-secret-xyz")
            self.assertIn(stat.S_IMODE(secret_file.stat().st_mode), (0o600, 0o640))

    def test_status_card_preflight_and_live_metric_formatters(self):
        payload = {
            "mode": "strict",
            "state": "UP",
            "pin_mode": "MANUAL",
            "auto_failover": False,
            "singbox_running": True,
            "singbox_uptime": "00:10:00",
            "tun_up": True,
            "tun_iface": "sing-tun",
            "active_node": "NL-1",
            "delay_ms": 51,
            "total_nodes": 1,
            "catalog_total": 7,
            "node_info": {"catalog_index": 3, "catalog_total": 7, "type": "vless", "server": "nl.example.com", "server_port": 443},
            "egress": {"ok": True, "ip": "203.0.113.5", "country": "NL", "org": "AS1 Test"},
        }
        r_card = run_ctl("status-card", "9099", stdin=json.dumps(payload))
        self.assertEqual(r_card.returncode, 0, r_card.stderr)
        self.assertIn("NL-1 (51 ms)  [#3/7]", r_card.stdout)
        self.assertIn("Pinning: MANUAL | Auto-Failover: OFF", r_card.stdout)
        self.assertIn("1 active in sing-box / 7 total in catalog", r_card.stdout)
        self.assertIn("http://127.0.0.1:9099", r_card.stdout)

        r_rej = run_ctl(
            "preflight-msg",
            "reject",
            "Old-Node",
            stdin=json.dumps({"ok": False, "tag": "Dead-1", "error": "TCP unreachable"}),
        )
        self.assertEqual(r_rej.returncode, 0)
        self.assertIn("REJECTED: 'Dead-1' failed preflight (TCP unreachable)", r_rej.stdout)
        self.assertIn("'Old-Node' kept running untouched", r_rej.stdout)

        r_okm = run_ctl("preflight-msg", "ok", "", stdin=json.dumps({"ok": True, "tag": "Good-1", "latency_ms": 88}))
        self.assertIn("Preflight OK: 'Good-1' (88 ms)", r_okm.stdout)

        r_live = run_ctl(
            "print-live-metric",
            stdin=json.dumps(
                {"tag": "Good-1", "latency_ms": 90, "checked": True, "hosting": True, "exit_ip": "203.0.113.9", "country": "DE"}
            ),
        )
        self.assertIn("Active Node   : Good-1 | 90 ms | VPN/HOSTING*", r_live.stdout)
        self.assertIn("Verified Exit : 203.0.113.9 (DE)", r_live.stdout)

    def test_resolve_marked_ip_literal_and_clash_list_reads_secret_from_file(self):
        r_ip = run_ctl("resolve-marked", "93.184.216.34")
        self.assertEqual(r_ip.returncode, 0)
        self.assertEqual(r_ip.stdout.strip(), "93.184.216.34")

        with tempfile.TemporaryDirectory() as tmp:
            secret_file = Path(tmp) / "clash_secret"
            secret_file.write_text("file-only-secret\n", encoding="utf-8")
            cfg_path = Path(tmp) / "config.active.json"
            cfg_path.write_text(
                json.dumps(
                    {"outbounds": [{"type": "selector", "tag": "proxy-select", "outbounds": ["auto-proxy", "A", "B"], "default": "A"}]}
                ),
                encoding="utf-8",
            )
            # Clash API unreachable in direct mode -> falls back to configured nodes from config.active.json
            r_list = run_ctl("clash-list", "http://127.0.0.1:9", str(secret_file), "direct", str(cfg_path))
            self.assertEqual(r_list.returncode, 0, r_list.stderr)
            self.assertIn("Configured nodes (VPN stopped; default: A)", r_list.stdout)
            self.assertNotIn("file-only-secret", r_list.stdout + r_list.stderr)

            r_idx = run_ctl("resolve-index", "http://127.0.0.1:9", str(secret_file), str(cfg_path), "3")
            self.assertEqual(r_idx.returncode, 0, r_idx.stderr)
            self.assertEqual(r_idx.stdout.strip(), "B")
            r_bad = run_ctl("resolve-index", "http://127.0.0.1:9", str(secret_file), str(cfg_path), "9")
            self.assertNotEqual(r_bad.returncode, 0)

    def test_ctl_module_is_lightweight_stdlib_only(self):
        src = CTL_PY.read_text(encoding="utf-8")
        imported = set(re.findall(r"^(?:import|from)\s+([a-zA-Z_][\w]*)", src, re.M))
        self.assertNotIn("ubuntu_vpn", imported - {"__future__"})
        self.assertTrue(imported <= set(sys.stdlib_module_names) | {"__future__"}, imported)


if __name__ == "__main__":
    unittest.main()
