import io
import json
import os
import signal
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / "lib") not in sys.path:
    sys.path.insert(0, str(ROOT / "lib"))


class TestWave3Performance(unittest.TestCase):
    def test_w31_two_phase_urltest_filters_dead_tcp_passes_udp_and_emits_stderr_progress(self):
        from ubuntu_vpn import catalog, config, prober

        nodes = [
            {"type": "vless", "tag": "Alive-VLESS-1", "server": "v1.example.com", "server_port": 443, "uuid": "u1"},
            {"type": "trojan", "tag": "Alive-Trojan-2", "server": "t2.example.com", "server_port": 443, "password": "p2"},
            {"type": "vless", "tag": "Dead-TCP-3", "server": "dead3.example.com", "server_port": 443, "uuid": "u3"},
            {"type": "vmess", "tag": "Dead-TCP-4", "server": "dead4.example.com", "server_port": 443, "uuid": "u4"},
            {"type": "hysteria2", "tag": "UDP-Hy2-5", "server": "hy5.example.com", "server_port": 8443, "password": "p5"},
            {
                "type": "wireguard",
                "tag": "UDP-WG-6",
                "server": "wg6.example.com",
                "server_port": 51820,
                "private_key": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
                "peer_public_key": "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=",
                "local_address": ["10.7.0.2/32"],
            },
        ]

        with tempfile.TemporaryDirectory() as tmp:
            state_dir = Path(tmp) / "state"
            run_dir = Path(tmp) / "run"
            state_dir.mkdir()
            run_dir.mkdir()
            fake_sb = Path(tmp) / "fake-sing-box"
            fake_sb.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            os.chmod(fake_sb, 0o755)

            catalog.save_node_catalog(nodes, state_dir=str(state_dir))

            def fake_resolve(node):
                return node["tag"], "93.184.216.34"

            tcp_connect_calls = []

            def fake_fast_tcp(ip_str, port, timeout=1.2, fwmark=0xFF):
                tcp_connect_calls.append((ip_str, port))
                # Port 443 dead for dead3/dead4 simulated via per-node prefilter hook below
                return True

            def fake_prefilter_node(node, timeout=1.2):
                tag = node["tag"]
                proto = node["type"]
                if proto in {"hysteria2", "tuic", "wireguard"}:
                    return tag, "93.184.216.34", True
                if tag.startswith("Dead-TCP"):
                    return tag, "93.184.216.34", False
                return tag, "93.184.216.34", True

            l7_received_tags = []

            def fake_l7_batch(batch_nodes, **kwargs):
                progress_cb = kwargs.get("progress_cb")
                out = {}
                for idx, n in enumerate(batch_nodes, 1):
                    l7_received_tags.append(n["tag"])
                    ms = 40 + idx * 10
                    out[n["tag"]] = ms
                    if callable(progress_cb):
                        progress_cb(n["tag"], ms)
                return out

            out_buf = io.StringIO()
            err_buf = io.StringIO()
            with (
                mock.patch.object(config, "STATE_DIR", str(state_dir)),
                mock.patch.object(config, "RUN_VPN_DIR", str(run_dir)),
                mock.patch.object(catalog, "STATE_DIR", str(state_dir)),
                mock.patch.object(catalog, "RUN_VPN_DIR", str(run_dir)),
                mock.patch.object(prober, "STATE_DIR", str(state_dir)),
                mock.patch.object(prober, "RUN_VPN_DIR", str(run_dir)),
                mock.patch.object(prober, "SING_BOX_BIN", str(fake_sb)),
                mock.patch.object(prober, "_phase1_prefilter_node", side_effect=fake_prefilter_node),
                mock.patch.object(prober, "_urltest_batch_via_singbox", side_effect=fake_l7_batch),
                mock.patch.object(prober, "_batch_check_ip_reputation", return_value={}),
                redirect_stdout(out_buf),
                redirect_stderr(err_buf),
            ):
                rc = prober.urltest_catalog_nodes(tcp_only=False)

            self.assertEqual(rc, 0)
            # Dead TCP nodes MUST be excluded before Phase 2 ephemeral sing-box L7 URLTest!
            self.assertEqual(
                set(l7_received_tags),
                {"Alive-VLESS-1", "Alive-Trojan-2", "UDP-Hy2-5", "UDP-WG-6"},
            )
            # Live progress written to stderr
            self.assertIn("Phase 1", err_buf.getvalue())
            self.assertIn("Phase 2", err_buf.getvalue())

            saved_metrics = catalog.load_node_metrics(str(state_dir))
            self.assertFalse(saved_metrics["Dead-TCP-3"]["reachable"])
            self.assertIsNone(saved_metrics["Dead-TCP-3"]["latency_ms"])
            self.assertTrue(saved_metrics["Alive-VLESS-1"]["reachable"])
            self.assertTrue(saved_metrics["UDP-WG-6"]["reachable"])

    def test_w31_adaptive_vm_nat_concurrency_stepdown_and_sigint_partial_save(self):
        from ubuntu_vpn import catalog, config, prober

        # 1. Default VM-safe concurrency is within 12..16 (14) and steps down on timeout bursts
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("VPN_URLTEST_CONCURRENCY", None)
            c0 = prober.get_urltest_concurrency()
            self.assertGreaterEqual(c0, 12)
            self.assertLessEqual(c0, 16)

        c1 = prober.step_down_concurrency(14, wave_total=8, wave_timeouts=7)
        self.assertLess(c1, 14)
        self.assertGreaterEqual(c1, 4)
        c2 = prober.step_down_concurrency(c1, wave_total=8, wave_timeouts=8)
        self.assertEqual(c2, 4)
        # Healthy wave does NOT step down concurrency
        self.assertEqual(prober.step_down_concurrency(14, wave_total=8, wave_timeouts=2), 14)

        # 2. SIGINT during Phase 2 saves partial metrics collected so far and returns exit code 130
        nodes = [
            {"type": "vless", "tag": "Partial-OK-1", "server": "p1.example.com", "server_port": 443, "uuid": "u1"},
            {"type": "vless", "tag": "Interrupted-2", "server": "p2.example.com", "server_port": 443, "uuid": "u2"},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            state_dir = Path(tmp) / "state"
            run_dir = Path(tmp) / "run"
            state_dir.mkdir()
            run_dir.mkdir()
            fake_sb = Path(tmp) / "fake-sing-box"
            fake_sb.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            os.chmod(fake_sb, 0o755)
            catalog.save_node_catalog(nodes, state_dir=str(state_dir))

            def fake_prefilter(node, timeout=1.2):
                return node["tag"], "93.184.216.34", True

            def fake_l7_interrupt(batch_nodes, **kwargs):
                progress_cb = kwargs.get("progress_cb")
                if callable(progress_cb):
                    progress_cb("Partial-OK-1", 52)
                # Simulate user pressing Ctrl+C mid-batch
                os.kill(os.getpid(), signal.SIGINT)
                return {"Partial-OK-1": 52}

            orig_handler = signal.getsignal(signal.SIGINT)
            out_buf = io.StringIO()
            err_buf = io.StringIO()
            with (
                mock.patch.object(config, "STATE_DIR", str(state_dir)),
                mock.patch.object(config, "RUN_VPN_DIR", str(run_dir)),
                mock.patch.object(catalog, "STATE_DIR", str(state_dir)),
                mock.patch.object(catalog, "RUN_VPN_DIR", str(run_dir)),
                mock.patch.object(prober, "STATE_DIR", str(state_dir)),
                mock.patch.object(prober, "RUN_VPN_DIR", str(run_dir)),
                mock.patch.object(prober, "SING_BOX_BIN", str(fake_sb)),
                mock.patch.object(prober, "_phase1_prefilter_node", side_effect=fake_prefilter),
                mock.patch.object(prober, "_urltest_batch_via_singbox", side_effect=fake_l7_interrupt),
                mock.patch.object(prober, "_batch_check_ip_reputation", return_value={}),
                redirect_stdout(out_buf),
                redirect_stderr(err_buf),
            ):
                rc = prober.urltest_catalog_nodes(tcp_only=False)

            self.assertEqual(rc, 130)
            self.assertEqual(signal.getsignal(signal.SIGINT), orig_handler)
            saved = catalog.load_node_metrics(str(state_dir))
            self.assertIn("Partial-OK-1", saved)
            self.assertEqual(saved["Partial-OK-1"]["latency_ms"], 52)
            self.assertTrue(saved["Partial-OK-1"]["reachable"])


if __name__ == "__main__":
    unittest.main()
