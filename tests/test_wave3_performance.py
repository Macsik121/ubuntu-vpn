import io
import json
import os
import signal
import sys
import tempfile
import time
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

    def test_w32_ip_reputation_disk_ttl_cache_strict_entry_vs_exit_separation(self):
        import stat
        from ubuntu_vpn import catalog, reputation

        with tempfile.TemporaryDirectory() as tmp:
            api_calls = []

            class _FakeResp:
                def __init__(self, payload):
                    self._raw = json.dumps(payload).encode("utf-8")

                def read(self):
                    return self._raw

                def __enter__(self):
                    return self

                def __exit__(self, *args):
                    return False

            class _FakeOpener:
                def open(self, req, timeout=5):
                    body = json.loads(req.data.decode("utf-8"))
                    api_calls.append(list(body))
                    rows = []
                    for ip_s in body:
                        rows.append(
                            {
                                "query": ip_s,
                                "status": "success",
                                "countryCode": "DE",
                                "org": "Clean Residential",
                                "as": "AS6805",
                                "mobile": False,
                                "proxy": False,
                                "hosting": ip_s.endswith(".74"),
                            }
                        )
                    return _FakeResp(rows)

            t0 = 1_700_000_000.0
            with mock.patch.object(reputation.urllib.request, "build_opener", return_value=_FakeOpener()):
                # 1. Cold miss at t0 -> 1 batch API call for both IPs
                res1 = reputation._batch_check_ip_reputation(
                    ["93.184.216.34", "194.34.133.74"],
                    state_dir=tmp,
                    now_ts=t0,
                )
                self.assertEqual(len(api_calls), 1)
                self.assertEqual(res1["93.184.216.34"]["ip_flag"], "CLEAN")
                self.assertFalse(res1["93.184.216.34"].get("verified_exit", False))
                self.assertEqual(res1["194.34.133.74"]["ip_flag"], "VPN/HOSTING")

                cache_file = Path(tmp) / "ip_reputation_cache.json"
                self.assertTrue(cache_file.is_file())
                self.assertEqual(stat.S_IMODE(cache_file.stat().st_mode), 0o644)
                raw_cache = json.loads(cache_file.read_text(encoding="utf-8"))
                self.assertEqual(raw_cache["schema_version"], 1)
                self.assertEqual(raw_cache["entry_ip"]["93.184.216.34"]["kind"], "entry_ip")
                self.assertFalse(raw_cache["entry_ip"]["93.184.216.34"]["verified_exit"])

                # 2. Warm hit at t0 + 23h (< 24h entry_ip TTL) -> ZERO network API calls!
                res2 = reputation._batch_check_ip_reputation(
                    ["93.184.216.34", "194.34.133.74"],
                    state_dir=tmp,
                    now_ts=t0 + 23 * 3600,
                )
                self.assertEqual(len(api_calls), 1, "Expected 0 extra API calls within 24h entry_ip TTL!")
                self.assertEqual(res2["93.184.216.34"]["ip_flag"], "CLEAN")

                # 3. Strict separation: entry_ip cache MUST NOT satisfy exit_ip lookup
                self.assertIsNone(
                    reputation.get_cached_ip_reputation("93.184.216.34", kind="exit_ip", state_dir=tmp, now_ts=t0 + 60)
                )

                # 4. Record verified live exit_ip (72h TTL, verified_exit=True -> '*' badge)
                catalog.record_live_node_metric(
                    tag="DE-Res-01",
                    latency_ms=48,
                    exit_ip="93.184.216.34",
                    hosting=False,
                    proxy=False,
                    mobile=False,
                    is_vpn=False,
                    country="DE",
                    org="AS6805",
                    state_dir=tmp,
                )
                exit_hit_48h = reputation.get_cached_ip_reputation(
                    "93.184.216.34",
                    kind="exit_ip",
                    state_dir=tmp,
                    now_ts=time.time() + 48 * 3600,
                )
                self.assertIsNotNone(exit_hit_48h)
                self.assertEqual(exit_hit_48h["kind"], "exit_ip")
                self.assertTrue(exit_hit_48h["verified_exit"])
                self.assertEqual(reputation.format_ip_reputation_badge(exit_hit_48h), "CLEAN*")

                # Expired exit_ip after 73h (> 72h TTL) -> None
                self.assertIsNone(
                    reputation.get_cached_ip_reputation(
                        "93.184.216.34",
                        kind="exit_ip",
                        state_dir=tmp,
                        now_ts=time.time() + 73 * 3600,
                    )
                )

                # 5. At t0 + 25h (> 24h entry_ip TTL), entry_ip cache expires and re-fetches from network
                #    AND even though 93.184.216.34 is in exit_ip cache, entry_ip result stays verified_exit=False!
                res3 = reputation._batch_check_ip_reputation(
                    ["93.184.216.34"],
                    state_dir=tmp,
                    now_ts=t0 + 25 * 3600,
                )
                self.assertEqual(len(api_calls), 2)
                self.assertFalse(res3["93.184.216.34"].get("verified_exit", False))

    def test_w33_combined_preflight_and_activate_single_invocation_and_zero_downtime_reject(self):
        from ubuntu_vpn import builder, catalog, cli, config, prober

        nodes = [
            {"type": "vless", "tag": "Dead-Node-1", "source": "happ", "server": "dead.example.com", "server_port": 443, "uuid": "u1"},
            {"type": "vless", "tag": "Live-Node-2", "source": "neko", "server": "live.example.net", "server_port": 443, "uuid": "u2"},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            etc_dir = Path(tmp) / "etc"
            state_dir = Path(tmp) / "state"
            run_dir = Path(tmp) / "run"
            for d in (etc_dir, state_dir, run_dir):
                d.mkdir()
            (run_dir / "clash_secret").write_text("w33secret\n", encoding="utf-8")
            catalog.save_node_catalog(nodes, state_dir=str(state_dir))
            (state_dir / "config.active.json").write_text('{"sentinel": "untouched"}', encoding="utf-8")
            catalog.persist_selected_node("Existing-Node", state_dir=str(state_dir), run_vpn_dir=str(run_dir))

            with (
                mock.patch.object(config, "ETC_DIR", str(etc_dir)),
                mock.patch.object(config, "STATE_DIR", str(state_dir)),
                mock.patch.object(config, "RUN_VPN_DIR", str(run_dir)),
                mock.patch.object(catalog, "STATE_DIR", str(state_dir)),
                mock.patch.object(catalog, "RUN_VPN_DIR", str(run_dir)),
                mock.patch.object(builder, "ETC_DIR", str(etc_dir)),
                mock.patch.object(builder, "STATE_DIR", str(state_dir)),
                mock.patch.object(builder, "RUN_VPN_DIR", str(run_dir)),
                mock.patch.object(prober, "STATE_DIR", str(state_dir)),
                mock.patch.object(prober, "RUN_VPN_DIR", str(run_dir)),
                mock.patch.object(cli, "ETC_DIR", str(etc_dir)),
                mock.patch.object(cli, "STATE_DIR", str(state_dir)),
                mock.patch.object(cli, "RUN_VPN_DIR", str(run_dir)),
                mock.patch.object(cli, "atomic_apply_config", return_value=(True, True, "")),
            ):
                # 1. Dead node rejected in single combined call -> 0ms downtime, config.active.json untouched
                with mock.patch.object(prober, "_probe_single_node", return_value=(False, 9999.0)):
                    ok_dead, tag_dead, err_dead = cli.preflight_and_activate_node(
                        "1", prev_node="Existing-Node", skip_validate=False
                    )
                self.assertFalse(ok_dead)
                self.assertEqual(tag_dead, "Dead-Node-1")
                self.assertIn("TCP unreachable", err_dead)
                self.assertEqual(
                    json.loads((state_dir / "config.active.json").read_text(encoding="utf-8")),
                    {"sentinel": "untouched"},
                )
                self.assertEqual((state_dir / "selected_node").read_text(encoding="utf-8").strip(), "Existing-Node")
                self.assertFalse(catalog.load_node_metrics(str(state_dir))["Dead-Node-1"]["reachable"])

                # 2. Live node preflighted + activated in one combined call
                with (
                    mock.patch.object(prober, "_probe_single_node", return_value=(True, 34.0)),
                    mock.patch.object(prober, "_resolve_node_host_ip", return_value=("Live-Node-2", "93.184.216.34")),
                    mock.patch.object(prober, "_urltest_batch_via_singbox", return_value={"Live-Node-2": 61}),
                ):
                    ok_live, tag_live, err_live = cli.preflight_and_activate_node(
                        "2", prev_node="Existing-Node", skip_validate=False
                    )
                self.assertTrue(ok_live, err_live)
                self.assertEqual(tag_live, "Live-Node-2")
                self.assertEqual((state_dir / "selected_node").read_text(encoding="utf-8").strip(), "Live-Node-2")

    def test_w33_select_best_ranks_clean_and_latency_skips_dead_and_supports_filters(self):
        import subprocess
        from ubuntu_vpn import builder, catalog, cli, config, prober

        nodes = [
            {"type": "vless", "tag": "DE-Mobile-LTE-1", "source": "happ", "server": "s1.example.com", "server_port": 443, "uuid": "u1"},
            {"type": "vless", "tag": "DE-StaleClean-Dead-2", "source": "happ", "server": "s2.example.com", "server_port": 443, "uuid": "u2"},
            {"type": "vless", "tag": "NL-Clean-Live-3", "source": "neko", "server": "s3.example.net", "server_port": 443, "uuid": "u3"},
            {"type": "vless", "tag": "FI-Hosting-Fast-4", "source": "neko", "server": "s4.example.net", "server_port": 443, "uuid": "u4"},
            {"type": "vless", "tag": "US-KnownTimeout-5", "source": "neko", "server": "s5.example.net", "server_port": 443, "uuid": "u5"},
        ]
        metrics = {
            "DE-Mobile-LTE-1": {"latency_ms": 22, "reachable": True, "ip_flag": "CLEAN", "verified_exit": True},
            "DE-StaleClean-Dead-2": {"latency_ms": 30, "reachable": True, "ip_flag": "CLEAN", "verified_exit": True},
            "NL-Clean-Live-3": {"latency_ms": 48, "reachable": True, "ip_flag": "CLEAN", "verified_exit": False},
            "FI-Hosting-Fast-4": {"latency_ms": 35, "reachable": True, "ip_flag": "VPN/HOSTING", "verified_exit": False},
            "US-KnownTimeout-5": {"latency_ms": None, "reachable": False, "ip_flag": "CLEAN"},
        }

        with tempfile.TemporaryDirectory() as tmp:
            etc_dir = Path(tmp) / "etc"
            state_dir = Path(tmp) / "state"
            run_dir = Path(tmp) / "run"
            for d in (etc_dir, state_dir, run_dir):
                d.mkdir()
            (run_dir / "clash_secret").write_text("w33secret\n", encoding="utf-8")
            catalog.save_node_catalog(nodes, state_dir=str(state_dir))
            catalog.save_node_metrics(metrics, state_dir=str(state_dir))

            preflighted_order = []

            def fake_preflight(sel, timeout_ms=3500, source_filter=""):
                _, cand = catalog._find_catalog_node(nodes, sel, source_filter=source_filter)
                assert cand is not None
                tag = cand["tag"]
                preflighted_order.append(tag)
                if tag == "DE-StaleClean-Dead-2":
                    m = catalog.load_node_metrics(str(state_dir))
                    m[tag] = dict(m.get(tag) or {}, reachable=False, latency_ms=None)
                    catalog.save_node_metrics(m, state_dir=str(state_dir))
                    return False, tag, None, "TCP unreachable"
                return True, tag, 51, ""

            with (
                mock.patch.object(config, "ETC_DIR", str(etc_dir)),
                mock.patch.object(config, "STATE_DIR", str(state_dir)),
                mock.patch.object(config, "RUN_VPN_DIR", str(run_dir)),
                mock.patch.object(catalog, "STATE_DIR", str(state_dir)),
                mock.patch.object(catalog, "RUN_VPN_DIR", str(run_dir)),
                mock.patch.object(builder, "ETC_DIR", str(etc_dir)),
                mock.patch.object(builder, "STATE_DIR", str(state_dir)),
                mock.patch.object(builder, "RUN_VPN_DIR", str(run_dir)),
                mock.patch.object(prober, "STATE_DIR", str(state_dir)),
                mock.patch.object(prober, "RUN_VPN_DIR", str(run_dir)),
                mock.patch.object(cli, "ETC_DIR", str(etc_dir)),
                mock.patch.object(cli, "STATE_DIR", str(state_dir)),
                mock.patch.object(cli, "RUN_VPN_DIR", str(run_dir)),
                mock.patch.object(cli, "preflight_catalog_node", side_effect=fake_preflight),
                mock.patch.object(cli, "atomic_apply_config", return_value=(True, True, "")),
            ):
                ok, chosen, err = cli.select_best_catalog_node(
                    no_lte=True,
                    clean_only=True,
                    source_filter="",
                    skip_validate=False,
                )
                self.assertTrue(ok, err)
                self.assertEqual(chosen, "NL-Clean-Live-3")
                # Must try DE-StaleClean-Dead-2 (30ms CLEAN*) first, fail over to NL-Clean-Live-3 (48ms CLEAN),
                # and NEVER preflight LTE (#1), Hosting (#4, filtered by --clean), or KnownTimeout (#5)!
                self.assertEqual(preflighted_order, ["DE-StaleClean-Dead-2", "NL-Clean-Live-3"])

            # Verify CLI end-to-end: `vpn-ctl.sh select --best --no-lte --source neko`
            env = os.environ.copy()
            env.update(
                {
                    "VPN_CTL_ALLOW_NONROOT_TEST": "1",
                    "VPN_ADAPTER_DRY_RUN": "1",
                    "VPN_CTL_SKIP_VERIFY": "1",
                    "HOST_VPN_ETC_DIR": str(etc_dir),
                    "HOST_VPN_STATE_DIR": str(state_dir),
                    "HOST_VPN_RUN_DIR": str(run_dir),
                    "HOST_VPN_ENV_FILE": str(etc_dir / "missing.env"),
                }
            )
            res = subprocess.run(
                ["bash", str(ROOT / "lib" / "vpn-ctl.sh"), "select", "--best", "--no-lte", "--source", "neko"],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
            self.assertIn("NL-Clean-Live-3", res.stdout)
            self.assertEqual((state_dir / "selected_node").read_text(encoding="utf-8").strip(), "NL-Clean-Live-3")


if __name__ == "__main__":
    unittest.main()
