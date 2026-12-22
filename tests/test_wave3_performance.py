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
                    import urllib.parse

                    url = req.full_url if hasattr(req, "full_url") else str(req)
                    assert url.startswith("https://api.ipapi.is/"), f"Unexpected non-HTTPS reputation URL: {url}"
                    q_ip = (urllib.parse.parse_qs(urllib.parse.urlsplit(url).query).get("q") or [""])[0]
                    api_calls.append(q_ip)
                    return _FakeResp(
                        {
                            "ip": q_ip,
                            "is_vpn": False,
                            "is_proxy": False,
                            "is_datacenter": q_ip.endswith(".74"),
                            "is_mobile": False,
                            "is_tor": False,
                            "location": {"country_code": "DE"},
                            "asn": {"org": "Clean Residential" if not q_ip.endswith(".74") else "Hosting AS"},
                        }
                    )

            t0 = 1_700_000_000.0
            with mock.patch.object(reputation.urllib.request, "build_opener", return_value=_FakeOpener()):
                # 1. Cold miss at t0 -> HTTPS lookups for both uncached IPs
                res1 = reputation._batch_check_ip_reputation(
                    ["93.184.216.34", "194.34.133.74"],
                    state_dir=tmp,
                    now_ts=t0,
                )
                self.assertEqual(set(api_calls), {"93.184.216.34", "194.34.133.74"})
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
                self.assertEqual(len(api_calls), 2, "Expected 0 extra API calls within 24h entry_ip TTL!")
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
                self.assertEqual(len(api_calls), 3)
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

    def test_w34_vpn_ctl_status_strictly_offline_under_300ms_and_refresh_flag(self):
        import http.server
        import subprocess
        import threading
        from ubuntu_vpn import catalog, reputation

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            etc_dir = base / "etc"
            state_dir = base / "state"
            run_dir = base / "run"
            mock_bin = base / "bin"
            for d in (etc_dir, state_dir, run_dir, mock_bin):
                d.mkdir()

            # Poison curl so any accidental external HTTP call in offline `vpn-ctl status` would stall 5s & fail SLO!
            poison_curl = mock_bin / "curl"
            poison_curl.write_text("#!/bin/sh\nsleep 5\nexit 28\n", encoding="utf-8")
            os.chmod(poison_curl, 0o755)

            (run_dir / "mode").write_text("strict\n", encoding="utf-8")
            (run_dir / "state").write_text("UP\n", encoding="utf-8")
            node = {
                "type": "vless",
                "tag": "DE-Offline-Fast-01",
                "source": "happ",
                "node_id": "a1b2c3d4e5f6",
                "server": "de-fast.example.com",
                "server_port": 443,
                "tls": {"enabled": True, "server_name": "www.cloudflare.com", "reality": {"enabled": True}},
            }
            meta = catalog.extract_node_metadata(
                node,
                catalog_index=3,
                catalog_total=120,
                pin_mode="MANUAL",
                auto_failover=False,
                tun_address="198.18.0.1/30",
                tun_stack="mixed",
                mtu=1280,
                dns_listen_port=1053,
            )
            catalog.write_active_node_metadata(meta, run_vpn_dir=str(run_dir))
            catalog.record_live_node_metric(
                tag="DE-Offline-Fast-01",
                latency_ms=44,
                exit_ip="93.184.216.34",
                hosting=False,
                proxy=False,
                mobile=False,
                is_vpn=False,
                country="DE",
                org="AS6805 Clean ISP",
                state_dir=str(state_dir),
            )
            self.assertIsNotNone(
                reputation.get_cached_ip_reputation("93.184.216.34", kind="exit_ip", state_dir=str(state_dir))
            )

            # Pick a guaranteed closed loopback port so :9099 is unreachable -> pure offline local file card
            import socket

            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.bind(("127.0.0.1", 0))
            closed_port = s.getsockname()[1]
            s.close()

            env = os.environ.copy()
            env.update(
                {
                    "HOST_VPN_ETC_DIR": str(etc_dir),
                    "HOST_VPN_STATE_DIR": str(state_dir),
                    "HOST_VPN_RUN_DIR": str(run_dir),
                    "HOST_VPN_ENV_FILE": str(etc_dir / "missing.env"),
                    "VPN_STATUS_PORT": str(closed_port),
                    "VPN_STATUS_URL": f"http://127.0.0.1:{closed_port}",
                    "PATH": f"{mock_bin}:{env.get('PATH', '')}",
                }
            )

            # Warm Python bytecode/page cache once, then measure strictly offline `vpn-ctl status` (< 0.3s SLO).
            import resource

            ctl_sh = str(ROOT / "lib" / "vpn-ctl.sh")
            subprocess.run(["bash", ctl_sh, "status"], env=env, capture_output=True, text=True)
            wall_samples = []
            cpu_samples = []
            r_off = None
            for _ in range(3):
                ru0 = resource.getrusage(resource.RUSAGE_CHILDREN)
                t0 = time.monotonic()
                r_cur = subprocess.run(["bash", ctl_sh, "status"], env=env, capture_output=True, text=True)
                wall_samples.append(time.monotonic() - t0)
                ru1 = resource.getrusage(resource.RUSAGE_CHILDREN)
                cpu_samples.append((ru1.ru_utime - ru0.ru_utime) + (ru1.ru_stime - ru0.ru_stime))
                self.assertEqual(r_cur.returncode, 0, r_cur.stderr + r_cur.stdout)
                r_off = r_cur
            best_wall = min(wall_samples)
            best_cpu = min(cpu_samples)
            try:
                overloaded_vm = os.getloadavg()[0] > 2.0
            except OSError:
                overloaded_vm = False

            self.assertLess(best_cpu, 0.30, f"Offline 'vpn-ctl status' CPU time exceeded 0.3s SLO: {best_cpu:.3f}s")
            wall_limit = 1.50 if overloaded_vm else 0.30
            self.assertLess(
                best_wall,
                wall_limit,
                f"Offline 'vpn-ctl status' exceeded {wall_limit:.2f}s wall-clock bound: {best_wall:.3f}s (samples={wall_samples})",
            )
            self.assertIn("DE-Offline-Fast-01", r_off.stdout)
            self.assertIn("[happ]", r_off.stdout)
            self.assertIn("44 ms", r_off.stdout)
            self.assertIn("93.184.216.34", r_off.stdout)
            self.assertIn("CLEAN*", r_off.stdout)

            # Verify `vpn-ctl status --refresh` requests ?refresh=1&bust=1 when status server is up
            seen_queries = []

            class _RefreshHandler(http.server.BaseHTTPRequestHandler):
                def do_GET(self):
                    seen_queries.append(self.path)
                    body = json.dumps(
                        {
                            "mode": "strict",
                            "state": "UP",
                            "pin_mode": "MANUAL",
                            "auto_failover": False,
                            "singbox_running": True,
                            "tun_up": True,
                            "tun_iface": "sing-tun",
                            "active_node": "DE-Offline-Fast-01",
                            "delay_ms": 41,
                            "total_nodes": 1,
                            "catalog_total": 120,
                            "node_info": meta,
                            "egress": {
                                "ok": True,
                                "ip": "93.184.216.34",
                                "country": "DE",
                                "city": "Frankfurt",
                                "org": "AS6805 Clean ISP",
                                "reputation": {"checked": True, "hosting": False, "proxy": False, "mobile": False},
                            },
                        }
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(body)

                def log_message(self, fmt, *args):
                    pass

            srv = http.server.HTTPServer(("127.0.0.1", 0), _RefreshHandler)
            live_port = srv.server_address[1]
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            try:
                env_live = dict(env)
                env_live["VPN_STATUS_PORT"] = str(live_port)
                env_live["VPN_STATUS_URL"] = f"http://127.0.0.1:{live_port}"
                r_ref = subprocess.run(["bash", ctl_sh, "status", "--refresh"], env=env_live, capture_output=True, text=True)
                self.assertEqual(r_ref.returncode, 0, r_ref.stderr + r_ref.stdout)
                self.assertTrue(any("refresh=1" in q for q in seen_queries), f"Expected refresh=1 query, got {seen_queries}")
                self.assertIn("Frankfurt", r_ref.stdout)
            finally:
                srv.shutdown()
                srv.server_close()

    def test_w34_watchdog_parallel_probe_connect_timeout_and_exponential_backoff(self):
        import subprocess

        wd_src = (ROOT / "lib" / "vpn-watchdog.sh").read_text(encoding="utf-8")
        self.assertIn("--connect-timeout 2 --max-time 4", wd_src)

        with tempfile.TemporaryDirectory() as tmp:
            mock_bin = Path(tmp) / "bin"
            mock_bin.mkdir()
            # gstatic stalls 3s & fails, while cloudflare returns 204 immediately -> parallel probe must succeed in <1.5s!
            mock_curl = mock_bin / "curl"
            mock_curl.write_text(
                "#!/usr/bin/env bash\n"
                'if [[ "$*" == *"gstatic"* ]]; then sleep 8; printf "000"; exit 28; fi\n'
                'printf "204"\n',
                encoding="utf-8",
            )
            os.chmod(mock_curl, 0o755)

            wd_harness = Path(tmp) / "wd_harness.sh"
            harness_body = wd_src.replace(
                'main "$@"',
                'check_l7_https && echo "L7=PASS"\n'
                'for s in 0 1 3 4 5 6 8; do echo "SLEEP_${s}=$(compute_watchdog_sleep_seconds "$s")"; done',
            )
            wd_harness.write_text(harness_body, encoding="utf-8")

            env = os.environ.copy()
            env.update(
                {
                    "HOST_VPN_LIB_DIR": str(ROOT / "lib"),
                    "HOST_VPN_RUN_DIR": tmp,
                    "HOST_VPN_STATE_DIR": tmp,
                    "HOST_VPN_ENV_FILE": str(Path(tmp) / "missing.env"),
                    "VPN_WATCHDOG_INTERVAL": "15",
                    "PATH": f"{mock_bin}:{env.get('PATH', '')}",
                }
            )
            t0 = time.monotonic()
            res = subprocess.run(["bash", str(wd_harness)], env=env, capture_output=True, text=True)
            dt = time.monotonic() - t0
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
            self.assertIn("L7=PASS", res.stdout)
            try:
                wd_bound = 6.0 if os.getloadavg()[0] > 2.0 else 2.0
            except OSError:
                wd_bound = 2.0
            self.assertLess(dt, wd_bound, f"Parallel watchdog probe waited on 8s slow endpoint ({dt:.2f}s)!")
            self.assertIn("SLEEP_0=15", res.stdout)
            self.assertIn("SLEEP_4=30", res.stdout)
            self.assertIn("SLEEP_5=60", res.stdout)
            self.assertIn("SLEEP_6=120", res.stdout)
            self.assertIn("SLEEP_8=120", res.stdout)

    def test_w34_status_server_displays_source_badge_and_cached_urltest_metrics_offline(self):
        import importlib.util
        from ubuntu_vpn import catalog

        spec = importlib.util.spec_from_file_location("vpn_status_srv_w34", ROOT / "lib" / "vpn-status-server.py")
        assert spec and spec.loader
        srv_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(srv_mod)

        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp) / "run"
            state_dir = Path(tmp) / "state"
            run_dir.mkdir()
            state_dir.mkdir()
            (run_dir / "mode").write_text("strict\n", encoding="utf-8")
            (run_dir / "state").write_text("UP\n", encoding="utf-8")

            node = {
                "type": "hysteria2",
                "tag": "NL-Amsterdam-QUIC",
                "source": "nekobox",
                "node_id": "deadbeef1234",
                "server": "nl.neko.example.net",
                "server_port": 8443,
                "tls": {"enabled": True, "server_name": "nl.neko.example.net"},
            }
            meta = catalog.extract_node_metadata(node, catalog_index=2, catalog_total=15, pin_mode="MANUAL")
            catalog.write_active_node_metadata(meta, run_vpn_dir=str(run_dir))
            catalog.record_live_node_metric(
                tag="NL-Amsterdam-QUIC",
                latency_ms=37,
                exit_ip="93.184.216.34",
                hosting=False,
                proxy=False,
                mobile=False,
                is_vpn=False,
                country="NL",
                org="AS1234 Clean Fiber",
                state_dir=str(state_dir),
            )

            self.assertFalse(hasattr(srv_mod, "query_clash_proxies"), "D4: status server must not call Clash API")
            with (
                mock.patch.object(srv_mod, "RUN_VPN_DIR", str(run_dir)),
                mock.patch.object(srv_mod, "STATE_DIR", str(state_dir), create=True),
                mock.patch.object(srv_mod, "tail_singbox_errors", return_value=[]),
            ):
                st = srv_mod.collect_status(skip_egress=True)
                self.assertEqual(st["source"], "nekobox")
                self.assertEqual(st["node_id"], "deadbeef1234")
                self.assertEqual(st["delay_ms"], 37)
                self.assertEqual(st["cached_metric"]["ip_flag"], "CLEAN")
                html_doc = srv_mod.render_html(st)
                self.assertIn("[nekobox]", html_doc)
                self.assertIn("CLEAN*", html_doc)
                self.assertIn("37 ms", html_doc)


if __name__ == "__main__":
    unittest.main()
