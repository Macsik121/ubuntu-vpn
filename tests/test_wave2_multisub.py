import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / "lib") not in sys.path:
    sys.path.insert(0, str(ROOT / "lib"))


class TestWave2MultiSubscription(unittest.TestCase):
    def test_w21_sources_registry_subscriptions_conf_env_urls_and_legacy_compat(self):
        from ubuntu_vpn.sources import load_configured_sources

        with tempfile.TemporaryDirectory() as tmp:
            etc_dir = Path(tmp) / "etc"
            etc_dir.mkdir()

            # 1. Legacy single VPN_SUBSCRIPTION_URL zero-config upgrade
            env_legacy = {
                "VPN_SUBSCRIPTION_URL": "happ://add/https://happ-legacy.example.com/sub/tok1",
                "VPN_SUB_SEND_HWID": "1",
                "VPN_ALLOW_PINNED_TLS_COMPAT": "1",
                "VPN_ALLOW_INSECURE": "0",
            }
            sources_legacy = load_configured_sources(etc_dir=str(etc_dir), env=env_legacy)
            self.assertEqual(len(sources_legacy), 1)
            self.assertEqual(sources_legacy[0].url, "https://happ-legacy.example.com/sub/tok1")
            self.assertTrue(sources_legacy[0].is_legacy_single)
            self.assertEqual(sources_legacy[0].hwid, "on")
            self.assertTrue(sources_legacy[0].pinned_tls_compat)
            self.assertFalse(sources_legacy[0].allow_insecure)

            # 2. subscriptions.conf + VPN_SUBSCRIPTION_URLS (including bare URLs with ?token= query '=', deduplicating legacy)
            subs_conf = etc_dir / "subscriptions.conf"
            subs_conf.write_text(
                "# Primary Happ + Secondary NekoBox\n"
                "happ|https://happ.example.com/abc123|happ|hwid=on,pinned_tls_compat=on,allow_insecure=0\n"
                "neko|https://neko.example.net/api/v1/client/subscribe?token=xyz987|nekobox|hwid=off,pinned_tls_compat=off\n",
                encoding="utf-8",
            )
            os.chmod(subs_conf, 0o600)

            env_multi = {
                "VPN_SUBSCRIPTION_URLS": (
                    "extra_sb=https://sb.example.org/feed.json, "
                    "https://bare.example.io/sub?token=eq_in_query&flag=1"
                ),
                # Same URL as 'happ' in subscriptions.conf -> must not be duplicated
                "VPN_SUBSCRIPTION_URL": "https://happ.example.com/abc123",
            }
            sources_multi = load_configured_sources(etc_dir=str(etc_dir), env=env_multi)
            self.assertEqual(len(sources_multi), 4)
            by_name = {s.name: s for s in sources_multi}
            self.assertEqual(set(by_name.keys()), {"happ", "neko", "extra_sb", "sub4"})
            self.assertEqual(by_name["happ"].profile, "happ")
            self.assertEqual(by_name["happ"].hwid, "on")
            self.assertEqual(by_name["neko"].profile, "nekobox")
            self.assertEqual(by_name["neko"].hwid, "off")
            self.assertFalse(by_name["neko"].pinned_tls_compat)
            self.assertEqual(by_name["sub4"].url, "https://bare.example.io/sub?token=eq_in_query&flag=1")
            self.assertFalse(any(s.is_legacy_single for s in sources_multi))

            # 3. Group/world-writable subscriptions.conf is rejected securely
            os.chmod(subs_conf, 0o666)
            sources_insecure_file = load_configured_sources(etc_dir=str(etc_dir), env={})
            self.assertEqual(sources_insecure_file, [])

    def test_w21_all_state_json_files_include_schema_version_and_read_legacy_v2(self):
        from ubuntu_vpn import SCHEMA_VERSION, catalog, config
        from ubuntu_vpn.sources import load_sources_state, save_sources_state

        self.assertEqual(SCHEMA_VERSION, 1)
        with tempfile.TemporaryDirectory() as tmp:
            state_dir = Path(tmp) / "state"
            run_dir = Path(tmp) / "run"
            state_dir.mkdir()
            run_dir.mkdir()

            sample_nodes = [{"type": "vless", "tag": "DE-1", "server": "de.example.com", "server_port": 443, "uuid": "u1"}]
            catalog.save_node_catalog(sample_nodes, state_dir=str(state_dir))
            catalog.save_node_metrics({"DE-1": {"latency_ms": 42, "reachable": True}}, state_dir=str(state_dir))
            meta = catalog.extract_node_metadata(sample_nodes[0], catalog_index=1, catalog_total=1)
            catalog.write_active_node_metadata(meta, run_vpn_dir=str(run_dir))
            with mock.patch.object(config, "RUN_VPN_DIR", str(run_dir)):
                config.write_policy_state({"policy": "open", "presets": [], "exact_domains": [], "suffix_domains": []})
            save_sources_state({"happ:happ.example.com": {"ua": "Happ/2.4.0", "format": "xray-json"}}, state_dir=str(state_dir))

            for json_path in (
                state_dir / "nodes.catalog.json",
                state_dir / "nodes.metrics.json",
                run_dir / "active_node.json",
                run_dir / "policy.json",
                state_dir / "sources.state.json",
            ):
                raw = json.loads(json_path.read_text(encoding="utf-8"))
                self.assertEqual(raw.get("schema_version"), 1, f"Missing schema_version in {json_path}")

            # Legacy unversioned v2 catalog & metrics still load seamlessly
            (state_dir / "nodes.catalog.json").write_text(json.dumps({"nodes": sample_nodes}), encoding="utf-8")
            (state_dir / "nodes.metrics.json").write_text(json.dumps({"DE-1": {"latency_ms": 55}}), encoding="utf-8")
            loaded_cat, _ = catalog.load_node_catalog(str(state_dir))
            loaded_met = catalog.load_node_metrics(str(state_dir))
            self.assertEqual(len(loaded_cat), 1)
            self.assertEqual(loaded_met["DE-1"]["latency_ms"], 55)
            self.assertIn("happ:happ.example.com", load_sources_state(str(state_dir)))

    def test_w22_strict_hwid_isolation_per_source_profiles_and_redirect_stripping(self):
        import urllib.request
        from ubuntu_vpn import fetcher
        from ubuntu_vpn.sources import (
            SubscriptionSource,
            fetch_and_parse_source,
            source_sends_hwid_initially,
        )

        happ_src = SubscriptionSource(name="happ", url="https://happ.example.com/sub/1", profile="happ", hwid="on")
        neko_src = SubscriptionSource(name="neko", url="https://neko.example.net/sub/2", profile="nekobox", hwid="off")
        sb_src = SubscriptionSource(name="sb", url="https://sb.example.org/sub/3", profile="singbox", hwid="off")
        auto_src = SubscriptionSource(name="unknown", url="https://thirdparty.example.io/feed", profile="auto", hwid="auto")

        self.assertTrue(source_sends_hwid_initially(happ_src))
        self.assertFalse(source_sends_hwid_initially(neko_src))
        self.assertFalse(source_sends_hwid_initially(sb_src))
        self.assertFalse(source_sends_hwid_initially(auto_src))

        with tempfile.TemporaryDirectory() as tmp:
            # Even when VPN_SUB_SEND_HWID=1 globally, send_hwid=False MUST omit all x-hwid / x-device-* headers
            with mock.patch.dict(os.environ, {"VPN_SUB_SEND_HWID": "1", "VPN_SUB_HWID": "SECRET_HOST_HWID"}, clear=False):
                hdr_off = fetcher.build_subscription_headers(state_dir=tmp, user_agent_override="NekoBox/1.3.4", send_hwid=False)
                hdr_on = fetcher.build_subscription_headers(state_dir=tmp, user_agent_override="Happ/2.4.0", send_hwid=True)

            for forbidden in ("x-hwid", "x-device-os", "x-ver-os", "x-device-model"):
                self.assertNotIn(forbidden, {k.lower() for k in hdr_off})
                self.assertIn(forbidden, {k.lower() for k in hdr_on})

            # Cross-domain HTTP 302 redirect MUST strip x-hwid and x-device-* headers!
            redir = fetcher._SafeRedirectHandler()
            orig_req = urllib.request.Request("https://happ.example.com/sub/1", headers=hdr_on)
            cross_req = redir.redirect_request(
                orig_req, None, 302, "Found", {}, "https://foreign-cdn.otherdomain.net/payload.txt"
            )
            assert cross_req is not None
            cross_hdr_keys = {k.lower() for k, _ in cross_req.header_items()}
            for forbidden in ("x-hwid", "x-device-os", "x-ver-os", "x-device-model"):
                self.assertNotIn(forbidden, cross_hdr_keys, f"Redirect leaked {forbidden} to foreign domain!")

            # Same-domain HTTP 302 redirect preserves x-hwid for Happ panel canonicalization
            same_req = redir.redirect_request(
                orig_req, None, 302, "Found", {}, "https://happ.example.com/v2/sub/1"
            )
            assert same_req is not None
            same_hdr_keys = {k.lower() for k, _ in same_req.header_items()}
            self.assertIn("x-hwid", same_hdr_keys)

            # End-to-end header audit across Happ, NekoBox, and Auto sources
            observed_requests = []
            neko_payload = (ROOT / "tests" / "fixtures" / "nekobox_base64.txt").read_bytes()
            happ_payload = (ROOT / "tests" / "fixtures" / "happ_xray_pinned.json").read_bytes()
            hwid_stub = (ROOT / "tests" / "fixtures" / "happ_hwid_notice.txt").read_bytes()

            def fake_fetch_raw(url, *, send_hwid=False, user_agent_override=None, **kwargs):
                hdrs = fetcher.build_subscription_headers(
                    state_dir=tmp, user_agent_override=user_agent_override, send_hwid=send_hwid
                )
                observed_requests.append((url, dict(hdrs)))
                if "neko.example.net" in url:
                    return neko_payload, {}
                if "happ.example.com" in url:
                    return happ_payload, {}
                if "thirdparty.example.io" in url:
                    # First attempt has no HWID -> return regular URI list without ever needing HWID
                    return neko_payload, {}
                if "auto-happ.example.org" in url:
                    # Challenge without HWID -> stub notice; retry WITH HWID on same host -> real payload
                    if not send_hwid:
                        return hwid_stub, {"x-hwid-required": "true"}
                    return happ_payload, {}
                raise AssertionError(f"Unexpected URL {url}")

            res_neko = fetch_and_parse_source(neko_src, fetch_fn=fake_fetch_raw, state_dir=tmp)
            self.assertEqual(len(res_neko["nodes"]), 7)
            neko_hdrs = [h for u, h in observed_requests if "neko.example.net" in u]
            self.assertEqual(len(neko_hdrs), 1)
            self.assertNotIn("x-hwid", {k.lower() for k in neko_hdrs[0]})
            # NekoBox User-Agent must NEVER request Clash YAML
            self.assertNotIn("clash", neko_hdrs[0]["User-Agent"].lower())

            res_auto_plain = fetch_and_parse_source(auto_src, fetch_fn=fake_fetch_raw, state_dir=tmp)
            self.assertEqual(len(res_auto_plain["nodes"]), 7)
            auto_plain_hdrs = [h for u, h in observed_requests if "thirdparty.example.io" in u]
            self.assertFalse(any("x-hwid" in {k.lower() for k in h} for h in auto_plain_hdrs))

            auto_happ_src = SubscriptionSource(
                name="autohapp", url="https://auto-happ.example.org/sub", profile="auto", hwid="auto"
            )
            res_auto_happ = fetch_and_parse_source(auto_happ_src, fetch_fn=fake_fetch_raw, state_dir=tmp)
            self.assertEqual(len(res_auto_happ["nodes"]), 4)
            ah_hdrs = [h for u, h in observed_requests if "auto-happ.example.org" in u]
            self.assertNotIn("x-hwid", {k.lower() for k in ah_hdrs[0]})
            self.assertIn("x-hwid", {k.lower() for k in ah_hdrs[-1]})

    def test_w22_per_source_pinned_tls_compat_and_allow_insecure_isolation(self):
        from ubuntu_vpn.sources import SubscriptionSource, fetch_and_parse_source

        happ_payload = (ROOT / "tests" / "fixtures" / "happ_xray_pinned.json").read_bytes()
        unpinned_uri = (
            b"vless://44444444-4444-4444-8444-444444444405@unpinned.example.com:443"
            b"?security=tls&allowInsecure=1&sni=unpinned.example.com#Unpinned-Node\n"
        )

        def fake_fetch(url, **kwargs):
            if "://pinned." in url:
                return happ_payload, {}
            return unpinned_uri, {}

        with tempfile.TemporaryDirectory() as tmp:
            src_compat_on = SubscriptionSource(
                name="s1", url="https://pinned.example.com/1", profile="happ", hwid="on", pinned_tls_compat=True
            )
            src_compat_off = SubscriptionSource(
                name="s2", url="https://pinned.example.com/2", profile="nekobox", hwid="off", pinned_tls_compat=False
            )
            r_on = fetch_and_parse_source(src_compat_on, fetch_fn=fake_fetch, state_dir=tmp)
            r_off = fetch_and_parse_source(src_compat_off, fetch_fn=fake_fetch, state_dir=tmp)
            self.assertEqual(len(r_on["nodes"]), 4)
            self.assertEqual(len(r_off["nodes"]), 2)
            self.assertEqual(r_off["stats"]["skipped_insecure"], 2)

            src_strict = SubscriptionSource(
                name="s3", url="https://unpinned.example.com/1", profile="nekobox", hwid="off", allow_insecure=False
            )
            src_loose = SubscriptionSource(
                name="s4", url="https://unpinned.example.com/2", profile="nekobox", hwid="off", allow_insecure=True
            )
            self.assertEqual(len(fetch_and_parse_source(src_strict, fetch_fn=fake_fetch, state_dir=tmp)["nodes"]), 0)
            self.assertEqual(len(fetch_and_parse_source(src_loose, fetch_fn=fake_fetch, state_dir=tmp)["nodes"]), 1)

    def test_w23_parallel_fetch_single_batch_bootstrap_window_and_ua_state_cache(self):
        import threading
        import urllib.error
        from ubuntu_vpn import builder, catalog, cli, config, sources

        happ_payload = (ROOT / "tests" / "fixtures" / "happ_xray_pinned.json").read_bytes()
        neko_payload = (ROOT / "tests" / "fixtures" / "nekobox_base64.txt").read_bytes()

        with tempfile.TemporaryDirectory() as tmp:
            etc_dir = Path(tmp) / "etc"
            state_dir = Path(tmp) / "state"
            run_dir = Path(tmp) / "run"
            for d in (etc_dir, state_dir, run_dir):
                d.mkdir()
            (run_dir / "clash_secret").write_text("w23secret\n", encoding="utf-8")

            subs_conf = etc_dir / "subscriptions.conf"
            subs_conf.write_text(
                "happ|https://happ.example.com/sub/h1|happ|hwid=on,pinned_tls_compat=on\n"
                "neko|https://neko.example.net/sub/n1|nekobox|hwid=off\n",
                encoding="utf-8",
            )
            os.chmod(subs_conf, 0o600)

            barrier = threading.Barrier(2, timeout=3.0)
            parallel_overlap_confirmed = False
            bootstrap_calls = []
            neko_uas_run1 = []
            lock = threading.Lock()

            def fake_bootstrap(cmd, *hosts):
                bootstrap_calls.append((cmd, tuple(hosts)))

            def fake_fetch_run1(url, *, use_fwmark=False, user_agent_override=None, send_hwid=None, **kwargs):
                nonlocal parallel_overlap_confirmed
                # F-P0-03: cold-start fetches inside DEVINFRA_BS bootstrap window MUST keep use_fwmark=False
                self.assertFalse(use_fwmark)
                if "happ.example.com" in url:
                    try:
                        barrier.wait()
                        parallel_overlap_confirmed = True
                    except threading.BrokenBarrierError:
                        pass
                    self.assertTrue(send_hwid)
                    return happ_payload, {}
                if "neko.example.net" in url:
                    with lock:
                        first_neko = len(neko_uas_run1) == 0
                        neko_uas_run1.append(user_agent_override)
                    if first_neko:
                        try:
                            barrier.wait()
                            parallel_overlap_confirmed = True
                        except threading.BrokenBarrierError:
                            pass
                    self.assertFalse(send_hwid)
                    if user_agent_override == "v2rayNG/1.10.0":
                        return neko_payload, {}
                    return b"<html>wrong ua</html>", {}
                raise AssertionError(f"Unexpected URL: {url}")

            with (
                mock.patch.object(config, "ETC_DIR", str(etc_dir)),
                mock.patch.object(config, "STATE_DIR", str(state_dir)),
                mock.patch.object(config, "RUN_VPN_DIR", str(run_dir)),
                mock.patch.object(sources, "ETC_DIR", str(etc_dir)),
                mock.patch.object(sources, "STATE_DIR", str(state_dir)),
                mock.patch.object(sources, "RUN_VPN_DIR", str(run_dir)),
                mock.patch.object(catalog, "STATE_DIR", str(state_dir)),
                mock.patch.object(catalog, "RUN_VPN_DIR", str(run_dir)),
                mock.patch.object(builder, "ETC_DIR", str(etc_dir)),
                mock.patch.object(builder, "STATE_DIR", str(state_dir)),
                mock.patch.object(builder, "RUN_VPN_DIR", str(run_dir)),
                mock.patch.object(cli, "ETC_DIR", str(etc_dir)),
                mock.patch.object(cli, "STATE_DIR", str(state_dir)),
                mock.patch.object(cli, "RUN_VPN_DIR", str(run_dir)),
                mock.patch.object(cli, "run_bootstrap_cmd", side_effect=fake_bootstrap),
                mock.patch.object(sources, "fetch_subscription_with_meta", side_effect=fake_fetch_run1),
                mock.patch.object(cli, "atomic_apply_config", return_value=(True, True, "")),
                mock.patch.dict(
                    os.environ,
                    {"VPN_PROBE_NODES": "0", "VPN_SINGLE_NODE_MODE": "1", "VPN_INIT_BACKEND": "none"},
                    clear=False,
                ),
            ):
                ok1 = cli.perform_update(cold_start=True)
                self.assertTrue(ok1)
                self.assertTrue(parallel_overlap_confirmed, "Expected Happ and NekoBox fetches to execute in parallel!")
                self.assertEqual(
                    bootstrap_calls,
                    [
                        ("bootstrap-allow", ("happ.example.com", "neko.example.net")),
                        ("bootstrap-revoke", ()),
                    ],
                )
                self.assertEqual(neko_uas_run1, ["NekoBox/1.3.4", "v2rayNG/1.10.0"])

                cat1, _ = catalog.load_node_catalog(str(state_dir))
                self.assertEqual(len(cat1), 11)  # 4 Happ + 7 NekoBox

                st_data = sources.load_sources_state(str(state_dir))
                self.assertEqual(st_data["neko:neko.example.net"]["ua"], "v2rayNG/1.10.0")
                self.assertEqual(st_data["neko:neko.example.net"]["format"], "uris")

                # Create valid active config so Run #2 is a warm update (SUB-03)
                (state_dir / "config.active.json").write_text(
                    json.dumps({"outbounds": [{"type": "direct", "tag": "direct"}]}),
                    encoding="utf-8",
                )

                # Run #2: Cached UA ('v2rayNG/1.10.0') must be used on the VERY FIRST request to neko.example.net!
                neko_uas_run2 = []

                def fake_fetch_run2(url, *, user_agent_override=None, **kwargs):
                    if "happ.example.com" in url:
                        return happ_payload, {}
                    neko_uas_run2.append(user_agent_override)
                    return neko_payload, {}

                with mock.patch.object(sources, "fetch_subscription_with_meta", side_effect=fake_fetch_run2):
                    ok2 = cli.perform_update(cold_start=False)
                    self.assertTrue(ok2)
                    self.assertEqual(neko_uas_run2, ["v2rayNG/1.10.0"])

                # Run #3 (Partial outage): happ.example.com throws HTTP 502 while neko.example.net succeeds.
                # Must fall back to last-good cached nodes for 'happ' so catalog stays at 11 nodes!
                def fake_fetch_outage(url, **kwargs):
                    if "happ.example.com" in url:
                        raise urllib.error.HTTPError(url, 502, "Bad Gateway", {}, None)
                    return neko_payload, {}

                bootstrap_calls.clear()
                with mock.patch.object(sources, "fetch_subscription_with_meta", side_effect=fake_fetch_outage):
                    ok3 = cli.perform_update(cold_start=False)
                    self.assertTrue(ok3)
                    cat3, _ = catalog.load_node_catalog(str(state_dir))
                    self.assertEqual(len(cat3), 11)
                    self.assertEqual(sum(1 for n in cat3 if n.get("source") == "happ"), 4)
                    self.assertEqual(sum(1 for n in cat3 if n.get("source") == "neko"), 7)
                    # Failed tunnel fetch retried via scoped bootstrap-allow for happ.example.com only, then revoked
                    self.assertEqual(
                        bootstrap_calls,
                        [
                            ("bootstrap-allow", ("happ.example.com",)),
                            ("bootstrap-revoke", ()),
                        ],
                    )

    def test_w24_node_id_stability_tag_collision_disambiguation_and_real_singbox_check(self):
        import shutil
        import subprocess
        from ubuntu_vpn import builder, catalog, sources

        n_happ = {
            "type": "vless",
            "tag": "DE-Shared-01",
            "source": "happ",
            "server": "de1.happ-edge.example.com",
            "server_port": 443,
            "uuid": "11111111-1111-4111-8111-111111111111",
            "tls": {
                "enabled": True,
                "server_name": "www.cloudflare.com",
                "utls": {"enabled": True, "fingerprint": "chrome"},
                "reality": {
                    "enabled": True,
                    "public_key": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE",
                    "short_id": "0123456789abcdef",
                },
            },
        }
        n_happ_renamed = dict(n_happ, tag="DE-Shared-01 (Renamed)")
        n_neko = {
            "type": "vless",
            "tag": "DE-Shared-01",
            "source": "neko",
            "server": "de1.neko-edge.example.net",
            "server_port": 443,
            "uuid": "22222222-2222-4222-8222-222222222222",
            "tls": {
                "enabled": True,
                "server_name": "www.microsoft.com",
                "utls": {"enabled": True, "fingerprint": "chrome"},
                "reality": {
                    "enabled": True,
                    "public_key": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE",
                    "short_id": "fedcba9876543210",
                },
            },
        }
        n_unique = {
            "type": "trojan",
            "tag": "FI-Unique-02",
            "source": "neko",
            "server": "fi2.neko-edge.example.net",
            "server_port": 443,
            "password": "trojan-secret-password",
            "tls": {"enabled": True, "server_name": "fi2.neko-edge.example.net"},
        }

        id_happ = catalog.compute_node_id(n_happ)
        self.assertEqual(len(id_happ), 12)
        self.assertEqual(id_happ, catalog.compute_node_id(n_happ_renamed), "node_id must stay stable across tag rename!")
        id_neko = catalog.compute_node_id(n_neko)
        self.assertNotEqual(id_happ, id_neko)

        merged = sources.disambiguate_merged_node_tags([dict(n_happ), dict(n_neko), dict(n_unique)], multi_source=True)
        self.assertEqual([n["tag"] for n in merged], ["[happ] DE-Shared-01", "[neko] DE-Shared-01", "FI-Unique-02"])
        for n in merged:
            n["node_id"] = catalog.compute_node_id(n)

        # Lookup by node_id, disambiguated tag, or raw_tag + source_filter
        idx_by_id, found_by_id = catalog._find_catalog_node(merged, id_neko)
        self.assertEqual(idx_by_id, 2)
        self.assertEqual(found_by_id["tag"], "[neko] DE-Shared-01")

        idx_by_raw_src, found_by_raw_src = catalog._find_catalog_node(
            merged, "DE-Shared-01", source_filter="neko"
        )
        self.assertEqual(idx_by_raw_src, 2)
        self.assertEqual(found_by_raw_src["source"], "neko")

        # Real sing-box 1.12.8 check MUST pass (internal 'source'/'node_id'/'raw_tag' fields stripped cleanly!)
        cfg = builder.build_singbox_config(merged, clash_secret="w24secret")
        for ob in cfg["outbounds"]:
            for internal_key in ("source", "node_id", "raw_tag", "source_profile"):
                self.assertNotIn(internal_key, ob)

        sb_bin = (
            str(ROOT / ".tools" / "sing-box")
            if (ROOT / ".tools" / "sing-box").is_file()
            else (
                "/usr/local/lib/devinfra-vpn/sing-box"
                if os.path.isfile("/usr/local/lib/devinfra-vpn/sing-box")
                else (shutil.which("sing-box") or "")
            )
        )
        if sb_bin:
            with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tf:
                json.dump(cfg, tf)
                tf_path = tf.name
            try:
                chk = subprocess.run([sb_bin, "check", "-c", tf_path], capture_output=True, text=True)
                self.assertEqual(chk.returncode, 0, f"sing-box check failed: {chk.stderr}\n{chk.stdout}")
            finally:
                os.unlink(tf_path)

    def test_w24_source_filter_cli_rejection_breakdown_and_nekobox_export_uris_roundtrip(self):
        import subprocess
        from ubuntu_vpn import builder, catalog, cli, config, parsers, sources

        happ_payload = (ROOT / "tests" / "fixtures" / "happ_xray_pinned.json").read_bytes()
        neko_payload = (ROOT / "tests" / "fixtures" / "nekobox_plain.txt").read_bytes()
        adv_payload = (ROOT / "tests" / "fixtures" / "adversarial_payloads.txt").read_bytes()

        with tempfile.TemporaryDirectory() as tmp:
            etc_dir = Path(tmp) / "etc"
            state_dir = Path(tmp) / "state"
            run_dir = Path(tmp) / "run"
            for d in (etc_dir, state_dir, run_dir):
                d.mkdir()
            (run_dir / "clash_secret").write_text("w24secret\n", encoding="utf-8")

            subs_conf = etc_dir / "subscriptions.conf"
            subs_conf.write_text(
                "happ|https://happ.example.com/sub/h1|happ|hwid=on,pinned_tls_compat=on\n"
                "neko|https://neko.example.net/sub/n1|nekobox|hwid=off\n"
                "adv|https://adv.example.org/sub/a1|nekobox|hwid=off,allow_insecure=0\n",
                encoding="utf-8",
            )
            os.chmod(subs_conf, 0o600)

            def fake_fetch(url, **kwargs):
                if "happ.example.com" in url:
                    return happ_payload, {}
                if "neko.example.net" in url:
                    return neko_payload, {}
                return adv_payload, {}

            with (
                mock.patch.object(config, "ETC_DIR", str(etc_dir)),
                mock.patch.object(config, "STATE_DIR", str(state_dir)),
                mock.patch.object(config, "RUN_VPN_DIR", str(run_dir)),
                mock.patch.object(sources, "ETC_DIR", str(etc_dir)),
                mock.patch.object(sources, "STATE_DIR", str(state_dir)),
                mock.patch.object(sources, "RUN_VPN_DIR", str(run_dir)),
                mock.patch.object(catalog, "STATE_DIR", str(state_dir)),
                mock.patch.object(catalog, "RUN_VPN_DIR", str(run_dir)),
                mock.patch.object(builder, "ETC_DIR", str(etc_dir)),
                mock.patch.object(builder, "STATE_DIR", str(state_dir)),
                mock.patch.object(builder, "RUN_VPN_DIR", str(run_dir)),
                mock.patch.object(cli, "ETC_DIR", str(etc_dir)),
                mock.patch.object(cli, "STATE_DIR", str(state_dir)),
                mock.patch.object(cli, "RUN_VPN_DIR", str(run_dir)),
                mock.patch.object(cli, "run_bootstrap_cmd", return_value=None),
                mock.patch.object(sources, "fetch_subscription_with_meta", side_effect=fake_fetch),
                mock.patch.object(cli, "atomic_apply_config", return_value=(True, True, "")),
                mock.patch.dict(
                    os.environ,
                    {"VPN_PROBE_NODES": "0", "VPN_SINGLE_NODE_MODE": "1", "VPN_INIT_BACKEND": "none"},
                    clear=False,
                ),
            ):
                self.assertTrue(cli.perform_update(cold_start=False))

            # Every catalog node must carry 'source' and 'node_id'
            cat_nodes, _ = catalog.load_node_catalog(str(state_dir))
            self.assertEqual(len(cat_nodes), 12)  # 4 happ + 7 neko + 1 valid adv control node
            self.assertTrue(all(n.get("node_id") and len(n["node_id"]) == 12 for n in cat_nodes))
            self.assertEqual({n.get("source") for n in cat_nodes}, {"happ", "neko", "adv"})

            # Per-source rejection breakdown persisted in sources.state.json
            st_meta = sources.load_sources_state(str(state_dir))
            happ_stats = st_meta["happ:happ.example.com"]["stats"]
            self.assertEqual(happ_stats["skipped_xhttp"], 1)
            adv_stats = st_meta["adv:adv.example.org"]["stats"]
            self.assertGreaterEqual(adv_stats["skipped_ssrf"], 3)
            self.assertGreaterEqual(adv_stats["skipped_insecure"], 1)

            # CLI '--source <name>' in vpn-ctl list & export-uris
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
            ctl_sh = str(ROOT / "lib" / "vpn-ctl.sh")

            r_list_neko = subprocess.run(["bash", ctl_sh, "list", "--source", "neko"], env=env, capture_output=True, text=True)
            self.assertEqual(r_list_neko.returncode, 0, r_list_neko.stderr)
            self.assertIn("[neko]", r_list_neko.stdout)
            self.assertNotIn("[happ]", r_list_neko.stdout)
            self.assertIn("Showing 7 of 12 servers", r_list_neko.stdout)

            # Export URIs for ALL sources (including XRAY_JSON 'happ' nodes!) and verify NekoBox round-trip parse
            r_exp_all = subprocess.run(["bash", ctl_sh, "export-uris", "-"], env=env, capture_output=True, text=True)
            self.assertEqual(r_exp_all.returncode, 0, r_exp_all.stderr)
            exp_lines = [ln for ln in r_exp_all.stdout.splitlines() if ln.strip()]
            self.assertEqual(len(exp_lines), 12)

            rt_nodes, rt_stats, _, _ = parsers.parse_subscription_payload(
                r_exp_all.stdout.encode("utf-8"),
                allow_insecure=True,
                max_nodes=0,
            )
            self.assertEqual(len(rt_nodes), 12, f"Exported URIs failed round-trip parse: {rt_stats}")
            self.assertEqual(rt_stats["skipped_invalid"], 0)

            # Export URIs filtered by --source happ (4 XRAY_JSON nodes synthesized to vless:// URIs!)
            r_exp_happ = subprocess.run(
                ["bash", ctl_sh, "export-uris", "-", "--source", "happ"],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(r_exp_happ.returncode, 0, r_exp_happ.stderr)
            happ_lines = [ln for ln in r_exp_happ.stdout.splitlines() if ln.strip()]
            self.assertEqual(len(happ_lines), 4)

            # Select by node_id with --source validation
            target_neko_node = next(n for n in cat_nodes if n["source"] == "neko")
            r_sel = subprocess.run(
                ["bash", ctl_sh, "select", target_neko_node["node_id"], "--source", "neko"],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(r_sel.returncode, 0, r_sel.stderr + r_sel.stdout)
            active_meta = json.loads((run_dir / "active_node.json").read_text(encoding="utf-8"))
            self.assertEqual(active_meta["node_id"], target_neko_node["node_id"])
            self.assertEqual(active_meta["source"], "neko")


if __name__ == "__main__":
    unittest.main()
