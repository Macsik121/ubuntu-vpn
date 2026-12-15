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
                # Both cold-start fetches must run inside the single batch bootstrap-allow window (use_fwmark=True)
                self.assertTrue(use_fwmark)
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

                # Create active config so Run #2 is a warm update
                (state_dir / "config.active.json").write_text("{}", encoding="utf-8")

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


if __name__ == "__main__":
    unittest.main()
