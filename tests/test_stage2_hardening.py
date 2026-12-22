import io
import json
import os
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / "lib") not in sys.path:
    sys.path.insert(0, str(ROOT / "lib"))


def find_singbox_binary() -> str:
    for cand in (
        str(ROOT / ".tools" / "sing-box"),
        "/usr/local/lib/devinfra-vpn/sing-box",
        shutil.which("sing-box") or "",
    ):
        if cand and os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return ""


class TestStage2Hardening(unittest.TestCase):
    def test_redaction_out_never_touches_parent_and_obs05_patterns(self):
        from ubuntu_vpn import redaction

        with tempfile.TemporaryDirectory() as tmp:
            parent = Path(tmp)
            os.chmod(parent, 0o755)
            target = parent / "report.txt"
            with (
                mock.patch.object(os, "geteuid", return_value=0),
                mock.patch.dict(os.environ, {"SUDO_USER": "nobody"}, clear=False),
                mock.patch.object(redaction.shutil, "which", return_value=None),
                mock.patch.object(os, "chown") as m_chown,
                mock.patch.object(os, "chmod") as m_chmod,
            ):
                _, saved = redaction.save_diag_report_secure("ok report", out_path=str(target))
            self.assertEqual(saved, str(target))
            # V3-NEW-04: NEVER chown or chmod target.parent on --out
            for call in m_chown.call_args_list:
                self.assertNotEqual(str(call.args[0]), str(parent))
            for call in m_chmod.call_args_list:
                self.assertNotEqual(str(call.args[0]), str(parent))

        # OBS-05 expanded redaction regexes & no /<redacted><redacted> double-redaction
        raw = (
            "api_key=API_CANARY_1 key=KEY_CANARY_2 psk=PSK_CANARY_3 "
            "private-key=PRIV_CANARY_4 short-id=SID_CANARY_5 "
            "Authorization: Token TOK_CANARY_6 "
            "X-Api-Key: XAK_CANARY_7\n"
            "Cookie: sess=COOK_CANARY_8; csrf=CSRF_CANARY_9\n"
            "ssr://SSR_CANARY_10 hysteria://HY_CANARY_11@example.com:443\n"
            "url=https://panel.example.org/<redacted>"
        )
        red = redaction.redact_text(raw)
        for idx in range(1, 12):
            self.assertNotIn(f"CANARY_{idx}", red, f"Leaked CANARY_{idx} in: {red}")
        self.assertIn("https://panel.example.org/<redacted>", red)
        self.assertNotIn("<redacted><redacted>", red)

        # Appendix B inserted strictly before Appendix C
        raw_diag = (
            "header\n"
            "==================================================================\n"
            " [Appendix A] systemd Journal Tails (4 units)\n"
            "==================================================================\n"
            "logline\n"
            "==================================================================\n"
            " [Appendix C] Routing Tables & DEVINFRA_* Firewall Chains\n"
            "==================================================================\n"
            "ip route\n"
        )
        app_b = redaction.build_diag_appendix_b("/nonexistent/etc", "/nonexistent/state", "/nonexistent/run")
        merged = redaction.insert_diag_appendix_b(raw_diag, app_b)
        self.assertLess(merged.index("[Appendix A]"), merged.index("[Appendix B]"))
        self.assertLess(merged.index("[Appendix B]"), merged.index("[Appendix C]"))

    def test_v3_new_01_hwid_isolation_2step_auto_and_neutral_device_model(self):
        from ubuntu_vpn import fetcher, sources

        # nekobox + hwid=on MUST never send HWID
        self.assertFalse(
            sources.source_sends_hwid_initially(
                sources.SubscriptionSource(name="n", url="https://neko.example.net/sub", profile="nekobox", hwid="on")
            )
        )
        self.assertFalse(
            sources.source_allows_hwid_upgrade(
                sources.SubscriptionSource(name="n", url="https://neko.example.net/sub", profile="nekobox", hwid="on")
            )
        )

        with tempfile.TemporaryDirectory() as tmp:
            etc_dir = Path(tmp) / "etc"
            etc_dir.mkdir()

            # Legacy plain https:// uses 2-step hwid=auto (even if legacy vpn.env had VPN_SUB_SEND_HWID=1)
            legacy_https = sources.load_configured_sources(
                etc_dir=str(etc_dir),
                env={"VPN_SUBSCRIPTION_URL": "https://plain.example.com/sub/abc", "VPN_SUB_SEND_HWID": "1"},
            )
            self.assertEqual(len(legacy_https), 1)
            self.assertEqual(legacy_https[0].hwid, "auto")
            self.assertFalse(sources.source_sends_hwid_initially(legacy_https[0]))

            # happ:// link goes straight to hwid=on
            legacy_happ = sources.load_configured_sources(
                etc_dir=str(etc_dir),
                env={"VPN_SUBSCRIPTION_URL": "happ://add/https://h.example.com/sub/abc"},
            )
            self.assertEqual(legacy_happ[0].hwid, "on")
            self.assertTrue(sources.source_sends_hwid_initially(legacy_happ[0]))

            # Neutral device model default is Linux-Desktop (never raw socket.gethostname())
            with (
                mock.patch.dict(os.environ, {"VPN_SUB_DEVICE_MODEL": ""}, clear=False),
                mock.patch.object(socket, "gethostname", return_value="alice-secret-laptop"),
            ):
                hdrs = fetcher.build_subscription_headers(state_dir=tmp, send_hwid=True)
            self.assertEqual(hdrs["x-device-model"], "Linux-Desktop")
            self.assertNotIn("alice-secret-laptop", json.dumps(hdrs))

            # Step 2 auto-retry triggered on 0 valid nodes and on client UA rejection (403)
            happ_payload = (ROOT / "tests" / "fixtures" / "happ_xray_pinned.json").read_bytes()
            calls_zero = []

            def fake_zero(url, *, send_hwid=False, user_agent_override=None, **kw):
                calls_zero.append((send_hwid, user_agent_override))
                if not send_hwid:
                    return b"empty", {}
                return happ_payload, {}

            res_zero = sources.fetch_and_parse_source(legacy_https[0], fetch_fn=fake_zero, state_dir=tmp)
            self.assertEqual(len(res_zero["nodes"]), 4)
            self.assertFalse(calls_zero[0][0])
            self.assertTrue(calls_zero[-1][0])
            self.assertTrue(str(calls_zero[-1][1]).startswith("Happ/"))

            calls_403 = []

            def fake_403(url, *, send_hwid=False, user_agent_override=None, **kw):
                calls_403.append((send_hwid, user_agent_override))
                if not send_hwid:
                    raise urllib.error.HTTPError(url, 403, "Forbidden", {}, None)
                return happ_payload, {}

            res_403 = sources.fetch_and_parse_source(legacy_https[0], fetch_fn=fake_403, state_dir=tmp)
            self.assertEqual(len(res_403["nodes"]), 4)
            self.assertFalse(calls_403[0][0])
            self.assertTrue(calls_403[-1][0])

            # V3-NEW-12: subscriptions.conf rejects symlink and 0644
            subs = etc_dir / "subscriptions.conf"
            subs.write_text("neko|https://neko.example.net/sub|nekobox|hwid=on\n", encoding="utf-8")
            os.chmod(subs, 0o644)
            self.assertEqual(sources.load_configured_sources(etc_dir=str(etc_dir), env={}), [])

            os.chmod(subs, 0o600)
            loaded_neko = sources.load_configured_sources(etc_dir=str(etc_dir), env={})
            self.assertEqual(loaded_neko[0].hwid, "off")

            real_file = Path(tmp) / "real.conf"
            real_file.write_text("happ|https://h.example.com/sub|happ|hwid=on\n", encoding="utf-8")
            os.chmod(real_file, 0o600)
            subs.unlink()
            subs.symlink_to(real_file)
            self.assertEqual(sources.load_configured_sources(etc_dir=str(etc_dir), env={}), [])

    def test_v3_new_11_redirect_downgrade_port_strip_bootstrap_pin_and_bounded_302(self):
        from ubuntu_vpn import fetcher

        hdrs = {"x-hwid": "SECRET", "x-device-os": "Linux", "x-ver-os": "24.04", "x-device-model": "Linux-Desktop"}
        orig = urllib.request.Request("https://sub.example.com:443/feed", headers=hdrs)
        handler = fetcher._SafeRedirectHandler()

        # https -> http downgrade blocked unconditionally
        with self.assertRaises(ValueError):
            handler.redirect_request(orig, None, 302, "Found", {}, "http://sub.example.com/feed")

        # Cross-port redirect strips x-hwid / x-device-*
        r_port = handler.redirect_request(orig, None, 302, "Found", {}, "https://sub.example.com:8443/feed")
        assert r_port is not None
        self.assertFalse(any(k.lower() == "x-hwid" for k, _ in r_port.header_items()))

        # Same origin keeps x-hwid
        r_same = handler.redirect_request(orig, None, 302, "Found", {}, "https://sub.example.com/v2/feed")
        assert r_same is not None
        self.assertTrue(any(k.lower() == "x-hwid" for k, _ in r_same.header_items()))

        # Bootstrap origin pinning rejects cross-host redirect
        pinned = fetcher._SafeRedirectHandler(allowed_origins={("https", "sub.example.com", 443)})
        with self.assertRaises(ValueError):
            pinned.redirect_request(orig, None, 302, "Found", {}, "https://other.example.net/feed")

        # Bounded 302 body read (reads at most 65536 bytes instead of unbounded fp.read())
        read_sizes = []

        class _FakeFP:
            def read(self, n=-1):
                read_sizes.append(n)
                return b"x" * 16

            def close(self):
                pass

        class _FakeParent:
            def open(self, req, timeout=None):
                return ("OK", req.full_url)

        handler.parent = _FakeParent()
        out = handler.http_error_302(orig, _FakeFP(), 302, "Found", {"location": "https://sub.example.com/v2"})
        self.assertEqual(out, ("OK", "https://sub.example.com/v2"))
        self.assertEqual(read_sizes, [65536])

    def test_v3_new_02_sub05_v3_new_21_xray_pins_plaintext_vless_dialer_depth_and_singbox_strip(self):
        from ubuntu_vpn import parsers
        from ubuntu_vpn.parsers.xray_json import _has_xray_tls_pin_or_verify_override

        # Pinless booleans MUST NOT bypass VPN_ALLOW_INSECURE=0
        self.assertFalse(_has_xray_tls_pin_or_verify_override({"disableSystemRoot": True}))
        self.assertFalse(_has_xray_tls_pin_or_verify_override({"allowInsecureIfPinnedPeerCertificate": True}))
        self.assertFalse(_has_xray_tls_pin_or_verify_override({"pinnedPeerCertSha256": "none"}))
        self.assertTrue(_has_xray_tls_pin_or_verify_override({"pinnedPeerCertSha256": "abcdef123456"}))

        pinless_doc = [
            {
                "remarks": "Pinless-Bypass",
                "outbounds": [
                    {
                        "tag": "proxy",
                        "protocol": "vless",
                        "settings": {"vnext": [{"address": "p.example.net", "port": 443, "users": [{"id": "11111111-1111-4111-8111-111111111111"}]}]},
                        "streamSettings": {"network": "tcp", "security": "tls", "tlsSettings": {"disableSystemRoot": True, "allowInsecureIfPinnedPeerCertificate": True}},
                    }
                ],
            }
        ]
        nodes_pl, stats_pl, _, _ = parsers.parse_subscription_payload(json.dumps(pinless_doc).encode(), allow_insecure=False, allow_pinned_tls_compat=True)
        # Pinless bools alone are ignored: strict TLS remains enabled without tls.insecure=True
        self.assertEqual(len(nodes_pl), 1)
        self.assertFalse(nodes_pl[0]["tls"].get("insecure", False))
        self.assertEqual(stats_pl["pinned_tls_compat"], 0)

        nodes_pl2, stats_pl2, _, _ = parsers.parse_subscription_payload(
            json.dumps([
                {
                    "remarks": "Pinless-With-AllowInsecure",
                    "outbounds": [
                        {
                            "tag": "proxy",
                            "protocol": "vless",
                            "settings": {"vnext": [{"address": "p.example.net", "port": 443, "users": [{"id": "11111111-1111-4111-8111-111111111111"}]}]},
                            "streamSettings": {"network": "tcp", "security": "tls", "tlsSettings": {"allowInsecure": True, "disableSystemRoot": True, "allowInsecureIfPinnedPeerCertificate": True}},
                        }
                    ],
                }
            ]).encode(),
            allow_insecure=False,
            allow_pinned_tls_compat=True,
        )
        self.assertEqual(len(nodes_pl2), 0)
        self.assertEqual(stats_pl2["skipped_insecure"], 1)

        # Plaintext VLESS rejected across URI, Xray JSON, and sing-box JSON when allow_insecure=False
        plain_uri = b"vless://11111111-1111-4111-8111-111111111111@plain.example.net:80?security=none#Plain\n"
        u_n, u_st, _, _ = parsers.parse_subscription_payload(plain_uri, allow_insecure=False)
        self.assertEqual(len(u_n), 0)
        self.assertEqual(u_st["skipped_insecure"], 1)

        plain_xray = json.dumps([
            {
                "remarks": "Plain-Xray",
                "outbounds": [{"tag": "proxy", "protocol": "vless", "settings": {"vnext": [{"address": "plain.example.net", "port": 80, "users": [{"id": "11111111-1111-4111-8111-111111111111"}]}]}, "streamSettings": {"network": "tcp", "security": "none"}}],
            }
        ]).encode()
        x_n, x_st, _, _ = parsers.parse_subscription_payload(plain_xray, allow_insecure=False)
        self.assertEqual(len(x_n), 0)
        self.assertEqual(x_st["skipped_insecure"], 1)

        plain_sb = json.dumps({
            "outbounds": [{"type": "vless", "tag": "Plain-SB", "server": "plain.example.net", "server_port": 80, "uuid": "11111111-1111-4111-8111-111111111111"}]
        }).encode()
        s_n, s_st, _, _ = parsers.parse_subscription_payload(plain_sb, allow_insecure=False)
        self.assertEqual(len(s_n), 0)
        self.assertEqual(s_st["skipped_insecure"], 1)

        # dialerProxy > 4 hops rejected loudly (not silently truncated) + IDNA loopback hop rejected
        def _mk_hop(tag, addr, dp=""):
            so = {"dialerProxy": dp} if dp else {}
            return {
                "tag": tag,
                "protocol": "vless",
                "settings": {"vnext": [{"address": addr, "port": 443, "users": [{"id": "11111111-1111-4111-8111-111111111111"}]}]},
                "streamSettings": {"network": "tcp", "security": "tls", "tlsSettings": {"serverName": "ok.example.net"}, "sockopt": so},
            }

        deep_chain = [{"remarks": "TooDeep", "outbounds": [
            _mk_hop("p", "e0.example.net", "h1"),
            _mk_hop("h1", "e1.example.net", "h2"),
            _mk_hop("h2", "e2.example.net", "h3"),
            _mk_hop("h3", "e3.example.net", "h4"),
            _mk_hop("h4", "e4.example.net", "h5"),
            _mk_hop("h5", "e5.example.net"),
        ]}]
        d_n, d_st, _, _ = parsers.parse_subscription_payload(json.dumps(deep_chain).encode(), allow_insecure=False)
        self.assertEqual(len(d_n), 0)
        self.assertGreaterEqual(d_st["skipped_invalid"], 1)

        idna_hop = [{"remarks": "IDNAHop", "outbounds": [
            _mk_hop("p", "e0.example.net", "h1"),
            _mk_hop("h1", "127.０.０.１"),
        ]}]
        i_n, i_st, _, _ = parsers.parse_subscription_payload(json.dumps(idna_hop).encode(), allow_insecure=False)
        self.assertEqual(len(i_n), 0)
        self.assertGreaterEqual(i_st["skipped_ssrf"], 1)

        # V3-NEW-21: singbox_json strips routing_mark / bind_interface / inet*_bind_address
        dirty_sb = {
            "outbounds": [{
                "type": "vless",
                "tag": "Dirty",
                "server": "ok.example.net",
                "server_port": 443,
                "uuid": "11111111-1111-4111-8111-111111111111",
                "tls": {"enabled": True, "server_name": "ok.example.net"},
                "routing_mark": 255,
                "bind_interface": "eth0",
                "inet4_bind_address": "192.168.1.5",
                "inet6_bind_address": "::1",
            }]
        }
        cleaned_sb, _, _, _ = parsers.parse_subscription_payload(json.dumps(dirty_sb).encode(), allow_insecure=False)
        self.assertEqual(len(cleaned_sb), 1)
        for bad_k in ("routing_mark", "bind_interface", "inet4_bind_address", "inet6_bind_address"):
            self.assertNotIn(bad_k, cleaned_sb[0])

    def test_ssrf_idna_alt_ipv4_lan_cidrs_upstream_and_regex(self):
        from ubuntu_vpn import config, locking, parsers

        for evil in (
            "127.０.０.１",
            "169。254。169。254",
            "ｌｏｃａｌｈｏｓｔ",
            "0x7f000001",
            "2130706433",
            "127.1",
            "0177.0.0.1",
            "100.100.100.200",
            "fd00:ec2::254",
            "::ffff:127.0.0.1",
            "metadata.google.internal",
        ):
            self.assertTrue(config.is_ssrf_host(evil), f"SSRF missed: {evil!r}")
        self.assertFalse(config.is_ssrf_host("93.184.216.34"))
        self.assertFalse(config.is_ssrf_host("node.example.com"))

        # VPN_LAN_ALLOW_CIDRS rejects /0, public, and metadata CIDRs
        valid, rejected = config.validate_lan_allow_cidrs(
            "192.168.1.0/24, 0.0.0.0/0, ::/0, 8.8.8.0/24, 169.254.169.254/32, 169.254.0.0/16, fc00::/7, fd12:3456::/48, 100.100.100.200/32"
        )
        self.assertEqual(valid, ["192.168.1.0/24", "fd12:3456::/48"])
        self.assertIn("0.0.0.0/0", rejected)
        self.assertIn("::/0", rejected)
        self.assertIn("8.8.8.0/24", rejected)
        self.assertIn("169.254.169.254/32", rejected)
        self.assertIn("100.100.100.200/32", rejected)

        # Tailscale CGNAT excludes Alibaba IMDS 100.100.100.200/32
        ex = config.compute_route_exclude_addresses(
            allow_lan=True,
            host_info={"all_networks": [], "docker_bridges": [], "foreign_vpns": ["tailscale0"]},
        )
        self.assertNotIn("100.100.100.200/32", ex)
        self.assertNotIn("169.254.0.0/16", ex)
        self.assertNotIn("fc00::/7", ex)
        self.assertIn("fd7a:115c:a1e0::/48", ex)

        # parse_upstream_proxy redacts credentials & rejects :0
        with self.assertRaises(ValueError) as ctx_port:
            config.parse_upstream_proxy("http://secretuser:secretpass@10.0.0.2:0")
        self.assertNotIn("secretpass", str(ctx_port.exception))
        self.assertNotIn("secretuser", str(ctx_port.exception))

        # Invalid regex handled fail-closed (no uncaught re.error)
        r_nodes, r_stats, _, _ = parsers.parse_subscription_payload(
            b"vless://11111111-1111-4111-8111-111111111111@ok.example.net:443?security=tls&sni=ok.example.net#OK\n",
            node_exclude="[unclosed",
        )
        self.assertEqual(r_nodes, [])
        self.assertGreaterEqual(r_stats["skipped_invalid"], 1)

        # normalize_bootstrap_hosts rejects leading/trailing '-' and SSRF
        self.assertEqual(
            locking.normalize_bootstrap_hosts(["-bad.example.com", "bad-.example.com", "127.0.0.1", "169.254.169.254", "Good.Example.com"]),
            ("good.example.com",),
        )

        # Punycode xn-- allowed in agent policy domain entries
        dom, is_exact = config._normalize_domain_entry("=example.xn--p1ai")
        self.assertEqual((dom, is_exact), ("example.xn--p1ai", True))

    def test_harden_static_config_ipv6_block_metadata_and_real_singbox_check(self):
        from ubuntu_vpn import builder, config

        legacy = {
            "inbounds": [
                {"type": "tun", "tag": "tun-in", "inet4_address": "172.19.0.1/30", "auto_route": False, "strict_route": False, "sniff": True},
                {"type": "mixed", "tag": "mixed-in", "listen": "0.0.0.0", "listen_port": 2080, "sniff": True},
            ],
            "outbounds": [
                {"type": "selector", "tag": "proxy-select", "outbounds": ["auto-proxy", "DE-1", "my-bypass"], "default": "my-bypass"},
                {"type": "urltest", "tag": "auto-proxy", "outbounds": ["DE-1", "my-bypass"]},
                {
                    "type": "vless",
                    "tag": "DE-1",
                    "server": "de.example.com",
                    "server_port": 443,
                    "uuid": "11111111-1111-4111-8111-111111111111",
                    "tls": {"enabled": True, "server_name": "de.example.com"},
                },
                {"type": "direct", "tag": "my-bypass", "routing_mark": 255},
                {"type": "direct", "tag": "direct"},
            ],
            "dns": {"servers": [{"tag": "local-isp", "type": "udp", "server": "8.8.8.8"}], "final": "local-isp"},
            "route": {"final": "my-bypass", "rules": []},
        }
        hardened = builder.harden_static_config(legacy, clash_secret="sec", allow_lan=False, ipv6_mode="block")
        self.assertEqual(hardened["route"]["final"], "proxy-select")
        self.assertEqual(hardened["dns"]["final"], "dns-remote")
        self.assertEqual(hardened["dns"]["strategy"], "ipv4_only")

        obs = {o["tag"]: o for o in hardened["outbounds"]}
        self.assertNotIn("my-bypass", obs["proxy-select"]["outbounds"])
        self.assertNotIn("my-bypass", obs["auto-proxy"]["outbounds"])
        self.assertNotIn("routing_mark", obs["my-bypass"])
        self.assertEqual(obs["direct"]["routing_mark"], 255)
        self.assertNotEqual(obs["proxy-select"]["default"], "my-bypass")

        ibs = {i["tag"]: i for i in hardened["inbounds"]}
        self.assertTrue(ibs["tun-in"]["auto_route"])
        self.assertTrue(ibs["tun-in"]["strict_route"])
        self.assertNotIn("inet4_address", ibs["tun-in"])
        self.assertNotIn("sniff", ibs["tun-in"])
        self.assertEqual(ibs["mixed-in"]["listen"], "127.0.0.1")

        rules = hardened["route"]["rules"]
        self.assertEqual(rules[0], {"action": "sniff"})
        self.assertTrue(any(r.get("ip_cidr") == list(config.METADATA_BLOCK_CIDRS) and r.get("action") == "reject" for r in rules))
        self.assertTrue(any(r.get("ip_version") == 6 and r.get("action") == "reject" for r in rules))
        self.assertFalse(any(r.get("ip_is_private") is True for r in rules))

        # Empty selector after stripping direct raises ValueError
        empty_sel = json.loads(json.dumps(legacy))
        empty_sel["outbounds"][0]["outbounds"] = ["my-bypass", "direct"]
        with self.assertRaises(ValueError):
            builder.harden_static_config(empty_sel, clash_secret="sec")

        # SFA export keeps metadata & IPv6 reject
        sfa = builder.build_sfa_export_config(hardened, ipv6_mode="block")
        self.assertEqual(sfa["dns"]["strategy"], "ipv4_only")
        self.assertTrue(any(r.get("ip_version") == 6 and r.get("action") == "reject" for r in sfa["route"]["rules"]))

        # Real sing-box 1.12.8 validation
        sb_bin = find_singbox_binary()
        if sb_bin:
            allow_cfg = builder.build_singbox_config(
                [obs["DE-1"]],
                clash_secret="sec",
                agent_policy="allowlist",
                allow_lan=False,
                ipv6_mode="block",
            )
            self.assertIn({"action": "reject"}, allow_cfg["route"]["rules"])
            tunnel_cfg = builder.build_singbox_config(
                [obs["DE-1"]],
                clash_secret="sec",
                allow_lan=True,
                ipv6_mode="tunnel",
            )
            for label, obj in (("hardened", hardened), ("sfa", sfa), ("allowlist", allow_cfg), ("tunnel", tunnel_cfg)):
                with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tf:
                    json.dump(obj, tf)
                    p = tf.name
                try:
                    chk = subprocess.run([sb_bin, "check", "-c", p], capture_output=True, text=True)
                    self.assertEqual(chk.returncode, 0, f"sing-box check failed for {label}: {chk.stderr or chk.stdout}")
                finally:
                    os.unlink(p)

    def test_ctl_dns_secret_env_loader_and_bootstrap_rc(self):
        from ubuntu_vpn import builder, config, ctl, fetcher

        # DNS TC=1 / RCODE!=0 rejected in both fetcher & ctl
        import struct

        bad_tc = struct.pack("!HHHHHH", 0x1234, 0x8200, 1, 1, 0, 0) + b"\x01a\x00\x00\x01\x00\x01"
        self.assertEqual(fetcher._parse_dns_a_response(bad_tc, 0x1234), [])
        bad_rcode = struct.pack("!HHHHHH", 0x1234, 0x8103, 1, 0, 0, 0) + b"\x01a\x00\x00\x01\x00\x01"
        self.assertEqual(fetcher._parse_dns_a_response(bad_rcode, 0x1234), [])

        with tempfile.TemporaryDirectory() as tmp:
            # clash_secret strictly 0600
            sec = config.ensure_clash_secret(tmp)
            self.assertTrue(len(sec) >= 24)
            self.assertEqual(stat.S_IMODE((Path(tmp) / "clash_secret").stat().st_mode), 0o600)

            # load_host_vpn_env: symlink rejected, caller env wins, allowlist enforced
            env_file = Path(tmp) / "vpn.env"
            env_file.write_text("VPN_MTU=1300\nVPN_ALLOW_LAN=0\nPATH=/evil\n", encoding="utf-8")
            os.chmod(env_file, 0o600)
            with mock.patch.dict(os.environ, {"VPN_MTU": "1400"}, clear=False):
                os.environ.pop("VPN_ALLOW_LAN", None)
                loaded = config.load_host_vpn_env(str(env_file))
                self.assertEqual(os.environ["VPN_MTU"], "1400")
                self.assertEqual(os.environ["VPN_ALLOW_LAN"], "0")
                self.assertNotIn("PATH", loaded)

            sym_env = Path(tmp) / "sym.env"
            sym_env.symlink_to(env_file)
            self.assertEqual(config.load_host_vpn_env(str(sym_env), apply_to_environ=False), {})

            # ctl.py rejects target="direct" and strips ANSI
            cfg_p = Path(tmp) / "c.json"
            cfg_p.write_text(
                json.dumps({"outbounds": [{"type": "selector", "tag": "proxy-select", "outbounds": ["direct", "A"]}, {"type": "direct", "tag": "direct"}]}),
                encoding="utf-8",
            )
            self.assertEqual(ctl.cmd_set_default_node([str(cfg_p), "direct"]), 2)
            self.assertEqual(ctl._strip_ansi("Node\x1b[31mRed\x1b[0m"), "NodeRed")

            # _fast_loopback_http_json rejects non-loopback & caps > 1 MiB & validates strict 200
            self.assertIsNone(ctl._fast_loopback_http_json("http://example.com:80", "/", 0.2))
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
            s.listen(1)

            def _serve_bad_status():
                conn, _ = s.accept()
                conn.recv(1024)
                conn.sendall(b"HTTP/1.1 404 Not Found 200\r\nContent-Type: application/json\r\n\r\n{\"ok\":true}")
                conn.close()

            th = threading.Thread(target=_serve_bad_status, daemon=True)
            th.start()
            try:
                self.assertIsNone(ctl._fast_loopback_http_json(f"http://127.0.0.1:{port}", "/", 0.5))
            finally:
                th.join(timeout=2)
                s.close()

            # cmd_status --refresh refuses direct curl probe when tunnel is down
            run_dir = Path(tmp) / "run"
            run_dir.mkdir()
            (run_dir / "mode").write_text("direct\n", encoding="utf-8")
            (run_dir / "state").write_text("DOWN\n", encoding="utf-8")
            out_buf = io.StringIO()
            with (
                mock.patch.object(ctl, "_curl_bin", return_value="/bin/false"),
                mock.patch.object(ctl, "_fetch_json") as m_fetch,
                mock.patch("sys.stdout", out_buf),
            ):
                rc = ctl.cmd_status(["http://127.0.0.1:9", "9", str(run_dir), tmp, "sing-tun", "1"])
            self.assertEqual(rc, 0)
            m_fetch.assert_not_called()
            self.assertIn("refusing direct egress probe", out_buf.getvalue())

            # run_bootstrap_cmd propagates non-zero rc as False
            fake_ctl = Path(tmp) / "fail-ctl"
            fake_ctl.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
            os.chmod(fake_ctl, 0o755)
            with mock.patch.object(builder, "VPN_CTL_BIN", str(fake_ctl)):
                self.assertFalse(builder.run_bootstrap_cmd("bootstrap-allow", "sub.example.com"))

            # CM-03: restart_singbox does NOT unlink cache.db before stopping systemd sing-box
            with (
                mock.patch.object(builder, "detect_init_restart_cmd", return_value=["systemctl", "restart", "devinfra-sing-box.service"]),
                mock.patch.object(builder, "clear_singbox_cache") as m_clear,
                mock.patch.object(builder.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, "", "")),
            ):
                self.assertTrue(builder.restart_singbox())
                m_clear.assert_not_called()


if __name__ == "__main__":
    unittest.main()
