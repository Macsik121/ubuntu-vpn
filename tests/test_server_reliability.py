import base64
import http.server
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.parse
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / "lib") not in sys.path:
    sys.path.insert(0, str(ROOT / "lib"))


def find_singbox_binary() -> str:
    for cand in (
        str(ROOT / ".tools" / "sing-box"),
        "/usr/local/lib/host-vpn/sing-box",
        shutil.which("sing-box") or "",
    ):
        if cand and os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return ""


class TestServerReliabilityV301(unittest.TestCase):
    def test_xray_json_dialer_proxy_detour_chaining_no_false_skipped_dup_and_real_singbox_check(self):
        from ubuntu_vpn import builder, catalog, parsers, prober, redaction

        shared_bridge = {
            "tag": "ru-bridge",
            "protocol": "vless",
            "settings": {
                "vnext": [
                    {
                        "address": "188.255.236.19",
                        "port": 443,
                        "users": [
                            {
                                "id": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
                                "encryption": "none",
                                "flow": "xtls-rprx-vision",
                            }
                        ],
                    }
                ]
            },
            "streamSettings": {
                "network": "tcp",
                "security": "tls",
                "tlsSettings": {
                    "serverName": "",
                    "fingerprint": "qq",
                    "pinnedPeerCertSha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                },
            },
        }

        xray_docs = [
            {
                "remarks": "VPNUS Великобритания",
                "outbounds": [
                    {
                        "tag": "proxy",
                        "protocol": "vless",
                        "settings": {
                            "vnext": [
                                {
                                    "address": "uk-exit.happ.example.net",
                                    "port": 443,
                                    "users": [{"id": "11111111-1111-4111-8111-111111111101", "encryption": "none"}],
                                }
                            ]
                        },
                        "streamSettings": {
                            "network": "tcp",
                            "security": "reality",
                            "realitySettings": {
                                "serverName": "www.cloudflare.com",
                                "fingerprint": "chrome",
                                "publicKey": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE",
                                "shortId": "01020304",
                            },
                            "sockopt": {"dialerProxy": "ru-bridge"},
                        },
                    },
                    dict(shared_bridge),
                    {"tag": "direct", "protocol": "freedom"},
                ],
            },
            {
                "remarks": "ВПНЧИК Германия",
                "outbounds": [
                    {
                        "tag": "proxy",
                        "protocol": "vless",
                        "settings": {
                            "vnext": [
                                {
                                    "address": "de-exit.happ.example.net",
                                    "port": 443,
                                    "users": [{"id": "22222222-2222-4222-8222-222222222202", "encryption": "none"}],
                                }
                            ]
                        },
                        "streamSettings": {
                            "network": "tcp",
                            "security": "reality",
                            "realitySettings": {
                                "serverName": "www.microsoft.com",
                                "fingerprint": "firefox",
                                "publicKey": "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI",
                                "shortId": "aabbccdd",
                            },
                            "sockopt": {"dialerProxy": "ru-bridge"},
                        },
                    },
                    dict(shared_bridge),
                ],
            },
            {
                "remarks": "Авто Gemini-3",
                "outbounds": [
                    dict(shared_bridge, tag="proxy"),
                    {"tag": "direct", "protocol": "freedom"},
                ],
            },
            {
                "remarks": "Happ / Fragment Freedom",
                "outbounds": [
                    {
                        "tag": "proxy",
                        "protocol": "trojan",
                        "settings": {
                            "servers": [
                                {
                                    "address": "fi-frag.happ.example.net",
                                    "port": 443,
                                    "password": "trojan-frag-secret-pw",
                                }
                            ]
                        },
                        "streamSettings": {
                            "network": "tcp",
                            "security": "tls",
                            "tlsSettings": {"serverName": "fi-frag.happ.example.net"},
                            "sockopt": {"dialerProxy": "fragment"},
                        },
                    },
                    {
                        "tag": "fragment",
                        "protocol": "freedom",
                        "settings": {"fragment": {"packets": "tlshello", "length": "10-20", "interval": "10"}},
                    },
                ],
            },
        ]

        raw_payload = json.dumps(xray_docs, ensure_ascii=False).encode("utf-8")
        nodes, stats, _, fmt = parsers.parse_subscription_payload(
            raw_payload,
            allow_insecure=False,
            max_nodes=0,
            allow_pinned_tls_compat=True,
        )
        self.assertEqual(fmt, "xray-json")
        self.assertEqual(len(nodes), 4, f"Expected all 4 Happ servers, got {[n['tag'] for n in nodes]} stats={stats}")
        self.assertEqual(stats["skipped_duplicate"], 0, f"Shared dialerProxy bridge caused false skipped_dup: {stats}")

        by_tag = {n["tag"]: n for n in nodes}
        uk_node = by_tag["VPNUS Великобритания"]
        de_node = by_tag["ВПНЧИК Германия"]
        direct_ru = by_tag["Авто Gemini-3"]
        frag_node = by_tag["Happ / Fragment Freedom"]

        self.assertTrue(isinstance(uk_node.get("detour_chain"), list) and len(uk_node["detour_chain"]) == 1)
        self.assertTrue(isinstance(de_node.get("detour_chain"), list) and len(de_node["detour_chain"]) == 1)
        self.assertFalse(direct_ru.get("detour_chain"))
        self.assertFalse(frag_node.get("detour_chain"))
        self.assertNotIn("detour", frag_node)

        # Bare IPv4 with empty serverName must NOT put raw IP literal into TLS server_name (RFC 6066)
        self.assertNotIn("server_name", direct_ru["tls"])
        self.assertTrue(direct_ru["tls"].get("insecure"))

        # Entry TCP pre-probe target for chained node must be the entry bridge (188.255.236.19), not blocked UK exit
        entry_hop = prober._get_entry_hop_node(uk_node)
        self.assertEqual(entry_hop["server"], "188.255.236.19")

        # strip_internal_node_fields removes detour_chain; redact_json_obj scrubs secrets inside detour_chain
        stripped_uk = catalog.strip_internal_node_fields(uk_node)
        self.assertNotIn("detour_chain", stripped_uk)
        redacted_dump = json.dumps(redaction.redact_json_obj(uk_node), ensure_ascii=False)
        self.assertNotIn("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", redacted_dump)
        self.assertNotIn("11111111-1111-4111-8111-111111111101", redacted_dump)

        # Materialized sing-box config keeps helper detours OUT of proxy-select/auto-proxy and passes sing-box check
        cfg = builder.build_singbox_config(nodes, clash_secret="detour-test-sec")
        proxy_sel = next(ob for ob in cfg["outbounds"] if ob["tag"] == "proxy-select")
        auto_sel = next(ob for ob in cfg["outbounds"] if ob["tag"] == "auto-proxy")
        self.assertEqual(set(auto_sel["outbounds"]), set(by_tag.keys()))
        self.assertFalse(any(t.startswith("__detour") for t in proxy_sel["outbounds"]))

        uk_cfg_ob = next(ob for ob in cfg["outbounds"] if ob["tag"] == "VPNUS Великобритания")
        self.assertTrue(uk_cfg_ob.get("detour", "").startswith("__detour_"))
        helper_tags = {ob["tag"] for ob in cfg["outbounds"]}
        self.assertIn(uk_cfg_ob["detour"], helper_tags)

        sb_bin = find_singbox_binary()
        if sb_bin:
            with tempfile.TemporaryDirectory() as tmp:
                for idx, cfg_cand in enumerate(
                    (
                        cfg,
                        builder.build_singbox_config([uk_node], clash_secret="s1", default_node=uk_node["tag"]),
                        builder.build_singbox_config([direct_ru], clash_secret="s2", default_node=direct_ru["tag"]),
                    )
                ):
                    p = Path(tmp) / f"detour-{idx}.json"
                    p.write_text(json.dumps(cfg_cand, indent=2), encoding="utf-8")
                    chk = subprocess.run([sb_bin, "check", "-c", str(p)], capture_output=True, text=True)
                    self.assertEqual(chk.returncode, 0, f"sing-box check failed ({idx}): {chk.stderr or chk.stdout}")

    def test_full_dedup_key_preserves_shared_relay_reality_sid_pbk_host_and_flow_with_stable_node_id(self):
        from ubuntu_vpn import catalog, parsers

        # 4 distinct nodes behind the exact same entry relay IP:port, UUID, and SNI:
        # differing by Reality shortId, Reality publicKey, WS Host header, and flow
        uris = [
            "vless://11111111-1111-4111-8111-111111111111@relay.happ.example.com:443"
            "?encryption=none&security=reality&sni=www.cloudflare.com&fp=chrome"
            "&pbk=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE&sid=0001#Pool-DE",
            "vless://11111111-1111-4111-8111-111111111111@relay.happ.example.com:443"
            "?encryption=none&security=reality&sni=www.cloudflare.com&fp=chrome"
            "&pbk=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE&sid=0002#Pool-NL",
            "vless://11111111-1111-4111-8111-111111111111@relay.happ.example.com:443"
            "?encryption=none&security=reality&sni=www.cloudflare.com&fp=chrome"
            "&pbk=AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI&sid=0001#Pool-FI",
            "vless://11111111-1111-4111-8111-111111111111@relay.happ.example.com:443"
            "?encryption=none&security=reality&sni=www.cloudflare.com&fp=chrome&flow=xtls-rprx-vision"
            "&pbk=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE&sid=0001#Pool-SE-Vision",
            "vless://11111111-1111-4111-8111-111111111111@cdn.happ.example.com:443"
            "?encryption=none&security=tls&sni=cdn.happ.example.com&type=ws&path=/ws&host=de.edge.example.com#CDN-DE",
            "vless://11111111-1111-4111-8111-111111111111@cdn.happ.example.com:443"
            "?encryption=none&security=tls&sni=cdn.happ.example.com&type=ws&path=/ws&host=us.edge.example.com#CDN-US",
        ]
        nodes, stats, _, _ = parsers.parse_subscription_payload(
            ("\n".join(uris) + "\n").encode("utf-8"),
            allow_insecure=False,
            max_nodes=0,
        )
        self.assertEqual(len(nodes), 6, f"Distinct shared-relay servers collapsed as duplicates: {stats}")
        self.assertEqual(stats["skipped_duplicate"], 0)

        ids = [catalog.compute_node_id(n) for n in nodes]
        self.assertEqual(len(set(ids)), 6, f"Expected 6 distinct node_ids, got {ids}")

        renamed = dict(nodes[0], tag="Pool-DE (Renamed)")
        self.assertEqual(catalog.compute_node_id(nodes[0]), catalog.compute_node_id(renamed))

    def test_bare_ip_sni_omitted_and_uri_xray_v26_parity_passes_real_singbox_check(self):
        from ubuntu_vpn import builder, parsers

        vmess_ed_json = base64.b64encode(
            json.dumps(
                {
                    "v": "2",
                    "ps": "VMess-WS-EarlyData",
                    "add": "vmess.example.net",
                    "port": "443",
                    "id": "33333333-3333-4333-8333-333333333303",
                    "aid": "0",
                    "net": "ws",
                    "path": "/vmess-ws?ed=2048",
                    "host": "vmess.example.net",
                    "tls": "tls",
                    "sni": "vmess.example.net",
                    "fp": "firefox_auto",
                }
            ).encode("utf-8")
        ).decode("ascii")

        uris = [
            # 1. VLESS Reality with type=raw, xtls-rprx-vision-udp443, fp=chrome_auto
            "vless://11111111-1111-4111-8111-111111111199@raw-vision.example.net:443"
            "?encryption=none&type=raw&flow=xtls-rprx-vision-udp443&security=reality"
            "&sni=www.microsoft.com&fp=chrome_auto"
            "&pbk=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE&sid=1234abcd#Raw-Vision",
            # 2. VLESS TLS on bare IPv4 with pcs= (Xray v26 pinned cert) and empty sni + WS ?ed=2560
            "vless://22222222-2222-4222-8222-222222222299@188.255.236.19:443"
            "?encryption=none&security=tls&pcs=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
            "&fp=none&type=ws&path=%2Fedge%3Fed%3D2560#BareIP-Pinned-WS",
            # 3. Trojan with vcn= (verifyPeerCertByName)
            "trojan://tr-pinned-pass@trojan-pin.example.net:443"
            "?security=tls&sni=www.apple.com&vcn=leaf.home.arpa&fp=safari_17#Trojan-VCN",
            # 4. VMess with WS ?ed=2048 and fp=firefox_auto
            f"vmess://{vmess_ed_json}",
            # 5. Unpinned allowInsecure=1 MUST still be rejected when allow_insecure=False (Red Line #4)
            "vless://44444444-4444-4444-8444-444444444499@bad-insecure.example.net:443"
            "?encryption=none&security=tls&allowInsecure=1&sni=bad-insecure.example.net#Bad-Unpinned",
        ]
        blob = ("\n".join(uris) + "\n").encode("utf-8")

        nodes, stats, _, _ = parsers.parse_subscription_payload(
            blob,
            allow_insecure=False,
            max_nodes=0,
            allow_pinned_tls_compat=True,
        )
        self.assertEqual(len(nodes), 4, f"Expected 4 valid nodes + 1 rejected unpinned insecure: {stats}")
        self.assertEqual(stats["skipped_insecure"], 1)
        self.assertEqual(stats["pinned_tls_compat"], 2)

        by_tag = {n["tag"]: n for n in nodes}
        raw_v = by_tag["Raw-Vision"]
        self.assertEqual(raw_v.get("flow"), "xtls-rprx-vision")
        self.assertEqual(raw_v["tls"]["utls"]["fingerprint"], "chrome")

        bare_ws = by_tag["BareIP-Pinned-WS"]
        self.assertNotIn("server_name", bare_ws["tls"])
        self.assertTrue(bare_ws["tls"].get("insecure"))
        self.assertNotIn("utls", bare_ws["tls"])
        self.assertEqual(bare_ws["transport"]["path"], "/edge")
        self.assertEqual(bare_ws["transport"]["max_early_data"], 2560)
        self.assertEqual(bare_ws["transport"]["early_data_header_name"], "Sec-WebSocket-Protocol")

        tr_vcn = by_tag["Trojan-VCN"]
        self.assertTrue(tr_vcn["tls"].get("insecure"))
        self.assertEqual(tr_vcn["tls"]["utls"]["fingerprint"], "safari")

        vm_ed = by_tag["VMess-WS-EarlyData"]
        self.assertEqual(vm_ed["transport"]["path"], "/vmess-ws")
        self.assertEqual(vm_ed["transport"]["max_early_data"], 2048)
        self.assertEqual(vm_ed["tls"]["utls"]["fingerprint"], "firefox")

        # With allow_pinned_tls_compat=False, pcs/vcn nodes are strictly rejected too
        nodes_no_compat, stats_no_compat, _, _ = parsers.parse_subscription_payload(
            blob,
            allow_insecure=False,
            max_nodes=0,
            allow_pinned_tls_compat=False,
        )
        self.assertEqual(len(nodes_no_compat), 2)
        self.assertEqual(stats_no_compat["skipped_insecure"], 3)

        sb_bin = find_singbox_binary()
        if sb_bin:
            cfg = builder.build_singbox_config(nodes, clash_secret="uri-parity-sec")
            with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tf:
                json.dump(cfg, tf)
                tf_path = tf.name
            try:
                chk = subprocess.run([sb_bin, "check", "-c", tf_path], capture_output=True, text=True)
                self.assertEqual(chk.returncode, 0, f"sing-box check failed: {chk.stderr or chk.stdout}")
            finally:
                os.unlink(tf_path)

    def test_prober_cloudflare_l7_fallback_stderr_diagnosis_and_tcp_ok_badge(self):
        from ubuntu_vpn import catalog, prober, reputation

        # 1. Exact sing-box stderr error classification
        self.assertIn(
            "x509",
            prober._classify_singbox_stderr_error(
                "ERROR[0001] outbound/vless[n0]: x509: certificate signed by unknown authority"
            ).lower(),
        )
        self.assertIn(
            "reality",
            prober._classify_singbox_stderr_error(
                "ERROR[0002] outbound/vless[n0]: reality verification failed"
            ).lower(),
        )
        self.assertIn(
            "h3_no_error",
            prober._classify_singbox_stderr_error(
                "ERROR[0003] outbound/hysteria2[n0]: H3_NO_ERROR: Connection was closed by the server"
            ).lower(),
        )

        # 2. TCP-OK? badge vs TIMEOUT badge
        self.assertEqual(
            reputation.format_latency_badge({"reachable": False, "latency_ms": None, "tcp_reachable": True, "probe_stage": "tcp_only"}),
            "TCP-OK?",
        )
        self.assertEqual(
            reputation.format_latency_badge({"reachable": False, "latency_ms": None, "tcp_reachable": False, "probe_stage": "dead"}),
            "TIMEOUT",
        )
        self.assertEqual(
            reputation.format_latency_badge({"reachable": False, "latency_ms": None}),
            "TIMEOUT",
        )

        # 3. Automatic L7 fallback to cp.cloudflare.com/generate_204 when gstatic.com times out
        seen_urls = []

        class _FakeClashHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def _send_json(self, code: int, body: bytes) -> None:
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                parsed = urllib.parse.urlsplit(self.path)
                if parsed.path == "/proxies":
                    self._send_json(200, b'{"proxies":{}}')
                    return
                if parsed.path.startswith("/proxies/n0/delay"):
                    qs = urllib.parse.parse_qs(parsed.query)
                    target_u = (qs.get("url") or [""])[0]
                    seen_urls.append(target_u)
                    if "gstatic.com" in target_u:
                        self._send_json(504, b'{"message":"timeout"}')
                        return
                    self._send_json(200, b'{"delay": 285}')
                    return
                self._send_json(404, b"{}")

        class _DaemonHTTPServer(http.server.ThreadingHTTPServer):
            daemon_threads = True

        srv = _DaemonHTTPServer(("127.0.0.1", 0), _FakeClashHandler)
        port = srv.server_address[1]
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                fake_sb = Path(tmp) / "fake-sing-box"
                fake_sb.write_text("#!/usr/bin/env bash\nexec sleep 30\n", encoding="utf-8")
                os.chmod(fake_sb, 0o755)

                sample_node = {
                    "type": "vless",
                    "tag": "CF-Fallback-Node",
                    "server": "198.51.100.10",
                    "server_port": 443,
                    "uuid": "11111111-1111-4111-8111-111111111111",
                }
                catalog.save_node_catalog([sample_node], state_dir=tmp)

                with (
                    mock.patch.object(prober, "_pick_free_loopback_port", return_value=port),
                    mock.patch.object(prober, "SING_BOX_BIN", str(fake_sb)),
                    mock.patch.object(prober, "STATE_DIR", tmp),
                    mock.patch.object(prober, "RUN_VPN_DIR", tmp),
                    mock.patch.object(catalog, "STATE_DIR", tmp),
                    mock.patch.object(catalog, "RUN_VPN_DIR", tmp),
                    mock.patch.object(prober, "_probe_single_node", return_value=(True, 45.0)),
                ):
                    ok, tag, ms, err = prober.preflight_catalog_node("1", timeout_ms=2000)
                self.assertTrue(ok, f"Expected Cloudflare fallback to succeed, got err={err}")
                self.assertEqual(tag, "CF-Fallback-Node")
                self.assertEqual(ms, 285)
                self.assertTrue(any("gstatic.com" in u for u in seen_urls))
                self.assertTrue(any("cloudflare.com" in u for u in seen_urls))
        finally:
            srv.shutdown()
            srv.server_close()

    def test_saturated_wave_timeouts_are_retested_and_step_down_persists_across_batches(self):
        from ubuntu_vpn import prober

        calls: dict = {}
        calls_lock = threading.Lock()

        class _SatHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def _send(self, code: int, body: bytes) -> None:
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                parsed = urllib.parse.urlsplit(self.path)
                if parsed.path == "/proxies":
                    self._send(200, b'{"proxies":{}}')
                    return
                if parsed.path.endswith("/delay"):
                    alias = parsed.path.split("/")[2]
                    with calls_lock:
                        calls[alias] = calls.get(alias, 0) + 1
                        n = calls[alias]
                    # First wave is saturated: both primary + Cloudflare fallback time out
                    if n <= 2:
                        self._send(504, b'{"message":"timeout"}')
                        return
                    self._send(200, b'{"delay": 210}')
                    return
                self._send(404, b"{}")

        class _Srv(http.server.ThreadingHTTPServer):
            daemon_threads = True

        srv = _Srv(("127.0.0.1", 0), _SatHandler)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                fake_sb = Path(tmp) / "fake-sing-box"
                fake_sb.write_text("#!/usr/bin/env bash\nexec sleep 30\n", encoding="utf-8")
                os.chmod(fake_sb, 0o755)
                nodes = [
                    {
                        "type": "vless",
                        "tag": f"Sat-{i}",
                        "server": f"188.255.236.{10 + i}",
                        "server_port": 443,
                        "uuid": "11111111-1111-4111-8111-111111111111",
                    }
                    for i in range(14)
                ]
                reported = []
                state = {"workers": 14}
                with mock.patch.object(prober, "_pick_free_loopback_port", return_value=port):
                    res = prober._urltest_batch_via_singbox(
                        nodes,
                        sing_box_bin=str(fake_sb),
                        timeout_ms=1500,
                        concurrency=14,
                        progress_cb=lambda t, ms: reported.append((t, ms)),
                        concurrency_state=state,
                    )
            self.assertIsNotNone(res)
            self.assertTrue(all(v == 210 for v in res.values()), res)
            self.assertEqual(len(reported), 14, "each node must be reported exactly once")
            self.assertEqual(state["workers"], 8, "step-down must persist for subsequent batches")
        finally:
            srv.shutdown()
            srv.server_close()

    def test_probe_egress_two_step_retry_and_select_force_mode(self):
        from ubuntu_vpn import catalog, ctl

        # 1. Two-attempt probe-egress recovers when cold-DNS wave 1 fails and wave 2 returns 204
        #    (uses kernel-released fcntl.flock so killed/straggler probes can never deadlock a lock dir)
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            counter_file = Path(tmp) / "calls"
            lock_file = Path(tmp) / "calls.lock"
            fake_curl = Path(tmp) / "curl"
            fake_curl.write_text(
                f"#!{sys.executable}\n"
                "import fcntl, sys\n"
                "from pathlib import Path\n"
                f"cnt_p = Path({str(counter_file)!r})\n"
                f"lk_p = Path({str(lock_file)!r})\n"
                "with open(lk_p, 'a+') as lf:\n"
                "    fcntl.flock(lf.fileno(), fcntl.LOCK_EX)\n"
                "    n = int(cnt_p.read_text().strip()) if cnt_p.is_file() and cnt_p.read_text().strip() else 0\n"
                "    n += 1\n"
                "    cnt_p.write_text(str(n))\n"
                "if n <= 2:\n"
                "    sys.stdout.write('000')\n"
                "    sys.exit(28)\n"
                "sys.stdout.write('204')\n",
                encoding="utf-8",
            )
            os.chmod(fake_curl, 0o755)
            with mock.patch.object(ctl, "_curl_bin", return_value=str(fake_curl)):
                rc = ctl.cmd_probe_egress([])
            self.assertEqual(rc, 0, "Expected 2-step cmd_probe_egress to succeed on retry wave")

        # 2. `vpn-ctl select <num> --force` switches without synthetic generate_204 and sets state=UP,
        #    while `vpn-ctl select direct --force` remains strictly forbidden (Red Line #2)
        with tempfile.TemporaryDirectory() as tmp:
            etc_dir = Path(tmp) / "etc"
            state_dir = Path(tmp) / "state"
            run_dir = Path(tmp) / "run"
            mock_bin = Path(tmp) / "bin"
            for d in (etc_dir, state_dir, run_dir, mock_bin):
                d.mkdir()
            (run_dir / "clash_secret").write_text("forcesecret\n", encoding="utf-8")
            (run_dir / "mode").write_text("strict\n", encoding="utf-8")
            (run_dir / "state").write_text("DEGRADED_NO_EGRESS\n", encoding="utf-8")

            # Fake curl always fails generate_204 (simulating server blocking synthetic generate_204)
            bad_curl = mock_bin / "curl"
            bad_curl.write_text('#!/usr/bin/env bash\nprintf "000"\nexit 28\n', encoding="utf-8")
            os.chmod(bad_curl, 0o755)

            nodes = [
                {
                    "type": "vless",
                    "tag": "Node-1-Old",
                    "node_id": "111122223333",
                    "source": "happ",
                    "server": "198.51.100.1",
                    "server_port": 443,
                    "uuid": "11111111-1111-4111-8111-111111111101",
                },
                {
                    "type": "vless",
                    "tag": "Node-2-ForceTarget",
                    "node_id": "444455556666",
                    "source": "happ",
                    "server": "198.51.100.2",
                    "server_port": 443,
                    "uuid": "22222222-2222-4222-8222-222222222202",
                },
            ]
            catalog.save_node_catalog(nodes, state_dir=str(state_dir))
            (state_dir / "selected_node").write_text("Node-1-Old\n", encoding="utf-8")
            (run_dir / "selected_node").write_text("Node-1-Old\n", encoding="utf-8")

            ctl_sh = str(ROOT / "lib" / "vpn-ctl.sh")
            env = os.environ.copy()
            env.update(
                {
                    "VPN_CTL_ALLOW_NONROOT_TEST": "1",
                    "VPN_ADAPTER_DRY_RUN": "1",
                    "VPN_INIT_BACKEND": "none",
                    "VPN_NOTIFY_BACKEND": "none",
                    "HOST_VPN_ETC_DIR": str(etc_dir),
                    "HOST_VPN_STATE_DIR": str(state_dir),
                    "HOST_VPN_RUN_DIR": str(run_dir),
                    "HOST_VPN_ENV_FILE": str(etc_dir / "missing.env"),
                    "PATH": f"{mock_bin}:{env.get('PATH', '')}",
                }
            )
            sb_bin = find_singbox_binary()
            if sb_bin:
                env["SING_BOX_BIN"] = sb_bin

            # Direct bypass via select --force MUST still fail (Red Line #2)
            r_dir = subprocess.run(["bash", ctl_sh, "select", "direct", "--force"], env=env, capture_output=True, text=True)
            self.assertNotEqual(r_dir.returncode, 0)

            # Force select of Node #2 succeeds even when generate_204 curl fails, and resets state to UP
            r_force = subprocess.run(["bash", ctl_sh, "select", "2", "--force"], env=env, capture_output=True, text=True)
            self.assertEqual(r_force.returncode, 0, r_force.stderr + r_force.stdout)
            self.assertEqual((run_dir / "selected_node").read_text(encoding="utf-8").strip(), "Node-2-ForceTarget")
            self.assertEqual((run_dir / "state").read_text(encoding="utf-8").strip(), "UP")

    def test_watchdog_skips_during_ctl_lock_and_suppresses_streak1_popup_and_state_flap(self):
        from ubuntu_vpn.locking import acquire_ctl_lock

        wd_src = (ROOT / "lib" / "vpn-watchdog.sh").read_text(encoding="utf-8")
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp) / "run"
            state_dir = Path(tmp) / "state"
            mock_bin = Path(tmp) / "bin"
            run_dir.mkdir()
            state_dir.mkdir()
            mock_bin.mkdir()
            (run_dir / "mode").write_text("strict\n", encoding="utf-8")
            (run_dir / "state").write_text("UP\n", encoding="utf-8")

            fake_ipt4 = mock_bin / "iptables-nft"
            fake_ipt4.write_text(
                '#!/usr/bin/env bash\n'
                'table="filter"; chain=""\n'
                'while [ "$#" -gt 0 ]; do case "$1" in -t) table="$2"; shift 2 ;; -S) chain="$2"; shift 2 ;; -w) shift 2 ;; *) shift ;; esac; done\n'
                'case "${table}:${chain}" in\n'
                '  filter:OUTPUT) echo "-A OUTPUT -j HOSTVPN_OUT" ;;\n'
                '  filter:HOSTVPN_OUT)\n'
                '    printf "%s\\n" \\\n'
                '      "-A HOSTVPN_OUT -d 169.254.169.254/32 -j REJECT" \\\n'
                '      "-A HOSTVPN_OUT -d 169.254.170.2/32 -j REJECT" \\\n'
                '      "-A HOSTVPN_OUT -d 169.254.169.250/32 -j REJECT" \\\n'
                '      "-A HOSTVPN_OUT -d 169.254.169.253/32 -j REJECT" \\\n'
                '      "-A HOSTVPN_OUT -d 100.100.100.200/32 -j REJECT" \\\n'
                '      "-A HOSTVPN_OUT -m mark --mark 0xff -j ACCEPT" \\\n'
                '      "-A HOSTVPN_OUT -j HOSTVPN_BS" \\\n'
                '      "-A HOSTVPN_OUT -p udp --dport 53 -j REJECT" \\\n'
                '      "-A HOSTVPN_OUT -p tcp --dport 53 -j REJECT" \\\n'
                '      "-A HOSTVPN_OUT -p udp --dport 853 -j REJECT" \\\n'
                '      "-A HOSTVPN_OUT -p tcp --dport 853 -j REJECT" \\\n'
                '      "-A HOSTVPN_OUT -j REJECT" ;;\n'
                '  filter:HOSTVPN_BS) echo "-N HOSTVPN_BS" ;;\n'
                '  nat:OUTPUT) echo "-A OUTPUT -j HOSTVPN_DNS_NAT" ;;\n'
                '  nat:HOSTVPN_DNS_NAT)\n'
                '    printf "%s\\n" \\\n'
                '      "-A HOSTVPN_DNS_NAT -p udp --dport 53 -j REDIRECT --to-ports 1053" \\\n'
                '      "-A HOSTVPN_DNS_NAT -p tcp --dport 53 -j REDIRECT --to-ports 1053" ;;\n'
                '  filter:FORWARD) echo "-A FORWARD -j HOSTVPN_FWD" ;;\n'
                '  filter:HOSTVPN_FWD) echo "-A HOSTVPN_FWD -j REJECT" ;;\n'
                'esac\nexit 0\n',
                encoding="utf-8",
            )
            os.chmod(fake_ipt4, 0o755)
            fake_ipt6 = mock_bin / "ip6tables-nft"
            fake_ipt6.write_text(
                '#!/usr/bin/env bash\n'
                'table="filter"; chain=""\n'
                'while [ "$#" -gt 0 ]; do case "$1" in -t) table="$2"; shift 2 ;; -S) chain="$2"; shift 2 ;; -w) shift 2 ;; *) shift ;; esac; done\n'
                'case "${table}:${chain}" in\n'
                '  filter:OUTPUT) echo "-A OUTPUT -j HOSTVPN_OUT6" ;;\n'
                '  filter:HOSTVPN_OUT6)\n'
                '    printf "%s\\n" \\\n'
                '      "-A HOSTVPN_OUT6 -d fd00:ec2::254/128 -j REJECT" \\\n'
                '      "-A HOSTVPN_OUT6 -m mark --mark 0xff -j ACCEPT" \\\n'
                '      "-A HOSTVPN_OUT6 -p udp --dport 53 -j REJECT" \\\n'
                '      "-A HOSTVPN_OUT6 -p tcp --dport 53 -j REJECT" \\\n'
                '      "-A HOSTVPN_OUT6 -p udp --dport 853 -j REJECT" \\\n'
                '      "-A HOSTVPN_OUT6 -p tcp --dport 853 -j REJECT" \\\n'
                '      "-A HOSTVPN_OUT6 -j REJECT" ;;\n'
                '  filter:FORWARD) echo "-A FORWARD -j HOSTVPN_FWD6" ;;\n'
                '  filter:HOSTVPN_FWD6) echo "-A HOSTVPN_FWD6 -j REJECT" ;;\n'
                'esac\nexit 0\n',
                encoding="utf-8",
            )
            os.chmod(fake_ipt6, 0o755)

            # 1. While ctl.lock is held, run_once skips cleanly without flipping state to DEGRADED_NO_EGRESS
            wd_lock_test = Path(tmp) / "wd_lock.sh"
            wd_lock_test.write_text(
                wd_src.replace(
                    'main "$@"',
                    'init_is_singbox_running() { return 0; }\n'
                    'ip() { if [[ "${1:-}" == "rule" ]]; then echo "32765: from all fwmark 0xff lookup main"; fi; return 0; }\n'
                    'check_l7_https() { return 1; }\n'
                    'run_once\n',
                ),
                encoding="utf-8",
            )
            env = os.environ.copy()
            env.update(
                {
                    "PATH": f"{mock_bin}:{env.get('PATH', '')}",
                    "HOST_VPN_LIB_DIR": str(ROOT / "lib"),
                    "HOST_VPN_RUN_DIR": str(run_dir),
                    "HOST_VPN_STATE_DIR": str(state_dir),
                    "HOST_VPN_ENV_FILE": str(Path(tmp) / "missing.env"),
                    "VPN_FW_BACKEND": "iptables-nft",
                    "VPN_IPTABLES_BIN": str(fake_ipt4),
                    "VPN_IP6TABLES_BIN": str(fake_ipt6),
                    "VPN_NOTIFY_BACKEND": "none",
                }
            )
            with acquire_ctl_lock(run_dir=str(run_dir), timeout=5.0):
                r_lk = subprocess.run(["bash", str(wd_lock_test)], env=env, capture_output=True, text=True)
            self.assertEqual(r_lk.returncode, 0, r_lk.stderr + r_lk.stdout)
            self.assertEqual((run_dir / "state").read_text(encoding="utf-8").strip(), "UP")

            # 2. Single streak=1 blip + recovery on cycle 2:
            #    - cycle 1 keeps state == UP (no DEGRADED_NO_EGRESS flap)
            #    - cycle 2 sends ZERO desktop popups!
            #    Then 4 consecutive failures (streak=4) + recovery:
            #    - cycle 4 sets state == DEGRADED_NO_EGRESS and sends outage alert
            #    - cycle 5 recovery sets state == UP and sends Connection Restored popup!
            notify_log = Path(tmp) / "notify.log"
            wd_flap_test = Path(tmp) / "wd_flap.sh"
            script_tail = f"""
init_is_singbox_running() {{ return 0; }}
ip() {{ if [[ "${{1:-}}" == "rule" ]]; then echo "32765: from all fwmark 0xff lookup main"; fi; return 0; }}
notify_desktop_user() {{ printf '%s\\n' "$1" >> "{notify_log}"; }}
PROBE_RES=1
check_l7_https() {{ return "$PROBE_RES"; }}

# Blip 1 (streak=1) -> state must stay UP
PROBE_RES=1; run_once
echo "STATE_AFTER_STREAK1=$(cat "{run_dir}/state")"

# Immediate recovery -> NO desktop notification!
PROBE_RES=0; run_once
echo "NOTIFIES_AFTER_BLIP=$(wc -l < "{notify_log}" 2>/dev/null || echo 0)"

# Sustained outage (streak 1..4) -> state becomes DEGRADED_NO_EGRESS at streak=2 + 1 outage alert at streak=4
PROBE_RES=1
run_once
run_once
echo "STATE_AFTER_STREAK2=$(cat "{run_dir}/state")"
run_once
run_once

# Recovery after real outage alert -> sends Connection Restored!
PROBE_RES=0; run_once
echo "STATE_FINAL=$(cat "{run_dir}/state")"
"""
            wd_flap_test.write_text(wd_src.replace('main "$@"', script_tail), encoding="utf-8")
            r_fl = subprocess.run(["bash", str(wd_flap_test)], env=env, capture_output=True, text=True)
            self.assertEqual(r_fl.returncode, 0, r_fl.stderr + r_fl.stdout)
            self.assertIn("STATE_AFTER_STREAK1=UP", r_fl.stdout)
            self.assertIn("NOTIFIES_AFTER_BLIP=0", r_fl.stdout)
            self.assertIn("STATE_AFTER_STREAK2=DEGRADED_NO_EGRESS", r_fl.stdout)
            self.assertIn("STATE_FINAL=UP", r_fl.stdout)
            notifies = notify_log.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(notifies), 2, f"Expected [Down alert, Restored alert], got {notifies}")
            self.assertIn("Connection Restored", notifies[1])

    def test_vless_non_none_encryption_rejected_across_parsers_and_reality_utls_sanitized(self):
        from ubuntu_vpn import builder, parsers, sources

        # 1. XRAY_JSON: mlkem768x25519plus VLESS encryption skipped; encryption=none kept;
        #    REALITY with fp=android/360 sanitized to chrome for TLS 1.3 compatibility.
        xray_docs = [
            {
                "remarks": "PQ-VLESS-TLS",
                "outbounds": [
                    {
                        "tag": "proxy",
                        "protocol": "vless",
                        "settings": {
                            "vnext": [
                                {
                                    "address": "pq-tls.example.net",
                                    "port": 443,
                                    "users": [
                                        {
                                            "id": "11111111-1111-4111-8111-111111111111",
                                            "encryption": "mlkem768x25519plus.native.0rtt.testtoken",
                                            "flow": "xtls-rprx-vision",
                                        }
                                    ],
                                }
                            ]
                        },
                        "streamSettings": {
                            "network": "tcp",
                            "security": "tls",
                            "tlsSettings": {"serverName": "pq-tls.example.net"},
                        },
                    }
                ],
            },
            {
                "remarks": "Reality-Android-FP",
                "outbounds": [
                    {
                        "tag": "proxy",
                        "protocol": "vless",
                        "settings": {
                            "vnext": [
                                {
                                    "address": "real-ok.example.net",
                                    "port": 443,
                                    "users": [
                                        {
                                            "id": "22222222-2222-4222-8222-222222222222",
                                            "encryption": "none",
                                            "flow": "xtls-rprx-vision",
                                        }
                                    ],
                                }
                            ]
                        },
                        "streamSettings": {
                            "network": "tcp",
                            "security": "reality",
                            "realitySettings": {
                                "serverName": "www.microsoft.com",
                                "fingerprint": "android",
                                "publicKey": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE",
                                "shortId": "01020304",
                            },
                        },
                    }
                ],
            },
        ]
        x_nodes, x_stats, _, x_fmt = parsers.parse_subscription_payload(
            json.dumps(xray_docs).encode("utf-8"),
            allow_insecure=False,
            max_nodes=0,
        )
        self.assertEqual(x_fmt, "xray-json")
        self.assertEqual(len(x_nodes), 1, f"Expected PQ VLESS skipped, got {x_nodes} stats={x_stats}")
        self.assertEqual(x_stats.get("skipped_vless_enc"), 1)
        self.assertEqual(x_stats.get("skipped_unsupported"), 1)
        self.assertEqual(x_nodes[0]["tls"]["utls"]["fingerprint"], "chrome")

        # 2. vless:// URI: non-none encryption skipped, fp=360 on REALITY sanitized to chrome
        uris = [
            "vless://33333333-3333-4333-8333-333333333333@pq-uri.example.net:443"
            "?encryption=mlkem768x25519plus.native.0rtt.abc&security=tls&sni=pq-uri.example.net#PQ-URI",
            "vless://44444444-4444-4444-8444-444444444444@real-uri.example.net:443"
            "?encryption=none&security=reality&sni=www.microsoft.com&fp=360"
            "&pbk=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE&sid=aabbccdd#Real-360",
        ]
        u_nodes, u_stats, _, _ = parsers.parse_subscription_payload(
            ("\n".join(uris) + "\n").encode("utf-8"),
            allow_insecure=False,
            max_nodes=0,
        )
        self.assertEqual(len(u_nodes), 1, f"Expected PQ URI skipped, got {u_nodes} stats={u_stats}")
        self.assertEqual(u_stats.get("skipped_vless_enc"), 1)
        self.assertEqual(u_stats.get("skipped_unsupported"), 1)
        self.assertEqual(u_nodes[0]["tls"]["utls"]["fingerprint"], "chrome")

        # 3. Native sing-box JSON: non-none encryption skipped, explicit encryption="none" stripped
        sb_sub = {
            "outbounds": [
                {
                    "type": "vless",
                    "tag": "SB-PQ",
                    "server": "sb-pq.example.net",
                    "server_port": 443,
                    "uuid": "55555555-5555-4555-8555-555555555555",
                    "encryption": "mlkem768x25519plus.native.0rtt.xyz",
                },
                {
                    "type": "vless",
                    "tag": "SB-None",
                    "server": "sb-none.example.net",
                    "server_port": 443,
                    "uuid": "66666666-6666-4666-8666-666666666666",
                    "encryption": "none",
                    "tls": {"enabled": True, "server_name": "sb-none.example.net"},
                },
            ]
        }
        sb_nodes, sb_stats, _, sb_fmt = parsers.parse_subscription_payload(
            json.dumps(sb_sub).encode("utf-8"),
            allow_insecure=False,
            max_nodes=0,
        )
        self.assertEqual(sb_fmt, "singbox-json")
        self.assertEqual(len(sb_nodes), 1)
        self.assertEqual(sb_stats.get("skipped_vless_enc"), 1)
        self.assertNotIn("encryption", sb_nodes[0])
        self.assertIn("skipped_vless_enc", sources._empty_agg_stats())

        sb_bin = find_singbox_binary()
        if sb_bin:
            cfg = builder.build_singbox_config([*x_nodes, *u_nodes, *sb_nodes], clash_secret="pq-filter-sec")
            with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tf:
                json.dump(cfg, tf)
                tf_path = tf.name
            try:
                chk = subprocess.run([sb_bin, "check", "-c", tf_path], capture_output=True, text=True)
                self.assertEqual(chk.returncode, 0, f"sing-box check failed: {chk.stderr or chk.stdout}")
            finally:
                os.unlink(tf_path)

    def test_preflight_mixed_inbound_extracts_real_singbox_error_after_clash_503(self):
        import socket as _socket

        from ubuntu_vpn import catalog, prober

        # 1. Updated classifier strings for Reality Xray v26.9.8+ and handshake EOF
        real_msg = prober._classify_singbox_stderr_error(
            "ERROR[0002] outbound/vless[n0]: reality verification failed"
        )
        self.assertIn("X25519MLKEM768", real_msg)
        self.assertIn("clock skew", real_msg)
        eof_msg = prober._classify_singbox_stderr_error(
            "ERROR[0003] connection: open connection to www.gstatic.com:443 using outbound/vless[n0]: unexpected EOF"
        )
        self.assertIn("EOF", eof_msg)

        # 2. Real sing-box 1.12.8 test: Clash API /proxies/n0/delay returns generic 503 with empty stderr;
        #    diag-mixed-in fallback triggers a real outbound dial so stderr reveals the exact error.
        sb_bin = find_singbox_binary()
        if not sb_bin:
            return

        srv_sock = _socket.socket(_socket.AF_INET, _socket.SOCK_STREAM)
        srv_sock.setsockopt(_socket.SOL_SOCKET, _socket.SO_REUSEADDR, 1)
        srv_sock.bind(("127.0.0.1", 0))
        srv_port = srv_sock.getsockname()[1]
        srv_sock.listen(16)
        stop_ev = threading.Event()

        def _reject_loop():
            srv_sock.settimeout(0.2)
            while not stop_ev.is_set():
                try:
                    conn, _ = srv_sock.accept()
                except _socket.timeout:
                    continue
                except OSError:
                    break
                try:
                    # Send plain HTTP instead of TLS ServerHello to trigger an immediate TLS error
                    conn.settimeout(0.5)
                    try:
                        conn.recv(512)
                    except OSError:
                        pass
                    conn.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
                except OSError:
                    pass
                finally:
                    try:
                        conn.close()
                    except OSError:
                        pass

        th = threading.Thread(target=_reject_loop, daemon=True)
        th.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                node = {
                    "type": "vless",
                    "tag": "Bad-TLS-Node",
                    "server": "127.0.0.1",
                    "server_port": srv_port,
                    "uuid": "11111111-1111-4111-8111-111111111111",
                    "tls": {
                        "enabled": True,
                        "server_name": "example.com",
                        "utls": {"enabled": True, "fingerprint": "chrome"},
                    },
                }
                catalog.save_node_catalog([node], state_dir=tmp)
                with (
                    mock.patch.object(prober, "SING_BOX_BIN", sb_bin),
                    mock.patch.object(prober, "DEFAULT_FWMARK", 0),
                    mock.patch.object(prober, "STATE_DIR", tmp),
                    mock.patch.object(prober, "RUN_VPN_DIR", tmp),
                    mock.patch.object(catalog, "STATE_DIR", tmp),
                    mock.patch.object(catalog, "RUN_VPN_DIR", tmp),
                    mock.patch.object(prober, "_probe_single_node", return_value=(True, 1.0)),
                    mock.patch.object(prober, "_resolve_node_host_ip", return_value=("Bad-TLS-Node", "127.0.0.1")),
                ):
                    ok, tag, ms, err = prober.preflight_catalog_node("1", timeout_ms=2000)
                self.assertFalse(ok)
                self.assertEqual(tag, "Bad-TLS-Node")
                self.assertIsNone(ms)
                self.assertIn(
                    "TLS handshake rejected",
                    err,
                    f"Expected real TLS handshake error via diag-mixed-in, got: {err!r}",
                )
        finally:
            stop_ev.set()
            srv_sock.close()
            th.join(timeout=2)

    def test_vpn_ctl_list_nonroot_inaccessible_state_dir_and_sleep_hook_ntp(self):
        ctl_sh = str(ROOT / "lib" / "vpn-ctl.sh")
        sleep_hook = str(ROOT / "hooks" / "host-vpn-sleep")

        # 1. Inaccessible STATE_DIR (simulating 0700 root:root) must report clear root requirement
        #    instead of misleading "Clash API secret not readable" for both `list` and `list --clean`.
        if os.geteuid() != 0:
            with tempfile.TemporaryDirectory() as tmp:
                etc_dir = Path(tmp) / "etc"
                state_dir = Path(tmp) / "state"
                run_dir = Path(tmp) / "run"
                for d in (etc_dir, state_dir, run_dir):
                    d.mkdir()
                os.chmod(state_dir, 0o000)
                try:
                    env = os.environ.copy()
                    env.update(
                        {
                            "HOST_VPN_ETC_DIR": str(etc_dir),
                            "HOST_VPN_STATE_DIR": str(state_dir),
                            "HOST_VPN_RUN_DIR": str(run_dir),
                            "HOST_VPN_ENV_FILE": str(etc_dir / "missing.env"),
                        }
                    )
                    for args in (["list"], ["list", "--clean"]):
                        res = subprocess.run(["bash", ctl_sh, *args], env=env, capture_output=True, text=True)
                        self.assertNotEqual(res.returncode, 0)
                        combined = res.stderr + res.stdout
                        self.assertIn("requires root", combined)
                        self.assertIn("sudo vpn-ctl list", combined)
                        self.assertNotIn("Clash API secret not readable", combined)
                        if "--clean" in args:
                            self.assertIn("--clean", combined)
                finally:
                    os.chmod(state_dir, 0o700)

        # 2. Sleep hook (post) triggers non-blocking systemd-timesyncd restart after vpn-ctl restart
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp) / "run"
            mock_bin = Path(tmp) / "bin"
            run_dir.mkdir()
            mock_bin.mkdir()
            (run_dir / "mode").write_text("strict\n", encoding="utf-8")
            calls_log = Path(tmp) / "calls.log"
            fake_ctl = mock_bin / "vpn-ctl"
            fake_ctl.write_text(f'#!/usr/bin/env bash\necho "vpn-ctl $*" >> "{calls_log}"\n', encoding="utf-8")
            os.chmod(fake_ctl, 0o755)
            fake_sc = mock_bin / "systemctl"
            fake_sc.write_text(f'#!/usr/bin/env bash\necho "systemctl $*" >> "{calls_log}"\n', encoding="utf-8")
            os.chmod(fake_sc, 0o755)
            fake_ipt4 = mock_bin / "iptables-nft"
            fake_ipt4.write_text(
                '#!/usr/bin/env bash\n'
                'if [[ "$*" == *"-S OUTPUT"* ]]; then echo "-A OUTPUT -j HOSTVPN_OUT"; fi\nexit 0\n',
                encoding="utf-8",
            )
            os.chmod(fake_ipt4, 0o755)
            fake_ipt6 = mock_bin / "ip6tables-nft"
            fake_ipt6.write_text(
                '#!/usr/bin/env bash\n'
                'if [[ "$*" == *"-S OUTPUT"* ]]; then echo "-A OUTPUT -j HOSTVPN_OUT6"; fi\nexit 0\n',
                encoding="utf-8",
            )
            os.chmod(fake_ipt6, 0o755)

            env = os.environ.copy()
            env.update(
                {
                    "HOST_VPN_RUN_DIR": str(run_dir),
                    "VPN_CTL_BIN": str(fake_ctl),
                    "VPN_IPTABLES_BIN": str(fake_ipt4),
                    "VPN_IP6TABLES_BIN": str(fake_ipt6),
                    "VPN_ADAPTER_DRY_RUN": "0",
                    "PATH": f"{mock_bin}:{env.get('PATH', '')}",
                }
            )
            res = subprocess.run(["bash", sleep_hook, "post", "suspend"], env=env, capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
            lines = calls_log.read_text(encoding="utf-8").splitlines()
            self.assertEqual(lines[0], "vpn-ctl restart")
            self.assertTrue(
                any("try-restart" in ln and "systemd-timesyncd.service" in ln and "--no-block" in ln for ln in lines[1:]),
                f"Expected non-blocking systemd-timesyncd try-restart after vpn-ctl restart, got {lines}",
            )


if __name__ == "__main__":
    unittest.main()
