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
        "/usr/local/lib/devinfra-vpn/sing-box",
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
        #    (ignore_cleanup_errors: straggler fake-curl probes may still touch files during rmtree)
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            counter_file = Path(tmp) / "calls"
            lock_dir = Path(tmp) / "lk"
            fake_curl = Path(tmp) / "curl"
            fake_curl.write_text(
                "#!/usr/bin/env bash\n"
                # Bounded spin-lock: straggler probes must not loop forever once tmp is cleaned up
                f'for _ in $(seq 300); do mkdir "{lock_dir}" 2>/dev/null && break; '
                f'[[ -d "{tmp}" ]] || {{ printf "000"; exit 28; }}; sleep 0.01; done\n'
                f'n=0; [[ -f "{counter_file}" ]] && n=$(cat "{counter_file}")\n'
                "n=$((n + 1))\n"
                f'printf "%s" "$n" > "{counter_file}"\n'
                f'rmdir "{lock_dir}"\n'
                'if (( n <= 2 )); then printf "000"; exit 28; fi\n'
                'printf "204"\n',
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
            run_dir.mkdir()
            state_dir.mkdir()
            (run_dir / "mode").write_text("strict\n", encoding="utf-8")
            (run_dir / "state").write_text("UP\n", encoding="utf-8")

            # 1. While ctl.lock is held, run_once skips cleanly without flipping state to DEGRADED_NO_EGRESS
            wd_lock_test = Path(tmp) / "wd_lock.sh"
            wd_lock_test.write_text(
                wd_src.replace(
                    'main "$@"',
                    'init_is_singbox_running() { return 0; }\n'
                    'ip() { return 0; }\n'
                    'check_l7_https() { return 1; }\n'
                    'run_once\n',
                ),
                encoding="utf-8",
            )
            env = os.environ.copy()
            env.update(
                {
                    "HOST_VPN_LIB_DIR": str(ROOT / "lib"),
                    "HOST_VPN_RUN_DIR": str(run_dir),
                    "HOST_VPN_STATE_DIR": str(state_dir),
                    "HOST_VPN_ENV_FILE": str(Path(tmp) / "missing.env"),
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
ip() {{ return 0; }}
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


if __name__ == "__main__":
    unittest.main()
