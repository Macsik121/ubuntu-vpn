import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "tests" / "fixtures"


def load_updater():
    spec = importlib.util.spec_from_file_location(
        "host_vpn_sub_updater", ROOT / "lib" / "vpn-sub-updater.py"
    )
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


class TestWave0GoldenFixtures(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_updater()

    def test_all_six_golden_fixtures_exist_and_lf_only(self):
        expected = (
            "happ_xray_pinned.json",
            "happ_hwid_notice.txt",
            "nekobox_base64.txt",
            "nekobox_plain.txt",
            "singbox_sub.json",
            "adversarial_payloads.txt",
        )
        for name in expected:
            p = FIXTURES / name
            self.assertTrue(p.is_file(), f"Missing golden fixture: {p}")
            self.assertNotIn(b"\r\n", p.read_bytes(), f"CRLF in fixture: {p}")

    def test_happ_xray_pinned_fixture_parses_pinned_compat_and_tracks_xhttp(self):
        raw = (FIXTURES / "happ_xray_pinned.json").read_bytes()
        nodes, stats, synth_uris, fmt = self.mod.parse_subscription_payload(
            raw,
            allow_insecure=False,
            max_nodes=0,
            allow_pinned_tls_compat=True,
        )
        self.assertEqual(fmt, "xray-json")
        self.assertEqual(len(nodes), 4)
        self.assertEqual(stats.get("pinned_tls_compat"), 2)
        self.assertEqual(stats.get("skipped_xhttp"), 1)
        self.assertEqual(stats.get("skipped_insecure"), 0)

        tags = [n["tag"] for n in nodes]
        self.assertTrue(any("HelmProxy /" in t and "Франкфурт" in t for t in tags))
        pinned_de = next(n for n in nodes if "de-pinned.example.net" == n["server"])
        self.assertTrue(pinned_de["tls"]["insecure"])
        self.assertEqual(pinned_de["tls"]["utls"]["fingerprint"], "chrome")
        self.assertEqual(pinned_de["transport"]["type"], "httpupgrade")
        self.assertEqual(len(synth_uris), 4)

        # When allow_pinned_tls_compat=False and allow_insecure=False, pinned-cert decoy-SNI nodes are rejected
        nodes_strict, stats_strict, _, _ = self.mod.parse_subscription_payload(
            raw,
            allow_insecure=False,
            max_nodes=0,
            allow_pinned_tls_compat=False,
        )
        self.assertEqual(len(nodes_strict), 2)
        self.assertEqual(stats_strict.get("skipped_insecure"), 2)

    def test_happ_hwid_notice_fixture_rejected_as_ssrf_and_detected_as_notice(self):
        raw = (FIXTURES / "happ_hwid_notice.txt").read_bytes()
        nodes, stats, uris, fmt = self.mod.parse_subscription_payload(raw, max_nodes=0)
        self.assertEqual(fmt, "uris")
        self.assertEqual(len(nodes), 0)
        self.assertEqual(stats.get("skipped_ssrf"), 1)
        notice = self.mod.detect_hwid_panel_notice(uris)
        self.assertIn("limit", notice.lower())

    def test_nekobox_plain_and_base64_fixtures_parse_all_seven_protocols(self):
        for fname in ("nekobox_plain.txt", "nekobox_base64.txt"):
            with self.subTest(fixture=fname):
                raw = (FIXTURES / fname).read_bytes()
                nodes, stats, uris, fmt = self.mod.parse_subscription_payload(
                    raw,
                    allow_insecure=False,
                    max_nodes=0,
                )
                self.assertEqual(fmt, "uris")
                self.assertEqual(len(uris), 7)
                self.assertEqual(len(nodes), 7, f"Stats for {fname}: {stats}")
                protos = {n["type"] for n in nodes}
                self.assertEqual(
                    protos,
                    {"vless", "hysteria2", "trojan", "shadowsocks", "vmess", "tuic", "wireguard"},
                )
                # Every node must synthesize a valid portable share URI for export-uris
                exported = [self.mod.outbound_to_share_uri(n) for n in nodes]
                self.assertTrue(all(exported), f"Missing share URI export in {exported}")

                # Generated sing-box config must separate WireGuard into top-level endpoints
                cfg = self.mod.build_singbox_config(nodes, clash_secret="test-secret-123")
                ob_types = {ob["type"] for ob in cfg["outbounds"]}
                self.assertNotIn("wireguard", ob_types)
                self.assertEqual(len(cfg.get("endpoints") or []), 1)
                self.assertEqual(cfg["endpoints"][0]["type"], "wireguard")
                self.assertIn(cfg["endpoints"][0]["tag"], cfg["outbounds"][0]["outbounds"])

    def test_singbox_sub_json_fixture_parses_outbounds_and_wireguard_endpoints(self):
        raw = (FIXTURES / "singbox_sub.json").read_bytes()
        nodes, stats, synth_uris, fmt = self.mod.parse_subscription_payload(
            raw,
            allow_insecure=False,
            max_nodes=0,
        )
        self.assertEqual(fmt, "singbox-json")
        self.assertEqual(len(nodes), 4, f"Stats: {stats}")
        self.assertEqual({n["type"] for n in nodes}, {"vless", "hysteria2", "tuic", "wireguard"})
        self.assertEqual(len(synth_uris), 4)

    def test_adversarial_payloads_fixture_enforces_ssrf_tls_and_xhttp_guards(self):
        raw = (FIXTURES / "adversarial_payloads.txt").read_bytes()
        # Verify corrupt non-UTF8 bytes appended do not crash parser
        corrupted = raw + b"\n\xff\xfe\xfdinvalid-utf8-tail\n"
        nodes, stats, uris, fmt = self.mod.parse_subscription_payload(
            corrupted,
            allow_insecure=False,
            max_nodes=0,
        )
        self.assertEqual(fmt, "uris")
        # Embedded https:// phishing URL must never be extracted as a proxy URI
        self.assertFalse(any(u.startswith("https://") for u in uris))
        self.assertEqual(len(nodes), 1)
        self.assertEqual(nodes[0]["tag"], "Safe-Control-Node")
        self.assertEqual(stats.get("skipped_ssrf"), 6)
        self.assertEqual(stats.get("skipped_insecure"), 3)
        self.assertEqual(stats.get("skipped_xhttp"), 1)
        self.assertGreaterEqual(stats.get("skipped_invalid", 0), 3)


if __name__ == "__main__":
    unittest.main()
