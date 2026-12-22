import importlib.util
import json
import os
import stat
import subprocess
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
HOST_VPN = ROOT


def load_host_updater():
    spec = importlib.util.spec_from_file_location(
        "host_vpn_sub_updater", HOST_VPN / "lib" / "vpn-sub-updater.py"
    )
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


class TestHostVpnStage1(unittest.TestCase):
    def test_stage1_files_syntax_lf_and_static_config_invariants(self):
        env_example = HOST_VPN / "config" / "vpn.env.example"
        cfg_example = HOST_VPN / "config" / "config.json.example"
        adapters = HOST_VPN / "lib" / "adapters.sh"
        updater = HOST_VPN / "lib" / "vpn-sub-updater.py"

        for p in (env_example, cfg_example, adapters, updater):
            self.assertTrue(p.is_file(), f"Missing Stage 1 file: {p}")
            self.assertNotIn(b"\r\n", p.read_bytes(), f"CRLF detected in {p}")

        # Shell syntax validation
        res = subprocess.run(["bash", "-n", str(adapters)], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, f"bash -n failed for adapters.sh: {res.stderr}")

        # Static sing-box 1.12 template validation
        cfg = json.loads(cfg_example.read_text(encoding="utf-8"))
        inbounds = {ib["tag"]: ib for ib in cfg["inbounds"]}
        self.assertEqual(inbounds["tun-in"]["stack"], "mixed")
        self.assertIn("192.168.0.0/16", inbounds["tun-in"]["route_exclude_address"])
        self.assertEqual(inbounds["dns-in"]["listen"], "127.0.0.1")
        self.assertEqual(inbounds["dns-in"]["listen_port"], 1053)

        outbounds = {ob["tag"]: ob for ob in cfg["outbounds"]}
        self.assertNotIn("direct", outbounds["proxy-select"]["outbounds"])
        self.assertTrue(outbounds["proxy-select"]["interrupt_exist_connections"])
        self.assertTrue(outbounds["auto-proxy"]["interrupt_exist_connections"])
        self.assertEqual(outbounds["direct"]["routing_mark"], 255)
        self.assertNotIn("independent_cache", cfg["dns"])

    def test_adapters_safe_env_loader_and_coexistence_detectors(self):
        with tempfile.TemporaryDirectory() as tmp:
            pwn_file = Path(tmp) / "pwned"
            env_file = Path(tmp) / "vpn.env"
            env_file.write_text(
                f'VPN_TUN_STACK="mixed"\n'
                f"VPN_NODE_FILTER='$(touch {pwn_file})'\n"
                f"VPN_MTU=1360\n",
                encoding="utf-8",
            )
            os.chmod(env_file, 0o600)
            script = f"""
set -euo pipefail
source "{HOST_VPN / 'lib' / 'adapters.sh'}"
export HTTP_PROXY="http://127.0.0.1:7890"
export VPN_MOCK_IP_ADDR_OUTPUT="2: eth0 inet 192.168.1.50/24
3: docker0 inet 172.17.0.1/16
4: br-abcdef123 inet 10.88.0.1/16"
export VPN_MOCK_IP_LINK_OUTPUT="1: lo: <LOOPBACK>
5: sing-tun: <POINTOPOINT,UP>
6: tailscale0: <POINTOPOINT,UP>
7: wg0: <POINTOPOINT,UP>"
export VPN_MOCK_SS_OUTPUT="tcp LISTEN 0 128 127.0.0.1:9090 0.0.0.0:*"

PROXIES="$(detect_system_proxies)"
sanitize_proxy_env
load_host_vpn_env "{env_file}"
BRIDGES="$(detect_docker_bridges)"
VPNS="$(detect_foreign_vpns)"
CONFLICTS="$(detect_port_conflicts 9090 9099 2080 1053)"

printf 'STACK=%s\\n' "$VPN_TUN_STACK"
printf 'MTU=%s\\n' "$VPN_MTU"
printf 'HTTP_AFTER=%s\\n' "${{HTTP_PROXY:-EMPTY}}"
printf 'PROXIES=%s\\n' "$PROXIES"
printf 'BRIDGES=%s\\n' "$BRIDGES"
printf 'VPNS=%s\\n' "$VPNS"
printf 'CONFLICTS=%s\\n' "$CONFLICTS"
"""
            res = subprocess.run(["bash", "-c", script], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertFalse(pwn_file.exists(), "load_host_vpn_env executed shell command substitution!")
            out = res.stdout
            self.assertIn("STACK=mixed", out)
            self.assertIn("MTU=1360", out)
            self.assertIn("HTTP_AFTER=EMPTY", out)
            self.assertIn("env:HTTP_PROXY=http://127.0.0.1:7890", out)
            self.assertIn("docker0 172.17.0.1/16", out)
            self.assertIn("br-abcdef123 10.88.0.1/16", out)
            self.assertIn("tailscale0", out)
            self.assertIn("wg0", out)
            self.assertNotIn("sing-tun", out)
            self.assertIn("CONFLICTS=9090", out)

    def test_host_updater_config_stack_excludes_dns_in_and_upstream_proxy(self):
        mod = load_host_updater()
        sample_uri = (
            "vless://11111111-2222-3333-4444-555555555555@93.184.216.34:443"
            "?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.cloudflare.com"
            "&fp=chrome&pbk=abc+def/123&sid=deadbeef&type=tcp#DE-Main"
        )
        nodes, stats = mod.parse_subscription_uris([sample_uri], allow_insecure=False, max_nodes=10)
        self.assertEqual(stats["selected"], 1)

        mock_ip_out = (
            "2: wlan0 inet 192.168.1.20/24\n"
            "3: docker0 inet 172.17.0.1/16\n"
            "4: br-custom inet 198.51.100.1/24\n"
            "5: tailscale0 inet 100.64.1.2/32\n"
        )
        host_info = mod.inspect_host_interfaces(ip_addr_output=mock_ip_out)
        excludes = mod.compute_route_exclude_addresses(
            allow_lan=True, docker_mode="auto", coexist_vpn="safe", host_info=host_info
        )
        import ipaddress

        self.assertIn("127.0.0.0/8", excludes)
        self.assertIn("192.168.0.0/16", excludes)
        self.assertIn("198.51.100.0/24", excludes)
        # Tailscale 100.64.0.0/10 minus Alibaba IMDS 100.100.100.200/32
        ex_v4 = [ipaddress.ip_network(c) for c in excludes if ":" not in c]
        self.assertTrue(any(ipaddress.IPv4Address("100.64.1.2") in n for n in ex_v4))
        self.assertFalse(any(ipaddress.IPv4Address("100.100.100.200") in n for n in ex_v4))

        cfg = mod.build_singbox_config(
            nodes,
            clash_secret="testsecret",
            tun_stack="mixed",
            route_exclude_address=excludes,
            clash_port=19090,
            mixed_port=12080,
            dns_listen_port=15353,
            upstream_proxy_url="socks5://user:pass@127.0.0.1:1080",
        )
        inbounds = {ib["tag"]: ib for ib in cfg["inbounds"]}
        self.assertEqual(inbounds["tun-in"]["stack"], "mixed")
        self.assertEqual(inbounds["tun-in"]["route_exclude_address"], excludes)
        self.assertEqual(inbounds["mixed-in"]["listen_port"], 12080)
        self.assertEqual(inbounds["dns-in"]["listen_port"], 15353)
        self.assertEqual(cfg["experimental"]["clash_api"]["external_controller"], "127.0.0.1:19090")

        outbounds = {ob["tag"]: ob for ob in cfg["outbounds"]}
        self.assertNotIn("direct", outbounds["proxy-select"]["outbounds"])
        self.assertTrue(outbounds["proxy-select"]["interrupt_exist_connections"])
        self.assertTrue(outbounds["auto-proxy"]["interrupt_exist_connections"])
        self.assertEqual(outbounds["DE-Main"]["detour"], "upstream-proxy")
        self.assertEqual(outbounds["upstream-proxy"]["type"], "socks")
        self.assertEqual(outbounds["upstream-proxy"]["routing_mark"], 255)
        self.assertEqual(cfg["route"]["rules"][0], {"action": "sniff"})
        self.assertEqual(cfg["route"]["rules"][1], {"inbound": "dns-in", "action": "hijack-dns"})

    def test_host_updater_sfa_export_static_hardening_and_init_backends(self):
        mod = load_host_updater()
        node = {
            "type": "vless",
            "tag": "NL-1",
            "server": "203.0.113.20",
            "server_port": 443,
            "uuid": "11111111-2222-3333-4444-555555555555",
        }
        host_cfg = mod.build_singbox_config([node], clash_secret="sec123")
        sfa = mod.build_sfa_export_config(host_cfg)
        self.assertNotIn("default_mark", sfa["route"])
        self.assertNotIn("clash_api", sfa["experimental"])
        self.assertEqual([ib["tag"] for ib in sfa["inbounds"]], ["tun-in"])
        for ob in sfa["outbounds"]:
            self.assertNotIn("routing_mark", ob)

        # Static config hardening strips legacy "direct" from proxy-select & adds dns-in
        legacy = {
            "inbounds": [{"type": "tun", "tag": "tun-in", "address": ["172.19.0.1/30"]}],
            "outbounds": [
                {"type": "selector", "tag": "proxy-select", "outbounds": ["auto-proxy", "NL-1", "direct"]},
                {"type": "urltest", "tag": "auto-proxy", "outbounds": ["NL-1"]},
                node,
                {"type": "direct", "tag": "direct"},
            ],
            "route": {"rules": []},
        }
        hardened = mod.harden_static_config(legacy, clash_secret="abc", route_exclude_address=["127.0.0.0/8"])
        obs = {o["tag"]: o for o in hardened["outbounds"]}
        self.assertNotIn("direct", obs["proxy-select"]["outbounds"])
        self.assertTrue(obs["proxy-select"]["interrupt_exist_connections"])
        self.assertEqual(obs["direct"]["routing_mark"], 255)
        self.assertIn("dns-in", [ib["tag"] for ib in hardened["inbounds"]])

        # Init backend command selection
        for backend, expected_head in [
            ("systemd", "systemctl"),
            ("openrc", "rc-service"),
            ("runit", "sv"),
            ("supervisor", "supervisorctl"),
        ]:
            with mock.patch.dict(os.environ, {"VPN_INIT_BACKEND": backend}):
                cmd = mod.detect_init_restart_cmd()
                self.assertIsNotNone(cmd)
                self.assertEqual(cmd[0], expected_head)

    def test_dns_adapter_refuses_systemd_resolved_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_systemd = Path(tmp) / "run" / "systemd" / "resolve"
            fake_systemd.mkdir(parents=True)
            stub = fake_systemd / "stub-resolv.conf"
            stub.write_text("nameserver 127.0.0.53\n", encoding="utf-8")

            resolv_link = Path(tmp) / "resolv.conf"
            resolv_link.symlink_to(stub)

            env = os.environ.copy()
            env["HOST_VPN_RESOLV_CONF"] = str(resolv_link)
            env["HOST_VPN_RUN_DIR"] = str(Path(tmp) / "run-vpn")
            env["VPN_DNS_BACKEND"] = "direct-file"

            res = subprocess.run(
                ["bash", "-c", f"source '{HOST_VPN / 'lib' / 'adapters.sh'}' && dns_activate_tun"],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(res.returncode, 1)
            self.assertIn("Refusing to overwrite systemd-resolved symlink", res.stderr)
            self.assertEqual(stub.read_text(encoding="utf-8"), "nameserver 127.0.0.53\n")

    def test_st1_load_host_vpn_env_allowlist_and_permissions(self):
        with tempfile.TemporaryDirectory() as tmp:
            env_file = Path(tmp) / "vpn.env"
            env_file.write_text(
                "PATH=/tmp/evil\n"
                "LD_PRELOAD=/tmp/evil.so\n"
                "SING_BOX_BIN=/tmp/evil-sb\n"
                "VPN_CTL_BIN=/tmp/evil-ctl\n"
                "VPN_MOCK_SS_OUTPUT=fake\n"
                "HOST_VPN_LIB_DIR=/tmp/evil-lib\n"
                "VPN_MTU=1400\n",
                encoding="utf-8",
            )
            # World-writable vpn.env MUST be refused
            os.chmod(env_file, 0o666)
            res_bad = subprocess.run(
                ["bash", "-c", f"source '{HOST_VPN / 'lib' / 'adapters.sh'}' && load_host_vpn_env '{env_file}'"],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(res_bad.returncode, 0)
            self.assertIn("insecure permissions", res_bad.stderr)

            # Restrictive 0600 vpn.env loads ONLY allowed VPN_* keys
            os.chmod(env_file, 0o600)
            script = f"""
set -euo pipefail
unset SING_BOX_BIN VPN_CTL_BIN LD_PRELOAD VPN_MOCK_SS_OUTPUT VPN_MTU
ORIG_PATH="$PATH"
source "{HOST_VPN / 'lib' / 'adapters.sh'}"
load_host_vpn_env "{env_file}"
[[ "$PATH" == "$ORIG_PATH" ]]
printf 'LD=%s\\n' "${{LD_PRELOAD:-UNSET}}"
printf 'SB=%s\\n' "${{SING_BOX_BIN:-UNSET}}"
printf 'CTL=%s\\n' "${{VPN_CTL_BIN:-UNSET}}"
printf 'MOCK=%s\\n' "${{VPN_MOCK_SS_OUTPUT:-UNSET}}"
printf 'MTU=%s\\n' "${{VPN_MTU:-UNSET}}"
"""
            res_ok = subprocess.run(["bash", "-c", script], capture_output=True, text=True)
            self.assertEqual(res_ok.returncode, 0, res_ok.stderr)
            self.assertIn("LD=UNSET", res_ok.stdout)
            self.assertIn("SB=UNSET", res_ok.stdout)
            self.assertIn("CTL=UNSET", res_ok.stdout)
            self.assertIn("MOCK=UNSET", res_ok.stdout)
            self.assertIn("MTU=1400", res_ok.stdout)
            self.assertIn("Ignoring disallowed env key 'PATH'", res_ok.stderr)

    def test_st2_preserve_selected_node_across_refresh(self):
        mod = load_host_updater()
        nodes = [
            {
                "type": "vless",
                "tag": "DE-1",
                "server": "93.184.216.34",
                "server_port": 443,
                "uuid": "11111111-2222-3333-4444-555555555555",
            },
            {
                "type": "vless",
                "tag": "NL-2",
                "server": "93.184.216.35",
                "server_port": 443,
                "uuid": "11111111-2222-3333-4444-555555555555",
            },
        ]
        cfg_keep = mod.build_singbox_config(nodes, clash_secret="sec", default_node="NL-2")
        self.assertEqual(cfg_keep["outbounds"][0]["default"], "NL-2")

        cfg_missing = mod.build_singbox_config(nodes, clash_secret="sec", default_node="US-Gone")
        self.assertEqual(cfg_missing["outbounds"][0]["default"], "auto-proxy")

        cfg_no_direct = mod.build_singbox_config(nodes, clash_secret="sec", default_node="direct")
        self.assertEqual(cfg_no_direct["outbounds"][0]["default"], "auto-proxy")

        with tempfile.TemporaryDirectory() as tmp:
            active_path = os.path.join(tmp, "config.active.json")
            run_dir = os.path.join(tmp, "run")
            os.makedirs(run_dir)
            with open(active_path, "w", encoding="utf-8") as f:
                json.dump(cfg_keep, f)
            self.assertEqual(mod.get_preferred_selected_node(active_path, run_vpn_dir=run_dir), "NL-2")

            # selected_node state file takes precedence over config.active.json
            Path(run_dir, "selected_node").write_text("DE-1\n", encoding="utf-8")
            self.assertEqual(mod.get_preferred_selected_node(active_path, run_vpn_dir=run_dir), "DE-1")

    def test_st3_heal_active_config_on_roaming_and_new_docker_bridge(self):
        mod = load_host_updater()
        node = {
            "type": "vless",
            "tag": "DE-1",
            "server": "93.184.216.34",
            "server_port": 443,
            "uuid": "11111111-2222-3333-4444-555555555555",
        }
        initial_cfg = mod.build_singbox_config(
            [node],
            clash_secret="old-secret",
            tun_address="198.18.0.1/30",
            route_exclude_address=["127.0.0.0/8", "192.168.0.0/16"],
        )
        with tempfile.TemporaryDirectory() as tmp:
            active_path = os.path.join(tmp, "config.active.json")
            with open(active_path, "w", encoding="utf-8") as f:
                json.dump(initial_cfg, f)

            # Simulate host roaming onto 198.18.0.0/16 + new Docker bridge + Tailscale
            roamed_ip_out = (
                "2: wlan0 inet 198.18.5.10/16\n"
                "3: br-new inet 198.51.100.1/24\n"
                "4: tailscale0 inet 100.64.2.3/32\n"
            )
            host_info = mod.inspect_host_interfaces(ip_addr_output=roamed_ip_out)
            safe_tun = mod.pick_safe_tun_address("198.18.0.1/30", existing_nets=host_info["all_networks"])
            excludes = mod.compute_route_exclude_addresses(
                allow_lan=True, docker_mode="auto", coexist_vpn="safe", host_info=host_info
            )
            with mock.patch.object(mod, "validate_config_with_singbox", return_value=(True, "")):
                healed = mod.heal_active_config(
                    active_path=active_path,
                    host_info=host_info,
                    safe_tun_addr=safe_tun,
                    route_excludes=excludes,
                    clash_secret="new-secret",
                    clash_port=9090,
                    state_dir=tmp,
                )
            self.assertTrue(healed)
            updated = json.loads(Path(active_path).read_text(encoding="utf-8"))
            tun_ib = next(ib for ib in updated["inbounds"] if ib["type"] == "tun")
            import ipaddress

            self.assertEqual(tun_ib["address"], ["198.19.0.1/30"])
            self.assertIn("198.51.100.0/24", tun_ib["route_exclude_address"])
            ex_v4 = [ipaddress.ip_network(c) for c in tun_ib["route_exclude_address"] if ":" not in c]
            self.assertTrue(any(ipaddress.IPv4Address("100.64.1.2") in n for n in ex_v4))
            self.assertFalse(any(ipaddress.IPv4Address("100.100.100.200") in n for n in ex_v4))
            self.assertEqual(updated["experimental"]["clash_api"]["secret"], "new-secret")

    def test_st4_upstream_proxy_domain_resolver_and_fetch_chaining(self):
        mod = load_host_updater()
        dom_ob = mod.parse_upstream_proxy("http://proxy.corp.local:3128")
        self.assertEqual(dom_ob["domain_resolver"], "dns-direct")
        self.assertEqual(dom_ob["routing_mark"], 255)

        ip_ob = mod.parse_upstream_proxy("socks5://127.0.0.1:1080")
        self.assertNotIn("domain_resolver", ip_ob)

        # SSRF subscription URL MUST still be blocked even when VPN_UPSTREAM_PROXY is set
        with self.assertRaises(ValueError):
            mod.fetch_subscription_bytes(
                "https://127.0.0.1/sub",
                upstream_proxy_url="http://10.0.0.2:3128",
            )

        # Verify fetch_subscription_bytes uses _build_upstream_opener when upstream_proxy_url is provided
        fake_resp = mock.MagicMock()
        fake_resp.__enter__.return_value = fake_resp
        fake_resp.read.side_effect = [b"vless://payload", b""]
        fake_opener = mock.MagicMock()
        fake_opener.open.return_value = fake_resp

        with mock.patch.object(mod, "_build_upstream_opener", return_value=fake_opener) as build_mock:
            data = mod.fetch_subscription_bytes(
                "https://example.com/sub",
                use_fwmark=True,
                upstream_proxy_url="socks5://10.0.0.2:1080",
            )
        self.assertEqual(data, b"vless://payload")
        build_mock.assert_called_once()
        self.assertEqual(build_mock.call_args[0][0]["type"], "socks")
        self.assertTrue(build_mock.call_args[1]["use_fwmark"])

    def test_st5_detect_port_conflicts_columns_and_self_exclusion(self):
        mock_ss = "\n".join(
            [
                'tcp LISTEN 0 128 127.0.0.1:9090 0.0.0.0:* users:(("sing-box",pid=111,fd=8))',
                'udp UNCONN 0 0 127.0.0.1:5353 0.0.0.0:* users:(("sing-box",pid=111,fd=9))',
                'udp UNCONN 0 0 0.0.0.0:5353 0.0.0.0:* users:(("avahi-daemon",pid=222,fd=12))',
                'tcp ESTAB 0 0 127.0.0.1:45123 127.0.0.1:2080 users:(("curl",pid=333,fd=5))',
                'tcp LISTEN 0 128 [::1]:9099 [::]:* users:(("nginx",pid=444,fd=6))',
            ]
        )
        env = os.environ.copy()
        env["VPN_MOCK_SS_OUTPUT"] = mock_ss
        res = subprocess.run(
            [
                "bash",
                "-c",
                f"source '{HOST_VPN / 'lib' / 'adapters.sh'}' && detect_port_conflicts 9090 9099 2080 5353",
            ],
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        lines = [ln.strip() for ln in res.stdout.splitlines() if ln.strip()]
        self.assertIn("5353:avahi-daemon", lines)
        self.assertIn("9099:nginx", lines)
        self.assertFalse(any(ln.startswith("9090") for ln in lines), f"Own sing-box flagged: {lines}")
        self.assertFalse(any(ln.startswith("2080") for ln in lines), f"Peer column falsely flagged: {lines}")

    def test_st6_dns_revert_uses_custom_resolv_path_and_wayland_env(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_resolv = Path(tmp) / "resolv.conf"
            fake_resolv.write_text("nameserver 192.168.1.1\n", encoding="utf-8")
            run_dir = Path(tmp) / "run-vpn"

            env = os.environ.copy()
            env["HOST_VPN_RESOLV_CONF"] = str(fake_resolv)
            env["HOST_VPN_RUN_DIR"] = str(run_dir)
            env["VPN_DNS_BACKEND"] = "direct-file"

            script = (
                f"source '{HOST_VPN / 'lib' / 'adapters.sh'}' && "
                "dns_activate_tun sing-tun 1.1.1.1 && "
                "cat \"$HOST_VPN_RESOLV_CONF\" && "
                "dns_revert_tun sing-tun"
            )
            res = subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("nameserver 1.1.1.1", res.stdout)
            self.assertEqual(fake_resolv.read_text(encoding="utf-8"), "nameserver 192.168.1.1\n")

        # Verify adapters.sh exports XDG_RUNTIME_DIR and WAYLAND_DISPLAY in notify_desktop_user
        adapters_src = (HOST_VPN / "lib" / "adapters.sh").read_text(encoding="utf-8")
        self.assertIn("XDG_RUNTIME_DIR=/run/user/${uid}", adapters_src)
        self.assertIn("WAYLAND_DISPLAY=${wayland_disp}", adapters_src)


class TestHostVpnFullStack(unittest.TestCase):
    def _make_exec(self, path: Path, content: str) -> Path:
        path.write_text(content, encoding="utf-8")
        path.chmod(0o755)
        return path

    def test_all_host_vpn_files_exist_lf_and_syntax_clean(self):
        expected_files = [
            "install.sh",
            "uninstall.sh",
            "README.md",
            "config/vpn.env.example",
            "config/config.json.example",
            "lib/adapters.sh",
            "lib/vpn-sub-updater.py",
            "lib/vpn-ctl.sh",
            "lib/vpn-watchdog.sh",
            "lib/vpn-emergency-bypass.sh",
            "lib/vpn-status-server.py",
            "lib/vpn-diag.sh",
            "polkit/io.devinfra.vpn.policy",
            "systemd/devinfra-vpn.target",
            "systemd/devinfra-vpn-killswitch.service",
            "systemd/devinfra-sing-box.service",
            "systemd/devinfra-vpn-updater.service",
            "systemd/devinfra-vpn-updater.timer",
            "systemd/devinfra-vpn-watchdog.service",
            "systemd/devinfra-vpn-status.service",
            "hooks/90-devinfra-vpn",
            "hooks/devinfra-vpn-sleep",
        ]
        for rel in expected_files:
            p = HOST_VPN / rel
            self.assertTrue(p.is_file(), f"Missing host-vpn file: {rel}")
            self.assertNotIn(b"\r\n", p.read_bytes(), f"CRLF detected in host-vpn/{rel}")

        shell_files = [
            "install.sh",
            "uninstall.sh",
            "lib/adapters.sh",
            "lib/vpn-ctl.sh",
            "lib/vpn-watchdog.sh",
            "lib/vpn-emergency-bypass.sh",
            "lib/vpn-diag.sh",
            "hooks/90-devinfra-vpn",
            "hooks/devinfra-vpn-sleep",
        ]
        for rel in shell_files:
            res = subprocess.run(["bash", "-n", str(HOST_VPN / rel)], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, f"bash -n failed for {rel}: {res.stderr}")

        for rel in ("lib/vpn-sub-updater.py", "lib/vpn-status-server.py"):
            res = subprocess.run(["python3", "-m", "py_compile", str(HOST_VPN / rel)], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, f"py_compile failed for {rel}: {res.stderr}")

    def test_stage2_vpn_ctl_host_safe_killswitch_and_select_rollback(self):
        ctl_code = "\n".join(
            ln for ln in (HOST_VPN / "lib" / "vpn-ctl.sh").read_text(encoding="utf-8").splitlines()
            if not ln.lstrip().startswith("#")
        )
        # Host safety invariant: NEVER flush or default-drop host OUTPUT
        self.assertNotIn("-F OUTPUT", ctl_code)
        self.assertNotIn("-P OUTPUT DROP", ctl_code)

        with tempfile.TemporaryDirectory() as tmp:
            bin_dir = Path(tmp) / "bin"
            run_dir = Path(tmp) / "run"
            state_dir = Path(tmp) / "state"
            bin_dir.mkdir()
            run_dir.mkdir()
            state_dir.mkdir()

            ipt_log = Path(tmp) / "ipt.log"
            fake_ipt = self._make_exec(
                bin_dir / "iptables-nft",
                f'#!/bin/sh\nprintf "IPT4 %s\\n" "$*" >> "{ipt_log}"\nexit 0\n',
            )
            fake_ip6t = self._make_exec(
                bin_dir / "ip6tables-nft",
                f'#!/bin/sh\nprintf "IPT6 %s\\n" "$*" >> "{ipt_log}"\nexit 0\n',
            )
            self._make_exec(bin_dir / "ip", "#!/bin/sh\nexit 0\n")

            env = os.environ.copy()
            env.update(
                {
                    "PATH": f"{bin_dir}:{env['PATH']}",
                    "VPN_CTL_ALLOW_NONROOT_TEST": "1",
                    "VPN_ADAPTER_DRY_RUN": "1",
                    "VPN_IPTABLES_BIN": str(fake_ipt),
                    "VPN_IP6TABLES_BIN": str(fake_ip6t),
                    "HOST_VPN_RUN_DIR": str(run_dir),
                    "HOST_VPN_STATE_DIR": str(state_dir),
                    "HOST_VPN_ENV_FILE": str(Path(tmp) / "nonexistent.env"),
                    "VPN_MOCK_IP_ADDR_OUTPUT": "3: docker0 inet 172.17.0.1/16\n",
                    "VPN_MOCK_IP_LINK_OUTPUT": "6: tailscale0: <POINTOPOINT,UP>\n",
                }
            )

            res_init = subprocess.run(
                ["bash", str(HOST_VPN / "lib" / "vpn-ctl.sh"), "init"],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(res_init.returncode, 0, res_init.stderr + res_init.stdout)
            logged = ipt_log.read_text(encoding="utf-8")
            self.assertIn("-t filter -I OUTPUT 1 -j DEVINFRA_OUT", logged)
            self.assertIn("-p udp --sport 68 --dport 67 -j ACCEPT", logged)
            self.assertIn("-p udp --dport 53 -j REJECT", logged)
            self.assertIn("-d 192.168.0.0/16 -j ACCEPT", logged)
            self.assertIn("-d 100.64.0.0/10 -j ACCEPT", logged)
            self.assertIn("-t nat -A DEVINFRA_DNS_NAT -p udp --dport 53 -j REDIRECT --to-ports 1053", logged)
            self.assertIn("-t filter -A DEVINFRA_FWD -i docker0 -o sing-tun -j ACCEPT", logged)
            # ST-G8: canonical network CIDR (172.17.0.0/16), not host-IP CIDR (172.17.0.1/16)
            self.assertIn("-t nat -A DEVINFRA_MASQ -s 172.17.0.0/16 -o sing-tun -j MASQUERADE", logged)
            self.assertNotIn("-s 172.17.0.1/16", logged)
            # ST-G3: DEVINFRA_BS jump MUST appear before :53 REJECT in DEVINFRA_OUT
            bs_pos = logged.find("-t filter -A DEVINFRA_OUT -j DEVINFRA_BS")
            dns_rej_pos = logged.find("-t filter -A DEVINFRA_OUT -p udp --dport 53 -j REJECT")
            self.assertGreater(bs_pos, -1)
            self.assertGreater(dns_rej_pos, bs_pos)
            self.assertIn("IPT6 -w 5 -t filter -I OUTPUT 1 -j DEVINFRA_OUT6", logged)
            # ST-G4: status.env written cleanly without secrets
            status_env = (run_dir / "status.env").read_text(encoding="utf-8")
            self.assertIn("VPN_STATUS_PORT=9099", status_env)
            self.assertIn("VPN_CLASH_PORT=9090", status_env)
            self.assertNotIn("VPN_SUBSCRIPTION_URL", status_env)

            # select direct must be blocked
            res_dir = subprocess.run(
                ["bash", str(HOST_VPN / "lib" / "vpn-ctl.sh"), "select", "direct"],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(res_dir.returncode, 0)
            self.assertIn("blocked inside proxy-select", res_dir.stderr)

            # bootstrap-allow rejects shell metacharacters / invalid hostnames
            res_bs = subprocess.run(
                ["bash", str(HOST_VPN / "lib" / "vpn-ctl.sh"), "bootstrap-allow", "bad;rm -rf /"],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(res_bs.returncode, 0)

    def test_stage2_polkit_policy_and_emergency_bypass_security(self):
        import xml.etree.ElementTree as ET

        polkit_path = HOST_VPN / "polkit" / "io.devinfra.vpn.policy"
        tree = ET.parse(polkit_path)
        root = tree.getroot()
        action = root.find("action")
        self.assertIsNotNone(action)
        self.assertEqual(action.attrib.get("id"), "io.devinfra.vpn.emergency-bypass")
        defaults = action.find("defaults")
        self.assertEqual(defaults.findtext("allow_any"), "no")
        self.assertEqual(defaults.findtext("allow_inactive"), "no")
        self.assertEqual(defaults.findtext("allow_active"), "auth_admin")
        annots = {a.attrib.get("key"): a.text for a in action.findall("annotate")}
        self.assertEqual(
            annots.get("org.freedesktop.policykit.exec.path"),
            "/usr/local/lib/devinfra-vpn/vpn-emergency-bypass.sh",
        )

        # OPS-12: Unconditionally enforce EUID==0 and strip caller overrides (VPN_PKEXEC_ALLOW_NONROOT_TEST, VPN_CTL_BIN)
        bypass_path = HOST_VPN / "lib" / "vpn-emergency-bypass.sh"
        bypass_src = bypass_path.read_text(encoding="utf-8")
        self.assertIn("VPN_PKEXEC_ALLOW_NONROOT_TEST", bypass_src)
        self.assertIn("unset BASH_ENV ENV CDPATH LD_PRELOAD LD_LIBRARY_PATH", bypass_src)
        self.assertIn('[[ "$EUID" -ne 0 || "$(id -u)" -ne 0 ]]', bypass_src)
        self.assertIn('readonly VPN_CTL_BIN=', bypass_src)
        self.assertIn('exec "$VPN_CTL_BIN" direct', bypass_src)

        if os.geteuid() != 0:
            with tempfile.TemporaryDirectory() as tmp:
                ctl_log = Path(tmp) / "ctl.log"
                fake_ctl = self._make_exec(
                    Path(tmp) / "vpn-ctl",
                    f'#!/bin/sh\nprintf "%s\\n" "$*" > "{ctl_log}"\n',
                )
                env = os.environ.copy()
                env.update(
                    {
                        "VPN_PKEXEC_ALLOW_NONROOT_TEST": "1",
                        "VPN_PKEXEC_BYPASS": "1",
                        "VPN_CTL_BIN": str(fake_ctl),
                        "HOST_VPN_ENV_FILE": str(Path(tmp) / "missing.env"),
                    }
                )
                res = subprocess.run(
                    ["bash", str(bypass_path), "--evil-arg", "strict"],
                    env=env,
                    capture_output=True,
                    text=True,
                )
                self.assertNotEqual(res.returncode, 0)
                self.assertIn("Must be executed as root", res.stderr)
                self.assertFalse(ctl_log.exists(), "Non-root bypass invocation executed fake vpn-ctl!")

    def test_stage2_status_dashboards_link_to_ipinfo_json_and_redact(self):
        # Verify host dashboard points directly to https://ipinfo.io/json (D6)
        for rel in (HOST_VPN / "lib" / "vpn-status-server.py",):
            src = rel.read_text(encoding="utf-8")
            self.assertIn('href="https://ipinfo.io/json"', src, f"Missing ipinfo.io/json link in {rel}")
            self.assertNotIn('href="https://ipinfo.io"', src, f"Old ipinfo.io root link still in {rel}")

        spec = importlib.util.spec_from_file_location(
            "host_vpn_status_server", HOST_VPN / "lib" / "vpn-status-server.py"
        )
        mod = importlib.util.module_from_spec(spec)
        assert spec and spec.loader
        spec.loader.exec_module(mod)

        redacted = mod._redact_log_line("ERROR fetch https://sub.example.com/secret?token=abc Bearer supersecret uuid=1234")
        self.assertNotIn("sub.example.com", redacted)
        self.assertNotIn("supersecret", redacted)
        self.assertNotIn("1234", redacted)

    def test_stage3_systemd_units_and_install_sha256_dry_run(self):
        ks_unit = (HOST_VPN / "systemd" / "devinfra-vpn-killswitch.service").read_text(encoding="utf-8")
        self.assertIn("Before=network-pre.target", ks_unit)
        self.assertIn("DefaultDependencies=no", ks_unit)
        self.assertIn("PartOf=devinfra-vpn.target", ks_unit)

        sb_unit = (HOST_VPN / "systemd" / "devinfra-sing-box.service").read_text(encoding="utf-8")
        self.assertIn("RuntimeDirectoryPreserve=yes", sb_unit)
        self.assertIn("[ -s /var/lib/devinfra-vpn/config.active.json ]", sb_unit)
        self.assertIn("CAP_CHOWN", sb_unit)

        st_unit = (HOST_VPN / "systemd" / "devinfra-vpn-status.service").read_text(encoding="utf-8")
        self.assertIn("User=vpnstatus", st_unit)
        self.assertIn("NoNewPrivileges=true", st_unit)
        self.assertIn("EnvironmentFile=-/run/devinfra-vpn/status.env", st_unit)
        self.assertNotIn("/etc/devinfra-vpn/vpn.env", st_unit)
        self.assertIn("ReadOnlyPaths=-/run/devinfra-vpn -/var/log/devinfra-vpn", st_unit)

        # Verify install.sh pins sing-box 1.12.8 SHA256 checksums for amd64 & arm64
        install_sh = (HOST_VPN / "install.sh").read_text(encoding="utf-8")
        self.assertIn("b41d9ae438a4367e5fd5c4aa36fe040d0c1bfe5f91f96a072eef31f61d46670c", install_sh)
        self.assertIn("67191d65fbabf2510a1becf865315f7592dd13dfeb07ad990dcb8455975167f5", install_sh)

        res_in = subprocess.run(
            ["bash", str(HOST_VPN / "install.sh"), "--dry-run"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(res_in.returncode, 0, res_in.stderr + res_in.stdout)
        self.assertIn("[dry-run] Preflight complete", res_in.stdout)

        res_un = subprocess.run(
            ["bash", str(HOST_VPN / "uninstall.sh"), "--dry-run", "--purge"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(res_un.returncode, 0, res_un.stderr + res_un.stdout)
        self.assertIn("[dry-run]", res_un.stdout)

    def test_stage4_vpn_diag_dry_run_and_required_targets(self):
        diag_src = (HOST_VPN / "lib" / "vpn-diag.sh").read_text(encoding="utf-8")
        for target in ("google.com", "github.com", "cloudflare.com", "1.1.1.1", "8.8.4.4", "https://ipinfo.io/json"):
            self.assertIn(target, diag_src)
        self.assertIn("ping -4 -c 4", diag_src)
        self.assertIn("dig @8.8.8.8", diag_src)

        res = subprocess.run(
            ["bash", str(HOST_VPN / "lib" / "vpn-diag.sh"), "--dry-run"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        self.assertIn("[4/7] ping -c 4:", res.stdout)
        self.assertIn("[6/7] curl https://ipinfo.io/json", res.stdout)

    def test_stg0_symlink_invocation_resolves_lib_dir(self):
        # Regression for live install.sh bug: /usr/local/bin/vpn-ctl -> /usr/local/lib/devinfra-vpn/vpn-ctl.sh
        with tempfile.TemporaryDirectory() as tmp:
            fake_bin = Path(tmp) / "bin"
            fake_bin.mkdir()
            ctl_link = fake_bin / "vpn-ctl"
            diag_link = fake_bin / "vpn-diag"
            ctl_link.symlink_to((HOST_VPN / "lib" / "vpn-ctl.sh").resolve())
            diag_link.symlink_to((HOST_VPN / "lib" / "vpn-diag.sh").resolve())

            env = {k: v for k, v in os.environ.items() if k != "HOST_VPN_LIB_DIR"}
            env["HOST_VPN_ENV_FILE"] = str(Path(tmp) / "nonexistent.env")

            res_ctl = subprocess.run(
                [str(ctl_link), "--help"],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(res_ctl.returncode, 0, res_ctl.stderr + res_ctl.stdout)
            self.assertIn("Usage: vpn-ctl <command>", res_ctl.stdout)
            self.assertNotIn("adapters.sh: No such file or directory", res_ctl.stderr)

            res_diag = subprocess.run(
                [str(diag_link), "--dry-run"],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(res_diag.returncode, 0, res_diag.stderr + res_diag.stdout)
            self.assertIn("[1/7] Service & TUN status", res_diag.stdout)
            self.assertNotIn("adapters.sh: No such file or directory", res_diag.stderr)

    def test_stg5_updater_skips_restart_in_direct_mode(self):
        mod = load_host_updater()
        sample_uri = (
            "vless://11111111-2222-3333-4444-555555555555@93.184.216.34:443"
            "?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.cloudflare.com"
            "&fp=chrome&pbk=abc+def/123&sid=deadbeef&type=tcp#DE-Main"
        )
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp) / "run"
            state_dir = Path(tmp) / "state"
            etc_dir = Path(tmp) / "etc"
            run_dir.mkdir()
            state_dir.mkdir()
            etc_dir.mkdir()
            (run_dir / "mode").write_text("direct\n", encoding="utf-8")

            with mock.patch.object(mod, "RUN_VPN_DIR", str(run_dir)), \
                 mock.patch.object(mod, "STATE_DIR", str(state_dir)), \
                 mock.patch.object(mod, "ETC_DIR", str(etc_dir)), \
                 mock.patch.dict(os.environ, {"VPN_SUBSCRIPTION_URL": "https://example.com/sub", "VPN_PROBE_NODES": "0"}), \
                 mock.patch.object(mod, "fetch_subscription_bytes", return_value=sample_uri.encode("utf-8")), \
                 mock.patch.object(mod, "validate_config_with_singbox", return_value=(True, "")), \
                 mock.patch.object(mod, "restart_singbox") as restart_mock:
                ok = mod.perform_update(cold_start=False)
                self.assertTrue(ok)
                restart_mock.assert_not_called()
                active_cfg = json.loads((state_dir / "config.active.json").read_text(encoding="utf-8"))
                dns_in = next(ib for ib in active_cfg["inbounds"] if ib["tag"] == "dns-in")
                self.assertEqual(dns_in["listen_port"], 1053)

    def test_stg9_auto_migrates_stale_dns_in_5353_everywhere(self):
        mod = load_host_updater()
        # 1. harden_static_config MUST overwrite stale dns-in port 5353 -> 1053
        legacy_static = {
            "inbounds": [
                {"type": "tun", "tag": "tun-in", "address": ["198.18.0.1/30"]},
                {"type": "direct", "tag": "dns-in", "listen": "127.0.0.1", "listen_port": 5353},
            ],
            "outbounds": [{"type": "direct", "tag": "direct"}],
            "route": {"rules": []},
        }
        hardened = mod.harden_static_config(legacy_static, clash_secret="sec", dns_listen_port=1053)
        dns_in = next(ib for ib in hardened["inbounds"] if ib["tag"] == "dns-in")
        self.assertEqual(dns_in["listen_port"], 1053)

        # 2. heal_active_config MUST heal stale dns-in port 5353 -> 1053 in persisted config.active.json
        with tempfile.TemporaryDirectory() as tmp:
            active_path = Path(tmp) / "config.active.json"
            active_path.write_text(json.dumps(legacy_static), encoding="utf-8")
            with mock.patch.object(mod, "validate_config_with_singbox", return_value=(True, "")):
                healed = mod.heal_active_config(
                    active_path=str(active_path),
                    host_info={"all_networks": [], "docker_bridges": [], "foreign_vpns": []},
                    safe_tun_addr="198.18.0.1/30",
                    route_excludes=["127.0.0.0/8"],
                    clash_secret="sec",
                    clash_port=9090,
                    dns_listen_port=1053,
                    state_dir=tmp,
                )
            self.assertTrue(healed)
            updated = json.loads(active_path.read_text(encoding="utf-8"))
            dns_in2 = next(ib for ib in updated["inbounds"] if ib["tag"] == "dns-in")
            self.assertEqual(dns_in2["listen_port"], 1053)

        # 3. vpn-ctl init MUST heal stale dns-in 5353 -> 1053 & sync clash_secret before sing-box starts
        with tempfile.TemporaryDirectory() as tmp:
            bin_dir = Path(tmp) / "bin"
            run_dir = Path(tmp) / "run"
            state_dir = Path(tmp) / "state"
            bin_dir.mkdir()
            run_dir.mkdir()
            state_dir.mkdir()
            fake_ipt = self._make_exec(bin_dir / "iptables-nft", "#!/bin/sh\nexit 0\n")
            fake_ip6t = self._make_exec(bin_dir / "ip6tables-nft", "#!/bin/sh\nexit 0\n")
            self._make_exec(bin_dir / "ip", "#!/bin/sh\nexit 0\n")

            stale_cfg = {
                "inbounds": [{"type": "direct", "tag": "dns-in", "listen": "127.0.0.1", "listen_port": 5353}],
                "experimental": {"clash_api": {"external_controller": "127.0.0.1:9090", "secret": "reboot-secret"}},
            }
            (state_dir / "config.active.json").write_text(json.dumps(stale_cfg), encoding="utf-8")

            env = os.environ.copy()
            env.update(
                {
                    "PATH": f"{bin_dir}:{env['PATH']}",
                    "VPN_CTL_ALLOW_NONROOT_TEST": "1",
                    "VPN_ADAPTER_DRY_RUN": "1",
                    "VPN_IPTABLES_BIN": str(fake_ipt),
                    "VPN_IP6TABLES_BIN": str(fake_ip6t),
                    "HOST_VPN_RUN_DIR": str(run_dir),
                    "HOST_VPN_STATE_DIR": str(state_dir),
                    "HOST_VPN_ENV_FILE": str(Path(tmp) / "missing.env"),
                }
            )
            res = subprocess.run(
                ["bash", str(HOST_VPN / "lib" / "vpn-ctl.sh"), "init"],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
            fixed_cfg = json.loads((state_dir / "config.active.json").read_text(encoding="utf-8"))
            self.assertEqual(fixed_cfg["inbounds"][0]["listen_port"], 1053)
            self.assertEqual((run_dir / "clash_secret").read_text(encoding="utf-8").strip(), "reboot-secret")

        # 4. install.sh auto-migrates VPN_DNS_LISTEN_PORT=5353 -> 1053 on upgrade
        install_src = (HOST_VPN / "install.sh").read_text(encoding="utf-8")
        self.assertIn("VPN_DNS_LISTEN_PORT=5353", install_src)
        self.assertIn("VPN_DNS_LISTEN_PORT=1053", install_src)

    def test_stg10_11_12_live_vm_log_fixes(self):
        # ST-G10: vpn-diag.sh must strictly match IPv4 A records for dig +short (never treat ";; communications error" as PASS)
        diag_src = (HOST_VPN / "lib" / "vpn-diag.sh").read_text(encoding="utf-8")
        self.assertIn("grep -E '^[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+$'", diag_src)
        self.assertNotIn("|| echo '000 0s'", diag_src)

        # ST-G11: PID-unique atomic temp files prevent mv: cannot stat '/run/devinfra-vpn/state.tmp' race
        ctl_src = (HOST_VPN / "lib" / "vpn-ctl.sh").read_text(encoding="utf-8")
        wd_src = (HOST_VPN / "lib" / "vpn-watchdog.sh").read_text(encoding="utf-8")
        self.assertIn('local tmp="${target}.tmp.$$"', ctl_src)
        self.assertIn('local tmp="${RUN_VPN_DIR}/status.env.tmp.$$"', ctl_src)
        self.assertIn('local tmp="${RUN_VPN_DIR}/state.tmp.$$"', wd_src)
        self.assertNotIn('local tmp="${RUN_VPN_DIR}/state.tmp"', wd_src)

        # ST-G9/G12: systemd units auto-sync config before sing-box starts & start status dashboard without waiting for sing-box
        sb_unit = (HOST_VPN / "systemd" / "devinfra-sing-box.service").read_text(encoding="utf-8")
        st_unit = (HOST_VPN / "systemd" / "devinfra-vpn-status.service").read_text(encoding="utf-8")
        self.assertIn("ExecStartPre=-/usr/local/bin/vpn-ctl sync-config", sb_unit)
        self.assertIn("After=devinfra-vpn-killswitch.service", st_unit)
        self.assertNotIn("After=devinfra-sing-box.service", st_unit)

        # ST-G9 + ST-G12 runtime behavior: vpn-ctl sync-config heals 5353->1053 and vpn-ctl list fails cleanly without traceback
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp) / "run"
            state_dir = Path(tmp) / "state"
            run_dir.mkdir()
            state_dir.mkdir()

            stale_cfg = {
                "inbounds": [{"type": "direct", "tag": "dns-in", "listen": "127.0.0.1", "listen_port": 5353}],
                "experimental": {"clash_api": {"external_controller": "127.0.0.1:9090", "secret": "sync-secret"}},
            }
            (state_dir / "config.active.json").write_text(json.dumps(stale_cfg), encoding="utf-8")

            env = os.environ.copy()
            env.update(
                {
                    "VPN_CTL_ALLOW_NONROOT_TEST": "1",
                    "VPN_ADAPTER_DRY_RUN": "1",
                    "HOST_VPN_RUN_DIR": str(run_dir),
                    "HOST_VPN_STATE_DIR": str(state_dir),
                    "HOST_VPN_ENV_FILE": str(Path(tmp) / "missing.env"),
                    "VPN_CLASH_PORT": "19099",  # guaranteed closed port for connection-refused test
                }
            )

            res_sync = subprocess.run(
                ["bash", str(HOST_VPN / "lib" / "vpn-ctl.sh"), "sync-config"],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(res_sync.returncode, 0, res_sync.stderr + res_sync.stdout)
            fixed_cfg = json.loads((state_dir / "config.active.json").read_text(encoding="utf-8"))
            self.assertEqual(fixed_cfg["inbounds"][0]["listen_port"], 1053)
            self.assertEqual((run_dir / "clash_secret").read_text(encoding="utf-8").strip(), "sync-secret")
            self.assertTrue((run_dir / "status.env").is_file())

            res_list = subprocess.run(
                ["bash", str(HOST_VPN / "lib" / "vpn-ctl.sh"), "list"],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(res_list.returncode, 1)
            self.assertIn("Clash API unreachable", res_list.stderr)
            self.assertNotIn("Traceback (most recent call last)", res_list.stderr)

    def test_stg13_14_15_dashboard_fast_down_and_post_start(self):
        # ST-G13: vpn-status-server.py short-circuits egress probe in 0ms when strict mode has sing-box/TUN down
        spec = importlib.util.spec_from_file_location(
            "host_vpn_status_server_stg13", HOST_VPN / "lib" / "vpn-status-server.py"
        )
        mod = importlib.util.module_from_spec(spec)
        assert spec and spec.loader
        spec.loader.exec_module(mod)

        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp) / "run"
            run_dir.mkdir()
            (run_dir / "mode").write_text("strict\n", encoding="utf-8")
            (run_dir / "state").write_text("STARTING\n", encoding="utf-8")

            self.assertFalse(hasattr(mod, "query_clash_proxies"), "D4: status server must not call Clash API")
            with mock.patch.object(mod, "RUN_VPN_DIR", str(run_dir)), \
                 mock.patch.object(mod, "get_singbox_pid", return_value=""), \
                 mock.patch.object(mod, "is_tun_up", return_value=False), \
                 mock.patch.object(mod, "tail_singbox_errors", return_value=[]), \
                 mock.patch.object(mod, "probe_egress") as probe_mock:
                payload = mod.collect_status(force_egress=True)
                probe_mock.assert_not_called()
                self.assertFalse(payload["egress"]["ok"])
                self.assertIn("sing-box stopped", payload["egress"]["error"])

            with mock.patch.object(mod, "RUN_VPN_DIR", str(run_dir)), \
                 mock.patch.object(mod, "get_singbox_pid", return_value="1234"), \
                 mock.patch.object(mod, "is_tun_up", return_value=False), \
                 mock.patch.object(mod, "tail_singbox_errors", return_value=[]), \
                 mock.patch.object(mod, "probe_egress") as probe_mock:
                payload2 = mod.collect_status(force_egress=True)
                probe_mock.assert_not_called()
                self.assertFalse(payload2["egress"]["ok"])
                self.assertIn("interface down", payload2["egress"]["error"])

        # ST-G14 & ST-G15: systemd ExecStartPost uses post-start & vpn-ctl restart refreshes helpers
        sb_unit = (HOST_VPN / "systemd" / "devinfra-sing-box.service").read_text(encoding="utf-8")
        self.assertIn("ExecStartPost=-/usr/local/bin/vpn-ctl post-start", sb_unit)
        ctl_src = (HOST_VPN / "lib" / "vpn-ctl.sh").read_text(encoding="utf-8")
        self.assertIn("systemctl restart devinfra-vpn-status.service devinfra-vpn-watchdog.service", ctl_src)
        self.assertIn("--max-time 8", ctl_src)

        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp) / "run"
            run_dir.mkdir()
            (run_dir / "mode").write_text("strict\n", encoding="utf-8")
            env = os.environ.copy()
            env.update(
                {
                    "VPN_CTL_ALLOW_NONROOT_TEST": "1",
                    "VPN_ADAPTER_DRY_RUN": "1",
                    "HOST_VPN_RUN_DIR": str(run_dir),
                    "HOST_VPN_ENV_FILE": str(Path(tmp) / "missing.env"),
                }
            )
            res = subprocess.run(
                ["bash", str(HOST_VPN / "lib" / "vpn-ctl.sh"), "post-start"],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
            self.assertIn("dns_activate_tun", res.stdout)

    def test_stg16_17_status_heredoc_and_select_from_direct(self):
        import http.server
        import threading

        # ST-G16: vpn-ctl status must parse real /api/status JSON without Python SyntaxError
        sample_payload = json.dumps(
            {
                "mode": "strict",
                "state": "UP",
                "singbox_running": True,
                "tun_up": True,
                "tun_iface": "sing-tun",
                "active_node": "DE-Main",
                "delay_ms": 42,
                "reachable_nodes": 12,
                "total_nodes": 30,
                "egress": {"ok": True, "ip": "203.0.113.10", "country": "DE", "org": "AS64500 Test"},
            }
        ).encode("utf-8")

        class _StatusHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(sample_payload)

            def log_message(self, format, *args):
                pass

        srv = http.server.HTTPServer(("127.0.0.1", 0), _StatusHandler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                run_dir = Path(tmp) / "run"
                state_dir = Path(tmp) / "state"
                bin_dir = Path(tmp) / "bin"
                run_dir.mkdir()
                state_dir.mkdir()
                bin_dir.mkdir()

                env = os.environ.copy()
                env.update(
                    {
                        "VPN_CTL_ALLOW_NONROOT_TEST": "1",
                        "VPN_ADAPTER_DRY_RUN": "1",
                        "HOST_VPN_RUN_DIR": str(run_dir),
                        "HOST_VPN_STATE_DIR": str(state_dir),
                        "HOST_VPN_ENV_FILE": str(Path(tmp) / "missing.env"),
                        "VPN_STATUS_PORT": str(port),
                        "VPN_STATUS_URL": f"http://127.0.0.1:{port}",
                        "VPN_CLASH_PORT": "19098",
                    }
                )
                res_st = subprocess.run(
                    ["bash", str(HOST_VPN / "lib" / "vpn-ctl.sh"), "status"],
                    env=env,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(res_st.returncode, 0, res_st.stderr + res_st.stdout)
                self.assertNotIn("SyntaxError", res_st.stderr)
                self.assertIn("203.0.113.10 (DE) AS64500 Test", res_st.stdout)
                self.assertIn("DE-Main (42 ms)", res_st.stdout)
                self.assertIn(f"http://127.0.0.1:{port}", res_st.stdout)

                # ST-G17: cmd_list in direct mode shows configured nodes from config.active.json
                (run_dir / "mode").write_text("direct\n", encoding="utf-8")
                (run_dir / "clash_secret").write_text("sec\n", encoding="utf-8")
                cfg = {
                    "outbounds": [
                        {
                            "type": "selector",
                            "tag": "proxy-select",
                            "outbounds": ["auto-proxy", "DE-Main", "FR-2"],
                            "default": "auto-proxy",
                        }
                    ]
                }
                (state_dir / "config.active.json").write_text(json.dumps(cfg), encoding="utf-8")

                res_list = subprocess.run(
                    ["bash", str(HOST_VPN / "lib" / "vpn-ctl.sh"), "list"],
                    env=env,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(res_list.returncode, 0, res_list.stderr + res_list.stdout)
                self.assertIn("Configured nodes (VPN stopped", res_list.stdout)
                self.assertIn("DE-Main", res_list.stdout)

                # ST-G17: cmd_select from direct mode re-arms strict mode (fwmark 0xff + kill-switch)
                fake_ipt = self._make_exec(bin_dir / "iptables-nft", "#!/bin/sh\nexit 0\n")
                fake_ip6t = self._make_exec(bin_dir / "ip6tables-nft", "#!/bin/sh\nexit 0\n")
                ip_log = Path(tmp) / "ip.log"
                self._make_exec(bin_dir / "ip", f"#!/bin/sh\necho \"$*\" >> {ip_log}\nexit 0\n")
                env_sel = env.copy()
                env_sel.update(
                    {
                        "PATH": f"{bin_dir}:{env['PATH']}",
                        "VPN_IPTABLES_BIN": str(fake_ipt),
                        "VPN_IP6TABLES_BIN": str(fake_ip6t),
                        "VPN_CTL_SKIP_VERIFY": "1",
                    }
                )
                res_sel = subprocess.run(
                    ["bash", str(HOST_VPN / "lib" / "vpn-ctl.sh"), "select", "2"],
                    env=env_sel,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(res_sel.returncode, 0, res_sel.stderr + res_sel.stdout)
                self.assertEqual((run_dir / "mode").read_text(encoding="utf-8").strip(), "strict")
                self.assertEqual((run_dir / "state").read_text(encoding="utf-8").strip(), "UP")
                self.assertIn("rule add fwmark 0xff lookup main", ip_log.read_text(encoding="utf-8"))
        finally:
            srv.shutdown()
            srv.server_close()


    def test_v2_full_500_catalog_single_node_pinning_and_lte_filter(self):
        mod = load_host_updater()
        # Generate 520 unique VLESS URIs (including LTE servers at the front)
        uris = []
        for i in range(1, 521):
            label = f"DE-LTE-{i:03d}" if i <= 20 else f"DE-Clean-{i:03d}"
            octet3 = (i // 200) + 1
            octet4 = (i % 200) + 1
            uris.append(
                f"vless://11111111-2222-3333-4444-555555555555@198.51.{octet3}.{octet4}:443"
                f"?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.cloudflare.com"
                f"&fp=chrome&pbk=supersecretpubkey123&sid=deadbeef&type=tcp#{label}"
            )

        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp) / "run"
            state_dir = Path(tmp) / "state"
            etc_dir = Path(tmp) / "etc"
            run_dir.mkdir()
            state_dir.mkdir()
            etc_dir.mkdir()
            (run_dir / "mode").write_text("strict\n", encoding="utf-8")

            with mock.patch.object(mod, "RUN_VPN_DIR", str(run_dir)), \
                 mock.patch.object(mod, "STATE_DIR", str(state_dir)), \
                 mock.patch.object(mod, "ETC_DIR", str(etc_dir)), \
                 mock.patch.dict(
                     os.environ,
                     {
                         "VPN_SUBSCRIPTION_URL": "https://example.com/sub",
                         "VPN_PROBE_NODES": "0",
                         "VPN_SINGLE_NODE_MODE": "1",
                         "VPN_EXCLUDE_LTE": "1",
                         "VPN_AUTO_FAILOVER": "0",
                     },
                 ), \
                 mock.patch.object(mod, "fetch_subscription_bytes", return_value="\n".join(uris).encode("utf-8")), \
                 mock.patch.object(mod, "validate_config_with_singbox", return_value=(True, "")), \
                 mock.patch.object(mod, "restart_singbox"):
                ok = mod.perform_update(cold_start=True)
                self.assertTrue(ok)

                # 1. All 520 servers MUST be saved in nodes.catalog.json
                catalog, _ = mod.load_node_catalog(str(state_dir))
                self.assertEqual(len(catalog), 520)

                # 2. config.active.json MUST have strictly 1 proxy outbound (non-LTE!)
                active_cfg = json.loads((state_dir / "config.active.json").read_text(encoding="utf-8"))
                proxy_obs = [
                    ob for ob in active_cfg["outbounds"]
                    if ob.get("type") not in {"selector", "urltest", "direct", "block", "dns"}
                ]
                self.assertEqual(len(proxy_obs), 1)
                self.assertFalse(mod.is_lte_node(proxy_obs[0]["tag"]), "Cold-start must skip LTE nodes when VPN_EXCLUDE_LTE=1")
                self.assertEqual(active_cfg["outbounds"][0]["default"], proxy_obs[0]["tag"])

                # 3. Reboot-safe STATE_DIR/selected_node persisted
                self.assertEqual((state_dir / "selected_node").read_text(encoding="utf-8").strip(), proxy_obs[0]["tag"])

                # 4. active_node.json MUST contain rich metadata and ZERO secrets
                meta_text = (run_dir / "active_node.json").read_text(encoding="utf-8")
                self.assertNotIn("11111111-2222-3333-4444-555555555555", meta_text)
                self.assertNotIn("supersecretpubkey123", meta_text)
                self.assertNotIn("deadbeef", meta_text)
                meta = json.loads(meta_text)
                self.assertEqual(meta["catalog_total"], 520)
                self.assertEqual(meta["type"], "vless")
                self.assertEqual(meta["security"], "reality")
                self.assertEqual(meta["utls"], "chrome")
                self.assertEqual(meta["sni"], "www.cloudflare.com")
                self.assertEqual(meta["pin_mode"], "MANUAL")
                self.assertFalse(meta["auto_failover"])

                # 5. Selecting node #450 out of 520 works & pins strictly that 1 server
                ok_act, resolved_tag, err = mod.activate_catalog_node("450", skip_validate=True)
                self.assertTrue(ok_act, err)
                self.assertEqual(resolved_tag, catalog[449]["tag"])
                cfg_450 = json.loads((state_dir / "config.active.json").read_text(encoding="utf-8"))
                obs_450 = [
                    ob for ob in cfg_450["outbounds"]
                    if ob.get("type") not in {"selector", "urltest", "direct", "block", "dns"}
                ]
                self.assertEqual(len(obs_450), 1)
                self.assertEqual(obs_450[0]["tag"], resolved_tag)
                self.assertEqual(json.loads((run_dir / "active_node.json").read_text(encoding="utf-8"))["catalog_index"], 450)

                # 6. Refreshing subscription NEVER drops pinned node #450!
                ok2 = mod.perform_update(cold_start=False)
                self.assertTrue(ok2)
                cfg_after = json.loads((state_dir / "config.active.json").read_text(encoding="utf-8"))
                self.assertEqual(cfg_after["outbounds"][0]["default"], resolved_tag)

    def test_v2_watchdog_zero_silent_autoswitch_and_hook_safety(self):
        # 1. NetworkManager hook must NEVER invoke vpn-sub-updater.py --once
        nm_hook = (HOST_VPN / "hooks" / "90-devinfra-vpn").read_text(encoding="utf-8")
        self.assertNotIn("vpn-sub-updater.py", nm_hook)

        # 2. Default vpn.env.example has VPN_AUTO_FAILOVER=0, VPN_SINGLE_NODE_MODE=1, VPN_EXCLUDE_LTE=1
        env_ex = (HOST_VPN / "config" / "vpn.env.example").read_text(encoding="utf-8")
        self.assertIn("VPN_AUTO_FAILOVER=0", env_ex)
        self.assertIn("VPN_SINGLE_NODE_MODE=1", env_ex)
        self.assertIn("VPN_EXCLUDE_LTE=1", env_ex)

        # 3. Running watchdog with default VPN_AUTO_FAILOVER=0 across 5 consecutive L7 failures
        #    MUST NEVER call vpn-ctl auto / retest / update!
        with tempfile.TemporaryDirectory() as tmp:
            bin_dir = Path(tmp) / "bin"
            run_dir = Path(tmp) / "run"
            state_dir = Path(tmp) / "state"
            bin_dir.mkdir()
            run_dir.mkdir()
            state_dir.mkdir()

            ctl_log = Path(tmp) / "ctl.log"
            fake_ctl = self._make_exec(
                bin_dir / "vpn-ctl",
                f'#!/bin/sh\nprintf "%s\\n" "$*" >> "{ctl_log}"\nexit 0\n',
            )
            self._make_exec(
                bin_dir / "ip",
                '#!/bin/sh\nif [ "${1:-}" = "rule" ]; then echo "32765: from all fwmark 0xff lookup main"; fi\nexit 0\n',
            )
            self._make_exec(
                bin_dir / "systemctl",
                '#!/bin/sh\nexit 0\n',
            )
            self._make_exec(
                bin_dir / "iptables-nft",
                '#!/usr/bin/env bash\n'
                'table="filter"; chain=""\n'
                'while [ "$#" -gt 0 ]; do case "$1" in -t) table="$2"; shift 2 ;; -S) chain="$2"; shift 2 ;; -w) shift 2 ;; *) shift ;; esac; done\n'
                'case "${table}:${chain}" in\n'
                '  filter:OUTPUT) echo "-A OUTPUT -j DEVINFRA_OUT" ;;\n'
                '  filter:DEVINFRA_OUT)\n'
                '    printf "%s\\n" \\\n'
                '      "-A DEVINFRA_OUT -d 169.254.169.254/32 -j REJECT" \\\n'
                '      "-A DEVINFRA_OUT -d 169.254.170.2/32 -j REJECT" \\\n'
                '      "-A DEVINFRA_OUT -d 169.254.169.250/32 -j REJECT" \\\n'
                '      "-A DEVINFRA_OUT -d 169.254.169.253/32 -j REJECT" \\\n'
                '      "-A DEVINFRA_OUT -d 100.100.100.200/32 -j REJECT" \\\n'
                '      "-A DEVINFRA_OUT -m mark --mark 0xff -j ACCEPT" \\\n'
                '      "-A DEVINFRA_OUT -j DEVINFRA_BS" \\\n'
                '      "-A DEVINFRA_OUT -p udp --dport 53 -j REJECT" \\\n'
                '      "-A DEVINFRA_OUT -p tcp --dport 53 -j REJECT" \\\n'
                '      "-A DEVINFRA_OUT -p udp --dport 853 -j REJECT" \\\n'
                '      "-A DEVINFRA_OUT -p tcp --dport 853 -j REJECT" \\\n'
                '      "-A DEVINFRA_OUT -j REJECT" ;;\n'
                '  filter:DEVINFRA_BS) echo "-N DEVINFRA_BS" ;;\n'
                '  nat:OUTPUT) echo "-A OUTPUT -j DEVINFRA_DNS_NAT" ;;\n'
                '  nat:DEVINFRA_DNS_NAT)\n'
                '    printf "%s\\n" \\\n'
                '      "-A DEVINFRA_DNS_NAT -p udp --dport 53 -j REDIRECT --to-ports 1053" \\\n'
                '      "-A DEVINFRA_DNS_NAT -p tcp --dport 53 -j REDIRECT --to-ports 1053" ;;\n'
                '  filter:FORWARD) echo "-A FORWARD -j DEVINFRA_FWD" ;;\n'
                '  filter:DEVINFRA_FWD) echo "-A DEVINFRA_FWD -j REJECT" ;;\n'
                'esac\nexit 0\n',
            )
            self._make_exec(
                bin_dir / "ip6tables-nft",
                '#!/usr/bin/env bash\n'
                'table="filter"; chain=""\n'
                'while [ "$#" -gt 0 ]; do case "$1" in -t) table="$2"; shift 2 ;; -S) chain="$2"; shift 2 ;; -w) shift 2 ;; *) shift ;; esac; done\n'
                'case "${table}:${chain}" in\n'
                '  filter:OUTPUT) echo "-A OUTPUT -j DEVINFRA_OUT6" ;;\n'
                '  filter:DEVINFRA_OUT6)\n'
                '    printf "%s\\n" \\\n'
                '      "-A DEVINFRA_OUT6 -d fd00:ec2::254/128 -j REJECT" \\\n'
                '      "-A DEVINFRA_OUT6 -m mark --mark 0xff -j ACCEPT" \\\n'
                '      "-A DEVINFRA_OUT6 -p udp --dport 53 -j REJECT" \\\n'
                '      "-A DEVINFRA_OUT6 -p tcp --dport 53 -j REJECT" \\\n'
                '      "-A DEVINFRA_OUT6 -p udp --dport 853 -j REJECT" \\\n'
                '      "-A DEVINFRA_OUT6 -p tcp --dport 853 -j REJECT" \\\n'
                '      "-A DEVINFRA_OUT6 -j REJECT" ;;\n'
                '  filter:FORWARD) echo "-A FORWARD -j DEVINFRA_FWD6" ;;\n'
                '  filter:DEVINFRA_FWD6) echo "-A DEVINFRA_FWD6 -j REJECT" ;;\n'
                'esac\nexit 0\n',
            )
            self._make_exec(bin_dir / "pgrep", "#!/bin/sh\necho 12345\nexit 0\n")
            self._make_exec(bin_dir / "curl", "#!/bin/sh\necho 000\nexit 28\n")

            (run_dir / "mode").write_text("strict\n", encoding="utf-8")
            (state_dir / "selected_node").write_text("DE-Clean-450\n", encoding="utf-8")

            env = os.environ.copy()
            env.update(
                {
                    "PATH": f"{bin_dir}:{env['PATH']}",
                    "HOST_VPN_RUN_DIR": str(run_dir),
                    "HOST_VPN_STATE_DIR": str(state_dir),
                    "HOST_VPN_ENV_FILE": str(Path(tmp) / "missing.env"),
                    "VPN_CTL_BIN": str(fake_ctl),
                    "VPN_INIT_BACKEND": "systemd",
                    "VPN_FW_BACKEND": "iptables-nft",
                    "VPN_IPTABLES_BIN": str(bin_dir / "iptables-nft"),
                    "VPN_IP6TABLES_BIN": str(bin_dir / "ip6tables-nft"),
                    "VPN_NOTIFY_BACKEND": "none",
                }
            )
            env.pop("VPN_AUTO_FAILOVER", None)

            # Simulate 5 consecutive watchdog cycles in one bash process (source definitions and call run_once 5 times)
            wd_body = (HOST_VPN / "lib" / "vpn-watchdog.sh").read_text(encoding="utf-8")
            wd_test = wd_body.replace('main "$@"', 'for _i in 1 2 3 4 5; do run_once; done')
            wd_tmp = Path(tmp) / "wd_test.sh"
            wd_tmp.write_text(wd_test, encoding="utf-8")
            env["HOST_VPN_LIB_DIR"] = str(HOST_VPN / "lib")

            res = subprocess.run(["bash", str(wd_tmp)], env=env, capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
            self.assertFalse(ctl_log.exists(), f"Watchdog silently called vpn-ctl with AUTO_FAILOVER=0: {ctl_log.read_text() if ctl_log.exists() else ''}")
            self.assertEqual((run_dir / "state").read_text(encoding="utf-8").strip(), "DEGRADED_NO_EGRESS")

    def test_v2_rich_status_card_and_catalog_cli(self):
        import http.server
        import threading

        rich_payload = json.dumps(
            {
                "mode": "strict",
                "state": "UP",
                "pin_mode": "MANUAL",
                "auto_failover": False,
                "singbox_running": True,
                "singbox_uptime": "01:23:45",
                "tun_up": True,
                "tun_iface": "sing-tun",
                "tun_ip": "198.18.0.1/30",
                "tun_mtu": 1280,
                "host_timezone": "Europe/Moscow",
                "active_node": "DE-Clean-450",
                "delay_ms": 38,
                "reachable_nodes": 1,
                "total_nodes": 1,
                "catalog_total": 520,
                "node_info": {
                    "tag": "DE-Clean-450",
                    "catalog_index": 450,
                    "catalog_total": 520,
                    "type": "vless",
                    "server": "198.51.100.42",
                    "server_port": 443,
                    "flow": "xtls-rprx-vision",
                    "security": "reality",
                    "sni": "www.cloudflare.com",
                    "utls": "chrome",
                    "transport": "tcp",
                    "is_lte": False,
                    "tun_stack": "mixed",
                    "dns_listen_port": 1053,
                },
                "egress": {
                    "ok": True,
                    "ip": "203.0.113.77",
                    "country": "BE",
                    "city": "Brussels",
                    "org": "AS99999 Diogenius SPRL",
                    "timezone": "Europe/Brussels",
                    "reputation": {"checked": True, "hosting": True, "proxy": False, "mobile": False},
                },
            }
        ).encode("utf-8")

        class _RichHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(rich_payload)

            def log_message(self, format, *args):
                pass

        srv = http.server.HTTPServer(("127.0.0.1", 0), _RichHandler)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                run_dir = Path(tmp) / "run"
                state_dir = Path(tmp) / "state"
                run_dir.mkdir()
                state_dir.mkdir()
                env = os.environ.copy()
                env.update(
                    {
                        "VPN_CTL_ALLOW_NONROOT_TEST": "1",
                        "VPN_ADAPTER_DRY_RUN": "1",
                        "HOST_VPN_RUN_DIR": str(run_dir),
                        "HOST_VPN_STATE_DIR": str(state_dir),
                        "HOST_VPN_ENV_FILE": str(Path(tmp) / "missing.env"),
                        "VPN_STATUS_PORT": str(port),
                        "VPN_STATUS_URL": f"http://127.0.0.1:{port}",
                    }
                )
                res = subprocess.run(
                    ["bash", str(HOST_VPN / "lib" / "vpn-ctl.sh"), "status"],
                    env=env,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
                out = res.stdout
                self.assertIn("Pinning: MANUAL | Auto-Failover: OFF", out)
                self.assertIn("DE-Clean-450 (38 ms)  [#450/520]", out)
                self.assertIn("vless | flow=xtls-rprx-vision | reality (uTLS=chrome) | SNI=www.cloudflare.com", out)
                self.assertIn("198.51.100.42:443", out)
                self.assertIn("RUNNING (up 01:23:45)", out)
                self.assertIn("1 active in sing-box / 520 total in catalog", out)
                self.assertIn("FLAGGED (hosting)", out)
                self.assertIn("IP=Europe/Brussels | Host=Europe/Moscow (MISMATCH)", out)

                # Test vpn-ctl list with catalog filter & --no-lte
                catalog_payload = {
                    "updated_at": "2026-12-05 12:00:00 UTC",
                    "total": 3,
                    "nodes": [
                        {"type": "vless", "tag": "Germany-LTE-01", "server": "198.51.100.1", "server_port": 443},
                        {"type": "vless", "tag": "Germany-Clean-02", "server": "198.51.100.2", "server_port": 443},
                        {"type": "hysteria2", "tag": "Netherlands-03", "server": "198.51.100.3", "server_port": 443},
                    ],
                }
                (state_dir / "nodes.catalog.json").write_text(json.dumps(catalog_payload), encoding="utf-8")
                (state_dir / "selected_node").write_text("Germany-Clean-02\n", encoding="utf-8")

                res_list = subprocess.run(
                    ["bash", str(HOST_VPN / "lib" / "vpn-ctl.sh"), "list", "Germany", "--no-lte"],
                    env=env,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(res_list.returncode, 0, res_list.stderr + res_list.stdout)
                self.assertIn("2. [vless    ] Germany-Clean-02", res_list.stdout)
                self.assertNotIn("Germany-LTE-01", res_list.stdout)
                self.assertNotIn("Netherlands-03", res_list.stdout)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_standalone_repo_hygiene_and_metadata(self):
        for rel in (
            "LICENSE",
            ".gitignore",
            ".gitattributes",
            "SECURITY.md",
            "CHANGELOG.md",
            "README.md",
            ".github/workflows/ci.yml",
            ".github/ISSUE_TEMPLATE/bug_report.yml",
        ):
            p = HOST_VPN / rel
            self.assertTrue(p.is_file(), f"Missing standalone repo file: {rel}")
            self.assertNotIn(b"\r\n", p.read_bytes(), f"CRLF detected in {rel}")

        polkit_xml = (HOST_VPN / "polkit" / "io.devinfra.vpn.policy").read_text(encoding="utf-8")
        self.assertIn("https://github.com/Macsik121/ubuntu-vpn", polkit_xml)
        self.assertNotIn("developer-infra", polkit_xml)

    def test_v21_happ_hwid_headers_persistence_url_unwrap_and_notice(self):
        mod = load_host_updater()

        # 1. URL normalization (plain, happ://add/, percent-encoded, happ://crypt rejection)
        self.assertEqual(
            mod.normalize_subscription_url("https://sub.example.com/abc"),
            "https://sub.example.com/abc",
        )
        self.assertEqual(
            mod.normalize_subscription_url("happ://add/https://sub.example.com/abc?x=1"),
            "https://sub.example.com/abc?x=1",
        )
        self.assertEqual(
            mod.normalize_subscription_url("happ://add/https%3A%2F%2Fsub.example.com%2Fabc"),
            "https://sub.example.com/abc",
        )
        with self.assertRaises(ValueError) as ctx:
            mod.normalize_subscription_url("happ://crypt3/deadbeef")
        self.assertIn("happ://crypt", str(ctx.exception))

        # 2. HWID placeholder detection (matches Remnawave/Happ 0.0.0.0:1 notice)
        notice = mod.detect_hwid_panel_notice([
            "vless://00000000-0000-0000-0000-000000000000@0.0.0.0:1#%D0%92%D0%BA%D0%BB%D1%8E%D1%87%D0%B8%D1%82%D0%B5%20%D0%BE%D1%82%D0%BF%D1%80%D0%B0%D0%B2%D0%BA%D1%83%20HWID%20%D0%B2%20%D0%BD%D0%B0%D1%81%D1%82%D1%80%D0%BE%D0%B9%D0%BA%D0%B0%D1%85%20%D0%BF%D1%80%D0%B8%D0%BB%D0%BE%D0%B6%D0%B5%D0%BD%D0%B8%D1%8F"
        ])
        self.assertIsNotNone(notice)
        self.assertIn("HWID", notice)
        self.assertIsNone(
            mod.detect_hwid_panel_notice([
                "vless://11111111-1111-1111-1111-111111111111@198.51.100.10:443?security=reality&pbk=abc&sni=www.cloudflare.com#DE-Clean-01"
            ])
        )

        # 3. VLESS httpupgrade transport parsing
        ob_hu = mod.parse_vless_uri(
            "vless://11111111-1111-1111-1111-111111111111@93.184.216.34:443"
            "?encryption=none&security=tls&sni=cdn.example.com&type=httpupgrade&host=cdn.example.com&path=%2Fws#DE-HU-01",
            False,
            {"skipped_insecure": 0, "skipped_ssrf": 0, "skipped_invalid": 0, "skipped_unsupported": 0},
        )
        self.assertIsNotNone(ob_hu)
        self.assertEqual(ob_hu["transport"]["type"], "httpupgrade")
        self.assertEqual(ob_hu["transport"]["host"], "cdn.example.com")
        self.assertEqual(ob_hu["transport"]["path"], "/ws")

        # 4. Persistent HWID (0600) + Happ headers + raw URI export + vpn-ctl hwid/export-uris
        with tempfile.TemporaryDirectory() as tmp:
            state_dir = Path(tmp) / "state"
            run_dir = Path(tmp) / "run"
            state_dir.mkdir()
            run_dir.mkdir()

            with mock.patch.dict(os.environ, {"VPN_SUB_SEND_HWID": "1"}, clear=False):
                os.environ.pop("VPN_SUB_HWID", None)
                hwid1 = mod.ensure_device_hwid(str(state_dir))
                hwid2 = mod.ensure_device_hwid(str(state_dir))
                self.assertEqual(hwid1, hwid2)
                self.assertEqual(len(hwid1), 16)
                hwid_file = state_dir / "hwid"
                self.assertTrue(hwid_file.is_file())
                self.assertEqual(stat.S_IMODE(hwid_file.stat().st_mode), 0o600)

                hdrs = mod.build_subscription_headers(str(state_dir))
                self.assertEqual(hdrs["User-Agent"], "Happ/2.4.0")
                self.assertEqual(hdrs["x-hwid"], hwid1)
                self.assertEqual(hdrs["x-device-os"], "Linux")
                self.assertTrue(bool(hdrs["x-ver-os"]))
                self.assertTrue(bool(hdrs["x-device-model"]))

            with mock.patch.dict(os.environ, {"VPN_SUB_HWID": "custom-slot-9999"}, clear=False):
                self.assertEqual(mod.ensure_device_hwid(str(state_dir)), "custom-slot-9999")

            with mock.patch.dict(os.environ, {"VPN_SUB_SEND_HWID": "0"}, clear=False):
                hdrs_off = mod.build_subscription_headers(str(state_dir))
                self.assertNotIn("x-hwid", hdrs_off)

            # Save raw URIs (0600) & verify export-uris via vpn-ctl
            sample_uris = [
                "vless://11111111-1111-1111-1111-111111111111@198.51.100.10:443?security=reality&pbk=abc&sni=www.cloudflare.com#DE-01",
                "vless://22222222-2222-2222-2222-222222222222@198.51.100.20:443?security=reality&pbk=def&sni=www.cloudflare.com#NL-02",
            ]
            mod.save_raw_subscription_uris(sample_uris, state_dir=str(state_dir))
            raw_path = state_dir / "nodes.uris.txt"
            self.assertEqual(stat.S_IMODE(raw_path.stat().st_mode), 0o600)

            env = os.environ.copy()
            env.update({
                "VPN_CTL_ALLOW_NONROOT_TEST": "1",
                "VPN_ADAPTER_DRY_RUN": "1",
                "HOST_VPN_RUN_DIR": str(run_dir),
                "HOST_VPN_STATE_DIR": str(state_dir),
                "HOST_VPN_ENV_FILE": str(Path(tmp) / "missing.env"),
            })
            res_hwid = subprocess.run(
                ["bash", str(HOST_VPN / "lib" / "vpn-ctl.sh"), "hwid"],
                env=env, capture_output=True, text=True,
            )
            self.assertEqual(res_hwid.returncode, 0, res_hwid.stderr)
            self.assertEqual(res_hwid.stdout.strip(), hwid1)

            res_exp = subprocess.run(
                ["bash", str(HOST_VPN / "lib" / "vpn-ctl.sh"), "export-uris", "-"],
                env=env, capture_output=True, text=True,
            )
            self.assertEqual(res_exp.returncode, 0, res_exp.stderr)
            self.assertIn("#DE-01", res_exp.stdout)
            self.assertIn("#NL-02", res_exp.stdout)

    def test_v21_urltest_ip_reputation_metrics_and_select_display(self):
        mod = load_host_updater()

        # 1. Explicit IP reputation classifier covers all flags
        self.assertEqual(mod.classify_ip_reputation()[0], "CLEAN")
        self.assertEqual(mod.classify_ip_reputation(is_vpn=True)[0], "VPN")
        self.assertEqual(mod.classify_ip_reputation(is_vpn=True, proxy=True)[0], "VPN/PROXY")
        self.assertEqual(mod.classify_ip_reputation(proxy=True)[0], "PROXY/VPN")
        self.assertEqual(mod.classify_ip_reputation(hosting=True)[0], "VPN/HOSTING")
        self.assertEqual(mod.classify_ip_reputation(mobile=True)[0], "MOBILE/LTE")
        self.assertEqual(mod.classify_ip_reputation(is_tor=True)[0], "TOR/VPN")

        with tempfile.TemporaryDirectory() as tmp:
            state_dir = Path(tmp) / "state"
            run_dir = Path(tmp) / "run"
            state_dir.mkdir()
            run_dir.mkdir()

            catalog_payload = {
                "updated_at": "2026-12-14 12:00:00 UTC",
                "total": 4,
                "nodes": [
                    {"type": "vless", "tag": "DE-Hosting-01", "server": "93.184.216.1", "server_port": 443},
                    {"type": "vless", "tag": "NL-Clean-02", "server": "93.184.216.2", "server_port": 443},
                    {"type": "vless", "tag": "US-Dead-03", "server": "93.184.216.3", "server_port": 443},
                    {"type": "vless", "tag": "FI-Clean-04", "server": "93.184.216.4", "server_port": 443},
                ],
            }
            (state_dir / "nodes.catalog.json").write_text(json.dumps(catalog_payload), encoding="utf-8")
            (state_dir / "selected_node").write_text("NL-Clean-02\n", encoding="utf-8")

            fake_rtts = {
                "DE-Hosting-01": (True, 42.0),
                "NL-Clean-02": (True, 95.0),
                "US-Dead-03": (False, 0.0),
                "FI-Clean-04": (True, 58.0),
            }
            fake_rep = {
                "93.184.216.1": {"ip_flag": "VPN/HOSTING", "ip_flags": ["hosting"], "hosting": True, "proxy": False, "mobile": False, "country": "DE", "org": "AS24940 Hetzner"},
                "93.184.216.2": {"ip_flag": "CLEAN", "ip_flags": [], "hosting": False, "proxy": False, "mobile": False, "country": "NL", "org": "AS1234 Residential"},
                "93.184.216.3": {"ip_flag": "VPN/PROXY", "ip_flags": ["proxy", "hosting"], "hosting": True, "proxy": True, "mobile": False, "country": "US", "org": "AS9999 VPN Corp"},
                "93.184.216.4": {"ip_flag": "CLEAN", "ip_flags": [], "hosting": False, "proxy": False, "mobile": False, "country": "FI", "org": "AS5678 Home ISP"},
            }

            with (
                mock.patch.object(mod, "STATE_DIR", str(state_dir)),
                mock.patch.object(mod, "RUN_VPN_DIR", str(run_dir)),
                mock.patch.object(mod, "_probe_single_node", side_effect=lambda n, _t=2.5: fake_rtts[n["tag"]]),
                mock.patch.object(mod, "_resolve_node_host_ip", side_effect=lambda n: (n["tag"], n["server"])),
                mock.patch.object(mod, "_batch_check_ip_reputation", return_value=fake_rep),
            ):
                rc = mod.urltest_catalog_nodes(tcp_only=True, sort_results=True)
                self.assertEqual(rc, 0)

                metrics_file = state_dir / "nodes.metrics.json"
                self.assertTrue(metrics_file.is_file())
                self.assertEqual(stat.S_IMODE(metrics_file.stat().st_mode), 0o644)

                # Live exit-IP verification updates tag with verified_exit=True ('*' suffix)
                mod.record_live_node_metric(
                    tag="NL-Clean-02",
                    latency_ms=64,
                    exit_ip="203.0.113.55",
                    hosting=False,
                    proxy=False,
                    mobile=False,
                    is_vpn=False,
                    is_tor=False,
                    country="NL",
                    org="AS1234 Residential",
                    state_dir=str(state_dir),
                )

            # 2. Verify `vpn-ctl select` (and `select --clean --sort`) show BOTH latency & IP flag right next to server name
            env = os.environ.copy()
            env.update({
                "VPN_CTL_ALLOW_NONROOT_TEST": "1",
                "VPN_ADAPTER_DRY_RUN": "1",
                "HOST_VPN_RUN_DIR": str(run_dir),
                "HOST_VPN_STATE_DIR": str(state_dir),
                "HOST_VPN_ENV_FILE": str(Path(tmp) / "missing.env"),
            })
            res_sel = subprocess.run(
                ["bash", str(HOST_VPN / "lib" / "vpn-ctl.sh"), "select"],
                env=env, capture_output=True, text=True,
            )
            self.assertEqual(res_sel.returncode, 0, res_sel.stderr + res_sel.stdout)
            out = res_sel.stdout
            self.assertRegex(out, r"DE-Hosting-01\s+\|\s+42 ms\s+\|\s+VPN/HOSTING")
            self.assertRegex(out, r"NL-Clean-02\s+\|\s+64 ms\s+\|\s+CLEAN\*")
            self.assertRegex(out, r"US-Dead-03\s+\|\s+TIMEOUT\s+\|\s+VPN/PROXY")
            self.assertRegex(out, r"FI-Clean-04\s+\|\s+58 ms\s+\|\s+CLEAN")

            # 3. Verify `--clean --sort` hides flagged nodes and sorts fastest CLEAN first (FI-Clean-04 58ms before NL-Clean-02 64ms)
            res_clean = subprocess.run(
                ["bash", str(HOST_VPN / "lib" / "vpn-ctl.sh"), "select", "--clean", "--sort"],
                env=env, capture_output=True, text=True,
            )
            self.assertEqual(res_clean.returncode, 0, res_clean.stderr + res_clean.stdout)
            clean_out = res_clean.stdout
            self.assertNotIn("DE-Hosting-01", clean_out)
            self.assertNotIn("US-Dead-03", clean_out)
            self.assertIn("FI-Clean-04", clean_out)
            self.assertIn("NL-Clean-02", clean_out)
            clean_rows = "\n".join(clean_out.splitlines()[1:])
            self.assertLess(clean_rows.index("FI-Clean-04"), clean_rows.index("NL-Clean-02"))

    def test_v211_xray_json_singbox_json_multischeme_and_ua_fallback(self):
        mod = load_host_updater()

        # 1. Remnawave/Happ XRAY_JSON array with embedded https:// URL (must NOT misparse as total=1 catalog=0!)
        xray_payload = json.dumps([
            {
                "remarks": "DE-Happ-Reality-01",
                "dns": {"servers": ["https://1.1.1.1/dns-query"]},
                "outbounds": [
                    {
                        "tag": "proxy",
                        "protocol": "vless",
                        "settings": {
                            "vnext": [{
                                "address": "93.184.216.34",
                                "port": 443,
                                "users": [{"id": "11111111-1111-1111-1111-111111111111", "flow": "xtls-rprx-vision", "encryption": "none"}],
                            }]
                        },
                        "streamSettings": {
                            "network": "tcp",
                            "security": "reality",
                            "realitySettings": {
                                "serverName": "www.cloudflare.com",
                                "fingerprint": "chrome",
                                "publicKey": "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+abcde",
                                "shortId": "1a2b",
                            },
                        },
                    },
                    {"tag": "direct", "protocol": "freedom"},
                ],
            }
        ]).encode("utf-8")
        nodes, _stats, synth_uris, fmt = mod.parse_subscription_payload(xray_payload, max_nodes=0)
        self.assertEqual(fmt, "xray-json")
        self.assertEqual(len(nodes), 1)
        self.assertEqual(nodes[0]["tag"], "DE-Happ-Reality-01")
        self.assertEqual(nodes[0]["type"], "vless")
        self.assertEqual(nodes[0]["tls"]["reality"]["short_id"], "1a2b")
        self.assertEqual(len(synth_uris), 1)
        self.assertTrue(synth_uris[0].startswith("vless://11111111-1111-1111-1111-111111111111@93.184.216.34:443?"))

        # 2. Native sing-box JSON subscription with embedded https:// urltest URL
        sb_payload = json.dumps({
            "outbounds": [
                {"type": "urltest", "tag": "auto", "url": "https://www.gstatic.com/generate_204", "outbounds": ["NL-SB-01"]},
                {
                    "type": "vless",
                    "tag": "NL-SB-01",
                    "server": "93.184.216.35",
                    "server_port": 443,
                    "uuid": "22222222-2222-2222-2222-222222222222",
                    "tls": {"enabled": True, "server_name": "example.com"},
                },
                {"type": "direct", "tag": "direct"},
            ]
        }).encode("utf-8")
        sb_nodes, _sb_stats, _sb_uris, sb_fmt = mod.parse_subscription_payload(sb_payload, max_nodes=0)
        self.assertEqual(sb_fmt, "singbox-json")
        self.assertEqual(len(sb_nodes), 1)
        self.assertEqual(sb_nodes[0]["tag"], "NL-SB-01")
        self.assertEqual(sb_nodes[0]["domain_resolver"], "dns-direct")

        # 3. Comment-prefixed base64 payload + trojan / ss / vmess URI schemes
        import base64
        vmess_obj = base64.b64encode(json.dumps({
            "v": "2", "ps": "FI-VMess-03", "add": "93.184.216.38", "port": "443",
            "id": "33333333-3333-3333-3333-333333333333", "aid": "0", "net": "ws", "tls": "tls",
            "sni": "ws.example.com", "host": "ws.example.com", "path": "/v",
        }).encode("utf-8")).decode("ascii")
        ss_creds = base64.urlsafe_b64encode(b"aes-256-gcm:supersecret").decode("ascii").rstrip("=")
        uri_blob = "\n".join([
            "trojan://my-pass@93.184.216.36:443?sni=cdn.example.com#DE-Trojan-01",
            f"ss://{ss_creds}@93.184.216.37:8388#NL-SS-02",
            f"vmess://{vmess_obj}",
        ]).encode("utf-8")
        commented_b64 = (
            b"#profile-title: MyVPN\n#subscription-userinfo: upload=0; download=0\n"
            + base64.b64encode(uri_blob)
        )
        m_nodes, _m_stats, _m_uris, m_fmt = mod.parse_subscription_payload(commented_b64, max_nodes=0)
        self.assertEqual(m_fmt, "uris")
        self.assertEqual({n["type"] for n in m_nodes}, {"trojan", "shadowsocks", "vmess"})

        # 4. Smart HWID-preserving UA fallback when default UA returns HTML page
        seen_uas = []

        def fake_fetch(_url, use_fwmark=False, upstream_proxy_url="", user_agent_override=None):
            seen_uas.append(user_agent_override or "default")
            if user_agent_override == "v2rayNG/1.10.0":
                return uri_blob
            return b"<!DOCTYPE html><html><body><a href='https://example.com'>Open in Happ</a></body></html>"

        with tempfile.TemporaryDirectory() as tmp:
            state_dir = Path(tmp) / "state"
            run_dir = Path(tmp) / "run"
            etc_dir = Path(tmp) / "etc"
            state_dir.mkdir()
            run_dir.mkdir()
            etc_dir.mkdir()
            (run_dir / "clash_secret").write_text("testsecret\n", encoding="utf-8")
            with (
                mock.patch.object(mod, "STATE_DIR", str(state_dir)),
                mock.patch.object(mod, "RUN_VPN_DIR", str(run_dir)),
                mock.patch.object(mod, "ETC_DIR", str(etc_dir)),
                mock.patch.object(mod, "fetch_subscription_bytes", side_effect=fake_fetch),
                mock.patch.object(mod, "run_bootstrap_cmd", return_value=None),
                mock.patch.object(mod, "atomic_apply_config", return_value=(True, True, "")),
                mock.patch.dict(os.environ, {
                    "VPN_SUBSCRIPTION_URL": "https://allvsub.cc/test-token",
                    "VPN_PROBE_NODES": "0",
                    "VPN_SINGLE_NODE_MODE": "1",
                    "VPN_SUB_USER_AGENT": "",
                    "VPN_INIT_BACKEND": "none",
                }, clear=False),
            ):
                ok = mod.perform_update(cold_start=False)
                self.assertTrue(ok)
                self.assertIn("default", seen_uas)
                self.assertIn("sing-box/1.12.8", seen_uas)
                self.assertIn("v2rayNG/1.10.0", seen_uas)
                cat = json.loads((state_dir / "nodes.catalog.json").read_text(encoding="utf-8"))
                self.assertEqual(cat["total"], 3)

    def test_v212_xray_pinned_tls_compat_utls_and_l7_coldstart(self):
        mod = load_host_updater()

        # 1. Xray v26+ decoy SNI + .home.arpa cert pinning / verifyPeerCertByName + unpinned allowInsecure
        xray_pinned_payload = json.dumps([
            {
                "remarks": "NashVPN-FI-Pinned",
                "outbounds": [
                    {
                        "tag": "proxy",
                        "protocol": "vless",
                        "settings": {
                            "vnext": [{
                                "address": "194.34.133.74",
                                "port": 443,
                                "users": [{"id": "11111111-1111-1111-1111-111111111111", "flow": "xtls-rprx-vision"}],
                            }]
                        },
                        "streamSettings": {
                            "network": "tcp",
                            "security": "tls",
                            "tlsSettings": {
                                "serverName": "mzona.net",
                                "fingerprint": "qq",
                                "pinnedPeerCertSha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                            },
                        },
                    }
                ],
            },
            {
                "remarks": "PaperVPN-DE-VerifyName",
                "outbounds": [
                    {
                        "tag": "proxy",
                        "protocol": "vless",
                        "settings": {
                            "vnext": [{
                                "address": "93.184.216.50",
                                "port": 443,
                                "users": [{"id": "22222222-2222-2222-2222-222222222222", "flow": "xtls-rprx-vision"}],
                            }]
                        },
                        "streamSettings": {
                            "network": "tcp",
                            "security": "tls",
                            "tlsSettings": {
                                "serverName": "mzona.net",
                                "fingerprint": "chrome_auto",
                                "verifyPeerCertByName": "ci-0c94ea.home.arpa",
                            },
                        },
                    }
                ],
            },
            {
                "remarks": "Unpinned-AllowInsecure-Node",
                "outbounds": [
                    {
                        "tag": "proxy",
                        "protocol": "vless",
                        "settings": {
                            "vnext": [{
                                "address": "93.184.216.51",
                                "port": 443,
                                "users": [{"id": "33333333-3333-3333-3333-333333333333"}],
                            }]
                        },
                        "streamSettings": {
                            "network": "tcp",
                            "security": "tls",
                            "tlsSettings": {
                                "serverName": "example.com",
                                "allowInsecure": True,
                            },
                        },
                    }
                ],
            },
        ]).encode("utf-8")

        nodes, stats, synth_uris, fmt = mod.parse_subscription_payload(
            xray_pinned_payload,
            allow_insecure=False,
            allow_pinned_tls_compat=True,
            max_nodes=0,
        )
        self.assertEqual(fmt, "xray-json")
        self.assertEqual(len(nodes), 2)
        self.assertEqual(stats["pinned_tls_compat"], 2)
        self.assertEqual(stats["skipped_insecure"], 1)  # unpinned allowInsecure STILL rejected!
        by_tag = {n["tag"]: n for n in nodes}
        self.assertTrue(by_tag["NashVPN-FI-Pinned"]["tls"]["insecure"])
        self.assertEqual(by_tag["NashVPN-FI-Pinned"]["tls"]["utls"]["fingerprint"], "qq")
        self.assertTrue(by_tag["PaperVPN-DE-VerifyName"]["tls"]["insecure"])
        self.assertEqual(by_tag["PaperVPN-DE-VerifyName"]["tls"]["utls"]["fingerprint"], "chrome")
        self.assertEqual(len(synth_uris), 2)
        self.assertTrue(all("allowInsecure=1" in u for u in synth_uris))

        # 2. Disabling VPN_ALLOW_PINNED_TLS_COMPAT strictly rejects pinned-cert nodes when allow_insecure=False
        nodes_strict, stats_strict, _u, _f = mod.parse_subscription_payload(
            xray_pinned_payload,
            allow_insecure=False,
            allow_pinned_tls_compat=False,
            max_nodes=0,
        )
        self.assertEqual(len(nodes_strict), 0)
        self.assertEqual(stats_strict["skipped_insecure"], 3)
        self.assertEqual(stats_strict["pinned_tls_compat"], 0)

        # 3. uTLS fingerprint alias normalization
        self.assertEqual(mod._normalize_utls_fingerprint("qq"), "qq")
        self.assertEqual(mod._normalize_utls_fingerprint("chrome_auto"), "chrome")
        self.assertEqual(mod._normalize_utls_fingerprint("firefox_auto"), "firefox")
        self.assertEqual(mod._normalize_utls_fingerprint("none"), "")
        self.assertEqual(mod._normalize_utls_fingerprint("exotic-client"), "chrome")

        # 4. Cold-start single-node selection prefers L7-verified node over faster TCP-only broken-TLS node
        n_broken = {"type": "vless", "tag": "FastTCP-BrokenTLS", "server": "93.184.216.60", "server_port": 443}
        n_working = {"type": "vless", "tag": "Working-L7-Node", "server": "93.184.216.61", "server_port": 443}
        with (
            mock.patch.object(mod, "probe_reachable_nodes", return_value=([n_broken, n_working], 2, 2)),
            mock.patch.object(
                mod,
                "_urltest_batch_via_singbox",
                return_value={"FastTCP-BrokenTLS": None, "Working-L7-Node": 74},
            ),
        ):
            active, default_tag, pin_mode, cat_idx = mod._select_active_nodes_from_catalog(
                all_nodes=[n_broken, n_working],
                prev_selected_node="",
                explicit_auto_requested=False,
                single_node_mode=True,
                exclude_lte=True,
                probe_enabled=True,
                protocol_order=["vless"],
                max_nodes=30,
            )
            self.assertEqual(pin_mode, "MANUAL")
            self.assertEqual(default_tag, "Working-L7-Node")
            self.assertEqual(len(active), 1)
            self.assertEqual(cat_idx, 2)

    def test_v213_singbox_proxies_delay_aliases_and_ipapi_is_fallback(self):
        import http.server
        import threading

        mod = load_host_updater()

        # 1. Verify _urltest_batch_via_singbox uses native /proxies/{alias}/delay (NOT /group/.../delay)
        #    and safely maps Cyrillic + slash tags back to original node names.
        seen_paths = []

        class _MockClashHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                seen_paths.append(self.path)
                if self.path == "/proxies":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(b'{"proxies":{}}')
                elif self.path.startswith("/proxies/n0/delay?"):
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(b'{"delay": 118}')
                elif self.path.startswith("/proxies/n1/delay?"):
                    self.send_response(503)
                    self.end_headers()
                else:
                    self.send_response(404)
                    self.end_headers()

            def log_message(self, format, *args):
                pass

        srv = http.server.HTTPServer(("127.0.0.1", 0), _MockClashHandler)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                fake_sb = Path(tmp) / "fake-sing-box"
                fake_sb.write_text("#!/bin/sh\nsleep 10\n", encoding="utf-8")
                fake_sb.chmod(0o755)
                nodes = [
                    {
                        "type": "vless",
                        "tag": "HelmProxy / Голландский штурвал Сингапур",
                        "server": "edge.example.com",
                        "server_port": 443,
                        "uuid": "11111111-1111-1111-1111-111111111111",
                        "tls": {"enabled": True, "server_name": "mzona.net", "insecure": True},
                    },
                    {
                        "type": "vless",
                        "tag": "NashVPN Финляндия",
                        "server": "194.34.133.74",
                        "server_port": 443,
                        "uuid": "22222222-2222-2222-2222-222222222222",
                        "tls": {"enabled": True, "server_name": "mzona.net", "insecure": True},
                    },
                ]
                with (
                    mock.patch.object(mod, "RUN_VPN_DIR", tmp),
                    mock.patch.object(mod, "_pick_free_loopback_port", return_value=port),
                ):
                    delays = mod._urltest_batch_via_singbox(
                        nodes,
                        sing_box_bin=str(fake_sb),
                        timeout_ms=3000,
                        resolved_ips={"HelmProxy / Голландский штурвал Сингапур": "93.184.216.34"},
                    )
                self.assertIsNotNone(delays)
                self.assertEqual(delays["HelmProxy / Голландский штурвал Сингапур"], 118)
                self.assertIsNone(delays["NashVPN Финляндия"])
                self.assertTrue(any(p.startswith("/proxies/n0/delay?") for p in seen_paths))
                self.assertFalse(any("/group/" in p for p in seen_paths))
        finally:
            srv.shutdown()
            srv.server_close()

        # 2. Verify _batch_check_ip_reputation falls back to https://api.ipapi.is/?q=<ip> when ip-api.com fails
        class _FakeResp:
            def __init__(self, body: bytes):
                self._body = body

            def read(self):
                return self._body

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        class _FakeOpener:
            def open(self, req, timeout=5):
                url = req.full_url if hasattr(req, "full_url") else str(req)
                if "ip-api.com/batch" in url:
                    raise urllib.error.HTTPError(url, 429, "Too Many Requests", {}, None)
                if "api.ipapi.is/?q=194.34.133.74" in url:
                    return _FakeResp(json.dumps({
                        "ip": "194.34.133.74",
                        "is_vpn": True,
                        "is_proxy": False,
                        "is_datacenter": True,
                        "is_mobile": False,
                        "is_tor": False,
                        "location": {"country_code": "FI"},
                        "asn": {"org": "Example Hosting"},
                    }).encode("utf-8"))
                if "api.ipapi.is/?q=93.184.216.34" in url:
                    return _FakeResp(json.dumps({
                        "ip": "93.184.216.34",
                        "is_vpn": False,
                        "is_proxy": False,
                        "is_datacenter": False,
                        "is_mobile": False,
                        "is_tor": False,
                        "location": {"country_code": "DE"},
                        "asn": {"org": "Clean Residential ISP"},
                    }).encode("utf-8"))
                raise RuntimeError(f"unexpected url: {url}")

        with mock.patch.object(mod.urllib.request, "build_opener", return_value=_FakeOpener()):
            rep = mod._batch_check_ip_reputation(["194.34.133.74", "93.184.216.34"])
        self.assertEqual(rep["194.34.133.74"]["ip_flag"], "VPN")
        self.assertEqual(rep["93.184.216.34"]["ip_flag"], "CLEAN")

    def test_v214_zero_downtime_preflight_and_fast_select(self):
        mod = load_host_updater()
        with tempfile.TemporaryDirectory() as tmp:
            state_dir = Path(tmp) / "state"
            state_dir.mkdir(parents=True, exist_ok=True)
            catalog_nodes = [
                {
                    "type": "vless",
                    "tag": "Dead-TCP-Node",
                    "server": "198.51.100.10",
                    "server_port": 443,
                    "uuid": "11111111-1111-1111-1111-111111111111",
                },
                {
                    "type": "vless",
                    "tag": "Dead-TLS-Node",
                    "server": "198.51.100.20",
                    "server_port": 443,
                    "uuid": "22222222-2222-2222-2222-222222222222",
                },
                {
                    "type": "vless",
                    "tag": "Healthy-L7-Node",
                    "server": "198.51.100.30",
                    "server_port": 443,
                    "uuid": "33333333-3333-3333-3333-333333333333",
                },
            ]
            (state_dir / "nodes.catalog.json").write_text(
                json.dumps({"updated_at": "2026-12-14 00:00:00 UTC", "nodes": catalog_nodes}),
                encoding="utf-8",
            )

            with mock.patch.object(mod, "STATE_DIR", str(state_dir)), mock.patch.dict(
                os.environ, {"VPN_UPSTREAM_PROXY": ""}, clear=False
            ):
                # 1. Stage 1 TCP failure -> fast reject + TIMEOUT saved to nodes.metrics.json
                with (
                    mock.patch.object(mod, "_probe_single_node", return_value=(False, 9999.0)),
                    mock.patch.object(mod, "_urltest_batch_via_singbox") as m_l7,
                ):
                    ok, tag, ms, err = mod.preflight_catalog_node("1")
                self.assertFalse(ok)
                self.assertEqual(tag, "Dead-TCP-Node")
                self.assertIsNone(ms)
                self.assertIn("TCP unreachable", err)
                m_l7.assert_not_called()
                metrics = mod.load_node_metrics(str(state_dir))
                self.assertIn("Dead-TCP-Node", metrics)
                self.assertFalse(metrics["Dead-TCP-Node"]["reachable"])
                self.assertIsNone(metrics["Dead-TCP-Node"]["latency_ms"])

                # 2. Stage 2 L7 failure -> reject + TIMEOUT saved to nodes.metrics.json
                with (
                    mock.patch.object(mod, "_probe_single_node", return_value=(True, 35.0)),
                    mock.patch.object(mod, "_resolve_node_host_ip", return_value=("Dead-TLS-Node", "198.51.100.20")),
                    mock.patch.object(mod, "_urltest_batch_via_singbox", return_value={"Dead-TLS-Node": None}),
                ):
                    ok, tag, ms, err = mod.preflight_catalog_node("2")
                self.assertFalse(ok)
                self.assertEqual(tag, "Dead-TLS-Node")
                self.assertIsNone(ms)
                self.assertIn("L7 HTTPS/TLS", err)
                metrics = mod.load_node_metrics(str(state_dir))
                self.assertFalse(metrics["Dead-TLS-Node"]["reachable"])
                self.assertIsNone(metrics["Dead-TLS-Node"]["latency_ms"])

                # 3. Stage 2 L7 success -> pass with measured latency
                with (
                    mock.patch.object(mod, "_probe_single_node", return_value=(True, 28.0)),
                    mock.patch.object(mod, "_resolve_node_host_ip", return_value=("Healthy-L7-Node", "198.51.100.30")),
                    mock.patch.object(mod, "_urltest_batch_via_singbox", return_value={"Healthy-L7-Node": 92}),
                ):
                    ok, tag, ms, err = mod.preflight_catalog_node("3")
                self.assertTrue(ok)
                self.assertEqual(tag, "Healthy-L7-Node")
                self.assertEqual(ms, 92)
                self.assertEqual(err, "")

                # 4. direct is blocked; auto-proxy passes immediately
                ok_d, _, _, _ = mod.preflight_catalog_node("direct")
                self.assertFalse(ok_d)
                ok_a, tag_a, _, _ = mod.preflight_catalog_node("auto-proxy")
                self.assertTrue(ok_a)
                self.assertEqual(tag_a, "auto-proxy")

            # 5. Upstream proxy skips direct TCP probe and validates via Stage 2
            with mock.patch.object(mod, "STATE_DIR", str(state_dir)), mock.patch.dict(
                os.environ, {"VPN_UPSTREAM_PROXY": "http://127.0.0.1:8080"}, clear=False
            ):
                with (
                    mock.patch.object(mod, "_probe_single_node") as m_tcp,
                    mock.patch.object(mod, "_resolve_node_host_ip", return_value=("Healthy-L7-Node", "198.51.100.30")),
                    mock.patch.object(mod, "_urltest_batch_via_singbox", return_value={"Healthy-L7-Node": 140}),
                ):
                    ok, tag, ms, err = mod.preflight_catalog_node("3")
                self.assertTrue(ok)
                self.assertEqual(ms, 140)
                m_tcp.assert_not_called()

        # 6. Static invariants in vpn-ctl.sh: preflight before activate, parallel probe/metrics, fixed cmd_retest
        #    (W1.3: parallel probe helpers moved from inline heredocs into lib/ubuntu_vpn/ctl.py)
        ctl_src = (HOST_VPN / "lib" / "vpn-ctl.sh").read_text(encoding="utf-8")
        helpers_src = ctl_src + (HOST_VPN / "lib" / "ubuntu_vpn" / "ctl.py").read_text(encoding="utf-8")
        self.assertIn("--preflight", ctl_src)
        cmd_select_src = ctl_src[ctl_src.index("cmd_select()"):]
        self.assertLess(cmd_select_src.index("--preflight"), cmd_select_src.index("--activate"))
        self.assertIn("ThreadPoolExecutor(max_workers=2)", helpers_src)
        self.assertIn("ThreadPoolExecutor(max_workers=3)", helpers_src)
        self.assertIn("/proxies/auto-proxy/delay", ctl_src)
        self.assertNotIn("/group/auto-proxy/delay", ctl_src)


if __name__ == "__main__":
    unittest.main()





