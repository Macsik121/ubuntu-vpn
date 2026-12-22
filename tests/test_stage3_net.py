import json
import os
import re
import stat
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LIB_DIR = ROOT / "lib"
ADAPTERS_SH = LIB_DIR / "adapters.sh"
VPN_CTL_SH = LIB_DIR / "vpn-ctl.sh"
WATCHDOG_SH = LIB_DIR / "vpn-watchdog.sh"
DIAG_SH = LIB_DIR / "vpn-diag.sh"

V4_IMDS = (
    "169.254.169.254",
    "169.254.170.2",
    "169.254.169.250",
    "169.254.169.253",
    "100.100.100.200",
)
V6_IMDS = "fd00:ec2::254"


def _make_exec(path: Path, body: str) -> Path:
    path.write_text(body, encoding="utf-8", newline="\n")
    os.chmod(path, 0o755)
    return path


def _extract_nft_chain(ruleset: str, chain: str) -> list[str]:
    lines: list[str] = []
    in_chain = False
    depth = 0
    header_re = re.compile(rf"^\s*chain\s+{re.escape(chain)}\s*\{{")
    for raw in ruleset.splitlines():
        if not in_chain:
            if header_re.match(raw):
                in_chain = True
                depth = raw.count("{") - raw.count("}")
                if depth <= 0:
                    in_chain = False
            continue
        delta = raw.count("{") - raw.count("}")
        if depth + delta <= 0:
            break
        depth += delta
        stripped = raw.strip()
        if stripped:
            lines.append(stripped)
    return lines


def _build_valid_nft_table(
    *,
    ipv6_tunnel: bool = False,
    with_counters: bool = True,
    bootstrap_rules: str = "",
    captive_rules: str = "",
) -> str:
    v6_out = (
        '        meta nfproto ipv6 oifname "sing-tun" accept\n'
        "        meta nfproto ipv6 meta mark 0xff accept\n"
        if ipv6_tunnel
        else ""
    )
    cnt = "counter packets 12 bytes 768 " if with_counters else ""
    return (
        "table inet devinfra_vpn {\n"
        "    chain bootstrap {\n"
        f"{bootstrap_rules}"
        "    }\n\n"
        "    chain captive_portal {\n"
        f"{captive_rules}"
        "    }\n\n"
        "    chain output {\n"
        "        type filter hook output priority filter - 10; policy accept;\n"
        "        ip daddr { 169.254.169.254, 169.254.170.2, 169.254.169.250, 169.254.169.253, 100.100.100.200 } reject with icmpx admin-prohibited\n"
        "        ip6 daddr fd00:ec2::254 reject with icmpx admin-prohibited\n"
        '        meta nfproto ipv4 oifname "sing-tun" accept\n'
        f"{v6_out}"
        "        meta nfproto ipv4 meta mark 0xff accept\n"
        '        oifname "lo" accept\n'
        "        udp sport 68 udp dport 67 accept\n"
        "        jump bootstrap\n"
        "        jump captive_portal\n"
        "        udp dport { 53, 853 } reject with icmpx admin-prohibited\n"
        "        tcp dport { 53, 853 } reject with tcp reset\n"
        "        ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } accept\n"
        "        ip6 daddr fe80::/10 accept\n"
        "        meta l4proto tcp reject with tcp reset\n"
        "        reject with icmpx admin-prohibited\n"
        "    }\n\n"
        "    chain forward {\n"
        "        type filter hook forward priority filter - 10; policy accept;\n"
        "        ip daddr { 169.254.169.254, 169.254.170.2, 169.254.169.250, 169.254.169.253, 100.100.100.200 } reject with icmpx admin-prohibited\n"
        "        ip6 daddr fd00:ec2::254 reject with icmpx admin-prohibited\n"
        "        meta l4proto tcp reject with tcp reset\n"
        "        reject with icmpx admin-prohibited\n"
        "    }\n\n"
        "    chain dns_nat {\n"
        "        type nat hook output priority dstnat - 10; policy accept;\n"
        "        meta mark 0xff return\n"
        '        oifname "sing-tun" return\n'
        "        ip daddr 127.0.0.1 return\n"
        f"        meta nfproto ipv4 udp dport 53 {cnt}redirect to :1053\n"
        f"        meta nfproto ipv4 tcp dport 53 {cnt}redirect to :1053\n"
        "    }\n"
        "}\n"
    )


def _base_ctl_env(tmp: Path, bin_dir: Path, run_dir: Path, state_dir: Path) -> dict[str, str]:
    env = os.environ.copy()
    env.update(
        {
            "PATH": f"{bin_dir}:{env.get('PATH', '')}",
            "VPN_CTL_ALLOW_NONROOT_TEST": "1",
            "VPN_ADAPTER_DRY_RUN": "1",
            "VPN_INIT_BACKEND": "none",
            "VPN_NOTIFY_BACKEND": "none",
            "HOST_VPN_RUN_DIR": str(run_dir),
            "HOST_VPN_STATE_DIR": str(state_dir),
            "HOST_VPN_ENV_FILE": str(tmp / "nonexistent.env"),
            "HOST_VPN_LIB_DIR": str(LIB_DIR),
        }
    )
    return env


class TestStage3Net(unittest.TestCase):
    def test_adapters_fw_backend_supported_and_detect_primary_doh_ip(self):
        for backend in ("nftables", "nftables-only", "nft", "/usr/sbin/nft", "iptables-nft", "iptables-legacy", "iptables"):
            res = subprocess.run(
                ["bash", "-c", f"source '{ADAPTERS_SH}' && fw_backend_is_supported '{backend}'"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(res.returncode, 0, f"Expected supported backend: {backend}")

        for backend in ("none", "", "pf"):
            res = subprocess.run(
                ["bash", "-c", f"source '{ADAPTERS_SH}' && fw_backend_is_supported '{backend}'"],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(res.returncode, 0, f"Expected unsupported backend: {backend!r}")

        cases = [
            ("", "1.1.1.1"),
            ("9.9.9.9,1.0.0.1", "9.9.9.9"),
            ("127.0.0.1, https://dns.quad9.net/dns-query, 9.9.9.10", "9.9.9.10"),
            ("https://1.0.0.1/dns-query,8.8.8.8", "1.0.0.1"),
            ("0.0.0.0, 224.0.0.1, invalid", "1.1.1.1"),
        ]
        for raw, expected in cases:
            env = os.environ.copy()
            env["VPN_DOH_SERVERS"] = raw
            res = subprocess.run(
                ["bash", "-c", f"source '{ADAPTERS_SH}' && detect_primary_doh_ip"],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual(res.stdout.strip(), expected, f"raw={raw!r}")

    def test_lan_default_cidrs_omit_link_local_and_ula(self):
        with tempfile.TemporaryDirectory() as tmp_s:
            tmp = Path(tmp_s)
            bin_dir = tmp / "bin"
            run_dir = tmp / "run"
            state_dir = tmp / "state"
            for d in (bin_dir, run_dir, state_dir):
                d.mkdir()
            env = _base_ctl_env(tmp, bin_dir, run_dir, state_dir)

            # Extract function definitions only by running via source-safe wrapper
            ctl_src = VPN_CTL_SH.read_text(encoding="utf-8")
            ctl_fn = tmp / "ctl_fn.sh"
            ctl_fn.write_text(
                ctl_src.replace(
                    'CMD="${1:-status}"',
                    'if [[ "${1:-}" == "__dump_lan__" ]]; then '
                    'echo "V4=$(_parse_validated_lan_cidrs v4 | paste -sd,)"; '
                    'echo "V6=$(_parse_validated_lan_cidrs v6 | paste -sd,)"; '
                    'exit 0; fi\nCMD="${1:-status}"',
                ),
                encoding="utf-8",
            )

            res = subprocess.run(["bash", str(ctl_fn), "__dump_lan__"], env=env, capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
            lines = dict(line.split("=", 1) for line in res.stdout.strip().splitlines())
            self.assertEqual(lines["V4"], "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16")
            self.assertEqual(lines["V6"], "fe80::/10")
            self.assertNotIn("169.254.0.0/16", res.stdout)
            self.assertNotIn("fc00::/7", res.stdout)

            # Explicit VPN_LAN_ALLOW_CIDRS validation still works and blocks metadata/broad/public CIDRs
            env_explicit = env.copy()
            env_explicit["VPN_LAN_ALLOW_CIDRS"] = (
                "192.168.1.0/24, 0.0.0.0/0, 8.8.8.0/24, 169.254.169.254/32, fd12:3456::/48, fd00:ec2::254/128"
            )
            res2 = subprocess.run(["bash", str(ctl_fn), "__dump_lan__"], env=env_explicit, capture_output=True, text=True)
            self.assertEqual(res2.returncode, 0, res2.stderr + res2.stdout)
            lines2 = dict(line.split("=", 1) for line in res2.stdout.strip().splitlines())
            self.assertEqual(lines2["V4"], "192.168.1.0/24")
            self.assertEqual(lines2["V6"], "fd12:3456::/48")

    def test_nft_strict_ruleset_order_block_and_tunnel_modes(self):
        with tempfile.TemporaryDirectory() as tmp_s:
            tmp = Path(tmp_s)
            bin_dir = tmp / "bin"
            run_dir = tmp / "run"
            state_dir = tmp / "state"
            for d in (bin_dir, run_dir, state_dir):
                d.mkdir()
            nft_args_log = tmp / "nft.args"
            nft_stdin_log = tmp / "nft.stdin"
            _make_exec(
                bin_dir / "nft",
                f'#!/usr/bin/env bash\n'
                f'printf "%s\\n" "$*" >> "{nft_args_log}"\n'
                f'if [[ "${{1:-}}" == "-f" && "${{2:-}}" == "-" ]]; then cat >> "{nft_stdin_log}"; fi\n'
                f'exit 0\n',
            )
            _make_exec(bin_dir / "ip", "#!/bin/sh\nexit 0\n")

            for ipv6_mode in ("block", "tunnel"):
                nft_args_log.write_text("", encoding="utf-8")
                nft_stdin_log.write_text("", encoding="utf-8")
                env = _base_ctl_env(tmp, bin_dir, run_dir, state_dir)
                env.update(
                    {
                        "VPN_FW_BACKEND": "nftables-only",
                        "VPN_NFT_BIN": str(bin_dir / "nft"),
                        "VPN_IPV6_MODE": ipv6_mode,
                        "VPN_DOH_SERVERS": "9.9.9.9,1.1.1.1",
                        "VPN_MOCK_IP_ADDR_OUTPUT": "3: docker0 inet 172.17.0.1/16\n",
                        "VPN_MOCK_IP6_ADDR_OUTPUT": "3: docker0 inet6 fd00:dead::1/64\n",
                        "VPN_MOCK_IP_LINK_OUTPUT": "6: tailscale0: <POINTOPOINT,UP>\n",
                    }
                )
                res = subprocess.run(["bash", str(VPN_CTL_SH), "init"], env=env, capture_output=True, text=True)
                self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
                self.assertIn("dns=9.9.9.9", res.stdout)
                self.assertNotIn("dns=1.1.1.1", res.stdout)

                ruleset = nft_stdin_log.read_text(encoding="utf-8")
                self.assertIn("add table inet devinfra_vpn", ruleset)
                self.assertIn("flush table inet devinfra_vpn", ruleset)
                self.assertNotIn("flush ruleset", ruleset)

                out_lines = _extract_nft_chain(ruleset, "output")
                self.assertTrue(out_lines, f"Missing output chain:\n{ruleset}")
                self.assertIn("type filter hook output priority filter - 10; policy accept;", out_lines[0])

                # Exact order invariants inside chain output
                def idx_matching(substr: str) -> int:
                    for i, ln in enumerate(out_lines):
                        if substr in ln:
                            return i
                    self.fail(f"Pattern {substr!r} not found in output chain:\n" + "\n".join(out_lines))

                v4_imds_idx = idx_matching("ip daddr { 169.254.169.254, 169.254.170.2, 169.254.169.250, 169.254.169.253, 100.100.100.200 } reject with icmpx admin-prohibited")
                v6_imds_idx = idx_matching("ip6 daddr fd00:ec2::254 reject with icmpx admin-prohibited")
                tun_v4_idx = idx_matching('meta nfproto ipv4 oifname "sing-tun" accept')
                mark_v4_idx = idx_matching("meta nfproto ipv4 meta mark 0xff accept")
                bs_idx = idx_matching("jump bootstrap")
                cp_idx = idx_matching("jump captive_portal")
                udp_dns_idx = idx_matching("udp dport { 53, 853 } reject with icmpx admin-prohibited")
                tcp_dns_idx = idx_matching("tcp dport { 53, 853 } reject with tcp reset")
                lan_v4_idx = idx_matching("ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } accept")
                lan_v6_idx = idx_matching("ip6 daddr fe80::/10 accept")
                ts_v4_idx = idx_matching('oifname "tailscale*" ip daddr 100.64.0.0/10 accept')
                ts_v6_idx = idx_matching('oifname "tailscale*" ip6 daddr fd7a:115c:a1e0::/48 accept')

                self.assertLess(v4_imds_idx, tun_v4_idx)
                self.assertLess(v6_imds_idx, tun_v4_idx)
                self.assertLess(v6_imds_idx, mark_v4_idx)
                self.assertLess(mark_v4_idx, bs_idx)
                self.assertLess(bs_idx, cp_idx)
                self.assertLess(cp_idx, udp_dns_idx)
                self.assertLess(udp_dns_idx, lan_v4_idx)
                self.assertLess(tcp_dns_idx, lan_v4_idx)
                self.assertLess(tcp_dns_idx, lan_v6_idx)
                self.assertLess(lan_v6_idx, ts_v4_idx)
                self.assertLess(ts_v4_idx, ts_v6_idx)
                self.assertEqual(out_lines[-2], "meta l4proto tcp reject with tcp reset")
                self.assertEqual(out_lines[-1], "reject with icmpx admin-prohibited")
                self.assertNotIn("169.254.0.0/16", ruleset)
                self.assertNotIn("fc00::/7", ruleset)

                fwd_lines = _extract_nft_chain(ruleset, "forward")
                self.assertIn("type filter hook forward priority filter - 10; policy accept;", fwd_lines[0])
                self.assertIn('meta nfproto ipv4 iifname "docker0" oifname "sing-tun" accept', fwd_lines)
                self.assertEqual(fwd_lines[-2], "meta l4proto tcp reject with tcp reset")
                self.assertEqual(fwd_lines[-1], "reject with icmpx admin-prohibited")

                if ipv6_mode == "block":
                    self.assertNotIn('meta nfproto ipv6 oifname "sing-tun" accept', out_lines)
                    self.assertNotIn("meta nfproto ipv6 meta mark 0xff accept", out_lines)
                    self.assertNotIn("icmpv6 type { 133, 134, 135, 136 } accept", out_lines)
                    self.assertNotIn("udp sport 546 udp dport 547 accept", out_lines)
                    self.assertNotIn('meta nfproto ipv6 iifname "docker0" oifname "sing-tun" accept', fwd_lines)
                else:
                    self.assertIn('meta nfproto ipv6 oifname "sing-tun" accept', out_lines)
                    self.assertIn("meta nfproto ipv6 meta mark 0xff accept", out_lines)
                    self.assertIn("icmpv6 type { 133, 134, 135, 136 } accept", out_lines)
                    self.assertIn("udp sport 546 udp dport 547 accept", out_lines)
                    self.assertIn('meta nfproto ipv6 iifname "docker0" oifname "sing-tun" accept', fwd_lines)

                dnat_lines = _extract_nft_chain(ruleset, "dns_nat")
                self.assertIn("meta mark 0xff return", dnat_lines)
                self.assertIn('oifname "sing-tun" return', dnat_lines)
                self.assertIn("ip daddr 127.0.0.1 return", dnat_lines)
                self.assertTrue(any("udp dport 53" in ln and "redirect to :1053" in ln for ln in dnat_lines))
                self.assertTrue(any("tcp dport 53" in ln and "redirect to :1053" in ln for ln in dnat_lines))

                post_lines = _extract_nft_chain(ruleset, "postrouting")
                self.assertIn('ip saddr 172.17.0.0/16 oifname "sing-tun" masquerade', post_lines)

                mss_lines = _extract_nft_chain(ruleset, "mss_clamp")
                self.assertIn('oifname "sing-tun" tcp flags syn tcp option maxseg size set rt mtu', mss_lines)

    def test_nft_clear_killswitch_auto_fallback_and_bootstrap(self):
        with tempfile.TemporaryDirectory() as tmp_s:
            tmp = Path(tmp_s)
            bin_dir = tmp / "bin"
            run_dir = tmp / "run"
            state_dir = tmp / "state"
            fake_lib = tmp / "lib"
            (fake_lib / "ubuntu_vpn").mkdir(parents=True)
            for d in (bin_dir, run_dir, state_dir):
                d.mkdir()
            for name in ("adapters.sh", "vpn-ctl.sh", "vpn-watchdog.sh", "vpn-diag.sh"):
                (fake_lib / name).symlink_to(LIB_DIR / name)
            _make_exec(
                fake_lib / "ubuntu_vpn" / "ctl.py",
                "import sys\n"
                "if len(sys.argv) > 1 and sys.argv[1] == 'resolve-marked':\n"
                "    print('93.184.216.34')\n"
                "    sys.exit(0)\n"
                "sys.exit(0)\n",
            )

            nft_args = tmp / "nft.args"
            nft_stdin = tmp / "nft.stdin"
            _make_exec(
                bin_dir / "nft",
                f'#!/usr/bin/env bash\n'
                f'printf "%s\\n" "$*" >> "{nft_args}"\n'
                f'if [[ "${{1:-}}" == "-f" && "${{2:-}}" == "-" ]]; then cat >> "{nft_stdin}"; fi\n'
                f'exit 0\n',
            )
            _make_exec(bin_dir / "ip", "#!/bin/sh\nexit 0\n")

            # Auto-fallback when PATH has nft and NO iptables*
            stripped_path = str(bin_dir)
            for tool in ("bash", "cat", "chmod", "date", "dirname", "flock", "grep", "id", "mkdir", "mktemp", "mv", "paste", "python3", "readlink", "rm", "sed", "stat", "tr", "awk"):
                found = subprocess.run(["which", tool], capture_output=True, text=True).stdout.strip()
                if found and not (bin_dir / tool).exists():
                    (bin_dir / tool).symlink_to(found)

            env = _base_ctl_env(tmp, bin_dir, run_dir, state_dir)
            env["PATH"] = stripped_path
            env["HOST_VPN_LIB_DIR"] = str(fake_lib)
            env["VPN_FW_BACKEND"] = "auto"

            r_init = subprocess.run([str(bin_dir / "bash"), str(fake_lib / "vpn-ctl.sh"), "init"], env=env, capture_output=True, text=True)
            self.assertEqual(r_init.returncode, 0, r_init.stderr + r_init.stdout)
            self.assertIn("nftables", r_init.stdout)
            self.assertIn("add table inet devinfra_vpn", nft_stdin.read_text(encoding="utf-8"))

            # bootstrap-allow (with VPN_ALLOW_HTTP_SUB=1) and bootstrap-revoke on nftables
            nft_args.write_text("", encoding="utf-8")
            nft_stdin.write_text("", encoding="utf-8")
            env_bs = env.copy()
            env_bs["VPN_ALLOW_HTTP_SUB"] = "1"
            r_bs = subprocess.run([str(bin_dir / "bash"), str(fake_lib / "vpn-ctl.sh"), "bootstrap-allow", "sub.example.com"], env=env_bs, capture_output=True, text=True)
            self.assertEqual(r_bs.returncode, 0, r_bs.stderr + r_bs.stdout)
            bs_rules = nft_stdin.read_text(encoding="utf-8")
            self.assertIn("flush chain inet devinfra_vpn bootstrap", bs_rules)
            self.assertIn("add rule inet devinfra_vpn bootstrap meta skuid 0 ip daddr 93.184.216.34 tcp dport 443 accept", bs_rules)
            self.assertIn("add rule inet devinfra_vpn bootstrap meta skuid 0 ip daddr 93.184.216.34 tcp dport 80 accept", bs_rules)
            bs_lock = run_dir / "bootstrap.lock"
            self.assertTrue(bs_lock.is_file())
            self.assertEqual(stat.S_IMODE(bs_lock.stat().st_mode), 0o600)
            self.assertEqual(len(bs_lock.read_text(encoding="utf-8").strip().split()), 3)

            nft_args.write_text("", encoding="utf-8")
            r_rev = subprocess.run([str(bin_dir / "bash"), str(fake_lib / "vpn-ctl.sh"), "bootstrap-revoke"], env=env_bs, capture_output=True, text=True)
            self.assertEqual(r_rev.returncode, 0, r_rev.stderr + r_rev.stdout)
            self.assertIn("flush chain inet devinfra_vpn bootstrap", nft_args.read_text(encoding="utf-8"))
            self.assertFalse(bs_lock.exists())

            # teardown deletes table inet devinfra_vpn (never flush ruleset) and removes both locks
            (run_dir / "bootstrap.lock").write_text(f"{os.getpid()} {int(time.time())} 60\n", encoding="utf-8")
            (run_dir / "captive_portal.lock").write_text(f"{os.getpid()} {int(time.time())} 180\n", encoding="utf-8")
            nft_args.write_text("", encoding="utf-8")
            r_td = subprocess.run([str(bin_dir / "bash"), str(fake_lib / "vpn-ctl.sh"), "teardown"], env=env, capture_output=True, text=True)
            self.assertEqual(r_td.returncode, 0, r_td.stderr + r_td.stdout)
            td_args = nft_args.read_text(encoding="utf-8")
            self.assertIn("delete table inet devinfra_vpn", td_args)
            self.assertNotIn("flush ruleset", td_args)
            self.assertFalse((run_dir / "bootstrap.lock").exists())
            self.assertFalse((run_dir / "captive_portal.lock").exists())

    def test_captive_portal_validation_lock_ordering_off_and_both_backends(self):
        with tempfile.TemporaryDirectory() as tmp_s:
            tmp = Path(tmp_s)
            bin_dir = tmp / "bin"
            run_dir = tmp / "run"
            state_dir = tmp / "state"
            for d in (bin_dir, run_dir, state_dir):
                d.mkdir()

            nft_args = tmp / "nft.args"
            nft_stdin = tmp / "nft.stdin"
            _make_exec(
                bin_dir / "nft",
                f'#!/usr/bin/env bash\n'
                f'printf "%s\\n" "$*" >> "{nft_args}"\n'
                f'if [[ "${{1:-}}" == "-f" && "${{2:-}}" == "-" ]]; then cat >> "{nft_stdin}"; exit 0; fi\n'
                f'if [[ "${{1:-}}" == "list" && "${{2:-}}" == "chain" ]]; then\n'
                f'  if [[ "${{5:-}}" == "output" ]]; then\n'
                f'    printf "%s\\n" \\\n'
                f'      "ip daddr {{ 169.254.169.254, 169.254.170.2, 169.254.169.250, 169.254.169.253, 100.100.100.200 }} reject with icmpx admin-prohibited" \\\n'
                f'      "ip6 daddr fd00:ec2::254 reject with icmpx admin-prohibited" \\\n'
                f'      "jump captive_portal" \\\n'
                f'      "udp dport {{ 53, 853 }} reject with icmpx admin-prohibited"\n'
                f'  fi\n'
                f'  exit 0\n'
                f'fi\n'
                f'exit 0\n',
            )
            _make_exec(bin_dir / "ip", "#!/bin/sh\nexit 0\n")

            env_nft = _base_ctl_env(tmp, bin_dir, run_dir, state_dir)
            env_nft.update({"VPN_FW_BACKEND": "nftables-only", "VPN_NFT_BIN": str(bin_dir / "nft")})
            (run_dir / "mode").write_text("strict\n", encoding="utf-8")

            # Reject invalid TTLs without touching rules
            for bad in ("0", "-5", "601", "abc", "120 30"):
                args = bad.split()
                r_bad = subprocess.run(["bash", str(VPN_CTL_SH), "captive-portal", *args], env=env_nft, capture_output=True, text=True)
                self.assertNotEqual(r_bad.returncode, 0, f"Expected rejection for {args}")
                self.assertFalse((run_dir / "captive_portal.lock").exists())

            # Default TTL 180 on nftables (atomic ruleset with IMDS-first, captive_portal rules, and dns_nat :53 RETURN bypass)
            r_on = subprocess.run(["bash", str(VPN_CTL_SH), "captive-portal"], env=env_nft, capture_output=True, text=True)
            self.assertEqual(r_on.returncode, 0, r_on.stderr + r_on.stdout)
            cp_lock = run_dir / "captive_portal.lock"
            self.assertTrue(cp_lock.is_file())
            self.assertEqual(stat.S_IMODE(cp_lock.stat().st_mode), 0o600)
            parts = cp_lock.read_text(encoding="utf-8").strip().split()
            self.assertEqual(len(parts), 3)
            self.assertEqual(parts[2], "180")
            self.assertEqual((run_dir / "state").read_text(encoding="utf-8").strip(), "CAPTIVE_PORTAL")
            cp_ruleset = nft_stdin.read_text(encoding="utf-8")
            cp_chain = _extract_nft_chain(cp_ruleset, "captive_portal")
            self.assertIn("udp dport 53 accept", cp_chain)
            self.assertIn("tcp dport { 53, 80, 443 } accept", cp_chain)
            dnat_cp = _extract_nft_chain(cp_ruleset, "dns_nat")
            self.assertIn("meta nfproto ipv4 udp dport 53 return", dnat_cp)
            self.assertIn("meta nfproto ipv4 tcp dport 53 return", dnat_cp)
            self.assertLess(
                dnat_cp.index("meta nfproto ipv4 udp dport 53 return"),
                next(i for i, ln in enumerate(dnat_cp) if "udp dport 53" in ln and "redirect to :1053" in ln),
            )
            out_cp = _extract_nft_chain(cp_ruleset, "output")
            self.assertLess(
                next(i for i, ln in enumerate(out_cp) if "fd00:ec2::254" in ln),
                out_cp.index("jump captive_portal"),
            )

            # status reports ACTIVE
            r_st = subprocess.run(["bash", str(VPN_CTL_SH), "captive-portal", "status"], env=env_nft, capture_output=True, text=True)
            self.assertEqual(r_st.returncode, 0, r_st.stderr)
            self.assertIn("ACTIVE", r_st.stdout)

            # off flushes, deletes lock, removes :53 RETURN bypass, restores UP in dry-run
            nft_args.write_text("", encoding="utf-8")
            nft_stdin.write_text("", encoding="utf-8")
            r_off = subprocess.run(["bash", str(VPN_CTL_SH), "captive-portal", "off"], env=env_nft, capture_output=True, text=True)
            self.assertEqual(r_off.returncode, 0, r_off.stderr + r_off.stdout)
            self.assertFalse(cp_lock.exists())
            self.assertEqual((run_dir / "state").read_text(encoding="utf-8").strip(), "UP")
            self.assertIn("flush chain inet devinfra_vpn captive_portal", nft_args.read_text(encoding="utf-8"))
            off_ruleset = nft_stdin.read_text(encoding="utf-8")
            self.assertEqual(_extract_nft_chain(off_ruleset, "captive_portal"), [])
            self.assertNotIn("meta nfproto ipv4 udp dport 53 return", _extract_nft_chain(off_ruleset, "dns_nat"))

            # off with non-dry-run and stopped sing-box MUST report DOWN_STRICT (never UP)
            _make_exec(bin_dir / "pgrep", "#!/bin/sh\nexit 1\n")
            _make_exec(bin_dir / "sysctl", "#!/bin/sh\nexit 0\n")
            env_nft_stopped = env_nft.copy()
            env_nft_stopped["VPN_ADAPTER_DRY_RUN"] = "0"
            env_nft_stopped["VPN_DNS_BACKEND"] = "nat-redirect"
            (run_dir / "state").write_text("CAPTIVE_PORTAL\n", encoding="utf-8")
            r_off_down = subprocess.run(["bash", str(VPN_CTL_SH), "captive-portal", "off"], env=env_nft_stopped, capture_output=True, text=True)
            self.assertEqual(r_off_down.returncode, 0, r_off_down.stderr + r_off_down.stdout)
            self.assertEqual((run_dir / "state").read_text(encoding="utf-8").strip(), "DOWN_STRICT")
            snap_down = json.loads((run_dir / "status-snapshot.json").read_text(encoding="utf-8"))
            self.assertEqual(snap_down["state"], "DOWN_STRICT")
            self.assertFalse(snap_down["clash_ok"])

            # iptables parity: verify IMDS strictly above DEVINFRA_CP, DEVINFRA_CP strictly above :53 REJECT, and DNS_NAT RETURN bypass
            ipt_log = tmp / "ipt.log"
            _make_exec(bin_dir / "iptables-nft", f'#!/usr/bin/env bash\nprintf "IPT4 %s\\n" "$*" >> "{ipt_log}"\nexit 0\n')
            _make_exec(bin_dir / "ip6tables-nft", f'#!/usr/bin/env bash\nprintf "IPT6 %s\\n" "$*" >> "{ipt_log}"\nexit 0\n')
            env_ipt = _base_ctl_env(tmp, bin_dir, run_dir, state_dir)
            env_ipt.update(
                {
                    "VPN_FW_BACKEND": "iptables-nft",
                    "VPN_IPTABLES_BIN": str(bin_dir / "iptables-nft"),
                    "VPN_IP6TABLES_BIN": str(bin_dir / "ip6tables-nft"),
                }
            )
            r_ipt = subprocess.run(["bash", str(VPN_CTL_SH), "captive-portal", "120"], env=env_ipt, capture_output=True, text=True)
            self.assertEqual(r_ipt.returncode, 0, r_ipt.stderr + r_ipt.stdout)
            logged = ipt_log.read_text(encoding="utf-8")
            last_imds = max(logged.find(f"-d {cidr}/32 -j REJECT") for cidr in V4_IMDS)
            cp_jump = logged.find("-A DEVINFRA_OUT -j DEVINFRA_CP")
            dns_rej = logged.find("-A DEVINFRA_OUT -p udp --dport 53 -j REJECT")
            self.assertGreater(cp_jump, last_imds)
            self.assertGreater(dns_rej, cp_jump)
            self.assertIn("-A DEVINFRA_CP -p udp --dport 53 -j ACCEPT", logged)
            self.assertIn("-A DEVINFRA_CP -p tcp --dport 53 -j ACCEPT", logged)
            self.assertIn("-A DEVINFRA_CP -p tcp --dport 80 -j ACCEPT", logged)
            self.assertIn("-A DEVINFRA_CP -p tcp --dport 443 -j ACCEPT", logged)
            self.assertIn("-t nat -A DEVINFRA_DNS_NAT -p udp --dport 53 -j RETURN", logged)
            self.assertIn("-t nat -A DEVINFRA_DNS_NAT -p tcp --dport 53 -j RETURN", logged)
            self.assertLess(
                logged.find("-t nat -A DEVINFRA_DNS_NAT -p udp --dport 53 -j RETURN"),
                logged.find("-t nat -A DEVINFRA_DNS_NAT -p udp --dport 53 -j REDIRECT"),
            )

    def test_watchdog_nftables_verify_and_reapers(self):
        with tempfile.TemporaryDirectory() as tmp_s:
            tmp = Path(tmp_s)
            bin_dir = tmp / "bin"
            run_dir = tmp / "run"
            state_dir = tmp / "state"
            for d in (bin_dir, run_dir, state_dir):
                d.mkdir()

            nft_dump_file = tmp / "nft.dump"
            nft_cmd_log = tmp / "nft.cmd"
            ctl_cmd_log = tmp / "ctl.cmd"

            _make_exec(
                bin_dir / "nft",
                f'#!/usr/bin/env bash\n'
                f'printf "%s\\n" "$*" >> "{nft_cmd_log}"\n'
                f'if [[ "${{1:-}}" == "list" && "${{2:-}}" == "table" ]]; then cat "{nft_dump_file}"; exit 0; fi\n'
                f'exit 0\n',
            )
            _make_exec(
                bin_dir / "ip",
                '#!/bin/sh\nif [ "${1:-}" = "rule" ]; then echo "100: from all fwmark 0xff lookup main"; fi\nexit 0\n',
            )
            fake_ctl = _make_exec(
                bin_dir / "fake-ctl",
                f'#!/usr/bin/env bash\nprintf "%s\\n" "$*" >> "{ctl_cmd_log}"\nexit 0\n',
            )

            wd_src = WATCHDOG_SH.read_text(encoding="utf-8")
            wd_harness = tmp / "wd_harness.sh"
            wd_harness.write_text(
                wd_src.replace(
                    'main "$@"',
                    'case "${1:-}" in\n'
                    '  verify) verify_strict_firewall; rc=$?; echo "REASON=${KS_ERROR_REASON}"; exit $rc ;;\n'
                    '  reap-bs) _resolve_ipt_bins || true; reap_bootstrap_chain "${IPT4:-}" ;;\n'
                    '  reap-cp) _resolve_ipt_bins || true; reap_captive_portal_chain "${IPT4:-}" ;;\n'
                    'esac\n',
                ),
                encoding="utf-8",
            )

            env = os.environ.copy()
            env.update(
                {
                    "PATH": f"{bin_dir}:{env.get('PATH', '')}",
                    "HOST_VPN_LIB_DIR": str(LIB_DIR),
                    "HOST_VPN_RUN_DIR": str(run_dir),
                    "HOST_VPN_STATE_DIR": str(state_dir),
                    "HOST_VPN_ENV_FILE": str(tmp / "missing.env"),
                    "VPN_FW_BACKEND": "nftables-only",
                    "VPN_NFT_BIN": str(bin_dir / "nft"),
                    "VPN_CTL_BIN": str(fake_ctl),
                    "VPN_NOTIFY_BACKEND": "none",
                }
            )

            good = _build_valid_nft_table()
            nft_dump_file.write_text(good, encoding="utf-8")
            r_ok = subprocess.run(["bash", str(wd_harness), "verify"], env=env, capture_output=True, text=True)
            self.assertEqual(r_ok.returncode, 0, r_ok.stdout + r_ok.stderr)

            # Broken variants must fail
            broken_cases = [
                ("missing_v6_imds", good.replace("ip6 daddr fd00:ec2::254 reject with icmpx admin-prohibited\n", "", 1)),
                ("missing_out_fwmark", good.replace("        meta nfproto ipv4 meta mark 0xff accept\n", "", 1)),
                ("missing_dnat_fwmark", good.replace("        meta mark 0xff return\n", "", 1)),
                (
                    "imds_after_mark",
                    good.replace(
                        "        ip6 daddr fd00:ec2::254 reject with icmpx admin-prohibited\n",
                        "",
                        1,
                    ).replace(
                        "        meta nfproto ipv4 meta mark 0xff accept\n",
                        "        meta nfproto ipv4 meta mark 0xff accept\n        ip6 daddr fd00:ec2::254 reject with icmpx admin-prohibited\n",
                        1,
                    ),
                ),
                ("missing_dns_nat", good.replace("redirect to :1053", "accept")),
                ("missing_853", good.replace("tcp dport { 53, 853 }", "tcp dport 53")),
                ("missing_fwd_catchall", good.replace("        reject with icmpx admin-prohibited\n    }\n\n    chain dns_nat", "    }\n\n    chain dns_nat")),
            ]
            for name, payload in broken_cases:
                nft_dump_file.write_text(payload, encoding="utf-8")
                r_bad = subprocess.run(["bash", str(wd_harness), "verify"], env=env, capture_output=True, text=True)
                self.assertNotEqual(r_bad.returncode, 0, f"Expected failure for {name}: {r_bad.stdout}")

            # Valid variants: 0x000000ff fwmark format, multiline IMDS set, counter packets on catch-all
            multiline_and_counter = (
                good.replace("meta mark 0xff", "meta mark 0x000000ff")
                .replace(
                    "ip daddr { 169.254.169.254, 169.254.170.2, 169.254.169.250, 169.254.169.253, 100.100.100.200 } reject with icmpx admin-prohibited",
                    "ip daddr {\n            169.254.169.254,\n            169.254.170.2,\n            169.254.169.250,\n            169.254.169.253,\n            100.100.100.200\n        } reject with icmpx admin-prohibited",
                    1,
                )
                .replace(
                    "        reject with icmpx admin-prohibited\n",
                    "        counter packets 17 bytes 1020 reject with icmpx type admin-prohibited\n",
                )
            )
            nft_dump_file.write_text(multiline_and_counter, encoding="utf-8")
            r_ml = subprocess.run(["bash", str(wd_harness), "verify"], env=env, capture_output=True, text=True)
            self.assertEqual(r_ml.returncode, 0, r_ml.stdout + r_ml.stderr)

            # Inline single-line bootstrap & captive_portal chains must be detected as orphaned rules
            nft_dump_file.write_text(
                good.replace(
                    "    chain bootstrap {\n    }",
                    "    chain bootstrap { meta skuid 0 ip daddr 93.184.216.34 tcp dport 443 accept; }",
                ),
                encoding="utf-8",
            )
            (run_dir / "bootstrap.lock").unlink(missing_ok=True)
            nft_cmd_log.write_text("", encoding="utf-8")
            ctl_cmd_log.write_text("", encoding="utf-8")
            subprocess.run(["bash", str(wd_harness), "reap-bs"], env=env, check=True)
            self.assertIn("flush chain inet devinfra_vpn bootstrap", nft_cmd_log.read_text(encoding="utf-8"))

            nft_dump_file.write_text(
                good.replace(
                    "    chain captive_portal {\n    }",
                    "    chain captive_portal { udp dport 53 accept; tcp dport { 53, 80, 443 } accept; }",
                ),
                encoding="utf-8",
            )
            (run_dir / "captive_portal.lock").unlink(missing_ok=True)
            nft_cmd_log.write_text("", encoding="utf-8")
            ctl_cmd_log.write_text("", encoding="utf-8")
            subprocess.run(["bash", str(wd_harness), "reap-cp"], env=env, check=True)
            self.assertIn("flush chain inet devinfra_vpn captive_portal", nft_cmd_log.read_text(encoding="utf-8"))

            # reap_bootstrap_chain on nftables: expired TTL and orphaned rules
            now = int(time.time())
            (run_dir / "bootstrap.lock").write_text(f"{os.getpid()} {now - 120} 60\n", encoding="utf-8")
            nft_cmd_log.write_text("", encoding="utf-8")
            ctl_cmd_log.write_text("", encoding="utf-8")
            subprocess.run(["bash", str(wd_harness), "reap-bs"], env=env, check=True)
            self.assertFalse((run_dir / "bootstrap.lock").exists())
            self.assertIn("bootstrap-revoke", ctl_cmd_log.read_text(encoding="utf-8"))
            self.assertIn("flush chain inet devinfra_vpn bootstrap", nft_cmd_log.read_text(encoding="utf-8"))

            nft_dump_file.write_text(
                _build_valid_nft_table(bootstrap_rules="        meta skuid 0 ip daddr 93.184.216.34 tcp dport 443 accept\n"),
                encoding="utf-8",
            )
            nft_cmd_log.write_text("", encoding="utf-8")
            ctl_cmd_log.write_text("", encoding="utf-8")
            subprocess.run(["bash", str(wd_harness), "reap-bs"], env=env, check=True)
            self.assertIn("flush chain inet devinfra_vpn bootstrap", nft_cmd_log.read_text(encoding="utf-8"))

            # reap_captive_portal_chain on nftables: active kept; expired, clock-skew, orphaned reaped
            cp_lock = run_dir / "captive_portal.lock"
            nft_dump_file.write_text(
                _build_valid_nft_table(captive_rules="        udp dport 53 accept\n"),
                encoding="utf-8",
            )
            cp_lock.write_text(f"999999 {now} 180\n", encoding="utf-8")
            nft_cmd_log.write_text("", encoding="utf-8")
            ctl_cmd_log.write_text("", encoding="utf-8")
            subprocess.run(["bash", str(wd_harness), "reap-cp"], env=env, check=True)
            self.assertTrue(cp_lock.exists(), "Active captive_portal.lock must NOT be reaped even if PID exited")
            self.assertEqual(ctl_cmd_log.read_text(encoding="utf-8"), "")

            for bad_lock in (
                f"{os.getpid()} {now - 200} 180\n",  # expired
                f"{os.getpid()} {now + 300} 180\n",  # clock skew
                "garbage\n",                          # malformed
                f"{os.getpid()} {now} 999\n",         # ttl > 600
            ):
                cp_lock.write_text(bad_lock, encoding="utf-8")
                nft_cmd_log.write_text("", encoding="utf-8")
                ctl_cmd_log.write_text("", encoding="utf-8")
                subprocess.run(["bash", str(wd_harness), "reap-cp"], env=env, check=True)
                self.assertFalse(cp_lock.exists(), f"Should reap {bad_lock!r}")
                self.assertIn("captive-portal off", ctl_cmd_log.read_text(encoding="utf-8"))
                self.assertIn("flush chain inet devinfra_vpn captive_portal", nft_cmd_log.read_text(encoding="utf-8"))

            # Orphaned rules with no lockfile
            nft_cmd_log.write_text("", encoding="utf-8")
            ctl_cmd_log.write_text("", encoding="utf-8")
            subprocess.run(["bash", str(wd_harness), "reap-cp"], env=env, check=True)
            self.assertIn("captive-portal off", ctl_cmd_log.read_text(encoding="utf-8"))
            self.assertIn("flush chain inet devinfra_vpn captive_portal", nft_cmd_log.read_text(encoding="utf-8"))

            # Orphaned DEVINFRA_CP rules on iptables
            ipt_log = tmp / "wd_ipt.log"
            _make_exec(
                bin_dir / "iptables-nft",
                f'#!/usr/bin/env bash\n'
                f'printf "%s\\n" "$*" >> "{ipt_log}"\n'
                f'if [[ "$*" == *"-S DEVINFRA_CP"* ]]; then echo "-A DEVINFRA_CP -p tcp --dport 80 -j ACCEPT"; fi\n'
                f'exit 0\n',
            )
            env_ipt = env.copy()
            env_ipt.update({"VPN_FW_BACKEND": "iptables-nft", "VPN_IPTABLES_BIN": str(bin_dir / "iptables-nft")})
            ctl_cmd_log.write_text("", encoding="utf-8")
            subprocess.run(["bash", str(wd_harness), "reap-cp"], env=env_ipt, check=True)
            self.assertIn("captive-portal off", ctl_cmd_log.read_text(encoding="utf-8"))
            self.assertIn("-F DEVINFRA_CP", ipt_log.read_text(encoding="utf-8"))

    def test_diag_nftables_parity(self):
        with tempfile.TemporaryDirectory() as tmp_s:
            tmp = Path(tmp_s)
            bin_dir = tmp / "bin"
            run_dir = tmp / "run"
            state_dir = tmp / "state"
            log_dir = tmp / "log"
            for d in (bin_dir, run_dir, state_dir, log_dir):
                d.mkdir()
            (run_dir / "mode").write_text("strict\n", encoding="utf-8")
            (run_dir / "state").write_text("UP\n", encoding="utf-8")

            nft_dump_file = tmp / "nft.dump"
            _make_exec(bin_dir / "id", "#!/bin/sh\necho 0\n")
            _make_exec(
                bin_dir / "nft",
                f'#!/usr/bin/env bash\n'
                f'if [[ "${{1:-}}" == "list" && "${{2:-}}" == "table" ]]; then cat "{nft_dump_file}"; exit 0; fi\n'
                f'exit 0\n',
            )
            _make_exec(
                bin_dir / "ip",
                '#!/bin/sh\n'
                'case "${1:-}" in\n'
                '  rule) echo "100: from all fwmark 0xff lookup main" ;;\n'
                '  link) echo "10: sing-tun: <POINTOPOINT,UP> mtu 1400" ;;\n'
                '  -o) echo "10: sing-tun inet 198.18.0.1/30" ;;\n'
                'esac\nexit 0\n',
            )
            _make_exec(bin_dir / "curl", "#!/bin/sh\necho 000\nexit 7\n")
            _make_exec(bin_dir / "pgrep", "#!/bin/sh\nexit 1\n")
            _make_exec(bin_dir / "ss", "#!/bin/sh\nexit 0\n")
            _make_exec(bin_dir / "systemctl", "#!/bin/sh\nexit 1\n")
            _make_exec(bin_dir / "journalctl", "#!/bin/sh\nexit 1\n")
            _make_exec(bin_dir / "timedatectl", "#!/bin/sh\necho yes\n")
            passthrough = _make_exec(tmp / "updater_stub.py", "import sys\nsys.stdout.write(sys.stdin.read())\n")

            env = os.environ.copy()
            env.update(
                {
                    "PATH": f"{bin_dir}:{env.get('PATH', '')}",
                    "HOST_VPN_LIB_DIR": str(LIB_DIR),
                    "HOST_VPN_RUN_DIR": str(run_dir),
                    "HOST_VPN_STATE_DIR": str(state_dir),
                    "HOST_VPN_LOG_DIR": str(log_dir),
                    "HOST_VPN_ENV_FILE": str(tmp / "missing.env"),
                    "VPN_FW_BACKEND": "nftables-only",
                    "VPN_NFT_BIN": str(bin_dir / "nft"),
                    "VPN_INIT_BACKEND": "none",
                    "VPN_UPDATER_BIN": str(passthrough),
                    "VPN_MOCK_IP_ADDR_OUTPUT": "",
                    "VPN_MOCK_IP_LINK_OUTPUT": "",
                }
            )

            # Healthy nftables ruleset with stopped sing-box triggers stopped-proxy rc=7 check -> PASS, INCOMPLETE=0, FAIL=0
            nft_dump_file.write_text(_build_valid_nft_table(), encoding="utf-8")
            r_ok = subprocess.run(["bash", str(DIAG_SH), "--no-save"], env=env, capture_output=True, text=True)
            self.assertNotIn("unsupported until Stage 3", r_ok.stdout)
            self.assertIn("[PASS] Native nftables firewall backend supported", r_ok.stdout)
            self.assertIn("[PASS] nftables inet devinfra_vpn output verified", r_ok.stdout)
            self.assertIn("[PASS] Transparent DNS NAT inet devinfra_vpn dns_nat verified", r_ok.stdout)
            self.assertIn("[PASS] nftables container forward kill-switch inet devinfra_vpn forward verified", r_ok.stdout)
            self.assertIn("INCOMPLETE=0", r_ok.stdout)

            # Broken nftables ruleset (missing dns_nat redirect) fails honestly
            nft_dump_file.write_text(_build_valid_nft_table().replace("redirect to :1053", "accept"), encoding="utf-8")
            r_bad = subprocess.run(["bash", str(DIAG_SH), "--no-save"], env=env, capture_output=True, text=True)
            self.assertNotEqual(r_bad.returncode, 0)
            self.assertIn("dns_nat missing", r_bad.stdout)

    def test_locale_sync_lifecycle_hooks(self):
        with tempfile.TemporaryDirectory() as tmp_s:
            tmp = Path(tmp_s)
            bin_dir = tmp / "bin"
            run_dir = tmp / "run"
            state_dir = tmp / "state"
            fake_lib = tmp / "lib"
            (fake_lib / "ubuntu_vpn").mkdir(parents=True)
            for d in (bin_dir, run_dir, state_dir):
                d.mkdir()
            for name in ("adapters.sh", "vpn-ctl.sh", "vpn-watchdog.sh", "vpn-diag.sh"):
                (fake_lib / name).symlink_to(LIB_DIR / name)

            ctl_log = tmp / "uvpn_ctl.log"
            egress_flag = tmp / "egress.ok"
            egress_flag.write_text("1", encoding="utf-8")
            _make_exec(
                fake_lib / "ubuntu_vpn" / "ctl.py",
                f"import pathlib, sys\n"
                f"args = sys.argv[1:]\n"
                f"with open({str(ctl_log)!r}, 'a', encoding='utf-8') as f:\n"
                f"    f.write(' '.join(args) + '\\n')\n"
                f"if args and args[0] == 'probe-egress':\n"
                f"    sys.exit(0 if pathlib.Path({str(egress_flag)!r}).read_text().strip() == '1' else 1)\n"
                f"sys.exit(0)\n",
            )
            _make_exec(
                bin_dir / "nft",
                "#!/bin/sh\nif [ \"${1:-}\" = \"-f\" ] && [ \"${2:-}\" = \"-\" ]; then cat >/dev/null; fi\nexit 0\n",
            )
            _make_exec(bin_dir / "ip", "#!/bin/sh\nexit 0\n")
            _make_exec(bin_dir / "curl", "#!/bin/sh\nexit 0\n")
            (state_dir / "config.active.json").write_text(
                json.dumps({"outbounds": [{"tag": "proxy-select", "default": "NodeA", "outbounds": ["NodeA", "NodeB"]}]}),
                encoding="utf-8",
            )
            (run_dir / "clash_secret").write_text("secret\n", encoding="utf-8")

            env = _base_ctl_env(tmp, bin_dir, run_dir, state_dir)
            env.update(
                {
                    "HOST_VPN_LIB_DIR": str(fake_lib),
                    "VPN_FW_BACKEND": "nftables-only",
                    "VPN_NFT_BIN": str(bin_dir / "nft"),
                }
            )

            # Direct subcommand delegation
            ctl_log.write_text("", encoding="utf-8")
            for sub in ("status", "apply", "revert"):
                r = subprocess.run(["bash", str(fake_lib / "vpn-ctl.sh"), "locale-sync", sub], env=env, capture_output=True, text=True)
                self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
            self.assertEqual(ctl_log.read_text(encoding="utf-8").splitlines(), ["locale-sync status", "locale-sync apply", "locale-sync revert"])

            # post-start in strict calls apply; in direct skips
            ctl_log.write_text("", encoding="utf-8")
            (run_dir / "mode").write_text("strict\n", encoding="utf-8")
            subprocess.run(["bash", str(fake_lib / "vpn-ctl.sh"), "post-start"], env=env, check=True)
            self.assertIn("locale-sync apply", ctl_log.read_text(encoding="utf-8"))

            ctl_log.write_text("", encoding="utf-8")
            (run_dir / "mode").write_text("direct\n", encoding="utf-8")
            subprocess.run(["bash", str(fake_lib / "vpn-ctl.sh"), "post-start"], env=env, check=True)
            self.assertNotIn("locale-sync apply", ctl_log.read_text(encoding="utf-8"))

            # select calls apply on live egress success, NOT on failed egress rollback
            (run_dir / "mode").write_text("strict\n", encoding="utf-8")
            egress_flag.write_text("1", encoding="utf-8")
            ctl_log.write_text("", encoding="utf-8")
            r_sel_ok = subprocess.run(["bash", str(fake_lib / "vpn-ctl.sh"), "select", "NodeB"], env=env, capture_output=True, text=True)
            self.assertEqual(r_sel_ok.returncode, 0, r_sel_ok.stderr + r_sel_ok.stdout)
            self.assertIn("locale-sync apply", ctl_log.read_text(encoding="utf-8"))

            egress_flag.write_text("0", encoding="utf-8")
            ctl_log.write_text("", encoding="utf-8")
            r_sel_fail = subprocess.run(["bash", str(fake_lib / "vpn-ctl.sh"), "select", "NodeB"], env=env, capture_output=True, text=True)
            self.assertNotEqual(r_sel_fail.returncode, 0)
            self.assertNotIn("locale-sync apply", ctl_log.read_text(encoding="utf-8"))

            # stop, direct, teardown call locale-sync revert
            for cmd in ("stop", "direct", "teardown"):
                (run_dir / "mode").write_text("strict\n", encoding="utf-8")
                ctl_log.write_text("", encoding="utf-8")
                r = subprocess.run(["bash", str(fake_lib / "vpn-ctl.sh"), cmd], env=env, capture_output=True, text=True)
                self.assertEqual(r.returncode, 0, f"{cmd}: {r.stderr}{r.stdout}")
                self.assertIn("locale-sync revert", ctl_log.read_text(encoding="utf-8"), f"Missing revert on {cmd}")


if __name__ == "__main__":
    unittest.main()
