import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / "lib") not in sys.path:
    sys.path.insert(0, str(ROOT / "lib"))


class TestWave4LifecycleAndBenchmark(unittest.TestCase):
    def _make_stage_env(self, stage: Path) -> dict[str, str]:
        etc_dir = stage / "etc"
        lib_dir = stage / "lib"
        bin_dir = stage / "bin"
        state_dir = stage / "state"
        run_dir = stage / "run"
        log_dir = stage / "log"
        systemd_dir = stage / "systemd"
        polkit_dir = stage / "polkit" / "actions"
        nm_dir = stage / "nm"
        sleep_dir = stage / "sleep" / "system-sleep"
        for d in (etc_dir, lib_dir, bin_dir, state_dir, run_dir, log_dir, nm_dir, sleep_dir.parent, polkit_dir.parent):
            d.mkdir(parents=True, exist_ok=True)
        os.chmod(state_dir, 0o700)

        env = os.environ.copy()
        env.update(
            {
                "VPN_INSTALL_ALLOW_NONROOT": "1",
                "VPN_INIT_BACKEND": "none",
                "HOST_VPN_ETC_DIR": str(etc_dir),
                "HOST_VPN_LIB_DIR": str(lib_dir),
                "HOST_VPN_BIN_DIR": str(bin_dir),
                "HOST_VPN_STATE_DIR": str(state_dir),
                "HOST_VPN_RUN_DIR": str(run_dir),
                "HOST_VPN_LOG_DIR": str(log_dir),
                "HOST_VPN_SYSTEMD_DIR": str(systemd_dir),
                "HOST_VPN_POLKIT_DIR": str(polkit_dir),
                "HOST_VPN_NM_HOOK_DIR": str(nm_dir),
                "HOST_VPN_SLEEP_HOOK_DIR": str(sleep_dir),
            }
        )
        return env

    def test_w41_install_reuses_sha256_verified_singbox_and_rejects_tampered_binary(self):
        sb_real = ROOT / ".tools" / "sing-box"
        if not sb_real.is_file():
            self.skipTest("Local .tools/sing-box binary not present")

        with tempfile.TemporaryDirectory() as tmp:
            stage = Path(tmp)
            env = self._make_stage_env(stage)
            lib_dir = stage / "lib"
            mock_bin = stage / "mock_bin"
            mock_bin.mkdir()

            # Poison curl so any download attempt fails immediately with exit 99
            poison_curl = mock_bin / "curl"
            poison_curl.write_text("#!/bin/sh\necho 'CURL_CALLED_UNEXPECTEDLY' >&2\nexit 99\n", encoding="utf-8")
            os.chmod(poison_curl, 0o755)
            env["PATH"] = f"{mock_bin}:{env['PATH']}"
            env["VPN_INSTALL_CURL_ATTEMPTS"] = "1"

            shutil.copy2(sb_real, lib_dir / "sing-box")
            os.chmod(lib_dir / "sing-box", 0o755)

            # 1. Valid SHA256 + version 1.12.8 -> reused offline in ~1-2s without calling curl!
            import resource

            ru0 = resource.getrusage(resource.RUSAGE_CHILDREN)
            t0 = time.monotonic()
            r_ok = subprocess.run(
                ["bash", str(ROOT / "install.sh"), "--no-enable"],
                env=env,
                capture_output=True,
                text=True,
            )
            dt = time.monotonic() - t0
            ru1 = resource.getrusage(resource.RUSAGE_CHILDREN)
            cpu_dt = (ru1.ru_utime - ru0.ru_utime) + (ru1.ru_stime - ru0.ru_stime)
            self.assertEqual(r_ok.returncode, 0, r_ok.stderr + r_ok.stdout)
            self.assertNotIn("CURL_CALLED_UNEXPECTEDLY", r_ok.stderr)
            self.assertIn("SHA256", r_ok.stdout)
            self.assertLess(cpu_dt, 10.0)
            try:
                if os.getloadavg()[0] <= 2.0:
                    self.assertLess(dt, 12.0)
            except OSError:
                self.assertLess(dt, 12.0)

            # 2. Tamper with lib_dir/sing-box (still claims 'sing-box version 1.12.8'!) -> MUST fail SHA256 check & invoke curl
            tampered = lib_dir / "sing-box"
            tampered.write_text("#!/bin/sh\necho 'sing-box version 1.12.8'\n", encoding="utf-8")
            os.chmod(tampered, 0o755)

            r_bad = subprocess.run(
                ["bash", str(ROOT / "install.sh"), "--no-enable"],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(r_bad.returncode, 0, "Tampered sing-box binary must NOT be silently reused!")
            self.assertIn("SHA256", r_bad.stderr + r_bad.stdout)
            self.assertIn("CURL_CALLED_UNEXPECTEDLY", r_bad.stderr)

    def test_w41_install_upgrade_creates_backup_and_rolls_back_code_and_state_on_failure(self):
        sb_real = ROOT / ".tools" / "sing-box"
        if not sb_real.is_file():
            self.skipTest("Local .tools/sing-box binary not present")

        with tempfile.TemporaryDirectory() as tmp:
            stage = Path(tmp)
            env = self._make_stage_env(stage)
            lib_dir = stage / "lib"
            state_dir = stage / "state"

            shutil.copy2(sb_real, lib_dir / "sing-box")
            os.chmod(lib_dir / "sing-box", 0o755)

            # Seed pre-existing baseline code & state files
            old_ctl = lib_dir / "vpn-ctl.sh"
            old_ctl.write_text("#!/usr/bin/env bash\n# BASELINE_MARKER_V214\nexit 0\n", encoding="utf-8")
            os.chmod(old_ctl, 0o755)
            old_pkg = lib_dir / "ubuntu_vpn"
            old_pkg.mkdir()
            (old_pkg / "legacy_marker.py").write_text("LEGACY = True\n", encoding="utf-8")

            # Seed corrupt config.active.json that will fail post-upgrade `sing-box check -c`
            (state_dir / "config.active.json").write_text('{"outbounds": [{"type": "invalid-proto"}]}', encoding="utf-8")
            os.chmod(state_dir / "config.active.json", 0o600)
            (state_dir / "nodes.catalog.json").write_text('{"schema_version":1,"nodes":[{"tag":"OldPin"}]}', encoding="utf-8")
            os.chmod(state_dir / "nodes.catalog.json", 0o600)
            (state_dir / "nodes.metrics.json").write_text('{"schema_version":1,"nodes":{"OldPin":{"latency_ms":33}}}', encoding="utf-8")
            os.chmod(state_dir / "nodes.metrics.json", 0o644)
            (state_dir / "selected_node").write_text("OldPin\n", encoding="utf-8")
            os.chmod(state_dir / "selected_node", 0o600)

            # 1. Upgrade fails post-install `sing-box check -c config.active.json` -> MUST roll back lib/ and state/
            r_fail_chk = subprocess.run(
                ["bash", str(ROOT / "install.sh"), "--no-enable"],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(r_fail_chk.returncode, 0)
            self.assertIn("rollback", (r_fail_chk.stderr + r_fail_chk.stdout).lower())
            self.assertIn("BASELINE_MARKER_V214", (lib_dir / "vpn-ctl.sh").read_text(encoding="utf-8"))
            self.assertTrue((lib_dir / "ubuntu_vpn" / "legacy_marker.py").is_file())
            self.assertEqual((state_dir / "selected_node").read_text(encoding="utf-8").strip(), "OldPin")
            self.assertEqual(stat.S_IMODE((state_dir / "nodes.catalog.json").stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE((state_dir / "nodes.metrics.json").stat().st_mode), 0o644)
            # Zero leftover temporary backup dirs
            leftovers = [p.name for p in state_dir.iterdir() if p.name.startswith(".upgrade-backup")]
            self.assertEqual(leftovers, [])

            # 2. Seed valid config.active.json, but force `vpn-ctl init` failure -> MUST also roll back cleanly!
            valid_cfg = json.loads((ROOT / "config" / "config.json.example").read_text(encoding="utf-8"))
            (state_dir / "config.active.json").write_text(json.dumps(valid_cfg), encoding="utf-8")
            os.chmod(state_dir / "config.active.json", 0o600)

            env_fail_init = dict(env)
            env_fail_init["VPN_INSTALL_VERIFY_INIT"] = "1"
            env_fail_init["VPN_CTL_ALLOW_NONROOT_TEST"] = "1"
            env_fail_init["VPN_IPTABLES_BIN"] = "/nonexistent/iptables-broken"

            r_fail_init = subprocess.run(
                ["bash", str(ROOT / "install.sh"), "--no-enable"],
                env=env_fail_init,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(r_fail_init.returncode, 0)
            self.assertIn("rollback", (r_fail_init.stderr + r_fail_init.stdout).lower())
            self.assertIn("BASELINE_MARKER_V214", (lib_dir / "vpn-ctl.sh").read_text(encoding="utf-8"))

    def test_w42_sleep_and_nm_roaming_hooks_preserve_pinned_node_state_and_set_bridge_rp_filter(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            etc_dir = base / "etc"
            state_dir = base / "state"
            run_dir = base / "run"
            mock_bin = base / "bin"
            for d in (etc_dir, state_dir, run_dir, mock_bin):
                d.mkdir()

            sysctl_log = base / "sysctl.log"
            ipt_log = base / "ipt.log"

            def write_mock(name: str, body: str) -> None:
                p = mock_bin / name
                p.write_text("#!/usr/bin/env bash\n" + body + "\n", encoding="utf-8")
                os.chmod(p, 0o755)

            write_mock("sysctl", f'printf "%s\\n" "$*" >> "{sysctl_log}"')
            write_mock("iptables-nft", f'printf "%s\\n" "$*" >> "{ipt_log}"')
            write_mock("ip6tables-nft", "exit 0")
            write_mock("pgrep", "echo 4242")
            write_mock("systemctl", "exit 0")
            write_mock("resolvectl", "exit 0")
            write_mock("curl", 'printf "204"; exit 0')
            write_mock(
                "ip",
                'if [[ "$*" == *"addr show"* ]]; then echo "4: br-99887766: <BROADCAST,UP> inet 172.20.0.1/16 scope global br-99887766"; '
                'elif [[ "$*" == *"link show sing-tun"* ]]; then echo "5: sing-tun: <POINTOPOINT,UP> mtu 1280"; exit 0; '
                'else exit 0; fi',
            )

            (run_dir / "mode").write_text("strict\n", encoding="utf-8")
            (run_dir / "state").write_text("UP\n", encoding="utf-8")
            (run_dir / "selected_node").write_text("Pinned-DE-01\n", encoding="utf-8")
            (state_dir / "selected_node").write_text("Pinned-DE-01\n", encoding="utf-8")

            env = os.environ.copy()
            env.update(
                {
                    "VPN_CTL_ALLOW_NONROOT_TEST": "1",
                    "VPN_INIT_BACKEND": "systemd",
                    "VPN_DNS_BACKEND": "nat-redirect",
                    "VPN_IPTABLES_BIN": str(mock_bin / "iptables-nft"),
                    "VPN_IP6TABLES_BIN": str(mock_bin / "ip6tables-nft"),
                    "VPN_CTL_BIN": str(ROOT / "lib" / "vpn-ctl.sh"),
                    "HOST_VPN_ETC_DIR": str(etc_dir),
                    "HOST_VPN_STATE_DIR": str(state_dir),
                    "HOST_VPN_RUN_DIR": str(run_dir),
                    "HOST_VPN_ENV_FILE": str(etc_dir / "missing.env"),
                    "PATH": f"{mock_bin}:{env.get('PATH', '')}",
                }
            )

            nm_hook = str(ROOT / "hooks" / "90-devinfra-vpn")
            sleep_hook = str(ROOT / "hooks" / "devinfra-vpn-sleep")

            # 1. Ignoring lo and sing-tun
            r_lo = subprocess.run(["bash", nm_hook, "lo", "up"], env=env, capture_output=True, text=True)
            self.assertEqual(r_lo.returncode, 0)
            self.assertFalse(ipt_log.exists())

            # 2. New Docker bridge 'br-99887766 up' re-arms DEVINFRA_FWD + rp_filter=2 on bridge/default/all/sing-tun
            #    while preserving state='UP' and selected_node='Pinned-DE-01'!
            r_br = subprocess.run(["bash", nm_hook, "br-99887766", "up"], env=env, capture_output=True, text=True)
            self.assertEqual(r_br.returncode, 0, r_br.stderr + r_br.stdout)
            self.assertEqual((run_dir / "state").read_text(encoding="utf-8").strip(), "UP")
            self.assertEqual((state_dir / "selected_node").read_text(encoding="utf-8").strip(), "Pinned-DE-01")

            sys_txt = sysctl_log.read_text(encoding="utf-8") if sysctl_log.exists() else ""
            self.assertIn("net.ipv4.conf.all.rp_filter=2", sys_txt)
            self.assertIn("net.ipv4.conf.default.rp_filter=2", sys_txt)
            self.assertIn("net.ipv4.conf.sing-tun.rp_filter=2", sys_txt)
            self.assertIn("net.ipv4.conf.br-99887766.rp_filter=2", sys_txt)

            # 3. Sleep hook: 'pre' is a no-op; 'post' recovers tunnel & firewall while preserving selected_node
            ipt_log.unlink(missing_ok=True)
            r_pre = subprocess.run(["bash", sleep_hook, "pre"], env=env, capture_output=True, text=True)
            self.assertEqual(r_pre.returncode, 0)
            self.assertFalse(ipt_log.exists())

            r_post = subprocess.run(["bash", sleep_hook, "post"], env=env, capture_output=True, text=True)
            self.assertEqual(r_post.returncode, 0, r_post.stderr + r_post.stdout)
            self.assertTrue(ipt_log.exists(), "Expected sleep 'post' hook to re-arm DEVINFRA_* rules via vpn-ctl restart")
            self.assertEqual((state_dir / "selected_node").read_text(encoding="utf-8").strip(), "Pinned-DE-01")

            # 4. In DIRECT mode, both hooks are strict no-ops
            (run_dir / "mode").write_text("direct\n", encoding="utf-8")
            ipt_log.unlink(missing_ok=True)
            subprocess.run(["bash", nm_hook, "wlan0", "dhcp4-change"], env=env, check=True)
            subprocess.run(["bash", sleep_hook, "post"], env=env, check=True)
            self.assertFalse(ipt_log.exists())

    def test_w42_automatic_cache_db_size_rotation_and_diag_bundle_pruning(self):
        from ubuntu_vpn import builder

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            state_dir = base / "state"
            log_dir = base / "log"
            diag_dir = log_dir / "diag"
            state_dir.mkdir()
            diag_dir.mkdir(parents=True)

            # 1. Oversized cache.db (> 1024 bytes) + cache.db-wal -> rotated cleanly
            cache_db = state_dir / "cache.db"
            cache_wal = state_dir / "cache.db-wal"
            cache_db.write_bytes(b"x" * 2048)
            cache_wal.write_bytes(b"y" * 512)

            for i in range(14):
                bdir = diag_dir / f"diag-20260101-0000{i:02d}"
                bdir.mkdir()
                (bdir / "diag-report.txt").write_text("redacted\n", encoding="utf-8")

            res = builder.rotate_caches_if_needed(
                state_dir=str(state_dir),
                log_dir=str(log_dir),
                max_cache_bytes=1024,
                keep_diag=10,
            )
            self.assertTrue(res["cache_db_rotated"])
            self.assertFalse(cache_db.exists())
            self.assertFalse(cache_wal.exists())
            self.assertEqual(res["diag_removed"], 4)
            remaining = sorted(p.name for p in diag_dir.iterdir() if p.is_dir() and p.name.startswith("diag-"))
            self.assertEqual(len(remaining), 10)
            self.assertEqual(remaining[0], "diag-20260101-000004")

            # 2. Small cache.db (<= 1024 bytes) is preserved untouched
            cache_db.write_bytes(b"z" * 512)
            res2 = builder.rotate_caches_if_needed(
                state_dir=str(state_dir),
                log_dir=str(log_dir),
                max_cache_bytes=1024,
                keep_diag=10,
            )
            self.assertFalse(res2["cache_db_rotated"])
            self.assertTrue(cache_db.exists())

    def test_w43_benchmark_1000_nodes_across_two_subscriptions_under_250ms(self):
        import base64
        from ubuntu_vpn import parsers, sources

        # Build 2 realistic 500-entry subscriptions (1000 total entries):
        # - Source 1 ('happ'): 500 mixed VLESS Reality / Trojan / Duplicate / Filtered / Adversarial URIs
        # - Source 2 ('neko'): base64-encoded 500 mixed VLESS / Hysteria2 / SS / VMess / TUIC / WireGuard URIs
        #   including 50 cross-source tag collisions ('Shared-DE-00'..49) to exercise disambiguation & node_id.
        happ_lines = []
        for i in range(500):
            if i % 50 == 49:
                # Duplicate of previous server (tests deduplication)
                prev = i - 1
                happ_lines.append(
                    f"vless://11111111-1111-4111-8111-{prev:012d}@h{prev}.edge.example.com:443"
                    f"?encryption=none&security=reality&sni=www.cloudflare.com&fp=chrome"
                    f"&pbk=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE&sid=0123456789abcdef#Happ-Node-{prev:03d}"
                )
            elif i % 100 == 98:
                # Excluded maintenance node (tests node_exclude filter)
                happ_lines.append(
                    f"trojan://pw{i}@maint{i}.edge.example.com:443?security=tls&sni=maint.example.com#MAINT-Expired-{i}"
                )
            elif i < 50:
                happ_lines.append(
                    f"vless://11111111-1111-4111-8111-{i:012d}@h{i}.edge.example.com:443"
                    f"?encryption=none&security=reality&sni=www.cloudflare.com&fp=chrome"
                    f"&pbk=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE&sid=0123456789abcdef#Shared-DE-{i:02d}"
                )
            else:
                happ_lines.append(
                    f"vless://11111111-1111-4111-8111-{i:012d}@h{i}.edge.example.com:443"
                    f"?encryption=none&security=reality&sni=www.cloudflare.com&fp=chrome"
                    f"&pbk=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE&sid=0123456789abcdef#Happ-Node-{i:03d}"
                )
        happ_blob = ("\n".join(happ_lines) + "\n").encode("utf-8")

        neko_lines = []
        ss_cred = base64.urlsafe_b64encode(b"aes-256-gcm:benchpass").decode("ascii").rstrip("=")
        for i in range(500):
            tag = f"Shared-DE-{i:02d}" if i < 50 else f"Neko-Node-{i:03d}"
            mod4 = i % 4
            if mod4 == 0:
                neko_lines.append(
                    f"vless://22222222-2222-4222-8222-{i:012d}@n{i}.neko.example.net:443"
                    f"?encryption=none&security=tls&sni=n{i}.neko.example.net&type=ws&path=/ws#{tag}"
                )
            elif mod4 == 1:
                neko_lines.append(
                    f"hysteria2://hy2pass{i}@n{i}.neko.example.net:8443?sni=n{i}.neko.example.net#{tag}"
                )
            elif mod4 == 2:
                neko_lines.append(
                    f"trojan://trpass{i}@n{i}.neko.example.net:443?security=tls&sni=n{i}.neko.example.net#{tag}"
                )
            else:
                neko_lines.append(f"ss://{ss_cred}@n{i}.neko.example.net:{8000 + i}#{tag}")
        neko_blob = base64.b64encode(("\n".join(neko_lines) + "\n").encode("utf-8"))

        # Warm module imports once, then benchmark full parse + dedup + filter + disambiguate + node_id (< 250 ms SLO)
        parsers.parse_subscription_payload(b"vless://11111111-1111-4111-8111-000000000001@w.example.com:443?security=tls&sni=w.example.com#W\n")

        t0_wall = time.perf_counter()
        t0_cpu = time.process_time()
        nodes_h, stats_h, _, _ = parsers.parse_subscription_payload(
            happ_blob,
            allow_insecure=False,
            node_exclude="MAINT-Expired",
            max_nodes=0,
            allow_pinned_tls_compat=True,
        )
        for n in nodes_h:
            n["source"] = "happ"

        nodes_n, stats_n, _, _ = parsers.parse_subscription_payload(
            neko_blob,
            allow_insecure=False,
            node_exclude="MAINT-Expired",
            max_nodes=0,
            allow_pinned_tls_compat=False,
        )
        for n in nodes_n:
            n["source"] = "neko"

        merged = sources.disambiguate_merged_node_tags(nodes_h + nodes_n, multi_source=True)
        cpu_ms = (time.process_time() - t0_cpu) * 1000.0
        elapsed_ms = (time.perf_counter() - t0_wall) * 1000.0

        self.assertEqual(stats_h["total_uris"] + stats_n["total_uris"], 1000)
        self.assertEqual(stats_h["skipped_duplicate"], 5)
        self.assertEqual(stats_h["skipped_filtered"], 5)
        self.assertEqual(len(merged), 990)
        self.assertEqual(len({n["tag"] for n in merged}), 990)
        self.assertEqual(len({n["node_id"] for n in merged}), 990)
        print(f"[bench] 1000-node 2-sub parse+dedup+filter+node_id: cpu={cpu_ms:.2f} ms wall={elapsed_ms:.2f} ms (< 250.00 ms SLO)")
        self.assertLess(
            cpu_ms,
            250.0,
            f"1000-node multi-subscription CPU benchmark exceeded 250ms SLO: {cpu_ms:.2f}ms",
        )
        try:
            if os.getloadavg()[0] <= 2.0:
                self.assertLess(elapsed_ms, 250.0)
        except OSError:
            self.assertLess(elapsed_ms, 250.0)

    def test_w43_verify_all_gate_script_enforces_all_v3_red_lines(self):
        verify_src = (ROOT / "scripts" / "verify-all.sh").read_text(encoding="utf-8")
        for required_check in (
            "CRLF",
            "bash -n",
            "stdlib_module_names",
            "VPN_AUTO_FAILOVER",
            "VPN_SINGLE_NODE_MODE",
            "VPN_ALLOW_INSECURE",
            "source_sends_hwid_initially",
            "unittest discover -s tests",
            "sing-box",
            'ruff check --config "${ROOT_DIR}/ruff.toml"',
        ):
            self.assertIn(required_check, verify_src, f"Missing gate check '{required_check}' in scripts/verify-all.sh")

    def test_ci_ruff_config_and_ast_lint_cleanliness(self):
        import ast
        import re

        ruff_cfg = ROOT / "ruff.toml"
        self.assertTrue(ruff_cfg.is_file(), "Missing ruff.toml at repository root")
        ruff_txt = ruff_cfg.read_text(encoding="utf-8")
        self.assertIn('select = ["E4", "E7", "E9", "F"]', ruff_txt)

        issues: list[str] = []
        for base in ("lib", "tests"):
            for p in sorted((ROOT / base).rglob("*.py")):
                src = p.read_text(encoding="utf-8")
                tree = ast.parse(src, filename=str(p))
                rel = str(p.relative_to(ROOT))
                fmt_specs = {
                    id(n.format_spec)
                    for n in ast.walk(tree)
                    if isinstance(n, ast.FormattedValue) and n.format_spec is not None
                }

                used_names: set[str] = set()
                for n in ast.walk(tree):
                    if isinstance(n, ast.Import) and len(n.names) > 1:
                        issues.append(f"{rel}:{n.lineno} E401")
                    elif isinstance(n, ast.ExceptHandler) and n.type is None:
                        issues.append(f"{rel}:{n.lineno} E722")
                    elif isinstance(n, (ast.Assign, ast.AnnAssign)) and isinstance(getattr(n, "value", None), ast.Lambda):
                        issues.append(f"{rel}:{n.lineno} E731")
                    elif isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store) and n.id in {"l", "O", "I"}:
                        issues.append(f"{rel}:{n.lineno} E741")
                    elif isinstance(n, ast.JoinedStr) and id(n) not in fmt_specs:
                        if not any(isinstance(v, ast.FormattedValue) for v in n.values):
                            issues.append(f"{rel}:{n.lineno} F541")
                    if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load):
                        used_names.add(n.id)
                    elif isinstance(n, ast.Constant) and isinstance(n.value, str):
                        for ident in re.findall(r"\b[A-Za-z_][A-Za-z0-9_]*\b", n.value):
                            used_names.add(ident)

                if p.name != "__init__.py":
                    for stmt in tree.body:
                        if isinstance(stmt, ast.Import):
                            for a in stmt.names:
                                bound = a.asname or a.name.split(".")[0]
                                if bound not in used_names:
                                    issues.append(f"{rel}:{stmt.lineno} F401 '{bound}'")
                                if "." in a.name and not a.asname and src.count(a.name) <= 1:
                                    issues.append(f"{rel}:{stmt.lineno} F401 '{a.name}'")
                        elif isinstance(stmt, ast.ImportFrom) and stmt.module != "__future__":
                            for a in stmt.names:
                                if a.name != "*":
                                    bound = a.asname or a.name
                                    if bound not in used_names:
                                        issues.append(f"{rel}:{stmt.lineno} F401 '{bound}'")

        self.assertEqual(issues, [], "Python Ruff E4/E7/E9/F lint issues detected:\n" + "\n".join(issues))


if __name__ == "__main__":
    unittest.main()
