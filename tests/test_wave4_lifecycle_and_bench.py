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
            t0 = time.monotonic()
            r_ok = subprocess.run(
                ["bash", str(ROOT / "install.sh"), "--no-enable"],
                env=env,
                capture_output=True,
                text=True,
            )
            dt = time.monotonic() - t0
            self.assertEqual(r_ok.returncode, 0, r_ok.stderr + r_ok.stdout)
            self.assertNotIn("CURL_CALLED_UNEXPECTEDLY", r_ok.stderr)
            self.assertIn("SHA256", r_ok.stdout)
            self.assertLess(dt, 5.0)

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


if __name__ == "__main__":
    unittest.main()
