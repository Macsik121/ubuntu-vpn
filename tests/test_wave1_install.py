import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


class TestWave1PackageStagingInstall(unittest.TestCase):
    def test_dry_run_mentions_ubuntu_vpn_package(self):
        r_inst = subprocess.run(
            ["bash", str(ROOT / "install.sh"), "--dry-run"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(r_inst.returncode, 0, r_inst.stderr + r_inst.stdout)
        self.assertIn("ubuntu_vpn", r_inst.stdout)

        r_un = subprocess.run(
            ["bash", str(ROOT / "uninstall.sh"), "--dry-run", "--purge"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(r_un.returncode, 0, r_un.stderr + r_un.stdout)
        self.assertIn("ubuntu_vpn", r_un.stdout)

    def test_staging_install_cleans_stale_modules_preserves_vpn_env_and_uninstalls(self):
        with tempfile.TemporaryDirectory() as tmp:
            stage = Path(tmp)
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

            for d in (etc_dir, lib_dir, bin_dir, nm_dir, sleep_dir.parent, polkit_dir.parent):
                d.mkdir(parents=True, exist_ok=True)

            # Seed existing 0600 user vpn.env (must NOT be overwritten on upgrade!)
            user_env = etc_dir / "vpn.env"
            user_env.write_text("VPN_SUBSCRIPTION_URL=https://keep-me.example.com/sub/123\n", encoding="utf-8")
            os.chmod(user_env, 0o600)

            # Seed stale module and stale __pycache__ from a simulated previous version
            stale_pkg = lib_dir / "ubuntu_vpn"
            stale_cache = stale_pkg / "__pycache__"
            stale_cache.mkdir(parents=True)
            stale_py = stale_pkg / "obsolete_old_module.py"
            stale_pyc = stale_cache / "obsolete_old_module.cpython-310.pyc"
            stale_py.write_text("# stale\n", encoding="utf-8")
            stale_pyc.write_bytes(b"\x00\x01\x02")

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

            # 0. OPS-09: --skip-singbox-download MUST fail closed on an unverified dummy sing-box binary
            sb_dst = lib_dir / "sing-box"
            sb_dst.write_text("#!/usr/bin/env bash\necho 'sing-box version 1.12.8'\n", encoding="utf-8")
            os.chmod(sb_dst, 0o755)
            r_bad_sb = subprocess.run(
                ["bash", str(ROOT / "install.sh"), "--no-enable", "--skip-singbox-download"],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(r_bad_sb.returncode, 0, "Unverified dummy sing-box must fail SHA256 check")
            self.assertIn("SHA256", r_bad_sb.stderr + r_bad_sb.stdout)

            # Re-seed real SHA256-verified sing-box binary for the offline upgrade-cleanup path
            env_sb = os.environ.get("SING_BOX_BIN", "")
            sb_src = Path(env_sb) if env_sb and Path(env_sb).is_file() else (ROOT / ".tools" / "sing-box")
            if not sb_src.is_file():
                self.skipTest("Pinned sing-box binary not present for offline SHA256-verified install test")
            shutil.copy2(sb_src, sb_dst)
            os.chmod(sb_dst, 0o755)
            # Re-seed stale files in case rollback restored/cleaned lib_dir
            stale_cache.mkdir(parents=True, exist_ok=True)
            stale_py.write_text("# stale\n", encoding="utf-8")
            stale_pyc.write_bytes(b"\x00\x01\x02")

            res = subprocess.run(
                ["bash", str(ROOT / "install.sh"), "--no-enable", "--skip-singbox-download"],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)

            # 1. Stale files cleaned
            self.assertFalse(stale_py.exists(), "Stale .py module was not cleaned during upgrade")
            self.assertFalse(stale_pyc.exists(), "Stale __pycache__ was not cleaned during upgrade")

            # 2. Every source .py file in lib/ubuntu_vpn/ installed into staged lib_dir/ubuntu_vpn/
            src_rel_files = sorted(
                p.relative_to(ROOT / "lib" / "ubuntu_vpn")
                for p in (ROOT / "lib" / "ubuntu_vpn").rglob("*.py")
                if "__pycache__" not in p.parts
            )
            self.assertGreaterEqual(len(src_rel_files), 13)
            for rel in src_rel_files:
                installed_p = lib_dir / "ubuntu_vpn" / rel
                self.assertTrue(installed_p.is_file(), f"Missing installed module: {installed_p}")

            # 3. Existing vpn.env preserved with 0600 permissions
            self.assertIn("keep-me.example.com", user_env.read_text(encoding="utf-8"))
            self.assertEqual(stat.S_IMODE(user_env.stat().st_mode), 0o600)

            # 4. Installed shim & ctl symlink work directly from the staged directory
            r_shim = subprocess.run(
                [sys.executable, str(lib_dir / "vpn-sub-updater.py"), "--help"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(r_shim.returncode, 0, r_shim.stderr)
            self.assertTrue((bin_dir / "vpn-ctl").is_symlink())
            self.assertTrue((bin_dir / "vpn-diag").is_symlink())

            # 5. Uninstall without --purge removes lib_dir/ubuntu_vpn & symlinks but preserves vpn.env
            env_un = env.copy()
            env_un["VPN_CTL_ALLOW_NONROOT_TEST"] = "1"
            r_un1 = subprocess.run(
                ["bash", str(ROOT / "uninstall.sh")],
                env=env_un,
                capture_output=True,
                text=True,
            )
            self.assertEqual(r_un1.returncode, 0, r_un1.stderr + r_un1.stdout)
            self.assertFalse(lib_dir.exists())
            self.assertFalse((bin_dir / "vpn-ctl").exists())
            self.assertTrue(user_env.is_file())

            # 6. Uninstall --purge deletes etc_dir, state_dir, log_dir
            r_un2 = subprocess.run(
                ["bash", str(ROOT / "uninstall.sh"), "--purge"],
                env=env_un,
                capture_output=True,
                text=True,
            )
            self.assertEqual(r_un2.returncode, 0, r_un2.stderr + r_un2.stdout)
            self.assertFalse(etc_dir.exists())
            self.assertFalse(state_dir.exists())


if __name__ == "__main__":
    unittest.main()
