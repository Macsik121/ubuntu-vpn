import importlib
import importlib.util
import os
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / "lib") not in sys.path:
    sys.path.insert(0, str(ROOT / "lib"))


def load_shim():
    spec = importlib.util.spec_from_file_location(
        "host_vpn_sub_updater_shim", ROOT / "lib" / "vpn-sub-updater.py"
    )
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


class TestWave1StranglerFigModularization(unittest.TestCase):
    def test_all_required_ubuntu_vpn_submodules_exist_and_import_cleanly(self):
        required_modules = (
            "ubuntu_vpn",
            "ubuntu_vpn.locking",
            "ubuntu_vpn.config",
            "ubuntu_vpn.redaction",
            "ubuntu_vpn.fetcher",
            "ubuntu_vpn.parsers",
            "ubuntu_vpn.parsers.uris",
            "ubuntu_vpn.parsers.xray_json",
            "ubuntu_vpn.parsers.singbox_json",
            "ubuntu_vpn.builder",
            "ubuntu_vpn.prober",
            "ubuntu_vpn.reputation",
            "ubuntu_vpn.catalog",
            "ubuntu_vpn.cli",
        )
        for mod_name in required_modules:
            with self.subTest(module=mod_name):
                imported = importlib.import_module(mod_name)
                self.assertIsNotNone(imported)

    def test_vpn_sub_updater_is_slim_compatible_shim_and_cli_runs(self):
        shim_path = ROOT / "lib" / "vpn-sub-updater.py"
        self.assertTrue(shim_path.is_file())
        self.assertTrue(os.access(shim_path, os.X_OK))
        line_count = len(shim_path.read_text(encoding="utf-8").splitlines())
        self.assertLess(
            line_count,
            260,
            f"Expected lib/vpn-sub-updater.py to be a slim shim (<260 lines), got {line_count}",
        )

        # Both shim CLI and `python3 -m ubuntu_vpn.cli` must run cleanly
        r_shim = subprocess.run(
            [sys.executable, str(shim_path), "--help"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(r_shim.returncode, 0, r_shim.stderr)
        self.assertIn("--once", r_shim.stdout)

        env = os.environ.copy()
        env["PYTHONPATH"] = str(ROOT / "lib")
        r_pkg = subprocess.run(
            [sys.executable, "-m", "ubuntu_vpn.cli", "--help"],
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(r_pkg.returncode, 0, r_pkg.stderr)
        self.assertIn("--once", r_pkg.stdout)

    def test_shim_propagates_mock_patch_into_submodules_and_restores(self):
        shim = load_shim()
        cfg_mod = importlib.import_module("ubuntu_vpn.config")
        fet_mod = importlib.import_module("ubuntu_vpn.fetcher")

        orig_state = cfg_mod.STATE_DIR
        orig_fetch = fet_mod.fetch_subscription_bytes

        def sentinel_fn(*_a, **_kw):
            return b"sentinel"

        with (
            mock.patch.object(shim, "STATE_DIR", "/tmp/custom-shim-state"),
            mock.patch.object(shim, "fetch_subscription_bytes", sentinel_fn),
        ):
            self.assertEqual(cfg_mod.STATE_DIR, "/tmp/custom-shim-state")
            self.assertIs(fet_mod.fetch_subscription_bytes, sentinel_fn)

        self.assertEqual(cfg_mod.STATE_DIR, orig_state)
        self.assertIs(fet_mod.fetch_subscription_bytes, orig_fetch)


if __name__ == "__main__":
    unittest.main()
