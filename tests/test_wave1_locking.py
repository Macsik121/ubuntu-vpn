import concurrent.futures
import json
import multiprocessing
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / "lib") not in sys.path:
    sys.path.insert(0, str(ROOT / "lib"))


def _worker_hold_ctl_lock(run_dir: str, hold_sec: float, log_file: str, wid: str) -> None:
    from ubuntu_vpn.locking import acquire_ctl_lock

    with acquire_ctl_lock(run_dir=run_dir, timeout=15.0):
        with open(log_file, "a", encoding="utf-8") as f:
            f.write(f"enter:{wid}:{time.monotonic():.4f}\n")
        time.sleep(hold_sec)
        with open(log_file, "a", encoding="utf-8") as f:
            f.write(f"exit:{wid}:{time.monotonic():.4f}\n")


def _worker_hold_ctl_lock_until_event(run_dir: str, ready_ev, release_ev) -> None:
    from ubuntu_vpn.locking import acquire_ctl_lock

    with acquire_ctl_lock(run_dir=run_dir, timeout=15.0):
        ready_ev.set()
        release_ev.wait(timeout=15.0)


def _worker_update_metrics(run_dir: str, state_dir: str, worker_idx: int, count: int) -> None:
    from ubuntu_vpn.locking import acquire_metrics_lock

    metrics_file = Path(state_dir) / "nodes.metrics.json"
    for i in range(count):
        with acquire_metrics_lock(run_dir=run_dir, timeout=5.0):
            if metrics_file.is_file():
                data = json.loads(metrics_file.read_text(encoding="utf-8"))
            else:
                data = {"nodes": {}}
            data["nodes"][f"w{worker_idx}-n{i}"] = {"latency_ms": 10 + i, "reachable": True}
            tmp = metrics_file.with_name(f"nodes.metrics.json.tmp.{os.getpid()}")
            tmp.write_text(json.dumps(data), encoding="utf-8")
            os.replace(tmp, metrics_file)


class TestWave1LockingAndBatchBootstrap(unittest.TestCase):
    def test_ctl_lock_interprocess_mutual_exclusion_timeout_and_ancestor_reentrancy(self):
        from ubuntu_vpn.locking import LockTimeoutError, acquire_ctl_lock

        with tempfile.TemporaryDirectory() as tmp:
            log_file = Path(tmp) / "events.log"
            p1 = multiprocessing.Process(
                target=_worker_hold_ctl_lock, args=(tmp, 0.25, str(log_file), "p1")
            )
            p2 = multiprocessing.Process(
                target=_worker_hold_ctl_lock, args=(tmp, 0.05, str(log_file), "p2")
            )
            p1.start()
            time.sleep(0.05)
            p2.start()
            p1.join(timeout=15)
            p2.join(timeout=15)
            self.assertEqual(p1.exitcode, 0)
            self.assertEqual(p2.exitcode, 0)

            events = [ln.split(":")[0] + ":" + ln.split(":")[1] for ln in log_file.read_text().splitlines()]
            # Strictly serialized: enter X -> exit X -> enter Y -> exit Y (zero overlap)
            self.assertEqual(events[0].split(":")[0], "enter")
            first_id = events[0].split(":")[1]
            self.assertEqual(events[1], f"exit:{first_id}")
            self.assertEqual(events[2].split(":")[0], "enter")
            second_id = events[2].split(":")[1]
            self.assertEqual(events[3], f"exit:{second_id}")

            # Timeout check while another process deterministically holds ctl.lock
            ready_ev = multiprocessing.Event()
            release_ev = multiprocessing.Event()
            holder = multiprocessing.Process(
                target=_worker_hold_ctl_lock_until_event, args=(tmp, ready_ev, release_ev)
            )
            holder.start()
            try:
                self.assertTrue(ready_ev.wait(timeout=15.0), "Holder child failed to acquire ctl.lock in time")
                with self.assertRaises(LockTimeoutError):
                    with acquire_ctl_lock(run_dir=tmp, timeout=0.1):
                        pass
            finally:
                release_ev.set()
                holder.join(timeout=15)

            # Ancestor re-entrancy: direct child subprocess inherits VPN_CTL_LOCK_OWNER and does not deadlock
            with acquire_ctl_lock(run_dir=tmp, timeout=2.0):
                self.assertIn("VPN_CTL_LOCK_OWNER", os.environ)
                child = subprocess.run(
                    [
                        sys.executable,
                        "-c",
                        (
                            "import sys\nsys.path.insert(0, %r)\n"
                            "from ubuntu_vpn.locking import acquire_ctl_lock\n"
                            "with acquire_ctl_lock(run_dir=%r, timeout=0.5):\n"
                            "    print('REENTRANT_OK')\n"
                        )
                        % (str(ROOT / "lib"), tmp),
                    ],
                    env=os.environ.copy(),
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(child.returncode, 0, child.stderr)
                self.assertIn("REENTRANT_OK", child.stdout)
            self.assertNotIn("VPN_CTL_LOCK_OWNER", os.environ)

    def test_metrics_lock_prevents_lost_updates_under_multiprocess_contention(self):
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp) / "run"
            state_dir = Path(tmp) / "state"
            run_dir.mkdir()
            state_dir.mkdir()

            procs = [
                multiprocessing.Process(
                    target=_worker_update_metrics, args=(str(run_dir), str(state_dir), w, 15)
                )
                for w in range(4)
            ]
            for p in procs:
                p.start()
            for p in procs:
                p.join(timeout=10)
                self.assertEqual(p.exitcode, 0)

            saved = json.loads((state_dir / "nodes.metrics.json").read_text(encoding="utf-8"))
            self.assertEqual(len(saved["nodes"]), 60)

    def test_batch_bootstrap_allow_multiple_hosts_and_single_revoke_in_finally(self):
        from ubuntu_vpn.locking import bootstrap_hosts_window

        calls = []

        def fake_runner(action: str, *hosts: str) -> None:
            calls.append((action, hosts))

        # Parallel workers running inside single bootstrap window; even when one raises,
        # bootstrap-allow is called ONCE with deduplicated hosts and bootstrap-revoke ONCE in finally.
        with self.assertRaises(RuntimeError):
            with bootstrap_hosts_window(
                ["Happ.Example.com", "neko.example.net", "happ.example.com", ""],
                runner=fake_runner,
            ) as armed_hosts:
                self.assertEqual(armed_hosts, ("happ.example.com", "neko.example.net"))
                with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                    f1 = pool.submit(lambda: time.sleep(0.05) or "ok")
                    f2 = pool.submit(lambda: (_ for _ in ()).throw(RuntimeError("boom")))
                    f1.result()
                    f2.result()

        self.assertEqual(
            calls,
            [
                ("bootstrap-allow", ("happ.example.com", "neko.example.net")),
                ("bootstrap-revoke", ()),
            ],
        )

        # Also test vpn-ctl.sh cmd_bootstrap_allow accepting multiple hosts in one invocation
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            mock_bin = base / "bin"
            run_dir = base / "run"
            mock_bin.mkdir()
            run_dir.mkdir()
            ipt_log = base / "ipt.log"

            fake_ipt = mock_bin / "iptables-nft"
            fake_ipt.write_text(
                "#!/usr/bin/env bash\n"
                f'echo "$*" >> "{ipt_log}"\n'
                "exit 0\n",
                encoding="utf-8",
            )
            os.chmod(fake_ipt, 0o755)

            fake_getent = mock_bin / "getent"
            fake_getent.write_text(
                "#!/usr/bin/env bash\n"
                'if [[ "$2" == "sub1.example.com" ]]; then echo "93.184.216.34 STREAM sub1.example.com"; '
                'elif [[ "$2" == "sub2.example.net" ]]; then echo "93.184.216.35 STREAM sub2.example.net"; fi\n',
                encoding="utf-8",
            )
            os.chmod(fake_getent, 0o755)

            # V3-NEW-06: intercept `ctl.py resolve-marked` so test never sends real UDP DNS to 1.1.1.1/8.8.8.8
            fake_py = mock_bin / "python3"
            fake_py.write_text(
                "#!/usr/bin/env bash\n"
                'if [[ "$*" == *"resolve-marked"* ]]; then\n'
                '  if [[ "$*" == *"sub1.example.com"* ]]; then echo "93.184.216.34"; exit 0; fi\n'
                '  if [[ "$*" == *"sub2.example.net"* ]]; then echo "93.184.216.35"; exit 0; fi\n'
                '  exit 0\n'
                'fi\n'
                f'exec "{sys.executable}" "$@"\n',
                encoding="utf-8",
            )
            os.chmod(fake_py, 0o755)

            env = os.environ.copy()
            env.update(
                {
                    "VPN_CTL_ALLOW_NONROOT_TEST": "1",
                    "HOST_VPN_RUN_DIR": str(run_dir),
                    "VPN_IPTABLES_BIN": str(fake_ipt),
                    "PATH": f"{mock_bin}:{env.get('PATH', '')}",
                }
            )
            res = subprocess.run(
                [
                    "bash",
                    str(ROOT / "lib" / "vpn-ctl.sh"),
                    "bootstrap-allow",
                    "sub1.example.com",
                    "sub2.example.net",
                ],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
            logged_rules = ipt_log.read_text(encoding="utf-8")
            # HOSTVPN_BS flushed only once (plus probe chain) and rules added for BOTH hosts!
            self.assertEqual(logged_rules.count("-t filter -F HOSTVPN_BS"), 1)
            self.assertIn("-A HOSTVPN_BS", logged_rules)
            self.assertIn("sub1.example.com", res.stdout)
            self.assertIn("sub2.example.net", res.stdout)

    def test_resolve_lock_dir_fallback_on_eacces_and_rejects_symlink(self):
        from unittest import mock
        from ubuntu_vpn.locking import UnsafeLockDirError, _resolve_lock_dir

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            target_dir = base / "real_target"
            target_dir.mkdir()
            sym_dir = base / "symlink_run_dir"
            sym_dir.symlink_to(target_dir)

            # Symlinked run_dir MUST still fail closed with UnsafeLockDirError (subclass of PermissionError)
            with self.assertRaises(UnsafeLockDirError):
                _resolve_lock_dir(str(sym_dir))
            with self.assertRaises(PermissionError):
                _resolve_lock_dir(str(sym_dir))

            # Unprivileged PermissionError(EACCES) from os.makedirs MUST fall back to user-owned lock dir
            fake_tmp = base / "fallback_tmp"
            fake_tmp.mkdir()
            missing_root_dir = "/nonexistent_root_owned/host-vpn"
            real_makedirs = os.makedirs

            def fake_makedirs(path, mode=0o777, exist_ok=False):
                if path == missing_root_dir:
                    raise PermissionError(13, "Permission denied", path)
                return real_makedirs(path, mode=mode, exist_ok=exist_ok)

            with (
                mock.patch("ubuntu_vpn.locking.os.makedirs", side_effect=fake_makedirs),
                mock.patch("ubuntu_vpn.locking.tempfile.gettempdir", return_value=str(fake_tmp)),
            ):
                resolved = _resolve_lock_dir(missing_root_dir)
                expected = str(fake_tmp / f"host-vpn-locks-{os.geteuid()}")
                self.assertEqual(resolved, expected)
                self.assertTrue(Path(resolved).is_dir())
                self.assertEqual(os.stat(resolved).st_mode & 0o777, 0o700)


if __name__ == "__main__":
    unittest.main()
