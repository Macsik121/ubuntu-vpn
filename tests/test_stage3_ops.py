import configparser
import os
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SINGBOX = ROOT / ".tools" / "sing-box"
FALLBACK_SINGBOX = Path("/home/dev/Downloads/ubuntu-vpn/.tools/sing-box")

OPENRC_SERVICES = (
    "devinfra-vpn-killswitch",
    "devinfra-sing-box",
    "devinfra-vpn-watchdog",
    "devinfra-vpn-status",
    "devinfra-vpn",
)
RUNIT_SERVICES = (
    "devinfra-sing-box",
    "devinfra-vpn-watchdog",
    "devinfra-vpn-status",
)
DEFAULT_PATHS = (
    "/usr/local/lib/devinfra-vpn",
    "/usr/local/bin",
    "/etc/devinfra-vpn",
    "/var/lib/devinfra-vpn",
    "/run/devinfra-vpn",
    "/var/log/devinfra-vpn",
)


def _find_singbox() -> Path | None:
    env_bin = os.environ.get("SING_BOX_BIN", "").strip()
    for cand in (Path(env_bin) if env_bin else None, DEFAULT_SINGBOX, FALLBACK_SINGBOX):
        if cand is not None and cand.is_file():
            return cand
    return None


def _write_exec(path: Path, body: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body, encoding="utf-8", newline="\n")
    os.chmod(path, 0o755)


def _make_logger_stub(mock_bin: Path, name: str, log_file: Path, body: str = "") -> None:
    script = (
        "#!/usr/bin/env bash\n"
        f"printf '%s|%s\\n' '{name}' \"$*\" >> '{log_file}'\n"
        f"{body}\n"
        "exit 0\n"
    )
    _write_exec(mock_bin / name, script)


def _make_stage_dirs(stage: Path) -> dict[str, Path]:
    dirs = {
        "etc": stage / "etc",
        "lib": stage / "lib",
        "bin": stage / "bin",
        "state": stage / "state",
        "run": stage / "run",
        "log": stage / "log",
        "systemd": stage / "systemd",
        "openrc": stage / "openrc",
        "runit": stage / "runit-sv-defs",
        "runit_sv": stage / "runit-service",
        "runit_boot": stage / "runit-boot",
        "supervisor": stage / "supervisor",
        "polkit": stage / "polkit" / "actions",
        "nm": stage / "nm",
        "sleep": stage / "sleep" / "system-sleep",
        "elogind": stage / "elogind" / "system-sleep",
        "mock_bin": stage / "mock-bin",
    }
    for key in ("etc", "lib", "bin", "openrc", "runit", "runit_sv", "runit_boot", "supervisor", "nm", "elogind", "mock_bin"):
        dirs[key].mkdir(parents=True, exist_ok=True)
    dirs["polkit"].parent.mkdir(parents=True, exist_ok=True)
    dirs["sleep"].parent.mkdir(parents=True, exist_ok=True)
    return dirs


def _stage_env(dirs: dict[str, Path], init_backend: str, fw_backend: str = "nftables-only") -> dict[str, str]:
    env = os.environ.copy()
    env["PATH"] = f"{dirs['mock_bin']}:{env.get('PATH', '/usr/bin:/bin')}"
    env.update(
        {
            "VPN_INSTALL_ALLOW_NONROOT": "1",
            "VPN_INIT_BACKEND": init_backend,
            "VPN_FW_BACKEND": fw_backend,
            "VPN_NFT_BIN": str(dirs["mock_bin"] / "nft"),
            "HOST_VPN_ETC_DIR": str(dirs["etc"]),
            "HOST_VPN_LIB_DIR": str(dirs["lib"]),
            "HOST_VPN_BIN_DIR": str(dirs["bin"]),
            "HOST_VPN_STATE_DIR": str(dirs["state"]),
            "HOST_VPN_RUN_DIR": str(dirs["run"]),
            "HOST_VPN_LOG_DIR": str(dirs["log"]),
            "HOST_VPN_SYSTEMD_DIR": str(dirs["systemd"]),
            "HOST_VPN_OPENRC_DIR": str(dirs["openrc"]),
            "HOST_VPN_RUNIT_DIR": str(dirs["runit"]),
            "HOST_VPN_RUNIT_SV_DIR": str(dirs["runit_sv"]),
            "HOST_VPN_RUNIT_BOOT_DIR": str(dirs["runit_boot"]),
            "HOST_VPN_SUPERVISOR_DIR": str(dirs["supervisor"]),
            "HOST_VPN_POLKIT_DIR": str(dirs["polkit"]),
            "HOST_VPN_NM_HOOK_DIR": str(dirs["nm"]),
            "HOST_VPN_SLEEP_HOOK_DIR": str(dirs["sleep"]),
            "HOST_VPN_ELOGIND_HOOK_DIR": str(dirs["elogind"]),
        }
    )
    return env


def _extract_killswitch_stop(text: str) -> str:
    start = text.index("stop()")
    return text[start:]


class TestStage3OpsTemplatesAndInstall(unittest.TestCase):
    def test_template_static_permissions_line_endings_and_syntax(self):
        openrc_files = [ROOT / "init" / "openrc" / s for s in OPENRC_SERVICES]
        runit_files = [ROOT / "init" / "runit" / "devinfra-vpn-killswitch.sh"] + [
            ROOT / "init" / "runit" / s / "run" for s in RUNIT_SERVICES
        ]
        sup_file = ROOT / "init" / "supervisor" / "devinfra-vpn.conf"

        for p in openrc_files:
            raw = p.read_bytes()
            self.assertNotIn(b"\r", raw, f"CRLF found in {p}")
            self.assertTrue(os.access(p, os.X_OK), f"Missing +x on {p}")
            text = raw.decode("utf-8")
            self.assertTrue(text.startswith("#!/sbin/openrc-run\n"), f"Bad shebang in {p}")
            r = subprocess.run(["sh", "-n"], input=text, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, f"sh -n failed on {p}: {r.stderr}")

        for p in runit_files:
            raw = p.read_bytes()
            self.assertNotIn(b"\r", raw, f"CRLF found in {p}")
            self.assertTrue(os.access(p, os.X_OK), f"Missing +x on {p}")
            text = raw.decode("utf-8")
            self.assertTrue(text.startswith("#!/bin/sh\n"), f"Bad shebang in {p}")
            r = subprocess.run(["sh", "-n", str(p)], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, f"sh -n failed on {p}: {r.stderr}")

        raw_sup = sup_file.read_bytes()
        self.assertNotIn(b"\r", raw_sup, f"CRLF found in {sup_file}")
        self.assertEqual(stat.S_IMODE(sup_file.stat().st_mode) & 0o111, 0, f"{sup_file} should not be executable")
        cp = configparser.ConfigParser()
        cp.read_string(raw_sup.decode("utf-8"))
        for prog in ("program:sing-box", "program:devinfra-vpn-watchdog", "program:devinfra-vpn-status"):
            self.assertIn(prog, cp)
            cmd = cp[prog]["command"]
            parts = shlex.split(cmd)
            if len(parts) >= 3 and parts[0] == "/bin/sh" and parts[1] == "-c":
                r = subprocess.run(["sh", "-n", "-c", parts[2]], capture_output=True, text=True)
                self.assertEqual(r.returncode, 0, f"sh -n failed in {prog}: {r.stderr}")
        self.assertEqual(cp["program:devinfra-vpn-status"]["user"], "vpnstatus")
        self.assertEqual(cp["program:sing-box"]["stdout_logfile_maxbytes"], "0")
        self.assertEqual(
            cp["group:devinfra-vpn"]["programs"],
            "sing-box,devinfra-vpn-watchdog,devinfra-vpn-status",
        )

    def test_install_dry_run_accepts_nftables_and_non_systemd_inits(self):
        with tempfile.TemporaryDirectory() as tmp:
            dirs = _make_stage_dirs(Path(tmp))
            log_file = Path(tmp) / "calls.log"
            _make_logger_stub(dirs["mock_bin"], "nft", log_file)

            for fw in ("nftables", "nftables-only", "nft"):
                for init_b in ("openrc", "runit", "supervisor"):
                    env = _stage_env(dirs, init_b, fw)
                    r = subprocess.run(
                        ["bash", str(ROOT / "install.sh"), "--dry-run"],
                        env=env,
                        capture_output=True,
                        text=True,
                    )
                    self.assertEqual(r.returncode, 0, f"{init_b}/{fw}: {r.stdout}\n{r.stderr}")
                    self.assertIn(f"init={init_b}", r.stdout)
                    self.assertIn(f"fw={fw}", r.stdout)
                    self.assertIn(str(dirs["elogind"]), r.stdout)
                    self.assertNotIn("not yet supported", r.stderr + r.stdout)

            # Reject missing nft binary on non-dry-run
            (dirs["mock_bin"] / "nft").unlink()
            env_no_nft = _stage_env(dirs, "openrc", "nftables-only")
            env_no_nft["VPN_NFT_BIN"] = "nft"
            # Also hide any system nft by restricting PATH to mock_bin + minimal stub dirs
            fake_path = Path(tmp) / "minimal-bin"
            fake_path.mkdir()
            for tool in ("bash", "uname", "id", "python3", "curl", "ip", "sha256sum", "readlink", "dirname", "tr", "sed", "cat"):
                found = shutil.which(tool)
                if found:
                    (fake_path / tool).symlink_to(found)
            env_no_nft["PATH"] = str(fake_path)
            r_no_nft = subprocess.run(
                [shutil.which("bash") or "/bin/bash", str(ROOT / "install.sh"), "--no-enable", "--skip-singbox-download"],
                env=env_no_nft,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(r_no_nft.returncode, 0)
            self.assertIn("nft", r_no_nft.stderr)

            # Reject invalid path override (newline and root '/')
            env_bad_path = _stage_env(dirs, "openrc", "nftables-only")
            env_bad_path["HOST_VPN_OPENRC_DIR"] = "/etc/init.d\nrm -rf /"
            r_bad = subprocess.run(
                ["bash", str(ROOT / "install.sh"), "--dry-run"],
                env=env_bad_path,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(r_bad.returncode, 0)
            env_bad_path["HOST_VPN_OPENRC_DIR"] = "/"
            r_root = subprocess.run(
                ["bash", str(ROOT / "install.sh"), "--dry-run"],
                env=env_bad_path,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(r_root.returncode, 0)

    def test_staged_install_openrc_runit_supervisor_with_nftables_and_elogind(self):
        sb_src = _find_singbox()
        if sb_src is None:
            self.skipTest("Pinned sing-box binary not present for offline SHA256-verified staged install test")

        for init_b in ("openrc", "runit", "supervisor"):
            with self.subTest(init_backend=init_b), tempfile.TemporaryDirectory() as tmp:
                stage = Path(tmp)
                dirs = _make_stage_dirs(stage)
                log_file = stage / "calls.log"
                _make_logger_stub(dirs["mock_bin"], "nft", log_file)

                sb_dst = dirs["lib"] / "sing-box"
                shutil.copy2(sb_src, sb_dst)
                os.chmod(sb_dst, 0o755)

                env = _stage_env(dirs, init_b, "nftables-only")
                extra_flags = [] if init_b == "runit" else ["--no-enable"]
                r = subprocess.run(
                    ["bash", str(ROOT / "install.sh"), "--skip-singbox-download", *extra_flags],
                    env=env,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

                # Log file permissions: 0640
                sb_log = dirs["log"] / "sing-box.log"
                self.assertTrue(sb_log.is_file())
                self.assertEqual(stat.S_IMODE(sb_log.stat().st_mode), 0o640)

                # elogind sleep hook installed with +x
                elogind_hook = dirs["elogind"] / "devinfra-vpn-sleep"
                self.assertTrue(elogind_hook.is_file())
                self.assertTrue(os.access(elogind_hook, os.X_OK))

                if init_b == "openrc":
                    for svc in OPENRC_SERVICES:
                        p = dirs["openrc"] / svc
                        self.assertTrue(p.is_file(), f"Missing {p}")
                        self.assertEqual(stat.S_IMODE(p.stat().st_mode), 0o755)
                        text = p.read_text(encoding="utf-8")
                        self.assertNotIn("\r", text)
                        for old in DEFAULT_PATHS:
                            self.assertNotIn(old, text, f"Untemplated path {old} in {svc}")
                    ks = (dirs["openrc"] / "devinfra-vpn-killswitch").read_text(encoding="utf-8")
                    self.assertIn("before net", ks)
                    self.assertIn(f"{dirs['bin']}/vpn-ctl init", ks)
                    stop_body = _extract_killswitch_stop(ks)
                    self.assertNotIn("teardown", stop_body)
                    sb = (dirs["openrc"] / "devinfra-sing-box").read_text(encoding="utf-8")
                    self.assertIn("need devinfra-vpn-killswitch net", sb)
                    self.assertIn("sync-config", sb)
                    self.assertIn("post-start", sb)
                    self.assertIn(f"{dirs['log']}/sing-box.log", sb)
                    self.assertIn("0640", sb)
                    st = (dirs["openrc"] / "devinfra-vpn-status").read_text(encoding="utf-8")
                    self.assertIn('command_user="vpnstatus:vpnstatus"', st)
                    self.assertIn(f"{dirs['run']}/status.env", st)
                    self.assertIn("-E -s", st)
                    meta = (dirs["openrc"] / "devinfra-vpn").read_text(encoding="utf-8")
                    self.assertIn(
                        "need devinfra-vpn-killswitch devinfra-sing-box devinfra-vpn-watchdog devinfra-vpn-status",
                        meta,
                    )

                elif init_b == "runit":
                    boot_sh = dirs["runit_boot"] / "devinfra-vpn-killswitch.sh"
                    self.assertTrue(boot_sh.is_file())
                    self.assertEqual(stat.S_IMODE(boot_sh.stat().st_mode), 0o755)
                    boot_text = boot_sh.read_text(encoding="utf-8")
                    self.assertIn(f"{dirs['bin']}/vpn-ctl init", boot_text)
                    self.assertNotIn("\nexit ", boot_text)
                    self.assertEqual(subprocess.run(["sh", "-n", str(boot_sh)]).returncode, 0)

                    for svc in RUNIT_SERVICES:
                        run_p = dirs["runit"] / svc / "run"
                        self.assertTrue(run_p.is_file(), f"Missing {run_p}")
                        self.assertEqual(stat.S_IMODE(run_p.stat().st_mode), 0o755)
                        self.assertEqual(subprocess.run(["sh", "-n", str(run_p)]).returncode, 0)
                        text = run_p.read_text(encoding="utf-8")
                        for old in DEFAULT_PATHS:
                            self.assertNotIn(old, text, f"Untemplated path {old} in runit/{svc}/run")
                        sv_link = dirs["runit_sv"] / svc
                        self.assertTrue(sv_link.is_symlink(), f"Missing symlink {sv_link}")
                        self.assertEqual(Path(os.readlink(sv_link)), dirs["runit"] / svc)

                    sb_run = (dirs["runit"] / "devinfra-sing-box" / "run").read_text(encoding="utf-8")
                    self.assertIn("sync-config", sb_run)
                    self.assertIn("cache.db", sb_run)
                    self.assertIn("post-start", sb_run)
                    self.assertIn(f"exec {dirs['lib']}/sing-box run -c {dirs['state']}/config.active.json >> {dirs['log']}/sing-box.log 2>&1", sb_run)
                    st_run = (dirs["runit"] / "devinfra-vpn-status" / "run").read_text(encoding="utf-8")
                    self.assertIn("chpst -u vpnstatus:vpnstatus", st_run)
                    self.assertIn("vpnstatus", st_run)
                    self.assertIn(f"{dirs['run']}/status.env", st_run)

                elif init_b == "supervisor":
                    conf = dirs["supervisor"] / "devinfra-vpn.conf"
                    self.assertTrue(conf.is_file())
                    self.assertEqual(stat.S_IMODE(conf.stat().st_mode), 0o644)
                    text = conf.read_text(encoding="utf-8")
                    for old in DEFAULT_PATHS:
                        self.assertNotIn(old, text, f"Untemplated path {old} in supervisor conf")
                    cp = configparser.ConfigParser()
                    cp.read_string(text)
                    self.assertEqual(cp["program:devinfra-vpn-status"]["user"], "vpnstatus")
                    self.assertEqual(cp["program:sing-box"]["stdout_logfile"], f"{dirs['log']}/sing-box.log")
                    self.assertEqual(cp["group:devinfra-vpn"]["programs"], "sing-box,devinfra-vpn-watchdog,devinfra-vpn-status")

                # Staged uninstall removes non-systemd templates and elogind hook
                r_un = subprocess.run(
                    ["bash", str(ROOT / "uninstall.sh")],
                    env=env,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(r_un.returncode, 0, r_un.stdout + r_un.stderr)
                self.assertFalse(elogind_hook.exists())
                for svc in OPENRC_SERVICES:
                    self.assertFalse((dirs["openrc"] / svc).exists())
                for svc in RUNIT_SERVICES:
                    self.assertFalse((dirs["runit"] / svc).exists())
                    self.assertFalse((dirs["runit_sv"] / svc).exists())
                self.assertFalse((dirs["runit_boot"] / "devinfra-vpn-killswitch.sh").exists())
                self.assertFalse((dirs["supervisor"] / "devinfra-vpn.conf").exists())

    def test_install_skips_elogind_when_dir_absent_and_rolls_back_locale_backup(self):
        with tempfile.TemporaryDirectory() as tmp:
            stage = Path(tmp)
            dirs = _make_stage_dirs(stage)
            shutil.rmtree(dirs["elogind"])
            log_file = stage / "calls.log"
            _make_logger_stub(dirs["mock_bin"], "nft", log_file)

            # Seed existing state + locale_sync.orig.json + prior OpenRC script + unverified sing-box to trigger rollback
            dirs["state"].mkdir(parents=True, exist_ok=True)
            locale_bak = dirs["state"] / "locale_sync.orig.json"
            locale_bak.write_text('{"schema_version": 1, "timezone": "UTC"}\n', encoding="utf-8")
            os.chmod(locale_bak, 0o600)
            old_openrc = dirs["openrc"] / "devinfra-vpn-killswitch"
            old_openrc.write_text("#!/sbin/openrc-run\n# old-version\n", encoding="utf-8")
            os.chmod(old_openrc, 0o755)
            bad_sb = dirs["lib"] / "sing-box"
            bad_sb.write_text("#!/bin/sh\necho bad\n", encoding="utf-8")
            os.chmod(bad_sb, 0o755)

            env = _stage_env(dirs, "openrc", "nftables-only")
            r = subprocess.run(
                ["bash", str(ROOT / "install.sh"), "--no-enable", "--skip-singbox-download"],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("rollback", r.stderr.lower())
            self.assertIn('"timezone": "UTC"', locale_bak.read_text(encoding="utf-8"))
            self.assertIn("old-version", old_openrc.read_text(encoding="utf-8"))
            self.assertFalse(dirs["elogind"].exists())

    def test_uninstall_cleans_nft_devinfra_cp_locale_fallback_and_non_systemd_services(self):
        for init_b in ("openrc", "runit", "supervisor"):
            with self.subTest(init_backend=init_b), tempfile.TemporaryDirectory() as tmp:
                stage = Path(tmp)
                dirs = _make_stage_dirs(stage)
                dirs["state"].mkdir(parents=True, exist_ok=True)
                dirs["run"].mkdir(parents=True, exist_ok=True)
                dirs["log"].mkdir(parents=True, exist_ok=True)
                log_file = stage / "calls.log"

                # Fake id: return uid 0 for `id -u`, non-zero for `id -u vpnstatus` / `id -nG vpnstatus`
                _write_exec(
                    dirs["mock_bin"] / "id",
                    (
                        "#!/usr/bin/env bash\n"
                        "if [[ \"$1\" == \"-u\" && -z \"${2:-}\" ]]; then echo 0; exit 0; fi\n"
                        "exit 1\n"
                    ),
                )
                _make_logger_stub(dirs["mock_bin"], "nft", log_file)
                _make_logger_stub(
                    dirs["mock_bin"],
                    "iptables-nft",
                    log_file,
                    # Report chains exist for -S <chain>, return 1 on -D so `while` exits cleanly
                    'for a in "$@"; do [[ "$a" == "-D" ]] && exit 1; done; exit 0',
                )
                _make_logger_stub(
                    dirs["mock_bin"],
                    "ip6tables-nft",
                    log_file,
                    'for a in "$@"; do [[ "$a" == "-D" ]] && exit 1; done; exit 0',
                )
                _make_logger_stub(dirs["mock_bin"], "rc-service", log_file)
                _make_logger_stub(dirs["mock_bin"], "rc-update", log_file)
                _make_logger_stub(dirs["mock_bin"], "sv", log_file)
                _make_logger_stub(dirs["mock_bin"], "supervisorctl", log_file)

                # Seed hooks, templates, locale_sync.orig.json, fake vpn-ctl, fake ubuntu_vpn/ctl.py
                elogind_hook = dirs["elogind"] / "devinfra-vpn-sleep"
                _write_exec(elogind_hook, "#!/bin/sh\n")
                for svc in OPENRC_SERVICES:
                    _write_exec(dirs["openrc"] / svc, "#!/sbin/openrc-run\n")
                for svc in RUNIT_SERVICES:
                    _write_exec(dirs["runit"] / svc / "run", "#!/bin/sh\n")
                    (dirs["runit_sv"] / svc).symlink_to(dirs["runit"] / svc)
                _write_exec(dirs["runit_boot"] / "devinfra-vpn-killswitch.sh", "#!/bin/sh\n")
                (dirs["supervisor"] / "devinfra-vpn.conf").write_text("[group:devinfra-vpn]\n", encoding="utf-8")

                locale_bak = dirs["state"] / "locale_sync.orig.json"
                locale_bak.write_text('{"schema_version": 1, "timezone": "UTC"}\n', encoding="utf-8")

                # Check hook removal ordering inside fake vpn-ctl teardown
                _write_exec(
                    dirs["bin"] / "vpn-ctl",
                    (
                        "#!/usr/bin/env bash\n"
                        f"exists=0; [[ -e '{elogind_hook}' ]] && exists=1\n"
                        f"printf 'vpn-ctl|%s|elogind_exists=%s\\n' \"$*\" \"$exists\" >> '{log_file}'\n"
                        "exit 0\n"
                    ),
                )
                pkg_dir = dirs["lib"] / "ubuntu_vpn"
                pkg_dir.mkdir(parents=True, exist_ok=True)
                (pkg_dir / "ctl.py").write_text(
                    "import os, sys\n"
                    f"with open({str(log_file)!r}, 'a', encoding='utf-8') as f:\n"
                    "    f.write('ctl.py|' + ' '.join(sys.argv[1:]) + '\\n')\n"
                    "p = os.path.join(os.environ['HOST_VPN_STATE_DIR'], 'locale_sync.orig.json')\n"
                    "if os.path.exists(p): os.unlink(p)\n",
                    encoding="utf-8",
                )

                env = _stage_env(dirs, init_b, "nftables-only")
                env["VPN_INSTALL_ALLOW_NONROOT"] = "0"
                env["VPN_IPTABLES_BIN"] = str(dirs["mock_bin"] / "iptables-nft")
                env["VPN_IP6TABLES_BIN"] = str(dirs["mock_bin"] / "ip6tables-nft")

                r = subprocess.run(
                    ["bash", str(ROOT / "uninstall.sh")],
                    env=env,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                calls = log_file.read_text(encoding="utf-8")

                # Hook removed BEFORE vpn-ctl teardown
                self.assertIn("vpn-ctl|teardown|elogind_exists=0", calls)
                # locale-sync revert fallback invoked before LIB_DIR removal
                self.assertIn("ctl.py|locale-sync revert", calls)
                self.assertFalse(locale_bak.exists())
                # Native nftables table deletion (NEVER flush ruleset!)
                self.assertIn("nft|delete table inet devinfra_vpn", calls)
                self.assertNotIn("flush ruleset", calls)
                # DEVINFRA_CP chain cleanup and NEVER -F OUTPUT
                self.assertIn("iptables-nft|-w 5 -t filter -F DEVINFRA_CP", calls)
                self.assertIn("iptables-nft|-w 5 -t filter -X DEVINFRA_CP", calls)
                self.assertNotIn("-F OUTPUT", calls)

                if init_b == "openrc":
                    self.assertIn("rc-service|devinfra-sing-box stop", calls)
                    self.assertIn("rc-update|del devinfra-vpn-killswitch boot", calls)
                elif init_b == "runit":
                    self.assertIn(f"sv|down {dirs['runit_sv']}/devinfra-sing-box", calls)
                elif init_b == "supervisor":
                    self.assertIn("supervisorctl|stop devinfra-vpn:", calls)
                    self.assertIn("supervisorctl|reread", calls)
                    self.assertIn("supervisorctl|update", calls)

                # All templates removed
                self.assertFalse(elogind_hook.exists())
                self.assertFalse(dirs["lib"].exists())
                self.assertFalse((dirs["supervisor"] / "devinfra-vpn.conf").exists())
                self.assertFalse((dirs["runit_boot"] / "devinfra-vpn-killswitch.sh").exists())

    def test_uninstall_fails_closed_when_teardown_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            stage = Path(tmp)
            dirs = _make_stage_dirs(stage)
            dirs["state"].mkdir(parents=True, exist_ok=True)
            dirs["run"].mkdir(parents=True, exist_ok=True)
            _write_exec(
                dirs["mock_bin"] / "id",
                "#!/usr/bin/env bash\nif [[ \"$1\" == \"-u\" && -z \"${2:-}\" ]]; then echo 0; exit 0; fi\nexit 1\n",
            )
            _write_exec(dirs["bin"] / "vpn-ctl", "#!/usr/bin/env bash\nexit 42\n")
            env = _stage_env(dirs, "none", "nftables-only")
            env["VPN_INSTALL_ALLOW_NONROOT"] = "0"
            r = subprocess.run(
                ["bash", str(ROOT / "uninstall.sh")],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(r.returncode, 0)
            self.assertTrue((dirs["bin"] / "vpn-ctl").exists())
            self.assertTrue(dirs["lib"].exists())


if __name__ == "__main__":
    unittest.main()
