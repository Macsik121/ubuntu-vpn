#!/usr/bin/env python3
"""Stage 4B (D7) namespace isolation and zero-config legacy upgrade migration tests."""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
INSTALL_SH = REPO_ROOT / "install.sh"
UNINSTALL_SH = REPO_ROOT / "uninstall.sh"
FAILCLOSED_UNIT = REPO_ROOT / "systemd" / "host-vpn-killswitch-failclosed.service"

LEGACY_BEGIN_PREFIX = "# === BEGIN LEGACY DEVINFRA"
LEGACY_END_PREFIX = "# === END LEGACY DEVINFRA"

SCANNED_DIRS = (
    "lib",
    "systemd",
    "init",
    "hooks",
    "polkit",
    "config",
    "scripts",
    ".github",
)
SCANNED_FILES = (
    "SECURITY.md",
    "docs/ARCHITECTURE.md",
    "docs/ARCHITECTURE.ru.md",
)

EXPECTED_LEGACY_V4_CHAINS = (
    "DEVINFRA_OUT",
    "DEVINFRA_BS",
    "DEVINFRA_CP",
    "DEVINFRA_FWD",
    "DEVINFRA_PROBE",
    "DEVINFRA_DNS_NAT",
    "DEVINFRA_MASQ",
    "DEVINFRA_MSS",
)
EXPECTED_LEGACY_V6_CHAINS = (
    "DEVINFRA_OUT6",
    "DEVINFRA_FWD6",
    "DEVINFRA_MSS6",
)
EXPECTED_HOSTVPN_V4_CHAINS = (
    "HOSTVPN_OUT",
    "HOSTVPN_BS",
    "HOSTVPN_CP",
    "HOSTVPN_FWD",
    "HOSTVPN_PROBE",
    "HOSTVPN_DNS_NAT",
    "HOSTVPN_MASQ",
    "HOSTVPN_MSS",
)
EXPECTED_HOSTVPN_V6_CHAINS = (
    "HOSTVPN_OUT6",
    "HOSTVPN_FWD6",
    "HOSTVPN_MSS6",
)


def _list_repo_files() -> list[str]:
    try:
        proc = subprocess.run(
            ["git", "ls-files"],
            cwd=REPO_ROOT,
            check=True,
            capture_output=True,
            text=True,
        )
        return [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    except (OSError, subprocess.CalledProcessError):
        rels: list[str] = []
        for root, dirs, files in os.walk(REPO_ROOT):
            dirs[:] = [d for d in dirs if d not in {".git", ".tools", "__pycache__"}]
            for name in files:
                rels.append((Path(root) / name).relative_to(REPO_ROOT).as_posix())
        return sorted(rels)


def _strip_legacy_blocks(text: str, rel: str) -> str:
    kept: list[str] = []
    in_block = False
    for lineno, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if stripped.startswith(LEGACY_BEGIN_PREFIX):
            if in_block:
                raise AssertionError(f"{rel}:{lineno}: nested BEGIN LEGACY DEVINFRA marker")
            in_block = True
            continue
        if stripped.startswith(LEGACY_END_PREFIX):
            if not in_block:
                raise AssertionError(f"{rel}:{lineno}: unmatched END LEGACY DEVINFRA marker")
            in_block = False
            continue
        if not in_block:
            kept.append(line)
    if in_block:
        raise AssertionError(f"{rel}: unclosed BEGIN LEGACY DEVINFRA marker")
    return "\n".join(kept)


def _write_executable(path: Path, content: str) -> None:
    path.write_text(content, encoding="utf-8", newline="\n")
    path.chmod(0o755)


def _find_singbox_binary() -> Path | None:
    for cand in (
        REPO_ROOT / ".tools" / "sing-box",
        Path("/home/dev/projects/ubuntu-vpn/.tools/sing-box"),
    ):
        if cand.is_file() and os.access(cand, os.X_OK):
            return cand
    return None


def _make_mock_firewall_bin(
    mock_dir: Path,
    log_file: Path,
    state_dir: Path,
    *,
    include_iptables: bool = True,
    include_nft: bool = True,
    present_chains: dict[str, dict[str, list[str]]] | None = None,
) -> None:
    """Create sandboxed stateful mock nft / iptables-nft / ip6tables-nft binaries."""
    mock_dir.mkdir(parents=True, exist_ok=True)
    state_dir.mkdir(parents=True, exist_ok=True)
    chains_db = state_dir / "chains.json"
    chains_db.write_text(json.dumps(present_chains or {}), encoding="utf-8")

    nft_script = f"""#!{sys.executable}
import sys
from pathlib import Path

log_path = Path({str(log_file)!r})
args = sys.argv[1:]
extra = ""
if args == ["-f", "-"]:
    extra = sys.stdin.read()
with log_path.open("a", encoding="utf-8") as fh:
    fh.write("nft " + " ".join(args) + "\\n")
    if extra:
        fh.write(extra)
        if not extra.endswith("\\n"):
            fh.write("\\n")
sys.exit(0)
"""
    ipt_template = """#!{py_exe}
import json
import sys
from pathlib import Path

tool = {tool!r}
log_path = Path({log_path!r})
db_path = Path({db_path!r})
args = sys.argv[1:]
with log_path.open("a", encoding="utf-8") as fh:
    fh.write(tool + " " + " ".join(args) + "\\n")

db = json.loads(db_path.read_text(encoding="utf-8"))
table = "filter"
if "-t" in args:
    idx = args.index("-t")
    if idx + 1 < len(args):
        table = args[idx + 1]

if "-D" in args:
    idx = args.index("-D")
    parent = args[idx + 1] if idx + 1 < len(args) else ""
    target = args[args.index("-j") + 1] if "-j" in args else ""
    key = f"{{tool}}:{{table}}:jumps"
    jumps = db.get(key, [])
    pair = f"{{parent}}:{{target}}"
    if pair in jumps:
        jumps.remove(pair)
        db[key] = jumps
        db_path.write_text(json.dumps(db), encoding="utf-8")
        sys.exit(0)
    sys.exit(1)

if "-S" in args:
    idx = args.index("-S")
    chain = args[idx + 1] if idx + 1 < len(args) else ""
    tool_tbl = db.get(tool, {{}}).get(table, [])
    if chain in tool_tbl:
        print(f"-N {{chain}}")
        sys.exit(0)
    sys.exit(1)

if "-X" in args:
    idx = args.index("-X")
    chain = args[idx + 1] if idx + 1 < len(args) else ""
    tool_tbl = db.get(tool, {{}}).get(table, [])
    if chain in tool_tbl:
        tool_tbl.remove(chain)
        db_path.write_text(json.dumps(db), encoding="utf-8")
    sys.exit(0)

if "-N" in args:
    idx = args.index("-N")
    chain = args[idx + 1] if idx + 1 < len(args) else ""
    tool_map = db.setdefault(tool, {{}})
    tool_tbl = tool_map.setdefault(table, [])
    if chain not in tool_tbl:
        tool_tbl.append(chain)
        db_path.write_text(json.dumps(db), encoding="utf-8")
    sys.exit(0)

sys.exit(0)
"""
    if include_nft:
        _write_executable(mock_dir / "nft", nft_script)
    if include_iptables:
        for tool in ("iptables-nft", "ip6tables-nft"):
            _write_executable(
                mock_dir / tool,
                ipt_template.format(
                    py_exe=sys.executable,
                    tool=tool,
                    log_path=str(log_file),
                    db_path=str(chains_db),
                ),
            )


def _make_stage_dirs(root: Path) -> dict[str, Path]:
    dirs = {
        "etc": root / "etc" / "host-vpn",
        "lib": root / "usr" / "local" / "lib" / "host-vpn",
        "bin": root / "usr" / "local" / "bin",
        "state": root / "var" / "lib" / "host-vpn",
        "run": root / "run" / "host-vpn",
        "log": root / "var" / "log" / "host-vpn",
        "systemd": root / "etc" / "systemd" / "system",
        "openrc": root / "etc" / "init.d",
        "runit": root / "etc" / "sv",
        "runit_sv": root / "var" / "service",
        "runit_boot": root / "etc" / "runit" / "core-services",
        "supervisor": root / "etc" / "supervisor" / "conf.d",
        "polkit": root / "usr" / "share" / "polkit-1" / "actions",
        "nm_hook": root / "etc" / "NetworkManager" / "dispatcher.d",
        "sleep_hook": root / "usr" / "lib" / "systemd" / "system-sleep",
        "elogind_hook": root / "usr" / "lib" / "elogind" / "system-sleep",
        "legacy_etc": root / "etc" / "devinfra-vpn",
        "legacy_state": root / "var" / "lib" / "devinfra-vpn",
        "legacy_lib": root / "usr" / "local" / "lib" / "devinfra-vpn",
        "legacy_run": root / "run" / "devinfra-vpn",
    }
    for path in dirs.values():
        path.mkdir(parents=True, exist_ok=True)
    return dirs


def _stage_env(dirs: dict[str, Path], mock_bin: Path) -> dict[str, str]:
    env = os.environ.copy()
    env.update(
        {
            "PATH": f"{mock_bin}:{env.get('PATH', '/usr/bin:/bin')}",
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
            "HOST_VPN_NM_HOOK_DIR": str(dirs["nm_hook"]),
            "HOST_VPN_SLEEP_HOOK_DIR": str(dirs["sleep_hook"]),
            "HOST_VPN_ELOGIND_HOOK_DIR": str(dirs["elogind_hook"]),
            "HOST_VPN_LEGACY_ETC_DIR": str(dirs["legacy_etc"]),
            "HOST_VPN_LEGACY_STATE_DIR": str(dirs["legacy_state"]),
            "HOST_VPN_LEGACY_LIB_DIR": str(dirs["legacy_lib"]),
            "HOST_VPN_LEGACY_RUN_DIR": str(dirs["legacy_run"]),
            "VPN_INSTALL_ALLOW_NONROOT": "1",
            "VPN_INSTALL_TEST_LEGACY_FW_CLEANUP": "1",
            "VPN_INIT_BACKEND": "none",
            "VPN_FW_BACKEND": "iptables-nft",
            "VPN_NFT_BIN": str(mock_bin / "nft"),
            "VPN_IPTABLES_BIN": str(mock_bin / "iptables-nft"),
            "VPN_IP6TABLES_BIN": str(mock_bin / "ip6tables-nft"),
        }
    )
    return env


def _parse_exec_start_script(unit_path: Path) -> str:
    exec_line = ""
    for line in unit_path.read_text(encoding="utf-8").splitlines():
        if line.startswith("ExecStart="):
            exec_line = line[len("ExecStart="):].strip()
            break
    if not exec_line:
        raise AssertionError(f"No ExecStart= line in {unit_path}")
    parts = shlex.split(exec_line)
    if len(parts) != 3 or parts[0] != "/bin/sh" or parts[1] != "-c":
        raise AssertionError(f"Unexpected ExecStart format: {parts!r}")
    return parts[2]


class Stage4NamespaceTests(unittest.TestCase):
    def test_zero_stray_devinfra_in_active_runtime_and_docs(self) -> None:
        files = _list_repo_files()
        pattern = re.compile(r"devinfra", re.IGNORECASE)
        hits: list[str] = []

        for rel in files:
            in_scanned_dir = any(rel.startswith(f"{d}/") for d in SCANNED_DIRS)
            is_scanned_file = rel in SCANNED_FILES
            is_other_test = (
                rel.startswith("tests/test_")
                and rel.endswith(".py")
                and rel != "tests/test_stage4_namespace.py"
            )
            if not (in_scanned_dir or is_scanned_file or is_other_test):
                continue
            path = REPO_ROOT / rel
            if not path.is_file():
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
            for lineno, line in enumerate(text.splitlines(), start=1):
                if pattern.search(line):
                    hits.append(f"{rel}:{lineno}: {line.strip()}")

        for rel in ("install.sh", "uninstall.sh"):
            text = (REPO_ROOT / rel).read_text(encoding="utf-8")
            stripped = _strip_legacy_blocks(text, rel)
            for lineno, line in enumerate(stripped.splitlines(), start=1):
                if pattern.search(line):
                    hits.append(f"{rel} (outside legacy markers):{lineno}: {line.strip()}")

        self.assertEqual(hits, [], "Found stray devinfra references:\n" + "\n".join(hits))

    def test_zero_config_legacy_devinfra_upgrade_migration_and_permissions(self) -> None:
        singbox_src = _find_singbox_binary()
        if singbox_src is None:
            self.skipTest("sing-box 1.12.8 binary not found in .tools/sing-box")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dirs = _make_stage_dirs(root)
            mock_bin = root / "mock-bin"
            fw_log = root / "fw.log"
            fw_state = root / "fw-state"
            present = {
                "iptables-nft": {
                    "filter": list(EXPECTED_LEGACY_V4_CHAINS[:5]),
                    "nat": ["DEVINFRA_DNS_NAT", "DEVINFRA_MASQ"],
                    "mangle": ["DEVINFRA_MSS"],
                },
                "ip6tables-nft": {
                    "filter": ["DEVINFRA_OUT6", "DEVINFRA_FWD6"],
                    "mangle": ["DEVINFRA_MSS6"],
                },
                "iptables-nft:filter:jumps": ["OUTPUT:DEVINFRA_OUT", "FORWARD:DEVINFRA_FWD"],
                "iptables-nft:nat:jumps": ["OUTPUT:DEVINFRA_DNS_NAT", "POSTROUTING:DEVINFRA_MASQ"],
                "iptables-nft:mangle:jumps": ["FORWARD:DEVINFRA_MSS"],
                "ip6tables-nft:filter:jumps": ["OUTPUT:DEVINFRA_OUT6", "FORWARD:DEVINFRA_FWD6"],
                "ip6tables-nft:mangle:jumps": ["FORWARD:DEVINFRA_MSS6"],
            }
            _make_mock_firewall_bin(mock_bin, fw_log, fw_state, present_chains=present)

            shutil.copy2(singbox_src, dirs["lib"] / "sing-box")
            (dirs["lib"] / "sing-box").chmod(0o755)

            legacy_env_content = (
                'VPN_SUBSCRIPTION_URL="https://example.invalid/sub/legacy-token"\n'
                "VPN_DNS_LISTEN_PORT=1053\n"
                "VPN_AUTO_FAILOVER=0\n"
            )
            legacy_subs_content = "legacy|https://example.invalid/sub/legacy-token|auto|hwid=off\n"
            legacy_config_json = "{}\n"
            (dirs["legacy_etc"] / "vpn.env").write_text(legacy_env_content, encoding="utf-8")
            (dirs["legacy_etc"] / "subscriptions.conf").write_text(legacy_subs_content, encoding="utf-8")
            (dirs["legacy_etc"] / "config.json").write_text(legacy_config_json, encoding="utf-8")
            (dirs["legacy_etc"] / "vpn.env").chmod(0o600)
            (dirs["legacy_etc"] / "subscriptions.conf").chmod(0o600)
            (dirs["legacy_etc"] / "config.json").chmod(0o600)

            base_cfg = (REPO_ROOT / "config" / "config.json.example").read_text(encoding="utf-8")
            legacy_cfg = base_cfg.replace("/var/lib/host-vpn/cache.db", "/var/lib/devinfra-vpn/cache.db")
            self.assertIn("/var/lib/devinfra-vpn/cache.db", legacy_cfg)

            secret_state_files = {
                "hwid": "0123456789abcdef0123456789abcdef\n",
                "selected_node": "legacy-node-01\n",
                "nodes.catalog.json": json.dumps({"schema_version": 1, "nodes": []}) + "\n",
                "sources.state.json": json.dumps({"schema_version": 1, "sources": {}}) + "\n",
                "sources.cache.json": json.dumps({"schema_version": 1, "sources": {}}) + "\n",
                "nodes.uris.txt": "vless://example\n",
                "locale_sync.orig.json": json.dumps({"timezone": "UTC"}) + "\n",
                "config.active.json": legacy_cfg,
                "config.last-good.json": legacy_cfg,
            }
            for name, content in secret_state_files.items():
                p = dirs["legacy_state"] / name
                p.write_text(content, encoding="utf-8")
                p.chmod(0o600)

            cache_files = {
                "nodes.metrics.json": json.dumps({"schema_version": 1, "nodes": {}}) + "\n",
                "ip_reputation_cache.json": json.dumps({"schema_version": 1, "entries": {}}) + "\n",
            }
            for name, content in cache_files.items():
                p = dirs["legacy_state"] / name
                p.write_text(content, encoding="utf-8")
                p.chmod(0o644)

            legacy_retired_files = [
                dirs["nm_hook"] / "90-devinfra-vpn",
                dirs["sleep_hook"] / "devinfra-vpn-sleep",
                dirs["elogind_hook"] / "devinfra-vpn-sleep",
                dirs["polkit"] / "io.devinfra.vpn.policy",
                dirs["systemd"] / "devinfra-vpn.target",
                dirs["systemd"] / "devinfra-sing-box.service",
                dirs["systemd"] / "devinfra-vpn-killswitch.service",
                dirs["systemd"] / "devinfra-vpn-killswitch-failclosed.service",
                dirs["systemd"] / "devinfra-vpn-updater.service",
                dirs["systemd"] / "devinfra-vpn-updater.timer",
                dirs["systemd"] / "devinfra-vpn-watchdog.service",
                dirs["systemd"] / "devinfra-vpn-status.service",
                dirs["openrc"] / "devinfra-vpn",
                dirs["openrc"] / "devinfra-sing-box",
                dirs["runit_boot"] / "devinfra-vpn-killswitch.sh",
                dirs["supervisor"] / "devinfra-vpn.conf",
            ]
            for f in legacy_retired_files:
                f.write_text("# legacy\n", encoding="utf-8")

            legacy_runit_dir = dirs["runit"] / "devinfra-sing-box"
            legacy_runit_dir.mkdir(parents=True, exist_ok=True)
            (legacy_runit_dir / "run").write_text("#!/bin/sh\n", encoding="utf-8")
            legacy_runit_link = dirs["runit_sv"] / "devinfra-sing-box"
            legacy_runit_link.symlink_to(legacy_runit_dir)

            env = _stage_env(dirs, mock_bin)
            res = subprocess.run(
                ["bash", str(INSTALL_SH), "--no-enable", "--skip-singbox-download"],
                cwd=REPO_ROOT,
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(res.returncode, 0, f"install.sh failed:\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}")

            self.assertEqual((dirs["etc"] / "vpn.env").read_text(encoding="utf-8"), legacy_env_content)
            self.assertEqual(stat.S_IMODE((dirs["etc"] / "vpn.env").stat().st_mode), 0o600)
            self.assertEqual(
                (dirs["etc"] / "subscriptions.conf").read_text(encoding="utf-8"),
                legacy_subs_content,
            )
            self.assertEqual(stat.S_IMODE((dirs["etc"] / "subscriptions.conf").stat().st_mode), 0o600)
            self.assertEqual((dirs["etc"] / "config.json").read_text(encoding="utf-8"), legacy_config_json)
            self.assertEqual(stat.S_IMODE((dirs["etc"] / "config.json").stat().st_mode), 0o600)

            for name in secret_state_files:
                migrated = dirs["state"] / name
                self.assertTrue(migrated.is_file(), f"Missing migrated state file: {name}")
                self.assertEqual(stat.S_IMODE(migrated.stat().st_mode), 0o600, f"Bad mode for {name}")

            for name in cache_files:
                migrated = dirs["state"] / name
                self.assertTrue(migrated.is_file(), f"Missing migrated cache file: {name}")
                self.assertEqual(stat.S_IMODE(migrated.stat().st_mode), 0o644, f"Bad mode for {name}")

            expected_cache_path = f"{dirs['state']}/cache.db"
            for cfg_name in ("config.active.json", "config.last-good.json"):
                migrated_cfg = (dirs["state"] / cfg_name).read_text(encoding="utf-8")
                self.assertIn(expected_cache_path, migrated_cfg)
                self.assertNotIn("/var/lib/devinfra-vpn/cache.db", migrated_cfg)

            for f in legacy_retired_files:
                self.assertFalse(f.exists() or f.is_symlink(), f"Legacy file not retired: {f}")
            self.assertFalse(legacy_runit_dir.exists(), "Legacy runit dir not retired")
            self.assertFalse(
                legacy_runit_link.exists() or legacy_runit_link.is_symlink(),
                "Legacy runit symlink not retired",
            )

            log_text = fw_log.read_text(encoding="utf-8")
            self.assertIn("nft delete table inet devinfra_vpn", log_text)
            for chain in EXPECTED_LEGACY_V4_CHAINS + EXPECTED_LEGACY_V6_CHAINS:
                self.assertIn(f"-X {chain}", log_text, f"Missing cleanup for chain {chain}")
            self.assertNotIn("-F OUTPUT", log_text)
            self.assertNotIn("flush ruleset", log_text)

            # Re-running install.sh must never overwrite an already-existing new vpn.env.
            updated_env = (
                'VPN_SUBSCRIPTION_URL="https://example.invalid/sub/new-user-edited"\n'
                "VPN_DNS_LISTEN_PORT=1053\n"
                "VPN_AUTO_FAILOVER=0\n"
            )
            (dirs["etc"] / "vpn.env").write_text(updated_env, encoding="utf-8")
            (dirs["etc"] / "vpn.env").chmod(0o600)
            res2 = subprocess.run(
                ["bash", str(INSTALL_SH), "--no-enable", "--skip-singbox-download"],
                cwd=REPO_ROOT,
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(res2.returncode, 0, f"re-run install.sh failed:\n{res2.stderr}")
            self.assertEqual((dirs["etc"] / "vpn.env").read_text(encoding="utf-8"), updated_env)

    def test_legacy_migration_refuses_symlinks_fail_closed(self) -> None:
        for case in ("legacy_etc_dir", "legacy_state_dir", "legacy_etc_vpn_env", "legacy_state_hwid"):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                dirs = _make_stage_dirs(root)
                mock_bin = root / "mock-bin"
                _make_mock_firewall_bin(mock_bin, root / "fw.log", root / "fw-state")

                canary = root / "canary-secret.txt"
                canary.write_text("CANARY_MUST_NOT_BE_COPIED\n", encoding="utf-8")
                target_dir = root / "real-dir"
                target_dir.mkdir()
                (target_dir / "vpn.env").write_text("CANARY_MUST_NOT_BE_COPIED\n", encoding="utf-8")
                (target_dir / "hwid").write_text("CANARY_MUST_NOT_BE_COPIED\n", encoding="utf-8")
                legacy_unit = dirs["systemd"] / "devinfra-vpn.target"
                legacy_unit.write_text("[Unit]\n", encoding="utf-8")

                if case == "legacy_etc_dir":
                    shutil.rmtree(dirs["legacy_etc"])
                    dirs["legacy_etc"].symlink_to(target_dir)
                elif case == "legacy_state_dir":
                    shutil.rmtree(dirs["legacy_state"])
                    dirs["legacy_state"].symlink_to(target_dir)
                elif case == "legacy_etc_vpn_env":
                    (dirs["legacy_etc"] / "vpn.env").symlink_to(canary)
                else:
                    (dirs["legacy_state"] / "hwid").symlink_to(canary)

                env = _stage_env(dirs, mock_bin)
                res = subprocess.run(
                    ["bash", str(INSTALL_SH), "--no-enable", "--skip-singbox-download"],
                    cwd=REPO_ROOT,
                    env=env,
                    capture_output=True,
                    text=True,
                )
                self.assertNotEqual(res.returncode, 0, f"Expected symlink failure for {case}")
                self.assertFalse((dirs["etc"] / "vpn.env").exists())
                self.assertFalse((dirs["state"] / "hwid").exists())
                self.assertTrue(legacy_unit.exists(), "Legacy unit must remain untouched on failed migration")

    def test_legacy_services_and_fw_not_retired_when_install_fails_early(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dirs = _make_stage_dirs(root)
            mock_bin = root / "mock-bin"
            fw_log = root / "fw.log"
            present = {
                "iptables-nft": {"filter": ["DEVINFRA_OUT"]},
                "iptables-nft:filter:jumps": ["OUTPUT:DEVINFRA_OUT"],
            }
            _make_mock_firewall_bin(mock_bin, fw_log, root / "fw-state", present_chains=present)

            legacy_unit = dirs["systemd"] / "devinfra-vpn.target"
            legacy_unit.write_text("[Unit]\n", encoding="utf-8")
            (dirs["legacy_etc"] / "vpn.env").write_text(
                'VPN_SUBSCRIPTION_URL="https://example.invalid/sub/x"\n',
                encoding="utf-8",
            )
            (dirs["legacy_etc"] / "vpn.env").chmod(0o600)

            # --skip-singbox-download with missing sing-box fails at Step 4.
            env = _stage_env(dirs, mock_bin)
            res = subprocess.run(
                ["bash", str(INSTALL_SH), "--no-enable", "--skip-singbox-download"],
                cwd=REPO_ROOT,
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(res.returncode, 0, "Expected Step 4 failure with missing sing-box")
            self.assertTrue(legacy_unit.exists(), "Legacy unit must stay intact on Step 4 failure")
            log_text = fw_log.read_text(encoding="utf-8") if fw_log.exists() else ""
            self.assertNotIn("delete table inet devinfra_vpn", log_text)
            self.assertNotIn("-X DEVINFRA_OUT", log_text)

    def test_supervisor_group_matches_defined_programs(self) -> None:
        sup_conf = (REPO_ROOT / "init" / "supervisor" / "host-vpn.conf").read_text(encoding="utf-8")
        programs = set(re.findall(r"^\[program:([^\]]+)\]\s*$", sup_conf, re.MULTILINE))
        group_match = re.search(r"^\[group:host-vpn\]\s*\n(?:[^\[]*\n)*?programs=([^\n]+)$", sup_conf, re.MULTILINE)
        self.assertIsNotNone(group_match, "Missing [group:host-vpn] programs= line")
        members = [m.strip() for m in group_match.group(1).split(",") if m.strip()]
        self.assertTrue(members, "[group:host-vpn] programs= is empty")
        missing = [m for m in members if m not in programs]
        self.assertEqual(missing, [], f"Undefined supervisor program(s) in [group:host-vpn]: {missing}")

    def test_uninstall_cleans_both_hostvpn_and_legacy_devinfra_rules(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dirs = _make_stage_dirs(root)
            mock_bin = root / "mock-bin"
            fw_log = root / "fw.log"
            fw_state = root / "fw-state"
            present = {
                "iptables-nft": {
                    "filter": list(EXPECTED_HOSTVPN_V4_CHAINS[:5] + EXPECTED_LEGACY_V4_CHAINS[:5]),
                    "nat": ["HOSTVPN_DNS_NAT", "HOSTVPN_MASQ", "DEVINFRA_DNS_NAT", "DEVINFRA_MASQ"],
                    "mangle": ["HOSTVPN_MSS", "DEVINFRA_MSS"],
                },
                "ip6tables-nft": {
                    "filter": ["HOSTVPN_OUT6", "HOSTVPN_FWD6", "DEVINFRA_OUT6", "DEVINFRA_FWD6"],
                    "mangle": ["HOSTVPN_MSS6", "DEVINFRA_MSS6"],
                },
                "iptables-nft:filter:jumps": [
                    "OUTPUT:HOSTVPN_OUT",
                    "FORWARD:HOSTVPN_FWD",
                    "OUTPUT:DEVINFRA_OUT",
                    "FORWARD:DEVINFRA_FWD",
                ],
                "iptables-nft:nat:jumps": [
                    "OUTPUT:HOSTVPN_DNS_NAT",
                    "POSTROUTING:HOSTVPN_MASQ",
                    "OUTPUT:DEVINFRA_DNS_NAT",
                    "POSTROUTING:DEVINFRA_MASQ",
                ],
                "iptables-nft:mangle:jumps": ["FORWARD:HOSTVPN_MSS", "FORWARD:DEVINFRA_MSS"],
                "ip6tables-nft:filter:jumps": [
                    "OUTPUT:HOSTVPN_OUT6",
                    "FORWARD:HOSTVPN_FWD6",
                    "OUTPUT:DEVINFRA_OUT6",
                    "FORWARD:DEVINFRA_FWD6",
                ],
                "ip6tables-nft:mangle:jumps": ["FORWARD:HOSTVPN_MSS6", "FORWARD:DEVINFRA_MSS6"],
            }
            _make_mock_firewall_bin(mock_bin, fw_log, fw_state, present_chains=present)
            _write_executable(
                mock_bin / "id",
                "#!/bin/sh\nif [ \"$1\" = \"-u\" ] && [ \"$#\" -eq 1 ]; then echo 0; exit 0; fi\nexit 1\n",
            )
            _write_executable(dirs["bin"] / "vpn-ctl", "#!/bin/sh\nexit 0\n")

            env = _stage_env(dirs, mock_bin)
            env.pop("VPN_INSTALL_ALLOW_NONROOT", None)
            env.pop("VPN_INSTALL_TEST_LEGACY_FW_CLEANUP", None)

            res = subprocess.run(
                ["bash", str(UNINSTALL_SH)],
                cwd=REPO_ROOT,
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(res.returncode, 0, f"uninstall.sh failed:\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}")

            log_text = fw_log.read_text(encoding="utf-8")
            self.assertIn("nft delete table inet host_vpn", log_text)
            self.assertIn("nft delete table inet devinfra_vpn", log_text)
            for chain in (
                EXPECTED_HOSTVPN_V4_CHAINS
                + EXPECTED_HOSTVPN_V6_CHAINS
                + EXPECTED_LEGACY_V4_CHAINS
                + EXPECTED_LEGACY_V6_CHAINS
            ):
                self.assertIn(f"-X {chain}", log_text, f"Missing uninstall cleanup for chain {chain}")
            self.assertNotIn("-F OUTPUT", log_text)
            self.assertNotIn("flush ruleset", log_text)

    def _seed_posix_utils(self, target_bin: Path) -> None:
        target_bin.mkdir(parents=True, exist_ok=True)
        for util in ("mkdir", "chmod"):
            src = shutil.which(util)
            if not src:
                self.fail(f"Required POSIX utility not found on PATH: {util}")
            dst = target_bin / util
            if not dst.exists() and not dst.is_symlink():
                dst.symlink_to(src)

    def test_failclosed_unit_supports_both_iptables_and_nftables(self) -> None:
        raw_script = _parse_exec_start_script(FAILCLOSED_UNIT)
        # Keep /run/host-vpn isolated inside tmpdir and expose only mock fw tools + mkdir/chmod.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            # (a) iptables-nft / ip6tables-nft only
            run_a = root / "run-a"
            bin_a = root / "bin-a"
            log_a = root / "log-a.txt"
            _make_mock_firewall_bin(
                bin_a,
                log_a,
                root / "state-a",
                include_iptables=True,
                include_nft=False,
            )
            self._seed_posix_utils(bin_a)
            script_a = raw_script.replace("/run/host-vpn", str(run_a))
            res_a = subprocess.run(
                ["/bin/sh", "-c", script_a],
                env={"PATH": str(bin_a)},
                capture_output=True,
                text=True,
            )
            self.assertEqual(res_a.returncode, 0, f"(a) failed: {res_a.stderr}")
            text_a = log_a.read_text(encoding="utf-8")
            self.assertIn("HOSTVPN_OUT", text_a)
            self.assertIn("HOSTVPN_OUT6", text_a)
            self.assertNotIn("-F OUTPUT", text_a)
            self.assertEqual((run_a / "state").read_text(encoding="utf-8").strip(), "KILLSWITCH_ERROR")

            # (b) nft only (no iptables*)
            run_b = root / "run-b"
            bin_b = root / "bin-b"
            log_b = root / "log-b.txt"
            _make_mock_firewall_bin(
                bin_b,
                log_b,
                root / "state-b",
                include_iptables=False,
                include_nft=True,
            )
            self._seed_posix_utils(bin_b)
            script_b = raw_script.replace("/run/host-vpn", str(run_b))
            res_b = subprocess.run(
                ["/bin/sh", "-c", script_b],
                env={"PATH": str(bin_b)},
                capture_output=True,
                text=True,
            )
            self.assertEqual(res_b.returncode, 0, f"(b) failed: {res_b.stderr}")
            text_b = log_b.read_text(encoding="utf-8")
            self.assertIn("table inet host_vpn", text_b)
            self.assertIn('oifname "lo" accept', text_b)
            self.assertIn("udp sport 68 udp dport 67 accept", text_b)
            self.assertIn("icmpv6 type { 133, 134, 135, 136 } accept", text_b)
            self.assertIn("udp sport 546 udp dport 547 accept", text_b)
            self.assertIn("meta l4proto tcp reject with tcp reset", text_b)
            self.assertIn("reject with icmpx admin-prohibited", text_b)
            self.assertNotIn("flush ruleset", text_b)
            self.assertEqual((run_b / "state").read_text(encoding="utf-8").strip(), "KILLSWITCH_ERROR")

            # (c) neither iptables nor nft available -> exit non-zero + KILLSWITCH_ERROR
            run_c = root / "run-c"
            bin_c = root / "bin-c"
            self._seed_posix_utils(bin_c)
            script_c = raw_script.replace("/run/host-vpn", str(run_c))
            res_c = subprocess.run(
                ["/bin/sh", "-c", script_c],
                env={"PATH": str(bin_c)},
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(res_c.returncode, 0, "(c) should fail when neither iptables nor nft exists")
            self.assertEqual((run_c / "state").read_text(encoding="utf-8").strip(), "KILLSWITCH_ERROR")


if __name__ == "__main__":
    unittest.main()
