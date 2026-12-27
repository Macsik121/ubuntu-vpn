import ast
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SLEEP_HOOK = ROOT / "hooks" / "host-vpn-sleep"
VERIFY_ALL = ROOT / "scripts" / "verify-all.sh"

_VALID_NFT_TABLE = """\
table inet host_vpn {
    chain bootstrap {
    }
    chain output {
        type filter hook output priority filter; policy drop;
        ip daddr {
            169.254.169.254,
            169.254.170.2,
            169.254.169.250,
            169.254.169.253,
            100.100.100.200
        } reject with icmpx admin-prohibited
        ip6 daddr fd00:ec2::254 reject with icmpx admin-prohibited
        meta mark 0xff accept
        counter packets 0 bytes 0 reject with icmpx admin-prohibited
    }
    chain forward {
        type filter hook forward priority filter; policy drop;
        ip daddr {
            169.254.169.254,
            169.254.170.2,
            169.254.169.250,
            169.254.169.253,
            100.100.100.200
        } reject with icmpx admin-prohibited
        ip6 daddr fd00:ec2::254 reject with icmpx admin-prohibited
        counter packets 0 bytes 0 reject with icmpx admin-prohibited
    }
}
"""

_MISSING_IMDS_TABLE = _VALID_NFT_TABLE.replace("            100.100.100.200\n", "", 1).replace(
    "            169.254.169.253,\n",
    "            169.254.169.253\n",
    1,
)

_IMDS_AFTER_ACCEPT_TABLE = """\
table inet host_vpn {
    chain output {
        type filter hook output priority filter; policy drop;
        meta mark 0xff accept
        ip daddr {
            169.254.169.254,
            169.254.170.2,
            169.254.169.250,
            169.254.169.253,
            100.100.100.200
        } reject with icmpx admin-prohibited
        ip6 daddr fd00:ec2::254 reject with icmpx admin-prohibited
        counter packets 0 bytes 0 reject with icmpx admin-prohibited
    }
    chain forward {
        type filter hook forward priority filter; policy drop;
        counter packets 0 bytes 0 reject with icmpx admin-prohibited
    }
}
"""

_MISSING_CATCHALL_OUTPUT_TABLE = """\
table inet host_vpn {
    chain output {
        type filter hook output priority filter; policy drop;
        ip daddr {
            169.254.169.254,
            169.254.170.2,
            169.254.169.250,
            169.254.169.253,
            100.100.100.200
        } reject with icmpx admin-prohibited
        ip6 daddr fd00:ec2::254 reject with icmpx admin-prohibited
        meta mark 0xff accept
    }
    chain forward {
        type filter hook forward priority filter; policy drop;
        counter packets 0 bytes 0 reject with icmpx admin-prohibited
    }
}
"""

_MISSING_CATCHALL_FORWARD_TABLE = """\
table inet host_vpn {
    chain output {
        type filter hook output priority filter; policy drop;
        ip daddr {
            169.254.169.254,
            169.254.170.2,
            169.254.169.250,
            169.254.169.253,
            100.100.100.200
        } reject with icmpx admin-prohibited
        ip6 daddr fd00:ec2::254 reject with icmpx admin-prohibited
        meta mark 0xff accept
        counter packets 0 bytes 0 reject with icmpx admin-prohibited
    }
    chain forward {
        type filter hook forward priority filter; policy drop;
        meta mark 0xff accept
    }
}
"""


def _write_exec(path: Path, body: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body, encoding="utf-8", newline="\n")
    os.chmod(path, 0o755)


def _collect_annotation_idents(node: ast.AST | None, used: set[str]) -> None:
    if node is None:
        return
    for sub in ast.walk(node):
        if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
            used.update(re.findall(r"[A-Za-z_][A-Za-z0-9_]*", sub.value))


def _collect_used_names(tree: ast.Module) -> set[str]:
    used: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            used.add(node.id)
        elif isinstance(node, ast.arg) and node.annotation is not None:
            _collect_annotation_idents(node.annotation, used)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.returns is not None:
            _collect_annotation_idents(node.returns, used)
        elif isinstance(node, ast.AnnAssign) and node.annotation is not None:
            _collect_annotation_idents(node.annotation, used)

    for stmt in tree.body:
        targets: list[ast.expr] = []
        value: ast.AST | None = None
        if isinstance(stmt, ast.Assign):
            targets = stmt.targets
            value = stmt.value
        elif isinstance(stmt, ast.AugAssign):
            targets = [stmt.target]
            value = stmt.value
        if value is not None and any(isinstance(t, ast.Name) and t.id == "__all__" for t in targets):
            for sub in ast.walk(value):
                if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
                    used.add(sub.value)
    return used


def _find_unused_top_level_imports(tree: ast.Module) -> list[tuple[str, int]]:
    used = _collect_used_names(tree)
    unused: list[tuple[str, int]] = []
    for stmt in tree.body:
        if isinstance(stmt, ast.Import):
            for alias in stmt.names:
                if alias.asname and alias.asname == alias.name:
                    continue
                bound = alias.asname if alias.asname else alias.name.split(".")[0]
                if bound not in used:
                    unused.append((bound, stmt.lineno))
        elif isinstance(stmt, ast.ImportFrom):
            if stmt.module == "__future__":
                continue
            for alias in stmt.names:
                if alias.name == "*":
                    continue
                if alias.asname and alias.asname == alias.name:
                    continue
                bound = alias.asname if alias.asname else alias.name
                if bound not in used:
                    unused.append((bound, stmt.lineno))
    return unused


class TestStage5GateAndParity(unittest.TestCase):
    def test_sleep_hook_nftables_killswitch_verification_gates_timesyncd(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            mock_bin = base / "mock-bin"
            run_dir = base / "run"
            mock_bin.mkdir(parents=True)
            run_dir.mkdir(parents=True)

            (run_dir / "mode").write_text("strict\n", encoding="utf-8", newline="\n")
            (run_dir / "state").write_text("UP\n", encoding="utf-8", newline="\n")
            (run_dir / "clash_secret").write_text("dummy-secret\n", encoding="utf-8", newline="\n")

            nft_fixture = base / "nft-table.txt"
            systemctl_log = base / "systemctl.log"
            ctl_log = base / "vpn-ctl.log"
            conntrack_log = base / "conntrack.log"
            curl_log = base / "curl.log"

            _write_exec(
                mock_bin / "nft",
                (
                    "#!/usr/bin/env bash\n"
                    'if [[ "$1" == "list" && "$2" == "table" && "$3" == "inet" && "$4" == "host_vpn" ]]; then\n'
                    f"    cat '{nft_fixture}'\n"
                    "    exit 0\n"
                    "fi\n"
                    "exit 1\n"
                ),
            )
            _write_exec(
                mock_bin / "vpn-ctl",
                f"#!/usr/bin/env bash\nprintf '%s\\n' \"$*\" >> '{ctl_log}'\nexit 0\n",
            )
            _write_exec(
                mock_bin / "systemctl",
                f"#!/usr/bin/env bash\nprintf '%s\\n' \"$*\" >> '{systemctl_log}'\nexit 0\n",
            )
            _write_exec(
                mock_bin / "conntrack",
                f"#!/usr/bin/env bash\nprintf '%s\\n' \"$*\" >> '{conntrack_log}'\nexit 0\n",
            )
            _write_exec(
                mock_bin / "curl",
                f"#!/usr/bin/env bash\ncat >/dev/null\nprintf '%s\\n' \"$*\" >> '{curl_log}'\nexit 0\n",
            )
            _write_exec(mock_bin / "logger", "#!/usr/bin/env bash\nexit 0\n")

            env = os.environ.copy()
            env["PATH"] = f"{mock_bin}:{env.get('PATH', '/usr/bin:/bin')}"
            env.update(
                {
                    "VPN_FW_BACKEND": "nftables-only",
                    "VPN_NFT_BIN": str(mock_bin / "nft"),
                    "VPN_CTL_BIN": str(mock_bin / "vpn-ctl"),
                    "HOST_VPN_LIB_DIR": str(ROOT / "lib"),
                    "HOST_VPN_RUN_DIR": str(run_dir),
                    "HOST_VPN_ENV_FILE": str(base / "nonexistent-vpn.env"),
                    "VPN_ADAPTER_DRY_RUN": "0",
                }
            )

            # Case A: valid table inet host_vpn gates timesyncd ON
            nft_fixture.write_text(_VALID_NFT_TABLE, encoding="utf-8", newline="\n")
            res_ok = subprocess.run(
                ["bash", str(SLEEP_HOOK), "post"],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(res_ok.returncode, 0, res_ok.stderr)
            self.assertTrue(systemctl_log.is_file(), "systemctl should be invoked for valid nftables kill-switch")
            self.assertIn(
                "--no-block try-restart systemd-timesyncd.service",
                systemctl_log.read_text(encoding="utf-8"),
            )
            self.assertIn("restart", ctl_log.read_text(encoding="utf-8"))
            self.assertIn("-F", conntrack_log.read_text(encoding="utf-8"))
            self.assertTrue(curl_log.is_file())

            # Case B: malformed/incomplete tables fail closed and block timesyncd restart
            bad_cases = (
                ("missing_imds_100_100_100_200", _MISSING_IMDS_TABLE),
                ("imds_after_meta_mark_accept", _IMDS_AFTER_ACCEPT_TABLE),
                ("missing_catchall_output", _MISSING_CATCHALL_OUTPUT_TABLE),
                ("missing_catchall_forward", _MISSING_CATCHALL_FORWARD_TABLE),
            )
            for label, table_text in bad_cases:
                with self.subTest(case=label):
                    if systemctl_log.exists():
                        systemctl_log.unlink()
                    nft_fixture.write_text(table_text, encoding="utf-8", newline="\n")
                    res_bad = subprocess.run(
                        ["bash", str(SLEEP_HOOK), "post"],
                        env=env,
                        capture_output=True,
                        text=True,
                    )
                    self.assertEqual(res_bad.returncode, 0, res_bad.stderr)
                    self.assertFalse(
                        systemctl_log.exists(),
                        f"systemctl MUST NOT run for invalid nftables table ({label})",
                    )
                    self.assertIn("Skipping systemd-timesyncd try-restart", res_bad.stderr)

    def test_verify_all_require_singbox_check_fails_closed_when_binary_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            repo = base / "repo"
            fake_bin = base / "fake-bin"
            empty_lib = base / "empty-lib"
            fake_bin.mkdir(parents=True)
            empty_lib.mkdir(parents=True)

            (repo / "scripts").mkdir(parents=True)
            shutil.copy2(VERIFY_ALL, repo / "scripts" / "verify-all.sh")
            os.chmod(repo / "scripts" / "verify-all.sh", 0o755)

            _write_exec(repo / "install.sh", "#!/usr/bin/env bash\nexit 0\n")
            _write_exec(repo / "uninstall.sh", "#!/usr/bin/env bash\nexit 0\n")

            for rel in (
                "init/runit/host-vpn-sing-box/run",
                "init/runit/host-vpn-watchdog/run",
                "init/runit/host-vpn-status/run",
                "init/runit/host-vpn-killswitch.sh",
            ):
                _write_exec(repo / rel, "#!/bin/sh\nexit 0\n")

            shutil.copytree(
                ROOT / "lib" / "ubuntu_vpn",
                repo / "lib" / "ubuntu_vpn",
                ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
            )
            shutil.copy2(ROOT / "lib" / "vpn-sub-updater.py", repo / "lib" / "vpn-sub-updater.py")
            os.chmod(repo / "lib" / "vpn-sub-updater.py", 0o755)

            (repo / "tests").mkdir(parents=True)
            (repo / "tests" / "test_stub.py").write_text(
                "import unittest\n\n\nclass StubTest(unittest.TestCase):\n    def test_ok(self):\n        "
                "self.assertTrue(True)\n",
                encoding="utf-8",
                newline="\n",
            )

            for tool in ("bash", "sh", "dirname"):
                found = shutil.which(tool)
                if found:
                    (fake_bin / tool).symlink_to(found)
            _write_exec(fake_bin / "python3", f"#!/bin/sh\nexec {shlex.quote(sys.executable)} \"$@\"\n")
            _write_exec(fake_bin / "git", "#!/bin/sh\nexit 128\n")

            bash_bin = str(fake_bin / "bash")
            base_env = {
                "PATH": str(fake_bin),
                "HOME": str(base),
                "HOST_VPN_LIB_DIR": str(empty_lib),
            }

            env_req = dict(base_env, REQUIRE_SINGBOX_CHECK="1")
            res_req = subprocess.run(
                [bash_bin, str(repo / "scripts" / "verify-all.sh")],
                env=env_req,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(res_req.returncode, 0, res_req.stdout + res_req.stderr)
            self.assertIn("[FAIL] REQUIRE_SINGBOX_CHECK=1", res_req.stderr)

            env_opt = dict(base_env, REQUIRE_SINGBOX_CHECK="0")
            res_opt = subprocess.run(
                [bash_bin, str(repo / "scripts" / "verify-all.sh")],
                env=env_opt,
                capture_output=True,
                text=True,
            )
            self.assertEqual(res_opt.returncode, 0, res_opt.stdout + res_opt.stderr)
            self.assertIn("[WARN]", res_opt.stdout)
            self.assertNotIn("[FAIL]", res_opt.stderr)

    def test_ruff_equivalent_no_unused_top_level_imports_or_bare_except(self):
        py_files: list[Path] = []
        for subdir in ("lib", "tests"):
            target = ROOT / subdir
            if not target.is_dir():
                continue
            for dp, dns, fns in os.walk(target):
                dns[:] = [d for d in dns if d != "__pycache__"]
                for fn in sorted(fns):
                    if fn.endswith(".py"):
                        py_files.append(Path(dp) / fn)

        self.assertGreater(len(py_files), 0)
        bare_excepts: list[str] = []
        unused_imports: list[str] = []

        for pf in py_files:
            rel = pf.relative_to(ROOT)
            tree = ast.parse(pf.read_text(encoding="utf-8"), filename=str(rel))
            for node in ast.walk(tree):
                if isinstance(node, ast.ExceptHandler) and node.type is None:
                    bare_excepts.append(f"{rel}:{node.lineno}")
            if pf.name == "__init__.py":
                continue
            for name, lineno in _find_unused_top_level_imports(tree):
                unused_imports.append(f"{rel}:{lineno}: unused import '{name}'")

        self.assertEqual(bare_excepts, [], "Bare except: (E722) found:\n" + "\n".join(bare_excepts))
        self.assertEqual(unused_imports, [], "Unused top-level imports (F401) found:\n" + "\n".join(unused_imports))

    def test_cli_redact_env_and_redact_json_flags(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            env_f = base / "vpn.env"
            env_f.write_text(
                "VPN_SUBSCRIPTION_URL=https://sub.example.com/secret_token_12345\nVPN_FAIL_MODE=strict\n",
                encoding="utf-8",
            )
            json_f = base / "cfg.json"
            json_f.write_text('{"uuid": "11111111-2222-3333-4444-555555555555", "tag": "node-1"}\n', encoding="utf-8")

            r_env = subprocess.run(
                [sys.executable, "-E", "-s", str(ROOT / "lib" / "vpn-sub-updater.py"), f"--redact-env={env_f}"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(r_env.returncode, 0, r_env.stderr)
            self.assertNotIn("secret_token_12345", r_env.stdout)
            self.assertIn("VPN_FAIL_MODE=strict", r_env.stdout)

            r_json = subprocess.run(
                [sys.executable, "-E", "-s", str(ROOT / "lib" / "vpn-sub-updater.py"), f"--redact-json={json_f}"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(r_json.returncode, 0, r_json.stderr)
            self.assertNotIn("11111111-2222-3333-4444-555555555555", r_json.stdout)
            self.assertIn('"node-1"', r_json.stdout)


if __name__ == "__main__":
    unittest.main()
