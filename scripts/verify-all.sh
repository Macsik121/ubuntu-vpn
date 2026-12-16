#!/usr/bin/env bash
# ==============================================================================
# ubuntu-vpn — Mandatory Automated Verification Gate (V2)
#
# Enforces syntax, permissions, LF-only endings, stdlib-only imports,
# Anti-Regression Contract (Red Lines), full unittest suite, and optional
# real `sing-box check -c` validation.
#
# Exit 0 ONLY when every mandatory check passes.
# ==============================================================================
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

STRICT_LINT=0
[[ "${1:-}" == "--strict-lint" ]] && STRICT_LINT=1

PASS_CNT=0
FAIL_CNT=0
WARN_CNT=0

pass() { PASS_CNT=$((PASS_CNT + 1)); printf '  [PASS] %s\n' "$*"; }
warn() { WARN_CNT=$((WARN_CNT + 1)); printf '  [WARN] %s\n' "$*"; }
fail() { FAIL_CNT=$((FAIL_CNT + 1)); printf '  [FAIL] %s\n' "$*" >&2; }

echo "=== ubuntu-vpn V2 Verification Gate ==="
echo "Root: ${ROOT_DIR}"

# ------------------------------------------------------------------------------
# [1/6] LF-only line endings check
# ------------------------------------------------------------------------------
echo "[1/6] Checking LF-only line endings..."
if python3 - <<'PYEOF'
import os, sys
from pathlib import Path

root = Path(".")
skip_dirs = {".git", "__pycache__", ".tools", ".venv", ".pytest_cache", "diagnostics"}
skip_exts = {".zip", ".gz", ".png", ".jpg", ".jpeg", ".pyc", ".pyo", ".db", ".bin"}
bad = []
for dp, dns, fns in os.walk(root):
    dns[:] = [d for d in dns if d not in skip_dirs]
    for fn in fns:
        p = Path(dp) / fn
        if p.suffix.lower() in skip_exts:
            continue
        data = p.read_bytes()
        if b"\x00" in data:
            continue
        if b"\r\n" in data:
            bad.append(str(p))
if bad:
    sys.stderr.write("CRLF detected in: " + ", ".join(bad) + "\n")
    sys.exit(1)
PYEOF
then
    pass "All text/code files are LF-only"
else
    fail "CRLF line endings found"
fi

# ------------------------------------------------------------------------------
# [2/6] Executable (+x) permissions on scripts
# ------------------------------------------------------------------------------
echo "[2/6] Checking executable (+x) bits..."
EXEC_BAD=()
for f in install.sh uninstall.sh scripts/*.sh lib/*.sh lib/vpn-sub-updater.py lib/vpn-status-server.py hooks/*; do
    [[ -f "$f" ]] || continue
    if [[ ! -x "$f" ]]; then
        EXEC_BAD+=("$f")
    fi
done
if [[ "${#EXEC_BAD[@]}" -eq 0 ]]; then
    pass "All executable scripts have +x permission"
else
    fail "Missing +x permission on: ${EXEC_BAD[*]}"
fi

# ------------------------------------------------------------------------------
# [3/6] Bash syntax check (+ optional shellcheck)
# ------------------------------------------------------------------------------
echo "[3/6] Checking Bash syntax..."
BASH_FILES=()
for f in install.sh uninstall.sh scripts/*.sh lib/*.sh hooks/*; do
    [[ -f "$f" ]] && BASH_FILES+=("$f")
done
if bash -n "${BASH_FILES[@]}"; then
    pass "bash -n passed (${#BASH_FILES[@]} shell scripts)"
else
    fail "bash -n failed"
fi

if command -v shellcheck >/dev/null 2>&1; then
    if shellcheck -S error "${BASH_FILES[@]}"; then
        pass "shellcheck (-S error) passed"
    elif [[ "$STRICT_LINT" -eq 1 ]]; then
        fail "shellcheck reported errors"
    else
        warn "shellcheck reported issues (run with --strict-lint to enforce)"
    fi
fi

# ------------------------------------------------------------------------------
# [4/6] Python syntax + stdlib-only import audit (+ optional ruff)
# ------------------------------------------------------------------------------
echo "[4/6] Checking Python syntax and stdlib-only constraint..."
if python3 - <<'PYEOF'
import ast, os, py_compile, sys
from pathlib import Path

py_files = []
for base in ("lib", "tests"):
    if not Path(base).is_dir():
        continue
    for dp, dns, fns in os.walk(base):
        dns[:] = [d for d in dns if d != "__pycache__"]
        for fn in sorted(fns):
            if fn.endswith(".py"):
                py_files.append(Path(dp) / fn)

for pf in py_files:
    py_compile.compile(str(pf), doraise=True)

stdlib = set(getattr(sys, "stdlib_module_names", ()))
local_roots = {"ubuntu_vpn", "vpn_sub_updater", "vpn_status_server", "test_host_vpn"}
for p in Path("lib").glob("*.py"):
    local_roots.add(p.stem)
if Path("lib/ubuntu_vpn").is_dir():
    for p in Path("lib/ubuntu_vpn").rglob("*.py"):
        local_roots.add(p.stem)

bad_imports = []
for pf in [p for p in py_files if p.parts[0] == "lib"]:
    tree = ast.parse(pf.read_text(encoding="utf-8"), filename=str(pf))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".")[0]
                if stdlib and top not in stdlib and top not in local_roots:
                    bad_imports.append(f"{pf}:{node.lineno} imports '{top}'")
        elif isinstance(node, ast.ImportFrom):
            if node.level and node.level > 0:
                continue
            if node.module:
                top = node.module.split(".")[0]
                if stdlib and top not in stdlib and top not in local_roots:
                    bad_imports.append(f"{pf}:{node.lineno} imports from '{top}'")

if bad_imports:
    sys.stderr.write("Non-stdlib imports detected in lib/:\n  " + "\n  ".join(bad_imports) + "\n")
    sys.exit(1)
print(f"Compiled {len(py_files)} Python files; stdlib-only check clean.")
PYEOF
then
    pass "Python py_compile + stdlib-only check passed"
else
    fail "Python compilation or stdlib-only check failed"
fi

if command -v ruff >/dev/null 2>&1; then
    if ruff check --config "${ROOT_DIR}/ruff.toml" lib tests; then
        pass "ruff check passed"
    elif [[ "$STRICT_LINT" -eq 1 ]]; then
        fail "ruff check reported issues"
    else
        warn "ruff check reported lint warnings (run with --strict-lint to enforce)"
    fi
fi

# ------------------------------------------------------------------------------
# [5/6] Anti-Regression Contract (Red Lines static checks)
# ------------------------------------------------------------------------------
echo "[5/6] Checking Anti-Regression Contract invariants..."
if python3 - <<'PYEOF'
import json, re, sys
from pathlib import Path

errors = []

# 1. Never flush host OUTPUT chain in lib/, hooks/, install.sh, or uninstall.sh (Red Line #3)
scan_targets = [
    *Path("lib").rglob("*"),
    *Path("hooks").rglob("*"),
    Path("install.sh"),
    Path("uninstall.sh"),
]
for p in scan_targets:
    if not p.is_file() or p.suffix in {".pyc", ".pyo"}:
        continue
    try:
        txt = p.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        continue
    code_lines = "\n".join(ln for ln in txt.splitlines() if not ln.lstrip().startswith("#"))
    if re.search(r'\b(ip6?tables[^\n]*-F\s+OUTPUT|ip6?tables[^\n]*--flush\s+OUTPUT)\b', code_lines):
        errors.append(f"Forbidden host OUTPUT chain flush found in {p}")

# 2. Static config.json.example must never include 'direct' in proxy-select (Red Line #2)
cfg_ex = Path("config/config.json.example")
if cfg_ex.is_file():
    cfg = json.loads(cfg_ex.read_text(encoding="utf-8"))
    for ob in cfg.get("outbounds") or []:
        if isinstance(ob, dict) and ob.get("tag") == "proxy-select":
            if "direct" in (ob.get("outbounds") or []):
                errors.append("Forbidden 'direct' outbound inside proxy-select in config/config.json.example")

# 3. Default VPN_AUTO_FAILOVER=0, VPN_SINGLE_NODE_MODE=1, VPN_ALLOW_INSECURE=0 in vpn.env.example (Red Lines #1, #4)
env_ex = Path("config/vpn.env.example")
if env_ex.is_file():
    env_txt = env_ex.read_text(encoding="utf-8")
    if re.search(r'^VPN_AUTO_FAILOVER\s*=\s*["\']?1["\']?\s*$', env_txt, re.M):
        errors.append("VPN_AUTO_FAILOVER must default to 0 in config/vpn.env.example")
    if re.search(r'^VPN_SINGLE_NODE_MODE\s*=\s*["\']?0["\']?\s*$', env_txt, re.M):
        errors.append("VPN_SINGLE_NODE_MODE must default to 1 in config/vpn.env.example")
    if re.search(r'^VPN_ALLOW_INSECURE\s*=\s*["\']?1["\']?\s*$', env_txt, re.M):
        errors.append("VPN_ALLOW_INSECURE must default to 0 in config/vpn.env.example")

# 4. Strict HWID isolation & Strangler Fig shim invariants (Red Lines #5, #8)
if not Path("lib/vpn-sub-updater.py").is_file() or not Path("lib/ubuntu_vpn/__init__.py").is_file():
    errors.append("Missing Strangler Fig shim lib/vpn-sub-updater.py or package lib/ubuntu_vpn/__init__.py")
else:
    sys.path.insert(0, str(Path("lib").resolve()))
    from ubuntu_vpn.sources import PROFILE_USER_AGENTS, SubscriptionSource, source_sends_hwid_initially

    if source_sends_hwid_initially(SubscriptionSource(name="n", url="https://example.net/sub", profile="nekobox", hwid="off")):
        errors.append("source_sends_hwid_initially leaked HWID to nekobox profile")
    if source_sends_hwid_initially(SubscriptionSource(name="a", url="https://example.org/sub", profile="auto", hwid="auto")):
        errors.append("source_sends_hwid_initially leaked HWID to untrusted auto profile on initial contact")
    for ua in PROFILE_USER_AGENTS.get("nekobox", ()):
        if "clash" in ua.lower() or "mihomo" in ua.lower():
            errors.append(f"Out-of-scope Clash/Mihomo UA found in nekobox profile: {ua}")

if errors:
    for e in errors:
        sys.stderr.write("RED LINE VIOLATION: " + e + "\n")
    sys.exit(1)
PYEOF
then
    pass "Anti-Regression Contract invariants intact"
else
    fail "Anti-Regression Contract check failed"
fi

# ------------------------------------------------------------------------------
# [6/6] Full unittest suite (+ real sing-box check if binary available)
# ------------------------------------------------------------------------------
echo "[6/6] Running unittest suite..."
if python3 -m unittest discover -s tests -v; then
    pass "Full unittest suite passed"
else
    fail "unittest suite failed"
fi

if [[ ! -x "${ROOT_DIR}/.tools/sing-box" && -x "${ROOT_DIR}/scripts/ensure-singbox.sh" ]]; then
    "${ROOT_DIR}/scripts/ensure-singbox.sh" --offline-ok >/dev/null 2>&1 || true
fi

SING_BOX_BIN=""
for cand in "${ROOT_DIR}/.tools/sing-box" "/usr/local/lib/devinfra-vpn/sing-box" "$(command -v sing-box 2>/dev/null || true)"; do
    if [[ -n "$cand" && -x "$cand" ]]; then
        SING_BOX_BIN="$cand"
        break
    fi
done

if [[ -n "$SING_BOX_BIN" ]]; then
    echo "[bonus] Validating config/config.json.example with real sing-box (${SING_BOX_BIN})..."
    if "$SING_BOX_BIN" check -c config/config.json.example; then
        pass "Real sing-box check -c config/config.json.example passed"
    else
        fail "Real sing-box check -c config/config.json.example failed"
    fi
else
    warn "Local sing-box binary not found (.tools/sing-box) — skipping live sing-box check"
fi

echo "=================================================================="
printf ' GATE SUMMARY: PASS=%d | WARN=%d | FAIL=%d\n' "$PASS_CNT" "$WARN_CNT" "$FAIL_CNT"
echo "=================================================================="
if (( FAIL_CNT > 0 )); then
    exit 1
fi
exit 0
