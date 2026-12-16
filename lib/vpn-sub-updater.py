#!/usr/bin/env python3
"""
Strangler Fig Compatibility Shim (`lib/vpn-sub-updater.py` -> `lib/ubuntu_vpn/`).

- When invoked as a CLI script (`__name__ == "__main__"`), dispatches directly to the
  minimal required submodule (`ubuntu_vpn.redaction` for `--finalize-diag`/`--redact-*`,
  `ubuntu_vpn.ctl` for helper commands, or `ubuntu_vpn.cli.main` otherwise) for sub-300ms startup.
- When imported as a module (`__name__ != "__main__"`), exposes all package attributes and
  synchronizes `unittest.mock.patch.object` mutations across submodules via `_ShimModule`.
"""

from __future__ import annotations

import os
import sys

_LIB_DIR = os.path.dirname(os.path.realpath(__file__))
if _LIB_DIR and _LIB_DIR not in sys.path:
    sys.path.insert(0, _LIB_DIR)


def _fast_cli_entry() -> int:
    argv = sys.argv[1:]
    first = argv[0] if argv else ""

    # Ultra-fast path (~0.2s): redaction & diag bundle finalization need ONLY ubuntu_vpn.redaction
    if first in {"--redact-stream", "--redact-env", "--redact-json", "--finalize-diag"}:
        from ubuntu_vpn import redaction as _red

        if first == "--redact-stream" and len(argv) == 1:
            try:
                for raw_ln in sys.stdin:
                    sys.stdout.write(_red.redact_text(raw_ln))
                    sys.stdout.flush()
            except BrokenPipeError:
                return 0
            return 0

        if first == "--redact-env" and len(argv) == 2:
            p = argv[1]
            if os.path.isfile(p):
                try:
                    with open(p, "r", encoding="utf-8", errors="ignore") as f:
                        txt = f.read().strip()
                    if txt:
                        sys.stdout.write(_red.redact_env_content(txt + "\n"))
                except OSError:
                    pass
            return 0

        if first == "--redact-json" and len(argv) == 2:
            p = argv[1]
            if os.path.isfile(p):
                try:
                    with open(p, "r", encoding="utf-8", errors="ignore") as f:
                        raw_j = f.read()
                    if raw_j:
                        sys.stdout.write(_red.redact_json_content(raw_j))
                except OSError:
                    pass
            return 0

        if "--finalize-diag" in argv:
            no_save = "--diag-no-save" in argv
            out_path = ""
            for idx, tok in enumerate(argv):
                if tok == "--diag-out" and idx + 1 < len(argv):
                    out_path = argv[idx + 1]
                elif tok.startswith("--diag-out="):
                    out_path = tok.split("=", 1)[1]

            etc_dir = os.environ.get("HOST_VPN_ETC_DIR", "/etc/devinfra-vpn")
            state_dir = os.environ.get("HOST_VPN_STATE_DIR", "/var/lib/devinfra-vpn")
            run_dir = os.environ.get("HOST_VPN_RUN_DIR", "/run/devinfra-vpn")
            env_file_p = os.environ.get("HOST_VPN_ENV_FILE") or os.path.join(etc_dir, "vpn.env")
            subs_file_p = os.path.join(etc_dir, "subscriptions.conf")
            active_cfg_p = os.path.join(state_dir, "config.active.json")
            active_meta_p = os.path.join(run_dir, "active_node.json")

            raw_diag = sys.stdin.read()
            if "[Appendix A]" in raw_diag and "[Appendix B]" not in raw_diag:
                app_b = [
                    "",
                    "==================================================================",
                    " [Appendix B] Redacted Config & State Snapshots",
                    "==================================================================",
                    f"\n--- vpn.env ({env_file_p}) ---",
                ]
                if os.path.isfile(env_file_p) and os.access(env_file_p, os.R_OK):
                    try:
                        with open(env_file_p, "r", encoding="utf-8", errors="ignore") as f:
                            app_b.append(_red.redact_env_content(f.read()).rstrip("\n"))
                    except OSError:
                        app_b.append("  (failed to read vpn.env)")
                else:
                    app_b.append("  (not readable without sudo or not present)")

                if os.path.exists(subs_file_p):
                    app_b.append(f"\n--- subscriptions.conf ({subs_file_p}) ---")
                    if os.access(subs_file_p, os.R_OK):
                        try:
                            with open(subs_file_p, "r", encoding="utf-8", errors="ignore") as f:
                                app_b.append(_red.redact_env_content(f.read()).rstrip("\n"))
                        except OSError:
                            app_b.append("  (failed to read subscriptions.conf)")
                    else:
                        app_b.append("  (not readable without sudo)")

                app_b.append(f"\n--- config.active.json ({active_cfg_p}) ---")
                if os.path.isfile(active_cfg_p) and os.access(active_cfg_p, os.R_OK):
                    try:
                        with open(active_cfg_p, "r", encoding="utf-8", errors="ignore") as f:
                            app_b.append(_red.redact_json_content(f.read()).rstrip("\n"))
                    except OSError:
                        app_b.append("  (failed to read config.active.json)")
                else:
                    app_b.append("  (not readable without sudo or not present)")

                app_b.append(f"\n--- active_node.json ({active_meta_p}) ---")
                if os.path.isfile(active_meta_p) and os.access(active_meta_p, os.R_OK):
                    try:
                        with open(active_meta_p, "r", encoding="utf-8", errors="ignore") as f:
                            app_b.append(_red.redact_json_content(f.read()).rstrip("\n"))
                    except OSError:
                        app_b.append("  (failed to read active_node.json)")
                else:
                    app_b.append("  (not present)")

                raw_diag = raw_diag.rstrip("\n") + "\n" + "\n".join(app_b) + "\n"

            try:
                redacted_out, saved_path = _red.save_diag_report_secure(
                    raw_diag, out_path=out_path, no_save=no_save, keep_last=10
                )
            except Exception as exc:
                sys.stderr.write(f"[vpn-diag] ERROR: Failed to save diagnostic report securely: {exc}\n")
                return 2
            sys.stdout.write(redacted_out)
            if saved_path:
                sys.stdout.write(f"\n[vpn-diag] Redacted report saved to: {saved_path}\n")
            return 0

    from ubuntu_vpn.cli import main as _cli_main

    return _cli_main()


if __name__ == "__main__":
    raise SystemExit(_fast_cli_entry())

# Imported-module shim path (for `load_host_updater()` and external Python callers)
import json  # noqa: E402
import shutil  # noqa: E402
import socket  # noqa: E402
import subprocess  # noqa: E402
import time  # noqa: E402
import types  # noqa: E402
import urllib.error  # noqa: E402
import urllib.parse  # noqa: E402
import urllib.request  # noqa: E402
from typing import Any  # noqa: E402

from ubuntu_vpn import (  # noqa: E402
    builder as _m_builder,
    catalog as _m_catalog,
    cli as _m_cli,
    config as _m_config,
    fetcher as _m_fetcher,
    locking as _m_locking,
    parsers as _m_parsers,
    prober as _m_prober,
    redaction as _m_redaction,
    reputation as _m_reputation,
    sources as _m_sources,
)
from ubuntu_vpn.parsers import (  # noqa: E402
    singbox_json as _m_sb_json,
    uris as _m_uris,
    xray_json as _m_xray_json,
)

_SYNC_MODULES = (
    _m_locking,
    _m_config,
    _m_redaction,
    _m_uris,
    _m_xray_json,
    _m_sb_json,
    _m_parsers,
    _m_fetcher,
    _m_sources,
    _m_reputation,
    _m_catalog,
    _m_builder,
    _m_prober,
    _m_cli,
)

for _submod in _SYNC_MODULES:
    for _attr, _val in _submod.__dict__.items():
        if not _attr.startswith("__"):
            globals()[_attr] = _val

_URLLIB_SUBMODULES = (urllib.error, urllib.parse, urllib.request)
globals().update(
    {
        "json": json,
        "os": os,
        "shutil": shutil,
        "socket": socket,
        "subprocess": subprocess,
        "time": time,
        "urllib": urllib,
    }
)


class _ShimModule(types.ModuleType):
    """Synchronizes attribute monkeypatching (`mock.patch.object(mod, ...)`) across submodules."""

    def __setattr__(self, name: str, value: Any) -> None:
        super().__setattr__(name, value)
        if not name.startswith("__"):
            for submod in _SYNC_MODULES:
                if name in submod.__dict__:
                    setattr(submod, name, value)


def _resolve_current_module() -> types.ModuleType | None:
    mod = sys.modules.get(__name__)
    if isinstance(mod, types.ModuleType):
        return mod
    g = globals()
    frame = sys._getframe(0)
    depth = 0
    while frame is not None and depth < 12:
        for val in frame.f_locals.values():
            if isinstance(val, types.ModuleType) and val.__dict__ is g:
                return val
        frame = frame.f_back
        depth += 1
    return None


_self_mod = _resolve_current_module()
if _self_mod is not None and not isinstance(_self_mod, _ShimModule):
    _self_mod.__class__ = _ShimModule
