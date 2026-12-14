#!/usr/bin/env python3
"""
Strangler Fig Compatibility Shim (`lib/vpn-sub-updater.py` -> `lib/ubuntu_vpn/`).

Preserves 100% CLI compatibility for `systemd/*.service` (`--once`, `--cold-start`, etc.)
and full attribute + `unittest.mock.patch.object` compatibility for existing callers/tests.
"""

from __future__ import annotations

import gc
import json
import os
import shutil
import socket
import subprocess
import sys
import time
import types
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

_LIB_DIR = os.path.dirname(os.path.realpath(__file__))
if _LIB_DIR and _LIB_DIR not in sys.path:
    sys.path.insert(0, _LIB_DIR)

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
    _m_reputation,
    _m_catalog,
    _m_builder,
    _m_prober,
    _m_cli,
)

for _submod in _SYNC_MODULES:
    for _attr, _val in _submod.__dict__.items():
        if _attr.startswith("__"):
            continue
        globals()[_attr] = _val

# Keep standard modules accessible on shim for legacy tests (`mod.urllib.request`, etc.)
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


_self_mod = sys.modules.get(__name__)
if _self_mod is None:
    _g = globals()
    _self_mod = next(
        (obj for obj in gc.get_referrers(_g) if isinstance(obj, types.ModuleType) and obj.__dict__ is _g),
        None,
    )
if _self_mod is not None and not isinstance(_self_mod, _ShimModule):
    _self_mod.__class__ = _ShimModule


if __name__ == "__main__":
    raise SystemExit(_m_cli.main())
