"""
ubuntu-vpn Multi-Subscription Sources Registry & Per-Source State Persistence.

Supports simultaneous subscriptions (e.g. Happ/Remnawave + NekoBox) via:
  1. `/etc/devinfra-vpn/subscriptions.conf` (`0600`, `name|url|profile|options`)
  2. `VPN_SUBSCRIPTION_URLS` in `/etc/devinfra-vpn/vpn.env`
  3. `VPN_SUBSCRIPTION_URL` (100% zero-config backwards compatibility with v2.1.4)
"""

from __future__ import annotations

import dataclasses
import json
import os
import re
import stat
import time
from typing import Any, Dict, List, Mapping, Optional

from ubuntu_vpn import SCHEMA_VERSION
from ubuntu_vpn.config import (
    ETC_DIR,
    RUN_VPN_DIR,
    STATE_DIR,
    is_truthy,
    log,
    write_secure_json,
)
from ubuntu_vpn.fetcher import normalize_subscription_url
from ubuntu_vpn.locking import LockTimeoutError, acquire_metrics_lock

VALID_PROFILES = ("auto", "happ", "nekobox", "singbox", "xray")
SOURCES_CONF_FILENAME = "subscriptions.conf"
SOURCES_STATE_FILENAME = "sources.state.json"
SOURCES_CACHE_FILENAME = "sources.cache.json"
_SOURCE_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_-]{0,31}$")


@dataclasses.dataclass(frozen=True)
class SubscriptionSource:
    name: str
    url: str
    profile: str = "auto"  # auto | happ | nekobox | singbox | xray
    hwid: str = "auto"  # on | off | auto
    pinned_tls_compat: bool = True
    allow_insecure: bool = False
    user_agent: str = ""
    is_legacy_single: bool = False


def sanitize_source_name(raw: str, fallback: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9_-]+", "_", (raw or "").strip()).strip("_-").lower()
    if not cleaned or not cleaned[0].isalnum():
        cleaned = fallback.lower()
    return cleaned[:32]


def _check_secure_conf_file(path: str) -> bool:
    """Reject group/world-writable or non-root-owned subscriptions.conf files."""
    try:
        st = os.stat(path)
    except OSError:
        return False
    mode = stat.S_IMODE(st.st_mode)
    if (mode & 0o022) != 0:
        log(f"Refusing to load {path}: insecure permissions {oct(mode)} (must not be group/world writable)")
        return False
    if os.geteuid() == 0 and st.st_uid != 0:
        log(f"Refusing to load {path}: owner UID={st.st_uid} (must be root/0)")
        return False
    return True


def _normalize_hwid_option(raw_val: str, profile: str) -> str:
    low = (raw_val or "").strip().lower()
    if low in {"on", "1", "true", "yes"}:
        return "on"
    if low in {"off", "0", "false", "no"}:
        return "off"
    if low == "auto":
        return "auto"
    if profile == "happ":
        return "on"
    if profile in {"nekobox", "singbox", "xray"}:
        return "off"
    return "auto"


def _parse_options_field(
    raw_opts: str,
    profile: str,
    default_pinned_compat: bool,
    default_allow_insecure: bool,
) -> Dict[str, Any]:
    hwid_raw = ""
    pinned_compat = default_pinned_compat
    allow_insecure = default_allow_insecure
    user_agent = ""

    for item in (raw_opts or "").split(","):
        tok = item.strip()
        if not tok or "=" not in tok:
            continue
        k, v = tok.split("=", 1)
        key = k.strip().lower().replace("-", "_")
        val = v.strip()
        if key == "hwid":
            hwid_raw = val
        elif key == "pinned_tls_compat":
            pinned_compat = is_truthy(val)
        elif key == "allow_insecure":
            allow_insecure = is_truthy(val)
        elif key in {"ua", "user_agent"}:
            user_agent = val

    return {
        "hwid": _normalize_hwid_option(hwid_raw, profile),
        "pinned_tls_compat": pinned_compat,
        "allow_insecure": allow_insecure,
        "user_agent": user_agent,
    }


def _dedup_name(desired: str, used: set[str]) -> str:
    cand = desired
    idx = 2
    while cand in used:
        cand = f"{desired[:28]}_{idx}"
        idx += 1
    used.add(cand)
    return cand


def _split_env_urls_tokens(raw: str) -> List[str]:
    tokens: List[str] = []
    for chunk in re.split(r"[\r\n,;]+", raw or ""):
        part = chunk.strip()
        if not part:
            continue
        # Further split whitespace-delimited URLs if multiple appear on one line
        for sub in part.split():
            if sub.strip():
                tokens.append(sub.strip())
    return tokens


def load_configured_sources(
    etc_dir: Optional[str] = None,
    env: Optional[Mapping[str, str]] = None,
) -> List[SubscriptionSource]:
    """
    Discover all configured subscription sources in deterministic order:
      1. `<etc_dir>/subscriptions.conf`
      2. `VPN_SUBSCRIPTION_URLS`
      3. `VPN_SUBSCRIPTION_URL` (zero-config backwards-compatible fallback)
    """
    base_etc = etc_dir or ETC_DIR
    env_map = os.environ if env is None else env

    global_allow_insecure = is_truthy(env_map.get("VPN_ALLOW_INSECURE", "0"))
    global_pinned_compat = is_truthy(env_map.get("VPN_ALLOW_PINNED_TLS_COMPAT", "1"))
    global_send_hwid = is_truthy(env_map.get("VPN_SUB_SEND_HWID", "1"))
    global_ua = str(env_map.get("VPN_SUB_USER_AGENT") or "").strip()

    collected: List[SubscriptionSource] = []
    seen_urls: set[str] = set()
    used_names: set[str] = set()
    has_multi_registry = False

    # 1. /etc/devinfra-vpn/subscriptions.conf
    conf_path = os.path.join(base_etc, SOURCES_CONF_FILENAME)
    if os.path.isfile(conf_path):
        has_multi_registry = True
        if _check_secure_conf_file(conf_path):
            try:
                with open(conf_path, "r", encoding="utf-8") as f:
                    conf_lines = f.readlines()
            except OSError:
                conf_lines = []
            for idx, raw_ln in enumerate(conf_lines, 1):
                line = raw_ln.strip()
                if not line or line.startswith("#"):
                    continue
                parts = [p.strip() for p in line.split("|")]
                if len(parts) == 1:
                    raw_name, raw_url, raw_prof, raw_opts = f"sub{len(collected) + 1}", parts[0], "", ""
                else:
                    raw_name = parts[0] or f"sub{len(collected) + 1}"
                    raw_url = parts[1] if len(parts) > 1 else ""
                    raw_prof = (parts[2] if len(parts) > 2 else "").lower()
                    raw_opts = parts[3] if len(parts) > 3 else ""

                if not raw_url:
                    continue
                is_happ_link = raw_url.strip().lower().startswith("happ://")
                try:
                    norm_url = normalize_subscription_url(raw_url)
                except ValueError as exc:
                    log(f"Ignoring invalid URL in {SOURCES_CONF_FILENAME}:{idx}: {exc}")
                    continue
                if norm_url in seen_urls:
                    continue

                prof = raw_prof if raw_prof in VALID_PROFILES else ("happ" if is_happ_link else "auto")
                default_pinned = global_pinned_compat if prof in {"auto", "happ", "xray"} else False
                opts = _parse_options_field(raw_opts, prof, default_pinned, global_allow_insecure)
                name = _dedup_name(sanitize_source_name(raw_name, f"sub{len(collected) + 1}"), used_names)
                seen_urls.add(norm_url)
                collected.append(
                    SubscriptionSource(
                        name=name,
                        url=norm_url,
                        profile=prof,
                        hwid=opts["hwid"],
                        pinned_tls_compat=opts["pinned_tls_compat"],
                        allow_insecure=opts["allow_insecure"],
                        user_agent=opts["user_agent"],
                        is_legacy_single=False,
                    )
                )

    # 2. VPN_SUBSCRIPTION_URLS
    raw_multi_env = str(env_map.get("VPN_SUBSCRIPTION_URLS") or "").strip()
    if raw_multi_env:
        has_multi_registry = True
        for tok in _split_env_urls_tokens(raw_multi_env):
            raw_name = ""
            raw_url = tok
            # Only treat `name=url` as named when token does not start with a URI scheme
            if (
                "=" in tok
                and not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", tok)
                and "://" in tok.split("=", 1)[1]
            ):
                cand_name, cand_url = tok.split("=", 1)
                if _SOURCE_NAME_RE.fullmatch(cand_name.strip()):
                    raw_name = cand_name.strip()
                    raw_url = cand_url.strip()

            is_happ_link = raw_url.lower().startswith("happ://")
            try:
                norm_url = normalize_subscription_url(raw_url)
            except ValueError as exc:
                log(f"Ignoring invalid URL in VPN_SUBSCRIPTION_URLS: {exc}")
                continue
            if norm_url in seen_urls:
                continue

            prof = "happ" if is_happ_link else ("happ" if raw_name.lower() == "happ" else (
                "nekobox" if raw_name.lower() in {"neko", "nekobox"} else "auto"
            ))
            hwid_mode = _normalize_hwid_option("", prof)
            name = _dedup_name(
                sanitize_source_name(raw_name, f"sub{len(collected) + 1}"),
                used_names,
            )
            seen_urls.add(norm_url)
            collected.append(
                SubscriptionSource(
                    name=name,
                    url=norm_url,
                    profile=prof,
                    hwid=hwid_mode,
                    pinned_tls_compat=global_pinned_compat if prof in {"auto", "happ", "xray"} else False,
                    allow_insecure=global_allow_insecure,
                    user_agent="",
                    is_legacy_single=False,
                )
            )

    # 3. Legacy VPN_SUBSCRIPTION_URL (100% zero-config upgrade compatibility)
    legacy_raw = str(env_map.get("VPN_SUBSCRIPTION_URL") or "").strip()
    if legacy_raw:
        is_happ_link = legacy_raw.lower().startswith("happ://")
        try:
            norm_legacy = normalize_subscription_url(legacy_raw)
        except ValueError as exc:
            log(f"Invalid subscription URL: {exc}")
            norm_legacy = ""
        if norm_legacy and norm_legacy not in seen_urls:
            is_only_legacy = not has_multi_registry and len(collected) == 0
            prof = "happ" if is_happ_link else "auto"
            hwid_mode = ("on" if global_send_hwid else "off") if is_only_legacy else _normalize_hwid_option("", prof)
            name = _dedup_name("happ" if is_happ_link else "default", used_names)
            seen_urls.add(norm_legacy)
            collected.append(
                SubscriptionSource(
                    name=name,
                    url=norm_legacy,
                    profile=prof,
                    hwid=hwid_mode,
                    pinned_tls_compat=global_pinned_compat,
                    allow_insecure=global_allow_insecure,
                    user_agent=global_ua if is_only_legacy else "",
                    is_legacy_single=is_only_legacy,
                )
            )

    return collected


def load_sources_state(state_dir: Optional[str] = None) -> Dict[str, Dict[str, Any]]:
    """Load cached (User-Agent, format) metadata per source/domain from sources.state.json."""
    base_state = state_dir or STATE_DIR
    path = os.path.join(base_state, SOURCES_STATE_FILENAME)
    if not os.path.isfile(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict) and isinstance(data.get("sources"), dict):
            return data["sources"]
    except Exception:
        pass
    return {}


def save_sources_state(
    sources_meta: Dict[str, Dict[str, Any]],
    state_dir: Optional[str] = None,
) -> None:
    """Atomically persist per-source (UA, format) cache (0600, schema_version=1)."""
    base_state = state_dir or STATE_DIR
    try:
        with acquire_metrics_lock(run_dir=RUN_VPN_DIR, timeout=10.0):
            os.makedirs(base_state, exist_ok=True)
            path = os.path.join(base_state, SOURCES_STATE_FILENAME)
            tmp = f"{path}.tmp.{os.getpid()}"
            payload = {
                "schema_version": SCHEMA_VERSION,
                "updated_at": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()),
                "sources": sources_meta,
            }
            write_secure_json(tmp, payload)
            os.chmod(tmp, 0o600)
            os.replace(tmp, path)
    except (OSError, LockTimeoutError):
        pass


def load_sources_cache(state_dir: Optional[str] = None) -> Dict[str, Dict[str, Any]]:
    """Load last-good parsed nodes per source from sources.cache.json (0600)."""
    base_state = state_dir or STATE_DIR
    path = os.path.join(base_state, SOURCES_CACHE_FILENAME)
    if not os.path.isfile(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict) and isinstance(data.get("sources"), dict):
            return data["sources"]
    except Exception:
        pass
    return {}


def save_sources_cache(
    cache_by_source: Dict[str, Dict[str, Any]],
    state_dir: Optional[str] = None,
) -> None:
    """Atomically persist per-source last-good nodes fallback cache (0600, schema_version=1)."""
    base_state = state_dir or STATE_DIR
    try:
        with acquire_metrics_lock(run_dir=RUN_VPN_DIR, timeout=10.0):
            os.makedirs(base_state, exist_ok=True)
            path = os.path.join(base_state, SOURCES_CACHE_FILENAME)
            tmp = f"{path}.tmp.{os.getpid()}"
            payload = {
                "schema_version": SCHEMA_VERSION,
                "updated_at": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()),
                "sources": cache_by_source,
            }
            write_secure_json(tmp, payload)
            os.chmod(tmp, 0o600)
            os.replace(tmp, path)
    except (OSError, LockTimeoutError):
        pass
