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
import urllib.parse
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

from ubuntu_vpn import SCHEMA_VERSION
from ubuntu_vpn.config import (
    DEFAULT_SUB_USER_AGENT,
    ETC_DIR,
    RUN_VPN_DIR,
    STATE_DIR,
    is_truthy,
    log,
    write_secure_json,
)
from ubuntu_vpn.fetcher import (
    FALLBACK_SUB_USER_AGENTS,
    detect_hwid_panel_notice,
    fetch_subscription_with_meta,
    normalize_subscription_url,
)
from ubuntu_vpn.locking import LockTimeoutError, acquire_metrics_lock
from ubuntu_vpn.parsers import parse_subscription_payload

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


PROFILE_USER_AGENTS: Dict[str, Tuple[str, ...]] = {
    "happ": ("Happ/2.4.0", "Happ/3.7.0", "sing-box/1.12.8", "v2rayNG/1.10.0"),
    # Never include 'Clash' or 'Mihomo' in NekoBox UAs so panels serve URIs/JSON instead of Clash YAML
    "nekobox": ("NekoBox/1.3.4", "v2rayNG/1.10.0", "sing-box/1.12.8", "HiddifyNext/2.5.7"),
    "singbox": ("sing-box/1.12.8", "v2rayNG/1.10.0", "HiddifyNext/2.5.7"),
    "xray": ("v2rayNG/1.10.0", "sing-box/1.12.8", "Happ/2.4.0"),
    "auto": ("sing-box/1.12.8", "v2rayNG/1.10.0", "HiddifyNext/2.5.7"),
}


def source_sends_hwid_initially(source: SubscriptionSource) -> bool:
    """
    Red Line #5: x-hwid / x-device-* headers are sent initially ONLY when `hwid == "on"`
    or `profile == "happ"`. NEVER sent to `nekobox`, `singbox`, `xray` (with `hwid != "on"`),
    or untrusted `auto` sources on first contact.
    """
    if source.hwid == "off":
        return False
    if source.hwid == "on" or source.profile == "happ":
        return True
    return False


def source_allows_hwid_upgrade(source: SubscriptionSource) -> bool:
    """Allow HWID retry ONLY for `profile=auto` with `hwid=auto` after an explicit Happ challenge."""
    return source.profile == "auto" and source.hwid == "auto"


def build_source_ua_candidates(
    source: SubscriptionSource,
    cached_ua: str = "",
) -> Tuple[str, ...]:
    if source.user_agent and not source.is_legacy_single:
        return (source.user_agent,)

    ordered: List[str] = []
    if cached_ua:
        ordered.append(cached_ua)

    if source.is_legacy_single:
        primary = source.user_agent or DEFAULT_SUB_USER_AGENT
        if primary not in ordered:
            ordered.append(primary)
        if not source.user_agent or source.user_agent == DEFAULT_SUB_USER_AGENT:
            for alt in FALLBACK_SUB_USER_AGENTS:
                if alt not in ordered:
                    ordered.append(alt)
        return tuple(ordered)

    for ua in PROFILE_USER_AGENTS.get(source.profile, PROFILE_USER_AGENTS["auto"]):
        if ua not in ordered:
            ordered.append(ua)
    return tuple(ordered)


def source_state_key(source: SubscriptionSource) -> str:
    host = (urllib.parse.urlsplit(source.url).hostname or "").strip().lower()
    return f"{source.name}:{host}" if host else source.name


def _response_signals_happ_hwid_challenge(
    resp_headers: Mapping[str, str],
    uris: List[str],
    payload_fmt: str,
) -> bool:
    for hk in resp_headers:
        if hk.lower().startswith("x-hwid"):
            return True
    if payload_fmt == "happ-encrypted":
        return True
    notice = detect_hwid_panel_notice(uris)
    if notice and re.search(r"(hwid|устройств|device)", notice, re.IGNORECASE):
        return True
    return False


def fetch_and_parse_source(
    source: SubscriptionSource,
    *,
    use_fwmark: bool = False,
    upstream_proxy_url: str = "",
    node_filter: str = "",
    node_exclude: str = "",
    protocol_order: Optional[List[str]] = None,
    cached_ua: str = "",
    state_dir: Optional[str] = None,
    fetch_fn: Optional[Callable[..., Tuple[bytes, Dict[str, str]]]] = None,
) -> Dict[str, Any]:
    """
    Fetch and parse a single SubscriptionSource enforcing its per-source profile,
    strict HWID isolation, pinned-TLS compatibility, and User-Agent fallback matrix.
    """
    _ = state_dir
    do_fetch = fetch_fn or fetch_subscription_with_meta
    send_hwid = source_sends_hwid_initially(source)
    ua_candidates = build_source_ua_candidates(source, cached_ua=cached_ua)

    last_raw = b""
    last_headers: Dict[str, str] = {}
    last_nodes: List[Dict[str, Any]] = []
    last_stats: Dict[str, int] = {}
    last_uris: List[str] = []
    last_fmt = "empty"
    winning_ua = ua_candidates[0] if ua_candidates else DEFAULT_SUB_USER_AGENT
    first_exc: Optional[Exception] = None

    for idx, ua in enumerate(ua_candidates):
        try:
            raw_bytes, resp_hdrs = do_fetch(
                source.url,
                use_fwmark=use_fwmark,
                upstream_proxy_url=upstream_proxy_url,
                user_agent_override=ua,
                send_hwid=send_hwid,
            )
        except Exception as exc:
            if idx == 0:
                first_exc = exc
                # Network/HTTP transport failure on initial request should fail fast for caller retry/fallback
                raise
            continue

        nodes, stats, uris, fmt = parse_subscription_payload(
            raw_bytes,
            allow_insecure=source.allow_insecure,
            node_filter=node_filter,
            node_exclude=node_exclude,
            protocol_order=protocol_order,
            max_nodes=0,
            allow_pinned_tls_compat=source.pinned_tls_compat,
        )
        last_raw, last_headers, last_nodes, last_stats, last_uris, last_fmt, winning_ua = (
            raw_bytes,
            resp_hdrs,
            nodes,
            stats,
            uris,
            fmt,
            ua,
        )
        if nodes:
            break

        # Auto profile HWID challenge upgrade: ONLY if initial non-HWID response explicitly signals Happ HWID
        if idx == 0 and not send_hwid and source_allows_hwid_upgrade(source):
            if _response_signals_happ_hwid_challenge(resp_hdrs, uris, fmt):
                for happ_ua in ("Happ/2.4.0", "Happ/3.7.0"):
                    try:
                        hw_bytes, hw_hdrs = do_fetch(
                            source.url,
                            use_fwmark=use_fwmark,
                            upstream_proxy_url=upstream_proxy_url,
                            user_agent_override=happ_ua,
                            send_hwid=True,
                        )
                    except Exception:
                        continue
                    hw_nodes, hw_stats, hw_uris, hw_fmt = parse_subscription_payload(
                        hw_bytes,
                        allow_insecure=source.allow_insecure,
                        node_filter=node_filter,
                        node_exclude=node_exclude,
                        protocol_order=protocol_order,
                        max_nodes=0,
                        allow_pinned_tls_compat=source.pinned_tls_compat,
                    )
                    last_raw, last_headers, last_nodes, last_stats, last_uris, last_fmt, winning_ua = (
                        hw_bytes,
                        hw_hdrs,
                        hw_nodes,
                        hw_stats,
                        hw_uris,
                        hw_fmt,
                        happ_ua,
                    )
                    if hw_nodes:
                        send_hwid = True
                        break
                if last_nodes:
                    break

    if first_exc is not None and not last_raw:
        raise first_exc

    for node in last_nodes:
        node["source"] = source.name

    return {
        "source": source.name,
        "profile": source.profile,
        "hwid_sent": send_hwid,
        "nodes": last_nodes,
        "stats": last_stats,
        "uris": last_uris,
        "format": last_fmt,
        "winning_ua": winning_ua,
        "raw_bytes": last_raw,
        "resp_headers": last_headers,
    }
