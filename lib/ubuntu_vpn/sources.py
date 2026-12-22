"""
ubuntu-vpn Multi-Subscription Sources Registry & Per-Source State Persistence.

Supports simultaneous subscriptions (e.g. Happ/Remnawave + NekoBox) via:
  1. `/etc/devinfra-vpn/subscriptions.conf` (`0600`, `name|url|profile|options`)
  2. `VPN_SUBSCRIPTION_URLS` in `/etc/devinfra-vpn/vpn.env`
  3. `VPN_SUBSCRIPTION_URL` (100% zero-config backwards compatibility with v2.1.4)
"""

from __future__ import annotations

import concurrent.futures
import dataclasses
import json
import os
import re
import stat
import time
import urllib.error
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
    fetch_subscription_bytes,
    fetch_subscription_with_meta,
    normalize_subscription_url,
)
from ubuntu_vpn.catalog import compute_node_id
from ubuntu_vpn.locking import LockTimeoutError, acquire_metrics_lock, normalize_bootstrap_hosts
from ubuntu_vpn.parsers import _assign_unique_tags, parse_subscription_payload
from ubuntu_vpn.redaction import redact_url

_ORIG_FETCH_SUBSCRIPTION_BYTES = fetch_subscription_bytes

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
    """Reject symlinks, non-regular files, non-0600 permissions, or non-root-owned subscriptions.conf (V3-NEW-12)."""
    try:
        st = os.lstat(path)
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        log(f"Refusing to load {path}: must be a regular non-symlink file")
        return False
    mode = stat.S_IMODE(st.st_mode)
    if (mode & 0o077) != 0:
        log(f"Refusing to load {path}: insecure permissions {oct(mode)} (must be 0600)")
        return False
    if os.geteuid() == 0 and st.st_uid != 0:
        log(f"Refusing to load {path}: owner UID={st.st_uid} (must be root/0)")
        return False
    return True


def _normalize_hwid_option(raw_val: str, profile: str) -> str:
    low = (raw_val or "").strip().lower()
    # Red Line #5 / V3-NEW-01: NEVER allow HWID on nekobox profile even when hwid=on is requested
    if profile == "nekobox":
        if low in {"on", "1", "true", "yes"}:
            log("WARNING: Ignoring hwid=on for profile=nekobox (HWID isolation Red Line #5)")
        return "off"
    if low in {"on", "1", "true", "yes"}:
        return "on"
    if low in {"off", "0", "false", "no"}:
        return "off"
    if low == "auto":
        return "auto"
    if profile == "happ":
        return "on"
    if profile in {"singbox", "xray"}:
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
    raw_hwid_env = str(env_map.get("VPN_SUB_SEND_HWID") or "auto").strip().lower()
    global_ua = str(env_map.get("VPN_SUB_USER_AGENT") or "").strip()

    collected: List[SubscriptionSource] = []
    seen_urls: set[str] = set()
    used_names: set[str] = set()
    has_multi_registry = False

    # 1. /etc/devinfra-vpn/subscriptions.conf
    conf_path = os.path.join(base_etc, SOURCES_CONF_FILENAME)
    if os.path.lexists(conf_path):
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
            # V3-NEW-01: happ:// goes straight to hwid=on; plain https:// uses 2-step hwid=auto
            prof = "happ" if is_happ_link else "auto"
            if is_only_legacy:
                if raw_hwid_env in {"0", "off", "false", "no"}:
                    hwid_mode = "off"
                elif is_happ_link:
                    hwid_mode = "on"
                else:
                    hwid_mode = "auto"
            else:
                hwid_mode = _normalize_hwid_option("", prof)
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


def _save_sources_state_unlocked(
    sources_meta: Dict[str, Dict[str, Any]],
    state_dir: Optional[str] = None,
) -> None:
    base_state = state_dir or STATE_DIR
    os.makedirs(base_state, exist_ok=True)
    path = os.path.join(base_state, SOURCES_STATE_FILENAME)
    payload = {
        "schema_version": SCHEMA_VERSION,
        "updated_at": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()),
        "sources": sources_meta,
    }
    write_secure_json(path, payload)


def save_sources_state(
    sources_meta: Dict[str, Dict[str, Any]],
    state_dir: Optional[str] = None,
) -> None:
    """Atomically persist per-source (UA, format) cache (0600, schema_version=1)."""
    try:
        with acquire_metrics_lock(run_dir=RUN_VPN_DIR, timeout=10.0):
            _save_sources_state_unlocked(sources_meta, state_dir=state_dir)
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


def _save_sources_cache_unlocked(
    cache_by_source: Dict[str, Dict[str, Any]],
    state_dir: Optional[str] = None,
) -> None:
    base_state = state_dir or STATE_DIR
    os.makedirs(base_state, exist_ok=True)
    path = os.path.join(base_state, SOURCES_CACHE_FILENAME)
    payload = {
        "schema_version": SCHEMA_VERSION,
        "updated_at": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()),
        "sources": cache_by_source,
    }
    write_secure_json(path, payload)


def save_sources_cache(
    cache_by_source: Dict[str, Dict[str, Any]],
    state_dir: Optional[str] = None,
) -> None:
    """Atomically persist per-source last-good nodes fallback cache (0600, schema_version=1)."""
    try:
        with acquire_metrics_lock(run_dir=RUN_VPN_DIR, timeout=10.0):
            _save_sources_cache_unlocked(cache_by_source, state_dir=state_dir)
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
    Red Line #5 / V3-NEW-01: x-hwid / x-device-* headers are sent initially ONLY when
    `profile == "happ"` or (`hwid == "on"` and `profile != "nekobox"`). NEVER sent to
    `nekobox` (even if hwid=on), `singbox`/`xray` (with hwid!=on), or `auto` on step 1.
    """
    if source.profile == "nekobox" or source.hwid == "off":
        return False
    if source.hwid == "on" or source.profile == "happ":
        return True
    return False


def source_allows_hwid_upgrade(source: SubscriptionSource) -> bool:
    """Allow 2-step HWID retry ONLY for `profile=auto` with `hwid=auto` (never `nekobox`)."""
    if source.profile == "nekobox":
        return False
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
        primary = source.user_agent  # "" means default env/DEFAULT_SUB_USER_AGENT (passes None)
        if primary not in ordered and (primary or DEFAULT_SUB_USER_AGENT not in ordered):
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


_ORIG_FETCH_SUBSCRIPTION_WITH_META = fetch_subscription_with_meta


def _default_fetch_adapter(
    url: str,
    *,
    use_fwmark: bool = False,
    upstream_proxy_url: str = "",
    user_agent_override: Optional[str] = None,
    send_hwid: Optional[bool] = None,
    pin_redirects: bool = False,
) -> Tuple[bytes, Dict[str, str]]:
    if fetch_subscription_bytes is not _ORIG_FETCH_SUBSCRIPTION_BYTES:
        raw = fetch_subscription_bytes(
            url,
            use_fwmark=use_fwmark,
            upstream_proxy_url=upstream_proxy_url,
            user_agent_override=user_agent_override,
        )
        return raw, {}
    if fetch_subscription_with_meta is not _ORIG_FETCH_SUBSCRIPTION_WITH_META:
        return fetch_subscription_with_meta(
            url,
            use_fwmark=use_fwmark,
            upstream_proxy_url=upstream_proxy_url,
            user_agent_override=user_agent_override,
            send_hwid=send_hwid,
        )
    return fetch_subscription_with_meta(
        url,
        use_fwmark=use_fwmark,
        upstream_proxy_url=upstream_proxy_url,
        user_agent_override=user_agent_override,
        send_hwid=send_hwid,
        pin_redirects=pin_redirects,
    )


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
    pin_redirects: bool = False,
) -> Dict[str, Any]:
    """
    Fetch and parse a single SubscriptionSource enforcing its per-source profile,
    strict HWID isolation (2-step hwid=auto for plain https://), pinned-TLS compatibility,
    and User-Agent fallback matrix.
    """
    _ = state_dir
    do_fetch = fetch_fn or _default_fetch_adapter
    send_hwid = source_sends_hwid_initially(source)
    ua_candidates = build_source_ua_candidates(source, cached_ua=cached_ua)

    last_raw = b""
    last_headers: Dict[str, str] = {}
    last_nodes: List[Dict[str, Any]] = []
    last_stats: Dict[str, int] = {}
    last_uris: List[str] = []
    last_fmt = "empty"
    winning_ua = (ua_candidates[0] if ua_candidates and ua_candidates[0] else DEFAULT_SUB_USER_AGENT)
    first_exc: Optional[Exception] = None
    step2_triggered = False

    def _invoke_fetch(ua_arg: Optional[str], hw_flag: bool) -> Tuple[bytes, Dict[str, str]]:
        if fetch_fn is None:
            return _default_fetch_adapter(
                source.url,
                use_fwmark=use_fwmark,
                upstream_proxy_url=upstream_proxy_url,
                user_agent_override=ua_arg,
                send_hwid=hw_flag,
                pin_redirects=pin_redirects,
            )
        return do_fetch(
            source.url,
            use_fwmark=use_fwmark,
            upstream_proxy_url=upstream_proxy_url,
            user_agent_override=ua_arg,
            send_hwid=hw_flag,
        )

    def _try_hwid_step2() -> bool:
        nonlocal step2_triggered, send_hwid
        nonlocal last_raw, last_headers, last_nodes, last_stats, last_uris, last_fmt, winning_ua
        if step2_triggered or send_hwid or not source_allows_hwid_upgrade(source):
            return False
        step2_triggered = True
        for happ_ua in ("Happ/2.4.0", "Happ/3.7.0"):
            try:
                hw_bytes, hw_hdrs = _invoke_fetch(happ_ua, True)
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
                return True
        return False

    for idx, ua in enumerate(ua_candidates):
        ua_arg = ua if ua else None
        try:
            raw_bytes, resp_hdrs = _invoke_fetch(ua_arg, send_hwid)
        except Exception as exc:
            if idx == 0:
                first_exc = exc
                is_ua_reject = isinstance(exc, urllib.error.HTTPError) and exc.code in {400, 401, 403, 404, 406, 415, 422}
                if is_ua_reject and _try_hwid_step2():
                    first_exc = None
                    break
                # Retry alternate UAs only on client UA rejection (400/403/406) when cached_ua was tried;
                # fail fast on transport/5xx errors so bootstrap retry or fallback cache triggers without 4x delay.
                if (
                    cached_ua
                    and len(ua_candidates) > 1
                    and isinstance(exc, urllib.error.HTTPError)
                    and exc.code in {400, 403, 406}
                ):
                    continue
                if not last_raw:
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
        eff_ua = ua or os.environ.get("VPN_SUB_USER_AGENT", "").strip() or DEFAULT_SUB_USER_AGENT
        last_raw, last_headers, last_nodes, last_stats, last_uris, last_fmt, winning_ua = (
            raw_bytes,
            resp_hdrs,
            nodes,
            stats,
            uris,
            fmt,
            eff_ua,
        )
        if nodes:
            if idx > 0:
                log(
                    f"Subscription UA fallback succeeded with User-Agent='{eff_ua}' "
                    f"(format={fmt}, catalog={len(nodes)})."
                )
            break

        # 2-step hwid=auto: retry with Happ UA + x-hwid + Linux-Desktop if server signals Happ/encrypted/placeholder/0 nodes
        if idx == 0 and not send_hwid and source_allows_hwid_upgrade(source):
            if _response_signals_happ_hwid_challenge(resp_hdrs, uris, fmt) or not nodes:
                if _try_hwid_step2():
                    break

    if first_exc is not None and not last_raw:
        raise first_exc

    for node in last_nodes:
        node["source"] = source.name
        node["node_id"] = compute_node_id(node, default_source=source.name)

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


def disambiguate_merged_node_tags(nodes: List[Dict[str, Any]], multi_source: bool) -> List[Dict[str, Any]]:
    """
    Disambiguate duplicate display tags across multiple subscription sources by prefixing
    colliding tags with `[source] ` (keeping non-colliding tags untouched so existing pins stay exact),
    then enforce global uniqueness across all outbounds.
    """
    if not nodes:
        return nodes
    if multi_source:
        sources_by_tag: Dict[str, set[str]] = {}
        for node in nodes:
            tag = str(node.get("tag") or "").strip()
            src = str(node.get("source") or "default").strip()
            if tag:
                sources_by_tag.setdefault(tag, set()).add(src)
        for node in nodes:
            tag = str(node.get("tag") or "").strip()
            src = str(node.get("source") or "default").strip()
            if tag and len(sources_by_tag.get(tag, ())) > 1:
                prefix = f"[{src}] "
                if not tag.startswith(prefix):
                    node["raw_tag"] = tag
                    node["tag"] = f"{prefix}{tag}"
    for node in nodes:
        if isinstance(node, dict):
            node["node_id"] = compute_node_id(node)
    return _assign_unique_tags(nodes)


def _empty_agg_stats() -> Dict[str, int]:
    return {
        "total_uris": 0,
        "skipped_xhttp": 0,
        "skipped_vless_enc": 0,
        "skipped_insecure": 0,
        "skipped_ssrf": 0,
        "skipped_invalid": 0,
        "skipped_unsupported": 0,
        "skipped_filtered": 0,
        "skipped_duplicate": 0,
        "pinned_tls_compat": 0,
    }


def fetch_all_configured_sources(
    sources: List[SubscriptionSource],
    *,
    cold_start: bool = False,
    had_existing_active: bool = False,
    upstream_proxy_url: str = "",
    node_filter: str = "",
    node_exclude: str = "",
    protocol_order: Optional[List[str]] = None,
    state_dir: Optional[str] = None,
    persist_caches: bool = True,
    bootstrap_fn: Optional[Callable[..., Any]] = None,
    fetch_fn: Optional[Callable[..., Tuple[bytes, Dict[str, str]]]] = None,
) -> Dict[str, Any]:
    """
    Fetch and parse all configured SubscriptionSources concurrently inside a single
    batched `bootstrap-allow` window, persist winning `(User-Agent, format)` in
    `sources.state.json`, and fall back to last-good cached nodes (`sources.cache.json`)
    for any source experiencing a temporary outage.
    """
    base_state = state_dir or STATE_DIR
    sources_state = load_sources_state(base_state)
    sources_cache = load_sources_cache(base_state)

    all_hosts = list(
        normalize_bootstrap_hosts(
            (urllib.parse.urlsplit(s.url).hostname or "").strip() for s in sources
        )
    )

    def _run_pool(
        batch: List[SubscriptionSource],
        *,
        pin_redirects: bool,
    ) -> Tuple[Dict[str, Dict[str, Any]], Dict[str, Exception]]:
        res_map: Dict[str, Dict[str, Any]] = {}
        err_map: Dict[str, Exception] = {}
        if len(batch) == 1:
            src = batch[0]
            cached_ua = str((sources_state.get(source_state_key(src)) or {}).get("ua") or "")
            try:
                # F-P0-03: NEVER bypass DEVINFRA_BS with use_fwmark=True during bootstrap window
                res_map[src.name] = fetch_and_parse_source(
                    src,
                    use_fwmark=False,
                    upstream_proxy_url=upstream_proxy_url,
                    node_filter=node_filter,
                    node_exclude=node_exclude,
                    protocol_order=protocol_order,
                    cached_ua=cached_ua,
                    state_dir=base_state,
                    fetch_fn=fetch_fn,
                    pin_redirects=pin_redirects,
                )
            except Exception as exc:
                err_map[src.name] = exc
            return res_map, err_map

        workers = min(8, len(batch))
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            futs = {
                pool.submit(
                    fetch_and_parse_source,
                    src,
                    use_fwmark=False,
                    upstream_proxy_url=upstream_proxy_url,
                    node_filter=node_filter,
                    node_exclude=node_exclude,
                    protocol_order=protocol_order,
                    cached_ua=str((sources_state.get(source_state_key(src)) or {}).get("ua") or ""),
                    state_dir=base_state,
                    fetch_fn=fetch_fn,
                    pin_redirects=pin_redirects,
                ): src
                for src in batch
            }
            for fut in concurrent.futures.as_completed(futs):
                src = futs[fut]
                try:
                    res_map[src.name] = fut.result()
                except Exception as exc:
                    err_map[src.name] = exc
        return res_map, err_map

    def _call_bootstrap(action: str, *hosts: str) -> bool:
        if bootstrap_fn is None:
            return False
        try:
            rc = bootstrap_fn(action, *hosts)
            if rc is False:
                log(f"ERROR: {action} failed for {', '.join(hosts) if hosts else 'DEVINFRA_BS'}")
                return False
            return True
        except Exception as exc:
            log(f"ERROR: {action} raised exception: {exc}")
            return False

    bootstrap_opened = False
    results_by_name: Dict[str, Dict[str, Any]] = {}
    errors_by_name: Dict[str, Exception] = {}

    try:
        if cold_start and all_hosts and not had_existing_active and bootstrap_fn is not None:
            log(f"Cold-start bootstrap: temporarily allowing HTTPS to {', '.join(all_hosts)}")
            bootstrap_opened = _call_bootstrap("bootstrap-allow", *all_hosts)

        if len(sources) == 1:
            log(f"Fetching subscription from {redact_url(sources[0].url)}")
        elif sources:
            summary_list = ", ".join(f"{s.name}={redact_url(s.url)}" for s in sources)
            log(f"Fetching {len(sources)} subscriptions in parallel ({summary_list})")

        results_by_name, errors_by_name = _run_pool(sources, pin_redirects=bootstrap_opened)

        if errors_by_name and not bootstrap_opened and bootstrap_fn is not None:
            retry_sources = [
                s
                for s in sources
                if s.name in errors_by_name and (urllib.parse.urlsplit(s.url).hostname or "").strip()
            ]
            retry_hosts = list(
                normalize_bootstrap_hosts((urllib.parse.urlsplit(s.url).hostname or "").strip() for s in retry_sources)
            )
            if retry_hosts:
                first_err = next(iter(errors_by_name.values()))
                log(
                    f"Tunnel fetch failed ({first_err}); retrying once via scoped "
                    f"bootstrap-allow (DEVINFRA_BS) for {', '.join(retry_hosts)}"
                )
                if _call_bootstrap("bootstrap-allow", *retry_hosts):
                    bootstrap_opened = True
                    retry_res, retry_errs = _run_pool(retry_sources, pin_redirects=True)
                    for s in retry_sources:
                        if s.name in retry_res:
                            results_by_name[s.name] = retry_res[s.name]
                            errors_by_name.pop(s.name, None)
                        elif s.name in retry_errs:
                            errors_by_name[s.name] = retry_errs[s.name]
    finally:
        if bootstrap_opened and bootstrap_fn is not None:
            _call_bootstrap("bootstrap-revoke")
            bootstrap_opened = False

    now_str = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime())
    merged_nodes: List[Dict[str, Any]] = []
    merged_uris: List[str] = []
    agg_stats = _empty_agg_stats()
    formats: List[str] = []
    unusable_results: List[Dict[str, Any]] = []
    state_updates: Dict[str, Dict[str, Any]] = {}
    cache_updates: Dict[str, Dict[str, Any]] = {}
    used_fallback_sources: List[str] = []

    for src in sources:
        res = results_by_name.get(src.name)
        err = errors_by_name.get(src.name)
        if res is not None and res.get("nodes"):
            src_nodes = list(res["nodes"])
            src_uris = list(res.get("uris") or [])
            merged_nodes.extend(src_nodes)
            merged_uris.extend(src_uris)
            for k in agg_stats:
                agg_stats[k] += int((res.get("stats") or {}).get(k, 0))
            formats.append(str(res.get("format") or "uris"))

            st_key = source_state_key(src)
            new_st = {
                "ua": res["winning_ua"],
                "format": res["format"],
                "source": src.name,
                "catalog_count": len(src_nodes),
                "stats": dict(res.get("stats") or {}),
                "updated_at": now_str,
            }
            if sources_state.get(st_key) != new_st:
                state_updates[st_key] = new_st

            cache_updates[src.name] = {
                "nodes": src_nodes,
                "uris": src_uris,
                "format": res["format"],
                "updated_at": now_str,
            }
            continue

        # Live fetch failed or yielded 0 usable nodes -> check last-good per-source cache
        cached_entry = sources_cache.get(src.name)
        cached_nodes_raw = cached_entry.get("nodes") if isinstance(cached_entry, dict) else None
        if isinstance(cached_nodes_raw, list) and cached_nodes_raw:
            cached_nodes = [dict(n, source=src.name) for n in cached_nodes_raw if isinstance(n, dict)]
            cached_uris = [str(u) for u in (cached_entry.get("uris") or []) if isinstance(u, str)]
            reason = str(err) if err is not None else f"0 usable nodes (format={res['format'] if res else 'empty'})"
            log(
                f"WARNING: Source '{src.name}' ({redact_url(src.url)}) update failed ({reason}); "
                f"using {len(cached_nodes)} last-good cached nodes from {cached_entry.get('updated_at', 'cache')}."
            )
            merged_nodes.extend(cached_nodes)
            merged_uris.extend(cached_uris)
            formats.append(f"{cached_entry.get('format', 'cached')}:cached")
            used_fallback_sources.append(src.name)
        else:
            if err is not None:
                log(f"Subscription update failed ({redact_url(src.url)}): {err}")
            elif res is not None:
                for k in agg_stats:
                    agg_stats[k] += int((res.get("stats") or {}).get(k, 0))
                merged_uris.extend(list(res.get("uris") or []))
                formats.append(str(res.get("format") or "empty"))
                unusable_results.append(res)
                st_key = source_state_key(src)
                state_updates[st_key] = {
                    "ua": res.get("winning_ua") or "",
                    "format": res.get("format") or "empty",
                    "source": src.name,
                    "catalog_count": 0,
                    "stats": dict(res.get("stats") or {}),
                    "updated_at": now_str,
                }

    merged_nodes = disambiguate_merged_node_tags(merged_nodes, multi_source=len(sources) > 1)

    # V3-NEW-14: perform full load-merge-save RMW under metrics.lock
    if persist_caches and (state_updates or cache_updates):
        try:
            with acquire_metrics_lock(run_dir=RUN_VPN_DIR, timeout=10.0):
                if state_updates:
                    cur_state = load_sources_state(base_state)
                    cur_state.update(state_updates)
                    _save_sources_state_unlocked(cur_state, state_dir=base_state)
                if cache_updates:
                    cur_cache = load_sources_cache(base_state)
                    cur_cache.update(cache_updates)
                    _save_sources_cache_unlocked(cur_cache, state_dir=base_state)
        except (OSError, LockTimeoutError):
            pass

    fmt_label = "+".join(dict.fromkeys(formats)) if formats else "empty"
    return {
        "nodes": merged_nodes,
        "uris": merged_uris,
        "stats": agg_stats,
        "format": fmt_label,
        "unusable_results": unusable_results,
        "used_fallback_sources": used_fallback_sources,
        "errors": errors_by_name,
    }
