"""ubuntu-vpn module: ubuntu_vpn.reputation (Python 3.10+ stdlib only)."""

from __future__ import annotations

import concurrent.futures
import ipaddress
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

from ubuntu_vpn import SCHEMA_VERSION
from ubuntu_vpn.config import RUN_VPN_DIR, STATE_DIR, is_ssrf_host, log
from ubuntu_vpn.locking import LockTimeoutError, acquire_metrics_lock

IP_REPUTATION_CACHE_FILENAME = "ip_reputation_cache.json"
ENTRY_IP_TTL_SECONDS = 24 * 3600  # 24h for entry DNS IP
EXIT_IP_TTL_SECONDS = 72 * 3600   # 72h for tunnel-verified exit IP (*)


def _empty_rep_cache() -> Dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "updated_at": "",
        "entry_ip": {},
        "exit_ip": {},
    }


def load_ip_reputation_cache(state_dir: Optional[str] = None) -> Dict[str, Any]:
    base_state = state_dir or STATE_DIR
    path = os.path.join(base_state, IP_REPUTATION_CACHE_FILENAME)
    if not os.path.isfile(path):
        return _empty_rep_cache()
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict):
            entry_map = data.get("entry_ip") if isinstance(data.get("entry_ip"), dict) else {}
            exit_map = data.get("exit_ip") if isinstance(data.get("exit_ip"), dict) else {}
            return {
                "schema_version": SCHEMA_VERSION,
                "updated_at": str(data.get("updated_at") or ""),
                "entry_ip": dict(entry_map),
                "exit_ip": dict(exit_map),
            }
    except Exception:
        pass
    return _empty_rep_cache()


def save_ip_reputation_cache(cache_obj: Dict[str, Any], state_dir: Optional[str] = None) -> None:
    """Atomically persist non-secret IP reputation TTL cache (0644, schema_version=1)."""
    base_state = state_dir or STATE_DIR
    try:
        with acquire_metrics_lock(run_dir=RUN_VPN_DIR, timeout=10.0):
            os.makedirs(base_state, exist_ok=True)
            path = os.path.join(base_state, IP_REPUTATION_CACHE_FILENAME)
            tmp = f"{path}.tmp.{os.getpid()}"
            payload = {
                "schema_version": SCHEMA_VERSION,
                "updated_at": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()),
                "entry_ip": dict(cache_obj.get("entry_ip") or {}),
                "exit_ip": dict(cache_obj.get("exit_ip") or {}),
            }
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(payload, f, indent=2, ensure_ascii=False)
                f.write("\n")
            os.chmod(tmp, 0o644)
            os.replace(tmp, path)
    except (OSError, LockTimeoutError):
        pass


def get_cached_ip_reputation(
    ip_str: str,
    *,
    kind: str = "entry_ip",
    state_dir: Optional[str] = None,
    now_ts: Optional[float] = None,
    cache_obj: Optional[Dict[str, Any]] = None,
) -> Optional[Dict[str, Any]]:
    """
    Look up cached reputation strictly within the requested `kind` namespace:
      - `kind="entry_ip"` -> 24h TTL, `verified_exit=False`
      - `kind="exit_ip"`  -> 72h TTL, `verified_exit=True` (`*` badge)
    Never cross-reads `entry_ip` into `exit_ip` or vice versa.
    """
    if kind not in {"entry_ip", "exit_ip"}:
        raise ValueError(f"Invalid reputation cache kind: {kind}")
    cleaned = (ip_str or "").strip()
    if not cleaned:
        return None
    now = time.time() if now_ts is None else float(now_ts)
    ttl = ENTRY_IP_TTL_SECONDS if kind == "entry_ip" else EXIT_IP_TTL_SECONDS
    data = cache_obj if cache_obj is not None else load_ip_reputation_cache(state_dir)
    bucket = data.get(kind) if isinstance(data.get(kind), dict) else {}
    rec = bucket.get(cleaned)
    if not isinstance(rec, dict) or rec.get("kind") != kind:
        return None
    try:
        checked_ts = float(rec.get("checked_ts") or 0.0)
    except (TypeError, ValueError):
        return None
    age = now - checked_ts
    if age < -60.0 or age > ttl:
        return None
    out = dict(rec)
    out["verified_exit"] = (kind == "exit_ip")
    return out


def upsert_ip_reputation_cache(
    entries: Dict[str, Dict[str, Any]],
    *,
    kind: str = "entry_ip",
    state_dir: Optional[str] = None,
    now_ts: Optional[float] = None,
) -> None:
    if kind not in {"entry_ip", "exit_ip"} or not entries:
        return
    now = time.time() if now_ts is None else float(now_ts)
    cache_obj = load_ip_reputation_cache(state_dir)
    # Prune expired entries across both buckets to bound file size cleanly
    for b_kind, b_ttl in (("entry_ip", ENTRY_IP_TTL_SECONDS), ("exit_ip", EXIT_IP_TTL_SECONDS)):
        bucket = cache_obj.get(b_kind) or {}
        cache_obj[b_kind] = {
            k: v
            for k, v in bucket.items()
            if isinstance(v, dict) and (now - float(v.get("checked_ts") or 0.0)) <= b_ttl
        }
    target_bucket = cache_obj[kind]
    is_exit = (kind == "exit_ip")
    for raw_ip, val in entries.items():
        ip_s = (raw_ip or "").strip()
        if not ip_s or is_ssrf_host(ip_s) or not isinstance(val, dict) or not val.get("ip_flag"):
            continue
        try:
            ipaddress.IPv4Address(ip_s)
        except ValueError:
            continue
        rec = {
            "kind": kind,
            "checked_ts": now,
            "ip_flag": str(val.get("ip_flag") or "CLEAN"),
            "ip_flags": list(val.get("ip_flags") or []),
            "hosting": bool(val.get("hosting", False)),
            "proxy": bool(val.get("proxy", False)),
            "mobile": bool(val.get("mobile", False)),
            "is_vpn": bool(val.get("is_vpn", False)),
            "country": str(val.get("country") or ""),
            "org": str(val.get("org") or ""),
            "verified_exit": is_exit,
        }
        target_bucket[ip_s] = rec
    save_ip_reputation_cache(cache_obj, state_dir=state_dir)

def classify_ip_reputation(
    hosting: bool = False,
    proxy: bool = False,
    mobile: bool = False,
    is_vpn: bool = False,
    is_tor: bool = False,
) -> Tuple[str, List[str]]:
    """Classify explicit VPN/Proxy/Hosting/Mobile flags into a concise badge + flag list."""
    flags: List[str] = []
    if is_vpn:
        flags.append("vpn")
    if proxy:
        flags.append("proxy")
    if hosting:
        flags.append("hosting")
    if is_tor:
        flags.append("tor")
    if mobile:
        flags.append("mobile")

    if is_tor:
        return "TOR/VPN", flags
    if is_vpn and proxy:
        return "VPN/PROXY", flags
    if is_vpn:
        return "VPN", flags
    if proxy and hosting:
        return "VPN/PROXY", flags
    if proxy:
        return "PROXY/VPN", flags
    if hosting:
        return "VPN/HOSTING", flags
    if mobile:
        return "MOBILE/LTE", flags
    return "CLEAN", flags


def is_clean_metric(metric: Optional[Dict[str, Any]]) -> bool:
    if not isinstance(metric, dict):
        return False
    return str(metric.get("ip_flag") or "").upper() == "CLEAN"


def format_latency_badge(metric: Optional[Dict[str, Any]]) -> str:
    if not isinstance(metric, dict) or ("reachable" not in metric and metric.get("latency_ms") is None):
        return "  n/a  "
    if metric.get("reachable") is False:
        if metric.get("tcp_reachable") is True and metric.get("probe_stage") == "tcp_only":
            return "TCP-OK?"
        return "TIMEOUT"
    ms = metric.get("latency_ms")
    if isinstance(ms, (int, float)) and ms > 0:
        return f"{int(round(ms)):4d} ms"
    return "  n/a  "


def format_ip_reputation_badge(metric: Optional[Dict[str, Any]]) -> str:
    if not isinstance(metric, dict) or not metric.get("ip_flag"):
        return "UNCHECKED"
    flag = str(metric["ip_flag"]).upper()
    suffix = "*" if metric.get("verified_exit") else ""
    return f"{flag}{suffix}"


def _check_single_ip_via_ipapi_is(
    ip_str: str,
    opener: urllib.request.OpenerDirector,
    timeout: float = 8.0,
) -> Tuple[str, Optional[Dict[str, Any]], int]:
    """Query https://api.ipapi.is/?q=<ip> for explicit VPN/Proxy/Datacenter flags. Returns (ip, data_or_None, http_status)."""
    url = f"https://api.ipapi.is/?q={urllib.parse.quote(ip_str, safe='')}"
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "ubuntu-vpn-urltest/2.1", "Accept": "application/json"},
    )
    try:
        with opener.open(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="ignore"))
        if not isinstance(data, dict) or not data.get("ip"):
            return ip_str, None, 200
        is_vpn = bool(data.get("is_vpn", False))
        is_proxy = bool(data.get("is_proxy", False))
        is_dc = bool(data.get("is_datacenter", False))
        is_mob = bool(data.get("is_mobile", False))
        is_tor = bool(data.get("is_tor", False))
        ip_flag, ip_flags = classify_ip_reputation(
            hosting=is_dc,
            proxy=is_proxy,
            mobile=is_mob,
            is_vpn=is_vpn,
            is_tor=is_tor,
        )
        loc_obj = data.get("location") if isinstance(data.get("location"), dict) else {}
        asn_obj = data.get("asn") if isinstance(data.get("asn"), dict) else {}
        comp_obj = data.get("company") if isinstance(data.get("company"), dict) else {}
        return (
            ip_str,
            {
                "ip_flag": ip_flag,
                "ip_flags": ip_flags,
                "is_vpn": is_vpn,
                "hosting": is_dc,
                "proxy": is_proxy,
                "mobile": is_mob,
                "country": str(loc_obj.get("country_code") or "").strip(),
                "org": str(asn_obj.get("org") or asn_obj.get("descr") or comp_obj.get("name") or "").strip(),
            },
            200,
        )
    except urllib.error.HTTPError as exc:
        return ip_str, None, int(exc.code)
    except Exception:
        return ip_str, None, 0


def _batch_check_ip_reputation(
    ips: List[str],
    timeout: float = 12.0,
    state_dir: Optional[str] = None,
    now_ts: Optional[float] = None,
) -> Dict[str, Dict[str, Any]]:
    """
    Bulk-check VPN/Proxy/Hosting/Mobile flags for up to hundreds of IPs using the 24h
    `entry_ip` disk TTL cache (`ip_reputation_cache.json`), querying `ip-api.com/batch`
    (and HTTPS `api.ipapi.is/?q=<ip>` fallback) ONLY for uncached or expired IPs.
    """
    unique_ips: List[str] = []
    seen = set()
    for raw in ips:
        cleaned = (raw or "").strip()
        if not cleaned or cleaned in seen or is_ssrf_host(cleaned):
            continue
        try:
            ipaddress.IPv4Address(cleaned)
        except ValueError:
            continue
        seen.add(cleaned)
        unique_ips.append(cleaned)

    out: Dict[str, Dict[str, Any]] = {}
    if not unique_ips:
        return out

    use_disk_cache = (state_dir is not None) or (os.path.isdir(STATE_DIR) and os.access(STATE_DIR, os.W_OK))
    eff_state_dir = state_dir or STATE_DIR
    uncached_ips: List[str] = []
    if use_disk_cache:
        cache_obj = load_ip_reputation_cache(eff_state_dir)
        for ip_s in unique_ips:
            hit = get_cached_ip_reputation(
                ip_s,
                kind="entry_ip",
                state_dir=eff_state_dir,
                now_ts=now_ts,
                cache_obj=cache_obj,
            )
            if hit is not None:
                hit["verified_exit"] = False
                out[ip_s] = hit
            else:
                uncached_ips.append(ip_s)
    else:
        uncached_ips = list(unique_ips)

    if not uncached_ips:
        return out

    fresh_fetched: Dict[str, Dict[str, Any]] = {}
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    fields = "query,status,countryCode,isp,org,as,mobile,proxy,hosting"
    for offset in range(0, len(uncached_ips), 100):
        chunk = uncached_ips[offset : offset + 100]
        body = json.dumps(chunk).encode("utf-8")
        last_exc: Optional[Exception] = None
        rows: Any = None
        for attempt in range(2):
            req = urllib.request.Request(
                f"http://ip-api.com/batch?fields={fields}",
                data=body,
                headers={
                    "Content-Type": "application/json",
                    "User-Agent": "ubuntu-vpn-urltest/2.1",
                },
                method="POST",
            )
            try:
                with opener.open(req, timeout=timeout) as resp:
                    rows = json.loads(resp.read().decode("utf-8", errors="ignore"))
                last_exc = None
                break
            except urllib.error.HTTPError as exc:
                last_exc = exc
                if exc.code == 429:
                    break
                if attempt == 0:
                    time.sleep(0.6)
            except Exception as exc:
                last_exc = exc
                if attempt == 0:
                    time.sleep(0.6)
        if last_exc is not None:
            log(f"Batch IP reputation lookup warning (ip-api.com offset={offset}): {last_exc}")
            continue
        if not isinstance(rows, list):
            continue
        for row in rows:
            if not isinstance(row, dict) or row.get("status") != "success":
                continue
            q_ip = str(row.get("query") or "").strip()
            if not q_ip:
                continue
            hosting = bool(row.get("hosting", False))
            proxy = bool(row.get("proxy", False))
            mobile = bool(row.get("mobile", False))
            ip_flag, ip_flags = classify_ip_reputation(
                hosting=hosting,
                proxy=proxy,
                mobile=mobile,
            )
            rec_row = {
                "ip_flag": ip_flag,
                "ip_flags": ip_flags,
                "hosting": hosting,
                "proxy": proxy,
                "mobile": mobile,
                "country": str(row.get("countryCode") or "").strip(),
                "org": str(row.get("as") or row.get("org") or row.get("isp") or "").strip(),
                "verified_exit": False,
            }
            out[q_ip] = rec_row
            fresh_fetched[q_ip] = rec_row

    # HTTPS fallback via api.ipapi.is/?q=<ip> if ip-api.com/batch failed or missed IPs
    missing = [ip for ip in uncached_ips if ip not in out]
    if missing:
        log(
            f"IP reputation fallback: checking {min(len(missing), 60)}/{len(missing)} remaining IPs via https://api.ipapi.is/"
        )
        rate_limited = False
        batch_slice = missing[:60]
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(6, len(batch_slice))) as pool:
            for start in range(0, len(batch_slice), 6):
                if rate_limited:
                    break
                sub = batch_slice[start : start + 6]
                futs = [pool.submit(_check_single_ip_via_ipapi_is, ip_s, opener, 8.0) for ip_s in sub]
                for fut in concurrent.futures.as_completed(futs):
                    try:
                        ip_s, rep_data, code = fut.result()
                        if rep_data:
                            rep_data["verified_exit"] = False
                            out[ip_s] = rep_data
                            fresh_fetched[ip_s] = rep_data
                        elif code == 429:
                            rate_limited = True
                    except Exception:
                        pass

    if use_disk_cache and fresh_fetched:
        upsert_ip_reputation_cache(
            fresh_fetched,
            kind="entry_ip",
            state_dir=eff_state_dir,
            now_ts=now_ts,
        )
    return out
