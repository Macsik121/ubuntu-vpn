"""ubuntu-vpn module: ubuntu_vpn.reputation (Python 3.10+ stdlib only)."""

from __future__ import annotations

import concurrent.futures
import ipaddress
import json
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

from ubuntu_vpn.config import is_ssrf_host, log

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


def _batch_check_ip_reputation(ips: List[str], timeout: float = 12.0) -> Dict[str, Dict[str, Any]]:
    """
    Bulk-check VPN/Proxy/Hosting/Mobile flags for up to hundreds of IPs using ip-api.com/batch
    (100 IPs per HTTP POST with retry), automatically falling back to HTTPS api.ipapi.is/?q=<ip>
    for any IPs missed due to HTTP blocking, timeouts, or rate limits.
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

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    fields = "query,status,countryCode,isp,org,as,mobile,proxy,hosting"
    for offset in range(0, len(unique_ips), 100):
        chunk = unique_ips[offset : offset + 100]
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
            out[q_ip] = {
                "ip_flag": ip_flag,
                "ip_flags": ip_flags,
                "hosting": hosting,
                "proxy": proxy,
                "mobile": mobile,
                "country": str(row.get("countryCode") or "").strip(),
                "org": str(row.get("as") or row.get("org") or row.get("isp") or "").strip(),
            }

    # HTTPS fallback via api.ipapi.is/?q=<ip> if ip-api.com/batch failed or missed IPs
    missing = [ip for ip in unique_ips if ip not in out]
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
                            out[ip_s] = rep_data
                        elif code == 429:
                            rate_limited = True
                    except Exception:
                        pass
    return out
