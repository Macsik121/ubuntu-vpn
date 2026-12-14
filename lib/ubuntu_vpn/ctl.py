#!/usr/bin/env python3
"""
ubuntu-vpn lightweight control-plane helpers for `lib/vpn-ctl.sh` (stdlib only).

Replaces the former inline `python3 - <<'PYEOF'` heredocs in `vpn-ctl.sh` with one
explicit, testable module. Deliberately imports ONLY the standard library so each call
stays cheap (no subscription/builder stack is loaded for status/select helpers).

Security notes:
- The Clash API secret is read from its 0600/0640 file, never passed on argv.
- Invoke by absolute path with `python3 -E -s` (never `-m` from an untrusted CWD).
"""

from __future__ import annotations

import concurrent.futures
import ipaddress
import json
import os
import random
import shutil
import socket
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.request
from typing import Any, Callable, Dict, List, Optional, Tuple

GENERATE_204_URLS = (
    "https://www.gstatic.com/generate_204",
    "https://cp.cloudflare.com/generate_204",
)


def _read_secret(secret_file: str) -> str:
    try:
        with open(secret_file, "r", encoding="utf-8") as f:
            return "".join(f.read().split())
    except OSError:
        return ""


def _atomic_write_json(path: str, obj: Any, suffix: str) -> None:
    tmp = path + suffix
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=2, ensure_ascii=False)
        f.write("\n")
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def _read_stdin_json() -> Dict[str, Any]:
    try:
        data = json.loads(sys.stdin.read() or "{}")
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _curl_bin() -> str:
    return shutil.which("curl") or ""


# ------------------------------------------------------------------------------
# probe-egress: parallel generate_204 check (4s worst case)
# ------------------------------------------------------------------------------
def cmd_probe_egress(_args: List[str]) -> int:
    curl_bin = _curl_bin()
    if not curl_bin:
        return 1

    def _probe(u: str) -> bool:
        try:
            p = subprocess.run(
                [curl_bin, "-4", "--noproxy", "*", "-sS", "--connect-timeout", "2", "--max-time", "4",
                 "-o", "/dev/null", "-w", "%{http_code}", u],
                capture_output=True,
                text=True,
            )
            return p.stdout.strip() in {"204", "200"}
        except Exception:
            return False

    pool = concurrent.futures.ThreadPoolExecutor(max_workers=2)
    futs = [pool.submit(_probe, u) for u in GENERATE_204_URLS]
    ok = False
    try:
        for fut in concurrent.futures.as_completed(futs):
            if fut.result():
                ok = True
                break
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
    return 0 if ok else 1


# ------------------------------------------------------------------------------
# set-default-node <config.active.json> <tag>
# ------------------------------------------------------------------------------
def cmd_set_default_node(args: List[str]) -> int:
    if len(args) != 2:
        sys.stderr.write("usage: set-default-node <config.active.json> <tag>\n")
        return 64
    cfg_path, target = args
    with open(cfg_path, "r", encoding="utf-8") as f:
        cfg = json.load(f)
    for ob in cfg.get("outbounds") or []:
        if isinstance(ob, dict) and ob.get("tag") == "proxy-select":
            if target not in list(ob.get("outbounds") or []):
                sys.stderr.write(f"Node '{target}' not found in proxy-select outbounds\n")
                return 2
            ob["default"] = target
            _atomic_write_json(cfg_path, cfg, ".sel.tmp")
            return 0
    sys.stderr.write("proxy-select outbound not found\n")
    return 3


# ------------------------------------------------------------------------------
# sync-runtime <config.active.json> <clash_secret path> <dns_port>
# ------------------------------------------------------------------------------
def cmd_sync_runtime(args: List[str]) -> int:
    if len(args) != 3:
        return 64
    cfg_path, secret_path, dns_port_s = args
    try:
        dns_port = int(dns_port_s)
        if not (1 <= dns_port <= 65535):
            dns_port = 1053
    except ValueError:
        dns_port = 1053

    with open(cfg_path, "r", encoding="utf-8") as f:
        cfg = json.load(f)
    if not isinstance(cfg, dict):
        return 0

    # ST-G9: align stale dns-in listen_port (e.g. legacy 5353 -> 1053)
    modified = False
    for ib in cfg.get("inbounds") or []:
        if isinstance(ib, dict) and ib.get("tag") == "dns-in":
            if ib.get("listen_port") != dns_port or ib.get("listen") != "127.0.0.1":
                ib["listen"] = "127.0.0.1"
                ib["listen_port"] = dns_port
                modified = True
    if modified:
        _atomic_write_json(cfg_path, cfg, ".dns.tmp")

    # Restore clash_secret after tmpfs reboot if missing/empty
    if not (os.path.isfile(secret_path) and os.path.getsize(secret_path) > 0):
        secret = str(((cfg.get("experimental") or {}).get("clash_api") or {}).get("secret") or "").strip()
        if secret:
            tmp = secret_path + ".tmp"
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(secret + "\n")
            os.replace(tmp, secret_path)
            mode = 0o600
            try:
                import grp

                gid = grp.getgrnam("vpnstatus").gr_gid
                os.chown(secret_path, 0, gid)
                mode = 0o640
            except Exception:
                pass
            os.chmod(secret_path, mode)
    return 0


# ------------------------------------------------------------------------------
# Clash API helpers (secret read from file)
# ------------------------------------------------------------------------------
def _clash_proxies(api_url: str, secret: str, timeout: float) -> Dict[str, Any]:
    req = urllib.request.Request(f"{api_url}/proxies", headers={"Authorization": f"Bearer {secret}"})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode("utf-8", errors="ignore"))
    return data.get("proxies", {}) if isinstance(data, dict) else {}


def _configured_selector(active_cfg: str) -> Tuple[List[str], str]:
    with open(active_cfg, "r", encoding="utf-8") as f:
        cfg = json.load(f)
    for ob in cfg.get("outbounds") or []:
        if isinstance(ob, dict) and ob.get("tag") == "proxy-select":
            return [n for n in (ob.get("outbounds") or []) if n != "direct"], str(ob.get("default", ""))
    return [], ""


def cmd_clash_list(args: List[str]) -> int:
    if len(args) != 4:
        return 64
    api_url, secret_file, cur_mode, active_cfg = args
    secret = _read_secret(secret_file)
    try:
        proxies = _clash_proxies(api_url, secret, timeout=3)
    except (urllib.error.URLError, OSError, TimeoutError, ValueError) as exc:
        if cur_mode == "direct":
            sys.stderr.write(
                "[vpn-ctl] NOTE: VPN is currently in DIRECT mode (sing-box stopped). "
                "Run 'sudo vpn-ctl strict' (or 'sudo vpn-ctl select <num>') to re-enable VPN.\n"
            )
            if os.path.isfile(active_cfg):
                try:
                    opts, dflt = _configured_selector(active_cfg)
                    if opts:
                        print(f"Configured nodes (VPN stopped; default: {dflt}):")
                        for idx, name in enumerate(opts, 1):
                            mark = "*" if name == dflt else " "
                            print(f" {mark} {idx:2d}. {name}")
                        return 0
                except Exception:
                    pass
        sys.stderr.write(
            f"[vpn-ctl] ERROR: Clash API unreachable at {api_url} ({type(exc).__name__}). "
            "Check: sudo journalctl -u devinfra-sing-box -n 20 --no-pager\n"
        )
        return 1

    sel = proxies.get("proxy-select", {})
    now = sel.get("now", "")
    auto_now = (proxies.get("auto-proxy") or {}).get("now", "")
    options = [n for n in (sel.get("all") or []) if n != "direct"]
    print(f"Active selector: {now}" + (f" -> {auto_now}" if now == "auto-proxy" and auto_now else ""))
    for idx, name in enumerate(options, 1):
        hist = (proxies.get(name) or {}).get("history") or []
        delay = hist[-1].get("delay") if hist else None
        delay_str = f"{int(delay)} ms" if isinstance(delay, (int, float)) and delay > 0 else "n/a"
        mark = "*" if name == now else " "
        print(f" {mark} {idx:2d}. {name} ({delay_str})")
    return 0


def cmd_resolve_index(args: List[str]) -> int:
    if len(args) != 4:
        return 64
    api_url, secret_file, active_cfg, idx_s = args
    try:
        idx = int(idx_s)
    except ValueError:
        return 1
    options: List[str] = []
    secret = _read_secret(secret_file)
    if secret:
        try:
            proxies = _clash_proxies(api_url, secret, timeout=2)
            options = [n for n in (proxies.get("proxy-select", {}).get("all") or []) if n != "direct"]
        except Exception:
            options = []
    if not options and os.path.isfile(active_cfg):
        try:
            options, _ = _configured_selector(active_cfg)
        except Exception:
            options = []
    if 1 <= idx <= len(options):
        print(options[idx - 1])
        return 0
    return 1


# ------------------------------------------------------------------------------
# select message formatters (JSON on stdin)
# ------------------------------------------------------------------------------
def cmd_preflight_msg(args: List[str]) -> int:
    kind = args[0] if args else "ok"
    prev = (args[1] if len(args) > 1 else "") or "previous server"
    d = _read_stdin_json()
    tag = d.get("tag") or ""
    if kind == "reject":
        err = d.get("error") or "unreachable"
        print(f"[vpn-ctl] REJECTED: '{tag or 'target'}' failed preflight ({err}).")
        print(f"[vpn-ctl] Active server '{prev}' kept running untouched (0ms downtime; marked TIMEOUT in catalog).")
        return 0
    ms = d.get("latency_ms")
    ms_s = f" ({int(ms)} ms)" if isinstance(ms, (int, float)) and ms > 0 else ""
    if tag:
        print(f"[vpn-ctl] Preflight OK: '{tag}'{ms_s} — switching cleanly...")
    return 0


def _fetch_json(curl_bin: str, url: str, timeout: int = 4, connect_timeout: int = 2) -> Tuple[Optional[Dict[str, Any]], str, int]:
    proc = subprocess.run(
        [curl_bin, "-4", "--noproxy", "*", "-fsS", "--connect-timeout", str(connect_timeout), "--max-time", str(timeout), url],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        return None, (proc.stderr or f"curl exit {proc.returncode}").strip(), proc.returncode
    try:
        data = json.loads(proc.stdout)
        return (data if isinstance(data, dict) else None), "", 0
    except Exception as exc:
        return None, str(exc), -1


def _ipapi_is_fields(d: Dict[str, Any]) -> Tuple[Dict[str, Any], Dict[str, Any], Dict[str, Any]]:
    loc = d.get("location") if isinstance(d.get("location"), dict) else {}
    asn = d.get("asn") if isinstance(d.get("asn"), dict) else {}
    comp = d.get("company") if isinstance(d.get("company"), dict) else {}
    return loc, asn, comp


def cmd_live_metric(args: List[str]) -> int:
    """Measure live L7 latency + exit-IP reputation in parallel; print one JSON line."""
    tag = args[0] if args else ""
    curl_bin = _curl_bin()
    if not curl_bin:
        return 0

    def measure_rtt() -> Optional[int]:
        t0 = time.monotonic()
        probe = subprocess.run(
            [curl_bin, "-4", "--noproxy", "*", "-fsS", "--connect-timeout", "2", "--max-time", "4",
             "-o", "/dev/null", GENERATE_204_URLS[0]],
            capture_output=True,
            text=True,
        )
        if probe.returncode == 0:
            return max(1, int((time.monotonic() - t0) * 1000))
        return None

    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
        f_rtt = pool.submit(measure_rtt)
        f_ipapi_is = pool.submit(_fetch_json, curl_bin, "https://api.ipapi.is/", 4)
        f_ipinfo = pool.submit(_fetch_json, curl_bin, "https://ipinfo.io/json", 4)
        latency_ms = f_rtt.result()
        ipapi_is = f_ipapi_is.result()[0]
        ipinfo = f_ipinfo.result()[0]

    ipapi = None
    if not isinstance(ipapi_is, dict):
        ipapi = _fetch_json(
            curl_bin,
            "http://ip-api.com/json/?fields=status,countryCode,city,isp,org,as,mobile,proxy,hosting,query",
            4,
        )[0]

    out: Dict[str, Any] = {
        "tag": tag, "latency_ms": latency_ms, "exit_ip": "", "country": "", "city": "", "org": "",
        "hosting": False, "proxy": False, "mobile": False, "is_vpn": False, "is_tor": False, "checked": False,
    }
    if isinstance(ipapi_is, dict) and ipapi_is.get("ip"):
        loc, asn, comp = _ipapi_is_fields(ipapi_is)
        out.update(
            checked=True,
            exit_ip=str(ipapi_is.get("ip") or ""),
            country=str(loc.get("country_code") or ""),
            city=str(loc.get("city") or ""),
            org=str(asn.get("org") or comp.get("name") or ""),
            is_vpn=bool(ipapi_is.get("is_vpn", False)),
            proxy=bool(ipapi_is.get("is_proxy", False)),
            hosting=bool(ipapi_is.get("is_datacenter", False)),
            is_tor=bool(ipapi_is.get("is_tor", False)),
            mobile=bool(ipapi_is.get("is_mobile", False)),
        )
    if isinstance(ipinfo, dict):
        out["exit_ip"] = out["exit_ip"] or str(ipinfo.get("ip") or "")
        out["country"] = out["country"] or str(ipinfo.get("country") or "")
        out["city"] = out["city"] or str(ipinfo.get("city") or "")
        out["org"] = out["org"] or str(ipinfo.get("org") or "")
    if isinstance(ipapi, dict) and ipapi.get("status") == "success":
        out["checked"] = True
        out["exit_ip"] = out["exit_ip"] or str(ipapi.get("query") or "")
        out["country"] = out["country"] or str(ipapi.get("countryCode") or "")
        out["city"] = out["city"] or str(ipapi.get("city") or "")
        out["org"] = out["org"] or str(ipapi.get("as") or ipapi.get("org") or ipapi.get("isp") or "")
        out["hosting"] = out["hosting"] or bool(ipapi.get("hosting", False))
        out["proxy"] = out["proxy"] or bool(ipapi.get("proxy", False))
        out["mobile"] = out["mobile"] or bool(ipapi.get("mobile", False))
    print(json.dumps(out))
    return 0


def _live_flag(d: Dict[str, Any]) -> str:
    if not d.get("checked"):
        return "n/a"
    if d.get("is_tor"):
        return "TOR/VPN*"
    if d.get("is_vpn") and d.get("proxy"):
        return "VPN/PROXY*"
    if d.get("is_vpn"):
        return "VPN*"
    if d.get("proxy"):
        return "PROXY/VPN*"
    if d.get("hosting"):
        return "VPN/HOSTING*"
    if d.get("mobile"):
        return "MOBILE/LTE*"
    return "CLEAN*"


def cmd_print_live_metric(_args: List[str]) -> int:
    d = _read_stdin_json()
    tag = d.get("tag", "")
    lat = d.get("latency_ms")
    lat_str = f"{int(lat)} ms" if isinstance(lat, (int, float)) and lat > 0 else "n/a"
    flag = _live_flag(d)
    loc = ", ".join(p for p in (d.get("country"), d.get("city")) if p)
    ip_desc = f"{d.get('exit_ip', 'n/a')} ({loc}) {d.get('org', '')}".strip()
    print(f"[vpn-ctl] Active Node   : {tag} | {lat_str} | {flag}")
    if d.get("exit_ip"):
        print(f"[vpn-ctl] Verified Exit : {ip_desc}")
    if d.get("checked") and flag != "CLEAN*":
        print("[vpn-ctl] Reputation    : WARN — explicit VPN/Proxy/Hosting IP flag detected (ipinfo.io / whoerip.com may flag it)")
    elif d.get("checked"):
        print("[vpn-ctl] Reputation    : CLEAN (no explicit VPN/Proxy/Hosting flags)")
    return 0


# ------------------------------------------------------------------------------
# check-ip <host_tz>
# ------------------------------------------------------------------------------
def cmd_check_ip(args: List[str]) -> int:
    host_tz = (args[0] if args else "").strip()
    curl_bin = _curl_bin()
    if not curl_bin:
        sys.stderr.write("[vpn-ctl] ERROR: curl is required for check-ip\n")
        return 1

    ipapi_is, err0, rc0 = _fetch_json(curl_bin, "https://api.ipapi.is/", timeout=5, connect_timeout=3)
    ipinfo, err1, rc1 = _fetch_json(curl_bin, "https://ipinfo.io/json", timeout=5, connect_timeout=3)
    if not ipapi_is and not ipinfo and rc0 in (6, 7, 28) and rc1 in (6, 7, 28):
        ipapi, err2 = None, "skipped (tunnel egress/DNS unreachable)"
    else:
        ipapi, err2, _ = _fetch_json(
            curl_bin,
            "http://ip-api.com/json/?fields=status,country,countryCode,city,isp,org,as,timezone,mobile,proxy,hosting,query",
            timeout=5,
            connect_timeout=3,
        )

    if not ipapi_is and not ipinfo and not ipapi:
        sys.stderr.write(f"[vpn-ctl] ERROR: Live IP check failed (ipapi.is: {err0}; ipinfo: {err1}; ip-api: {err2})\n")
        sys.stderr.write(
            "[vpn-ctl] Hint: Live tunnel egress appears down. Run 'sudo vpn-ctl urltest' and "
            "'sudo vpn-ctl select <num>' (or 'vpn-ctl diag').\n"
        )
        return 1

    loc_is, asn_is, comp_is = _ipapi_is_fields(ipapi_is or {})
    ipinfo = ipinfo or {}
    ipapi_d = ipapi or {}
    ip = ipinfo.get("ip") or (ipapi_is or {}).get("ip") or ipapi_d.get("query") or "n/a"
    country = ipinfo.get("country") or loc_is.get("country_code") or ipapi_d.get("countryCode") or ""
    city = ipinfo.get("city") or loc_is.get("city") or ipapi_d.get("city") or ""
    org = ipinfo.get("org") or asn_is.get("org") or comp_is.get("name") or ipapi_d.get("as") or ipapi_d.get("isp") or ""
    isp = ipapi_d.get("isp") or comp_is.get("name") or ""
    ip_tz = ipinfo.get("timezone") or loc_is.get("timezone") or ipapi_d.get("timezone") or ""

    print(f"Exit IP         : {ip}")
    print(f"Location        : {', '.join(p for p in (country, city) if p) or 'n/a'}")
    print(f"ASN / Org       : {org or 'n/a'}")
    if isp and isp not in org:
        print(f"ISP             : {isp}")

    checked = False
    flags_state = {"VPN": False, "PROXY": False, "HOSTING/DATACENTER": False, "TOR": False, "MOBILE/LTE": False}
    sources: List[str] = []
    if isinstance(ipapi_is, dict) and ipapi_is.get("ip"):
        checked = True
        sources.append("ipapi.is")
        flags_state["VPN"] |= bool(ipapi_is.get("is_vpn", False))
        flags_state["PROXY"] |= bool(ipapi_is.get("is_proxy", False))
        flags_state["HOSTING/DATACENTER"] |= bool(ipapi_is.get("is_datacenter", False))
        flags_state["TOR"] |= bool(ipapi_is.get("is_tor", False))
        flags_state["MOBILE/LTE"] |= bool(ipapi_is.get("is_mobile", False))
    if isinstance(ipapi, dict) and ipapi.get("status") == "success":
        checked = True
        sources.append("ip-api.com")
        flags_state["HOSTING/DATACENTER"] |= bool(ipapi.get("hosting", False))
        flags_state["PROXY"] |= bool(ipapi.get("proxy", False))
        flags_state["MOBILE/LTE"] |= bool(ipapi.get("mobile", False))

    if checked:
        flags = [name for name, val in flags_state.items() if val]
        src_note = f" [{', '.join(sources)}]" if sources else ""
        if flags:
            print(f"IP Reputation   : WARN — FLAGGED ({', '.join(flags)}){src_note}")
            print("Privacy Verdict : Explicit VPN/Proxy/Datacenter IP (ipinfo.io / whoerip.com will likely flag it; NOT a kill-switch leak).")
        else:
            print(f"IP Reputation   : CLEAN (vpn=false, proxy=false, hosting=false, tor=false, mobile=false){src_note}")
            print("Privacy Verdict : CLEAN (residential/ISP ASN).")
    else:
        print(f"IP Reputation   : unavailable ({err0 or err2 or 'reputation APIs unreachable'})")

    if ip_tz:
        if host_tz:
            match = "MATCH" if ip_tz == host_tz else "MISMATCH (browser JS timezone differs from exit IP)"
            print(f"Timezone Check  : IP={ip_tz} | Host={host_tz} -> {match}")
        else:
            print(f"Timezone Check  : IP={ip_tz}")
    return 0


# ------------------------------------------------------------------------------
# status-card <status_port>  (dashboard /api/status JSON on stdin)
# ------------------------------------------------------------------------------
def cmd_status_card(args: List[str]) -> int:
    status_port = args[0] if args else "9099"
    raw = sys.stdin.read()
    try:
        d = json.loads(raw)
    except Exception:
        return 1
    if not isinstance(d, dict):
        return 1
    ni = d.get("node_info") or {}
    eg = d.get("egress") or {}
    rep = eg.get("reputation") or {}

    if eg.get("ok"):
        country = str(eg.get("country") or "").strip()
        city = str(eg.get("city") or "").strip()
        loc = f"{country}, {city}" if (country and city) else (country or city)
        eg_str = (
            f"{eg.get('ip', 'n/a')} ({loc}) {eg.get('org', '')}".strip()
            if loc
            else f"{eg.get('ip', 'n/a')} {eg.get('org', '')}".strip()
        )
    else:
        eg_str = f"FAILED: {eg.get('error', 'no egress')}"

    sb_up = d.get("singbox_running")
    sb_uptime = str(d.get("singbox_uptime") or "").strip()
    sb_state = f"RUNNING (up {sb_uptime})" if (sb_up and sb_uptime) else ("RUNNING" if sb_up else "STOPPED")
    tun_state = "UP" if d.get("tun_up") else "DOWN"
    tun_parts = [str(d.get("tun_iface") or "sing-tun")]
    if d.get("tun_ip"):
        tun_parts.append(str(d["tun_ip"]))
    if d.get("tun_mtu"):
        tun_parts.append(f"MTU {d['tun_mtu']}")
    if ni.get("tun_stack"):
        tun_parts.append(f"stack={ni['tun_stack']}")
    if ni.get("dns_listen_port"):
        tun_parts.append(f"dns :{ni['dns_listen_port']}")

    delay = d.get("delay_ms")
    delay_str = f"{delay} ms" if delay else "n/a"
    pin_mode = str(d.get("pin_mode") or "").strip()
    pin_suffix = ""
    if pin_mode:
        pin_suffix = f"  [Pinning: {pin_mode} | Auto-Failover: {'ON' if d.get('auto_failover') else 'OFF'}]"

    cat_idx = ni.get("catalog_index") or 0
    cat_total = d.get("catalog_total") or ni.get("catalog_total") or 0
    idx_suffix = f"  [#{cat_idx}/{cat_total}]" if (cat_idx and cat_total) else ""
    lte_suffix = " [LTE]" if ni.get("is_lte") else ""
    src_suffix = f"  [{ni['source']}]" if ni.get("source") else ""

    print(f"Mode / State    : {d.get('mode')} / {d.get('state')}{pin_suffix}")
    print(f"Active Node     : {d.get('active_node')} ({delay_str}){idx_suffix}{lte_suffix}{src_suffix}")

    proto_parts: List[str] = []
    if ni.get("type"):
        proto_parts.append(str(ni["type"]))
    if ni.get("flow"):
        proto_parts.append(f"flow={ni['flow']}")
    if ni.get("security") and ni.get("security") != "none":
        sec_s = str(ni["security"])
        if ni.get("utls"):
            sec_s += f" (uTLS={ni['utls']})"
        proto_parts.append(sec_s)
    if ni.get("sni"):
        proto_parts.append(f"SNI={ni['sni']}")
    if ni.get("transport"):
        proto_parts.append(f"transport={ni['transport']}")
    if proto_parts:
        print(f"Protocol        : {' | '.join(proto_parts)}")
    if ni.get("server") and ni.get("server_port"):
        print(f"Endpoint        : {ni['server']}:{ni['server_port']}")

    print(f"sing-box / TUN  : {sb_state} / {tun_state} ({' | '.join(tun_parts)})")
    if cat_total and cat_total > (d.get("total_nodes") or 0):
        print(f"Catalog / Pool  : {d.get('total_nodes', 1)} active in sing-box / {cat_total} total in catalog")
    else:
        print(f"Reachable Pool  : {d.get('reachable_nodes')}/{d.get('total_nodes')}")
    print(f"Live Egress     : {eg_str}")

    if rep.get("checked"):
        flags = [name for name in ("hosting", "proxy", "mobile") if rep.get(name)]
        if flags:
            print(f"IP Reputation   : FLAGGED ({', '.join(flags)}) — whoerip.com may mark VPN: Detected")
        else:
            print("IP Reputation   : CLEAN (no hosting/proxy/mobile flags)")

    ip_tz = str(eg.get("timezone") or rep.get("timezone") or "").strip()
    host_tz = str(d.get("host_timezone") or "").strip()
    if ip_tz and host_tz:
        print(f"Timezone Check  : IP={ip_tz} | Host={host_tz} ({'MATCH' if ip_tz == host_tz else 'MISMATCH'})")
    print(f"Dashboard       : http://127.0.0.1:{status_port}")
    return 0


# ------------------------------------------------------------------------------
# resolve-marked <host>: A-record lookup via SO_MARK=255 UDP DNS (bypasses DEVINFRA_DNS_NAT)
# ------------------------------------------------------------------------------
def _skip_name(buf: bytes, o: int) -> int:
    while o < len(buf):
        ln = buf[o]
        if ln == 0:
            return o + 1
        if (ln & 0xC0) == 0xC0:
            return o + 2
        o += 1 + ln
    return len(buf)


def resolve_marked(host: str, servers: Tuple[str, ...] = ("1.1.1.1", "8.8.8.8"), timeout: float = 2.0) -> List[str]:
    host = host.strip()
    try:
        ipaddress.IPv4Address(host)
        return [host]
    except ValueError:
        pass
    so_mark = 36
    for srv in servers:
        txid = random.randint(1, 65534)
        labels = b"".join(bytes([len(p)]) + p.encode("ascii") for p in host.strip(".").split(".") if p)
        pkt = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0) + labels + b"\x00" + struct.pack("!HH", 1, 1)
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.settimeout(timeout)
            try:
                s.setsockopt(socket.SOL_SOCKET, so_mark, 255)
            except OSError:
                pass
            s.sendto(pkt, (srv, 53))
            data, _ = s.recvfrom(1500)
            if len(data) < 12:
                continue
            r_txid, _, qd, an, _, _ = struct.unpack("!HHHHHH", data[:12])
            if r_txid != txid:
                continue
            off = 12
            for _ in range(qd):
                off = _skip_name(data, off) + 4
            found: List[str] = []
            for _ in range(an):
                off = _skip_name(data, off)
                if off + 10 > len(data):
                    break
                rt, rc, _, rl = struct.unpack("!HHIH", data[off:off + 10])
                off += 10
                if rt == 1 and rc == 1 and rl == 4 and off + 4 <= len(data):
                    found.append(str(ipaddress.IPv4Address(data[off:off + 4])))
                off += rl
            if found:
                return sorted(set(found))
        except (OSError, struct.error, UnicodeError, ValueError):
            continue
        finally:
            s.close()
    return []


def cmd_resolve_marked(args: List[str]) -> int:
    for host in args:
        for ip in resolve_marked(host):
            print(ip)
    return 0


COMMANDS: Dict[str, Callable[[List[str]], int]] = {
    "probe-egress": cmd_probe_egress,
    "set-default-node": cmd_set_default_node,
    "sync-runtime": cmd_sync_runtime,
    "clash-list": cmd_clash_list,
    "resolve-index": cmd_resolve_index,
    "preflight-msg": cmd_preflight_msg,
    "live-metric": cmd_live_metric,
    "print-live-metric": cmd_print_live_metric,
    "check-ip": cmd_check_ip,
    "status-card": cmd_status_card,
    "resolve-marked": cmd_resolve_marked,
}


def main(argv: Optional[List[str]] = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if not args or args[0] in {"-h", "--help"}:
        print("usage: ctl.py <command> [args]\ncommands: " + ", ".join(sorted(COMMANDS)))
        return 0
    handler = COMMANDS.get(args[0])
    if handler is None:
        sys.stderr.write(f"[vpn-ctl] Unknown helper command: {args[0]}\n")
        return 64
    try:
        return int(handler(args[1:]) or 0)
    except BrokenPipeError:
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
