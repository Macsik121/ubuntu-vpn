"""ubuntu-vpn module: ubuntu_vpn.prober (Python 3.10+ stdlib only)."""

from __future__ import annotations

import concurrent.futures
import json
import os
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

from ubuntu_vpn.config import (
    DEFAULT_FWMARK,
    RUN_VPN_DIR,
    SING_BOX_BIN,
    SO_MARK,
    STATE_DIR,
    get_doh_servers,
    get_probe_urls,
    is_low_priority_tag,
    is_lte_node,
    log,
    parse_upstream_proxy,
    sanitize_proxy_env,
    write_secure_json,
)
from ubuntu_vpn.locking import LockTimeoutError, acquire_metrics_lock
from ubuntu_vpn.parsers.uris import _node_to_singbox_wireguard_endpoint
from ubuntu_vpn.parsers import _assign_unique_tags, _select_balanced_nodes
from ubuntu_vpn.fetcher import _resolve_ipv4_marked
from ubuntu_vpn.reputation import (
    _batch_check_ip_reputation,
    classify_ip_reputation,
    is_clean_metric,
    upsert_ip_reputation_cache,
)
from ubuntu_vpn.catalog import (
    _find_catalog_node,
    _node_matches_source,
    _save_node_metrics_unlocked,
    list_catalog_nodes,
    load_node_catalog,
    load_node_metrics,
    materialize_node_with_detours,
    save_node_metrics,
)

UDP_PROTOCOLS = {"hysteria2", "tuic", "wireguard"}
DEFAULT_URLTEST_CONCURRENCY = 14


def get_urltest_concurrency() -> int:
    """Return VM-NAT-safe L7 URLTest concurrency (default 14, clamped to 2..32)."""
    raw = os.environ.get("VPN_URLTEST_CONCURRENCY", "").strip()
    if raw:
        try:
            val = int(raw)
            return max(2, min(32, val))
        except ValueError:
            pass
    return DEFAULT_URLTEST_CONCURRENCY


def step_down_concurrency(current: int, wave_total: int, wave_timeouts: int) -> int:
    """
    Step down L7 URLTest concurrency (e.g. 14 -> 8 -> 4) when a wave of >= 4 probes
    experiences >= 75% timeouts (prevents VirtualBox / VM NAT conntrack exhaustion).
    """
    if current <= 4 or wave_total < 4:
        return current
    if (wave_timeouts / float(wave_total)) >= 0.75:
        return 8 if current > 8 else 4
    return current


def _get_entry_hop_node(node: Mapping[str, Any]) -> Mapping[str, Any]:
    """
    Return the outermost entry hop that the host directly dials over the ISP network.
    For multi-hop Xray `dialerProxy` (`detour_chain`) configs, the host dials the last
    hop in `detour_chain` (e.g. a domestic transit bridge), not the final foreign exit IP.
    """
    chain = node.get("detour_chain")
    if isinstance(chain, list) and chain:
        outer = chain[-1]
        if isinstance(outer, Mapping) and outer.get("server"):
            return outer
    return node


def _classify_singbox_stderr_error(stderr_text: str, alias: str = "", require_scope: bool = False) -> str:
    """Extract a concise, actionable 1-line diagnosis from ephemeral sing-box stderr logs.

    With ``require_scope`` (multi-node batches), only log lines tagged with ``alias`` are used so
    one node's error is never misattributed to every other failed node in the same batch.
    """
    if not stderr_text:
        return ""
    lines = [ln.strip() for ln in stderr_text.splitlines() if ln.strip()]
    if alias:
        scoped = [ln for ln in lines if f"[{alias}]" in ln or f" {alias}:" in ln]
        if scoped:
            lines = scoped
        elif require_scope:
            return ""
    joined = "\n".join(lines)
    low = joined.lower()
    if "x509: certificate signed by unknown authority" in low:
        return "TLS x509: certificate signed by unknown authority (unpinned self-signed cert)"
    if "x509: certificate has expired" in low or "not yet valid" in low:
        return "TLS x509: server certificate expired or clock skewed"
    if "x509: certificate is valid for" in low or "x509:" in low:
        return "TLS x509: certificate hostname/SAN verification failed"
    if "reality verification failed" in low or "bad reality" in low:
        return "Reality verification failed (Xray v26.9.8+ X25519MLKEM768 / clock skew / key mismatch)"
    if "h3_no_error" in low:
        return "QUIC H3_NO_ERROR: connection closed by remote server"
    if "connection refused" in low:
        return "TCP connection refused by remote server"
    if "connection reset by peer" in low:
        return "Connection reset by peer (DPI or upstream reject)"
    if "network is unreachable" in low or "no route to host" in low:
        return "Network/route unreachable"
    if (
        "handshake failure" in low
        or "tls: alert" in low
        or "remote error: tls" in low
        or "tls: first record" in low
        or "oversized record" in low
    ):
        return "TLS handshake rejected by remote server"
    if "unexpected eof" in low or ": eof" in low:
        return "TLS/proxy handshake EOF (server closed connection)"
    if "i/o timeout" in low or "context deadline exceeded" in low:
        return "Upstream proxy dial/handshake i/o timeout"
    return ""


def _probe_single_node(
    node: Dict[str, Any],
    timeout: float = 1.8,
    fwmark: int = DEFAULT_FWMARK,
    retries: int = 0,
) -> Tuple[bool, float]:
    entry = _get_entry_hop_node(node)
    host = str(entry["server"])
    port = int(entry["server_port"])
    t0 = time.monotonic()

    if str(entry.get("type") or "").lower() in UDP_PROTOCOLS:
        if _resolve_ipv4_marked(host, timeout=min(timeout, 1.8), fwmark=fwmark):
            return True, (time.monotonic() - t0) * 1000.0
        try:
            socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_DGRAM)
            return True, (time.monotonic() - t0) * 1000.0
        except OSError:
            return False, 9999.0

    target_ips = _resolve_ipv4_marked(host, timeout=min(timeout, 1.8), fwmark=fwmark)
    if not target_ips:
        try:
            infos = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)
            target_ips = list(dict.fromkeys(info[4][0] for info in infos[:2]))
        except OSError:
            return False, 9999.0

    attempts = max(1, int(retries) + 1)
    for attempt_idx in range(attempts):
        if attempt_idx > 0:
            time.sleep(0.15)
        for ip_str in target_ips[:2]:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                t_conn = time.monotonic()
                sock.settimeout(timeout)
                if fwmark:
                    try:
                        sock.setsockopt(socket.SOL_SOCKET, SO_MARK, fwmark)
                    except OSError as exc:
                        log(f"Warning: SO_MARK={fwmark} failed during TCP probe: {exc}")
                sock.connect((ip_str, port))
                return True, (time.monotonic() - t_conn) * 1000.0
            except OSError:
                continue
            finally:
                try:
                    sock.close()
                except OSError:
                    pass
    return False, 9999.0


def probe_reachable_nodes(
    candidates: List[Dict[str, Any]],
    protocol_order: List[str],
    max_nodes: int = 30,
    timeout: float = 1.5,
    max_workers: int = 24,
) -> Tuple[List[Dict[str, Any]], int, int]:
    if not candidates:
        return [], 0, 0

    probe_pool = candidates[: min(len(candidates), max(max_nodes * 4, 120))]
    results: List[Tuple[Dict[str, Any], float]] = []

    with concurrent.futures.ThreadPoolExecutor(max_workers=min(max_workers, len(probe_pool))) as pool:
        future_map = {pool.submit(_probe_single_node, node, timeout): node for node in probe_pool}
        for fut in concurrent.futures.as_completed(future_map):
            node = future_map[fut]
            try:
                ok, rtt_ms = fut.result()
                if ok:
                    results.append((node, rtt_ms))
            except Exception:
                continue

    if not results:
        fallback = _select_balanced_nodes(candidates, protocol_order, max_nodes=max_nodes)
        return _assign_unique_tags(fallback), len(probe_pool), 0

    results.sort(key=lambda item: (1 if is_low_priority_tag(item[0]["tag"]) else 0, item[1]))
    reachable_nodes = [item[0] for item in results]
    selected = _select_balanced_nodes(reachable_nodes, protocol_order, max_nodes=max_nodes)
    _assign_unique_tags(selected)
    return selected, len(probe_pool), len(reachable_nodes)


def _pick_free_loopback_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])
    finally:
        s.close()


def _urltest_batch_via_singbox(
    nodes: List[Dict[str, Any]],
    sing_box_bin: str = SING_BOX_BIN,
    timeout_ms: int = 4500,
    upstream_proxy_url: str = "",
    resolved_ips: Optional[Dict[str, str]] = None,
    concurrency: Optional[int] = None,
    progress_cb: Optional[Callable[[str, Optional[int]], None]] = None,
    cancel_event: Optional[threading.Event] = None,
    errors_out: Optional[Dict[str, str]] = None,
    concurrency_state: Optional[Dict[str, int]] = None,
) -> Optional[Dict[str, Optional[int]]]:
    """
    Run real end-to-end L7 HTTPS URLTest (`generate_204`) on a batch of nodes using an
    ephemeral no-TUN sing-box instance on a free loopback Clash API port (zero disruption
    to the active VPN tunnel). Uses native sing-box 1.12 `GET /proxies/{alias}/delay`
    with safe ASCII alias tags so Cyrillic/slash node names never break URL routing.
    Automatically retries failed nodes once via `cp.cloudflare.com/generate_204` inside the
    same running sing-box process so single dropped packets or gstatic blocks do not cause
    false rejections. Returns {real_tag: delay_ms_or_None} or None if sing-box cannot run.
    """
    if not nodes or not (os.path.isfile(sing_box_bin) and os.access(sing_box_bin, os.X_OK)):
        return None

    clash_port = _pick_free_loopback_port()
    secret = secrets.token_hex(12)
    upstream_ob = parse_upstream_proxy(upstream_proxy_url) if upstream_proxy_url.strip() else None
    upstream_tag = "upstream-proxy" if upstream_ob is not None else ""

    node_obs: List[Dict[str, Any]] = []
    detour_helper_obs: List[Dict[str, Any]] = []
    alias_to_real: Dict[str, str] = {}
    for idx, n in enumerate(nodes):
        real_tag = str(n.get("tag") or f"node-{idx}")
        alias = f"n{idx}"
        ob, det_obs = materialize_node_with_detours(
            n,
            detour_prefix=f"__dt_{idx}",
            upstream_tag=upstream_tag,
        )
        ob["tag"] = alias
        alias_to_real[alias] = real_tag
        # If host is a domain name on a direct (non-chained) node and we already resolved its IPv4
        # (with explicit TLS SNI/Host), bypass direct-DNS blocking inside this ephemeral benchmark copy.
        if not det_obs and resolved_ips and real_tag in resolved_ips:
            res_ip = resolved_ips[real_tag]
            srv = str(ob.get("server") or "").strip()
            tr = ob.get("transport") if isinstance(ob.get("transport"), dict) else {}
            tr_type = str(tr.get("type") or "tcp").lower()
            has_explicit_host = bool(tr.get("host") or (tr.get("headers") or {}).get("Host"))
            tls_sni = str((ob.get("tls") or {}).get("server_name") or "").strip()
            if (
                res_ip
                and srv != res_ip
                and (not ob.get("tls") or bool(tls_sni))
                and (tr_type in {"tcp", "raw", "grpc", ""} or has_explicit_host)
            ):
                ob["server"] = res_ip
        node_obs.append(ob)
        detour_helper_obs.extend(det_obs)

    aliases = list(alias_to_real.keys())
    wg_ep_obs = [
        _node_to_singbox_wireguard_endpoint(ob)
        for ob in [*node_obs, *detour_helper_obs]
        if str(ob.get("type") or "").lower() == "wireguard"
    ]
    reg_node_obs = [
        ob for ob in node_obs if str(ob.get("type") or "").lower() != "wireguard"
    ]
    reg_helper_obs = [
        ob for ob in detour_helper_obs if str(ob.get("type") or "").lower() != "wireguard"
    ]
    outbounds: List[Dict[str, Any]] = [
        {
            "type": "selector",
            "tag": "bench-all",
            "outbounds": aliases,
        },
        *reg_node_obs,
        *reg_helper_obs,
    ]
    if upstream_ob is not None:
        outbounds.append(upstream_ob)
    outbounds.append({"type": "direct", "tag": "direct", "routing_mark": DEFAULT_FWMARK})

    diag_mixed_port = 0
    if len(aliases) == 1 and errors_out is not None:
        cand_port = _pick_free_loopback_port()
        if cand_port and cand_port != clash_port:
            diag_mixed_port = cand_port

    inbounds: List[Dict[str, Any]] = []
    route_rules: List[Dict[str, Any]] = []
    if diag_mixed_port > 0:
        inbounds.append(
            {
                "type": "mixed",
                "tag": "diag-mixed-in",
                "listen": "127.0.0.1",
                "listen_port": diag_mixed_port,
            }
        )
        route_rules.append({"inbound": "diag-mixed-in", "outbound": aliases[0]})

    route_cfg: Dict[str, Any] = {
        "auto_detect_interface": True,
        "default_mark": DEFAULT_FWMARK,
        "default_domain_resolver": "dns-direct",
        "final": "direct",
    }
    if route_rules:
        route_cfg["rules"] = route_rules

    doh_servers = get_doh_servers()
    dns_server_list = [
        {
            "tag": "dns-direct" if idx == 0 else f"dns-direct-{idx + 1}",
            "type": "https",
            "server": addr,
            "server_port": 443,
            "path": "/dns-query",
        }
        for idx, addr in enumerate(doh_servers[:2])
    ]
    cfg: Dict[str, Any] = {
        "log": {"level": "warn" if errors_out is not None else "error"},
        "dns": {
            "servers": dns_server_list,
            "final": "dns-direct",
            "strategy": "ipv4_only",
        },
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": route_cfg,
        "experimental": {
            "clash_api": {
                "external_controller": f"127.0.0.1:{clash_port}",
                "secret": secret,
            }
        },
    }
    if wg_ep_obs:
        cfg["endpoints"] = wg_ep_obs

    # V3-NEW-13: mkdtemp(0700) + mkstemp(0600, O_NOFOLLOW) instead of predictable /tmp/*.json
    probe_dir = tempfile.mkdtemp(prefix="uvpn-urltest-")
    os.chmod(probe_dir, 0o700)
    tmp_fd, tmp_cfg = tempfile.mkstemp(prefix="cfg-", suffix=".json", dir=probe_dir)
    os.close(tmp_fd)
    proc: Optional[subprocess.Popen[bytes]] = None
    stderr_thread: Optional[threading.Thread] = None
    stderr_lines: List[str] = []
    stderr_lock = threading.Lock()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        write_secure_json(tmp_cfg, cfg)
        proc = subprocess.Popen(
            [sing_box_bin, "run", "-c", tmp_cfg],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )

        def _drain_stderr(pipe: Any) -> None:
            try:
                for raw in iter(pipe.readline, b""):
                    decoded = raw.decode("utf-8", errors="ignore")
                    with stderr_lock:
                        if len(stderr_lines) < 400:
                            stderr_lines.append(decoded)
            except Exception:
                pass

        if proc.stderr is not None:
            stderr_thread = threading.Thread(target=_drain_stderr, args=(proc.stderr,), daemon=True)
            stderr_thread.start()

        # Wait up to 4.0s for Clash API
        ready = False
        for _ in range(40):
            if proc.poll() is not None:
                time.sleep(0.05)
                with stderr_lock:
                    err_tail = "".join(stderr_lines).strip()[-240:]
                if err_tail:
                    log(f"Ephemeral sing-box urltest exited early: {err_tail}")
                return None
            try:
                req = urllib.request.Request(
                    f"http://127.0.0.1:{clash_port}/proxies",
                    headers={"Authorization": f"Bearer {secret}"},
                )
                with opener.open(req, timeout=0.5) as resp:
                    if resp.status == 200:
                        ready = True
                        break
            except Exception:
                time.sleep(0.1)
        if not ready:
            return None

        probe_urls = get_probe_urls()
        primary_url = urllib.parse.quote(probe_urls[0], safe="")
        fallback_url = urllib.parse.quote(probe_urls[1] if len(probe_urls) > 1 else probe_urls[0], safe="")
        fb_timeout_ms = int(timeout_ms) if len(aliases) == 1 else min(int(timeout_ms), 3200)
        http_timeout = max(5.0, (timeout_ms / 1000.0) + 2.5)

        def _query_delay(local_opener: urllib.request.OpenerDirector, alias: str, enc_url: str, t_ms: int) -> Optional[int]:
            delay_req = urllib.request.Request(
                f"http://127.0.0.1:{clash_port}/proxies/{alias}/delay?url={enc_url}&timeout={t_ms}",
                headers={"Authorization": f"Bearer {secret}"},
            )
            try:
                with local_opener.open(delay_req, timeout=http_timeout) as resp:
                    data = json.loads(resp.read().decode("utf-8", errors="ignore"))
                val = data.get("delay") if isinstance(data, dict) else None
                return int(val) if isinstance(val, (int, float)) and val > 0 else None
            except Exception:
                return None

        def _probe_alias(alias: str) -> Tuple[str, Optional[int]]:
            local_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            ms = _query_delay(local_opener, alias, primary_url, int(timeout_ms))
            if ms is not None:
                return alias, ms
            if cancel_event is not None and cancel_event.is_set():
                return alias, None
            # Automatic L7 fallback via Cloudflare generate_204 (absorbs single packet loss & Google ASN blocks)
            ms_fb = _query_delay(local_opener, alias, fallback_url, fb_timeout_ms)
            return alias, ms_fb

        delays: Dict[str, Optional[int]] = {real_tag: None for real_tag in alias_to_real.values()}
        # Shared concurrency state lets a step-down persist across 40-node batches instead of
        # re-saturating VM NAT at full concurrency on every new ephemeral sing-box batch.
        base_workers = concurrency or get_urltest_concurrency()
        if concurrency_state is not None and concurrency_state.get("workers"):
            base_workers = min(base_workers, int(concurrency_state["workers"]))
        cur_workers = min(base_workers, max(1, len(aliases)))

        def _report(rtag: str, ms: Optional[int]) -> None:
            if callable(progress_cb):
                try:
                    progress_cb(rtag, ms)
                except Exception:
                    pass

        def _run_wave(wave_aliases: List[str], workers: int) -> List[str]:
            """Probe a wave; report successes immediately and return failed aliases (unreported)."""
            failed: List[str] = []
            with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
                futs = {pool.submit(_probe_alias, a): a for a in wave_aliases}
                for fut in concurrent.futures.as_completed(futs):
                    try:
                        alias, ms = fut.result()
                    except Exception:
                        alias, ms = futs[fut], None
                    rtag = alias_to_real[alias]
                    delays[rtag] = ms
                    if ms is None:
                        failed.append(alias)
                    else:
                        _report(rtag, ms)
            return failed

        offset = 0
        while offset < len(aliases):
            if cancel_event is not None and cancel_event.is_set():
                break
            wave = aliases[offset : offset + cur_workers]
            offset += len(wave)
            failed = _run_wave(wave, len(wave))
            next_workers = step_down_concurrency(cur_workers, len(wave), len(failed))
            if next_workers < cur_workers:
                sys.stderr.write(
                    f"\n[urltest] VM NAT saturation guard: stepping down concurrency {cur_workers} -> {next_workers}"
                    f" (re-testing {len(failed)} servers from the saturated wave)\n"
                )
                sys.stderr.flush()
                cur_workers = next_workers
                if concurrency_state is not None:
                    concurrency_state["workers"] = cur_workers
                # Timeouts from a saturated wave are not trustworthy: re-test them once at the
                # reduced concurrency so healthy servers are not falsely marked TIMEOUT / TCP-OK?.
                if failed and not (cancel_event is not None and cancel_event.is_set()):
                    failed = _run_wave(failed, cur_workers)
            for alias in failed:
                _report(alias_to_real[alias], None)

        if errors_out is not None:
            time.sleep(0.02)
            with stderr_lock:
                captured_err = "".join(stderr_lines)
            # In sing-box 1.12.8, Clash API `/proxies/{alias}/delay` suppresses outbound dial errors
            # from stderr and returns a generic HTTP 503. For single-node preflight failures, run one
            # quick diagnostic dial via `diag-mixed-in` so sing-box logs the real TLS/Reality error.
            if (
                diag_mixed_port > 0
                and len(aliases) == 1
                and delays.get(alias_to_real[aliases[0]]) is None
                and not (cancel_event is not None and cancel_event.is_set())
                and not _classify_singbox_stderr_error(captured_err, alias=aliases[0], require_scope=False)
            ):
                diag_opener = urllib.request.build_opener(
                    urllib.request.ProxyHandler({"https": f"http://127.0.0.1:{diag_mixed_port}"})
                )
                try:
                    with diag_opener.open(
                        "https://www.gstatic.com/generate_204",
                        timeout=min(2.5, max(1.2, timeout_ms / 1000.0)),
                    ):
                        pass
                except Exception:
                    pass
                time.sleep(0.05)
                with stderr_lock:
                    captured_err = "".join(stderr_lines)
            if captured_err:
                for alias, rtag in alias_to_real.items():
                    if delays.get(rtag) is None:
                        diag = _classify_singbox_stderr_error(
                            captured_err, alias=alias, require_scope=len(alias_to_real) > 1
                        )
                        if diag:
                            errors_out[rtag] = diag
        return delays
    except Exception:
        return None
    finally:
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=2)
            except Exception:
                try:
                    proc.kill()
                    proc.wait(timeout=1)
                except Exception:
                    pass
        if stderr_thread is not None:
            try:
                stderr_thread.join(timeout=0.5)
            except Exception:
                pass
        if proc is not None and proc.stderr is not None:
            try:
                proc.stderr.close()
            except Exception:
                pass
        shutil.rmtree(probe_dir, ignore_errors=True)


def _probe_exit_ip_via_temp_singbox(
    node: Dict[str, Any],
    sing_box_bin: str = SING_BOX_BIN,
    timeout: float = 6.0,
    upstream_proxy_url: str = "",
) -> Optional[Dict[str, Any]]:
    """
    Verify a node's TRUE exit IP & explicit VPN/Proxy flags (`is_vpn`, `is_proxy`, `is_datacenter`)
    through an isolated ephemeral no-TUN mixed-in proxy (does not interrupt active VPN).
    """
    if not (os.path.isfile(sing_box_bin) and os.access(sing_box_bin, os.X_OK)):
        return None
    mixed_port = _pick_free_loopback_port()
    upstream_ob = parse_upstream_proxy(upstream_proxy_url) if upstream_proxy_url.strip() else None
    node_copy, det_obs = materialize_node_with_detours(
        node,
        detour_prefix="__deepip_dt",
        upstream_tag=("upstream-proxy" if upstream_ob is not None else ""),
    )
    outbounds: List[Dict[str, Any]] = [node_copy, *det_obs]
    if upstream_ob is not None:
        outbounds.append(upstream_ob)
    outbounds.append({"type": "direct", "tag": "direct", "routing_mark": DEFAULT_FWMARK})
    doh_servers = get_doh_servers()
    cfg: Dict[str, Any] = {
        "log": {"level": "error"},
        "dns": {
            "servers": [
                {
                    "tag": "dns-direct",
                    "type": "https",
                    "server": doh_servers[0],
                    "server_port": 443,
                    "path": "/dns-query",
                }
            ],
            "final": "dns-direct",
            "strategy": "ipv4_only",
        },
        "inbounds": [
            {
                "type": "mixed",
                "tag": "mixed-in",
                "listen": "127.0.0.1",
                "listen_port": mixed_port,
            }
        ],
        "outbounds": outbounds,
        "route": {
            "auto_detect_interface": True,
            "default_mark": DEFAULT_FWMARK,
            "default_domain_resolver": "dns-direct",
            "final": node_copy["tag"],
        },
    }
    probe_dir = tempfile.mkdtemp(prefix="uvpn-deepip-")
    os.chmod(probe_dir, 0o700)
    tmp_fd, tmp_cfg = tempfile.mkstemp(prefix="cfg-", suffix=".json", dir=probe_dir)
    os.close(tmp_fd)
    proc: Optional[subprocess.Popen[bytes]] = None
    curl_bin = shutil.which("curl")
    if not curl_bin:
        shutil.rmtree(probe_dir, ignore_errors=True)
        return None
    try:
        write_secure_json(tmp_cfg, cfg)
        proc = subprocess.Popen(
            [sing_box_bin, "run", "-c", tmp_cfg],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        # Wait up to 2s for mixed port to listen; V3-NEW-13: abort on bind timeout!
        ready = False
        for _ in range(20):
            if proc.poll() is not None:
                return None
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                s.settimeout(0.2)
                s.connect(("127.0.0.1", mixed_port))
                ready = True
                break
            except OSError:
                time.sleep(0.1)
            finally:
                s.close()
        if not ready:
            log(f"Ephemeral sing-box deep-IP probe timed out waiting for 127.0.0.1:{mixed_port}")
            return None

        proxy_arg = f"http://127.0.0.1:{mixed_port}"
        # V3-NEW-10 / V3-NEW-13: HTTPS-only exit IP check (drops cleartext http://ip-api.com)
        res = subprocess.run(
            [curl_bin, "-4", "-fsS", "--max-time", str(int(timeout)), "--proxy", proxy_arg, "https://api.ipapi.is/"],
            capture_output=True,
            text=True,
        )
        if res.returncode == 0 and res.stdout.strip():
            data = json.loads(res.stdout)
            if isinstance(data, dict) and data.get("ip"):
                is_vpn = bool(data.get("is_vpn", False))
                is_proxy = bool(data.get("is_proxy", False))
                is_dc = bool(data.get("is_datacenter", False))
                is_mob = bool(data.get("is_mobile", False))
                is_tor = bool(data.get("is_tor", False))
                ip_flag, ip_flags = classify_ip_reputation(
                    hosting=is_dc, proxy=is_proxy, mobile=is_mob, is_vpn=is_vpn, is_tor=is_tor
                )
                asn_obj = data.get("asn") if isinstance(data.get("asn"), dict) else {}
                loc_obj = data.get("location") if isinstance(data.get("location"), dict) else {}
                return {
                    "exit_ip": str(data.get("ip") or ""),
                    "ip_flag": ip_flag,
                    "ip_flags": ip_flags,
                    "is_vpn": is_vpn,
                    "proxy": is_proxy,
                    "hosting": is_dc,
                    "mobile": is_mob,
                    "country": str(loc_obj.get("country_code") or ""),
                    "org": str(asn_obj.get("org") or asn_obj.get("descr") or ""),
                    "verified_exit": True,
                }
        return None
    except Exception:
        return None
    finally:
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=2)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        shutil.rmtree(probe_dir, ignore_errors=True)


def _resolve_node_host_ip(node: Dict[str, Any]) -> Tuple[str, str]:
    host = str(node.get("server") or "").strip()
    if not host:
        return str(node.get("tag") or ""), ""
    ips = _resolve_ipv4_marked(host, timeout=1.5)
    if not ips:
        try:
            infos = socket.getaddrinfo(host, int(node.get("server_port") or 443), socket.AF_INET, socket.SOCK_STREAM)
            ips = [info[4][0] for info in infos[:1]]
        except OSError:
            ips = []
    return str(node.get("tag") or ""), (ips[0] if ips else "")


def _phase1_prefilter_node(
    node: Dict[str, Any],
    timeout: float = 2.2,
    fwmark: int = DEFAULT_FWMARK,
) -> Tuple[str, str, bool]:
    """
    Phase 1 fast DNS + TCP pre-filter (2.2s, allowing 1 Linux TCP SYN retransmit):
    - Resolves IPv4 exit address for IP reputation lookup and entry hop IPv4 for direct dial.
    - Passes UDP/QUIC protocols (`hysteria2`, `tuic`, `wireguard`) directly to Phase 2 if DNS resolves.
    - Performs a marked TCP connect on the outermost entry hop for TCP protocols (`vless`, `trojan`,
      `vmess`, `shadowsocks`) so 100% dead endpoints are eliminated before launching `sing-box`.
    """
    tag, exit_ip_str = _resolve_node_host_ip(node)
    entry_node = _get_entry_hop_node(node)
    if entry_node is not node:
        _, connect_ip = _resolve_node_host_ip(dict(entry_node))
    else:
        connect_ip = exit_ip_str

    entry_proto = str(entry_node.get("type") or "").strip().lower()
    if entry_proto in UDP_PROTOCOLS:
        return tag, exit_ip_str, bool(connect_ip)
    if not connect_ip:
        return tag, exit_ip_str, False

    port = int(entry_node.get("server_port") or 443)
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.settimeout(timeout)
        try:
            sock.setsockopt(socket.SOL_SOCKET, SO_MARK, fwmark)
        except OSError:
            pass
        sock.connect((connect_ip, port))
        return tag, exit_ip_str, True
    except OSError:
        return tag, exit_ip_str, False
    finally:
        try:
            sock.close()
        except OSError:
            pass


def urltest_catalog_nodes(
    filter_text: str = "",
    no_lte: bool = False,
    clean_only: bool = False,
    sort_results: bool = True,
    deep_ip_limit: int = 0,
    tcp_only: bool = False,
    timeout_ms: int = 4500,
    source_filter: str = "",
) -> int:
    """
    Run full-catalog URLTest (real L7 sing-box HTTPS generate_204 with TCP fallback)
    AND explicit VPN/Proxy/Hosting IP reputation check, saving results to nodes.metrics.json
    and printing both metrics right next to each server name.
    """
    sanitize_proxy_env()
    catalog, _ = load_node_catalog(STATE_DIR)
    if not catalog:
        sys.stderr.write(
            "[vpn-ctl] No server catalog found yet. Run 'sudo vpn-ctl update' first.\n"
        )
        return 1

    needle = (filter_text or "").strip().lower()
    targets: List[Tuple[int, Dict[str, Any]]] = []
    for idx, node in enumerate(catalog, 1):
        if not _node_matches_source(node, source_filter):
            continue
        tag = str(node.get("tag") or "")
        proto = str(node.get("type") or "")
        nid = str(node.get("node_id") or "")
        if no_lte and is_lte_node(tag):
            continue
        if needle and needle not in tag.lower() and needle not in proto.lower() and needle not in nid.lower():
            continue
        targets.append((idx, node))

    if not targets:
        print(f"[vpn-ctl] No servers matched filter='{filter_text}' (no_lte={no_lte}).")
        return 0

    upstream_proxy = os.environ.get("VPN_UPSTREAM_PROXY", "").strip()
    metrics = load_node_metrics(STATE_DIR)
    now_str = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime())
    target_nodes = [n for _, n in targets]

    print(
        f"[vpn-ctl] Running URLTest + VPN/Proxy IP check on {len(target_nodes)} of {len(catalog)} servers..."
    )

    cancel_event = threading.Event()
    installed_sigint = False
    prev_sigint: Any = None
    if threading.current_thread() is threading.main_thread():
        try:
            prev_sigint = signal.getsignal(signal.SIGINT)

            def _on_sigint(_signum: int, _frame: Any) -> None:
                cancel_event.set()

            signal.signal(signal.SIGINT, _on_sigint)
            installed_sigint = True
        except Exception:
            installed_sigint = False

    tag_to_ip: Dict[str, str] = {}
    latency_map: Dict[str, Optional[int]] = {}
    ip_rep_map: Dict[str, Dict[str, Any]] = {}
    tested_tags: set[str] = set()
    tcp_alive_tags: set[str] = set()
    use_singbox = (not tcp_only) and os.path.isfile(SING_BOX_BIN) and os.access(SING_BOX_BIN, os.X_OK)
    method = "l7-urltest" if use_singbox else "tcp-probe"
    total_n = len(target_nodes)

    def _emit_progress(msg: str, newline: bool = False) -> None:
        end_ch = "\n" if newline else ""
        try:
            sys.stderr.write(f"\r{msg}{end_ch}")
            sys.stderr.flush()
        except Exception:
            pass

    l7_errors: Dict[str, str] = {}

    def _merge_and_persist(only_tested: bool = False) -> int:
        # V3-NEW-14: perform full reload-merge-save RMW under metrics.lock
        persisted_cnt = 0
        try:
            with acquire_metrics_lock(run_dir=RUN_VPN_DIR, timeout=10.0):
                latest = load_node_metrics(STATE_DIR)
                for node in target_nodes:
                    tag = str(node["tag"])
                    if only_tested and tag not in tested_tags:
                        continue
                    persisted_cnt += 1
                    prev = dict(latest.get(tag) or metrics.get(tag) or {})
                    ms = latency_map.get(tag)
                    is_l7_ok = ms is not None and ms > 0
                    prev["latency_ms"] = ms
                    prev["reachable"] = is_l7_ok
                    if is_l7_ok:
                        prev["tcp_reachable"] = True
                        prev["probe_stage"] = "l7_ok"
                        prev.pop("last_error", None)
                    elif use_singbox and tag in tcp_alive_tags:
                        prev["tcp_reachable"] = True
                        prev["probe_stage"] = "tcp_only"
                        if l7_errors.get(tag):
                            prev["last_error"] = l7_errors[tag]
                    else:
                        prev["tcp_reachable"] = False
                        prev["probe_stage"] = "dead"
                    prev["method"] = method
                    prev["checked_at"] = now_str
                    if node.get("node_id"):
                        prev["node_id"] = str(node["node_id"])
                    if node.get("source"):
                        prev["source"] = str(node["source"])
                    srv_ip = tag_to_ip.get(tag, "")
                    if srv_ip:
                        prev["server_ip"] = srv_ip
                    rep = ip_rep_map.get(srv_ip)
                    if rep and not prev.get("verified_exit"):
                        prev["ip_flag"] = rep["ip_flag"]
                        prev["ip_flags"] = rep["ip_flags"]
                        prev["hosting"] = rep["hosting"]
                        prev["proxy"] = rep["proxy"]
                        prev["mobile"] = rep["mobile"]
                        if "is_vpn" in rep:
                            prev["is_vpn"] = bool(rep["is_vpn"])
                        prev["country"] = rep.get("country", "")
                        prev["org"] = rep.get("org", "")
                        prev["verified_exit"] = False
                    latest[tag] = prev
                    metrics[tag] = prev
                if persisted_cnt > 0:
                    _save_node_metrics_unlocked(latest, state_dir=STATE_DIR)
        except (OSError, LockTimeoutError):
            pass
        return persisted_cnt

    try:
        if use_singbox:
            # Phase 1/2: Fast parallel DNS + 1.2s TCP pre-filter (eliminates dead TCP hosts before sing-box)
            l7_survivors: List[Dict[str, Any]] = []
            node_by_tag = {str(n["tag"]): n for n in target_nodes}
            p1_done = 0
            p1_alive = 0
            if not upstream_proxy:
                with concurrent.futures.ThreadPoolExecutor(max_workers=min(24, max(1, total_n))) as pool:
                    futs = {pool.submit(_phase1_prefilter_node, n, 2.2): str(n["tag"]) for n in target_nodes}
                    for fut in concurrent.futures.as_completed(futs):
                        tag = futs[fut]
                        p1_done += 1
                        try:
                            _t, ip_str, alive = fut.result()
                        except Exception:
                            ip_str, alive = "", False
                        if ip_str:
                            tag_to_ip[tag] = ip_str
                        if alive:
                            p1_alive += 1
                            if str(node_by_tag.get(tag, {}).get("type") or "").lower() not in UDP_PROTOCOLS:
                                tcp_alive_tags.add(tag)
                        else:
                            latency_map[tag] = None
                            tested_tags.add(tag)
                        _emit_progress(f"[urltest] Phase 1/2 TCP+DNS pre-filter: {p1_done}/{total_n} ({p1_alive} alive)")
                        if cancel_event.is_set():
                            break
                _emit_progress(
                    f"[urltest] Phase 1/2 TCP+DNS pre-filter: {p1_done}/{total_n} ({p1_alive} alive, {p1_done - p1_alive} filtered)",
                    newline=True,
                )
                l7_survivors = [n for n in target_nodes if str(n["tag"]) not in tested_tags]
            else:
                with concurrent.futures.ThreadPoolExecutor(max_workers=min(32, max(1, total_n))) as pool:
                    futs_ip = [pool.submit(_resolve_node_host_ip, n) for n in target_nodes]
                    for fut_ip in concurrent.futures.as_completed(futs_ip):
                        try:
                            t, ip_str = fut_ip.result()
                            if ip_str:
                                tag_to_ip[t] = ip_str
                        except Exception:
                            pass
                l7_survivors = list(target_nodes)
                _ = node_by_tag

            if cancel_event.is_set():
                saved_n = _merge_and_persist(only_tested=True)
                sys.stderr.write(
                    f"\n[vpn-ctl] Interrupted (SIGINT) — saved partial metrics for {saved_n} tested servers.\n"
                )
                return 130

            # Phase 2/2: Ephemeral no-TUN sing-box L7 URLTest on survivors with VM-safe concurrency (12-16)
            if l7_survivors:
                vm_concurrency = get_urltest_concurrency()
                conc_state: Dict[str, int] = {"workers": vm_concurrency}
                p2_done = 0
                p2_ok = 0
                surv_total = len(l7_survivors)
                p2_lock = threading.Lock()

                def _on_l7_progress(rtag: str, ms: Optional[int]) -> None:
                    nonlocal p2_done, p2_ok
                    with p2_lock:
                        p2_done += 1
                        if isinstance(ms, int) and ms > 0:
                            p2_ok += 1
                        latency_map[rtag] = ms
                        tested_tags.add(rtag)
                        done_snap, ok_snap = p2_done, p2_ok
                    _emit_progress(
                        f"[urltest] Phase 2/2 L7 sing-box (c={conc_state['workers']}): {done_snap}/{surv_total} ({ok_snap} reachable)"
                    )

                batch_size = 40
                for start in range(0, surv_total, batch_size):
                    if cancel_event.is_set():
                        break
                    batch = l7_survivors[start : start + batch_size]
                    res = _urltest_batch_via_singbox(
                        batch,
                        sing_box_bin=SING_BOX_BIN,
                        timeout_ms=timeout_ms,
                        upstream_proxy_url=upstream_proxy,
                        resolved_ips=tag_to_ip,
                        concurrency=vm_concurrency,
                        progress_cb=_on_l7_progress,
                        cancel_event=cancel_event,
                        concurrency_state=conc_state,
                        errors_out=l7_errors,
                    )
                    if res is None:
                        use_singbox = False
                        method = "tcp-probe"
                        break
                    for btag, bms in res.items():
                        if btag not in tested_tags and not cancel_event.is_set():
                            latency_map[btag] = bms
                            tested_tags.add(btag)
                if use_singbox:
                    _emit_progress(
                        f"[urltest] Phase 2/2 L7 sing-box (c={conc_state['workers']}): {p2_done}/{surv_total} ({p2_ok} reachable)",
                        newline=True,
                    )
            else:
                _emit_progress("[urltest] Phase 2/2 L7 sing-box: 0 survivors after TCP+DNS pre-filter", newline=True)

        if not use_singbox and not cancel_event.is_set():
            method = "tcp-probe"
            if not tag_to_ip:
                with concurrent.futures.ThreadPoolExecutor(max_workers=min(32, max(1, total_n))) as pool:
                    futs_ip = [pool.submit(_resolve_node_host_ip, n) for n in target_nodes]
                    for fut_ip in concurrent.futures.as_completed(futs_ip):
                        try:
                            t, ip_str = fut_ip.result()
                            if ip_str:
                                tag_to_ip[t] = ip_str
                        except Exception:
                            pass
            tcp_done = 0
            with concurrent.futures.ThreadPoolExecutor(max_workers=min(32, max(1, total_n))) as pool:
                futs_tcp = {
                    pool.submit(_probe_single_node, n, min(timeout_ms / 1000.0, 2.5)): str(n["tag"])
                    for n in target_nodes
                }
                for fut_tcp in concurrent.futures.as_completed(futs_tcp):
                    tag = futs_tcp[fut_tcp]
                    tcp_done += 1
                    try:
                        ok, rtt = fut_tcp.result()
                        latency_map[tag] = int(round(rtt)) if ok and rtt > 0 else None
                    except Exception:
                        latency_map[tag] = None
                    tested_tags.add(tag)
                    _emit_progress(f"[urltest] TCP probe: {tcp_done}/{total_n}")
                    if cancel_event.is_set():
                        break
            _emit_progress(f"[urltest] TCP probe: {tcp_done}/{total_n}", newline=True)

        if cancel_event.is_set():
            saved_n = _merge_and_persist(only_tested=True)
            sys.stderr.write(
                f"\n[vpn-ctl] Interrupted (SIGINT) — saved partial metrics for {saved_n} tested servers.\n"
            )
            return 130

        # 3) Fast batch VPN/Proxy/Hosting check (24h entry_ip TTL cache + ip-api.com/batch + api.ipapi.is fallback)
        ip_rep_map = _batch_check_ip_reputation(list(tag_to_ip.values()), timeout=12.0, state_dir=STATE_DIR)

        if cancel_event.is_set():
            saved_n = _merge_and_persist(only_tested=True)
            sys.stderr.write(
                f"\n[vpn-ctl] Interrupted (SIGINT) — saved partial metrics for {saved_n} tested servers.\n"
            )
            return 130

        # 4) Merge into persistent metrics (preserving verified_exit if already verified and same server)
        _merge_and_persist(only_tested=False)

        # 5) Optional deep true-exit-IP verification through temp sing-box on top N fastest reachable nodes
        if deep_ip_limit > 0 and os.path.isfile(SING_BOX_BIN) and os.access(SING_BOX_BIN, os.X_OK):
            ranked_reachable = sorted(
                [n for n in target_nodes if (metrics.get(n["tag"]) or {}).get("reachable")],
                key=lambda n: int((metrics.get(n["tag"]) or {}).get("latency_ms") or 99999),
            )[:deep_ip_limit]
            if ranked_reachable:
                print(
                    f"[vpn-ctl] Verifying true exit IP VPN/Proxy flags through tunnel for top {len(ranked_reachable)} nodes..."
                )
                with concurrent.futures.ThreadPoolExecutor(max_workers=min(6, len(ranked_reachable))) as pool:
                    futs_deep = {
                        pool.submit(
                            _probe_exit_ip_via_temp_singbox,
                            n,
                            SING_BOX_BIN,
                            6.0,
                            upstream_proxy,
                        ): n["tag"]
                        for n in ranked_reachable
                    }
                    for fut_deep in concurrent.futures.as_completed(futs_deep):
                        tag = futs_deep[fut_deep]
                        try:
                            deep_res = fut_deep.result()
                            if deep_res:
                                metrics[tag].update(deep_res)
                                metrics[tag]["checked_at"] = now_str
                                deep_ip = str(deep_res.get("exit_ip") or "").strip()
                                if deep_ip:
                                    upsert_ip_reputation_cache({deep_ip: deep_res}, kind="exit_ip", state_dir=STATE_DIR)
                        except Exception:
                            pass
                save_node_metrics(metrics, state_dir=STATE_DIR)
    except KeyboardInterrupt:
        saved_n = _merge_and_persist(only_tested=True)
        sys.stderr.write(
            f"\n[vpn-ctl] Interrupted (SIGINT) — saved partial metrics for {saved_n} tested servers.\n"
        )
        return 130
    finally:
        if installed_sigint:
            try:
                signal.signal(signal.SIGINT, prev_sigint)
            except Exception:
                pass

    reachable_cnt = sum(1 for n in target_nodes if (metrics.get(n["tag"]) or {}).get("reachable"))
    ip_checked_cnt = sum(1 for n in target_nodes if (metrics.get(n["tag"]) or {}).get("ip_flag"))
    clean_cnt = sum(
        1
        for n in target_nodes
        if (metrics.get(n["tag"]) or {}).get("reachable") and is_clean_metric(metrics.get(n["tag"]))
    )
    print(
        f"[vpn-ctl] Done ({method}): {reachable_cnt}/{len(target_nodes)} reachable | "
        f"IP checked: {ip_checked_cnt}/{len(target_nodes)} | "
        f"{clean_cnt} CLEAN (non-VPN/non-hosting) | metrics saved to nodes.metrics.json"
    )
    return list_catalog_nodes(
        filter_text=filter_text,
        no_lte=no_lte,
        clean_only=clean_only,
        sort_results=sort_results,
        source_filter=source_filter,
    )


def preflight_catalog_node(
    selector: str,
    timeout_ms: int = 5000,
    source_filter: str = "",
) -> Tuple[bool, str, Optional[int], str]:
    """
    Zero-downtime preflight check for a catalog server BEFORE tearing down the active VPN tunnel:
      1) Resilient TCP connect probe on outermost entry hop (2.5s, 2 attempts across A-records)
      2) Real end-to-end L7 HTTPS `generate_204` check via an ephemeral no-TUN sing-box instance
         (`gstatic.com` -> automatic `cp.cloudflare.com` retry) with stderr root-cause extraction.
    """
    sanitize_proxy_env()
    sel = (selector or "").strip()
    if not sel:
        return False, "", None, "Empty node selector"
    if sel.lower() == "direct":
        return False, "", None, "'direct' is blocked inside proxy-select"
    if sel.lower() == "auto-proxy":
        return True, "auto-proxy", None, ""

    catalog, _ = load_node_catalog(STATE_DIR)
    if not catalog:
        return True, sel, None, ""

    target_node: Optional[Dict[str, Any]] = None
    if sel.isascii() and sel.isdigit():
        idx = int(sel)
        if 1 <= idx <= len(catalog):
            cand = catalog[idx - 1]
            if not _node_matches_source(cand, source_filter):
                return False, "", None, f"Node #{idx} ('{cand.get('tag')}') belongs to source '{cand.get('source')}', not '{source_filter}'"
            target_node = cand
        else:
            return False, "", None, f"Node index {idx} out of range (1..{len(catalog)})"
    else:
        _, target_node = _find_catalog_node(catalog, sel, source_filter=source_filter)
        if target_node is None:
            src_note = f" in source '{source_filter}'" if source_filter else ""
            return False, "", None, f"Node '{sel}' not found{src_note} in {len(catalog)}-server catalog"

    tag = str(target_node["tag"])
    now_str = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime())
    is_udp_proto = str(_get_entry_hop_node(target_node).get("type") or "").lower() in UDP_PROTOCOLS

    def _record_failure(
        srv_ip: str = "",
        *,
        tcp_reachable: bool = False,
        stage: str = "dead",
        err_reason: str = "",
    ) -> None:
        try:
            with acquire_metrics_lock(run_dir=RUN_VPN_DIR, timeout=10.0):
                metrics = load_node_metrics(STATE_DIR)
                entry = dict(metrics.get(tag) or {})
                entry["latency_ms"] = None
                entry["reachable"] = False
                entry["tcp_reachable"] = tcp_reachable
                entry["probe_stage"] = stage
                entry["checked_at"] = now_str
                if err_reason:
                    entry["last_error"] = err_reason
                if srv_ip:
                    entry["server_ip"] = srv_ip
                metrics[tag] = entry
                _save_node_metrics_unlocked(metrics, state_dir=STATE_DIR)
        except Exception:
            pass

    upstream_proxy = os.environ.get("VPN_UPSTREAM_PROXY", "").strip()
    tcp_rtt = 0.0
    if not upstream_proxy:
        # Stage 1: Resilient TCP reachability check on outermost entry hop (2.5s, 1 retry on transient SYN loss)
        tcp_ok, tcp_rtt = _probe_single_node(target_node, timeout=2.5, retries=1)
        if not tcp_ok:
            entry_hop = _get_entry_hop_node(target_node)
            reason_tcp = f"TCP unreachable ({entry_hop.get('server')}:{entry_hop.get('server_port')})"
            _record_failure(tcp_reachable=False, stage="dead", err_reason=reason_tcp)
            return (False, tag, None, reason_tcp)

    # Stage 2: Real L7 HTTPS/TLS handshake check via ephemeral no-TUN sing-box (gstatic -> cloudflare fallback)
    _, resolved_ip = _resolve_node_host_ip(target_node)
    resolved_map = {tag: resolved_ip} if (resolved_ip and not target_node.get("detour_chain")) else None
    l7_errors: Dict[str, str] = {}
    l7_delays = _urltest_batch_via_singbox(
        [target_node],
        sing_box_bin=SING_BOX_BIN,
        timeout_ms=timeout_ms,
        upstream_proxy_url=upstream_proxy,
        resolved_ips=resolved_map,
        errors_out=l7_errors,
    )
    if l7_delays is not None:
        ms = l7_delays.get(tag)
        if not (isinstance(ms, (int, float)) and ms > 0):
            diag_err = l7_errors.get(tag, "")
            is_fatal_auth = any(k in diag_err.lower() for k in ("x509", "reality", "refused"))
            tcp_alive_flag = (not is_udp_proto) and (not is_fatal_auth)
            stage_val = "tcp_only" if tcp_alive_flag else "dead"
            reason = diag_err or f"L7 HTTPS/TLS handshake timed out (>{timeout_ms / 1000.0:.1f}s)"
            _record_failure(
                resolved_ip,
                tcp_reachable=tcp_alive_flag,
                stage=stage_val,
                err_reason=reason,
            )
            return (False, tag, None, reason)
        return True, tag, int(ms), ""

    # sing-box binary unavailable (e.g. unit-test dry-run): TCP passed, let live switch verify
    return True, tag, (int(round(tcp_rtt)) if tcp_rtt > 0 else None), ""
