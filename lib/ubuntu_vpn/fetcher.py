"""ubuntu-vpn module: ubuntu_vpn.fetcher (Python 3.10+ stdlib only)."""

from __future__ import annotations

import base64
import hashlib
import http.client
import ipaddress
import os
import random
import re
import secrets
import socket
import ssl
import struct
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

from ubuntu_vpn.config import (
    DEFAULT_DEVICE_MODEL,
    DEFAULT_FWMARK,
    DEFAULT_SUB_USER_AGENT,
    FETCH_TIMEOUT,
    HWID_FILENAME,
    MAX_SUB_BYTES,
    SO_MARK,
    STATE_DIR,
    get_bootstrap_dns_servers,
    get_ipv6_mode,
    is_ssrf_host,
    is_truthy,
    log,
    parse_upstream_proxy,
    read_text_file,
    write_atomic_bytes,
)

def _encode_dns_query(hostname: str, txid: int) -> bytes:
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    labels = b"".join(
        bytes([len(part)]) + part.encode("ascii")
        for part in hostname.strip(".").split(".")
        if part
    )
    return header + labels + b"\x00" + struct.pack("!HH", 1, 1)


def _skip_dns_name(packet: bytes, offset: int) -> int:
    n = len(packet)
    while offset < n:
        length = packet[offset]
        if length == 0:
            return offset + 1
        if (length & 0xC0) == 0xC0:
            return offset + 2
        offset += 1 + length
    return n


def _parse_dns_a_response(packet: bytes, expected_txid: int) -> List[str]:
    if len(packet) < 12:
        return []
    txid, flags, qdcount, ancount, _nscount, _arcount = struct.unpack("!HHHHHH", packet[:12])
    if txid != expected_txid:
        return []
    # Require QR=1 (response), TC=0 (not truncated), and RCODE=0 (NOERROR) (SUB-12)
    if (flags & 0x8000) == 0 or (flags & 0x0200) != 0 or (flags & 0x000F) != 0:
        return []
    offset = 12
    for _ in range(qdcount):
        offset = _skip_dns_name(packet, offset)
        offset += 4
    ips: List[str] = []
    for _ in range(ancount):
        if offset >= len(packet):
            break
        offset = _skip_dns_name(packet, offset)
        if offset + 10 > len(packet):
            break
        rtype, rclass, _ttl, rdlength = struct.unpack("!HHIH", packet[offset : offset + 10])
        offset += 10
        if offset + rdlength > len(packet):
            break
        if rtype == 1 and rclass == 1 and rdlength == 4:
            ips.append(str(ipaddress.IPv4Address(packet[offset : offset + 4])))
        offset += rdlength
    return ips


def _resolve_ipv4_marked(
    host: str,
    dns_servers: Optional[Tuple[str, ...]] = None,
    timeout: float = 2.0,
    fwmark: int = DEFAULT_FWMARK,
) -> List[str]:
    cleaned = host.strip().strip("[]")
    try:
        ipaddress.IPv4Address(cleaned)
        return [cleaned]
    except ValueError:
        pass

    servers = dns_servers if dns_servers is not None else get_bootstrap_dns_servers()
    for server in servers:
        txid = random.randint(1, 65534)
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.settimeout(timeout)
            if fwmark:
                try:
                    sock.setsockopt(socket.SOL_SOCKET, SO_MARK, fwmark)
                except OSError as exc:
                    log(f"Warning: SO_MARK={fwmark} failed for bootstrap DNS socket: {exc}")
            sock.sendto(_encode_dns_query(cleaned, txid), (server, 53))
            resp, _ = sock.recvfrom(1500)
            ips = _parse_dns_a_response(resp, txid)
            if ips:
                return ips
        except OSError:
            continue
        finally:
            try:
                sock.close()
            except OSError:
                pass
    return []


def _create_marked_connection(
    address: Tuple[str, int],
    timeout: float = FETCH_TIMEOUT,
    source_address: Optional[Tuple[str, int]] = None,
    fwmark: int = DEFAULT_FWMARK,
) -> socket.socket:
    host, port = address
    last_err: Optional[OSError] = None
    fam = socket.AF_UNSPEC if get_ipv6_mode() == "tunnel" else socket.AF_INET
    ips = _resolve_ipv4_marked(host, timeout=min(float(timeout), 3.0), fwmark=fwmark)
    if not ips:
        ips = list(dict.fromkeys(res[4][0] for res in socket.getaddrinfo(host, port, fam, socket.SOCK_STREAM)))

    safe_ips = [ip_str for ip_str in ips if not is_ssrf_host(ip_str)]
    if ips and not safe_ips:
        raise ValueError(f"Resolved IP for {host} points to a blocked local/private network")

    for ip_str in safe_ips:
        sock_fam = socket.AF_INET6 if ":" in ip_str else socket.AF_INET
        sock = socket.socket(sock_fam, socket.SOCK_STREAM)
        try:
            sock.settimeout(timeout)
            if fwmark:
                try:
                    sock.setsockopt(socket.SOL_SOCKET, SO_MARK, fwmark)
                except OSError as exc:
                    log(f"Warning: SO_MARK={fwmark} failed for marked socket: {exc}")
            if source_address:
                sock.bind(source_address)
            sock.connect((ip_str, port))
            return sock
        except OSError as exc:
            last_err = exc
            try:
                sock.close()
            except OSError:
                pass
    if last_err is not None:
        raise last_err
    raise OSError(f"Could not connect to {host}:{port}")


def _create_safe_connection(
    address: Tuple[str, int],
    timeout: float = FETCH_TIMEOUT,
    source_address: Optional[Tuple[str, int]] = None,
) -> socket.socket:
    host, port = address
    if is_ssrf_host(host):
        raise ValueError(f"Blocked local/private subscription host: {host}")
    infos = socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM)
    safe_infos = [info for info in infos if not is_ssrf_host(str(info[4][0]))]
    if infos and not safe_infos:
        raise ValueError(f"Resolved IP for {host} points to a blocked local/private network")

    last_err: Optional[OSError] = None
    for family, socktype, proto, _canon, sockaddr in safe_infos:
        sock = socket.socket(family, socktype, proto)
        try:
            sock.settimeout(timeout)
            if source_address:
                sock.bind(source_address)
            sock.connect(sockaddr)
            return sock
        except OSError as exc:
            last_err = exc
            try:
                sock.close()
            except OSError:
                pass
    if last_err is not None:
        raise last_err
    raise OSError(f"Could not connect to {host}:{port}")


class _SafeHTTPConnection(http.client.HTTPConnection):
    def connect(self) -> None:
        self.sock = _create_safe_connection((self.host, self.port), self.timeout or FETCH_TIMEOUT, self.source_address)


def _origin_tuple(url: str) -> Tuple[str, str, int]:
    parsed = urllib.parse.urlsplit((url or "").strip())
    scheme = (parsed.scheme or "").lower()
    raw_host = (parsed.hostname or "").strip().lower().rstrip(".")
    try:
        host = raw_host.encode("idna").decode("ascii").lower() if raw_host else ""
    except (UnicodeError, ValueError):
        host = raw_host
    try:
        port = parsed.port
    except ValueError:
        port = None
    if port is None:
        port = 443 if scheme == "https" else (80 if scheme == "http" else 0)
    return (scheme, host, int(port))


class _SafeHTTPSConnection(http.client.HTTPSConnection):
    def connect(self) -> None:
        raw_sock = _create_safe_connection((self.host, self.port), self.timeout or FETCH_TIMEOUT, self.source_address)
        ctx = self._context if hasattr(self, "_context") else ssl.create_default_context()
        try:
            self.sock = ctx.wrap_socket(raw_sock, server_hostname=self.host)
        except Exception:
            try:
                raw_sock.close()
            except OSError:
                pass
            raise


class _SafeHTTPHandler(urllib.request.HTTPHandler):
    def http_open(self, req: urllib.request.Request) -> Any:
        return self.do_open(_SafeHTTPConnection, req)


class _SafeHTTPSHandler(urllib.request.HTTPSHandler):
    def https_open(self, req: urllib.request.Request) -> Any:
        return self.do_open(_SafeHTTPSConnection, req, context=ssl.create_default_context())


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    max_redirections = 5
    _SENSITIVE_REDIRECT_HEADERS_LOWER = {
        "x-hwid",
        "x-device-os",
        "x-ver-os",
        "x-device-model",
        "authorization",
        "cookie",
    }

    def __init__(
        self,
        *,
        allowed_origins: Optional[set[Tuple[str, str, int]]] = None,
        deadline: Optional[float] = None,
    ) -> None:
        super().__init__()
        self._allowed_origins = allowed_origins
        self._deadline = deadline

    def http_error_302(self, req: Any, fp: Any, code: int, msg: str, headers: Any) -> Any:
        if self._deadline is not None and time.monotonic() >= self._deadline:
            fp.close()
            raise TimeoutError("Subscription fetch deadline exceeded during redirect")
        if "location" in headers:
            newurl = headers["location"]
        elif "uri" in headers:
            newurl = headers["uri"]
        else:
            return None
        newurl = urllib.parse.urljoin(req.full_url, newurl)
        new_req = self.redirect_request(req, fp, code, msg, headers, newurl)
        if new_req is None:
            return None
        if hasattr(req, "redirect_dict"):
            visited = req.redirect_dict
            if (visited.get(newurl, 0) >= self.max_repeats) or (len(visited) >= self.max_redirections):
                raise urllib.error.HTTPError(req.full_url, code, self.inf_msg + msg, headers, fp)
        else:
            visited = {}
        visited[newurl] = visited.get(newurl, 0) + 1
        new_req.redirect_dict = visited
        # SUB-10: bound redirect body drain to 64 KiB instead of unbounded fp.read()
        try:
            fp.read(65536)
        except Exception:
            pass
        try:
            fp.close()
        except Exception:
            pass
        rem = (
            max(0.5, self._deadline - time.monotonic())
            if self._deadline is not None
            else (req.timeout if getattr(req, "timeout", None) is not None else FETCH_TIMEOUT)
        )
        return self.parent.open(new_req, timeout=rem)

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> Optional[urllib.request.Request]:
        if self._deadline is not None and time.monotonic() >= self._deadline:
            raise TimeoutError("Subscription fetch deadline exceeded during redirect")
        orig_origin = _origin_tuple(req.full_url)
        new_origin = _origin_tuple(newurl)
        if new_origin[0] not in {"http", "https"}:
            raise ValueError(f"Blocked redirect to unsupported scheme: {new_origin[0]}")
        # V3-NEW-11: unconditionally block https:// -> http:// downgrade redirects
        if orig_origin[0] == "https" and new_origin[0] == "http":
            raise ValueError("Blocked insecure https->http redirect downgrade")
        if is_ssrf_host(new_origin[1]):
            raise ValueError("Blocked redirect to local or private address")
        # F-P0-03: pin redirects to allowed bootstrap origins while DEVINFRA_BS is armed
        if self._allowed_origins is not None and new_origin not in self._allowed_origins:
            raise ValueError("Blocked cross-origin redirect during scoped bootstrap window")
        new_req = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new_req is not None and new_origin != orig_origin:
            for hdr_dict in (new_req.headers, new_req.unredirected_hdrs):
                for k in [hk for hk in list(hdr_dict.keys()) if hk.lower() in self._SENSITIVE_REDIRECT_HEADERS_LOWER]:
                    hdr_dict.pop(k, None)
        return new_req


class _MarkedHTTPConnection(http.client.HTTPConnection):
    def connect(self) -> None:
        self.sock = _create_marked_connection((self.host, self.port), self.timeout or FETCH_TIMEOUT, self.source_address)


class _MarkedHTTPSConnection(http.client.HTTPSConnection):
    def connect(self) -> None:
        raw_sock = _create_marked_connection((self.host, self.port), self.timeout or FETCH_TIMEOUT, self.source_address)
        ctx = self._context if hasattr(self, "_context") else ssl.create_default_context()
        try:
            self.sock = ctx.wrap_socket(raw_sock, server_hostname=self.host)
        except Exception:
            try:
                raw_sock.close()
            except OSError:
                pass
            raise


class _MarkedHTTPHandler(urllib.request.HTTPHandler):
    def http_open(self, req: urllib.request.Request) -> Any:
        return self.do_open(_MarkedHTTPConnection, req)


class _MarkedHTTPSHandler(urllib.request.HTTPSHandler):
    def https_open(self, req: urllib.request.Request) -> Any:
        return self.do_open(_MarkedHTTPSConnection, req, context=ssl.create_default_context())


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise OSError("Unexpected EOF from upstream proxy")
        buf.extend(chunk)
    return bytes(buf)


def _remaining_timeout(deadline: float, floor: float = 0.2) -> float:
    rem = deadline - time.monotonic()
    if rem <= 0:
        raise TimeoutError("Upstream proxy handshake deadline exceeded")
    return max(floor, rem)


def _connect_via_upstream_proxy(
    address: Tuple[str, int],
    proxy_cfg: Dict[str, Any],
    timeout: float = FETCH_TIMEOUT,
    use_fwmark: bool = False,
) -> socket.socket:
    """
    Open a tunneled TCP socket to (target_host, target_port) through an explicitly
    configured VPN_UPSTREAM_PROXY (http:// CONNECT or socks5:// RFC 1928) (ST-4, SUB-09).
    """
    target_host, target_port = address
    if is_ssrf_host(target_host):
        raise ValueError(f"Blocked local/private subscription host: {target_host}")
    if any(ch in target_host for ch in ("\r", "\n", "\x00")):
        raise ValueError("Invalid target host characters")

    proxy_host = str(proxy_cfg["server"])
    proxy_port = int(proxy_cfg["server_port"])
    proxy_type = str(proxy_cfg["type"])
    username = str(proxy_cfg.get("username") or "")
    password = str(proxy_cfg.get("password") or "")
    if any(ch in username or ch in password for ch in ("\r", "\n", "\x00")):
        raise ValueError("Invalid upstream proxy credential characters")

    deadline = time.monotonic() + max(0.5, float(timeout))
    infos = socket.getaddrinfo(proxy_host, proxy_port, 0, socket.SOCK_STREAM)
    last_err: Optional[OSError] = None
    sock: Optional[socket.socket] = None
    for family, socktype, proto, _canon, sockaddr in infos:
        cand = socket.socket(family, socktype, proto)
        try:
            cand.settimeout(_remaining_timeout(deadline))
            if use_fwmark:
                try:
                    cand.setsockopt(socket.SOL_SOCKET, SO_MARK, DEFAULT_FWMARK)
                except OSError as exc:
                    log(f"Warning: SO_MARK={DEFAULT_FWMARK} failed for upstream proxy socket: {exc}")
            cand.connect(sockaddr)
            sock = cand
            break
        except OSError as exc:
            last_err = exc
            try:
                cand.close()
            except OSError:
                pass
    if sock is None:
        if last_err is not None:
            raise last_err
        raise OSError(f"Could not connect to upstream proxy {proxy_host}:{proxy_port}")

    try:
        sock.settimeout(_remaining_timeout(deadline))
        if proxy_type == "socks":
            if username:
                sock.sendall(b"\x05\x02\x00\x02")
            else:
                sock.sendall(b"\x05\x01\x00")
            ver, method = _recv_exact(sock, 2)
            if ver != 5 or method == 0xFF:
                raise OSError("Upstream SOCKS5 proxy rejected authentication methods")
            if method == 0x02:
                sock.settimeout(_remaining_timeout(deadline))
                u_b = username.encode("utf-8")
                p_b = password.encode("utf-8")
                if len(u_b) > 255 or len(p_b) > 255:
                    raise ValueError("SOCKS5 credentials exceed 255 bytes")
                sock.sendall(b"\x01" + bytes([len(u_b)]) + u_b + bytes([len(p_b)]) + p_b)
                auth_ver, auth_status = _recv_exact(sock, 2)
                if auth_ver != 1 or auth_status != 0:
                    raise OSError("Upstream SOCKS5 proxy authentication failed")
            elif method != 0x00:
                raise OSError(f"Unsupported SOCKS5 auth method: {method}")

            sock.settimeout(_remaining_timeout(deadline))
            clean_target = target_host.strip().strip("[]")
            try:
                ip_obj = ipaddress.ip_address(clean_target)
                if ip_obj.version == 4:
                    addr_blob = b"\x01" + ip_obj.packed
                else:
                    addr_blob = b"\x04" + ip_obj.packed
            except ValueError:
                host_b = clean_target.encode("idna")
                if len(host_b) > 255:
                    raise ValueError("Target hostname exceeds 255 bytes")
                addr_blob = b"\x03" + bytes([len(host_b)]) + host_b
            sock.sendall(b"\x05\x01\x00" + addr_blob + struct.pack("!H", int(target_port)))
            rep_hdr = _recv_exact(sock, 4)
            if rep_hdr[0] != 5 or rep_hdr[1] != 0:
                raise OSError(f"Upstream SOCKS5 CONNECT failed with reply code {rep_hdr[1]}")
            atyp = rep_hdr[3]
            if atyp == 1:
                _recv_exact(sock, 6)
            elif atyp == 3:
                dlen = _recv_exact(sock, 1)[0]
                _recv_exact(sock, dlen + 2)
            elif atyp == 4:
                _recv_exact(sock, 18)
            return sock

        # HTTP CONNECT tunnel (IDNA host, strict HTTP/1.x 200 status line, monotonic deadline)
        clean_host = target_host.strip().strip("[]")
        try:
            ip_obj = ipaddress.ip_address(clean_host)
            connect_host = f"[{ip_obj}]" if ip_obj.version == 6 else str(ip_obj)
        except ValueError:
            connect_host = clean_host.encode("idna").decode("ascii")
        hdr_lines = [
            f"CONNECT {connect_host}:{int(target_port)} HTTP/1.1",
            f"Host: {connect_host}:{int(target_port)}",
        ]
        if username or password:
            token = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
            hdr_lines.append(f"Proxy-Authorization: Basic {token}")
        req_blob = ("\r\n".join(hdr_lines) + "\r\n\r\n").encode("ascii")
        sock.sendall(req_blob)

        resp_buf = bytearray()
        while b"\r\n\r\n" not in resp_buf:
            sock.settimeout(_remaining_timeout(deadline))
            chunk = sock.recv(4096)
            if not chunk:
                raise OSError("Upstream HTTP proxy closed connection during CONNECT")
            resp_buf.extend(chunk)
            if len(resp_buf) > 16384:
                raise OSError("Upstream HTTP proxy CONNECT response headers too large")
        status_line = resp_buf.split(b"\r\n", 1)[0].decode("latin-1", errors="ignore")
        if not re.match(r"^HTTP/1\.[01]\s+200(?:\s|$)", status_line):
            raise OSError(f"Upstream HTTP proxy CONNECT rejected: {status_line}")
        return sock
    except Exception:
        try:
            sock.close()
        except OSError:
            pass
        raise


def _build_upstream_opener(
    proxy_cfg: Dict[str, Any],
    use_fwmark: bool,
    *,
    allowed_origins: Optional[set[Tuple[str, str, int]]] = None,
    deadline: Optional[float] = None,
) -> urllib.request.OpenerDirector:
    class _UpstreamHTTPConnection(http.client.HTTPConnection):
        def connect(self) -> None:
            self.sock = _connect_via_upstream_proxy(
                (self.host, self.port),
                proxy_cfg,
                timeout=self.timeout or FETCH_TIMEOUT,
                use_fwmark=use_fwmark,
            )

    class _UpstreamHTTPSConnection(http.client.HTTPSConnection):
        def connect(self) -> None:
            raw_sock = _connect_via_upstream_proxy(
                (self.host, self.port),
                proxy_cfg,
                timeout=self.timeout or FETCH_TIMEOUT,
                use_fwmark=use_fwmark,
            )
            ctx = self._context if hasattr(self, "_context") else ssl.create_default_context()
            try:
                self.sock = ctx.wrap_socket(raw_sock, server_hostname=self.host)
            except Exception:
                try:
                    raw_sock.close()
                except OSError:
                    pass
                raise

    class _UpstreamHTTPHandler(urllib.request.HTTPHandler):
        def http_open(self, req: urllib.request.Request) -> Any:
            return self.do_open(_UpstreamHTTPConnection, req)

    class _UpstreamHTTPSHandler(urllib.request.HTTPSHandler):
        def https_open(self, req: urllib.request.Request) -> Any:
            return self.do_open(_UpstreamHTTPSConnection, req, context=ssl.create_default_context())

    return urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        _UpstreamHTTPHandler(),
        _UpstreamHTTPSHandler(),
        _SafeRedirectHandler(allowed_origins=allowed_origins, deadline=deadline),
    )


def normalize_subscription_url(raw_url: str) -> str:
    """
    Normalize subscription URLs including Happ deep links:
    - Unwraps `happ://add/<url>` (plain or percent-encoded) to the underlying http(s) URL.
    - Rejects `happ://crypt*` links with an actionable error (encrypted strictly for Happ app).
    """
    cleaned = (raw_url or "").strip()
    if not cleaned:
        return ""
    lower = cleaned.lower()
    if lower.startswith("happ://crypt") or lower.startswith("happ://crypto"):
        raise ValueError(
            "Encrypted happ://crypt* link cannot be decrypted outside the Happ app. "
            "Use the plain https:// subscription URL from your VPN provider bot/panel."
        )
    if lower.startswith("happ://add/"):
        inner = cleaned[len("happ://add/") :].strip()
        if inner.lower().startswith(("http%3a", "https%3a")):
            inner = urllib.parse.unquote(inner).strip()
        return inner
    return cleaned


def _detect_os_version() -> str:
    try:
        with open("/etc/os-release", "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                if line.startswith("VERSION_ID="):
                    val = line.split("=", 1)[1].strip().strip('"').strip("'")
                    if val:
                        return val
    except OSError:
        pass
    try:
        return os.uname().release.split("-", 1)[0]
    except Exception:
        return "24.04"


def ensure_device_hwid(state_dir: Optional[str] = None) -> str:
    """
    Return a stable per-host HWID for Happ / Remnawave HWID-protected subscriptions:
    1) Explicit VPN_SUB_HWID env override (if user wants to reuse an existing device slot)
    2) Persisted /var/lib/devinfra-vpn/hwid (0600) so device slot never rotates
    3) Deterministic SHA-256 of /etc/machine-id (16 hex chars), persisted atomically
    """
    explicit = os.environ.get("VPN_SUB_HWID", "").strip()
    if explicit:
        return explicit

    base_state = state_dir or STATE_DIR
    hwid_path = os.path.join(base_state, HWID_FILENAME)
    existing = read_text_file(hwid_path)
    if existing:
        return existing

    seed = ""
    for mid_path in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
        seed = read_text_file(mid_path)
        if seed:
            break
    if seed:
        hwid = hashlib.sha256(f"ubuntu-vpn:{seed}".encode("utf-8")).hexdigest()[:16]
    else:
        hwid = secrets.token_hex(8)

    try:
        write_atomic_bytes(hwid_path, (hwid + "\n").encode("utf-8"), mode=0o600)
    except OSError:
        pass
    return hwid


FALLBACK_SUB_USER_AGENTS: Tuple[str, ...] = (
    "sing-box/1.12.8",
    "v2rayNG/1.10.0",
    "Happ/3.7.0",
    "HiddifyNext/2.5.7",
)


def build_subscription_headers(
    state_dir: Optional[str] = None,
    user_agent_override: Optional[str] = None,
    send_hwid: Optional[bool] = None,
) -> Dict[str, str]:
    """
    Build HTTP request headers with strict per-source HWID isolation:
    - When `send_hwid` is explicitly False (e.g. `nekobox` / `hwid=off` / initial `auto`),
      `x-hwid` and `x-device-*` headers are NEVER attached regardless of `VPN_SUB_SEND_HWID`.
    - When `send_hwid` is None (legacy single-source callers), falls back to `VPN_SUB_SEND_HWID`.
    """
    ua = (user_agent_override or "").strip() or os.environ.get("VPN_SUB_USER_AGENT", "").strip() or DEFAULT_SUB_USER_AGENT
    headers: Dict[str, str] = {
        "User-Agent": ua,
        "Accept": "*/*",
    }
    effective_hwid = is_truthy(os.environ.get("VPN_SUB_SEND_HWID", "0")) if send_hwid is None else bool(send_hwid)
    if effective_hwid:
        hwid = ensure_device_hwid(state_dir=state_dir)
        dev_os = os.environ.get("VPN_SUB_DEVICE_OS", "").strip() or "Linux"
        ver_os = os.environ.get("VPN_SUB_OS_VERSION", "").strip() or _detect_os_version()
        # V3-NEW-01: never leak raw hostname via socket.gethostname() by default
        raw_model = os.environ.get("VPN_SUB_DEVICE_MODEL", "").strip() or DEFAULT_DEVICE_MODEL
        headers["x-hwid"] = hwid
        headers["x-device-os"] = dev_os
        headers["x-ver-os"] = ver_os
        headers["x-device-model"] = raw_model[:64]
    return headers


def detect_hwid_panel_notice(uris: List[str]) -> Optional[str]:
    """Detect Remnawave/Happ placeholder server notices (e.g. 0.0.0.0:1 #Включите отправку HWID...)."""
    for uri in uris:
        try:
            parsed = urllib.parse.urlsplit(uri)
            host = (parsed.hostname or "").strip().lower()
            frag = urllib.parse.unquote(parsed.fragment or "").strip()
        except Exception:
            continue
        if host in {"0.0.0.0", "127.0.0.1", "localhost"} or (
            frag and re.search(r"(hwid|устройств|device\s*limit|лимит|подписк|expired|истек)", frag, re.IGNORECASE)
        ):
            return frag or f"placeholder server ({host})"
    return None


def fetch_subscription_with_meta(
    url: str,
    max_bytes: int = MAX_SUB_BYTES,
    timeout: int = FETCH_TIMEOUT,
    use_fwmark: bool = False,
    upstream_proxy_url: str = "",
    user_agent_override: Optional[str] = None,
    send_hwid: Optional[bool] = None,
    pin_redirects: bool = False,
    allowed_origins: Optional[set[Tuple[str, str, int]]] = None,
) -> Tuple[bytes, Dict[str, str]]:
    url = normalize_subscription_url(url)
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme not in {"http", "https"}:
        raise ValueError(f"Unsupported subscription scheme: {parsed.scheme}")
    if is_ssrf_host(parsed.hostname or ""):
        raise ValueError("Subscription URL points to a blocked local/private host")

    eff_allowed: Optional[set[Tuple[str, str, int]]] = None
    if allowed_origins is not None:
        eff_allowed = set(allowed_origins)
    elif pin_redirects:
        eff_allowed = {_origin_tuple(url)}

    deadline = time.monotonic() + max(1.0, float(timeout))
    headers = build_subscription_headers(
        state_dir=STATE_DIR,
        user_agent_override=user_agent_override,
        send_hwid=send_hwid,
    )
    req = urllib.request.Request(url, headers=headers)
    proxy_cfg = parse_upstream_proxy(upstream_proxy_url) if (upstream_proxy_url or "").strip() else None
    redir_handler = _SafeRedirectHandler(allowed_origins=eff_allowed, deadline=deadline)
    if proxy_cfg is not None:
        opener = _build_upstream_opener(
            proxy_cfg,
            use_fwmark=use_fwmark,
            allowed_origins=eff_allowed,
            deadline=deadline,
        )
    else:
        no_proxy = urllib.request.ProxyHandler({})
        opener = (
            urllib.request.build_opener(no_proxy, _MarkedHTTPHandler(), _MarkedHTTPSHandler(), redir_handler)
            if use_fwmark
            else urllib.request.build_opener(no_proxy, _SafeHTTPHandler(), _SafeHTTPSHandler(), redir_handler)
        )
    chunks: List[bytes] = []
    total = 0
    lowered_headers: Dict[str, str] = {}
    with opener.open(req, timeout=max(0.5, deadline - time.monotonic())) as resp:
        resp_headers = getattr(resp, "headers", None)
        if resp_headers is not None:
            try:
                for hk, hv in resp_headers.items():
                    lowered_headers[str(hk).lower()] = str(hv)
            except Exception:
                pass
            if is_truthy(resp_headers.get("x-hwid-max-devices-reached")):
                log(
                    "WARNING: Panel reported x-hwid-max-devices-reached=true! "
                    "Free a device slot in your VPN cabinet/bot or set VPN_SUB_HWID=<existing_hwid> in vpn.env."
                )
            elif is_truthy(resp_headers.get("x-hwid-not-supported")):
                log(
                    "WARNING: Panel reported x-hwid-not-supported=true; verify VPN_SUB_SEND_HWID=auto/1 "
                    "and VPN_SUB_USER_AGENT in /etc/devinfra-vpn/vpn.env."
                )
        while True:
            if time.monotonic() >= deadline:
                raise TimeoutError("Subscription fetch exceeded monotonic deadline")
            chunk = resp.read(65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"Subscription payload exceeded {max_bytes} byte limit")
            chunks.append(chunk)
    return b"".join(chunks), lowered_headers


def fetch_subscription_bytes(
    url: str,
    max_bytes: int = MAX_SUB_BYTES,
    timeout: int = FETCH_TIMEOUT,
    use_fwmark: bool = False,
    upstream_proxy_url: str = "",
    user_agent_override: Optional[str] = None,
    send_hwid: Optional[bool] = None,
) -> bytes:
    raw_bytes, _ = fetch_subscription_with_meta(
        url,
        max_bytes=max_bytes,
        timeout=timeout,
        use_fwmark=use_fwmark,
        upstream_proxy_url=upstream_proxy_url,
        user_agent_override=user_agent_override,
        send_hwid=send_hwid,
    )
    return raw_bytes
