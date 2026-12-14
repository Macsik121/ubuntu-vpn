"""
Inter-process synchronization (`fcntl.flock`) and batch bootstrap-allow windowing.

- `ctl.lock`     (/run/devinfra-vpn/ctl.lock): exclusive lock for mutating control-plane
                 operations (`update`, `select`, `init`, `strict`, `direct`, `fallback`, `proxy`).
                 Supports safe ancestor->child re-entrancy via `VPN_CTL_LOCK_OWNER` so direct
                 subprocesses (`vpn-ctl` -> `ubuntu_vpn`) never deadlock against their parent.
- `metrics.lock` (/run/devinfra-vpn/metrics.lock): short exclusive lock combined with an
                 in-process `RLock` for atomic read-modify-write on `nodes.metrics.json`,
                 `sources.state.json`, and `ip_reputation_cache.json`.
"""

from __future__ import annotations

import contextlib
import errno
import fcntl
import os
import re
import tempfile
import threading
import time
from typing import Any, Callable, Generator, Iterable, List, Optional, Tuple

_METRICS_THREAD_LOCK = threading.RLock()
_VALID_BOOTSTRAP_HOST_RE = re.compile(r"^[a-zA-Z0-9.-]+$")


class LockTimeoutError(RuntimeError):
    """Raised when an inter-process flock cannot be acquired within the deadline."""


def _resolve_lock_dir(run_dir: Optional[str] = None) -> str:
    candidate = (run_dir or os.environ.get("HOST_VPN_RUN_DIR") or "/run/devinfra-vpn").strip()
    try:
        os.makedirs(candidate, exist_ok=True)
        if os.access(candidate, os.W_OK | os.X_OK):
            return candidate
    except OSError:
        pass
    fallback = os.path.join(tempfile.gettempdir(), f"devinfra-vpn-locks-{os.geteuid()}")
    os.makedirs(fallback, exist_ok=True)
    return fallback


def _read_ppid_from_proc(pid: int) -> int:
    try:
        with open(f"/proc/{pid}/status", "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                if line.startswith("PPid:"):
                    return int(line.split(":", 1)[1].strip())
    except Exception:
        pass
    return 0


def _is_live_ancestor_or_self(owner_pid: int) -> bool:
    if owner_pid <= 1:
        return False
    cur = os.getpid()
    if cur == owner_pid:
        return True
    if os.path.isdir("/proc") and not os.path.exists(f"/proc/{owner_pid}"):
        return False
    if os.getppid() == owner_pid:
        return True
    visited = {cur}
    walk = cur
    for _ in range(16):
        ppid = _read_ppid_from_proc(walk)
        if ppid <= 1 or ppid in visited:
            break
        if ppid == owner_pid:
            return True
        visited.add(ppid)
        walk = ppid
    return False


def _open_and_flock(lock_path: str, timeout: float) -> int:
    flags = os.O_RDWR | os.O_CREAT
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(lock_path, flags, 0o644)
    deadline = time.monotonic() + max(0.0, float(timeout))
    sleep_step = 0.01
    try:
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return fd
            except OSError as exc:
                if exc.errno not in (errno.EACCES, errno.EAGAIN, errno.EWOULDBLOCK):
                    raise
                if time.monotonic() >= deadline:
                    raise LockTimeoutError(
                        f"Timed out waiting {timeout:.1f}s for exclusive lock {lock_path} "
                        "(another vpn-ctl or updater operation is currently running)"
                    ) from exc
                time.sleep(min(sleep_step, max(0.005, deadline - time.monotonic())))
                sleep_step = min(0.05, sleep_step * 1.5)
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        raise


@contextlib.contextmanager
def acquire_ctl_lock(
    run_dir: Optional[str] = None,
    timeout: float = 30.0,
) -> Generator[str, None, None]:
    """Acquire exclusive control-plane lock (`ctl.lock`) with safe ancestor->child re-entrancy."""
    lock_dir = _resolve_lock_dir(run_dir)
    lock_path = os.path.realpath(os.path.join(lock_dir, "ctl.lock"))

    existing_owner = (os.environ.get("VPN_CTL_LOCK_OWNER") or "").strip()
    if ":" in existing_owner:
        pid_s, owned_path = existing_owner.split(":", 1)
        if pid_s.isdigit() and os.path.realpath(owned_path) == lock_path:
            if _is_live_ancestor_or_self(int(pid_s)):
                yield lock_path
                return

    fd = _open_and_flock(lock_path, timeout=timeout)
    prev_env = os.environ.get("VPN_CTL_LOCK_OWNER")
    os.environ["VPN_CTL_LOCK_OWNER"] = f"{os.getpid()}:{lock_path}"
    try:
        yield lock_path
    finally:
        if prev_env is None:
            os.environ.pop("VPN_CTL_LOCK_OWNER", None)
        else:
            os.environ["VPN_CTL_LOCK_OWNER"] = prev_env
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
        try:
            os.close(fd)
        except OSError:
            pass


@contextlib.contextmanager
def acquire_metrics_lock(
    run_dir: Optional[str] = None,
    timeout: float = 10.0,
) -> Generator[str, None, None]:
    """Acquire short exclusive lock (`metrics.lock`) across both threads and OS processes."""
    lock_dir = _resolve_lock_dir(run_dir)
    lock_path = os.path.realpath(os.path.join(lock_dir, "metrics.lock"))
    with _METRICS_THREAD_LOCK:
        fd = _open_and_flock(lock_path, timeout=timeout)
        try:
            yield lock_path
        finally:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
            try:
                os.close(fd)
            except OSError:
                pass


def normalize_bootstrap_hosts(hosts: Iterable[str]) -> Tuple[str, ...]:
    """Validate, lowercase, and deduplicate bootstrap hostnames preserving order."""
    seen = set()
    ordered: List[str] = []
    for raw in hosts:
        h = (raw or "").strip().lower()
        if not h or h in seen:
            continue
        if (
            not _VALID_BOOTSTRAP_HOST_RE.fullmatch(h)
            or h.startswith(".")
            or h.endswith(".")
            or ".." in h
        ):
            continue
        seen.add(h)
        ordered.append(h)
    return tuple(ordered)


@contextlib.contextmanager
def bootstrap_hosts_window(
    hosts: Iterable[str],
    runner: Callable[..., Any],
) -> Generator[Tuple[str, ...], None, None]:
    """
    Open a single batched `bootstrap-allow` window across all unique subscription hosts
    BEFORE parallel workers start, and revoke ONCE in `finally` after all workers finish.
    Eliminates per-worker `iptables -F DEVINFRA_BS` race conditions.
    """
    unique_hosts = normalize_bootstrap_hosts(hosts)
    if not unique_hosts:
        yield ()
        return
    runner("bootstrap-allow", *unique_hosts)
    try:
        yield unique_hosts
    finally:
        runner("bootstrap-revoke")
