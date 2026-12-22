"""Fail-closed secondary route loader for isolated MCP / scraper child processes.

Reads NET_ROUTE_URL from the environment (never hard-code credentials or personal
paths). If the variable is missing, malformed, or the TCP endpoint is dead, callers
must abort so traffic never falls back to the primary tunnel or home ISP.

Copy this file to net_route_cfg.py (drop .example) before importing it from a
production runner, or keep the filename and let cloak-runner / scrapling-runner
load it via the ImportError fallback.
"""
from __future__ import annotations

import os
import re
import socket
import sys
from typing import MutableMapping
from urllib.parse import urlparse

# Exact folder match for vendor client install dirs (Machine PATH MSI append).
_VENDOR_DIR_RE = re.compile(r"(?i)(?:^|.*[\\/])(?:AmneziaWG|WireGuard)[\\/]?$")
_ALLOWED_SCHEMES = frozenset({"http", "https", "socks4", "socks5", "socks5h"})


def load_route_config() -> dict:
    raw = os.environ.get("NET_ROUTE_URL", "").strip()
    if not raw:
        raise RuntimeError("NET_ROUTE_URL is not set (fail-closed abort).")
    parsed = urlparse(raw)
    scheme = (parsed.scheme or "").lower()
    if scheme not in _ALLOWED_SCHEMES or not parsed.hostname or parsed.port is None:
        raise RuntimeError("NET_ROUTE_URL must include scheme, host, and port (fail-closed abort).")
    route_dict = {"server": f"{parsed.scheme}://{parsed.hostname}:{parsed.port}"}
    if parsed.username:
        route_dict["username"] = parsed.username
    if parsed.password:
        route_dict["password"] = parsed.password
    return {
        "url": raw,
        "host": parsed.hostname,
        "port": int(parsed.port),
        "scheme": scheme,
        "dict": route_dict,
    }


def assert_endpoint_reachable(cfg: dict, timeout: float = 5.0) -> None:
    host = cfg.get("host")
    port = cfg.get("port")
    if not host or not port:
        raise RuntimeError("Route endpoint is incomplete (fail-closed abort).")
    try:
        with socket.create_connection((str(host), int(port)), timeout=timeout):
            return
    except OSError as exc:
        raise RuntimeError("Secondary route endpoint is not reachable (fail-closed).") from exc


def sanitize_child_path(env: MutableMapping[str, str]) -> None:
    """Strip vendor-client folders and de-duplicate PATH / Path in a child env."""
    keys = [k for k in ("PATH", "Path") if k in env]
    if not keys:
        # Windows env is case-insensitive; a plain dict copy may use another spelling.
        keys = [k for k in env if k.upper() == "PATH"]
    for key in keys:
        raw = env.get(key)
        if raw is None:
            continue
        seen: set[str] = set()
        kept: list[str] = []
        for part in str(raw).split(os.pathsep):
            item = part.strip()
            if not item:
                continue
            if _VENDOR_DIR_RE.match(item.rstrip("\\/")) or _VENDOR_DIR_RE.match(item):
                continue
            marker = item.lower()
            if marker in seen:
                continue
            seen.add(marker)
            kept.append(item)
        env[key] = os.pathsep.join(kept)


def _self_test(offline: bool = False) -> int:
    saved = os.environ.get("NET_ROUTE_URL")
    try:
        os.environ.pop("NET_ROUTE_URL", None)
        try:
            load_route_config()
            print("self-test: missing NET_ROUTE_URL should fail-closed.", file=sys.stderr)
            return 1
        except RuntimeError:
            pass

        os.environ["NET_ROUTE_URL"] = "not-a-url"
        try:
            load_route_config()
            print("self-test: malformed NET_ROUTE_URL should fail-closed.", file=sys.stderr)
            return 1
        except RuntimeError:
            pass

        os.environ["NET_ROUTE_URL"] = "http://127.0.0.1:1"
        cfg = load_route_config()
        if cfg["host"] != "127.0.0.1" or int(cfg["port"]) != 1:
            print("self-test: config parse mismatch.", file=sys.stderr)
            return 1
        if not offline:
            try:
                assert_endpoint_reachable(cfg, timeout=1.0)
                print("self-test: dead endpoint should fail-closed.", file=sys.stderr)
                return 1
            except RuntimeError:
                pass

        env = {
            "PATH": r"C:\Windows\System32;C:\Program Files\AmneziaWG;C:\Windows;"
            r"C:\Program Files\WireGuard\;C:\Windows\System32",
            "Path": r"C:\Windows\System32;C:\Program Files\AmneziaWG",
        }
        sanitize_child_path(env)
        for key in ("PATH", "Path"):
            low = env[key].lower()
            if "amneziawg" in low or "wireguard" in low:
                print("self-test: path_clean failed.", file=sys.stderr)
                return 1
        parts = [p.lower() for p in env["PATH"].split(os.pathsep) if p]
        if parts.count(r"c:\windows\system32") != 1:
            print("self-test: path_clean failed.", file=sys.stderr)
            return 1
        print("self-test: ok")
        return 0
    finally:
        if saved is None:
            os.environ.pop("NET_ROUTE_URL", None)
        else:
            os.environ["NET_ROUTE_URL"] = saved


if __name__ == "__main__":
    args = set(sys.argv[1:])
    raise SystemExit(_self_test(offline=("--self-test-offline" in args)))
