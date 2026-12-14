"""Fail-closed secondary proxy loader for isolating scrapers from your primary clean IP.

Set environment variable SCRAPER_PROXY_URL="http://user:pass@proxy-host:port"
(never hardcode credentials in code or git!).
If SCRAPER_PROXY_URL is missing or its TCP port is unreachable, the launcher aborts
fail-closed so scrapers NEVER fall back to your primary VPN IP or home ISP.
"""
from __future__ import annotations

import os
import socket
from urllib.parse import urlparse


def load_forced_proxy() -> dict:
    raw = os.environ.get("SCRAPER_PROXY_URL", "").strip()
    if not raw:
        raise RuntimeError("SCRAPER_PROXY_URL is not set (fail-closed abort).")
    parsed = urlparse(raw)
    if not parsed.hostname or not parsed.port:
        raise RuntimeError("SCRAPER_PROXY_URL must include scheme, host, and port.")
    proxy_dict = {"server": f"{parsed.scheme}://{parsed.hostname}:{parsed.port}"}
    if parsed.username:
        proxy_dict["username"] = parsed.username
    if parsed.password:
        proxy_dict["password"] = parsed.password
    return {
        "url": raw,
        "host": parsed.hostname,
        "port": parsed.port,
        "dict": proxy_dict,
    }


def assert_proxy_tcp_reachable(cfg: dict, timeout: float = 5.0) -> None:
    try:
        with socket.create_connection((cfg["host"], int(cfg["port"])), timeout=timeout):
            return
    except OSError as exc:
        raise RuntimeError(f"Secondary scraper proxy unreachable (fail-closed): {exc}") from exc
