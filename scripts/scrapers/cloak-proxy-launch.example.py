"""Example fail-closed launcher for cloakbrowser-mcp on a dedicated secondary proxy.

Forces PLAYWRIGHT_MCP_PROXY_SERVER, disables QUIC (--disable-quic) and non-proxied WebRTC UDP,
and refuses to start if the secondary proxy TCP port is unreachable.
"""
from __future__ import annotations

import os
import pathlib
import shutil
import subprocess
import sys

from scraper_proxy_config import assert_proxy_tcp_reachable, load_forced_proxy


def build_env(cfg: dict) -> dict:
    env = dict(os.environ)
    proxy_url = cfg["url"]
    env["PLAYWRIGHT_MCP_PROXY_SERVER"] = proxy_url
    env.pop("PLAYWRIGHT_MCP_PROXY_BYPASS", None)
    for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        env[k] = proxy_url
    for k in ("NO_PROXY", "no_proxy", "CURL_NOPROXY"):
        env.pop(k, None)
    env.setdefault("PLAYWRIGHT_MCP_USER_DATA_DIR", str(pathlib.Path.home() / ".cloak-profile"))
    env["PLAYWRIGHT_MCP_BROWSER"] = "chromium"
    env["CLOAK_PLAYWRIGHT_MCP_CONTEXT_OPTIONS"] = '{"locale":"en-US","timezoneId":"America/Los_Angeles"}'
    env["CLOAK_PLAYWRIGHT_MCP_EXTRA_ARGS"] = (
        "--lang=en-US,"
        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp,"
        "--disable-quic"
    )
    return env


def main() -> int:
    try:
        cfg = load_forced_proxy()
        assert_proxy_tcp_reachable(cfg, timeout=5.0)
    except Exception as exc:
        print(f"[cloakbrowser FAIL-CLOSED] {exc}", file=sys.stderr)
        return 2
    npx = shutil.which("npx.cmd") or shutil.which("npx") or "npx"
    return subprocess.run([npx, "-y", "cloakbrowser-mcp@latest", *sys.argv[1:]], env=build_env(cfg)).returncode


if __name__ == "__main__":
    raise SystemExit(main())
