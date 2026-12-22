"""Fail-closed launcher for cloakbrowser-mcp with a dedicated secondary route.

Forces isolated Chromium flags, disables bypass lists, cleans stale profile lock
files, and sanitizes the child PATH so vendor-client folders never appear in MCP
startup logs. Copy to cloak-runner.py (drop .example) before pointing an MCP
config at this file.

Required environment: NET_ROUTE_URL=http://host:port (credentials optional).
"""
from __future__ import annotations

import importlib.util
import os
import pathlib
import shutil
import subprocess
import sys
from typing import Any, MutableMapping

_LOCK_NAMES = (
    "SingletonLock",
    "SingletonCookie",
    "SingletonSocket",
    "DevToolsActivePort",
)


def _load_route_mod() -> Any:
    try:
        import net_route_cfg as mod  # type: ignore

        return mod
    except ImportError:
        path = pathlib.Path(__file__).resolve().parent / "net_route_cfg.example.py"
        spec = importlib.util.spec_from_file_location("net_route_cfg", path)
        if spec is None or spec.loader is None:
            raise RuntimeError("net_route_cfg module is not available (fail-closed abort).")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod


_route = _load_route_mod()
load_route_config = _route.load_route_config
assert_endpoint_reachable = _route.assert_endpoint_reachable
sanitize_child_path = _route.sanitize_child_path


def clean_stale_profile_locks(profile_dir: pathlib.Path) -> None:
    if not profile_dir.is_dir():
        return
    for name in _LOCK_NAMES:
        lock_path = profile_dir / name
        try:
            if lock_path.exists() or lock_path.is_symlink():
                lock_path.unlink()
        except OSError:
            pass


def build_env(cfg: dict) -> dict[str, str]:
    env: dict[str, str] = {str(k): str(v) for k, v in os.environ.items()}
    route_url = cfg["url"]
    env["PLAYWRIGHT_MCP_PROXY_SERVER"] = route_url
    env.pop("PLAYWRIGHT_MCP_PROXY_BYPASS", None)
    for key in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        env[key] = route_url
    for key in ("NO_PROXY", "no_proxy", "CURL_NOPROXY"):
        env.pop(key, None)
    env.setdefault("PLAYWRIGHT_MCP_USER_DATA_DIR", str(pathlib.Path.home() / ".cloak-profile"))
    env["PLAYWRIGHT_MCP_BROWSER"] = "chromium"
    env["CLOAK_PLAYWRIGHT_MCP_CONTEXT_OPTIONS"] = '{"locale":"en-US","timezoneId":"America/Los_Angeles"}'
    env["CLOAK_PLAYWRIGHT_MCP_EXTRA_ARGS"] = (
        "--lang=en-US,"
        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp,"
        "--disable-quic"
    )
    sanitize_child_path(env)
    return env


def _self_test(offline: bool) -> int:
    saved = os.environ.get("NET_ROUTE_URL")
    try:
        os.environ.pop("NET_ROUTE_URL", None)
        try:
            load_route_config()
            print("self-test: missing NET_ROUTE_URL should fail-closed.", file=sys.stderr)
            return 1
        except RuntimeError:
            pass

        os.environ["NET_ROUTE_URL"] = "http://127.0.0.1:1"
        cfg = load_route_config()
        if not offline:
            try:
                assert_endpoint_reachable(cfg, timeout=1.0)
                print("self-test: dead endpoint should fail-closed.", file=sys.stderr)
                return 1
            except RuntimeError:
                pass

        env = build_env(cfg)
        extra = env.get("CLOAK_PLAYWRIGHT_MCP_EXTRA_ARGS", "")
        if "--lang=en-US" not in extra or "--disable-quic" not in extra:
            print("self-test: chromium flags missing.", file=sys.stderr)
            return 1
        if "PLAYWRIGHT_MCP_PROXY_BYPASS" in env or "NO_PROXY" in env:
            print("self-test: bypass list still present.", file=sys.stderr)
            return 1

        dirty: MutableMapping[str, str] = {
            "PATH": r"C:\Windows\System32;C:\Program Files\AmneziaWG;C:\Windows;"
            r"C:\Program Files\WireGuard\;C:\Windows\System32"
        }
        sanitize_child_path(dirty)
        low = dirty["PATH"].lower()
        if "amneziawg" in low or "wireguard" in low:
            print("self-test: path_clean failed.", file=sys.stderr)
            return 1
        print("self-test: ok")
        return 0
    finally:
        if saved is None:
            os.environ.pop("NET_ROUTE_URL", None)
        else:
            os.environ["NET_ROUTE_URL"] = saved


def main() -> int:
    args = sys.argv[1:]
    if "--self-test-offline" in args:
        return _self_test(offline=True)
    if "--self-test" in args:
        return _self_test(offline=False)

    sanitize_child_path(os.environ)
    try:
        cfg = load_route_config()
        assert_endpoint_reachable(cfg, timeout=5.0)
    except Exception:
        print("cloak-runner: startup check failed (fail-closed).", file=sys.stderr)
        return 2

    profile = pathlib.Path(os.environ.get("PLAYWRIGHT_MCP_USER_DATA_DIR") or (pathlib.Path.home() / ".cloak-profile"))
    clean_stale_profile_locks(profile)

    env = build_env(cfg)
    profile_env = pathlib.Path(env.get("PLAYWRIGHT_MCP_USER_DATA_DIR", str(profile)))
    clean_stale_profile_locks(profile_env)

    npx = shutil.which("npx.cmd") or shutil.which("npx") or "npx"
    forwarded = [a for a in args if a not in ("--self-test", "--self-test-offline")]
    return subprocess.run([npx, "-y", "cloakbrowser-mcp@latest", *forwarded], env=env).returncode


if __name__ == "__main__":
    raise SystemExit(main())
