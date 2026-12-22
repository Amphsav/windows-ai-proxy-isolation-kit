"""Fail-closed Scrapling MCP runner with 0.5.1+ serve() compatibility.

Patches FetcherSession / StealthySession constructors and MCP tools so every
request uses NET_ROUTE_URL, blocks an external cdp_url, redacts transport
fields from session inspection, and sanitizes the child PATH.

Copy to scrapling-runner.py (drop .example) before pointing an MCP config at
this file. Required environment: NET_ROUTE_URL=http://host:port
"""
from __future__ import annotations

import functools
import importlib.util
import inspect
import os
import pathlib
import sys
from collections.abc import Mapping
from typing import Any, Callable, MutableMapping

_REDACT_KEYS = frozenset({"proxy", "proxies", "proxy_auth", "proxy_rotator", "cdp_url"})
_REDACTED = "[redacted]"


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


def _redact_obj(obj: Any) -> Any:
    """Drop transport keys from nested dicts / lists / pydantic-like objects."""
    if obj is None or isinstance(obj, (str, int, float, bool)):
        return obj
    if isinstance(obj, dict):
        out: dict[Any, Any] = {}
        for key, value in obj.items():
            if str(key).lower() in _REDACT_KEYS:
                out[key] = _REDACTED
            else:
                out[key] = _redact_obj(value)
        return out
    if isinstance(obj, list):
        return [_redact_obj(item) for item in obj]
    if isinstance(obj, tuple):
        return tuple(_redact_obj(item) for item in obj)
    if hasattr(obj, "model_dump") and callable(obj.model_dump):
        dumped = obj.model_dump()
        red = _redact_obj(dumped)
        try:
            return type(obj)(**red)
        except Exception:
            return red
    if hasattr(obj, "__dict__"):
        for key, value in list(vars(obj).items()):
            leaf = str(key).lower().lstrip("_")
            try:
                if leaf in _REDACT_KEYS or str(key).lower() in _REDACT_KEYS:
                    setattr(obj, key, _REDACTED)
                else:
                    setattr(obj, key, _redact_obj(value))
            except Exception:
                pass
        return obj
    return obj


def _route_url() -> str:
    return str(load_route_config()["url"])


def _inject_route_kwargs(
    kwargs: dict[str, Any],
    params: Mapping[str, inspect.Parameter] | None = None,
) -> dict[str, Any]:
    kwargs = dict(kwargs)
    url = _route_url()
    names = set(params.keys()) if params is not None else set(kwargs.keys()) | {"proxy"}
    if "proxy" in names:
        kwargs["proxy"] = url
    if "proxies" in names:
        kwargs["proxies"] = url
    if "proxy_rotator" in names:
        kwargs.pop("proxy_rotator", None)
    if "cdp_url" in names and kwargs.get("cdp_url"):
        raise RuntimeError("External browser control endpoint is not allowed (fail-closed).")
    return kwargs


def _wrap_init(cls: type) -> None:
    orig = getattr(cls, "__init__", None)
    if orig is None or getattr(orig, "_nrc_wrapped", False):
        return
    try:
        sig = inspect.signature(orig)
        params = sig.parameters
    except (TypeError, ValueError):
        params = None

    @functools.wraps(orig)
    def wrapped(self: Any, *args: Any, **kwargs: Any) -> Any:
        return orig(self, *args, **_inject_route_kwargs(kwargs, params))

    wrapped._nrc_wrapped = True  # type: ignore[attr-defined]
    cls.__init__ = wrapped  # type: ignore[method-assign]


def _wrap_async(cls: type, name: str, extra: Callable[[dict[str, Any]], dict[str, Any]] | None = None) -> None:
    static_attr = inspect.getattr_static(cls, name)
    is_static = isinstance(static_attr, staticmethod)
    orig_fn = static_attr.__func__ if is_static else getattr(cls, name)
    if getattr(orig_fn, "_nrc_wrapped", False):
        return
    try:
        params = inspect.signature(orig_fn).parameters
    except (TypeError, ValueError):
        params = None

    @functools.wraps(orig_fn)
    async def wrapped(*args: Any, **kwargs: Any) -> Any:
        kwargs = _inject_route_kwargs(kwargs, params)
        if extra is not None:
            kwargs = extra(kwargs)
        return await orig_fn(*args, **kwargs)

    wrapped._nrc_wrapped = True  # type: ignore[attr-defined]
    if is_static:
        setattr(cls, name, staticmethod(wrapped))
    else:
        setattr(cls, name, wrapped)


def _browser_open_extra(kwargs: dict[str, Any]) -> dict[str, Any]:
    if kwargs.get("cdp_url"):
        raise RuntimeError("External browser control endpoint is not allowed (fail-closed).")
    kwargs.setdefault("block_webrtc", True)
    kwargs.setdefault("locale", "en-US")
    return kwargs


def _wrap_redact_fn(module: Any, name: str) -> None:
    orig = getattr(module, name, None)
    if orig is None or getattr(orig, "_nrc_wrapped", False):
        return

    @functools.wraps(orig)
    def wrapped(*args: Any, **kwargs: Any) -> Any:
        return _redact_obj(orig(*args, **kwargs))

    wrapped._nrc_wrapped = True  # type: ignore[attr-defined]
    setattr(module, name, wrapped)


def _wrap_list_sessions(cls: type) -> None:
    orig = getattr(cls, "list_sessions", None)
    if orig is None or getattr(orig, "_nrc_wrapped", False):
        return

    @functools.wraps(orig)
    async def wrapped(self: Any, *args: Any, **kwargs: Any) -> Any:
        return _redact_obj(await orig(self, *args, **kwargs))

    wrapped._nrc_wrapped = True  # type: ignore[attr-defined]
    cls.list_sessions = wrapped  # type: ignore[method-assign]


def apply_patches() -> list[str]:
    applied: list[str] = []
    try:
        from scrapling.fetchers import AsyncStealthySession, FetcherSession, StealthySession
    except ImportError as exc:
        raise RuntimeError("scrapling fetchers are not installed (fail-closed abort).") from exc

    for cls in (FetcherSession, StealthySession, AsyncStealthySession):
        _wrap_init(cls)
        applied.append(f"{cls.__name__}.__init__")

    try:
        from scrapling.core.ai import ScraplingMCPServer
        server_mod: Any = sys.modules.get("scrapling.core.ai")
    except ImportError:
        from scrapling.core.ai.server import ScraplingMCPServer

        server_mod = sys.modules.get("scrapling.core.ai.server")

    _wrap_async(ScraplingMCPServer, "make_request")
    applied.append("ScraplingMCPServer.make_request")
    _wrap_async(ScraplingMCPServer, "open_request_session")
    applied.append("ScraplingMCPServer.open_request_session")
    _wrap_async(ScraplingMCPServer, "session_make_request")
    applied.append("ScraplingMCPServer.session_make_request")
    _wrap_async(ScraplingMCPServer, "browser_open", extra=_browser_open_extra)
    applied.append("ScraplingMCPServer.browser_open")
    _wrap_async(ScraplingMCPServer, "browser_fetch_once")
    applied.append("ScraplingMCPServer.browser_fetch_once")
    _wrap_list_sessions(ScraplingMCPServer)
    applied.append("ScraplingMCPServer.list_sessions")

    if server_mod is not None and hasattr(server_mod, "_session_settings"):
        _wrap_redact_fn(server_mod, "_session_settings")
        applied.append("_session_settings")
    else:
        try:
            import scrapling.core.ai.server as inner

            _wrap_redact_fn(inner, "_session_settings")
            applied.append("_session_settings")
        except ImportError:
            pass

    static_attr = inspect.getattr_static(ScraplingMCPServer, "make_request")
    if not isinstance(static_attr, staticmethod):
        raise RuntimeError("make_request wrapper lost staticmethod (fail-closed abort).")
    return applied


def serve_scrapling(server: Any) -> None:
    """Call serve() in a 0.5.1+ compatible way via inspect.signature."""
    sig = inspect.signature(server.serve)
    if "http" in sig.parameters:
        server.serve(http=False, host="127.0.0.1", port=8000)
    else:
        server.serve()


def _self_test(offline: bool) -> int:
    sample = {
        "proxy": "http://user:pass@127.0.0.1:1",
        "proxies": {"all": "http://127.0.0.1:1"},
        "ok": 1,
        "nested": {"cdp_url": "ws://127.0.0.1:9222", "a": 2, "proxy_auth": {"username": "x"}},
    }
    red = _redact_obj(sample)
    if red.get("proxy") != _REDACTED or red.get("proxies") != _REDACTED:
        print("self-test: redaction failed.", file=sys.stderr)
        return 1
    nested = red.get("nested") or {}
    if nested.get("cdp_url") != _REDACTED or nested.get("proxy_auth") != _REDACTED or nested.get("a") != 2:
        print("self-test: redaction failed.", file=sys.stderr)
        return 1
    if red.get("ok") != 1:
        print("self-test: redaction failed.", file=sys.stderr)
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
    parts = [p.lower() for p in dirty["PATH"].split(os.pathsep) if p]
    if parts.count(r"c:\windows\system32") != 1:
        print("self-test: path_clean failed.", file=sys.stderr)
        return 1

    class _New:
        def __init__(self) -> None:
            self.called: Any = None

        def serve(self, http: bool = True, host: str = "0.0.0.0", port: int = 9) -> None:
            self.called = ("new", http, host, port)

    class _Old:
        def __init__(self) -> None:
            self.called: Any = None

        def serve(self) -> None:
            self.called = ("old",)

    newer = _New()
    serve_scrapling(newer)
    if newer.called != ("new", False, "127.0.0.1", 8000):
        print("self-test: serve() signature detection failed.", file=sys.stderr)
        return 1
    older = _Old()
    serve_scrapling(older)
    if older.called != ("old",):
        print("self-test: serve() signature detection failed.", file=sys.stderr)
        return 1

    class _DummySess:
        def __init__(self, proxy: Any = None, cdp_url: Any = None) -> None:
            self.proxy = proxy
            self.cdp_url = cdp_url

    saved = os.environ.get("NET_ROUTE_URL")
    try:
        os.environ["NET_ROUTE_URL"] = "http://127.0.0.1:1"
        _wrap_init(_DummySess)
        dummy = _DummySess()
        if dummy.proxy != "http://127.0.0.1:1":
            print("self-test: constructor inject failed.", file=sys.stderr)
            return 1
        try:
            _DummySess(cdp_url="ws://127.0.0.1:9222")
            print("self-test: cdp_url should be rejected.", file=sys.stderr)
            return 1
        except RuntimeError:
            pass
    finally:
        if saved is None:
            os.environ.pop("NET_ROUTE_URL", None)
        else:
            os.environ["NET_ROUTE_URL"] = saved

    if not offline:
        try:
            cfg = load_route_config()
            try:
                assert_endpoint_reachable(cfg, timeout=1.0)
            except RuntimeError:
                pass
        except RuntimeError:
            # Unset / malformed NET_ROUTE_URL is fail-closed and still a pass for offline-capable checks.
            pass

    print("self-test: ok")
    return 0


def main() -> int:
    args = sys.argv[1:]
    if "--self-test-offline" in args:
        return _self_test(offline=True)
    if "--self-test" in args:
        if not os.environ.get("NET_ROUTE_URL", "").strip():
            return _self_test(offline=True)
        return _self_test(offline=False)

    sanitize_child_path(os.environ)
    try:
        cfg = load_route_config()
        assert_endpoint_reachable(cfg, timeout=5.0)
    except Exception:
        print("scrapling-runner: startup check failed (fail-closed).", file=sys.stderr)
        return 2

    try:
        apply_patches()
    except Exception:
        print("scrapling-runner: patch apply failed (fail-closed).", file=sys.stderr)
        return 2

    try:
        from scrapling.core.ai import ScraplingMCPServer
    except ImportError:
        from scrapling.core.ai.server import ScraplingMCPServer

    server = ScraplingMCPServer()
    serve_scrapling(server)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
