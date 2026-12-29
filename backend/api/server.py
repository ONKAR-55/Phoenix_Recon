"""Loopback Uvicorn launcher for Phoenix Recon with Electron handshake and clean shutdown."""

from __future__ import annotations

import json
import os
import secrets
import socket
import sys
import threading
from pathlib import Path

import uvicorn

from backend.api.app import create_app
from backend.core.config import Settings, load_settings


def _bind_loopback_socket(port: int = 0) -> tuple[socket.socket, int]:
    """Bind a TCP listening socket strictly to 127.0.0.1."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", int(port)))
    sock.listen(128)
    sock.setblocking(False)
    bound_port = int(sock.getsockname()[1])
    return sock, bound_port


def _start_stdin_eof_watcher(
    server: uvicorn.Server,
    shutdown_event: threading.Event,
) -> threading.Thread | None:
    """Watch piped stdin for EOF (parent process exit) and trigger clean Uvicorn shutdown."""
    stdin = sys.stdin
    if stdin is None:
        return None
    try:
        if stdin.isatty():
            return None
    except Exception:
        return None

    def _watch() -> None:
        try:
            while not shutdown_event.is_set():
                chunk = stdin.read(1)
                if chunk == "":
                    break
        except Exception:
            pass
        finally:
            shutdown_event.set()
            server.should_exit = True

    thread = threading.Thread(target=_watch, name="phx-stdin-eof", daemon=True)
    thread.start()
    return thread


def run_server(
    *,
    settings: Settings | None = None,
    port: int | None = None,
    session_token: str | None = None,
    watch_stdin: bool = True,
) -> int:
    """Start the loopback FastAPI/Uvicorn server, emit handshake, and checkpoint WAL on exit."""
    cfg = settings or load_settings()
    # Enforce loopback binding strictly regardless of external host env value
    if cfg.api_host not in {"127.0.0.1", "localhost"}:
        cfg = Settings(
            data_dir=cfg.data_dir,
            db_path=cfg.db_path,
            api_host="127.0.0.1",
            api_port=cfg.api_port,
            log_level=cfg.log_level,
            mcp_enabled=cfg.mcp_enabled,
            capture_engine=cfg.capture_engine,
            online_advisories=cfg.online_advisories,
            testing=cfg.testing,
        )

    target_port = cfg.api_port if port is None else int(port)
    token = session_token or os.environ.get("PHOENIX_API_TOKEN") or secrets.token_urlsafe(32)
    shutdown_event = threading.Event()

    app = create_app(
        settings=cfg,
        session_token=token,
        shutdown_event=shutdown_event,
    )

    sock, bound_port = _bind_loopback_socket(target_port)
    uv_config = uvicorn.Config(
        app,
        host="127.0.0.1",
        port=bound_port,
        log_level=cfg.log_level.lower(),
        access_log=False,
    )
    server = uvicorn.Server(uv_config)
    app.state.uvicorn_server = server

    if watch_stdin:
        _start_stdin_eof_watcher(server, shutdown_event)

    handshake_payload = json.dumps(
        {
            "api_url": f"http://127.0.0.1:{bound_port}",
            "token": token,
        }
    )
    print(f"PHOENIX_HANDSHAKE:{handshake_payload}", flush=True)

    try:
        server.run(sockets=[sock])
    finally:
        shutdown_event.set()
        try:
            sock.close()
        except OSError:
            pass
        try:
            app.state.task_manager.shutdown(wait=True, timeout=5.0)
        except Exception:
            pass
        try:
            app.state.db.checkpoint()
        except Exception:
            pass
    return 0


def main() -> int:
    base_dir = Path(os.environ.get("PHOENIX_BASE_DIR", Path.cwd())).resolve()
    settings = load_settings(base_dir=base_dir)
    return run_server(settings=settings)


if __name__ == "__main__":
    raise SystemExit(main())
