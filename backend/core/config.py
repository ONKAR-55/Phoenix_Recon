"""Configuration loader for Phoenix Recon (.env and environment variables)."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping


def _parse_bool(raw: str | None, default: bool = False) -> bool:
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _parse_int(raw: str | None, default: int) -> int:
    if raw is None or not raw.strip():
        return default
    return int(raw.strip())


def _load_dotenv_file(env_path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    if not env_path.is_file():
        return values
    try:
        from dotenv import dotenv_values  # type: ignore

        raw_map = dotenv_values(env_path)
        for k, v in raw_map.items():
            if k and v is not None:
                values[k] = v
        return values
    except ImportError:
        pass

    for line in env_path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, val = stripped.split("=", 1)
        key = key.strip()
        val = val.strip().strip('"').strip("'")
        if key:
            values[key] = val
    return values


@dataclass(frozen=True, slots=True)
class Settings:
    data_dir: Path
    db_path: Path
    api_host: str = "127.0.0.1"
    api_port: int = 0
    log_level: str = "INFO"
    mcp_enabled: bool = False
    capture_engine: str = "auto"
    online_advisories: bool = False
    testing: bool = False

    @property
    def projects_dir(self) -> Path:
        return self.data_dir / "projects"

    @property
    def cache_dir(self) -> Path:
        return self.data_dir / "cache"

    @property
    def logs_dir(self) -> Path:
        return self.data_dir / "logs"


def load_settings(
    *,
    env_file: Path | str | None = None,
    base_dir: Path | str | None = None,
    environ: Mapping[str, str] | None = None,
) -> Settings:
    """Load non-secret local settings from .env file and environment."""
    root_dir = Path(base_dir).resolve() if base_dir is not None else Path.cwd().resolve()
    dotenv_path = Path(env_file) if env_file is not None else (root_dir / ".env")

    file_values = _load_dotenv_file(dotenv_path)
    env_map = dict(file_values)
    source_env = environ if environ is not None else os.environ
    for key, val in source_env.items():
        if key.startswith("PHOENIX_"):
            env_map[key] = val

    raw_data_dir = env_map.get("PHOENIX_DATA_DIR", "./PhoenixReconData").strip()
    data_path = Path(raw_data_dir)
    if not data_path.is_absolute():
        data_path = (root_dir / data_path).resolve()
    else:
        data_path = data_path.resolve()

    raw_db_path = env_map.get("PHOENIX_DB_PATH", "").strip()
    if raw_db_path:
        db_path = Path(raw_db_path)
        if not db_path.is_absolute():
            db_path = (data_path / db_path).resolve()
        else:
            db_path = db_path.resolve()
    else:
        db_path = (data_path / "phoenix-recon.db").resolve()

    capture_engine = env_map.get("PHOENIX_CAPTURE_ENGINE", "auto").strip().lower()
    if capture_engine not in {"auto", "playwright", "http"}:
        capture_engine = "auto"

    return Settings(
        data_dir=data_path,
        db_path=db_path,
        api_host=env_map.get("PHOENIX_API_HOST", "127.0.0.1").strip() or "127.0.0.1",
        api_port=_parse_int(env_map.get("PHOENIX_API_PORT"), 0),
        log_level=(env_map.get("PHOENIX_LOG_LEVEL", "INFO").strip() or "INFO").upper(),
        mcp_enabled=_parse_bool(env_map.get("PHOENIX_MCP_ENABLED"), False),
        capture_engine=capture_engine,
        online_advisories=_parse_bool(env_map.get("PHOENIX_ONLINE_ADVISORIES"), False),
        testing=_parse_bool(env_map.get("PHOENIX_TESTING"), False),
    )
