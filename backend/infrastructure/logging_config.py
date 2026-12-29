"""Structured logging configuration with mandatory secret redaction filter."""

from __future__ import annotations

import logging
from logging.handlers import RotatingFileHandler
from pathlib import Path

from backend.core.security import redact_secrets


class SecretRedactingFilter(logging.Filter):
    """Redacts tokens, cookies, passwords, OTPs, keys, and sensitive URLs from log records."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            rendered = record.getMessage()
        except Exception:
            rendered = str(record.msg)
        record.msg = redact_secrets(rendered)
        record.args = ()
        if hasattr(record, "details") and record.details is not None:
            record.details = redact_secrets(record.details)
        return True


def close_logging_handlers(logger_name: str = "phoenix_recon") -> None:
    """Close and detach all logging handlers for `logger_name` to release Windows file handles."""
    logger = logging.getLogger(logger_name)
    for handler in list(logger.handlers):
        logger.removeHandler(handler)
        try:
            handler.flush()
        except Exception:
            pass
        try:
            handler.close()
        except Exception:
            pass


def configure_logging(
    *,
    log_dir: Path | str | None = None,
    level: str = "INFO",
    logger_name: str = "phoenix_recon",
) -> logging.Logger:
    """Configure a structured logger with secret-redacting filter attached to handlers."""
    close_logging_handlers(logger_name)
    logger = logging.getLogger(logger_name)
    numeric_level = getattr(logging, level.upper(), logging.INFO)
    logger.setLevel(numeric_level)
    logger.propagate = False

    formatter = logging.Formatter(
        fmt="%(asctime)sZ %(levelname)s [%(name)s] %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S",
    )
    redacting_filter = SecretRedactingFilter()

    stream_handler = logging.StreamHandler()
    stream_handler.setLevel(numeric_level)
    stream_handler.setFormatter(formatter)
    stream_handler.addFilter(redacting_filter)
    logger.addHandler(stream_handler)

    if log_dir is not None:
        log_path = Path(log_dir).resolve()
        log_path.mkdir(parents=True, exist_ok=True)
        file_handler = RotatingFileHandler(
            log_path / "phoenix-recon.log",
            maxBytes=5 * 1024 * 1024,
            backupCount=3,
            encoding="utf-8",
        )
        file_handler.setLevel(numeric_level)
        file_handler.setFormatter(formatter)
        file_handler.addFilter(redacting_filter)
        logger.addHandler(file_handler)

    return logger
