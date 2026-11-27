"""Structured logging without CTI content leakage (RSK-04 / RNF-009)."""

from __future__ import annotations

import logging
import sys

from src.core.config import Settings


def configure_logging(settings: Settings) -> None:
    """Configure root logging according to LOG_LEVEL / LOG_INCLUDE_CTI_CONTENT."""
    level = getattr(logging, settings.log_level.upper(), logging.INFO)
    root = logging.getLogger()
    root.handlers.clear()
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(
        logging.Formatter(
            fmt="%(asctime)s %(levelname)s [%(name)s] %(message)s",
            datefmt="%Y-%m-%dT%H:%M:%S",
        )
    )
    root.addHandler(handler)
    root.setLevel(level)

    # Third-party noise
    logging.getLogger("uvicorn.access").setLevel(logging.WARNING)
    logging.getLogger("httpx").setLevel(logging.WARNING)
    silence_cti_loggers(settings)


# Parser/extractor libraries that log full report text at DEBUG/INFO.
CTI_CONTENT_LOGGERS = ("ioc_fanger", "iocsearcher", "pypdf", "markdown_it")


def silence_cti_loggers(settings: Settings) -> None:
    """Keep third-party loggers that echo report text at WARNING unless explicitly allowed."""
    level = logging.NOTSET if settings.log_include_cti_content else logging.WARNING
    for name in CTI_CONTENT_LOGGERS:
        logging.getLogger(name).setLevel(level)


def get_logger(name: str) -> logging.Logger:
    """Return a named logger (never log raw CTI unless explicitly allowed)."""
    return logging.getLogger(name)
