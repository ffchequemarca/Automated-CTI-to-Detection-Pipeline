"""CLI entrypoint: ``python -m src`` serves the API; ``python -m src run`` processes one report."""

from __future__ import annotations

import sys

import uvicorn

from src.core.config import get_settings


def main(argv: list[str] | None = None) -> None:
    args = sys.argv[1:] if argv is None else argv
    if args and args[0] == "run":
        from src.cli import main_run

        raise SystemExit(main_run(args[1:]))
    settings = get_settings()
    uvicorn.run(
        "src.web.app:create_app",
        factory=True,
        host=settings.app_host,
        port=settings.app_port,
        log_level=settings.log_level.lower(),
    )


if __name__ == "__main__":
    main()
