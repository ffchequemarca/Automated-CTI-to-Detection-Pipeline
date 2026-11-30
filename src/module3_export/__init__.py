"""Module 3 export: Markdown / JSON / ZIP (RF-013A) and HTML / PDF (RF-013B)."""

from __future__ import annotations

MVP_EXPORT_FORMATS: tuple[str, ...] = ("md", "json", "zip")
EXPORT_EXTENSIONS: dict[str, str] = {
    "md": ".md",
    "json": ".json",
    "zip": ".zip",
    "html": ".html",
    "pdf": ".pdf",
}
EXPORT_MEDIA_TYPES: dict[str, str] = {
    "md": "text/markdown; charset=utf-8",
    "json": "application/json",
    "zip": "application/zip",
    "html": "text/html; charset=utf-8",
    "pdf": "application/pdf",
}
