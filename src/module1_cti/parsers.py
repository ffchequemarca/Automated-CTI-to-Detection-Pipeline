"""Pure-Python report parsers (RF-002 / RSK-02): no shell, no external converters."""

from __future__ import annotations

import re
from pathlib import Path

from bs4 import BeautifulSoup
from markdown_it import MarkdownIt
from pypdf import PdfReader
from pypdf.errors import PdfReadError

SUPPORTED_EXTENSIONS: frozenset[str] = frozenset(
    {".txt", ".md", ".markdown", ".html", ".htm", ".pdf"}
)

_NOISE_TAGS = ("script", "style", "noscript", "nav", "header", "footer", "form", "svg", "iframe")
_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_INLINE_SPACE = re.compile(r"[ \t]+")
_TRAILING_SPACE = re.compile(r" ?\n ?")
_BLANK_LINES = re.compile(r"\n{3,}")


class ParseError(ValueError):
    """Raised when a report cannot be converted to text."""


class UnsupportedFormatError(ParseError):
    """Raised for extensions outside SUPPORTED_EXTENSIONS."""


def normalize_text(text: str) -> str:
    text = text.replace("\r\n", "\n").replace("\r", "\n").replace("\u00a0", " ")
    text = _CONTROL_CHARS.sub("", text)
    text = _INLINE_SPACE.sub(" ", text)
    text = _TRAILING_SPACE.sub("\n", text)
    text = _BLANK_LINES.sub("\n\n", text)
    return text.strip()


def _decode(data: bytes) -> str:
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        return data.decode("latin-1")


def html_to_text(html: str, *, include_link_targets: bool = False) -> str:
    soup = BeautifulSoup(html, "html.parser")
    for tag in soup(_NOISE_TAGS):
        tag.decompose()
    root = soup.find("main") or soup.body or soup
    if include_link_targets:
        for anchor in root.find_all("a", href=True):
            href = str(anchor["href"])
            if href.startswith(("http://", "https://")) and href not in anchor.get_text():
                anchor.append(f" ({href})")
    return root.get_text("\n")


def markdown_to_text(markdown: str) -> str:
    html = MarkdownIt("commonmark").render(markdown)
    return html_to_text(html, include_link_targets=True)


def pdf_to_text(path: Path) -> str:
    try:
        reader = PdfReader(path)
        if reader.is_encrypted and not reader.decrypt(""):
            raise ParseError("El PDF está cifrado.")
        pages = [page.extract_text() or "" for page in reader.pages]
    except PdfReadError as exc:
        raise ParseError("El PDF está dañado o no es válido.") from exc
    return "\n\n".join(pages)


def extract_text(path: Path, filename: str | None = None) -> str:
    """Convert a stored report into normalized plain text based on its extension."""
    ext = Path(filename or path.name).suffix.lower()
    if ext not in SUPPORTED_EXTENSIONS:
        raise UnsupportedFormatError(f"Formato no soportado: {ext or '(sin extensión)'}")

    if ext == ".pdf":
        text = pdf_to_text(path)
    else:
        raw = _decode(path.read_bytes())
        if ext in (".html", ".htm"):
            text = html_to_text(raw)
        elif ext in (".md", ".markdown"):
            text = markdown_to_text(raw)
        else:
            text = raw

    text = normalize_text(text)
    if not text:
        raise ParseError("El reporte no contiene texto extraíble (OCR fuera de alcance).")
    return text
