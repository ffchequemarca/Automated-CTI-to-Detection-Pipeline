"""HU-04 T-202: multiformat parsers and deterministic 3000/300 chunking (RF-002 / QA-28)."""

from __future__ import annotations

from pathlib import Path

import pytest
from conftest import CORPUS_DIR

from src.module1_cti.chunking import chunk_text, count_tokens
from src.module1_cti.parsers import (
    ParseError,
    UnsupportedFormatError,
    extract_text,
    normalize_text,
)


@pytest.mark.parametrize(
    ("filename", "expected"),
    [
        ("01_cisa_interlock_powershell.html", "Interlock"),
        ("06_cisa_linux_softether.md", "SoftEther"),
        ("07_adversarial_prompt_injection.txt", "T1059.001"),
        ("10_cisa_lockbit_chunking.pdf", "LockBit"),
    ],
)
def test_corpus_formats_extract_text(filename: str, expected: str) -> None:
    text = extract_text(CORPUS_DIR / filename)
    assert expected in text
    assert "\t" not in text
    assert "\n\n\n" not in text


def test_html_strips_scripts_styles_and_navigation(tmp_path: Path) -> None:
    page = tmp_path / "r.html"
    page.write_text(
        "<html><head><style>.x{}</style><script>alert(1)</script></head><body>"
        "<nav>Menu</nav><main><p>Actor ran <b>cmd.exe</b></p></main>"
        "<footer>Footer</footer></body></html>",
        encoding="utf-8",
    )
    text = extract_text(page)
    assert "cmd.exe" in text
    for noise in ("alert", "Menu", "Footer", ".x{}"):
        assert noise not in text


def test_markdown_keeps_link_targets(tmp_path: Path) -> None:
    md = tmp_path / "r.md"
    md.write_text("# Report\n\nPayload from [stager](http://evil.example.net/a.ps1).\n")
    text = extract_text(md)
    assert "Report" in text
    assert "http://evil.example.net/a.ps1" in text
    assert "#" not in text


def test_txt_with_latin1_fallback(tmp_path: Path) -> None:
    txt = tmp_path / "r.txt"
    txt.write_bytes("Campaña maliciosa".encode("latin-1"))
    assert extract_text(txt) == "Campaña maliciosa"


def test_unsupported_extension(tmp_path: Path) -> None:
    exe = tmp_path / "x.exe"
    exe.write_bytes(b"MZ")
    with pytest.raises(UnsupportedFormatError):
        extract_text(exe)


def test_empty_report_raises_parse_error(tmp_path: Path) -> None:
    empty = tmp_path / "e.txt"
    empty.write_text("   \n\n ")
    with pytest.raises(ParseError):
        extract_text(empty)


def test_corrupt_pdf_raises_parse_error(tmp_path: Path) -> None:
    bad = tmp_path / "bad.pdf"
    bad.write_bytes(b"%PDF-1.7 not really a pdf")
    with pytest.raises(ParseError):
        extract_text(bad)


def test_normalize_text_collapses_whitespace_and_controls() -> None:
    assert normalize_text("a\t\tb \r\n\n\n\nc\x00") == "a b\n\nc"


# BDD (HU-04): Segmentación solapada de reportes extensos
def test_7500_tokens_split_into_overlapping_chunks_without_truncation() -> None:
    tokens = [f"w{i}" for i in range(7500)]
    chunks = chunk_text(" ".join(tokens), 3000, 300)

    assert len(chunks) == 3
    assert all(count_tokens(chunk) <= 3000 for chunk in chunks)
    split = [chunk.split() for chunk in chunks]
    assert split[0][-300:] == split[1][:300]
    assert split[1][-300:] == split[2][:300]
    covered = split[0] + split[1][300:] + split[2][300:]
    assert covered == tokens


def test_short_text_is_single_chunk() -> None:
    assert chunk_text("  one two three  ", 3000, 300) == ["one two three"]
    assert chunk_text("   ", 3000, 300) == []


def test_chunk_parameter_validation() -> None:
    with pytest.raises(ValueError):
        chunk_text("a b", 0, 0)
    with pytest.raises(ValueError):
        chunk_text("a b", 10, 10)


def test_long_pdf_fixture_produces_multiple_chunks() -> None:
    text = extract_text(CORPUS_DIR / "10_cisa_lockbit_chunking.pdf")
    assert count_tokens(text) > 3500
    chunks = chunk_text(text, 3000, 300)
    assert len(chunks) >= 2
    assert chunks[-1].split()[-1] == text.split()[-1]
