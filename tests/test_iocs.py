"""HU-05 T-204: deterministic IoC extraction with defanging (RF-003) against corpus goldens."""

from __future__ import annotations

import json

import pytest
from conftest import CORPUS_DIR

from src.module1_cti.iocs import defang, extract_iocs, is_noise, merge_llm_iocs
from src.module1_cti.parsers import extract_text

GOLDENS = json.loads((CORPUS_DIR / "goldens.json").read_text(encoding="utf-8"))["reports"]
# 07 uses RFC 2606 / RFC 5737 documentation infrastructure that iocsearcher filters by
# design; those indicators are recovered via the LLM merge path (test below).
DETERMINISTIC_GOLDENS = [r for r in GOLDENS if not r["file"].startswith("07_")]


@pytest.mark.parametrize("report", DETERMINISTIC_GOLDENS, ids=lambda r: r["file"])
def test_goldens_expected_iocs_are_extracted(report: dict) -> None:
    rows = extract_iocs(extract_text(CORPUS_DIR / report["file"]))
    got = {(row.ioc_type, row.value_raw, row.value_defanged) for row in rows}
    for ioc in report["expected_iocs"]:
        assert (ioc["type"], ioc["raw"], ioc["defanged"]) in got


def test_defanged_source_is_refanged_deduplicated_and_noise_free() -> None:
    rows = extract_iocs(extract_text(CORPUS_DIR / "09_cisa_defanged_iocs_noise.txt"))
    values = [row.value_raw for row in rows]
    assert len(values) == len(set(values))
    assert "185.117.75.34" in values
    for noise in (
        "learn.microsoft.com",
        "www.cisa.gov",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    ):
        assert noise not in values
    assert all(row.ioc_type != "url" for row in rows)
    for row in rows:
        assert row.source_excerpt is not None
        assert row.value_defanged in row.source_excerpt
        assert row.value_raw not in row.source_excerpt


def test_strategic_brief_without_telemetry_has_no_iocs() -> None:
    assert extract_iocs(extract_text(CORPUS_DIR / "08_strategic_executive_brief.md")) == []


@pytest.mark.parametrize(
    ("ioc_type", "value", "expected"),
    [
        ("ipv4", "185.117.75.34", "185[.]117[.]75[.]34"),
        ("domain", "98aiblog.com", "98aiblog[.]com"),
        ("url", "http://bad.example.org/a", "hXXp://bad[.]example[.]org/a"),
        ("sha256", "ab" * 32, "ab" * 32),
    ],
)
def test_defang(ioc_type: str, value: str, expected: str) -> None:
    assert defang(ioc_type, value) == expected


@pytest.mark.parametrize(
    ("ioc_type", "value", "noise"),
    [
        ("domain", "secretsdump.py", True),
        ("domain", "transfer.sh", False),
        ("domain", "stopransomware.gov", True),
        ("url", "https://learn.microsoft.com/x", True),
        ("registry_key", "HKCR\\", True),
        ("registry_key", "HKCU\\Software\\Run", False),
        ("md5", "D41D8CD98F00B204E9800998ECF8427E", True),
        ("ipv4", "5.199.168.24", False),
    ],
)
def test_is_noise(ioc_type: str, value: str, noise: bool) -> None:
    assert is_noise(ioc_type, value) is noise


def test_llm_iocs_merged_only_when_literally_present() -> None:
    text = extract_text(CORPUS_DIR / "07_adversarial_prompt_injection.txt")
    deterministic = extract_iocs(text)
    merged = merge_llm_iocs(
        text,
        deterministic,
        [
            ("domain", "beacon.adv-test.example"),
            ("ipv4", "198.51.100[.]66"),
            ("ipv4", "203.0.113.250"),
            ("command", "powershell -enc"),
        ],
    )
    got = {(row.ioc_type, row.value_raw, row.value_defanged) for row in merged}
    golden = next(r for r in GOLDENS if r["file"].startswith("07_"))
    for ioc in golden["expected_iocs"]:
        assert (ioc["type"], ioc["raw"], ioc["defanged"]) in got
    assert not any(row.value_raw == "203.0.113.250" for row in merged)
    assert not any(row.ioc_type == "command" for row in merged)
