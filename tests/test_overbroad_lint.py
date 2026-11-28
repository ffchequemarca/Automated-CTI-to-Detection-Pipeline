"""HU-07 T-303: blocking overbroad heuristics for Sigma and YARA."""

from __future__ import annotations

import pytest
from conftest import SIGMA_RULE, YARA_RULE

from src.module2_rules.lint import is_overbroad_finding, lint_rule

SIGMA_HEADER = """title: t
logsource: {category: process_creation, product: windows}
level: low
falsepositives: [x]
tags: [attack.execution]
detection:
"""


def _sigma(detection: str) -> str:
    return SIGMA_HEADER + detection


def _yara(strings: str, condition: str) -> str:
    return f"rule r {{\n strings:\n{strings}\n condition:\n  {condition}\n}}\n"


def test_specific_rules_have_no_findings() -> None:
    assert lint_rule("sigma", SIGMA_RULE) == []
    assert lint_rule("yara", YARA_RULE) == []


@pytest.mark.parametrize(
    ("detection", "fragment"),
    [
        ("  selection:\n    CommandLine: '*'\n  condition: selection\n", "acepta cualquier valor"),
        ("  selection:\n    CommandLine: ''\n  condition: selection\n", "acepta cualquier valor"),
        ("  selection:\n    CommandLine:\n  condition: selection\n", "acepta cualquier valor"),
        ("  keywords:\n    - 'ab'\n    - 'mimikatz'\n  condition: keywords\n", "palabras clave"),
        ("  filter:\n    User: SYSTEM\n  condition: not filter\n", "solo excluye"),
        (
            "  selection:\n    Image|endswith: '\\powershell.exe'\n  condition: selection\n",
            "powershell.exe",
        ),
        (
            (
                "  selection:\n    OriginalFileName:\n      - cmd.exe\n      - pwsh.exe\n"
                "  condition: selection\n"
            ),
            "sin CommandLine",
        ),
    ],
)
def test_sigma_heuristics(detection: str, fragment: str) -> None:
    findings = lint_rule("sigma", _sigma(detection))
    assert findings, detection
    assert all(is_overbroad_finding(f) for f in findings)
    assert any(fragment in f for f in findings)


def test_lolbin_with_extra_field_is_not_overbroad() -> None:
    detection = (
        "  selection:\n    Image|endswith: '\\powershell.exe'\n"
        "    CommandLine|contains: 'DownloadString'\n  condition: selection\n"
    )
    assert lint_rule("sigma", _sigma(detection)) == []


def test_unparseable_sigma_is_left_to_validator() -> None:
    assert lint_rule("sigma", "title: [broken") == []


@pytest.mark.parametrize(
    ("strings", "condition", "fragment"),
    [
        ('  $a = "stage2_loader.dll"', "true", "coincide con casi todo"),
        ('  $a = "stage2_loader.dll"', "filesize < 2MB", "coincide con casi todo"),
        ('  $a = "MZ"\n  $b = { 4D 5A 90 }', "all of them", "menos de 4 bytes"),
        ('  $a = "evil.dl"', "any of them", "única cadena"),
        ("  $a = /abc/", "1 of them", "menos de 4 bytes"),
    ],
)
def test_yara_heuristics(strings: str, condition: str, fragment: str) -> None:
    findings = lint_rule("yara", _yara(strings, condition))
    assert any(fragment in f for f in findings), findings
    assert all(is_overbroad_finding(f) for f in findings)


def test_word_rule_inside_meta_does_not_split_rules() -> None:
    content = YARA_RULE.replace(
        'description = "Loader strings from report"',
        'description = "rule of thumb: loader"',
    )
    assert lint_rule("yara", content) == []


def test_unknown_rule_type_raises() -> None:
    with pytest.raises(ValueError):
        lint_rule("snort", "")
