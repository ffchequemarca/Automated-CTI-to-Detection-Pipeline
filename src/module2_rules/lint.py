"""Heuristic overbroad linting (RF-008 / RSK-08).

Findings are prefixed with OVERBROAD_PREFIX; they make a rule ``invalid`` (blocking
approval) but are never sent to LLM auto-fix: a human must narrow the rule.
"""

from __future__ import annotations

import re
from typing import Any

from src.module1_cti.attack_catalog import AttackCatalog
from src.module2_rules.validators import load_sigma_document, validate_rule

OVERBROAD_PREFIX = "overbroad:"

IMAGE_FIELDS = frozenset({"image", "originalfilename", "processname", "newprocessname"})
LOLBINS = frozenset(
    {
        "powershell.exe",
        "pwsh.exe",
        "cmd.exe",
        "rundll32.exe",
        "regsvr32.exe",
        "mshta.exe",
        "wscript.exe",
        "cscript.exe",
        "certutil.exe",
        "bitsadmin.exe",
        "schtasks.exe",
        "wmic.exe",
        "msiexec.exe",
        "reg.exe",
        "net.exe",
        "whoami.exe",
        "bash",
        "sh",
        "curl",
        "wget",
        "python",
        "python3",
    }
)
MIN_KEYWORD_LEN = 4
MIN_YARA_STRING_LEN = 4
MIN_SINGLE_YARA_STRING_LEN = 8

_NOT_ONLY_CONDITION = re.compile(r"^\s*not\s+[\w*]+\s*$", re.IGNORECASE)
_YARA_RULE_SPLIT = re.compile(r"^\s*(?:(?:private|global)\s+)*rule\s+\w+", re.MULTILINE)
_YARA_TEXT_STRING = re.compile(r'\$\w*\s*=\s*"((?:[^"\\]|\\.)*)"')
_YARA_HEX_STRING = re.compile(r"\$\w*\s*=\s*\{([^}]*)\}")
_YARA_REGEX_STRING = re.compile(r"\$\w*\s*=\s*/((?:[^/\\\n]|\\.)*)/")
_YARA_CONDITION = re.compile(r"\bcondition\s*:\s*(.*?)\s*\}\s*$", re.DOTALL)
_YARA_FILESIZE_ONLY = re.compile(r"^filesize\s*[<>=!]+\s*[\w.]+$", re.IGNORECASE)
_YARA_ANY_OF_THEM = re.compile(r"^(any|1)\s+of\s+(them|\(\s*\$\*\s*\))$", re.IGNORECASE)


def _flatten(value: Any) -> list[Any]:
    if isinstance(value, list):
        return [item for element in value for item in _flatten(element)]
    return [value]


def _lint_sigma(content: str) -> list[str]:
    document, _ = load_sigma_document(content)
    if document is None or not isinstance(document.get("detection"), dict):
        return []
    detection: dict[str, Any] = document["detection"]
    condition = detection.get("condition")
    selections = {k: v for k, v in detection.items() if k != "condition"}
    findings: list[str] = []

    for name, selection in selections.items():
        if isinstance(selection, dict):
            for field, value in selection.items():
                for item in _flatten(value):
                    if item is None or (isinstance(item, str) and item.strip() in ("", "*")):
                        findings.append(f"{OVERBROAD_PREFIX} '{name}.{field}' acepta cualquier valor.")
                        break
        elif isinstance(selection, list):
            short = [v for v in _flatten(selection) if isinstance(v, str)
                     and len(v.strip("*")) < MIN_KEYWORD_LEN]
            if short:
                findings.append(
                    f"{OVERBROAD_PREFIX} palabras clave de menos de {MIN_KEYWORD_LEN} "
                    f"caracteres en '{name}'."
                )

    conditions = _flatten(condition)
    if any(isinstance(c, str) and _NOT_ONLY_CONDITION.match(c) for c in conditions):
        findings.append(f"{OVERBROAD_PREFIX} la condición solo excluye eventos ('not ...').")

    if len(selections) == 1:
        (name, selection), = selections.items()
        if isinstance(selection, dict) and len(selection) == 1:
            (field, value), = selection.items()
            base_field = str(field).split("|")[0].lower()
            values = [str(v).replace("\\", "/").rsplit("/", 1)[-1].strip("*").lower()
                      for v in _flatten(value)]
            if base_field in IMAGE_FIELDS and values and all(v in LOLBINS for v in values):
                findings.append(
                    f"{OVERBROAD_PREFIX} '{name}' solo filtra por el binario {', '.join(values)} "
                    "sin CommandLine, ParentImage u otro contexto."
                )
    return findings


def _unescape_len(value: str) -> int:
    return len(re.sub(r"\\(x[0-9a-fA-F]{2}|.)", "_", value))


def _lint_yara(content: str) -> list[str]:
    findings: list[str] = []
    bodies = _YARA_RULE_SPLIT.split(content)[1:]
    for body in bodies:
        lengths = [_unescape_len(s) for s in _YARA_TEXT_STRING.findall(body)]
        lengths += [len(re.sub(r"[^0-9a-fA-F]", "", s)) // 2 for s in _YARA_HEX_STRING.findall(body)]
        lengths += [_unescape_len(s) for s in _YARA_REGEX_STRING.findall(body)]
        match = _YARA_CONDITION.search(body)
        condition = " ".join(match.group(1).split()) if match else ""

        if condition.lower() == "true" or _YARA_FILESIZE_ONLY.match(condition):
            findings.append(f"{OVERBROAD_PREFIX} la condición YARA '{condition}' coincide con casi todo.")
        if lengths and max(lengths) < MIN_YARA_STRING_LEN:
            findings.append(
                f"{OVERBROAD_PREFIX} todas las cadenas YARA tienen menos de "
                f"{MIN_YARA_STRING_LEN} bytes."
            )
        if (
            _YARA_ANY_OF_THEM.match(condition)
            and len(lengths) == 1
            and lengths[0] < MIN_SINGLE_YARA_STRING_LEN
        ):
            findings.append(
                f"{OVERBROAD_PREFIX} '{condition}' sobre una única cadena de menos de "
                f"{MIN_SINGLE_YARA_STRING_LEN} bytes."
            )
    return findings


def lint_rule(rule_type: str, content: str) -> list[str]:
    if rule_type == "sigma":
        return _lint_sigma(content)
    if rule_type == "yara":
        return _lint_yara(content)
    raise ValueError(f"rule_type desconocido: {rule_type}")


def is_overbroad_finding(message: str) -> bool:
    return message.startswith(OVERBROAD_PREFIX)


def rule_findings(rule_type: str, content: str, catalog: AttackCatalog) -> list[str]:
    """Validator errors, or overbroad findings when the rule is syntactically valid."""
    errors = validate_rule(rule_type, content, catalog)
    return errors or lint_rule(rule_type, content)
