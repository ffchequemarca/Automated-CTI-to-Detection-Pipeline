"""Deterministic rule validation (RF-008): yaml.safe_load + pySigma, yara-python compilation."""

from __future__ import annotations

import re
from typing import Any

import yaml
import yara
from sigma.exceptions import SigmaError
from sigma.rule import SigmaRule
from sigma.validation import SigmaValidator
from sigma.validators.core import validators as core_validators

from src.module1_cti.attack_catalog import AttackCatalog

# File-level checks irrelevant to generated rules; attacktag is replaced by the pinned 16.1 check.
EXCLUDED_SIGMA_VALIDATORS = frozenset({"duplicate_filename", "filename_length", "attacktag"})
SIGMA_REQUIRED_FIELDS = ("title", "logsource", "detection", "level", "falsepositives", "tags")

ATTACK_TECHNIQUE_TAG = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$", re.IGNORECASE)
ATTACK_ID_IN_TEXT = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
YARA_RULE_DECLARATION = re.compile(r"\brule\s+\w+")

_sigma_validator = SigmaValidator(
    [cls for name, cls in core_validators.items() if name not in EXCLUDED_SIGMA_VALIDATORS]
)


def load_sigma_document(content: str) -> tuple[dict[str, Any] | None, list[str]]:
    """Parse exactly one YAML mapping with safe_load; never yaml.load (RSK-02)."""
    try:
        documents = [doc for doc in yaml.safe_load_all(content) if doc is not None]
    except yaml.YAMLError as exc:
        return None, [f"YAML inválido: {' '.join(str(exc).split())}"]
    if len(documents) != 1:
        return None, ["La regla Sigma debe contener exactamente un documento YAML."]
    if not isinstance(documents[0], dict):
        return None, ["La regla Sigma debe ser un mapeo YAML."]
    return documents[0], []


def _invalid_attack_ids(ids: list[str], catalog: AttackCatalog) -> list[str]:
    return [
        f"ID ATT&CK inexistente en {catalog.version}: {attack_id}"
        for attack_id in sorted(set(ids))
        if not catalog.is_valid(attack_id)
    ]


def validate_sigma(content: str, catalog: AttackCatalog) -> list[str]:
    document, errors = load_sigma_document(content)
    if document is None:
        return errors

    errors = [f"Falta el campo requerido '{name}'." for name in SIGMA_REQUIRED_FIELDS
              if name not in document]

    try:
        rule = SigmaRule.from_dict(document, collect_errors=True)
    except (SigmaError, ValueError, TypeError, AttributeError) as exc:
        return [*errors, f"pySigma: {exc}"]
    errors.extend(f"pySigma: {err}" for err in rule.errors)
    if not rule.errors:
        errors.extend(
            f"pySigma {type(issue).__name__}: {issue.description}"
            for issue in _sigma_validator.validate_rule(rule)
        )

    tags = document.get("tags") or []
    technique_ids = [
        match.group(1).upper()
        for tag in tags
        if isinstance(tag, str) and (match := ATTACK_TECHNIQUE_TAG.match(tag))
    ]
    errors.extend(_invalid_attack_ids(technique_ids, catalog))
    return errors


def validate_yara(content: str, catalog: AttackCatalog) -> list[str]:
    errors: list[str] = []
    if not YARA_RULE_DECLARATION.search(content):
        errors.append("La regla YARA no declara ningún 'rule'.")
    try:
        yara.compile(source=content, includes=False)
    except yara.Error as exc:
        errors.append(f"yara: {exc}")
    errors.extend(_invalid_attack_ids(ATTACK_ID_IN_TEXT.findall(content), catalog))
    return errors


def validate_rule(rule_type: str, content: str, catalog: AttackCatalog) -> list[str]:
    if rule_type == "sigma":
        return validate_sigma(content, catalog)
    if rule_type == "yara":
        return validate_yara(content, catalog)
    raise ValueError(f"rule_type desconocido: {rule_type}")
