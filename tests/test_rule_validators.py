"""HU-07 T-303: deterministic Sigma (safe_load + pySigma) and YARA (yara-python) validation."""

from __future__ import annotations

import pytest
from conftest import BROKEN_YARA_RULE, REAL_CATALOG, SIGMA_RULE, YARA_RULE

from src.module1_cti.attack_catalog import AttackCatalog
from src.module2_rules.validators import validate_rule, validate_sigma, validate_yara

VALID_SIGMA = SIGMA_RULE.replace("llm-provided-id", "5f1c2a8e-6b0d-4c55-9a3e-2f7f0d4b1c11")


@pytest.fixture(scope="module")
def catalog() -> AttackCatalog:
    return AttackCatalog.from_file(REAL_CATALOG, "enterprise-attack-16.1")


def test_valid_sigma_passes(catalog: AttackCatalog) -> None:
    assert validate_sigma(VALID_SIGMA, catalog) == []


def test_broken_yaml_fails(catalog: AttackCatalog) -> None:
    errors = validate_sigma("title: x\ndetection: [unclosed\n", catalog)
    assert len(errors) == 1 and errors[0].startswith("YAML inválido")


def test_multiple_documents_fail(catalog: AttackCatalog) -> None:
    errors = validate_sigma(VALID_SIGMA + "---\n" + VALID_SIGMA, catalog)
    assert errors == ["La regla Sigma debe contener exactamente un documento YAML."]


def test_non_mapping_document_fails(catalog: AttackCatalog) -> None:
    assert validate_sigma("- just\n- a list\n", catalog) == ["La regla Sigma debe ser un mapeo YAML."]


def test_python_object_tags_are_rejected_by_safe_load(catalog: AttackCatalog) -> None:
    errors = validate_sigma("title: !!python/object/apply:os.system ['id']\n", catalog)
    assert errors and errors[0].startswith("YAML inválido")


def test_missing_detection_fails(catalog: AttackCatalog) -> None:
    content = VALID_SIGMA.split("detection:")[0] + "falsepositives: [x]\nlevel: high\ntags: []\n"
    errors = validate_sigma(content, catalog)
    assert "Falta el campo requerido 'detection'." in errors
    assert any(e.startswith("pySigma") for e in errors)


def test_invalid_modifier_fails(catalog: AttackCatalog) -> None:
    content = VALID_SIGMA.replace("CommandLine|contains", "CommandLine|containz")
    errors = validate_sigma(content, catalog)
    assert any("containz" in e for e in errors)


def test_nonexistent_attack_tag_fails(catalog: AttackCatalog) -> None:
    content = VALID_SIGMA.replace("attack.t1059.001", "attack.t9999")
    assert validate_sigma(content, catalog) == [
        "ID ATT&CK inexistente en enterprise-attack-16.1: T9999"
    ]


def test_dangling_detection_is_reported(catalog: AttackCatalog) -> None:
    content = VALID_SIGMA.replace("condition: selection and not filter", "condition: selection")
    errors = validate_sigma(content, catalog)
    assert any("DanglingDetectionIssue" in e for e in errors)


def test_valid_yara_compiles(catalog: AttackCatalog) -> None:
    assert validate_yara(YARA_RULE, catalog) == []


def test_yara_error_returns_exact_compiler_message(catalog: AttackCatalog) -> None:
    assert validate_yara(BROKEN_YARA_RULE, catalog) == ['yara: line 7: undefined string "$b"']


def test_yara_include_is_blocked(catalog: AttackCatalog) -> None:
    errors = validate_yara('include "/etc/passwd"\n' + YARA_RULE, catalog)
    assert any("includes are disabled" in e for e in errors)


def test_yara_without_rule_declaration(catalog: AttackCatalog) -> None:
    errors = validate_yara("// nothing here\n", catalog)
    assert "La regla YARA no declara ningún 'rule'." in errors


def test_yara_invalid_attack_id_in_text(catalog: AttackCatalog) -> None:
    errors = validate_yara(YARA_RULE.replace("T1105", "T9999"), catalog)
    assert errors == ["ID ATT&CK inexistente en enterprise-attack-16.1: T9999"]


def test_unknown_rule_type_raises(catalog: AttackCatalog) -> None:
    with pytest.raises(ValueError):
        validate_rule("snort", "alert", catalog)
