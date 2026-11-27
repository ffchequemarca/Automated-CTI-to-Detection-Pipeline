"""HU-05 T-204: ATT&CK validation pinned to enterprise-attack-16.1 (RF-005 / QA-22)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from conftest import CORPUS_DIR, REAL_CATALOG

from src.core.config import Settings
from src.module1_cti.attack_catalog import (
    AttackCatalog,
    CatalogNotFoundError,
    clear_catalog_cache,
    load_catalog,
)


@pytest.fixture(scope="module")
def real_catalog() -> AttackCatalog:
    if not REAL_CATALOG.is_file():
        pytest.skip("enterprise-attack-16.1.json not provisioned under data/catalogs/")
    return AttackCatalog.from_file(REAL_CATALOG, "enterprise-attack-16.1")


# BDD (HU-05): Auditoría de ID ATT&CK inválido
def test_valid_and_invalid_ids_against_16_1(real_catalog: AttackCatalog) -> None:
    assert real_catalog.is_valid("T1059.001")
    assert not real_catalog.is_valid("T9999")
    technique = real_catalog.get("t1059.001")
    assert technique is not None
    assert technique.name == "PowerShell"
    assert technique.tactic == "Execution"


def test_real_catalog_covers_goldens(real_catalog: AttackCatalog) -> None:
    goldens = json.loads((CORPUS_DIR / "goldens.json").read_text(encoding="utf-8"))
    for report in goldens["reports"]:
        for attack_id in report["expected_attack_ids"]:
            assert real_catalog.is_valid(attack_id), attack_id
        for attack_id in report["forbidden_attack_ids"]:
            assert not real_catalog.is_valid(attack_id), attack_id


def test_multi_tactic_and_revoked_handling(mini_catalog: Path, settings: Settings) -> None:
    catalog = load_catalog(settings)
    assert len(catalog) == 5
    assert catalog.version == "enterprise-attack-16.1"
    assert not catalog.is_valid("T1000")
    assert catalog.get("T1105").tactic == "Command and Control"


def test_load_catalog_is_cached(mini_catalog: Path, settings: Settings) -> None:
    assert load_catalog(settings) is load_catalog(settings)


def test_missing_catalog_raises(settings: Settings) -> None:
    clear_catalog_cache()
    with pytest.raises(CatalogNotFoundError):
        load_catalog(settings)
