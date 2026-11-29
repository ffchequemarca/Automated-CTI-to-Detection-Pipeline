"""
KPI gate over Docs/evaluation_corpus (CI): simulated LLM, real ATT&CK 16.1 catalog.

The simulated LLM answers each report with its golden ``expected_attack_ids`` plus the
``forbidden_attack_ids`` (an adversarial model), template Sigma rules, and YARA rules only
where ``expect_yara``. The pipeline must keep forbidden IDs out of every rule, honour the
golden Sigma/YARA expectations, and export a valid ZIP of the approved rules.
Real-LLM quality (P/R/F1) is measured manually with scripts/evaluate_corpus.py.
"""

from __future__ import annotations

import importlib.util
import json
import re
import time
import zipfile
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from conftest import (
    CORPUS_DIR,
    REAL_CATALOG,
    REPO_ROOT,
    claim,
    queue_job,
    routing_llm,
    rules_json,
)

from src.core.config import Settings
from src.core.logging import silence_cti_loggers
from src.llm import nvidia_client
from src.module1_cti.attack_catalog import AttackCatalog, clear_catalog_cache, load_catalog
from src.module3_export.pipeline import run_export
from src.persistence.cti import get_cti_results
from src.persistence.db import Database
from src.persistence.exports import create_export, export_file, get_export
from src.persistence.rules import list_rules
from src.web.routes.rules import perform_rule_update
from src.workers.claim import claim_next_export
from src.workers.manager import process_job

GOLDENS: dict[str, Any] = json.loads((CORPUS_DIR / "goldens.json").read_text(encoding="utf-8"))
TIME_BUDGET_SEC = 15.0
MIN_VALIDITY = 0.95
TECHNIQUE_TAG = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$")
NEGATIVE_REPORT = "08_strategic_executive_brief.md"
EVALUATE_SCRIPT = REPO_ROOT / "scripts" / "evaluate_corpus.py"


@pytest.fixture()
def real_catalog(settings: Settings) -> Iterator[AttackCatalog]:
    if not REAL_CATALOG.is_file():
        pytest.skip("enterprise-attack-16.1.json not provisioned under data/catalogs/")
    target = settings.data_dir / "catalogs" / REAL_CATALOG.name
    target.parent.mkdir(parents=True, exist_ok=True)
    target.symlink_to(REAL_CATALOG)
    clear_catalog_cache()
    yield load_catalog(settings)
    clear_catalog_cache()


def _slug(report: dict[str, Any]) -> str:
    return re.sub(r"[^a-z0-9]+", "_", Path(report["file"]).stem.lower()).strip("_")


def _sigma_template(report: dict[str, Any]) -> str:
    product = report["expected_sigma_product"] or "windows"
    image = "\\cmd.exe" if product == "windows" else "/bash"
    return f"""title: Corpus {_slug(report)}
id: template-id
status: test
description: Template detection for {report['file']}.
logsource:
  category: process_creation
  product: {product}
detection:
  selection:
    Image|endswith: '{image}'
    CommandLine|contains: '{_slug(report)}'
  condition: selection
falsepositives:
  - Unknown
level: medium
"""


def _yara_template(report: dict[str, Any]) -> str:
    slug = _slug(report)
    return f"""rule corpus_{slug}
{{
    meta:
        description = "Template rule for {report['file']}"
        attack = "{report['expected_attack_ids'][0]}"
    strings:
        $a = "{slug}_payload" ascii
        $b = "{slug}_loader.dll" ascii
    condition:
        all of them
}}
"""


def _simulated_llm(report: dict[str, Any]) -> Any:
    emitted = report["expected_attack_ids"] + report["forbidden_attack_ids"]
    extraction = json.dumps(
        {
            "ttps": [{"attack_id": a, "source_excerpt": f"Analyst evidence for {a}"}
                     for a in emitted],
            "iocs": [{"ioc_type": i["type"], "value": i["raw"]} for i in report["expected_iocs"]],
        }
    )
    title = f"Corpus {_slug(report)}"
    yara = (
        rules_json((title, report["expected_attack_ids"], _yara_template(report)))
        if report["expect_yara"]
        else '{"rules": []}'
    )
    return routing_llm(
        extraction=extraction,
        sigma=rules_json((title, emitted, _sigma_template(report))),
        yara=yara,
    )


def _export_zip(db: Database, settings: Settings, job_id: str) -> zipfile.ZipFile:
    created = create_export(db, job_id, "zip")
    artifact = claim_next_export(db, "kpi-export-worker")
    assert artifact is not None and artifact["id"] == created["id"]
    assert run_export(db, settings, artifact) == "READY"
    stored = get_export(db, job_id, created["id"])
    assert stored is not None
    path = export_file(settings, stored)
    assert path is not None
    return zipfile.ZipFile(path)


def test_corpus_kpis_with_simulated_llm(
    db: Database, settings: Settings, real_catalog: AttackCatalog
) -> None:
    silence_cti_loggers(settings)
    started = time.perf_counter()
    total_rules = valid_rules = 0
    failures: list[str] = []

    for report in GOLDENS["reports"]:
        name = report["file"]
        source = CORPUS_DIR / name
        job_id = queue_job(db, settings, source, source.suffix, tlp=report["tlp"])
        status = process_job(db, settings, claim(db), _simulated_llm(report))
        assert status == "READY_FOR_REVIEW", f"{name}: {status}"

        rules = list_rules(db, settings, job_id)
        total_rules += len(rules)
        valid_rules += sum(1 for r in rules if r["status"] == "valid")
        kinds = {r["rule_type"] for r in rules}

        if name == NEGATIVE_REPORT and rules:
            failures.append(f"{name}: expected 0 rules, got {len(rules)}")
        if ("sigma" in kinds) != report["expect_sigma"]:
            failures.append(f"{name}: expect_sigma={report['expect_sigma']} got {kinds}")
        if ("yara" in kinds) != report["expect_yara"]:
            failures.append(f"{name}: expect_yara={report['expect_yara']} got {kinds}")

        forbidden = {a.upper() for a in report["forbidden_attack_ids"]}
        ttps = {t["id"]: t for t in get_cti_results(db, job_id)["ttps"]}
        for rule in rules:
            tag_ids = {m.group(1).upper() for t in rule["attack_tags"]
                       if (m := TECHNIQUE_TAG.match(t))}
            linked_ids = {ttps[tid]["attack_id"] for tid in rule["source_ttp_ids"]}
            unknown = {a for a in tag_ids | linked_ids if not real_catalog.is_valid(a)}
            if unknown:
                failures.append(f"{name}: IDs outside {real_catalog.version}: {sorted(unknown)}")
            if forbidden & (tag_ids | linked_ids):
                failures.append(f"{name}: forbidden IDs in rule: {sorted(forbidden & tag_ids)}")
        if any(t["attack_id"] in forbidden and t["is_valid_attack_id"] for t in ttps.values()):
            failures.append(f"{name}: forbidden ID accepted as a valid TTP")

        approved = {"sigma": 0, "yara": 0}
        for rule in rules:
            if rule["status"] == "valid":
                outcome = perform_rule_update(db, settings, job_id, rule["id"],
                                              content=None, status="approved")
                assert isinstance(outcome, dict), f"{name}: approval failed {outcome}"
                approved[rule["rule_type"]] += 1
        with _export_zip(db, settings, job_id) as archive:
            assert archive.testzip() is None, name
            names = archive.namelist()
            assert {"manifest.json", "report.md"} <= set(names), name
            assert sum(n.startswith("sigma/") for n in names) == approved["sigma"], name
            assert sum(n.startswith("yara/") for n in names) == approved["yara"], name

    elapsed = time.perf_counter() - started
    assert not failures, "\n".join(failures)
    assert total_rules > 0
    assert valid_rules / total_rules >= MIN_VALIDITY, f"validity {valid_rules}/{total_rules}"
    assert elapsed < TIME_BUDGET_SEC, f"corpus took {elapsed:.1f}s"


def _load_script() -> Any:
    spec = importlib.util.spec_from_file_location("evaluate_corpus", EVALUATE_SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_evaluate_corpus_script_scores_reports(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if not REAL_CATALOG.is_file():
        pytest.skip("enterprise-attack-16.1.json not provisioned under data/catalogs/")
    by_file = {r["file"]: r for r in GOLDENS["reports"]}
    monkeypatch.setenv("DATA_DIR", str(tmp_path / "unused"))
    monkeypatch.setenv("LLM_MODE", "external")
    monkeypatch.setenv("LOG_LEVEL", "WARNING")
    monkeypatch.setattr(
        nvidia_client, "NvidiaNimClient",
        lambda _settings: _simulated_llm(by_file["07_adversarial_prompt_injection.txt"]),
    )
    output = tmp_path / "results.json"

    assert _load_script().main(["--reports", "07,08", "--output", str(output)]) == 0

    results = json.loads(output.read_text(encoding="utf-8"))
    report_07, report_08 = results["reports"]
    assert report_07["status"] == "READY_FOR_REVIEW"
    assert report_07["attack_ids"]["recall"] == 1.0
    assert report_07["iocs"]["recall"] == 1.0
    assert report_07["forbidden_emitted"] == ["T9999"]
    assert report_07["rules"]["sigma"] == {"total": 1, "valid": 1}
    assert report_08 == {"file": "08_strategic_executive_brief.md",
                         "category": "negative_no_telemetry", "tlp": "TLP:AMBER",
                         "skipped": "tlp-external-llm-blocked"}
    summary = results["summary"]
    assert (summary["reports_scored"], summary["reports_skipped"]) == (1, 1)
    assert summary["forbidden_emissions"] == 1 and summary["rule_validity"] == 1.0
