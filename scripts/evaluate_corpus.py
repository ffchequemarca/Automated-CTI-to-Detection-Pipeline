#!/usr/bin/env python3
"""
Manual benchmark of the analysis pipeline against Docs/evaluation_corpus with a REAL LLM.

Not part of CI (it spends LLM quota and is non-deterministic); the CI gate with a simulated
LLM lives in tests/test_corpus_kpis.py. Each report runs through ``process_job`` on a
throwaway SQLite database; the script prints a summary and writes a JSON file with
Precision/Recall/F1 over ``expected_attack_ids`` and ``expected_iocs``, forbidden ATT&CK
emissions, Sigma/YARA validity and wall time per report. Report text is never written to
the output.

Usage:
    python scripts/evaluate_corpus.py [--reports 01,07] [--output results.json]
                                      [--catalog data/catalogs/enterprise-attack-16.1.json]
                                      [--confirm-external-llm]

LLM settings (LLM_PROVIDER, NVIDIA_API_KEY, NVIDIA_MODEL, ...) come from the environment/.env.
With LLM_MODE=external, TLP:AMBER/AMBER+STRICT/RED reports are skipped unless
--confirm-external-llm is given or the operator confirms interactively (QA-21).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import tempfile
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

CORPUS_DIR = REPO_ROOT / "Docs" / "evaluation_corpus"
RESTRICTED_TLP = frozenset({"TLP:AMBER", "TLP:AMBER+STRICT", "TLP:RED"})
CASE_INSENSITIVE_IOCS = frozenset({"md5", "sha1", "sha256", "domain"})


def prf(predicted: set[Any], expected: set[Any]) -> dict[str, float]:
    """Precision/recall/F1; an empty prediction (or expectation) scores 1.0 on that side."""
    hits = len(predicted & expected)
    precision = hits / len(predicted) if predicted else 1.0
    recall = hits / len(expected) if expected else 1.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {"precision": round(precision, 4), "recall": round(recall, 4), "f1": round(f1, 4),
            "hits": hits, "predicted": len(predicted), "expected": len(expected)}


def _ioc_key(ioc_type: str, value: str) -> tuple[str, str]:
    return ioc_type, value.lower() if ioc_type in CASE_INSENSITIVE_IOCS else value


def _confirm_external(report: dict[str, Any], args: argparse.Namespace) -> bool:
    if args.confirm_external_llm:
        return True
    if not sys.stdin.isatty():
        return False
    answer = input(f"{report['file']} es {report['tlp']} y LLM_MODE=external. "
                   "¿Enviar al LLM externo? [y/N] ")
    return answer.strip().lower() in ("y", "yes", "s", "si", "sí")


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--reports", help="Comma-separated file prefixes (e.g. 01,07).")
    parser.add_argument("--output", type=Path, help="JSON results path.")
    parser.add_argument("--catalog", type=Path, help="ATT&CK STIX bundle for the run.")
    parser.add_argument("--confirm-external-llm", action="store_true",
                        help="Allow restricted-TLP reports with LLM_MODE=external.")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    goldens = json.loads((CORPUS_DIR / "goldens.json").read_text(encoding="utf-8"))
    reports = goldens["reports"]
    if args.reports:
        prefixes = tuple(p.strip() for p in args.reports.split(",") if p.strip())
        reports = [r for r in reports if r["file"].startswith(prefixes)]

    with tempfile.TemporaryDirectory(prefix="cti-eval-") as tmp:
        os.environ["DATA_DIR"] = tmp
        from src.core.config import Settings
        from src.core.logging import configure_logging
        from src.llm.nvidia_client import NvidiaNimClient
        from src.persistence.cti import get_cti_results
        from src.persistence.db import init_database
        from src.persistence.jobs import get_job, insert_job
        from src.persistence.rules import list_rules
        from src.persistence.volumes import ensure_data_dirs, save_upload
        from src.workers.claim import claim_next_job
        from src.workers.manager import process_job

        settings = Settings()
        configure_logging(settings)
        ensure_data_dirs(settings)
        catalog = args.catalog or REPO_ROOT / "data" / "catalogs" / (
            f"{settings.attack_catalog_version}.json")
        if not catalog.is_file():
            print(f"Catálogo ATT&CK no encontrado: {catalog}", file=sys.stderr)
            return 2
        target = settings.data_dir / "catalogs" / f"{settings.attack_catalog_version}.json"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.symlink_to(catalog.resolve())

        db = init_database(settings)
        llm = NvidiaNimClient(settings)
        results: list[dict[str, Any]] = []

        for report in reports:
            name = report["file"]
            entry: dict[str, Any] = {"file": name, "category": report["category"],
                                     "tlp": report["tlp"]}
            results.append(entry)
            if (report["tlp"] in RESTRICTED_TLP and settings.llm_mode == "external"
                    and not _confirm_external(report, args)):
                entry["skipped"] = "tlp-external-llm-blocked"
                print(f"- {name}: omitido (TLP {report['tlp']} sin confirmación)")
                continue

            source = CORPUS_DIR / name
            data = source.read_bytes()
            job_id = str(uuid.uuid4())
            path = save_upload(settings, job_id, data, source.suffix)
            insert_job(db, job_id=job_id, source_filename=name, source_path=str(path),
                       source_sha256=hashlib.sha256(data).hexdigest(), tlp=report["tlp"],
                       llm_provider=settings.llm_provider, llm_model=settings.nvidia_model,
                       attempt_count=1)
            job = claim_next_job(db, "evaluate-corpus")
            assert job is not None and job["id"] == job_id

            started = time.perf_counter()
            status = process_job(db, settings, job, llm)
            entry["seconds"] = round(time.perf_counter() - started, 2)
            entry["status"] = status
            if status != "READY_FOR_REVIEW":
                stored = get_job(db, job_id) or {}
                entry["error_message"] = stored.get("error_message")
                print(f"- {name}: {status} ({entry['seconds']} s)")
                continue

            cti = get_cti_results(db, job_id)
            emitted = {t["attack_id"].upper() for t in cti["ttps"]}
            valid_ids = {t["attack_id"].upper() for t in cti["ttps"] if t["is_valid_attack_id"]}
            forbidden = {a.upper() for a in report["forbidden_attack_ids"]}
            rules = list_rules(db, settings, job_id)

            entry["attack_ids"] = prf(valid_ids,
                                      {a.upper() for a in report["expected_attack_ids"]})
            entry["iocs"] = prf(
                {_ioc_key(i["ioc_type"], i["value_raw"]) for i in cti["iocs"]},
                {_ioc_key(i["type"], i["raw"]) for i in report["expected_iocs"]},
            )
            entry["forbidden_emitted"] = sorted(emitted & forbidden)
            entry["invalid_ids_emitted"] = sorted(emitted - valid_ids)
            entry["rules"] = {
                kind: {
                    "total": sum(1 for r in rules if r["rule_type"] == kind),
                    "valid": sum(1 for r in rules
                                 if r["rule_type"] == kind and r["status"] == "valid"),
                }
                for kind in ("sigma", "yara")
            }
            entry["expect_sigma_met"] = (entry["rules"]["sigma"]["total"] > 0) == report[
                "expect_sigma"]
            entry["expect_yara_met"] = (entry["rules"]["yara"]["total"] > 0) == report[
                "expect_yara"]
            print(f"- {name}: ATT&CK F1={entry['attack_ids']['f1']:.2f} "
                  f"IoC F1={entry['iocs']['f1']:.2f} "
                  f"reglas válidas={sum(v['valid'] for v in entry['rules'].values())}/"
                  f"{len(rules)} forbidden={entry['forbidden_emitted']} "
                  f"({entry['seconds']} s)")
        db.close()

    summary = _summarize(results, goldens, settings)
    stamp = summary["run_at"][:19].replace(":", "")
    output = args.output or Path(f"corpus-evaluation-{stamp}.json")
    output.write_text(json.dumps({"summary": summary, "reports": results}, indent=2,
                                 ensure_ascii=False), encoding="utf-8")
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    print(f"Resultados guardados en {output}")
    return 0


def _summarize(
    results: list[dict[str, Any]], goldens: dict[str, Any], settings: Any
) -> dict[str, Any]:
    scored = [r for r in results if "attack_ids" in r]

    def micro(key: str) -> dict[str, float] | None:
        if not scored:
            return None
        hits = sum(r[key]["hits"] for r in scored)
        predicted = sum(r[key]["predicted"] for r in scored)
        expected = sum(r[key]["expected"] for r in scored)
        precision = hits / predicted if predicted else 1.0
        recall = hits / expected if expected else 1.0
        f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
        return {"precision": round(precision, 4), "recall": round(recall, 4), "f1": round(f1, 4)}

    rules_total = sum(v["total"] for r in scored for v in r["rules"].values())
    rules_valid = sum(v["valid"] for r in scored for v in r["rules"].values())
    return {
        "run_at": datetime.now(timezone.utc).isoformat(),
        "corpus_version": goldens["corpus_version"],
        "attack_catalog_version": settings.attack_catalog_version,
        "llm_provider": settings.llm_provider,
        "llm_model": settings.nvidia_model,
        "llm_mode": settings.llm_mode,
        "reports_total": len(results),
        "reports_scored": len(scored),
        "reports_skipped": sum(1 for r in results if "skipped" in r),
        "reports_failed": sum(1 for r in results
                              if r.get("status") not in (None, "READY_FOR_REVIEW")),
        "attack_ids_micro": micro("attack_ids"),
        "iocs_micro": micro("iocs"),
        "forbidden_emissions": sum(len(r["forbidden_emitted"]) for r in scored),
        "rule_validity": round(rules_valid / rules_total, 4) if rules_total else None,
        "expectations_met": sum(r["expect_sigma_met"] and r["expect_yara_met"] for r in scored),
        "seconds_total": round(sum(r.get("seconds", 0.0) for r in results), 2),
    }


if __name__ == "__main__":
    raise SystemExit(main())
