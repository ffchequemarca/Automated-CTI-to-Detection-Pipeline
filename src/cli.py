"""Unattended CLI for CI: one report in, JSON + validated rules + Markdown out (HU-12)."""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import sys
import uuid
from pathlib import Path
from typing import Any

from src.core.config import Settings, get_settings
from src.llm.base import LLMClient
from src.llm.nvidia_client import NvidiaNimClient
from src.module1_cti.attack_catalog import catalog_path, clear_catalog_cache
from src.module1_cti.parsers import SUPPORTED_EXTENSIONS
from src.module3_export.generators import render_markdown, rule_filename
from src.module3_export.snapshot import build_snapshot
from src.persistence.cti import get_cti_results
from src.persistence.db import Database
from src.persistence.jobs import get_job, insert_job
from src.persistence.rules import list_rules
from src.persistence.volumes import ensure_data_dirs, save_upload
from src.workers.claim import claim_next_job
from src.workers.manager import process_job

TLP_LEVELS: frozenset[str] = frozenset(
    {"TLP:CLEAR", "TLP:GREEN", "TLP:AMBER", "TLP:AMBER+STRICT", "TLP:RED"}
)
RESTRICTED_TLP: frozenset[str] = frozenset({"TLP:AMBER", "TLP:AMBER+STRICT", "TLP:RED"})
RULE_EXTENSIONS = {"sigma": ".yml", "yara": ".yar"}


class CliError(Exception):
    """A CLI failure whose message never includes report text (RNF-009)."""


def run_report(
    input_path: Path,
    output_dir: Path,
    *,
    tlp: str = "TLP:CLEAR",
    confirm_external: bool = False,
    settings: Settings | None = None,
    llm: LLMClient | None = None,
) -> dict[str, Any]:
    """Process one report and write ``cti.json``, ``rules/`` and ``report.md`` under ``output_dir``.

    The SQLite database for this run lives in ``output_dir/.cti``, not in ``DATA_DIR``.
    The ATT&CK catalog is copied from the configured data directory. Rules written to
    ``rules/`` are those in status ``valid``; HITL approval stays in the UI.
    """
    base = settings or get_settings()
    _check_tlp(base, tlp, confirm_external)
    data, ext, filename = _read_input(input_path, base.max_upload_bytes)

    output_dir.mkdir(parents=True, exist_ok=True)
    run_settings = base.model_copy(update={"data_dir": output_dir / ".cti"})
    ensure_data_dirs(run_settings)
    _copy_catalog(base, run_settings)

    db_path = run_settings.data_dir / "db" / "pipeline.sqlite"
    for suffix in ("", "-wal", "-shm"):
        Path(f"{db_path}{suffix}").unlink(missing_ok=True)
    db = Database(db_path)
    try:
        job_id = str(uuid.uuid4())
        stored = save_upload(run_settings, job_id, data, ext)
        insert_job(
            db,
            job_id=job_id,
            status="QUEUED",
            current_stage="queue",
            progress_pct=0,
            source_filename=filename,
            source_sha256=hashlib.sha256(data).hexdigest(),
            source_path=str(stored),
            tlp=tlp,
            llm_provider=base.llm_provider,
            llm_model=base.nvidia_model,
            attempt_count=1,
        )
        claimed = claim_next_job(db, "cli")
        if claimed is None:
            raise CliError("No se pudo tomar el trabajo en cola.")
        client = llm or NvidiaNimClient(run_settings)
        status = process_job(db, run_settings, claimed, client)
        if status != "READY_FOR_REVIEW":
            job = get_job(db, job_id)
            message = (job or {}).get("error_message") or f"El pipeline terminó en {status}."
            raise CliError(str(message))
        return _write_outputs(db, run_settings, output_dir, job_id)
    finally:
        db.close()


def main_run(
    argv: list[str],
    *,
    settings: Settings | None = None,
    llm: LLMClient | None = None,
) -> int:
    """``python -m src run``. Returns 0 on success and 1 on a pipeline or input error."""
    parser = argparse.ArgumentParser(prog="python -m src run")
    parser.add_argument("--input", required=True, type=Path, help="Reporte .txt, .md, .html o .pdf")
    parser.add_argument("--output-dir", required=True, type=Path, help="Directorio de salida")
    parser.add_argument("--tlp", default="TLP:CLEAR", help="Clasificación TLP (default TLP:CLEAR)")
    parser.add_argument(
        "--confirm-external-llm",
        action="store_true",
        help="Confirma el envío a un LLM externo cuando el TLP es AMBER o RED",
    )
    args = parser.parse_args(argv)
    try:
        result = run_report(
            args.input,
            args.output_dir,
            tlp=str(args.tlp).strip(),
            confirm_external=bool(args.confirm_external_llm),
            settings=settings,
            llm=llm,
        )
    except CliError as exc:
        print(json.dumps({"status": "error", "error": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 1
    print(json.dumps(result, ensure_ascii=False))
    return 0


def _check_tlp(settings: Settings, tlp: str, confirm_external: bool) -> None:
    if tlp not in TLP_LEVELS:
        allowed = ", ".join(sorted(TLP_LEVELS))
        raise CliError(f"tlp inválido; valores permitidos: {allowed}.")
    if tlp in RESTRICTED_TLP and settings.llm_mode == "external" and not confirm_external:
        raise CliError(
            f"Un reporte {tlp} requiere --confirm-external-llm con llm_mode=external."
        )


def _read_input(path: Path, limit: int) -> tuple[bytes, str, str]:
    if not path.is_file():
        raise CliError("No existe el archivo de entrada.")
    ext = path.suffix.lower()
    if ext not in SUPPORTED_EXTENSIONS:
        allowed = ", ".join(sorted(SUPPORTED_EXTENSIONS))
        raise CliError(f"Formato no soportado; extensiones permitidas: {allowed}.")
    data = path.read_bytes()
    if not data:
        raise CliError("El archivo está vacío.")
    if len(data) > limit:
        raise CliError(f"El archivo supera el límite de {limit} bytes.")
    return data, ext, path.name[:255]


def _copy_catalog(source: Settings, dest: Settings) -> None:
    origin = catalog_path(source)
    target = catalog_path(dest)
    if not origin.is_file():
        raise CliError("Catálogo ATT&CK no disponible.")
    if origin.resolve() != target.resolve():
        shutil.copyfile(origin, target)
    clear_catalog_cache()


def _write_outputs(
    db: Database, settings: Settings, output_dir: Path, job_id: str
) -> dict[str, Any]:
    cti = get_cti_results(db, job_id)
    job = get_job(db, job_id) or {}
    document = {
        "job_id": job_id,
        "source_filename": job.get("source_filename") or "",
        "source_sha256": job.get("source_sha256") or "",
        "tlp": job.get("tlp") or "",
        "status": job.get("status") or "",
        "llm_provider": job.get("llm_provider") or "",
        "llm_model": job.get("llm_model") or "",
        "ttps": [
            {
                "attack_id": ttp["attack_id"],
                "tactic": ttp["tactic"],
                "technique_name": ttp["technique_name"],
                "is_valid_attack_id": ttp["is_valid_attack_id"],
                "source_excerpt": ttp["source_excerpt"],
            }
            for ttp in cti["ttps"]
        ],
        "iocs": [
            {"ioc_type": ioc["ioc_type"], "value_defanged": ioc["value_defanged"]}
            for ioc in cti["iocs"]
        ],
    }
    (output_dir / "cti.json").write_text(
        json.dumps(document, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )

    rules_dir = output_dir / "rules"
    rules_dir.mkdir(parents=True, exist_ok=True)
    for stale in rules_dir.iterdir():
        if stale.suffix in RULE_EXTENSIONS.values():
            stale.unlink()
    valid = list_rules(db, settings, job_id, status="valid")
    for rule in valid:
        (rules_dir / rule_filename(rule)).write_text(rule["content"], encoding="utf-8")

    snapshot = build_snapshot(db, settings, job_id, rule_status="valid")
    (output_dir / "report.md").write_text(render_markdown(snapshot), encoding="utf-8")
    return {
        "status": "ok",
        "job_id": job_id,
        "output_dir": str(output_dir),
        "rules": len(valid),
        "ttps": len(document["ttps"]),
        "iocs": len(document["iocs"]),
    }
