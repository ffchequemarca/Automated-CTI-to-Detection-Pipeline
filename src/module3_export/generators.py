"""Markdown / JSON / ZIP generators (RF-013A). Pure functions of an ExportSnapshot."""

from __future__ import annotations

import io
import json
import re
import zipfile
from collections.abc import Callable
from typing import Any

from src.module3_export.snapshot import EXPORT_VERSION, ExportSnapshot

RULE_FILE_EXTENSIONS = {"sigma": ".yml", "yara": ".yar"}
RULE_FENCE_LANGUAGE = {"sigma": "yaml", "yara": "yara"}
MAX_SLUG_CHARS = 60
_SLUG_CHARS = re.compile(r"[^a-z0-9]+")
_BACKTICK_RUN = re.compile(r"`+")
# Fixed timestamp keeps ZIP bytes reproducible for identical content.
ZIP_TIMESTAMP = (2026, 1, 1, 0, 0, 0)


def _cell(value: Any) -> str:
    """Markdown table cell: single line, pipes escaped."""
    return " ".join(str(value or "").split()).replace("|", "\\|")


def _fence(content: str, language: str) -> str:
    longest = max((len(m) for m in _BACKTICK_RUN.findall(content)), default=0)
    fence = "`" * max(3, longest + 1)
    return f"{fence}{language}\n{content.rstrip()}\n{fence}"


def rule_filename(rule: dict[str, Any]) -> str:
    slug = _SLUG_CHARS.sub("-", rule["title"].lower()).strip("-")[:MAX_SLUG_CHARS] or "rule"
    return f"{slug}-{rule['id'][:8]}{RULE_FILE_EXTENSIONS[rule['rule_type']]}"


def render_markdown(snapshot: ExportSnapshot) -> str:
    job = snapshot.job
    lines = [
        f"# Reporte CTI: {_cell(job['source_filename'])}",
        "",
        f"**{job['tlp']}** | Trabajo `{job['id']}` | Intento {job['attempt_count']}",
        "",
        f"- Generado: {snapshot.generated_at}",
        f"- SHA-256 del reporte: `{job['source_sha256'] or '-'}`",
        f"- LLM: {_cell(job['llm_provider']) or '-'} / {_cell(job['llm_model']) or '-'}",
        f"- Catálogo ATT&CK: {snapshot.attack_catalog_version}",
        "- Política de reglas: solo `approved`",
        "",
        f"## Técnicas MITRE ATT&CK ({len(snapshot.ttps)})",
        "",
    ]
    if snapshot.ttps:
        lines += ["| ID | Táctica | Técnica | Válido | Evidencia |", "| --- | --- | --- | --- | --- |"]
        lines += [
            f"| {_cell(t['attack_id'])} | {_cell(t['tactic'])} | {_cell(t['technique_name'])} | "
            f"{'sí' if t['is_valid_attack_id'] else 'no (excluido de reglas)'} | "
            f"{_cell(t['source_excerpt'])} |"
            for t in snapshot.ttps
        ]
    else:
        lines.append("Sin técnicas extraídas.")

    lines += ["", f"## Indicadores de compromiso ({len(snapshot.iocs)}, defanged)", ""]
    if snapshot.iocs:
        lines += ["| Tipo | Valor (defanged) |", "| --- | --- |"]
        lines += [f"| {_cell(i['ioc_type'])} | `{_cell(i['value_defanged'])}` |" for i in snapshot.iocs]
    else:
        lines.append("Sin indicadores extraídos.")

    lines += ["", f"## Reglas aprobadas ({len(snapshot.rules)})", ""]
    if not snapshot.rules:
        lines.append("No hay reglas aprobadas en este trabajo.")
    for rule in snapshot.rules:
        lines += [
            f"### {rule['rule_type'].upper()}: {_cell(rule['title'])}",
            "",
            f"- Técnicas: {', '.join(rule['source_attack_ids']) or '-'}",
            f"- Tags: {', '.join(rule['attack_tags']) or '-'}",
            "",
            _fence(rule["content"], RULE_FENCE_LANGUAGE[rule["rule_type"]]),
            "",
        ]
    return "\n".join(lines).rstrip() + "\n"


def _document(snapshot: ExportSnapshot) -> dict[str, Any]:
    return {
        "export_version": EXPORT_VERSION,
        "generated_at": snapshot.generated_at,
        "attack_catalog_version": snapshot.attack_catalog_version,
        "only_approved_rules": True,
        "job": snapshot.job,
        "ttps": snapshot.ttps,
        "iocs": snapshot.iocs,
        "rules": snapshot.rules,
    }


def render_json(snapshot: ExportSnapshot) -> bytes:
    return json.dumps(_document(snapshot), ensure_ascii=False, indent=2).encode("utf-8")


def render_zip(snapshot: ExportSnapshot) -> bytes:
    manifest = {
        "export_version": EXPORT_VERSION,
        "generated_at": snapshot.generated_at,
        "job_id": snapshot.job["id"],
        "tlp": snapshot.job["tlp"],
        "attack_catalog_version": snapshot.attack_catalog_version,
        "rules": [],
    }
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:

        def add(name: str, data: str | bytes) -> None:
            info = zipfile.ZipInfo(name, date_time=ZIP_TIMESTAMP)
            info.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(info, data)

        for rule in snapshot.rules:
            name = f"{rule['rule_type']}/{rule_filename(rule)}"
            add(name, rule["content"])
            manifest["rules"].append(
                {
                    "file": name,
                    "id": rule["id"],
                    "rule_type": rule["rule_type"],
                    "title": rule["title"],
                    "source_attack_ids": rule["source_attack_ids"],
                    "attack_tags": rule["attack_tags"],
                }
            )
        add("manifest.json", json.dumps(manifest, ensure_ascii=False, indent=2))
        add("report.md", render_markdown(snapshot))
    return buffer.getvalue()


GENERATORS: dict[str, Callable[[ExportSnapshot], bytes]] = {
    "md": lambda snapshot: render_markdown(snapshot).encode("utf-8"),
    "json": render_json,
    "zip": render_zip,
}
