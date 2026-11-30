"""Markdown / JSON / ZIP (RF-013A) and isolated HTML / PDF (RF-013B) generators."""

from __future__ import annotations

import html
import io
import json
import re
import zipfile
from collections.abc import Callable
from typing import Any, NoReturn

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


def _esc(value: Any) -> str:
    """Escape report-derived text so it cannot become a tag, attribute or URL."""
    return html.escape(str(value if value is not None else ""), quote=True)


def blocked_url_fetcher(url: str, *_args: object, **_kwargs: object) -> NoReturn:
    """Refuse every URL. WeasyPrint must not open the network or the filesystem."""
    scheme = url.split(":", 1)[0] if ":" in url else "relative"
    if len(scheme) > 16 or "/" in scheme or " " in scheme:
        scheme = "url"
    raise ValueError(f"Recurso externo bloqueado ({scheme}).")


def render_html(snapshot: ExportSnapshot) -> str:
    """Styled report. Every value that came from the job is escaped."""
    job = snapshot.job
    ttp_rows = "\n".join(
        "<tr><td>{attack}</td><td>{tactic}</td><td>{name}</td><td>{valid}</td><td>{excerpt}</td></tr>".format(
            attack=_esc(ttp["attack_id"]),
            tactic=_esc(ttp["tactic"]),
            name=_esc(ttp["technique_name"]),
            valid="sí" if ttp["is_valid_attack_id"] else "no (excluido de reglas)",
            excerpt=_esc(ttp["source_excerpt"]),
        )
        for ttp in snapshot.ttps
    ) or "<tr><td colspan=\"5\">Sin técnicas extraídas.</td></tr>"
    ioc_rows = "\n".join(
        "<tr><td>{kind}</td><td><code>{value}</code></td></tr>".format(
            kind=_esc(ioc["ioc_type"]), value=_esc(ioc["value_defanged"])
        )
        for ioc in snapshot.iocs
    ) or "<tr><td colspan=\"2\">Sin indicadores extraídos.</td></tr>"
    rule_blocks = "\n".join(
        "<section><h3>{kind}: {title}</h3><p>Técnicas: {ids}</p><pre>{content}</pre></section>".format(
            kind=_esc(rule["rule_type"]).upper(),
            title=_esc(rule["title"]),
            ids=_esc(", ".join(rule["source_attack_ids"]) or "-"),
            content=_esc(rule["content"]),
        )
        for rule in snapshot.rules
    ) or "<p>No hay reglas aprobadas en este trabajo.</p>"
    return f"""<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="utf-8">
<title>Reporte CTI: {_esc(job["source_filename"])}</title>
<style>
  body {{ font: 15px Georgia, serif; color: #2b2118; background: #f7f3e3; margin: 2rem; }}
  h1, h2, h3 {{ font-weight: 600; }}
  table {{ border-collapse: collapse; width: 100%; }}
  td, th {{ border: 1px solid #a8763e; padding: 0.35rem 0.5rem; text-align: left; vertical-align: top; }}
  pre {{ white-space: pre-wrap; font-family: ui-monospace, monospace; }}
  code {{ font-family: ui-monospace, monospace; }}
</style>
</head>
<body>
<h1>Reporte CTI: {_esc(job["source_filename"])}</h1>
<p><strong>{_esc(job["tlp"])}</strong> · Trabajo <code>{_esc(job["id"])}</code> · Intento {_esc(job["attempt_count"])}</p>
<ul>
  <li>Generado: {_esc(snapshot.generated_at)}</li>
  <li>SHA-256 del reporte: <code>{_esc(job["source_sha256"] or "-")}</code></li>
  <li>LLM: {_esc(job["llm_provider"] or "-")} / {_esc(job["llm_model"] or "-")}</li>
  <li>Catálogo ATT&amp;CK: {_esc(snapshot.attack_catalog_version)}</li>
  <li>Política de reglas: solo approved</li>
</ul>
<h2>Técnicas MITRE ATT&amp;CK ({len(snapshot.ttps)})</h2>
<table>
<thead><tr><th>ID</th><th>Táctica</th><th>Técnica</th><th>Válido</th><th>Evidencia</th></tr></thead>
<tbody>
{ttp_rows}
</tbody>
</table>
<h2>Indicadores de compromiso ({len(snapshot.iocs)}, defanged)</h2>
<table>
<thead><tr><th>Tipo</th><th>Valor (defanged)</th></tr></thead>
<tbody>
{ioc_rows}
</tbody>
</table>
<h2>Reglas aprobadas ({len(snapshot.rules)})</h2>
{rule_blocks}
</body>
</html>
"""


def render_pdf(snapshot: ExportSnapshot) -> bytes:
    """Render the escaped HTML with WeasyPrint. The URL fetcher never touches the network."""
    try:
        from weasyprint import HTML
    except ImportError as exc:
        raise RuntimeError("WeasyPrint no está instalado.") from exc
    document = HTML(string=render_html(snapshot), url_fetcher=blocked_url_fetcher)
    return bytes(document.write_pdf())


GENERATORS: dict[str, Callable[[ExportSnapshot], bytes]] = {
    "md": lambda snapshot: render_markdown(snapshot).encode("utf-8"),
    "json": render_json,
    "zip": render_zip,
    "html": lambda snapshot: render_html(snapshot).encode("utf-8"),
    "pdf": render_pdf,
}
