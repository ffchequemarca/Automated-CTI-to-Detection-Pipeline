# Automated-CTI-to-Detection-Pipeline

Pipeline Open Source en [Python](https://docs.python.org/es/3/) asistido por IA (LLMs) para analizar reportes no estructurados de Inteligencia de Amenazas (CTI), extraer TTPs e IoCs mapeados y validados contra [MITRE ATT&CK®](https://attack.mitre.org/) y generar borradores candidatos de reglas [Sigma](https://sigmahq.io/) y [YARA](https://virustotal.github.io/yara/).

> **Estado del repositorio**: **Sprint 7 (v1.1 Polish) completado**. Un reporte ya analizado con el mismo SHA-256, modelo, banderas y catálogo se reutiliza desde SQLite (`cache_hit: true`) sin volver a llamar al LLM (`LLM_CACHE_ENABLED`, por defecto `true`). La UI añade el tema claro del prototipo invertido, con el conmutador «Tema claro» / «Tema oscuro» en la cabecera. Se apoya en el Sprint 6 (SSE), el Sprint 5 (CLI y HTML/PDF) y el MVP v1.0.

> **Política de seguridad (*Human-in-the-Loop*)**: Las reglas Sigma y YARA generadas por este pipeline son **artefactos candidatos** validados sintácticamente que requieren revisión, afinamiento (*tuning*) y aprobación explícita de un analista antes de desplegarse en entornos SIEM o EDR productivos.

## Arranque rápido

```bash
cp .env.example .env   # completa NVIDIA_API_KEY
python -m venv .venv && source .venv/bin/activate
pip install -e ".[pipeline,dev]"
pytest
python -m src           # escucha en 127.0.0.1:8000
```

El catálogo ATT&CK fijado (`ATTACK_CATALOG_VERSION=enterprise-attack-16.1`) debe existir en `$DATA_DIR/catalogs/enterprise-attack-16.1.json` (bundle STIX 2.1 oficial; ver *runbook* en Doc D §4.2). Con Docker, cópialo al volumen `cti_catalogs` (por ejemplo `docker cp enterprise-attack-16.1.json cti-detection-pipeline:/data/catalogs/`).

Analizar un reporte (Módulos 1 y 2) y consultar resultados:

```bash
# Archivo (.txt, .md, .html, .pdf; máx. 20 MB). TLP:AMBER/RED con LLM externo exige confirm_external_llm=true.
# generate_sigma / generate_yara (por defecto true) eligen qué reglas generar.
curl -s -F "file=@Docs/evaluation_corpus/09_cisa_defanged_iocs_noise.txt" -F "tlp=TLP:CLEAR" \
  -F "generate_yara=false" \
  http://127.0.0.1:8000/api/v1/jobs            # 202 + Location: /api/v1/jobs/{jobId}

# O texto pegado
curl -s -F "raw_text=Beacon to 5.199.168[.]24 [T1105]" http://127.0.0.1:8000/api/v1/jobs

curl -s http://127.0.0.1:8000/api/v1/jobs/{jobId}       # estado, progreso y cache_hit
curl -N http://127.0.0.1:8000/api/v1/jobs/{jobId}/events # SSE: stage_update, review_ready, export_ready, job_error
curl -s http://127.0.0.1:8000/api/v1/jobs/{jobId}/cti   # IoCs + TTPs (409 cti-not-ready mientras extrae)

# Reglas Sigma/YARA con contenido, estado (valid/invalid), retry_count, validation_errors
# y source_ttp_ids (trazabilidad inversa: linked_rule_ids en /cti). Filtros opcionales.
curl -s "http://127.0.0.1:8000/api/v1/jobs/{jobId}/rules?rule_type=sigma&status=valid"
```

Los avisos con prefijo `overbroad:` en `validation_errors` marcan reglas demasiado amplias (por ejemplo, solo `Image|endswith: powershell.exe` o condición YARA `true`): quedan `invalid` hasta que un analista las acote.

### Interfaz web local (Módulo 3)

Abre <http://127.0.0.1:8000/> tras `python -m src`. Encontrarás estas pantallas:

* **P1**: subida de reportes y el historial paginado (20 por página, con filtro por estado, Retry y borrado).
* **P2**: monitor de progreso. Mientras el trabajo no es terminal, `EventSource` escucha `GET /api/v1/jobs/{jobId}/events` y HTMX vuelve a pintar el fragmento. El centro de exportación usa el mismo flujo.
* **P3**: explorador CTI, con IoCs defanged y la evidencia de cada TTP.
* **P4**: estudio HITL, el editor de reglas con Revalidar, Aprobar, Rechazar y Draft.
* **P5**: centro de exportación.

Con `LLM_MODE=external`, un reporte `TLP:AMBER`/`TLP:RED` pide confirmación explícita en un modal antes de enviarse.

### Revisión HITL, reintento y exportación (API)

```bash
# Historial paginado (limit ≤ 100) con filtro opcional por estado
curl -s "http://127.0.0.1:8000/api/v1/jobs?limit=20&offset=0&status=READY_FOR_REVIEW"

# Reintentar un job FAILED o INTERRUPTED (202; el intento previo queda en job_attempts)
curl -s -X POST http://127.0.0.1:8000/api/v1/jobs/{jobId}/retry

# Editar una regla: sin "status" solo revalida; con status approved|rejected|draft cambia su estado.
# Aprobar una regla inválida devuelve 422 invalid-rule-syntax; durante EXPORTING, 409 job-exporting-locked.
curl -s -X PATCH -H "Content-Type: application/json" \
  -d '{"content": "<regla editada>", "status": "approved"}' \
  http://127.0.0.1:8000/api/v1/jobs/{jobId}/rules/{ruleId}

# Exportar solo reglas aprobadas (md | json | zip; html | pdf si ENABLE_PDF_EXPORT=true)
curl -s -X POST -H "Content-Type: application/json" \
  -d '{"format": "zip", "only_approved_rules": true}' \
  http://127.0.0.1:8000/api/v1/jobs/{jobId}/exports          # 202; job → EXPORTING
curl -s http://127.0.0.1:8000/api/v1/jobs/{jobId}/exports     # status QUEUED|PROCESSING|READY|FAILED + download_url
curl -s -OJ http://127.0.0.1:8000/api/v1/jobs/{jobId}/exports/{exportId}/download
```

Con 0 reglas aprobadas la exportación se permite: incluye solo la CTI (IoCs defanged y TTPs), y la UI lo advierte. Con `ENABLE_PDF_EXPORT=false` (el default del proceso local) `html` y `pdf` responden `409 unsupported-format` y la UI los deja en "Próximamente (v1.1)". La imagen Docker lo deja en `true`.

### CLI desatendida (CI/CD)

`python -m src` sin argumentos sigue levantando la API. `run` procesa un reporte con el LLM configurado en el entorno y escribe la salida en un directorio propio (su SQLite queda en `DIR/.cti`, no en `DATA_DIR`):

```bash
python -m src run --input Docs/evaluation_corpus/09_cisa_defanged_iocs_noise.txt --output-dir ./out
# ./out/cti.json          trabajo + TTPs + IoCs defanged
# ./out/rules/*.{yml,yar} solo reglas en estado valid (la aprobación HITL sigue en la UI)
# ./out/report.md
```

Stdout es una línea JSON (`status`, `job_id`, `output_dir`, conteos). Código `0` si el pipeline llega a revisión, `1` si falla la entrada, el TLP o el pipeline (el error va en JSON por stderr, sin el texto del reporte) y `2` si faltan argumentos. Un reporte `TLP:AMBER` o `TLP:RED` con LLM externo exige `--confirm-external-llm`.

### Evaluación de KPIs con el corpus

`pytest tests/test_corpus_kpis.py` valida en CI, con un LLM simulado, los KPIs que no dependen del modelo: validez de reglas ≥ 95 %, ningún ID inexistente en reglas, sin reglas para el brief estratégico y exportación ZIP íntegra. Para medir el LLM real (P/R/F1 de TTPs e IoCs frente a `goldens.json`):

```bash
# Requiere NVIDIA_API_KEY y el catálogo ATT&CK; usa un DATA_DIR temporal.
scripts/evaluate_corpus.py --reports 01,07,09 --output kpis.json
# Los reportes TLP:AMBER/RED con LLM externo se omiten salvo --confirm-external-llm
```

Con Docker (imagen no-root `appuser`, cuotas CPU/RAM, volúmenes híbridos):

```bash
cp .env.example .env
docker compose -f docker/docker-compose.yml up --build
curl -s http://127.0.0.1:8000/api/v1/health
```

Dependencias de Módulo 1/2 (parsers CTI, `iocsearcher`/`ioc-fanger`, `pySigma`, `yara-python`) van en el extra `[pipeline]`. WeasyPrint va en el extra `[pdf]` y la imagen lo instala junto con Pango/Cairo (`pip install ".[pipeline,pdf]"`, `ENABLE_PDF_EXPORT=true`).

## Documentación del Proyecto

| Artefacto | Descripción |
| :--- | :--- |
| [A — Documento de Visión y Alcance (Project Charter)](Docs/A%20-%20Documento%20de%20Visi%C3%B3n%20y%20Alcance%20(Project%20Charter).md) | Visión, problema, KPIs con corpus de referencia, alcance v1.0 vs v1.1 y hoja de ruta. |
| [B — Especificación de Requisitos de Software (SRS)](Docs/B%20-%20Especificaci%C3%B3n%20de%20Requisitos%20de%20Software%20(SRS).md) | Requisitos funcionales (`RF-001`–`RF-017`), no funcionales (`RNF-001`–`RNF-010`), stack y límites operativos. |
| [C — Análisis de Riesgos y Modelado de Amenazas](Docs/C%20-%20An%C3%A1lisis%20de%20Riesgos%20y%20Modelado%20de%20Amenazas.md) | Análisis STRIDE, vectores críticos (`RSK-01`–`RSK-09`), headers HTTP/CSP, retención TLP y controles. |
| [D — Documento de Arquitectura y Diseño del Sistema](Docs/D%20-%20Documento%20de%20Arquitectura%20y%20Dise%C3%B1o%20del%20Sistema.md) | Vista de contenedores [Docker](https://docs.docker.com/) (C4), SQLite WAL + Volúmenes, SQL de claim de *workers* y `ADR-001`–`ADR-007`. |
| [E — Contratos de API](Docs/E%20-%20Contratos%20de%20API.md) | Guía de endpoints, tabla de `409 Conflict`, transiciones `RuleStatus`, SSE tipado y máquina de estados. |
| [OpenAPI 3.0.3 (`Docs/openapi.yaml`)](Docs/openapi.yaml) | Especificación formal [OpenAPI 3.0.3](https://spec.openapis.org/oas/v3.0.3.html) (**v1.2.1**) versionada como fuente de verdad. |
| [F — Wireframes y Diseño de UI/UX](Docs/F%20-%20Wireframes%20y%20Dise%C3%B1o%20de%20UI%20UX.md) | Wireframes de la interfaz web local (`127.0.0.1`), flujo HITL, paginación y trazabilidad API. |
| [G — Backlog de Tareas e Historias de Usuario](Docs/G%20-%20Backlog%20de%20Tareas%20e%20Historias%20de%20Usuario.md) | Priorización MoSCoW, vertical slice MVP v1.0 (Sprints 1–4), v1.1 (Sprints 5–7: Core / Realtime / Polish), BDD y DoD. |
| [Corpus de Evaluación (`Docs/evaluation_corpus/`)](Docs/evaluation_corpus/README.md) | Corpus **v2.0.0**: advisories CISA públicos + fixtures de borde, `goldens.json` y `provenance.json` para validar KPIs de forma reproducible. |

## Gobernanza y Licencia

* **Seguridad**: Consulta [SECURITY.md](SECURITY.md).
* **Contribuciones**: Consulta [CONTRIBUTING.md](CONTRIBUTING.md).
* **Licencia**: Distribuido bajo licencia **MIT** ([LICENSE](LICENSE)).
