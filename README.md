# Automated-CTI-to-Detection-Pipeline

Pipeline Open Source en [Python](https://docs.python.org/es/3/) asistido por IA (LLMs) para analizar reportes no estructurados de Inteligencia de Amenazas (CTI), extraer TTPs e IoCs mapeados y validados contra [MITRE ATT&CK®](https://attack.mitre.org/) y generar borradores candidatos de reglas [Sigma](https://sigmahq.io/) y [YARA](https://virustotal.github.io/yara/).

> **Estado del repositorio**: **Sprint 3 (EP-03) completado** — Módulo 2: el worker encadena Módulo 1 y Módulo 2 hasta `READY_FOR_REVIEW`. Genera reglas Sigma y YARA vía LLM solo a partir de TTPs válidos (`RULE_TTP_LINKS`), con post-proceso determinista (`id` UUID nuevo, `status: experimental`, *tags* `attack.*` recalculados; IDs inexistentes como `T9999` nunca llegan a reglas). Validación determinista con `yaml.safe_load` + `pySigma` y `yara-python` (`includes` deshabilitados), autocorrección acotada por `MAX_RULE_RETRIES` (techo 5), *linting* `overbroad:` bloqueante (la regla queda `invalid` y no se envía a autocorrección), flags `generate_sigma`/`generate_yara` persistidos y `GET /api/v1/jobs/{jobId}/rules`. Sobre Sprint 2 (Módulo 1: ingesta, IoCs, TTPs contra ATT&CK `16.1`, `GET /cti`) y Sprint 1 (Docker no-root, `127.0.0.1` + CSP, `/health`, SQLite WAL, claim atómico y `DELETE /jobs`). Siguiente: Sprint 4 (Módulo 3: revisión HITL y exportación).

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

curl -s http://127.0.0.1:8000/api/v1/jobs/{jobId}       # estado y progreso (polling)
curl -s http://127.0.0.1:8000/api/v1/jobs/{jobId}/cti   # IoCs + TTPs (409 cti-not-ready mientras extrae)

# Reglas Sigma/YARA con contenido, estado (valid/invalid), retry_count, validation_errors
# y source_ttp_ids (trazabilidad inversa: linked_rule_ids en /cti). Filtros opcionales.
curl -s "http://127.0.0.1:8000/api/v1/jobs/{jobId}/rules?rule_type=sigma&status=valid"
```

Los avisos con prefijo `overbroad:` en `validation_errors` marcan reglas demasiado amplias (por ejemplo, solo `Image|endswith: powershell.exe` o condición YARA `true`): quedan `invalid` hasta que un analista las acote.

Con Docker (imagen no-root `appuser`, cuotas CPU/RAM, volúmenes híbridos):

```bash
cp .env.example .env
docker compose -f docker/docker-compose.yml up --build
curl -s http://127.0.0.1:8000/api/v1/health
```

Dependencias de Módulo 1/2 (parsers CTI, `iocsearcher`/`ioc-fanger`, `pySigma`, `yara-python`) van en el extra `[pipeline]` y se instalan en la imagen Docker (`pip install ".[pipeline]"`).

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
