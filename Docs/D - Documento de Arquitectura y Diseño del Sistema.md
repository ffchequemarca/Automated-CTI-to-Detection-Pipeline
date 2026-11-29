# Documento de Arquitectura y Diseño del Sistema

## Pipeline Automatizado de CTI a Reglas de Detección

| Campo | Detalle |
| :--- | :--- |
| **Nombre del Proyecto** | Pipeline Automatizado de CTI a Reglas de Detección (*Automated-CTI-to-Detection-Pipeline*) |
| **Documento** | D — Documento de Arquitectura y Diseño del Sistema |
| **Estándares y Referencias** | [Modelo C4](https://c4model.com/diagrams), [Docker](https://docs.docker.com/), [Docker Volumes](https://docs.docker.com/engine/storage/volumes/), [SQLite](https://www.sqlite.org/docs.html), [FastAPI](https://fastapi.tiangolo.com/es/) |
| **Documentos Padre** | `A` (Charter v1.2), `B` (SRS v1.2), `C` (Amenazas v1.2) |
| **Licencia** | MIT License (2026) |
| **Autor / Mantenedor Principal** | Fernan Fortich |
| **Versión del Documento** | 1.3 |
| **Fecha de Actualización** | 25 de noviembre de 2026 |
| **Estado** | Freeze documental tras QA Técnico v4.0 |

## 1. Propósito y Principios Arquitectónicos

Este documento define la vista de contenedores, componentes internos, persistencia híbrida ([SQLite](https://www.sqlite.org/docs.html) WAL + [Volúmenes Docker](https://docs.docker.com/engine/storage/volumes/)), concurrencia de *background workers* y decisiones arquitectónicas (`ADR-001`–`ADR-007`) del sistema, garantizando alineación 1:1 con [`Docs/openapi.yaml`](openapi.yaml) (`v1.2.1`).

## 2. Vista de Contenedores (Docker — Estilo C4)

```mermaid
flowchart TB
    Analyst["Analista / Ingeniero de Detección\n(Navegador Local 127.0.0.1)"]

    subgraph DockerHost["Host Docker (Linux / macOS / Windows)"]
        subgraph AppContainer["Contenedor Principal: cti-detection-pipeline (appuser, no-root)"]
            WebApp["Módulo 3: FastAPI + Uvicorn + HTMX\n(127.0.0.1, CSP + Host Allowlist, ADR-007)"]
            WorkerPool["Background Workers Pool (MAX_WORKERS=2)\n(Claim SQL Atómico + Lease Timeout 300s)"]
            Mod1Tools["Módulo 1: pypdf, bs4, markdown-it-py,\niocsearcher, ioc-fanger, ATT&CK 16.1"]
            Mod2Tools["Módulo 2: PyYAML (safe_load),\npySigma y yara-python"]
            DocConv["Módulo 3 Export: MD/JSON/ZIP (v1.0)\n+ WeasyPrint sin red (v1.1)"]
        end

        subgraph Volumes["Volúmenes Persistentes Docker"]
            VolDB[("cti_db\n/data/db/pipeline.sqlite (WAL)")]
            VolArtifacts[("cti_artifacts\n/data/uploads, /data/rules, /data/exports")]
            VolCatalogs[("cti_catalogs\n/data/catalogs (enterprise-attack-16.1)")]
        end
    end

    LLM["Proveedor LLM\n(API Externa HTTPS + Gate TLP o Local)"]

    Analyst <-->|"Solo 127.0.0.1"| WebApp
    WebApp <-->|"BEGIN IMMEDIATE"| VolDB
    WebApp -->|"Uploads UUID / Descargas / Purge"| VolArtifacts
    WorkerPool <-->|"Claim / Progreso / Purge"| VolDB
    WorkerPool <-->|"Reglas y Artefactos"| VolArtifacts
    WorkerPool --> Mod1Tools
    WorkerPool --> Mod2Tools
    WorkerPool --> DocConv
    Mod1Tools --> VolCatalogs
    WorkerPool <-->|"Prompts Delimitados"| LLM
```

## 3. Estructura Lógica del Repositorio

```text
Automated-CTI-to-Detection-Pipeline/
├── Docs/                        # A–G v1.3, openapi.yaml v1.2.1 y evaluation_corpus/
├── SECURITY.md                  # Política de reporte de vulnerabilidades
├── CONTRIBUTING.md              # Guía de contribución y reglas SAST
├── docker/
│   ├── Dockerfile               # Imagen multietapa no-root (v1.0 sin WeasyPrint; v1.1 con WeasyPrint)
│   └── docker-compose.yml       # Volúmenes, cuotas y enlace 127.0.0.1
├── src/
│   ├── core/                    # Config, límites, logging sin CTI, headers CSP/Host
│   ├── persistence/             # SQLite WAL, migraciones, CASCADE y purga de volúmenes
│   ├── workers/                 # Claim atómico SQLite, leases y recuperación INTERRUPTED
│   ├── llm/                     # Adaptadores LLM (local / API externa) y caché (v1.1)
│   ├── module1_cti/             # Parsers, chunking 3000/300, IoCs, TTPs y ATT&CK 16.1
│   ├── module2_rules/           # Generadores Sigma/YARA, pySigma, yara-python, auto-fix
│   ├── module3_export/          # snapshot (reglas approved + CTI defanged), generadores MD/JSON/ZIP y run_export (v1.0); WeasyPrint aislado (v1.1)
│   ├── web/                     # FastAPI (routes/ API) + ui/ (Jinja2, HTMX 2.0.11 local, app.css/app.js) — Pantallas 1–5
│   └── cli/                     # CLI desatendida (v1.1 / HU-12)
└── tests/                       # Unit, integración, seguridad y evaluación corpus
```

## 4. Arquitectura de Persistencia Híbrida (SQLite + Volúmenes)

### 4.1 Modelo Relacional SQLite (Alineado 1:1 con `Docs/openapi.yaml` — `QA-17`, `QA-18`, `QA-19`)

Configuración obligatoria al abrir conexión [`sqlite3`](https://docs.python.org/3/library/sqlite3.html): `PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000;`.

* **Consistencia `file_path` <-> API `content` (`QA-17`)**: `DETECTION_RULES.file_path` almacena la ruta relativa en `cti_artifacts` (`/data/rules/<job_id>/<rule_id>.yml|.yar`) como fuente de verdad del archivo; la API lee `file_path` y lo expone en el campo `DetectionRule.content` (y al recibir `PATCH`, escribe atómicamente en `file_path` tras validar). `validation_errors_json` y `attack_tags_json` almacenan arreglos JSON serializados que se deserializan como `string[]` en la API.
* **Integridad referencial y borrado en cascada (`QA-18`)**: Todas las claves foráneas hacia `JOBS.id` (`EXTRACTED_IOCS`, `EXTRACTED_TTPS`, `DETECTION_RULES`, `EXPORT_ARTIFACTS`, `JOB_ATTEMPTS`) y las claves de `RULE_TTP_LINKS` (PK compuesta `(rule_id, ttp_id)`) se declaran con **`ON DELETE CASCADE`**. Al ejecutar `DELETE /api/v1/jobs/{jobId}` (`RF-017`) o la purga diaria por `DATA_RETENTION_DAYS=30`, el servicio borra el registro en `JOBS` (eliminando todas las filas dependientes en cascada) y elimina los directorios/archivos físicos del `job_id` en `/data/uploads`, `/data/rules` y `/data/exports`.
* **Flags de generación (`RF-006`, `RF-007`)**: `JOBS.generate_sigma` y `JOBS.generate_yara` (`INTEGER NOT NULL DEFAULT 1`, booleanos SQLite) persisten los campos homónimos de `POST /api/v1/jobs`; el Módulo 2 solo invoca al LLM para los tipos de regla habilitados (con ambos en `false`, el trabajo pasa a `READY_FOR_REVIEW` sin reglas). Las bases creadas antes de estas columnas se migran al abrir la conexión de forma idempotente (`PRAGMA table_info(jobs)` y `ALTER TABLE jobs ADD COLUMN` solo para las columnas ausentes).

```mermaid
erDiagram
    JOBS ||--o{ JOB_ATTEMPTS : registra
    JOBS ||--o{ EXTRACTED_IOCS : contiene
    JOBS ||--o{ EXTRACTED_TTPS : identifica
    JOBS ||--o{ DETECTION_RULES : genera
    JOBS ||--o{ EXPORT_ARTIFACTS : produce
    DETECTION_RULES ||--o{ RULE_TTP_LINKS : vincula
    EXTRACTED_TTPS ||--o{ RULE_TTP_LINKS : origina

    JOBS {
        string id PK
        string status
        string current_stage
        integer progress_pct
        string source_filename
        string source_sha256
        string source_path
        string tlp
        string llm_provider
        string llm_model
        boolean generate_sigma
        boolean generate_yara
        boolean cache_hit
        integer attempt_count
        string worker_id
        datetime leased_at
        datetime created_at
        datetime updated_at
        string error_message
    }

    JOB_ATTEMPTS {
        string id PK
        string job_id FK
        integer attempt_number
        string final_status
        string error_message
        datetime started_at
        datetime finished_at
    }

    EXTRACTED_IOCS {
        string id PK
        string job_id FK
        string ioc_type
        string value_raw
        string value_defanged
        string source_excerpt
    }

    EXTRACTED_TTPS {
        string id PK
        string job_id FK
        string attack_id
        string tactic
        string technique_name
        boolean is_valid_attack_id
        string source_excerpt
    }

    DETECTION_RULES {
        string id PK
        string job_id FK
        string rule_type
        string title
        string status
        string file_path
        string attack_tags_json
        string validation_errors_json
        integer retry_count
        datetime updated_at
    }

    RULE_TTP_LINKS {
        string rule_id PK,FK
        string ttp_id PK,FK
    }

    EXPORT_ARTIFACTS {
        string id PK
        string job_id FK
        string format
        string status
        string file_path
        string worker_id
        datetime leased_at
        string error_message
        datetime created_at
    }
```

### 4.2 Volúmenes Docker y Runbook de Actualización ATT&CK (`QA-22`, `QA-51`)

| Volumen | Ruta | Contenido | Retención / Gestión |
| :--- | :--- | :--- | :--- |
| **`cti_db`** | `/data/db/` | `pipeline.sqlite` + `-wal`/`-shm` | Purga por `ON DELETE CASCADE` (`RF-017`). |
| **`cti_artifacts`** | `/data/uploads`, `/data/rules`, `/data/exports` | Uploads UUID, reglas `.yml`/`.yar`, exportaciones | Purga automática *in-process* (`retention_purge_loop` en el `lifespan` de FastAPI al arranque y cada `24 h` vía `asyncio.sleep(86400)`, sin `cron` ni `APScheduler` — `QA-51`) tras `DATA_RETENTION_DAYS=30` + borrado manual `DELETE /jobs/{jobId}`. |
| **`cti_catalogs`** | `/data/catalogs/` | `enterprise-attack-16.1.json` (STIX 2.1) | Fijado por `ATTACK_CATALOG_VERSION=enterprise-attack-16.1`. |

**Runbook de actualización del catálogo ATT&CK (`RNF-010`)**:
1. Descargar el *bundle* oficial STIX 2.1 de [MITRE ATT&CK®](https://attack.mitre.org/) y verificar su hash SHA-256.
2. Colocar el archivo versionado en el volumen `cti_catalogs` (`/data/catalogs/enterprise-attack-<ver>.json`).
3. Actualizar `ATTACK_CATALOG_VERSION` en `.env` / `docker-compose.yml` y reiniciar el contenedor.
4. Confirmar el nuevo valor en `GET /api/v1/health` (`attack_catalog_version`).

## 5. *Background Workers*, Claim Atómico y Concurrencia (`QA-19`, `QA-20`, `QA-31`, `QA-36`, `QA-40`)

### 5.1 SQL Canónico de Claim Atómico y Recuperación de Leases

Para impedir doble procesamiento entre *workers* (`MAX_WORKERS=2`), cada *worker* adquiere el siguiente trabajo mediante una transacción corta `BEGIN IMMEDIATE`:

```sql
BEGIN IMMEDIATE;

UPDATE jobs
SET status = 'INGESTING',
    current_stage = 'module1_ingestion',
    worker_id = :worker_id,
    leased_at = CURRENT_TIMESTAMP,
    updated_at = CURRENT_TIMESTAMP
WHERE id = (
    SELECT id FROM jobs
    WHERE status = 'QUEUED'
    ORDER BY created_at ASC
    LIMIT 1
)
RETURNING *;

COMMIT;
```

Para los artefactos de exportación (`QA-49`), el *worker* reclama tareas desde `EXPORT_ARTIFACTS` mediante un *claim* independiente del de análisis:

```sql
BEGIN IMMEDIATE;

UPDATE export_artifacts
SET status = 'PROCESSING',
    worker_id = :worker_id,
    leased_at = CURRENT_TIMESTAMP
WHERE id = (
    SELECT id FROM export_artifacts
    WHERE status = 'QUEUED'
    ORDER BY created_at ASC
    LIMIT 1
)
RETURNING *;

COMMIT;
```

* **Bucle único de *worker* (análisis + exportación)**: Cada uno de los `MAX_WORKERS` *workers* del `WorkerManager` intenta primero `claim_next_job`, que ejecuta Módulos 1 y 2 hasta `READY_FOR_REVIEW`. Si no hay trabajos `QUEUED`, prueba `claim_next_export` y ejecuta `run_export`. Esa función genera el artefacto a partir de una instantánea (solo reglas `approved`, CTI defanged), lo publica con escritura atómica y después llama a `restore_job_after_export` (`src/persistence/exports.py`). Esta deja el trabajo en `COMPLETED` si hay algún artefacto `READY`; si no, en `READY_FOR_REVIEW`. Un *worker* que pierde el *lease* recibe `INTERRUPTED` y no publica archivo.
* **Recuperación ante cierre abrupto o *lease* expirado (`QA-50`)**: Al iniciar el contenedor (y periódicamente cada `60 s`):
  * **Etapas de análisis (`INGESTING`, `EXTRACTING_CTI`, `GENERATING_RULES`, `VALIDATING_RULES`)**: Si `leased_at` supera `WORKER_LEASE_TIMEOUT_SEC` (`300 s`) o el `worker_id` ya no está activo, el trabajo pasa a `INTERRUPTED` y se registra en `JOB_ATTEMPTS`.
  * **Etapa de exportación (`EXPORTING`) — Recuperación *export-only***: Si un artefacto en `PROCESSING` supera el *lease* o el contenedor se reinicia, se marca únicamente el registro afectado de `EXPORT_ARTIFACTS` como `FAILED` y se restaura `JOBS.status` a `READY_FOR_REVIEW` (o `COMPLETED` si existe otro artefacto `READY`), **sin** pasar el trabajo a `INTERRUPTED` ni borrar los resultados de Módulo 1/2 ni las reglas aprobadas en HITL.
* **Ciclo de reintento (`RF-016`, `QA-31`)**: `POST /jobs/{jobId}/retry` ejecuta una transacción `BEGIN IMMEDIATE` que: (1) archiva el intento fallido en `JOB_ATTEMPTS`, (2) elimina filas parciales previas de `EXTRACTED_IOCS`, `EXTRACTED_TTPS`, `DETECTION_RULES` y `RULE_TTP_LINKS` (conservando el archivo UUID en `/data/uploads`), (3) incrementa `attempt_count` y fija `status='QUEUED'`.

### 5.2 Mapa Canónico `JobStatus` <-> `PipelineStage` y Bloqueos de Concurrencia (`QA-20`, `QA-36`, `QA-40`)

La UI renderiza su estado principal a partir de `JobStatus`, mientras `PipelineStage` agrupa la fase operativa:

| `JobStatus` | `PipelineStage` | `progress_pct` típico | Reglas de Concurrencia |
| :--- | :--- | :---: | :--- |
| `QUEUED` | `queue` | `0` | No admite `/cti`, `/rules PATCH` ni `/exports` (`409`). |
| `INGESTING` / `EXTRACTING_CTI` | `module1_ingestion` / `module1_extraction` | `15` / `35` | `DELETE /jobs` bloqueado (`409 job-active`). |
| `GENERATING_RULES` / `VALIDATING_RULES` | `module2_generation` / `module2_validation` | `60` / `80` | `DELETE /jobs` bloqueado (`409 job-active`). |
| `READY_FOR_REVIEW` | `module3_review` | `90` | Admite `PATCH /rules`, `POST /exports` y `DELETE /jobs`. |
| `EXPORTING` | `module3_export` | `95` | **Bloquea** `PATCH /rules` (`409 job-exporting-locked`), 2.º `POST /exports` (`409 export-in-progress`) y `DELETE /jobs` (`409 job-active`). |
| `COMPLETED` | `module3_export` | `100` | Admite nuevas exportaciones secuenciales (`COMPLETED -> EXPORTING -> COMPLETED`), `PATCH /rules` y `DELETE /jobs`. |
| `FAILED` / `INTERRUPTED` | Etapa del fallo | Último | Admite `POST /retry` (`RF-016`) y `DELETE /jobs` (`RF-017`). |

## 6. Decisiones Arquitectónicas Clave (`ADR-001`–`ADR-007`)

| ID | Decisión | Justificación |
| :--- | :--- | :--- |
| **ADR-001** | Contenedor único autocontenido (`RNF-006`) | Portabilidad inmediata; `WeasyPrint` se agrega en v1.1 (`QA-33`) para mantener mínima la imagen v1.0. |
| **ADR-002** | Persistencia híbrida SQLite WAL + Volúmenes + `ON DELETE CASCADE` | Durabilidad, concurrencia controlada y purga limpia (`RF-017`). |
| **ADR-003** | *Background workers* sobre SQLite (`BEGIN IMMEDIATE` + lease `300s`) | Evita Redis/Celery y previene doble claim (`QA-19`). |
| **ADR-004** | Abstracción de LLM + `llm_mode` en `/health` + gate TLP | Privacidad verificable para reportes `TLP:AMBER`/`RED` (`QA-21`). |
| **ADR-005** | Enlace `127.0.0.1`, allowlist `Host`/`Origin`, headers CSP y no-root | Defensa en profundidad (`RNF-007`, `Doc C §4.3`). |
| **ADR-006** | Stack concreto 100 % Python sin CDNs: [FastAPI](https://fastapi.tiangolo.com/es/), Uvicorn, Jinja2, [HTMX](https://htmx.org/docs/), `pypdf`, `beautifulsoup4`, `markdown-it-py`, [`iocsearcher`](https://github.com/malicialab/iocsearcher) (MIT) / [`ioc-fanger`](https://github.com/ioc-fang/ioc-fanger) (MIT), `PyYAML`, [pySigma](https://github.com/SigmaHQ/pySigma), `yara-python` y [WeasyPrint](https://doc.courtbouillon.org/weasyprint/stable/) (v1.1). | Elimina shell externa en parsers/conversores (`RSK-02`) y garantiza 100 % compatibilidad de licencias con MIT (reemplazando `iocextract` GPL-2.0 — `QA-52`). |
| **ADR-007** | **Ausencia de autenticación en GUI local** (`security: []` en OpenAPI — `QA-43`) | Aceptable para despliegue *single-user* en `127.0.0.1` bajo confianza en el usuario autenticado del host; si se habilita red compartida en futuras versiones deberá añadirse authN + TLS. |

### Inventario Completo de Compatibilidad de Licencias (`ADR-006` — `QA-52`)

| Dependencia | Licencia | Compatible con MIT | Fase |
| :--- | :--- | :---: | :---: |
| `fastapi`, `beautifulsoup4`, `markdown-it-py`, `PyYAML`, [`iocsearcher`](https://github.com/malicialab/iocsearcher), [`ioc-fanger`](https://github.com/ioc-fang/ioc-fanger) | MIT | Sí | v1.0 |
| `uvicorn`, `jinja2`, `pypdf` | BSD-3-Clause | Sí | v1.0 |
| `htmx` 2.0.11 (vendorizado en `src/web/ui/static/js/htmx.min.js`, licencia en `htmx.LICENSE.txt`; sin CDN) | 0BSD | Sí | v1.0 |
| `yara-python` | Apache-2.0 | Sí | v1.0 |
| `pySigma` | LGPL-2.1 (dependencia externa dinámica) | Sí | v1.0 |
| `WeasyPrint` | BSD-3-Clause | Sí | v1.1 |

## 7. Control de Versiones del Documento

| Versión | Fecha | Autor | Descripción del Cambio |
| :--- | :--- | :--- | :--- |
| 1.0 | 2026-11-25 | Fernan Fortich | Creación inicial de Arquitectura y Diseño. |
| 1.1 | 2026-11-25 | Fernan Fortich | Armonización QA v1.0 (`EXPORTING`, `RULE_TTP_LINKS`, `ADR-006`). |
| 1.2 | 2026-11-25 | Fernan Fortich | Armonización QA v2.0 (`QA-17`..`QA-22`, `QA-27`, `QA-31`, `QA-33`, `QA-36`, `QA-40`, `QA-43`): ER alineado 1:1 con OpenAPI (`ON DELETE CASCADE`, `JOB_ATTEMPTS`, `file_path` <-> `content`), SQL de claim atómico + lease `300s`, bloqueos `409` en `EXPORTING`, runbook ATT&CK, inventario de licencias y `ADR-007` (sin authN en loopback). |
| 1.3 | 2026-11-25 | Fernan Fortich | Freeze QA v4.0 (`QA-54`): alineación explícita a OpenAPI `v1.2.1` y registro de claim export / `retention_purge_loop` / recovery export-only (`QA-49`…`QA-51`). |
| 1.4 | 2026-11-28 | Fernan Fortich | Sprint 4 (MVP v1.0): paquete `module3_export`, bucle único de *worker* análisis + exportación con `restore_job_after_export`, UI `src/web/ui/` y licencia de HTMX 2.x corregida a 0BSD. |
