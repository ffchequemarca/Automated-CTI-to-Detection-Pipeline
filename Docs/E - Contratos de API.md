# Contratos de API

## Pipeline Automatizado de CTI a Reglas de Detección

| Campo | Detalle |
| :--- | :--- |
| **Nombre del Proyecto** | Pipeline Automatizado de CTI a Reglas de Detección (*Automated-CTI-to-Detection-Pipeline*) |
| **Documento** | E — Contratos de API (Guía de Contratos y Referencia OpenAPI 3.0.3) |
| **Especificación Fuente de Verdad** | [`Docs/openapi.yaml`](openapi.yaml) (`v1.2.1` — [OpenAPI 3.0.3](https://spec.openapis.org/oas/v3.0.3.html)) |
| **Estándar de Errores** | [RFC 9457 (Problem Details for HTTP APIs)](https://www.rfc-editor.org/info/rfc9457/) |
| **Documentos Padre** | `A`–`D` (v1.2) |
| **Licencia** | MIT License (2026) |
| **Autor / Mantenedor Principal** | Fernan Fortich |
| **Versión del Documento** | 1.3 |
| **Fecha de Actualización** | 25 de noviembre de 2026 |
| **Estado** | Freeze documental tras QA Técnico v4.0 |

## 1. Propósito, Autenticación y Límites Contractuales

Este documento complementa [`Docs/openapi.yaml`](openapi.yaml) (`v1.2.1`) con las reglas de concurrencia, precondiciones `409 Conflict`, transiciones de `RuleStatus` y esquema SSE.

* **Aislamiento y no-autenticación (`RNF-007`, `ADR-007`)**: `security: []` explícito en OpenAPI; servido exclusivamente en `127.0.0.1` con allowlist `Host`/`Origin` y cabeceras CSP (`Doc C §4.3`).
* **XOR en `POST /jobs` (`QA-38`)**: Debe enviarse **exactamente uno** de `file` o `raw_text` (`oneOf`); enviar ambos o ninguno devuelve `HTTP 422`.
* **Gate TLP (`QA-21`)**: Si `tlp` es `TLP:AMBER`, `TLP:AMBER+STRICT` o `TLP:RED` y `llm_mode=external`, exige `confirm_external_llm=true` (en caso contrario `HTTP 422` `urn:cti-pipeline:error:tlp-external-llm-blocked`).
* **Límites**: `MAX_UPLOAD_BYTES = 20 MB` (`413`), `MAX_RULE_RETRIES = 2` (techo `5`), `only_approved_rules=true` obligatorio en MVP v1.0 (`422` si se envía `false`, `QA-41`), y separación explícita en OpenAPI entre `ExportFormatV10` (`md`, `json`, `zip`) y `ExportFormatV11` (`html`, `pdf`, `x-release: v1.1`, retornando `409 unsupported-format` cuando `ENABLE_PDF_EXPORT=false` — `QA-45`). Ante fallo o expiración de *lease* en `EXPORTING`, solo falla el `ExportArtifact` afectado y `JOBS.status` regresa a `READY_FOR_REVIEW` o `COMPLETED` sin perder CTI ni reglas aprobadas (`QA-50`).
* **Caché LLM (`QA-42`)**: Optimización interna expuesta en solo lectura mediante `JobDetail.cache_hit` (booleano, `false` por defecto).
* **Mapeo ER <-> API (`QA-17`)**: `DetectionRule.content` se lee desde `DETECTION_RULES.file_path` en `cti_artifacts` y `validation_errors[]` se deserializa desde `validation_errors_json`.

## 2. Inventario Completo de Endpoints (`13` Operaciones)

| Método | Ruta (`/api/v1/...`) | Tipo | Propósito Clave | Trazabilidad SRS |
| :--- | :--- | :---: | :--- | :--- |
| `GET` | `/health` | Sync | Salud, SQLite WAL, `active_workers`, `bind_address`, `attack_catalog_version`, `llm_provider`, `llm_mode`, `enabled_export_formats`. | `RNF-006`, `RNF-007`, `RNF-009` |
| `POST` | `/jobs` | Async (`202`) | Carga CTI (XOR `file`/`raw_text`, <= 20 MB, `tlp` + gate) y encolado. | `RF-001`, `RF-011` |
| `GET` | `/jobs` | Sync | Listado paginado (`limit=20`, `offset=0`, `total`). | `RF-015` |
| `GET` | `/jobs/{jobId}` | Sync | Detalle del job (`JobDetail`, `attempt_count`, `tlp`, `cache_hit`, *polling* MVP). | `RF-011`, `RF-015` |
| `DELETE` | `/jobs/{jobId}` | Sync (`204`) | Borrado manual con `ON DELETE CASCADE` y purga física de volúmenes (`QA-18`). | `RF-017`, `RSK-09` |
| `GET` | `/jobs/{jobId}/events` | SSE (v1.1) | Eventos tipados `SseEvent` (`stage_update`, `review_ready`, `export_ready`, `job_error`). | `RF-011`, `RNF-008` |
| `POST` | `/jobs/{jobId}/retry` | Async (`202`) | Reencolado de `FAILED`/`INTERRUPTED`, archivando intento previo y limpiando filas M1/M2 (`QA-31`). | `RF-016` |
| `GET` | `/jobs/{jobId}/cti` | Sync | IoCs (`value_defanged` + `value_raw`) y TTPs (`is_valid_attack_id` + `linked_rule_ids`). | `RF-003`, `RF-004`, `RF-005` |
| `GET` | `/jobs/{jobId}/rules` | Sync | Lista de reglas Sigma/YARA (`content`, `source_ttp_ids`, `validation_errors[]`). | `RF-006`, `RF-007`, `RF-008` |
| `PATCH` | `/jobs/{jobId}/rules/{ruleId}` | Sync | Edición, revalidación y aprobación/rechazo HITL (`409` en `EXPORTING`). | `RF-012` |
| `GET` | `/jobs/{jobId}/exports` | Sync | Lista de artefactos `ExportArtifact` del trabajo (reconstrucción P5 tras *refresh*, `QA-34`). | `RF-013A` |
| `POST` | `/jobs/{jobId}/exports` | Async (`202`) | Encola exportación (`md`/`json`/`zip` en v1.0; `html`/`pdf` en v1.1). | `RF-013A`, `RF-013B` |
| `GET` | `/jobs/{jobId}/exports/{exportId}/download` | Sync | Descarga segura del artefacto `READY`. | `RF-013A`, `RF-013B` |

## 3. Tabla de Precondiciones `409 Conflict` y URIs `ProblemDetails.type` (`QA-35`, `QA-36`)

| Operación | Condición de Conflicto (`HTTP 409`) | `ProblemDetails.type` |
| :--- | :--- | :--- |
| `DELETE /jobs/{jobId}` | Trabajo en etapa activa (`INGESTING`, `EXTRACTING_CTI`, `GENERATING_RULES`, `VALIDATING_RULES`, `EXPORTING`). | `urn:cti-pipeline:error:job-active` |
| `POST /jobs/{jobId}/retry` | `status` distinto de `FAILED` o `INTERRUPTED`. | `urn:cti-pipeline:error:job-not-retryable` |
| `GET /jobs/{jobId}/cti` | `status` en `QUEUED`, `INGESTING`, `EXTRACTING_CTI`, `FAILED` o `INTERRUPTED`. | `urn:cti-pipeline:error:cti-not-ready` |
| `PATCH /jobs/{jobId}/rules/{ruleId}` | Trabajo en `EXPORTING` (bloqueo de concurrencia HITL <-> export, `QA-36`). | `urn:cti-pipeline:error:job-exporting-locked` |
| `PATCH /jobs/{jobId}/rules/{ruleId}` | Trabajo en cualquier otro estado distinto de `READY_FOR_REVIEW` o `COMPLETED` (por ejemplo, Módulo 2 todavía validando). | `urn:cti-pipeline:error:rule-edit-not-allowed` |
| `POST /jobs/{jobId}/exports` | `status` no es `READY_FOR_REVIEW` ni `COMPLETED`. | `urn:cti-pipeline:error:export-not-allowed` |
| `POST /jobs/{jobId}/exports` | Ya existe una exportación activa (`status == EXPORTING`, `QA-20`). | `urn:cti-pipeline:error:export-in-progress` |
| `POST /jobs/{jobId}/exports` | Formato `html` o `pdf` solicitado con `ENABLE_PDF_EXPORT=false` en v1.0 (`QA-45`). | `urn:cti-pipeline:error:unsupported-format` |
| `GET /jobs/{jobId}/exports/{exportId}/download` | `ExportArtifact.status != READY`. | `urn:cti-pipeline:error:export-not-ready` |

Otros tipos de error introducidos con Módulo 3 (Sprint 4):

| Operación | Condición | HTTP | `ProblemDetails.type` |
| :--- | :--- | :---: | :--- |
| `PATCH /jobs/{jobId}/rules/{ruleId}` | La regla no existe o pertenece a otro trabajo. | `404` | `urn:cti-pipeline:error:rule-not-found` |
| `PATCH /jobs/{jobId}/rules/{ruleId}` | El catálogo ATT&CK fijado no está disponible para revalidar los *tags* `attack.*`. | `503` | `urn:cti-pipeline:error:catalog-unavailable` |
| `GET /jobs/{jobId}/exports/{exportId}/download` | La exportación no existe para ese trabajo, o su archivo ya no está en el volumen. | `404` | `urn:cti-pipeline:error:export-not-found` |

`POST /jobs/{jobId}/exports` con 0 reglas `approved` está permitido: el artefacto contiene solo la CTI (IoCs defanged y TTPs) y un aviso explícito. Aprobar una regla con hallazgos `overbroad:` también devuelve `422 invalid-rule-syntax`.

## 4. Transiciones de `RuleStatus` y Semántica de `PATCH` (`QA-39`)

| Acción en `PATCH /rules/{ruleId}` | Comportamiento Determinista | Estado Resultante / Error |
| :--- | :--- | :--- |
| Solo `content` (sin `status`) — **"Revalidar"** | Ejecuta `pySigma`/`yara-python` sobre `content` y guarda en `file_path`. | `valid` (0 errores) o `invalid` (con `validation_errors[]`). |
| `status: "approved"` (con o sin `content`) | Valida el contenido actual/nuevo; solo aprueba si `validation_errors` está vacío. | `approved` (`200`) o `HTTP 422` (`urn:cti-pipeline:error:invalid-rule-syntax`). |
| `status: "rejected"` | Marca la regla como excluida de exportación sin exigir sintaxis válida. | `rejected` (`200`). |
| `status: "draft"` | Reabre una regla previamente `approved` o `rejected` para edición. | `draft` (`200`). |

## 5. Esquema SSE Tipado (`SseEvent` — `QA-37`) y Mapa `JobStatus` <-> `PipelineStage` (`QA-40`)

En v1.1 (`HU-13B`, Sprint 6), cada mensaje de `GET /jobs/{jobId}/events` sigue el esquema `SseEvent` en `Docs/openapi.yaml` (`event` en `{stage_update, review_ready, export_ready, job_error}` y `data` con `job_id`, `status`, `stage`, `progress_pct`, `message`, `timestamp`). El mapa canónico `JobStatus` <-> `PipelineStage` (donde la UI renderiza por `JobStatus` y `EXPORTING`/`COMPLETED` comparten `module3_export` con progreso `95` vs `100`) se detalla en `Doc D §5.2`.

## 6. Control de Versiones del Documento

| Versión | Fecha | Autor | Descripción del Cambio |
| :--- | :--- | :--- | :--- |
| 1.0 | 2026-11-25 | Fernan Fortich | Creación inicial de los Contratos de API. |
| 1.1 | 2026-11-25 | Fernan Fortich | Extracción a `Docs/openapi.yaml` y alineación QA v1.0. |
| 1.2 | 2026-11-25 | Fernan Fortich | Armonización QA v2.0 (`QA-17`, `QA-18`, `QA-20`, `QA-21`, `QA-34`..`QA-43`, `QA-45`): `GET /exports`, `DELETE /jobs`, tabla de `409 Conflict`, transiciones `RuleStatus`, `SseEvent`, XOR `file`/`raw_text`, `only_approved_rules=true`, `cache_hit` y `security: []`. |
| 1.3 | 2026-11-25 | Fernan Fortich | Freeze QA v4.0 (`QA-54`, `QA-55`): fuente de verdad OpenAPI `v1.2.1` y SSE tipado referenciado como `HU-13B`. |
| 1.4 | 2026-11-28 | Fernan Fortich | Sprint 4: tipos de error `rule-not-found`, `rule-edit-not-allowed`, `export-not-found` y `catalog-unavailable`; exportación con 0 reglas aprobadas permitida. |
