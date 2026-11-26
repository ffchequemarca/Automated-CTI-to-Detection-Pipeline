# Especificación de Requisitos de Software (SRS)

## Pipeline Automatizado de CTI a Reglas de Detección

| Campo | Detalle |
| :--- | :--- |
| **Nombre del Proyecto** | Pipeline Automatizado de CTI a Reglas de Detección (*Automated-CTI-to-Detection-Pipeline*) |
| **Documento** | B — Especificación de Requisitos de Software (SRS) |
| **Estándar de Referencia** | [IEEE/ISO/IEC 29148-2018](https://standards.ieee.org/standard/29148-2018.html) |
| **Documento Padre** | `A - Documento de Visión y Alcance (Project Charter).md` (v1.2) |
| **Licencia** | MIT License (2026) |
| **Autor / Mantenedor Principal** | Fernan Fortich |
| **Versión del Documento** | 1.3 |
| **Fecha de Actualización** | 25 de noviembre de 2026 |
| **Estado** | Freeze documental tras QA Técnico v4.0 |

## 1. Introducción

### 1.1 Propósito y Alcance

Este documento define los requisitos funcionales (`RF-001`–`RF-017`), no funcionales (`RNF-001`–`RNF-010`), límites operativos y stack tecnológico del sistema **Pipeline Automatizado de CTI a Reglas de Detección** (*Automated-CTI-to-Detection-Pipeline*), una aplicación Open Source contenerizada en [Python](https://docs.python.org/es/3/) que transforma reportes CTI no estructurados en TTPs/IoCs validados contra [MITRE ATT&CK®](https://attack.mitre.org/) y borradores candidatos de reglas [Sigma](https://sigmahq.io/) y [YARA](https://virustotal.github.io/yara/) con revisión *Human-in-the-Loop*.

### 1.2 Glosario Canónico de Módulos y Etapas

| Módulo | Responsabilidad Canónica | Etapas (`PipelineStage`) |
| :--- | :--- | :--- |
| **Módulo 1 — Ingesta y Extracción CTI** | Carga multiformato, gate TLP, sanitización, *chunking*, extracción determinista de IoCs (*defanging*), extracción de TTPs por LLM y validación ATT&CK. | `module1_ingestion`, `module1_extraction` |
| **Módulo 2 — Generación y Validación de Reglas** | Generación de reglas Sigma y YARA, validación sintáctica/compilación y autocorrección acotada. | `module2_generation`, `module2_validation` |
| **Módulo 3 — Interfaz Web Local, Revisión HITL y Exportación** | Interfaz web local (`127.0.0.1`), progreso, revisión HITL, borrado/retención y exportación documental/ZIP (Pantallas 1–5 en `Doc F`). | `module3_review`, `module3_export` |

## 2. Entorno Operativo y Límites Contractuales

### 2.1 Stack Tecnológico Concreto (`ADR-006`)

* **Backend Web y API**: [FastAPI](https://fastapi.tiangolo.com/es/) + Uvicorn (ASGI), enlazado a `127.0.0.1`.
* **Frontend Local**: HTML5/Jinja2 + [HTMX](https://htmx.org/docs/) + activos locales embebidos (sin CDNs externos).
* **Módulo 1**: `pypdf`, `beautifulsoup4`, `markdown-it-py`, [`iocsearcher`](https://github.com/malicialab/iocsearcher) (MIT) / [`ioc-fanger`](https://github.com/ioc-fang/ioc-fanger) (MIT) y catálogo STIX 2.1 de [MITRE ATT&CK®](https://attack.mitre.org/).
* **Módulo 2**: `PyYAML` (`yaml.safe_load`), [pySigma](https://github.com/SigmaHQ/pySigma) y `yara-python`.
* **Módulo 3 Exportación**: Generadores nativos Markdown/JSON/ZIP en MVP v1.0; [WeasyPrint](https://doc.courtbouillon.org/weasyprint/stable/) (HTML/PDF en Python puro, sin shell ni red) en v1.1 (`HU-13A`); SSE tipado en v1.1 (`HU-13B`).
* **Persistencia Híbrida**: [SQLite](https://www.sqlite.org/docs.html) (WAL + `BEGIN IMMEDIATE`) + [Volúmenes Docker](https://docs.docker.com/engine/storage/volumes/).

### 2.2 Parámetros y Límites Operativos Contractuales

| Parámetro | Valor por Defecto | Rango / Techo Duro | Referencia |
| :--- | :---: | :---: | :--- |
| `MAX_UPLOAD_BYTES` | `20 MB` (`20971520` bytes) | Techo duro `20 MB` (`HTTP 413`) | `RF-001`, `Doc C`, `Doc E`, `Doc F` |
| `CHUNK_MAX_TOKENS` / `CHUNK_OVERLAP_TOKENS` | `3000` / `300` tokens | Configurable (`1000`–`8000` / `100`–`600`) | `RF-002` (`QA-28`) |
| `ATTACK_CATALOG_VERSION` | `enterprise-attack-16.1` | Versionado y fijado en config/volumen | `RF-005`, `RNF-010` (`QA-22`) |
| `MAX_RULE_RETRIES` | `2` reintentos | Configurable `0`–`5` (techo duro `5`) | `RF-009`, `Doc E` |
| `MAX_WORKERS` | `2` *workers* | Configurable `1`–`4` | `Doc D` |
| `WORKER_LEASE_TIMEOUT_SEC` | `300 s` | Configurable `60`–`900 s` | `Doc D` (`QA-19`) |
| `STAGE_TIMEOUT_SEC` | `30 s` (local) / `90 s` (LLM) | Configurable `10`–`180 s` | `Doc C` (`RSK-06`) |
| `DATA_RETENTION_DAYS` | `30` días | Configurable (`0` = deshabilitado) + borrado manual | `RF-017`, `RSK-09` |
| `ENABLE_PDF_EXPORT` | `false` (v1.0) / `true` (v1.1) | Booleano (habilita `html`/`pdf` en `RF-013B`) | `RF-013B`, `QA-45` |

## 3. Requisitos Funcionales (Prioridad Alineada con MoSCoW — `QA-29`)

### 3.1 Módulo 1: Ingesta de CTI y Extracción de TTPs/IoCs

| ID | Nombre | Prioridad (MoSCoW) | Descripción del Requisito | Criterio de Aceptación |
| :--- | :--- | :---: | :--- | :--- |
| **RF-001** | Ingesta multiformato y gate TLP | Alta (`Must`) | Aceptar exactamente uno de archivo (`.txt`, `.md`, `.html`, `.pdf`) o `raw_text` (XOR obligatorio -> `422`), máx. `20 MB` (`413`), y clasificación `tlp` (`TLP:CLEAR`..`TLP:RED`). Si `llm_mode=external` y `tlp` es `AMBER`/`AMBER+STRICT`/`RED`, exigir `confirm_external_llm=true` (`422` si falta). | Archivo válido <= 20 MB se almacena con UUID (`202`); > 20 MB devuelve `413`; `AMBER`/`RED` con LLM externo sin confirmación devuelve `422`. |
| **RF-002** | Preprocesamiento y segmentación (*chunking*) | Alta (`Must`) | Limpiar ruido estructural y dividir reportes que superen `CHUNK_MAX_TOKENS` (`3000` tokens) en fragmentos con solapamiento `CHUNK_OVERLAP_TOKENS` (`300` tokens). | Un reporte de > 3000 tokens se fragmenta con solapamiento de 300 tokens y consolida entidades deduplicadas sin truncamiento silencioso. |
| **RF-003** | Extracción y normalización de IoCs | Alta (`Must`) | Extraer IoCs mediante `iocsearcher`/`ioc-fanger` (MIT) + LLM, almacenando y exponiendo `value_defanged` (defecto en UI/reportes) y `value_raw` (disponible en JSON para *hunting*). | IoCs extraídos sin alteraciones, deduplicados y expuestos con ambos campos; la UI nunca renderiza `value_raw` como enlace clicable. |
| **RF-004** | Extracción de TTPs asistida por IA | Alta (`Must`) | Utilizar un LLM con salida JSON Schema para identificar tácticas, técnicas y comportamientos con cita textual de evidencia (`source_excerpt`). | Cada TTP cumple el esquema e incluye su cita textual del reporte fuente. |
| **RF-005** | Mapeo y validación contra MITRE ATT&CK® | Alta (`Must`) | Mapear TTPs a IDs oficiales de [MITRE ATT&CK® Enterprise](https://attack.mitre.org/techniques/enterprise/) (`enterprise-attack-16.1`). Todo ID inexistente devuelto por el LLM se persiste con `is_valid_attack_id=false` para auditoría y advertencia en UI, pero queda estrictamente **excluido** de la generación de reglas y etiquetas `attack.*` (`QA-24`). | El 100 % de los IDs utilizados en reglas y etiquetas `attack.*` tienen `is_valid_attack_id=true`; los inválidos se registran como `WARNING` y no generan reglas. |

### 3.2 Módulo 2: Generación Dinámica y Validación de Reglas

| ID | Nombre | Prioridad (MoSCoW) | Descripción del Requisito | Criterio de Aceptación |
| :--- | :--- | :---: | :--- | :--- |
| **RF-006** | Generación dinámica de reglas Sigma | Alta (`Must`) | Generar borradores `.yml` conformes a [Sigma](https://sigmahq.io/sigma-specification/) con metadatos, `logsource`, `detection`, `falsepositives`, `level`, `tags` (`attack.*`) y vínculo `RULE_TTP_LINKS` (`source_ttp_ids`). | Produce archivos `.yml` trazados a sus TTPs válidos (`is_valid_attack_id=true`). |
| **RF-007** | Generación dinámica de reglas YARA | Alta (`Must`) | Generar borradores `.yar` conformes a [YARA](https://yara.readthedocs.io/) cuando existan artefactos de archivo o cadenas distintivas, con `meta`, `strings`, `condition` y `RULE_TTP_LINKS`. | Produce archivos `.yar` válidos y trazados cuando el reporte incluye indicadores de archivo. |
| **RF-008** | Validación sintáctica y linting de amplitud | Alta (`Must`) | Validar Sigma con `yaml.safe_load` + [pySigma](https://github.com/SigmaHQ/pySigma), compilar YARA con `yara-python` y ejecutar linting heurístico de reglas *overbroad* (`RSK-08`). | Toda regla `valid` pasa el validador determinista; las fallidas se marcan `invalid` con `validation_errors[]`. |
| **RF-009** | Autocorrección acotada de reglas | Alta (`Must`) | Reintentar corrección sintáctica hasta `MAX_RULE_RETRIES` (default `2`, techo duro `5`) enviando al LLM el error exacto del validador. | Corrige errores sintácticos dentro del límite sin bucles infinitos. |
| **RF-010** | Abstracción de proveedores LLM | Alta (`Must`) | Soportar proveedores LLM locales y externos configurables por variables de entorno, exponiendo `llm_provider` y `llm_mode` en `/health`. | Cambiar variables de entorno cambia el proveedor sin modificar código y se refleja en `/health`. |

### 3.3 Módulo 3: Interfaz Web Local, Revisión HITL, Exportación y Retención

| ID | Nombre | Prioridad (MoSCoW) | Descripción del Requisito | Criterio de Aceptación |
| :--- | :--- | :---: | :--- | :--- |
| **RF-011** | Interfaz gráfica web local | Alta (`Must`) | Interfaz web *single-user* ([FastAPI](https://fastapi.tiangolo.com/es/) + [HTMX](https://htmx.org/docs/)) accesible solo en `127.0.0.1` con carga CTI, historial paginado, progreso (*polling* MVP / SSE v1.1) e inspección CTI/reglas. | Flujo completo operable desde `127.0.0.1` sin CDNs externos. |
| **RF-012** | Revisión y edición *Human-in-the-Loop* | Alta (`Must`) | Editar YAML/YARA, revalidar sintácticamente y aprobar/rechazar reglas (`PATCH /rules/{ruleId}`), bloqueado con `409` mientras el job está en `EXPORTING`. | Solo reglas sintácticamente válidas pueden aprobarse; ediciones inválidas devuelven `422`. |
| **RF-013A** | Exportación MVP (`MD`, `JSON`, `ZIP`) | Alta (`Must` — v1.0) | Exportar reportes en Markdown y JSON y paquete `.zip` exclusivamente con reglas aprobadas (`only_approved_rules=true` obligatorio en v1.0), listando artefactos en `GET /jobs/{jobId}/exports`. | Descarga de `MD`/`JSON`/`ZIP` funcional en v1.0; `GET /exports` reconstruye historial tras *refresh*. |
| **RF-013B** | Exportación documental avanzada (`HTML`, `PDF`) | Media (`Should` — v1.1) | Exportar reportes estilizados en HTML y PDF mediante [WeasyPrint](https://doc.courtbouillon.org/weasyprint/stable/) aislado (sin red/shell) cuando `ENABLE_PDF_EXPORT=true` (en v1.0 retorna `409 unsupported-format`). | Con `ENABLE_PDF_EXPORT=true`, genera HTML/PDF escapado y sin peticiones de red externa. |
| **RF-014** | Interfaz de línea de comandos (CLI) | Media (`Should` — v1.1) | CLI desatendida equivalente para integración en flujos CI/CD. | Procesa un reporte y escribe salidas estructuradas retornando código `0`. |
| **RF-015** | Trazabilidad y registro de ejecución | Alta (`Must`) | Registrar en SQLite SHA-256, `tlp`, modelo LLM, `attempt_count`, `cache_hit`, TTPs/IoCs y reglas. | Permite auditar origen, intentos y artefactos de cada ejecución. |
| **RF-016** | Reintento controlado de trabajos | Alta (`Must`) | Permitir `POST /jobs/{jobId}/retry` únicamente para `FAILED`/`INTERRUPTED` (`409` en otros estados): conserva archivo UUID, incrementa `attempt_count`, archiva error previo en `JOB_ATTEMPTS` y limpia filas parciales de Módulo 1/2 antes de volver a `QUEUED` (`QA-31`). | `FAILED`/`INTERRUPTED` vuelve a `QUEUED` (`202`) sin duplicar IoCs/reglas parciales; `COMPLETED` devuelve `409`. |
| **RF-017** | Borrado manual y purga por retención | Alta (`Must`) | Permitir `DELETE /jobs/{jobId}` (`204 No Content`, `409` si activo) eliminando el registro en SQLite (`ON DELETE CASCADE`) y borrando físicamente archivos en `/data/uploads`, `/data/rules` y `/data/exports`; además purga automática tras `DATA_RETENTION_DAYS` (`QA-18`). | Tras `DELETE /jobs/{jobId}`, no quedan filas huérfanas en SQLite ni archivos del trabajo en volúmenes. |

## 4. Requisitos No Funcionales (RNF)

| ID | Categoría | Nombre y Descripción | Criterio de Verificación |
| :--- | :--- | :--- | :--- |
| **RNF-001** | Rendimiento | Procesamiento local determinista `< 15 s` (CI *mock*) y extremo a extremo `< 2 min` con LLM real sobre [`Docs/evaluation_corpus/`](evaluation_corpus/README.md). | Suite CI *mock* + benchmark `llama3.1:8b`. |
| **RNF-002** | Fiabilidad y Calidad | 100 % de IDs ATT&CK en reglas validados contra `enterprise-attack-16.1` y >= 95 % validez sintáctica Sigma/YARA sobre el corpus. | Pruebas automatizadas sobre `goldens.json`. |
| **RNF-003** | Seguridad | Protección anti-*Prompt Injection*, librerías nativas/`shell=False`, `yaml.safe_load` y cabeceras HTTP/CSP (`Doc C §4.3`). | Pruebas adversariales y SAST en CI. |
| **RNF-004** | Seguridad y Privacidad | Claves API solo en variables de entorno, gate TLP ante LLM externo y retención `DATA_RETENTION_DAYS=30` + borrado manual (`RF-017`). | Escaneo de secretos y pruebas de purga. |
| **RNF-005** | Mantenibilidad | Código modular en Python, tipado estático, pruebas automatizadas y licencia MIT. | Linting, pruebas y revisión de licencias. |
| **RNF-006** | Portabilidad y Despliegue | **Contenerización con Dependencias Integradas**: El sistema deberá ser encapsulado mediante contenedores (ej. [Docker](https://docs.docker.com/)). El contenedor deberá incluir todas las dependencias operativas, las herramientas de seguridad requeridas por el Módulo 1 y los conversores de documentos necesarios para la exportación de reportes (MD/JSON/ZIP en v1.0; `WeasyPrint` en v1.1), garantizando un despliegue íntegro y portable. | Construcción limpia de `Dockerfile` y ejecución en host limpio sin dependencias locales. |
| **RNF-007** | Seguridad de Red | **Aislamiento de Red**: Por defecto, la interfaz gráfica web deberá estar expuesta únicamente en la interfaz de red local (`127.0.0.1`), impidiendo el acceso desde otras máquinas (`ADR-007`). | Prueba de enlace `127.0.0.1`, allowlist `Host`/`Origin` y rechazo LAN. |
| **RNF-008** | Usabilidad | Arranque en <= 5 pasos, progreso claro y errores en formato RFC 9457. | Prueba de arranque limpio y escenarios de error. |
| **RNF-009** | Observabilidad y Privacidad en Logs | Logs JSON estructurados por etapa con niveles configurables; por defecto (`INFO`/`WARNING`/`ERROR`) registran **solo IDs, etapas, conteos, duraciones y códigos de error**, prohibiendo estrictamente texto CTI, `source_excerpt` o `value_raw` salvo `LOG_LEVEL=DEBUG` + `LOG_INCLUDE_CTI_CONTENT=true` (`QA-26`). | Auditoría automatizada de logs en CI verificando ausencia de secretos y fragmentos CTI. |
| **RNF-010** | Compatibilidad | Catálogo [MITRE ATT&CK®](https://attack.mitre.org/) (`enterprise-attack-16.1`) y esquemas Sigma/YARA versionados en volumen `/data/catalogs` con *runbook* de actualización (`Doc D`). | Actualización de catálogo sin cambios de código. |

## 5. Control de Versiones del Documento

| Versión | Fecha | Autor | Descripción del Cambio |
| :--- | :--- | :--- | :--- |
| 1.0 | 2026-11-25 | Fernan Fortich | Creación inicial del SRS (`RNF-006`, `RNF-007`). |
| 1.1 | 2026-11-25 | Fernan Fortich | Armonización QA v1.0 (`RF-016`, límites, stack, glosario). |
| 1.2 | 2026-11-25 | Fernan Fortich | Armonización QA v2.0 (`QA-16`, `QA-18`, `QA-21`, `QA-22`, `QA-24`, `QA-26`, `QA-28`, `QA-29`, `QA-31`): división `RF-013A`/`RF-013B`, alta `RF-017` (purge), parámetros de *chunking* (`3000`/`300`), pin ATT&CK `16.1`, política `is_valid_attack_id=false`, gate TLP, privacidad en logs (`RNF-009`) y prioridades alineadas con MoSCoW. |
| 1.3 | 2026-11-25 | Fernan Fortich | Freeze QA v4.0 (`QA-54`, `QA-55`): referencia `HU-13A`/`HU-13B` y alineación con OpenAPI `v1.2.1`. |
