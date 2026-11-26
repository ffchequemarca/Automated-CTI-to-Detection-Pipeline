# Backlog de Tareas e Historias de Usuario

## Pipeline Automatizado de CTI a Reglas de Detección

| Campo | Detalle |
| :--- | :--- |
| **Nombre del Proyecto** | Pipeline Automatizado de CTI a Reglas de Detección (*Automated-CTI-to-Detection-Pipeline*) |
| **Documento** | G — Backlog de Tareas e Historias de Usuario |
| **Metodologías de Referencia** | Priorización MoSCoW y criterios [BDD / Gherkin (Cucumber)](https://cucumber.io/docs/gherkin/reference/) |
| **Documentos Padre** | Documentos `A`–`F` (v1.3) y [`Docs/openapi.yaml`](openapi.yaml) (`v1.2.1`) |
| **Licencia** | MIT License (2026) |
| **Autor / Mantenedor Principal** | Fernan Fortich |
| **Versión del Documento** | 1.3 |
| **Fecha de Actualización** | 25 de noviembre de 2026 |
| **Estado** | Freeze documental tras QA Técnico v4.0 |

## 1. Jerarquía del Trabajo (`QA-32`)

```mermaid
flowchart TB
    I["Iniciativa: Automated-CTI-to-Detection-Pipeline"]
    I --> E1["EP-01: Docker, Seguridad Loopback y Persistencia Híbrida"]
    I --> E2["EP-02: Módulo 1 — Ingesta CTI y Extracción ATT&CK"]
    I --> E3["EP-03: Módulo 2 — Generación y Validación Sigma/YARA"]
    I --> E4["EP-04: Módulo 3 — UI Local HITL, Retry y Exportación MVP"]
    I --> E5["EP-05: Extensiones v1.1 (CLI, HTML/PDF, SSE, Caché, Tema)"]
    E1 --> HU["Historias HU-01..HU-12, HU-13A, HU-13B, HU-14"]
    HU --> T["Tareas Técnicas (T-xxx) + Criterios BDD"]
```

## 2. Estrategia de Priorización (MoSCoW)

| Categoría | Alcance de Entrega | Historias Asignadas |
| :--- | :--- | :--- |
| **Must have (`M`)** | **MVP v1.0** (Sprints 1–4): Docker no-root sin `WeasyPrint`, `127.0.0.1` + CSP, SQLite WAL + claim + `DELETE /jobs`, ingesta `<= 20 MB` + TLP + *chunking* `3000/300`, IoCs/TTPs ATT&CK `16.1`, Sigma/YARA + `pySigma`/`yara-python` + auto-fix `<= 2`, UI *polling* + HITL, `POST /retry` y export `MD`/`JSON`/`ZIP` + `GET /exports`. | `HU-01` .. `HU-11` |
| **Should have (`S`)** | **v1.1 Core** (Sprint 5): CLI (`RF-014`) y exportación `HTML`/`PDF` con [WeasyPrint](https://doc.courtbouillon.org/weasyprint/stable/) (`RF-013B`); **v1.1 Realtime** (Sprint 6): *streaming* SSE tipado (`HU-13B`). | `HU-12`, `HU-13A`, `HU-13B` |
| **Could have (`C`)** | **v1.1 Polish** (Sprint 7): Caché local LLM (`cache_hit`) y tema dual claro/oscuro con auditoría formal [WCAG 2.2 AA](https://www.w3.org/TR/WCAG22/). | `HU-14` |
| **Won't have (`W`)** | Auto-despliegue SIEM/EDR sin HITL, multi-tenant web, crawlers continuos, OCR de PDFs escaneados, *fine-tuning* LLM. | Sección 3.6 |

## 3. Épicas, Historias de Usuario y Criterios de Aceptación (BDD)

### 3.1 `EP-01`: Infraestructura Contenerizada, Seguridad Base y Persistencia Híbrida

#### `HU-01` — Despliegue en Contenedor Docker Autocontenido MVP (`Must` — MVP v1.0, `QA-33`)
* **Historia**: Como ingeniero de detección, quiero levantar la aplicación en un contenedor [Docker](https://docs.docker.com/) no-root con todas las dependencias del Módulo 1 y Módulo 2 integradas (sin `WeasyPrint` en v1.0 para minimizar superficie), para desplegarla en cualquier host (`RNF-006`).
* **Tareas**: `T-101` (`docker/Dockerfile` multietapa no-root con stack v1.0 `ADR-006`), `T-102` (`docker/docker-compose.yml` con cuotas CPU/RAM, `.dockerignore` y variables de entorno).
* **BDD**:
  ```gherkin
  Escenario: Despliegue íntegro MVP en host limpio sin dependencias locales
    Dado un equipo con Docker y sin dependencias Python instaladas en el host
    Cuando el usuario ejecuta docker compose up
    Entonces el contenedor arranca bajo el usuario no-root appuser
    Y las herramientas del Módulo 1, pySigma y yara-python están operativas dentro del contenedor
  ```

#### `HU-02` — Aislamiento de Red `127.0.0.1`, Cabeceras CSP y `/health` (`Must` — MVP v1.0)
* **Historia**: Como administrador de seguridad local, quiero que la interfaz web quede expuesta solo en `127.0.0.1` con cabeceras CSP/Host y reporte estado, catálogo ATT&CK, `llm_mode` y `enabled_export_formats` en `/health` (`RNF-007`, `ADR-007`).
* **Tareas**: `T-103` (binding `127.0.0.1`, allowlist `Host`/`Origin` y cabeceras `Doc C §4.3`), `T-104` (`GET /api/v1/health` según `Docs/openapi.yaml` v1.2.1).
* **BDD**:
  ```gherkin
  Escenario: Acceso restringido a loopback y cabeceras de seguridad
    Dado que el contenedor corre con configuración por defecto
    Cuando se consulta GET /api/v1/health desde 127.0.0.1
    Entonces responde HTTP 200 con bind_address "127.0.0.1", llm_mode y enabled_export_formats ["md","json","zip"]
    Y las respuestas incluyen Content-Security-Policy, Referrer-Policy y X-Frame-Options
    Y las conexiones desde otra IP de la LAN o con Host externo son rechazadas
  ```

#### `HU-03` — Persistencia Híbrida, Claim Atómico y Purga `DELETE /jobs` (`Must` — MVP v1.0, `QA-18`, `QA-19`, `QA-44`)
* **Historia**: Como analista de SOC, quiero que los trabajos persistan en SQLite WAL + Volúmenes, se reclamen atómicamente sin duplicados y puedan borrarse por completo (DB + disco), para operar con fiabilidad y privacidad (`RF-017`, `Doc D`).
* **Tareas**: `T-105` (esquema SQLite WAL + `ON DELETE CASCADE` + `JOB_ATTEMPTS` + `RULE_TTP_LINKS`), `T-106` (claim atómico `BEGIN IMMEDIATE` + `WORKER_LEASE_TIMEOUT_SEC=300` + recuperación `INTERRUPTED`), `T-107` (`DELETE /api/v1/jobs/{jobId}` + purga programada `DATA_RETENTION_DAYS=30`).
* **BDD**:
  ```gherkin
  Escenario: Claim atómico sin doble ejecución y recuperación por lease expirado
    Dado dos background workers activos y un trabajo en estado QUEUED
    Cuando ambos workers intentan reclamar trabajo simultáneamente mediante BEGIN IMMEDIATE
    Entonces exactamente un worker adquiere el trabajo registrando su worker_id y leased_at
    Y si el lease expira tras WORKER_LEASE_TIMEOUT_SEC sin completar, el trabajo pasa a INTERRUPTED

  Escenario: Borrado manual en cascada (SQLite + volúmenes)
    Dado un trabajo en estado COMPLETED con IoCs, reglas y archivos en /data/uploads y /data/exports
    Cuando el usuario invoca DELETE /api/v1/jobs/{jobId}
    Entonces el sistema responde HTTP 204 y elimina todas las filas hijas por ON DELETE CASCADE y sus archivos físicos

  Escenario: Purga automática por antigüedad mediante retention_purge_loop (QA-51)
    Dado DATA_RETENTION_DAYS configurado en 30 y un trabajo COMPLETED con updated_at de hace 31 días
    Cuando se ejecuta la tarea periódica in-process retention_purge_loop
    Entonces el trabajo expirado y sus archivos en volúmenes se eliminan automáticamente sin afectar trabajos recientes
  ```

### 3.2 `EP-02`: Módulo 1 — Ingesta CTI y Extracción de TTPs/IoCs mapeados a MITRE ATT&CK®

#### `HU-04` — Ingesta Multiformato XOR, Gate TLP y *Chunking* `3000/300` (`Must` — MVP v1.0, `QA-21`, `QA-28`)
* **Historia**: Como analista de CTI, quiero cargar reportes `<= 20 MB` (archivo o texto) con clasificación TLP y segmentación determinista, para proteger reportes sensibles y procesar documentos largos sin truncamiento (`RF-001`, `RF-002`).
* **Tareas**: `T-201` (`POST /api/v1/jobs` XOR `file`/`raw_text`, límite `20 MB` -> `413`, gate TLP -> `422`, UUID), `T-202` (`pypdf`, `beautifulsoup4`, `markdown-it-py`, *chunking* `3000/300` tokens).
* **BDD**:
  ```gherkin
  Escenario: Bloqueo TLP:AMBER con LLM externo sin confirmación explícita
    Dado un sistema configurado con llm_mode igual a "external"
    Cuando el usuario envía un reporte con tlp "TLP:AMBER" y confirm_external_llm false
    Entonces POST /api/v1/jobs responde HTTP 422 con type "urn:cti-pipeline:error:tlp-external-llm-blocked"

  Escenario: Segmentación solapada de reportes extensos
    Dado un reporte de 7500 tokens y configuración CHUNK_MAX_TOKENS=3000 y CHUNK_OVERLAP_TOKENS=300
    Cuando el Módulo 1 preprocesa el texto
    Entonces genera fragmentos solapados de máximo 3000 tokens sin truncar silenciosamente el contenido
  ```

#### `HU-05` — Extracción Híbrida de IoCs y TTPs Validados contra ATT&CK `16.1` (`Must` — MVP v1.0, `QA-24`, `QA-44`)
* **Historia**: Como *threat hunter*, quiero consultar IoCs (`value_defanged` + `value_raw`) y TTPs validados contra ATT&CK `16.1`, para contar con inteligencia confiable y auditable (`RF-003`–`RF-005`, `RF-010`).
* **Tareas**: `T-203` (adaptador LLM agnóstico con delimitadores anti-*Prompt Injection*), `T-204` (`iocsearcher`/`ioc-fanger` MIT, JSON Schema y validador ATT&CK `16.1`), `T-205` (`GET /api/v1/jobs/{jobId}/cti` con `409 cti-not-ready` y `linked_rule_ids`).
* **BDD**:
  ```gherkin
  Escenario: Auditoría de ID ATT&CK inválido y exclusión de reglas
    Dado que el LLM devuelve un ID válido T1059.001 y un ID inexistente T9999
    Cuando el Módulo 1 valida contra enterprise-attack-16.1
    Entonces T1059.001 se guarda con is_valid_attack_id=true y T9999 con is_valid_attack_id=false
    Y el Módulo 2 excluye estrictamente T9999 de cualquier regla o etiqueta attack.*
  ```

### 3.3 `EP-03`: Módulo 2 — Generación Dinámica y Validación de Reglas Sigma y YARA

#### `HU-06` — Generación Dinámica de Reglas Sigma y YARA con `RULE_TTP_LINKS` (`Must` — MVP v1.0, `QA-44`)
* **Historia**: Como ingeniero de detección, quiero generar y listar borradores Sigma y YARA vinculados a sus TTPs de origen, para acelerar la respuesta defensiva (`RF-006`, `RF-007`).
* **Tareas**: `T-301` (generador Sigma `.yml` + `RULE_TTP_LINKS`), `T-302` (generador YARA `.yar` + `RULE_TTP_LINKS`), `T-305` (`GET /api/v1/jobs/{jobId}/rules` leyendo `file_path` hacia `content`).
* **BDD**:
  ```gherkin
  Escenario: Trazabilidad bidireccional entre TTPs y reglas generadas
    Dado un trabajo con TTPs válidos procesados por el Módulo 2
    Cuando se consultan GET /jobs/{jobId}/cti y GET /jobs/{jobId}/rules
    Entonces los source_ttp_ids de cada regla coinciden con linked_rule_ids de sus TTPs origen
  ```

#### `HU-07` — Validación Determinista, Linting *Overbroad* y Autocorrección Acotada (`Must` — MVP v1.0)
* **Historia**: Como ingeniero de detección, quiero validar cada regla con `pySigma`/`yara-python`, alertar sobre reglas demasiado amplias y reintentar correcciones hasta `MAX_RULE_RETRIES=2` (techo `5`) (`RF-008`, `RF-009`, `RSK-08`).
* **Tareas**: `T-303` (`yaml.safe_load`, `pySigma`, `yara-python`, linting *overbroad*), `T-304` (autocorrección acotada `2`/`5`).
* **BDD**:
  ```gherkin
  Escenario: Autocorrección acotada dentro de MAX_RULE_RETRIES
    Dado una regla YARA con error sintáctico y MAX_RULE_RETRIES=2
    Cuando falla la compilación
    Entonces el sistema reintenta hasta 2 veces (nunca superando 5) y actualiza validation_errors[]
  ```

### 3.4 `EP-04`: Módulo 3 — Interfaz Web Local, Revisión HITL, Retry y Exportación MVP

#### `HU-08` — Dashboard Local, Historial Paginado y Progreso por *Polling* (`Must` — MVP v1.0)
* **Historia**: Como analista de SOC, quiero cargar reportes, ver el historial paginado (`limit=20`) y seguir el progreso vía *polling* en `127.0.0.1` (`RF-011`, `Doc F`).
* **Tareas**: `T-401` (Dashboard HTMX, selector TLP + modal externo, historial paginado + `[Del]`), `T-402` (monitor de progreso por *polling* a `GET /jobs/{jobId}`).
* **BDD**:
  ```gherkin
  Escenario: Seguimiento automático por polling hasta revisión HITL
    Dado que el analista inicia un análisis desde 127.0.0.1
    Cuando el worker avanza hasta READY_FOR_REVIEW
    Entonces la vista actualiza el progreso por polling y habilita el Explorador CTI y el Estudio HITL
  ```

#### `HU-09` — Estudio de Revisión *Human-in-the-Loop* con Bloqueo en `EXPORTING` (`Must` — MVP v1.0, `QA-36`, `QA-39`)
* **Historia**: Como ingeniero de detección, quiero editar, revalidar y aprobar/rechazar reglas sin carreras concurrentes con exportaciones activas (`RF-012`).
* **Tareas**: `T-403` (`PATCH /rules/{ruleId}` con semántica Revalidar/Aprobar y `409 job-exporting-locked`), `T-404` (vista *split-pane* Explorador CTI + Editor HITL).
* **BDD**:
  ```gherkin
  Escenario: Bloqueo de edición durante exportación activa
    Dado un trabajo en estado EXPORTING
    Cuando el usuario envía PATCH /api/v1/jobs/{jobId}/rules/{ruleId}
    Entonces el backend responde HTTP 409 con type "urn:cti-pipeline:error:job-exporting-locked"
  ```

#### `HU-10` — Exportación MVP (`MD`, `JSON`, `ZIP`) y Listado `GET /exports` (`Must` — MVP v1.0, `QA-34`, `QA-41`, `QA-45`)
* **Historia**: Como analista de CTI, quiero exportar en `MD`, `JSON` y `ZIP` solo con reglas aprobadas y ver el historial de artefactos tras refrescar la página (`RF-013A`).
* **Tareas**: `T-405` (`GET /jobs/{jobId}/exports`, `POST /jobs/{jobId}/exports` con `only_approved_rules=true` y `409 unsupported-format` para `html`/`pdf` en v1.0, `GET .../download`), `T-406` (generadores `MD`/`JSON`/`ZIP` y Pantalla 5).
* **BDD**:
  ```gherkin
  Escenario: Reconstrucción del historial de exportaciones tras recarga y filtro de aprobadas
    Dado un trabajo con 3 reglas "approved" y 1 "rejected"
    Cuando el usuario exporta "zip" con only_approved_rules=true y recarga la pantalla P5
    Entonces GET /api/v1/jobs/{jobId}/exports devuelve el artefacto READY y el ZIP contiene solo las 3 reglas aprobadas
    Y si solicita format "pdf" con ENABLE_PDF_EXPORT=false, recibe HTTP 409 "urn:cti-pipeline:error:unsupported-format"

  Escenario: Recuperación export-only ante fallo o lease expirado en EXPORTING (QA-49, QA-50)
    Dado un trabajo con 3 reglas aprobadas cuyo ExportArtifact en PROCESSING supera WORKER_LEASE_TIMEOUT_SEC
    Cuando corre la rutina de recuperación de leases
    Entonces el ExportArtifact pasa a FAILED y JOBS.status vuelve a READY_FOR_REVIEW conservando intactas las 3 reglas aprobadas
  ```

#### `HU-11` — Reintento Controlado de Trabajos Fallidos o Interrumpidos (`Must` — MVP v1.0, `QA-31`)
* **Historia**: Como analista de SOC, quiero reintentar trabajos `FAILED`/`INTERRUPTED` limpiando resultados parciales previos sin volver a subir el archivo (`RF-016`).
* **Tareas**: `T-407` (`POST /jobs/{jobId}/retry` archivando en `JOB_ATTEMPTS` y limpiando M1/M2), `T-408` (botón `[Retry]` en UI).
* **BDD**:
  ```gherkin
  Escenario: Limpieza de filas parciales al reintentar un trabajo fallido
    Dado un trabajo en estado FAILED con 2 IoCs parciales y archivo UUID conservado
    Cuando el usuario invoca POST /api/v1/jobs/{jobId}/retry
    Entonces el sistema responde HTTP 202, incrementa attempt_count, archiva el error en JOB_ATTEMPTS, limpia los 2 IoCs parciales y pasa a QUEUED
  ```

### 3.5 `EP-05`: Extensiones v1.1 (CLI, HTML/PDF, SSE, Caché y Tema)

#### `HU-12` — Interfaz CLI Desatendida para CI/CD (`Should` — v1.1 Sprint 5)
* **Historia**: Como ingeniero DevSecOps, quiero ejecutar el pipeline por CLI para integrarlo en CI/CD (`RF-014`).
* **Tareas**: `T-501` (CLI Python con salida estructurada y códigos de salida estándar).
* **BDD**:
  ```gherkin
  Escenario: Ejecución desatendida por CLI
    Dado un reporte .md válido y credenciales LLM en variables de entorno
    Cuando se ejecuta el comando CLI hacia un directorio de salida
    Entonces escribe JSON, reglas validadas y reporte Markdown y termina con código 0
  ```

#### `HU-13A` — Exportación `HTML`/`PDF` Aislada con `WeasyPrint` (`Should` — v1.1 Sprint 5, `QA-33`, `QA-48`)
* **Historia**: Como analista de CTI, quiero exportar informes HTML/PDF estilizados y aislados con [WeasyPrint](https://doc.courtbouillon.org/weasyprint/stable/) (`RF-013B`).
* **Tareas**: `T-502` (añadir `WeasyPrint` a la imagen v1.1 con `url_fetcher` bloqueado y `ENABLE_PDF_EXPORT=true`).
* **BDD**:
  ```gherkin
  Escenario: Generación segura de PDF sin peticiones de red externa
    Dado ENABLE_PDF_EXPORT=true y un trabajo con etiquetas HTML con URLs externas en el reporte fuente
    Cuando el usuario exporta a formato "pdf"
    Entonces WeasyPrint genera el PDF escapando el HTML no confiable y bloqueando cualquier salida a red
  ```

#### `HU-13B` — *Streaming* SSE Tipado en Tiempo Real (`Should` — v1.1 Sprint 6, `QA-37`, `QA-48`)
* **Historia**: Como analista de SOC, quiero recibir eventos de progreso en tiempo real vía SSE en lugar de *polling*, para mejorar la fluidez de la UI.
* **Tareas**: `T-503` (endpoint SSE `GET /jobs/{jobId}/events` emitiendo `SseEvent` conectado a HTMX).
* **BDD**:
  ```gherkin
  Escenario: Recepción de eventos SSE tipados en tiempo real
    Dado un cliente conectado a GET /api/v1/jobs/{jobId}/events
    Cuando el worker transiciona de EXTRACTING_CTI a GENERATING_RULES
    Entonces emite un evento "stage_update" conforme al esquema SseEvent con job_id, status, stage, progress_pct y timestamp
  ```

#### `HU-14` — Caché Local LLM (`cache_hit`) y Tema Dual Claro/Oscuro WCAG 2.2 AA (`Could` — v1.1 Sprint 7, `QA-15`, `QA-42`, `QA-56`)
* **Historia**: Como usuario frecuente, quiero reutilizar resultados cacheados por SHA-256 (`JobDetail.cache_hit`) y alternar entre tema oscuro y claro con auditoría formal [WCAG 2.2 AA](https://www.w3.org/TR/WCAG22/).
* **Tareas**: `T-504` (caché SQLite por `source_sha256` + modelo exponiendo `cache_hit`), `T-505` (conmutador claro/oscuro y auditoría WCAG 2.2 AA en escritorio/tablet).
* **BDD**:
  ```gherkin
  Escenario: Reutilización de caché LLM y cambio de tema accesible
    Dado un reporte ya procesado con el mismo SHA-256 y modelo LLM
    Cuando se vuelve a procesar con caché habilitada
    Entonces JobDetail devuelve cache_hit igual a true sin invocar nuevamente al proveedor LLM
  ```

### 3.6 Excluidos de v1.x (`Won't have`)

Auto-despliegue SIEM/EDR sin HITL, plataforma web multi-tenant/RBAC, crawlers continuos, OCR de PDFs escaneados, *fine-tuning* de LLMs y diseño móvil `< 768px`.

## 4. Definition of Done (DoD)

* **Funcionalidad y BDD**: Escenarios Gherkin pasando por pruebas automatizadas.
* **Conformidad OpenAPI**: Endpoints alineados con [`Docs/openapi.yaml`](openapi.yaml) (`v1.2.1`) y errores RFC 9457.
* **Pruebas y Cobertura**: Linting + tipado estático en verde; **>= 80 % de cobertura en dominio crítico** (Módulo 1 parsers/ATT&CK y Módulo 2 validadores Sigma/YARA) + pruebas *smoke* de API, workers, `DELETE` purge y UI.
* **Seguridad (`Doc C`)**: SAST en verde (cero `shell=True`, `eval`, `yaml.load`), logs sin CTI/secretos (`RNF-009`), headers CSP/Host y enlace `127.0.0.1`.
* **Contenedor (`RNF-006`)**: Imagen compila limpiamente y corre pruebas *smoke* como usuario no-root.
* **Documentación y Licencia**: Docs afectados actualizados y compatibilidad verificada con licencia **MIT**.

## 5. Secuencia Balanceada de Sprints (`QA-48`)

| Sprint | Release | Enfoque | Historias | Incremento Verificable |
| :---: | :---: | :--- | :--- | :--- |
| **Sprint 1** | **v1.0 MVP** | Fundación segura y persistencia | `HU-01`, `HU-02`, `HU-03` | Docker no-root (`127.0.0.1`, CSP), `/health`, SQLite WAL, claim atómico y `DELETE /jobs`. |
| **Sprint 2** | **v1.0 MVP** | Módulo 1 CTI + ATT&CK `16.1` | `HU-04`, `HU-05` | Ingesta XOR `<= 20 MB`, gate TLP, *chunking* `3000/300`, IoCs y TTPs validados + `GET /cti`. |
| **Sprint 3** | **v1.0 MVP** | Módulo 2 Sigma/YARA + Validación | `HU-06`, `HU-07` | Reglas Sigma/YARA + `RULE_TTP_LINKS`, `GET /rules`, `pySigma`/`yara-python`, linting *overbroad* y auto-fix `<= 2`. |
| **Sprint 4** | **v1.0 MVP** | Módulo 3 UI HITL, Retry y Export MVP | `HU-08`, `HU-09`, `HU-10`, `HU-11` | UI *polling* + paginación, HITL (`409` en `EXPORTING`), `POST /retry`, export `MD`/`JSON`/`ZIP`, `GET /exports` y KPIs sobre `Docs/evaluation_corpus/`. |
| **Sprint 5** | **v1.1 Core** | CLI y Exportación HTML/PDF | `HU-12`, `HU-13A` | CLI desatendida e imagen v1.1 con `WeasyPrint` aislado (`ENABLE_PDF_EXPORT=true`). |
| **Sprint 6** | **v1.1 Realtime** | *Streaming* SSE Tipado | `HU-13B` | Endpoint `GET /jobs/{jobId}/events` (`SseEvent`) integrado en HTMX. |
| **Sprint 7** | **v1.1 Polish** | Caché LLM y Accesibilidad WCAG AA | `HU-14` | Caché LLM (`cache_hit`), tema dual claro/oscuro y auditoría formal WCAG 2.2 AA. |

## 6. Control de Versiones del Documento

| Versión | Fecha | Autor | Descripción del Cambio |
| :--- | :--- | :--- | :--- |
| 1.0 | 2026-11-25 | Fernan Fortich | Creación inicial del Backlog. |
| 1.1 | 2026-11-25 | Fernan Fortich | Separación `HU-11` Retry Must, vertical slice MVP y DoD realista. |
| 1.2 | 2026-11-25 | Fernan Fortich | Armonización QA v2.0 (`QA-18`, `QA-19`, `QA-21`, `QA-28`, `QA-31`..`QA-34`, `QA-36`, `QA-37`, `QA-41`, `QA-42`, `QA-44`, `QA-45`, `QA-48`): diagrama `HU-01..HU-14`, retiro de `WeasyPrint` de `HU-01`, tareas explícitas para todos los `GET`/`DELETE`, BDD para claim/purge/TLP/chunking/retry/SSE y división Sprint 5 / Sprint 6. |
| 1.3 | 2026-11-25 | Fernan Fortich | Freeze QA v4.0 (`QA-54`, `QA-56`, `QA-58`): OpenAPI `v1.2.1`, mermaid con `HU-13A`/`HU-13B`, `HU-14` fijado a Sprint 7 y Sprints 5–7 balanceados. |
