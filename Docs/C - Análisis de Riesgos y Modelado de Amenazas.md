# Análisis de Riesgos y Modelado de Amenazas

## Pipeline Automatizado de CTI a Reglas de Detección

| Campo | Detalle |
| :--- | :--- |
| **Nombre del Proyecto** | Pipeline Automatizado de CTI a Reglas de Detección (*Automated-CTI-to-Detection-Pipeline*) |
| **Documento** | C — Análisis de Riesgos y Modelado de Amenazas |
| **Metodologías de Referencia** | [Modelo STRIDE (Microsoft SDL)](https://learn.microsoft.com/es-es/azure/security/develop/threat-modeling-tool-threats), [OWASP Top 10 for LLM Applications](https://genai.owasp.org/llm-top-10/) y [OWASP A05:2025 Injection](https://top10.owasp.org/2025/A05_2025-Injection/) |
| **Documentos Padre** | `A` (Charter v1.2), `B` (SRS v1.2) |
| **Licencia** | MIT License (2026) |
| **Autor / Mantenedor Principal** | Fernan Fortich |
| **Versión del Documento** | 1.3 |
| **Fecha de Actualización** | 25 de noviembre de 2026 |
| **Estado** | Freeze documental tras QA Técnico v4.0 |

## 1. Propósito y Modelo de Confianza Local (`ADR-007`)

Este documento modela las amenazas del sistema bajo [STRIDE](https://learn.microsoft.com/es-es/azure/security/develop/threat-modeling-tool-threats) y [OWASP Top 10 for LLM Applications](https://genai.owasp.org/llm-top-10/). Conforme a la decisión explícita **`ADR-007`** (`Doc D`), la interfaz web local opera sin autenticación (`security: []` en `Docs/openapi.yaml`) bajo un modelo de **confianza en el usuario autenticado del host**, protegido por el enlace obligatorio a `127.0.0.1` (`RNF-007`) y validación estricta de cabeceras `Host`/`Origin`.

## 2. Diagrama de Flujo de Datos (DFD) y Fronteras de Confianza

```mermaid
flowchart TB
    subgraph TB1["Frontera 1: Host Local del Analista (Confianza del SO — ADR-007)"]
        User["Analista / Navegador Local"]
        Files["Reportes CTI Externos (<= 20 MB, TLP)"]
    end

    subgraph TB2["Frontera 2: Contenedor Docker (appuser No-Root, Aislado)"]
        GUI["Módulo 3: FastAPI + HTMX (127.0.0.1, CSP + Host Allowlist)"]
        M1["Módulo 1: pypdf, bs4, iocsearcher/ioc-fanger, Gate TLP y Extractor IA"]
        M2["Módulo 2: Generador Sigma/YARA, pySigma, yara-python y Linting Overbroad"]
        EXP["Exportación: MD/JSON/ZIP (v1.0) + WeasyPrint sin red (v1.1)"]
        VOL["SQLite WAL (ON DELETE CASCADE) + Volúmenes (Purge RF-017 / 30d)"]
    end

    subgraph TB3["Frontera 3: Servicio de Inferencia LLM"]
        LLM["API Externa (HTTPS + Gate TLP) o Modelo Local"]
    end

    Files -->|Entrada No Confiable| User
    User <-->|Solo 127.0.0.1| GUI
    GUI --> M1
    M1 <-->|Prompts Delimitados + JSON Schema| LLM
    M1 -->|TTPs Validados vs ATT&CK| M2
    M2 <-->|Generación y Auto-fix <= 2| LLM
    M2 -->|Reglas para HITL| GUI
    GUI -->|Reglas Aprobadas / DELETE Purge| EXP
    M1 -.-> VOL
    M2 -.-> VOL
    EXP -.-> VOL
```

## 3. Análisis de Amenazas STRIDE

| Categoría STRIDE | Amenaza Identificada | Componente | Controles Adoptados |
| :--- | :--- | :--- | :--- |
| **S — Spoofing** | Acceso LAN no autorizado, *DNS Rebinding* o MITM hacia LLM externo. | Módulo 3 (GUI), LLM | Enlace `127.0.0.1` (`RNF-007`), allowlist `Host`/`Origin`, headers HTTP/CSP (§4.3), TLS estricto saliente. |
| **T — Tampering** | *Prompt Injection* indirecto; reglas sintácticamente válidas pero *overbroad*; *Command Injection*; YAML inseguro. | Módulo 1, Módulo 2, Export | Prompts delimitados, validación ATT&CK (`is_valid_attack_id`), librerías nativas (`shell=False`), `yaml.safe_load`, linting *overbroad*, bloqueo `409` en `EXPORTING` y HITL (`RF-012`). |
| **R — Repudiation** | Falta de trazabilidad de reportes, intentos de reintento o aprobaciones. | Módulo 2, Módulo 3, SQLite | Registro SHA-256, tabla `JOB_ATTEMPTS`, logs estructurados sin CTI (`RNF-009`). |
| **I — Information Disclosure** | Fuga de claves API; envío accidental de CTI `TLP:AMBER`/`RED` a LLM externo; filtración de CTI en logs; permanencia indefinida en disco. | Módulo 1, Módulo 3, Volúmenes, Logs | Variables de entorno (`RNF-004`), gate `tlp` + `confirm_external_llm` (`RF-001`), prohibición de CTI/IoCs en logs por defecto (`RNF-009`), `DELETE /jobs/{jobId}` (`RF-017`) + `ON DELETE CASCADE` + retención `30d`. |
| **D — Denial of Service** | Archivos > 20 MB, PDFs malformados, bucles de autocorrección, doble exportación concurrente o reglas *overbroad* en SIEM. | Módulo 1, Módulo 2, Contenedor | `MAX_UPLOAD_BYTES=20 MB` (`413`), timeouts `30s`/`90s`, `MAX_RULE_RETRIES=2` (cap `5`), `409` ante export concurrente, cuotas Docker y HITL. |
| **E — Elevation of Privilege** | RCE por *Command Injection* o compromiso agravado por ejecución como `root`. | Módulo 1, Conversores, Contenedor | Librerías Python nativas sin shell, `WeasyPrint` diferido a v1.1 (`QA-33`), contenedor no-root (`appuser`). |

## 4. Vectores Críticos y Controles Específicos

### 4.1 *Prompt Injection* Indirecto y Reglas Semánticamente Peligrosas (`RSK-01`, `RSK-08`)
* **Preventivos**: Delimitación estricta de datos CTI, JSON Schema, validación determinista contra catálogo ATT&CK `16.1` (IDs inválidos marcados `is_valid_attack_id=false` y excluidos de reglas), linting heurístico de condiciones excesivamente amplias y aprobación HITL (`only_approved_rules=true` obligatorio en v1.0).
* **Detectivos**: Logs `WARNING` ante IDs inválidos o fallos de esquema (solo conteos/IDs, sin texto CTI), citas `source_excerpt` en UI y revisión humana.
* **Residual realista**: **Medio** hasta contar con suite adversarial y métricas de *overbreadth*.

### 4.2 *Command Injection* en Parsers y Conversores (`RSK-02`)
* **Preventivos**: Librerías Python nativas (`pypdf`, `beautifulsoup4`, `iocsearcher`, `ioc-fanger`, y `WeasyPrint` en v1.1) sin invocar shells externas (`shell=False`), renombrado interno UUID y límite `20 MB`. La imagen MVP v1.0 omite `WeasyPrint` para minimizar superficie de ataque hasta v1.1 (`QA-33`).
* **Detectivos**: SAST en CI bloqueando `shell=True`, `os.system`, `eval`, `exec` y `yaml.load`.

### 4.3 Cabeceras HTTP de Seguridad y Aislamiento de Red (`RSK-03`, `QA-25`)

Todas las respuestas de la interfaz web local en `127.0.0.1` deberán emitir las siguientes cabeceras mínimas obligatorias:

| Cabecera HTTP | Política Mínima Obligatoria | Riesgo Mitigado |
| :--- | :--- | :--- |
| `Content-Security-Policy` | `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'` *(cero atributos `style="..."` ni scripts inline en Jinja2/HTMX; hoja única `/static/css/app.css` — `QA-53`)* | XSS, carga de scripts externos y exfiltración desde navegador |
| `Referrer-Policy` | `no-referrer` | Fuga de rutas/IDs locales hacia orígenes externos |
| `Permissions-Policy` | `geolocation=(), microphone=(), camera=(), usb=()` | Abuso de APIs del navegador |
| `X-Content-Type-Options` | `nosniff` | *MIME sniffing* en descargas y previews |
| `X-Frame-Options` | `DENY` | *Clickjacking* sobre botones de aprobación HITL |
| Allowlist `Host` / `Origin` | Únicamente `127.0.0.1:<puerto>` y `localhost:<puerto>` | *DNS Rebinding* y CSRF desde sitios externos |

### 4.4 Privacidad de CTI TLP, Logs y Purga Segura (`RSK-04`, `RSK-09`, `QA-18`, `QA-21`, `QA-26`)
* **Gate TLP**: Si el trabajo declara `tlp` en `{TLP:AMBER, TLP:AMBER+STRICT, TLP:RED}` y `llm_mode=external`, el backend rechaza la ingesta con `HTTP 422` salvo que el analista envíe explícitamente `confirm_external_llm=true` tras confirmación en UI.
* **Logs sin fuga de CTI**: Por defecto (`INFO`/`WARNING`/`ERROR`), los logs registran únicamente IDs, etapas, conteos y códigos de error; nunca imprimen `raw_text`, `source_excerpt` ni `value_raw` salvo `LOG_LEVEL=DEBUG` + `LOG_INCLUDE_CTI_CONTENT=true`.
* **Purga operable**: `DELETE /api/v1/jobs/{jobId}` (`RF-017`) ejecuta `ON DELETE CASCADE` en SQLite y elimina los archivos físicos en `/data/uploads`, `/data/rules/<job_id>` y `/data/exports/<job_id>`. La purga automática por antigüedad se ejecuta *in-process* mediante `retention_purge_loop` en el `lifespan` de FastAPI (arranque + cada `24 h` vía `asyncio.sleep(86400)`, sin `cron`/`APScheduler` — `Doc D §4.2`, `QA-51`) tras `DATA_RETENTION_DAYS=30`.

## 5. Matriz Consolidada de Riesgos y Controles

| ID | Vector / STRIDE | Prob. | Impacto | Inherente | Controles Preventivos | Controles Detectivos | Residual | SRS |
| :--- | :--- | :---: | :---: | :---: | :--- | :--- | :---: | :--- |
| **RSK-01** | *Prompt Injection* indirecto (T) | Media | Alto | **Crítico** | Delimitación, JSON Schema, ATT&CK `16.1`, HITL | Logs `WARNING` (sin CTI), citas `source_excerpt` | **Medio** | `RF-004`, `RF-005`, `RNF-003` |
| **RSK-02** | *Command Injection* (T/EoP) | Media | Crítico | **Crítico** | Librerías nativas, `shell=False`, UUID, no-root, sin `WeasyPrint` en v1.0 | SAST en CI, timeouts `30s` | **Bajo** | `RF-001`, `RNF-003`, `RNF-006` |
| **RSK-03** | Exposición GUI / *DNS Rebinding* (S/I) | Baja | Alto | **Alto** | `127.0.0.1`, allowlist `Host`/`Origin`, headers CSP/Referrer/Permissions (`§4.3`), `ADR-007` | Log `bind_address`, `/health`, test LAN | **Bajo** | `RF-011`, `RNF-007` |
| **RSK-04** | Fuga credenciales o CTI TLP en API/logs (I) | Media | Alto | **Alto** | Env vars, gate `tlp` + `confirm_external_llm`, logs sin CTI (`RNF-009`), modo local | Escaneo secretos CI, auditoría logs | **Bajo** | `RF-001`, `RF-010`, `RNF-004`, `RNF-009` |
| **RSK-05** | YAML inseguro / XSS-SSRF export (T/I) | Media | Medio | **Medio** | `yaml.safe_load`, escape Jinja2, `WeasyPrint` sin red (v1.1), rutas canónicas | Tests YAML/HTML malicioso y `../` | **Bajo** | `RF-008`, `RF-013B`, `RNF-003` |
| **RSK-06** | DoS / Cuota API / Concurrencia (D) | Media | Medio | **Medio** | `20 MB` (`413`), timeouts `30s`/`90s`, retries `2`/`5`, `409` en `EXPORTING`, cuotas Docker | Métricas por etapa y alertas timeout | **Bajo** | `RF-001`, `RF-009`, `RNF-001` |
| **RSK-07** | Supply chain / Contenedor `root` (EoP) | Media | Alto | **Alto** | `Dockerfile` multietapa no-root, *pinning* de deps | Escaneo CVEs CI, SBOM por release | **Bajo** | `RNF-005`, `RNF-006` |
| **RSK-08** | Reglas válidas pero *overbroad* / FP masivos (T/D) | Media | Alto | **Alto** | Linting heurístico, HITL obligatorio, `only_approved_rules=true` | Revisión `falsepositives` y corpus adversarial | **Medio** | `RF-008`, `RF-012`, `RF-013A` |
| **RSK-09** | Persistencia indefinida de CTI TLP en disco (I) | Media | Medio | **Medio** | `DELETE /jobs/{jobId}` (`RF-017`) + `ON DELETE CASCADE` + `retention_purge_loop` (`DATA_RETENTION_DAYS=30`) | Test de purga DB+volúmenes y auditoría antigüedad | **Bajo** | `RF-017`, `RNF-004` |

## 6. Control de Versiones del Documento

| Versión | Fecha | Autor | Descripción del Cambio |
| :--- | :--- | :--- | :--- |
| 1.0 | 2026-11-25 | Fernan Fortich | Creación inicial del análisis STRIDE. |
| 1.1 | 2026-11-25 | Fernan Fortich | Ajuste de residuales, `RSK-08`, `RSK-09` y allowlist `Host`/`Origin`. |
| 1.2 | 2026-11-25 | Fernan Fortich | Armonización QA v2.0 (`QA-18`, `QA-21`, `QA-25`, `QA-26`, `QA-33`, `QA-43`): tabla concreta de headers CSP/Referrer/Permissions, gate TLP enforceable, `DELETE /jobs/{jobId}` + `ON DELETE CASCADE`, política logs sin CTI, referencia a `ADR-007` y retiro de `WeasyPrint` de la imagen v1.0. |
| 1.3 | 2026-11-25 | Fernan Fortich | Freeze QA v4.0 (`QA-54`, `QA-59`): detalle de `retention_purge_loop` alineado con `Doc D` y CSP/`app.css` (`QA-53`). |
