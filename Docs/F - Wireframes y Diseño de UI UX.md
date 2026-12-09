# Wireframes y Diseño de UI/UX

## Pipeline Automatizado de CTI a Reglas de Detección

| Campo | Detalle |
| :--- | :--- |
| **Nombre del Proyecto** | Pipeline Automatizado de CTI a Reglas de Detección (*Automated-CTI-to-Detection-Pipeline*) |
| **Documento** | F — Wireframes y Diseño de UI/UX |
| **Stack Frontend (`ADR-006`)** | HTML5 + Jinja2 + [HTMX](https://htmx.org/docs/) + CSS/JS locales embebidos (sin CDNs externos) |
| **Dispositivos Soportados (`QA-47`)** | **Escritorio (`>= 1280px`) y Tablet (`768px–1279px`) únicamente** (móvil `< 768px` fuera de alcance para un workbench de detección SOC) |
| **Estándares de Referencia** | [WCAG 2.2 Nivel AA (W3C)](https://www.w3.org/TR/WCAG22/) y [`Docs/openapi.yaml`](openapi.yaml) (`v1.2.1`) |
| **Documentos Padre** | `B` (SRS v1.2), `D` (Arquitectura v1.2), `E` (Contratos API v1.2) |
| **Licencia** | MIT License (2026) |
| **Autor / Mantenedor Principal** | Fernan Fortich |
| **Versión del Documento** | 1.5 |
| **Fecha de Actualización** | 2 de diciembre de 2026 |
| **Estado** | Freeze documental tras QA Técnico v4.0 |

## 1. Principios de Diseño UX/UI y Sistema Visual

1. **Ergonomía *Dark-First***: El **modo oscuro** sigue siendo el tema por defecto. **`HU-14`** añade el conmutador a modo claro (inversión de la paleta del prototipo, no los hex slate de la tabla) y la auditoría WCAG 2.2 AA de escritorio y tablet.
2. **Seguridad Visible por Defecto**: Cabecera alimentada por `GET /api/v1/health` (`RNF-006`, `RNF-007`, `RNF-009`) mostrando `bind_address` (`127.0.0.1`), `llm_provider` y `llm_mode` (`local` vs. `external`).
3. **Gate de Privacidad TLP (`QA-21`)**: Selector `TLP` en la carga (`TLP:CLEAR`..`TLP:RED`). Si `llm_mode=external` y el analista elige `TLP:AMBER`, `TLP:AMBER+STRICT` o `TLP:RED`, la UI muestra un modal de confirmación explícito antes de enviar `confirm_external_llm=true`.
4. **IoCs *Defanged* por Defecto**: La UI muestra siempre `value_defanged` (`[.]`) y nunca renderiza `value_raw` como enlace clicable, ofreciendo copia segura y copia opcional de `value_raw` para *hunting*.
5. **Progreso Progresivo y Control HITL**: *Polling* HTMX (`GET /jobs/{jobId}` cada `2 s`) en MVP v1.0; SSE tipado (`HU-13B`, Sprint 6) en v1.1. En v1.0, `only_approved_rules=true` es obligatorio (`QA-41`) y la edición de reglas se bloquea (`409`) mientras el trabajo está en `EXPORTING` (`QA-36`).

### Sistema Visual Base (Tokens y Tipografía Local — `QA-47`)

| Token Semántico | Uso Principal | Modo Oscuro (MVP v1.0) | Modo Claro (*Could*, **`HU-14`**) |
| :--- | :--- | :---: | :---: |
| `--bg-canvas` / `--bg-surface` | Fondo principal / paneles | `#0F172A` / `#1E293B` | `#F8FAFC` / `#FFFFFF` |
| `--text-primary` / `--text-muted` | Texto principal (>= 7:1) / secundario | `#F1F5F9` / `#94A3B8` | `#0F172A` / `#475569` |
| `--accent-info` / `--status-valid` | Etapa activa / válido-aprobado | `#38BDF8` / `#22C55E` | `#0284C7` / `#15803D` |
| `--status-warn` / `--status-error` | Aviso TLP-borrador / error | `#F59E0B` / `#EF4444` | `#B45309` / `#B91C1C` |

El tema claro entregado en `HU-14` invierte el prototipo café/marfil bajo `html[data-theme="light"]`. El oscuro conserva café `#2b2118`, marfil `#f7f3e3` y cobre `#a8763e`. Los pares medidos cumplen WCAG 2.2 AA: texto principal, secundario y enlace a **4.5:1** sobre el lienzo y la superficie (enlace oscuro `#c49a5a`, enlace claro `#6b4423`); el cobre decorativo y el borde de foco (`:focus-visible`) a **3:1**. En el tema oscuro, la etiqueta de 10px sobre el relleno cobre `#a8763e` queda en 3.99:1. El botón de la cabecera dice «Tema claro» o «Tema oscuro», guarda la elección en `localStorage` y no usa estilo ni script inline.

* **Tipografía y estilos 100 % locales (cero inline — `QA-47`, `QA-53`)**: Interfaz en pila nativa del sistema (`system-ui, -apple-system, "Segoe UI", sans-serif`); código, IoCs e IDs ATT&CK en pila monoespaciada local (`ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace`). Las plantillas Jinja2/HTMX prohíben estrictamente atributos `style="..."` inline y scripts inline: todos los estilos residen en `/static/css/app.css` para cumplir `style-src 'self'` sin `'unsafe-inline'`.

## 2. Flujo de Usuario (Módulo 3)

```mermaid
flowchart LR
    P1["1. Dashboard + Carga (<= 20 MB, TLP)\n+ Historial Paginado + Borrado"] --> P2["2. Monitor de Progreso\n(Polling MVP / SSE v1.1)"]
    P2 -->|READY_FOR_REVIEW| P3["3. Explorador CTI\n(TTPs + linked_rule_ids + IoCs)"]
    P3 --> P4["4. Estudio HITL de Reglas\n(Revalidar / Aprobar Sigma & YARA)"]
    P4 -->|POST /exports -> EXPORTING| P5["5. Centro de Exportación\n(GET /exports + Descargas)"]
    P2 -->|FAILED / INTERRUPTED| R["Reintento Must\n(POST /retry, RF-016)"]
    R --> P2
```

## 3. Wireframes de Pantallas Principales

### 3.1 Pantalla 1: Dashboard, Ingesta con TLP e Historial Paginado (`QA-18`, `QA-21`, `QA-46`)

```text
+----------------------------------------------------------------------------------+
| [LOGO] CTI-to-Detection  | [● OK] [127.0.0.1] [LLM: local-ollama (Local)]        |
+----------------------------------------------------------------------------------+
|  NUEVO ANÁLISIS CTI (XOR: Archivo o Texto — MAX_UPLOAD_BYTES: 20 MB)             |
|  +----------------------------------------------------------------------------+  |
|  |  [ Subir Archivo ]   |   Pegar Texto           TLP: [ TLP:CLEAR        v ] |  |
|  |  +----------------------------------------------------------------------+  |  |
|  |  |       Arrastra aquí tu reporte (.txt, .md, .html, .pdf <= 20 MB)     |  |  |
|  |  +----------------------------------------------------------------------+  |  |
|  |  [x] Reglas Sigma   [x] Reglas YARA                  [ Iniciar Análisis ]  |  |
|  +----------------------------------------------------------------------------+  |
|                                                                                  |
|  HISTORIAL DE TRABAJOS (GET /jobs?limit=20&offset=0)         [Filtro: Todos v]   |
|  +----------------------------------------------------------------------------+  |
|  | Reporte                | TLP   | Estado           | Reglas | Acciones      |  |
|  |------------------------|-------|------------------|--------|---------------|  |
|  | apt-campaign-2026.pdf  | CLEAR | READY_FOR_REVIEW | 4S / 2Y|[Abrir] [Del]  |  |
|  | ransomware-advisory.md | AMBER | COMPLETED        | 6S / 3Y|[Abrir] [Del]  |  |
|  | phishing-report.html   | GREEN | FAILED           | 0      |[Retry] [Del]  |  |
|  +----------------------------------------------------------------------------+  |
|  Mostrando 1–20 de 42 trabajos         [< Anterior]  Página 1 de 3  [Siguiente >]|
+----------------------------------------------------------------------------------+
```

### 3.2 Pantalla 2: Monitor de Progreso (Polling MVP / SSE v1.1)

```text
+----------------------------------------------------------------------------------+
| <- Volver al Dashboard  |  Job: apt-campaign-2026.pdf  |  Intento #1 | TLP:CLEAR |
+----------------------------------------------------------------------------------+
|  PROGRESO DEL PIPELINE (Estado: GENERATING_RULES)                        60 %    |
|  [✓] Ingesta -> [✓] Extracción CTI -> [●] Generación -> [ ] Validación -> [ ] UI |
|  [======================================>--------------------------]             |
|                                                                                  |
|  * Ante FAILED o INTERRUPTED: botón Must [ Reintentar Trabajo ] (POST /retry).   |
+----------------------------------------------------------------------------------+
```

### 3.3 Pantalla 3: Explorador CTI (`GET /jobs/{jobId}/cti`)

Muestra `value_defanged` por defecto en IoCs, advierte sobre TTPs con `is_valid_attack_id=false` (excluidos de reglas) y enlaza reglas mediante `linked_rule_ids`:

```text
+----------------------------------------------------------------------------------+
| Job: apt-campaign-2026.pdf | [1. CTI Extraído] | 2. Reglas (6) | 3. Exportar     |
+----------------------------------------------------------------------------------+
|  [ TTPs MITRE ATT&CK (5) ]   |   IoCs Defanged (12)      [Buscar / Filtrar...]   |
|  +------------------------------------------+ +-------------------------------+  |
|  | ID ATT&CK  | Táctica    | Técnica | Val. | | EVIDENCIA Y REGLAS VINCULADAS |  |
|  |------------|------------|---------|------| | Técnica: T1059.001 PowerShell |  |
|  | T1059.001* | Execution  | PowerSh.| [✓]  | | Fragmento (source_excerpt):   |  |
|  | T1053.005  | Persistence| Sch.Task| [✓]  | | "The dropper invokes          |  |
|  | T9999      | Unknown    | Invalid | [!]  | |  powershell.exe -enc ..."     |  |
|  |                                          | | Reglas (linked_rule_ids):     |  |
|  |                                          | | -> [Abrir] Sigma: PS Encoded  |  |
|  +------------------------------------------+ +-------------------------------+  |
+----------------------------------------------------------------------------------+
```

### 3.4 Pantalla 4: Estudio de Revisión HITL (`GET /rules`, `PATCH /rules/{ruleId}`)

* **Revalidar**: Envía `PATCH` únicamente con `content` (sin `status`) y actualiza el badge a `valid` o `invalid`.
* **Bloqueo en `EXPORTING` (`QA-36`)**: Mientras `job.status == EXPORTING`, el editor y los botones permanecen en modo solo lectura con aviso claro.

```text
+----------------------------------------------------------------------------------+
| Job: apt-campaign-2026.pdf | 1. CTI Extraído | [2. Reglas (6)] | 3. Exportar     |
+----------------------------------------------------------------------------------+
|  REGLAS (4 Sigma, 2 YARA)  |  EDITOR: sigma_powershell_enc.yml                   |
|  [Todas][Sigma][YARA]      |  Estado: [VALID]   TTPs: T1059.001 (source_ttp_ids) |
|  +-----------------------+ |  +-----------------------------------------------+  |
|  | > [✓] Sigma: PS Enc   | |  | 01  title: Suspicious Encoded PowerShell      |  |
|  |   Estado: approved    | |  | 02  logsource: ...                            |  |
|  |   [!] Sigma: C2 HTTP  | |  | 03  detection: ...                            |  |
|  |   Estado: invalid     | |  +-----------------------------------------------+  |
|  +-----------------------+ |  VALIDADOR (pySigma / yara-python): 0 errores       |
|                            |  [Revalidar]    [Rechazar]    [Aprobar Regla ✓]     |
+----------------------------------------------------------------------------------+
```

### 3.5 Pantalla 5: Centro de Exportación y Descargas (`GET /exports`, `POST /exports` — `QA-34`, `QA-41`, `QA-45`)

Al cargar o refrescar la página, la tabla se hidrata siempre desde **`GET /api/v1/jobs/{jobId}/exports`**. Los formatos habilitados provienen de `HealthResponse.enabled_export_formats` (`md`, `json`, `zip` en v1.0; `html` y `pdf` deshabilitados con etiqueta *v1.1* mientras `ENABLE_PDF_EXPORT=false`):

```text
+----------------------------------------------------------------------------------+
| Job: apt-campaign-2026.pdf | 1. CTI Extraído | 2. Reglas (6) | [3. Exportar]     |
+----------------------------------------------------------------------------------+
|  RESUMEN HITL:  4 Reglas Aprobadas (3 Sigma, 1 YARA) | Política: Solo aprobadas  |
|                                                                                  |
|  GENERAR EXPORTACIÓN (Job -> EXPORTING -> COMPLETED)                             |
|  +----------------------------------------------------------------------------+  |
|  | Disponibles (v1.0): (•) Markdown   ( ) JSON   ( ) ZIP Reglas               |  |
|  | Próximamente (v1.1): [ ] HTML (deshab.)   [ ] PDF WeasyPrint (deshab.)     |  |
|  | [x] Incluir únicamente reglas "approved" (obligatorio en v1.0)             |  |
|  |                                                      [ Generar Artefacto ] |  |
|  +----------------------------------------------------------------------------+  |
|                                                                                  |
|  ARTEFACTOS DEL TRABAJO (GET /api/v1/jobs/{jobId}/exports)                       |
|  +----------------------------------------------------------------------------+  |
|  | Formato  | Estado | Generado        | Contenido                | Acción    |  |
|  |----------|--------|-----------------|--------------------------|-----------|  |
|  | ZIP      | READY  | 25/11 16:08     | 3 .yml + 1 .yar aprob.   |[Descargar]|  |
|  | Markdown | READY  | 25/11 16:07     | Reporte técnico (.md)    |[Descargar]|  |
|  +----------------------------------------------------------------------------+  |
+----------------------------------------------------------------------------------+
```

## 4. Accesibilidad (WCAG 2.2 AA) y Matriz UI <-> API (`Docs/openapi.yaml`)

El objetivo es conformidad con [WCAG 2.2 Nivel AA](https://www.w3.org/TR/WCAG22/) en escritorio y tablet (`>= 768px`). `HU-14` cierra el conmutador claro/oscuro y deja medidos los pares de §1.

| Pantalla / Acción | Endpoint OpenAPI (`/api/v1/...`) | Requisitos |
| :--- | :--- | :--- |
| Barra superior (salud, `127.0.0.1`, `llm_mode`, formatos) | `GET /health` | `RNF-006`, `RNF-007`, `RNF-009` |
| Subir reporte CTI (XOR, `<= 20 MB`, `tlp` + gate) | `POST /jobs` | `RF-001`, `RF-011` |
| Historial paginado (`limit=20`, `offset`) | `GET /jobs` | `RF-015` |
| Eliminar trabajo y purgar volúmenes (`[Del]`) | `DELETE /jobs/{jobId}` | `RF-017` |
| Progreso (*polling* MVP / SSE v1.1) | `GET /jobs/{jobId}` / `GET /jobs/{jobId}/events` | `RF-011`, `RNF-008` |
| Reintentar `FAILED` / `INTERRUPTED` | `POST /jobs/{jobId}/retry` | `RF-016` |
| Explorador CTI (`linked_rule_ids`, `value_defanged`/`value_raw`) | `GET /jobs/{jobId}/cti` | `RF-003`, `RF-004`, `RF-005` |
| Listar, revalidar, aprobar/rechazar reglas | `GET /jobs/{jobId}/rules`, `PATCH /jobs/{jobId}/rules/{ruleId}` | `RF-006`–`RF-008`, `RF-012` |
| Listar, generar y descargar exportaciones | `GET /jobs/{jobId}/exports`, `POST /jobs/{jobId}/exports`, `GET .../download` | `RF-013A`, `RF-013B` |

## 5. Control de Versiones del Documento

| Versión | Fecha | Autor | Descripción del Cambio |
| :--- | :--- | :--- | :--- |
| 1.0 | 2026-11-25 | Fernan Fortich | Creación inicial de Wireframes y Diseño UI/UX. |
| 1.1 | 2026-11-25 | Fernan Fortich | Armonización QA v1.0. |
| 1.2 | 2026-11-25 | Fernan Fortich | Armonización QA v2.0 (`QA-15`, `QA-18`, `QA-21`, `QA-34`, `QA-36`, `QA-39`, `QA-41`, `QA-45`..`QA-47`): corrección crítica `HU-13` -> `HU-14`, hidratación P5 con `GET /exports`, acción `[Del]` (`DELETE /jobs`), selector TLP + modal externo, paginación en P1, alcance Desktop/Tablet (`>= 768px`) y fuentes locales sin CDN. |
| 1.3 | 2026-11-25 | Fernan Fortich | Freeze QA v4.0 (`QA-54`, `QA-55`): OpenAPI `v1.2.1` y SSE referenciado como `HU-13B`. |
| 1.4 | 2026-11-28 | Fernan Fortich | La UI v1.0 usa la paleta del prototipo (`Docs/prototype`: café `#2b2118`, cobre `#a8763e`, marfil `#f7f3e3`). Los hex slate de §1 quedan como referencia del sistema semántico anterior. El tema claro sigue en `HU-14`. |
| 1.5 | 2026-12-02 | Fernan Fortich | `HU-14`: tema claro por inversión del prototipo, conmutador en la cabecera y pares de contraste medidos (texto 4.5:1, cobre de interfaz 3:1). |
