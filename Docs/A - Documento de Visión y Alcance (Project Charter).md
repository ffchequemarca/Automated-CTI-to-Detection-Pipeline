# Documento de Visión y Alcance (Project Charter)

## Pipeline Automatizado de CTI a Reglas de Detección

| Campo | Detalle |
| :--- | :--- |
| **Nombre del Proyecto** | Pipeline Automatizado de CTI a Reglas de Detección (*Automated-CTI-to-Detection-Pipeline*) |
| **Tipo de Proyecto** | Herramienta Open Source de Ingeniería de Detección y Ciberseguridad |
| **Licencia** | MIT License (2026) |
| **Autor / Mantenedor Principal** | Fernan Fortich |
| **Versión del Documento** | 1.3 |
| **Fecha de Actualización** | 25 de noviembre de 2026 |
| **Estado** | Freeze documental tras QA Técnico v4.0 |

## 1. Resumen Ejecutivo y Visión del Proyecto

El proyecto **Pipeline Automatizado de CTI a Reglas de Detección** es una iniciativa Open Source desarrollada en [Python](https://docs.python.org/es/3/) y distribuida en contenedor [Docker](https://docs.docker.com/) que integra modelos de Inteligencia Artificial (LLMs) con validadores deterministas para transformar reportes no estructurados de Inteligencia de Amenazas Cibernéticas (*Cyber Threat Intelligence*, CTI) en artefactos defensivos candidatos, listos para revisión humana (*Human-in-the-Loop*).

Mediante un flujo automatizado, la herramienta analiza narrativas técnicas de amenazas, extrae Tácticas, Técnicas y Procedimientos (TTPs) e Indicadores de Compromiso (IoCs) mapeados al framework [MITRE ATT&CK®](https://attack.mitre.org/), genera y valida dinámicamente reglas [Sigma](https://sigmahq.io/) y [YARA](https://virustotal.github.io/yara/), y ofrece una interfaz gráfica web local *single-user* expuesta únicamente en `127.0.0.1` para revisión y exportación segura.

### Declaración de Visión

* **Para** ingenieros de detección, analistas de SOC, *threat hunters* y analistas de CTI
* **Quienes** enfrentan el reto de convertir rápidamente reportes extensos y heterogéneos de amenazas en controles de detección efectivos
* **El proyecto** *Automated-CTI-to-Detection-Pipeline* es una herramienta Open Source contenerizada en Python impulsada por IA
* **Que** automatiza la extracción de TTPs e IoCs alineados con [MITRE ATT&CK®](https://attack.mitre.org/) y la generación validada de reglas [Sigma](https://sigmahq.io/) y [YARA](https://virustotal.github.io/yara/) con revisión *Human-in-the-Loop*
* **A diferencia de** los procesos manuales lentos, propensos a errores sintácticos o dependientes de soluciones propietarias cerradas
* **Nuestra solución** ofrece un pipeline modular, autocontenido, transparente y extensible que acelera el tiempo de respuesta defensiva ante nuevos vectores de ataque.

## 2. Planteamiento del Problema y Justificación

Los equipos de defensa cibernética reciben diariamente reportes de amenazas en formatos no estructurados que generan tres cuellos de botella: alta latencia (*Time-to-Detection*), inconsistencia en el mapeo manual hacia la [Matriz Enterprise de MITRE ATT&CK®](https://attack.mitre.org/matrices/enterprise/) y fricción repetitiva al escribir y validar reglas [Sigma](https://sigmahq.io/sigma-specification/) y [YARA](https://yara.readthedocs.io/). Publicar el pipeline bajo licencia MIT permite auditar prompts, esquemas y validadores, y adaptarlo a modelos locales o APIs externas.

## 3. Objetivos del Proyecto y Criterios de Éxito

### Objetivos Específicos

1. **Automatizar la extracción de inteligencia estructurada**: Procesar reportes CTI no estructurados en Python utilizando IA y extractores deterministas para identificar TTPs e IoCs.
2. **Estandarizar el mapeo defensivo**: Vincular los comportamientos extraídos con identificadores válidos de [MITRE ATT&CK®](https://attack.mitre.org/techniques/enterprise/), manteniendo trazabilidad hacia el reporte fuente.
3. **Generar reglas de detección accionables**: Producir borradores candidatos de reglas [Sigma](https://sigmahq.io/sigma-specification/) y [YARA](https://yara.readthedocs.io/) con metadatos completos.
4. **Garantizar calidad sintáctica previa a revisión humana**: Validar deterministamente con [pySigma](https://github.com/SigmaHQ/pySigma) y `yara-python` antes de la aprobación *Human-in-the-Loop*.
5. **Facilitar la adopción comunitaria y el despliegue seguro**: Entregar un contenedor [Docker](https://docs.docker.com/) autocontenido con interfaz web local en `127.0.0.1`, persistencia híbrida ([SQLite](https://www.sqlite.org/docs.html) WAL + Volúmenes) y purga controlada de datos sensibles.

### Criterios de Éxito (KPIs Verificables — `QA-23`)

Los KPIs se auditan de forma reproducible contra el corpus versionado en [`Docs/evaluation_corpus/`](evaluation_corpus/README.md) (**v2.0.0**: advisories CISA públicos + fixtures de borde + [`goldens.json`](evaluation_corpus/goldens.json)):

* **En CI (determinista)**: Se valida el presupuesto local (`< 15 s`), extracción de IoCs, catálogo ATT&CK (`enterprise-attack-16.1`) y validadores Sigma/YARA usando respuestas LLM simuladas (*mock*).
* **Benchmark pre-release (LLM real)**: Se ejecuta con perfil de referencia `local-ollama/llama3.1:8b` (o equivalente documentado en los resultados).

| Dimensión | Indicador | Meta (MVP v1.0) | Base de Verificación |
| :--- | :--- | :--- | :--- |
| **Validez de Reglas Sigma** | Reglas generadas que pasan [pySigma](https://github.com/SigmaHQ/pySigma) + `yaml.safe_load` | >= 95 % | `Docs/evaluation_corpus/` (10 reportes, corpus `v2.0.0`) |
| **Validez de Reglas YARA** | Reglas generadas que compilan con `yara-python` ([YARA](https://yara.readthedocs.io/)) | >= 95 % | `Docs/evaluation_corpus/` (`04_cisa_avoslocker_ransomware.html`, `06_cisa_linux_softether.md`) |
| **Integridad del Mapeo ATT&CK** | IDs incluidos en reglas y etiquetas `attack.*` presentes en catálogo `enterprise-attack-16.1` | 100 % | Validación determinista + `goldens.json` |
| **Eficiencia Operativa** | Tiempo local determinista (CI mock) / tiempo total con LLM real | < 15 s local / < 2 min total | Suite CI mock / benchmark `llama3.1:8b` |
| **Reproducibilidad** | Arranque en host limpio con Docker siguiendo `README.md` | <= 5 pasos | Prueba *smoke* en host limpio |

## 4. Alcance del Proyecto (MVP v1.0 vs. v1.1 — `QA-16`)

### 4.1 Dentro del Alcance — Vertical Slice MVP v1.0 (`Must`)

* **Contenerización y despliegue local seguro**: Imagen [Docker](https://docs.docker.com/) no-root con dependencias del Módulo 1 y Módulo 2 integradas (`RNF-006`), persistencia híbrida ([SQLite](https://www.sqlite.org/docs.html) WAL + Volúmenes) y borrado manual/retención (`RF-017`, `DATA_RETENTION_DAYS=30`).
* **Interfaz gráfica web local *single-user***: [FastAPI](https://fastapi.tiangolo.com/es/) + [HTMX](https://htmx.org/docs/) enlazada exclusivamente a `127.0.0.1` (`RNF-007`), con progreso por *polling*, revisión *Human-in-the-Loop* (`RF-012`), reintento controlado (`POST /retry`, `RF-016`) y clasificación `TLP` con confirmación ante LLM externo.
* **Ingesta y extracción CTI (Módulo 1)**: Reportes `.txt`, `.md`, `.html`, `.pdf` o texto hasta `20 MB` (`RF-001`), extracción de IoCs (`value_defanged` + `value_raw`) y TTPs validados contra [MITRE ATT&CK®](https://attack.mitre.org/).
* **Generación y validación de reglas (Módulo 2)**: Reglas [Sigma](https://sigmahq.io/sigma-specification/) y [YARA](https://yara.readthedocs.io/) con validación determinista y autocorrección acotada (default `2`, techo `5`).
* **Exportación MVP (Módulo 3 — `RF-013A`)**: Exportación en `Markdown`, `JSON` y paquete `.zip` exclusivamente con reglas aprobadas (`only_approved_rules=true`).

### 4.2 Alcance Diferido a v1.1 (`Should` / `Could`)

* **Exportación HTML y PDF (`RF-013B`, `HU-13A`)**: Conversión HTML/PDF aislada con [WeasyPrint](https://doc.courtbouillon.org/weasyprint/stable/) (sin acceso a red ni shell) empaquetada en la imagen v1.1 (Sprint 5).
* **Streaming SSE tipado (`HU-13B`, Sprint 6)** y **CLI desatendida para CI/CD (`RF-014`, `HU-12`, Sprint 5)**.
* **Caché local de LLM y tema dual claro/oscuro con auditoría WCAG 2.2 AA (`HU-14`, Sprint 7)**.

### 4.3 Fuera del Alcance (`Won't have` en v1.x)

* Despliegue automático desatendido en SIEMs o EDRs productivos sin revisión *Human-in-the-Loop*.
* Plataforma web multi-usuario / multi-tenant con RBAC empresarial o gestión integral de amenazas (TIP).
* Recolección masiva continua (*crawlers* / *scraping* de feeds privados o dark web).
* OCR nativo para PDFs escaneados sin capa de texto.
* Entrenamiento o *fine-tuning* de modelos fundacionales propios.

## 5. Pilares Funcionales y Flujo del Pipeline

```mermaid
flowchart LR
    A[Reporte CTI <= 20 MB] --> B[Módulo 1: Ingesta, IoCs y TTPs ATT&CK]
    B --> C[Módulo 2: Reglas Sigma/YARA + Validación]
    C --> D[Módulo 3: Revisión HITL en GUI 127.0.0.1]
    D --> E[Exportación MVP: MD / JSON / ZIP]
    E -.-> F[v1.1: HTML / PDF WeasyPrint + SSE + CLI]
```

## 6. Interesados (Stakeholders) y Perfiles de Usuario

| Perfil | Rol / Relación | Necesidad Principal | Valor Aportado |
| :--- | :--- | :--- | :--- |
| **Ingenieros de Detección** | Usuarios primarios | Acelerar creación de borradores Sigma y YARA validados | Reducción de tiempo inicial y metadatos consistentes |
| **Analistas SOC y Threat Hunters** | Usuarios primarios | Responder rápido ante campañas emergentes | IoCs (*defanged*/*raw*) y TTPs ATT&CK trazables |
| **Analistas de CTI** | Usuarios secundarios | Convertir narrativa CTI en artefactos defensivos | Reportes estructurados y paquetes exportables |
| **Mantenedor y Comunidad OSS** | Fernan Fortich / Contribuidores | Arquitectura clara, gobernanza y contenedor reproducible | Código abierto MIT con `SECURITY.md` y `CONTRIBUTING.md` |

## 7. Hoja de Ruta (Roadmap Alineado con `Doc G` — `QA-16`)

| Fase | Release | Enfoque | Entregables Clave |
| :--- | :---: | :--- | :--- |
| **Fase 1** | **v1.0 MVP** | Fundación segura | Docs A–G + `openapi.yaml` + corpus, `Dockerfile` no-root en `127.0.0.1`, `/health`, SQLite WAL, volúmenes, `DELETE /jobs` y *workers*. |
| **Fase 2** | **v1.0 MVP** | Módulo 1 CTI | Parsers TXT/MD/HTML/PDF (`<= 20 MB`), gate TLP, extractor IoCs y TTPs validados contra ATT&CK `16.1`. |
| **Fase 3** | **v1.0 MVP** | Módulo 2 Reglas | Generadores Sigma/YARA con `RULE_TTP_LINKS`, validación `pySigma`/`yara-python` y autocorrección (`<= 2`). |
| **Fase 4** | **v1.0 MVP** | Módulo 3 UI HITL + Export MVP | GUI local *polling*, estudio HITL, `POST /retry`, exportación `MD`/`JSON`/`ZIP` y validación de KPIs sobre `Docs/evaluation_corpus/`. |
| **Fase 5** | **v1.1** | Hardening y Extensiones | **Core (Sprint 5):** CLI (`HU-12`) + `HTML`/`PDF` (`HU-13A` / WeasyPrint). **Realtime (Sprint 6):** SSE tipado (`HU-13B`). **Polish (Sprint 7):** caché LLM + tema dual WCAG AA (`HU-14`). |

## 8. Restricciones, Supuestos y Dependencias

* **Licenciamiento**: Código compatible con licencia **MIT** (inventario de licencias en `Doc D`).
* **Stack (`ADR-006`)**: [Python 3.10+](https://docs.python.org/es/3/), [FastAPI](https://fastapi.tiangolo.com/es/), [HTMX](https://htmx.org/docs/), [SQLite](https://www.sqlite.org/docs.html), [Docker](https://docs.docker.com/), [pySigma](https://github.com/SigmaHQ/pySigma), `yara-python` y [WeasyPrint](https://doc.courtbouillon.org/weasyprint/stable/) (v1.1).
* **Control Humano Obligatorio**: Revisión *Human-in-the-Loop* previa a cualquier uso en producción.

## 9. Gobernanza Open Source (`QA-27`)

* **Mantenedor principal**: Fernan Fortich.
* **Política de seguridad**: Definida en [`SECURITY.md`](../SECURITY.md).
* **Guía de contribuciones**: Definida en [`CONTRIBUTING.md`](../CONTRIBUTING.md).

## 10. Control de Versiones del Documento

| Versión | Fecha | Autor | Descripción del Cambio |
| :--- | :--- | :--- | :--- |
| 1.0 | 2026-11-25 | Fernan Fortich | Creación inicial del Project Charter. |
| 1.1 | 2026-11-25 | Fernan Fortich | Armonización QA v1.0 (`QA-01`, `QA-05`). |
| 1.2 | 2026-11-25 | Fernan Fortich | Armonización QA v2.0 (`QA-16`, `QA-23`, `QA-27`): separación explícita v1.0 MVP vs v1.1 (Fase 4 vs Fase 5), vinculación al corpus versionado `Docs/evaluation_corpus/` y referencias a `SECURITY.md` y `CONTRIBUTING.md`. |
| 1.3 | 2026-11-25 | Fernan Fortich | Freeze QA v4.0 (`QA-54`…`QA-60`): IDs `HU-13A`/`HU-13B`/`HU-14` alineados a Sprints 5–7 y Fase 5 desglosada Core/Realtime/Polish. |
| 1.4 | 2026-11-27 | Fernan Fortich | KPIs alineados al corpus de evaluación `v2.0.0` (advisories CISA públicos + fixtures de borde; fixtures YARA `04`/`06`). |
