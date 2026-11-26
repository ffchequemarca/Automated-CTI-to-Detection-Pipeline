# Política de Seguridad (SECURITY)

## Versiones Soportadas

| Versión | Estado de Soporte |
| :--- | :--- |
| `v1.x` (en diseño / próximo MVP) | Soportada |

## Modelo de Confianza y Alcance de Seguridad

* **Aislamiento local por defecto (`RNF-007`)**: La interfaz web se vincula exclusivamente a `127.0.0.1` sin autenticación de usuarios, operando bajo un modelo explícito de confianza en el usuario autenticado del host (`ADR-007`).
* **Control *Human-in-the-Loop***: Las reglas [Sigma](https://sigmahq.io/sigma-specification/) y [YARA](https://yara.readthedocs.io/) generadas son borradores candidatos y nunca deben desplegarse en SIEM/EDR productivos sin revisión humana previa.
* **Protección de datos CTI**: Reportes clasificados como `TLP:AMBER`, `TLP:AMBER+STRICT` o `TLP:RED` deben procesarse preferiblemente con un proveedor LLM local (`llm_mode=local`).

## Reporte de Vulnerabilidades

Si descubres una vulnerabilidad de seguridad (por ejemplo, *Prompt Injection* que evada validadores, *Command Injection*, fuga de credenciales o *bypass* de aislamiento local):

1. **No abras un Issue público** con detalles explotables.
2. Utiliza el mecanismo de **GitHub Security Advisories** (Private Vulnerability Reporting) del repositorio o contacta directamente al mantenedor principal (Fernan Fortich).
3. Incluye una descripción reproducible, impacto estimado y, si es posible, un reporte CTI sintético o caso de prueba mínimo.

### Tiempos Objetivo de Respuesta

* **Acuse de recibo**: <= 72 horas.
* **Evaluación inicial y severidad**: <= 7 días.
* **Corrección o mitigación documentada**: según severidad (prioridad inmediata para vectores críticos/altos).
