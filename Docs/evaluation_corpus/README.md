# Corpus de Evaluación de Referencia (`QA-23`)

| Campo | Valor |
| :--- | :--- |
| **Versión del corpus** | `1.0.1` (`goldens.json`) |
| **Nota** | `1.0.1` reemplaza el SHA-256 vacío (`e3b0c442…`) del reporte `04` por un hash sintético no vacío (`QA-57`). |

Este directorio contiene **5 reportes CTI sintéticos de referencia** y sus valores esperados (`goldens.json`) para auditar de forma reproducible los KPIs del Project Charter (`Doc A`) y los requisitos `RNF-001` y `RNF-002` (`Doc B`).

## Protocolo de Evaluación

1. **Pruebas en CI (deterministas, sin costo de API)**: Ejecutan ingesta, extracción de IoCs (*defanging*), validación de catálogo [MITRE ATT&CK®](https://attack.mitre.org/) (`enterprise-attack-16.1`), validación sintáctica [pySigma](https://github.com/SigmaHQ/pySigma) / `yara-python` y exportación usando respuestas LLM simuladas (*mock*), verificando el presupuesto local `< 15 s`.
2. **Pruebas de Benchmark con LLM Real (pre-release)**: Se ejecutan contra un modelo de referencia fijado (ej. `llama3.1:8b` local vía Ollama o modelo equivalente documentado en el log de resultados) para verificar validez sintáctica >= 95 %, integridad de IDs ATT&CK = 100 % y latencia total < 2 min por reporte.

## Inventario del Corpus

| Archivo | Formato | Escenario Sintético | Técnicas ATT&CK Esperadas |
| :--- | :---: | :--- | :--- |
| `01_powershell_loader.md` | Markdown | Ejecución de PowerShell codificado + descarga | `T1059.001`, `T1105` |
| `02_scheduled_task_persistence.txt` | TXT | Persistencia mediante tarea programada + registro | `T1053.005`, `T1547.001` |
| `03_c2_exfiltration_advisory.html` | HTML | Baliza HTTPS C2 y exfiltración sobre canal C2 | `T1071.001`, `T1041` |
| `04_ransomware_dropper.md` | Markdown | Dropper con cadenas características (YARA) y borrado de copias | `T1490`, `T1027` |
| `05_credential_dumping_report.txt` | TXT | Volcado de credenciales LSASS y movimiento lateral | `T1003.001`, `T1021.002` |
