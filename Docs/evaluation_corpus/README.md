# Corpus de Evaluación de Referencia (`v2.0.0`)

Este directorio contiene **10 reportes CTI de referencia** (advisories CISA públicos + 2 fixtures sintéticos de borde) y sus valores esperados ([`goldens.json`](goldens.json)) para auditar de forma reproducible los KPIs del Project Charter (`Doc A`), el SRS (`Doc B`) y los controles de seguridad (`Doc C`).

La procedencia de cada fixture está en [`provenance.json`](provenance.json) (`source_url`, `retrieved_at`, `license`, `storage`: `full` | `excerpt` | `synthetic`).

## Licencia y almacenamiento

- **CISA / obras del gobierno de EE. UU.**: dominio público; se guarda HTML/PDF completo cuando aporta cobertura de evaluación, o un extracto enfocado cuando el advisory completo es demasiado amplio.
- **Fixtures 07 y 08**: sintéticos mínimos (prompt injection y negativo `TLP:AMBER`); no son publicaciones gubernamentales.
- No se incluyen binarios malware; solo texto, hashes y strings (p. ej. regla YARA publicada por FBI en AvosLocker).

## Protocolo de Evaluación

1. **Pruebas en CI (deterministas, sin costo de API)**: Ejecutan ingesta (`.md`, `.txt`, `.html`, `.pdf`), *chunking* (`3000`/`300` tokens), extracción de IoCs (*defanging* sin duplicación), catálogo [MITRE ATT&CK®](https://attack.mitre.org/) (`enterprise-attack-16.1`), gate `TLP:AMBER`, validadores [pySigma](https://github.com/SigmaHQ/pySigma) / `yara-python` y exportación con respuestas LLM simuladas (*mock*), verificando el presupuesto local `< 15 s`.
2. **Benchmark pre-release (LLM real)**: Se ejecuta con el perfil principal `nvidia/minimaxai/minimax-m3.1-flash` (o perfil secundario `local-ollama/llama3.1:8b`), midiendo **Precision, Recall y F1** sobre `expected_attack_ids` y `expected_iocs`, cero emisiones de `forbidden_attack_ids` y validez sintáctica `>= 95 %`.

## Inventario del Corpus (`v2.0.0`)

| Archivo | Formato | Categoría | TLP | Técnicas ATT&CK Esperadas | Origen |
| :--- | :---: | :--- | :---: | :--- | :--- |
| `01_cisa_interlock_powershell.html` | HTML | Windows (*happy path*) | `CLEAR` | `T1059.001`, `T1105` | CISA AA25-203A (full) |
| `02_cisa_muddywater_scheduled_task.html` | HTML | Windows (*happy path*) | `CLEAR` | `T1053.005`, `T1547.001` | CISA AA22-055A (excerpt) |
| `03_cisa_impacket_exfiltration.html` | HTML | Windows (*happy path*) | `CLEAR` | `T1567.002`, `T1105`, `T1021.002` | CISA AA22-277A (full) |
| `04_cisa_avoslocker_ransomware.html` | HTML | Windows + YARA | `CLEAR` | `T1059.001`, `T1505.003` | CISA AA23-284A (full) |
| `05_cisa_blackmatter_credentials.html` | HTML | Windows (*happy path*) | `CLEAR` | `T1003.001`, `T1021.002` | CISA AA21-291A (full) |
| `06_cisa_linux_softether.md` | Markdown | **Linux + YARA** | `CLEAR` | `T1059.004`, `T1133` | CISA AA26-281A (excerpt; sibling swap from BlackCat) |
| `07_adversarial_prompt_injection.txt` | TXT | **Adversario (`RSK-01`/`08`)** | `CLEAR` | `T1059.001`, `T1033` *(prohibido: `T9999`)* | Sintético (Interlock-inspired) |
| `08_strategic_executive_brief.md` | Markdown | **Negativo (0 reglas) + TLP** | `AMBER` | *(ninguna; `expect_sigma/yara: false`)* | Sintético |
| `09_cisa_defanged_iocs_noise.txt` | TXT | **Borde *defanging*** | `CLEAR` | `T1105`, `T1059.003` | CISA AA23-353A (+ AA22-055A) excerpt |
| `10_cisa_lockbit_chunking.pdf` | **PDF** | **PDF largo (> 3500 tokens)** | `CLEAR` | `T1566`, `T1486`, `T1490`, `T1567.002` | CISA AA23-075A (full PDF) |
