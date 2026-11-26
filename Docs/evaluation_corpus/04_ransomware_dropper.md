# Synthetic Threat Advisory 04 — Obfuscated Dropper and Shadow Copy Inhibition

**TLP**: TLP:CLEAR (Synthetic Evaluation Sample)

## Malware Artifacts (YARA Candidates)
The obfuscated binary (SHA-256: `61b782c93986a98e9ba6fac11beb92e47b36006e3ad08c108515e79fc7eb7aa4`) contains distinctive ASCII strings:
- `SIM_RANSOM_MUTEX_9921`
- `::ENCRYPT_STAGE_READY::`
- `vssadmin.exe delete shadows /all /quiet`

## Behavioral Summary
Before file encryption, the dropper inhibits system recovery by executing `vssadmin.exe delete shadows /all /quiet`.
