# Synthetic Threat Advisory 01 — Encoded PowerShell Loader

**TLP**: TLP:CLEAR (Synthetic Evaluation Sample)

## Technical Summary
During initial execution, the loader spawns `powershell.exe` with the `-WindowStyle Hidden -EncodedCommand` arguments to decode and execute an in-memory script. The script retrieves a second-stage payload from `stage2.updates-cdn.example` resolving to `198.51.100.42`.

## Observed Indicators
- Domain: `stage2.updates-cdn.example`
- IPv4: `198.51.100.42`
- Command: `powershell.exe -NoP -W Hidden -EncodedCommand SQBFAFgA...`
