import { useMemo, useRef, useState, type ChangeEvent, type ReactNode } from "react";

type IconName =
  | "activity"
  | "archive"
  | "arrow"
  | "back"
  | "check"
  | "chevron"
  | "clock"
  | "code"
  | "copy"
  | "file"
  | "filter"
  | "layers"
  | "lock"
  | "plus"
  | "refresh"
  | "search"
  | "shield"
  | "terminal"
  | "trash"
  | "upload"
  | "x";

const paths: Record<IconName, ReactNode> = {
  activity: (
    <>
      <path d="M3 12h4l2.5-7 5 14 2.5-7h4" />
    </>
  ),
  archive: (
    <>
      <path d="M4 7h16v13H4z" />
      <path d="M2 3h20v4H2zM9 12h6" />
    </>
  ),
  arrow: (
    <>
      <path d="M5 12h14M14 7l5 5-5 5" />
    </>
  ),
  back: (
    <>
      <path d="M19 12H5m5-5-5 5 5 5" />
    </>
  ),
  check: (
    <>
      <path d="m5 12 4 4L19 6" />
    </>
  ),
  chevron: (
    <>
      <path d="m9 18 6-6-6-6" />
    </>
  ),
  clock: (
    <>
      <circle cx="12" cy="12" r="9" />
      <path d="M12 7v5l3 2" />
    </>
  ),
  code: (
    <>
      <path d="m8 9-3 3 3 3M16 9l3 3-3 3M14 5l-4 14" />
    </>
  ),
  copy: (
    <>
      <rect x="8" y="8" width="11" height="11" rx="1" />
      <path d="M16 8V5H5v11h3" />
    </>
  ),
  file: (
    <>
      <path d="M6 3h8l4 4v14H6z" />
      <path d="M14 3v5h5M9 13h6M9 17h4" />
    </>
  ),
  filter: (
    <>
      <path d="M4 5h16l-6 7v6l-4 2v-8z" />
    </>
  ),
  layers: (
    <>
      <path d="m12 3 9 5-9 5-9-5z" />
      <path d="m3 12 9 5 9-5M3 16l9 5 9-5" />
    </>
  ),
  lock: (
    <>
      <rect x="5" y="10" width="14" height="11" rx="2" />
      <path d="M8 10V7a4 4 0 0 1 8 0v3" />
    </>
  ),
  plus: (
    <>
      <path d="M12 5v14M5 12h14" />
    </>
  ),
  refresh: (
    <>
      <path d="M20 7v5h-5M4 17v-5h5" />
      <path d="M6.1 8a7 7 0 0 1 11.4-2L20 8M4 16l2.5 2a7 7 0 0 0 11.4-2" />
    </>
  ),
  search: (
    <>
      <circle cx="10.5" cy="10.5" r="6.5" />
      <path d="m16 16 5 5" />
    </>
  ),
  shield: (
    <>
      <path d="M12 3 4.5 6v5.5c0 4.7 3.2 8 7.5 9.5 4.3-1.5 7.5-4.8 7.5-9.5V6z" />
      <path d="m9 12 2 2 4-4" />
    </>
  ),
  terminal: (
    <>
      <rect x="3" y="4" width="18" height="16" rx="2" />
      <path d="m7 9 3 3-3 3M13 15h4" />
    </>
  ),
  trash: (
    <>
      <path d="M4 7h16M9 7V4h6v3M7 7l1 14h8l1-14M10 11v6M14 11v6" />
    </>
  ),
  upload: (
    <>
      <path d="M12 16V4m0 0L7 9m5-5 5 5" />
      <path d="M5 15v5h14v-5" />
    </>
  ),
  x: (
    <>
      <path d="m7 7 10 10M17 7 7 17" />
    </>
  ),
};

function Icon({ name, size = 18 }: { name: IconName; size?: number }) {
  return (
    <svg aria-hidden="true" className="icon" viewBox="0 0 24 24" width={size} height={size}>
      {paths[name]}
    </svg>
  );
}

type Job = {
  id: number;
  name: string;
  type: string;
  tlp: "CLEAR" | "GREEN" | "AMBER";
  state: "Listo para revisión" | "Completado" | "Procesando" | "Fallido";
  rules: string;
  created: string;
  progress?: number;
};

const initialJobs: Job[] = [
  {
    id: 1,
    name: "apt-campaign-2026.pdf",
    type: "PDF · 4.2 MB",
    tlp: "CLEAR",
    state: "Listo para revisión",
    rules: "4 Sigma · 2 YARA",
    created: "Hoy, 09:42",
  },
  {
    id: 2,
    name: "ransomware-advisory.md",
    type: "MD · 126 KB",
    tlp: "AMBER",
    state: "Completado",
    rules: "6 Sigma · 3 YARA",
    created: "Ayer, 16:18",
  },
  {
    id: 3,
    name: "operation-sable.txt",
    type: "TXT · 84 KB",
    tlp: "GREEN",
    state: "Procesando",
    rules: "Extrayendo IoCs",
    created: "Ayer, 11:07",
    progress: 64,
  },
  {
    id: 4,
    name: "phishing-report.html",
    type: "HTML · 212 KB",
    tlp: "GREEN",
    state: "Fallido",
    rules: "Sin reglas",
    created: "24 nov, 14:31",
  },
];

type View = "dashboard" | "progress" | "cti" | "rules" | "export";
type ReviewView = "cti" | "rules" | "export";
type RuleKind = "sigma" | "yara";
type RuleStatus = "draft" | "approved" | "rejected";

type DetectionRule = {
  id: string;
  kind: RuleKind;
  filename: string;
  title: string;
  status: RuleStatus;
  valid: boolean;
  sourceTtpIds: string[];
  validationErrors: string[];
  content: string;
};

type ExportArtifact = {
  id: string;
  format: "md" | "json" | "zip";
  status: "READY" | "PROCESSING" | "FAILED";
  generated: string;
  contents: string;
};

const pipelineSteps = [
  { title: "Ingesta", detail: "Documento normalizado", time: "0.8 s" },
  { title: "Extracción CTI", detail: "5 TTPs · 12 IoCs", time: "8.4 s" },
  { title: "Generación", detail: "6 reglas candidatas", time: "14.2 s" },
  { title: "Validación", detail: "pySigma + YARA", time: "3.1 s" },
  { title: "Revisión HITL", detail: "Acción humana", time: "Pendiente" },
];

const ttps = [
  {
    id: "T1059.001",
    tactic: "Execution",
    name: "PowerShell",
    confidence: 96,
    valid: true,
    rules: ["SIG-001", "YAR-004"],
    excerpt:
      "The dropper invokes powershell.exe with an encoded command to retrieve the second-stage payload from the compromised host.",
  },
  {
    id: "T1053.005",
    tactic: "Persistence",
    name: "Scheduled Task / Job",
    confidence: 91,
    valid: true,
    rules: ["SIG-002"],
    excerpt:
      "A scheduled task named SystemHealthCheck is created to execute the payload at every user logon.",
  },
  {
    id: "T1105",
    tactic: "Command & Control",
    name: "Ingress Tool Transfer",
    confidence: 88,
    valid: true,
    rules: ["SIG-003", "YAR-005"],
    excerpt:
      "Additional tooling is transferred from the remote infrastructure over an encrypted HTTPS channel.",
  },
  {
    id: "T1027",
    tactic: "Defense Evasion",
    name: "Obfuscated Files",
    confidence: 83,
    valid: true,
    rules: ["YAR-006"],
    excerpt:
      "The loader contains multiple layers of string obfuscation and resolves APIs at runtime.",
  },
  {
    id: "T9999",
    tactic: "Unknown",
    name: "Unmapped behavior",
    confidence: 42,
    valid: false,
    rules: [],
    excerpt: "Observed behavior could not be mapped to the Enterprise ATT&CK 16.1 catalog.",
  },
];

const iocs = [
  { type: "DOMAIN", value: "update-check[.]cloud", context: "C2 principal", confidence: "Alta" },
  { type: "IPV4", value: "185[.]225[.]73[.]14", context: "Servidor staging", confidence: "Alta" },
  {
    type: "SHA256",
    value: "a92d7f…5e31b4",
    context: "Payload de segunda etapa",
    confidence: "Alta",
  },
  {
    type: "URL",
    value: "hxxps://cdn-sync[.]site/api/v2",
    context: "Descarga de payload",
    confidence: "Media",
  },
  {
    type: "EMAIL",
    value: "billing@contoso-secure[.]com",
    context: "Remitente phishing",
    confidence: "Media",
  },
];

const initialRules: DetectionRule[] = [
  {
    id: "SIG-001",
    kind: "sigma",
    filename: "sigma_powershell_enc.yml",
    title: "Suspicious Encoded PowerShell",
    status: "approved",
    valid: true,
    sourceTtpIds: ["T1059.001"],
    validationErrors: [],
    content: `title: Suspicious Encoded PowerShell
id: a1b2c3d4-e5f6-7890-abcd-ef1234567890
status: experimental
description: Detects PowerShell launched with encoded command flags.
references:
  - https://attack.mitre.org/techniques/T1059/001/
author: CTI-to-Detection Pipeline
date: 2026/11/25
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\\powershell.exe'
    CommandLine|contains:
      - '-EncodedCommand'
      - '-enc '
  condition: selection
falsepositives:
  - Legitimate admin automation
level: high
tags:
  - attack.execution
  - attack.t1059.001`,
  },
  {
    id: "SIG-002",
    kind: "sigma",
    filename: "sigma_scheduled_task.yml",
    title: "Scheduled Task Persistence",
    status: "approved",
    valid: true,
    sourceTtpIds: ["T1053.005"],
    validationErrors: [],
    content: `title: Suspicious Scheduled Task Creation
id: b2c3d4e5-f6a7-8901-bcde-f12345678901
status: experimental
description: Detects creation of scheduled task SystemHealthCheck at logon.
references:
  - https://attack.mitre.org/techniques/T1053/005/
author: CTI-to-Detection Pipeline
date: 2026/11/25
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4698
    TaskName|contains: 'SystemHealthCheck'
  condition: selection
falsepositives:
  - Custom IT health scripts
level: medium
tags:
  - attack.persistence
  - attack.t1053.005`,
  },
  {
    id: "SIG-003",
    kind: "sigma",
    filename: "sigma_c2_http.yml",
    title: "C2 HTTP Tool Transfer",
    status: "draft",
    valid: false,
    sourceTtpIds: ["T1105"],
    validationErrors: [
      "pySigma: detection.condition references undefined field 'selection_url'",
      "Missing required key: logsource.category",
    ],
    content: `title: Suspicious Ingress Tool Transfer over HTTPS
id: c3d4e5f6-a7b8-9012-cdef-123456789012
status: experimental
description: Detects HTTPS downloads from staging domains observed in CTI.
references:
  - https://attack.mitre.org/techniques/T1105/
author: CTI-to-Detection Pipeline
date: 2026/11/25
logsource:
  product: windows
detection:
  selection:
    DestinationHostname|contains:
      - 'cdn-sync.site'
      - 'update-check.cloud'
  condition: selection_url
falsepositives:
  - Unknown
level: high
tags:
  - attack.command_and_control
  - attack.t1105`,
  },
  {
    id: "YAR-004",
    kind: "yara",
    filename: "yara_powershell_dropper.yar",
    title: "PowerShell Dropper Strings",
    status: "approved",
    valid: true,
    sourceTtpIds: ["T1059.001"],
    validationErrors: [],
    content: `rule PowerShell_Encoded_Dropper
{
    meta:
        description = "Detects encoded PowerShell dropper strings from CTI report"
        author = "CTI-to-Detection Pipeline"
        date = "2026-11-25"
        reference = "T1059.001"
        tlp = "CLEAR"

    strings:
        $ps1 = "powershell.exe" ascii wide nocase
        $enc = /-enc(odedcommand)?/i ascii wide
        $b64 = /[A-Za-z0-9+\\/]{40,}={0,2}/ ascii

    condition:
        filesize < 2MB and $ps1 and $enc and $b64
}`,
  },
  {
    id: "YAR-005",
    kind: "yara",
    filename: "yara_c2_staging.yar",
    title: "C2 Staging Domains",
    status: "draft",
    valid: true,
    sourceTtpIds: ["T1105"],
    validationErrors: [],
    content: `rule C2_Staging_Infrastructure
{
    meta:
        description = "Matches staging domains and paths from ingress tool transfer"
        author = "CTI-to-Detection Pipeline"
        date = "2026-11-25"
        reference = "T1105"
        tlp = "CLEAR"

    strings:
        $d1 = "update-check.cloud" ascii wide nocase
        $d2 = "cdn-sync.site" ascii wide nocase
        $p1 = "/api/v2" ascii wide

    condition:
        any of ($d*) and $p1
}`,
  },
  {
    id: "YAR-006",
    kind: "yara",
    filename: "yara_obfuscated_loader.yar",
    title: "Obfuscated Loader",
    status: "rejected",
    valid: true,
    sourceTtpIds: ["T1027"],
    validationErrors: [],
    content: `rule Obfuscated_Runtime_Loader
{
    meta:
        description = "Detects multi-layer string obfuscation and dynamic API resolve"
        author = "CTI-to-Detection Pipeline"
        date = "2026-11-25"
        reference = "T1027"
        tlp = "CLEAR"

    strings:
        $a1 = "GetProcAddress" ascii
        $a2 = "LoadLibraryA" ascii
        $x1 = { 48 8B ?? ?? 48 85 ?? 74 ?? E8 }

    condition:
        uint16(0) == 0x5A4D and all of ($a*) and $x1
}`,
  },
];

const initialExports: ExportArtifact[] = [
  {
    id: "exp-zip-1",
    format: "zip",
    status: "READY",
    generated: "25/11 16:08",
    contents: "3 .yml + 1 .yar aprobadas",
  },
  {
    id: "exp-md-1",
    format: "md",
    status: "READY",
    generated: "25/11 16:07",
    contents: "Reporte técnico (.md)",
  },
];

function WorkflowNav({
  active,
  ruleCount,
  onNavigate,
}: {
  active: ReviewView;
  ruleCount: number;
  onNavigate: (view: ReviewView) => void;
}) {
  return (
    <nav className="workflow-nav" aria-label="Etapas de revisión">
      <button className={active === "cti" ? "active" : ""} onClick={() => onNavigate("cti")}>
        <span>01</span>CTI extraído <small>17</small>
      </button>
      <button className={active === "rules" ? "active" : ""} onClick={() => onNavigate("rules")}>
        <span>02</span>Reglas <small>{String(ruleCount).padStart(2, "0")}</small>
      </button>
      <button className={active === "export" ? "active" : ""} onClick={() => onNavigate("export")}>
        <span>03</span>Exportar
      </button>
    </nav>
  );
}

function ProgressScreen({
  job,
  onBack,
  onExplore,
  onRetry,
}: {
  job: Job;
  onBack: () => void;
  onExplore: () => void;
  onRetry: () => void;
}) {
  const isFailed = job.state === "Fallido";
  const isRunning = job.state === "Procesando";
  const progress = isFailed ? 35 : isRunning ? (job.progress ?? 64) : 90;
  const activeIndex = isFailed ? 1 : isRunning ? 2 : 4;

  return (
    <main className="workspace-page">
      <div className="workspace-toolbar">
        <button className="back-link" onClick={onBack}>
          <Icon name="back" size={16} /> Volver al dashboard
        </button>
        <div className="job-identity">
          <span>{job.name}</span>
          <span className={`tlp-badge tlp-${job.tlp.toLowerCase()}`}>TLP:{job.tlp}</span>
          <span>Intento #1</span>
        </div>
      </div>

      <section className="workspace-title">
        <div>
          <div className="eyebrow">
            <span>PANTALLA 02 / MONITOR</span>
            <span className="eyebrow-line" />
          </div>
          <h1>
            Estado del <em>pipeline.</em>
          </h1>
        </div>
        <div className="progress-readout">
          <strong>{progress}%</strong>
          <span>
            {isFailed
              ? "Pipeline interrumpido"
              : isRunning
                ? "Generando reglas"
                : "Listo para revisión"}
          </span>
        </div>
      </section>

      <section className={`monitor-card ${isFailed ? "failed" : ""}`}>
        <div className="monitor-summary">
          <div className="live-state">
            <span className={isRunning ? "pulse" : ""} />
            <div>
              <small>ESTADO ACTUAL</small>
              <strong>
                {isFailed
                  ? "EXTRACTION_FAILED"
                  : isRunning
                    ? "GENERATING_RULES"
                    : "READY_FOR_REVIEW"}
              </strong>
            </div>
          </div>
          <p>
            {isFailed
              ? "El extractor no pudo completar el documento. Los datos parciales se conservaron."
              : isRunning
                ? "Construyendo candidatos Sigma y YARA a partir de los comportamientos ATT&CK."
                : "La extracción y validación concluyeron. Los artefactos esperan revisión humana."}
          </p>
          <span className="elapsed">
            <Icon name="clock" size={14} /> 00:26 transcurridos
          </span>
        </div>
        <div className="progress-track">
          <i style={{ width: `${progress}%` }} />
        </div>

        <div className="stage-grid">
          {pipelineSteps.map((step, index) => {
            const state =
              index < activeIndex
                ? "complete"
                : index === activeIndex
                  ? isFailed
                    ? "error"
                    : "active"
                  : "";
            return (
              <div className={`stage ${state}`} key={step.title}>
                <div className="stage-marker">
                  {state === "complete" ? (
                    <Icon name="check" size={14} />
                  ) : state === "error" ? (
                    <Icon name="x" size={13} />
                  ) : (
                    index + 1
                  )}
                </div>
                <span className="stage-index">0{index + 1}</span>
                <h3>{step.title}</h3>
                <p>{step.detail}</p>
                <small>
                  {state === "active" ? "En curso" : state === "error" ? "Error" : step.time}
                </small>
              </div>
            );
          })}
        </div>
      </section>

      <div className="monitor-lower">
        <section className="activity-card">
          <div className="subcard-heading">
            <span>
              <Icon name="terminal" size={16} /> Actividad de ejecución
            </span>
            <small>Actualización automática · 2 s</small>
          </div>
          <div className="activity-log">
            <p>
              <time>09:42:18</time>
              <span className="log-ok">OK</span>Catálogo ATT&amp;CK 16.1 cargado y verificado
            </p>
            <p>
              <time>09:42:20</time>
              <span className="log-ok">OK</span>12 indicadores normalizados y defanged
            </p>
            <p>
              <time>09:42:24</time>
              <span>INFO</span>5 comportamientos vinculados a técnicas ATT&amp;CK
            </p>
            <p>
              <time>09:42:28</time>
              <span>INFO</span>Generando reglas Sigma para telemetría Windows
            </p>
            <p className={isFailed ? "log-error" : "log-current"}>
              <time>09:42:31</time>
              <span>{isFailed ? "ERR" : "RUN"}</span>
              {isFailed
                ? "PDF parser: objeto de referencia no resuelto"
                : "Validando sintaxis con pySigma y yara-python_"}
            </p>
          </div>
        </section>

        <aside className="run-card">
          <div className="subcard-heading">
            <span>Parámetros de ejecución</span>
          </div>
          <dl>
            <div>
              <dt>Proveedor LLM</dt>
              <dd>Ollama · local</dd>
            </div>
            <div>
              <dt>Modelo</dt>
              <dd>llama3.1:8b</dd>
            </div>
            <div>
              <dt>Privacidad</dt>
              <dd>TLP:{job.tlp}</dd>
            </div>
            <div>
              <dt>Catálogo</dt>
              <dd>Enterprise 16.1</dd>
            </div>
            <div>
              <dt>Retención</dt>
              <dd>30 días</dd>
            </div>
          </dl>
          {isFailed ? (
            <button className="secondary-action danger-action" onClick={onRetry}>
              <Icon name="refresh" size={16} /> Reintentar trabajo
            </button>
          ) : (
            <button className="primary-button" disabled={isRunning} onClick={onExplore}>
              {isRunning ? "Procesamiento en curso" : "Explorar inteligencia"}{" "}
              <Icon name="arrow" size={16} />
            </button>
          )}
        </aside>
      </div>
    </main>
  );
}

function CtiExplorer({
  job,
  ruleCount,
  onBack,
  onProgress,
  onNavigate,
  onOpenRule,
  onCopy,
}: {
  job: Job;
  ruleCount: number;
  onBack: () => void;
  onProgress: () => void;
  onNavigate: (view: ReviewView) => void;
  onOpenRule: (ruleId: string) => void;
  onCopy: (value: string) => void;
}) {
  const [selectedTtp, setSelectedTtp] = useState(ttps[0]);
  const [iocQuery, setIocQuery] = useState("");
  const visibleIocs = iocs.filter((ioc) =>
    ioc.value.toLowerCase().includes(iocQuery.toLowerCase()),
  );

  return (
    <main className="workspace-page cti-page">
      <div className="workspace-toolbar">
        <button className="back-link" onClick={onBack}>
          <Icon name="back" size={16} /> Volver al dashboard
        </button>
        <div className="job-identity">
          <span>{job.name}</span>
          <span className={`tlp-badge tlp-${job.tlp.toLowerCase()}`}>TLP:{job.tlp}</span>
        </div>
      </div>

      <WorkflowNav active="cti" ruleCount={ruleCount} onNavigate={onNavigate} />

      <section className="cti-heading">
        <div>
          <div className="eyebrow">
            <span>PANTALLA 03 / EXPLORADOR</span>
            <span className="eyebrow-line" />
          </div>
          <h1>
            Inteligencia <em>estructurada.</em>
          </h1>
        </div>
        <button className="outline-button" onClick={onProgress}>
          <Icon name="activity" size={15} /> Ver ejecución
        </button>
      </section>

      <div className="intel-summary">
        <div>
          <small>Técnicas ATT&amp;CK</small>
          <strong>05</strong>
          <span>4 verificadas</span>
        </div>
        <div>
          <small>Indicadores</small>
          <strong>12</strong>
          <span>100% defanged</span>
        </div>
        <div>
          <small>Evidencias</small>
          <strong>08</strong>
          <span>Con trazabilidad</span>
        </div>
        <div>
          <small>Reglas vinculadas</small>
          <strong>06</strong>
          <span>4 Sigma · 2 YARA</span>
        </div>
      </div>

      <section className="intel-workspace">
        <div className="ttp-list-pane">
          <div className="pane-heading">
            <div>
              <span className="section-number">A</span>
              <h2>TTPs MITRE ATT&amp;CK</h2>
            </div>
            <span>5 resultados</span>
          </div>
          <div className="ttp-list">
            {ttps.map((ttp) => (
              <button
                className={selectedTtp.id === ttp.id ? "selected" : ""}
                onClick={() => setSelectedTtp(ttp)}
                key={ttp.id}
              >
                <span className={`validity ${ttp.valid ? "valid" : "invalid"}`}>
                  {ttp.valid ? <Icon name="check" size={12} /> : <Icon name="x" size={12} />}
                </span>
                <span className="ttp-main">
                  <strong>{ttp.id}</strong>
                  <b>{ttp.name}</b>
                  <small>{ttp.tactic}</small>
                </span>
                <span className="confidence">{ttp.confidence}%</span>
                <Icon name="chevron" size={15} />
              </button>
            ))}
          </div>
        </div>

        <article className="evidence-pane">
          <div className="pane-heading">
            <div>
              <span className="section-number">B</span>
              <h2>Evidencia y trazabilidad</h2>
            </div>
            <span className={selectedTtp.valid ? "verified" : "unverified"}>
              {selectedTtp.valid ? "ID verificado" : "Excluido"}
            </span>
          </div>
          <div className="technique-hero">
            <span>{selectedTtp.id}</span>
            <div>
              <h3>{selectedTtp.name}</h3>
              <p>{selectedTtp.tactic} · Enterprise</p>
            </div>
            <strong>
              {selectedTtp.confidence}
              <small>% confianza</small>
            </strong>
          </div>
          <div className="evidence-section">
            <label>Fragmento de origen</label>
            <blockquote>“{selectedTtp.excerpt}”</blockquote>
            <p>
              <Icon name="file" size={13} /> Página 7 · párrafo 3 · {job.name}
            </p>
          </div>
          <div className="linked-rules">
            <label>Reglas vinculadas</label>
            {selectedTtp.rules.length ? (
              selectedTtp.rules.map((rule) => {
                const meta = initialRules.find((item) => item.id === rule);
                return (
                  <button key={rule} onClick={() => onOpenRule(rule)}>
                    <span>
                      <Icon name={meta?.kind === "yara" ? "code" : "layers"} size={15} />
                    </span>
                    <div>
                      <strong>
                        {meta?.kind === "yara" ? "YARA" : "SIGMA"} · {rule}
                      </strong>
                      <small>{meta?.title ?? `Suspicious ${selectedTtp.name} activity`}</small>
                    </div>
                    <Icon name="chevron" size={15} />
                  </button>
                );
              })
            ) : (
              <p className="no-rules">Sin reglas: la técnica no pertenece al catálogo validado.</p>
            )}
          </div>
        </article>
      </section>

      <section className="ioc-card">
        <div className="pane-heading">
          <div>
            <span className="section-number">C</span>
            <h2>Indicadores de compromiso</h2>
          </div>
          <label className="search">
            <Icon name="search" size={15} />
            <input
              value={iocQuery}
              onChange={(event) => setIocQuery(event.target.value)}
              placeholder="Buscar IoC…"
            />
          </label>
        </div>
        <div className="ioc-table">
          <div className="ioc-row ioc-header">
            <span>Tipo</span>
            <span>Valor seguro</span>
            <span>Contexto</span>
            <span>Confianza</span>
            <span />
          </div>
          {visibleIocs.map((ioc) => (
            <div className="ioc-row" key={ioc.value}>
              <span className="ioc-type">{ioc.type}</span>
              <code>{ioc.value}</code>
              <span>{ioc.context}</span>
              <span className="ioc-confidence">
                <i />
                {ioc.confidence}
              </span>
              <button onClick={() => onCopy(ioc.value)} aria-label={`Copiar ${ioc.value}`}>
                <Icon name="copy" size={15} />
              </button>
            </div>
          ))}
        </div>
      </section>
    </main>
  );
}

function RulesStudio({
  job,
  rules,
  selectedRuleId,
  onSelectRule,
  onChangeContent,
  onRevalidate,
  onReject,
  onApprove,
  onBack,
  onNavigate,
}: {
  job: Job;
  rules: DetectionRule[];
  selectedRuleId: string;
  onSelectRule: (id: string) => void;
  onChangeContent: (id: string, content: string) => void;
  onRevalidate: (id: string) => void;
  onReject: (id: string) => void;
  onApprove: (id: string) => void;
  onBack: () => void;
  onNavigate: (view: ReviewView) => void;
}) {
  const [filter, setFilter] = useState<"all" | RuleKind>("all");
  const visible = rules.filter((rule) => filter === "all" || rule.kind === filter);
  const selected = rules.find((rule) => rule.id === selectedRuleId) ?? visible[0] ?? rules[0];
  const sigmaCount = rules.filter((rule) => rule.kind === "sigma").length;
  const yaraCount = rules.filter((rule) => rule.kind === "yara").length;

  if (!selected) {
    return null;
  }

  return (
    <main className="workspace-page rules-page">
      <div className="workspace-toolbar">
        <button className="back-link" onClick={onBack}>
          <Icon name="back" size={16} /> Volver al dashboard
        </button>
        <div className="job-identity">
          <span>{job.name}</span>
          <span className={`tlp-badge tlp-${job.tlp.toLowerCase()}`}>TLP:{job.tlp}</span>
        </div>
      </div>

      <WorkflowNav active="rules" ruleCount={rules.length} onNavigate={onNavigate} />

      <section className="cti-heading">
        <div>
          <div className="eyebrow">
            <span>PANTALLA 04 / HITL</span>
            <span className="eyebrow-line" />
          </div>
          <h1>
            Estudio de <em>reglas.</em>
          </h1>
        </div>
        <p className="rules-summary-note">
          {sigmaCount} Sigma · {yaraCount} YARA · revisión humana antes de exportar
        </p>
      </section>

      <section className="rules-workspace">
        <aside className="rules-list-pane">
          <div className="pane-heading">
            <div>
              <span className="section-number">A</span>
              <h2>Reglas candidatas</h2>
            </div>
            <span>{visible.length} visibles</span>
          </div>
          <div className="rule-filters" role="tablist" aria-label="Filtrar reglas">
            <button className={filter === "all" ? "active" : ""} onClick={() => setFilter("all")}>
              Todas
            </button>
            <button
              className={filter === "sigma" ? "active" : ""}
              onClick={() => setFilter("sigma")}
            >
              Sigma
            </button>
            <button className={filter === "yara" ? "active" : ""} onClick={() => setFilter("yara")}>
              YARA
            </button>
          </div>
          <div className="rules-list">
            {visible.map((rule) => (
              <button
                key={rule.id}
                className={selected.id === rule.id ? "selected" : ""}
                onClick={() => onSelectRule(rule.id)}
              >
                <span className={`validity ${rule.valid ? "valid" : "invalid"}`}>
                  {rule.valid ? <Icon name="check" size={12} /> : <Icon name="x" size={12} />}
                </span>
                <span className="rule-main">
                  <strong>
                    {rule.kind === "sigma" ? "Sigma" : "YARA"}: {rule.title}
                  </strong>
                  <small>
                    {rule.id} · {rule.filename}
                  </small>
                  <em className={`rule-status status-${rule.status}`}>{rule.status}</em>
                </span>
                <Icon name="chevron" size={15} />
              </button>
            ))}
          </div>
        </aside>

        <article className="rule-editor-pane">
          <div className="pane-heading">
            <div>
              <span className="section-number">B</span>
              <h2>Editor: {selected.filename}</h2>
            </div>
            <span className={selected.valid ? "verified" : "unverified"}>
              {selected.valid ? "VALID" : "INVALID"}
            </span>
          </div>

          <div className="rule-meta-bar">
            <div>
              <small>Estado HITL</small>
              <strong className={`rule-status status-${selected.status}`}>{selected.status}</strong>
            </div>
            <div>
              <small>TTPs origen</small>
              <strong>{selected.sourceTtpIds.join(", ") || "—"}</strong>
            </div>
            <div>
              <small>Tipo</small>
              <strong>{selected.kind === "sigma" ? "Sigma YAML" : "YARA"}</strong>
            </div>
          </div>

          <label className="rule-editor-label" htmlFor="rule-content">
            Contenido de la regla
          </label>
          <textarea
            id="rule-content"
            className="rule-editor"
            spellCheck={false}
            value={selected.content}
            onChange={(event) => onChangeContent(selected.id, event.target.value)}
            aria-label={`Contenido de ${selected.filename}`}
          />

          <div className="validator-panel">
            <div className="subcard-heading">
              <span>
                <Icon name="shield" size={15} /> Validador ({selected.kind === "sigma" ? "pySigma" : "yara-python"})
              </span>
              <small>
                {selected.validationErrors.length === 0
                  ? "0 errores"
                  : `${selected.validationErrors.length} error(es)`}
              </small>
            </div>
            {selected.validationErrors.length === 0 ? (
              <p className="validator-ok">Sintaxis válida. Lista para aprobación HITL.</p>
            ) : (
              <ul className="validator-errors">
                {selected.validationErrors.map((error) => (
                  <li key={error}>{error}</li>
                ))}
              </ul>
            )}
          </div>

          <div className="rule-actions">
            <button className="outline-button" onClick={() => onRevalidate(selected.id)}>
              <Icon name="refresh" size={15} /> Revalidar
            </button>
            <button className="secondary-action danger-action" onClick={() => onReject(selected.id)}>
              <Icon name="x" size={15} /> Rechazar
            </button>
            <button
              className="primary-button"
              disabled={!selected.valid}
              onClick={() => onApprove(selected.id)}
            >
              <Icon name="check" size={15} /> Aprobar regla
            </button>
          </div>
        </article>
      </section>
    </main>
  );
}

function ExportCenter({
  job,
  rules,
  artifacts,
  onBack,
  onNavigate,
  onGenerate,
  onDownload,
}: {
  job: Job;
  rules: DetectionRule[];
  artifacts: ExportArtifact[];
  onBack: () => void;
  onNavigate: (view: ReviewView) => void;
  onGenerate: (format: ExportArtifact["format"]) => void;
  onDownload: (artifact: ExportArtifact) => void;
}) {
  const [format, setFormat] = useState<ExportArtifact["format"]>("md");
  const approved = rules.filter((rule) => rule.status === "approved");
  const approvedSigma = approved.filter((rule) => rule.kind === "sigma").length;
  const approvedYara = approved.filter((rule) => rule.kind === "yara").length;

  return (
    <main className="workspace-page export-page">
      <div className="workspace-toolbar">
        <button className="back-link" onClick={onBack}>
          <Icon name="back" size={16} /> Volver al dashboard
        </button>
        <div className="job-identity">
          <span>{job.name}</span>
          <span className={`tlp-badge tlp-${job.tlp.toLowerCase()}`}>TLP:{job.tlp}</span>
        </div>
      </div>

      <WorkflowNav active="export" ruleCount={rules.length} onNavigate={onNavigate} />

      <section className="cti-heading">
        <div>
          <div className="eyebrow">
            <span>PANTALLA 05 / EXPORTAR</span>
            <span className="eyebrow-line" />
          </div>
          <h1>
            Centro de <em>exportación.</em>
          </h1>
        </div>
      </section>

      <div className="export-summary">
        <div>
          <small>Reglas aprobadas</small>
          <strong>{String(approved.length).padStart(2, "0")}</strong>
          <span>
            {approvedSigma} Sigma · {approvedYara} YARA
          </span>
        </div>
        <div>
          <small>Política MVP</small>
          <strong>Solo approved</strong>
          <span>only_approved_rules=true</span>
        </div>
        <div>
          <small>Artefactos</small>
          <strong>{String(artifacts.length).padStart(2, "0")}</strong>
          <span>Historial del trabajo</span>
        </div>
      </div>

      <section className="export-generate-card">
        <div className="pane-heading">
          <div>
            <span className="section-number">A</span>
            <h2>Generar exportación</h2>
          </div>
          <span>Job → EXPORTING → COMPLETED</span>
        </div>

        <div className="export-formats">
          <p className="export-formats-label">Disponibles (v1.0)</p>
          <label className={format === "md" ? "selected" : ""}>
            <input
              type="radio"
              name="export-format"
              checked={format === "md"}
              onChange={() => setFormat("md")}
            />
            Markdown
          </label>
          <label className={format === "json" ? "selected" : ""}>
            <input
              type="radio"
              name="export-format"
              checked={format === "json"}
              onChange={() => setFormat("json")}
            />
            JSON
          </label>
          <label className={format === "zip" ? "selected" : ""}>
            <input
              type="radio"
              name="export-format"
              checked={format === "zip"}
              onChange={() => setFormat("zip")}
            />
            ZIP Reglas
          </label>
        </div>

        <div className="export-formats disabled-formats">
          <p className="export-formats-label">Próximamente (v1.1)</p>
          <label className="disabled">
            <input type="checkbox" disabled />
            HTML <small>deshab.</small>
          </label>
          <label className="disabled">
            <input type="checkbox" disabled />
            PDF WeasyPrint <small>deshab.</small>
          </label>
        </div>

        <label className="export-policy">
          <input type="checkbox" checked readOnly />
          Incluir únicamente reglas &quot;approved&quot; (obligatorio en v1.0)
        </label>

        <button
          className="primary-button"
          disabled={approved.length === 0}
          onClick={() => onGenerate(format)}
        >
          Generar artefacto <Icon name="arrow" size={16} />
        </button>
      </section>

      <section className="export-artifacts-card">
        <div className="pane-heading">
          <div>
            <span className="section-number">B</span>
            <h2>Artefactos del trabajo</h2>
          </div>
          <span>GET /exports</span>
        </div>
        <div className="export-table">
          <div className="export-row export-header">
            <span>Formato</span>
            <span>Estado</span>
            <span>Generado</span>
            <span>Contenido</span>
            <span />
          </div>
          {artifacts.map((artifact) => (
            <div className="export-row" key={artifact.id}>
              <span className="export-format">{artifact.format.toUpperCase()}</span>
              <span className={`export-status status-${artifact.status.toLowerCase()}`}>
                {artifact.status}
              </span>
              <span>{artifact.generated}</span>
              <span>{artifact.contents}</span>
              <button
                className="outline-button"
                disabled={artifact.status !== "READY"}
                onClick={() => onDownload(artifact)}
              >
                Descargar
              </button>
            </div>
          ))}
          {artifacts.length === 0 && (
            <div className="empty-state">Aún no hay artefactos para este trabajo.</div>
          )}
        </div>
      </section>
    </main>
  );
}

function App() {
  const [jobs, setJobs] = useState(initialJobs);
  const [view, setView] = useState<View>("dashboard");
  const [mode, setMode] = useState<"file" | "text">("file");
  const [tlp, setTlp] = useState("TLP:CLEAR");
  const [file, setFile] = useState<File | null>(null);
  const [query, setQuery] = useState("");
  const [status, setStatus] = useState("Todos los estados");
  const [selected, setSelected] = useState<Job | null>(null);
  const [rules, setRules] = useState(initialRules);
  const [selectedRuleId, setSelectedRuleId] = useState(initialRules[0].id);
  const [artifacts, setArtifacts] = useState(initialExports);
  const [toast, setToast] = useState("");
  const inputRef = useRef<HTMLInputElement>(null);

  const visibleJobs = useMemo(
    () =>
      jobs.filter(
        (job) =>
          job.name.toLowerCase().includes(query.toLowerCase()) &&
          (status === "Todos los estados" || job.state === status),
      ),
    [jobs, query, status],
  );

  const chooseFile = (event: ChangeEvent<HTMLInputElement>) => {
    setFile(event.target.files?.[0] ?? null);
  };

  const startAnalysis = () => {
    const name = file?.name || (mode === "text" ? "inteligencia-sin-titulo.txt" : "");
    if (!name) {
      setToast("Selecciona un reporte antes de iniciar el análisis.");
      return;
    }
    const newJob: Job = {
      id: Date.now(),
      name,
      type: file
        ? `${file.name.split(".").pop()?.toUpperCase()} · ${(file.size / 1024).toFixed(0)} KB`
        : "TXT · entrada manual",
      tlp: tlp.replace("TLP:", "") as Job["tlp"],
      state: "Procesando",
      rules: "En cola",
      created: "Ahora",
      progress: 8,
    };
    setJobs((current) => [newJob, ...current]);
    setToast("Análisis añadido a la cola local.");
    setFile(null);
  };

  const removeJob = (id: number) => {
    setJobs((current) => current.filter((job) => job.id !== id));
    setToast("Trabajo y artefactos eliminados.");
  };

  const openJob = (job: Job) => {
    setSelected(job);
    setView("progress");
    window.scrollTo({ top: 0, behavior: "smooth" });
  };

  const goHome = () => {
    setView("dashboard");
    setSelected(null);
    window.scrollTo({ top: 0, behavior: "smooth" });
  };

  const retryJob = () => {
    if (!selected) return;
    const updated = { ...selected, state: "Procesando" as const, progress: 8, rules: "En cola" };
    setSelected(updated);
    setJobs((current) => current.map((job) => (job.id === updated.id ? updated : job)));
    setToast("Trabajo reintentado y añadido a la cola.");
  };

  const copyIoc = (value: string) => {
    void navigator.clipboard?.writeText(value);
    setToast(`IoC copiado de forma segura: ${value}`);
  };

  const navigateReview = (next: ReviewView) => {
    setView(next);
    window.scrollTo({ top: 0, behavior: "smooth" });
  };

  const openRule = (ruleId: string) => {
    setSelectedRuleId(ruleId);
    setView("rules");
    window.scrollTo({ top: 0, behavior: "smooth" });
  };

  const changeRuleContent = (id: string, content: string) => {
    setRules((current) => current.map((rule) => (rule.id === id ? { ...rule, content } : rule)));
  };

  const revalidateRule = (id: string) => {
    setRules((current) =>
      current.map((rule) => {
        if (rule.id !== id) return rule;
        const hasBrokenCondition = rule.content.includes("selection_url");
        return {
          ...rule,
          valid: !hasBrokenCondition,
          validationErrors: hasBrokenCondition
            ? [
                "pySigma: detection.condition references undefined field 'selection_url'",
                "Missing required key: logsource.category",
              ]
            : [],
          status: hasBrokenCondition && rule.status === "approved" ? "draft" : rule.status,
        };
      }),
    );
    setToast("Regla revalidada con el motor local (mock).");
  };

  const rejectRule = (id: string) => {
    setRules((current) =>
      current.map((rule) => (rule.id === id ? { ...rule, status: "rejected" } : rule)),
    );
    setToast("Regla marcada como rejected.");
  };

  const approveRule = (id: string) => {
    const target = rules.find((rule) => rule.id === id);
    if (!target?.valid) {
      setToast("No se puede aprobar una regla inválida.");
      return;
    }
    setRules((current) =>
      current.map((rule) => (rule.id === id ? { ...rule, status: "approved" } : rule)),
    );
    setToast(`Regla ${id} aprobada.`);
  };

  const generateExport = (format: ExportArtifact["format"]) => {
    const approved = rules.filter((rule) => rule.status === "approved");
    const sigma = approved.filter((rule) => rule.kind === "sigma").length;
    const yara = approved.filter((rule) => rule.kind === "yara").length;
    const contents =
      format === "zip"
        ? `${sigma} .yml + ${yara} .yar aprobadas`
        : format === "json"
          ? "Paquete JSON de reglas aprobadas"
          : "Reporte técnico (.md)";
    const artifact: ExportArtifact = {
      id: `exp-${format}-${Date.now()}`,
      format,
      status: "READY",
      generated: "Ahora",
      contents,
    };
    setArtifacts((current) => [artifact, ...current]);
    setToast(`Artefacto ${format.toUpperCase()} generado (solo reglas approved).`);
  };

  const downloadExport = (artifact: ExportArtifact) => {
    setToast(`Descarga simulada: ${artifact.format.toUpperCase()} · ${artifact.contents}`);
  };

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="brand">
          <div className="brand-mark">
            <Icon name="shield" size={19} />
          </div>
          <div>
            <div className="brand-name">CTI / DETECT</div>
            <div className="brand-subtitle">Detection engineering workbench</div>
          </div>
        </div>

        <div className="health-strip">
          <div className="health-item health-ok">
            <span className="pulse" />
            Sistema operativo
          </div>
          <div className="health-item">
            <Icon name="lock" size={14} />
            127.0.0.1
          </div>
          <div className="health-item">
            <Icon name="activity" size={14} />
            Ollama · local
          </div>
          <button className="avatar" aria-label="Perfil de usuario">
            FF
          </button>
        </div>
      </header>

      {view === "dashboard" && (
        <main>
          <section className="intro">
            <div>
              <div className="eyebrow">
                <span>WORKSPACE 01</span>
                <span className="eyebrow-line" />
              </div>
              <h1>
                Inteligencia que
                <br />
                se convierte en <em>detección.</em>
              </h1>
            </div>
            <p>
              Transforma reportes CTI no estructurados en reglas Sigma y YARA validadas, trazables y
              listas para revisión humana.
            </p>
          </section>

          <section className="analysis-card">
            <div className="card-heading">
              <div>
                <span className="section-number">01</span>
                <h2>Nuevo análisis CTI</h2>
              </div>
              <span className="limit-note">
                <Icon name="lock" size={13} /> Procesamiento local · máximo 20 MB
              </span>
            </div>

            <div className="analysis-grid">
              <div className="source-column">
                <div className="mode-tabs" role="tablist" aria-label="Fuente del reporte">
                  <button
                    className={mode === "file" ? "active" : ""}
                    onClick={() => setMode("file")}
                  >
                    <Icon name="upload" size={16} />
                    Subir archivo
                  </button>
                  <button
                    className={mode === "text" ? "active" : ""}
                    onClick={() => setMode("text")}
                  >
                    <Icon name="code" size={16} />
                    Pegar texto
                  </button>
                </div>

                {mode === "file" ? (
                  <button
                    className={`dropzone ${file ? "has-file" : ""}`}
                    onClick={() => inputRef.current?.click()}
                  >
                    <input
                      ref={inputRef}
                      type="file"
                      accept=".pdf,.txt,.md,.html"
                      onChange={chooseFile}
                    />
                    <span className="upload-symbol">
                      <Icon name={file ? "check" : "upload"} size={21} />
                    </span>
                    <span className="drop-copy">
                      <strong>{file ? file.name : "Arrastra tu reporte o explora archivos"}</strong>
                      <small>
                        {file
                          ? `${(file.size / 1024).toFixed(0)} KB · listo para analizar`
                          : "PDF, TXT, MD o HTML · hasta 20 MB"}
                      </small>
                    </span>
                    <span className="browse-label">{file ? "Cambiar" : "Explorar"}</span>
                  </button>
                ) : (
                  <textarea
                    className="text-source"
                    placeholder="Pega aquí el contenido del reporte de inteligencia…"
                    aria-label="Contenido CTI"
                  />
                )}
              </div>

              <div className="options-column">
                <label className="field-label" htmlFor="tlp">
                  Clasificación de privacidad
                </label>
                <div className="select-wrap">
                  <span className={`tlp-dot ${tlp.toLowerCase().replace(":", "-")}`} />
                  <select id="tlp" value={tlp} onChange={(event) => setTlp(event.target.value)}>
                    <option>TLP:CLEAR</option>
                    <option>TLP:GREEN</option>
                    <option>TLP:AMBER</option>
                  </select>
                  <Icon name="chevron" size={15} />
                </div>
                <div className="rule-types">
                  <label>
                    <input type="checkbox" defaultChecked />
                    <span>
                      <Icon name="layers" size={15} />
                    </span>
                    Reglas Sigma
                  </label>
                  <label>
                    <input type="checkbox" defaultChecked />
                    <span>
                      <Icon name="code" size={15} />
                    </span>
                    Reglas YARA
                  </label>
                </div>
                <button className="primary-button" onClick={startAnalysis}>
                  Iniciar análisis <Icon name="arrow" size={17} />
                </button>
              </div>
            </div>
          </section>

          <section className="jobs-section">
            <div className="jobs-heading">
              <div>
                <span className="section-number">02</span>
                <h2>Historial de trabajos</h2>
                <span className="count">{jobs.length.toString().padStart(2, "0")}</span>
              </div>
              <div className="table-tools">
                <label className="search">
                  <Icon name="search" size={16} />
                  <input
                    value={query}
                    onChange={(event) => setQuery(event.target.value)}
                    placeholder="Buscar reporte…"
                  />
                </label>
                <label className="filter">
                  <Icon name="filter" size={15} />
                  <select value={status} onChange={(event) => setStatus(event.target.value)}>
                    <option>Todos los estados</option>
                    <option>Listo para revisión</option>
                    <option>Completado</option>
                    <option>Procesando</option>
                    <option>Fallido</option>
                  </select>
                </label>
              </div>
            </div>

            <div className="table-card">
              <table>
                <thead>
                  <tr>
                    <th>Reporte</th>
                    <th>TLP</th>
                    <th>Estado</th>
                    <th>Artefactos</th>
                    <th>Creado</th>
                    <th aria-label="Acciones" />
                  </tr>
                </thead>
                <tbody>
                  {visibleJobs.map((job) => (
                    <tr key={job.id}>
                      <td>
                        <button className="report-cell" onClick={() => openJob(job)}>
                          <span className="file-icon">
                            <Icon name="file" size={18} />
                          </span>
                          <span>
                            <strong>{job.name}</strong>
                            <small>{job.type}</small>
                          </span>
                        </button>
                      </td>
                      <td>
                        <span className={`tlp-badge tlp-${job.tlp.toLowerCase()}`}>{job.tlp}</span>
                      </td>
                      <td>
                        <span
                          className={`status-badge status-${job.state
                            .toLowerCase()
                            .replaceAll(" ", "-")
                            .normalize("NFD")
                            .replace(/[\u0300-\u036f]/g, "")}`}
                        >
                          <span />
                          {job.state}
                        </span>
                        {job.progress && (
                          <span className="mini-progress">
                            <i style={{ width: `${job.progress}%` }} />
                          </span>
                        )}
                      </td>
                      <td className="rules">{job.rules}</td>
                      <td className="created">{job.created}</td>
                      <td>
                        <div className="row-actions">
                          <button onClick={() => openJob(job)} aria-label={`Abrir ${job.name}`}>
                            <Icon name="chevron" size={17} />
                          </button>
                          <button
                            className="delete"
                            onClick={() => removeJob(job.id)}
                            aria-label={`Eliminar ${job.name}`}
                          >
                            <Icon name="trash" size={16} />
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {visibleJobs.length === 0 && (
                <div className="empty-state">No hay trabajos que coincidan con la búsqueda.</div>
              )}
              <div className="table-footer">
                <span>
                  Mostrando {visibleJobs.length} de {jobs.length} trabajos
                </span>
                <div>
                  <button disabled>Anterior</button>
                  <span>1 / 1</span>
                  <button disabled>Siguiente</button>
                </div>
              </div>
            </div>
          </section>
        </main>
      )}

      {view === "progress" && selected && (
        <ProgressScreen
          job={selected}
          onBack={goHome}
          onExplore={() => setView("cti")}
          onRetry={retryJob}
        />
      )}

      {view === "cti" && selected && (
        <CtiExplorer
          job={selected}
          ruleCount={rules.length}
          onBack={goHome}
          onProgress={() => setView("progress")}
          onNavigate={navigateReview}
          onOpenRule={openRule}
          onCopy={copyIoc}
        />
      )}

      {view === "rules" && selected && (
        <RulesStudio
          job={selected}
          rules={rules}
          selectedRuleId={selectedRuleId}
          onSelectRule={setSelectedRuleId}
          onChangeContent={changeRuleContent}
          onRevalidate={revalidateRule}
          onReject={rejectRule}
          onApprove={approveRule}
          onBack={goHome}
          onNavigate={navigateReview}
        />
      )}

      {view === "export" && selected && (
        <ExportCenter
          job={selected}
          rules={rules}
          artifacts={artifacts}
          onBack={goHome}
          onNavigate={navigateReview}
          onGenerate={generateExport}
          onDownload={downloadExport}
        />
      )}

      <footer>
        <span>
          <Icon name="shield" size={13} /> CTI / DETECT v1.0
        </span>
        <span>ATT&amp;CK Enterprise 16.1</span>
        <span>Datos protegidos en este dispositivo</span>
      </footer>

      {toast && (
        <div className="toast">
          <Icon name="check" size={16} />
          {toast}
          <button onClick={() => setToast("")}>
            <Icon name="x" size={14} />
          </button>
        </div>
      )}
    </div>
  );
}

export default App;
