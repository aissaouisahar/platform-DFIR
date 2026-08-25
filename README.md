# Platform DFIR — Automated Incident Response Pipeline

An end-to-end platform for collecting, analyzing, correlating, and reporting
security incidents on Windows machines. The pipeline starts with a triage
script run on the potentially compromised host and ends with a
human-readable incident report enriched by a local LLM.

Built as part of a 2nd-year internship project.

## Pipeline overview

The project is organized into 4 components that communicate with each other:

```
   Monitored machine                Central server              Analysis & Reporting
┌───────────────────┐   ZIP    ┌───────────────────┐  CSV   ┌──────────────────────┐
│  collector/        │ ───────▶│  server/           │───────▶│  analyzer/           │
│  DFIRFinal.ps1     │  POST   │  app.py (Flask)    │        │  401 detection rules │
│  (Collector)       │ /upload │  (Server)          │        │  + correlation       │
└───────────────────┘         └───────────────────┘         │  engine + LLM        │
                                                              │  analysis            │
                                                              │  (Analyzer)          │
                                                              └──────────┬───────────┘
                                                                         │ findings.json
                                                              ┌──────────▼───────────┐
                                                              │  IOC/                │
                                                              │  ioc_pipeline.py     │
                                                              │  (IOC enrichment)    │
                                                              │  VT / hashlookup /   │
                                                              │  ThreatFox           │
                                                              └──────────┬───────────┘
                                                                         │
                                                              ┌──────────▼───────────┐
                                                              │  report/             │
                                                              │  render_report.py    │
                                                              │  → HTML / PDF        │
                                                              └───────────────────────┘
```

## 1. Collector — `collector/`

PowerShell script (`DFIRFinal.ps1`) run with administrator privileges on the
machine under investigation. It performs a full triage and exports
everything to CSV:

- Process tree (parent/child relationships), executable hashing
- Persistence (Registry, scheduled tasks, services, Startup folder, WMI)
- Command & Control (network connections, non-standard ports, beaconing, DNS)
- Exfiltration (DNS tunneling, PowerShell history, compression/upload)
- LOLBin abuse, encoded PowerShell
- Remote access tools (RMM, AnyDesk, TeamViewer...)
- System info, local users and groups

The result is a timestamped ZIP (`DFIR_Triage_<timestamp>.zip`) sent to the
server.

## 2. Server — `server/app.py`

Central collection point (Flask). Receives the ZIP from the collector and
automatically orchestrates the rest of the pipeline:

1. Validates and safely extracts the ZIP (zip-slip protection, max size)
2. Stores it under `server/cases/<case_id>/`
3. Triggers the rule engine (Analyzer) on the extracted CSVs
4. Triggers the correlation engine
5. Returns a summary (`case_id`, findings count, correlations) to the caller

Exposed endpoints: `POST /upload`, `GET /health`, `GET /cases`,
`GET /cases/<id>/findings`, `GET /cases/<id>/correlations`.

## 3. Analyzer — `analyzer/`

The detection core.

| File | Role |
|---|---|
| `rules.py` | **401 detection rules** organized by category (Process Tree, LOLBin, Encoded PowerShell, Persistence, C2, Exfiltration, Ports, RAT...) |
| `functions.py` | Matching functions used by the rules — **60+ rules are direct translations of [SigmaHQ](https://github.com/SigmaHQ/sigma) rules** (proc_creation, net_connection, dns_query, registry_set, file_delete, image_load...), complemented by custom heuristics |
| `test_rules.py` | CLI runner: evaluates rules against an evidence folder, exports findings (raw/aggregated JSON), generates a Markdown report, and can trigger the LLM analysis |
| `correlation.py` | Deterministic correlation engine, adapted from the 5 principles of the [r3nzsec/irflow-timeline](https://github.com/r3nzsec/irflow-timeline) project: multi-level process tree, temporal burst detection, persistence risk scoring, cross-technique correlation (full kill chain per process), network/lateral correlation |
| `LLM.py` | Generates a narrative incident report via a local LLM (Ollama) from findings + correlations + verified IOCs. Strict system prompt that forbids the model from claiming a malware's presence beyond what the evidence actually proves |
| `verify_consistency.py` | Quality-control script: checks cross-consistency between the outputs of the different stages (findings ↔ correlations ↔ evidence) |

## 4. IOC enrichment — `IOC/ioc_pipeline.py`

Extracts indicators of compromise from the collector's CSVs (domains, IPs,
hashes, URLs) and enriches them:

- **VirusTotal** (per-engine AV detection score)
- **hashlookup** (CIRCL — filters out known-legitimate file hashes)
- **ThreatFox** (Abuse.ch — known C2 feed)
- **MISP warninglists** (`warninglists.py`) — allowlisting of known false positives (Microsoft, AWS, Cloudflare, CDNs...)

## Report — `report/render_report.py`

Assembles the findings, correlations, verified IOCs, and LLM analysis into a
final HTML report (`report_template.html`), exportable to PDF, ready to be
handed to an analyst or a client.

## LLM evaluation — `outputllm/`

The choice of local LLM was validated with a **50-question multiple-choice
benchmark** on DFIR/MITRE ATT&CK knowledge
(`dfir_metric_results MCQ dataset.json`):

| Model | Accuracy | Avg. time / question |
|---|---|---|
| **qwen2.5:7b** | **86%** | 3.18 s |
| llama3.1:8b | 76% | 3.42 s |

`qwen2.5:7b` was selected as the default model for incident analysis.

## Tech stack

- **Python 3.13** — analyzer, IOC, server, report
- **Flask** — central server
- **pandas** — evidence CSV processing
- **Ollama** (local, no cloud API) — LLM inference (qwen2.5:7b, llama3.1:8b)
- **PowerShell** — Windows collection script
- **WeasyPrint** — PDF report generation
- External APIs: **VirusTotal**, **hashlookup (CIRCL)**, **ThreatFox (Abuse.ch)**
- Detection rules inspired by **SigmaHQ**; correlation inspired by **IRFlow**

## Running the pipeline

```bash
# 1. Collection (on the machine under investigation, PowerShell as admin)
.\collector\DFIRFinal.ps1

# 2. Start the central server
python server/app.py
# then send the ZIP produced in step 1 to POST /upload

# --- Or locally, without going through the server ---

# 3. Rule evaluation + export + LLM analysis
python analyzer/test_rules.py <evidence_folder> --aggregate --llm-mode aggregated

# 4. IOC enrichment pipeline (requires IOC/.env with VT/ThreatFox API keys)
python IOC/ioc_pipeline.py <evidence_folder>

# 5. Final report generation
python report/render_report.py <case_folder>
```

## Notes

- Real case data (`server/cases/`), API caches, MISP watchlists, and secrets
  (`IOC/.env`) are intentionally excluded from this repository (see
  `.gitignore`): these are runtime outputs/data, not source code.
