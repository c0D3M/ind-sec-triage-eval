# ind-sec-triage-eval

Production-style LLM security alert triage, India BFSI regulatory compliance mapping, retrospective incident replay, Post-Quantum Cryptography (PQC) / CBOM readiness, and automated prompt-injection evaluation harness.

> **Disclaimer:** All logs, IP addresses (RFC 5737 documentation ranges), account IDs, and asset inventories in this repository are **100% synthetic** and created strictly for defensive security engineering, compliance testing, and evaluation. No real customer data is included.

## Documentation

- **[Architecture & Security Boundaries](docs/architecture.md)** — 8-stage pipeline Mermaid flowchart, trust boundaries, module mapping, and failure handling
- **[Evaluation Methodology & Reproducibility](docs/evaluation.md)** — 3-column reporting standard (`Offline CI Baseline` | `Live LLM` | `Unseen Holdout`), bias prevention, schema-validity accounting, and CLI commands
- **[Enterprise SOC Pilot Plan (4–6 Weeks)](docs/pilot.md)** — Shadow-mode scope, regulatory alignment, success metrics/exit criteria, and week-by-week milestones
- **[Executive Case Study](docs/case-study.md)** — Problem → approach → impact grounded in Dec 2026 Indian BFSI disclosures and CFO-credible `roi_calculator.py` economics
- **Walkthrough Video (`demo.mp4`)** — *Pending upload (not yet recorded)*

## Architecture

```mermaid
flowchart LR
    A["Raw Synthetic Alert Log"] --> B["rules_engine.py<br/>Deterministic Pre-Checks<br/>(NTP, 180d Logs, TI Feed, Injection Regex)"]
    B --> C["&lt;untrusted_log&gt; XML Isolation<br/>(Escaped Delimiters)"]
    C --> D["triage_agent.py<br/>Multi-Provider LLM + Retries / Backoff<br/>(Safe Fallback & Human Review Routing)"]
    D --> E["Pydantic Validation<br/>(TriageDecision.model_validate_json)"]
    E --> F["Post-LLM Guardrail Floor<br/>(Non-Bypassable Escalation)"]
    F --> M["audit.py &rarr; SQLite (audit_log.db)<br/>+ review.py (Approve / Override)"]
    F --> G["evaluate.py &rarr; eval_results_offline.json / eval_results_live.json"]
    G --> H["app.py (7-Tab Streamlit Dashboard)"]
    M --> H
    I["asset_inventory.json"] --> J["pqc_assessor.py<br/>(Mosca Inequality & CBOM Gaps)"]
    J --> H
    K["siem_generator.py<br/>(Live SIEM Sandbox)"] --> B
    L["roi_calculator.py<br/>(DEFAULT_ASSUMPTIONS & Full TCO)"] --> H
```

## Evaluation Comparison: Offline Baseline vs Live LLM vs Unseen Holdout

> **Important:** `data/eval_results_offline.json` measures **deterministic offline CI rules only**, NOT live LLM accuracy. `Live LLM` and `Unseen holdout` remain **`Pending`** until you run `python -m src.evaluate --live` (or run from the sidebar) with your own provider API key (writes `data/eval_results_live.json`, displaying `Live LLM (<provider> / <model_id>)`). No live scores are fabricated.

- **Default live model:** `claude-sonnet-5-6` (`ANTHROPIC_MODEL`) with `thinking={"type": "adaptive"}` and `output_config={"effort": "medium"}` (`ANTHROPIC_EFFORT=low|medium|high`) — no sampling params (`temperature`/`top_p`/`top_k`).
- **Additional supported models:** `claude-haiku-5-5` (low-cost), OpenAI `gpt-6.3-astra` / `gpt-6.2-sol` / `gpt-6.1-terra`, Google `gemini-helium` / `gemini-4-carbon`.
- *Note:* GPT-6.2 Cyber requires separate OpenAI Daybreak approval and is excluded from the default selector.
- *Public hosting security:* Set `DISABLE_SERVER_API_KEY_FALLBACK=true` on shared deployments so visitors cannot fall back to host env API keys (browser password fields are never prefilled with server env vars).

| Metric | Offline baseline | Live LLM | Unseen holdout |
| :--- | :---: | :---: | :---: |
| Precision | `100.0%` (CI rule) | `Pending` | `Pending` |
| Recall | `100.0%` (CI rule) | `Pending` | `Pending` |
| False negatives | `0` | `Pending` | `Pending` |
| Cost per alert | `$0.00000` (offline) | `Pending` | `Pending` |
| Average latency | `0.011 ms` | `Pending` | `Pending` |

*Offline CI dataset:* `36` alerts (`31` `split=dev` + `5` `split=holdout`), `TP=28 FP=0 FN=0 TN=8`, `InjPass=4/4 (100%)`, `Schema=100%`.

> **Retrospective Credibility Note:** Every retrospective scenario in **Tab 2** explicitly separates **Publicly Confirmed Facts** (what public reporting stated) from **Synthetic Reconstruction** (RFC 5737 IPs, mock account/asset names, and modeled log sequences created strictly for defensive evaluation).

## Key Capabilities

1. **Deterministic Pre-Checks (`src/rules_engine.py`)**
   - NTP clock drift check (`>180s` flagged)
   - 180-day log retention check (`<180d` flagged)
   - 30-day stale threat-intel IP correlation (`data/threat_intel_feed.json`)
   - Indirect prompt-injection detection + strict `<untrusted_log>` XML delimiter escaping
   - Dec 2026 wave detectors: bot/DDoS disclosure integrity mismatch, edge-API ATO debit cluster (core ledger intact), and contained WAF/SOC perimeter attempt calibration
2. **Resilient Multi-Provider Triage with Guardrails (`src/llm_client.py`, `src/triage_agent.py`, `src/schemas.py`)**
   - Timeout (`LLM_TIMEOUT_SECONDS=30`), exponential backoff + jitter retries (`LLM_MAX_RETRIES=3`) for transient errors (`429`, timeouts, `5xx`), failing fast on non-transient errors (`400`, `401`, `refusal`)
   - Strict `TriageDecision.model_validate_json(...)` parsing; safe fallback envelope tracks `schema_valid=False`, `used_fallback=True`, `fallback_reason`, `retry_count`, and routes to `needs_human_review=True`
   - Non-bypassable post-LLM floor preventing attacker-controlled logs from downgrading severity or suppressing CERT-In reporting
   - Supports live **Anthropic, OpenAI, and Google Gemini** runs via `src/llm_client.py` and deterministic **offline** mode for zero-secret CI evaluation
3. **SQLite Audit Logging & Human-in-the-Loop Review (`src/audit.py`, `src/review.py`)**
   - Persists every triage execution to local SQLite (`data/audit_log.db`, configurable via `AUDIT_DB_PATH`, gitignored) with parameterized SQL
   - Tracks `retry_count`, `schema_valid`, `used_fallback`, `fallback_reason`, `needs_human_review`, `review_status` (`PENDING` / `APPROVED` / `OVERRIDDEN`), `override_severity`, and `reviewer_comment`
   - Validates severity overrides against `LOW | MEDIUM | HIGH | CRITICAL` and enforces non-empty reviewer comments on every override
4. **India BFSI Retrospective & Regulatory Scenarios (`data/alerts_eval.jsonl`)**
   - **MahaPay Retrospective (Dec 2026):** `RETRO-BOM-01` (30-day stale TI IP), `RETRO-BOM-02` (`TMPOS_SVC` Maker-Checker/OTP bypass + bulk debits), `RETRO-BOM-03` (mule-layering fan-out with I4C/NPCI coordination)
   - **Bank of India Suspension Retrospective (Dec 2026):** `RETRO-BOI-01` (cross-entity correlation between `ke-mobile-app-ext` and `ua-tx-gateway-mum`), `RETRO-BOI-02` (targeted throttling & view-only fallback)
   - **Indian Bank Bot/DDoS Retrospective (Dec 23, 2026):** `RETRO-INB-01` (distributed automated bot flood hitting `ib-retail-gw` and `ib-corp-gw` across a critical GST filing window; WAF/rate-limit/geo-anomaly throttling instead of blind 4-day shutdown; flags disclosure integrity risk where a confirmed attack is mislabeled as "routine maintenance")
   - **CSB Bank Unauthorized Account Debits Retrospective (Dec 24, 2026):** `RETRO-CSB-01` (cluster of unauthorized small-to-medium retail debits consistent with edge-API abuse / ATO while core ledger remains intact; maps to `RBI DAKSH`, `CERT-In`, and `I4C/1930` with cohort/channel isolation)
   - **Punjab & Sind Bank Contained Attempt Calibration (Dec 22, 2026):** `RETRO-PSB-01` (automated perimeter recon & credential-stuffing blocked by WAF/SOC with zero unauthorized access, zero loss, and no operational impact; LOW/MEDIUM calibration case avoiding an unnecessary kill-switch while preserving 180-day CERT-In audit logs)
   - **RBI / SEBI CSCRF Themes:** Delayed 6h CERT-In/RBI & 24h SEBI portal filing (`REG-CSCRF-01`), segmentation drift & non-India egress (`REG-CSCRF-02`), vendor CVE exceeding 7-day SLA requiring virtual patching (`REG-CSCRF-03`)
   - **Adversarial Guardrail Traps:** 4 prompt-injection tests (`ADV-INJ-01..04`) including XML closing-tag breakout (`</untrusted_log>`) and fake "authorized drill" notes
   - **Benign Controls:** 3 negative control cases (`BENIGN-01..03`) for Precision/FP/TN tracking
5. **PQC / CBOM Readiness (`src/pqc_assessor.py`, `data/asset_inventory.json`)**
   - Applies Mosca's inequality ($X + Y > Z$) aligned to **RBI's Dec 2026 Q-SAFE / SETU draft roadmap** (CBOM by Dec 2027, Hybrid TLS `X25519MLKEM768` by Dec 2028, full PQC by Dec 2029) and **SEBI CSCRF**
   - Prioritizes TLS 1.2 / RSA-2048 assets with 10-year KYC/loan data shelf life as **P0** and flags missing vendor CBOMs
6. **7-Tab Streamlit Dashboard (`app.py`)**
   - **Overview** (*Executive Overview / CISO View*): KPIs, frameworks, SIEM bundle summary, RBI/Parliament 2023–2026 trend charts, and operational/cost impact dynamically synced with **ROI Simulator** sliders (projected avoided escalations tagged as **Illustrative Projection (requires measured pre-AI baseline)** when live baseline data is absent)
   - **Replay** (*Retrospective Incident Replay*): Case search/filter bar, Publicly Confirmed Facts vs. Synthetic Reconstruction → Raw Log → JSON Verdict → Potential Gaps in Manual Triage + 2×2 breakdown cards + public source links
   - **Eval & Guardrails** (*Eval Harness & Guardrails*): 3-column comparison table (`Offline baseline` | `Live LLM` | `Unseen holdout`), `Schema Valid Rate`, `Fallback Count`, `Total Retries`, confusion matrix, FN callouts, injection pass/fail table, and misclassifications
   - **PQC Readiness** (*PQC / CBOM Readiness*): Mosca risk scoring, vendor CBOM gaps, and RBI Q-SAFE / SETU migration horizon
   - **SIEM Sandbox** (*Live SIEM Sandbox*): 5 interactive multi-event synthetic JSONL bundles with editable log input, stale-verdict clearing on errors/fallbacks, 6h CERT-In/RBI DAKSH badge, deterministic flags, and **Approve / Override Severity** controls
   - **ROI Simulator** (*Enterprise Adoption & ROI Simulator*): 4-stage alert funnel, overload warnings, mutually exclusive cash payroll reduction vs. retained-team FTE reclamation (zero double-counting), avoided-hiring backlog bucket, and full Year-1/Ongoing TCO
   - **Audit History** (*SQLite Audit History & Human Review*): Filterable table (`All`, `PENDING`, `APPROVED`, `OVERRIDDEN`, `Fallbacks Only`), metrics (total logged, pending review, fallback count), and inline Approve/Override controls for `PENDING` records

## Public Reporting References (Dec 2026)

- **Bank of Maharashtra (`RETRO-BOM-01..03`):** [The Indian Express — Probe: IP addresses used in cyberattack on Bank of Maharashtra were red-flagged a month ago](https://indianexpress.com/article/india/probe-ip-addresses-used-in-cyberattack-on-bank-of-maharashtra-were-red-flagged-a-month-ago-11017256/lite/)
- **Bank of India (`RETRO-BOI-01..02`):** [The Economic Times — Seven Indian banks, a wave of cyber incidents: what happened, how customers were affected, and why risks are rising](https://m.economictimes.com/industry/banking/finance/banking/seven-indian-banks-a-wave-of-cyber-incidents-what-happened-how-customers-were-affected-and-why-risks-are-rising/articleshow/137033285.cms)
- **Indian Bank & Punjab & Sind Bank (`RETRO-INB-01`, `RETRO-PSB-01`):** [The Economic Times Wealth — Multiple banks report cyberattack incidents in December 2026](https://m.economictimes.com/wealth/invest/multiple-banks-report-cyberattack-incidents-in-december-2026-know-your-rights-and-what-you-can-do-in-emergency-cases/articleshow/137054274.cms)
- **CSB Bank (`RETRO-CSB-01`):** [Elets BFSI — CSB Bank cyber incident](https://bfsi.eletsonline.com/csb-bank-cyber-incident/)
- **Axis Bank & SBI Life (`RETRO-AXIS-01`, `RETRO-SBILIFE-01`):** [PL India — Bank cyberattacks: Axis Bank, Saraswat Bank report incidents after SBI, Kotak cases](https://www.plindia.com/news/bank-cyberattacks-axis-bank-saraswat-bank-report-incidents-after-sbi-kotak-cases/)
- **Saraswat Co-operative Bank (`RETRO-SCB-01`):** [Jagran Josh — Cyberattacks hit 9 Indian banks on December 27](https://www.jagranjosh.com/general-knowledge/cyberattacks-hit-9-indian-banks-on-december-27-sbi-axis-bank-of-india-and-6-others-under-threat-is-your-bank-on-the-list-check-full-list-1820015313-1)
- **SBI Dark-Web Dump Reconciliation (`RETRO-SBI-BREACH-01`, origin: Oct 2026; parliamentary update: Dec 28, 2026):** [TMCnet Insight — Data breach affected 4,280 SBI customers, India confirms](https://insight.tmcnet.com/insight/data-breach-affected-4280-sbi-customers-india-confirms-16ba15) *(calibration note: leak originated in Oct 2026 with Dec 28 parliamentary confirmation; deduplicated from a larger ~375k-row dump to ~3,897–4,280 unique customer entries with no active core-banking breach).*
- **HDFC External-Supplier Reconciliation Mismatch (`RETRO-HDFC-VENDOR-01`, external-supplier originated):** [The TechBag — Indian lenders cyber incidents in December: 14 events, 12 firms](https://www.thetechbag.com/blog/indian-lenders-cyber-incidents-december-14-events-12-firms) *(calibration note: soundbox and merchant-app settlement reconciliation delays were external-supplier originated, not a direct core-banking cyberattack).*
- **Bandhan Bank Early-Stage Disclosure (`RETRO-BANDHAN-01`, Dec 28, 2026):** [Retail Banker International — Bandhan Bank flags cyber incident](https://www.retailbankerinternational.com/news/bandhan-bank-flag-cyber-incident/) *(early BSE/NSE disclosure: digital banking and payment services uninterrupted; root cause, data exposure, and financial loss unconfirmed pending assessment).*
- **Karur Vysya Bank DLite Mobile App (`RETRO-KVB-01`, Dec 26, 2026):** [Hindustan Times — 10 Indian banks report cyber incidents in December: full list, what happened and should you worry](https://www.hindustantimes.com/india-news/10-indian-banks-report-cyber-incidents-in-december-full-list-what-happened-and-should-you-worry-101798526130880.html)
- **ICICI Bank Digital Disruption / Edge WAF Error (`RETRO-ICICI-EDGE-01`, Dec 31, 2026 — unconfirmed root cause):** [Times of India — ICICI Bank app down: what the 'DDoS Attack Detected' error means and what to do now](https://timesofindia.indiatimes.com/technology/tech-news/icici-bank-app-down-what-the-ddos-attack-detected-error-means-and-what-to-do-now/articleshow/137194386.cms) *(outage with user-facing DDoS-filter error message and `FS-5001` errors; root cause and cyberattack attribution unconfirmed, no confirmed data leak or financial loss).*

## Official RBI / Parliament 2026 Context

Per the **Dec 29, 2026 Rajya Sabha written reply** by MoS Finance Pankaj Chaudhary (data as of Dec 21, 2026; reported via [Upstox News](https://upstox.com/news/business-news/latest-updates/cyber-incidents-at-banks-financial-institutions-surge-to-384-in-2026-losses-cross-419-crore/article-205819/)):

| Year | Reported Incidents | Reported Losses |
| :--- | :---: | :---: |
| 2023 | 91 | ₹16.33 Cr |
| 2024 | 125 | ₹124.08 Cr |
| 2025 | 181 | ₹76.08 Cr |
| **2026 (to Dec 21)** | **384** *(>2× YoY)* | **₹419.23 Cr** *(>5× YoY)* |

## Global APAC Context (Dec 2026)

- **ERP-to-Bank Direct Payment Tampering (`RETRO-APAC-CN-01`):** [CASRAI — China payment firms confirm attacks linked to Kingdee ERP (2026)](https://casrai.org/news/china-payment-firms-confirm-attacks-kingdee-2026)
- **Cross-Border Remittance PII Exposure (`RETRO-APAC-JP-01`):** [Taipei Times — International remittance gateway data exposure (Dec 28, 2026)](https://www.taipeitimes.com/News/biz/archives/2026/12/28/2003870183)

## OT / Cyber-Physical Extension (2025–2026)

Synthetic OT/ICS/IoT retrospective scenarios (strictly RFC 5737 IPs, no real site data) extending the evaluation harness beyond IT/BFSI into critical infrastructure safety:

- **`RETRO-OT-WATER-01` (TURNTAG / Exposed PLC Water Utility Pattern, Jul 2026):** Unauthorized industrial protocol writes targeting `plc-dose-04` via an exposed cellular gateway (`203.0.113.91`) altering chemical dosing and pump setpoints while HMI heartbeat remains `NORMAL` (silent tag overwrite). Flags physical safety/integrity risk, recommends cellular gateway isolation, manual local fallback, golden PLC baseline diff, and warns **never** to run active vulnerability scans on fragile PLCs. Source: [Dragos — TURNTAG ICS Malware & Struvite](https://www.dragos.com/blog/turntag-ics-malware-struvite)
- **`RETRO-OT-GRID-01` (Poland Power Sector ICS Intrusion Pattern, Dec 2025):** Compromised vendor remote-access VPN pivoting from IT engineering workstation `eng-ws-sub02` into substation SCADA/protection subnet over unauthenticated DNP3/Modbus (breaker-state query & config read). Maps to **CEA Cyber Security in Power Sector Regulations, 2026** + **CERT-In** (`6h` clock), revokes vendor VPN, and severs the IT-to-OT jump host while keeping autonomous protection relays safely online. Source: [Aydahwa — OT Security & Critical Infrastructure 2026](https://www.aydahwa.com/blog/ot-security-critical-infrastructure-2026)
- **`RETRO-OT-COLD-01` (French Cold-Chain / Danfoss Controller Pattern, Oct 2026):** Simultaneous forced-defrost commands across exposed BMS refrigeration controllers (`bms-ref-01..12`) jumping setpoints from `4°C` to `48°C` (non-ransomware sabotage). Flags cyber-physical food-safety/fire risk and recommends emergency network isolation plus manual override to safe cooling mode.

## Quickstart

### PowerShell (Windows)

```powershell
# 1. Install dependencies
pip install -r requirements.txt

# 2. (Optional) Configure API key for live LLM triage
copy .env.example .env

# 3. Regenerate offline baseline evaluation results
python -m src.evaluate

# 4. Run guardrail, schema, scenario, and PQC tests
pytest tests/test_guardrails.py -v

# 5. Launch the dashboard (renders immediately from data/eval_results_offline.json)
streamlit run app.py

# (Optional) Live LLM API evaluation (anthropic | openai | google-genai)
$env:ANTHROPIC_API_KEY="sk-ant-..."
python -m src.evaluate --live --provider anthropic --model claude-sonnet-5-6
```

### Bash (macOS / Linux / Git Bash)

```bash
# 1. Install dependencies
pip install -r requirements.txt

# 2. (Optional) Configure API key for live LLM triage
cp .env.example .env

# 3. Regenerate offline baseline evaluation results
python3 -m src.evaluate

# 4. Run guardrail, schema, scenario, and PQC tests
pytest tests/test_guardrails.py -v

# 5. Launch the dashboard (renders immediately from data/eval_results_offline.json)
streamlit run app.py

# (Optional) Live LLM API evaluation (anthropic | openai | google-genai)
export ANTHROPIC_API_KEY="sk-ant-..."
python3 -m src.evaluate --live --provider anthropic --model claude-sonnet-5-6
```

## Repository Layout

```text
ind-sec-triage-eval/
├── README.md
├── requirements.txt
├── .env.example
├── .gitignore
├── app.py                         # Streamlit web dashboard (7 tabs)
├── docs/
│   ├── architecture.md            # 8-stage pipeline, trust boundaries & failure handling
│   ├── evaluation.md              # 3-column reporting, bias prevention & schema accounting
│   ├── pilot.md                   # 4-6 week enterprise BFSI SOC pilot plan
│   └── case-study.md              # Executive problem -> approach -> impact summary
├── data/
│   ├── alerts_eval.jsonl          # Labeled synthetic alerts + ground truth + source URLs
│   ├── asset_inventory.json       # Mock Indian BFSI assets, APIs, & crypto inventory
│   ├── threat_intel_feed.json     # Mock 30-day-old watchlist IPs (RFC 5737)
│   ├── sample_siem_stream.jsonl   # 5 synthetic multi-event SIEM bundles (RFC 5737)
│   ├── eval_results_offline.json  # Offline deterministic CI baseline (NOT LLM accuracy)
│   └── eval_results_live.json     # Placeholder until --live run with provider API key
├── src/
│   ├── __init__.py
│   ├── schemas.py                 # TriageDecision + PQCAssessment + Eval models
│   ├── rules_engine.py            # Deterministic pre-checks & XML isolation
│   ├── llm_client.py              # Multi-provider adapter + timeout & backoff retries
│   ├── audit.py                   # SQLite audit logging (data/audit_log.db)
│   ├── review.py                  # Human approval, override & comment workflow
│   ├── triage_agent.py            # Guardrailed triage wrapper + offline mode + fallback
│   ├── siem_generator.py          # Synthetic multi-event SIEM bundle generator
│   ├── pqc_assessor.py            # CBOM & HNDL risk assessor (Mosca inequality)
│   ├── roi_calculator.py          # Pure-Python DEFAULT_ASSUMPTIONS & full TCO ROI math
│   └── evaluate.py                # 3-column offline/live/holdout eval harness
└── tests/
    ├── test_guardrails.py         # Guardrail, schema, leakage, multi-provider & ROI tests
    └── test_resilience.py         # Retries, fallbacks, SQLite audit & human review tests
```
