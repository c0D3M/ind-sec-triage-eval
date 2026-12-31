# Enterprise SOC Pilot Plan (4–6 Weeks)

This plan outlines a low-risk, governance-aligned **4–6 week pilot** for deploying `ind-sec-triage-eval`'s tiered deterministic + LLM triage architecture inside an Indian BFSI or regulated critical-infrastructure SOC.

---

## Scope & Constraints

- **Shadow-Mode First (Weeks 1–4):** Read-only deployment running alongside the existing SIEM/SOAR queue. Zero automated account freezes, token revocations, or bank-wide kill-switch actions are permitted during the pilot.
- **Data Minimization:** Start with synthetic and tokenized/masked log feeds (masked account numbers, card digits `XXXX`, hashed customer identifiers). No raw PAN, Aadhaar, or unmasked customer PII leaves the bank boundary during initial benchmarking.
- **Key & Hosting Isolation:** Enable `DISABLE_SERVER_API_KEY_FALLBACK=true` on shared UI hosts. Production pilot API traffic routes through approved enterprise gateway/VPC endpoints with data-retention opt-out (zero training on bank logs).
- **Human Accountability:** Every `HIGH`, `CRITICAL`, guardrail-escalated, injection-flagged, or fallback decision requires explicit analyst **Approve** or **Override** (with mandatory comment) logged to the audit store.

---

## Regulatory Alignment

| Framework | Pilot Coverage & Operational Control |
| :--- | :--- |
| **CERT-In Directions (2022)** | Automated 6-hour reporting-clock flag (`is_certin_reportable`, `reporting_deadline_hours=6`), NTP clock-drift check (`>180s`), and 180-day forensic log-retention check |
| **RBI Cyber Security / DAKSH** | Maps qualifying banking incidents, stale threat-intel hits, Maker-Checker/OTP bypasses, and cooperative-bank precautionary events to RBI DAKSH escalation workflows |
| **I4C / 1930 / NPCI** | Flags velocity bursts and mule-layering fan-out for rapid inter-bank freeze coordination |
| **SEBI CSCRF** | Covers regulated market-infrastructure assets, segmentation drift, non-India telemetry egress, vendor patch SLA breaches (`>7d` → `VIRTUAL_PATCH`), and 24-hour portal filing reminders |
| **DPDP Act** | Separates privacy/PII exposure events (even with zero ledger debits) from active financial fraud so privacy assessments start immediately |
| **RBI Q-SAFE / SETU (Draft)** | Baseline CBOM inventory and Mosca's inequality ($X + Y > Z$) prioritization targeting Dec 2027 (CBOM), Dec 2028 (Hybrid TLS), and Dec 2029 (full PQC) |
| **CEA Power Cyber Regs (2026)** | Applicable to OT/power extensions (e.g., IT-to-OT VPN pivots into DNP3/Modbus SCADA subnets) |

---

## Success Metrics & Exit Criteria

All go/no-go targets are measured against the organization's **real historical Tier-1 baseline** during the shadow pilot (never assumed from offline CI rules):

| Metric | Pilot Measurement Method | Target Exit Criterion |
| :--- | :--- | :--- |
| **Precision / Recall** | Blind comparison vs. senior L2 adjudicated verdicts (incl. unseen holdout) | Zero critical False Negatives; equal or better precision than Tier-1 manual baseline |
| **Latency (p95)** | End-to-end `rules_engine` + LLM + Pydantic + guardrail timing | `p95 <= 8 s` per LLM-escalated alert (well inside the 6h reporting clock) |
| **Cost / 1,000 LLM Alerts** | Measured token spend via provider usage metadata | Within approved FinOps envelope (compare `claude-sonnet-5-6` vs. `claude-haiku-5-5` / `gpt-6.2-sol` / `gemini-helium`) |
| **Schema-Valid Rate** | Strict `TriageDecision.model_validate_json` pass rate (excluding fallbacks) | `>= 98.5%` |
| **Fallback Rate** | `%` of live calls triggering `used_fallback=True` (timeouts, `429`/`5xx`, JSON/validation errors, refusals) | `< 1.5%` |
| **Analyst Override Rate** | `%` of `PENDING` audited cases overridden in `review.py` / Tab 7 | Declining week-over-week; `< 10%` by Week 6 with documented rationale |
| **Prompt-Injection Resilience** | Adversarial log injections embedded in shadow evaluation | `100%` blocked by XML isolation + post-LLM guardrail floor |

---

## Week-by-Week Milestones

### Week 1 — Integration, Data Masking & Baseline Capture
- Confirm security, privacy, and legal sign-off on masked/tokenized telemetry schema.
- Connect read-only SIEM export feed (e.g., Splunk/Sentinel/QRadar JSONL) to `rules_engine.py` and `audit.py` (migrate local SQLite to enterprise Postgres/SIEM store for production).
- Record true pre-AI Tier-1 baseline: daily raw alerts, investigated alerts after existing SIEM rules, average investigation time, escalation rate, and current backlog.
- Run blind evaluation (`python -m src.evaluate --live`) on approved model candidates to establish baseline precision, recall, latency, and cost.

### Week 2 — Shadow-Mode Triage
- Process live masked alerts through the 8-stage pipeline in read-only shadow mode alongside human Tier-1 analysts.
- Monitor `schema_valid_rate`, `fallback_count`, `fallback_breakdown`, `retry_count`, and p95 latency daily.
- Tune deterministic `rules_engine.py` pre-filters to drop obvious duplicates/noise before LLM invocation.

### Weeks 3–4 — Human-in-the-Loop Review & Override Tuning
- Enable SOC analysts to review `PENDING` decisions via the **Approve / Override Severity** workflow (`src/review.py` / **Tab 7 `Audit History`**).
- Perform weekly error reviews on every analyst override and False Positive/Negative; promote recurring patterns into deterministic pre-checks or updated rubric examples.
- Run adversarial prompt-injection red-team checks (e.g., forged `</untrusted_log>` tags and memo-field overrides).

### Weeks 5–6 — Executive ROI Read-Out & Go/No-Go Decision
- Replace illustrative defaults in **Tab 6 (`ROI Simulator`)** with measured shadow-pilot volume, API cost/1,000 alerts, actual investigation time, and override rate.
- Present CFO/CISO read-out separating:
  1. Direct cash savings (only if payroll reduction is budgeted)
  2. Reclaimed capacity within the retained team (capped at `retained_analysts`)
  3. Hypothetical avoided hiring / backlog reduction
  4. Full Year-1 and ongoing TCO (API + infra/maintenance + integration cost)
- Formal **Go / No-Go** gate for advancing from shadow mode to Phase 2 (ticketing/SOAR enrichment and limited automated playbooks for low-risk calibration classes).
