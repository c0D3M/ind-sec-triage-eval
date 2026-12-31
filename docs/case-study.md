# Case Study: Production-Grade AI Security Triage for Indian BFSI (`ind-sec-triage-eval`)

**Format:** Executive Problem → Approach → Impact Summary  
**Scope:** Strictly synthetic telemetry (RFC 5737 IPs, masked digits `XXXX`, mock asset/account IDs) — no real customer data.

---

## 1. Problem Statement

Indian banking and financial institutions faced a sharp surge in cyber incident volume and financial exposure through 2026:

- **Macro Context (Dec 29, 2026 Rajya Sabha written reply by MoS Finance Pankaj Chaudhary, data as of Dec 21, 2026; [Upstox News](https://upstox.com/news/business-news/latest-updates/cyber-incidents-at-banks-financial-institutions-surge-to-384-in-2026-losses-cross-419-crore/article-205819/)):**
  - `2023`: `91` incidents (`₹16.33 Cr` reported loss)
  - `2024`: `125` incidents (`₹124.08 Cr` reported loss)
  - `2025`: `181` incidents (`₹76.08 Cr` reported loss)
  - `2026 (to Dec 21)`: **`384` incidents (`₹419.23 Cr` reported loss)** — **>2× incidents** and **>5× reported losses** YoY.

- **December 2026 Indian BFSI Incident Wave (Publicly Confirmed Facts vs. Synthetic Reconstruction):**
  Across the project's retrospective library (`data/alerts_eval.jsonl`), **every incident explicitly separates publicly confirmed reporting from synthetic RFC 5737 reconstructions** created for defensive testing:
  - **Bank of Maharashtra (`RETRO-BOM-01..03`):** Public reporting noted attackers leveraged IP addresses flagged a month earlier and privileged payment-channel abuse. Synthetic logs model 30-day stale watchlist correlation, `TMPOS_SVC` Maker-Checker/OTP bypass, and mule-layering fan-out requiring 6-hour CERT-In/RBI and I4C/NPCI coordination.
  - **Axis Bank (`RETRO-AXIS-01`):** Public reporting noted a contained cyber incident with customer services, payments, and branches unaffected. Synthetic logs test whether triage triggers a proportionate 6-hour assessment *without* halting live payments.
  - **Saraswat Co-operative Bank (`RETRO-SCB-01`):** Public reporting noted temporary precautionary suspension of digital channels. Synthetic logs test evaluating staged read-only/throttled restoration and RBI cooperative-bank reporting rather than indefinite full-channel downtime.
  - **Bandhan Bank (`RETRO-BANDHAN-01`):** Dec 28, 2026 BSE/NSE disclosure reported an incident with uninterrupted banking, digital banking, and payment services while root cause, data exposure, and loss remained unconfirmed. Synthetic logs test flagging root cause as `"unconfirmed / pending forensic review"`, starting the 6-hour CERT-In / RBI DAKSH clock, and preserving 180-day logs without shutting down UPI.
  - **Karur Vysya Bank (`RETRO-KVB-01`):** Public reporting noted suspicious activity targeting its DLite mobile app on Dec 26, 2026. Synthetic logs model automated mobile-API auth/enumeration bursts mitigated via WAF/bot rate-limiting and token invalidation rather than a full-bank shutdown.
  - Additional scenarios cover **Bank of India** cross-entity cloud correlation, **Indian Bank** bot/DDoS disclosure integrity, **CSB Bank** edge-API debit clusters, **Punjab & Sind Bank** contained perimeter attempts, **SBI** Oct 2026 dark-web dump deduplication (Dec 28 parliamentary update), **HDFC** external-supplier reconciliation outage, **APAC** ERP pre-signing tampering / remittance PII exposure, **OT/ICS** (`TURNTAG` PLC, power-sector DNP3/Modbus, cold-chain BMS), and **4 adversarial prompt-injection traps**.

**Core Operational Pain:** Tier-1 SOC teams must correlate noisy alerts across fragmented channels, avoid panic-driven full-channel shutdowns, resist attacker-controlled prompt injections embedded in raw logs, and meet strict **6-hour CERT-In / RBI** reporting deadlines — all under severe analyst capacity constraints.

---

## 2. Approach

`ind-sec-triage-eval` demonstrates a defense-in-depth triage architecture designed for regulated institutions rather than a raw LLM wrapper:

1. **Deterministic Pre-Filtering (Optional Production Tier vs. Full-Pipeline Benchmark):** As an optional production tier (and modeled in the ROI simulator), `src/rules_engine.py` can filter repetitive noise before calling an LLM to reduce API cost and latency. *(In the benchmark evaluation `src/evaluate.py`, no automatic noise filtering drops benign payroll or calibration cases before invoking the LLM — all **36** cases, including benign payroll, run through the full pipeline to measure model specificity and guardrail precision.)*
2. **Strict Prompt-Injection Isolation & Blind Evaluation:** Raw logs are wrapped inside escaped `<untrusted_log>` XML tags. Live prompts pass only neutral IDs (`CASE-XXX`), keeping descriptive IDs, bank names, ground-truth labels, and `source_url` strictly post-inference.
3. **Provider-Agnostic Adapter with Resilience (`src/llm_client.py`):** Supports **Anthropic** (`claude-sonnet-5-6` default with adaptive thinking and no sampling params; `claude-haiku-5-5` low-cost), **OpenAI** (`gpt-6.3-astra`, `gpt-6.2-sol`, `gpt-6.1-terra`), and **Google Gemini** (`gemini-helium`, `gemini-4-carbon`) with configurable timeouts (`30s` enforced across all three providers, including Gemini `HttpOptions`), bounded retries (`3`), exponential backoff + jitter on transient `429`/`5xx` errors, strict allowlist-only error sanitisation (`UnexpectedProviderError (<Class>)` for unrecognised exceptions), and real elapsed latency measurement on failed calls. *(Note: `gpt-6.2-cyber` requires separate OpenAI Daybreak approval and is excluded from the default selector.)*
4. **3-Stage Honest Evaluation & Non-Bypassable Guardrails:** Raw LLM output is validated via `TriageDecision.model_validate_json(...)` and preserved *before* `enforce_guardrails(...)` runs. Metrics are reported separately across **`Raw LLM`**, **`LLM + Guardrails`**, and **`Human Reviewed`**. Fallbacks set `schema_valid=False`, `used_fallback=True`, `assessment_status="UNASSESSED"`, `is_certin_reportable=None`, and `needs_human_review=True` — never inflating pass rates or auto-marking outages as CERT-In reportable.
5. **Append-Only SQLite Audit Trail & Human-in-the-Loop Approval (`src/audit.py`, `src/review.py`):** Every triage execution persists allowlist-sanitised metadata, retry count, cost, and decision JSON to `data/audit_log.db` (gitignored). Both `triage_audit` and `review_events` enforce DB-level immutability triggers (`BEFORE UPDATE` / `BEFORE DELETE`). Benign `needs_human_review=False` records start as `NO_REVIEW_REQUIRED` (excluded from Pending Review counts while still reviewable). Analysts can **Approve** or **Override Severity** (mandatory reviewer ID and rationale on overrides) directly inside Tabs 5 and 7 of the **7-tab Streamlit dashboard**.
6. **Public Hosting Security:** Browser password fields are never prefilled with server env keys; `DISABLE_SERVER_API_KEY_FALLBACK=true` prevents visitors from spending host API credits.

---

## 3. CFO-Credible Economics (`src/roi_calculator.py`)

Rather than quoting inflated "FTE savings" from unstaffed backlog, `src/roi_calculator.py` defines a single shared `DEFAULT_ASSUMPTIONS` baseline synced dynamically across **Tab 1 (`Overview`)** and **Tab 6 (`ROI Simulator`)**.

> **Note:** All figures below are **illustrative planning assumptions** until replaced by measured shadow-pilot telemetry (API cost/1,000 alerts, actual investigation time, and pre-AI escalation baseline).

### 4-Stage Default Funnel
- `2,500` raw alerts/day → **`500` investigated/day** (after `80%` existing SIEM filter) → **`150` sent to LLM/day** (after `70%` deterministic `rules_engine.py` pre-filter) → **`52.5` human-reviewed/day** (`35%` of LLM-escalated alerts).

### Capacity, Backlog & Separated Value Buckets (`8` analysts, `1,800 hrs/yr/FTE`, `$25/hr`)
- **Team Capacity Check:** `14,400 available hrs/yr` vs. `54,750 baseline required hrs/yr` (**`380.2%` utilization — Overloaded Team Warning**). Today's 8-analyst team can cover `~131.5 alerts/day` (`26.3%` of investigated volume), leaving `40,350 hrs/yr` (`22.42` hypothetical FTEs) of uncovered backlog.
- **1. Direct Cost Savings (Cash):** **`$0/yr`** (assumes all 8 analysts are retained; any modeled `planned_headcount_reduction_ftes` is subtracted from the retained pool *before* computing reclaimed capacity so no hour is ever double-counted).
- **2. Reclaimed Capacity (Existing Team — non-cash, strictly capped at `8.0` FTEs):** **`7.29` / `8.0` FTEs** (`13,122.5 hrs/yr`, **`$328,062.50/yr`** productivity value).
- **3. Avoided Hiring Value (Hypothetical backlog — non-cash unless budgeted):** **`22.42` FTEs** (`40,350 hrs/yr`, **`$1,008,750/yr`** memo only).

### Realistic Full TCO & ROI
- **Annual LLM API Spend:** **`$517.39/yr`** (for `54,750` LLM-escalated alerts/yr at `$9.45 / 1k` illustrative default)
- **Annual Infra, Eval & Drift Maintenance:** **`$30,000/yr`**
- **One-Time Implementation Cost:** **`$40,000`** (Year 1 only)
- **Year-1 Full TCO:** **`$70,517.39`** · **Ongoing Annual TCO:** **`$30,517.39/yr`**
- **Year-1 ROI (Existing Team only):** **`365.2%`** · **Ongoing ROI (Existing Team only):** **`975.0%`**
- **Memo ROI (Incl. Hypothetical Avoided Hiring):** Year-1 `1,795.7%` · Ongoing `4,280.5%`

---

## 4. Current Verification Status

- **Offline CI Baseline (`data/eval_results_offline.json`):** `36` alerts (`31` dev + `5` holdout), `TP=28`, `FP=0`, `FN=0`, `TN=8`, `InjPass=4/4 (100%)` — *deterministic CI rules only, NOT LLM accuracy*.
- **Live LLM & Unseen Holdout (`data/eval_results_live.json`):** **`Pending`** (no live scores fabricated; run `python -m src.evaluate --live` with your own API key).
- **Automated Tests:** **`46/46` passing** (`pytest tests/ -v`: `test_guardrails.py` + `test_resilience.py`).
