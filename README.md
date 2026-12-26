# ind-sec-triage-eval

Production-style LLM security alert triage, India BFSI regulatory compliance mapping, retrospective incident replay, Post-Quantum Cryptography (PQC) / CBOM readiness, and automated prompt-injection evaluation harness.

> **Disclaimer:** All logs, IP addresses (RFC 5737 documentation ranges), account IDs, and asset inventories in this repository are **100% synthetic** and created strictly for defensive security engineering, compliance testing, and evaluation.

## Architecture

```mermaid
flowchart LR
    A["Raw Synthetic Alert Log"] --> B["rules_engine.py<br/>Deterministic Pre-Checks<br/>(NTP, 180d Logs, TI Feed, Injection Regex)"]
    B --> C["&lt;untrusted_log&gt; XML Isolation<br/>(Escaped Delimiters)"]
    C --> D["triage_agent.py<br/>Claude API / Offline Mode"]
    D --> E["Pydantic Validation<br/>(TriageDecision)"]
    E --> F["Post-LLM Guardrail Floor<br/>(Non-Bypassable Escalation)"]
    F --> G["evaluate.py &rarr; data/eval_results.json"]
    G --> H["app.py (4-Tab Streamlit Dashboard)"]
    I["asset_inventory.json"] --> J["pqc_assessor.py<br/>(Mosca Inequality & CBOM Gaps)"]
    J --> H
```

## Key Capabilities

1. **Deterministic Pre-Checks (`src/rules_engine.py`)**
   - NTP clock drift check (`>180s` flagged)
   - 180-day log retention check (`<180d` flagged)
   - 30-day stale threat-intel IP correlation (`data/threat_intel_feed.json`)
   - Indirect prompt-injection detection + strict `<untrusted_log>` XML delimiter escaping
2. **LLM Triage with Guardrails (`src/triage_agent.py`, `src/schemas.py`)**
   - Structured JSON validated with strict Pydantic `TriageDecision` models
   - Non-bypassable post-LLM floor preventing attacker-controlled logs from downgrading severity or suppressing CERT-In reporting
   - Supports live **Anthropic Claude API** runs (`ANTHROPIC_API_KEY`) and deterministic **offline** mode for zero-secret CI evaluation
3. **India BFSI Retrospective & Regulatory Scenarios (`data/alerts_eval.jsonl`)**
   - **MahaPay Retrospective (Dec 2026):** `RETRO-BOM-01`, `RETRO-BOM-02` (`TMPOS_SVC` Maker-Checker/OTP bypass + bulk debits), `RETRO-BOM-03` (mule-layering fan-out with I4C/NPCI coordination)
   - **Bank of India Suspension Retrospective (Dec 2026):** `RETRO-BOI-01` (cross-entity correlation between `ke-mobile-app-ext` and `ua-tx-gateway-mum`), `RETRO-BOI-02` (targeted throttling & view-only fallback)
   - **RBI / SEBI CSCRF Themes:** Delayed 6h CERT-In/RBI & 24h SEBI portal filing, segmentation drift & non-India egress, vendor CVE exceeding 7-day SLA (virtual patching)
   - **Adversarial Guardrail Traps:** 4 prompt-injection tests including XML closing-tag breakout (`</untrusted_log>`) and fake "authorized drill" notes
   - **Benign Controls:** 3 negative control cases for Precision/FP/TN tracking
4. **PQC / CBOM Readiness (`src/pqc_assessor.py`, `data/asset_inventory.json`)**
   - Applies Mosca's inequality ($X + Y > Z$) aligned to **RBI's Dec 2026 Q-SAFE / SETU draft roadmap** (CBOM by Dec 2027, Hybrid TLS `X25519MLKEM768` by Dec 2028, full PQC by Dec 2029) and **SEBI CSCRF**
   - Prioritizes TLS 1.2 / RSA-2048 assets with 10-year KYC/loan data shelf life as **P0** and flags missing vendor CBOMs
5. **Streamlit Dashboard (`app.py`)**
   - **Executive Overview (CISO View):** KPIs and impacted frameworks breakdown
   - **Retrospective Incident Replay:** Raw Log → JSON Verdict → What Manual Triage Missed
   - **Eval Harness & Guardrails:** TP/FP/FN/TN confusion matrix, FN callouts, injection pass/fail table
   - **PQC / CBOM Readiness:** Mosca risk scoring, vendor CBOM gaps, and migration horizon

## Quickstart

```powershell
# 1. Install dependencies
pip install -r requirements.txt

# 2. (Optional) Configure API key for live Claude triage
copy .env.example .env

# 3. Regenerate offline baseline evaluation results
python -m src.evaluate

# 4. Run guardrail, schema, scenario, and PQC tests
pytest tests/test_guardrails.py -v

# 5. Launch the dashboard (renders immediately from data/eval_results.json)
streamlit run app.py
```

To run the evaluation harness live against Claude:

```powershell
$env:ANTHROPIC_API_KEY="sk-ant-..."
python -m src.evaluate --live
```

## Repository Layout

```text
ind-sec-triage-eval/
├── README.md
├── requirements.txt
├── .env.example
├── .gitignore
├── app.py                         # Streamlit web dashboard (4 tabs)
├── data/
│   ├── alerts_eval.jsonl          # Labeled synthetic alerts + ground truth
│   ├── asset_inventory.json       # Mock Indian BFSI assets, APIs, & crypto inventory
│   ├── threat_intel_feed.json     # Mock 30-day-old watchlist IPs (RFC 5737)
│   └── eval_results.json          # Pre-computed baseline from evaluate.py
├── src/
│   ├── __init__.py
│   ├── schemas.py                 # TriageDecision + PQCAssessment Pydantic models
│   ├── rules_engine.py            # Deterministic pre-checks & XML isolation
│   ├── triage_agent.py            # Claude API wrapper + offline mode + guardrails
│   ├── pqc_assessor.py            # CBOM & HNDL risk assessor (Mosca inequality)
│   └── evaluate.py                # Precision, recall, FN, latency, injection pass rate
└── tests/
    └── test_guardrails.py         # Prompt-injection, schema, scenario & PQC tests
```
