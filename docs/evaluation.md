# Evaluation Methodology & Reproducibility (`ind-sec-triage-eval`)

This document explains how `ind-sec-triage-eval` separates deterministic CI baselines from real LLM accuracy, prevents label leakage, and accounts honestly for schema failures and fallbacks.

---

## 3-Column Reporting Standard

> **Integrity rule:** `data/eval_results_offline.json` measures **deterministic offline CI rules only**, **NOT** live LLM accuracy. `Live LLM (Full Set)` and `Unseen Holdout (5 cases)` remain **`Pending`** until a real live run writes `data/eval_results_live.json`. No live scores are fabricated.

| Metric | Offline CI Baseline (`36` cases) | Live LLM (Full Set, `36` cases) | Unseen Holdout (`5` cases) |
| :--- | :---: | :---: | :---: |
| **Precision** | `100.0%` (CI rule) | `Pending` | `Pending` |
| **Recall** | `100.0%` (CI rule) | `Pending` | `Pending` |
| **False negatives** | `0` | `Pending` | `Pending` |
| **Cost per alert** | `$0.00000` (offline) | `Pending` | `Pending` |
| **Average latency** | `0.008 ms` | `Pending` | `Pending` |
| **Schema valid rate** | `100.0%` (`36/36` offline) | `Pending` | `Pending` |
| **Fallback count** | `0` | `Pending` | `Pending` |
| **Total retries** | `0` | `Pending` | `Pending` |

*Current offline CI dataset (`data/alerts_eval.jsonl`):* **`36` alerts** (`31` `split="dev"` + `5` `split="holdout"`), `TP=28`, `FP=0`, `FN=0`, `TN=8`, `InjPass=4/4 (100%)`.

When `data/eval_results_live.json` is generated, **Tab 3 (`Eval & Guardrails`)** automatically updates the middle column header to **`Live LLM (<provider> / <model_id>)`** (e.g., `Live LLM (openai / gpt-6.3-astra)`).

---

## Bias Prevention & Blind Evaluation

To ensure live LLM evaluations measure genuine triage reasoning rather than memorization or metadata cues:

1. **Neutral Prompt Identifiers (`CASE-001`..`CASE-NNN`):** `build_user_prompt()` in `src/triage_agent.py` sends only a sequential neutral ID and the XML-isolated `<untrusted_log>` payload.
2. **Zero Metadata Leakage:** Descriptive scenario IDs (e.g., `RETRO-BOM-02`, `RETRO-KVB-01`, `BENIGN-01`), category names, human-readable titles, bank/vendor names, ground-truth labels, and `source_url` fields remain strictly inside the evaluation harness for post-inference scoring.
3. **Post-Inference Re-Attachment:** Ground-truth `alert_id` and token/latency/cost fields are re-attached via `model_copy(update={...})` only *after* strict Pydantic validation succeeds.
4. **Realistic Unseen Holdout Split (`split="holdout"`):** 5 ambiguous/borderline cases (`HOLDOUT-01..05`) test generalization beyond obvious keyword patterns:
   - `HOLDOUT-01`: Off-hours admin login via dynamic corporate VPN with valid MFA and active change ticket (negative control)
   - `HOLDOUT-02`: After-hours staging firewall reload causing connection resets (negative control)
   - `HOLDOUT-03`: Undocumented SaaS API token rotation retry spike with zero successful logins (`MEDIUM`, non-CERT-In)
   - `HOLDOUT-04`: Single high-value NEFT reversal with valid Maker-Checker dual authorization (negative control)
   - `HOLDOUT-05`: Novel outbound DNS/TLS retry storm to an unlisted IP not in the 30-day threat-intel feed (`HIGH`, 6h CERT-In)
5. **Verified Automated Tests:** `tests/test_guardrails.py` asserts zero descriptive ID, bank/vendor/country name, title, or URL leakage across live prompt builders.

---

## Schema-Validity & Fallback Accounting

Naive LLM harnesses often catch JSON errors, return a default object, and still count the case as "schema valid" — hiding broken outputs behind reassuring metrics. `ind-sec-triage-eval` explicitly prevents that:

- **`schema_valid: bool`** is **`True` only** when raw model output passes strict `TriageDecision.model_validate_json(...)` directly from the model response (no extra fields, valid enums, valid numeric bounds).
- **`used_fallback: bool`** is **`True`** whenever a safe manual-review escalation object is returned due to:
  - `api_error` (timeout, exhausted retries on `429`/`5xx`, or non-transient `400`/`401` error)
  - `refusal` or `schema_enforcement_failed` (or provider safety/content filter `stop_reason`)
  - `json_parse_error` (invalid JSON returned by the model)
  - `pydantic_validation_error` (valid JSON violating `TriageDecision` constraints)
- Whenever `used_fallback == True`, **`schema_valid` is forced to `False`**, **`assessment_status` is set to `"UNASSESSED"`**, **`is_certin_reportable` and `is_true_positive` remain `None`** (never auto-marked CERT-In reportable), and **`needs_human_review` is forced to `True`**.
- `src/evaluate.py` reports `schema_valid_count`, `schema_valid_rate`, `fallback_count`, `fallback_breakdown` (counts keyed by `fallback_reason`), `unassessed_count`, `certin_reportable_count`, `guardrail_interventions_count`, and `total_retries`. All of these appear in **Tab 3 (`Eval & Guardrails`)**.

### 3-Stage Pipeline Metric Separation (`pipeline_stages`)

To prevent deterministic guardrail overrides or API outages from inflating model scores, `src/evaluate.py` and **Tab 3 (`Eval & Guardrails`)** report **3 distinct pipeline stages** under the top-level `pipeline_stages` JSON object:

1. **`Raw LLM` (`pipeline_stages.raw_llm` — pre-guardrail, strictly LLM-only):**
   - Computed solely from `results[].raw_llm_decision` (and `raw_outcome` / `raw_injection_ok`) on cases where `used_fallback == False` and `schema_valid == True` — **before** `enforce_guardrails(...)` applies any deterministic overrides.
   - Keys: `count`, `model_evaluated_count`, `tp`, `fp`, `fn`, `tn`, `precision`, `recall`, `f1`, `accuracy`, `injection_cases_total`, `injection_cases_passed`, `injection_pass_rate`.
   - Returns `None` (rendered as **`"N/A"`**) when `count == 0` (e.g., a 36/36 API outage) — never `0%` or `100%`.
2. **`LLM + Guardrails` (`pipeline_stages.llm_plus_guardrails` — automated system performance):**
   - Computed from `results[].post_guardrail_decision` (`outcome` / `injection_ok`) on valid non-fallback responses **after** non-bypassable deterministic guardrail floors run, so guardrail corrections are credited to the system rather than the raw model.
   - Keys: `count`, `model_evaluated_count`, `tp`, `fp`, `fn`, `tn`, `precision`, `recall`, `f1`, `accuracy`, `guardrail_interventions_count`, `injection_cases_total`, `injection_cases_passed`, `injection_pass_rate`.
3. **`Human Reviewed` (`pipeline_stages.human_reviewed` — final analyst performance):**
   - Derived from the latest immutable `review_events` entry (`APPROVED` / `OVERRIDDEN`) linked to each evaluated `alert_id` when audit reviews exist; otherwise reports `status: "pending"` (rendered as **`"Pending"`** in Tab 3).
   - Keys: `status`, `count`, `reviewed_count`, `tp`, `fp`, `fn`, `tn`, `precision`, `recall`, `f1`, `accuracy`.

### Operational Buckets & Backward-Compatible `model_metrics`

Alongside `pipeline_stages`, each evaluation JSON file emits:

- **`model_metrics` (backward-compatibility aggregate, superseded by `pipeline_stages`):** Mirrors the valid non-fallback **post-guardrail (`LLM + Guardrails`)** subset (`model_evaluated_count`, `tp`, `fp`, `fn`, `tn`, `precision`, `recall`, `f1`, `accuracy`, `cost_per_alert_usd`, `avg_latency_ms`). It is **not** pre-guardrail LLM-only accuracy; use `pipeline_stages.raw_llm` to evaluate the raw model alone. When `model_evaluated_count == 0`, `precision`, `recall`, `f1`, and `accuracy` are `None` (`"N/A"`).
- **`fallback_metrics` (deterministic safety net):** Tracks `fallback_count`, `fallback_rate`, `fallback_breakdown`, and `unassessed_count`. Fallbacks carry outcome `"FALLBACK"` and are **never** counted as TP/FP.
- **`system_coverage` (end-to-end operational view):** Reports `total_cases`, `model_evaluated_count`, `manual_review_routed_by_fallback`, `unassessed_count`, `certin_reportable_count`, `guardrail_interventions_count`, and `end_to_end_safe_escalation_rate`.

---

## Reproducing Evaluations

### 1. Offline Deterministic CI Baseline (no API key required)

```bash
python -m src.evaluate
```

Writes `data/eval_results_offline.json` (batch CI runs default to `log_to_audit=False` so `data/audit_log.db` stays clean).

### 2. Live LLM Evaluations (writes `data/eval_results_live.json`)

**Anthropic (default: `claude-sonnet-5-6`):**
```bash
export ANTHROPIC_API_KEY="sk-ant-..."
python -m src.evaluate --live --provider anthropic --model claude-sonnet-5-6
# Low-cost option:
python -m src.evaluate --live --provider anthropic --model claude-haiku-5-5
```

**OpenAI (`gpt-6.3-astra`, `gpt-6.2-sol`, `gpt-6.1-terra`):**
```bash
export OPENAI_API_KEY="sk-..."
python -m src.evaluate --live --provider openai --model gpt-6.3-astra
# Lower-cost generally available options:
python -m src.evaluate --live --provider openai --model gpt-6.2-sol
python -m src.evaluate --live --provider openai --model gpt-6.1-terra
```

**Google Gemini (`gemini-helium`, `gemini-4-carbon`):**
```bash
export GEMINI_API_KEY="..."
python -m src.evaluate --live --provider google-genai --model gemini-helium
```

*(PowerShell: replace `export VAR="..."` with `$env:VAR="..."`.)*

### 3. Automated Test Suite

```bash
python -m pytest tests/ -v
```

Runs `46` tests across `tests/test_guardrails.py` and `tests/test_resilience.py` (XML isolation, prompt-injection traps, label-leakage checks, API compatibility, ROI math, retries/backoff, `UNASSESSED` fallbacks, allowlist error sanitisation, append-only SQLite audit logging, 3-stage pipeline metric separation, and human review workflows).
