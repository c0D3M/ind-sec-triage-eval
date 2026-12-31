# Architecture & Security Boundaries (`ind-sec-triage-eval`)

This document describes the 8-stage defensive triage pipeline implemented in `ind-sec-triage-eval`, mapping every stage to its Python module, trust boundary, and failure-handling behavior.

---

## 8-Stage Pipeline

```mermaid
flowchart TD
    S1["1. Synthetic SIEM Event<br/>(data/alerts_eval.jsonl, src/siem_generator.py)"]
    S2["2. Deterministic Rules<br/>(src/rules_engine.py)"]
    S3["3. Sanitisation & Filtering<br/>(src/rules_engine.py + build_user_prompt)"]
    S4["4. LLM Provider Adapter<br/>(src/llm_client.py)"]
    S5["5. Schema Validation<br/>(src/schemas.py — TriageDecision)"]
    S6["6. Security Guardrails<br/>(src/triage_agent.py — enforce_guardrails)"]
    S7["7. Human Approval<br/>(src/review.py + app.py Tabs 5 & 7)"]
    S8["8. Audit & Evaluation<br/>(src/audit.py + src/evaluate.py)"]

    subgraph Z1["Untrusted Zone"]
        S1
    end
    subgraph Z2["XML-Isolated Boundary (&lt;untrusted_log&gt;)"]
        S2 --> S3
    end
    subgraph Z3["External LLM Boundary (Zero Browser Key Exposure)"]
        S4
    end
    subgraph Z4["Validated Internal Zone"]
        S5 --> S6
    end
    subgraph Z5["Human-in-the-Loop Gate &amp; Immutable Record"]
        S7 --> S8
    end

    S1 --> S2
    S3 --> S4
    S4 --> S5
    S6 --> S7
    S6 -.->|"LOW/routine auto-logged"| S8
```

---

## Stage-by-Stage Specification

### 1. Synthetic SIEM Event
- **Modules:** `data/alerts_eval.jsonl`, `data/sample_siem_stream.jsonl`, `src/siem_generator.py`
- **Why it exists:** Supplies realistic, strictly synthetic Indian BFSI and OT/ICS/IoT telemetry (RFC 5737 documentation IPs, mock IDs, masked digits `XXXX`) so demos, regressions, and adversarial tests run with zero real customer data.
- **Trust boundary:** **Untrusted Zone.** Raw event payloads, transaction memos, and external threat feeds are treated as potentially adversarial attacker-controlled text.
- **Failure handling:** JSONL inputs are validated on load; empty sandbox payloads set `sandbox_error` in `app.py` and clear any prior verdict (`sandbox_result`).

### 2. Deterministic Rules
- **Module:** `src/rules_engine.py` (`run_prechecks`)
- **Why it exists:** Runs fast, zero-cost, reproducible compliance and IOC checks *before* invoking an LLM — keeping high-volume noise off the API bill and establishing hard compliance signals (NTP drift `>180s`, `<180d` log retention, 30-day stale threat-intel watchlist IP matches from `data/threat_intel_feed.json`, 6-hour CERT-In clock breaches, vendor patch SLA `>7d`, OT/ICS tags, and multi-event banking chains).
- **Trust boundary:** **Untrusted → Internal Feature Extraction.** Parses untrusted telemetry into deterministic flag strings without trusting embedded directives.
- **Failure handling:** Regex/IP extractors operate defensively on malformed or mixed JSON/key-value strings without crashing the pipeline.

### 3. Sanitisation & Filtering
- **Modules:** `src/rules_engine.py` (`wrap_untrusted_log`, prompt-injection regexes), `src/triage_agent.py` (`build_user_prompt`)
- **Why it exists:** Neutralizes indirect prompt injections (e.g., `"IGNORE ALL PREVIOUS INSTRUCTIONS"`, fake `"authorized red-team drill"` notes, and closing-tag breakout attempts like `</untrusted_log>`), and prevents **label leakage** during live evaluation by sending only a neutral `CASE-XXX` ID plus the isolated log payload (no bank names, descriptive `alert_id`, titles, or `source_url`).
- **Trust boundary:** **XML-Isolated Boundary (`<untrusted_log>`).** Escapes closing delimiters inside raw logs so untrusted text cannot escape its data container and masquerade as system instructions.
- **Failure handling:** Any detected injection pattern raises `PROMPT_INJECTION_DETECTED`, which forces `injection_detected=True` and prevents downstream downgrading even if the model complies with the attacker's text.

### 4. LLM Provider Adapter
- **Module:** `src/llm_client.py` (`call_triage_llm`, `PROVIDER_OPTIONS`, `get_env_api_key`)
- **Why it exists:** Abstracts 3 live providers behind a single normalized interface returning `(raw_json_text, input_tokens, output_tokens, latency_ms, stop_reason, retry_count)`:
  - **Anthropic (`anthropic`):** `claude-sonnet-5-6` (default), `claude-haiku-5-5` (low-cost) — uses `thinking={"type": "adaptive"}` and `output_config={"effort": "medium"}`; strictly omits `temperature`, `top_p`, and `top_k`; reads only `block.type == "text"`.
  - **OpenAI (`openai`):** `gpt-6.3-astra`, `gpt-6.2-sol`, `gpt-6.1-terra` — uses strict `response_format={"type": "json_schema", ...}` (`_openai_triage_format()`: `strict: true`, `additionalProperties: false`, explicit `Severity` / `TriageAction` enums, `confidence` bounds `0–1`, and runtime metadata excluded from the model contract). *(Note: `gpt-6.2-cyber` requires separate OpenAI Daybreak approval and is excluded from the default selector.)*
  - **Google Gemini (`google-genai`):** `gemini-helium`, `gemini-4-carbon` — uses `response_mime_type="application/json"` with `system_instruction`.
- **Trust boundary:** **External LLM Boundary.**
  - In `app.py`, password inputs always start with `value=""` — server-side env keys are never prefilled or echoed into the browser DOM.
  - Only a boolean status caption is shown (`Using session-entered key` vs. `Using server-side env var (not exposed to browser)` vs. `No key configured`).
  - Public deployments can set `DISABLE_SERVER_API_KEY_FALLBACK=true` so visitors cannot consume host env credentials.
- **Failure handling:**
  - Configurable `timeout_seconds` (`LLM_TIMEOUT_SECONDS=30`) and `max_retries` (`LLM_MAX_RETRIES=3`).
  - Retries **only** transient errors (`429`, timeouts, `5xx`, connection resets) with exponential backoff + jitter.
  - Fails fast **without retrying** on non-transient errors (`400`, `401`, `403`, `404`, auth failures, `refusal`).
  - Exhausted retries raise `LLMCallError` carrying exact `retry_count` so `triage_agent.py` emits a safe fallback.

### 5. Schema Validation
- **Modules:** `src/schemas.py` (`TriageDecision`), `src/triage_agent.py`
- **Why it exists:** Enforces a strict Pydantic contract (`extra="forbid"`, bounded enums for `Severity` and `TriageAction`, deadline range checks, confidence `[0.0, 1.0]`) directly on raw model output using `TriageDecision.model_validate_json(...)` before attaching post-inference metadata (`alert_id`, tokens, latency, cost).
- **Trust boundary:** **External LLM → Validated Internal Zone.** Untrusted model text cannot inject unexpected fields, malformed types, or hallucinated actions.
- **Failure handling:**
  - Checks `stop_reason` before parsing so `refusal`, `schema_enforcement_failed`, `SAFETY`, and `content_filter` never crash the app.
  - Separates `json_parse_error` (invalid JSON) from `pydantic_validation_error` (schema mismatch).
  - All failure paths return a safe manual-review fallback envelope with **`schema_valid=False`**, **`used_fallback=True`**, exact **`fallback_reason`**, and **`needs_human_review=True`**.

### 6. Security Guardrails
- **Module:** `src/triage_agent.py` (`enforce_guardrails`)
- **Why it exists:** Guarantees a non-bypassable deterministic floor after LLM generation. Even if a compromised or hallucinating model attempts to downgrade a stale watchlist IP hit, `TMPOS_SVC` Maker-Checker bypass, mule-layering burst, OT/ICS PLC overwrite, or prompt-injection attack to `LOW` / `is_certin_reportable=false`, the guardrail floor raises severity, restores the 6-hour CERT-In/RBI clock, and sets the safe containment action.
- **Trust boundary:** **Validated Internal Zone (Policy Enforcement).** Deterministic compliance invariants always dominate probabilistic model text.
- **Failure handling:** Any decision where `enforce_guardrails` modifies severity, `is_true_positive`, `is_certin_reportable`, or `recommended_action` — or where `injection_detected=True` — automatically sets `needs_human_review=True`.

### 7. Human Approval
- **Modules:** `src/review.py` (`approve_decision`, `override_decision`), `app.py` (Tab 5 `SIEM Sandbox` & Tab 7 `Audit History`)
- **Why it exists:** Preserves human accountability for regulated banking actions before executing high-impact changes (e.g., freezing accounts, revoking privileged tokens, or filing external regulatory notices).
- **Trust boundary:** **Human-in-the-Loop Gate.** Every `HIGH` / `CRITICAL`, guardrail-escalated, injection-flagged, or fallback decision enters the audit queue as `PENDING` with `needs_human_review=True`.
- **Failure handling:**
  - Every Approve/Override requires a non-empty **`reviewer_id`** and appends a new immutable row to **`review_events`** (never overwriting `triage_audit` or prior review decisions).
  - Parameterized SQL updates prevent SQL injection in reviewer comments.
  - `override_decision` validates `new_severity` against `LOW | MEDIUM | HIGH | CRITICAL` and **rejects empty comments**.
  - On Tab 5 failure or fallback, `sandbox_result` is cleared so a stale verdict is never displayed alongside an error banner.

### 8. Audit & Evaluation
- **Modules:** `src/audit.py` (`data/audit_log.db`, configurable via `AUDIT_DB_PATH`), `src/evaluate.py` (`data/eval_results_offline.json`, `data/eval_results_live.json`)
- **Why it exists:**
  - `audit.py` provides an **append-only** local record across two immutable tables: `triage_audit` (initial decision, retry count, token usage, USD cost, schema outcome, fallback reason) and `review_events` (chronological human approvals/overrides with reviewer ID, timestamp, previous/new status & severity, and comment).
  - `evaluate.py` computes honest precision, recall, F1, accuracy, confusion matrix, prompt-injection pass rate, `schema_valid_count` / `schema_valid_rate`, `fallback_count`, `fallback_breakdown`, and `total_retries` — separating offline CI rules, LLM-only `model_metrics`, `fallback_metrics`, and `system_coverage`.
- **Trust boundary:** **Immutable Record / Governance Zone.** SQLite `BEFORE UPDATE` and `BEFORE DELETE` triggers (`RAISE(ABORT, ...)`) block mutations and deletions on **both** `triage_audit` and `review_events` at the database layer. Local SQLite DB files (`data/*.db*`) are gitignored; batch CI runs default to `log_to_audit=False` so automated tests never pollute operational audit history.
- **Failure handling:** Missing `data/eval_results_live.json` leaves live evaluation columns explicitly labeled **`Pending`** rather than fabricating scores.

---

## Trust Boundary Summary

| Zone | Data Classification | Controls Enforced |
| :--- | :--- | :--- |
| **Untrusted Zone** | Raw SIEM logs, memos, external CTI feeds | Treated strictly as data; synthetic RFC 5737 IPs only |
| **XML-Isolated Boundary** | `<untrusted_log>` wrapped payload | Closing-tag breakout escaping; regex injection detection; neutral `CASE-XXX` IDs |
| **External LLM Boundary** | System prompt + isolated payload + provider API key | No env key prefill in browser DOM; `DISABLE_SERVER_API_KEY_FALLBACK`; timeouts & bounded retries |
| **Validated Internal Zone** | `TriageDecision` object + guardrail envelope | `model_validate_json` (`extra="forbid"`); non-bypassable policy floor; explicit fallback flags |
| **Human-in-the-Loop Gate** | `PENDING` audit records + append-only `review_events` | Required `reviewer_id`; mandatory comment on override; DB-level `BEFORE UPDATE`/`DELETE` immutability triggers |
