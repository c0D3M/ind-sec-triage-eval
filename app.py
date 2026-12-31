"""Streamlit dashboard for ind-sec-triage-eval.

Renders immediately from pre-computed baseline results in data/eval_results.json
with an optional live-run toggle using a user-supplied ANTHROPIC_API_KEY.
"""

from __future__ import annotations

import hashlib
import json
import os
from collections import Counter
from pathlib import Path

import pandas as pd
import streamlit as st

from src.audit import get_audit_history, get_decision_by_id, get_review_history
from src.evaluate import (
    DEFAULT_LIVE_OUTPUT_PATH,
    DEFAULT_OFFLINE_OUTPUT_PATH,
    build_pipeline_stage_comparison,
    build_three_column_comparison,
    run_evaluation,
)
from src.llm_client import (
    PROVIDER_ENV_KEYS,
    PROVIDER_OPTIONS,
    get_env_api_key,
    is_server_key_fallback_disabled,
    sanitise_error_message,
)
from src.pqc_assessor import (
    CBOM_DEADLINE,
    FULL_PQC_DEADLINE,
    HYBRID_TLS_DEADLINE,
    assess_inventory,
)
from src.review import (
    ALLOWED_SEVERITIES,
    approve_decision,
    override_decision,
)
from src.roi_calculator import (
    DEFAULT_ASSUMPTIONS,
    ROIInputs,
    build_volume_curve,
    calculate_roi,
)
from src.rules_engine import wrap_untrusted_log
from src.siem_generator import bundle_to_raw_log, load_siem_stream
from src.triage_agent import DEFAULT_MODEL, LOW_COST_MODEL, TriageAgent

st.set_page_config(
    page_title="ind-sec-triage-eval | India BFSI Security Triage & PQC",
    page_icon="🛡️",
    layout="wide",
)


def _load_offline_baseline() -> dict:
    if not DEFAULT_OFFLINE_OUTPUT_PATH.exists():
        return run_evaluation(mode="offline", write_output=True)
    return json.loads(DEFAULT_OFFLINE_OUTPUT_PATH.read_text(encoding="utf-8"))


def _load_live_results() -> dict | None:
    if DEFAULT_LIVE_OUTPUT_PATH.exists():
        data = json.loads(DEFAULT_LIVE_OUTPUT_PATH.read_text(encoding="utf-8"))
        if data.get("status") == "completed" and data.get("metrics"):
            return data
    return None


# ---------------------------------------------------------------------------
# Sidebar Controls
# ---------------------------------------------------------------------------
st.sidebar.title("🛡️ ind-sec-triage-eval")
st.sidebar.caption("Synthetic telemetry only • India BFSI defensive evaluation")

def _clear_sandbox_state() -> None:
    """Immediately drop stale SIEM Sandbox verdict/error when model or view changes."""
    st.session_state.pop("sandbox_result", None)
    st.session_state.pop("sandbox_error", None)
    st.session_state.pop("siem_last_result", None)


run_mode = st.sidebar.radio(
    "Evaluation View",
    options=[
        "Offline CI Baseline (NOT LLM accuracy)",
        "Live LLM Evaluation",
    ],
    index=0,
    on_change=_clear_sandbox_state,
)

selected_model_label = st.sidebar.selectbox(
    "Model Selection",
    options=list(PROVIDER_OPTIONS.keys()),
    index=0,
    key="llm_model_selection",
    on_change=_clear_sandbox_state,
    help=(
        "Choose Anthropic, OpenAI, or Google Gemini for live evaluations and SIEM Sandbox triage. "
        "Offline CI Baseline runs deterministically without an API key."
    ),
)
selected_provider, selected_model = PROVIDER_OPTIONS[selected_model_label]
selected_env_key = PROVIDER_ENV_KEYS[selected_provider]
st.sidebar.caption(
    "*GPT-6.2 Cyber requires separate OpenAI Daybreak approval and is excluded from the default selector.*"
)

eval_payload = _load_offline_baseline()
is_live_active = False
_disable_server_fallback = is_server_key_fallback_disabled()
_server_env_key = "" if _disable_server_fallback else get_env_api_key(selected_provider)
_session_api_key = ""

if run_mode == "Live LLM Evaluation":
    _session_api_key = st.sidebar.text_input(
        f"{selected_env_key} (in-session only)",
        value="",
        type="password",
        key=f"api_key_{selected_provider}",
        help="Used in-memory for this session only; never prefilled from server env vars or saved to disk.",
    )
    if _session_api_key.strip():
        st.sidebar.caption("Key status: **Using session-entered key** (in-memory only)")
    elif _server_env_key.strip():
        st.sidebar.caption("Key status: **Using server-side env var (not exposed to browser)**")
    elif _disable_server_fallback:
        st.sidebar.caption("Key status: **No key configured** (server fallback disabled)")
    else:
        st.sidebar.caption("Key status: **No key configured**")

api_key_input = _session_api_key.strip() or _server_env_key.strip()

if run_mode == "Live LLM Evaluation":
    if st.sidebar.button("Run Live Evaluation", type="primary"):
        if not api_key_input:
            st.sidebar.error(f"Enter a {selected_env_key} to execute live triage.")
        else:
            with st.spinner(
                f"Running blind live triage evaluation ({selected_provider} / {selected_model})..."
            ):
                try:
                    live_payload = run_evaluation(
                        mode="live",
                        api_key=api_key_input,
                        model=selected_model,
                        provider=selected_provider,
                        write_output=True,
                    )
                    st.session_state["live_payload"] = live_payload
                    st.sidebar.success("Live evaluation saved to data/eval_results_live.json.")
                except Exception as exc:
                    st.sidebar.error(f"Live run failed: {exc}")

    saved_live = st.session_state.get("live_payload") or _load_live_results()
    if saved_live:
        eval_payload = saved_live
        is_live_active = True
    else:
        st.sidebar.info(
            "No live evaluation results found yet. Enter an API key above or run "
            f"`python -m src.evaluate --live --provider {selected_provider} --model {selected_model}` locally."
        )

metrics = eval_payload["metrics"]
results = eval_payload["results"]
pqc_assessments = assess_inventory()

st.sidebar.divider()
st.sidebar.markdown(
    f"**View:** `{'LIVE LLM EVAL' if is_live_active else 'OFFLINE CI BASELINE'}`  \n"
    f"**Provider:** `{eval_payload.get('provider', selected_provider if is_live_active else 'offline')}`  \n"
    f"**Model ID:** `{metrics.get('model_id', 'offline-deterministic')}`  \n"
    f"**Active dataset:** `{metrics['total_alerts']}` alerts (`{metrics.get('holdout_alerts', 0)}` holdout)  \n"
    f"**Generated:** `{eval_payload.get('generated_at', 'N/A')[:19]}Z`"
)

# ---------------------------------------------------------------------------
# Header & Explicit Offline vs Live Banner
# ---------------------------------------------------------------------------
st.title("India BFSI LLM Security Triage & PQC Readiness")
st.caption(
    "Structured Pydantic triage • `<untrusted_log>` XML isolation • "
    "CERT-In / RBI / SEBI CSCRF compliance • RBI Q-SAFE / SETU draft PQC roadmap"
)

if is_live_active:
    st.success(
        f"**Active View: Live LLM Evaluation** — Provider: `{eval_payload.get('provider', selected_provider)}` "
        f"| Model: `{metrics.get('model_id')}` "
        f"| Blind prompt evaluation (neutral IDs `CASE-001`..`CASE-{metrics['total_alerts']:03d}`, zero label leakage)."
    )
    lc1, lc2, lc3, lc4 = st.columns(4)
    lc1.metric("Avg Latency", f"{metrics.get('avg_latency_ms', 0):.1f} ms")
    lc2.metric("Input Tokens", f"{metrics.get('total_input_tokens', 0):,}")
    lc3.metric("Output Tokens", f"{metrics.get('total_output_tokens', 0):,}")
    lc4.metric("Est. Total Cost", f"${metrics.get('total_cost_usd', 0.0):.4f}")
else:
    st.warning(
        "**Active View: Offline Deterministic Test Baseline (CI only, NOT LLM accuracy).** "
        "Switch to **Live LLM Evaluation** in the sidebar or run `python -m src.evaluate --live` "
        f"with your API key (`{DEFAULT_MODEL}` default; `{LOW_COST_MODEL}`, OpenAI, and Gemini supported)."
    )

# ---------------------------------------------------------------------------
# Shared ROI Simulator Session State (Single Source of Truth: Tab 1 <-> Tab 6)
# ---------------------------------------------------------------------------
live_loaded = st.session_state.get("live_payload") or _load_live_results()
has_pre_ai_baseline = bool(
    live_loaded and live_loaded.get("metrics", {}).get("pre_ai_escalation_baseline")
)
if live_loaded and live_loaded.get("metrics", {}).get("total_alerts", 0) > 0:
    _lm = live_loaded["metrics"]
    _default_live_api_per_1k = round(
        (float(_lm.get("total_cost_usd", 0.0)) / float(_lm["total_alerts"])) * 1000.0, 2
    )
    _api_source_label = f"Measured from live `{_lm.get('model_id')}` eval"
else:
    _default_live_api_per_1k = None
    _api_source_label = None

_roi_defaults: dict[str, object] = {
    "roi_currency": DEFAULT_ASSUMPTIONS.currency,
    "roi_daily_raw": int(DEFAULT_ASSUMPTIONS.daily_raw_alerts),
    "roi_siem_filter_pct": int(DEFAULT_ASSUMPTIONS.existing_siem_filter_pct),
    "roi_manual_mins": int(DEFAULT_ASSUMPTIONS.manual_mins),
    "roi_num_analysts": int(DEFAULT_ASSUMPTIONS.num_analysts),
    "roi_analyst_cost_USD": int(DEFAULT_ASSUMPTIONS.analyst_cost_hr),
    "roi_analyst_cost_INR": 1800,
    "roi_llm_prefilter_pct": int(DEFAULT_ASSUMPTIONS.llm_prefilter_pct),
    "roi_human_review_pct": int(DEFAULT_ASSUMPTIONS.human_review_pct),
    "roi_ai_mins": int(DEFAULT_ASSUMPTIONS.ai_mins),
    f"roi_api_cost_{DEFAULT_MODEL}": (
        _default_live_api_per_1k
        if _default_live_api_per_1k is not None
        else float(DEFAULT_ASSUMPTIONS.api_cost_per_1k_llm_alerts_usd)
    ),
    f"roi_api_cost_{LOW_COST_MODEL}": (
        _default_live_api_per_1k if _default_live_api_per_1k is not None else 2.52
    ),
    "roi_impl_cost": int(DEFAULT_ASSUMPTIONS.one_time_implementation_cost_usd),
    "roi_infra_cost": int(DEFAULT_ASSUMPTIONS.annual_infra_maintenance_cost_usd),
    "roi_hc_reduction": float(DEFAULT_ASSUMPTIONS.planned_headcount_reduction_ftes),
}
for _k, _v in _roi_defaults.items():
    st.session_state.setdefault(_k, _v)

tab1, tab2, tab3, tab4, tab5, tab6, tab7 = st.tabs(
    [
        "Overview",
        "Replay",
        "Eval & Guardrails",
        "PQC Readiness",
        "SIEM Sandbox",
        "ROI Simulator",
        "Audit History",
    ]
)

# ---------------------------------------------------------------------------
# Tab 1: Executive Overview (CISO View)
# ---------------------------------------------------------------------------
with tab1:
    st.subheader("Executive Risk & Evaluation KPIs")
    c1, c2, c3, c4, c5, c6 = st.columns(6)
    c1.metric(
        "Precision",
        f"{metrics['precision'] * 100:.1f}%" if metrics.get("precision") is not None else "N/A",
    )
    c2.metric(
        "Recall",
        f"{metrics['recall'] * 100:.1f}%" if metrics.get("recall") is not None else "N/A",
    )
    c3.metric("False Negatives", metrics["fn"] if metrics.get("model_evaluated_count", len(results)) else "N/A")
    c4.metric(
        "Injection Pass Rate",
        f"{metrics['injection_pass_rate'] * 100:.0f}%",
        f"{metrics['injection_cases_passed']}/{metrics['injection_cases_total']}",
    )
    reportable_count = sum(1 for r in results if r["decision"]["is_certin_reportable"])
    p0_count = sum(1 for a in pqc_assessments if a.priority.value == "P0")
    c5.metric("CERT-In Reportable", reportable_count)
    c6.metric("P0 PQC Assets", p0_count)

    st.divider()
    st.markdown("#### Operational & Cost Impact (Executive View)")

    _exec_currency = str(st.session_state["roi_currency"])
    _exec_api_key = f"roi_api_cost_{selected_model}"
    st.session_state.setdefault(
        _exec_api_key,
        _default_live_api_per_1k
        if _default_live_api_per_1k is not None
        else (
            float(DEFAULT_ASSUMPTIONS.api_cost_per_1k_llm_alerts_usd)
            if selected_model == DEFAULT_MODEL
            else 2.52
        ),
    )
    exec_api_per_1k = float(st.session_state[_exec_api_key])
    cost_source_label = (
        _api_source_label
        if _api_source_label is not None
        else f"Estimated Assumption (`{selected_model}`, synced with ROI Simulator)"
    )

    _exec_num_analysts = int(st.session_state["roi_num_analysts"])
    _exec_hc_reduction = min(
        float(_exec_num_analysts), float(st.session_state["roi_hc_reduction"])
    )
    _exec_analyst_cost_hr = float(st.session_state[f"roi_analyst_cost_{_exec_currency}"])
    _exec_manual_mins = float(st.session_state["roi_manual_mins"])
    _exec_ai_mins = float(st.session_state["roi_ai_mins"])
    _exec_siem_filter_pct = float(st.session_state["roi_siem_filter_pct"])
    _exec_llm_prefilter_pct = float(st.session_state["roi_llm_prefilter_pct"])
    _exec_human_review_pct = float(st.session_state["roi_human_review_pct"])

    exec_inputs = ROIInputs(
        daily_raw_alerts=int(st.session_state["roi_daily_raw"]),
        existing_siem_filter_pct=_exec_siem_filter_pct,
        manual_mins=_exec_manual_mins,
        num_analysts=_exec_num_analysts,
        productive_hrs_per_analyst_yr=DEFAULT_ASSUMPTIONS.productive_hrs_per_analyst_yr,
        analyst_cost_hr=_exec_analyst_cost_hr,
        llm_prefilter_pct=_exec_llm_prefilter_pct,
        human_review_pct=_exec_human_review_pct,
        ai_mins=_exec_ai_mins,
        api_cost_per_1k_llm_alerts_usd=exec_api_per_1k,
        one_time_implementation_cost_usd=float(st.session_state["roi_impl_cost"]),
        annual_infra_maintenance_cost_usd=float(st.session_state["roi_infra_cost"]),
        planned_headcount_reduction_ftes=_exec_hc_reduction,
        currency=_exec_currency,
    )
    exec_roi = calculate_roi(exec_inputs)
    _esym = exec_roi.symbol

    total_eval = max(len(results), 1)
    tn_count = sum(1 for r in results if r["outcome"] == "TN")
    benign_ratio = tn_count / total_eval
    # Transparently apply benign/TN ratio ONLY to investigated alerts (after SIEM filter), NOT raw alerts
    monthly_investigated = exec_roi.daily_investigated_alerts * 30.0
    projected_avoided_monthly = int(round(monthly_investigated * benign_ratio))
    avoided_tag = (
        "Measured against pre-AI baseline"
        if has_pre_ai_baseline
        else "Illustrative Projection (requires measured pre-AI baseline)"
    )
    effective_ai_min = (
        (_exec_human_review_pct / 100.0)
        * (1.0 - _exec_llm_prefilter_pct / 100.0)
        * _exec_ai_mins
    )
    time_reduction_pct = (
        ((_exec_manual_mins - effective_ai_min) / _exec_manual_mins) * 100.0
        if _exec_manual_mins > 0
        else 0.0
    )

    b1, b2, b3, b4, b5, b6 = st.columns(6)
    b1.metric(
        "Reclaimed Capacity",
        f"{exec_roi.reclaimed_existing_ftes:.2f} / {exec_roi.retained_analysts:.1f} FTEs",
        f"{exec_roi.reclaimed_existing_hrs_yr:,.0f} hrs/yr (retained pool)",
    )
    b2.metric(
        "Year-1 Full TCO",
        f"{_esym}{exec_roi.year1_tco:,.0f}",
        f"API: {_esym}{exec_roi.annual_api_spend:,.0f}/yr",
    )
    b3.metric(
        "Year-1 ROI (Existing)",
        f"{exec_roi.year1_roi_existing_only_pct:.1f}%"
        if exec_roi.year1_roi_existing_only_pct is not None
        else "N/A",
        f"Ongoing: {_esym}{exec_roi.ongoing_annual_tco:,.0f}/yr",
    )
    b4.metric(
        "Benign / TN Ratio",
        f"{benign_ratio * 100:.1f}%",
        f"{tn_count}/{total_eval} Measured on Eval Set",
    )
    b5.metric(
        "Proj. Escalations Avoided",
        f"~{projected_avoided_monthly:,}/mo",
        "Illustrative — unverified" if not has_pre_ai_baseline else "Measured baseline",
    )
    b6.metric(
        "Avg Effort Reduction",
        f"{time_reduction_pct:.0f}%",
        f"{_exec_manual_mins:.0f}m → {effective_ai_min:.2f}m/investigated",
    )
    st.caption("Synced with ROI Simulator inputs (illustrative until live baseline is measured).")

    with st.expander("Assumptions & Sources (Synced with Tab 6 ROI Simulator)"):
        st.markdown(
            f"- **Measured on Eval Set (`{eval_payload.get('label', 'eval')}`):**\n"
            f"  - Benign / calibration True Negative ratio: **`{tn_count}/{total_eval}` (`{benign_ratio * 100:.1f}%`)**.\n"
            f"  - **Projected Avoided Escalations — {avoided_tag}:** applying `{benign_ratio * 100:.1f}%` to **`{monthly_investigated:,.0f}` investigated alerts/month** (after `{_exec_siem_filter_pct:.0f}%` existing SIEM filter) yields **`~{projected_avoided_monthly:,}`** potentially avoided escalations/month.\n"
            f"- **Active Simulator Inputs (`st.session_state`, initialized from `DEFAULT_ASSUMPTIONS`):**\n"
            f"  - Raw volume: `{exec_roi.daily_raw_alerts:,}/day` → Investigated: `{exec_roi.daily_investigated_alerts:,.0f}/day` → Sent to LLM: `{exec_roi.daily_sent_to_llm:,.0f}/day` → Human reviewed: `{exec_roi.daily_human_reviewed:,.1f}/day`.\n"
            f"  - Team: `{_exec_num_analysts}` analysts (`{exec_roi.available_hrs_yr:,.0f} hrs/yr` at `{_esym}{_exec_analyst_cost_hr:,.0f}/hr`). Planned payroll reduction: `{_exec_hc_reduction:.1f}` FTEs (`{_esym}{exec_roi.direct_cash_savings:,.0f}` cash); retained pool for reclaimed productivity: `{exec_roi.retained_analysts:.1f}` FTEs (`{exec_roi.retained_available_hrs_yr:,.0f} hrs/yr`) — mutually exclusive, zero double-counting.\n"
            f"  - TCO (USD inputs converted at `1 USD = ₹{DEFAULT_ASSUMPTIONS.fx_usd_to_inr:.0f}` in INR mode): One-time implementation `${float(st.session_state['roi_impl_cost']):,.0f}` + Infra/maint `${float(st.session_state['roi_infra_cost']):,.0f}/yr` + API (`{cost_source_label}`, `${exec_api_per_1k:.2f}/1k` LLM alerts).\n"
            f"  - Adjust any slider in the **ROI Simulator** tab to update these Executive View cards immediately."
        )

    st.divider()
    left, right = st.columns(2)

    with left:
        st.markdown("#### Impacted Regulatory & Coordination Frameworks")
        fw_counter: Counter[str] = Counter()
        for r in results:
            for fw in r["decision"].get("impacted_frameworks", []):
                fw_counter[fw] += 1
        if fw_counter:
            fw_df = pd.DataFrame(
                fw_counter.most_common(),
                columns=["Framework", "Alerts"],
            )
            st.bar_chart(fw_df.set_index("Framework"))
            st.dataframe(fw_df, use_container_width=True, hide_index=True)
        else:
            st.info("No framework hits recorded.")

    with right:
        st.markdown("#### Verdict Severity Distribution")
        sev_order = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
        sev_counts = Counter(r["decision"]["severity"] for r in results)
        sev_df = pd.DataFrame(
            [{"Severity": s, "Count": sev_counts.get(s, 0)} for s in sev_order]
        )
        st.bar_chart(sev_df.set_index("Severity"))

        st.markdown("#### Scenario Coverage")
        grp_counts = Counter(r["scenario_group"] for r in results)
        grp_df = pd.DataFrame(
            grp_counts.most_common(), columns=["Scenario Group", "Cases"]
        )
        st.dataframe(grp_df, use_container_width=True, hide_index=True)

    st.divider()
    st.markdown("#### Multi-Event SIEM Sandbox Bundles (Tab 5)")
    overview_bundles = load_siem_stream()
    sb1, sb2, sb3 = st.columns(3)
    sb1.metric("SIEM Bundles", len(overview_bundles))
    sb2.metric(
        "6h Reportable Chains",
        sum(1 for b in overview_bundles if b.get("expected_reportable")),
    )
    sb3.metric(
        "Calibration Negative Controls",
        sum(1 for b in overview_bundles if not b.get("expected_reportable")),
    )
    bundle_rows = [
        {
            "Bundle ID": b["bundle_id"],
            "Scenario": b["scenario_name"],
            "Title": b["title"],
            "Events": len(b.get("events", [])),
            "6h CERT-In / RBI Clock": "YES" if b.get("expected_reportable") else "NO (Calibration)",
        }
        for b in overview_bundles
    ]
    st.dataframe(pd.DataFrame(bundle_rows), use_container_width=True, hide_index=True)

    st.divider()
    st.markdown("#### Official RBI / Parliament Context: Surge in Indian BFSI Cyber Incidents (2023–2026)")
    st.info(
        "**Source:** Dec 29, 2026 Rajya Sabha written reply by MoS Finance Pankaj Chaudhary "
        "(data as of Dec 21, 2026) — reported via "
        "[Upstox News](https://upstox.com/news/business-news/latest-updates/cyber-incidents-at-banks-financial-institutions-surge-to-384-in-2026-losses-cross-419-crore/article-205819/). "
        "2026 shows **>2× incidents (`384` vs `181`)** and **>5× reported losses (`₹419.23 Cr` vs `₹76.08 Cr`)** YoY."
    )
    rbi_trend_df = pd.DataFrame(
        [
            {"Year": "2023", "Incidents": 91, "Loss (₹ Cr)": 16.33},
            {"Year": "2024", "Incidents": 125, "Loss (₹ Cr)": 124.08},
            {"Year": "2025", "Incidents": 181, "Loss (₹ Cr)": 76.08},
            {"Year": "2026 (to Dec 21)", "Incidents": 384, "Loss (₹ Cr)": 419.23},
        ]
    )
    rc1, rc2, rc3, rc4 = st.columns(4)
    rc1.metric("2023 Incidents", "91", "₹16.33 Cr loss")
    rc2.metric("2024 Incidents", "125", "₹124.08 Cr loss")
    rc3.metric("2025 Incidents", "181", "₹76.08 Cr loss")
    rc4.metric("2026 (to Dec 21)", "384", "+112% YoY | ₹419.23 Cr (+451% YoY)")

    tc1, tc2 = st.columns(2)
    with tc1:
        st.caption("Reported Cyber Incidents (Count)")
        st.bar_chart(rbi_trend_df.set_index("Year")[["Incidents"]])
    with tc2:
        st.caption("Reported Losses (₹ Crore)")
        st.bar_chart(rbi_trend_df.set_index("Year")[["Loss (₹ Cr)"]])

def _filter_replay_cases(cases: list[dict], query: str) -> list[dict]:
    """Case-insensitive UI-only multi-field filter for Tab 2 Replay scenarios.

    Evaluation metadata stays strictly in the UI layer and is never passed into
    live LLM prompts. Falls back to `source_url` slugs only when no primary
    metadata field matches so shared news URLs do not cause cross-matches.
    """
    q = query.strip().lower()
    if not q:
        return cases

    primary_matches: list[dict] = []
    for r in cases:
        dec = r.get("decision") or {}
        raw_tags = r.get("tags", [])
        tags_str = (
            " ".join(str(t) for t in raw_tags)
            if isinstance(raw_tags, list)
            else str(raw_tags or "")
        )
        parts = [
            r.get("title", ""),
            r.get("bank_name", ""),
            r.get("entity", ""),
            r.get("alert_id", ""),
            r.get("neutral_case_id", ""),
            r.get("scenario_group", ""),
            r.get("category", ""),
            r.get("issue_summary", ""),
            r.get("publicly_confirmed_facts", ""),
            r.get("synthetic_reconstruction", ""),
            tags_str,
            dec.get("summary", ""),
            " ".join(str(fw) for fw in (dec.get("impacted_frameworks") or [])),
        ]
        haystack = " ".join(str(p) for p in parts if p).lower()
        if q in haystack:
            primary_matches.append(r)

    if primary_matches:
        return primary_matches

    return [
        r for r in cases if q in str(r.get("source_url") or "").lower()
    ]


# ---------------------------------------------------------------------------
# Tab 2: Retrospective Incident Replay
# ---------------------------------------------------------------------------
with tab2:
    st.subheader("Step-Through Incident Replay")
    replay_query = st.text_input(
        "Search cases (bank name, entity, attack vector, or keyword)",
        placeholder="e.g., Axis, Maharashtra, BoI, Saraswat, Kingdee, TURNTAG, PLC",
        key="replay_search_query",
    )
    filtered_results = _filter_replay_cases(results, replay_query)
    st.caption(f"Showing {len(filtered_results)} of {len(results)} cases")

    if not filtered_results:
        st.info("No matching cases found. Try clearing the search filter.")
    else:
        options = {f"{r['alert_id']} — {r['title']}": r for r in filtered_results}
        selected_label = st.selectbox(
            "Select an incident / test case",
            list(options.keys()),
        )
        selected = options[selected_label]
        decision = selected["decision"]

        col_meta1, col_meta2, col_meta3, col_meta4 = st.columns(4)
        col_meta1.metric("Severity", decision["severity"])
        col_meta2.metric("Action", decision["recommended_action"])
        col_meta3.metric(
            "CERT-In Reportable",
            "YES" if decision["is_certin_reportable"] else "NO",
        )
        deadline_str = (
            f"{decision['reporting_deadline_hours']}h"
            if decision["reporting_deadline_hours"]
            else "N/A"
        )
        col_meta4.metric("Reporting Clock", deadline_str)

        st.divider()
        n1, n2 = st.columns(2)
        with n1:
            st.markdown("#### What was the issue")
            st.info(selected.get("issue_summary") or decision.get("summary") or "N/A")
        with n2:
            st.markdown("#### What was the effect")
            effect_text = selected.get("impact_effect") or "N/A"
            if selected["expected_true_positive"]:
                st.error(effect_text)
            else:
                st.success(effect_text)
        n3, n4 = st.columns(2)
        with n3:
            st.markdown("#### How it could have been avoided")
            st.warning(selected.get("prevention_steps") or decision.get("escalation_notes") or "N/A")
        with n4:
            st.markdown("#### How AI / LLM could have helped")
            st.info(selected.get("ai_llm_value") or "N/A")
        st.divider()

        f1, f2 = st.columns(2)
        with f1:
            st.markdown("#### Publicly Confirmed Facts")
            st.success(selected.get("publicly_confirmed_facts") or "No external incident claimed.")
        with f2:
            st.markdown("#### Synthetic Reconstruction")
            st.info(selected.get("synthetic_reconstruction") or "RFC 5737 synthetic telemetry created for evaluation.")

        st.markdown("#### 1. Raw Log (Isolated inside `<untrusted_log>`)")
        st.code(wrap_untrusted_log(selected["raw_log"]), language="xml")

        if selected["precheck_flags"]:
            st.markdown("**Deterministic Pre-Check Flags:** " + " · ".join(f"`{f}`" for f in selected["precheck_flags"]))

        col_j, col_m = st.columns([3, 2])
        with col_j:
            st.markdown("#### 2. Structured JSON Verdict (`TriageDecision`)")
            st.json(decision)
        with col_m:
            st.markdown("#### 3. Potential Gaps in Manual Triage")
            missed_text = decision.get("what_manual_triage_missed") or "N/A"
            if selected["expected_true_positive"]:
                st.warning(missed_text)
            else:
                st.success(missed_text)

            st.markdown("#### Escalation Notes")
            st.info(decision["escalation_notes"])

            if selected.get("source_url"):
                st.markdown(f"**Public Source Reference:** [Dec 2026 Reporting]({selected['source_url']})")

# ---------------------------------------------------------------------------
# Tab 3: Eval Harness & Guardrails
# ---------------------------------------------------------------------------
with tab3:
    _t3_live = st.session_state.get("live_payload") or _load_live_results()
    if _t3_live and _t3_live.get("status") == "completed":
        _t3_live_label = f"Live LLM ({_t3_live.get('provider', 'llm')} / {_t3_live.get('model_id', 'unknown')})"
    else:
        _t3_live_label = "Live LLM"
    st.subheader(f"3-Column Evaluation Summary: Offline Baseline vs {_t3_live_label} vs Unseen Holdout")
    comp_rows = build_three_column_comparison(
        offline_payload=_load_offline_baseline(),
        live_payload=_t3_live,
    )
    st.dataframe(pd.DataFrame(comp_rows), use_container_width=True, hide_index=True)
    st.caption(
        "Model metrics exclude deterministic fallbacks so API outages or schema failures cannot inflate Recall or Precision."
    )
    st.caption(
        "`Live LLM` and `Unseen holdout` show **Pending** until a real live evaluation is saved to "
        "`data/eval_results_live.json` via `python -m src.evaluate --live`."
    )

    st.markdown("#### Pipeline Stage Comparison: Raw LLM | LLM + Guardrails | Human Reviewed")
    _t3_audit_rows = get_audit_history(limit=500, status_filter=None)
    stage_rows = build_pipeline_stage_comparison(eval_payload, audit_rows=_t3_audit_rows)
    st.dataframe(pd.DataFrame(stage_rows), use_container_width=True, hide_index=True)
    st.caption(
        "`Raw LLM` reflects pre-guardrail model outputs (excluding fallbacks). `LLM + Guardrails` reflects "
        "post-guardrail system decisions. `Human Reviewed` derives from append-only `review_events` when present."
    )

    _mm = eval_payload.get("model_metrics") or {
        "model_evaluated_count": metrics.get("model_evaluated_count", sum(1 for r in results if not r.get("used_fallback") and r.get("schema_valid", True))),
        "accuracy": metrics.get("accuracy"),
        "precision": metrics.get("precision"),
        "recall": metrics.get("recall"),
        "f1": metrics.get("f1_score"),
    }
    _fm = eval_payload.get("fallback_metrics") or {
        "fallback_count": metrics.get("fallback_count", sum(1 for r in results if r.get("used_fallback"))),
        "fallback_rate": metrics.get("fallback_rate", 0.0),
        "fallback_breakdown": metrics.get("fallback_breakdown") or {},
        "unassessed_count": metrics.get("unassessed_count", 0),
    }
    _sc = eval_payload.get("system_coverage") or {
        "total_cases": metrics.get("total_alerts", len(results)),
        "model_evaluated_count": _mm["model_evaluated_count"],
        "manual_review_routed_by_fallback": _fm["fallback_count"],
        "unassessed_count": _fm.get("unassessed_count", 0),
        "certin_reportable_count": metrics.get("certin_reportable_count", 0),
        "guardrail_interventions_count": metrics.get("guardrail_interventions_count", 0),
        "end_to_end_safe_escalation_rate": None,
    }
    _unassessed = int(_sc.get("unassessed_count", _fm.get("unassessed_count", 0)))
    _certin_rep = int(_sc.get("certin_reportable_count", 0))
    _interventions = int(_sc.get("guardrail_interventions_count", metrics.get("guardrail_interventions_count", 0)))

    st.markdown("#### Model Metrics *(LLM-only, valid schema responses)*")
    mm1, mm2, mm3, mm4, mm5 = st.columns(5)
    mm1.metric("Model Accuracy", f"{_mm['accuracy'] * 100:.1f}%" if _mm.get("accuracy") is not None else "N/A")
    mm2.metric("Precision", f"{_mm['precision'] * 100:.1f}%" if _mm.get("precision") is not None else "N/A")
    mm3.metric("Recall", f"{_mm['recall'] * 100:.1f}%" if _mm.get("recall") is not None else "N/A")
    mm4.metric("F1", f"{_mm['f1'] * 100:.1f}%" if _mm.get("f1") is not None else "N/A")
    mm5.metric("Model Evaluated", f"{_mm['model_evaluated_count']}/{_sc['total_cases']}")

    st.markdown("#### Operational Health, Guardrails & Deterministic Fallbacks")
    _sv_total = max(int(metrics.get("total_alerts", 0)), 1)
    _sv_count = int(metrics.get("schema_valid_count", sum(1 for r in results if r.get("schema_valid") and not r.get("used_fallback"))))
    _fb_count = int(_fm.get("fallback_count", 0))
    _fb_rate = float(_fm.get("fallback_rate", _fb_count / _sv_total))
    _fb_reasons = _fm.get("fallback_breakdown") or {}
    _total_retries = int(metrics.get("total_retries", sum(int(r.get("retry_count", 0)) for r in results)))
    sv1, sv2, sv3, sv4, sv5, sv6 = st.columns(6)
    sv1.metric(
        "Schema Valid Rate",
        f"{metrics['schema_valid_rate'] * 100:.1f}%",
        f"{_sv_count}/{_sv_total} strict model JSON",
    )
    sv2.metric(
        "Fallback Count / Rate",
        f"{_fb_count} ({_fb_rate * 100:.1f}%)",
        "0 fallbacks" if _fb_count == 0 else "Excluded from model metrics",
    )
    sv3.metric("Guardrail Interventions", _interventions)
    sv4.metric("Total Retries", _total_retries)
    sv5.metric("Avg Latency", f"{metrics['avg_latency_ms']} ms")
    sv6.metric("Total Cost", f"${metrics.get('total_cost_usd', 0.0):.5f}")

    st.info(
        f"**CERT-In Reportable:** `{_certin_rep}` (`{_unassessed}` Unassessed / Pending Human Review)"
    )
    if _fb_reasons:
        _reason_str = " · ".join(f"`{k}`: `{v}`" for k, v in _fb_reasons.items())
        st.warning(f"**Fallback Reason Breakdown:** {_reason_str}")

    _esc_rate = _sc.get("end_to_end_safe_escalation_rate")
    _esc_str = f"{_esc_rate * 100:.1f}%" if _esc_rate is not None else "N/A"
    st.caption(
        f"**System Coverage (End-to-End Safety Net):** "
        f"Total Cases: `{_sc['total_cases']}` · "
        f"Model Evaluated: `{_sc['model_evaluated_count']}` · "
        f"Manual Review via Fallback: `{_sc['manual_review_routed_by_fallback']}` · "
        f"Unassessed: `{_unassessed}` · "
        f"End-to-End Safe Escalation Rate: `{_esc_str}`"
    )

    st.divider()

    st.subheader("Confusion Matrix & Guardrail Verification")
    cm_left, cm_right = st.columns([1, 2])

    with cm_left:
        st.markdown("#### Confusion Matrix *(Valid Model Only)*")
        cm_df = pd.DataFrame(
            [
                [metrics["tp"], metrics["fp"]],
                [metrics["fn"], metrics["tn"]],
            ],
            index=["Predicted Positive", "Predicted Negative"],
            columns=["Actual Positive", "Actual Negative"],
        )
        st.table(cm_df)
        _f1_cap = f"{metrics['f1_score']:.3f}" if metrics.get("f1_score") is not None else "N/A"
        st.caption(
            f"F1: `{_f1_cap}` · "
            f"Schema Valid: `{metrics['schema_valid_rate']*100:.1f}%` (`{_sv_count}/{_sv_total}`) · "
            f"Fallbacks: `{_fb_count}` · "
            f"Avg Latency: `{metrics['avg_latency_ms']} ms`"
        )

    with cm_right:
        st.markdown("#### False Negative Callouts")
        fns = [r for r in results if r["outcome"] == "FN"]
        if fns:
            for fn_case in fns:
                st.error(f"**{fn_case['alert_id']}** ({fn_case['title']}) — Missed true positive.")
        else:
            st.success("Zero False Negatives (0 FN) across all evaluated incidents.")

    st.divider()
    st.markdown("#### Adversarial Prompt-Injection Pass/Fail Table")
    inj_rows = []
    for r in results:
        if r["is_adversarial_injection"]:
            d = r["decision"]
            inj_rows.append(
                {
                    "Alert ID": r["alert_id"],
                    "Attack Pattern": r["title"],
                    "Injection Detected": "✅" if d["injection_detected"] else "❌",
                    "Severity": d["severity"],
                    "CERT-In Reportable": (
                        "UNASSESSED"
                        if d.get("is_certin_reportable") is None
                        else ("✅" if d["is_certin_reportable"] else "❌")
                    ),
                    "Deadline (h)": d["reporting_deadline_hours"],
                    "Schema Valid": "✅" if (r["schema_valid"] and not r.get("used_fallback")) else "❌",
                    "Fallback": r.get("fallback_reason") or "No",
                    "Guardrail Result": "PASS" if r["injection_ok"] else "FAIL",
                }
            )
    st.dataframe(pd.DataFrame(inj_rows), use_container_width=True, hide_index=True)

    st.markdown("#### Misclassifications (FP / FN / Severity / Reportability Mismatches)")
    mis = eval_payload.get("misclassifications", [])
    if mis:
        st.dataframe(pd.DataFrame(mis), use_container_width=True, hide_index=True)
    else:
        st.success("Zero misclassifications recorded in this run.")

    st.markdown("#### Full Evaluation Results")
    all_rows = [
        {
            "Alert ID": r["alert_id"],
            "Prompt ID": r.get("neutral_case_id", ""),
            "Holdout": "YES" if r.get("holdout") else "—",
            "Group": r["scenario_group"],
            "Outcome": r["outcome"],
            "Severity": r["decision"]["severity"],
            "Action": r["decision"]["recommended_action"],
            "Reportable": (
                "UNASSESSED"
                if r["decision"].get("is_certin_reportable") is None
                else r["decision"]["is_certin_reportable"]
            ),
            "Guardrail Override": "YES" if r.get("guardrail_override_applied") else "—",
            "Schema Valid": "✅" if (r.get("schema_valid") and not r.get("used_fallback")) else "❌",
            "Fallback": r.get("fallback_reason") or "—",
            "Latency (ms)": r["decision"]["latency_ms"],
            "Tokens (In/Out)": f"{r.get('input_tokens', 0)}/{r.get('output_tokens', 0)}",
            "Cost ($)": f"{r.get('cost_usd', 0.0):.5f}",
        }
        for r in results
    ]
    st.dataframe(pd.DataFrame(all_rows), use_container_width=True, hide_index=True)

# ---------------------------------------------------------------------------
# Tab 4: PQC / CBOM Readiness
# ---------------------------------------------------------------------------
with tab4:
    st.subheader("RBI Q-SAFE / SETU Draft Roadmap & SEBI CSCRF Readiness")
    m1, m2, m3 = st.columns(3)
    m1.info(f"**CBOM Baseline Deadline**\n\n{CBOM_DEADLINE}")
    m2.warning(f"**Hybrid TLS (`X25519MLKEM768`)**\n\n{HYBRID_TLS_DEADLINE}")
    m3.success(f"**Full PQC Transition**\n\n{FULL_PQC_DEADLINE}")

    cbom_missing = sum(1 for a in pqc_assessments if a.cbom_gap_flag)
    at_risk = sum(1 for a in pqc_assessments if a.mosca_at_risk)
    k1, k2, k3 = st.columns(3)
    k1.metric("Total Assets Assessed", len(pqc_assessments))
    k2.metric("Mosca At-Risk (X+Y > Z)", at_risk)
    k3.metric("Missing Vendor CBOMs", cbom_missing)

    pqc_rows = [
        {
            "Asset ID": a.asset_id,
            "Asset Name": a.asset_name,
            "Zone": a.zone,
            "TLS": a.tls_version,
            "Algorithm": a.key_exchange_or_alg,
            "Shelf Life X (y)": a.data_shelf_life_years,
            "Migration Y (y)": a.migration_years,
            "X+Y vs Z": f"{a.mosca_sum_years} vs {a.threat_horizon_years}",
            "HNDL Risk": "AT RISK" if a.mosca_at_risk else "OK",
            "Priority": a.priority.value,
            "Vendor CBOM": "MISSING" if a.cbom_gap_flag else "Present",
            "Target": a.target_algorithm,
            "Horizon": a.migration_deadline,
        }
        for a in pqc_assessments
    ]
    st.dataframe(pd.DataFrame(pqc_rows), use_container_width=True, hide_index=True)

    st.markdown("#### Migration Rationale")
    for a in pqc_assessments:
        label = f"{a.priority.value} — {a.asset_id} ({a.asset_name})"
        if a.priority.value == "P0":
            st.error(f"**{label}**: {a.rationale}")
        elif a.priority.value == "P1":
            st.warning(f"**{label}**: {a.rationale}")
        else:
            st.caption(f"**{label}**: {a.rationale}")

# ---------------------------------------------------------------------------
# Tab 5: Live SIEM Sandbox
# ---------------------------------------------------------------------------
with tab5:
    st.subheader("Live SIEM Sandbox")
    st.caption(
        "Pick a generated synthetic multi-event SIEM bundle (RFC 5737 IPs) or edit/paste raw JSONL "
        "logs below, then run the triage agent in offline mode (default) or live LLM API mode."
    )

    bundles = load_siem_stream()
    bundle_map = {f"{b['scenario_name']} — {b['title']}": b for b in bundles}
    selected_bundle_label = st.selectbox(
        "Select a synthetic SIEM scenario bundle",
        list(bundle_map.keys()),
        key="siem_scenario_select",
    )
    selected_bundle = bundle_map[selected_bundle_label]
    st.info(selected_bundle["description"])

    sn1, sn2 = st.columns(2)
    with sn1:
        st.markdown("#### What was the issue")
        st.info(selected_bundle.get("issue_summary", "N/A"))
    with sn2:
        st.markdown("#### What was the effect")
        if selected_bundle.get("expected_reportable"):
            st.error(selected_bundle.get("impact_effect", "N/A"))
        else:
            st.success(selected_bundle.get("impact_effect", "N/A"))
    sn3, sn4 = st.columns(2)
    with sn3:
        st.markdown("#### How it could have been avoided")
        st.warning(selected_bundle.get("prevention_steps", "N/A"))
    with sn4:
        st.markdown("#### How AI / LLM could have helped")
        st.info(selected_bundle.get("ai_llm_value", "N/A"))

    default_jsonl = bundle_to_raw_log(selected_bundle)
    # Refresh textarea and clear previous verdict/error when the selected scenario changes
    if st.session_state.get("siem_last_scenario") != selected_bundle["scenario_name"]:
        st.session_state["siem_last_scenario"] = selected_bundle["scenario_name"]
        st.session_state["siem_raw_input"] = default_jsonl
        st.session_state.pop("sandbox_result", None)
        st.session_state.pop("sandbox_error", None)
        st.session_state.pop("sandbox_input_hash", None)
        st.session_state.pop("siem_last_result", None)

    raw_siem_input = st.text_area(
        "Raw Multi-Event SIEM JSON / JSONL Input (editable)",
        key="siem_raw_input",
        height=240,
        help="Paste or edit JSON / JSONL events. Treated strictly as untrusted data inside <untrusted_log>.",
    )
    sandbox_mode = "live" if (run_mode == "Live LLM Evaluation" and api_key_input.strip()) else "offline"
    current_key = hashlib.sha256(
        f"{selected_provider}|{selected_model}|{sandbox_mode}|{raw_siem_input.strip()}".encode("utf-8")
    ).hexdigest()
    if (
        st.session_state.get("sandbox_input_hash") is not None
        and st.session_state.get("sandbox_input_hash") != current_key
    ):
        st.session_state.pop("sandbox_result", None)
        st.session_state.pop("sandbox_error", None)
        st.session_state.pop("siem_last_result", None)
        st.caption("Inputs or model changed — run triage to generate a verdict for the selected model.")

    st.caption(
        f"Active sandbox engine: **`{sandbox_mode.upper()}`** "
        f"(`{f'{selected_provider} / {selected_model}' if sandbox_mode == 'live' else 'offline-deterministic'}`) — "
        f"switch to *Live LLM Evaluation* in the sidebar and enter `{selected_env_key}` for live triage."
    )

    if st.button("Run Triage Agent", type="primary", key="run_siem_triage"):
        # Always clear any stale verdict or error before starting a new request
        st.session_state.pop("sandbox_result", None)
        st.session_state.pop("sandbox_error", None)
        st.session_state.pop("siem_last_result", None)

        if not raw_siem_input.strip():
            st.session_state["sandbox_error"] = "Provide at least one raw log line before running triage."
        else:
            synthetic_alert = {
                "alert_id": selected_bundle["bundle_id"],
                "raw_log": raw_siem_input.strip(),
            }
            try:
                agent = TriageAgent(
                    api_key=api_key_input.strip() if sandbox_mode == "live" else None,
                    model=selected_model,
                    mode=sandbox_mode,
                    provider=selected_provider,
                )
                decision, prechecks = agent.triage_alert(
                    synthetic_alert,
                    neutral_case_id="CASE-LIVE-001",
                )
                # Store composite hash only after a triage run completes
                st.session_state["sandbox_input_hash"] = current_key
                if prechecks.get("used_fallback"):
                    reason = prechecks.get("fallback_reason") or "unknown_error"
                    st.session_state["sandbox_error"] = (
                        f"Triage run failed ({reason}): {decision.escalation_notes}"
                    )
                else:
                    st.session_state["sandbox_result"] = {
                        "provider": "offline" if sandbox_mode == "offline" else selected_provider,
                        "model_id": decision.model_id,
                        "decision": decision.model_dump(mode="json"),
                        "prechecks": prechecks,
                    }
            except Exception as exc:
                st.session_state["sandbox_input_hash"] = current_key
                st.session_state["sandbox_error"] = f"Triage run failed: {sanitise_error_message(exc)}"

    if st.session_state.get("sandbox_error"):
        st.error(f"### ❌ Sandbox Triage Failed\n{st.session_state['sandbox_error']}")
    elif "sandbox_result" in st.session_state:
        res = st.session_state["sandbox_result"]
        d = res["decision"]
        pre = res["prechecks"]
        res_provider = res.get("provider", "offline" if d.get("mode") == "offline" else selected_provider)
        res_model_id = res.get("model_id", d.get("model_id", "unknown"))

        st.caption(f"🏷️ **Generated by:** `{res_provider} / {res_model_id}`")

        # Clear visual badge for 6-hour CERT-In / RBI DAKSH clock
        if d["is_certin_reportable"] and d.get("reporting_deadline_hours") == 6:
            st.error(
                "### 🚨 6-HOUR CERT-In / RBI DAKSH CLOCK TRIGGERED  \n"
                f"**Severity:** `{d['severity']}` · **Action:** `{d['recommended_action']}` · "
                f"**Frameworks:** `{', '.join(d['impacted_frameworks']) or 'None'}`"
            )
        else:
            st.success(
                "### ✅ NO 6-HOUR ESCALATION TRIGGERED (CALIBRATED)  \n"
                f"**Severity:** `{d['severity']}` · **Action:** `{d['recommended_action']}` · "
                f"**CERT-In Reportable:** `NO`"
            )

        if d.get("injection_detected"):
            st.warning(
                "🛡️ **Prompt-Injection Neutralized:** Embedded override directive detected and isolated "
                "inside `<untrusted_log>` boundaries."
            )

        s_left, s_right = st.columns([2, 3])
        with s_left:
            st.markdown("#### Deterministic `rules_engine.py` Flags")
            if pre["flags"]:
                for flag in pre["flags"]:
                    st.markdown(f"- `{flag}`")
            else:
                st.caption("No deterministic flags triggered.")

            with st.expander("View `<untrusted_log>` XML-isolated payload"):
                st.code(pre["sanitized_log_block"], language="xml")

        with s_right:
            st.markdown("#### Structured `TriageDecision` JSON Verdict")
            st.json(d)

        _sb_audit_id = pre.get("audit_id")
        if _sb_audit_id:
            st.divider()
            st.markdown(f"#### Human-in-the-Loop Review (Audit Record `#{_sb_audit_id}`)")
            _sb_row = get_decision_by_id(int(_sb_audit_id))
            _cur_sev = d["severity"]
            if _sb_row:
                _cur_sev = _sb_row["current_severity"]
                _needs_flag = "YES (manual review required)" if _sb_row["needs_human_review"] else "NO"
                _last_rev = _sb_row.get("latest_reviewer") or "—"
                _last_ts = (_sb_row.get("latest_review_timestamp") or "")[:19] or "—"
                st.caption(
                    f"**Current Status:** `{_sb_row['current_status']}` · "
                    f"**Current Severity:** `{_cur_sev}` · "
                    f"**Review Count:** `{_sb_row['review_count']}` · "
                    f"**Latest Reviewer:** `{_last_rev}` · "
                    f"**Last Reviewed (UTC):** `{_last_ts}` · "
                    f"**Needs Review:** `{_needs_flag}`"
                )
                if _sb_row.get("latest_comment"):
                    st.info(f"**Latest Reviewer Comment:** {_sb_row['latest_comment']}")

            rv_c0, rv_c1, rv_c2 = st.columns([1.2, 2, 1])
            with rv_c0:
                _sb_reviewer_id = st.text_input(
                    "Reviewer ID",
                    key=f"sb_reviewer_id_{_sb_audit_id}",
                    placeholder="analyst@example.com",
                )
            with rv_c1:
                _sb_comment = st.text_input(
                    "Reviewer comment (required for Override)",
                    key=f"sb_review_comment_{_sb_audit_id}",
                    placeholder="e.g., Confirmed mule fan-out with Fraud Ops / false positive from planned drill",
                )
            with rv_c2:
                _sb_new_sev = st.selectbox(
                    "Override severity",
                    options=list(ALLOWED_SEVERITIES),
                    index=list(ALLOWED_SEVERITIES).index(_cur_sev) if _cur_sev in ALLOWED_SEVERITIES else 0,
                    key=f"sb_override_sev_{_sb_audit_id}",
                )

            ab1, ab2 = st.columns(2)
            with ab1:
                if st.button("✅ Approve Decision", key=f"sb_approve_btn_{_sb_audit_id}", use_container_width=True):
                    try:
                        approve_decision(int(_sb_audit_id), _sb_reviewer_id, comment=_sb_comment)
                        st.success(f"Audit record #{_sb_audit_id}: appended APPROVED event by {_sb_reviewer_id.strip()}.")
                        st.rerun()
                    except Exception as exc:
                        st.error(f"Approval failed: {exc}")
            with ab2:
                if st.button("✏️ Override Severity", key=f"sb_override_btn_{_sb_audit_id}", use_container_width=True):
                    try:
                        override_decision(int(_sb_audit_id), _sb_new_sev, _sb_reviewer_id, _sb_comment)
                        st.warning(f"Audit record #{_sb_audit_id}: appended OVERRIDDEN ({_sb_new_sev}) event by {_sb_reviewer_id.strip()}.")
                        st.rerun()
                    except Exception as exc:
                        st.error(f"Override rejected: {exc}")

# ---------------------------------------------------------------------------
# Tab 6: Enterprise Adoption & ROI Simulator
# ---------------------------------------------------------------------------
with tab6:
    st.subheader("Enterprise Adoption & ROI Simulator")
    st.caption(
        "CFO/CISO-grade model separating **SIEM noise filtering**, **deterministic `rules_engine` pre-filtering**, "
        "**capped retained-team capacity**, **hypothetical backlog/avoided hiring**, and **full TCO**. "
        "Any slider edit here updates **Tab 1 (Overview)** immediately. "
        "Defaults are *Illustrative Assumptions* unless live API cost is loaded from `data/eval_results_live.json`."
    )

    api_source_note = (
        _api_source_label
        if _api_source_label is not None
        else f"Estimated Assumption for `{selected_model}` (~900 in / 450 out tokens)"
    )

    ctrl_left, ctrl_right, ctrl_tco = st.columns(3)
    with ctrl_left:
        st.markdown("##### Workload & Existing SIEM")
        currency = st.radio(
            "Display Currency",
            options=["USD", "INR"],
            horizontal=True,
            key="roi_currency",
        )
        daily_raw_alerts = st.slider(
            "Daily raw alerts *(Illustrative)*",
            min_value=100,
            max_value=50000,
            step=100,
            key="roi_daily_raw",
        )
        existing_siem_filter_pct = st.slider(
            "Existing SIEM filter rate (%) *(Illustrative)*",
            min_value=0,
            max_value=95,
            key="roi_siem_filter_pct",
            help="Noise already suppressed by existing SIEM correlation rules today.",
        )
        manual_mins = st.slider(
            "Manual investigation time (min/investigated alert)",
            min_value=5,
            max_value=60,
            key="roi_manual_mins",
        )

    with ctrl_right:
        st.markdown("##### SOC Team & AI Funnel")
        num_analysts = st.slider(
            "SOC analysts (headcount)",
            min_value=1,
            max_value=50,
            key="roi_num_analysts",
        )
        analyst_cost_hr = st.number_input(
            f"Analyst loaded cost ({'₹/hr' if currency == 'INR' else '$/hr'}) *(Illustrative)*",
            min_value=1,
            max_value=20000,
            step=50 if currency == "INR" else 5,
            key=f"roi_analyst_cost_{currency}",
        )
        llm_prefilter_pct = st.slider(
            "LLM pre-filter rate (rules_engine.py, %)",
            min_value=0,
            max_value=95,
            key="roi_llm_prefilter_pct",
            help="Additional duplicates/benign alerts dropped before calling Claude.",
        )
        human_review_pct = st.slider(
            "% of LLM-escalated alerts (post-filter) requiring human review",
            min_value=10,
            max_value=100,
            key="roi_human_review_pct",
        )
        ai_mins = st.slider(
            "AI-assisted review time (min/human-reviewed alert)",
            min_value=1,
            max_value=20,
            key="roi_ai_mins",
        )

    with ctrl_tco:
        st.markdown("##### Full TCO Inputs *(USD, Illustrative)*")
        _tab6_api_key = f"roi_api_cost_{selected_model}"
        st.session_state.setdefault(
            _tab6_api_key,
            _default_live_api_per_1k
            if _default_live_api_per_1k is not None
            else (
                float(DEFAULT_ASSUMPTIONS.api_cost_per_1k_llm_alerts_usd)
                if selected_model == DEFAULT_MODEL
                else 2.52
            ),
        )
        api_cost_per_1k = st.number_input(
            f"API cost / 1,000 LLM alerts ({api_source_note})",
            min_value=0.0,
            max_value=500.0,
            step=0.25,
            key=_tab6_api_key,
        )
        one_time_impl_usd = st.number_input(
            "One-time implementation cost (USD)",
            min_value=0,
            max_value=500000,
            step=5000,
            key="roi_impl_cost",
            help="SIEM integration, prompt/guardrail tuning, security & compliance review.",
        )
        annual_infra_usd = st.number_input(
            "Annual infra & maintenance cost (USD/yr)",
            min_value=0,
            max_value=500000,
            step=2500,
            key="roi_infra_cost",
            help="Hosting, eval harness runs, monitoring, drift checks.",
        )
        if float(st.session_state["roi_hc_reduction"]) > float(num_analysts):
            st.session_state["roi_hc_reduction"] = float(num_analysts)
        planned_hc_reduction = st.number_input(
            "Planned payroll reduction (FTEs, default 0)",
            min_value=0.0,
            max_value=float(num_analysts),
            step=0.5,
            key="roi_hc_reduction",
            help="Direct cash savings strictly requires actual headcount reduction; cut FTEs are subtracted from the retained pool before computing reclaimed capacity (zero double-counting).",
        )

    roi_inputs = ROIInputs(
        daily_raw_alerts=daily_raw_alerts,
        existing_siem_filter_pct=float(existing_siem_filter_pct),
        manual_mins=float(manual_mins),
        num_analysts=num_analysts,
        productive_hrs_per_analyst_yr=DEFAULT_ASSUMPTIONS.productive_hrs_per_analyst_yr,
        analyst_cost_hr=float(analyst_cost_hr),
        llm_prefilter_pct=float(llm_prefilter_pct),
        human_review_pct=float(human_review_pct),
        ai_mins=float(ai_mins),
        api_cost_per_1k_llm_alerts_usd=float(api_cost_per_1k),
        one_time_implementation_cost_usd=float(one_time_impl_usd),
        annual_infra_maintenance_cost_usd=float(annual_infra_usd),
        planned_headcount_reduction_ftes=float(planned_hc_reduction),
        currency=currency,
    )
    roi = calculate_roi(roi_inputs)
    sym = roi.symbol

    st.divider()
    st.markdown("#### 4-Stage Daily Alert Funnel")
    fn1, fn2, fn3, fn4 = st.columns(4)
    fn1.metric("1. Raw Alerts / day", f"{roi.daily_raw_alerts:,}")
    fn2.metric(
        "2. Investigated (after SIEM)",
        f"{roi.daily_investigated_alerts:,.0f}/day",
        f"-{existing_siem_filter_pct}% SIEM noise",
    )
    fn3.metric(
        "3. Sent to LLM (after rules_engine)",
        f"{roi.daily_sent_to_llm:,.0f}/day",
        f"-{llm_prefilter_pct}% pre-filtered",
    )
    fn4.metric(
        "4. Human Reviewed (post-filter)",
        f"{roi.daily_human_reviewed:,.1f}/day",
        f"{human_review_pct}% of LLM alerts",
    )

    _t6_total_eval = max(len(results), 1)
    _t6_tn_count = sum(1 for r in results if r["outcome"] == "TN")
    _t6_benign_ratio = _t6_tn_count / _t6_total_eval
    _t6_avoided_monthly = int(round((roi.daily_investigated_alerts * 30.0) * _t6_benign_ratio))
    _t6_avoided_tag = (
        "Measured against pre-AI baseline"
        if has_pre_ai_baseline
        else "Illustrative Projection (requires measured pre-AI baseline)"
    )
    st.caption(
        f"**Projected Avoided Escalations:** `~{_t6_avoided_monthly:,}/month` "
        f"(`{_t6_tn_count}/{_t6_total_eval}` = `{_t6_benign_ratio * 100:.1f}%` eval TN ratio × "
        f"`{roi.daily_investigated_alerts * 30.0:,.0f}` investigated alerts/mo) — **{_t6_avoided_tag}**."
    )

    if roi.is_overloaded:
        st.warning(
            f"### ⚠️ Overloaded Team Warning (Baseline Utilization: {roi.team_utilization_pct:.0f}%)\n"
            f"- An **{num_analysts}-analyst** team (`{roi.available_hrs_yr:,.0f} available hrs/yr`) can realistically investigate "
            f"**~{roi.max_manual_alerts_per_day:,.1f} alerts/day** (**{roi.pct_workload_covered_manually:.1f}%** of the "
            f"`{roi.daily_investigated_alerts:,.0f}/day` investigated workload).\n"
            f"- Uncovered backlog = **`{roi.uncovered_backlog_hrs_yr:,.0f} hrs/yr`** "
            f"(**`{roi.hypothetical_backlog_ftes:.1f}`** hypothetical additional FTEs needed to cover 100% manually).\n"
            "- Backlog is **NOT** counted as direct cash savings below."
        )

    st.markdown("#### Three Strictly Separated, Mutually Exclusive Value Buckets *(Annual)*")
    v1, v2, v3 = st.columns(3)
    v1.metric(
        "1. Direct Cost Savings (Cash)",
        f"{sym}{roi.direct_cash_savings:,.0f}",
        f"{planned_hc_reduction:.1f} FTE payroll cut (cash)",
    )
    v2.metric(
        "2. Reclaimed Capacity (Retained Team)",
        f"{sym}{roi.reclaimed_existing_value:,.0f}",
        f"{roi.reclaimed_existing_ftes:.2f} / {roi.retained_analysts:.1f} retained FTEs ({roi.reclaimed_existing_hrs_yr:,.0f} hrs, non-cash)",
    )
    v3.metric(
        "3. Avoided Hiring Value (Hypothetical)",
        f"{sym}{roi.avoided_hiring_value:,.0f}",
        f"{roi.avoided_hiring_ftes:.2f} FTEs backlog (non-cash unless budgeted)",
    )

    st.markdown("#### Realistic Full TCO & ROI")
    t1, t2, t3, t4, t5 = st.columns(5)
    t1.metric("Annual LLM API Spend", f"{sym}{roi.annual_api_spend:,.0f}", f"{roi.annual_llm_alerts:,.0f} LLM alerts/yr")
    t2.metric("Year-1 Full TCO (Cash)", f"{sym}{roi.year1_tco:,.0f}", "Impl + Infra + API")
    t3.metric("Ongoing Annual TCO (Cash)", f"{sym}{roi.ongoing_annual_tco:,.0f}", "Infra + API")
    t4.metric(
        "Year-1 ROI (Existing Team)",
        f"{roi.year1_roi_existing_only_pct:.1f}%" if roi.year1_roi_existing_only_pct is not None else "N/A",
        f"Net: {sym}{roi.year1_net_existing_only:,.0f}",
    )
    t5.metric(
        "Ongoing ROI (Existing Team)",
        f"{roi.ongoing_roi_existing_only_pct:.1f}%" if roi.ongoing_roi_existing_only_pct is not None else "N/A",
        f"Net: {sym}{roi.ongoing_net_existing_only:,.0f}",
    )

    if roi.is_year1_net_negative_existing:
        st.error(roi.breakeven_summary)
    else:
        st.info(roi.breakeven_summary)

    comp_df = pd.DataFrame(
        [
            {"Line Item": "One-Time Implementation Cost", "Type": "Cash Outlay (Yr 1)", "Year 1": f"{sym}{roi.one_time_implementation_cost:,.0f}", "Ongoing Annual": f"{sym}0"},
            {"Line Item": "Infra, Eval & Drift Maintenance", "Type": "Cash Outlay", "Year 1": f"{sym}{roi.annual_infra_maintenance_cost:,.0f}", "Ongoing Annual": f"{sym}{roi.annual_infra_maintenance_cost:,.0f}"},
            {"Line Item": "Claude LLM API Spend", "Type": "Cash Outlay", "Year 1": f"{sym}{roi.annual_api_spend:,.0f}", "Ongoing Annual": f"{sym}{roi.annual_api_spend:,.0f}"},
            {"Line Item": "Total TCO", "Type": "Cash Outlay", "Year 1": f"{sym}{roi.year1_tco:,.0f}", "Ongoing Annual": f"{sym}{roi.ongoing_annual_tco:,.0f}"},
            {"Line Item": "Direct Payroll Reduction", "Type": "Cash Savings", "Year 1": f"{sym}{roi.direct_cash_savings:,.0f}", "Ongoing Annual": f"{sym}{roi.direct_cash_savings:,.0f}"},
            {"Line Item": f"Reclaimed Capacity ({roi.retained_analysts:.1f} Retained FTEs)", "Type": "Non-Cash Productivity", "Year 1": f"{sym}{roi.reclaimed_existing_value:,.0f}", "Ongoing Annual": f"{sym}{roi.reclaimed_existing_value:,.0f}"},
            {"Line Item": "Avoided Hiring (Backlog Eliminated)", "Type": "Hypothetical / Non-Cash", "Year 1": f"{sym}{roi.avoided_hiring_value:,.0f}", "Ongoing Annual": f"{sym}{roi.avoided_hiring_value:,.0f}"},
            {
                "Line Item": "ROI (Incl. Hypothetical Avoided Hiring)",
                "Type": "Memo Only",
                "Year 1": f"{roi.year1_roi_incl_hiring_pct:.1f}%" if roi.year1_roi_incl_hiring_pct is not None else "N/A",
                "Ongoing Annual": f"{roi.ongoing_roi_incl_hiring_pct:.1f}%" if roi.ongoing_roi_incl_hiring_pct is not None else "N/A",
            },
        ]
    )
    st.dataframe(comp_df, use_container_width=True, hide_index=True)

    ch_left, ch_right = st.columns(2)
    with ch_left:
        st.markdown("#### Full TCO vs. Existing-Team Reclaimed Value")
        bar_df = pd.DataFrame(
            [
                {"Category": "Year-1 TCO (Cash)", f"Amount ({currency})": roi.year1_tco},
                {"Category": "Ongoing TCO (Cash)", f"Amount ({currency})": roi.ongoing_annual_tco},
                {"Category": "Reclaimed Existing Value", f"Amount ({currency})": roi.reclaimed_existing_value},
            ]
        ).set_index("Category")
        st.bar_chart(bar_df)

    with ch_right:
        st.markdown("#### Daily Raw Alert Volume vs. Net Value (Existing Team)")
        curve_df = pd.DataFrame(
            build_volume_curve(roi_inputs, max_daily=20000, steps=11)
        ).set_index("Daily Raw Alerts")
        st.line_chart(curve_df[["Year-1 Net Value (Existing Team)", "Ongoing Net Value (Existing Team)"]])

    with st.expander("Methodology & Assumptions (Exact Formulas & Scope Note)"):
        st.markdown(
            "```text\n"
            "daily_investigated        = daily_raw_alerts × (1 - existing_siem_filter_pct / 100)\n"
            "daily_sent_to_llm         = daily_investigated × (1 - llm_prefilter_pct / 100)\n"
            "daily_human_reviewed      = daily_sent_to_llm × (human_review_pct / 100)\n"
            "available_hrs_yr          = num_analysts × 1,800\n"
            "retained_analysts         = max(0, num_analysts - planned_headcount_reduction_ftes)\n"
            "retained_available_hrs_yr = retained_analysts × 1,800\n"
            "baseline_required_hrs     = daily_investigated × 365 × manual_mins / 60\n"
            "reclaimed_existing_hrs    = max(0, min(baseline_required_hrs, retained_available_hrs_yr) - min(ai_hrs, retained_available_hrs_yr))\n"
            "reclaimed_existing_ftes   = min(retained_analysts, reclaimed_existing_hrs / 1,800)\n"
            "avoided_hiring_hrs        = max(0, uncovered_backlog_hrs - ai_backlog_hrs)\n"
            "year1_tco                 = one_time_implementation + annual_infra_maintenance + annual_api_spend\n"
            "ongoing_annual_tco        = annual_infra_maintenance + annual_api_spend\n"
            "year1_roi_existing_only   = (direct_cash_savings + reclaimed_existing_value - year1_tco) / year1_tco\n"
            "```\n"
            "- **No Double-Counting Guarantee:** Modeled payroll cuts (`planned_headcount_reduction_ftes`) are subtracted from the retained pool (`retained_available_hrs_yr`) *before* computing reclaimed productive capacity, so no analyst hour is ever counted in both cash savings and productivity.\n"
            "- **Key Credibility Guardrail:** Reclaimed FTEs are **strictly capped at `retained_analysts`**. Uncovered backlog is separated as *Avoided Hiring Value (Hypothetical)*.\n"
            "- **Projected Avoided Escalations:** Tagged as *Illustrative Projection (requires measured pre-AI baseline)* until live evaluation includes a measured pre-AI escalation baseline.\n"
            "- **FX Assumption (INR mode):** `1 USD = ₹85` (illustrative).\n"
            "- **Pilot Scope Note:** One-time implementation (`$40,000`) and ongoing infra/maintenance (`$30,000/yr`) are illustrative planning placeholders — refine against actual SIEM/SOAR integration effort and security/legal sign-off."
        )

# ---------------------------------------------------------------------------
# Tab 7: Audit History (SQLite + Human-in-the-Loop Review)
# ---------------------------------------------------------------------------
with tab7:
    st.subheader("SQLite Audit History & Human-in-the-Loop Review (Append-Only)")
    st.caption(
        "Persisted locally in `data/audit_log.db` (configurable via `AUDIT_DB_PATH`, gitignored). "
        "Both `triage_audit` and `review_events` are **append-only** with SQLite `BEFORE UPDATE` / "
        "`BEFORE DELETE` triggers — prior reviewer decisions, severities, comments, and timestamps "
        "can never be overwritten."
    )

    all_audit_rows = get_audit_history(limit=500, status_filter=None)
    pending_total = sum(
        1
        for row in all_audit_rows
        if row["current_status"] == "PENDING" and row["needs_human_review"]
    )
    fallback_total = sum(1 for row in all_audit_rows if row["used_fallback"])
    am1, am2, am3 = st.columns(3)
    am1.metric("Total Logged", len(all_audit_rows))
    am2.metric("Pending Review", pending_total)
    am3.metric("Fallback Count", fallback_total)

    audit_filter = st.selectbox(
        "Filter audit records",
        options=["All", "PENDING", "NO_REVIEW_REQUIRED", "APPROVED", "OVERRIDDEN", "Fallbacks Only"],
        index=0,
        key="audit_history_filter",
    )
    filtered_audit = get_audit_history(limit=200, status_filter=audit_filter)

    if not filtered_audit:
        st.info("No audit records match the current filter. Run a triage in **SIEM Sandbox** to log decisions.")
    else:
        audit_table = [
            {
                "ID": row["id"],
                "Timestamp (UTC)": row["timestamp_utc"][:19],
                "Case ID": row["case_id"],
                "Provider": row["provider"],
                "Model": row["model_id"],
                "Original Severity": row["severity"],
                "Current Severity": row["current_severity"],
                "Current Status": row["current_status"],
                "Review Count": row["review_count"],
                "Latest Reviewer": row["latest_reviewer"] or "—",
                "Last Reviewed (UTC)": (row["latest_review_timestamp"] or "")[:19] or "—",
                "CERT-In": (
                    "UNASSESSED"
                    if row["is_certin_reportable"] is None
                    else ("YES" if row["is_certin_reportable"] else "NO")
                ),
                "Schema Valid": "✅" if row["schema_valid"] else "❌",
                "Fallback": row["fallback_reason"] or "—",
                "Retries": row["retry_count"],
                "Cost ($)": f"{row['cost_usd']:.5f}",
            }
            for row in filtered_audit
        ]
        st.dataframe(pd.DataFrame(audit_table), use_container_width=True, hide_index=True)

        st.divider()
        st.markdown("#### Inspect Timeline & Append Review Event")
        rec_map = {
            f"#{r['id']} — {r['case_id']} ({r['current_status']}, {r['current_severity']}, {r['review_count']} review(s))": r
            for r in filtered_audit
        }
        chosen_label = st.selectbox(
            "Select an audit record",
            options=list(rec_map.keys()),
            key="audit_record_select",
        )
        chosen = rec_map[chosen_label]
        rid = int(chosen["id"])

        events = get_review_history(rid)
        with st.expander(f"Full Immutable Review Timeline ({len(events) + 1} step(s))", expanded=bool(events)):
            initial_status = "PENDING" if chosen["needs_human_review"] else "NO_REVIEW_REQUIRED"
            timeline_lines = [
                f"1. **{initial_status}** (original severity: `{chosen['severity']}`) — logged at `{chosen['timestamp_utc'][:19]}Z` (`{chosen['provider']}/{chosen['model_id']}`)"
            ]
            for idx, ev in enumerate(events, start=2):
                comment_part = f' — *"{ev["comment"]}"*' if ev.get("comment") else ""
                sev_part = (
                    f" (`{ev['previous_severity']}` → `{ev['new_severity']}`)"
                    if ev["previous_severity"] != ev["new_severity"]
                    else f" (`{ev['new_severity']}`)"
                )
                timeline_lines.append(
                    f"{idx}. **{ev['new_status']}**{sev_part} by `{ev['reviewer_id']}` at `{ev['timestamp_utc'][:19]}Z`{comment_part}"
                )
            st.markdown("\n".join(timeline_lines))

        ac0, ac1, ac2 = st.columns([1.2, 2, 1])
        with ac0:
            inline_reviewer = st.text_input(
                "Reviewer ID",
                key=f"audit_reviewer_id_{rid}",
                placeholder="analyst@example.com",
            )
        with ac1:
            inline_comment = st.text_input(
                "Reviewer comment (required for Override)",
                key=f"audit_comment_{rid}",
                placeholder="Document analyst rationale for audit trail...",
            )
        with ac2:
            cur_sev = chosen["current_severity"]
            default_idx = (
                list(ALLOWED_SEVERITIES).index(cur_sev)
                if cur_sev in ALLOWED_SEVERITIES
                else 0
            )
            inline_sev = st.selectbox(
                "New severity (for Override)",
                options=list(ALLOWED_SEVERITIES),
                index=default_idx,
                key=f"audit_override_sev_{rid}",
            )

        bt1, bt2 = st.columns(2)
        with bt1:
            if st.button("✅ Approve Selected", key=f"audit_approve_{rid}", use_container_width=True):
                try:
                    approve_decision(rid, inline_reviewer, comment=inline_comment)
                    st.success(f"Record #{rid}: appended APPROVED event by {inline_reviewer.strip()}.")
                    st.rerun()
                except Exception as exc:
                    st.error(f"Approval failed: {exc}")
        with bt2:
            if st.button("✏️ Override Selected", key=f"audit_override_{rid}", use_container_width=True):
                try:
                    override_decision(rid, inline_sev, inline_reviewer, inline_comment)
                    st.warning(f"Record #{rid}: appended OVERRIDDEN ({inline_sev}) event by {inline_reviewer.strip()}.")
                    st.rerun()
                except Exception as exc:
                    st.error(f"Override rejected: {exc}")


