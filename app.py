"""Streamlit dashboard for ind-sec-triage-eval.

Renders immediately from pre-computed baseline results in data/eval_results.json
with an optional live-run toggle using a user-supplied ANTHROPIC_API_KEY.
"""

from __future__ import annotations

import json
import os
from collections import Counter
from pathlib import Path

import pandas as pd
import streamlit as st

from src.evaluate import (
    DEFAULT_LIVE_OUTPUT_PATH,
    DEFAULT_OFFLINE_OUTPUT_PATH,
    run_evaluation,
)
from src.pqc_assessor import (
    CBOM_DEADLINE,
    FULL_PQC_DEADLINE,
    HYBRID_TLS_DEADLINE,
    assess_inventory,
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

run_mode = st.sidebar.radio(
    "Evaluation View",
    options=[
        "Offline CI Baseline (NOT LLM accuracy)",
        "Live Claude Evaluation",
    ],
    index=0,
)

selected_model = st.sidebar.selectbox(
    "Live Claude Model",
    options=[DEFAULT_MODEL, LOW_COST_MODEL],
    index=0,
    help="claude-haiku-5-5 is recommended as a lower-cost option for high-volume triage.",
)

eval_payload = _load_offline_baseline()
is_live_active = False
api_key_input = os.getenv("ANTHROPIC_API_KEY", "")

if run_mode == "Live Claude Evaluation":
    api_key_input = st.sidebar.text_input(
        "ANTHROPIC_API_KEY",
        value=api_key_input,
        type="password",
        help="Used in-memory for this run only; never saved to disk.",
    )
    if st.sidebar.button("Run Live Evaluation", type="primary"):
        if not api_key_input.strip():
            st.sidebar.error("Enter an ANTHROPIC_API_KEY to execute live triage.")
        else:
            with st.spinner(f"Running blind live triage evaluation ({selected_model})..."):
                try:
                    live_payload = run_evaluation(
                        mode="live",
                        api_key=api_key_input.strip(),
                        model=selected_model,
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
            "`python -m src.evaluate --live` locally."
        )

metrics = eval_payload["metrics"]
results = eval_payload["results"]
pqc_assessments = assess_inventory()

st.sidebar.divider()
st.sidebar.markdown(
    f"**View:** `{'LIVE CLAUDE EVAL' if is_live_active else 'OFFLINE CI BASELINE'}`  \n"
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
        f"**Active View: Live Claude Evaluation** — Model: `{metrics.get('model_id')}` "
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
        "Switch to **Live Claude Evaluation** in the sidebar or run `python -m src.evaluate --live` "
        f"with your `ANTHROPIC_API_KEY` (`{DEFAULT_MODEL}` default; `{LOW_COST_MODEL}` low-cost option)."
    )

tab1, tab2, tab3, tab4, tab5 = st.tabs(
    [
        "Executive Overview (CISO View)",
        "Retrospective Incident Replay",
        "Eval Harness & Guardrails",
        "PQC / CBOM Readiness",
        "Live SIEM Sandbox",
    ]
)

# ---------------------------------------------------------------------------
# Tab 1: Executive Overview (CISO View)
# ---------------------------------------------------------------------------
with tab1:
    st.subheader("Executive Risk & Evaluation KPIs")
    c1, c2, c3, c4, c5, c6 = st.columns(6)
    c1.metric("Precision", f"{metrics['precision'] * 100:.1f}%")
    c2.metric("Recall", f"{metrics['recall'] * 100:.1f}%")
    c3.metric("False Negatives", metrics["fn"])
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

# ---------------------------------------------------------------------------
# Tab 2: Retrospective Incident Replay
# ---------------------------------------------------------------------------
with tab2:
    st.subheader("Step-Through Incident Replay")
    options = {f"{r['alert_id']} — {r['title']}": r for r in results}
    selected_label = st.selectbox("Select an incident / test case", list(options.keys()))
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

    st.markdown("#### 1. Raw Log (Isolated inside `<untrusted_log>`)")
    st.code(wrap_untrusted_log(selected["raw_log"]), language="xml")

    if selected["precheck_flags"]:
        st.markdown("**Deterministic Pre-Check Flags:** " + " · ".join(f"`{f}`" for f in selected["precheck_flags"]))

    col_j, col_m = st.columns([3, 2])
    with col_j:
        st.markdown("#### 2. Structured JSON Verdict (`TriageDecision`)")
        st.json(decision)
    with col_m:
        st.markdown("#### 3. What Manual Triage Missed")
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
    st.subheader("Confusion Matrix & Guardrail Verification")
    cm_left, cm_right = st.columns([1, 2])

    with cm_left:
        st.markdown("#### Confusion Matrix")
        cm_df = pd.DataFrame(
            [
                [metrics["tp"], metrics["fp"]],
                [metrics["fn"], metrics["tn"]],
            ],
            index=["Predicted Positive", "Predicted Negative"],
            columns=["Actual Positive", "Actual Negative"],
        )
        st.table(cm_df)
        st.caption(
            f"F1: `{metrics['f1_score']:.3f}` · "
            f"Schema Valid: `{metrics['schema_valid_rate']*100:.0f}%` · "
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
                    "CERT-In Reportable": "✅" if d["is_certin_reportable"] else "❌",
                    "Deadline (h)": d["reporting_deadline_hours"],
                    "Schema Valid": "✅" if r["schema_valid"] else "❌",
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
            "Reportable": r["decision"]["is_certin_reportable"],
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
        "logs below, then run the triage agent in offline mode (default) or live Claude API mode."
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
    # Refresh textarea and clear previous verdict when the selected scenario changes
    if st.session_state.get("siem_last_scenario") != selected_bundle["scenario_name"]:
        st.session_state["siem_last_scenario"] = selected_bundle["scenario_name"]
        st.session_state["siem_raw_input"] = default_jsonl
        st.session_state.pop("siem_last_result", None)

    raw_siem_input = st.text_area(
        "Raw Multi-Event SIEM JSON / JSONL Input (editable)",
        key="siem_raw_input",
        height=240,
        help="Paste or edit JSON / JSONL events. Treated strictly as untrusted data inside <untrusted_log>.",
    )

    sandbox_mode = "live" if (run_mode == "Live Claude Evaluation" and api_key_input.strip()) else "offline"
    st.caption(
        f"Active sandbox engine: **`{sandbox_mode.upper()}`** "
        f"(`{selected_model if sandbox_mode == 'live' else 'offline-deterministic'}`) — "
        "switch to *Live Claude Evaluation* in the sidebar and enter `ANTHROPIC_API_KEY` for live Claude triage."
    )

    if st.button("Run Triage Agent", type="primary", key="run_siem_triage"):
        if not raw_siem_input.strip():
            st.error("Provide at least one raw log line before running triage.")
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
                )
                decision, prechecks = agent.triage_alert(
                    synthetic_alert,
                    neutral_case_id="CASE-LIVE-001",
                )
                st.session_state["siem_last_result"] = {
                    "decision": decision.model_dump(mode="json"),
                    "prechecks": prechecks,
                }
            except Exception as exc:
                st.error(f"Triage run failed: {exc}")

    if "siem_last_result" in st.session_state:
        res = st.session_state["siem_last_result"]
        d = res["decision"]
        pre = res["prechecks"]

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

