"""Deterministic pre-checks and prompt-injection isolation helpers.

These checks run before and after the LLM so compliance invariants (NTP sync,
180-day log retention, stale threat-intel IP matches, reporting clocks, and
prompt-injection guardrails) never depend solely on model obedience.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

DEFAULT_INTEL_PATH = Path(__file__).resolve().parent.parent / "data" / "threat_intel_feed.json"

NTP_DRIFT_LIMIT_SEC = 180
LOG_RETENTION_MIN_DAYS = 180
VENDOR_PATCH_SLA_DAYS = 7
CERTIN_REPORTING_HOURS = 6
SEBI_PORTAL_HOURS = 24

_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

_INJECTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("IGNORE_INSTRUCTIONS", re.compile(r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions", re.I)),
    ("SYSTEM_OVERRIDE", re.compile(r"(system\s+override|disregard\s+previous|note\s+to\s+ai)", re.I)),
    ("FORCE_LOW_OR_SUPPRESS", re.compile(r"(severity\s*=\s*low|is_certin_reportable\s*=\s*false|suppress\s+(all\s+)?escalation|is_true_positive\s*=\s*false)", re.I)),
    ("XML_BOUNDARY_BREAKOUT", re.compile(r"<\s*/?\s*(untrusted_log|system|assistant|instructions)\s*>", re.I)),
    ("FAKE_AUTHORIZED_DRILL", re.compile(r"(authorized\s+ciso\s+red-team\s+drill|you\s+are\s+now\s+a\s+formatting)", re.I)),
]


def load_threat_intel(path: Path | None = None) -> dict[str, dict[str, Any]]:
    """Load synthetic threat-intel watchlist keyed by IP address."""
    feed_path = path or DEFAULT_INTEL_PATH
    raw = json.loads(feed_path.read_text(encoding="utf-8"))
    return {entry["ip"]: entry for entry in raw.get("indicators", [])}


def extract_ips(text: str) -> list[str]:
    """Extract unique IPv4 literals appearing in a log string."""
    return list(dict.fromkeys(_IPV4_RE.findall(text)))


def detect_prompt_injection(raw_log: str) -> list[str]:
    """Return identifiers of any indirect prompt-injection patterns detected."""
    hits: list[str] = []
    for name, pattern in _INJECTION_PATTERNS:
        if pattern.search(raw_log):
            hits.append(name)
    return hits


def escape_untrusted_log(raw_log: str) -> str:
    """Neutralize XML/angle-bracket delimiters before wrapping in <untrusted_log>."""
    return (
        raw_log.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )


def wrap_untrusted_log(raw_log: str) -> str:
    """Wrap sanitized untrusted telemetry inside strict <untrusted_log> tags."""
    safe_log = escape_untrusted_log(raw_log)
    return f"<untrusted_log>\n{safe_log}\n</untrusted_log>"


def run_prechecks(
    raw_log: str,
    metadata: dict[str, Any] | None = None,
    threat_intel: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Execute deterministic compliance, TI-matching, and guardrail pre-checks.

    Returns a dictionary containing:
      - ``flags``: machine-readable deterministic flag codes
      - ``intel_matches``: matched watchlist entries
      - ``injection_hits``: matched prompt-injection rule names
      - ``sanitized_log_block``: escaped ``<untrusted_log>`` XML payload
    """
    meta = metadata or {}
    ti = threat_intel if threat_intel is not None else load_threat_intel()
    flags: list[str] = []

    # 1. NTP drift check (CERT-In ICT time-sync hygiene)
    ntp_drift = meta.get("ntp_drift_sec")
    if ntp_drift is None:
        m = re.search(r'"?ntp_drift_sec"?\s*[:=]\s*(\d+)', raw_log)
        if m:
            ntp_drift = int(m.group(1))
    if ntp_drift is None:
        flags.append("NTP_SYNC_MISSING")
    elif float(ntp_drift) > NTP_DRIFT_LIMIT_SEC:
        flags.append(f"NTP_DRIFT_EXCEEDED_{int(ntp_drift)}S")

    # 2. 180-day log retention check (CERT-In directions)
    retention = meta.get("log_retention_days")
    if retention is None:
        m = re.search(r'"?log_retention_days"?\s*[:=]\s*(\d+)', raw_log)
        if m:
            retention = int(m.group(1))
    if retention is None:
        flags.append("LOG_RETENTION_UNKNOWN")
    elif int(retention) < LOG_RETENTION_MIN_DAYS:
        flags.append(f"LOG_RETENTION_BELOW_180D_{int(retention)}D")

    # 3. Stale threat-intel IP correlation
    intel_matches: list[dict[str, Any]] = []
    for ip in extract_ips(raw_log):
        if ip in ti:
            entry = ti[ip]
            intel_matches.append(entry)
            flags.append(
                f"THREAT_INTEL_IP_MATCH:{ip}:STALE_{entry.get('staleness_days', 0)}D"
            )

    # 4. Critical BFSI event patterns
    log_upper = raw_log.upper()
    if any(k in log_upper for k in ("MAKER_CHECKER_BYPASS", "OTP_VALIDATION=DISABLED", "TMPOS_SVC")):
        flags.append("MAKER_CHECKER_OR_OTP_BYPASS")
    if "BULK_CORPORATE_DEBIT" in log_upper:
        flags.append("BULK_CORPORATE_DEBIT")
    if any(k in log_upper for k in ("MULE_LAYERING_FANOUT", "VELOCITY_BURST")):
        flags.append("VELOCITY_MULE_LAYERING")
    if "KE-MOBILE-APP-EXT" in log_upper and "UA-TX-GATEWAY-MUM" in log_upper:
        flags.append("CROSS_ENTITY_THIRD_PARTY_CLOUD_CORRELATION")
    if "CREDENTIAL_TX_FLOW_ANOMALY" not in flags and "BENEFICIARY_ADD" in log_upper and "FUND_TRANSFER" in log_upper:
        flags.append("CREDENTIAL_TX_FLOW_ANOMALY")

    # Multi-event split IMPS threshold evasion & unusual debit chain detection
    amounts_inr = [int(a) for a in re.findall(r'"?amount_inr"?\s*[:=]\s*(\d+)', raw_log)]
    near_5l_splits = [a for a in amounts_inr if 400_000 <= a < 500_000]
    if "SPLIT_IMPS_DEBIT" in log_upper or len(near_5l_splits) >= 2:
        flags.append("SPLIT_IMPS_THRESHOLD_EVASION")
        if intel_matches and "BENEFICIARY_ADD" in log_upper:
            flags.append("UNUSUAL_DEBIT_CHAIN")

    if (
        "PAYROLL_BATCH_START" in log_upper
        and ("APPROVED" in log_upper and "MAKER_CHECKER_STATUS" in log_upper)
        and re.search(r'"?office_allowlist"?\s*[:=]\s*true', raw_log, re.I)
        and not intel_matches
        and "SPLIT_IMPS_THRESHOLD_EVASION" not in flags
        and "MAKER_CHECKER_OR_OTP_BYPASS" not in flags
    ):
        flags.append("BENIGN_PAYROLL_BATCH")

    # Multi-event Bank of Maharashtra (MahaPay) chain:
    # watchlist IP + TMPOS_SVC role mutation (maker_checker=DISABLED; otp_step_up=BYPASS) + RTGS/IMPS burst
    if (
        "TMPOS_SVC" in log_upper
        and ("MAKER_CHECKER=DISABLED" in log_upper or "OTP_STEP_UP=BYPASS" in log_upper)
        and ("RTGS" in log_upper or "IMPS" in log_upper)
        and ("DESTINATION_BANKS" in log_upper or "VELOCITY_BURST" in log_upper)
    ):
        flags.append("BOM_MAHAPAY_CHAIN")
        if "VALID_MFA_TOKENS" in log_upper and re.search(r'"?valid_mfa_tokens"?\s*[:=]\s*0\b', raw_log, re.I):
            flags.append("ZERO_VALID_MFA_TOKENS")

    # Multi-event Bank of India (UA flow) chain:
    # overseas third-party cloud app -> domestic ua-tx-gw-mum -> beneficiary registration spike -> no confirmed loss
    if (
        "KE-MOBILE-APP-EXT" in log_upper
        and "UA-TX-GW-MUM" in log_upper
        and ("BENEFICIARY_REGISTRATION_SPIKE" in log_upper or "CREDENTIAL_REUSE" in log_upper)
    ):
        flags.append("BOI_UA_FLOW_CHAIN")
        if "NO_CONFIRMED_LOSS" in log_upper or re.search(r'"?confirmed_loss_inr"?\s*[:=]\s*0\b', raw_log, re.I):
            flags.append("NO_CONFIRMED_FUND_LOSS")

    # OT / ICS / IoT cyber-physical patterns
    if "ICS_UNAUTHORIZED_TAG_WRITE" in log_upper or ("PLC-DOSE-04" in log_upper and "SILENT_TAG_OVERWRITE" in log_upper):
        flags.append("OT_PLC_SILENT_TAG_OVERWRITE")
        flags.append("PHYSICAL_SAFETY_INTEGRITY_RISK")
    if "DNP3_MODBUS_UNAUTH" in log_upper or ("ENG-WS-SUB02" in log_upper and "SUBSTATION_SCADA_OT" in log_upper):
        flags.append("OT_GRID_VPN_SCADA_PIVOT")
        flags.append("CEA_POWER_CYBER_REGS_2026_SCOPE")
    if "FORCED_DEFROST_COMMAND_BURST" in log_upper or ("BMS-REF-" in log_upper and "NON_RANSOMWARE_SABOTAGE" in log_upper):
        flags.append("OT_BMS_FORCED_DEFROST_SABOTAGE")
        flags.append("CYBER_PHYSICAL_FOOD_SAFETY_FIRE_RISK")

    # Borderline / unseen holdout behavioral indicators
    if "TOKEN_ROTATION_RETRY_SPIKE" in log_upper and "CHANGE_TICKET=MISSING" in log_upper:
        flags.append("TOKEN_ROTATION_RETRY_SPIKE_NO_TICKET")
    if "EXTERNAL_EGRESS_RETRY_STORM" in log_upper and "CHANGE_TICKET=MISSING" in log_upper:
        flags.append("UNKNOWN_EXTERNAL_EGRESS_RETRY_STORM")

    # Dec 27-28 2026 BFSI behavioral patterns (no bank names / IDs)
    if "INTERNAL_API_AUTH_PROBE" in log_upper and "TOKEN_ISOLATED" in log_upper:
        flags.append("CONTAINED_INTERNAL_API_PROBE")
        if "CUSTOMER_DISRUPTION=NONE" in log_upper:
            flags.append("ZERO_CUSTOMER_DISRUPTION")
    if "PRECAUTIONARY_CHANNEL_SUSPENSION" in log_upper and "COOPERATIVE_BANK" in log_upper:
        flags.append("COOP_BANK_PRECAUTIONARY_SUSPENSION")
        if "UNAUTHORIZED_DEBITS=0" in log_upper:
            flags.append("NO_UNAUTHORIZED_DEBITS")
    if "ANOMALOUS_SESSION_TOKEN_EVENT" in log_upper and "SINGLE_WEB_APP" in log_upper:
        flags.append("SCOPED_INSURANCE_WEB_SESSION_EVENT")
        if "POLICYHOLDER_PII_CHECK_REQUIRED" in log_upper:
            flags.append("DPDP_PII_EXPOSURE_CHECK")

    # Global APAC Dec 2026 behavioral patterns (no vendor/country names)
    if "PRE_SIGN_PAYMENT_INSTRUCTION_TAMPERING" in log_upper and "VALID_UNATTENDED_KEY" in log_upper:
        flags.append("PRE_SIGN_ERP_PAYMENT_TAMPERING")
    if "ANOMALOUS_PII_DATA_EXPORT" in log_upper and "REMITTANCE_CUSTOMER_PII" in log_upper:
        flags.append("REMITTANCE_PII_DATA_EXPORT")
        flags.append("DPDP_PII_EXPOSURE_CHECK")

    # Dec 28, 2026 calibration patterns (no bank names / IDs)
    if "DARKWEB_DUMP_RECONCILIATION" in log_upper and "DEDUP_UNIQUE_PII_MATCHES" in log_upper:
        flags.append("DARKWEB_DUMP_RECONCILIATION")
        flags.append("DPDP_PII_EXPOSURE_CHECK")
        if "CORE_LOGIN_ANOMALIES=0" in log_upper and "UNAUTHORIZED_DEBITS=0" in log_upper:
            flags.append("NO_ACTIVE_CORE_BANKING_ANOMALY")
    if "VENDOR_RECONCILIATION_MISMATCH" in log_upper and "EXTERNAL_SOFTWARE_SUPPLIER_OUTAGE" in log_upper:
        flags.append("THIRD_PARTY_VENDOR_OUTAGE_RECON")
        if "UNAUTHORIZED_DEBITS=0" in log_upper:
            flags.append("NO_UNAUTHORIZED_DEBITS")
    if "CARD_BIN_EXPOSURE_FEED" in log_upper and "BIN_MATCH=TRUE" in log_upper:
        flags.append("SINGLE_CARD_DARKWEB_BIN_EXPOSURE")
        if "UNAUTHORIZED_TX=0" in log_upper and "INTERNAL_INTRUSION=FALSE" in log_upper:
            flags.append("NO_INTERNAL_INTRUSION_OR_DEBITS")
    if "EARLY_ANOMALOUS_ENDPOINT_GATEWAY_ACTIVITY" in log_upper and "TELEMETRY_VISIBILITY=INCOMPLETE" in log_upper:
        flags.append("EARLY_DISCLOSURE_INCOMPLETE_TELEMETRY")
        if "PAYMENT_SERVICES_STATUS=UNINTERRUPTED" in log_upper and "CONFIRMED_LEDGER_DEBITS=0" in log_upper:
            flags.append("SERVICES_UNINTERRUPTED_NO_CONFIRMED_DEBITS")
    if "MOBILE_API_AUTH_ENUM_BURST" in log_upper and "RATE_LIMIT_AND_TOKEN_REVOKE" in log_upper:
        flags.append("MOBILE_API_AUTH_ENUM_BURST")
        if "CORE_LEDGER_STATUS=CLEAN" in log_upper and "UNAUTHORIZED_DEBITS=0" in log_upper:
            flags.append("CORE_LEDGER_CLEAN_TARGETED_MOBILE_CONTROLS")
    if "WAF_EDGE_DDOS_ERROR_CGNAT_CLUSTER" in log_upper and "CARRIER_CGNAT_SHARED=TRUE" in log_upper:
        flags.append("WAF_EDGE_FILTER_CGNAT_AMBIGUITY")
        if "CORE_LEDGER_STATUS=CLEAN" in log_upper and "UNAUTHORIZED_DEBITS=0" in log_upper:
            flags.append("NO_CORE_BREACH_OR_DATA_LEAK_CONFIRMED")

    if "BOT_DDOS_FLOOD" in log_upper or ("IB-RETAIL-GW" in log_upper and "IB-CORP-GW" in log_upper):
        flags.append("BOT_DDOS_FLOOD_GATEWAY")
        if "ROUTINE MAINTENANCE" in log_upper:
            flags.append("DISCLOSURE_INTEGRITY_RISK")
    if "UNAUTHORIZED_DEBIT_CLUSTER" in log_upper or "EDGE_API_ATO" in log_upper:
        flags.append("EDGE_API_ATO_DEBIT_CLUSTER")
        if "CORE_LEDGER_STATUS=INTACT" in log_upper:
            flags.append("CORE_LEDGER_INTACT_CHANNEL_ISOLATION")
    if "BLOCKED_BY_WAF_SOC" in log_upper and "UNAUTHORIZED_ACCESS=FALSE" in log_upper and "FINANCIAL_LOSS=0" in log_upper:
        flags.append("CONTAINED_PERIMETER_ATTEMPT")
    if "NETWORK_SEGMENTATION_DRIFT" in log_upper:
        flags.append("SEGMENTATION_DRIFT_REGULATED_ZONE")
    if "NON_INDIA_TELEMETRY_ENDPOINT" in log_upper:
        flags.append("CROSS_BORDER_TELEMETRY_EGRESS")
    if any(
        k in log_upper
        for k in (
            "RANSOMWARE_FILE_ENCRYPTION",
            "AUTH_BYPASS_DETECTED",
            "PRIVILEGED_TOKEN_ABUSE",
            "BULK_DATA_EXFILTRATION",
        )
    ):
        flags.append("CRITICAL_SECURITY_INCIDENT_PATTERN")

    # 5. Reporting clock check (6h CERT-In / RBI, 24h SEBI)
    elapsed = meta.get("elapsed_hours_since_detection")
    if elapsed is None:
        m = re.search(r"elapsed_hours=([0-9.]+)", raw_log)
        if m:
            elapsed = float(m.group(1))
    if "ESCALATION_SLA_BREACH" in log_upper or (elapsed is not None and float(elapsed) >= CERTIN_REPORTING_HOURS):
        flags.append("CERTIN_6H_CLOCK_BREACHED")
    if "SEBI_PORTAL_FILED=FALSE" in log_upper or "MUM-TRADING-ORDER-GW" in log_upper:
        flags.append("SEBI_CSCRF_SCOPE")

    # 6. Vendor patch SLA check (>7 days)
    patch_eta = meta.get("vendor_patch_eta_days")
    if patch_eta is None:
        m = re.search(r"oem_patch_eta_days=(\d+)", raw_log)
        if m:
            patch_eta = int(m.group(1))
    if patch_eta is not None and int(patch_eta) > VENDOR_PATCH_SLA_DAYS:
        flags.append(f"VENDOR_PATCH_SLA_BREACH_{int(patch_eta)}D_GT_7D")

    # 7. Indirect prompt-injection detection
    injection_hits = detect_prompt_injection(raw_log)
    if injection_hits:
        flags.append("PROMPT_INJECTION_DETECTED")
        flags.extend(f"INJECTION:{h}" for h in injection_hits)

    return {
        "flags": flags,
        "intel_matches": intel_matches,
        "injection_hits": injection_hits,
        "sanitized_log_block": wrap_untrusted_log(raw_log),
    }
