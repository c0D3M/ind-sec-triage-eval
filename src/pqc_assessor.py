"""CBOM and Harvest-Now-Decrypt-Later (HNDL) PQC readiness assessor.

Aligned with RBI's Dec 2026 Q-SAFE / SETU draft roadmap:
  - Cryptographic Bill of Materials (CBOM) baseline: Dec 2027
  - Hybrid TLS (e.g., X25519MLKEM768): Dec 2028
  - Full PQC transition: Dec 2029
and SEBI CSCRF cryptographic governance expectations.

Applies Mosca's Inequality: X + Y > Z
  - X: data shelf-life / secrecy requirement (years)
  - Y: migration duration (years)
  - Z: estimated threat horizon until CRQC (years)
"""

from __future__ import annotations

import json
from pathlib import Path

from src.schemas import AssetInventoryItem, PQCAssessment, PQCPriority

DEFAULT_INVENTORY_PATH = (
    Path(__file__).resolve().parent.parent / "data" / "asset_inventory.json"
)

CBOM_DEADLINE = "Dec 2027"
HYBRID_TLS_DEADLINE = "Dec 2028"
FULL_PQC_DEADLINE = "Dec 2029"


def load_asset_inventory(
    path: Path | None = None,
) -> tuple[dict, list[AssetInventoryItem]]:
    """Load asset inventory metadata and validated asset items."""
    inv_path = path or DEFAULT_INVENTORY_PATH
    payload = json.loads(inv_path.read_text(encoding="utf-8"))
    items = [AssetInventoryItem.model_validate(a) for a in payload.get("assets", [])]
    return payload, items


def assess_asset(
    asset: AssetInventoryItem,
    threat_horizon_years: float = 10.0,
) -> PQCAssessment:
    """Evaluate a single asset using Mosca's inequality and roadmap rules."""
    mosca_sum = round(asset.data_shelf_life_years + asset.migration_years, 2)
    mosca_at_risk = mosca_sum > threat_horizon_years
    cbom_gap = not asset.vendor_cbom_present

    alg_upper = asset.key_exchange_or_alg.upper()
    tls_upper = asset.tls_version.upper()
    already_hybrid = "MLKEM" in alg_upper or "ML-KEM" in alg_upper
    legacy_rsa = "RSA-2048" in alg_upper or "RSA-1024" in alg_upper
    legacy_tls12 = "TLS 1.2" in tls_upper

    rationale_parts: list[str] = []

    if already_hybrid and not mosca_at_risk:
        priority = PQCPriority.P3
        target_alg = "Full PQC (ML-KEM / ML-DSA)"
        deadline = FULL_PQC_DEADLINE
        rationale_parts.append("Already piloting hybrid key exchange with low HNDL exposure.")
    elif mosca_at_risk and legacy_rsa and (asset.data_shelf_life_years >= 10 or legacy_tls12):
        priority = PQCPriority.P0
        if "SIGNATURE" in alg_upper or "HSM" in tls_upper:
            target_alg = "Hybrid / ML-DSA (FIPS 204)"
            deadline = HYBRID_TLS_DEADLINE
            rationale_parts.append(
                f"Mosca at risk ({mosca_sum} > {threat_horizon_years}); long-lived archive signatures vulnerable to quantum forgery."
            )
        else:
            target_alg = "Hybrid TLS (X25519MLKEM768)"
            deadline = HYBRID_TLS_DEADLINE
            rationale_parts.append(
                f"Mosca at risk ({mosca_sum} > {threat_horizon_years}); {tls_upper}/{asset.key_exchange_or_alg} with {asset.data_shelf_life_years}y shelf life is P0 for Hybrid TLS."
            )
    elif mosca_at_risk or legacy_tls12:
        priority = PQCPriority.P1
        target_alg = "Hybrid TLS (X25519MLKEM768)"
        deadline = HYBRID_TLS_DEADLINE
        if mosca_at_risk:
            rationale_parts.append(
                f"Mosca at risk ({mosca_sum} > {threat_horizon_years}); schedule migration to Hybrid TLS."
            )
        else:
            rationale_parts.append("Legacy TLS 1.2 endpoint requires upgrade to TLS 1.3 + Hybrid key exchange.")
    elif "TLS 1.3" in tls_upper and asset.data_shelf_life_years >= 5:
        priority = PQCPriority.P2
        target_alg = "Hybrid TLS (X25519MLKEM768)"
        deadline = FULL_PQC_DEADLINE
        rationale_parts.append("TLS 1.3 baseline present; plan staged hybrid transition ahead of Dec 2029.")
    else:
        priority = PQCPriority.P3
        target_alg = "Full PQC (ML-KEM / ML-DSA)"
        deadline = FULL_PQC_DEADLINE
        rationale_parts.append("Short data shelf life; track inside routine refresh cycle.")

    if cbom_gap:
        rationale_parts.append(f"FLAG: Vendor CBOM missing (required by {CBOM_DEADLINE}).")

    return PQCAssessment(
        asset_id=asset.asset_id,
        asset_name=asset.asset_name,
        entity=asset.entity,
        zone=asset.zone,
        tls_version=asset.tls_version,
        key_exchange_or_alg=asset.key_exchange_or_alg,
        data_shelf_life_years=asset.data_shelf_life_years,
        migration_years=asset.migration_years,
        threat_horizon_years=threat_horizon_years,
        mosca_sum_years=mosca_sum,
        mosca_at_risk=mosca_at_risk,
        vendor_cbom_present=asset.vendor_cbom_present,
        cbom_gap_flag=cbom_gap,
        priority=priority,
        target_algorithm=target_alg,
        migration_deadline=deadline,
        regulatory_scope=asset.regulatory_scope,
        rationale=" ".join(rationale_parts),
    )


def assess_inventory(
    path: Path | None = None,
    threat_horizon_years: float | None = None,
) -> list[PQCAssessment]:
    """Assess all assets in inventory sorted by priority (P0 first)."""
    meta, items = load_asset_inventory(path)
    z_horizon = (
        threat_horizon_years
        if threat_horizon_years is not None
        else float(meta.get("default_threat_horizon_years", 10.0))
    )
    order = {
        PQCPriority.P0: 0,
        PQCPriority.P1: 1,
        PQCPriority.P2: 2,
        PQCPriority.P3: 3,
    }
    assessments = [assess_asset(item, threat_horizon_years=z_horizon) for item in items]
    return sorted(assessments, key=lambda a: (order[a.priority], -a.mosca_sum_years, a.asset_id))
