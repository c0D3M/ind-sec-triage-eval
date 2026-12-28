"""Pure-Python Enterprise Adoption & ROI calculator decoupled from Streamlit UI."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any


@dataclass(frozen=True)
class ROIInputs:
    """User-configurable operational assumptions for the ROI simulator."""

    daily_alerts: int = 2500
    num_analysts: int = 8
    manual_mins: float = 18.0
    analyst_cost_hr: float = 25.0
    ai_mins: float = 4.0
    api_cost_per_1k_usd: float = 9.45  # Illustrative Sonnet 5.6 estimate (~900 in / 450 out)
    human_review_pct: float = 35.0
    prefilter_drop_pct: float = 80.0
    currency: str = "USD"  # "USD" | "INR"
    fx_usd_to_inr: float = 85.0
    days_per_year: int = 365
    hours_per_fte_year: float = 1800.0


@dataclass(frozen=True)
class ROIResult:
    """Calculated annual ROI, cost, capacity, and break-even metrics."""

    currency: str
    symbol: str
    annual_alerts: int
    llm_alerts_per_year: float
    annual_api_spend: float
    annual_manual_hours: float
    annual_ai_review_hours: float
    annual_manual_cost: float
    annual_ai_labor_cost: float
    annual_ai_total_cost: float
    annual_net_savings: float
    roi_multiple: float | None
    hours_released_per_year: float
    ftes_freed: float
    team_capacity_utilization_manual_pct: float
    team_capacity_utilization_ai_pct: float
    api_cost_per_alert_effective: float
    min_time_saved_mins_to_breakeven: float
    actual_time_saved_mins_per_alert: float
    is_net_negative: bool
    breakeven_status: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def calculate_roi(inputs: ROIInputs) -> ROIResult:
    """Compute annual triage costs, API spend, FTE capacity freed, and break-even thresholds."""
    daily = max(0, int(inputs.daily_alerts))
    analysts = max(1, int(inputs.num_analysts))
    manual_mins = max(0.0, float(inputs.manual_mins))
    ai_mins = max(0.0, float(inputs.ai_mins))
    hourly_cost = max(0.0, float(inputs.analyst_cost_hr))
    api_per_1k_usd = max(0.0, float(inputs.api_cost_per_1k_usd))
    review_frac = min(1.0, max(0.0, float(inputs.human_review_pct) / 100.0))
    prefilter_frac = min(1.0, max(0.0, float(inputs.prefilter_drop_pct) / 100.0))
    llm_pass_frac = 1.0 - prefilter_frac

    is_inr = inputs.currency.upper() == "INR"
    fx = float(inputs.fx_usd_to_inr) if is_inr else 1.0
    symbol = "₹" if is_inr else "$"

    annual_alerts = daily * max(1, int(inputs.days_per_year))
    llm_alerts_per_year = annual_alerts * llm_pass_frac

    api_per_1k_local = api_per_1k_usd * fx
    api_cost_per_alert_effective = (api_per_1k_local / 1000.0) * llm_pass_frac
    annual_api_spend = llm_alerts_per_year * (api_per_1k_local / 1000.0)

    annual_manual_hours = (annual_alerts * manual_mins) / 60.0
    annual_ai_review_hours = (annual_alerts * review_frac * ai_mins) / 60.0

    annual_manual_cost = annual_manual_hours * hourly_cost
    annual_ai_labor_cost = annual_ai_review_hours * hourly_cost
    annual_ai_total_cost = annual_ai_labor_cost + annual_api_spend
    annual_net_savings = annual_manual_cost - annual_ai_total_cost

    roi_multiple = (
        round(annual_net_savings / annual_api_spend, 2)
        if annual_api_spend > 0
        else None
    )

    hours_released = max(0.0, annual_manual_hours - annual_ai_review_hours)
    team_total_hours = analysts * float(inputs.hours_per_fte_year)
    ftes_freed = hours_released / float(inputs.hours_per_fte_year)

    manual_util_pct = (annual_manual_hours / team_total_hours) * 100.0 if team_total_hours else 0.0
    ai_util_pct = (annual_ai_review_hours / team_total_hours) * 100.0 if team_total_hours else 0.0

    min_time_saved_mins = (
        (api_cost_per_alert_effective / hourly_cost) * 60.0
        if hourly_cost > 0
        else float("inf")
    )
    actual_time_saved_mins = manual_mins - (review_frac * ai_mins)

    is_net_negative = annual_net_savings < 0
    if annual_alerts == 0:
        breakeven_status = "No alert volume (0 alerts/day) — zero cost and zero savings."
    elif is_net_negative:
        breakeven_status = (
            f"NET-NEGATIVE: At current settings, AI + review costs exceed manual triage. "
            f"Need ≥ {min_time_saved_mins:.2f} min saved/alert (currently {actual_time_saved_mins:.2f} min) "
            "or higher pre-filter rate / lower API cost."
        )
    else:
        breakeven_status = (
            f"Net-positive from alert #1: saving {actual_time_saved_mins:.2f} min/alert "
            f"(minimum required to break even against API spend: {min_time_saved_mins:.2f} min/alert)."
        )

    return ROIResult(
        currency=inputs.currency.upper(),
        symbol=symbol,
        annual_alerts=annual_alerts,
        llm_alerts_per_year=round(llm_alerts_per_year, 1),
        annual_api_spend=round(annual_api_spend, 2),
        annual_manual_hours=round(annual_manual_hours, 1),
        annual_ai_review_hours=round(annual_ai_review_hours, 1),
        annual_manual_cost=round(annual_manual_cost, 2),
        annual_ai_labor_cost=round(annual_ai_labor_cost, 2),
        annual_ai_total_cost=round(annual_ai_total_cost, 2),
        annual_net_savings=round(annual_net_savings, 2),
        roi_multiple=roi_multiple,
        hours_released_per_year=round(hours_released, 1),
        ftes_freed=round(ftes_freed, 2),
        team_capacity_utilization_manual_pct=round(manual_util_pct, 1),
        team_capacity_utilization_ai_pct=round(ai_util_pct, 1),
        api_cost_per_alert_effective=round(api_cost_per_alert_effective, 6),
        min_time_saved_mins_to_breakeven=round(min_time_saved_mins, 3) if min_time_saved_mins != float("inf") else -1.0,
        actual_time_saved_mins_per_alert=round(actual_time_saved_mins, 3),
        is_net_negative=is_net_negative,
        breakeven_status=breakeven_status,
    )


def build_breakeven_curve(
    inputs: ROIInputs,
    max_daily: int = 50000,
    steps: int = 11,
) -> list[dict[str, float | int]]:
    """Generate daily alert volume vs. annual net savings curve points."""
    if steps < 2:
        steps = 2
    points: list[dict[str, float | int]] = []
    for i in range(steps):
        vol = int(round((max_daily / (steps - 1)) * i))
        pt_inputs = ROIInputs(**{**asdict(inputs), "daily_alerts": vol})
        res = calculate_roi(pt_inputs)
        points.append(
            {
                "Daily Alerts": vol,
                "Net Annual Savings": res.annual_net_savings,
                "Manual Annual Cost": res.annual_manual_cost,
                "AI-Assisted Annual Cost": res.annual_ai_total_cost,
            }
        )
    return points
