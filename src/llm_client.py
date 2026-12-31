"""Lightweight multi-provider LLM adapter for security alert triage.

Supports Anthropic Claude, OpenAI, and Google Gemini behind a single
``call_triage_llm(...)`` interface returning:
    ``(raw_json_text, input_tokens, output_tokens, latency_ms, stop_reason)``

All SDK imports are lazy so offline CI tests and the Streamlit dashboard run
without optional provider packages or API keys installed.
"""

from __future__ import annotations

import os
import random
import time
from typing import Any

DEFAULT_PROVIDER = "anthropic"
DEFAULT_MODEL = os.getenv("ANTHROPIC_MODEL", "claude-sonnet-5-6")
LOW_COST_MODEL = "claude-haiku-5-5"

PROVIDER_OPTIONS: dict[str, tuple[str, str]] = {
    "Anthropic — claude-sonnet-5-6 (Default)": ("anthropic", "claude-sonnet-5-6"),
    "Anthropic — claude-haiku-5-5 (Low-Cost)": ("anthropic", "claude-haiku-5-5"),
    "OpenAI — gpt-6.3-astra": ("openai", "gpt-6.3-astra"),
    "OpenAI — gpt-6.2-sol": ("openai", "gpt-6.2-sol"),
    "OpenAI — gpt-6.1-terra": ("openai", "gpt-6.1-terra"),
    "Google — gemini-helium": ("google-genai", "gemini-helium"),
    "Google — gemini-4-carbon": ("google-genai", "gemini-4-carbon"),
}

PROVIDER_ENV_KEYS: dict[str, str] = {
    "anthropic": "ANTHROPIC_API_KEY",
    "openai": "OPENAI_API_KEY",
    "google-genai": "GEMINI_API_KEY",
}

# Standard USD per 1M tokens (input, output) for cost tracking in live eval runs.
# Note: gpt-6.2-cyber requires separate OpenAI Daybreak approval and is excluded.
MODEL_PRICING_PER_MTOK: dict[str, tuple[float, float]] = {
    "claude-sonnet-5-6": (3.00, 15.00),
    "claude-haiku-5-5": (0.80, 4.00),
    "gpt-6.3-astra": (8.00, 40.00),
    "gpt-6.2-sol": (2.00, 10.00),
    "gpt-6.1-terra": (1.00, 5.00),
    "gemini-helium": (1.25, 5.00),
    "gemini-4-carbon": (2.00, 8.00),
}

MODEL_CACHED_INPUT_PRICING_PER_MTOK: dict[str, float] = {
    "gpt-6.3-astra": 0.40,
}

_PROVIDER_ALIASES: dict[str, str] = {
    "anthropic": "anthropic",
    "openai": "openai",
    "google-genai": "google-genai",
    "google": "google-genai",
    "gemini": "google-genai",
}


def normalize_provider(provider: str) -> str:
    """Normalize provider aliases to canonical names."""
    key = provider.strip().lower()
    if key not in _PROVIDER_ALIASES:
        supported = ", ".join(("anthropic", "openai", "google-genai"))
        raise ValueError(f"Unsupported LLM provider {provider!r}. Choose from: {supported}.")
    return _PROVIDER_ALIASES[key]


def is_server_key_fallback_disabled() -> bool:
    """Return True when public hosting disables fallback to host env API keys."""
    return os.getenv("DISABLE_SERVER_API_KEY_FALLBACK", "false").strip().lower() in (
        "1",
        "true",
        "yes",
    )


def get_env_api_key(provider: str) -> str:
    """Return server-side env API key for the given provider, unless disabled."""
    if is_server_key_fallback_disabled():
        return ""
    canonical = normalize_provider(provider)
    primary = os.getenv(PROVIDER_ENV_KEYS[canonical], "")
    if primary:
        return primary
    if canonical == "google-genai":
        return os.getenv("GOOGLE_API_KEY", "")
    return ""


def estimate_cost_usd(
    model: str,
    input_tokens: int,
    output_tokens: int,
    cached_input_tokens: int = 0,
) -> float:
    """Estimate live API call cost in USD from token usage."""
    in_rate, out_rate = MODEL_PRICING_PER_MTOK.get(model, (3.00, 15.00))
    cached_rate = MODEL_CACHED_INPUT_PRICING_PER_MTOK.get(model, in_rate)
    billable_cached = max(0, min(cached_input_tokens, input_tokens))
    billable_input = max(0, input_tokens - billable_cached)
    return round(
        (billable_input * in_rate + billable_cached * cached_rate + output_tokens * out_rate)
        / 1_000_000.0,
        6,
    )


DEFAULT_TIMEOUT_SECONDS = float(os.getenv("LLM_TIMEOUT_SECONDS", "30"))
DEFAULT_MAX_RETRIES = int(os.getenv("LLM_MAX_RETRIES", "3"))


class LLMCallError(RuntimeError):
    """Raised when an LLM provider call fails after applicable retries."""

    def __init__(self, message: str, *, retry_count: int = 0, is_transient: bool = False) -> None:
        super().__init__(message)
        self.retry_count = retry_count
        self.is_transient = is_transient


def _is_transient_error(exc: Exception) -> bool:
    """Return True only for retryable transient errors (429, timeouts, 5xx, connection)."""
    # Explicit HTTP status code attribute used by Anthropic, OpenAI, and Google SDKs
    status = getattr(exc, "status_code", None)
    if status is None:
        resp = getattr(exc, "response", None)
        status = getattr(resp, "status_code", None)
    if isinstance(status, int):
        if status in (400, 401, 403, 404, 422):
            return False
        if status == 429 or status >= 500:
            return True

    if isinstance(exc, (TimeoutError, ConnectionError)):
        return True

    cls_name = type(exc).__name__.lower()
    msg = str(exc).lower()
    non_transient_markers = (
        "400",
        "401",
        "403",
        "404",
        "bad request",
        "unauthorized",
        "authentication",
        "invalid_api_key",
        "invalid api key",
        "permission denied",
        "refusal",
    )
    if any(m in cls_name or m in msg for m in non_transient_markers):
        return False

    transient_markers = (
        "429",
        "rate limit",
        "ratelimit",
        "timeout",
        "timed out",
        "overloaded",
        "500",
        "502",
        "503",
        "504",
        "service unavailable",
        "internal server error",
        "connection reset",
        "apiconnectionerror",
        "resource_exhausted",
    )
    return any(m in cls_name or m in msg for m in transient_markers)


def _invoke_provider_once(
    canonical: str,
    model_id: str,
    api_key: str,
    system_prompt: str,
    user_payload: str,
    *,
    client: Any,
    max_tokens: int,
    timeout_seconds: float,
) -> tuple[str, int, int, str | None]:
    """Execute a single provider call and return (raw_text, in_tok, out_tok, stop_reason)."""
    if canonical == "anthropic":
        if client is None:
            import anthropic  # Lazy import

            client = anthropic.Anthropic(api_key=api_key, timeout=timeout_seconds, max_retries=0)

        effort = os.getenv("ANTHROPIC_EFFORT", "medium").strip().lower()
        if effort not in ("low", "medium", "high"):
            effort = "medium"

        # Sonnet 5.6: adaptive thinking + explicit effort; NEVER pass temperature/top_p/top_k.
        response = client.messages.create(
            model=model_id,
            max_tokens=max_tokens,
            thinking={"type": "adaptive"},
            output_config={"effort": effort},
            system=system_prompt,
            messages=[{"role": "user", "content": user_payload}],
        )

        usage = getattr(response, "usage", None)
        input_tokens = int(getattr(usage, "input_tokens", 0) or 0)
        output_tokens = int(getattr(usage, "output_tokens", 0) or 0)
        stop_reason = getattr(response, "stop_reason", None)
        raw_text = "".join(
            block.text
            for block in (getattr(response, "content", None) or [])
            if getattr(block, "type", None) == "text"
        ).strip()
        return raw_text, input_tokens, output_tokens, stop_reason

    if canonical == "openai":
        if client is None:
            import openai  # Lazy import

            client = openai.OpenAI(api_key=api_key, timeout=timeout_seconds, max_retries=0)

        response = client.chat.completions.create(
            model=model_id,
            response_format={"type": "json_object"},
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_payload},
            ],
        )

        usage = getattr(response, "usage", None)
        input_tokens = int(getattr(usage, "prompt_tokens", 0) or 0)
        output_tokens = int(getattr(usage, "completion_tokens", 0) or 0)
        choices = getattr(response, "choices", None) or []
        if choices:
            choice = choices[0]
            stop_reason = getattr(choice, "finish_reason", None)
            msg = getattr(choice, "message", None)
            raw_text = (getattr(msg, "content", "") or "").strip()
        else:
            stop_reason = None
            raw_text = ""
        return raw_text, input_tokens, output_tokens, stop_reason

    # canonical == "google-genai"
    if client is None:
        from google import genai  # Lazy import

        client = genai.Client(api_key=api_key)

    config: Any
    try:
        from google.genai import types as genai_types

        config = genai_types.GenerateContentConfig(
            system_instruction=system_prompt,
            response_mime_type="application/json",
        )
    except Exception:
        config = {
            "system_instruction": system_prompt,
            "response_mime_type": "application/json",
        }

    response = client.models.generate_content(
        model=model_id,
        contents=user_payload,
        config=config,
    )

    usage = getattr(response, "usage_metadata", None)
    input_tokens = int(getattr(usage, "prompt_token_count", 0) or 0)
    output_tokens = int(getattr(usage, "candidates_token_count", 0) or 0)
    candidates = getattr(response, "candidates", None) or []
    stop_reason = None
    if candidates:
        raw_fr = getattr(candidates[0], "finish_reason", None)
        stop_reason = str(raw_fr) if raw_fr is not None else None
    raw_text = (getattr(response, "text", "") or "").strip()
    return raw_text, input_tokens, output_tokens, stop_reason


def call_triage_llm(
    provider: str,
    model_id: str,
    api_key: str,
    system_prompt: str,
    user_payload: str,
    *,
    client: Any = None,
    max_tokens: int = 2048,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    max_retries: int = DEFAULT_MAX_RETRIES,
    backoff_base_seconds: float = 0.25,
) -> tuple[str, int, int, float, str | None, int]:
    """Invoke Anthropic, OpenAI, or Google Gemini with timeout & exponential backoff retries.

    Retries transient errors (429, timeouts, 5xx) up to ``max_retries`` times.
    Non-transient errors (400, 401, auth failures) fail immediately without retrying.

    Returns:
        ``(raw_json_text, input_tokens, output_tokens, latency_ms, stop_reason, retry_count)``
    """
    canonical = normalize_provider(provider)
    if client is None and not (api_key or "").strip():
        env_name = PROVIDER_ENV_KEYS[canonical]
        raise ValueError(f"{env_name} is required for live calls using provider={canonical!r}.")

    retries_allowed = max(0, int(max_retries))
    t0 = time.perf_counter()
    last_exc: Exception | None = None

    for attempt in range(retries_allowed + 1):
        try:
            raw_text, in_tok, out_tok, stop_reason = _invoke_provider_once(
                canonical,
                model_id,
                api_key,
                system_prompt,
                user_payload,
                client=client,
                max_tokens=max_tokens,
                timeout_seconds=timeout_seconds,
            )
            latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            return raw_text, in_tok, out_tok, latency_ms, stop_reason, attempt
        except Exception as exc:
            last_exc = exc
            transient = _is_transient_error(exc)
            if not transient or attempt >= retries_allowed:
                raise LLMCallError(
                    f"{canonical} call failed ({type(exc).__name__}): {exc}",
                    retry_count=attempt,
                    is_transient=transient,
                ) from exc
            delay = backoff_base_seconds * (2 ** attempt) + random.uniform(
                0.0, max(0.0, backoff_base_seconds * 0.5)
            )
            if delay > 0:
                time.sleep(delay)

    raise LLMCallError(
        f"{canonical} call failed after retries: {last_exc}",
        retry_count=retries_allowed,
        is_transient=True,
    )
