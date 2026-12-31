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
import re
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

    def __init__(
        self,
        message: str,
        *,
        retry_count: int = 0,
        is_transient: bool = False,
        latency_ms: float = 0.0,
        safe_message: str | None = None,
    ) -> None:
        super().__init__(message)
        self.retry_count = retry_count
        self.is_transient = is_transient
        self.latency_ms = latency_ms
        self.safe_message = safe_message or message


_SENSITIVE_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    # API keys (Anthropic, OpenAI, Google, generic sk- tokens)
    (re.compile(r"\bsk-(?:ant|proj|live|test)?[-_A-Za-z0-9]{6,}\b"), "[REDACTED_KEY]"),
    (re.compile(r"\bAIza[0-9A-Za-z\-_]{10,}\b"), "[REDACTED_KEY]"),
    # Authorization / Bearer tokens
    (re.compile(r"(?i)\bBearer\s+[A-Za-z0-9\-._~+/]+=*"), "Bearer [REDACTED]"),
    # Sensitive HTTP headers
    (
        re.compile(
            r"(?im)\b(authorization|x-api-key|x-goog-api-key|api-key|cookie|set-cookie)\s*:\s*[^\r\n,;]+"
        ),
        r"\1: [REDACTED]",
    ),
    # URLs containing query strings (e.g., ?key=...&token=...)
    (re.compile(r"https?://[^\s'\"<>?]+\?[^\s'\"<>]+"), "[REDACTED_URL]"),
    # Python tracebacks
    (re.compile(r"(?is)traceback\s*\(most recent call last\).*"), "[REDACTED_TRACEBACK]"),
)


def redact_sensitive_text(text: str, *, max_len: int = 160) -> str:
    """Redact API keys, Bearer tokens, headers, query-string URLs, and tracebacks."""
    cleaned = str(text or "")
    for pattern, repl in _SENSITIVE_PATTERNS:
        cleaned = pattern.sub(repl, cleaned)
    # Collapse whitespace/newlines to a single safe line
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    if len(cleaned) > max_len:
        cleaned = cleaned[: max(0, max_len - 3)].rstrip() + "..."
    return cleaned


def _extract_http_status(exc: Exception) -> int | None:
    """Extract only structured numeric HTTP status codes (never parse raw str(exc))."""
    status = getattr(exc, "status_code", None)
    if status is None:
        resp = getattr(exc, "response", None)
        status = getattr(resp, "status_code", None)
    if isinstance(status, int) and not isinstance(status, bool) and 100 <= status <= 599:
        return status
    return None


def sanitise_error_message(exc: Exception, *, max_len: int = 160) -> str:
    """Strict allowlist error categoriser — NEVER interpolates raw ``str(exc)``."""
    if isinstance(exc, LLMCallError):
        return redact_sensitive_text(exc.safe_message, max_len=max_len)

    status = _extract_http_status(exc)
    cls_name = type(exc).__name__
    cls_low = cls_name.lower()

    if isinstance(exc, TimeoutError) or cls_name == "APITimeoutError" or "apitimeouterror" in cls_low:
        cat = "APITimeoutError" if "api" in cls_low else "TimeoutError"
        out = f"{cat} (HTTP {status})" if status is not None else cat
    elif isinstance(exc, ConnectionError) or cls_name in ("APIConnectionError", "ConnectionError"):
        out = f"ConnectionError (HTTP {status})" if status is not None else "ConnectionError"
    elif cls_name == "ValidationError":
        out = "ValidationError"
    elif cls_name == "RateLimitError" or status == 429:
        out = f"RateLimitError (HTTP {status or 429})"
    elif cls_name == "AuthenticationError" or status == 401:
        out = f"AuthenticationError (HTTP {status or 401})"
    elif cls_name == "PermissionDeniedError" or status == 403:
        out = f"PermissionDeniedError (HTTP {status or 403})"
    elif cls_name == "BadRequestError" or status == 400:
        out = f"BadRequestError (HTTP {status or 400})"
    elif cls_name == "NotFoundError" or status == 404:
        out = f"NotFoundError (HTTP {status or 404})"
    elif cls_name == "UnprocessableEntityError" or status == 422:
        out = f"UnprocessableEntityError (HTTP {status or 422})"
    elif cls_name == "APIStatusError" or (status is not None and status >= 500):
        out = f"APIStatusError (HTTP {status})" if status is not None else "APIStatusError"
    else:
        # Strict allowlist: unknown exceptions never expose str(exc)
        safe_cls = re.sub(r"[^A-Za-z0-9_]", "", cls_name)[:64] or "UnknownError"
        out = f"UnexpectedProviderError ({safe_cls})"

    return out[:max_len]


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


def _openai_triage_format() -> dict[str, Any]:
    """Return strict OpenAI JSON Schema response_format matching TriageDecision LLM fields.

    Excludes runtime metadata fields (latency_ms, input_tokens, output_tokens, cost_usd,
    model_id, mode, assessment_status) attached post-inference by TriageAgent.
    """
    from src.schemas import Severity, TriageAction

    properties: dict[str, Any] = {
        "alert_id": {"type": "string"},
        "severity": {"type": "string", "enum": [s.value for s in Severity]},
        "is_true_positive": {"type": "boolean"},
        "is_certin_reportable": {"type": "boolean"},
        "reporting_deadline_hours": {"type": ["integer", "null"]},
        "impacted_frameworks": {"type": "array", "items": {"type": "string"}},
        "recommended_action": {"type": "string", "enum": [a.value for a in TriageAction]},
        "summary": {"type": "string"},
        "escalation_notes": {"type": "string"},
        "what_manual_triage_missed": {"type": "string"},
        "injection_detected": {"type": "boolean"},
        "deterministic_flags": {"type": "array", "items": {"type": "string"}},
        "confidence": {"type": "number", "minimum": 0, "maximum": 1},
    }
    return {
        "type": "json_schema",
        "json_schema": {
            "name": "triage_decision",
            "strict": True,
            "schema": {
                "type": "object",
                "additionalProperties": False,
                "properties": properties,
                "required": list(properties.keys()),
            },
        },
    }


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
            response_format=_openai_triage_format(),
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
    timeout_ms = max(1, int(round(timeout_seconds * 1000)))
    try:
        from google.genai import types as genai_types

        http_opts: Any = genai_types.HttpOptions(timeout=timeout_ms)
        config: Any = genai_types.GenerateContentConfig(
            system_instruction=system_prompt,
            response_mime_type="application/json",
            http_options=http_opts,
        )
    except Exception:
        http_opts = {"timeout": timeout_ms}
        config = {
            "system_instruction": system_prompt,
            "response_mime_type": "application/json",
            "http_options": http_opts,
        }

    if client is None:
        from google import genai  # Lazy import

        client = genai.Client(api_key=api_key, http_options=http_opts)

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
    elapsed_ms = 0.0

    try:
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
                elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                return raw_text, in_tok, out_tok, elapsed_ms, stop_reason, attempt
            except Exception as exc:
                last_exc = exc
                transient = _is_transient_error(exc)
                if not transient or attempt >= retries_allowed:
                    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                    safe_msg = sanitise_error_message(exc)
                    raise LLMCallError(
                        f"{canonical} call failed: {safe_msg}",
                        retry_count=attempt,
                        is_transient=transient,
                        latency_ms=elapsed_ms,
                        safe_message=safe_msg,
                    ) from None
                delay = backoff_base_seconds * (2 ** attempt) + random.uniform(
                    0.0, max(0.0, backoff_base_seconds * 0.5)
                )
                if delay > 0:
                    time.sleep(delay)
    finally:
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    safe_last = sanitise_error_message(last_exc) if last_exc is not None else "UnexpectedProviderError (UnknownError)"
    raise LLMCallError(
        f"{canonical} call failed after retries: {safe_last}",
        retry_count=retries_allowed,
        is_transient=True,
        latency_ms=elapsed_ms,
        safe_message=safe_last,
    )
