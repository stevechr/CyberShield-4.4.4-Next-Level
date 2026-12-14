"""Provider catalogue and safe configuration for optional AI backends.

All credentials are read from server-side environment variables. The browser never
submits provider URLs, model names, or API keys, preventing user-controlled SSRF.
"""
from __future__ import annotations
import os
from urllib.parse import urlparse

PROVIDERS = {
    "ollama": {"label": "Ollama (local)", "base_url": "http://127.0.0.1:11434/v1", "kind": "local", "free": True, "description": "Run open-weight models locally; no per-request API fee."},
    "lm_studio": {"label": "LM Studio (local)", "base_url": "http://127.0.0.1:1234/v1", "kind": "local", "free": True, "description": "Local model server with an OpenAI-compatible API."},
    "llama_cpp": {"label": "llama.cpp server (local)", "base_url": "http://127.0.0.1:8080/v1", "kind": "local", "free": True, "description": "Self-hosted inference for supported GGUF models."},
    "vllm": {"label": "vLLM (self-hosted)", "base_url": "http://127.0.0.1:8000/v1", "kind": "local", "free": True, "description": "Self-hosted high-throughput inference; requires suitable hardware."},
    "localai": {"label": "LocalAI (local)", "base_url": "http://127.0.0.1:8080/v1", "kind": "local", "free": True, "description": "Self-hosted OpenAI-compatible model server."},
    "gemini": {"label": "Google Gemini API", "base_url": "https://generativelanguage.googleapis.com/v1beta/openai", "kind": "hosted", "free": True, "description": "Google AI Studio may offer a free quota; limits and eligibility vary."},
    "groq": {"label": "Groq API", "base_url": "https://api.groq.com/openai/v1", "kind": "hosted", "free": True, "description": "Developer free tier may be available subject to rate limits."},
    "openrouter": {"label": "OpenRouter", "base_url": "https://openrouter.ai/api/v1", "kind": "hosted", "free": True, "description": "Offers selected free model routes; availability and limits change."},
    "openai": {"label": "OpenAI API", "base_url": "https://api.openai.com/v1", "kind": "hosted", "free": False, "description": "Optional paid provider; usage is billed by the provider."},
    "custom": {"label": "Custom OpenAI-compatible endpoint", "base_url": "", "kind": "custom", "free": None, "description": "Any trusted endpoint implementing chat completions."},
}


def _bounded_int(name: str, default: int, low: int, high: int) -> int:
    """Read a bounded integer budget from the environment, never trusting it raw."""
    try:
        value = int(os.getenv(name, str(default)))
    except (TypeError, ValueError):
        value = default
    return max(low, min(high, value))


def provider_catalog() -> list[dict]:
    configured = os.getenv("CYBERSHIELD_AI_PROVIDER", "").strip().lower()
    return [{"id": key, **{k: v for k, v in meta.items() if k != "base_url"},
             "configured": key == configured and bool(os.getenv("CYBERSHIELD_AI_MODEL", "").strip())}
            for key, meta in PROVIDERS.items()]


def get_provider_config():
    provider = os.getenv("CYBERSHIELD_AI_PROVIDER", "custom").strip().lower()
    meta = PROVIDERS.get(provider)
    if not meta:
        return None
    base = os.getenv("CYBERSHIELD_AI_BASE_URL", "").strip().rstrip("/") or meta["base_url"]
    model = os.getenv("CYBERSHIELD_AI_MODEL", "").strip()
    key = os.getenv("CYBERSHIELD_AI_API_KEY", "").strip()
    if not base or not model:
        return None
    parsed = urlparse(base)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc or parsed.username or parsed.password:
        return None
    # Local endpoints are deliberately single-worker to avoid exhausting local RAM/VRAM.
    try:
        timeout = min(60.0, max(3.0, float(os.getenv("CYBERSHIELD_AI_TIMEOUT", "25"))))
    except ValueError:
        timeout = 25.0
    return {"provider": provider, "label": meta["label"], "base_url": base,
            "model": model, "api_key": key, "timeout": timeout,
            "local": meta["kind"] == "local", "multi_agent": os.getenv("CYBERSHIELD_AI_AGENT_MODE", "multi").lower() != "single",
            # Hard per-assessment budgets: model calls, total tokens and prompt size.
            "max_calls": _bounded_int("CYBERSHIELD_AI_MAX_CALLS", 3, 1, 8),
            "max_tokens": _bounded_int("CYBERSHIELD_AI_MAX_TOKENS", 60000, 1000, 500000),
            "max_prompt_chars": _bounded_int("CYBERSHIELD_AI_MAX_PROMPT_CHARS", 24000, 2000, 200000)}
