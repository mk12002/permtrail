"""Provider-agnostic chat client, standard library only.

Permtrail does not pick a vendor. You bring a key for whatever you already pay
for -- OpenAI/ChatGPT, Anthropic, Google Gemini, OpenRouter, Azure OpenAI, or
anything that speaks the OpenAI chat-completions protocol (a local Ollama or
LM Studio, a gateway, a self-hosted model) -- and Permtrail talks to it.

Design choices that matter:

* **No third-party dependency.** HTTP goes through :mod:`urllib.request` from
  the standard library, so adding AI never widens Permtrail's supply chain.
* **Nothing is hardcoded to one vendor.** The provider, model, endpoint and the
  environment variable that holds the key are all chosen by the user, by flag or
  by environment variable. There is no default provider and no default key.
* **The key is never logged, never stored, never put in a URL we print.** Gemini
  requires the key as a query parameter; we keep it out of every message.

This module is import-isolated: only :mod:`permtrail.ai` and the ``explain``
command touch it, and it is the only place in Permtrail that opens a socket.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

DEFAULT_TIMEOUT = 60
DEFAULT_MAX_TOKENS = 1200


class AIError(Exception):
    """Base class for every AI-layer failure."""


class AIConfigError(AIError):
    """The AI layer was asked to run without enough configuration (e.g. no key)."""


class AIRequestError(AIError):
    """The provider could not be reached, or answered with an error."""


@dataclass(frozen=True)
class ProviderSpec:
    """How to talk to one family of providers.

    ``env_keys`` are the environment variables consulted for the API key, in
    order, after the generic ``PERMTRAIL_AI_API_KEY``. ``default_base_url`` and
    ``default_model`` are only starting points; the user overrides either.
    """

    name: str
    default_base_url: str
    default_model: str
    env_keys: tuple[str, ...]
    needs_key: bool = True


#: The providers Permtrail knows how to speak to out of the box. ``openai``
#: doubles as the generic OpenAI-compatible transport: point ``--base-url`` at
#: any server that implements ``/chat/completions`` (Ollama, LM Studio, vLLM, a
#: gateway) and it works without a dedicated entry.
PROVIDERS: dict[str, ProviderSpec] = {
    "openai": ProviderSpec(
        "openai", "https://api.openai.com/v1", "gpt-4o-mini", ("OPENAI_API_KEY",)
    ),
    "anthropic": ProviderSpec(
        "anthropic", "https://api.anthropic.com", "claude-3-5-haiku-latest", ("ANTHROPIC_API_KEY",)
    ),
    "gemini": ProviderSpec(
        "gemini",
        "https://generativelanguage.googleapis.com",
        "gemini-2.0-flash",
        ("GEMINI_API_KEY", "GOOGLE_API_KEY"),
    ),
    "openrouter": ProviderSpec(
        "openrouter",
        "https://openrouter.ai/api/v1",
        "openai/gpt-4o-mini",
        ("OPENROUTER_API_KEY",),
    ),
    "azure": ProviderSpec(
        "azure",
        "",  # must be supplied: https://<resource>.openai.azure.com
        "",  # the Azure *deployment* name
        ("AZURE_OPENAI_API_KEY",),
    ),
}

#: Providers that use the OpenAI chat-completions request/response shape.
_OPENAI_FAMILY = frozenset({"openai", "openrouter", "azure"})


@dataclass(frozen=True)
class Settings:
    """A fully resolved, ready-to-use configuration for one call."""

    provider: str
    model: str
    base_url: str
    api_key: str
    key_source: str
    timeout: int = DEFAULT_TIMEOUT
    max_tokens: int = DEFAULT_MAX_TOKENS
    azure_api_version: str = "2024-10-21"

    @property
    def endpoint_host(self) -> str:
        """The host we will contact -- safe to print; never contains the key."""
        from urllib.parse import urlsplit

        return urlsplit(self.base_url).netloc or self.base_url


@dataclass(frozen=True)
class AIResponse:
    """What came back: the narrative text and a little provenance."""

    text: str
    provider: str
    model: str
    raw: Mapping[str, object] = field(default_factory=dict)


def _env(environ: Mapping[str, str], *names: str) -> tuple[str, str] | None:
    for name in names:
        value = environ.get(name, "").strip()
        if value:
            return value, name
    return None


def resolve_settings(
    *,
    provider: str | None = None,
    model: str | None = None,
    base_url: str | None = None,
    api_key: str | None = None,
    api_key_env: str | None = None,
    timeout: int | None = None,
    max_tokens: int | None = None,
    environ: Mapping[str, str] | None = None,
) -> Settings:
    """Combine flags and environment into one validated :class:`Settings`.

    Precedence, highest first: explicit argument, then ``PERMTRAIL_AI_*``, then
    the provider's native variable (``OPENAI_API_KEY`` and friends). Raises
    :class:`AIConfigError` with an actionable message when something required is
    missing -- it never guesses a key or silently falls back to a vendor.
    """
    environ = os.environ if environ is None else environ

    provider = (provider or environ.get("PERMTRAIL_AI_PROVIDER", "")).strip().lower()
    if not provider:
        raise AIConfigError(
            "no AI provider chosen. Pass --provider (openai, anthropic, gemini, openrouter, "
            "azure) or set PERMTRAIL_AI_PROVIDER. Permtrail has no default provider on purpose."
        )
    if provider not in PROVIDERS:
        known = ", ".join(sorted(PROVIDERS))
        raise AIConfigError(f"unknown AI provider {provider!r}. Known providers: {known}.")
    spec = PROVIDERS[provider]

    model = (model or environ.get("PERMTRAIL_AI_MODEL", "") or spec.default_model).strip()
    if not model:
        hint = (
            " For Azure, the model is your deployment name."
            if provider == "azure"
            else ""
        )
        raise AIConfigError(f"no model chosen for {provider}. Pass --model or PERMTRAIL_AI_MODEL.{hint}")

    base_url = (
        base_url or environ.get("PERMTRAIL_AI_BASE_URL", "") or spec.default_base_url
    ).strip().rstrip("/")
    if provider == "azure" and not base_url:
        azure_ep = _env(environ, "AZURE_OPENAI_ENDPOINT")
        base_url = (azure_ep[0].rstrip("/") if azure_ep else "")
    if not base_url:
        raise AIConfigError(
            f"no endpoint for {provider}. Pass --base-url or set PERMTRAIL_AI_BASE_URL"
            + (" / AZURE_OPENAI_ENDPOINT." if provider == "azure" else ".")
        )

    key = ""
    key_source = ""
    if spec.needs_key:
        if api_key:
            key, key_source = api_key, "--api-key"
        else:
            lookup_names: tuple[str, ...] = ()
            if api_key_env:
                lookup_names = (api_key_env,)
            else:
                lookup_names = ("PERMTRAIL_AI_API_KEY", *spec.env_keys)
            found = _env(environ, *lookup_names)
            if found:
                key, key_source = found
        if not key:
            tried = api_key_env or " / ".join(("PERMTRAIL_AI_API_KEY", *spec.env_keys))
            raise AIConfigError(
                f"no API key for {provider}. Set {tried}, or pass --api-key-env NAME to name the "
                "variable that holds it. Permtrail never ships or hardcodes a key."
            )

    return Settings(
        provider=provider,
        model=model,
        base_url=base_url,
        api_key=key,
        key_source=key_source,
        timeout=max(1, timeout if timeout is not None else DEFAULT_TIMEOUT),
        max_tokens=max(1, max_tokens if max_tokens is not None else DEFAULT_MAX_TOKENS),
    )


# --------------------------------------------------------------------------
# Request shaping -- one function per protocol family
# --------------------------------------------------------------------------


def _openai_request(s: Settings, system: str, user: str) -> tuple[str, dict[str, str], bytes]:
    if s.provider == "azure":
        url = f"{s.base_url}/openai/deployments/{s.model}/chat/completions?api-version={s.azure_api_version}"
        headers = {"api-key": s.api_key}
        body: dict[str, object] = {"max_tokens": s.max_tokens}
    else:
        url = f"{s.base_url}/chat/completions"
        headers = {"Authorization": f"Bearer {s.api_key}"}
        body = {"model": s.model, "max_tokens": s.max_tokens}
    body["messages"] = [
        {"role": "system", "content": system},
        {"role": "user", "content": user},
    ]
    headers["Content-Type"] = "application/json"
    return url, headers, json.dumps(body).encode("utf-8")


def _anthropic_request(s: Settings, system: str, user: str) -> tuple[str, dict[str, str], bytes]:
    url = f"{s.base_url}/v1/messages"
    headers = {
        "x-api-key": s.api_key,
        "anthropic-version": "2023-06-01",
        "Content-Type": "application/json",
    }
    body = {
        "model": s.model,
        "max_tokens": s.max_tokens,
        "system": system,
        "messages": [{"role": "user", "content": user}],
    }
    return url, headers, json.dumps(body).encode("utf-8")


def _gemini_request(s: Settings, system: str, user: str) -> tuple[str, dict[str, str], bytes]:
    # The key goes in a header, not the URL, so it never lands in a log line.
    url = f"{s.base_url}/v1beta/models/{s.model}:generateContent"
    headers = {"x-goog-api-key": s.api_key, "Content-Type": "application/json"}
    body = {
        "systemInstruction": {"parts": [{"text": system}]},
        "contents": [{"role": "user", "parts": [{"text": user}]}],
        "generationConfig": {"maxOutputTokens": s.max_tokens},
    }
    return url, headers, json.dumps(body).encode("utf-8")


def _extract_openai(payload: Mapping[str, object]) -> str:
    choices = payload.get("choices")
    if isinstance(choices, list) and choices:
        message = choices[0].get("message") if isinstance(choices[0], dict) else None
        if isinstance(message, dict):
            content = message.get("content")
            if isinstance(content, str):
                return content
            # Some gateways return content as a list of parts.
            if isinstance(content, list):
                return "".join(
                    part.get("text", "") for part in content if isinstance(part, dict)
                )
    raise AIRequestError("the provider returned no message content")


def _extract_anthropic(payload: Mapping[str, object]) -> str:
    blocks = payload.get("content")
    if isinstance(blocks, list):
        text = "".join(b.get("text", "") for b in blocks if isinstance(b, dict))
        if text:
            return text
    raise AIRequestError("the provider returned no message content")


def _extract_gemini(payload: Mapping[str, object]) -> str:
    candidates = payload.get("candidates")
    if isinstance(candidates, list) and candidates:
        content = candidates[0].get("content") if isinstance(candidates[0], dict) else None
        if isinstance(content, dict):
            parts = content.get("parts")
            if isinstance(parts, list):
                text = "".join(p.get("text", "") for p in parts if isinstance(p, dict))
                if text:
                    return text
    raise AIRequestError("the provider returned no message content")


def _shape(settings: Settings) -> tuple[object, object]:
    if settings.provider == "anthropic":
        return _anthropic_request, _extract_anthropic
    if settings.provider == "gemini":
        return _gemini_request, _extract_gemini
    if settings.provider in _OPENAI_FAMILY:
        return _openai_request, _extract_openai
    raise AIConfigError(f"no transport for provider {settings.provider!r}")  # pragma: no cover


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect would carry the key to another address."""

    def redirect_request(self, *_args: Any, **_kwargs: Any) -> None:
        return None


_open = urllib.request.build_opener(_NoRedirect).open


def complete(
    settings: Settings,
    system: str,
    user: str,
    *,
    opener: object | None = None,
) -> AIResponse:
    """Make one chat call and return the text.

    ``opener`` is an injection seam for tests: a callable taking
    (:class:`urllib.request.Request`, ``timeout``) and returning an object with a
    ``read()`` method. In production it defaults to ``urlopen`` without redirects,
    the only socket Permtrail ever opens.
    """
    build, extract = _shape(settings)
    url, headers, data = build(settings, system, user)  # type: ignore[operator]

    request = urllib.request.Request(url, data=data, headers=headers, method="POST")
    do_open = opener if opener is not None else _open
    try:
        with do_open(request, timeout=settings.timeout) as response:  # type: ignore[operator]
            charset = "utf-8"
            raw = response.read()
    except urllib.error.HTTPError as exc:  # pragma: no cover - network shape
        detail = _error_detail(exc)
        raise AIRequestError(
            f"{settings.provider} returned HTTP {exc.code} from {settings.endpoint_host}: {detail}"
        ) from exc
    except urllib.error.URLError as exc:  # pragma: no cover - network shape
        raise AIRequestError(
            f"could not reach {settings.endpoint_host}: {exc.reason}"
        ) from exc

    try:
        payload = json.loads(raw.decode(charset))
    except (ValueError, UnicodeDecodeError) as exc:
        raise AIRequestError(f"{settings.provider} returned a response that was not JSON") from exc
    if not isinstance(payload, dict):
        raise AIRequestError(f"{settings.provider} returned an unexpected response shape")

    text = extract(payload).strip()  # type: ignore[operator]
    return AIResponse(text=text, provider=settings.provider, model=settings.model, raw=payload)


def _error_detail(exc: urllib.error.HTTPError) -> str:  # pragma: no cover - network shape
    try:
        body = exc.read().decode("utf-8", "replace")
    except Exception:
        return exc.reason or "unknown error"
    try:
        parsed = json.loads(body)
        if isinstance(parsed, dict):
            err = parsed.get("error")
            if isinstance(err, dict) and isinstance(err.get("message"), str):
                return err["message"]
            if isinstance(err, str):
                return err
            if isinstance(parsed.get("message"), str):
                return parsed["message"]
    except ValueError:
        pass
    return body[:300] or (exc.reason or "unknown error")
