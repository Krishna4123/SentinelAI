"""LLM provider abstractions with local-first defaults and explicit egress consent."""

import json
import os
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from typing import Any, Protocol, runtime_checkable

from sentinelai.ai.context import redact_secrets

__all__ = [
    "EgressConsentError",
    "LLMProvider",
    "LocalOllamaProvider",
    "NullProvider",
    "OpenAICompatibleLocalProvider",
    "ProviderError",
    "RemoteLLMProvider",
]

_LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})


class ProviderError(RuntimeError):
    """Raised when an LLM provider is unavailable, misconfigured, or fails."""


class EgressConsentError(ProviderError):
    """Raised when a remote provider is invoked without explicit egress consent."""


@runtime_checkable
class LLMProvider(Protocol):
    """Minimal protocol implemented by local and opt-in remote LLM providers."""

    @property
    def provider_id(self) -> str: ...

    @property
    def is_local(self) -> bool: ...

    def is_available(self) -> bool: ...

    def generate_json(
        self, system_prompt: str, user_prompt: str, schema_hint: str
    ) -> str: ...


def _scrub_secret(text: str, secret: str | None) -> str:
    """Scrub an explicit secret value and known token patterns from error text."""
    cleaned = redact_secrets(text)
    if secret:
        cleaned = cleaned.replace(secret, "[REDACTED]")
    return cleaned


def _http_json_request(
    url: str,
    *,
    method: str = "GET",
    payload: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    timeout_secs: float = 15.0,
    secret_to_scrub: str | None = None,
) -> dict[str, Any]:
    """Perform a stdlib HTTP JSON request and wrap errors safely."""
    body: bytes | None = None
    req_headers = {"Accept": "application/json"}
    if headers:
        req_headers.update(headers)
    if payload is not None:
        body = json.dumps(payload).encode("utf-8")
        req_headers.setdefault("Content-Type", "application/json")

    req = urllib.request.Request(url, data=body, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout_secs) as resp:
            raw = resp.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        detail = _scrub_secret(str(exc.reason), secret_to_scrub)
        raise ProviderError(f"HTTP {exc.code} from LLM endpoint: {detail}") from None
    except (urllib.error.URLError, TimeoutError, OSError, UnicodeDecodeError) as exc:
        detail = _scrub_secret(str(exc), secret_to_scrub)
        raise ProviderError(f"LLM endpoint connection failed: {detail}") from None

    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ProviderError(f"LLM endpoint returned invalid JSON: {exc}") from exc

    if not isinstance(parsed, dict):
        raise ProviderError(
            f"LLM endpoint returned {type(parsed).__name__}, expected JSON object"
        )
    return parsed


class NullProvider:
    """Offline placeholder provider used when no LLM runtime is configured."""

    @property
    def provider_id(self) -> str:
        return "null"

    @property
    def is_local(self) -> bool:
        return True

    def is_available(self) -> bool:
        return False

    def generate_json(
        self, system_prompt: str, user_prompt: str, schema_hint: str
    ) -> str:
        raise ProviderError("No LLM provider is configured or running.")


class LocalOllamaProvider:
    """Local Ollama adapter sized for 16 GB RAM / 4 GB VRAM (default `qwen2.5:3b`)."""

    def __init__(
        self,
        *,
        base_url: str = "http://127.0.0.1:11434",
        model: str = "qwen2.5:3b",
        timeout_secs: float = 20.0,
        options: dict[str, Any] | None = None,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._model = model
        self._timeout_secs = timeout_secs
        self._options = dict(options) if options is not None else {"temperature": 0.0}

    @property
    def provider_id(self) -> str:
        return f"ollama:{self._model}"

    @property
    def is_local(self) -> bool:
        return True

    def is_available(self) -> bool:
        try:
            _http_json_request(
                f"{self._base_url}/api/tags",
                method="GET",
                timeout_secs=min(self._timeout_secs, 2.0),
            )
        except ProviderError:
            return False
        return True

    def generate_json(
        self, system_prompt: str, user_prompt: str, schema_hint: str
    ) -> str:
        full_system = f"{system_prompt}\n\nRequired JSON schema:\n{schema_hint}"
        data = _http_json_request(
            f"{self._base_url}/api/chat",
            method="POST",
            payload={
                "model": self._model,
                "stream": False,
                "format": "json",
                "options": self._options,
                "messages": [
                    {"role": "system", "content": full_system},
                    {"role": "user", "content": user_prompt},
                ],
            },
            timeout_secs=self._timeout_secs,
        )
        message = data.get("message")
        if not isinstance(message, dict) or not isinstance(message.get("content"), str):
            raise ProviderError("Ollama response missing message.content string.")
        return str(message["content"])


class OpenAICompatibleLocalProvider:
    """Adapter for local OpenAI-compatible servers (e.g. `llama-server` on 127.0.0.1)."""

    def __init__(
        self,
        *,
        base_url: str = "http://127.0.0.1:8080/v1",
        model: str = "local-model",
        timeout_secs: float = 20.0,
    ) -> None:
        parsed = urllib.parse.urlparse(base_url)
        host = (parsed.hostname or "").lower()
        if parsed.scheme not in {"http", "https"} or host not in _LOOPBACK_HOSTS:
            raise ValueError(
                "OpenAICompatibleLocalProvider requires a loopback URL "
                f"(127.0.0.1/localhost/::1), got {base_url!r}"
            )
        self._base_url = base_url.rstrip("/")
        self._model = model
        self._timeout_secs = timeout_secs

    @property
    def provider_id(self) -> str:
        return f"openai-local:{self._model}"

    @property
    def is_local(self) -> bool:
        return True

    def is_available(self) -> bool:
        try:
            _http_json_request(
                f"{self._base_url}/models",
                method="GET",
                timeout_secs=min(self._timeout_secs, 2.0),
            )
        except ProviderError:
            return False
        return True

    def generate_json(
        self, system_prompt: str, user_prompt: str, schema_hint: str
    ) -> str:
        full_system = f"{system_prompt}\n\nRequired JSON schema:\n{schema_hint}"
        data = _http_json_request(
            f"{self._base_url}/chat/completions",
            method="POST",
            payload={
                "model": self._model,
                "temperature": 0.0,
                "response_format": {"type": "json_object"},
                "messages": [
                    {"role": "system", "content": full_system},
                    {"role": "user", "content": user_prompt},
                ],
            },
            timeout_secs=self._timeout_secs,
        )
        choices = data.get("choices")
        if not isinstance(choices, list) or not choices:
            raise ProviderError("Local OpenAI-compatible response missing choices.")
        first = choices[0]
        if not isinstance(first, dict):
            raise ProviderError(
                "Local OpenAI-compatible choice entry is not an object."
            )
        message = first.get("message")
        if not isinstance(message, dict) or not isinstance(message.get("content"), str):
            raise ProviderError(
                "Local OpenAI-compatible choice missing message.content."
            )
        return str(message["content"])


class RemoteLLMProvider:
    """Opt-in remote OpenAI-compatible provider gated by explicit egress consent."""

    def __init__(
        self,
        *,
        endpoint_url: str,
        model: str,
        api_key_env: str = "SENTINELAI_REMOTE_API_KEY",
        secret_getter: Callable[[], str | None] | None = None,
        egress_consent_granted: bool = False,
        consent_callback: Callable[[str, str], bool] | None = None,
        timeout_secs: float = 20.0,
    ) -> None:
        parsed = urllib.parse.urlparse(endpoint_url)
        if parsed.scheme != "https":
            raise ValueError(
                f"RemoteLLMProvider requires an https:// endpoint, got {endpoint_url!r}"
            )
        self._endpoint_url = endpoint_url
        self._model = model
        self._api_key_env = api_key_env
        self._secret_getter = secret_getter
        self._egress_consent_granted = egress_consent_granted
        self._consent_callback = consent_callback
        self._timeout_secs = timeout_secs

    @property
    def provider_id(self) -> str:
        return f"remote:{self._model}"

    @property
    def is_local(self) -> bool:
        return False

    def _get_api_key(self) -> str:
        key = (
            self._secret_getter()
            if self._secret_getter is not None
            else os.environ.get(self._api_key_env)
        )
        if not key or not key.strip():
            raise ProviderError(
                f"Remote API key is not configured (env var {self._api_key_env!r})."
            )
        return key.strip()

    def _ensure_egress_consent(self, user_prompt: str) -> None:
        if self._egress_consent_granted:
            return
        if self._consent_callback is not None and self._consent_callback(
            self.provider_id, redact_secrets(user_prompt)
        ):
            return
        raise EgressConsentError(
            "Remote LLM egress blocked: explicit user consent is required before "
            "sending prompts or local context outside this device."
        )

    def is_available(self) -> bool:
        if not self._egress_consent_granted and self._consent_callback is None:
            return False
        try:
            self._get_api_key()
        except ProviderError:
            return False
        return True

    def generate_json(
        self, system_prompt: str, user_prompt: str, schema_hint: str
    ) -> str:
        self._ensure_egress_consent(user_prompt)
        api_key = self._get_api_key()
        full_system = f"{system_prompt}\n\nRequired JSON schema:\n{schema_hint}"
        data = _http_json_request(
            self._endpoint_url,
            method="POST",
            headers={"Authorization": f"Bearer {api_key}"},
            payload={
                "model": self._model,
                "temperature": 0.0,
                "response_format": {"type": "json_object"},
                "messages": [
                    {"role": "system", "content": full_system},
                    {"role": "user", "content": redact_secrets(user_prompt)},
                ],
            },
            timeout_secs=self._timeout_secs,
            secret_to_scrub=api_key,
        )
        choices = data.get("choices")
        if not isinstance(choices, list) or not choices:
            raise ProviderError("Remote LLM response missing choices.")
        first = choices[0]
        if not isinstance(first, dict):
            raise ProviderError("Remote LLM choice entry is not an object.")
        message = first.get("message")
        if not isinstance(message, dict) or not isinstance(message.get("content"), str):
            raise ProviderError("Remote LLM choice missing message.content.")
        return str(message["content"])
