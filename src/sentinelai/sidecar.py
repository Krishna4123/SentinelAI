"""Line-delimited JSON-RPC 2.0 stdio sidecar for the SentinelAI Tauri v2 desktop shell.

This module exposes Python-side AI intent/planning, news briefing, and voice
capabilities over ``sys.stdin`` / ``sys.stdout`` with zero open TCP ports.
All logging is directed exclusively to ``sys.stderr``. Proposed operations
returned by ``ai.interpret`` are strictly untrusted proposals and are NEVER
executed inside the sidecar; Rust ``SentinelEngine`` owns policy validation,
human approval, and execution.
"""

import json
import logging
import os
import sys
from collections.abc import Callable, Sequence
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from typing import Any, TextIO

from sentinelai.ai import (
    ConversationContext,
    IntentInterpretationError,
    IntentInterpreter,
    LLMProvider,
    LocalOllamaProvider,
    NullProvider,
    OpenAICompatibleLocalProvider,
    ProviderError,
    TaskPlanner,
    redact_secrets,
)
from sentinelai.info import (
    NEWS_CATEGORIES,
    BriefingPreferences,
    FeedValidationError,
    NewsBriefing,
    NewsBriefingService,
    NewsCache,
)
from sentinelai.voice import (
    MAX_RECORDING_DURATION_SECS,
    AudioCaptureError,
    FasterWhisperCpuBackend,
    ListeningState,
    MicDeviceInfo,
    MicPermissionError,
    NullSttBackend,
    PushToTalkRecorder,
    Pyttsx3TtsBackend,
    SttBackend,
    SttError,
    TtsBackend,
    TtsError,
    WakeWordFilter,
    list_input_devices,
)

__all__ = [
    "JSONRPC_INTERNAL_ERROR",
    "JSONRPC_INVALID_PARAMS",
    "JSONRPC_INVALID_REQUEST",
    "JSONRPC_METHOD_NOT_FOUND",
    "JSONRPC_PARSE_ERROR",
    "SidecarServer",
    "handle_request",
    "main",
    "serve_stdio",
]

JSONRPC_PARSE_ERROR = -32700
JSONRPC_INVALID_REQUEST = -32600
JSONRPC_METHOD_NOT_FOUND = -32601
JSONRPC_INVALID_PARAMS = -32602
JSONRPC_INTERNAL_ERROR = -32000

_LOGGER = logging.getLogger(__name__)


class _InvalidParamsError(ValueError):
    """Internal error mapped to JSON-RPC -32602 (Invalid params)."""


def _package_version() -> str:
    """Return the installed SentinelAI Python package version."""
    try:
        return version("sentinelai")
    except PackageNotFoundError:
        return "0.1.0"


def _error_response(
    request_id: Any,
    code: int,
    message: str,
) -> dict[str, Any]:
    """Build a JSON-RPC 2.0 error response with secret redaction."""
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "error": {
            "code": code,
            "message": redact_secrets(message),
        },
    }


def _success_response(request_id: Any, result: Any) -> dict[str, Any]:
    """Build a JSON-RPC 2.0 success response."""
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "result": result,
    }


def _require_optional_str(params: dict[str, Any], key: str) -> str | None:
    value = params.get(key)
    if value is not None and not isinstance(value, str):
        raise _InvalidParamsError(f"'{key}' must be a str or null.")
    return value


def _require_str(params: dict[str, Any], key: str) -> str:
    value = params.get(key)
    if not isinstance(value, str) or not value.strip():
        raise _InvalidParamsError(f"'{key}' must be a non-empty string.")
    return value


def _require_bool(params: dict[str, Any], key: str, default: bool) -> bool:
    if key not in params or params[key] is None:
        return default
    value = params[key]
    if not isinstance(value, bool):
        raise _InvalidParamsError(f"'{key}' must be a boolean.")
    return value


def _require_int(
    params: dict[str, Any],
    key: str,
    default: int,
    *,
    minimum: int = 1,
    maximum: int = 100,
) -> int:
    if key not in params or params[key] is None:
        return default
    value = params[key]
    if isinstance(value, bool) or not isinstance(value, int):
        raise _InvalidParamsError(f"'{key}' must be an integer.")
    if value < minimum or value > maximum:
        raise _InvalidParamsError(
            f"'{key}' must be between {minimum} and {maximum}, got {value}."
        )
    return value


def _require_optional_str_list(params: dict[str, Any], key: str) -> list[str] | None:
    if key not in params or params[key] is None:
        return None
    value = params[key]
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise _InvalidParamsError(f"'{key}' must be a list of strings or null.")
    return list(value)


def _build_provider(
    provider_name: str,
    *,
    model: str | None = None,
    base_url: str | None = None,
) -> LLMProvider:
    """Build a local-only or null LLM provider from RPC params."""
    normalized = provider_name.strip().lower()
    if normalized in {"none", "null", ""}:
        return NullProvider()
    if normalized == "ollama":
        kwargs: dict[str, Any] = {}
        if model:
            kwargs["model"] = model
        if base_url:
            kwargs["base_url"] = base_url
        return LocalOllamaProvider(**kwargs)
    if normalized == "openai_local":
        kwargs = {}
        if model:
            kwargs["model"] = model
        if base_url:
            kwargs["base_url"] = base_url
        try:
            return OpenAICompatibleLocalProvider(**kwargs)
        except ValueError as exc:
            raise _InvalidParamsError(str(exc)) from exc
    raise _InvalidParamsError(
        f"Unsupported provider {provider_name!r}; expected 'none', 'ollama', or 'openai_local'."
    )


def _serialize_briefing(briefing: NewsBriefing) -> dict[str, Any]:
    """Convert `NewsBriefing` into a JSON-serializable dictionary."""
    errors: list[str] = []
    for status in briefing.feed_statuses:
        if not status.ok:
            code = status.error_code or "FeedError"
            detail = status.error_message or "Feed fetch failed."
            errors.append(redact_secrets(f"[{status.source_name}] {code}: {detail}"))
    for warning in briefing.warnings:
        errors.append(redact_secrets(warning))

    return {
        "retrieved_facts": [item.to_dict() for item in briefing.retrieved_facts],
        "summary": {
            "text": briefing.summary.text,
            "highlights": list(briefing.summary.highlights),
            "summary_source": briefing.summary.summary_source,
            "is_ai_generated": briefing.summary.is_ai_generated,
        },
        "from_cache": briefing.from_cache,
        "stale": briefing.stale,
        "offline": briefing.offline,
        "generated_utc": briefing.generated_utc,
        "cached_at_utc": briefing.cached_at_utc,
        "errors": errors,
    }


def _resolve_whisper_model_dir(candidate_dir: Path) -> Path | None:
    """Resolve either a direct CTranslate2 model dir or a HF cache snapshot containing `model.bin`."""
    if not candidate_dir.exists() or not candidate_dir.is_dir():
        return None
    if (candidate_dir / "model.bin").is_file():
        return candidate_dir
    snapshots = sorted(
        candidate_dir.glob("models--*--faster-whisper-*/snapshots/*"),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    for snap in snapshots:
        if (snap / "model.bin").is_file():
            return snap
    return None


def _default_stt_backend() -> SttBackend:
    """Return a local CPU STT backend when configured or cached locally; never auto-download."""
    candidates: list[Path] = []
    env_path = os.environ.get("SENTINELAI_STT_MODEL_PATH", "").strip()
    if env_path:
        candidates.append(Path(env_path))
    local_app_data = os.environ.get("LOCALAPPDATA", "").strip()
    if local_app_data:
        models_root = Path(local_app_data) / "SentinelAI" / "models"
        candidates.extend(
            [
                models_root / "whisper-base.en",
                models_root / "whisper-tiny.en",
            ]
        )

    for raw_dir in candidates:
        resolved = _resolve_whisper_model_dir(raw_dir)
        if resolved is None:
            continue
        candidate = FasterWhisperCpuBackend(
            model_path=resolved,
            device="cpu",
            compute_type="int8",
            allow_download=False,
        )
        if candidate.is_available():
            return candidate
    return NullSttBackend()


class SidecarServer:
    """Stateful handler for SentinelAI's stdio JSON-RPC 2.0 sidecar."""

    def __init__(
        self,
        *,
        context: ConversationContext | None = None,
        tts_backend: TtsBackend | None = None,
        stt_backend: SttBackend | None = None,
        recorder_factory: Callable[..., PushToTalkRecorder] | None = None,
        device_lister: Callable[[], Sequence[MicDeviceInfo]] | None = None,
        news_cache: NewsCache | None = None,
        news_service_factory: Callable[
            [BriefingPreferences, LLMProvider], NewsBriefingService
        ]
        | None = None,
    ) -> None:
        self._context = context if context is not None else ConversationContext()
        self._tts: TtsBackend = (
            tts_backend if tts_backend is not None else Pyttsx3TtsBackend()
        )
        self._stt: SttBackend = (
            stt_backend if stt_backend is not None else _default_stt_backend()
        )
        self._recorder_factory = recorder_factory
        self._device_lister = (
            device_lister if device_lister is not None else list_input_devices
        )
        self._news_cache = news_cache
        self._news_service_factory = news_service_factory
        self._listening_state = ListeningState.IDLE
        self._mic_permission_granted = False
        self._active_recorder: PushToTalkRecorder | None = None
        self._active_wake_word_enabled = False

    def _handle_health_ping(self, params: dict[str, Any]) -> dict[str, Any]:
        del params
        return {
            "status": "ok",
            "version": _package_version(),
            "python_pid": os.getpid(),
        }

    def _handle_ai_interpret(self, params: dict[str, Any]) -> dict[str, Any]:
        prompt = _require_str(params, "prompt")
        provider_name = _require_optional_str(params, "provider") or "none"
        model = _require_optional_str(params, "model")
        base_url = _require_optional_str(params, "base_url")
        allowed_roots = _require_optional_str_list(params, "allowed_roots")

        provider = _build_provider(provider_name, model=model, base_url=base_url)
        interpreter = IntentInterpreter(provider=provider)
        planner = TaskPlanner(interpreter=interpreter, provider=provider)
        plan = planner.plan(prompt, context=self._context)

        requests: list[dict[str, Any]] = []
        for step in plan.steps:
            req_dict = step.proposal.to_request_dict()
            if step.proposal.matched_by == "deterministic":
                req_dict["source"] = {"kind": "desktop_ui"}
            requests.append(req_dict)

        self._context.add_turn("user", prompt)
        ops = ", ".join(step.proposal.operation for step in plan.steps)
        self._context.add_turn(
            "assistant",
            f"Proposed {len(requests)} operation(s): {ops}",
            operation=plan.steps[0].proposal.operation if plan.steps else None,
        )

        notes = f"Planned {len(requests)} untrusted step(s) via {plan.source}."
        if allowed_roots is not None:
            notes = f"{notes} Configured roots: {len(allowed_roots)}."

        return {
            "requests": requests,
            "provider_id": provider.provider_id,
            "notes": redact_secrets(notes),
        }

    def _handle_news_briefing(self, params: dict[str, Any]) -> dict[str, Any]:
        raw_categories = _require_optional_str_list(params, "categories")
        categories = (
            tuple(raw_categories) if raw_categories is not None else NEWS_CATEGORIES
        )
        max_stories = _require_int(
            params, "max_stories", default=10, minimum=1, maximum=50
        )
        offline_only = _require_bool(params, "offline_only", default=False)
        provider_name = _require_optional_str(params, "provider") or "none"
        model = _require_optional_str(params, "model")
        base_url = _require_optional_str(params, "base_url")

        provider = _build_provider(provider_name, model=model, base_url=base_url)
        try:
            prefs = BriefingPreferences(
                enabled_categories=categories,  # type: ignore[arg-type]
                max_stories=max_stories,
                offline_only=offline_only,
            )
        except (FeedValidationError, ValueError, TypeError) as exc:
            raise _InvalidParamsError(str(exc)) from exc

        if self._news_service_factory is not None:
            service = self._news_service_factory(prefs, provider)
        else:
            service = NewsBriefingService(
                preferences=prefs,
                cache=self._news_cache,
                provider=provider,
            )

        briefing = service.generate_briefing(preferences=prefs)
        return _serialize_briefing(briefing)

    def _handle_voice_devices(self, params: dict[str, Any]) -> dict[str, Any]:
        del params
        devices = self._device_lister()
        return {
            "devices": [
                {
                    "index": dev.index,
                    "name": dev.name,
                    "max_input_channels": dev.max_input_channels,
                    "default_samplerate": dev.default_samplerate,
                    "is_default": dev.is_default,
                }
                for dev in devices
            ]
        }

    def _handle_voice_speak(self, params: dict[str, Any]) -> dict[str, Any]:
        text = _require_str(params, "text")
        if not self._tts.is_available():
            raise TtsError(
                f"TTS backend '{self._tts.backend_id}' is unavailable on this system."
            )
        self._tts.speak(text)
        return {"spoken": True, "backend_id": self._tts.backend_id}

    def _handle_voice_stop(self, params: dict[str, Any]) -> dict[str, Any]:
        del params
        self._tts.stop()
        return {"stopped": True, "backend_id": self._tts.backend_id}

    def _handle_voice_ptt_status(self, params: dict[str, Any]) -> dict[str, Any]:
        if (
            "mic_permission_granted" in params
            and params["mic_permission_granted"] is not None
        ):
            granted = params["mic_permission_granted"]
            if not isinstance(granted, bool):
                raise _InvalidParamsError("'mic_permission_granted' must be a boolean.")
            self._mic_permission_granted = granted
        recording_active = (
            self._active_recorder is not None
            and self._active_recorder.state == ListeningState.LISTENING
        )
        return {
            "state": self._listening_state.value,
            "mic_permission_granted": self._mic_permission_granted,
            "max_duration_secs": MAX_RECORDING_DURATION_SECS,
            "recording_active": recording_active,
        }

    def _handle_voice_ptt_start(self, params: dict[str, Any]) -> dict[str, Any]:
        raw_consent = params.get("mic_permission_granted", False)
        if raw_consent is None:
            raw_consent = False
        if not isinstance(raw_consent, bool):
            raise _InvalidParamsError("'mic_permission_granted' must be a boolean.")
        if not raw_consent:
            self._mic_permission_granted = False
            raise MicPermissionError(
                "Microphone permission denied: explicit mic_permission_granted=True "
                "is required before starting push-to-talk recording."
            )

        raw_device = params.get("device_index")
        device_index: int | None = None
        if raw_device is not None:
            if isinstance(raw_device, bool) or not isinstance(raw_device, int):
                raise _InvalidParamsError("'device_index' must be an integer or null.")
            if raw_device < 0:
                raise _InvalidParamsError("'device_index' must be >= 0.")
            device_index = raw_device

        wake_word_enabled = _require_bool(params, "wake_word_enabled", default=False)

        if (
            self._active_recorder is not None
            and self._active_recorder.state == ListeningState.LISTENING
        ):
            raise AudioCaptureError("Push-to-talk recording is already active.")

        if self._recorder_factory is not None:
            recorder = self._recorder_factory(
                mic_permission_granted=True,
                device=device_index,
            )
        else:
            recorder = PushToTalkRecorder(
                mic_permission_granted=True,
                device=device_index,
            )

        recorder.start_recording()
        self._mic_permission_granted = True
        self._active_recorder = recorder
        self._active_wake_word_enabled = wake_word_enabled
        self._listening_state = ListeningState.LISTENING
        return {
            "state": ListeningState.LISTENING.value,
            "recording_active": True,
        }

    def _handle_voice_ptt_stop(self, params: dict[str, Any]) -> dict[str, Any]:
        provider_name = _require_optional_str(params, "provider") or "none"
        model = _require_optional_str(params, "model")
        base_url = _require_optional_str(params, "base_url")
        provider = _build_provider(provider_name, model=model, base_url=base_url)

        recorder = self._active_recorder
        if recorder is None or recorder.state != ListeningState.LISTENING:
            raise AudioCaptureError("No active push-to-talk recording to stop.")

        self._active_recorder = None
        wake_word_enabled = self._active_wake_word_enabled
        self._active_wake_word_enabled = False
        recorded = recorder.stop_recording()
        self._listening_state = ListeningState.IDLE

        if not recorded.has_speech or recorded.samples.size == 0:
            return {
                "state": ListeningState.IDLE.value,
                "transcript": None,
                "requests": [],
                "notes": "No speech detected in push-to-talk recording.",
            }

        if not self._stt.is_available():
            return {
                "state": ListeningState.IDLE.value,
                "transcript": None,
                "requests": [],
                "notes": (
                    f"Recorded {recorded.duration_s:.2f}s of audio, but no offline "
                    f"STT backend/model is configured ({self._stt.backend_id})."
                ),
            }

        transcript = self._stt.transcribe(recorded)
        transcript_dict = {
            "text": transcript.text,
            "language": transcript.language,
            "confidence": transcript.confidence,
            "backend_id": transcript.backend_id,
            "duration_s": transcript.duration_s,
            "untrusted_input": True,
        }

        filtered = WakeWordFilter(enabled=wake_word_enabled).filter_transcript(
            transcript
        )
        if filtered is None:
            reason = (
                "Wake word not detected in transcript."
                if wake_word_enabled
                else "Transcript was empty."
            )
            return {
                "state": ListeningState.IDLE.value,
                "transcript": transcript_dict,
                "requests": [],
                "notes": reason,
            }

        interpreter = IntentInterpreter(provider=provider)
        planner = TaskPlanner(interpreter=interpreter, provider=provider)
        try:
            plan = planner.plan(filtered.text, context=self._context)
        except IntentInterpretationError as exc:
            return {
                "state": ListeningState.IDLE.value,
                "transcript": transcript_dict,
                "requests": [],
                "notes": redact_secrets(
                    f"Transcript captured, but intent could not be mapped: {exc}"
                ),
            }

        requests: list[dict[str, Any]] = []
        for step in plan.steps:
            req_dict = step.proposal.to_request_dict()
            if step.proposal.matched_by == "deterministic":
                req_dict["source"] = {"kind": "desktop_ui"}
            requests.append(req_dict)

        self._context.add_turn("user", filtered.text)
        ops = ", ".join(step.proposal.operation for step in plan.steps)
        self._context.add_turn(
            "assistant",
            f"Proposed {len(requests)} voice operation(s): {ops}",
            operation=plan.steps[0].proposal.operation if plan.steps else None,
        )

        return {
            "state": ListeningState.IDLE.value,
            "transcript": transcript_dict,
            "requests": requests,
            "notes": redact_secrets(
                f"Transcribed and planned {len(requests)} untrusted step(s) via {plan.source}."
            ),
        }

    def _handle_voice_ptt_cancel(self, params: dict[str, Any]) -> dict[str, Any]:
        del params
        if self._active_recorder is not None:
            self._active_recorder.cancel()
            self._active_recorder = None
        self._active_wake_word_enabled = False
        self._listening_state = ListeningState.CANCELLED
        return {
            "state": ListeningState.CANCELLED.value,
            "recording_active": False,
        }

    def dispatch(self, request: dict[str, Any]) -> dict[str, Any] | None:
        """Dispatch a parsed JSON-RPC 2.0 request dictionary."""
        has_id = "id" in request
        req_id = request.get("id")

        if request.get("jsonrpc") != "2.0":
            return _error_response(
                req_id if has_id else None,
                JSONRPC_INVALID_REQUEST,
                "Invalid Request: 'jsonrpc' must be '2.0'.",
            )

        method = request.get("method")
        if not isinstance(method, str) or not method:
            return _error_response(
                req_id if has_id else None,
                JSONRPC_INVALID_REQUEST,
                "Invalid Request: 'method' must be a non-empty string.",
            )

        raw_params = request.get("params")
        if raw_params is None:
            params: dict[str, Any] = {}
        elif isinstance(raw_params, dict):
            params = raw_params
        else:
            return _error_response(
                req_id if has_id else None,
                JSONRPC_INVALID_PARAMS,
                "Invalid params: 'params' must be a JSON object or null.",
            )

        handlers: dict[str, Callable[[dict[str, Any]], dict[str, Any]]] = {
            "health.ping": self._handle_health_ping,
            "ai.interpret": self._handle_ai_interpret,
            "news.briefing": self._handle_news_briefing,
            "voice.devices": self._handle_voice_devices,
            "voice.speak": self._handle_voice_speak,
            "voice.stop": self._handle_voice_stop,
            "voice.ptt_status": self._handle_voice_ptt_status,
            "voice.ptt_start": self._handle_voice_ptt_start,
            "voice.ptt_stop": self._handle_voice_ptt_stop,
            "voice.ptt_cancel": self._handle_voice_ptt_cancel,
        }
        handler = handlers.get(method)
        if handler is None:
            if not has_id:
                return None
            return _error_response(
                req_id,
                JSONRPC_METHOD_NOT_FOUND,
                f"Method not found: '{method}'.",
            )

        try:
            result = handler(params)
        except (
            _InvalidParamsError,
            IntentInterpretationError,
            FeedValidationError,
            ValueError,
            TypeError,
        ) as exc:
            if not has_id:
                return None
            return _error_response(req_id, JSONRPC_INVALID_PARAMS, str(exc))
        except (
            ProviderError,
            TtsError,
            MicPermissionError,
            AudioCaptureError,
            SttError,
        ) as exc:
            if not has_id:
                return None
            return _error_response(req_id, JSONRPC_INTERNAL_ERROR, str(exc))
        except Exception as exc:
            _LOGGER.exception("Unhandled sidecar error in method %s", method)
            if not has_id:
                return None
            return _error_response(
                req_id,
                JSONRPC_INTERNAL_ERROR,
                f"Internal sidecar error: {exc}",
            )

        if not has_id:
            return None
        return _success_response(req_id, result)


def handle_request(
    raw_request: str | dict[str, Any],
    *,
    server: SidecarServer | None = None,
) -> dict[str, Any] | None:
    """Parse and handle one JSON-RPC 2.0 request line or dictionary."""
    active_server = server if server is not None else SidecarServer()

    if isinstance(raw_request, str):
        try:
            parsed = json.loads(raw_request)
        except json.JSONDecodeError as exc:
            return _error_response(None, JSONRPC_PARSE_ERROR, f"Parse error: {exc.msg}")
    elif isinstance(raw_request, dict):
        parsed = raw_request
    else:
        return _error_response(
            None,
            JSONRPC_INVALID_REQUEST,
            "Invalid Request: expected JSON string or object.",
        )

    if not isinstance(parsed, dict):
        return _error_response(
            None,
            JSONRPC_INVALID_REQUEST,
            "Invalid Request: JSON payload must be an object.",
        )

    return active_server.dispatch(parsed)


def serve_stdio(
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
    *,
    server: SidecarServer | None = None,
) -> int:
    """Run the line-delimited JSON-RPC 2.0 loop until EOF."""
    in_stream = stdin if stdin is not None else sys.stdin
    out_stream = stdout if stdout is not None else sys.stdout
    active_server = server if server is not None else SidecarServer()

    for raw_line in in_stream:
        line = raw_line.strip()
        if not line:
            continue
        response = handle_request(line, server=active_server)
        if response is not None:
            out_stream.write(json.dumps(response) + "\n")
            out_stream.flush()

    return 0


def main() -> int:
    """CLI entrypoint for `python -m sentinelai.sidecar`."""
    logging.basicConfig(
        stream=sys.stderr,
        level=logging.WARNING,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    return serve_stdio()


if __name__ == "__main__":
    raise SystemExit(main())
