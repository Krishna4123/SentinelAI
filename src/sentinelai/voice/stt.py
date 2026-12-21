"""Speech-to-text abstractions, CPU-first faster-whisper adapter, and wake-word filter."""

import importlib
import re
from collections.abc import Callable
from contextlib import nullcontext
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

import numpy as np

from sentinelai.voice.audio_capture import RecordedAudio
from sentinelai.voice.scheduler import ModelSlotLock, WorkloadKind

__all__ = [
    "FasterWhisperCpuBackend",
    "ModelDownloadConsentError",
    "NullSttBackend",
    "SttBackend",
    "SttError",
    "VoiceTranscript",
    "WakeWordFilter",
]


class SttError(RuntimeError):
    """Raised when speech-to-text transcription fails or is misconfigured."""


class ModelDownloadConsentError(SttError):
    """Raised when model download is attempted without local path or user consent."""


@dataclass(frozen=True)
class VoiceTranscript:
    """Untrusted speech-to-text output ready for intent parsing and policy preview."""

    text: str
    language: str
    confidence: float | None
    backend_id: str
    duration_s: float
    untrusted_input: bool = True

    def __post_init__(self) -> None:
        if not isinstance(self.untrusted_input, bool) or not self.untrusted_input:
            raise ValueError(
                "VoiceTranscript must always remain marked untrusted_input=True."
            )
        if isinstance(self.duration_s, bool) or not isinstance(
            self.duration_s, (int, float)
        ):
            raise TypeError("duration_s must be a float")
        if self.duration_s < 0.0:
            raise ValueError(f"duration_s must be >= 0.0, got {self.duration_s}")
        if self.confidence is not None:
            if isinstance(self.confidence, bool) or not isinstance(
                self.confidence, (int, float)
            ):
                raise TypeError("confidence must be a float or None")
            if not (0.0 <= float(self.confidence) <= 1.0):
                raise ValueError(
                    f"confidence must be in [0.0, 1.0], got {self.confidence}"
                )


@runtime_checkable
class SttBackend(Protocol):
    """Minimal protocol implemented by speech-to-text backends."""

    @property
    def backend_id(self) -> str: ...

    def is_available(self) -> bool: ...

    def transcribe(
        self,
        audio: np.ndarray | RecordedAudio,
        *,
        sample_rate: int = 16_000,
    ) -> VoiceTranscript: ...


def _extract_audio_samples(
    audio: np.ndarray | RecordedAudio,
    sample_rate: int,
) -> tuple[np.ndarray, int, float]:
    """Normalize `np.ndarray` or `RecordedAudio` into 1-D `float32` samples."""
    if isinstance(audio, RecordedAudio):
        samples = np.asarray(audio.samples, dtype=np.float32).reshape(-1)
        rate = audio.sample_rate
        duration = audio.duration_s
    else:
        if isinstance(sample_rate, bool) or not isinstance(sample_rate, int):
            raise TypeError("sample_rate must be an int")
        if sample_rate <= 0:
            raise ValueError(f"sample_rate must be > 0, got {sample_rate}")
        samples = np.asarray(audio, dtype=np.float32).reshape(-1)
        rate = sample_rate
        duration = float(samples.size) / float(rate)
    return samples, rate, duration


class NullSttBackend:
    """Offline placeholder STT backend used when no speech runtime is configured."""

    @property
    def backend_id(self) -> str:
        return "null-stt"

    def is_available(self) -> bool:
        return False

    def transcribe(
        self,
        audio: np.ndarray | RecordedAudio,
        *,
        sample_rate: int = 16_000,
    ) -> VoiceTranscript:
        del audio, sample_rate
        raise SttError("No STT backend is configured or available.")


class FasterWhisperCpuBackend:
    """Lazy `faster-whisper` adapter defaulting to CPU `int8` `base.en`."""

    def __init__(
        self,
        *,
        model_size: str = "base.en",
        model_path: str | Path | None = None,
        device: str = "cpu",
        compute_type: str = "int8",
        language: str | None = "en",
        allow_download: bool = False,
        scheduler: ModelSlotLock | None = None,
        model_loader: Callable[..., Any] | None = None,
    ) -> None:
        if not isinstance(allow_download, bool):
            raise TypeError("allow_download must be a bool")
        if not isinstance(model_size, str) or not model_size.strip():
            raise ValueError("model_size must be a non-empty string")
        if device not in {"cpu", "cuda", "auto"}:
            raise ValueError(f"Unsupported device {device!r}")

        self._model_size = model_size.strip()
        self._model_path = Path(model_path) if model_path is not None else None
        self._device = device
        self._compute_type = compute_type
        self._language = language
        self._allow_download = allow_download
        self._scheduler = scheduler
        self._model_loader = model_loader
        self._model: Any | None = None

    @property
    def backend_id(self) -> str:
        target = (
            str(self._model_path) if self._model_path is not None else self._model_size
        )
        return f"faster-whisper:{target}:{self._device}:{self._compute_type}"

    @property
    def workload_slot(self) -> WorkloadKind:
        """Return the `ModelSlotLock` workload key for this backend."""
        return "cpu_stt" if self._device == "cpu" else "gpu_stt"

    def _has_model_source_permission(self) -> bool:
        if self._model_path is not None:
            return self._model_path.exists()
        return self._allow_download

    def is_available(self) -> bool:
        """Return True if `faster_whisper` can load locally or with download consent."""
        if not self._has_model_source_permission():
            return False
        if self._model_loader is not None:
            return True
        try:
            importlib.import_module("faster_whisper")
        except ImportError:
            return False
        return True

    def _ensure_model(self) -> Any:
        if self._model is not None:
            return self._model

        if self._model_path is not None:
            if not self._model_path.exists():
                raise SttError(
                    f"Configured local STT model path does not exist: {self._model_path}"
                )
            model_arg = str(self._model_path)
            local_only = True
        elif self._allow_download:
            model_arg = self._model_size
            local_only = False
        else:
            raise ModelDownloadConsentError(
                "Refusing to download faster-whisper weights without explicit "
                "local `model_path` or `allow_download=True` consent."
            )

        if self._model_loader is not None:
            self._model = self._model_loader(
                model_arg,
                device=self._device,
                compute_type=self._compute_type,
                local_files_only=local_only,
            )
            return self._model

        try:
            fw = importlib.import_module("faster_whisper")
        except ImportError as exc:
            raise SttError(
                "faster-whisper is not installed; install it or use a different SttBackend."
            ) from exc

        try:
            self._model = fw.WhisperModel(
                model_arg,
                device=self._device,
                compute_type=self._compute_type,
                local_files_only=local_only,
            )
        except Exception as exc:
            raise SttError(f"Failed to load faster-whisper model: {exc}") from exc
        return self._model

    def transcribe(
        self,
        audio: np.ndarray | RecordedAudio,
        *,
        sample_rate: int = 16_000,
    ) -> VoiceTranscript:
        """Transcribe audio using CPU-first `faster-whisper` under `ModelSlotLock`."""
        samples, rate, duration_s = _extract_audio_samples(audio, sample_rate)
        if rate != 16_000:
            raise SttError(
                f"FasterWhisperCpuBackend expects 16000 Hz audio, got {rate} Hz."
            )
        if samples.size == 0:
            return VoiceTranscript(
                text="",
                language=self._language or "en",
                confidence=None,
                backend_id=self.backend_id,
                duration_s=0.0,
                untrusted_input=True,
            )

        slot_ctx = (
            self._scheduler.hold(self.workload_slot)
            if self._scheduler is not None
            else nullcontext()
        )
        with slot_ctx:
            model = self._ensure_model()
            try:
                segments, info = model.transcribe(
                    samples,
                    language=self._language,
                    vad_filter=False,
                )
                segment_list = list(segments)
            except Exception as exc:
                raise SttError(f"faster-whisper transcription failed: {exc}") from exc

        text = " ".join(
            str(getattr(seg, "text", "")).strip()
            for seg in segment_list
            if str(getattr(seg, "text", "")).strip()
        ).strip()
        detected_lang = str(getattr(info, "language", None) or self._language or "en")
        raw_prob = getattr(info, "language_probability", None)
        confidence = (
            max(0.0, min(1.0, float(raw_prob)))
            if isinstance(raw_prob, (int, float)) and not isinstance(raw_prob, bool)
            else None
        )
        return VoiceTranscript(
            text=text,
            language=detected_lang,
            confidence=confidence,
            backend_id=self.backend_id,
            duration_s=duration_s,
            untrusted_input=True,
        )


class WakeWordFilter:
    """Optional wake-word prefix gate (disabled by default)."""

    def __init__(
        self,
        *,
        enabled: bool = False,
        wake_word: str = "sentinel",
    ) -> None:
        if not isinstance(enabled, bool):
            raise TypeError(f"enabled must be a bool, got {type(enabled).__name__}")
        if not isinstance(wake_word, str) or not wake_word.strip():
            raise ValueError("wake_word must be a non-empty string")
        self._enabled = enabled
        self._wake_word = wake_word.strip()
        self._prefix_re = re.compile(
            rf"^\s*{re.escape(self._wake_word)}(?:\b[\s,:\-\.\!\?]*|$)",
            re.IGNORECASE,
        )

    @property
    def enabled(self) -> bool:
        """Return whether wake-word prefix filtering is active."""
        return self._enabled

    @property
    def wake_word(self) -> str:
        """Return the configured wake word."""
        return self._wake_word

    def filter_text(self, text: str) -> str | None:
        """Strip wake word when enabled; return `None` if gated out or empty."""
        if not isinstance(text, str):
            raise TypeError(f"text must be a str, got {type(text).__name__}")
        cleaned = text.strip()
        if not cleaned:
            return None
        if not self._enabled:
            return cleaned

        match = self._prefix_re.match(cleaned)
        if match is None:
            return None
        command = cleaned[match.end() :].strip()
        return command or None

    def filter_transcript(self, transcript: VoiceTranscript) -> VoiceTranscript | None:
        """Apply wake-word filtering to a `VoiceTranscript`, preserving untrusted flag."""
        command = self.filter_text(transcript.text)
        if command is None:
            return None
        return replace(transcript, text=command, untrusted_input=True)
