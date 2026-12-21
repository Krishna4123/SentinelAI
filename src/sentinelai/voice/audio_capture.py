"""Push-to-talk audio capture, device discovery, and RMS voice activity detection."""

import importlib
import logging
import threading
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

import numpy as np

__all__ = [
    "MAX_RECORDING_DURATION_SECS",
    "AudioCaptureError",
    "ListeningState",
    "MicDeviceInfo",
    "MicPermissionError",
    "PushToTalkRecorder",
    "RecordedAudio",
    "compute_rms_energy",
    "has_voice_activity",
    "list_input_devices",
]

MAX_RECORDING_DURATION_SECS: float = 30.0
_LOGGER = logging.getLogger(__name__)


class ListeningState(StrEnum):
    """Explicit lifecycle states for push-to-talk voice interaction."""

    IDLE = "IDLE"
    LISTENING = "LISTENING"
    PROCESSING = "PROCESSING"
    SPEAKING = "SPEAKING"
    CANCELLED = "CANCELLED"


class MicPermissionError(PermissionError):
    """Raised when microphone capture is attempted without explicit user consent."""


class AudioCaptureError(RuntimeError):
    """Raised when audio capture state, configuration, or device I/O fails."""


@dataclass(frozen=True)
class MicDeviceInfo:
    """Metadata describing an available audio input device."""

    index: int
    name: str
    max_input_channels: int
    default_samplerate: float
    is_default: bool = False


@dataclass(frozen=True)
class RecordedAudio:
    """Captured push-to-talk audio buffer and signal summary."""

    samples: np.ndarray
    sample_rate: int
    duration_s: float
    rms_energy: float
    has_speech: bool
    truncated_at_max_duration: bool = False


def _load_sounddevice(sd_module: Any | None = None) -> Any:
    """Return an injected or lazily imported `sounddevice` module."""
    if sd_module is not None:
        return sd_module
    return importlib.import_module("sounddevice")


def _extract_default_input_index(default_device: Any) -> int | None:
    """Extract the default input device index from `sounddevice.default.device`."""
    if isinstance(default_device, int) and not isinstance(default_device, bool):
        return default_device if default_device >= 0 else None
    if isinstance(default_device, (list, tuple)) and default_device:
        candidate = default_device[0]
        if isinstance(candidate, int) and not isinstance(candidate, bool):
            return candidate if candidate >= 0 else None
    return None


def _audio_error_types(sd: Any | None = None) -> tuple[type[BaseException], ...]:
    """Return expected audio discovery/stream exception types without bare Exception."""
    types: list[type[BaseException]] = [
        ImportError,
        OSError,
        RuntimeError,
        ValueError,
        TypeError,
    ]
    if sd is not None:
        pa_err = getattr(sd, "PortAudioError", None)
        if isinstance(pa_err, type) and issubclass(pa_err, BaseException):
            types.append(pa_err)
    return tuple(types)


def list_input_devices(*, sd_module: Any | None = None) -> list[MicDeviceInfo]:
    """List available input microphones, returning `[]` if audio is unavailable."""
    sd: Any | None = None
    try:
        sd = _load_sounddevice(sd_module)
        raw_devices = sd.query_devices()
    except _audio_error_types(sd_module) as exc:
        _LOGGER.debug("Audio input device query unavailable: %s", exc)
        return []

    default_idx: int | None = None
    try:
        default_obj = getattr(sd, "default", None)
        default_idx = _extract_default_input_index(getattr(default_obj, "device", None))
    except _audio_error_types(sd) as exc:
        _LOGGER.debug("Default audio input lookup unavailable: %s", exc)
        default_idx = None

    devices: list[MicDeviceInfo] = []
    for idx, entry in enumerate(raw_devices):
        if not isinstance(entry, dict):
            try:
                entry = dict(entry)
            except (TypeError, ValueError) as exc:
                _LOGGER.debug("Skipping non-mapping audio device entry: %s", exc)
                continue
        raw_channels = entry.get("max_input_channels", 0)
        if not isinstance(raw_channels, int) or raw_channels <= 0:
            continue
        raw_index = entry.get("index", idx)
        dev_index = raw_index if isinstance(raw_index, int) else idx
        name = str(entry.get("name") or f"Input Device {dev_index}")
        raw_rate = entry.get("default_samplerate", 16_000.0)
        samplerate = float(raw_rate) if isinstance(raw_rate, (int, float)) else 16_000.0
        devices.append(
            MicDeviceInfo(
                index=dev_index,
                name=name,
                max_input_channels=raw_channels,
                default_samplerate=samplerate,
                is_default=(default_idx is not None and dev_index == default_idx),
            )
        )
    return devices


def _to_mono_float64(samples: np.ndarray | Sequence[float]) -> np.ndarray:
    """Convert audio samples into a finite 1-D `float64` array normalized to `[-1, 1]`."""
    arr = np.asarray(samples)
    if arr.size == 0:
        return np.zeros(0, dtype=np.float64)

    if np.issubdtype(arr.dtype, np.bool_):
        raise TypeError("Audio samples cannot have boolean dtype.")

    if isinstance(samples, np.ndarray) and np.issubdtype(arr.dtype, np.integer):
        info = np.iinfo(arr.dtype)
        scale = float(max(abs(info.min), info.max))
        float_arr = arr.astype(np.float64) / scale
    else:
        float_arr = arr.astype(np.float64)

    if float_arr.ndim > 1:
        float_arr = float_arr.mean(axis=tuple(range(1, float_arr.ndim)))
    else:
        float_arr = float_arr.reshape(-1)

    if not np.all(np.isfinite(float_arr)):
        raise ValueError("Audio samples must contain only finite numbers.")
    return float_arr


def compute_rms_energy(samples: np.ndarray | Sequence[float]) -> float:
    """Compute root-mean-square signal energy for an audio buffer."""
    arr = _to_mono_float64(samples)
    if arr.size == 0:
        return 0.0
    return float(np.sqrt(np.mean(np.square(arr))))


def has_voice_activity(
    samples: np.ndarray | Sequence[float],
    *,
    threshold: float = 0.01,
) -> bool:
    """Return True when RMS signal energy meets the configured speech threshold."""
    if isinstance(threshold, bool) or not isinstance(threshold, (int, float)):
        raise TypeError(f"threshold must be a number, got {type(threshold).__name__}")
    threshold_f = float(threshold)
    if not np.isfinite(threshold_f) or threshold_f < 0.0:
        raise ValueError(f"threshold must be finite and >= 0.0, got {threshold}")

    energy = compute_rms_energy(samples)
    return energy > 0.0 and energy >= threshold_f


class PushToTalkRecorder:
    """Explicitly permission-gated, duration-capped push-to-talk audio recorder."""

    def __init__(
        self,
        *,
        mic_permission_granted: bool = False,
        device: int | str | None = None,
        sample_rate: int = 16_000,
        channels: int = 1,
        max_duration_secs: float = MAX_RECORDING_DURATION_SECS,
        vad_threshold: float = 0.01,
        stream_factory: Callable[..., Any] | None = None,
    ) -> None:
        if not isinstance(mic_permission_granted, bool):
            raise TypeError(
                "mic_permission_granted must be a bool, "
                f"got {type(mic_permission_granted).__name__}"
            )
        if isinstance(sample_rate, bool) or not isinstance(sample_rate, int):
            raise TypeError(
                f"sample_rate must be an int, got {type(sample_rate).__name__}"
            )
        if sample_rate <= 0:
            raise ValueError(f"sample_rate must be > 0, got {sample_rate}")
        if isinstance(channels, bool) or not isinstance(channels, int):
            raise TypeError(f"channels must be an int, got {type(channels).__name__}")
        if channels <= 0:
            raise ValueError(f"channels must be > 0, got {channels}")
        if isinstance(max_duration_secs, bool) or not isinstance(
            max_duration_secs, (int, float)
        ):
            raise TypeError("max_duration_secs must be a float")
        max_dur = float(max_duration_secs)
        if not np.isfinite(max_dur) or max_dur <= 0.0:
            raise ValueError(f"max_duration_secs must be > 0, got {max_duration_secs}")
        if max_dur > MAX_RECORDING_DURATION_SECS:
            raise ValueError(
                f"max_duration_secs ({max_dur}) exceeds safety cap of "
                f"{MAX_RECORDING_DURATION_SECS}s."
            )
        if isinstance(vad_threshold, bool) or not isinstance(
            vad_threshold, (int, float)
        ):
            raise TypeError("vad_threshold must be a float")
        vad_f = float(vad_threshold)
        if not np.isfinite(vad_f) or vad_f < 0.0:
            raise ValueError(f"vad_threshold must be >= 0.0, got {vad_threshold}")

        self._mic_permission_granted = mic_permission_granted
        self._device = device
        self._sample_rate = sample_rate
        self._channels = channels
        self._max_duration_secs = max_dur
        self._max_samples = max(1, round(max_dur * sample_rate))
        self._vad_threshold = vad_f
        self._stream_factory = stream_factory

        self._lock = threading.Lock()
        self._state = ListeningState.IDLE
        self._chunks: list[np.ndarray] = []
        self._buffered_samples = 0
        self._truncated = False
        self._stream: Any | None = None

    @property
    def state(self) -> ListeningState:
        """Return the current recorder lifecycle state."""
        with self._lock:
            return self._state

    @property
    def mic_permission_granted(self) -> bool:
        """Return whether explicit microphone consent is currently granted."""
        with self._lock:
            return self._mic_permission_granted

    @property
    def device(self) -> int | str | None:
        """Return the configured input device selector."""
        return self._device

    @property
    def sample_rate(self) -> int:
        """Return the configured recording sample rate in Hz."""
        return self._sample_rate

    @property
    def max_duration_secs(self) -> float:
        """Return the enforced maximum recording duration in seconds."""
        return self._max_duration_secs

    def set_mic_permission(self, granted: bool) -> None:
        """Update explicit microphone consent; revoking mid-capture cancels recording."""
        if not isinstance(granted, bool):
            raise TypeError(f"granted must be a bool, got {type(granted).__name__}")
        stream_to_close: Any | None = None
        with self._lock:
            self._mic_permission_granted = granted
            if not granted and self._state == ListeningState.LISTENING:
                stream_to_close = self._stream
                self._stream = None
                self._chunks.clear()
                self._buffered_samples = 0
                self._truncated = False
                self._state = ListeningState.CANCELLED
        if stream_to_close is not None:
            self._close_stream_quietly(stream_to_close)

    def _create_input_stream(self) -> Any:
        if self._stream_factory is not None:
            return self._stream_factory(
                samplerate=self._sample_rate,
                channels=self._channels,
                device=self._device,
                dtype="float32",
                callback=self._on_audio_chunk,
            )
        sd = importlib.import_module("sounddevice")
        return sd.InputStream(
            samplerate=self._sample_rate,
            channels=self._channels,
            device=self._device,
            dtype="float32",
            callback=self._on_audio_chunk,
        )

    @staticmethod
    def _close_stream_quietly(stream: Any) -> None:
        for method_name in ("stop", "close"):
            method = getattr(stream, method_name, None)
            if callable(method):
                try:
                    method()
                except (OSError, RuntimeError, ValueError, TypeError) as exc:
                    _LOGGER.debug("Ignoring stream %s error: %s", method_name, exc)

    def _on_audio_chunk(
        self,
        indata: np.ndarray,
        frames: int,
        time_info: Any,
        status: Any,
    ) -> None:
        del frames, time_info, status
        self.push_audio_chunk(np.array(indata, copy=True))

    def push_audio_chunk(self, chunk: np.ndarray | Sequence[float]) -> bool:
        """Append captured samples up to `max_duration_secs`; returns False when full."""
        mono = _to_mono_float64(chunk).astype(np.float32)
        with self._lock:
            if self._state != ListeningState.LISTENING:
                return False
            remaining = self._max_samples - self._buffered_samples
            if remaining <= 0:
                self._truncated = True
                return False
            if mono.size > remaining:
                mono = mono[:remaining]
                self._truncated = True
            if mono.size > 0:
                self._chunks.append(mono)
                self._buffered_samples += int(mono.size)
            return self._buffered_samples < self._max_samples

    def start_recording(self) -> None:
        """Start push-to-talk capture after verifying explicit microphone permission."""
        with self._lock:
            if not self._mic_permission_granted:
                raise MicPermissionError(
                    "Microphone permission denied: explicit user consent is required "
                    "before starting push-to-talk recording."
                )
            if self._state == ListeningState.LISTENING:
                raise AudioCaptureError("Push-to-talk recording is already active.")

            self._chunks.clear()
            self._buffered_samples = 0
            self._truncated = False
            self._state = ListeningState.LISTENING

        try:
            stream = self._create_input_stream()
            start_fn = getattr(stream, "start", None)
            if callable(start_fn):
                start_fn()
        except Exception as exc:
            with self._lock:
                self._stream = None
                self._chunks.clear()
                self._buffered_samples = 0
                self._state = ListeningState.IDLE
            raise AudioCaptureError(f"Failed to start audio capture: {exc}") from exc

        with self._lock:
            if self._state != ListeningState.LISTENING:
                stream_to_close = stream
            else:
                self._stream = stream
                stream_to_close = None
        if stream_to_close is not None:
            self._close_stream_quietly(stream_to_close)

    def stop_recording(self) -> RecordedAudio:
        """Stop capture and return the recorded audio buffer with VAD metadata."""
        with self._lock:
            if self._state != ListeningState.LISTENING:
                raise AudioCaptureError(
                    f"Cannot stop recording while state is {self._state.value}."
                )
            stream = self._stream
            self._stream = None
            chunks = list(self._chunks)
            self._chunks.clear()
            self._buffered_samples = 0
            truncated = self._truncated
            self._truncated = False
            self._state = ListeningState.IDLE

        if stream is not None:
            self._close_stream_quietly(stream)

        samples = (
            np.concatenate(chunks).astype(np.float32)
            if chunks
            else np.zeros(0, dtype=np.float32)
        )
        duration_s = float(samples.size) / float(self._sample_rate)
        rms = compute_rms_energy(samples)
        speech = has_voice_activity(samples, threshold=self._vad_threshold)
        return RecordedAudio(
            samples=samples,
            sample_rate=self._sample_rate,
            duration_s=duration_s,
            rms_energy=rms,
            has_speech=speech,
            truncated_at_max_duration=truncated,
        )

    def cancel(self) -> None:
        """Cancel recording, discard captured audio, and transition to `CANCELLED`."""
        with self._lock:
            stream = self._stream
            self._stream = None
            self._chunks.clear()
            self._buffered_samples = 0
            self._truncated = False
            self._state = ListeningState.CANCELLED

        if stream is not None:
            self._close_stream_quietly(stream)
