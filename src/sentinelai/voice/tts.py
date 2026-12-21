"""Text-to-speech abstractions and safe Windows SAPI5 `pyttsx3` wrapper."""

import importlib
import logging
import threading
from collections.abc import Callable
from typing import Any, Protocol, runtime_checkable

__all__ = [
    "NullTtsBackend",
    "Pyttsx3TtsBackend",
    "TtsBackend",
    "TtsError",
]


class TtsError(RuntimeError):
    """Raised when text-to-speech synthesis fails."""


_LOGGER = logging.getLogger(__name__)


@runtime_checkable
class TtsBackend(Protocol):
    """Minimal protocol implemented by text-to-speech backends."""

    @property
    def backend_id(self) -> str: ...

    def is_available(self) -> bool: ...

    def speak(self, text: str) -> None: ...

    def stop(self) -> None: ...


class NullTtsBackend:
    """Silent placeholder TTS backend for headless or muted environments."""

    @property
    def backend_id(self) -> str:
        return "null-tts"

    def is_available(self) -> bool:
        return False

    def speak(self, text: str) -> None:
        del text

    def stop(self) -> None:
        return None


class Pyttsx3TtsBackend:
    """Lazy, thread-safe `pyttsx3` Windows SAPI5 text-to-speech wrapper."""

    def __init__(
        self,
        *,
        driver_name: str | None = "sapi5",
        rate: int | None = None,
        volume: float | None = None,
        voice_id: str | None = None,
        engine_factory: Callable[[], Any] | None = None,
    ) -> None:
        if rate is not None and (isinstance(rate, bool) or not isinstance(rate, int)):
            raise TypeError("rate must be an int or None")
        if volume is not None:
            if isinstance(volume, bool) or not isinstance(volume, (int, float)):
                raise TypeError("volume must be a float or None")
            if not (0.0 <= float(volume) <= 1.0):
                raise ValueError(f"volume must be in [0.0, 1.0], got {volume}")

        self._driver_name = driver_name
        self._rate = rate
        self._volume = float(volume) if volume is not None else None
        self._voice_id = voice_id
        self._engine_factory = engine_factory
        self._lock = threading.Lock()
        self._engine: Any | None = None

    @property
    def backend_id(self) -> str:
        driver = self._driver_name or "default"
        return f"pyttsx3:{driver}"

    def _create_engine(self) -> Any:
        if self._engine_factory is not None:
            engine = self._engine_factory()
        else:
            try:
                pyttsx3 = importlib.import_module("pyttsx3")
            except ImportError as exc:
                raise TtsError("pyttsx3 is not installed.") from exc
            try:
                engine = (
                    pyttsx3.init(driverName=self._driver_name)
                    if self._driver_name
                    else pyttsx3.init()
                )
            except Exception as exc:
                raise TtsError(f"Failed to initialize pyttsx3 engine: {exc}") from exc

        if self._rate is not None:
            engine.setProperty("rate", self._rate)
        if self._volume is not None:
            engine.setProperty("volume", self._volume)
        if self._voice_id is not None:
            engine.setProperty("voice", self._voice_id)
        return engine

    def _ensure_engine(self) -> Any:
        if self._engine is None:
            self._engine = self._create_engine()
        return self._engine

    def is_available(self) -> bool:
        """Return True if `pyttsx3` (or injected factory) initializes cleanly."""
        with self._lock:
            if self._engine is not None:
                return True
            try:
                self._engine = self._create_engine()
            except TtsError:
                return False
            return True

    def speak(self, text: str) -> None:
        """Synthesize and play `text` synchronously unless empty."""
        if not isinstance(text, str):
            raise TypeError(f"text must be a str, got {type(text).__name__}")
        cleaned = text.strip()
        if not cleaned:
            return
        with self._lock:
            engine = self._ensure_engine()
            try:
                engine.say(cleaned)
                engine.runAndWait()
            except Exception as exc:
                raise TtsError(f"pyttsx3 speech output failed: {exc}") from exc

    def stop(self) -> None:
        """Interrupt active speech output if an engine is initialized."""
        engine = self._engine
        if engine is None:
            return
        stop_fn = getattr(engine, "stop", None)
        if callable(stop_fn):
            try:
                stop_fn()
            except (OSError, RuntimeError, ValueError, TypeError) as exc:
                _LOGGER.debug("Ignoring pyttsx3 stop error: %s", exc)
