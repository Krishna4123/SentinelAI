"""Milestone 5B tests for voice capture, STT/TTS, ModelSlotLock, and gated pipeline."""

import json
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import numpy as np
import pytest

from sentinelai.ai import IntentInterpreter, NullProvider
from sentinelai.bridge import SentinelClient
from sentinelai.models import OperationPreviewView, PermissionDecisionPayload
from sentinelai.voice import (
    MAX_RECORDING_DURATION_SECS,
    AudioCaptureError,
    FasterWhisperCpuBackend,
    ListeningState,
    MicPermissionError,
    ModelDownloadConsentError,
    ModelSlotBusyError,
    ModelSlotLock,
    NullSttBackend,
    NullTtsBackend,
    PushToTalkRecorder,
    Pyttsx3TtsBackend,
    SttError,
    VoiceCommandPipeline,
    VoicePipelineError,
    VoiceTranscript,
    WakeWordFilter,
    compute_rms_energy,
    has_voice_activity,
    list_input_devices,
)


class _FakeStream:
    """In-memory mock replacement for `sounddevice.InputStream`."""

    def __init__(self, **kwargs: Any) -> None:
        self.kwargs = kwargs
        self.started = False
        self.stopped = False
        self.closed = False

    def start(self) -> None:
        self.started = True

    def stop(self) -> None:
        self.stopped = True

    def close(self) -> None:
        self.closed = True


class _FakeSttBackend:
    """Deterministic test STT backend."""

    def __init__(self, text: str, *, language: str = "en") -> None:
        self._text = text
        self._language = language
        self.calls: int = 0

    @property
    def backend_id(self) -> str:
        return "fake-stt"

    def is_available(self) -> bool:
        return True

    def transcribe(
        self,
        audio: Any,
        *,
        sample_rate: int = 16_000,
    ) -> VoiceTranscript:
        del audio, sample_rate
        self.calls += 1
        return VoiceTranscript(
            text=self._text,
            language=self._language,
            confidence=0.95,
            backend_id=self.backend_id,
            duration_s=0.5,
            untrusted_input=True,
        )


class _FakeTtsBackend:
    """In-memory test TTS backend recording spoken phrases and interruptions."""

    def __init__(self) -> None:
        self.spoken: list[str] = []
        self.stop_calls = 0

    @property
    def backend_id(self) -> str:
        return "fake-tts"

    def is_available(self) -> bool:
        return True

    def speak(self, text: str) -> None:
        self.spoken.append(text)

    def stop(self) -> None:
        self.stop_calls += 1


class _MockLLMProvider:
    """Mock LLM provider returning scripted JSON responses."""

    def __init__(self, response: str) -> None:
        self._response = response

    @property
    def provider_id(self) -> str:
        return "mock:qwen2.5:3b"

    @property
    def is_local(self) -> bool:
        return True

    def is_available(self) -> bool:
        return True

    def generate_json(
        self, system_prompt: str, user_prompt: str, schema_hint: str
    ) -> str:
        del system_prompt, user_prompt, schema_hint
        return self._response


def test_list_input_devices_headless_and_filtered() -> None:
    """Device discovery filters input devices and degrades cleanly when audio fails."""

    class _FailingSoundDevice:
        @staticmethod
        def query_devices() -> list[dict[str, Any]]:
            raise OSError("PortAudio unavailable in headless environment")

    assert list_input_devices(sd_module=_FailingSoundDevice()) == []

    class _MockSoundDevice:
        default = SimpleNamespace(device=(1, 0))

        @staticmethod
        def query_devices() -> list[dict[str, Any]]:
            return [
                {
                    "index": 0,
                    "name": "Speakers",
                    "max_input_channels": 0,
                    "default_samplerate": 48_000.0,
                },
                {
                    "index": 1,
                    "name": "USB Mic",
                    "max_input_channels": 1,
                    "default_samplerate": 16_000.0,
                },
                {
                    "index": 2,
                    "name": "Line In",
                    "max_input_channels": 2,
                    "default_samplerate": 44_100.0,
                },
            ]

    devices = list_input_devices(sd_module=_MockSoundDevice())
    assert len(devices) == 2
    assert devices[0].name == "USB Mic"
    assert devices[0].is_default is True
    assert devices[1].name == "Line In"
    assert devices[1].is_default is False


def test_mic_permission_gate_and_ptt_lifecycle() -> None:
    """PushToTalkRecorder blocks capture without consent and tracks PTT states."""
    factory_called = False

    def _forbid_stream(**kwargs: Any) -> _FakeStream:
        nonlocal factory_called
        factory_called = True
        return _FakeStream(**kwargs)

    denied_recorder = PushToTalkRecorder(
        mic_permission_granted=False,
        stream_factory=_forbid_stream,
    )
    assert denied_recorder.state == ListeningState.IDLE
    with pytest.raises(MicPermissionError):
        denied_recorder.start_recording()
    assert factory_called is False
    assert denied_recorder.state == ListeningState.IDLE

    with pytest.raises(ValueError, match="exceeds safety cap"):
        PushToTalkRecorder(
            mic_permission_granted=True,
            max_duration_secs=MAX_RECORDING_DURATION_SECS + 1.0,
        )

    created_streams: list[_FakeStream] = []

    def _make_stream(**kwargs: Any) -> _FakeStream:
        stream = _FakeStream(**kwargs)
        created_streams.append(stream)
        return stream

    recorder = PushToTalkRecorder(
        mic_permission_granted=True,
        device=1,
        sample_rate=16_000,
        max_duration_secs=1.0,
        vad_threshold=0.05,
        stream_factory=_make_stream,
    )

    with pytest.raises(AudioCaptureError):
        recorder.stop_recording()

    recorder.start_recording()
    assert recorder.state == ListeningState.LISTENING
    assert created_streams[-1].started is True

    with pytest.raises(AudioCaptureError):
        recorder.start_recording()

    # Push 1.5 seconds of audio into a 1.0-second capped recorder -> truncated to 16000 samples.
    speech_chunk = np.full(24_000, 0.25, dtype=np.float32)
    keep_going = recorder.push_audio_chunk(speech_chunk)
    assert keep_going is False

    recorded = recorder.stop_recording()
    assert recorder.state == ListeningState.IDLE
    assert created_streams[-1].closed is True
    assert recorded.samples.size == 16_000
    assert recorded.duration_s == pytest.approx(1.0)
    assert recorded.truncated_at_max_duration is True
    assert recorded.has_speech is True
    assert recorded.rms_energy == pytest.approx(0.25, rel=1e-4)

    # Cancel transitions to CANCELLED and discards buffered audio.
    recorder.start_recording()
    recorder.push_audio_chunk(np.full(800, 0.2, dtype=np.float32))
    recorder.cancel()
    assert recorder.state == ListeningState.CANCELLED
    assert created_streams[-1].closed is True

    # Revoking permission mid-recording cancels capture cleanly.
    recorder.start_recording()
    assert recorder.state == ListeningState.LISTENING
    recorder.set_mic_permission(False)
    assert recorder.state == ListeningState.CANCELLED


def test_rms_energy_and_voice_activity_detection() -> None:
    """RMS energy and VAD threshold distinguish silence from speech."""
    assert compute_rms_energy([]) == 0.0
    assert compute_rms_energy(np.zeros(1600, dtype=np.float32)) == 0.0
    assert has_voice_activity(np.zeros(1600, dtype=np.float32)) is False

    tone = np.full(1600, 0.1, dtype=np.float32)
    assert compute_rms_energy(tone) == pytest.approx(0.1, rel=1e-5)
    assert has_voice_activity(tone, threshold=0.05) is True
    assert has_voice_activity(tone, threshold=0.2) is False

    pcm16 = np.array([16384, -16384, 16384, -16384], dtype=np.int16)
    assert compute_rms_energy(pcm16) == pytest.approx(0.5, rel=1e-3)


def test_model_slot_lock_concurrency_and_exclusion() -> None:
    """cpu_stt shares with gpu_llm, while gpu_stt and gpu_llm are mutually exclusive."""
    lock = ModelSlotLock()
    assert lock.can_run_concurrently("cpu_stt", "gpu_llm") is True
    assert lock.can_run_concurrently("gpu_stt", "gpu_llm") is False

    # cpu_stt + gpu_llm run concurrently without blocking.
    with lock.hold("cpu_stt"):
        assert lock.acquire("gpu_llm", blocking=False) is True
        assert set(lock.active_slots) == {"cpu_stt", "gpu_llm"}
        lock.release("gpu_llm")

    # gpu_llm blocks gpu_stt until released.
    with lock.hold("gpu_llm"):
        assert lock.acquire("gpu_stt", blocking=False) is False
        with pytest.raises(ModelSlotBusyError), lock.hold("gpu_stt", blocking=False):
            pass

    # Verify cross-thread wake-up when gpu_llm releases gpu_stt.
    events: list[str] = []
    gpu_llm_acquired = threading.Event()

    def _hold_gpu_llm() -> None:
        with lock.hold("gpu_llm"):
            events.append("llm_start")
            gpu_llm_acquired.set()
            time.sleep(0.05)
            events.append("llm_end")

    t = threading.Thread(target=_hold_gpu_llm)
    t.start()
    assert gpu_llm_acquired.wait(timeout=1.0)
    with lock.hold("gpu_stt", timeout=1.0):
        events.append("gpu_stt")
    t.join(timeout=1.0)

    assert events == ["llm_start", "llm_end", "gpu_stt"]


def test_stt_backends_consent_and_wake_word_filter(tmp_path: Path) -> None:
    """NullSttBackend, FasterWhisperCpuBackend consent gate, and WakeWordFilter."""
    with pytest.raises(ValueError, match="untrusted_input=True"):
        VoiceTranscript(
            text="check ram",
            language="en",
            confidence=0.9,
            backend_id="fake",
            duration_s=0.5,
            untrusted_input=False,
        )

    null_stt = NullSttBackend()
    assert null_stt.is_available() is False
    with pytest.raises(SttError):
        null_stt.transcribe(np.ones(160, dtype=np.float32))

    # Without explicit local model_path or allow_download=True, refuses weight fetch.
    no_consent = FasterWhisperCpuBackend()
    assert no_consent.workload_slot == "cpu_stt"
    assert no_consent.is_available() is False
    with pytest.raises(ModelDownloadConsentError):
        no_consent.transcribe(np.ones(1600, dtype=np.float32))

    # With explicit local model path + mocked loader, runs under cpu_stt ModelSlotLock.
    local_model_dir = tmp_path / "whisper-base.en"
    local_model_dir.mkdir()
    observed_slots: list[tuple[str, ...]] = []
    scheduler = ModelSlotLock()

    class _MockWhisperModel:
        def transcribe(self, samples: np.ndarray, **kwargs: Any):
            del samples, kwargs
            observed_slots.append(scheduler.active_slots)
            seg = SimpleNamespace(text="  check ram  ")
            info = SimpleNamespace(language="en", language_probability=0.92)
            return [seg], info

    def _loader(model_arg: str, **kwargs: Any) -> _MockWhisperModel:
        assert model_arg == str(local_model_dir)
        assert kwargs["device"] == "cpu"
        assert kwargs["compute_type"] == "int8"
        assert kwargs["local_files_only"] is True
        return _MockWhisperModel()

    fw_backend = FasterWhisperCpuBackend(
        model_path=local_model_dir,
        scheduler=scheduler,
        model_loader=_loader,
    )
    assert fw_backend.is_available() is True
    transcript = fw_backend.transcribe(np.ones(1600, dtype=np.float32))
    assert transcript.text == "check ram"
    assert transcript.untrusted_input is True
    assert observed_slots == [("cpu_stt",)]

    # WakeWordFilter disabled by default passes text through.
    disabled_filter = WakeWordFilter()
    assert disabled_filter.enabled is False
    assert disabled_filter.filter_text("check ram") == "check ram"

    # Enabled WakeWordFilter detects "sentinel" prefix cleanly and strips it.
    wake = WakeWordFilter(enabled=True)
    assert wake.filter_text("Sentinel, check ram") == "check ram"
    assert wake.filter_text("sentinel: open calculator") == "open calculator"
    assert wake.filter_text("check ram") is None
    assert wake.filter_text("sentinels check ram") is None
    assert wake.filter_text("sentinel") is None


def test_tts_backends_null_and_pyttsx3_wrapper() -> None:
    """NullTtsBackend is silent and Pyttsx3TtsBackend wraps speak/stop safely."""
    null_tts = NullTtsBackend()
    assert null_tts.is_available() is False
    null_tts.speak("hello")
    null_tts.stop()

    spoken_calls: list[str] = []
    engine_state = {"stopped": False, "ran": 0, "props": {}}

    class _FakeEngine:
        def setProperty(self, name: str, value: Any) -> None:
            engine_state["props"][name] = value

        def say(self, text: str) -> None:
            spoken_calls.append(text)

        def runAndWait(self) -> None:
            engine_state["ran"] += 1

        def stop(self) -> None:
            engine_state["stopped"] = True

    tts = Pyttsx3TtsBackend(
        rate=180,
        volume=0.8,
        engine_factory=_FakeEngine,
    )
    assert tts.is_available() is True
    tts.speak("Memory check complete.")
    assert spoken_calls == ["Memory check complete."]
    assert engine_state["ran"] == 1
    assert engine_state["props"] == {"rate": 180, "volume": 0.8}
    tts.stop()
    assert engine_state["stopped"] is True


def test_voice_pipeline_end_to_end_approved_and_blocked_commands(
    tmp_path: Path,
) -> None:
    """End-to-end PTT -> STT -> WakeWord -> Preview -> Approval -> Rust execution."""
    audit_path = tmp_path / "voice_audit.jsonl"
    client = SentinelClient(audit_path=audit_path, allowed_roots=[tmp_path])

    recorder = PushToTalkRecorder(
        mic_permission_granted=True,
        sample_rate=16_000,
        vad_threshold=0.05,
        stream_factory=lambda **kwargs: _FakeStream(**kwargs),
    )
    stt = _FakeSttBackend("Sentinel, check ram")
    tts = _FakeTtsBackend()
    pipeline = VoiceCommandPipeline(
        client=client,
        interpreter=IntentInterpreter(NullProvider()),
        recorder=recorder,
        stt=stt,
        wake_word_filter=WakeWordFilter(enabled=True),
        tts=tts,
        scheduler=ModelSlotLock(),
    )

    # 1. Happy path: PTT capture -> STT -> wake word stripped -> Rust get_memory_info
    pipeline.start_listening()
    assert pipeline.state == ListeningState.LISTENING
    recorder.push_audio_chunk(np.full(8_000, 0.2, dtype=np.float32))

    previews_seen: list[OperationPreviewView] = []

    def _approve(preview: OperationPreviewView) -> PermissionDecisionPayload:
        previews_seen.append(preview)
        assert preview.policy_allowed is True
        assert preview.approval_nonce is not None
        return PermissionDecisionPayload(
            preview_id=preview.preview_id,
            request_digest=preview.request_digest,
            approval_nonce=preview.approval_nonce,
            decision="Approved",
        )

    outcome = pipeline.stop_and_run(approval_callback=_approve)
    assert outcome.status == "executed"
    assert outcome.command_text == "check ram"
    assert outcome.result is not None
    assert outcome.result.status == "Succeeded"
    assert outcome.result.payload is not None
    assert outcome.result.payload["memory"]["total_bytes"] > 0
    assert len(previews_seen) == 1
    assert len(tts.spoken) == 1
    assert pipeline.state == ListeningState.IDLE

    # 2. Rejected destructive command (move_to_recycle_bin): user rejects in callback -> blocked!
    victim = tmp_path / "important.txt"
    victim.write_text("keep me safe", encoding="utf-8")

    destructive_llm = _MockLLMProvider(
        json.dumps(
            {
                "operation": "move_to_recycle_bin",
                "parameters": {"paths": [str(victim)]},
            }
        )
    )
    guarded_pipeline = VoiceCommandPipeline(
        client=client,
        interpreter=IntentInterpreter(destructive_llm),
        tts=tts,
        scheduler=ModelSlotLock(),
    )

    def _reject(preview: OperationPreviewView) -> PermissionDecisionPayload:
        assert preview.approval_nonce is not None
        return PermissionDecisionPayload(
            preview_id=preview.preview_id,
            request_digest=preview.request_digest,
            approval_nonce=preview.approval_nonce,
            decision="Rejected",
            reason="User denied destructive voice request",
        )

    rejected_outcome = guarded_pipeline.process_transcript(
        VoiceTranscript(
            text="delete important.txt",
            language="en",
            confidence=0.9,
            backend_id="fake-stt",
            duration_s=0.4,
            untrusted_input=True,
        ),
        approval_callback=_reject,
    )
    assert rejected_outcome.status == "rejected_or_cancelled"
    assert rejected_outcome.result is not None
    assert rejected_outcome.result.status == "RejectedOrCancelled"
    assert victim.exists() is True

    # 3. Disallowed operation proposed by LLM is blocked by Rust BEFORE approval callback!
    disallowed_llm = _MockLLMProvider(
        json.dumps({"operation": "run_shell", "parameters": {"cmd": "del /f *"}})
    )
    blocked_pipeline = VoiceCommandPipeline(
        client=client,
        interpreter=IntentInterpreter(disallowed_llm),
        scheduler=ModelSlotLock(),
    )
    callback_invoked = False

    def _must_not_run(preview: OperationPreviewView) -> PermissionDecisionPayload:
        nonlocal callback_invoked
        callback_invoked = True
        raise AssertionError("approval_callback must not run for policy-denied ops")

    denied_outcome = blocked_pipeline.process_transcript(
        VoiceTranscript(
            text="wipe my drive now",
            language="en",
            confidence=0.8,
            backend_id="fake-stt",
            duration_s=0.4,
            untrusted_input=True,
        ),
        approval_callback=_must_not_run,
    )
    assert callback_invoked is False
    assert denied_outcome.status == "policy_denied"
    audit_lines = audit_path.read_text(encoding="utf-8").splitlines()
    assert any(json.loads(line)["stage"] == "PolicyDenied" for line in audit_lines)

    # 4. Tampered approval decision binding raises VoicePipelineError before execute.
    with pytest.raises(VoicePipelineError, match="binding"):
        pipeline.process_transcript(
            VoiceTranscript(
                text="Sentinel check ram",
                language="en",
                confidence=0.9,
                backend_id="fake-stt",
                duration_s=0.3,
                untrusted_input=True,
            ),
            approval_callback=lambda preview: PermissionDecisionPayload(
                preview_id="wrong-preview-id",
                request_digest=preview.request_digest,
                approval_nonce=preview.approval_nonce or "",
                decision="Approved",
            ),
        )
