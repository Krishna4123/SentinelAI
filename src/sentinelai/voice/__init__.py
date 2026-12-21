"""SentinelAI local-first voice capture, STT, TTS, scheduling, and gated pipeline."""

from sentinelai.voice.audio_capture import (
    MAX_RECORDING_DURATION_SECS,
    AudioCaptureError,
    ListeningState,
    MicDeviceInfo,
    MicPermissionError,
    PushToTalkRecorder,
    RecordedAudio,
    compute_rms_energy,
    has_voice_activity,
    list_input_devices,
)
from sentinelai.voice.pipeline import (
    VoiceCommandPipeline,
    VoicePipelineError,
    VoicePipelineResult,
)
from sentinelai.voice.scheduler import (
    ModelSlotBusyError,
    ModelSlotLock,
    WorkloadKind,
)
from sentinelai.voice.stt import (
    FasterWhisperCpuBackend,
    ModelDownloadConsentError,
    NullSttBackend,
    SttBackend,
    SttError,
    VoiceTranscript,
    WakeWordFilter,
)
from sentinelai.voice.tts import (
    NullTtsBackend,
    Pyttsx3TtsBackend,
    TtsBackend,
    TtsError,
)

__all__ = [
    "MAX_RECORDING_DURATION_SECS",
    "AudioCaptureError",
    "FasterWhisperCpuBackend",
    "ListeningState",
    "MicDeviceInfo",
    "MicPermissionError",
    "ModelDownloadConsentError",
    "ModelSlotBusyError",
    "ModelSlotLock",
    "NullSttBackend",
    "NullTtsBackend",
    "PushToTalkRecorder",
    "Pyttsx3TtsBackend",
    "RecordedAudio",
    "SttBackend",
    "SttError",
    "TtsBackend",
    "TtsError",
    "VoiceCommandPipeline",
    "VoicePipelineError",
    "VoicePipelineResult",
    "VoiceTranscript",
    "WakeWordFilter",
    "WorkloadKind",
    "compute_rms_energy",
    "has_voice_activity",
    "list_input_devices",
]
