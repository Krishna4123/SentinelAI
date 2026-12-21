"""Approval-gated voice command pipeline connecting capture, STT, intent, and Rust."""

from collections.abc import Callable
from contextlib import nullcontext
from dataclasses import dataclass
from typing import Literal

import numpy as np

from sentinelai.ai.context import ConversationContext, redact_secrets
from sentinelai.ai.intent import (
    IntentInterpretationError,
    IntentInterpreter,
    IntentProposal,
)
from sentinelai.ai.provider import NullProvider
from sentinelai.bridge import SentinelClient
from sentinelai.models import (
    ExecutionResultView,
    OperationPreviewView,
    PermissionDecisionPayload,
)
from sentinelai.voice.audio_capture import (
    ListeningState,
    PushToTalkRecorder,
    RecordedAudio,
)
from sentinelai.voice.scheduler import ModelSlotLock
from sentinelai.voice.stt import (
    NullSttBackend,
    SttBackend,
    VoiceTranscript,
    WakeWordFilter,
)
from sentinelai.voice.tts import NullTtsBackend, TtsBackend

__all__ = [
    "VoiceCommandPipeline",
    "VoicePipelineError",
    "VoicePipelineResult",
]

PipelineStatus = Literal[
    "executed",
    "rejected_or_cancelled",
    "policy_denied",
    "no_wake_word",
    "no_speech",
    "cancelled",
    "failed",
]


class VoicePipelineError(RuntimeError):
    """Raised when a voice pipeline invariant or approval contract is violated."""


@dataclass(frozen=True)
class VoicePipelineResult:
    """Structured outcome of a single voice command pipeline run."""

    status: PipelineStatus
    transcript: VoiceTranscript | None
    command_text: str | None
    proposal: IntentProposal | None
    preview: OperationPreviewView | None
    decision: PermissionDecisionPayload | None
    result: ExecutionResultView | None
    spoken_text: str | None
    error_message: str | None = None


def _summarize_result_for_speech(
    preview: OperationPreviewView,
    result: ExecutionResultView,
) -> str:
    """Build a concise, secret-redacted spoken summary for an execution result."""
    if result.status == "Succeeded":
        message = f"{preview.operation_label} completed."
    elif result.status == "RejectedOrCancelled":
        message = f"{preview.operation_label} was cancelled."
    else:
        detail = result.error_message or result.status
        message = f"{preview.operation_label} failed: {detail}"
    return redact_secrets(message)


class VoiceCommandPipeline:
    """Orchestrates voice capture -> STT -> intent -> Rust preview -> approval -> execute."""

    def __init__(
        self,
        *,
        client: SentinelClient,
        interpreter: IntentInterpreter | None = None,
        recorder: PushToTalkRecorder | None = None,
        stt: SttBackend | None = None,
        wake_word_filter: WakeWordFilter | None = None,
        tts: TtsBackend | None = None,
        scheduler: ModelSlotLock | None = None,
        speak_responses: bool = True,
    ) -> None:
        if not isinstance(client, SentinelClient):
            raise TypeError(
                f"client must be a SentinelClient, got {type(client).__name__}"
            )
        self._client = client
        self._interpreter = (
            interpreter
            if interpreter is not None
            else IntentInterpreter(NullProvider())
        )
        self._recorder = recorder
        self._stt: SttBackend = stt if stt is not None else NullSttBackend()
        self._wake_word_filter = (
            wake_word_filter if wake_word_filter is not None else WakeWordFilter()
        )
        self._tts: TtsBackend = tts if tts is not None else NullTtsBackend()
        self._scheduler = scheduler
        self._speak_responses = bool(speak_responses)
        self._state = ListeningState.IDLE

    @property
    def state(self) -> ListeningState:
        """Return the current voice pipeline state."""
        return self._state

    def start_listening(self) -> None:
        """Start push-to-talk recording using the configured `PushToTalkRecorder`."""
        if self._recorder is None:
            raise VoicePipelineError("No PushToTalkRecorder is configured.")
        self._recorder.start_recording()
        self._state = ListeningState.LISTENING

    def cancel(self) -> None:
        """Cancel active recording and speech output safely."""
        if self._recorder is not None:
            self._recorder.cancel()
        self._tts.stop()
        self._state = ListeningState.CANCELLED

    def stop_and_run(
        self,
        *,
        approval_callback: Callable[[OperationPreviewView], PermissionDecisionPayload],
        context: ConversationContext | None = None,
    ) -> VoicePipelineResult:
        """Stop recording and process captured audio through the approval pipeline."""
        if self._recorder is None:
            raise VoicePipelineError("No PushToTalkRecorder is configured.")
        recorded = self._recorder.stop_recording()
        if not recorded.has_speech or recorded.samples.size == 0:
            self._state = ListeningState.IDLE
            return VoicePipelineResult(
                status="no_speech",
                transcript=None,
                command_text=None,
                proposal=None,
                preview=None,
                decision=None,
                result=None,
                spoken_text=None,
                error_message="No speech activity detected in push-to-talk audio.",
            )
        return self.process_audio(
            recorded,
            sample_rate=recorded.sample_rate,
            approval_callback=approval_callback,
            context=context,
        )

    def _speak_if_enabled(self, text: str) -> str | None:
        if not self._speak_responses or not self._tts.is_available():
            return None
        redacted = redact_secrets(text)
        self._state = ListeningState.SPEAKING
        try:
            self._tts.speak(redacted)
        finally:
            self._state = ListeningState.IDLE
        return redacted

    def _stt_slot_name(self) -> Literal["cpu_stt", "gpu_stt"]:
        slot = getattr(self._stt, "workload_slot", "cpu_stt")
        return "gpu_stt" if slot == "gpu_stt" else "cpu_stt"

    def process_audio(
        self,
        audio: RecordedAudio | np.ndarray,
        *,
        sample_rate: int = 16_000,
        approval_callback: Callable[[OperationPreviewView], PermissionDecisionPayload],
        context: ConversationContext | None = None,
    ) -> VoicePipelineResult:
        """Transcribe `audio` under `ModelSlotLock` and run the approval pipeline."""
        if not callable(approval_callback):
            raise TypeError("approval_callback must be callable.")
        self._state = ListeningState.PROCESSING
        stt_ctx = (
            self._scheduler.hold(self._stt_slot_name())
            if self._scheduler is not None
            and getattr(self._stt, "_scheduler", None) is not self._scheduler
            else nullcontext()
        )
        with stt_ctx:
            transcript = self._stt.transcribe(audio, sample_rate=sample_rate)
        return self.process_transcript(
            transcript,
            approval_callback=approval_callback,
            context=context,
        )

    def _interpret_with_scheduler(
        self,
        command_text: str,
        *,
        context: ConversationContext | None = None,
    ) -> IntentProposal:
        deterministic = self._interpreter.match_deterministic(command_text)
        if deterministic is not None:
            return deterministic

        provider = self._interpreter.provider
        needs_gpu_slot = (
            self._scheduler is not None
            and not isinstance(provider, NullProvider)
            and getattr(provider, "is_local", False)
            and provider.is_available()
        )
        llm_ctx = (
            self._scheduler.hold("gpu_llm")
            if needs_gpu_slot and self._scheduler is not None
            else nullcontext()
        )
        with llm_ctx:
            return self._interpreter.interpret(command_text, context=context)

    def process_transcript(
        self,
        transcript: VoiceTranscript,
        *,
        approval_callback: Callable[[OperationPreviewView], PermissionDecisionPayload],
        context: ConversationContext | None = None,
    ) -> VoicePipelineResult:
        """Validate untrusted `transcript` through Rust preview & explicit approval."""
        if not isinstance(transcript, VoiceTranscript):
            raise TypeError(
                f"transcript must be a VoiceTranscript, got {type(transcript).__name__}"
            )
        if not transcript.untrusted_input:
            raise VoicePipelineError(
                "Security invariant violated: VoiceTranscript must be untrusted_input=True."
            )
        if not callable(approval_callback):
            raise TypeError("approval_callback must be callable.")

        self._state = ListeningState.PROCESSING
        filtered = self._wake_word_filter.filter_transcript(transcript)
        if filtered is None:
            self._state = ListeningState.IDLE
            return VoicePipelineResult(
                status="no_wake_word",
                transcript=transcript,
                command_text=None,
                proposal=None,
                preview=None,
                decision=None,
                result=None,
                spoken_text=None,
                error_message="Wake word not detected or command text was empty.",
            )

        command_text = redact_secrets(filtered.text)
        try:
            proposal = self._interpret_with_scheduler(command_text, context=context)
        except IntentInterpretationError as exc:
            self._state = ListeningState.IDLE
            return VoicePipelineResult(
                status="failed",
                transcript=transcript,
                command_text=command_text,
                proposal=None,
                preview=None,
                decision=None,
                result=None,
                spoken_text=None,
                error_message=str(exc),
            )

        try:
            preview = self._client.preview_operation(proposal.to_request_json())
        except (ValueError, TypeError) as exc:
            self._state = ListeningState.IDLE
            return VoicePipelineResult(
                status="policy_denied",
                transcript=transcript,
                command_text=command_text,
                proposal=proposal,
                preview=None,
                decision=None,
                result=None,
                spoken_text=None,
                error_message=str(exc),
            )

        if not preview.policy_allowed or not preview.approval_nonce:
            denial = preview.denial_reason or "Operation denied by Rust policy."
            spoken = self._speak_if_enabled(f"Blocked by policy: {denial}")
            self._state = ListeningState.IDLE
            return VoicePipelineResult(
                status="policy_denied",
                transcript=transcript,
                command_text=command_text,
                proposal=proposal,
                preview=preview,
                decision=None,
                result=None,
                spoken_text=spoken,
                error_message=denial,
            )

        decision = approval_callback(preview)
        if not isinstance(decision, PermissionDecisionPayload):
            self._state = ListeningState.IDLE
            raise VoicePipelineError(
                "approval_callback must return a PermissionDecisionPayload, "
                f"got {type(decision).__name__}"
            )
        if (
            decision.preview_id != preview.preview_id
            or decision.request_digest != preview.request_digest
            or decision.approval_nonce != preview.approval_nonce
        ):
            self._state = ListeningState.IDLE
            raise VoicePipelineError(
                "PermissionDecisionPayload binding does not match OperationPreviewView."
            )

        result = self._client.execute_with_decision(decision)
        spoken = self._speak_if_enabled(_summarize_result_for_speech(preview, result))
        self._state = ListeningState.IDLE

        if result.status == "RejectedOrCancelled":
            return VoicePipelineResult(
                status="rejected_or_cancelled",
                transcript=transcript,
                command_text=command_text,
                proposal=proposal,
                preview=preview,
                decision=decision,
                result=result,
                spoken_text=spoken,
                error_message=result.error_message,
            )

        final_status: PipelineStatus = (
            "executed" if result.status == "Succeeded" else "failed"
        )
        return VoicePipelineResult(
            status=final_status,
            transcript=transcript,
            command_text=command_text,
            proposal=proposal,
            preview=preview,
            decision=decision,
            result=result,
            spoken_text=spoken,
            error_message=result.error_message,
        )
