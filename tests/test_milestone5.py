"""End-to-end CLI, FFI, and integration tests for Milestone 4 & 5."""

from pathlib import Path

import numpy as np
import pytest

from sentinelai import cli
from sentinelai.bridge import SentinelClient, validate_feed_url
from sentinelai.info.briefing import NewsBriefingService
from sentinelai.info.cache import NewsCache
from sentinelai.info.parser import NewsItem
from sentinelai.voice.audio_capture import PushToTalkRecorder
from sentinelai.voice.pipeline import VoiceCommandPipeline
from sentinelai.voice.stt import VoiceTranscript


class _FakeStt:
    def __init__(self, text: str) -> None:
        self._text = text

    @property
    def backend_id(self) -> str:
        return "fake-stt"

    def is_available(self) -> bool:
        return True

    def transcribe(
        self, audio: object, *, sample_rate: int = 16_000
    ) -> VoiceTranscript:
        return VoiceTranscript(
            text=self._text,
            language="en",
            confidence=0.95,
            backend_id=self.backend_id,
            duration_s=0.5,
            untrusted_input=True,
        )


class _FakeStream:
    def __init__(self, callback: object) -> None:
        self._callback = callback

    def start(self) -> None:
        samples = np.full((1600, 1), 0.25, dtype=np.float32)
        self._callback(samples, 1600, None, None)  # type: ignore[operator]

    def stop(self) -> None:
        return None

    def close(self) -> None:
        return None


def test_cli_ask_approve_and_reject(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    audit_path = tmp_path / "audit.jsonl"
    client = SentinelClient(audit_path=audit_path)

    rc_approved = cli.main(
        ["ask", "show ram usage"],
        client=client,
        input_fn=lambda _prompt: "y\n",
    )
    out_approved = capsys.readouterr().out
    assert rc_approved == 0
    assert "[APPROVAL REQUIRED]" in out_approved
    assert "Succeeded" in out_approved

    rc_rejected = cli.main(
        ["ask", "show ram usage"],
        client=client,
        input_fn=lambda _prompt: "n\n",
    )
    captured_rejected = capsys.readouterr()
    assert rc_rejected == 1
    assert "RejectedOrCancelled" in captured_rejected.out
    assert audit_path.exists()


def test_cli_tool_system_hostname_and_policy_denial(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    audit_path = tmp_path / "audit.jsonl"
    client = SentinelClient(audit_path=audit_path)

    rc_ok = cli.main(
        ["tool", "system_hostname"],
        client=client,
        input_fn=lambda _prompt: "y\n",
    )
    out_ok = capsys.readouterr().out
    assert rc_ok == 0
    assert "Succeeded" in out_ok

    rc_denied = cli.main(
        ["tool", "where_binary", "cmd&whoami"],
        client=client,
        input_fn=lambda _prompt: "y\n",
    )
    captured_denied = capsys.readouterr()
    assert rc_denied == 1
    assert "[POLICY DENIED]" in captured_denied.out
    assert "Denied:" in captured_denied.err


def test_cli_news_offline_displays_separated_facts_and_summary(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cache_path = tmp_path / "news_cache.json"
    cache = NewsCache(cache_path=cache_path)
    cache.save(
        [
            NewsItem(
                title="Rust 1.90 Released",
                link="https://feeds.bbci.co.uk/news/technology/rust-190",
                source_name="BBC Technology",
                category="technology",
                published_utc="2026-12-21T08:00:00Z",
                summary="New compiler diagnostics.",
                content_hash="rust-190-hash",
            )
        ],
        categories=("technology", "ai", "business", "india", "world"),
    )
    service = NewsBriefingService(cache=cache)

    rc = cli.main(["news", "--offline", "--max-stories", "5"], news_service=service)
    out = capsys.readouterr().out
    assert rc == 0
    assert "RETRIEVED FACTS" in out
    assert "BBC Technology" in out
    assert "2026-12-21T08:00:00Z" in out
    assert "https://feeds.bbci.co.uk/news/technology/rust-190" in out
    assert "AI-GENERATED SUMMARY" in out


def test_cli_voice_devices_and_consent_gate(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    rc_devices = cli.main(["voice-devices"])
    assert rc_devices == 0
    out_devices = capsys.readouterr().out
    assert (
        "Available audio input devices:" in out_devices
        or "No audio input devices found." in out_devices
    )

    audit_path = tmp_path / "audit.jsonl"
    client = SentinelClient(audit_path=audit_path)
    prompts_denied = iter(["n\n"])
    rc_no_consent = cli.main(
        ["voice-ask"],
        client=client,
        input_fn=lambda _p: next(prompts_denied),
    )
    err_no_consent = capsys.readouterr().err
    assert rc_no_consent == 1
    assert "Microphone access denied" in err_no_consent

    recorder = PushToTalkRecorder(
        mic_permission_granted=True,
        stream_factory=lambda **kw: _FakeStream(kw["callback"]),
    )
    pipeline = VoiceCommandPipeline(
        client=client,
        recorder=recorder,
        stt=_FakeStt("show ram usage"),
        speak_responses=False,
    )
    prompts_ok = iter(["", "y\n"])
    rc_ok = cli.main(
        ["voice-ask", "--mic-consent"],
        client=client,
        input_fn=lambda _p: next(prompts_ok),
        voice_pipeline=pipeline,
    )
    out_ok = capsys.readouterr().out
    assert rc_ok == 0
    assert "Heard command: show ram usage" in out_ok
    assert "Succeeded" in out_ok


def test_validate_feed_url_ffi_allowlist_and_ssrf_block() -> None:
    validated = validate_feed_url("https://feeds.bbci.co.uk/news/rss.xml")
    assert validated["host"] == "feeds.bbci.co.uk"
    assert validated["port"] == 443

    with pytest.raises(ValueError):
        validate_feed_url("http://127.0.0.1/feed.xml")
