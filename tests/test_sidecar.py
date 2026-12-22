"""Tests for SentinelAI's stdio JSON-RPC 2.0 sidecar (`sentinelai.sidecar`)."""

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import numpy as np

from sentinelai.info import (
    BriefingPreferences,
    NewsBriefingService,
    NewsCache,
    NewsItem,
)
from sentinelai.sidecar import (
    JSONRPC_INTERNAL_ERROR,
    JSONRPC_INVALID_PARAMS,
    JSONRPC_INVALID_REQUEST,
    JSONRPC_METHOD_NOT_FOUND,
    JSONRPC_PARSE_ERROR,
    SidecarServer,
    handle_request,
)
from sentinelai.voice import MicDeviceInfo, PushToTalkRecorder, VoiceTranscript


class _FakeTts:
    def __init__(self, *, available: bool = True) -> None:
        self.available = available
        self.spoken: list[str] = []
        self.stopped_count = 0

    @property
    def backend_id(self) -> str:
        return "fake-tts"

    def is_available(self) -> bool:
        return self.available

    def speak(self, text: str) -> None:
        self.spoken.append(text)

    def stop(self) -> None:
        self.stopped_count += 1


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
        del audio, sample_rate
        return VoiceTranscript(
            text=self._text,
            language="en",
            confidence=0.96,
            backend_id=self.backend_id,
            duration_s=0.4,
            untrusted_input=True,
        )


class _FakeStream:
    def __init__(self, callback: Any) -> None:
        self._callback = callback
        self.stopped = False
        self.closed = False

    def start(self) -> None:
        samples = np.full((1600, 1), 0.25, dtype=np.float32)
        self._callback(samples, 1600, None, None)

    def stop(self) -> None:
        self.stopped = True

    def close(self) -> None:
        self.closed = True


def test_health_ping_and_voice_devices() -> None:
    devices = [
        MicDeviceInfo(
            index=0,
            name="Studio Mic",
            max_input_channels=1,
            default_samplerate=16000.0,
            is_default=True,
        )
    ]
    tts = _FakeTts()
    server = SidecarServer(tts_backend=tts, device_lister=lambda: devices)

    ping_resp = handle_request(
        {"jsonrpc": "2.0", "id": 1, "method": "health.ping", "params": {}},
        server=server,
    )
    assert ping_resp is not None
    assert ping_resp["result"]["status"] == "ok"
    assert ping_resp["result"]["version"] == "0.1.0"
    assert isinstance(ping_resp["result"]["python_pid"], int)

    dev_resp = handle_request(
        {"jsonrpc": "2.0", "id": 2, "method": "voice.devices", "params": {}},
        server=server,
    )
    assert dev_resp is not None
    assert dev_resp["result"]["devices"] == [
        {
            "index": 0,
            "name": "Studio Mic",
            "max_input_channels": 1,
            "default_samplerate": 16000.0,
            "is_default": True,
        }
    ]

    speak_resp = handle_request(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "voice.speak",
            "params": {"text": "Ready for approval."},
        },
        server=server,
    )
    assert speak_resp is not None
    assert speak_resp["result"] == {"spoken": True, "backend_id": "fake-tts"}
    assert tts.spoken == ["Ready for approval."]

    stop_resp = handle_request(
        {"jsonrpc": "2.0", "id": 4, "method": "voice.stop", "params": {}},
        server=server,
    )
    assert stop_resp is not None
    assert stop_resp["result"] == {"stopped": True, "backend_id": "fake-tts"}
    assert tts.stopped_count == 1

    ptt_resp = handle_request(
        {"jsonrpc": "2.0", "id": 5, "method": "voice.ptt_status", "params": {}},
        server=server,
    )
    assert ptt_resp is not None
    assert ptt_resp["result"]["state"] == "IDLE"
    assert ptt_resp["result"]["mic_permission_granted"] is False
    assert ptt_resp["result"]["recording_active"] is False


def test_ai_interpret_deterministic_and_secret_redaction() -> None:
    server = SidecarServer()
    resp = handle_request(
        {
            "jsonrpc": "2.0",
            "id": "ai-1",
            "method": "ai.interpret",
            "params": {
                "prompt": "show ram usage",
                "provider": "none",
                "model": None,
                "base_url": None,
                "allowed_roots": ["C:\\Users\\Dell\\Documents"],
            },
        },
        server=server,
    )
    assert resp is not None
    result = resp["result"]
    assert result["provider_id"] == "null"
    assert len(result["requests"]) == 1
    req = result["requests"][0]
    assert req["source"] == {"kind": "desktop_ui"}
    assert req["operation"] == {"operation": "get_memory_info", "parameters": {}}


def test_news_briefing_offline_with_temp_cache(tmp_path: Path) -> None:
    cache = NewsCache(cache_path=tmp_path / "news_cache.json")
    item = NewsItem(
        title="Local AI tooling update",
        summary="Offline summary test.",
        source_name="Test Feed",
        category="technology",
        published_utc="2026-12-21T10:00:00Z",
        link="https://feeds.bbci.co.uk/news/technology-1",
        content_hash="abc123",
    )
    cache.save([item], categories=["technology"])

    def _factory(prefs: BriefingPreferences, provider: Any) -> NewsBriefingService:
        return NewsBriefingService(
            preferences=prefs,
            cache=cache,
            provider=provider,
        )

    server = SidecarServer(news_cache=cache, news_service_factory=_factory)
    resp = handle_request(
        {
            "jsonrpc": "2.0",
            "id": 10,
            "method": "news.briefing",
            "params": {
                "categories": ["technology"],
                "max_stories": 5,
                "offline_only": True,
                "provider": "none",
                "model": None,
            },
        },
        server=server,
    )
    assert resp is not None
    result = resp["result"]
    assert result["from_cache"] is True
    assert result["offline"] is True
    assert len(result["retrieved_facts"]) == 1
    assert result["retrieved_facts"][0]["title"] == "Local AI tooling update"
    assert result["summary"]["summary_source"] == "extractive_fallback"


def test_jsonrpc_error_handling_and_redaction() -> None:
    server = SidecarServer(tts_backend=_FakeTts(available=False))

    parse_err = handle_request("{not json", server=server)
    assert parse_err is not None
    assert parse_err["error"]["code"] == JSONRPC_PARSE_ERROR

    invalid_req = handle_request(
        {"jsonrpc": "1.0", "id": 1, "method": "health.ping"}, server=server
    )
    assert invalid_req is not None
    assert invalid_req["error"]["code"] == JSONRPC_INVALID_REQUEST

    missing_method = handle_request(
        {"jsonrpc": "2.0", "id": 2, "method": "no.such.method", "params": {}},
        server=server,
    )
    assert missing_method is not None
    assert missing_method["error"]["code"] == JSONRPC_METHOD_NOT_FOUND

    bad_params = handle_request(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "ai.interpret",
            "params": {"prompt": "Bearer sk-secret1234567890", "provider": "invalid"},
        },
        server=server,
    )
    assert bad_params is not None
    assert bad_params["error"]["code"] == JSONRPC_INVALID_PARAMS
    assert "sk-secret1234567890" not in bad_params["error"]["message"]

    tts_err = handle_request(
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "voice.speak",
            "params": {"text": "hello"},
        },
        server=server,
    )
    assert tts_err is not None
    assert tts_err["error"]["code"] == JSONRPC_INTERNAL_ERROR


def test_sidecar_subprocess_stdio_roundtrip_and_clean_eof() -> None:
    requests = [
        {"jsonrpc": "2.0", "id": 1, "method": "health.ping", "params": {}},
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "ai.interpret",
            "params": {"prompt": "show ram usage", "provider": "none"},
        },
    ]
    stdin_payload = "".join(json.dumps(req) + "\n" for req in requests)

    proc = subprocess.run(
        [sys.executable, "-m", "sentinelai.sidecar"],
        input=stdin_payload,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    lines = [line for line in proc.stdout.splitlines() if line.strip()]
    assert len(lines) == 2

    ping_resp = json.loads(lines[0])
    assert ping_resp["id"] == 1
    assert ping_resp["result"]["status"] == "ok"

    ai_resp = json.loads(lines[1])
    assert ai_resp["id"] == 2
    assert ai_resp["result"]["requests"][0]["operation"] == {
        "operation": "get_memory_info",
        "parameters": {},
    }


def test_voice_ptt_permission_denial_start_stop_and_cancel() -> None:
    def _recorder_factory(
        *, mic_permission_granted: bool, device: int | str | None = None
    ) -> PushToTalkRecorder:
        return PushToTalkRecorder(
            mic_permission_granted=mic_permission_granted,
            device=device,
            stream_factory=lambda **kw: _FakeStream(kw["callback"]),
        )

    server = SidecarServer(
        stt_backend=_FakeStt("sentinel show ram usage"),
        recorder_factory=_recorder_factory,
    )

    denied = handle_request(
        {
            "jsonrpc": "2.0",
            "id": 100,
            "method": "voice.ptt_start",
            "params": {"mic_permission_granted": False},
        },
        server=server,
    )
    assert denied is not None
    assert denied["error"]["code"] == JSONRPC_INTERNAL_ERROR
    assert "permission denied" in denied["error"]["message"].lower()

    started = handle_request(
        {
            "jsonrpc": "2.0",
            "id": 101,
            "method": "voice.ptt_start",
            "params": {
                "mic_permission_granted": True,
                "device_index": 0,
                "wake_word_enabled": True,
            },
        },
        server=server,
    )
    assert started is not None
    assert started["result"] == {"state": "LISTENING", "recording_active": True}

    stopped = handle_request(
        {
            "jsonrpc": "2.0",
            "id": 102,
            "method": "voice.ptt_stop",
            "params": {"provider": "none", "model": None},
        },
        server=server,
    )
    assert stopped is not None
    stop_res = stopped["result"]
    assert stop_res["state"] == "IDLE"
    assert stop_res["transcript"]["text"] == "sentinel show ram usage"
    assert stop_res["transcript"]["untrusted_input"] is True
    assert len(stop_res["requests"]) == 1
    assert stop_res["requests"][0]["source"] == {"kind": "desktop_ui"}
    assert stop_res["requests"][0]["operation"] == {
        "operation": "get_memory_info",
        "parameters": {},
    }

    started_again = handle_request(
        {
            "jsonrpc": "2.0",
            "id": 103,
            "method": "voice.ptt_start",
            "params": {"mic_permission_granted": True},
        },
        server=server,
    )
    assert started_again is not None
    assert started_again["result"]["recording_active"] is True

    cancelled = handle_request(
        {
            "jsonrpc": "2.0",
            "id": 104,
            "method": "voice.ptt_cancel",
            "params": {},
        },
        server=server,
    )
    assert cancelled is not None
    assert cancelled["result"] == {"state": "CANCELLED", "recording_active": False}
