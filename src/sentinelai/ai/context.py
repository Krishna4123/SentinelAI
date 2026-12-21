"""Bounded conversation context and secret redaction for AI intent handling."""

import re
from collections import deque
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Literal

__all__ = ["ConversationContext", "ConversationTurn", "redact_secrets"]

TurnRole = Literal["user", "assistant", "system"]

_BEARER_RE = re.compile(r"(?i)\b(Bearer)\s+[A-Za-z0-9._~+/=-]+")
_KV_SECRET_RE = re.compile(
    r"(?i)\b([A-Z0-9_]*(?:API_KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL))\s*([=:])\s*([^\s,;'\"]+)"
)
_PREFIX_SECRET_RE = re.compile(
    r"\b(?:sk-[A-Za-z0-9_-]{8,}|ghp_[A-Za-z0-9]{10,}|AIza[0-9A-Za-z_-]{10,})"
)


def redact_secrets(text: str) -> str:
    """Scrub common secret/token patterns from text before storing or prompting."""
    if not isinstance(text, str):
        raise TypeError(f"text must be a str, got {type(text).__name__}")
    scrubbed = _BEARER_RE.sub(r"\1 [REDACTED]", text)
    scrubbed = _KV_SECRET_RE.sub(r"\1\2[REDACTED]", scrubbed)
    scrubbed = _PREFIX_SECRET_RE.sub("[REDACTED]", scrubbed)
    return scrubbed


@dataclass(frozen=True)
class ConversationTurn:
    """One redacted conversation turn retained in the sliding context window."""

    role: TurnRole
    content: str
    timestamp_utc: str
    operation: str | None = None


class ConversationContext:
    """Bounded sliding-window history of recent conversation turns."""

    def __init__(self, max_turns: int = 10) -> None:
        if isinstance(max_turns, bool) or not isinstance(max_turns, int):
            raise TypeError(f"max_turns must be an int, got {type(max_turns).__name__}")
        if max_turns < 1:
            raise ValueError(f"max_turns must be at least 1, got {max_turns}")
        self._max_turns = max_turns
        self._turns: deque[ConversationTurn] = deque(maxlen=max_turns)

    @property
    def max_turns(self) -> int:
        """Maximum number of turns retained in memory."""
        return self._max_turns

    @property
    def turns(self) -> tuple[ConversationTurn, ...]:
        """Return retained turns in chronological order."""
        return tuple(self._turns)

    def add_turn(
        self,
        role: TurnRole,
        content: str,
        *,
        operation: str | None = None,
    ) -> ConversationTurn:
        """Redact secrets from `content` and append a turn to the sliding window."""
        if role not in {"user", "assistant", "system"}:
            raise ValueError(f"Unsupported role {role!r}")
        turn = ConversationTurn(
            role=role,
            content=redact_secrets(content),
            timestamp_utc=datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            operation=operation,
        )
        self._turns.append(turn)
        return turn

    def clear(self) -> None:
        """Clear all stored conversation turns."""
        self._turns.clear()

    def to_prompt_messages(self) -> list[dict[str, str]]:
        """Render retained turns as role/content message dicts."""
        return [{"role": turn.role, "content": turn.content} for turn in self._turns]

    def format_for_prompt(self) -> str:
        """Render bounded history as an untrusted reference block for LLM prompts."""
        if not self._turns:
            return "(no prior turns)"
        lines = [f"[{turn.role}] {turn.content}" for turn in self._turns]
        return "\n".join(lines)
