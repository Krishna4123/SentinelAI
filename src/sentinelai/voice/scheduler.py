"""Thread-safe model slot locking for 4 GB Quadro P1000 VRAM and 16 GB RAM."""

import threading
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Literal

__all__ = [
    "ModelSlotBusyError",
    "ModelSlotLock",
    "WorkloadKind",
]

WorkloadKind = Literal["cpu_stt", "gpu_stt", "gpu_llm"]

_VALID_WORKLOADS: frozenset[str] = frozenset({"cpu_stt", "gpu_stt", "gpu_llm"})

_CONFLICT_MATRIX: dict[str, frozenset[str]] = {
    # CPU STT lives in system RAM and may run concurrently with GPU LLM inference.
    "cpu_stt": frozenset({"cpu_stt", "gpu_stt"}),
    # GPU STT uses the 4 GB Quadro P1000 VRAM and cannot coexist with GPU LLM.
    "gpu_stt": frozenset({"cpu_stt", "gpu_stt", "gpu_llm"}),
    # GPU LLM uses the 4 GB Quadro P1000 VRAM and cannot coexist with GPU STT.
    "gpu_llm": frozenset({"gpu_stt", "gpu_llm"}),
}


class ModelSlotBusyError(TimeoutError):
    """Raised when a model workload slot cannot be acquired before timeout."""


def _validate_slot(slot: str) -> WorkloadKind:
    if not isinstance(slot, str) or slot not in _VALID_WORKLOADS:
        allowed = ", ".join(sorted(_VALID_WORKLOADS))
        raise ValueError(f"Unknown model slot {slot!r}; expected one of: {allowed}")
    return slot  # type: ignore[return-value]


class ModelSlotLock:
    """Thread-safe mutual exclusion for CPU/RAM and 4 GB VRAM model workloads."""

    def __init__(self) -> None:
        self._cond = threading.Condition(threading.Lock())
        self._active: dict[str, int] = {}

    @staticmethod
    def can_run_concurrently(slot_a: WorkloadKind, slot_b: WorkloadKind) -> bool:
        """Return True if two workload kinds are permitted to run at the same time."""
        valid_a = _validate_slot(slot_a)
        valid_b = _validate_slot(slot_b)
        return valid_b not in _CONFLICT_MATRIX[valid_a]

    @property
    def active_slots(self) -> tuple[WorkloadKind, ...]:
        """Return a snapshot of currently held workload slots."""
        with self._cond:
            result: list[WorkloadKind] = []
            for slot, count in self._active.items():
                for _ in range(count):
                    result.append(slot)  # type: ignore[arg-type]
            return tuple(result)

    def _has_conflict(self, slot: WorkloadKind) -> bool:
        conflicts = _CONFLICT_MATRIX[slot]
        return any(self._active.get(other, 0) > 0 for other in conflicts)

    def acquire(
        self,
        slot: WorkloadKind,
        *,
        blocking: bool = True,
        timeout: float | None = None,
    ) -> bool:
        """Acquire `slot`, blocking until conflicting workloads finish if requested."""
        valid_slot = _validate_slot(slot)
        if timeout is not None:
            if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
                raise TypeError("timeout must be a float or None")
            if timeout < 0.0:
                raise ValueError(f"timeout must be >= 0.0, got {timeout}")

        with self._cond:
            if not blocking:
                if self._has_conflict(valid_slot):
                    return False
                self._active[valid_slot] = self._active.get(valid_slot, 0) + 1
                return True

            if timeout is None:
                while self._has_conflict(valid_slot):
                    self._cond.wait()
            else:
                import time

                deadline = time.monotonic() + float(timeout)
                while self._has_conflict(valid_slot):
                    remaining = deadline - time.monotonic()
                    if remaining <= 0.0:
                        return False
                    self._cond.wait(timeout=remaining)

            self._active[valid_slot] = self._active.get(valid_slot, 0) + 1
            return True

    def release(self, slot: WorkloadKind) -> None:
        """Release a previously acquired `slot` and notify waiting threads."""
        valid_slot = _validate_slot(slot)
        with self._cond:
            count = self._active.get(valid_slot, 0)
            if count <= 0:
                raise RuntimeError(f"Cannot release unheld model slot {valid_slot!r}.")
            if count == 1:
                del self._active[valid_slot]
            else:
                self._active[valid_slot] = count - 1
            self._cond.notify_all()

    @contextmanager
    def hold(
        self,
        slot: WorkloadKind,
        *,
        blocking: bool = True,
        timeout: float | None = None,
    ) -> Iterator[WorkloadKind]:
        """Context manager acquiring `slot` and releasing it on exit."""
        acquired = self.acquire(slot, blocking=blocking, timeout=timeout)
        if not acquired:
            raise ModelSlotBusyError(
                f"Timed out waiting to acquire model slot {slot!r}."
            )
        try:
            yield slot
        finally:
            self.release(slot)
