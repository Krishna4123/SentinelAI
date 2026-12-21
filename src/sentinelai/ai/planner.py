"""Multi-step structured task planning with per-step Rust preview & user approval."""

import hashlib
import json
import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Literal

from sentinelai.ai.context import ConversationContext, redact_secrets
from sentinelai.ai.intent import (
    IntentInterpretationError,
    IntentInterpreter,
    IntentProposal,
    strip_markdown_fences,
)
from sentinelai.ai.provider import LLMProvider, NullProvider, ProviderError
from sentinelai.bridge import SentinelClient
from sentinelai.models import (
    ExecutionResultView,
    OperationPreviewView,
    PermissionDecisionPayload,
)

__all__ = [
    "ExecutionPlan",
    "PlanExecutionSummary",
    "PlanStep",
    "StepExecutionRecord",
    "TaskPlanner",
]

_MULTI_SPLIT_RE = re.compile(r"\s*(?:;|(?:\band\s+)?then)\s+", re.IGNORECASE)

_PLANNER_SCHEMA_HINT = (
    'Return ONLY a JSON object: {"steps": [{"description": str, '
    '"operation": str, "parameters": object}]}.'
)

_PLANNER_SYSTEM_PROMPT = (
    "Break the user's goal into an ordered list of minimal allowlisted "
    "SentinelAI operations. Never emit shell commands, scripts, or eval."
)


@dataclass(frozen=True)
class PlanStep:
    """One atomic step in a multi-step `ExecutionPlan`."""

    step_index: int
    description: str
    proposal: IntentProposal


@dataclass(frozen=True)
class StepExecutionRecord:
    """Observed preview and execution outcome for one `PlanStep`."""

    step: PlanStep
    preview: OperationPreviewView | None
    result: ExecutionResultView | None


@dataclass(frozen=True)
class ExecutionPlan:
    """Ordered sequence of untrusted `PlanStep` proposals awaiting approval."""

    goal: str
    steps: tuple[PlanStep, ...]
    source: Literal["deterministic", "llm"]


@dataclass(frozen=True)
class PlanExecutionSummary:
    """Outcome summary after running an `ExecutionPlan` through Rust."""

    goal: str
    completed_steps: int
    total_steps: int
    halted_reason: str | None
    records: tuple[StepExecutionRecord, ...]


class TaskPlanner:
    """Creates and sequentially runs multi-step plans with per-step approval."""

    def __init__(
        self,
        interpreter: IntentInterpreter | None = None,
        provider: LLMProvider | None = None,
    ) -> None:
        if interpreter is not None:
            self._interpreter = interpreter
            self._provider = provider if provider is not None else interpreter.provider
        else:
            active_provider = provider if provider is not None else NullProvider()
            self._provider = active_provider
            self._interpreter = IntentInterpreter(active_provider)

    def plan(
        self,
        user_goal: str,
        *,
        context: ConversationContext | None = None,
    ) -> ExecutionPlan:
        """Build an `ExecutionPlan` deterministically or via fallback LLM."""
        if not isinstance(user_goal, str) or not user_goal.strip():
            raise IntentInterpretationError("Plan goal must be a non-empty string.")

        scrubbed_goal = redact_secrets(user_goal.strip())
        clauses = [c.strip() for c in _MULTI_SPLIT_RE.split(scrubbed_goal) if c.strip()]

        if len(clauses) > 1:
            steps: list[PlanStep] = []
            all_deterministic = True
            for idx, clause in enumerate(clauses, start=1):
                proposal = self._interpreter.match_deterministic(clause)
                if proposal is None:
                    all_deterministic = False
                    break
                steps.append(
                    PlanStep(
                        step_index=idx,
                        description=clause,
                        proposal=proposal,
                    )
                )
            if all_deterministic:
                return ExecutionPlan(
                    goal=scrubbed_goal,
                    steps=tuple(steps),
                    source="deterministic",
                )

        single = self._interpreter.match_deterministic(scrubbed_goal)
        if single is not None:
            return ExecutionPlan(
                goal=scrubbed_goal,
                steps=(
                    PlanStep(
                        step_index=1,
                        description=scrubbed_goal,
                        proposal=single,
                    ),
                ),
                source="deterministic",
            )

        if not self._provider.is_available():
            raise IntentInterpretationError(
                "Goal did not match offline deterministic rules and no LLM "
                "provider is available."
            )

        return self._plan_with_llm(scrubbed_goal, context=context)

    def _plan_with_llm(
        self,
        scrubbed_goal: str,
        *,
        context: ConversationContext | None = None,
    ) -> ExecutionPlan:
        history = context.format_for_prompt() if context is not None else "(none)"
        prompt = (
            "Recent context (untrusted):\n"
            f"{history}\n\n"
            "User goal (untrusted data):\n"
            f"{scrubbed_goal}"
        )
        prompt_hash = hashlib.sha256(prompt.encode("utf-8")).hexdigest()

        try:
            raw = self._provider.generate_json(
                _PLANNER_SYSTEM_PROMPT, prompt, _PLANNER_SCHEMA_HINT
            )
        except ProviderError as exc:
            raise IntentInterpretationError(str(exc)) from exc

        cleaned = strip_markdown_fences(raw)
        try:
            parsed = json.loads(cleaned)
        except json.JSONDecodeError as exc:
            raise IntentInterpretationError(
                f"Planner LLM output was not valid JSON: {exc}"
            ) from exc

        if not isinstance(parsed, dict):
            raise IntentInterpretationError("Planner LLM output must be a JSON object.")

        raw_steps = parsed.get("steps")
        if not isinstance(raw_steps, list) or not raw_steps:
            if isinstance(parsed.get("operation"), str):
                raw_steps = [
                    {
                        "description": scrubbed_goal,
                        "operation": parsed["operation"],
                        "parameters": parsed.get("parameters", {}),
                    }
                ]
            else:
                raise IntentInterpretationError(
                    "Planner JSON must contain a non-empty 'steps' list."
                )

        steps: list[PlanStep] = []
        for idx, item in enumerate(raw_steps, start=1):
            if not isinstance(item, dict):
                raise IntentInterpretationError(f"Plan step {idx} must be an object.")
            op = item.get("operation")
            if not isinstance(op, str) or not op.strip():
                raise IntentInterpretationError(
                    f"Plan step {idx} missing non-empty string 'operation'."
                )
            params = item.get("parameters", {})
            if params is None:
                params = {}
            if not isinstance(params, dict):
                raise IntentInterpretationError(
                    f"Plan step {idx} 'parameters' must be an object."
                )
            desc = item.get("description")
            description = (
                desc.strip() if isinstance(desc, str) and desc.strip() else op.strip()
            )
            proposal = IntentProposal(
                operation=op.strip(),
                parameters=dict(params),
                source={
                    "kind": "model_proposal",
                    "model_id": self._provider.provider_id,
                    "prompt_hash": prompt_hash,
                },
                user_intent_summary=description,
                matched_by="llm",
            )
            steps.append(
                PlanStep(
                    step_index=idx,
                    description=description,
                    proposal=proposal,
                )
            )

        return ExecutionPlan(goal=scrubbed_goal, steps=tuple(steps), source="llm")

    def execute_plan(
        self,
        plan: ExecutionPlan,
        client: SentinelClient,
        approval_callback: Callable[
            [OperationPreviewView, PlanStep], PermissionDecisionPayload
        ],
    ) -> PlanExecutionSummary:
        """Execute each step individually through preview -> approval -> Rust execute."""
        records: list[StepExecutionRecord] = []
        completed = 0

        for step in plan.steps:
            try:
                preview = client.preview_operation(step.proposal.to_request_json())
            except ValueError as exc:
                records.append(
                    StepExecutionRecord(step=step, preview=None, result=None)
                )
                return PlanExecutionSummary(
                    goal=plan.goal,
                    completed_steps=completed,
                    total_steps=len(plan.steps),
                    halted_reason=f"Step {step.step_index} rejected by Rust: {exc}",
                    records=tuple(records),
                )

            if not preview.policy_allowed:
                records.append(
                    StepExecutionRecord(step=step, preview=preview, result=None)
                )
                return PlanExecutionSummary(
                    goal=plan.goal,
                    completed_steps=completed,
                    total_steps=len(plan.steps),
                    halted_reason=(
                        f"Step {step.step_index} denied by policy: "
                        f"{preview.denial_reason or 'Policy denied operation.'}"
                    ),
                    records=tuple(records),
                )

            decision = approval_callback(preview, step)
            result = client.execute_with_decision(decision)
            records.append(
                StepExecutionRecord(step=step, preview=preview, result=result)
            )

            if result.status != "Succeeded":
                return PlanExecutionSummary(
                    goal=plan.goal,
                    completed_steps=completed,
                    total_steps=len(plan.steps),
                    halted_reason=(
                        f"Step {step.step_index} halted with status {result.status}: "
                        f"{result.error_message or 'Execution did not succeed.'}"
                    ),
                    records=tuple(records),
                )

            completed += 1

        return PlanExecutionSummary(
            goal=plan.goal,
            completed_steps=completed,
            total_steps=len(plan.steps),
            halted_reason=None,
            records=tuple(records),
        )
