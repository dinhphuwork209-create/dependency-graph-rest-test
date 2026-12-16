"""Bounded LLM recommendation/execution loop for one API project."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .llm_planner import recommend_next_request, run_recommendation


def run_llm_loop(
    *,
    model: dict[str, Any],
    graph: dict[str, Any],
    request_plan: dict[str, Any],
    goal: str,
    project: str,
    base_url: str,
    allowed_hosts: set[str],
    state: dict[str, Any] | None = None,
    state_output: Path | None = None,
    execute: bool = False,
    allow_writes: bool = False,
    max_steps: int = 5,
    timeout: float = 10,
    delay: float = 0.2,
    completion=None,
) -> dict[str, Any]:
    """Recommend one step at a time; preview once by default, execute only when opted in."""
    if max_steps < 1 or max_steps > 20:
        raise ValueError("max_steps must be between 1 and 20")
    if execute and state_output is None:
        raise ValueError("Execution requires a local state_output path to preserve response dependencies")

    current_state = state or {}
    iterations = []
    stop_reason = "max_steps_reached"
    requests_sent = 0

    for index in range(1, max_steps + 1):
        call_kwargs = {
            "model": model,
            "graph": graph,
            "request_plan": request_plan,
            "state": current_state,
            "goal": goal,
        }
        if completion is not None:
            call_kwargs["completion"] = completion
        recommendation = recommend_next_request(**call_kwargs)
        proposal = recommendation.get("proposal", {})
        if proposal.get("decision") == "stop":
            stop_reason = "llm_stopped"
            iterations.append({
                "iteration": index,
                "decision": "stop",
                "reason": proposal.get("reason", "LLM selected stop"),
            })
            break

        operation = proposal["operation"]
        operation_id = operation["operation_id"]
        if not execute:
            preview = run_recommendation(
                recommendation=recommendation,
                request_plan=request_plan,
                graph=graph,
                base_url=base_url,
                allowed_hosts=allowed_hosts,
                execute=False,
                timeout=timeout,
            )
            iterations.append({
                "iteration": index,
                "decision": "continue",
                "operation_id": operation_id,
                "reason": proposal.get("reason"),
                "confidence": proposal.get("confidence"),
                "run": preview,
            })
            stop_reason = "preview_requires_response_before_next_recommendation"
            break

        if operation.get("write_operation") and not allow_writes:
            iterations.append({
                "iteration": index,
                "decision": "continue",
                "operation_id": operation_id,
                "reason": proposal.get("reason"),
                "status": "approval_required",
            })
            stop_reason = "write_requires_allow_writes"
            break

        try:
            step_run = run_recommendation(
                recommendation=recommendation,
                request_plan=request_plan,
                graph=graph,
                base_url=base_url,
                allowed_hosts=allowed_hosts,
                execute=True,
                prior_state=current_state,
                state_output=state_output,
                timeout=timeout,
                delay=delay,
            )
        except (ValueError, RuntimeError, OSError) as error:
            iterations.append({
                "iteration": index,
                "decision": "continue",
                "operation_id": operation_id,
                "reason": proposal.get("reason"),
                "status": "execution_error",
                "error": str(error),
            })
            stop_reason = "execution_error"
            break
        requests_sent += step_run.get("http_requests_sent", 0)
        status = (step_run.get("workflow_summary") or {}).get("status", "unknown")
        iterations.append({
            "iteration": index,
            "decision": "continue",
            "operation_id": operation_id,
            "reason": proposal.get("reason"),
            "confidence": proposal.get("confidence"),
            "run": step_run,
        })
        if state_output and state_output.is_file():
            current_state = json.loads(state_output.read_text(encoding="utf-8-sig"))
        if (step_run.get("workflow_summary") or {}).get("steps_with_response", 0) == 0:
            stop_reason = "no_response_to_analyze"
            break
        stop_reason = "response_outcome_" + str(status)
        stop_reason = "max_steps_reached"

    return {
        "loop_report_version": 1,
        "project": project,
        "mode": "executed" if execute else "preview_only",
        "goal": goal,
        "target_base_url": base_url,
        "iterations": iterations,
        "stop_reason": stop_reason,
        "http_requests_sent": requests_sent,
        "state_file": str(state_output) if execute and state_output else None,
        "notes": [
            "Preview makes one recommendation and renders one request; it cannot continue without a real response.",
            "LLM sees sanitized status/field metadata and dependency edges, not saved variable values or response bodies.",
            "API requests execute only with --execute; write operations additionally require --allow-writes.",
        ],
    }
