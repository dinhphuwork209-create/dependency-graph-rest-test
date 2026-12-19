"""Bounded LLM recommendation/execution loop for one API project."""
from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from .llm_planner import recommend_next_request, run_recommendation
from .agents import (
    analyze_response, audit_request, audit_response, configure_request,
    llm_audit_request, llm_audit_response,
)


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
    agent_llms: dict[str, dict[str, str]] | None = None,
    file_inputs: dict[str, str] | None = None,
    initial_operation: str | None = None,
    allowed_write_operations: set[str] | None = None,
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
            "provider": (agent_llms or {}).get("request"),
            "file_inputs": file_inputs,
            "eligible_operation_ids": {initial_operation} if index == 1 and initial_operation else None,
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
        write_permission = allow_writes and (
            allowed_write_operations is None or operation_id in allowed_write_operations
        )
        preview = configure_request(
            recommendation=recommendation,
            request_plan=request_plan,
            graph=graph,
            base_url=base_url,
            allowed_hosts=allowed_hosts,
            timeout=timeout,
        )
        request_audit = audit_request(
            recommendation, preview, execute=execute, allow_writes=write_permission
        )
        if request_audit["passed"] and agent_llms and "audit" in agent_llms:
            try:
                model_review = llm_audit_request(
                    recommendation,
                    preview,
                    llm=agent_llms["audit"],
                    goal=goal,
                    execute=execute,
                    allow_writes=write_permission,
                )
                request_audit["model_review"] = model_review
                if model_review["decision"] == "block":
                    request_audit["passed"] = False
                    request_audit["findings"].append({"severity": "error", "code": "audit_agent_blocked"})
            except (ValueError, RuntimeError, OSError) as error:
                request_audit["passed"] = False
                request_audit["findings"].append({"severity": "error", "code": "audit_agent_unavailable"})
                request_audit["model_error"] = str(error)
        if not request_audit["passed"]:
            iterations.append({
                "iteration": index,
                "decision": "blocked_by_audit",
                "operation_id": operation_id,
                "request_agent": {
                    "operation_id": operation_id,
                    "feedback_from_response_agent": current_state.get("agent_feedback"),
                    "preview": preview,
                },
                "response_agent": analyze_response(None),
                "audit_agent": {"request": request_audit},
            })
            stop_reason = "request_audit_blocked"
            break
        if not execute:
            iterations.append({
                "iteration": index,
                "decision": "continue",
                "operation_id": operation_id,
                "reason": proposal.get("reason"),
                "confidence": proposal.get("confidence"),
                "request_agent": {
                    "operation_id": operation_id,
                    "feedback_from_response_agent": current_state.get("agent_feedback"),
                    "preview": preview,
                },
                "response_agent": analyze_response(None),
                "audit_agent": {"request": request_audit, "response": None},
                "run": preview,
            })
            stop_reason = "preview_requires_response_before_next_recommendation"
            break

        if operation.get("write_operation") and not write_permission:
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
        try:
            response_analysis = analyze_response(
                step_run,
                llm=(agent_llms or {}).get("response"),
            )
        except (ValueError, RuntimeError, OSError) as error:
            response_analysis = analyze_response(step_run)
            response_analysis["llm_error"] = str(error)
        response_audit = audit_response(step_run)
        if response_audit["passed"] and agent_llms and "audit" in agent_llms:
            try:
                model_review = llm_audit_response(step_run, llm=agent_llms["audit"])
                response_audit["model_review"] = model_review
                if model_review["decision"] == "block":
                    response_audit["passed"] = False
                    response_audit["findings"].append({"severity": "error", "code": "audit_agent_blocked"})
            except (ValueError, RuntimeError, OSError) as error:
                response_audit["passed"] = False
                response_audit["findings"].append({"severity": "error", "code": "audit_agent_unavailable"})
                response_audit["model_error"] = str(error)
        status = response_analysis.get("status", "unknown")
        iterations.append({
            "iteration": index,
            "decision": "continue",
            "operation_id": operation_id,
            "reason": proposal.get("reason"),
            "confidence": proposal.get("confidence"),
            "request_agent": {
                "operation_id": operation_id,
                "feedback_from_response_agent": current_state.get("agent_feedback"),
                "preview": preview,
            },
            "response_agent": response_analysis,
            "audit_agent": {"request": request_audit, "response": response_audit},
            "run": step_run,
        })
        if not response_audit["passed"]:
            stop_reason = "response_audit_blocked"
            break
        if state_output and state_output.is_file():
            current_state = json.loads(state_output.read_text(encoding="utf-8-sig"))
        current_state["agent_feedback"] = {
            key: response_analysis[key]
            for key in (
                "status", "http_status", "status_classification", "assertions_passed",
                "assertions_failed", "response_keys", "dependency_status",
                "recommended_adjustment",
            )
            if key in response_analysis
        }
        if (step_run.get("workflow_summary") or {}).get("steps_with_response", 0) == 0:
            stop_reason = "no_response_to_analyze"
            break
        stop_reason = "response_outcome_" + str(status)
        stop_reason = "max_steps_reached"
        if delay > 0 and index < max_steps:
            time.sleep(delay)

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
            "Request, response, and audit agents have separate report sections; execution stays behind request_runner.",
        ],
    }
