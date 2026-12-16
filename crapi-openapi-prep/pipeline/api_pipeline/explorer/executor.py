"""Execute planned workflows through the shared bounded request runner."""
from __future__ import annotations

import os
import json
from typing import Any

try:
    from request_runner import run as run_workflow
except ModuleNotFoundError:
    from pipeline.request_runner import run as run_workflow


def _put_nested(target: dict[str, Any], path: str, value: Any) -> None:
    parts = path.split(".")
    current = target
    for part in parts[:-1]:
        child = current.get(part)
        if not isinstance(child, dict):
            child = {}
            current[part] = child
        current = child
    current[parts[-1]] = value


def workflow_from_candidate(candidate: dict[str, Any]) -> dict[str, Any]:
    steps = []
    for planned in candidate.get("steps", []):
        inputs = dict(planned.get("seed_inputs", {}))
        for binding in planned.get("bindings", []):
            inputs[binding["workflow_key"]] = {"$var": binding["variable"]}
        step = {
            "operation_id": planned["operation_id"],
            "inputs": inputs,
        }
        save_map = planned.get("save", {})
        if save_map:
            step["save"] = save_map
        if planned.get("has_request_body"):
            body = {}
            for key, value in list(inputs.items()):
                if key.startswith("body."):
                    _put_nested(body, key[5:], value)
            step["body_override"] = body
            step["inputs"] = {key: value for key, value in inputs.items() if not key.startswith("body.")}
        steps.append(step)
    return {"name": candidate.get("candidate_id", "auto-flow"), "steps": steps}


def request_plan_for_candidate(request_plan: dict[str, Any], candidate: dict[str, Any]) -> dict[str, Any]:
    """Drop omitted optional query/header fields so they are not rendered as missing values."""
    scoped = json.loads(json.dumps(request_plan))
    templates = {item.get("operation_id"): item for item in scoped.get("requests", [])}
    for planned in candidate.get("steps", []):
        template = templates.get(planned.get("operation_id"))
        if not template:
            continue
        supplied = set(planned.get("seed_inputs", {}))
        supplied.update(binding.get("workflow_key", "") for binding in planned.get("bindings", []))
        for parameter in template.get("parameters", []):
            location, name = parameter.get("in"), parameter.get("name", "")
            if parameter.get("required") or f"{location}.{name}" in supplied:
                continue
            if location == "query":
                template.get("query_template", {}).pop(name, None)
            elif location == "header":
                template.get("headers_template", {}).pop(name, None)
    return scoped


def summarize_evaluation(report: dict[str, Any]) -> dict[str, Any]:
    """Expose per-step outcomes and dependency availability without response data."""
    summary = report.get("workflow_summary", {})
    return {
        "status": summary.get("status", "not_evaluated_preview"),
        "steps_planned": summary.get("steps_planned", len(report.get("steps", []))),
        "steps_with_response": summary.get("steps_with_response", 0),
        "steps": [
            {
                "step": step.get("step"),
                "operation_id": step.get("operation_id"),
                "http_status": step.get("status") if isinstance(step.get("status"), int) else None,
                "status_classification": step.get("status_classification"),
                "outcome": step.get("outcome", "not_evaluated_preview"),
                "assertions_passed": step.get("assertions_passed"),
                "data_dependencies": step.get("data_dependencies", []),
            }
            for step in report.get("steps", [])
        ],
    }


def execute_plan(
    exploration_plan: dict[str, Any],
    request_plan: dict[str, Any],
    *,
    base_url: str,
    allowed_hosts: set[str],
    execute: bool,
    allow_writes: bool,
    selected_candidates: set[str],
    timeout: float,
    delay: float,
    max_requests: int,
) -> dict[str, Any]:
    candidates = exploration_plan.get("candidates", [])
    known_ids = {item.get("candidate_id") for item in candidates}
    unknown = selected_candidates - known_ids
    if unknown:
        raise ValueError("Unknown candidate id(s): " + ", ".join(sorted(unknown)))
    if selected_candidates:
        candidates = [item for item in candidates if item.get("candidate_id") in selected_candidates]

    results = []
    sent = 0
    for candidate in candidates:
        cid = candidate.get("candidate_id", "unknown")
        requirements = candidate.get("execution_requirements", {})
        write_ops = requirements.get("write_operations", [])
        if candidate.get("status") != "ready_for_preview":
            results.append({"candidate_id": cid, "status": "skipped", "reason": "unresolved_seed_inputs"})
            continue
        if requirements.get("unsupported_content_types"):
            results.append({"candidate_id": cid, "status": "skipped", "reason": "unsupported_request_content_type"})
            continue
        if execute and requirements.get("auth_required") and not (
            os.environ.get("API_AUTHORIZATION") or os.environ.get("CRAPI_AUTHORIZATION")
        ):
            results.append({"candidate_id": cid, "status": "skipped", "reason": "authorization_not_configured"})
            continue
        if execute and write_ops:
            if not allow_writes:
                results.append({"candidate_id": cid, "status": "skipped", "reason": "write_operation_requires_allow_writes"})
                continue
            if cid not in selected_candidates:
                results.append({"candidate_id": cid, "status": "skipped", "reason": "write_operation_requires_explicit_candidate_selection"})
                continue
        request_count = len(candidate.get("steps", []))
        if sent + request_count > max_requests:
            results.append({"candidate_id": cid, "status": "skipped", "reason": "max_requests_reached"})
            continue
        workflow = workflow_from_candidate(candidate)
        scoped_plan = request_plan_for_candidate(request_plan, candidate)
        try:
            report = run_workflow(
                scoped_plan,
                workflow,
                execute=execute,
                base_url=base_url,
                timeout=timeout,
                delay=delay,
                max_requests=max_requests,
                allowed_hosts=allowed_hosts,
            )
            sent += report.get("http_requests_sent", 0)
            evaluation = summarize_evaluation(report)
            status = "preview_only" if not execute else evaluation["status"]
            results.append({
                "candidate_id": cid,
                "run_mode": report.get("mode"),
                "status": status,
                "evaluation": evaluation,
                "report": report,
            })
        except (ValueError, RuntimeError, OSError) as error:
            results.append({
                "candidate_id": cid,
                "run_mode": "executed" if execute else "preview_only",
                "status": "failed",
                "evaluation": {"status": "execution_error", "steps": []},
                "error": str(error),
            })

    return {
        "report_version": 2,
        "project": exploration_plan.get("project"),
        "mode": "executed" if execute else "preview_only",
        "target_base_url": base_url,
        "http_requests_sent": sent,
        "counts": {
            "candidates_considered": len(candidates),
            "candidates_completed_or_previewed": sum(item.get("run_mode") in {"executed", "preview_only"} and item.get("status") not in {"failed", "skipped"} for item in results),
            "candidates_passed": sum(item.get("status") == "passed" for item in results),
            "candidates_response_failed": sum(item.get("status") in {
                "failed", "blocked_dependency", "incomplete", "client_error",
                "server_error", "redirect", "informational", "unexpected_status",
                "assertion_failed",
            } for item in results),
            "candidates_not_evaluated_preview": sum(item.get("status") == "preview_only" for item in results),
            "candidates_skipped": sum(item.get("status") == "skipped" for item in results),
            "candidates_failed": sum(item.get("status") == "failed" for item in results),
        },
        "candidates": results,
        "notes": [
            "Preview mode sends no HTTP requests.",
            "In execute mode, each step reports its HTTP outcome and whether IDs required by later steps were found; response bodies are never included.",
            "Write operations execute only with --execute, --allow-writes, and explicit --candidate selection.",
            "Reports omit response bodies and authorization values.",
        ],
    }
