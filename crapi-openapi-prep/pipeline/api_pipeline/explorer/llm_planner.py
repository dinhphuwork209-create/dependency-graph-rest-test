"""Ask an LLM to select one validated next operation; never sends API requests."""
from __future__ import annotations

import json
import os
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

try:
    from request_runner import run as run_workflow
except ModuleNotFoundError:
    from pipeline.request_runner import run as run_workflow
from .executor import request_plan_for_candidate, workflow_from_candidate
from .planner import required_inputs, target_locations
from .seeds import generate_required_inputs

LOCAL_LLM_HOSTS = {"localhost", "127.0.0.1", "::1"}


def _producer_fields(edge: dict[str, Any]) -> set[str]:
    har = edge.get("har_evidence") or {}
    fields = {
        item.get("response_field")
        for item in har.get("matching_identifier_fields", [])
        if item.get("response_field")
    }
    if not fields:
        fields = {
            item.get("producer_field")
            for item in edge.get("evidence", [])
            if item.get("producer_field")
        }
    return fields


def _available_variables(edge: dict[str, Any], variables: list[dict[str, Any]]) -> list[dict[str, Any]]:
    fields = _producer_fields(edge)
    matches = []
    for variable in variables:
        if variable.get("producer_operation") != edge.get("from"):
            continue
        source_field = variable.get("response_path") or variable.get("source_field")
        if source_field and source_field in fields:
            matches.append(variable)
    return matches


def build_operation_catalogue(
    model: dict[str, Any],
    graph: dict[str, Any],
    request_plan: dict[str, Any],
    state: dict[str, Any] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]]]:
    """Build only operations whose required values have safe known sources."""
    state = state or {}
    variables = [
        item for item in state.get("available_variables", [])
        if isinstance(item, dict) and item.get("name")
    ]
    completed = set(state.get("completed_operations", []))
    attempted = set(state.get("attempted_operations", []))
    model_ops = {
        item.get("id"): item for item in model.get("operations", [])
        if item.get("id")
    }
    request_ops = {
        item.get("operation_id"): item for item in request_plan.get("requests", [])
        if item.get("operation_id")
    }
    incoming: dict[str, list[dict[str, Any]]] = {}
    for edge in graph.get("edges", []):
        if edge.get("from") and edge.get("to") and edge.get("field"):
            incoming.setdefault(edge["to"], []).append(edge)

    catalogue: list[dict[str, Any]] = []
    plans: dict[str, dict[str, Any]] = {}
    for operation_id, request in request_ops.items():
        if operation_id in completed or operation_id in attempted:
            continue
        operation = model_ops.get(operation_id)
        if not operation:
            continue
        requirements = required_inputs(request)
        dependencies: dict[str, list[tuple[dict[str, Any], list[dict[str, Any]]]]] = {}
        for edge in incoming.get(operation_id, []):
            if (edge.get("har_evidence") or {}).get("binding_status") != "unique_target_field":
                continue
            for location in target_locations(request, edge["field"]):
                dependencies.setdefault(location, []).append(
                    (edge, _available_variables(edge, variables))
                )

        seed_requirements = [
            item for item in requirements
            if item["workflow_key"] not in dependencies
        ]
        seeds = generate_required_inputs(operation, seed_requirements)
        seed_values = dict(seeds["values"])
        unresolved = list(seeds["unresolved"])
        bindings = []
        for location, sources in dependencies.items():
            if not any(item["workflow_key"] == location for item in requirements):
                continue
            matches = [var for _edge, values in sources for var in values]
            unique = {
                (
                    var.get("name"),
                    var.get("producer_operation"),
                    var.get("response_path") or var.get("source_field"),
                ): var
                for var in matches
            }
            if len(sources) == 1 and len(unique) == 1:
                edge = sources[0][0]
                variable = next(iter(unique.values()))
                bindings.append({
                    "target": location,
                    "variable": variable["name"],
                    "producer_operation": edge["from"],
                    "response_path": variable.get("response_path") or variable.get("source_field"),
                    "field": edge["field"],
                })
            else:
                unresolved.append({
                    "workflow_key": location,
                    "reason": "dependency_value_unavailable_or_ambiguous",
                })

        seeded = set(seed_values)
        bound = {item["target"] for item in bindings}
        unresolved_keys = {item.get("workflow_key") for item in unresolved}
        for item in requirements:
            key = item["workflow_key"]
            if key not in seeded and key not in bound and key not in unresolved_keys:
                unresolved.append({"workflow_key": key, "reason": "no_safe_input_source"})
        if unresolved:
            continue

        method = str(request.get("method", "GET")).upper()
        write = method not in {"GET", "HEAD", "OPTIONS"}
        catalogue.append({
            "operation_id": operation_id,
            "method": method,
            "path": request.get("path_template", ""),
            "summary": operation.get("summary", ""),
            "required_inputs": [item["workflow_key"] for item in requirements],
            "input_plan": {
                "schema_seed_fields": sorted(seed_values),
                "variable_bindings": bindings,
                "unresolved_fields": [],
            },
            "auth_required": bool((request.get("auth") or {}).get("required_by_spec")),
            "write_operation": write,
            "explicit_approval_required": write,
            "expected_response_statuses": request.get("expected_response_statuses", []),
        })
        plans[operation_id] = {
            "seed_inputs": seed_values,
            "variable_bindings": bindings,
            "unresolved_inputs": [],
        }
    catalogue.sort(key=lambda item: item["operation_id"])
    return catalogue, plans


def sanitize_state(state: dict[str, Any] | None) -> dict[str, Any]:
    """Pass response metadata only; discard raw values, headers, and response bodies."""
    state = state or {}
    variables = []
    for item in state.get("available_variables", []):
        if isinstance(item, dict):
            variables.append({
                key: item[key]
                for key in ("name", "producer_operation", "response_path", "source_field", "type")
                if key in item
            })
    classification = state.get("last_status_classification")
    safe_classification = None
    if isinstance(classification, dict):
        safe_classification = {
            key: classification[key]
            for key in ("code", "category", "name", "is_success", "retryable", "openapi_expected")
            if key in classification
        }
    return {
        "completed_operations": [
            str(item) for item in state.get("completed_operations", [])
        ],
        "attempted_operations": [
            str(item) for item in state.get("attempted_operations", [])
        ],
        "last_operation_id": state.get("last_operation_id"),
        "last_outcome": state.get("last_outcome"),
        "last_status_classification": safe_classification,
        "last_response_json_keys": [
            str(item)[:100] for item in state.get("last_response_json_keys", [])
        ],
        "available_variables": variables,
    }


def validate_proposal(raw: dict[str, Any], catalogue: list[dict[str, Any]]) -> dict[str, Any]:
    """Reject arbitrary operations and model-generated request values."""
    allowed = {"decision", "operation_id", "reason", "confidence"}
    if not isinstance(raw, dict) or set(raw) - allowed:
        raise ValueError("LLM proposal has unexpected fields")
    decision = raw.get("decision")
    reason = raw.get("reason")
    confidence = raw.get("confidence")
    if decision not in {"continue", "stop"}:
        raise ValueError("LLM decision must be continue or stop")
    if not isinstance(reason, str) or not reason.strip() or len(reason) > 500:
        raise ValueError("LLM reason must be a non-empty string up to 500 characters")
    if isinstance(confidence, bool) or not isinstance(confidence, (int, float)) or not 0 <= confidence <= 1:
        raise ValueError("LLM confidence must be between 0 and 1")
    if decision == "stop":
        if raw.get("operation_id") not in {None, ""}:
            raise ValueError("A stop proposal must not select an operation")
        return {"decision": "stop", "reason": reason.strip(), "confidence": float(confidence)}
    by_id = {item["operation_id"]: item for item in catalogue}
    operation_id = raw.get("operation_id")
    if operation_id not in by_id:
        raise ValueError("LLM selected an operation outside the validated catalogue")
    return {
        "decision": "continue",
        "operation_id": operation_id,
        "reason": reason.strip(),
        "confidence": float(confidence),
        "operation": by_id[operation_id],
    }


def llm_completion(
    *,
    base_url: str,
    model: str,
    api_key: str,
    goal: str,
    state: dict[str, Any],
    catalogue: list[dict[str, Any]],
    dependency_edges: list[dict[str, Any]],
    timeout: float = 45,
) -> dict[str, Any]:
    system_prompt = (
        "You are a next-step API test planner. Select exactly one operation from the eligible catalogue, or stop. "
        "Use the dependency edges and sanitized prior response metadata. Never invent operation IDs, request values, "
        "identifiers, credentials, or dependencies. Return JSON only with decision (continue or stop), operation_id "
        "(catalogue ID or null), reason, and confidence from 0 to 1."
    )
    payload = {
        "goal": goal,
        "state": state,
        "eligible_operations": catalogue,
        "dependency_edges": dependency_edges,
    }
    body = {
        "model": model,
        "temperature": 0,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": json.dumps(payload, ensure_ascii=False)},
        ],
        "response_format": {"type": "json_object"},
    }
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = "Bearer " + api_key
    request = Request(
        base_url.rstrip("/") + "/chat/completions",
        data=json.dumps(body, ensure_ascii=False).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    try:
        with urlopen(request, timeout=timeout) as response:
            response_json = json.loads(response.read().decode("utf-8"))
    except HTTPError as error:
        raise RuntimeError(f"LLM provider returned HTTP {error.code}") from None
    except URLError as error:
        raise RuntimeError(f"Could not connect to LLM provider: {error.reason}") from None
    try:
        content = response_json["choices"][0]["message"]["content"]
        proposal = json.loads(content)
    except (KeyError, IndexError, TypeError, json.JSONDecodeError):
        raise ValueError("LLM response was not the expected JSON proposal") from None
    if not isinstance(proposal, dict):
        raise ValueError("LLM response must be a JSON object")
    return proposal


def recommend_next_request(
    *,
    model: dict[str, Any],
    graph: dict[str, Any],
    request_plan: dict[str, Any],
    state: dict[str, Any] | None,
    goal: str,
    completion=llm_completion,
) -> dict[str, Any]:
    """Get one validated recommendation; never sends a request to the API under test."""
    catalogue, input_plans = build_operation_catalogue(model, graph, request_plan, state)
    if not catalogue:
        return {
            "recommendation_version": 1,
            "mode": "recommendation_only",
            "proposal": {
                "decision": "stop",
                "reason": "Không có operation nào có thể cấp input an toàn.",
            },
            "counts": {"eligible_operations": 0, "dependency_edges_sent": 0},
            "notes": [
                "Không gửi request tới API đích.",
                "Không gửi input thô hoặc response body cho LLM.",
            ],
        }

    llm_base = os.environ.get("LLM_API_BASE", "https://api.openai.com/v1")
    llm_model = os.environ.get("LLM_MODEL", "")
    api_key = os.environ.get("LLM_API_KEY", "")
    parsed_base = urlsplit(llm_base)
    if not llm_model:
        raise ValueError("Set LLM_MODEL to the model name supported by your provider")
    if parsed_base.scheme not in {"http", "https"} or not parsed_base.hostname:
        raise ValueError("LLM_API_BASE must be an http(s) URL with a hostname")
    if not api_key and parsed_base.hostname not in LOCAL_LLM_HOSTS:
        raise ValueError("Set LLM_API_KEY for a remote provider, or configure a local provider")

    eligible_ids = {item["operation_id"] for item in catalogue}
    edges = [
        {
            "from": edge.get("from"),
            "to": edge.get("to"),
            "field": edge.get("field"),
            "type": edge.get("type"),
            "binding_status": (edge.get("har_evidence") or {}).get("binding_status"),
        }
        for edge in graph.get("edges", [])
        if edge.get("from") in eligible_ids or edge.get("to") in eligible_ids
    ]
    raw = completion(
        base_url=llm_base,
        model=llm_model,
        api_key=api_key,
        goal=goal,
        state=sanitize_state(state),
        catalogue=catalogue,
        dependency_edges=edges,
    )
    proposal = validate_proposal(raw, catalogue)
    if proposal["decision"] == "continue":
        proposal["input_plan"] = input_plans[proposal["operation_id"]]

    return {
        "recommendation_version": 1,
        "mode": "recommendation_only",
        "proposal": proposal,
        "llm": {"provider_host": parsed_base.hostname, "model": llm_model},
        "counts": {
            "eligible_operations": len(catalogue),
            "dependency_edges_sent": len(edges),
        },
        "notes": [
            "Đây chỉ là đề xuất; không gửi request tới API đích.",
            "LLM chỉ được chọn operation trong catalogue đã kiểm tra.",
            "Giá trị input thật và response body không được gửi cho LLM.",
            "Operation ghi dữ liệu cần được duyệt trước khi tích hợp thực thi.",
        ],
    }


def run_recommendation(
    *,
    recommendation: dict[str, Any],
    request_plan: dict[str, Any],
    graph: dict[str, Any],
    base_url: str,
    allowed_hosts: set[str],
    execute: bool = False,
    prior_state: dict[str, Any] | None = None,
    state_output=None,
    timeout: float = 10,
    delay: float = 0,
) -> dict[str, Any] | None:
    """Render or execute exactly one validated recommendation through the shared runner."""
    proposal = recommendation.get("proposal", {})
    if proposal.get("decision") != "continue":
        return None
    operation = proposal["operation"]
    input_plan = proposal.get("input_plan", {})
    save_map: dict[str, str] = {}
    for edge in graph.get("edges", []):
        if edge.get("from") != operation["operation_id"]:
            continue
        if (edge.get("har_evidence") or {}).get("binding_status") != "unique_target_field":
            continue
        fields = _producer_fields(edge)
        if fields:
            response_path = sorted(fields)[0]
            variable_name = "next_" + operation["operation_id"] + "_" + response_path.replace(".", "_")
            save_map[variable_name] = response_path

    request = next(
        (item for item in request_plan.get("requests", [])
         if item.get("operation_id") == operation["operation_id"]),
        None,
    )
    if request is None:
        raise ValueError("Recommended operation is missing from the request plan")
    planned_step = {
        "operation_id": operation["operation_id"],
        "method": operation["method"],
        "has_request_body": request.get("body_template") is not None,
        "seed_inputs": input_plan.get("seed_inputs", {}),
        "bindings": [
            {
                "workflow_key": item["target"],
                "variable": item["variable"],
            }
            for item in input_plan.get("variable_bindings", [])
        ],
        "save": save_map,
    }
    candidate = {"candidate_id": "llm-recommendation", "steps": [planned_step]}
    workflow = workflow_from_candidate(candidate)
    scoped_plan = request_plan_for_candidate(request_plan, candidate)
    report = run_workflow(
        scoped_plan,
        workflow,
        execute=execute,
        base_url=base_url,
        timeout=timeout,
        delay=delay,
        max_requests=1,
        allowed_hosts=allowed_hosts,
        prior_state=prior_state,
        state_output=state_output,
    )
    return {
        "mode": report["mode"],
        "operation_id": operation["operation_id"],
        "request_steps": report["steps"],
        "workflow_summary": report.get("workflow_summary"),
        "planned_output_variables": sorted(save_map),
        "http_requests_sent": report["http_requests_sent"],
    }


def preview_recommendation(**kwargs) -> dict[str, Any] | None:
    """Backward-compatible preview-only wrapper."""
    kwargs["execute"] = False
    kwargs.pop("state_output", None)
    return run_recommendation(**kwargs)
