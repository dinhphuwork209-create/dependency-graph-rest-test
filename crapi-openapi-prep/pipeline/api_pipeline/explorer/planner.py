"""Build reviewable exploration workflows from HAR-confirmed ID flows.

This module plans calls only. It never sends HTTP requests.
"""
from __future__ import annotations

import copy
import re
from typing import Any

from .seeds import generate_required_inputs


def normalize(value: str) -> str:
    return re.sub(r"[^a-z0-9]", "", str(value).lower())


def required_inputs(request: dict[str, Any]) -> list[dict[str, str]]:
    """List required values that must be supplied before a workflow executes."""
    values = []
    for parameter in request.get("parameters", []):
        if parameter.get("required") and parameter.get("name"):
            values.append({
                "location": parameter.get("in", "unknown"),
                "name": parameter["name"],
                "workflow_key": f"{parameter.get('in', 'unknown')}.{parameter['name']}",
            })
    for name in request.get("body_required_fields", []):
        values.append({"location": "body", "name": name, "workflow_key": f"body.{name}"})
    return values


def target_locations(request: dict[str, Any], field: str) -> list[str]:
    for binding in request.get("candidate_value_sources", []):
        if normalize(binding.get("target_field", "")) == normalize(field):
            return list(binding.get("target_locations", []))
    return [
        f"{parameter.get('in', 'unknown')}.{parameter['name']}"
        for parameter in request.get("parameters", [])
        if normalize(parameter.get("name", "")) == normalize(field)
    ]


def _refresh_candidate(candidate: dict[str, Any]) -> None:
    """Recalculate execution gates after composing multiple observed flows."""
    steps = candidate["steps"]
    writes = [step["operation_id"] for step in steps if step.get("method") not in {"GET", "HEAD", "OPTIONS"}]
    unsupported = sorted({
        media_type
        for step in steps
        for media_type in step.get("body_content_types", [])
        if "json" not in media_type.lower()
    })
    unresolved = sum(len(step.get("unresolved_inputs", [])) for step in steps)
    candidate["execution_requirements"] = {
        "seed_inputs_required": unresolved > 0,
        "generated_seed_input_count": sum(len(step.get("seed_inputs", {})) for step in steps),
        "unresolved_seed_input_count": unresolved,
        "auth_required": any(step.get("auth_required") for step in steps),
        "write_operations": writes,
        "explicit_execution_approval_required": bool(writes),
        "unsupported_content_types": unsupported,
    }
    candidate["status"] = (
        "blocked_unsupported_request_type" if unsupported
        else "needs_dependency_or_user_input" if unresolved
        else "ready_for_preview"
    )


def _compose_candidates(base_candidates: list[dict[str, Any]], max_steps: int = 4) -> list[dict[str, Any]]:
    """Join HAR-confirmed edges where one flow's consumer produces the next ID."""
    composed: list[dict[str, Any]] = []
    seen_paths = {
        tuple(step["operation_id"] for step in item["steps"])
        for item in base_candidates
    }

    def extend(path: dict[str, Any], bindings: list[dict[str, Any]], match_counts: list[int]) -> None:
        if len(path["steps"]) >= max_steps:
            return
        last_operation = path["steps"][-1]["operation_id"]
        known_operations = {step["operation_id"] for step in path["steps"]}
        for edge_candidate in base_candidates:
            edge_steps = edge_candidate["steps"]
            if edge_steps[0]["operation_id"] != last_operation:
                continue
            next_operation = edge_steps[-1]["operation_id"]
            if next_operation in known_operations:
                continue

            new_path = copy.deepcopy(path)
            middle = new_path["steps"][-1]
            middle.setdefault("save", {}).update(edge_steps[0].get("save", {}))
            new_path["steps"].extend(copy.deepcopy(edge_steps[1:]))
            path_bindings = bindings + [copy.deepcopy(edge_candidate["field_binding"])]
            path_counts = match_counts + [edge_candidate.get("value_match_count", 0)]
            operation_path = tuple(step["operation_id"] for step in new_path["steps"])
            if operation_path in seen_paths:
                continue
            seen_paths.add(operation_path)
            new_path["candidate_id"] = f"flow-{len(base_candidates) + len(composed) + 1:03d}"
            new_path["confidence"] = "har_observed_composed_candidate"
            new_path["value_match_count"] = sum(path_counts)
            new_path.pop("field_binding", None)
            new_path["field_bindings"] = path_bindings
            new_path["sequence"] = list(operation_path)
            new_path["max_step_count"] = max_steps
            _refresh_candidate(new_path)
            composed.append(new_path)
            extend(new_path, path_bindings, path_counts)

    for base in base_candidates:
        extend(
            copy.deepcopy(base),
            [copy.deepcopy(base["field_binding"])],
            [base.get("value_match_count", 0)],
        )
    return composed


def build_exploration_plan(
    model: dict[str, Any],
    graph: dict[str, Any],
    evidence: dict[str, Any],
    request_plan: dict[str, Any],
    quality: dict[str, Any],
    project_name: str,
) -> dict[str, Any]:
    """Create direct and composed workflows from exact HAR identifier matches."""
    if quality.get("status") == "failed":
        raise ValueError("Quality report has structural errors; refusing to plan exploration")

    model_ops = {op.get("id"): op for op in model.get("operations", []) if op.get("id")}
    request_ops = {op.get("operation_id"): op for op in request_plan.get("requests", []) if op.get("operation_id")}
    edges = {(edge.get("from"), edge.get("to")): edge for edge in graph.get("edges", [])}
    flows = evidence.get("observed_identifier_value_flows", [])
    candidates = []
    skipped = []

    for flow in flows:
        source_id, target_id = flow.get("from"), flow.get("to")
        edge = edges.get((source_id, target_id))
        if not edge or not edge.get("field"):
            skipped.append({"from": source_id, "to": target_id, "reason": "missing_graph_binding"})
            continue
        if (edge.get("har_evidence") or {}).get("binding_status") != "unique_target_field":
            skipped.append({"from": source_id, "to": target_id, "reason": "ambiguous_har_binding"})
            continue
        source_model, target_model = model_ops.get(source_id), model_ops.get(target_id)
        source_request, target_request = request_ops.get(source_id), request_ops.get(target_id)
        if not all((source_model, target_model, source_request, target_request)):
            skipped.append({"from": source_id, "to": target_id, "reason": "operation_missing_from_model_or_plan"})
            continue

        locations = target_locations(target_request, edge["field"])
        if not locations:
            skipped.append({"from": source_id, "to": target_id, "reason": "target_field_not_in_request_template", "field": edge["field"]})
            continue

        variable = f"auto_{len(candidates) + 1}_{normalize(edge['field']) or 'value'}"
        source_fields = sorted({
            item.get("response_field")
            for item in (edge.get("har_evidence") or {}).get("matching_identifier_fields", [])
            if item.get("response_field")
        })
        if not source_fields:
            source_fields = [item.get("producer_field") for item in edge.get("evidence", []) if item.get("producer_field")]
        save_field = source_fields[0] if source_fields else ""
        source_requirements = required_inputs(source_request)
        target_requirements = [
            item for item in required_inputs(target_request)
            if item["workflow_key"] not in locations
        ]
        source_seeds = generate_required_inputs(source_model, source_requirements)
        target_seeds = generate_required_inputs(target_model, target_requirements)
        steps = [
            {
                "operation_id": source_id,
                "method": source_request.get("method"),
                "has_request_body": source_request.get("body_template") is not None,
                "body_content_types": source_request.get("body_content_types", []),
                "role": "produce_identifier",
                "required_inputs": source_requirements,
                "seed_inputs": source_seeds["values"],
                "unresolved_inputs": source_seeds["unresolved"],
                "save": {variable: save_field} if save_field else {},
                "auth_required": bool((source_request.get("auth") or {}).get("required_by_spec")),
            },
            {
                "operation_id": target_id,
                "method": target_request.get("method"),
                "has_request_body": target_request.get("body_template") is not None,
                "body_content_types": target_request.get("body_content_types", []),
                "role": "consume_identifier",
                "required_inputs": target_requirements,
                "seed_inputs": target_seeds["values"],
                "unresolved_inputs": target_seeds["unresolved"],
                "bindings": [
                    {
                        "workflow_key": location,
                        "variable": variable,
                        "target_field": edge["field"],
                        "producer_fields_observed": source_fields,
                        "evidence_count": flow.get("value_match_count", 0),
                    }
                    for location in locations
                ],
                "auth_required": bool((target_request.get("auth") or {}).get("required_by_spec")),
            },
        ]
        writes = [step["operation_id"] for step in steps if step["method"] not in {"GET", "HEAD", "OPTIONS"}]
        unsupported_content_types = sorted({
            media_type
            for step in steps
            for media_type in step.get("body_content_types", [])
            if "json" not in media_type.lower()
        })
        unresolved_count = len(source_seeds["unresolved"]) + len(target_seeds["unresolved"])
        candidates.append({
            "candidate_id": f"flow-{len(candidates) + 1:03d}",
            "confidence": "har_observed_candidate",
            "value_match_count": flow.get("value_match_count", 0),
            "field_binding": {
                "producer_fields": source_fields,
                "consumer_field": edge["field"],
                "consumer_locations": locations,
            },
            "steps": steps,
            "execution_requirements": {
                "seed_inputs_required": unresolved_count > 0,
                "generated_seed_input_count": len(source_seeds["values"]) + len(target_seeds["values"]),
                "unresolved_seed_input_count": unresolved_count,
                "auth_required": any(step["auth_required"] for step in steps),
                "write_operations": writes,
                "explicit_execution_approval_required": bool(writes),
                "unsupported_content_types": unsupported_content_types,
            },
            "status": (
                "blocked_unsupported_request_type" if unsupported_content_types
                else "needs_dependency_or_user_input" if unresolved_count
                else "ready_for_preview"
            ),
        })

    composed = _compose_candidates(candidates)
    candidates.extend(composed)

    return {
        "plan_version": 1,
        "project": project_name,
        "mode": "plan_only",
        "source_files": {
            "model": "api-model.json",
            "graph": "dependency-graph-enriched.json",
            "har_evidence": "har-sequence-evidence.json",
            "quality_report": "quality-report.json",
        },
        "quality_status": quality.get("status", "unknown"),
        "counts": {
            "confirmed_flow_candidates": len(candidates),
            "direct_flow_candidates": len(candidates) - len(composed),
            "composed_multi_step_candidates": len(composed),
            "maximum_steps_in_composed_candidate": max((len(item["steps"]) for item in composed), default=0),
            "skipped_flows": len(skipped),
            "schema_only_graph_edges_excluded": quality.get("counts", {}).get("schema_only_candidate_edges", 0),
        },
        "candidates": candidates,
        "skipped_flows": skipped,
        "limitations": [
            "Only exact identifier-value matches observed in HAR are planned automatically.",
            "Generated seed values are schema-based and deterministic; unresolved identifiers are never guessed.",
            "This file is a plan only: it does not send HTTP requests.",
            "Schema-only candidate edges are excluded until a later planner phase validates them.",
            "Composed workflows are limited to four API steps and require each adjacent ID flow to be independently observed in HAR.",
        ],
    }
