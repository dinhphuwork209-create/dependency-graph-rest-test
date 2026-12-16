"""Validate API model and dependency graph structure before planning calls."""
from __future__ import annotations

import argparse
import csv
import json
import re
from collections import Counter
from pathlib import Path


def norm(value: str) -> str:
    return re.sub(r"[^a-z0-9]", "", str(value).lower())


def read_json(path: Path, optional: bool = False):
    if optional and not path.exists():
        return {}
    return json.loads(path.read_text(encoding="utf-8-sig"))


def schema_field_names(schema: dict, prefix: str = "") -> set[str]:
    found: set[str] = set()
    properties = schema.get("properties", {}) if isinstance(schema, dict) else {}
    if isinstance(properties, dict):
        for name, child in properties.items():
            path = f"{prefix}.{name}" if prefix else name
            found.update({norm(name), norm(path)})
            if isinstance(child, dict):
                found.update(schema_field_names(child, path))
    if isinstance(schema, dict):
        if isinstance(schema.get("items"), dict):
            found.update(schema_field_names(schema["items"], prefix))
        for key in ("allOf", "oneOf", "anyOf"):
            for branch in schema.get(key, []):
                found.update(schema_field_names(branch, prefix))
    return found


def operation_inputs(operation: dict) -> set[str]:
    fields = {norm(item.get("name", "")) for item in operation.get("parameters", [])}
    fields.update(norm(item) for item in operation.get("har_observation", {}).get("request_field_names", []))
    for content in (operation.get("request_body") or {}).get("content", []):
        fields.update(schema_field_names(content.get("schema", {})))
    return {field for field in fields if field}


def operation_outputs(operation: dict) -> set[str]:
    fields = {norm(item) for item in operation.get("har_observation", {}).get("response_json_keys", [])}
    for response in operation.get("responses", []):
        for content in response.get("content", []):
            fields.update(schema_field_names(content.get("schema", {})))
    return {field for field in fields if field}


def validate(model: dict, graph: dict, evidence: dict, inventory_path: Path | None = None) -> dict:
    errors: list[dict] = []
    warnings: list[dict] = []
    operations = model.get("operations", [])
    op_ids = [op.get("id") for op in operations if op.get("id")]
    duplicate_ids = sorted(key for key, count in Counter(op_ids).items() if count > 1)
    for op_id in duplicate_ids:
        errors.append({"code": "duplicate_operation_id", "operation_id": op_id})
    for index, op in enumerate(operations):
        if not op.get("id") or not op.get("method") or not op.get("path"):
            errors.append({"code": "incomplete_operation", "index": index})

    node_ids = [node.get("id") for node in graph.get("nodes", []) if node.get("id")]
    node_set = set(node_ids)
    duplicate_nodes = sorted(key for key, count in Counter(node_ids).items() if count > 1)
    for node_id in duplicate_nodes:
        errors.append({"code": "duplicate_graph_node", "operation_id": node_id})
    for op_id in sorted(set(op_ids) - node_set):
        errors.append({"code": "operation_missing_graph_node", "operation_id": op_id})
    for node_id in sorted(node_set - set(op_ids)):
        errors.append({"code": "graph_node_missing_operation", "operation_id": node_id})

    op_by_id = {op.get("id"): op for op in operations if op.get("id")}
    dangling = []
    blank_fields = []
    unbound_targets = []
    missing_sources = []
    schema_only_edges = []
    for edge in graph.get("edges", []):
        source, target, field = edge.get("from"), edge.get("to"), edge.get("field", "")
        if source not in node_set or target not in node_set:
            dangling.append({"from": source, "to": target})
            continue
        if not field:
            blank_fields.append({
                "from": source,
                "to": target,
                "har_value_matches": (edge.get("har_evidence") or {}).get("matching_identifier_value_count", 0),
            })
        target_fields = operation_inputs(op_by_id.get(target, {}))
        if field and norm(field) not in target_fields and norm(field).split(".")[-1] not in target_fields:
            unbound_targets.append({"from": source, "to": target, "field": field})
        source_fields = operation_outputs(op_by_id.get(source, {}))
        has_har_value_match = int((edge.get("har_evidence") or {}).get("matching_identifier_value_count", 0) or 0) > 0
        if not has_har_value_match:
            for item in edge.get("evidence", []):
                producer_field = norm(item.get("producer_field", ""))
                if producer_field and producer_field not in source_fields and producer_field.split(".")[0] not in source_fields:
                    missing_sources.append({"from": source, "to": target, "producer_field": item.get("producer_field")})
                    break
        if not int((edge.get("har_evidence") or {}).get("matching_identifier_value_count", 0) or 0):
            schema_only_edges.append({"from": source, "to": target, "field": field})
    for item in dangling:
        errors.append({"code": "dangling_graph_edge", **item})
    for item in blank_fields:
        warnings.append({"code": "edge_missing_target_field", **item})
    for item in unbound_targets:
        warnings.append({"code": "edge_target_field_missing_from_operation", **item})
    for item in missing_sources:
        warnings.append({"code": "edge_source_field_missing_from_operation", **item})
    if schema_only_edges:
        warnings.append({
            "code": "schema_only_candidate_edges_need_review",
            "count": len(schema_only_edges),
            "sample": schema_only_edges[:10],
        })

    observed_without_edge = []
    edges_by_pair = {(edge.get("from"), edge.get("to")): edge for edge in graph.get("edges", [])}
    for flow in evidence.get("observed_identifier_value_flows", []):
        pair = (flow.get("from"), flow.get("to"))
        edge = edges_by_pair.get(pair)
        if not edge:
            observed_without_edge.append({"from": pair[0], "to": pair[1]})
        elif not edge.get("field"):
            observed_without_edge.append({"from": pair[0], "to": pair[1], "code": "edge_missing_target_field"})
    for item in observed_without_edge:
        warnings.append({"code": "har_flow_not_bindable", **item})

    unobserved_openapi = [
        op.get("id") for op in operations
        if "openapi" in (op.get("source") or [])
        and not int((op.get("har_observation") or {}).get("request_count") or 0)
    ]
    har_only = [
        {"method": op.get("method"), "path": op.get("path")}
        for op in operations if op.get("schema_status") == "unknown_from_inventory_only"
    ]
    for op in har_only:
        warnings.append({"code": "har_only_schema_unknown", **op})

    filtered_har_routes = 0
    if inventory_path and inventory_path.exists():
        with inventory_path.open("r", encoding="utf-8-sig", newline="") as source_file:
            rows = list(csv.DictReader(source_file))
        filtered_har_routes = sum(int(row.get("requests") or 0) for row in rows if row.get("filter_reason"))

    total_ids = len(evidence.get("observed_identifier_value_flows", []))
    bindable_ids = sum(
        1 for flow in evidence.get("observed_identifier_value_flows", [])
        if (edge := edges_by_pair.get((flow.get("from"), flow.get("to")))) and edge.get("field")
    )
    return {
        "report_version": 1,
        "status": "failed" if errors else ("pass_with_warnings" if warnings else "pass"),
        "counts": {
            "operations": len(operations),
            "openapi_operations": model.get("counts", {}).get("openapi_operations", 0),
            "har_only_operations": len(har_only),
            "openapi_operations_unobserved_in_har": len(unobserved_openapi),
            "graph_nodes": len(graph.get("nodes", [])),
            "graph_edges": len(graph.get("edges", [])),
            "schema_only_candidate_edges": len(schema_only_edges),
            "har_observed_identifier_flows": total_ids,
            "har_flows_with_target_binding": bindable_ids,
            "filtered_frontend_requests": filtered_har_routes,
            "errors": len(errors),
            "warnings": len(warnings),
        },
        "errors": errors,
        "warnings": warnings,
        "limitations": [
            "A structurally valid edge can still be semantically wrong; warnings require review before autonomous execution.",
            "An operation absent from HAR is unobserved, not necessarily invalid.",
        ],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", required=True, type=Path)
    parser.add_argument("--graph", required=True, type=Path)
    parser.add_argument("--har-evidence", type=Path)
    parser.add_argument("--inventory", type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    model = read_json(args.model)
    graph = read_json(args.graph)
    evidence = read_json(args.har_evidence, optional=True) if args.har_evidence else {}
    report = validate(model, graph, evidence, args.inventory)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"Quality gate: {report['status']}; errors={len(report['errors'])}; warnings={len(report['warnings'])}")
    print(f"Report: {args.output}")
    if report["errors"]:
        raise SystemExit(2)


if __name__ == "__main__":
    main()
