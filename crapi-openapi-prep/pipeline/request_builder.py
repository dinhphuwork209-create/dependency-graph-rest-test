"""Build request templates from api-model.json without sending HTTP traffic.

The generated request-plan.json is a template: values such as ``{{input.email}}``
must be supplied by a later runner or by a human before an HTTP request is made.
"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit


def load_json(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8-sig") as file:
        value = json.load(file)
    if not isinstance(value, dict):
        raise ValueError(f"Expected a JSON object in {path}")
    return value


def normalize_name(value: str) -> str:
    return re.sub(r"[^a-z0-9]", "", value.lower())


def slot(name: str) -> str:
    """Return a visible placeholder, not a guessed secret or realistic value."""
    safe_name = re.sub(r"[^A-Za-z0-9_.-]", "_", name)
    return "{{input." + safe_name + "}}"


def schema_template(schema: Any, prefix: str = "body") -> Any:
    """Create a JSON-shaped template from the API Model's summarized schema."""
    if not isinstance(schema, dict):
        return slot(prefix)

    properties = schema.get("properties")
    if isinstance(properties, dict):
        result = {}
        for name, child in properties.items():
            # Include optional fields too, so the template exposes the whole
            # request shape. Their requiredness is reported separately below.
            child_prefix = f"{prefix}.{name}"
            result[name] = schema_template(child, child_prefix)
        return result

    schema_type = schema.get("type")
    if schema_type == "array":
        return [slot(prefix + "[]")]
    if schema.get("format") == "binary":
        return "{{file." + re.sub(r"[^A-Za-z0-9_.-]", "_", prefix) + "}}"
    if schema_type == "object":
        return {}
    return slot(prefix)


def input_locations(operation: dict[str, Any]) -> dict[str, list[str]]:
    """Map field names to where the request template expects them."""
    found: dict[str, list[str]] = {}
    for parameter in operation.get("parameters", []):
        name = parameter.get("name")
        location = parameter.get("in", "unknown")
        if name:
            found.setdefault(normalize_name(name), []).append(
                f"{location}.{name}"
            )

    def walk(schema: Any, prefix: str = "body") -> None:
        if not isinstance(schema, dict):
            return
        properties = schema.get("properties", {})
        if isinstance(properties, dict):
            for name, child in properties.items():
                field_path = f"{prefix}.{name}"
                found.setdefault(normalize_name(name), []).append(field_path)
                walk(child, field_path)
        if isinstance(schema.get("items"), dict):
            walk(schema["items"], prefix + "[]")
        for key in ("allOf", "oneOf", "anyOf"):
            for part in schema.get(key, []):
                walk(part, prefix)

    request_body = operation.get("request_body") or {}
    for content in request_body.get("content", []):
        walk(content.get("schema", {}))
    return found


def build_operation_template(
    operation: dict[str, Any], base_url: str, bindings: list[dict[str, Any]]
) -> dict[str, Any]:
    method = operation.get("method", "GET").upper()
    path = operation.get("path", "/")
    parameters = operation.get("parameters", [])

    # Replace each OpenAPI path variable with an explicit input slot.
    path_slots = {}

    def replace_path_parameter(match: re.Match[str]) -> str:
        name = match.group(1)
        path_slots[name] = slot("path." + name)
        return path_slots[name]

    templated_path = re.sub(r"\{([^{}]+)\}", replace_path_parameter, path)

    query = {}
    headers = {}
    parameter_inputs = []
    for parameter in parameters:
        name = parameter.get("name", "")
        location = parameter.get("in", "unknown")
        value = slot(location + "." + name)
        parameter_inputs.append({
            "name": name,
            "in": location,
            "required": bool(parameter.get("required", False)),
            "schema": parameter.get("schema", {}),
            "value_template": value,
        })
        if location == "query":
            query[name] = value
        elif location == "header":
            headers[name] = value

    body_template = None
    body_content_types = []
    body_required_fields = []
    body_optional_fields = []
    request_body = operation.get("request_body") or {}
    content_options = request_body.get("content", [])
    for content in content_options:
        media_type = content.get("media_type", "application/json")
        body_content_types.append(media_type)
    if content_options:
        selected = content_options[0]
        media_type = selected.get("media_type", "application/json")
        body_schema = selected.get("schema", {})
        body_template = schema_template(body_schema)
        body_properties = body_schema.get("properties", {}) if isinstance(body_schema, dict) else {}
        required_names = set(body_schema.get("required", [])) if isinstance(body_schema, dict) else set()
        for name, child in body_properties.items():
            is_required = name in required_names or bool(
                child.get("required", False) if isinstance(child, dict) else False
            )
            (body_required_fields if is_required else body_optional_fields).append(name)
        if media_type != "multipart/form-data":
            headers.setdefault("Content-Type", media_type)
        # Multipart boundaries are generated by the HTTP client at send time.
        else:
            headers.setdefault("Content-Type", "multipart/form-data (client adds boundary)")

    if not any(name.lower() == "accept" for name in headers):
        response_types = [
            content.get("media_type", "")
            for response in operation.get("responses", [])
            for content in response.get("content", [])
        ]
        json_type = next((t for t in response_types if "json" in t), None)
        if json_type:
            headers["Accept"] = json_type

    # Build an absolute URL using the API's declared server, with a CLI override.
    parts = urlsplit(base_url.rstrip("/"))
    absolute_url_template = urlunsplit(
        (parts.scheme, parts.netloc, parts.path.rstrip("/") + templated_path,
         "", "")
    )

    security = operation.get("security", [])
    har_only = operation.get("schema_status") == "unknown_from_inventory_only"
    observation = operation.get("har_observation") or {}

    return {
        "operation_id": operation.get("id", ""),
        "method": method,
        "path_template": templated_path,
        "url_template": absolute_url_template,
        "parameters": parameter_inputs,
        "query_template": query,
        "headers_template": headers,
        "body_content_types": body_content_types,
        "request_body_required": bool(request_body.get("required", False)),
        "body_required_fields": body_required_fields,
        "body_optional_fields": body_optional_fields,
        "body_template": body_template,
        "expected_response_statuses": [
            str(response.get("status"))
            for response in operation.get("responses", [])
            if response.get("status") is not None
        ],
        "auth": {
            "required_by_spec": bool(security),
            "security_requirements": security,
            "authorization_value": "{{auth.authorization}}" if security else None,
        },
        "candidate_value_sources": bindings,
        "schema_status": (
            "unknown_from_inventory_only" if har_only else "from_openapi"
        ),
        "observed_har_request_count": observation.get("request_count"),
        "observed_fields_without_schema": (
            observation.get("request_field_names", []) if har_only else []
        ),
    }


def build_plan(
    api_model: dict[str, Any], graph: dict[str, Any] | None, base_url: str
) -> dict[str, Any]:
    operations = api_model.get("operations", [])
    operation_by_id = {op.get("id"): op for op in operations if op.get("id")}
    bindings_by_target: dict[str, list[dict[str, Any]]] = {}

    if graph:
        for edge in graph.get("edges", []):
            target_id = edge.get("to")
            source_id = edge.get("from")
            source_op = operation_by_id.get(source_id, {})
            target_op = operation_by_id.get(target_id, {})
            source_field = ""
            evidence = edge.get("evidence", [])
            if evidence:
                source_field = evidence[0].get("producer_field", "")
            field = edge.get("field", "")
            locations = input_locations(target_op).get(normalize_name(field), [])
            bindings_by_target.setdefault(target_id, []).append({
                "source_operation": source_id,
                "source_field_candidate": source_field,
                "target_field": field,
                "target_locations": locations,
                "confidence": edge.get("confidence", "candidate"),
                "review_before_use": True,
                "note": (
                    "Graph edge is a hypothesis; verify the value and direction "
                    "before wiring it into a live request."
                ),
            })

    templates = [
        build_operation_template(
            operation,
            base_url,
            bindings_by_target.get(operation.get("id"), []),
        )
        for operation in operations
    ]

    return {
        "plan_version": 1,
        "template_only": True,
        "http_requests_sent": 0,
        "base_url": base_url,
        "counts": {
            "operations": len(templates),
            "operations_with_body": sum(
                item["body_template"] is not None for item in templates
            ),
            "har_only_without_schema": sum(
                item["schema_status"] == "unknown_from_inventory_only"
                for item in templates
            ),
        },
        "instructions": [
            "Replace {{...}} placeholders with approved test values before sending requests.",
            "Candidate graph bindings require review; they are not automatically applied.",
            "For multipart/form-data, let the HTTP client add the boundary header.",
            "HAR-only operations have no inferred body or response schema.",
        ],
        "requests": templates,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", type=Path, default=Path("api-model.json"))
    parser.add_argument("--graph", type=Path, default=Path("dependency-graph.json"))
    parser.add_argument("--base-url", help="Override the server URL in the API Model")
    parser.add_argument("--output", type=Path, default=Path("request-plan.json"))
    args = parser.parse_args()

    model = load_json(args.model)
    graph = load_json(args.graph) if args.graph.exists() else None
    default_url = next(iter(model.get("source", {}).get("server_urls", [])), "")
    base_url = (args.base_url or default_url).rstrip("/")
    if not base_url:
        parser.error("No server URL found; pass --base-url")

    plan = build_plan(model, graph, base_url)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(plan, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    print(f"Created request templates: {args.output}")
    print(json.dumps(plan["counts"], ensure_ascii=False))
    print("No HTTP requests were sent.")


if __name__ == "__main__":
    main()
