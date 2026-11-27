"""LLM-assisted input generation for a reviewed workflow, then local execution.

The LLM only receives operation/schema metadata and instructions for fields
marked with {"$llm": "..."}. It never receives API_AUTHORIZATION, static
workflow inputs, HAR values, or API responses. Without --execute, the generated
workflow is previewed; with --execute, request_runner sends it only to an
explicitly allowed host or loopback.

Provider configuration (OpenAI-compatible chat-completions API):
    LLM_API_BASE=https://api.openai.com/v1
    LLM_MODEL=<your model name>
    LLM_API_KEY=<your provider key>
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

from request_runner import load_json, run as run_workflow


SENSITIVE_FIELD = re.compile(
    r"(^|[^a-z])(id|uuid|password|passwd|token|otp|secret|authorization|cookie|email)([^a-z]|$)",
    re.IGNORECASE,
)


def find_llm_fields(value: Any, prefix: str = "") -> list[tuple[str, str]]:
    found = []
    if isinstance(value, dict) and set(value) == {"$llm"}:
        found.append((prefix, str(value["$llm"])))
    elif isinstance(value, dict):
        for key, child in value.items():
            child_path = f"{prefix}.{key}" if prefix else str(key)
            found.extend(find_llm_fields(child, child_path))
    elif isinstance(value, list):
        for index, child in enumerate(value):
            found.extend(find_llm_fields(child, f"{prefix}.{index}"))
    return found


def schema_for_slot(operation: dict[str, Any], slot_path: str) -> dict[str, Any]:
    parts = slot_path.split(".")
    location = parts[0] if parts else ""
    if location in {"path", "query", "header"} and len(parts) > 1:
        name = ".".join(parts[1:])
        for parameter in operation.get("parameters", []):
            if parameter.get("in") == location and parameter.get("name") == name:
                return parameter.get("schema", {})
        return {}
    if location == "body":
        schema = {}
        content = (operation.get("request_body") or {}).get("content", [])
        if content:
            schema = content[0].get("schema", {})
        for part in parts[1:]:
            if part.endswith("[]"):
                schema = schema.get("items", {}) if isinstance(schema, dict) else {}
                part = part[:-2]
            schema = schema.get("properties", {}).get(part, {}) if isinstance(schema, dict) else {}
        return schema if isinstance(schema, dict) else {}
    return {}


def validate_value(value: Any, schema: dict[str, Any], slot_path: str) -> None:
    expected = schema.get("type")
    valid = True
    if expected == "string":
        valid = isinstance(value, str)
    elif expected == "integer":
        valid = isinstance(value, int) and not isinstance(value, bool)
    elif expected == "number":
        valid = isinstance(value, (int, float)) and not isinstance(value, bool)
    elif expected == "boolean":
        valid = isinstance(value, bool)
    elif expected == "object":
        valid = isinstance(value, dict)
    elif expected == "array":
        valid = isinstance(value, list)
    if not valid:
        raise ValueError(f"LLM value for {slot_path} must have schema type {expected}")
    enum = schema.get("enum")
    if enum and value not in enum:
        raise ValueError(f"LLM value for {slot_path} is outside the declared enum")


def llm_completion(base_url: str, model: str, api_key: str,
                   goal: str, field_specs: list[dict[str, Any]],
                   timeout: float) -> dict[str, Any]:
    system_prompt = (
        "Generate benign, ordinary test values for the specified local API workflow. "
        "Return only a JSON object with one key, values, whose keys are the requested "
        "slot IDs and whose values match their JSON Schema types. Do not generate "
        "credentials, tokens, identifiers, attack strings, URLs to external systems, "
        "or instructions. Never invent a value for a field marked user-supplied."
    )
    user_payload = {"goal": goal, "fields": field_specs}
    body = {
        "model": model,
        "temperature": 0.2,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": json.dumps(user_payload, ensure_ascii=False)},
        ],
        "response_format": {"type": "json_object"},
    }
    url = base_url.rstrip("/") + "/chat/completions"
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = "Bearer " + api_key
    request = Request(
        url,
        data=json.dumps(body, ensure_ascii=False).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    try:
        with urlopen(request, timeout=timeout) as response:
            response_body = json.loads(response.read().decode("utf-8"))
    except HTTPError as error:
        raise RuntimeError(f"LLM provider returned HTTP {error.code}") from None
    except URLError as error:
        raise RuntimeError(f"Could not connect to LLM provider: {error.reason}") from None
    try:
        content = response_body["choices"][0]["message"]["content"]
        result = json.loads(content)
    except (KeyError, IndexError, TypeError, json.JSONDecodeError):
        raise ValueError("LLM response was not the expected JSON object") from None
    if not isinstance(result, dict) or not isinstance(result.get("values"), dict):
        raise ValueError("LLM response must contain a `values` object")
    return result["values"]


def replace_llm_markers(value: Any, values: dict[str, Any], prefix: str = "") -> Any:
    if isinstance(value, dict) and set(value) == {"$llm"}:
        if prefix not in values:
            raise ValueError(f"LLM did not provide a value for {prefix}")
        return values[prefix]
    if isinstance(value, dict):
        return {
            key: replace_llm_markers(
                child, values, f"{prefix}.{key}" if prefix else str(key)
            )
            for key, child in value.items()
        }
    if isinstance(value, list):
        return [
            replace_llm_markers(child, values, f"{prefix}.{index}")
            for index, child in enumerate(value)
        ]
    return value


def resolve_assert_refs(value: Any, generated: dict[str, Any], step_number: int) -> Any:
    if isinstance(value, dict) and set(value) == {"$input_ref"}:
        reference = str(value["$input_ref"])
        if not re.match(r"^\d+\.", reference):
            reference = f"{step_number}.{reference}"
        if reference not in generated:
            raise ValueError(f"Assertion refers to a value not generated by the LLM: {reference}")
        return generated[reference]
    if isinstance(value, dict):
        return {key: resolve_assert_refs(child, generated, step_number)
                for key, child in value.items()}
    if isinstance(value, list):
        return [resolve_assert_refs(child, generated, step_number) for child in value]
    return value


def prepare_workflow(plan: dict[str, Any], model: dict[str, Any],
                     workflow: dict[str, Any], goal: str) -> dict[str, Any]:
    plan_by_id = {item["operation_id"]: item for item in plan.get("requests", [])}
    model_by_id = {item["id"]: item for item in model.get("operations", [])}
    expected = {}
    fields_for_prompt = []

    for index, step in enumerate(workflow.get("steps", []), start=1):
        operation_id = step.get("operation_id")
        request_template = plan_by_id.get(operation_id)
        operation = model_by_id.get(operation_id)
        if request_template is None or operation is None:
            raise ValueError(f"Unknown operation in workflow: {operation_id}")
        input_fields = find_llm_fields(step.get("inputs", {}))
        if not input_fields:
            continue
        field_specs = []
        for slot_path, instruction in input_fields:
            leaf = slot_path.rsplit(".", 1)[-1]
            if SENSITIVE_FIELD.search(leaf):
                raise ValueError(
                    f"Do not mark sensitive/identifier field {slot_path} for LLM generation; "
                    "supply it as a static workflow input instead."
                )
            full_slot_id = f"{index}.{slot_path}"
            schema = schema_for_slot(operation, slot_path)
            expected[full_slot_id] = schema
            field_specs.append({
                "slot_id": full_slot_id,
                "instruction": instruction,
                "schema": {
                    key: schema[key]
                    for key in ("type", "format", "enum", "description")
                    if key in schema
                },
            })
        fields_for_prompt.append({
            "step": index,
            "operation": {
                "id": operation_id,
                "method": request_template.get("method"),
                "path": request_template.get("path_template"),
                "summary": operation.get("summary", ""),
            },
            "fields": field_specs,
        })

    if not expected:
        raise ValueError("Workflow has no {\"$llm\": ...} input markers")

    generated_raw = llm_completion(
        os.environ.get("LLM_API_BASE", "https://api.openai.com/v1"),
        os.environ.get("LLM_MODEL", ""),
        os.environ.get("LLM_API_KEY", ""),
        goal,
        fields_for_prompt,
        timeout=60,
    )
    if set(generated_raw) != set(expected):
        missing = sorted(set(expected) - set(generated_raw))
        extra = sorted(set(generated_raw) - set(expected))
        raise ValueError(f"LLM returned wrong slots; missing={missing}, extra={extra}")
    for slot_id, value in generated_raw.items():
        validate_value(value, expected[slot_id], slot_id)

    filled = json.loads(json.dumps(workflow))
    generated_by_step: dict[int, dict[str, Any]] = {}
    for full_slot_id, value in generated_raw.items():
        step_text, slot_path = full_slot_id.split(".", 1)
        step_number = int(step_text)
        generated_by_step.setdefault(step_number, {})[slot_path] = value
    for index, step in enumerate(filled.get("steps", []), start=1):
        step_values = generated_by_step.get(index, {})
        step["inputs"] = replace_llm_markers(step.get("inputs", {}), step_values)
        if "assert" in step:
            step["assert"] = resolve_assert_refs(step["assert"], generated_raw, index)
    return filled


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", type=Path, default=Path("request-plan.json"))
    parser.add_argument("--model", type=Path, default=Path("api-model.json"))
    parser.add_argument("--workflow", type=Path, required=True)
    parser.add_argument("--goal", required=True, help="Short, benign test-data goal")
    parser.add_argument("--report", type=Path, default=Path("llm-run-report.json"))
    parser.add_argument("--base-url", help="Override workflow target")
    parser.add_argument("--allow-host", action="append", default=[], help="Explicitly allow target hostname for execution")
    parser.add_argument("--timeout", type=float, default=10.0)
    parser.add_argument("--delay", type=float, default=0.2)
    parser.add_argument("--max-requests", type=int, default=20)
    parser.add_argument("--execute", action="store_true",
                        help="Send the generated workflow to the configured API")
    args = parser.parse_args()

    model_name = os.environ.get("LLM_MODEL")
    if not model_name:
        parser.error("Set LLM_MODEL to the model name supported by your provider")
    llm_base = os.environ.get("LLM_API_BASE", "https://api.openai.com/v1")
    llm_host = urlsplit(llm_base).hostname
    if not os.environ.get("LLM_API_KEY") and llm_host not in {"localhost", "127.0.0.1", "::1"}:
        parser.error("Set LLM_API_KEY for a remote provider, or configure a local provider")

    plan = load_json(args.plan)
    model = load_json(args.model)
    workflow = load_json(args.workflow)
    prepared = prepare_workflow(plan, model, workflow, args.goal)
    base_url = (args.base_url or plan.get("base_url", "")).rstrip("/")
    report = run_workflow(
        plan, prepared,
        execute=args.execute,
        base_url=base_url,
        timeout=args.timeout,
        delay=args.delay,
        max_requests=args.max_requests,
        allowed_hosts={host.lower() for host in args.allow_host},
    )
    report["llm"] = {
        "provider_host": llm_host,
        "model": model_name,
        "workflow_values_saved": False,
        "auth_sent_to_llm": False,
    }
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"Created report: {args.report}")
    print(f"Mode: {report['mode']}; requests sent: {report['http_requests_sent']}")
    print(f"LLM model: {model_name}")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, RuntimeError, OSError, json.JSONDecodeError) as error:
        print(f"Error: {error}", file=sys.stderr)
        raise SystemExit(2)
