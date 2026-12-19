"""Generate conservative deterministic seed inputs from OpenAPI schemas."""
from __future__ import annotations

import re
from datetime import date, datetime, timezone
from typing import Any


def normalize(value: str) -> str:
    return re.sub(r"[^a-z0-9]", "", str(value).lower())


def _example(schema: dict[str, Any]) -> tuple[bool, Any]:
    if "default" in schema:
        return True, schema["default"]
    if "example" in schema:
        return True, schema["example"]
    examples = schema.get("examples")
    if isinstance(examples, list) and examples:
        return True, examples[0]
    if isinstance(examples, dict) and examples:
        return True, next(iter(examples.values()))
    enum = schema.get("enum")
    if isinstance(enum, list) and enum:
        return True, enum[0]
    return False, None


def _identifier_field(name: str, schema: dict[str, Any]) -> bool:
    normalized = normalize(name)
    return normalized in {"id", "ids", "uuid"} or normalized.endswith("id") or schema.get("format") == "uuid"


def _bounded_integer(schema: dict[str, Any]) -> tuple[bool, Any]:
    low = schema.get("minimum", 1)
    high = schema.get("maximum")
    if schema.get("exclusiveMinimum") is not None:
        low = int(schema["exclusiveMinimum"]) + 1
    if schema.get("exclusiveMaximum") is not None:
        upper = int(schema["exclusiveMaximum"]) - 1
        high = upper if high is None else min(int(high), upper)
    value = int(low)
    if high is not None and value > int(high):
        return False, None
    return True, value


def _bounded_number(schema: dict[str, Any]) -> tuple[bool, Any]:
    low = float(schema.get("minimum", 1.0))
    high = schema.get("maximum")
    if schema.get("exclusiveMinimum") is not None:
        low = float(schema["exclusiveMinimum"]) + 0.1
    if schema.get("exclusiveMaximum") is not None:
        upper = float(schema["exclusiveMaximum"]) - 0.1
        high = upper if high is None else min(float(high), upper)
    if high is not None and low > float(high):
        return False, None
    return True, low


def seed_value(name: str, schema: dict[str, Any]) -> tuple[bool, Any, str]:
    """Return (generated, value, reason); secrets/IDs are never guessed."""
    schema = schema if isinstance(schema, dict) else {}
    has_example, value = _example(schema)
    if has_example:
        return True, value, "from_openapi_example_default_or_enum"

    if str(schema.get("format", "")).lower() == "binary":
        return False, None, "binary_field_requires_an_explicit_local_file"

    if _identifier_field(name, schema):
        return False, None, "identifier_requires_dependency_or_explicit_example"
    if schema.get("pattern"):
        return False, None, "pattern_requires_matching_example_or_llm"

    kind = schema.get("type")
    fmt = str(schema.get("format", "")).lower()
    field = normalize(name)
    if kind == "integer":
        ok, value = _bounded_integer(schema)
        return (ok, value, "schema_bounded_integer" if ok else "incompatible_numeric_bounds")
    if kind == "number":
        ok, value = _bounded_number(schema)
        return (ok, value, "schema_bounded_number" if ok else "incompatible_numeric_bounds")
    if kind == "boolean":
        return True, False, "safe_boolean_default"
    if fmt == "email" or field.endswith("email"):
        value = "autotest@example.invalid"
    elif fmt in {"uri", "url"}:
        value = "https://example.invalid/test"
    elif fmt == "uuid":
        return False, None, "identifier_requires_dependency_or_explicit_example"
    elif fmt == "date":
        value = date(2026, 1, 1).isoformat()
    elif fmt in {"date-time", "datetime"}:
        value = datetime(2026, 1, 1, tzinfo=timezone.utc).isoformat().replace("+00:00", "Z")
    elif fmt == "time":
        value = "00:00:00Z"
    elif kind == "string":
        if "password" in field or field.endswith("passwd"):
            value = "Test-Only-Password-123!"
        elif field in {"name", "fullname", "firstname", "lastname", "title", "content", "comment", "description", "message"}:
            value = "Automated API test"
        elif field in {"username", "user"}:
            value = "autotest_user"
        elif field in {"phone", "phonenumber", "mobile"}:
            value = "5550100000"
        else:
            value = "test"
    elif kind == "array":
        return False, None, "array_requires_item_schema_or_example"
    elif kind == "object":
        properties = schema.get("properties", {})
        required = set(schema.get("required", []))
        result = {}
        for child_name in sorted(required):
            child = properties.get(child_name, {}) if isinstance(properties, dict) else {}
            ok, child_value, _ = seed_value(child_name, child)
            if not ok:
                return False, None, f"required_object_field_unresolved:{child_name}"
            result[child_name] = child_value
        return True, result, "required_object_fields_only"
    else:
        return False, None, "schema_type_missing_or_unsupported"

    minimum = schema.get("minLength", 0)
    maximum = schema.get("maxLength")
    if len(value) < minimum:
        value += "x" * (minimum - len(value))
    if maximum is not None and len(value) > maximum:
        if maximum < minimum:
            return False, None, "incompatible_string_length_bounds"
        value = value[:maximum]
    return True, value, "deterministic_safe_string"


def _find_property(schema: dict[str, Any], name: str) -> dict[str, Any] | None:
    properties = schema.get("properties", {}) if isinstance(schema, dict) else {}
    if not isinstance(properties, dict):
        return None
    direct = next((v for k, v in properties.items() if normalize(k) == normalize(name)), None)
    if direct is not None:
        return direct
    for child in properties.values():
        if isinstance(child, dict):
            found = _find_property(child, name)
            if found is not None:
                return found
    return None


def generate_required_inputs(operation: dict[str, Any], requirements: list[dict[str, str]]) -> dict[str, Any]:
    """Create a seed-input map and explain every unresolved required value."""
    values: dict[str, Any] = {}
    unresolved: list[dict[str, str]] = []
    parameters = operation.get("parameters", [])
    body_schemas = [
        item.get("schema", {})
        for item in (operation.get("request_body") or {}).get("content", [])
    ]
    for requirement in requirements:
        name = requirement["name"]
        location = requirement["location"]
        schema = None
        if location == "body":
            for root_schema in body_schemas:
                schema = _find_property(root_schema, name)
                if schema is not None:
                    break
        else:
            parameter = next((p for p in parameters if p.get("in") == location and normalize(p.get("name", "")) == normalize(name)), None)
            schema = parameter.get("schema", {}) if parameter else None
        ok, value, reason = seed_value(name, schema or {})
        if ok:
            values[requirement["workflow_key"]] = value
        else:
            unresolved.append({
                "workflow_key": requirement["workflow_key"],
                "name": name,
                "location": location,
                "reason": reason,
            })
    return {"values": values, "unresolved": unresolved, "ready": not unresolved}
