"""Discover API input candidates from OpenAPI and run bounded injection probes.

Reports retain status, timing, response size/hash, and detection signals only;
they never store response bodies, input payload values, or request headers.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import html
import json
import os
import re
import secrets
import sys
import time
import statistics
from datetime import datetime, timezone
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import quote, quote_plus, unquote, urlencode, urlsplit, urlunsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener
from api_pipeline.explorer.security_agents import (
    RESPONSE_SECURITY_PROMPT,
    call_agent, review_wordlist_report, triage_cases,
)

SQL_ERROR = re.compile(
    r"(syntax error.*sql|sql syntax|sqlite_exception|psycopg2\.|mysql syntax|"
    r"unterminated quoted string|postgresql.*error|sqlstate\[|ora-\d{4,5})",
    re.I,
)
OAST_TOKEN_RE = re.compile(r"^p[0-9a-f]{16}$")
DNS_SUFFIX_RE = re.compile(
    r"(?=.{1,200}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)"
    r"(?:\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))+"
)
CONFIRMATION_EVIDENCE = {
    "confirmed_boolean_oracle": "A predefined true/false probe pair matched baseline on true and diverged on false.",
    "confirmed_time_based_injection": "Repeated paired baseline/probe timing checks consistently met the configured delay threshold.",
    "confirmed_database_error": "A predefined syntax probe triggered a database-specific error signal absent from baseline.",
    "confirmed_oob_dns_callback": "Exact random DNS canary received by the configured collaborator domain.",
    "confirmed_union_marker_reflection": "A unique SQL UNION delimiter marker appeared in the response and was absent from baseline.",
}
SQLI_TECHNIQUES = (
    "boolean", "union", "error", "conditional-error", "time", "oob", "stacked", "syntax", "second-order",
)
WORDLIST_FILES = {
    "sqli": "sqli-wordlist.txt",
    "nosqli": "nosqli-wordlist.txt",
    "command-injection": "command-injection-wordlist.txt",
}

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def set_path(value, locator, replacement):
    parts = locator.split(".")
    current = value
    for part in parts[:-1]:
        if not isinstance(current, dict) or part not in current:
            raise ValueError(f"Injection location does not exist: {locator}")
        current = current[part]
    if not isinstance(current, dict) or parts[-1] not in current:
        raise ValueError(f"Injection location does not exist: {locator}")
    current[parts[-1]] = replacement


def substitute_marker(value, marker, *, oast_host="", delay_seconds="", baseline=""):
    if isinstance(value, str):
        return (value.replace("{{MARKER}}", marker)
                .replace("{{OAST_HOST}}", oast_host)
                .replace("{{DELAY_SECONDS}}", str(delay_seconds))
                .replace("{{BASELINE}}", str(baseline)))
    if isinstance(value, list):
        return [substitute_marker(item, marker, oast_host=oast_host, delay_seconds=delay_seconds, baseline=baseline) for item in value]
    if isinstance(value, dict):
        return {key: substitute_marker(item, marker, oast_host=oast_host, delay_seconds=delay_seconds, baseline=baseline) for key, item in value.items()}
    return value


def classify_sqli_payload(value):
    """Classify one existing SQLi wordlist entry into a focused probe family."""
    text = str(value).lower()
    if re.search(r"\$\s*(?:ne|gt|gte|lt|lte|regex|exists|or|and)\b|mongodb|mongo\s+injection", text):
        return "other"
    if re.search(r"\[sleeptime\]|\b(?:sleep|pg_sleep|benchmark|waitfor|receive_message|randomblob|generate_series)\s*\(", text):
        return "time"
    if re.search(r"\bunion\b", text):
        return "union"
    if (re.search(r"\[oast_host\]|https?://", text)
            or re.search(r"\b(?:utl_inaddr|get_host_address|xp_dirtree|load_file)\b", text)
            and re.search(r"\[(?:randstr|oast_host)\]", text)):
        return "oob"
    if re.search(r"\b(?:case\s+when|decode\s*\(|if\s*\().{0,180}\b(?:error|raise_error|convert\s*\(int|xmltype|utl_inaddr|load_file)\b", text):
        return "conditional-error"
    if re.search(r"\b(?:and|or|xor)\b", text) and re.search(r"(?:=|!=|<>|\bis\s+null\b|\bbetween\b)", text):
        return "boolean"
    if ";" in text and re.search(r"\b(?:select|insert|update|delete|exec|execute|waitfor|sleep)\b", text):
        return "stacked"
    if re.search(r"\b(?:extractvalue|updatexml|xmltype|raise_error|error\s*\(|floor\s*\(|exp\s*\(|convert\s*\(int|cast\s*\()", text):
        return "error"
    if re.search(r"(?:[\"'`]|--|/\*|\*/)", text):
        return "syntax"
    return "other"


def expand_sqli_wordlist_payload(value, marker, *, oast_host="", delay_seconds=2):
    """Resolve common sqlmap-style tokens to bounded, per-request sentinels."""
    value = str(value)
    randnum = str(31 + secrets.randbelow(967))
    value = value.replace("[RANDNUM]", randnum)
    value = value.replace("[RANDSTR]", oast_host or ("probe" + secrets.token_hex(5)))
    value = re.sub(r"\[SLEEPTIME\]0+", str(delay_seconds), value, flags=re.I)
    value = re.sub(r"\[SLEEPTIME\]", str(delay_seconds), value, flags=re.I)
    value = value.replace("{{DELAY_SECONDS}}", str(delay_seconds))
    if oast_host:
        value = value.replace("[OAST_HOST]", oast_host).replace("{{OAST_HOST}}", oast_host)
    value = value.replace("[DELIMITER_START]", marker).replace("[DELIMITER_STOP]", marker + "_end")
    return value


def sqli_boolean_pair(value):
    """Return a tautology/contradiction pair when the list has a simple literal equality."""
    operand = r"(?:\[RANDNUM\]|\d+|'[^']*'|\"[^\"]*\")"
    match = re.search(rf"(?P<left>{operand})\s*=\s*(?P<right>{operand})", value, re.I)
    if not match:
        return None
    left, right = match.group("left"), match.group("right")
    normalize = lambda item: item.lower().strip("'\"")
    if normalize(left) == normalize(right):
        false_right = "'probe_false'" if left.startswith(("'", '"')) else (str(int(left) + 1) if left.isdigit() else "[RANDNUM] + 1")
        false_value = value[:match.start("right")] + false_right + value[match.end("right"):]
        return value, false_value
    if (left.isdigit() and right.isdigit()) or (left.startswith(("'", '"')) and right.startswith(("'", '"))):
        true_value = value[:match.start("right")] + left + value[match.end("right"):]
        return true_value, value
    return None


def resolve_headers(headers):
    resolved = {}
    for key, value in headers.items():
        match = re.fullmatch(r"\$\{ENV:([A-Za-z_][A-Za-z0-9_]*)\}", str(value))
        if match:
            value = os.environ.get(match.group(1), "")
            if not value:
                raise ValueError(f"Required environment variable is missing: {match.group(1)}")
        resolved[str(key)] = str(value)
    return resolved


def resolve_baseline(value):
    """Resolve an optional whole-value environment reference without logging it."""
    if isinstance(value, str):
        match = re.fullmatch(r"\$\{ENV:([A-Za-z_][A-Za-z0-9_]*)\}", value)
        if match:
            resolved = os.environ.get(match.group(1), "")
            if not resolved:
                raise ValueError(f"Required baseline environment variable is missing: {match.group(1)}")
            return resolved
    return value


def send_case(base_url, case, input_value, timeout, marker, *, oast_host="", delay_seconds=""):
    method = case["method"].upper()
    if method not in {"GET", "POST", "PUT", "PATCH", "DELETE"}:
        raise ValueError(f"Unsupported method: {method}")
    path = case["path"]
    path_params = dict(case.get("path_params", {}))
    if location := case.get("inject", ""):
        if location.startswith("path."):
            path_params[location[5:]] = input_value
    for name, value in path_params.items():
        path = path.replace("{" + str(name) + "}", quote(str(value), safe=""))
    if re.search(r"\{[^{}]+\}", path):
        raise ValueError("Path template has an unresolved parameter")
    if not path.startswith("/") or path.startswith("//") or "://" in path:
        raise ValueError("Suite paths must be relative paths starting with one slash")
    parts = urlsplit(base_url.rstrip("/") + path)
    if parts.netloc != urlsplit(base_url).netloc:
        raise ValueError("Request path changed the configured target host")
    headers = resolve_headers(case.get("headers", {}))
    query = substitute_marker(dict(case.get("query", {})), marker, oast_host=oast_host, delay_seconds=delay_seconds, baseline=case.get("baseline", ""))
    body = substitute_marker(case.get("body"), marker, oast_host=oast_host, delay_seconds=delay_seconds, baseline=case.get("baseline", ""))
    input_value = substitute_marker(input_value, marker, oast_host=oast_host, delay_seconds=delay_seconds, baseline=case.get("baseline", ""))
    location = case.get("inject", "")
    if location.startswith("query."):
        query[location[6:]] = input_value
    elif location.startswith("body."):
        if not isinstance(body, dict):
            raise ValueError("body.* injection needs a JSON object body")
        set_path(body, location[5:], input_value)
    elif location.startswith("cookie."):
        cookie_name = location[7:]
        if not cookie_name or ";" in cookie_name or "=" in cookie_name or any(ch in cookie_name for ch in "\r\n"):
            raise ValueError("Invalid cookie injection name")
        if not isinstance(input_value, str) or any(ch in input_value for ch in "\r\n;"):
            raise ValueError("Cookie injection value must be a single cookie-safe string")
        cookie_header = next((value for key, value in headers.items() if key.lower() == "cookie"), "")
        cookie_pairs = [item.strip() for item in cookie_header.split(";") if item.strip()]
        new_pair = f"{cookie_name}={input_value}"
        replaced = False
        for index, pair in enumerate(cookie_pairs):
            if pair.split("=", 1)[0].strip() == cookie_name:
                cookie_pairs[index] = new_pair
                replaced = True
                break
        if not replaced:
            cookie_pairs.append(new_pair)
        for key in list(headers):
            if key.lower() == "cookie":
                headers.pop(key)
        headers["Cookie"] = "; ".join(cookie_pairs)
    elif location != "" and not location.startswith("path."):
        raise ValueError("inject must be path.param, body.field, query.field, cookie.name, or empty")
    query_string = urlencode(query, doseq=True)
    url = urlunsplit((parts.scheme, parts.netloc, parts.path, query_string, ""))
    if any(key.lower() in {"host", "content-length", "transfer-encoding", "connection"} for key in headers):
        raise ValueError("Suite cannot override Host or HTTP framing headers")
    payload = None
    if body is not None:
        content_type = case.get("content_type", "application/json")
        if content_type == "application/json":
            payload = json.dumps(body, ensure_ascii=False).encode("utf-8")
        elif content_type == "application/x-www-form-urlencoded":
            if not isinstance(body, dict):
                raise ValueError("Form body must be an object")
            payload = urlencode(body, doseq=True).encode("utf-8")
        else:
            raise ValueError(f"Unsupported content type: {content_type}")
        headers.setdefault("Content-Type", content_type)
    request = Request(url, data=payload, headers=headers, method=method)
    started = time.monotonic()
    try:
        with build_opener(NoRedirect()).open(request, timeout=timeout) as response:
            status, raw = response.status, response.read(1024 * 1024)
    except HTTPError as error:
        status, raw = error.code, error.read(1024 * 1024)
    except TimeoutError:
        raise RuntimeError("Request timed out") from None
    except URLError as error:
        raise RuntimeError(f"Request connection failed: {error.reason}") from None
    normalized_body = _normalize_injected_reflection(
        raw, input_value, case.get("baseline", "")
    )
    return {
        "status": status,
        "elapsed_ms": round((time.monotonic() - started) * 1000, 1),
        "response_bytes": len(raw),
        "response_sha256": hashlib.sha256(raw).hexdigest(),
        "response_normalized_bytes": len(normalized_body),
        "response_normalized_sha256": hashlib.sha256(normalized_body).hexdigest(),
        "sql_error_signal": bool(SQL_ERROR.search(raw.decode("utf-8", errors="replace"))),
        # Ignore a marker that is present only because the request input was echoed.
        "marker_reflected": marker.encode("ascii") in normalized_body,
        "response_json_keys": _json_object_keys(raw),
    }


def _normalize_injected_reflection(raw, injected_value, baseline_value):
    """Replace reflected probe values with the baseline before comparing response behavior."""
    if not isinstance(injected_value, str) or not isinstance(baseline_value, str):
        return raw
    text = raw.decode("utf-8", errors="replace")
    replacements = [
        (injected_value, baseline_value),
        (html.escape(injected_value, quote=True), html.escape(baseline_value, quote=True)),
        (quote(injected_value, safe=""), quote(baseline_value, safe="")),
        (quote_plus(injected_value), quote_plus(baseline_value)),
        (json.dumps(injected_value, ensure_ascii=False)[1:-1],
         json.dumps(baseline_value, ensure_ascii=False)[1:-1]),
    ]
    for source, replacement in sorted(replacements, key=lambda item: len(item[0]), reverse=True):
        if source and source != replacement:
            text = text.replace(source, replacement)
    return text.encode("utf-8")


def _json_object_keys(raw):
    try:
        parsed = json.loads(raw)
        return sorted(parsed.keys()) if isinstance(parsed, dict) else []
    except (UnicodeDecodeError, json.JSONDecodeError):
        return []


def _similar_response(left, right):
    if left["status"] != right["status"]:
        return False
    left_hash = left.get("response_normalized_sha256")
    right_hash = right.get("response_normalized_sha256")
    if left_hash and right_hash:
        return left_hash == right_hash
    largest = max(left["response_bytes"], right["response_bytes"], 1)
    return abs(left["response_bytes"] - right["response_bytes"]) / largest <= 0.01


def _case_signals(attempts, *, baseline_stable=None):
    if not attempts:
        return "no_signal"
    baseline = next((item for item in attempts if item.get("probe_id") == "baseline"), attempts[0])
    followups = [item for item in attempts if item.get("kind") != "baseline" and item is not baseline]
    if any(item.get("oast_confirmed") for item in followups):
        return "confirmed_oob_dns_callback"
    if (not baseline.get("marker_reflected") and any(
        item.get("kind") == "sqli_union_based" and item.get("union_marker_probe") and item.get("marker_reflected")
        for item in followups
    )):
        return "confirmed_union_marker_reflection"
    true_values = [item for item in followups if "true-condition" in item.get("kind", "")]
    false_values = [item for item in followups if "false-condition" in item.get("kind", "")]
    boolean_oracle = False
    for truthy in true_values:
        for falsy in false_values:
            baseline_match = _similar_response(baseline, truthy)
            boolean_oracle |= baseline_match and not _similar_response(truthy, falsy)
    if boolean_oracle and baseline_stable is not False:
        return "confirmed_boolean_oracle"
    if any(item.get("timing_confirmed") for item in followups):
        return "confirmed_time_based_injection"
    if not baseline.get("sql_error_signal") and any(item.get("sql_error_signal") for item in followups):
        return "confirmed_database_error"
    if any(item.get("oast_token") for item in followups):
        return "oast_confirmation_pending"
    if any(item.get("kind") == "sqli_union_based" for item in followups):
        if any(item.get("kind") == "sqli_union_based" and item.get("marker_reflected") for item in followups):
            return "candidate_union_marker_reflection"
        return "candidate_union_response_differential" if any(
            item.get("kind") == "sqli_union_based" and item.get("differs_from_baseline") for item in followups
        ) else "no_signal"
    if any(item.get("kind") == "sqli_boolean_candidate" and item.get("differs_from_baseline") for item in followups):
        return "candidate_boolean_response_differential"
    if any(item.get("kind") == "sqli_conditional_error" and item.get("sql_error_signal") for item in followups):
        return "candidate_conditional_error"
    if any(item.get("kind") == "sqli_stacked_candidate" and item.get("differs_from_baseline") for item in followups):
        return "candidate_stacked_statement"
    if any(item.get("marker_reflected") for item in followups):
        return "candidate_command_output_marker"
    if boolean_oracle or any(item.get("differs_from_baseline") for item in followups):
        return "candidate_response_differential"
    return "no_signal"


def _not_tested_classes(attempts, case_signal):
    if case_signal.startswith("confirmed_"):
        return []
    executed_kinds = {item.get("kind", "") for item in attempts if item.get("kind") != "baseline"}
    if "sql_true-condition" in executed_kinds or "sql_false-condition" in executed_kinds:
        executed_kinds.add("sqli_boolean_candidate")
    missing = []
    for kind, label in (
        ("time_based", "time_based"), ("oob_dns", "oob_dns"),
        ("sqli_boolean_candidate", "boolean"), ("sqli_boolean_pair", "boolean"),
        ("sqli_union_based", "union"),
        ("sqli_error_candidate", "database_error"), ("sql_syntax_probe", "syntax_error"),
        ("sqli_conditional_error", "conditional_error"),
        ("sqli_stacked_candidate", "stacked"),
    ):
        if kind not in executed_kinds:
            missing.append(label)
    return missing


def _dict_key_names(value, prefix=""):
    if not isinstance(value, dict):
        return []
    keys = []
    for key, item in value.items():
        name = f"{prefix}.{key}" if prefix else str(key)
        keys.append(name)
        if isinstance(item, dict):
            keys.extend(_dict_key_names(item, prefix=name))
    return sorted(keys)


def _resolve_openapi_ref(document, value, seen=()):
    if not isinstance(value, dict) or "$ref" not in value:
        return value
    ref = value["$ref"]
    if not isinstance(ref, str) or not ref.startswith("#/") or ref in seen:
        raise ValueError(f"Only non-cyclic local OpenAPI references are supported: {ref!r}")
    resolved = document
    for part in ref[2:].split("/"):
        part = part.replace("~1", "/").replace("~0", "~")
        if not isinstance(resolved, dict) or part not in resolved:
            raise ValueError(f"Unresolved OpenAPI reference: {ref}")
        resolved = resolved[part]
    return _resolve_openapi_ref(document, resolved, (*seen, ref))


def _sample_from_schema(document, schema, depth=0):
    schema = _resolve_openapi_ref(document, schema)
    if not isinstance(schema, dict) or depth > 8:
        return "test"
    if "enum" in schema and isinstance(schema["enum"], list) and schema["enum"]:
        return schema["enum"][0]
    kind = schema.get("type")
    if kind == "object" or isinstance(schema.get("properties"), dict):
        props = schema.get("properties", {})
        required = schema.get("required", list(props))
        return {name: _sample_from_schema(document, props[name], depth + 1)
                for name in required if name in props}
    if kind == "array":
        return [_sample_from_schema(document, schema.get("items", {}), depth + 1)]
    if kind == "integer":
        return 1
    if kind == "number":
        return 1.0
    if kind == "boolean":
        return True
    fmt = schema.get("format")
    if fmt == "email":
        return "test@example.invalid"
    if fmt == "uuid":
        return "00000000-0000-4000-8000-000000000001"
    if fmt == "date":
        return "2000-01-01"
    return "test"


def _body_leaf_candidates(document, schema, prefix="", depth=0):
    schema = _resolve_openapi_ref(document, schema)
    if not isinstance(schema, dict) or depth > 8:
        return []
    props = schema.get("properties", {})
    if schema.get("type") == "object" or isinstance(props, dict) and props:
        result = []
        for name, child in props.items():
            if "." in name:
                continue
            locator = f"{prefix}.{name}" if prefix else name
            result.extend(_body_leaf_candidates(document, child, locator, depth + 1))
        return result
    if schema.get("type") in {"array", "object"}:
        return []
    return [(prefix, _sample_from_schema(document, schema, depth + 1), schema)] if prefix else []


def _ensure_body_candidate(body, document, schema, locator):
    current_body = body
    current_schema = _resolve_openapi_ref(document, schema)
    parts = locator.split(".")
    for index, name in enumerate(parts):
        properties = current_schema.get("properties", {})
        if name not in properties:
            raise ValueError(f"OpenAPI body parameter is missing from its schema: {locator}")
        child_schema = _resolve_openapi_ref(document, properties[name])
        if name not in current_body:
            current_body[name] = _sample_from_schema(document, child_schema)
        if index < len(parts) - 1:
            if not isinstance(current_body[name], dict):
                current_body[name] = {}
            current_body = current_body[name]
            current_schema = child_schema


def cases_from_openapi(path, *, wordlist, allow_state_change=False):
    """Build bounded injection candidates from OpenAPI paths and parameter schemas."""
    path = Path(path)
    raw = path.read_text(encoding="utf-8")
    try:
        document = json.loads(raw)
    except json.JSONDecodeError:
        try:
            import yaml
        except ImportError:
            raise ValueError("OpenAPI must be JSON, or YAML with PyYAML installed") from None
        document = yaml.safe_load(raw)
    if not isinstance(document, dict) or not str(document.get("openapi", "")).startswith("3."):
        raise ValueError("--openapi must point to an OpenAPI 3.x document")
    class_name = {"sqli": "SQLi", "nosqli": "NoSQLi", "command-injection": "Command Injection"}[wordlist]
    cases = []
    paths = document.get("paths", {})
    if not isinstance(paths, dict):
        raise ValueError("OpenAPI paths must be an object")
    for route, path_item_raw in paths.items():
        path_item = _resolve_openapi_ref(document, path_item_raw)
        if not isinstance(path_item, dict):
            continue
        for method in ("get", "post", "put", "patch", "delete"):
            operation = path_item.get(method)
            if not isinstance(operation, dict):
                continue
            state_changing = method != "get"
            if state_changing and not allow_state_change:
                continue
            params_by_key = {}
            for param in (*path_item.get("parameters", []), *operation.get("parameters", [])):
                param = _resolve_openapi_ref(document, param)
                if (isinstance(param, dict) and param.get("in") in {"path", "query", "header"}
                        and param.get("name") and str(param["name"]).lower() not in {"authorization", "cookie", "host"}):
                    params_by_key[(param["in"], param["name"])] = param
            path_params = {
                name: _sample_from_schema(document, param.get("schema", {}))
                for (location, name), param in params_by_key.items() if location == "path"
            }
            required_query = {
                name: _sample_from_schema(document, param.get("schema", {}))
                for (location, name), param in params_by_key.items()
                if location == "query" and param.get("required")
            }
            required_headers = {
                name: str(_sample_from_schema(document, param.get("schema", {})))
                for (location, name), param in params_by_key.items()
                if location == "header" and param.get("required")
            }
            security_requirements = operation.get("security", document.get("security", [])) or []
            security_names = {name for requirement in security_requirements if isinstance(requirement, dict) for name in requirement}
            schemes = document.get("components", {}).get("securitySchemes", {})
            if any(
                isinstance(schemes.get(name), dict)
                and schemes[name].get("type") == "http"
                and str(schemes[name].get("scheme", "")).lower() == "bearer"
                for name in security_names
            ):
                required_headers["Authorization"] = "${ENV:API_AUTHORIZATION}"
            summary = str(operation.get("summary") or operation.get("operationId") or "")[:180]
            common = {
                "class": class_name,
                "wordlist": wordlist,
                "method": method.upper(),
                "path": route,
                "path_params": path_params,
                "query": dict(required_query),
                "headers": dict(required_headers),
                "state_changing": state_changing,
                "operation_summary": summary,
            }
            targets = []
            for (location, name), param in params_by_key.items():
                if location not in {"path", "query"}:
                    continue
                schema = param.get("schema", {})
                baseline = _sample_from_schema(document, schema)
                targets.append((f"{location}.{name}", name, location, baseline, param.get("description", ""), schema))

            request_body = operation.get("requestBody")
            body_schema = None
            body_content_type = None
            if request_body:
                request_body = _resolve_openapi_ref(document, request_body)
                content = request_body.get("content", {}) if isinstance(request_body, dict) else {}
                for content_type in ("application/json", "application/x-www-form-urlencoded"):
                    media = content.get(content_type)
                    if isinstance(media, dict) and isinstance(media.get("schema"), dict):
                        body_schema, body_content_type = media["schema"], content_type
                        break
            if body_schema:
                for locator, baseline, schema in _body_leaf_candidates(document, body_schema):
                    targets.append((f"body.{locator}", locator.split(".")[-1], "body", baseline, "", schema))

            for inject, parameter_name, location, baseline, description, schema in targets:
                case_id = "oa-" + hashlib.sha256(f"{method}:{route}:{inject}".encode()).hexdigest()[:12]
                case = {
                    **common,
                    "id": case_id,
                    "baseline": baseline,
                    "inject": inject,
                    "query": dict(required_query),
                    "discovery": {
                        "operation_id": operation.get("operationId", ""),
                        "summary": summary,
                        "parameter_name": parameter_name,
                        "parameter_location": location,
                        "parameter_type": schema.get("type", "string") if isinstance(schema, dict) else "string",
                        "parameter_format": schema.get("format", "") if isinstance(schema, dict) else "",
                        "parameter_required": bool(params_by_key.get((location, parameter_name), {}).get("required")) if location != "body" else False,
                        "description": str(description)[:120],
                    },
                }
                if location == "query":
                    case["query"][parameter_name] = baseline
                case["body"] = _sample_from_schema(document, body_schema) if body_schema else None
                if body_schema:
                    case["content_type"] = body_content_type
                    if location == "body":
                        _ensure_body_candidate(case["body"], document, body_schema, inject[5:])
                cases.append(case)
    if not cases:
        raise ValueError("No eligible primitive path/query/body parameters found in OpenAPI")
    return {"name": f"openapi-discovery:{path.name}", "goal": f"Find {class_name} injection surfaces", "cases": cases}


def _build_triage_metadata(case, state_changing, allow_state_change, *, compact=False):
    probes = case.get("probes", [])
    return {
        "case_id": case["id"],
        "vulnerability_class": case.get("class"),
        "method": str(case.get("method", "")).upper(),
        "path": case.get("path"),
        "inject_location": case.get("inject"),
        "content_type": case.get("content_type"),
        "query_keys": sorted(str(k) for k in case.get("query", {}).keys()) if isinstance(case.get("query"), dict) else [],
        "body_keys": _dict_key_names(case.get("body")),
        "header_names": sorted(str(k) for k in case.get("headers", {}).keys()) if isinstance(case.get("headers"), dict) else [],
        **({} if compact else {"available_probe_ids": [entry["id"] for entry in probes]}),
        "available_probe_kinds": ([case["wordlist"]] if case.get("wordlist") else
                                   sorted({str(entry.get("kind", "unspecified")) for entry in probes})),
        "state_changing": state_changing,
        "state_change_approved": allow_state_change,
        **({"openapi_candidate": case["discovery"]} if isinstance(case.get("discovery"), dict) else {}),
    }


def _add_unique(items, value):
    if value not in items:
        items.append(value)


def load_agent_config(path, *, roles=("request", "response")):
    config = json.loads(path.read_text(encoding="utf-8"))
    if config.get("config_version") != 1 or not isinstance(config.get("agents"), dict):
        raise ValueError("Agent config must be the multi-agent config version 1")
    result = {}
    for role in roles:
        agent = config["agents"].get(role)
        if not isinstance(agent, dict) or not all(agent.get(key) for key in ("base_url", "endpoint_path", "model", "api_key")):
            raise ValueError(f"Agent configuration is missing a complete {role} agent")
        result[role] = {
            "base_url": agent["base_url"], "endpoint_path": agent["endpoint_path"],
            "model": agent["model"], "api_key": agent["api_key"],
        }
    return result


def validate_oast_domain(oast_domain):
    if not oast_domain:
        return None
    normalized = str(oast_domain).lower().strip(".")
    if (len(normalized) > 200 or not DNS_SUFFIX_RE.fullmatch(normalized)
            or normalized in {"example.com", "localhost"}):
        raise ValueError("--oast-domain must be a real collaborator-controlled DNS suffix")
    return normalized


def _validate_delay_seconds(probe):
    delay_seconds = probe.get("delay_seconds", 2)
    if (isinstance(delay_seconds, bool) or not isinstance(delay_seconds, (int, float))
            or not 0.5 <= delay_seconds <= 3):
        raise ValueError("time_based probes must declare delay_seconds between 0.5 and 3")
    return delay_seconds


def validate_suite(suite, *, base_url=None, allowed_hosts=(), timeout=8,
                   max_requests=25, allow_state_change=False,
                   oast_domain=None, confirmations=3,
                   baseline_samples=1, max_requests_per_case=None,
                   max_stagnant_steps=3, max_consecutive_errors=3):
    target = (base_url or suite.get("base_url", "")).rstrip("/")
    parsed = urlsplit(target)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("Set a valid suite base_url or --base-url")
    if parsed.username or parsed.password:
        raise ValueError("Do not put credentials in the target URL")
    allowed_hosts_lower = {host.lower() for host in allowed_hosts}
    if parsed.hostname.lower() not in allowed_hosts_lower:
        raise ValueError(f"Target host {parsed.hostname!r} must be explicitly allowed with --allow-host")
    cases = suite.get("cases")
    if not isinstance(cases, list) or not cases:
        raise ValueError("Suite must contain at least one case")
    if isinstance(confirmations, bool) or not isinstance(confirmations, int) or not 3 <= confirmations <= 5:
        raise ValueError("--confirmations must be between 3 and 5 for timing confirmation")
    if isinstance(baseline_samples, bool) or not isinstance(baseline_samples, int) or baseline_samples not in {1, 2}:
        raise ValueError("--baseline-samples must be 1 or 2")
    if max_requests_per_case is not None:
        if (isinstance(max_requests_per_case, bool) or not isinstance(max_requests_per_case, int)
                or not 1 <= max_requests_per_case <= max_requests):
            raise ValueError("--max-requests-per-case must be between 1 and --max-requests")
    if (isinstance(max_stagnant_steps, bool) or not isinstance(max_stagnant_steps, int)
            or not 1 <= max_stagnant_steps <= 10):
        raise ValueError("--max-stagnant-steps must be between 1 and 10")
    if (isinstance(max_consecutive_errors, bool) or not isinstance(max_consecutive_errors, int)
            or not 1 <= max_consecutive_errors <= 10):
        raise ValueError("--max-consecutive-errors must be between 1 and 10")
    normalized_oast = validate_oast_domain(oast_domain)
    probes_total = 0
    for item in cases:
        if not isinstance(item, dict):
            raise ValueError("Each suite case must be a JSON object")
        method = str(item.get("method", "")).upper()
        if method not in {"GET", "POST", "PUT", "PATCH", "DELETE"}:
            raise ValueError(f"Unsupported method in case {item.get('id')}: {method!r}")
        path = str(item.get("path", ""))
        if not path.startswith("/") or path.startswith("//") or "://" in path:
            raise ValueError("Suite paths must be relative paths starting with one slash")
        state_changing = item.get("state_changing", method != "GET")
        if not isinstance(state_changing, bool):
            raise ValueError(f"state_changing must be a boolean in case {item.get('id')}")
        if not item.get("id") or "baseline" not in item or not item.get("inject"):
            raise ValueError("Each case needs id, baseline, and inject")
        if item["inject"].startswith("path."):
            param_name = item["inject"][5:]
            if param_name not in item.get("path_params", {}) or "{" + param_name + "}" not in path:
                raise ValueError(f"Path injection parameter is not declared in case {item['id']}")
        elif not item["inject"].startswith(("query.", "body.", "cookie.")):
            raise ValueError(f"Unsupported injection location in case {item['id']}: {item['inject']!r}")
        probes = item.get("probes", [])
        if not isinstance(probes, list):
            raise ValueError(f"probes must be a list in case {item['id']}")
        if any(not isinstance(entry, dict) or not entry.get("id") or "value" not in entry for entry in probes):
            raise ValueError(f"Every probe in {item['id']} needs an id and value")
        if len({entry["id"] for entry in probes}) != len(probes):
            raise ValueError(f"Probe IDs must be unique in case {item['id']}")
        if state_changing and not allow_state_change:
            continue
        probes_total += baseline_samples
        for probe in probes:
            kind = probe.get("kind", "")
            value = probe.get("value")
            if isinstance(value, str) and "{{OAST_HOST}}" in value and kind != "oob_dns":
                raise ValueError("Only oob_dns probes may use the {{OAST_HOST}} placeholder")
            if isinstance(value, str) and "{{DELAY_SECONDS}}" in value and kind != "time_based":
                raise ValueError("Only time_based probes may use the {{DELAY_SECONDS}} placeholder")
            if "{{BASELINE}}" in json.dumps(value, ensure_ascii=False) and not isinstance(item["baseline"], str):
                raise ValueError("Probes using {{BASELINE}} require a string baseline")
            if kind == "oob_dns":
                if not normalized_oast:
                    raise ValueError("An oob_dns probe requires --oast-domain")
                if not isinstance(value, str) or "{{OAST_HOST}}" not in value:
                    raise ValueError("oob_dns probe value must use the {{OAST_HOST}} canary placeholder")
            if kind == "time_based":
                if not isinstance(value, str) or "{{DELAY_SECONDS}}" not in value:
                    raise ValueError("time_based probe value must use the {{DELAY_SECONDS}} placeholder")
                delay_seconds = _validate_delay_seconds(probe)
                if timeout <= delay_seconds:
                    raise ValueError(f"--timeout ({timeout}s) must exceed time_based delay_seconds ({delay_seconds}s)")
            probes_total += (2 * confirmations) if kind == "time_based" else (2 if kind == "sqli_boolean_pair" else 1)
    if probes_total > max_requests or max_requests > 50:
        raise ValueError(f"Suite has {probes_total} requests; configured maximum is {max_requests} (hard limit 50)")
    return {
        "target": target,
        "parsed": parsed,
        "allowed_hosts_lower": allowed_hosts_lower,
        "oast_domain": normalized_oast,
        "estimated_requests": probes_total,
    }


def _agent_observation_view(item):
    keys = (
        "probe_id", "kind", "status", "elapsed_ms", "response_bytes",
        "response_normalized_bytes", "response_normalized_sha256",
        "sql_error_signal", "marker_reflected", "differs_from_baseline",
        "candidate_signal", "timing_samples", "timing_control_median_ms",
        "timing_delta_median_ms", "timing_threshold_ms",
        "timing_positive_pairs", "timing_confirmed",
        "oast_protocol", "oast_confirmed",
    )
    return {key: item[key] for key in keys if key in item}


def run_suite(suite, *, base_url=None, allowed_hosts=(), timeout=8, delay=0.5,
              max_requests=25, allow_state_change=False, agent_llms=None,
              oast_domain=None, confirmations=3,
              baseline_samples=1, max_requests_per_case=None,
              max_stagnant_steps=3, max_consecutive_errors=3,
              enable_triage=True, wordlist_mode=False, stop_on_stagnation=True,
              stop_on_auth_errors=True):
    # Resolve only at execution time; suite/report metadata never needs the baseline value.
    for case in suite.get("cases", []):
        if "baseline" in case:
            case["baseline"] = resolve_baseline(case["baseline"])
    validated = validate_suite(
        suite, base_url=base_url, allowed_hosts=allowed_hosts, timeout=timeout,
        max_requests=max_requests, allow_state_change=allow_state_change,
        oast_domain=oast_domain, confirmations=confirmations,
        baseline_samples=baseline_samples,
        max_requests_per_case=max_requests_per_case,
        max_stagnant_steps=max_stagnant_steps,
        max_consecutive_errors=max_consecutive_errors,
    )
    target = validated["target"]
    parsed = validated["parsed"]
    oast_domain = validated["oast_domain"]
    goal = suite.get("goal", "Assess the named injection class using bounded differential probes.")
    cases = suite["cases"]
    results = []
    confirmed_findings = []
    requests_sent = 0
    consecutive_errors = 0
    circuit_breaker_open = False
    tried_keys = set()
    triage_summary = suite.get("discovery_summary")

    eligible_entries = []
    for index, case in enumerate(cases):
        state_changing = case.get("state_changing", case.get("method", "GET").upper() != "GET")
        if state_changing and not allow_state_change:
            results.append({
                "case_id": case.get("id"),
                "vulnerability_class": case.get("class"),
                "status": "skipped_state_change_requires_flag",
                "stop_reason": "skipped_state_change_requires_flag",
                "inconclusive_reasons": ["state_change_not_approved"],
                "not_tested_classes": sorted({str(p.get("kind", "unspecified")) for p in case.get("probes", [])}),
            })
            continue
        eligible_entries.append((index, case, state_changing))

    triage_by_case = {}
    if agent_llms and enable_triage and eligible_entries:
        cases_meta = [
            _build_triage_metadata(
                case, state_changing, allow_state_change, compact=wordlist_mode
            )
            for _idx, case, state_changing in eligible_entries
        ]
        triage_by_case = triage_cases(agent_llms["request"], goal=goal, cases_metadata=cases_meta)
        triage_summary = {
            "total_triaged": len(triage_by_case),
            "decisions": list(triage_by_case.values()),
        }
        priority_rank = {"high": 0, "medium": 1, "low": 2}
        eligible_entries.sort(
            key=lambda entry: (priority_rank[triage_by_case[entry[1]["id"]]["priority"]], entry[0])
        )

    for _index, case, state_changing in eligible_entries:
        if circuit_breaker_open:
            results.append({
                "case_id": case.get("id"),
                "vulnerability_class": case.get("class"),
                "status": "skipped_circuit_breaker_open",
                "stop_reason": "circuit_breaker_open",
                "inconclusive_reasons": ["circuit_breaker_open"],
                "not_tested_classes": sorted({str(p.get("kind", "unspecified")) for p in case.get("probes", [])}),
            })
            continue

        triage_info = triage_by_case.get(case["id"])
        inconclusive_reasons = []
        if triage_info and triage_info["decision"] == "skip":
            results.append({
                "case_id": case["id"],
                "vulnerability_class": case.get("class"),
                "status": "skipped_by_triage",
                "stop_reason": "skipped_by_triage",
                "triage": triage_info,
                "inconclusive_reasons": ["skipped_by_triage"],
                "not_tested_classes": sorted({str(p.get("kind", "unspecified")) for p in case.get("probes", [])}),
            })
            continue

        marker = "probe_" + secrets.token_hex(6)
        probes = case.get("probes", [])
        attempt_roles = {}
        baseline_roles = {}

        attempts = []
        case_requests_sent = 0
        baseline_stable = None
        baseline_failed = False
        baseline_observation = None
        for sample_index in range(baseline_samples):
            if max_requests_per_case is not None and case_requests_sent >= max_requests_per_case:
                _add_unique(inconclusive_reasons, "max_requests_per_case_reached")
                break
            try:
                obs = send_case(target, case, case["baseline"], timeout, marker)
                consecutive_errors = 0
            except RuntimeError:
                consecutive_errors += 1
                _add_unique(inconclusive_reasons, "request_error")
                baseline_failed = True
                if consecutive_errors >= max_consecutive_errors:
                    circuit_breaker_open = True
                break
            requests_sent += 1
            case_requests_sent += 1
            obs_id = "baseline" if sample_index == 0 else f"baseline_{sample_index + 1}"
            obs.update({"probe_id": obs_id, "kind": "baseline"})
            attempts.append(obs)
            if sample_index == 0:
                baseline_observation = obs
            else:
                baseline_stable = _similar_response(baseline_observation, obs)
                baseline_observation["baseline_stable"] = baseline_stable
                if not baseline_stable:
                    _add_unique(inconclusive_reasons, "dynamic_baseline_noise")
            if sample_index + 1 < baseline_samples and delay > 0:
                time.sleep(delay)

        if baseline_failed or baseline_observation is None:
            results.append({
                "case_id": case["id"],
                "vulnerability_class": case.get("class"),
                "status": "error_aborted",
                "stop_reason": "circuit_breaker_open" if circuit_breaker_open else "baseline_request_error",
                "case_signal": "no_signal",
                "baseline_stable": baseline_stable,
                "triage": triage_info,
                "inconclusive_reasons": inconclusive_reasons,
                "not_tested_classes": sorted({str(p.get("kind", "unspecified")) for p in probes}),
                "observations": attempts,
                "agent_reviews": baseline_roles,
            })
            continue

        remaining = list(probes)
        stagnant_steps = 0
        consecutive_auth_errors = 0
        stop_reason = "all_probes_completed"
        while remaining:
            # Request Agent is discovery/triage only. The bounded probe sequence
            # is selected by Python (or by the wordlist iterator), never by an LLM.
            selected = remaining[0]
            request_result = None

            dedup_key = (case["id"], case["inject"], selected["id"])
            remaining = [entry for entry in remaining if entry["id"] != selected["id"]]
            if dedup_key in tried_keys:
                continue
            probe_kind = selected.get("kind", "")
            needed_requests = (2 * confirmations) if probe_kind == "time_based" else (2 if probe_kind == "sqli_boolean_pair" else 1)
            if max_requests_per_case is not None and case_requests_sent + needed_requests > max_requests_per_case:
                _add_unique(inconclusive_reasons, "max_requests_per_case_reached")
                stop_reason = "max_requests_per_case_reached"
                break
            tried_keys.add(dedup_key)

            if delay > 0:
                time.sleep(delay)
            oast_token = "p" + secrets.token_hex(8) if probe_kind == "oob_dns" else ""
            oast_host = f"{oast_token}.{oast_domain}" if oast_token else ""
            probe_value = (
                expand_sqli_wordlist_payload(selected["value"], marker, oast_host=oast_host)
                if case.get("wordlist") == "sqli" else selected["value"]
            )
            probe_failed = False
            boolean_false_observation = None
            try:
                if probe_kind == "sqli_boolean_pair":
                    true_value, false_value = selected["boolean_pair"]
                    truthy = send_case(
                        target, case,
                        expand_sqli_wordlist_payload(true_value, marker),
                        timeout, marker,
                    )
                    requests_sent += 1
                    case_requests_sent += 1
                    if delay > 0:
                        time.sleep(delay)
                    boolean_false_observation = send_case(
                        target, case,
                        expand_sqli_wordlist_payload(false_value, marker),
                        timeout, marker,
                    )
                    requests_sent += 1
                    case_requests_sent += 1
                    observation = truthy
                elif probe_kind == "time_based":
                    delay_seconds = _validate_delay_seconds(selected)
                    paired = []
                    for _sample in range(confirmations):
                        control = send_case(target, case, case["baseline"], timeout, marker)
                        requests_sent += 1
                        case_requests_sent += 1
                        if delay > 0:
                            time.sleep(delay)
                        measured = send_case(
                            target, case, probe_value, timeout, marker,
                            delay_seconds=delay_seconds,
                        )
                        requests_sent += 1
                        case_requests_sent += 1
                        paired.append({"control_ms": control["elapsed_ms"], "probe_ms": measured["elapsed_ms"]})
                        if delay > 0:
                            time.sleep(delay)
                    deltas = [sample["probe_ms"] - sample["control_ms"] for sample in paired]
                    threshold_ms = max(800, delay_seconds * 700)
                    hits = sum(delta >= threshold_ms for delta in deltas)
                    observation = dict(measured)
                    observation.update({
                        "elapsed_ms": round(statistics.median(sample["probe_ms"] for sample in paired), 1),
                        "timing_samples": len(paired),
                        "timing_control_median_ms": round(statistics.median(sample["control_ms"] for sample in paired), 1),
                        "timing_delta_median_ms": round(statistics.median(deltas), 1),
                        "timing_threshold_ms": round(threshold_ms, 1),
                        "timing_positive_pairs": hits,
                        "timing_confirmed": hits >= max(2, (confirmations * 2 + 2) // 3),
                    })
                    if not observation["timing_confirmed"]:
                        _add_unique(inconclusive_reasons, "timing_not_confirmed")
                else:
                    observation = send_case(
                        target, case, probe_value, timeout, marker,
                        oast_host=oast_host,
                    )
                    requests_sent += 1
                    case_requests_sent += 1
                consecutive_errors = 0
            except RuntimeError:
                consecutive_errors += 1
                _add_unique(inconclusive_reasons, "request_error")
                probe_failed = True
                if consecutive_errors >= max_consecutive_errors:
                    circuit_breaker_open = True
                    stop_reason = "circuit_breaker_open"
                    break
                continue

            if probe_failed:
                continue
            if oast_token:
                observation["oast_token"] = oast_token
                observation["oast_protocol"] = "DNS"
                observation["oast_confirmed"] = False
                _add_unique(inconclusive_reasons, "oast_callback_pending")
            observation_kind = "sql_true-condition" if probe_kind == "sqli_boolean_pair" else selected.get("kind", "unspecified")
            if boolean_false_observation is not None:
                boolean_false_observation.update({
                    "probe_id": selected["id"], "kind": "sql_false-condition",
                    "differs_from_baseline": not _similar_response(baseline_observation, boolean_false_observation),
                    "candidate_signal": "boolean_response_differential",
                })
                attempts.append(boolean_false_observation)
            observation.update({"probe_id": selected["id"], "kind": observation_kind})
            observation["union_marker_probe"] = bool(selected.get("union_marker_probe"))
            observation["differs_from_baseline"] = not _similar_response(
                baseline_observation, observation
            )
            observation["candidate_signal"] = (
                "confirmed_time_based" if observation.get("timing_confirmed") else
                "sql_error" if observation["sql_error_signal"] else
                "candidate_union_marker_reflected" if selected.get("union_marker_probe") and observation["marker_reflected"] else
                "oast_confirmation_pending" if observation.get("oast_token") else
                "boolean_response_differential" if probe_kind in {"sqli_boolean_candidate", "sqli_boolean_pair"} and observation["differs_from_baseline"] else
                "conditional_error_candidate" if probe_kind == "sqli_conditional_error" and observation["differs_from_baseline"] else
                "stacked_statement_candidate" if probe_kind == "sqli_stacked_candidate" and observation["differs_from_baseline"] else
                "response_differential" if observation["differs_from_baseline"] else "no_signal"
            )
            attempts.append(observation)

            status_code = observation["status"]
            if status_code in {400, 422}:
                _add_unique(inconclusive_reasons, f"validation_status_{status_code}")
            if status_code == 429:
                _add_unique(inconclusive_reasons, "rate_limited_429")
            elif status_code in {401, 403}:
                consecutive_auth_errors += 1
                _add_unique(inconclusive_reasons, f"auth_status_{status_code}")
            else:
                consecutive_auth_errors = 0

            if observation["candidate_signal"] == "no_signal":
                stagnant_steps += 1
            else:
                stagnant_steps = 0

            if agent_llms and not wordlist_mode:
                remaining_ids = [entry["id"] for entry in remaining]
                baseline_summary = {
                    key: baseline_observation[key]
                    for key in ("status", "elapsed_ms", "response_bytes", "sql_error_signal", "marker_reflected", "baseline_stable")
                    if key in baseline_observation
                }
                response_result = call_agent(agent_llms["response"], RESPONSE_SECURITY_PROMPT, {
                    "case_id": case["id"], "vulnerability_class": case.get("class"),
                    "baseline": baseline_summary,
                    "probe": _agent_observation_view(observation),
                    "remaining_probe_ids": remaining_ids,
                    "observations_so_far": [_agent_observation_view(item) for item in attempts],
                    "inconclusive_reasons": inconclusive_reasons,
                })
                required = {"assessment", "recommended_adjustment"}
                adjustment = response_result.get("recommended_adjustment")
                if (set(response_result) != required
                        or response_result.get("assessment") not in {"candidate", "no_signal", "inconclusive"}
                        or not isinstance(adjustment, str) or not adjustment.strip() or len(adjustment) > 300):
                    raise ValueError("Response security agent returned invalid analysis")
                attempt_roles[selected["id"]] = {"response": response_result}

            if status_code == 429 or (stop_on_auth_errors and consecutive_auth_errors >= 2):
                stop_reason = "auth_or_rate_limit_stop"
                break
            if stop_on_stagnation and remaining and stagnant_steps >= max_stagnant_steps:
                _add_unique(inconclusive_reasons, "stagnation_detected")
                stop_reason = "stagnation_detected"
                break

        case_signal = _case_signals(attempts, baseline_stable=baseline_stable)
        if case_signal.startswith("confirmed_"):
            confirmed_findings.append({
                "case_id": case["id"],
                "vulnerability_class": case.get("class"),
                "confirmation": case_signal,
                "evidence": CONFIRMATION_EVIDENCE.get(
                    case_signal,
                    "A predefined probe produced a technique-specific oracle distinct from its baseline/control.",
                ),
            })
        not_tested = _not_tested_classes(attempts, case_signal)
        results.append({
            "case_id": case["id"],
            "vulnerability_class": case.get("class"),
            "status": "completed",
            "case_signal": case_signal,
            "stop_reason": stop_reason,
            "baseline_stable": baseline_stable,
            "triage": triage_info,
            "inconclusive_reasons": inconclusive_reasons,
            "not_tested_classes": not_tested,
            "observations": attempts,
            "agent_reviews": {**baseline_roles, **attempt_roles},
        })
    return {
        "report_version": 1,
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "suite": suite.get("name", "unnamed"),
        "target": target,
        "oast_domain": oast_domain,
        "requests_sent": requests_sent,
        "stopped_reason": "circuit_breaker_open" if circuit_breaker_open else "completed",
        "circuit_breaker_errors": consecutive_errors,
        "triage_summary": triage_summary,
        "discovery_summary": suite.get("discovery_summary"),
        "results": results,
        "confirmed_findings": confirmed_findings,
        "interpretation": [
            "confirmed_* findings indicate a repeatable predefined oracle or exact DNS canary match; review manually before remediation.",
            "candidate_* signals are inconclusive by themselves and require manual verification.",
            "inconclusive_reasons and not_tested_classes highlight validation blocks, dynamic noise, or blind classes not yet tested.",
            "Response bodies, request payloads, headers, cookies, and credentials are never stored.",
            "No redirects are followed; all requests stay on the explicitly allowed target host.",
        ],
    }


def correlate_oast_events(report, events):
    """Confirm only exact random-token DNS callbacks; discard event contents."""
    domain = validate_oast_domain(report.get("oast_domain"))
    if not domain:
        raise ValueError("Report has no OAST domain; it contains no OOB probes")
    if not isinstance(events, list):
        raise ValueError("OAST events must be a JSON array")
    event_hosts = set()
    for event in events:
        if not isinstance(event, dict):
            continue
        protocol = str(event.get("protocol", "")).upper()
        hostname = str(event.get("hostname", event.get("domain", ""))).lower().rstrip(".")
        if protocol == "DNS" and hostname.endswith("." + domain):
            event_hosts.add(hostname)
    existing = report.get("confirmed_findings")
    confirmed = list(existing) if isinstance(existing, list) else []
    seen = {
        (item.get("case_id"), item.get("confirmation"), item.get("probe_id"))
        for item in confirmed if isinstance(item, dict)
    }
    newly_confirmed = 0
    for case in report.get("results", []):
        if not isinstance(case, dict):
            continue
        observations = case.get("observations")
        if not isinstance(observations, list):
            continue
        for observation in observations:
            if not isinstance(observation, dict):
                continue
            token = observation.get("oast_token")
            if not isinstance(token, str) or not OAST_TOKEN_RE.fullmatch(token):
                continue
            expected = f"{token}.{domain}"
            if expected in event_hosts:
                observation["oast_confirmed"] = True
                observation["candidate_signal"] = "confirmed_oob_dns_callback"
                case["case_signal"] = _case_signals(observations, baseline_stable=case.get("baseline_stable"))
                case["not_tested_classes"] = _not_tested_classes(observations, case["case_signal"])
                key = (case.get("case_id"), "confirmed_oob_dns_callback", observation.get("probe_id"))
                if key not in seen:
                    seen.add(key)
                    newly_confirmed += 1
                    confirmed.append({
                        "case_id": case.get("case_id"),
                        "vulnerability_class": case.get("vulnerability_class"),
                        "probe_id": observation.get("probe_id"),
                        "confirmation": "confirmed_oob_dns_callback",
                        "evidence": CONFIRMATION_EVIDENCE["confirmed_oob_dns_callback"],
                    })
    report["confirmed_findings"] = confirmed
    report["oast_correlation"] = {
        "events_considered": len(event_hosts),
        "matching_dns_canaries": sum(
            1 for item in confirmed
            if isinstance(item, dict) and item.get("confirmation") == "confirmed_oob_dns_callback"
        ),
        "newly_confirmed": newly_confirmed,
        "correlated_at_utc": datetime.now(timezone.utc).isoformat(),
        "raw_event_data_saved": False,
    }
    return report


def _wordlist_key(case):
    explicit = str(case.get("wordlist", "")).strip().lower()
    if explicit in WORDLIST_FILES:
        return explicit
    label = " ".join(str(case.get(key, "")) for key in ("class", "id")).lower()
    if "nosql" in label or "mongo" in label:
        return "nosqli"
    if "command" in label or "os injection" in label:
        return "command-injection"
    if "sql" in label:
        return "sqli"
    raise ValueError(f"Cannot map case {case.get('id', '?')} to one of the three wordlists; set its wordlist field")


def load_wordlists(suite, directory, *, offset=0, limit=10):
    """Replace catalogue probes with a bounded slice from the three plain-text lists."""
    directory = Path(directory)
    cache = {}
    for case in suite.get("cases", []):
        key = _wordlist_key(case)
        if key not in cache:
            path = directory / WORDLIST_FILES[key]
            if not path.is_file():
                raise ValueError(f"Required wordlist is missing: {path}")
            entries = []
            for line_number, raw_line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                value = unquote(raw_line.rstrip("\r\n"))
                if not value or value.lstrip().startswith("#"):
                    continue
                technique = classify_sqli_payload(value) if key == "sqli" else None
                requested_technique = suite.get("sqli_technique")
                if requested_technique and requested_technique != "all" and technique != requested_technique:
                    continue
                entries.append((line_number, value, technique))
            if not entries:
                requested_technique = suite.get("sqli_technique")
                if key == "sqli" and requested_technique == "second-order":
                    raise ValueError("second-order SQLi needs a multi-request store-then-trigger workflow; it cannot be selected from this single-parameter wordlist mode")
                detail = f" for SQLi technique '{requested_technique}'" if requested_technique else ""
                raise ValueError(f"No matching entries{detail} in {path}")
            cache[key] = entries
        entries = cache[key][offset:offset + limit]
        if not entries:
            raise ValueError(f"Wordlist offset {offset} is past the end of {WORDLIST_FILES[key]}")
        probes = []
        probe_kind = {
            "sqli": "sqli_wordlist_fuzz",
            "nosqli": "nosqli_wordlist_fuzz",
            "command-injection": "command_injection_wordlist_fuzz",
        }[key]
        for line_number, value, technique in entries:
            digest = hashlib.sha256(value.encode("utf-8")).hexdigest()[:10]
            kind = probe_kind
            if key == "sqli":
                kind = {
                    "boolean": "sqli_boolean_candidate",
                    "union": "sqli_union_based",
                    "error": "sqli_error_candidate",
                    "conditional-error": "sqli_conditional_error",
                    "time": "time_based",
                    "oob": "oob_dns",
                    "stacked": "sqli_stacked_candidate",
                    "syntax": "sql_syntax_probe",
                }.get(technique, "sqli_error_candidate")
            boolean_pair = sqli_boolean_pair(value) if technique == "boolean" else None
            if boolean_pair:
                kind = "sqli_boolean_pair"
            probe_value = value
            if technique == "time":
                probe_value = re.sub(r"\[SLEEPTIME\]0+", "{{DELAY_SECONDS}}", probe_value, flags=re.I)
                probe_value = re.sub(r"\[SLEEPTIME\]", "{{DELAY_SECONDS}}", probe_value, flags=re.I)
            if technique == "oob":
                probe_value = re.sub(r"\[(?:RANDSTR|OAST_HOST)\]", "{{OAST_HOST}}", probe_value, flags=re.I)
            probes.append({
                "id": f"wordlist-{key}-{line_number}-{digest}",
                "kind": kind,
                "value": probe_value,
                **({"boolean_pair": list(boolean_pair)} if boolean_pair else {}),
                **({"delay_seconds": 2} if technique == "time" else {}),
                **({"union_marker_probe": "[DELIMITER_START]" in value or "[DELIMITER_STOP]" in value} if technique == "union" else {}),
            })
        case["probes"] = probes
        case.pop("probe_ids", None)
    suite.pop("probe_catalog", None)
    return suite


def wordlist_entries(path, technique=None, *, wordlist="sqli"):
    """Return usable entries in source order, optionally filtered by SQLi family."""
    result = []
    for line_number, raw_line in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), 1):
        value = unquote(raw_line.rstrip("\r\n"))
        if not value or value.lstrip().startswith("#"):
            continue
        family = classify_sqli_payload(value) if wordlist == "sqli" else None
        if technique and technique != "all" and family != technique:
            continue
        result.append((line_number, value, family))
    return result


def wordlist_entry_count(path, technique=None, *, wordlist="sqli"):
    """Count usable entries while retaining the source file's line numbering."""
    return len(wordlist_entries(path, technique, wordlist=wordlist))


def wordlist_probe_cost(value, technique, confirmations):
    if technique == "time":
        return confirmations * 2
    if technique == "boolean" and sqli_boolean_pair(value):
        return 2
    return 1


def probe_request_cost(probe, confirmations):
    """Estimate HTTP requests for a loaded probe, including its repeat checks."""
    kind = probe.get("kind")
    if kind == "time_based":
        return confirmations * 2
    if kind == "sqli_boolean_pair":
        return 2
    return 1


def wordlist_chunks(entries, *, technique, confirmations, entry_limit, request_budget, baseline_samples):
    """Greedily pack filtered entries without exceeding a batch's HTTP budget."""
    payload_budget = request_budget - baseline_samples
    if payload_budget < 1:
        raise ValueError("Request budget must leave room for at least one payload plus baseline")
    chunks = []
    offset = 0
    while offset < len(entries):
        count = 0
        used = 0
        for _line, value, family in entries[offset:offset + entry_limit]:
            cost = wordlist_probe_cost(value, family or technique, confirmations)
            if count and used + cost > payload_budget:
                break
            if cost > payload_budget:
                raise ValueError("Request budget is too small for one selected probe; increase --max-requests or lower --confirmations")
            count += 1
            used += cost
        chunks.append((offset, count, used))
        offset += count
    return chunks


def bounded_wordlist_limit(path, *, wordlist, technique, args):
    entries = wordlist_entries(path, technique, wordlist=wordlist)
    request_budget = args.max_requests
    if args.max_requests_per_case is not None:
        request_budget = min(request_budget, args.max_requests_per_case)
    chunks = wordlist_chunks(
        entries, technique=technique, confirmations=args.confirmations,
        entry_limit=args.wordlist_limit, request_budget=request_budget,
        baseline_samples=args.baseline_samples,
    )
    return chunks[0][1] if chunks else 0


def select_openapi_cases(
    suite, request_agent, *, allow_state_change=False, candidate_limit=150,
    max_requests=25, baseline_samples=1, max_requests_per_case=None,
    schedule=True, min_priority="medium", confirmations=3,
):
    """Ask Request Agent once to select endpoint/input candidates from OpenAPI metadata."""
    cases = suite.get("cases", [])
    if len(cases) > candidate_limit:
        raise ValueError(
            f"OpenAPI produced {len(cases)} candidate inputs, above --discovery-candidate-limit "
            f"({candidate_limit}); narrow the OpenAPI document to the API area being assessed"
        )
    metadata = [
        _build_triage_metadata(
            case, bool(case.get("state_changing")), allow_state_change, compact=True
        )
        for case in cases
    ]
    decisions = triage_cases(
        request_agent,
        goal=suite.get("goal", "Find likely injection endpoint and parameter candidates."),
        cases_metadata=metadata,
    )
    priority_rank = {"high": 0, "medium": 1, "low": 2}
    if min_priority not in priority_rank:
        raise ValueError("min_priority must be high, medium, or low")
    threshold_rank = priority_rank[min_priority]
    selected_ids = {
        case_id for case_id, decision in decisions.items()
        if decision["decision"] == "test"
        and priority_rank[decision["priority"]] <= threshold_rank
    }
    selected_cases = [case for case in cases if case["id"] in selected_ids]
    selected_cases.sort(key=lambda case: (priority_rank[decisions[case["id"]]["priority"]], cases.index(case)))
    agent_test_count = sum(decision["decision"] == "test" for decision in decisions.values())
    candidate_count = len(selected_cases)
    scheduled_cases = selected_cases
    if schedule:
        remaining_budget = max_requests
        scheduled_cases = []
        for case in selected_cases:
            per_case_budget = min(remaining_budget, max_requests_per_case or remaining_budget)
            payload_budget = min(per_case_budget, remaining_budget) - baseline_samples
            if payload_budget <= 0:
                continue
            selected_probes = []
            used_payload_budget = 0
            for probe in case.get("probes", []):
                cost = probe_request_cost(probe, confirmations)
                if used_payload_budget + cost > payload_budget:
                    break
                selected_probes.append(probe)
                used_payload_budget += cost
            if not selected_probes:
                continue
            case["probes"] = selected_probes
            scheduled_cases.append(case)
            used = baseline_samples + used_payload_budget
            remaining_budget -= used
    suite["discovery_summary"] = {
        "source": "openapi",
        "candidate_count": len(cases),
        "agent_test_count": agent_test_count,
        "selected_count": candidate_count,
        "minimum_priority": min_priority,
        "excluded_by_priority_threshold": agent_test_count - candidate_count,
        "scheduled_count": len(scheduled_cases),
        "excluded_by_request_budget": candidate_count - len(scheduled_cases),
        "decisions": list(decisions.values()),
        "candidate_ranking": [
            {
                **decisions[case["id"]],
                "method": case.get("method"),
                "path": case.get("path"),
                "inject": case.get("inject"),
            }
            for case in cases
        ],
    }
    suite["cases"] = scheduled_cases
    return suite


def filter_openapi_cases(suite, requested_ids):
    """Restrict a discovered or resumed shortlist to explicitly requested case IDs."""
    if not requested_ids:
        return suite
    available = {case["id"] for case in suite.get("cases", [])}
    missing = set(requested_ids) - available
    if missing:
        raise ValueError(
            "--only-case must name case IDs selected by Request Agent and present in the resume report; "
            f"not selected: {', '.join(sorted(missing))}"
        )
    before = len(suite["cases"])
    requested = set(requested_ids)
    suite["cases"] = [case for case in suite["cases"] if case["id"] in requested]
    summary = suite.get("discovery_summary")
    if isinstance(summary, dict):
        summary["selected_count"] = len(suite["cases"])
        summary["scheduled_count"] = len(suite["cases"])
        summary["excluded_by_explicit_filter"] = before - len(suite["cases"])
        summary["only_case_ids"] = [case["id"] for case in suite["cases"]]
    return suite


def run_wordlist_all(suite, *, wordlist_path, wordlist_dir, args, agent_llms, resume_report=None):
    """Run the full selected wordlist in bounded chunks without repeating agent triage."""
    technique = getattr(args, "sqli_technique", None)
    selected_entries = wordlist_entries(wordlist_path, technique, wordlist=args.wordlist)
    total = len(selected_entries)
    if total == 0:
        raise ValueError(f"Wordlist is empty: {wordlist_path}; add entries before fuzzing")
    request_budget = args.max_requests
    if args.max_requests_per_case is not None:
        request_budget = min(request_budget, args.max_requests_per_case)
    chunks = wordlist_chunks(
        selected_entries, technique=technique, confirmations=args.confirmations,
        entry_limit=args.wordlist_limit, request_budget=request_budget,
        baseline_samples=args.baseline_samples,
    )

    selected = suite["cases"]
    chunk_count = len(chunks) * len(selected)
    estimated_per_case = sum(cost for _offset, _count, cost in chunks) + len(chunks) * args.baseline_samples
    estimated = len(selected) * estimated_per_case
    output = args.output or (args.resume_report if args.resume_report else Path("security-probe-report.json"))
    if resume_report is not None:
        report = resume_report
        progress = report.setdefault("wordlist_progress", {})
        if (progress.get("wordlist") != args.wordlist or progress.get("entries") != total
                or progress.get("sqli_technique") != technique):
            raise ValueError("Resume report does not match the selected wordlist")
        if report.get("target", "").rstrip("/") != args.base_url.rstrip("/"):
            raise ValueError("Resume report target does not match --base-url")
        progress.setdefault("completed_entries_by_case", {})
        progress.setdefault("next_offset_by_case", {})
        # Older reports counted a whole batch even when auth/rate limiting stopped it.
        # Reconstruct the true contiguous prefix from the probe IDs actually observed.
        line_to_offset = {}
        logical_index = 0
        for line_number, _value, _family in selected_entries:
            logical_index += 1
            line_to_offset[line_number] = logical_index
        for case in selected:
            case_id = case["id"]
            known = progress.get("next_offset_by_case", {}).get(case_id)
            if known is None:
                known = 0
                prefix = f"wordlist-{args.wordlist}-"
                for item in report.get("results", []):
                    if item.get("case_id") != case_id:
                        continue
                    for observation in item.get("observations", []):
                        probe_id = str(observation.get("probe_id", ""))
                        if probe_id.startswith(prefix):
                            try:
                                source_line = int(probe_id[len(prefix):].split("-", 1)[0])
                            except ValueError:
                                continue
                            known = max(known, line_to_offset.get(source_line, 0))
            progress["next_offset_by_case"][case_id] = min(total, int(known))
            progress["completed_entries_by_case"][case_id] = min(total, int(known))
        selected_ids = {case["id"] for case in selected}
        progress["next_offset_by_case"] = {
            case_id: offset for case_id, offset in progress["next_offset_by_case"].items()
            if case_id in selected_ids
        }
        progress["completed_entries_by_case"] = {
            case_id: offset for case_id, offset in progress["completed_entries_by_case"].items()
            if case_id in selected_ids
        }
        progress["selected_cases"] = len(selected)
        progress["chunks_expected"] = chunk_count
        progress["estimated_requests"] = estimated
        progress["chunks_completed"] = sum(
            sum(
                start + count <= int(progress["completed_entries_by_case"].get(case["id"], 0))
                for start, count, _cost in chunks
            )
            for case in selected
        )
        if args.only_case:
            selected_ids = {case["id"] for case in selected}
            report["results"] = [
                item for item in report.get("results", []) if item.get("case_id") in selected_ids
            ]
            report["confirmed_findings"] = [
                item for item in report.get("confirmed_findings", [])
                if item.get("case_id") in selected_ids
            ]
            report["requests_sent"] = sum(
                len(item.get("observations", [])) for item in report["results"]
            )
        report["stopped_reason"] = "in_progress"
        progress["complete"] = False
    else:
        report = {
        "report_version": 1,
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "suite": suite.get("name", "unnamed"),
        "target": args.base_url.rstrip("/"),
        "requests_sent": 0,
        "stopped_reason": "in_progress",
        "discovery_summary": suite.get("discovery_summary"),
        "wordlist_progress": {
            "wordlist": args.wordlist,
            "sqli_technique": technique,
            "entries": total,
            "selected_cases": len(selected),
            "completed_entries_by_case": {case["id"]: 0 for case in selected},
            "next_offset_by_case": {case["id"]: 0 for case in selected},
            "chunks_completed": 0,
            "chunks_expected": chunk_count,
            "estimated_requests": estimated,
            "complete": False,
        },
        "results": [],
        "confirmed_findings": [],
        }
    report["selected_cases"] = []
    for case in selected:
        stored_case = copy.deepcopy(case)
        stored_case.pop("probes", None)
        report["selected_cases"].append(stored_case)
    report["resume_instructions"] = "Rerun with --resume-report <this-report> after correcting auth/rate limits. Resume skips payloads already attempted."
    output.parent.mkdir(parents=True, exist_ok=True)
    headers_to_resolve = [case.get("headers", {}) for case in selected]
    for headers in headers_to_resolve:
        resolve_headers(headers)

    should_stop = False
    for selected_case in selected:
        resume_offset = report["wordlist_progress"]["next_offset_by_case"][selected_case["id"]]
        remaining_chunks = wordlist_chunks(
            selected_entries[resume_offset:], technique=technique, confirmations=args.confirmations,
            entry_limit=args.wordlist_limit, request_budget=request_budget,
            baseline_samples=args.baseline_samples,
        )
        for relative_offset, count, _chunk_cost in remaining_chunks:
            offset = resume_offset + relative_offset
            raw_batch = cases_from_openapi(
                args.openapi, wordlist=args.wordlist,
                allow_state_change=args.allow_state_change,
            )
            raw_batch["sqli_technique"] = technique
            raw_batch = load_wordlists(raw_batch, wordlist_dir, offset=offset, limit=count)
            matching = next((case for case in raw_batch["cases"] if case["id"] == selected_case["id"]), None)
            if matching is None:
                raise RuntimeError(f"Selected OpenAPI case disappeared while batching: {selected_case['id']}")
            batch_case = copy.deepcopy(selected_case)
            batch_case["probes"] = matching["probes"]
            batch_suite = {**suite, "cases": [batch_case]}
            try:
                batch_report = run_suite(
                    batch_suite, base_url=args.base_url, allowed_hosts=args.allow_host,
                    timeout=args.timeout, delay=args.delay, max_requests=args.max_requests,
                    allow_state_change=args.allow_state_change, agent_llms=agent_llms,
                    oast_domain=args.oast_domain, confirmations=args.confirmations,
                    baseline_samples=args.baseline_samples,
                    max_requests_per_case=args.max_requests_per_case,
                    max_stagnant_steps=args.max_stagnant_steps,
                    max_consecutive_errors=args.max_consecutive_errors,
                    enable_triage=False, wordlist_mode=True, stop_on_stagnation=False,
                    stop_on_auth_errors=not args.continue_on_auth_errors,
                )
            except KeyboardInterrupt:
                report["stopped_reason"] = "interrupted"
                output.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
                raise
            for item in batch_report["results"]:
                item["wordlist_offset"] = offset
                item["wordlist_entries"] = count
            report["results"].extend(batch_report["results"])
            report["confirmed_findings"].extend(batch_report["confirmed_findings"])
            report["requests_sent"] += batch_report["requests_sent"]
            attempted_ids = {
                observation.get("probe_id")
                for item in batch_report["results"]
                for observation in item.get("observations", [])
            }
            attempted = sum(probe["id"] in attempted_ids for probe in matching["probes"])
            next_offset = offset + attempted
            report["wordlist_progress"]["next_offset_by_case"][selected_case["id"]] = next_offset
            report["wordlist_progress"]["completed_entries_by_case"][selected_case["id"]] = next_offset
            report["wordlist_progress"]["chunks_completed"] += 1
            stop_reasons = [item.get("stop_reason") for item in batch_report["results"]]
            interrupted_reason = next((reason for reason in stop_reasons if reason and reason != "all_probes_completed"), None)
            report["stopped_reason"] = interrupted_reason or batch_report["stopped_reason"]
            report["circuit_breaker_errors"] = batch_report.get("circuit_breaker_errors", 0)
            output.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            print(
                f"Wordlist progress: {selected_case['id']} {next_offset}/{total}; "
                f"requests sent: {report['requests_sent']}/{estimated}", flush=True
            )
            if batch_report["stopped_reason"] != "completed" or any(
                result.get("stop_reason") in {"auth_or_rate_limit_stop", "circuit_breaker_open", "baseline_request_error"}
                for result in batch_report["results"]
            ):
                should_stop = True
                report["stopped_reason"] = interrupted_reason or batch_report["stopped_reason"]
                break
        if should_stop:
            break
    report["wordlist_progress"]["complete"] = not should_stop and all(
        completed == total
        for completed in report["wordlist_progress"]["completed_entries_by_case"].values()
    )
    if report["wordlist_progress"]["complete"]:
        report["stopped_reason"] = "completed"
        if agent_llms and agent_llms.get("response") and not report.get("response_agent_review"):
            review_cases = []
            for case in selected:
                case_id = case["id"]
                case_results = [item for item in report["results"] if item.get("case_id") == case_id]
                observations = [
                    observation
                    for item in case_results
                    for observation in item.get("observations", [])
                ]
                status_counts = {}
                signal_counts = {}
                for observation in observations:
                    status = str(observation.get("status", "unknown"))
                    status_counts[status] = status_counts.get(status, 0) + 1
                    signal = str(observation.get("candidate_signal", "unknown"))
                    signal_counts[signal] = signal_counts.get(signal, 0) + 1
                sample_signals = [
                    _agent_observation_view(item)
                    for item in observations
                    if item.get("candidate_signal") not in {None, "no_signal"}
                ][:5]
                inconclusive = sorted({
                    reason
                    for item in case_results
                    for reason in item.get("inconclusive_reasons", [])
                })
                findings = [
                    item for item in report.get("confirmed_findings", [])
                    if item.get("case_id") == case_id
                ]
                review_cases.append({
                    "case_id": case_id,
                    "vulnerability_class": case.get("class"),
                    "completed_entries": report["wordlist_progress"]["completed_entries_by_case"].get(case_id, 0),
                    "total_entries": total,
                    "status_counts": status_counts,
                    "signal_counts": signal_counts,
                    "baseline_stable_batches": sum(item.get("baseline_stable") is True for item in case_results),
                    "batch_count": len(case_results),
                    "inconclusive_reasons": inconclusive,
                    "confirmed_findings": findings,
                    "sampled_signal_observations": sample_signals,
                })
            try:
                report["response_agent_review"] = review_wordlist_report(
                    agent_llms["response"], cases=review_cases
                )
            except (RuntimeError, ValueError) as error:
                report["response_agent_review_error"] = str(error)[:300]
    elif not should_stop and report["stopped_reason"] == "in_progress":
        report["stopped_reason"] = "partial"
    output.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return report, output


def load_suite_file(path, *, resolve_catalog=True):
    """Load suite endpoint/request metadata and optionally resolve its probe catalogue."""
    path = Path(path)
    suite = json.loads(path.read_text(encoding="utf-8"))
    catalog_ref = suite.get("probe_catalog")
    if not catalog_ref or not resolve_catalog:
        return suite
    catalog_path = (path.parent / catalog_ref).resolve()
    catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
    entries = catalog.get("probes", [])
    if not isinstance(entries, list):
        raise ValueError("Payload catalogue probes must be a list")
    by_id = {entry.get("id"): entry for entry in entries if isinstance(entry, dict)}
    if len(by_id) != len(entries):
        raise ValueError("Payload catalogue probe IDs must be present and unique")
    for case in suite.get("cases", []):
        ids = case.pop("probe_ids", None)
        if ids is None:
            continue
        if not isinstance(ids, list) or any(probe_id not in by_id for probe_id in ids):
            raise ValueError(f"Unknown or invalid probe_ids in case {case.get('id', '?')}")
        case["probes"] = [dict(by_id[probe_id]) for probe_id in ids]
    return suite


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--suite", type=Path, help="Legacy mode: use endpoint/request cases already defined in a suite")
    parser.add_argument("--openapi", type=Path, help="Discover candidate endpoint parameters directly from an OpenAPI 3.x file; does not require --suite")
    parser.add_argument("--wordlist", choices=tuple(WORDLIST_FILES), help="Wordlist category for OpenAPI discovery: sqli, nosqli, or command-injection")
    parser.add_argument("--sqli-technique", choices=(*SQLI_TECHNIQUES, "all"), help="Required with the SQLi wordlist: filter to one mechanism (all keeps legacy full-list fuzzing)")
    parser.add_argument("--wordlist-fuzz", action="store_true", help="Fuzz selected inputs from the three TXT wordlists")
    parser.add_argument("--wordlist-dir", type=Path, default=Path(__file__).resolve().parent.parent / "examples" / "security-suites")
    parser.add_argument("--wordlist-limit", type=int, default=10, help="Maximum entries per case from its class wordlist (default: 10)")
    parser.add_argument("--wordlist-offset", type=int, default=0, help="Zero-based wordlist entry offset for the next bounded batch")
    parser.add_argument("--wordlist-all", action="store_true", help="Loop through the entire selected wordlist; Request Agent selects endpoint/parameters once")
    parser.add_argument("--resume-report", type=Path, help="Resume --wordlist-all from a previous progress report without re-running Request Agent")
    parser.add_argument("--continue-on-auth-errors", action="store_true", help="In --wordlist-all mode, continue after payload responses of 401/403 (429 and transport circuit breaker still stop)")
    parser.add_argument("--discovery-candidate-limit", type=int, default=150, help="Maximum OpenAPI endpoint/parameter candidates sent to Request Agent")
    parser.add_argument("--discovery-priority", choices=("high", "medium", "low"), default="medium", help="Minimum Request Agent priority to fuzz: high=high only, medium=high+medium, low=all test decisions (default: medium)")
    parser.add_argument("--only-case", action="append", help="With --openapi, restrict fuzzing to a specific discovered case ID; repeatable")
    parser.add_argument("--base-url", help="API base URL; required for OpenAPI discovery")
    parser.add_argument("--allow-host", action="append", help="Exact allowed hostname; repeat for explicit additional hosts")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--agents-config", type=Path, help="Saved Request/Response LLM config; OpenAPI discovery requires the Request Agent")
    parser.add_argument("--oast-domain", help="Explicit DNS-only collaborator domain, for example your Burp Collaborator payload domain")
    parser.add_argument("--confirmations", type=int, default=3, help="Repeated paired baseline/time probes; default 3, maximum 5")
    parser.add_argument("--baseline-samples", type=int, default=1, help="Number of baseline requests per case (1 or 2 for stability check)")
    parser.add_argument("--max-requests-per-case", type=int, help="Optional per-case request budget cap (<= --max-requests)")
    parser.add_argument("--max-stagnant-steps", type=int, default=3, help="Stop a case after this many consecutive no_signal probes")
    parser.add_argument("--max-consecutive-errors", type=int, default=3, help="Trip circuit breaker after this many consecutive request errors")
    parser.add_argument("--no-triage", action="store_true", help="Skip initial Request Agent triage when --agents-config is enabled")
    parser.add_argument("--correlate-report", type=Path, help="Correlate previously generated OAST report with --oast-events JSON")
    parser.add_argument("--oast-events", type=Path, help="JSON array with collaborator hostname and protocol fields")
    parser.add_argument("--execute", action="store_true", help="Send probes; otherwise validate and show request count only")
    parser.add_argument("--allow-state-change", action="store_true", help="Permit cases explicitly marked state_changing")
    parser.add_argument("--timeout", type=float, default=8)
    parser.add_argument("--delay", type=float, default=0.5)
    parser.add_argument("--max-requests", type=int, default=25)
    args = parser.parse_args()
    if not 0.1 <= args.timeout <= 60:
        raise ValueError("--timeout must be between 0.1 and 60 seconds")
    if not 0 <= args.delay <= 30:
        raise ValueError("--delay must be between 0 and 30 seconds")
    if not 1 <= args.max_requests <= 50:
        raise ValueError("--max-requests must be between 1 and 50")
    if not 1 <= args.wordlist_limit <= 50 or args.wordlist_offset < 0:
        raise ValueError("--wordlist-limit must be 1..50 and --wordlist-offset must be non-negative")
    if args.wordlist_all and args.wordlist_offset:
        raise ValueError("--wordlist-all starts at the beginning; omit --wordlist-offset")
    if args.resume_report and (not args.wordlist_all or not args.openapi):
        raise ValueError("--resume-report requires --openapi --wordlist-all")
    if args.only_case and not args.openapi:
        raise ValueError("--only-case requires --openapi")
    if args.continue_on_auth_errors and (not args.wordlist_all or not args.openapi):
        raise ValueError("--continue-on-auth-errors requires --openapi --wordlist-all")
    if args.sqli_technique and args.wordlist not in (None, "sqli"):
        raise ValueError("--sqli-technique can only be combined with SQLi wordlist cases")
    if args.sqli_technique and not args.wordlist_fuzz:
        raise ValueError("--sqli-technique requires --wordlist-fuzz")
    if args.wordlist == "sqli" and not args.sqli_technique:
        raise ValueError("SQLi wordlist runs require --sqli-technique so only the intended payload family is fuzzed; use --sqli-technique all only for the full list")
    if not 1 <= args.discovery_candidate_limit <= 500:
        raise ValueError("--discovery-candidate-limit must be 1..500")
    if args.correlate_report:
        if not args.oast_events:
            raise ValueError("--correlate-report requires --oast-events")
        report = json.loads(args.correlate_report.read_text(encoding="utf-8"))
        events = json.loads(args.oast_events.read_text(encoding="utf-8"))
        report = correlate_oast_events(report, events)
        output = args.output or args.correlate_report.with_name(args.correlate_report.stem + "-confirmed.json")
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"OAST correlation report: {output}; confirmed findings: {len(report['confirmed_findings'])}")
        return
    agent_llms = None
    if args.openapi:
        if args.suite:
            raise ValueError("Choose either --openapi discovery or legacy --suite mode, not both")
        if not args.allow_host or not args.base_url:
            raise ValueError("OpenAPI discovery requires --base-url and at least one exact --allow-host")
        if not args.wordlist_fuzz or not args.wordlist:
            raise ValueError("OpenAPI discovery requires --wordlist-fuzz and --wordlist")
        if not args.agents_config and not args.resume_report:
            raise ValueError("OpenAPI discovery requires --agents-config so Request Agent can select endpoint parameters")
        if args.no_triage:
            raise ValueError("--no-triage cannot be used with --openapi because Request Agent performs endpoint discovery")
        suite = cases_from_openapi(
            args.openapi, wordlist=args.wordlist, allow_state_change=args.allow_state_change
        )
        suite["sqli_technique"] = args.sqli_technique
        bounded_limit = 1 if args.wordlist_all else bounded_wordlist_limit(
            args.wordlist_dir / WORDLIST_FILES[args.wordlist], wordlist=args.wordlist,
            technique=args.sqli_technique, args=args,
        )
        suite = load_wordlists(
            suite, args.wordlist_dir, offset=0 if args.wordlist_all else args.wordlist_offset,
            limit=bounded_limit,
        )
        resume_data = None
        if args.resume_report:
            resume_data = json.loads(args.resume_report.read_text(encoding="utf-8"))
            progress = resume_data.get("wordlist_progress", {})
            if progress.get("wordlist") != args.wordlist or progress.get("sqli_technique") != args.sqli_technique:
                raise ValueError("Resume report wordlist or SQLi technique does not match the selected options")
            persisted_selected = resume_data.get("selected_cases", [])
            selected_ids = {
                item.get("id") for item in persisted_selected if isinstance(item, dict) and item.get("id")
            }
            if not selected_ids:
                prior_decisions = resume_data.get("discovery_summary", {}).get("decisions", [])
                selected_ids = {
                    item.get("case_id") for item in prior_decisions
                    if isinstance(item, dict) and item.get("decision") == "test"
                }
            suite["cases"] = [case for case in suite["cases"] if case["id"] in selected_ids]
            if len(suite["cases"]) != len(selected_ids):
                raise ValueError("Resume report contains endpoint candidates absent from the current OpenAPI document")
            suite["discovery_summary"] = resume_data.get("discovery_summary")
            suite = filter_openapi_cases(suite, args.only_case)
            agent_llms = {}
            if args.agents_config:
                try:
                    agent_llms.update(load_agent_config(args.agents_config, roles=("response",)))
                except ValueError:
                    pass
        else:
            agent_llms = load_agent_config(args.agents_config, roles=("request",))
            try:
                agent_llms.update(load_agent_config(args.agents_config, roles=("response",)))
            except ValueError:
                pass
            suite = select_openapi_cases(
                suite, agent_llms["request"], allow_state_change=args.allow_state_change,
                candidate_limit=args.discovery_candidate_limit,
                max_requests=args.max_requests, baseline_samples=args.baseline_samples,
                max_requests_per_case=args.max_requests_per_case,
                schedule=not args.wordlist_all,
                min_priority=args.discovery_priority, confirmations=args.confirmations,
            )
            suite = filter_openapi_cases(suite, args.only_case)
        if not suite["cases"]:
            print(f"Request Agent selected no injection candidates ({suite['discovery_summary']['candidate_count']} reviewed). No HTTP requests sent.")
            return
    else:
        if not args.suite or not args.allow_host:
            raise ValueError("Legacy probe runs require --suite and at least one exact --allow-host")
        if args.wordlist:
            raise ValueError("--wordlist is used with --openapi discovery; legacy suites map wordlists by case")
        suite = load_suite_file(args.suite, resolve_catalog=not args.wordlist_fuzz)
        suite["sqli_technique"] = args.sqli_technique
        if args.wordlist_fuzz:
            has_sqli_cases = any(_wordlist_key(case) == "sqli" for case in suite.get("cases", []))
            if has_sqli_cases and not args.sqli_technique:
                raise ValueError("SQLi suite wordlist fuzzing requires --sqli-technique; select one family or explicitly use all")
            if args.sqli_technique and any(_wordlist_key(case) != "sqli" for case in suite.get("cases", [])):
                raise ValueError("A technique-filtered suite must contain only SQLi wordlist cases")
            suite = load_wordlists(
                suite, args.wordlist_dir, offset=args.wordlist_offset,
                limit=bounded_wordlist_limit(
                    args.wordlist_dir / WORDLIST_FILES[_wordlist_key(suite["cases"][0])],
                    wordlist=_wordlist_key(suite["cases"][0]),
                    technique=args.sqli_technique, args=args,
                ),
            )
    if args.wordlist_all and args.openapi:
        validated = None
        for candidate in suite["cases"]:
            one_case = {**suite, "cases": [candidate]}
            validated = validate_suite(
                one_case, base_url=args.base_url, allowed_hosts=args.allow_host,
                timeout=args.timeout, max_requests=args.max_requests,
                allow_state_change=args.allow_state_change,
                oast_domain=args.oast_domain, confirmations=args.confirmations,
                baseline_samples=args.baseline_samples,
                max_requests_per_case=args.max_requests_per_case,
                max_stagnant_steps=args.max_stagnant_steps,
                max_consecutive_errors=args.max_consecutive_errors,
            )
    else:
        validated = validate_suite(
            suite, base_url=args.base_url, allowed_hosts=args.allow_host,
            timeout=args.timeout, max_requests=args.max_requests,
            allow_state_change=args.allow_state_change,
            oast_domain=args.oast_domain, confirmations=args.confirmations,
            baseline_samples=args.baseline_samples,
            max_requests_per_case=args.max_requests_per_case,
            max_stagnant_steps=args.max_stagnant_steps,
            max_consecutive_errors=args.max_consecutive_errors,
        )
    if not args.execute:
        label = "OpenAPI discovery" if args.openapi else "Validated suite " + suite.get("name", "unnamed")
        print(f"{label}; no HTTP requests sent. Add --execute to run.")
        discovery = suite.get("discovery_summary") or {}
        if discovery.get("source") == "openapi":
            print(
                "Request Agent ranking: "
                f"priority >= {discovery.get('minimum_priority')}; "
                f"selected {discovery.get('selected_count')}/{discovery.get('agent_test_count')} test candidates; "
                f"excluded by threshold {discovery.get('excluded_by_priority_threshold')}"
            )
            for item in discovery.get("candidate_ranking", []):
                print(
                    f"  [{item['priority']} / {item['decision']}] {item.get('method')} "
                    f"{item.get('path')} :: {item.get('inject')} — {item['reason']}"
                )
        estimated = validated["estimated_requests"]
        if args.wordlist_all and args.openapi:
            entries = wordlist_entries(
                args.wordlist_dir / WORDLIST_FILES[args.wordlist], args.sqli_technique,
                wordlist=args.wordlist,
            )
            request_budget = min(args.max_requests, args.max_requests_per_case or args.max_requests)
            chunks = wordlist_chunks(
                entries, technique=args.sqli_technique, confirmations=args.confirmations,
                entry_limit=args.wordlist_limit, request_budget=request_budget,
                baseline_samples=args.baseline_samples,
            )
            estimated = len(suite["cases"]) * (
                sum(cost for _offset, _count, cost in chunks) + len(chunks) * args.baseline_samples
            )
            print(
                f"Full wordlist entries for {args.sqli_technique or args.wordlist}: {len(entries)}; "
                f"request-aware batches: {len(chunks) * len(suite['cases'])}"
            )
        print(f"Target: {validated['target']}; selected endpoint/input cases: {len(suite.get('cases', []))}; estimated requests: {estimated}")
        return
    if args.wordlist_all and args.openapi:
        report, output = run_wordlist_all(
            suite,
            wordlist_path=args.wordlist_dir / WORDLIST_FILES[args.wordlist],
            wordlist_dir=args.wordlist_dir,
            args=args,
            agent_llms=agent_llms,
            resume_report=resume_data,
        )
        print(f"Probe report: {output}; requests sent: {report['requests_sent']}; complete: {report['wordlist_progress']['complete']}")
        reviews = report.get("response_agent_review")
        if isinstance(reviews, dict):
            counts = {}
            for review in reviews.values():
                assessment = review.get("assessment", "unknown")
                counts[assessment] = counts.get(assessment, 0) + 1
            print(f"Response Agent review: {counts}")
        elif report.get("response_agent_review_error"):
            print(f"Response Agent review unavailable: {report['response_agent_review_error']}")
        elif report["wordlist_progress"]["complete"]:
            print("Response Agent review unavailable; configure the response role in --agents-config.")
        return
    report = run_suite(
        suite, base_url=args.base_url, allowed_hosts=args.allow_host,
        timeout=args.timeout, delay=args.delay, max_requests=args.max_requests,
        allow_state_change=args.allow_state_change,
        agent_llms=agent_llms or (
            load_agent_config(
                args.agents_config,
                roles=("request",) if args.wordlist_fuzz else ("request", "response"),
            )
            if args.agents_config else None
        ),
        oast_domain=args.oast_domain, confirmations=args.confirmations,
        baseline_samples=args.baseline_samples,
        max_requests_per_case=args.max_requests_per_case,
        max_stagnant_steps=args.max_stagnant_steps,
        max_consecutive_errors=args.max_consecutive_errors,
        enable_triage=not args.no_triage and not args.openapi,
        wordlist_mode=args.wordlist_fuzz,
        stop_on_stagnation=not args.wordlist_fuzz,
    )
    output = args.output or Path("security-probe-report.json")
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"Probe report: {output}; requests sent: {report['requests_sent']}")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError, json.JSONDecodeError) as error:
        print(f"Error: {error}", file=sys.stderr)
        raise SystemExit(2)
