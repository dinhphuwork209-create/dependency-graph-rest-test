"""Render or execute a small API workflow using request-plan.json.

Default mode is preview-only. Network requests require --execute and are
restricted to localhost/loopback. Reports omit request bodies, tokens and
response bodies.

Workflow example:
{
  "name": "create-post-then-read-it",
  "steps": [
    {
      "operation_id": "create_post",
      "inputs": {"body.content": "Test content", "body.title": "Test title"},
      "save": {"post_id": "id"}
    },
    {
      "operation_id": "get_post",
      "inputs": {"path.postId": {"$var": "post_id"}}
    }
  ]
}

Set API_AUTHORIZATION in the environment to the complete Authorization value
(for example, "Bearer <token>") when the selected operation requires auth.
CRAPI_AUTHORIZATION remains supported as a backward-compatible fallback.
"""

from __future__ import annotations

import argparse
import json
import mimetypes
import os
import re
import secrets
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener


TOKEN_RE = re.compile(r"\{\{(input|auth)\.([^{}]+)}}")
LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1"}
MAX_MULTIPART_FILE_BYTES = 10 * 1024 * 1024

STATUS_DETAILS = {
    200: ("success", "ok", "Thành công"),
    201: ("success", "created", "Đã tạo tài nguyên"),
    202: ("success", "accepted", "Đã nhận yêu cầu xử lý"),
    203: ("success", "non_authoritative_information", "Thành công; thông tin do nguồn trung gian cung cấp"),
    204: ("success", "no_content", "Thành công; không có response body"),
    205: ("success", "reset_content", "Thành công; client nên đặt lại nội dung hiển thị"),
    206: ("success", "partial_content", "Thành công; trả về một phần tài nguyên"),
    300: ("redirect", "multiple_choices", "Có nhiều lựa chọn tài nguyên"),
    301: ("redirect", "moved_permanently", "Tài nguyên đã chuyển hướng vĩnh viễn"),
    302: ("redirect", "found", "Tài nguyên đang chuyển hướng tạm thời"),
    303: ("redirect", "see_other", "Client cần truy cập URI khác"),
    304: ("redirect", "not_modified", "Tài nguyên không thay đổi"),
    307: ("redirect", "temporary_redirect", "Chuyển hướng tạm thời; giữ nguyên method"),
    308: ("redirect", "permanent_redirect", "Chuyển hướng vĩnh viễn; giữ nguyên method"),
    400: ("client_error", "bad_request", "Request không hợp lệ"),
    401: ("client_error", "authentication_required", "Thiếu hoặc sai thông tin xác thực"),
    403: ("client_error", "forbidden", "Không có quyền truy cập"),
    404: ("client_error", "not_found", "Không tìm thấy tài nguyên hoặc route"),
    405: ("client_error", "method_not_allowed", "Method không được hỗ trợ cho route"),
    408: ("client_error", "request_timeout", "Server hết thời gian chờ request"),
    409: ("client_error", "conflict", "Request xung đột với trạng thái hiện tại"),
    410: ("client_error", "gone", "Tài nguyên đã bị xóa vĩnh viễn"),
    412: ("client_error", "precondition_failed", "Điều kiện của request không thỏa mãn"),
    413: ("client_error", "payload_too_large", "Request body quá lớn"),
    415: ("client_error", "unsupported_media_type", "Media type không được hỗ trợ"),
    422: ("client_error", "validation_error", "Dữ liệu không vượt qua kiểm tra ngữ nghĩa"),
    423: ("client_error", "locked", "Tài nguyên đang bị khóa"),
    424: ("client_error", "failed_dependency", "Request phụ thuộc thất bại"),
    425: ("client_error", "too_early", "Server từ chối request có thể bị phát lại"),
    429: ("client_error", "rate_limited", "Vượt giới hạn tần suất"),
    431: ("client_error", "headers_too_large", "Request headers quá lớn"),
    451: ("client_error", "unavailable_for_legal_reasons", "Tài nguyên không khả dụng vì lý do pháp lý"),
    500: ("server_error", "internal_server_error", "Lỗi nội bộ server"),
    501: ("server_error", "not_implemented", "Server chưa hỗ trợ chức năng này"),
    502: ("server_error", "bad_gateway", "Gateway nhận phản hồi không hợp lệ"),
    503: ("server_error", "service_unavailable", "Service tạm thời không khả dụng"),
    504: ("server_error", "gateway_timeout", "Gateway hết thời gian chờ upstream"),
    505: ("server_error", "http_version_not_supported", "Phiên bản HTTP không được hỗ trợ"),
    507: ("server_error", "insufficient_storage", "Server không đủ dung lượng lưu trữ"),
    508: ("server_error", "loop_detected", "Server phát hiện vòng lặp"),
    511: ("server_error", "network_authentication_required", "Cần xác thực ở tầng mạng"),
}
RETRYABLE_STATUS_CODES = {408, 425, 429, 502, 503, 504}


def classify_status_code(status: int, expected_statuses: list[str] | None = None) -> dict[str, Any]:
    """Classify an HTTP status and compare it to documented OpenAPI responses."""
    if status in STATUS_DETAILS:
        category, name, meaning = STATUS_DETAILS[status]
    elif 100 <= status < 200:
        category, name, meaning = "informational", "other_informational", "Thông tin tạm thời; chưa phải kết quả cuối"
    elif 200 <= status < 300:
        category, name, meaning = "success", "other_success", "Thành công theo nhóm 2xx"
    elif 300 <= status < 400:
        category, name, meaning = "redirect", "other_redirect", "Chuyển hướng hoặc response cần xử lý riêng"
    elif 400 <= status < 500:
        category, name, meaning = "client_error", "other_client_error", "Server từ chối request phía client"
    elif 500 <= status < 600:
        category, name, meaning = "server_error", "other_server_error", "Server không thể hoàn tất request"
    else:
        category, name, meaning = "invalid_status", "outside_http_range", "Status code nằm ngoài khoảng HTTP chuẩn"

    spec_match: bool | None = None
    if expected_statuses:
        spec_match = False
        for expected in expected_statuses:
            token = str(expected).strip().upper()
            if token == "DEFAULT":
                spec_match = True
                break
            if token.isdigit() and int(token) == status:
                spec_match = True
                break
            if len(token) == 3 and token[0] in "12345" and token[1:] == "XX" and status // 100 == int(token[0]):
                spec_match = True
                break

    return {
        "code": status,
        "category": category,
        "name": name,
        "meaning": meaning,
        "is_success": category == "success",
        "retryable": status in RETRYABLE_STATUS_CODES,
        "openapi_expected": spec_match,
    }


def get_authorization(inputs: dict[str, Any]) -> str | None:
    return inputs.get("auth.authorization") or os.environ.get("API_AUTHORIZATION") or os.environ.get("CRAPI_AUTHORIZATION")


def load_json(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8-sig") as file:
        value = json.load(file)
    if not isinstance(value, dict):
        raise ValueError(f"Expected a JSON object in {path}")
    return value


def resolve_value(
    value: Any, variables: dict[str, Any], *, allow_missing: bool = False
) -> Any:
    if isinstance(value, dict) and set(value) == {"$var"}:
        name = value["$var"]
        if name not in variables:
            if allow_missing:
                return "{{var." + str(name) + "}}"
            raise ValueError(f"Workflow variable is not available: {name}")
        return variables[name]
    return value


def render_value(
    value: Any,
    inputs: dict[str, Any],
    variables: dict[str, Any],
    *,
    allow_missing: bool = False,
) -> Any:
    """Replace request-plan placeholders, preserving JSON value types."""
    value = resolve_value(value, variables, allow_missing=allow_missing)
    if isinstance(value, list):
        return [
            render_value(item, inputs, variables, allow_missing=allow_missing)
            for item in value
        ]
    if isinstance(value, dict):
        return {
            key: render_value(item, inputs, variables, allow_missing=allow_missing)
            for key, item in value.items()
        }
    if not isinstance(value, str):
        return value

    exact = TOKEN_RE.fullmatch(value)
    if exact:
        namespace, name = exact.groups()
        if namespace == "input":
            if name not in inputs:
                raise ValueError(f"Missing workflow input: {name}")
            return resolve_value(
                inputs[name], variables, allow_missing=allow_missing
            )
        auth_value = get_authorization(inputs)
        if not auth_value:
            raise ValueError(
                "Operation requires authorization; set API_AUTHORIZATION "
                "or provide inputs.auth.authorization"
            )
        return resolve_value(auth_value, variables, allow_missing=allow_missing)

    # Non-exact placeholders (for example an interpolated URL) are strings.
    def replace(match: re.Match[str]) -> str:
        namespace, name = match.groups()
        if namespace == "input" and name in inputs:
            return str(resolve_value(
                inputs[name], variables, allow_missing=allow_missing
            ))
        if namespace == "auth":
            auth_value = get_authorization(inputs)
            if auth_value:
                return str(resolve_value(
                    auth_value, variables, allow_missing=allow_missing
                ))
        raise ValueError(f"Unresolved request placeholder: {match.group(0)}")

    return TOKEN_RE.sub(replace, value)


def json_path(value: Any, path: str) -> Any:
    """Read a simple dotted JSON path; numeric components index arrays."""
    current = value
    for component in path.split(".") if path else []:
        if isinstance(current, list) and component.isdigit():
            current = current[int(component)]
        elif isinstance(current, dict) and component in current:
            current = current[component]
        else:
            raise ValueError(f"Response JSON path not found: {path}")
    return current


def contains_text(value: Any, expected: str) -> bool:
    """Search JSON string values recursively without returning response content."""
    if isinstance(value, str):
        return expected in value
    if isinstance(value, dict):
        return any(contains_text(item, expected) for item in value.values())
    if isinstance(value, list):
        return any(contains_text(item, expected) for item in value)
    return False


def evaluate_assertions(status: int, response: Any,
                        spec: dict[str, Any]) -> list[dict[str, Any]]:
    """Evaluate supported response checks; report outcomes, never response bodies."""
    results = []
    expected_statuses = spec.get("status_in")
    if expected_statuses is not None:
        results.append({
            "check": "status_in",
            "passed": status in expected_statuses,
        })

    for path in spec.get("json_path_exists", []):
        try:
            json_path(response, path)
            passed = True
        except (ValueError, TypeError, IndexError):
            passed = False
        results.append({
            "check": "json_path_exists",
            "path": path,
            "passed": passed,
        })

    for expected_text in spec.get("json_contains", []):
        results.append({
            "check": "json_contains",
            "passed": contains_text(response, str(expected_text)),
        })

    return results


def build_url(base_url: str, request_template: dict[str, Any],
              inputs: dict[str, Any], variables: dict[str, Any],
              *, allow_missing: bool = False) -> str:
    path = render_value(
        request_template["path_template"], inputs, variables,
        allow_missing=allow_missing,
    )
    if not isinstance(path, str) or ("{{" in path and not allow_missing):
        raise ValueError("Path still contains unresolved placeholders")
    query = render_value(
        request_template.get("query_template", {}), inputs, variables,
        allow_missing=allow_missing,
    )
    query_string = urlencode(query, doseq=True)
    parts = urlsplit(base_url.rstrip("/"))
    return urlunsplit((parts.scheme, parts.netloc, path, query_string, ""))


def safe_report_url(url: str, request_template: dict[str, Any]) -> str:
    """Keep route shape while hiding concrete path/query values in run reports."""
    parts = urlsplit(url)
    path = request_template.get("path_template") or parts.path
    query_keys = [key for key, _value in parse_qsl(parts.query, keep_blank_values=True)]
    redacted_query = urlencode([(key, "<redacted>") for key in query_keys])
    return urlunsplit((parts.scheme, parts.netloc, path, redacted_query, ""))


def summarize_response_body(raw: bytes) -> tuple[Any, list[str]]:
    if not raw:
        return None, []
    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None, []
    keys = sorted(value.keys()) if isinstance(value, dict) else []
    return value, keys


def request_once(method: str, url: str, headers: dict[str, str], body: Any,
                 timeout: float) -> tuple[int, Any, list[str]]:
    encoded_body = None
    if body is not None:
        content_type = next(
            (v for k, v in headers.items() if k.lower() == "content-type"), ""
        )
        if "multipart/form-data" in content_type.lower():
            if not isinstance(body, dict):
                raise ValueError("Multipart request body must be an object of form fields")
            boundary = "----crapi-" + secrets.token_hex(16)
            encoded_body = encode_multipart_form(body, boundary)
            headers = {key: value for key, value in headers.items() if key.lower() != "content-type"}
            headers["Content-Type"] = f"multipart/form-data; boundary={boundary}"
        elif "json" in content_type.lower():
            encoded_body = json.dumps(body, ensure_ascii=False).encode("utf-8")
        else:
            raise ValueError(
                f"This runner sends JSON or multipart/form-data bodies; got {content_type!r}"
            )

    request = Request(url, data=encoded_body, headers=headers, method=method)
    try:
        # Surface redirects as 3xx responses instead of silently following them.
        with build_opener(NoRedirectHandler()).open(request, timeout=timeout) as response:
            raw = response.read()
            parsed, keys = summarize_response_body(raw)
            return response.status, parsed, keys
    except HTTPError as error:
        raw = error.read()
        parsed, keys = summarize_response_body(raw)
        return error.code, parsed, keys
    except URLError as error:
        # Avoid echoing full request data or authorization headers in errors.
        raise RuntimeError(f"Connection failed: {error.reason}") from None


def encode_multipart_form(body: dict[str, Any], boundary: str) -> bytes:
    """Encode bounded form fields; local files require an explicit $file marker."""
    chunks = []
    for name, value in body.items():
        field_name = str(name)
        if any(char in field_name for char in '\r\n"'):
            raise ValueError("Invalid multipart field name")
        chunks.append(f"--{boundary}\r\n".encode("ascii"))
        if isinstance(value, dict) and set(value) == {"$file"}:
            file_path = Path(str(value["$file"])).expanduser()
            if not file_path.is_file():
                raise ValueError(f"Multipart file is missing for field {field_name!r}")
            size = file_path.stat().st_size
            if size > MAX_MULTIPART_FILE_BYTES:
                raise ValueError("Multipart file exceeds the 10 MiB safety limit")
            filename = file_path.name.replace('"', "_").replace("\r", "_").replace("\n", "_")
            media_type = mimetypes.guess_type(filename)[0] or "application/octet-stream"
            file_headers = (
                f'Content-Disposition: form-data; name="{field_name}"; filename="{filename}"\r\n'
                f"Content-Type: {media_type}\r\n\r\n"
            )
            chunks.append(file_headers.encode("utf-8"))
            chunks.append(file_path.read_bytes())
            chunks.append(b"\r\n")
        else:
            chunks.append(
                f'Content-Disposition: form-data; name="{field_name}"\r\n\r\n'.encode("utf-8")
            )
            chunks.append(str(value).encode("utf-8"))
            chunks.append(b"\r\n")
    chunks.append(f"--{boundary}--\r\n".encode("ascii"))
    return b"".join(chunks)


class NoRedirectHandler(HTTPRedirectHandler):
    """Do not hide 3xx responses or follow them to an unreviewed host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def run(plan: dict[str, Any], workflow: dict[str, Any], *, execute: bool,
        base_url: str, timeout: float, delay: float,
        max_requests: int, allowed_hosts: set[str] | None = None,
        prior_state: dict[str, Any] | None = None,
        state_output: Path | None = None) -> dict[str, Any]:
    request_by_id = {
        item.get("operation_id"): item
        for item in plan.get("requests", [])
        if item.get("operation_id")
    }
    steps = workflow.get("steps", [])
    if not isinstance(steps, list) or not steps:
        raise ValueError("Workflow must contain a non-empty `steps` list")
    if len(steps) > max_requests:
        raise ValueError(
            f"Workflow has {len(steps)} steps; maximum is {max_requests}"
        )

    if state_output is not None and not execute:
        raise ValueError("--state-output requires --execute so preview cannot overwrite runtime state")
    prior_state = prior_state or {}
    variables: dict[str, Any] = {
        item["name"]: item["value"]
        for item in prior_state.get("available_variables", [])
        if isinstance(item, dict) and item.get("name") and "value" in item
    }
    variables.update(workflow.get("variables", {}))
    variable_metadata = {
        item["name"]: item
        for item in prior_state.get("available_variables", [])
        if isinstance(item, dict) and item.get("name")
    }
    report_steps = []
    for index, step in enumerate(steps, start=1):
        operation_id = step.get("operation_id")
        template = request_by_id.get(operation_id)
        if template is None:
            raise ValueError(f"Unknown operation_id in step {index}: {operation_id}")
        inputs = step.get("inputs", {})
        method = template.get("method", "GET").upper()
        preview = not execute
        url = build_url(
            base_url, template, inputs, variables, allow_missing=preview
        )
        headers = render_value(
            template.get("headers_template", {}), inputs, variables,
            allow_missing=preview,
        )
        body = step.get("body_override")
        if body is None and template.get("body_template") is not None:
            body = render_value(
                template["body_template"], inputs, variables,
                allow_missing=preview,
            )
        if step.get("body_override") is not None:
            body = render_value(
                step["body_override"], inputs, variables, allow_missing=preview
            )

        # The plan keeps auth separate from headers to avoid persisting tokens.
        auth_spec = template.get("auth", {})
        if auth_spec.get("required_by_spec"):
            auth_value = get_authorization(inputs)
            if execute and not auth_value:
                raise ValueError(
                    f"{operation_id} requires auth. Set API_AUTHORIZATION "
                    "or add inputs.auth.authorization to the workflow step."
                )
            if auth_value:
                headers["Authorization"] = resolve_value(
                    auth_value, variables, allow_missing=preview
                )

        parts = urlsplit(url)
        if parts.hostname not in LOOPBACK_HOSTS and parts.hostname not in (allowed_hosts or set()):
            raise ValueError(
                f"Refusing non-local target host {parts.hostname!r}; "
                "add it explicitly with --allow-host to permit execution"
            )

        record = {
            "step": index,
            "operation_id": operation_id,
            "method": method,
            "url": safe_report_url(url, template),
            "status": "preview_only",
            "outcome": "not_evaluated_preview",
            "saved_variable_names": [],
            "data_dependencies": [
                {"variable": name, "response_path": path, "status": "not_evaluated_preview"}
                for name, path in step.get("save", {}).items()
            ],
            "assertions": "not_run_preview",
        }
        if not execute:
            report_steps.append(record)
            continue

        if body is not None:
            content_type = next(
                (v for k, v in headers.items() if k.lower() == "content-type"), ""
            )
            if not any(kind in content_type.lower() for kind in ("json", "multipart/form-data")):
                raise ValueError(
                    f"{operation_id} uses unsupported request content type {content_type!r}"
                )

        started = time.monotonic()
        status, response_value, response_keys = request_once(
            method, url, headers, body, timeout
        )
        elapsed_ms = round((time.monotonic() - started) * 1000, 1)
        record.update({
            "status": status,
            "elapsed_ms": elapsed_ms,
            "response_json_keys": response_keys,
        })
        status_classification = classify_status_code(
            status, template.get("expected_response_statuses")
        )
        record["status_classification"] = status_classification
        assertion_results = evaluate_assertions(
            status, response_value, step.get("assert", {})
        )
        record["assertions"] = assertion_results
        record["assertions_passed"] = all(
            item["passed"] for item in assertion_results
        )

        save_map = step.get("save", {})
        dependency_results = []
        missing_dependency = False
        for variable_name, response_path in save_map.items():
            try:
                variables[variable_name] = json_path(response_value, response_path)
                record["saved_variable_names"].append(variable_name)
                variable_metadata[variable_name] = {
                    "name": variable_name,
                    "producer_operation": operation_id,
                    "response_path": response_path,
                    "type": type(variables[variable_name]).__name__,
                }
                dependency_results.append({
                    "variable": variable_name,
                    "response_path": response_path,
                    "status": "available",
                })
            except (ValueError, TypeError, IndexError):
                missing_dependency = True
                dependency_results.append({
                    "variable": variable_name,
                    "response_path": response_path,
                    "status": "missing",
                })
        record["data_dependencies"] = dependency_results
        if missing_dependency:
            record["stopped_after_missing_dependency"] = True

        if not status_classification["is_success"]:
            record["outcome"] = status_classification["category"]
        elif status_classification["openapi_expected"] is False:
            record["outcome"] = "unexpected_status"
        elif not record["assertions_passed"]:
            record["outcome"] = "assertion_failed"
        elif missing_dependency:
            record["outcome"] = "missing_dependency"
        else:
            record["outcome"] = "passed"
        report_steps.append(record)

        if not status_classification["is_success"]:
            record["stopped_after_non_success_status"] = True
            break
        if status_classification["openapi_expected"] is False:
            record["stopped_after_unexpected_status"] = True
            break
        if not record["assertions_passed"]:
            record["stopped_after_assertion_failure"] = True
            break
        if missing_dependency:
            break
        if delay > 0 and index < len(steps):
            time.sleep(delay)

    completed_assertions = [
        check
        for item in report_steps
        if isinstance(item.get("assertions"), list)
        for check in item["assertions"]
    ]
    failed_assertions = sum(not item["passed"] for item in completed_assertions)
    if not execute:
        workflow_status = "not_evaluated_preview"
    elif any(item.get("outcome") == "server_error" for item in report_steps):
        workflow_status = "server_error"
    elif any(item.get("outcome") == "client_error" for item in report_steps):
        workflow_status = "client_error"
    elif any(item.get("outcome") == "redirect" for item in report_steps):
        workflow_status = "redirect"
    elif any(item.get("outcome") == "informational" for item in report_steps):
        workflow_status = "informational"
    elif any(item.get("outcome") == "unexpected_status" for item in report_steps):
        workflow_status = "unexpected_status"
    elif any(item.get("outcome") == "assertion_failed" for item in report_steps):
        workflow_status = "assertion_failed"
    elif any(item.get("outcome") == "missing_dependency" for item in report_steps):
        workflow_status = "blocked_dependency"
    elif len(report_steps) < len(steps):
        workflow_status = "incomplete"
    else:
        workflow_status = "passed"
    status_counts: dict[str, int] = {}
    for item in report_steps:
        classification = item.get("status_classification")
        if classification:
            category = classification["category"]
            status_counts[category] = status_counts.get(category, 0) + 1
    report = {
        "report_version": 2,
        "workflow": workflow.get("name", "unnamed-workflow"),
        "mode": "executed" if execute else "preview_only",
        "target_base_url": base_url,
        "started_at_utc": datetime.now(timezone.utc).isoformat(),
        "http_requests_sent": len(report_steps) if execute else 0,
        "workflow_summary": {
            "status": workflow_status,
            "steps_planned": len(steps),
            "steps_with_response": sum(isinstance(item.get("status"), int) for item in report_steps),
            "steps_reported": len(report_steps),
            "status_code_groups": status_counts,
        },
        "assertion_summary": {
            "status": "not_run" if not execute else (
                "passed" if failed_assertions == 0 else "failed"
            ),
            "checks": len(completed_assertions),
            "passed": len(completed_assertions) - failed_assertions,
            "failed": failed_assertions,
        },
        "steps": report_steps,
        "notes": [
            "Report omits request bodies, authorization values and response bodies.",
            "Remote target hosts must be explicitly allowed with --allow-host.",
        ],
    }
    if state_output is not None:
        last_step = next(
            (item for item in reversed(report_steps) if isinstance(item.get("status"), int)),
            None,
        )
        completed = list(prior_state.get("completed_operations", []))
        attempted = list(prior_state.get("attempted_operations", []))
        attempted.extend(
            item["operation_id"]
            for item in report_steps
            if isinstance(item.get("status"), int) and item.get("operation_id") not in attempted
        )
        completed.extend(
            item["operation_id"]
            for item in report_steps
            if item.get("outcome") == "passed" and item.get("operation_id") not in completed
        )
        state = {
            "state_version": 1,
            "updated_at_utc": datetime.now(timezone.utc).isoformat(),
            "completed_operations": completed,
            "attempted_operations": attempted,
            "last_operation_id": last_step.get("operation_id") if last_step else prior_state.get("last_operation_id"),
            "last_outcome": last_step.get("outcome") if last_step else prior_state.get("last_outcome"),
            "last_status_classification": last_step.get("status_classification") if last_step else prior_state.get("last_status_classification"),
            "last_response_json_keys": last_step.get("response_json_keys", []) if last_step else prior_state.get("last_response_json_keys", []),
            "available_variables": [
                {**metadata, "value": variables[name]}
                for name, metadata in variable_metadata.items()
                if name in variables
            ],
        }
        state_output.parent.mkdir(parents=True, exist_ok=True)
        state_output.write_text(json.dumps(state, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        report["runtime_state"] = {
            "written_to": str(state_output),
            "available_variable_count": len(state["available_variables"]),
            "contains_response_values": bool(state["available_variables"]),
        }
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", type=Path, default=Path("request-plan.json"))
    parser.add_argument("--workflow", type=Path, required=True)
    parser.add_argument("--output", type=Path, default=Path("run-report.json"))
    parser.add_argument("--state", type=Path, help="Load prior local runtime state (response values stay local)")
    parser.add_argument("--state-output", type=Path, help="Save runtime state separately from the sanitized run report")
    parser.add_argument("--base-url", help="Override the plan's target API base URL")
    parser.add_argument("--allow-host", action="append", default=[], help="Explicitly allow this target hostname; repeat as needed")
    parser.add_argument("--timeout", type=float, default=10.0)
    parser.add_argument("--delay", type=float, default=0.2)
    parser.add_argument("--max-requests", type=int, default=20)
    parser.add_argument(
        "--execute", action="store_true",
        help="Actually send requests; without this flag the runner only previews",
    )
    args = parser.parse_args()
    if args.timeout <= 0 or args.delay < 0 or args.max_requests <= 0:
        parser.error("timeout/max-requests must be positive and delay non-negative")
    if args.state_output and not args.execute:
        parser.error("--state-output requires --execute")

    plan = load_json(args.plan)
    workflow = load_json(args.workflow)
    prior_state = load_json(args.state) if args.state else None
    base_url = (args.base_url or plan.get("base_url", "")).rstrip("/")
    if not base_url:
        parser.error("No base URL in request plan; pass --base-url")

    report = run(
        plan, workflow,
        execute=args.execute,
        base_url=base_url,
        timeout=args.timeout,
        delay=args.delay,
        max_requests=args.max_requests,
        allowed_hosts={host.lower() for host in args.allow_host},
        prior_state=prior_state,
        state_output=args.state_output,
    )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    print(f"Created run report: {args.output}")
    print(f"Mode: {report['mode']}; steps: {len(report['steps'])}; "
          f"HTTP requests sent: {report['http_requests_sent']}")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, RuntimeError, OSError, json.JSONDecodeError) as error:
        print(f"Error: {error}", file=sys.stderr)
        raise SystemExit(2)
