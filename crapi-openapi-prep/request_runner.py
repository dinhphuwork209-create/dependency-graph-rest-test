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
import os
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit, urlunsplit
from urllib.request import Request, urlopen


TOKEN_RE = re.compile(r"\{\{(input|auth)\.([^{}]+)}}")
LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1"}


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
        if "json" not in content_type.lower():
            raise ValueError(
                f"This runner version sends JSON bodies only; got {content_type!r}"
            )
        encoded_body = json.dumps(body, ensure_ascii=False).encode("utf-8")

    request = Request(url, data=encoded_body, headers=headers, method=method)
    try:
        with urlopen(request, timeout=timeout) as response:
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


def run(plan: dict[str, Any], workflow: dict[str, Any], *, execute: bool,
        base_url: str, timeout: float, delay: float,
        max_requests: int, allowed_hosts: set[str] | None = None) -> dict[str, Any]:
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

    variables: dict[str, Any] = dict(workflow.get("variables", {}))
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
            body = resolve_value(
                step["body_override"], variables, allow_missing=preview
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
            "url": url,
            "status": "preview_only",
            "saved_variable_names": [],
            "assertions": "not_run_preview",
        }
        if not execute:
            report_steps.append(record)
            continue

        if body is not None:
            content_type = next(
                (v for k, v in headers.items() if k.lower() == "content-type"), ""
            )
            if "json" not in content_type.lower():
                raise ValueError(
                    f"{operation_id} uses {content_type!r}; multipart/form bodies "
                    "are not supported by this runner version"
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
        assertion_results = evaluate_assertions(
            status, response_value, step.get("assert", {})
        )
        record["assertions"] = assertion_results
        record["assertions_passed"] = all(
            item["passed"] for item in assertion_results
        )
        report_steps.append(record)

        save_map = step.get("save", {})
        for variable_name, response_path in save_map.items():
            if response_value is None:
                raise ValueError(
                    f"Step {index} returned no JSON; cannot save {variable_name}"
                )
            variables[variable_name] = json_path(response_value, response_path)
            record["saved_variable_names"].append(variable_name)

        if status >= 400:
            record["stopped_after_error"] = True
            break
        if not record["assertions_passed"]:
            record["stopped_after_assertion_failure"] = True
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
    return {
        "workflow": workflow.get("name", "unnamed-workflow"),
        "mode": "executed" if execute else "preview_only",
        "target_base_url": base_url,
        "started_at_utc": datetime.now(timezone.utc).isoformat(),
        "http_requests_sent": len(report_steps) if execute else 0,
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


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", type=Path, default=Path("request-plan.json"))
    parser.add_argument("--workflow", type=Path, required=True)
    parser.add_argument("--output", type=Path, default=Path("run-report.json"))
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

    plan = load_json(args.plan)
    workflow = load_json(args.workflow)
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
