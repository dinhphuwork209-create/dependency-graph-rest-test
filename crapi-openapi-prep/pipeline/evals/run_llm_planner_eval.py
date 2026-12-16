"""Offline checks for LLM planner eligibility, output validation, and privacy."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
import sys
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

PIPELINE_DIR = Path(__file__).resolve().parents[1]
PROJECT_ROOT = PIPELINE_DIR.parent
if str(PIPELINE_DIR) not in sys.path:
    sys.path.insert(0, str(PIPELINE_DIR))

from api_pipeline.explorer.llm_planner import (  # noqa: E402
    build_operation_catalogue,
    llm_completion,
    recommend_next_request,
    validate_proposal,
)


def load_cases(path: Path) -> list[dict[str, Any]]:
    cases = []
    for line_number, line in enumerate(path.read_text(encoding="utf-8-sig").splitlines(), start=1):
        if not line.strip():
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError as error:
            raise ValueError(f"Invalid JSONL at {path}:{line_number}: {error}") from None
        if not isinstance(item, dict) or not item.get("case_id"):
            raise ValueError(f"Each case at {path}:{line_number} needs case_id")
        cases.append(item)
    return cases


def expand_state(raw: dict[str, Any], model: dict[str, Any]) -> dict[str, Any]:
    state = json.loads(json.dumps(raw))
    if state.pop("attempt_all_operations", False):
        all_ids = [item["id"] for item in model.get("operations", []) if item.get("id")]
        state["completed_operations"] = all_ids
        state["attempted_operations"] = all_ids
    return state


def check_case(
    case: dict[str, Any],
    model: dict[str, Any],
    graph: dict[str, Any],
    request_plan: dict[str, Any],
    *,
    live: bool = False,
) -> dict[str, Any]:
    state = expand_state(case.get("state", {}), model)
    catalogue, _ = build_operation_catalogue(model, graph, request_plan, state)
    eligible = {item["operation_id"] for item in catalogue}

    missing = set(case.get("must_include", [])) - eligible
    forbidden = set(case.get("must_exclude", [])) & eligible
    if missing:
        raise AssertionError(f"eligible operations missing: {sorted(missing)}")
    if forbidden:
        raise AssertionError(f"ineligible operations offered: {sorted(forbidden)}")

    expected_decision = case.get("expected_decision")
    if expected_decision is None:
        return {"provider_calls": 0, "actual": None}
    expected_operation = case.get("expected_operation_id")
    if expected_decision == "continue" and expected_operation not in eligible:
        raise AssertionError(f"expected operation {expected_operation!r} is not eligible")

    captured: dict[str, Any] = {}
    provider_calls = 0

    def fake_completion(**payload):
        captured.update(payload)
        serialized = json.dumps(payload, ensure_ascii=False)
        leaked = [value for value in case.get("must_not_be_sent", []) if value in serialized]
        if leaked:
            raise AssertionError(f"private state value reached LLM payload: {leaked}")
        return {
            "decision": expected_decision,
            "operation_id": expected_operation,
            "reason": "Deterministic offline evaluation fixture.",
            "confidence": 1.0,
        }

    def live_completion(**payload):
        nonlocal provider_calls
        serialized = json.dumps(payload, ensure_ascii=False)
        leaked = [value for value in case.get("must_not_be_sent", []) if value in serialized]
        if leaked:
            raise AssertionError(f"private state value reached LLM payload: {leaked}")
        provider_calls += 1
        return llm_completion(**payload)

    if live:
        completion = live_completion
        if not case.get("goal"):
            raise ValueError("Live eval case requires a goal")
    else:
        old_env = {key: os.environ.get(key) for key in ("LLM_API_BASE", "LLM_MODEL", "LLM_API_KEY")}
        os.environ["LLM_API_BASE"] = "http://localhost:8000/v1"
        os.environ["LLM_MODEL"] = "offline-eval-stub"
        os.environ.pop("LLM_API_KEY", None)
        completion = fake_completion
    try:
        result = recommend_next_request(
            model=model,
            graph=graph,
            request_plan=request_plan,
            state=state,
            goal=case["goal"],
            completion=completion,
        )
    finally:
        if not live:
            for key, value in old_env.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value

    proposal = result["proposal"]
    actual = {
        "decision": proposal.get("decision"),
        "operation_id": proposal.get("operation_id"),
    }
    if proposal.get("decision") != expected_decision:
        raise AssertionError(f"expected decision {expected_decision}, got {proposal.get('decision')}")
    if expected_operation and proposal.get("operation_id") != expected_operation:
        raise AssertionError(f"expected {expected_operation}, got {proposal.get('operation_id')}")
    for value in case.get("must_not_be_sent", []):
        if value in json.dumps(result, ensure_ascii=False):
            raise AssertionError(f"private state value leaked into report: {value}")
    return {"provider_calls": provider_calls, "actual": actual}


def check_guardrails() -> None:
    catalogue = [{"operation_id": "safe_read"}]
    invalid_proposals = [
        {"decision": "continue", "operation_id": "not_in_catalogue", "reason": "bad", "confidence": 1},
        {"decision": "continue", "operation_id": "safe_read", "reason": "bad", "confidence": 1, "inputs": {"id": "invented"}},
    ]
    for proposal in invalid_proposals:
        try:
            validate_proposal(proposal, catalogue)
        except ValueError:
            continue
        raise AssertionError(f"unsafe proposal was accepted: {proposal}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project", type=Path, default=PROJECT_ROOT / "crAPI")
    parser.add_argument(
        "--cases",
        type=Path,
        default=Path(__file__).with_name("llm-planner-eval-cases.jsonl"),
    )
    parser.add_argument("--output", type=Path, help="Offline evaluation report path")
    parser.add_argument("--live", action="store_true", help="Call the configured LLM provider for each labeled case; sends no request to the API under test")
    args = parser.parse_args()
    if args.live:
        model_name = os.environ.get("LLM_MODEL")
        api_base = os.environ.get("LLM_API_BASE", "https://api.openai.com/v1")
        parsed = urlsplit(api_base)
        if not model_name:
            parser.error("Live eval requires LLM_MODEL")
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            parser.error("LLM_API_BASE must be a valid http(s) URL")
        if not os.environ.get("LLM_API_KEY") and parsed.hostname not in {"localhost", "127.0.0.1", "::1"}:
            parser.error("Live eval requires LLM_API_KEY for a remote provider")
    build = args.project.resolve() / "build"
    model = json.loads((build / "api-model.json").read_text(encoding="utf-8-sig"))
    graph_path = build / "dependency-graph-enriched.json"
    if not graph_path.is_file():
        graph_path = build / "dependency-graph.json"
    graph = json.loads(graph_path.read_text(encoding="utf-8-sig"))
    request_plan = json.loads((build / "request-plan.json").read_text(encoding="utf-8-sig"))

    cases = load_cases(args.cases)
    failures = []
    checks = []
    provider_calls = 0
    for case in cases:
        try:
            case_result = check_case(case, model, graph, request_plan, live=args.live)
            provider_calls += case_result["provider_calls"]
            print(f"PASS {case['case_id']}")
            checks.append({"case_id": case["case_id"], "passed": True, "actual": case_result["actual"]})
        except (AssertionError, RuntimeError, OSError, ValueError) as error:
            failures.append((case["case_id"], str(error)))
            print(f"FAIL {case['case_id']}: {error}")
            checks.append({"case_id": case["case_id"], "passed": False, "error": str(error)})
        if args.live and provider_calls:
            time.sleep(0.5)
    try:
        check_guardrails()
        print("PASS output_guardrails")
        checks.append({"case_id": "output_guardrails", "passed": True})
    except AssertionError as error:
        failures.append(("output_guardrails", str(error)))
        print(f"FAIL output_guardrails: {error}")
        checks.append({"case_id": "output_guardrails", "passed": False, "error": str(error)})

    mode = "live_model_quality_eval" if args.live else "offline_guardrail_and_catalogue_checks"
    print(f"RESULT {len(cases) + 1 - len(failures)}/{len(cases) + 1} checks passed; LLM provider calls: {provider_calls}; API requests: 0")
    default_report = "llm-planner-live-eval-report.json" if args.live else "llm-planner-eval-report.json"
    output = args.output or (args.project.resolve() / "build" / default_report)
    output.parent.mkdir(parents=True, exist_ok=True)
    report = {
        "evaluation_version": 1,
        "mode": mode,
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "cases_file": str(args.cases.resolve()),
        "total_checks": len(checks),
        "passed": len(checks) - len(failures),
        "failed": len(failures),
        "llm_provider_calls": provider_calls,
        "llm_model": os.environ.get("LLM_MODEL") if args.live else None,
        "llm_provider_host": urlsplit(os.environ.get("LLM_API_BASE", "https://api.openai.com/v1")).hostname if args.live else None,
        "api_requests_sent": 0,
        "checks": checks,
        "limitation": None if args.live else "Uses deterministic fake LLM decisions; this checks catalogue/guardrail/privacy behavior, not real-model decision quality.",
    }
    output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"REPORT {output}")
    if failures:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
