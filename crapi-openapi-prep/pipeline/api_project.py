"""Manage per-API projects for the OpenAPI/HAR preparation pipeline."""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlsplit

PIPELINE_DIR = Path(__file__).resolve().parent
ROOT = PIPELINE_DIR.parent
if str(PIPELINE_DIR) not in sys.path:
    sys.path.insert(0, str(PIPELINE_DIR))

from api_pipeline.explorer.planner import build_exploration_plan
from api_pipeline.explorer.executor import execute_plan
from api_pipeline.explorer.llm_planner import preview_recommendation, recommend_next_request
from api_pipeline.explorer.llm_loop import run_llm_loop
from api_pipeline.explorer.agent_llm import endpoint_url

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")


def read_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def write_json(path: Path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def write_private_json(path: Path, value):
    """Write a local secret config with owner-only permissions on POSIX."""
    path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(path, flags, 0o600)
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as output:
            output.write(json.dumps(value, ensure_ascii=False, indent=2) + "\n")
    except Exception:
        try:
            os.close(descriptor)
        except OSError:
            pass
        raise


def slugify(value: str) -> str:
    result = re.sub(r"[^a-zA-Z0-9._-]+", "-", value.strip()).strip(".-_").lower()
    if not result:
        raise ValueError("Tên project không hợp lệ")
    return result


def init_project(args):
    base_url = args.base_url.rstrip("/")
    parts = urlsplit(base_url)
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        raise ValueError("--base-url cần là URL http:// hoặc https:// hợp lệ")
    project_dir = (args.projects_dir.resolve() / slugify(args.name))
    config_path = project_dir / "project.json"
    if config_path.exists() and not args.force:
        raise FileExistsError(f"Project đã tồn tại: {config_path} (dùng --force để thay cấu hình)")
    openapi = args.openapi.resolve()
    if not openapi.is_file():
        raise FileNotFoundError(f"Không tìm thấy OpenAPI: {openapi}")
    har_files = [path.resolve() for path in args.har]
    for har in har_files:
        if not har.is_file():
            raise FileNotFoundError(f"Không tìm thấy HAR: {har}")
    config = {
        "project_version": 1,
        "name": args.name,
        "base_url": base_url,
        "allowed_host": parts.hostname,
        "openapi": os.path.relpath(openapi, project_dir),
        "har_files": [os.path.relpath(path, project_dir) for path in har_files],
        "build_dir": "build",
    }
    write_json(config_path, config)
    print(f"Đã tạo project: {project_dir}")
    print(f"Cấu hình: {config_path}")


def load_project(path: Path):
    config_path = path.resolve()
    if config_path.is_dir():
        config_path /= "project.json"
    cfg = read_json(config_path)
    cfg["config_path"] = config_path
    cfg["project_dir"] = config_path.parent
    cfg["build_path"] = config_path.parent / cfg.get("build_dir", "build")
    openapi_path = Path(cfg["openapi"])
    if not openapi_path.is_absolute():
        openapi_path = config_path.parent / openapi_path
    cfg["openapi"] = str(openapi_path.resolve())
    if not openapi_path.is_file():
        raise FileNotFoundError(f"OpenAPI không tồn tại: {openapi_path}")
    resolved_har_files = []
    for value in cfg.get("har_files", []):
        har_path = Path(value)
        if not har_path.is_absolute():
            har_path = config_path.parent / har_path
        har_path = har_path.resolve()
        if not har_path.is_file():
            raise FileNotFoundError(f"HAR không tồn tại: {har_path}")
        resolved_har_files.append(str(har_path))
    cfg["har_files"] = resolved_har_files
    return cfg


def call(script: str, *args: str):
    command = [sys.executable, str(PIPELINE_DIR / script), *map(str, args)]
    print("\n> " + " ".join(command))
    # Child scripts may print Vietnamese status messages. Force UTF-8 so a
    # Windows console using cp1252/cp437 cannot abort an otherwise valid build.
    child_env = os.environ.copy()
    child_env["PYTHONIOENCODING"] = "utf-8"
    subprocess.run(command, check=True, cwd=ROOT, env=child_env)


def build_project(cfg):
    out = cfg["build_path"]
    inv = out / "inventory"
    args = ["--openapi", cfg["openapi"], "--base-url", cfg["base_url"], "--out", str(inv)]
    for har in cfg.get("har_files", []):
        args.extend(["--har", har])
    call("prepare_openapi.py", *args)
    model = out / "api-model.json"
    graph = out / "dependency-graph.json"
    call("build_api_model.py", "--openapi", cfg["openapi"], "--inventory", str(inv / "endpoint-inventory.csv"), "--output", str(model))
    call("build_dependency_graph.py", "--model", str(model), "--output", str(graph))
    selected_graph = graph
    if cfg.get("har_files"):
        evidence = out / "har-sequence-evidence.json"
        enriched = out / "dependency-graph-enriched.json"
        args = ["--model", str(model), "--graph", str(graph), "--output", str(evidence), "--enriched-graph", str(enriched), "--base-url", cfg["base_url"]]
        for har in cfg["har_files"]:
            args.extend(["--har", har])
        call("har_sequence_analyzer.py", *args)
        selected_graph = enriched
    quality_report = out / "quality-report.json"
    quality_args = ["--model", str(model), "--graph", str(selected_graph),
                    "--inventory", str(inv / "filtered-har-routes.csv"),
                    "--output", str(quality_report)]
    if cfg.get("har_files"):
        quality_args.extend(["--har-evidence", str(out / "har-sequence-evidence.json")])
    call("validate_api_artifacts.py", *quality_args)
    plan = out / "request-plan.json"
    call("request_builder.py", "--model", str(model), "--graph", str(selected_graph), "--base-url", cfg["base_url"], "--output", str(plan))
    print(f"\nHoàn tất. File đầu ra nằm trong: {out}")


def run_project(args):
    cfg = load_project(args.project)
    plan = cfg["build_path"] / "request-plan.json"
    if not plan.is_file():
        raise FileNotFoundError(f"Chưa có request plan; hãy chạy build trước: {plan}")
    output = args.output or cfg["build_path"] / "run-report.json"
    command = ["--plan", str(plan), "--workflow", str(args.workflow.resolve()),
               "--output", str(output), "--base-url", cfg["base_url"], "--allow-host", cfg["allowed_host"]]
    if args.state:
        command.extend(["--state", str(args.state.resolve())])
    if args.state_output:
        if not args.execute:
            raise ValueError("--state-output requires --execute")
        command.extend(["--state-output", str(args.state_output.resolve())])
    if args.execute:
        command.append("--execute")
    call("request_runner.py", *command)


def llm_project(args):
    cfg = load_project(args.project)
    out = cfg["build_path"]
    model, plan = out / "api-model.json", out / "request-plan.json"
    if not model.is_file() or not plan.is_file():
        raise FileNotFoundError("Chưa có model/plan; hãy chạy build trước")
    command = ["--plan", str(plan), "--model", str(model), "--workflow", str(args.workflow.resolve()),
               "--goal", args.goal, "--report", str(args.output or (out / "llm-run-report.json")),
               "--base-url", cfg["base_url"], "--allow-host", cfg["allowed_host"]]
    if args.execute:
        command.append("--execute")
    call("llm_request_app.py", *command)


def plan_project(args):
    cfg = load_project(args.project)
    out = cfg["build_path"]
    enriched_graph = out / "dependency-graph-enriched.json"
    required = {
        "model": out / "api-model.json",
        "graph": enriched_graph if enriched_graph.exists() else out / "dependency-graph.json",
        "quality": out / "quality-report.json",
        "request_plan": out / "request-plan.json",
    }
    missing = [str(path) for path in required.values() if not path.is_file()]
    if missing:
        raise FileNotFoundError("Chưa đủ artifacts; hãy chạy build trước: " + ", ".join(missing))
    documents = {name: json.loads(path.read_text(encoding="utf-8-sig")) for name, path in required.items()}
    evidence_path = out / "har-sequence-evidence.json"
    evidence = json.loads(evidence_path.read_text(encoding="utf-8-sig")) if evidence_path.exists() else {"observed_identifier_value_flows": []}
    plan = build_exploration_plan(
        documents["model"], documents["graph"], evidence,
        documents["request_plan"], documents["quality"], cfg.get("name", cfg["project_dir"].name),
    )
    output = args.output or (out / "auto-exploration-plan.json")
    write_json(output, plan)
    print(f"Created exploration plan: {output}")
    print(f"Confirmed flow candidates: {plan['counts']['confirmed_flow_candidates']}; "
          f"skipped: {plan['counts']['skipped_flows']}; HTTP requests sent: 0")


def auto_project(args):
    cfg = load_project(args.project)
    build_project(cfg)
    plan_path = cfg["build_path"] / "auto-exploration-plan.json"
    plan_project(argparse.Namespace(project=args.project, output=plan_path))
    request_plan = read_json(cfg["build_path"] / "request-plan.json")
    exploration_plan = read_json(plan_path)
    report = execute_plan(
        exploration_plan,
        request_plan,
        base_url=cfg["base_url"],
        allowed_hosts={cfg["allowed_host"].lower()},
        execute=args.execute,
        allow_writes=args.allow_writes,
        selected_candidates=set(args.candidate),
        timeout=args.timeout,
        delay=args.delay,
        max_requests=args.max_requests,
    )
    output = args.output or (cfg["build_path"] / "auto-exploration-report.json")
    write_json(output, report)
    print(f"Auto report: {output}")
    print(f"Mode: {report['mode']}; candidates: {report['counts']['candidates_considered']}; "
          f"HTTP requests sent: {report['http_requests_sent']}")


def recommend_project(args):
    """Ask the LLM to recommend one eligible operation; never execute it."""
    cfg = load_project(args.project)
    out = cfg["build_path"]
    model_path = out / "api-model.json"
    request_path = out / "request-plan.json"
    graph_path = out / "dependency-graph-enriched.json"
    if not graph_path.is_file():
        graph_path = out / "dependency-graph.json"
    missing = [str(path) for path in (model_path, request_path, graph_path) if not path.is_file()]
    if missing:
        raise FileNotFoundError("Build artifacts first with `python api_project.py build`: " + ", ".join(missing))
    state = read_json(args.state) if args.state else None
    graph = read_json(graph_path)
    request_plan = read_json(request_path)
    report = recommend_next_request(
        model=read_json(model_path),
        graph=graph,
        request_plan=request_plan,
        state=state,
        goal=args.goal,
    )
    report["project"] = cfg.get("name", cfg["project_dir"].name)
    report["target_base_url"] = cfg["base_url"]
    report["request_preview"] = preview_recommendation(
        recommendation=report,
        request_plan=request_plan,
        graph=graph,
        base_url=cfg["base_url"],
        allowed_hosts={cfg["allowed_host"].lower()},
    )
    output = args.output or (out / "llm-next-request-recommendation.json")
    write_json(output, report)
    print(f"Recommendation: {output}")
    print(f"Decision: {report['proposal'].get('decision')}; API requests sent: 0")


def llm_loop_project(args):
    """Run the bounded recommend/analyze loop for one API project."""
    cfg = load_project(args.project)
    out = cfg["build_path"]
    model_path, request_path = out / "api-model.json", out / "request-plan.json"
    graph_path = out / "dependency-graph-enriched.json"
    if not graph_path.is_file():
        graph_path = out / "dependency-graph.json"
    missing = [str(path) for path in (model_path, request_path, graph_path) if not path.is_file()]
    if missing:
        raise FileNotFoundError("Build artifacts first with `python api_project.py build`: " + ", ".join(missing))
    state = read_json(args.state) if args.state else None
    state_output = args.state_output
    if args.execute and state_output is None:
        state_output = out / "llm-runtime-state.json"
    if state_output and not args.execute:
        raise ValueError("--state-output requires --execute")
    if args.prepare_only and args.command != "multi-agent":
        raise ValueError("--prepare-only chỉ dùng với lệnh multi-agent")
    if args.prepare_only and args.execute:
        raise ValueError("--prepare-only không dùng cùng --execute")
    file_inputs = None
    initial_operation = None
    allowed_write_operations = None
    if args.upload_file:
        if args.command != "multi-agent":
            raise ValueError("--upload-file chỉ dùng với lệnh multi-agent")
        if not args.execute:
            raise ValueError("Upload file yêu cầu --execute")
        if not args.allow_writes:
            raise ValueError("Upload file yêu cầu --allow-writes vì thao tác này ghi dữ liệu")
        upload_file = args.upload_file.expanduser().resolve()
        if not upload_file.is_file():
            raise FileNotFoundError(f"Không tìm thấy video thử nghiệm: {upload_file}")
        if upload_file.stat().st_size > 10 * 1024 * 1024:
            raise ValueError("Video thử nghiệm vượt giới hạn 10 MiB")
        if upload_file.suffix.lower() not in {".mp4", ".mov", ".avi", ".webm", ".mkv"}:
            raise ValueError("Video thử nghiệm cần có đuôi mp4, mov, avi, webm hoặc mkv")
        file_inputs = {"body.file": str(upload_file)}
        initial_operation = "upload_profile_video"
        # The conversion endpoint is GET by HTTP verb but is semantically a
        # state-changing action; allow only the two requested video operations.
        allowed_write_operations = {"upload_profile_video", "convert_profile_video"}
    agent_llms = None
    if args.command == "multi-agent":
        if not sys.stdin.isatty():
            raise ValueError("multi-agent cần terminal tương tác cho bước PREPARE")
        print("\n=== PREPARE: cấu hình ba agent ===")
        print(f"API đích của project: {cfg['base_url']}")
        config_path = out / "multi-agent-config.json"
        if config_path.exists():
            stored_config = read_json(config_path)
            os.chmod(config_path, 0o600)
            if stored_config.get("config_version") != 1 or not isinstance(stored_config.get("agents"), dict):
                raise ValueError(f"Cấu hình multi-agent không hợp lệ: {config_path}")
        else:
            stored_config = {"config_version": 1, "agents": {}}
        default_base = os.environ.get("LLM_API_BASE", "https://api.openai.com/v1")
        default_path = os.environ.get("LLM_API_PATH", "/chat/completions")
        default_model = os.environ.get("LLM_MODEL", "").strip()
        agents = stored_config["agents"]
        keys = {}
        changed = False
        forced_key_roles = set(args.change_api_key or [])
        if args.change_api_keys:
            forced_key_roles.update({"request", "response", "audit"})
        reconfigure_roles = set(args.reconfigure_agent or [])
        for role, label in (
            ("request", "Request agent"),
            ("response", "Response agent"),
            ("audit", "Audit agent"),
        ):
            existing = agents.get(role) if isinstance(agents.get(role), dict) else {}
            new_agent = dict(existing)
            configure_endpoint = not existing or role in reconfigure_roles
            if configure_endpoint:
                print(f"\n--- {label}: endpoint/model ---")
                base_default = existing.get("base_url", default_base)
                path_default = existing.get("endpoint_path", default_path)
                model_default = existing.get("model", default_model)
                llm_base = input(f"LLM API base [{base_default}]: ").strip() or base_default
                llm_base = llm_base.rstrip("/")
                endpoint_path = input(f"LLM endpoint path [{path_default}]: ").strip() or path_default
                model_prompt = f"LLM API model [{model_default}]: " if model_default else "LLM API model: "
                llm_model = input(model_prompt).strip() or model_default
                parsed = urlsplit(llm_base)
                if not llm_model:
                    raise ValueError(f"Cần nhập LLM API model cho {label}")
                if parsed.scheme not in {"http", "https"} or not parsed.hostname:
                    raise ValueError(f"LLM API base không hợp lệ cho {label}; cần URL http(s)")
                endpoint_url(llm_base, endpoint_path)
                new_agent.update({
                    "base_url": llm_base,
                    "endpoint_path": endpoint_path,
                    "model": llm_model,
                })
                changed = True
            key = existing.get("api_key")
            if not key or role in forced_key_roles or role in reconfigure_roles:
                print(f"\n--- {label}: API key ---")
                key = input(f"{label} API key (sẽ hiển thị khi nhập): ").strip()
                if not key:
                    raise ValueError(f"Thiếu API key cho {label}; chưa bắt đầu chạy agent")
                new_agent["api_key"] = key
                changed = True
            agents[role] = new_agent
            keys[role] = {
                "base_url": new_agent["base_url"],
                "endpoint_path": new_agent["endpoint_path"],
                "model": new_agent["model"],
                "api_key": new_agent["api_key"],
            }
        if changed or not config_path.exists():
            write_private_json(config_path, stored_config)
        else:
            print(f"Đã nạp cấu hình đã lưu: {config_path}")
        agent_llms = keys
        if args.execute and not (os.environ.get("API_AUTHORIZATION") or os.environ.get("CRAPI_AUTHORIZATION")):
            api_auth = input(
                "API Authorization cho API đích (hiển thị khi nhập; tùy chọn, Enter để bỏ qua): "
            ).strip()
            if api_auth:
                os.environ["API_AUTHORIZATION"] = api_auth
        if args.upload_file and not (os.environ.get("API_AUTHORIZATION") or os.environ.get("CRAPI_AUTHORIZATION")):
            raise ValueError("Upload profile video cần Bearer token mới trong API Authorization")
        print("PREPARE hoàn tất. Agent endpoints:")
        for role, label in (("request", "Request"), ("response", "Response"), ("audit", "Audit")):
            config = keys[role]
            print(f"  {label}: {endpoint_url(config['base_url'], config['endpoint_path'])} ({config['model']})")
        print(f"API đích: {cfg['base_url']}\n")
        if args.prepare_only:
            print(f"Đã lưu cấu hình agent; chưa gọi LLM hay API đích: {config_path}")
            return
    report = run_llm_loop(
        model=read_json(model_path),
        graph=read_json(graph_path),
        request_plan=read_json(request_path),
        goal=args.goal,
        project=cfg.get("name", cfg["project_dir"].name),
        base_url=cfg["base_url"],
        allowed_hosts={cfg["allowed_host"].lower()},
        state=state,
        state_output=state_output,
        execute=args.execute,
        allow_writes=args.allow_writes,
        max_steps=args.max_steps,
        timeout=args.timeout,
        delay=args.delay,
        agent_llms=agent_llms,
        file_inputs=file_inputs,
        initial_operation=initial_operation,
        allowed_write_operations=allowed_write_operations,
    )
    default_report = "multi-agent-report.json" if args.command == "multi-agent" else "llm-loop-report.json"
    output = args.output or (out / default_report)
    write_json(output, report)
    print(f"Multi-agent report: {output}" if args.command == "multi-agent" else f"LLM loop report: {output}")
    print(f"Mode: {report['mode']}; API requests sent: {report['http_requests_sent']}; stop: {report['stop_reason']}")
    if args.command == "multi-agent" and args.upload_file:
        security_json = out / "multi-agent-security-report.json"
        security_md = out / "multi-agent-security-report.md"
        security_report = build_upload_security_report(
            report, args.upload_file, args.delay, args.max_steps
        )
        write_json(security_json, security_report)
        security_md.write_text(render_upload_security_report(security_report), encoding="utf-8")
        print(f"Upload security report: {security_md}")


def build_upload_security_report(loop_report, upload_file, delay, max_steps):
    """Create evidence-led notes; HTTP errors alone are never called vulnerabilities."""
    from datetime import datetime, timezone

    path = Path(upload_file).expanduser()
    iterations = []
    for item in loop_report.get("iterations", []):
        run = item.get("run") or {}
        step = next((entry for entry in run.get("request_steps", []) if isinstance(entry.get("status"), int)), {})
        iterations.append({
            "iteration": item.get("iteration"),
            "operation_id": item.get("operation_id"),
            "method": step.get("method"),
            "route": step.get("url"),
            "http_status": step.get("status"),
            "outcome": step.get("outcome"),
            "openapi_expected": (step.get("status_classification") or {}).get("openapi_expected"),
            "assertions_passed": step.get("assertions_passed"),
            "request_audit_passed": (item.get("audit_agent", {}).get("request") or {}).get("passed"),
            "response_audit_passed": (item.get("audit_agent", {}).get("response") or {}).get("passed"),
            "dependency_results": step.get("data_dependencies", []),
        })
    executed_ids = {item.get("operation_id") for item in iterations if item.get("http_status") is not None}
    return {
        "report_version": 1,
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "target": loop_report.get("target_base_url"),
        "scope": "Authenticated profile-video upload and documented dependent profile-video operations only",
        "execution": {
            "mode": loop_report.get("mode"),
            "http_requests_sent": loop_report.get("http_requests_sent", 0),
            "max_steps": max_steps,
            "delay_seconds_between_loop_steps": delay,
            "stop_reason": loop_report.get("stop_reason"),
            "fixture": {"filename": path.name, "size_bytes": path.stat().st_size if path.is_file() else None},
            "steps": iterations,
        },
        "confirmed_vulnerabilities": [],
        "observations": [
            {
                "id": "upload-operation-outcome",
                "status": "observed" if "upload_profile_video" in executed_ids else "not_executed",
                "description": "Record the upload response and dependency availability. An accepted upload alone does not establish a security flaw.",
                "evidence": next((item for item in iterations if item.get("operation_id") == "upload_profile_video"), None),
            }
        ],
        "assessment_matrix": [
            {"test": "Upload response and documented status behavior", "status": "observed" if "upload_profile_video" in executed_ids else "not_tested", "reason": "A single controlled upload can show basic handling, not the full validation policy."},
            {"test": "Extension, MIME, and file-signature validation", "status": "not_tested", "reason": "The run uses one benign video; malformed/polyglot files require a separate authorized test plan."},
            {"test": "Filename/path traversal and storage naming", "status": "not_tested", "reason": "No traversal filename was sent; the runner uses the local basename and records no file body."},
            {"test": "Command injection in media conversion", "status": "not_tested", "reason": "No shell metacharacters or command payloads were sent. A safe black-box run cannot prove command execution absent server-side instrumentation."},
            {"test": "SSRF from media parsing or conversion", "status": "not_tested", "reason": "No embedded URL or external callback target was used. The OpenAPI upload input is a binary file and convert accepts video_id, so SSRF would require backend behavior not described by the schema."},
            {"test": "Authentication and authorization", "status": "observed" if "upload_profile_video" in executed_ids else "not_tested", "reason": "Only the caller's authenticated flow is exercised; cross-user access control is not tested."},
            {"test": "Conversion and retrieval dependency flow", "status": "observed" if executed_ids.intersection({"convert_profile_video", "get_profile_video"}) else "not_tested", "reason": "Only identifiers returned from the upload response are eligible; no IDs are guessed."},
        ],
        "limitations": [
            "This is a black-box run against the configured local target; no backend source or conversion logs were available.",
            "4xx/5xx responses and unexpected status codes are observations, not proof of a vulnerability.",
            "No external SSRF target, destructive command, malformed media, or cross-account identifier was used.",
            "Bearer tokens, response bodies, concrete response values, and local file paths are excluded from this report.",
        ],
    }


def render_upload_security_report(report):
    lines = [
        "# Profile video upload security report", "",
        f"- Target: `{report.get('target')}`",
        f"- Mode: `{report['execution']['mode']}`; requests: {report['execution']['http_requests_sent']}; stop: `{report['execution']['stop_reason']}`",
        f"- Fixture: `{report['execution']['fixture']['filename']}` ({report['execution']['fixture']['size_bytes']} bytes)",
        "", "## Result", "",
        "No vulnerability is marked confirmed by this run. Review each recorded HTTP outcome as evidence; a server error or rejected request alone does not establish an exploitable flaw.",
        "", "## Request / response / audit trace", "",
        "| Step | Operation | Method and route | HTTP | Outcome | Request audit | Response audit |",
        "|---:|---|---|---:|---|---|---|",
    ]
    for step in report["execution"]["steps"]:
        lines.append(
            f"| {step.get('iteration')} | `{step.get('operation_id')}` | `{step.get('method')} {step.get('route')}` | {step.get('http_status') or '—'} | {step.get('outcome') or '—'} | {step.get('request_audit_passed')} | {step.get('response_audit_passed')} |"
        )
    lines.extend(["", "## Upload security checks", "", "| Check | Status | Evidence / limit |", "|---|---|---|"])
    for item in report["assessment_matrix"]:
        lines.append(f"| {item['test']} | **{item['status']}** | {item['reason']} |")
    lines.extend(["", "## Limits", ""])
    lines.extend(f"- {item}" for item in report["limitations"])
    lines.append("")
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    init = sub.add_parser("init", help="Tạo cấu hình riêng cho một website")
    init.add_argument("--name", required=True)
    init.add_argument("--base-url", required=True)
    init.add_argument("--openapi", required=True, type=Path)
    init.add_argument("--har", action="append", default=[], type=Path, help="HAR tùy chọn; có thể lặp lại")
    init.add_argument("--projects-dir", type=Path, default=ROOT / "projects")
    init.add_argument("--force", action="store_true")
    init.set_defaults(func=init_project)
    build = sub.add_parser("build", help="Dựng inventory, API model, dependency graph và request plan")
    build.add_argument("--project", required=True, type=Path, help="Thư mục project hoặc project.json")
    build.set_defaults(func=lambda a: build_project(load_project(a.project)))
    run = sub.add_parser("run", help="Tạo preview hoặc thực thi workflow đã chỉ định")
    run.add_argument("--project", required=True, type=Path)
    run.add_argument("--workflow", required=True, type=Path)
    run.add_argument("--output", type=Path)
    run.add_argument("--state", type=Path, help="Load prior local response state")
    run.add_argument("--state-output", type=Path, help="Save response-derived values locally; requires --execute")
    run.add_argument("--execute", action="store_true", help="Gửi request thật; mặc định chỉ preview")
    run.set_defaults(func=run_project)
    llm = sub.add_parser("llm", help="Sinh input workflow bằng LLM rồi preview/thực thi")
    llm.add_argument("--project", required=True, type=Path)
    llm.add_argument("--workflow", required=True, type=Path)
    llm.add_argument("--goal", required=True, help="Mô tả ngắn dữ liệu kiểm thử vô hại cần tạo")
    llm.add_argument("--output", type=Path)
    llm.add_argument("--execute", action="store_true", help="Gửi workflow tới host trong project; mặc định preview")
    llm.set_defaults(func=llm_project)
    plan = sub.add_parser("plan", help="Tạo kế hoạch khám phá từ các luồng ID HAR đã xác nhận")
    plan.add_argument("--project", required=True, type=Path)
    plan.add_argument("--output", type=Path)
    plan.set_defaults(func=plan_project)
    auto = sub.add_parser("auto", help="Build, plan and preview/run observed API flows")
    auto.add_argument("--project", required=True, type=Path)
    auto.add_argument("--output", type=Path)
    auto.add_argument("--execute", action="store_true", help="Send HTTP requests; otherwise preview only")
    auto.add_argument("--allow-writes", action="store_true", help="Permit write operations for explicitly selected candidates")
    auto.add_argument("--candidate", action="append", default=[], help="Candidate ID to select; repeat as needed")
    auto.add_argument("--max-requests", type=int, default=10)
    auto.add_argument("--timeout", type=float, default=10.0)
    auto.add_argument("--delay", type=float, default=0.2)
    auto.set_defaults(func=auto_project)
    recommend = sub.add_parser(
        "recommend",
        help="Ask the LLM to recommend one next API operation; no API request is sent",
    )
    recommend.add_argument("--project", required=True, type=Path)
    recommend.add_argument("--goal", required=True, help="Benign testing goal for the next API step")
    recommend.add_argument("--state", type=Path, help="Optional JSON with prior operation/status/response metadata and variable provenance")
    recommend.add_argument("--output", type=Path, help="Recommendation report path")
    recommend.set_defaults(func=recommend_project)
    llm_loop = sub.add_parser(
        "llm-loop",
        aliases=["multi-agent"],
        help="LLM loop; multi-agent prompts for separate request, response and audit API keys",
    )
    llm_loop.add_argument("--project", required=True, type=Path)
    llm_loop.add_argument("--goal", required=True)
    llm_loop.add_argument("--state", type=Path, help="Prior local runtime state")
    llm_loop.add_argument("--state-output", type=Path, help="Local state file; defaults to project build directory during execution")
    llm_loop.add_argument("--output", type=Path)
    llm_loop.add_argument("--execute", action="store_true", help="Send requests to the configured API; default is one-step preview")
    llm_loop.add_argument("--allow-writes", action="store_true", help="Allow LLM-selected write operations during a bounded executed loop")
    llm_loop.add_argument(
        "--upload-file", type=Path,
        help="Upload an explicit local video first, then let the agents follow its ID through the video endpoints",
    )
    llm_loop.add_argument("--max-steps", type=int, default=5)
    llm_loop.add_argument("--timeout", type=float, default=10.0)
    llm_loop.add_argument("--delay", type=float, default=0.2)
    llm_loop.add_argument(
        "--prepare-only", action="store_true",
        help="Chỉ lưu cấu hình multi-agent, không gọi LLM hoặc API đích",
    )
    llm_loop.add_argument(
        "--change-api-key", action="append", choices=("request", "response", "audit"),
        help="Đổi API key của agent này; có thể lặp tùy chọn",
    )
    llm_loop.add_argument("--change-api-keys", action="store_true", help="Đổi API key của cả ba agent")
    llm_loop.add_argument(
        "--reconfigure-agent", action="append", choices=("request", "response", "audit"),
        help="Nhập lại base/path/model và API key cho agent này; có thể lặp tùy chọn",
    )
    llm_loop.set_defaults(func=llm_loop_project)
    args = parser.parse_args()
    try:
        args.func(args)
    except (ValueError, RuntimeError, FileNotFoundError, FileExistsError, subprocess.CalledProcessError, json.JSONDecodeError) as exc:
        print(f"Lỗi: {exc}", file=sys.stderr)
        raise SystemExit(2)


if __name__ == "__main__":
    main()
