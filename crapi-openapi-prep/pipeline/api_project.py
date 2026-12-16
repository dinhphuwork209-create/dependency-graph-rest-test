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

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")


def read_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def write_json(path: Path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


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
        "openapi": str(openapi),
        "har_files": [str(path) for path in har_files],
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
    if not Path(cfg["openapi"]).is_file():
        raise FileNotFoundError(f"OpenAPI không tồn tại: {cfg['openapi']}")
    for path in cfg.get("har_files", []):
        if not Path(path).is_file():
            raise FileNotFoundError(f"HAR không tồn tại: {path}")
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
    )
    output = args.output or (out / "llm-loop-report.json")
    write_json(output, report)
    print(f"LLM loop report: {output}")
    print(f"Mode: {report['mode']}; API requests sent: {report['http_requests_sent']}; stop: {report['stop_reason']}")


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
        help="Iteratively recommend, preview, analyze response and suggest the next API operation",
    )
    llm_loop.add_argument("--project", required=True, type=Path)
    llm_loop.add_argument("--goal", required=True)
    llm_loop.add_argument("--state", type=Path, help="Prior local runtime state")
    llm_loop.add_argument("--state-output", type=Path, help="Local state file; defaults to project build directory during execution")
    llm_loop.add_argument("--output", type=Path)
    llm_loop.add_argument("--execute", action="store_true", help="Send requests to the configured API; default is one-step preview")
    llm_loop.add_argument("--allow-writes", action="store_true", help="Allow LLM-selected write operations during a bounded executed loop")
    llm_loop.add_argument("--max-steps", type=int, default=5)
    llm_loop.add_argument("--timeout", type=float, default=10.0)
    llm_loop.add_argument("--delay", type=float, default=0.2)
    llm_loop.set_defaults(func=llm_loop_project)
    args = parser.parse_args()
    try:
        args.func(args)
    except (ValueError, FileNotFoundError, FileExistsError, subprocess.CalledProcessError, json.JSONDecodeError) as exc:
        print(f"Lỗi: {exc}", file=sys.stderr)
        raise SystemExit(2)


if __name__ == "__main__":
    main()
