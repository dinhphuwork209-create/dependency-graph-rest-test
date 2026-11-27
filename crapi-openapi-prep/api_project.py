"""Manage per-API projects for the OpenAPI/HAR preparation pipeline."""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent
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
    command = [sys.executable, str(ROOT / script), *map(str, args)]
    print("\n> " + " ".join(command))
    subprocess.run(command, check=True, cwd=ROOT)


def build_project(cfg):
    out = cfg["build_path"]
    inv = out / "inventory"
    args = ["--openapi", cfg["openapi"], "--base-url", cfg["base_url"], "--out", str(inv)]
    for har in cfg.get("har_files", []):
        args.extend(["--har", har])
    call("prepare_crapi_openapi.py", *args)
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
    plan = out / "request-plan.json"
    call("request_builder.py", "--model", str(model), "--graph", str(selected_graph), "--base-url", cfg["base_url"], "--output", str(plan))
    print(f"\nHoàn tất. File đầu ra nằm trong: {out}")


def run_project(args):
    cfg = load_project(args.project)
    plan = cfg["build_path"] / "request-plan.json"
    if not plan.is_file():
        raise FileNotFoundError(f"Chưa có request plan; hãy chạy build trước: {plan}")
    output = args.output or cfg["build_path"] / "run-report.json"
    call("request_runner.py", "--plan", str(plan), "--workflow", str(args.workflow.resolve()),
         "--output", str(output), "--base-url", cfg["base_url"], "--allow-host", cfg["allowed_host"],
         *( ["--execute"] if args.execute else [] ))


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
    run.add_argument("--execute", action="store_true", help="Gửi request thật; mặc định chỉ preview")
    run.set_defaults(func=run_project)
    llm = sub.add_parser("llm", help="Sinh input workflow bằng LLM rồi preview/thực thi")
    llm.add_argument("--project", required=True, type=Path)
    llm.add_argument("--workflow", required=True, type=Path)
    llm.add_argument("--goal", required=True, help="Mô tả ngắn dữ liệu kiểm thử vô hại cần tạo")
    llm.add_argument("--output", type=Path)
    llm.add_argument("--execute", action="store_true", help="Gửi workflow tới host trong project; mặc định preview")
    llm.set_defaults(func=llm_project)
    args = parser.parse_args()
    try:
        args.func(args)
    except (ValueError, FileNotFoundError, FileExistsError, subprocess.CalledProcessError, json.JSONDecodeError) as exc:
        print(f"Lỗi: {exc}", file=sys.stderr)
        raise SystemExit(2)


if __name__ == "__main__":
    main()
