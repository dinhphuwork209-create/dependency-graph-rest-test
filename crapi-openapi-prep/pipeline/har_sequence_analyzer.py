"""Extract redacted chronological/data-flow evidence from local HAR files."""

from __future__ import annotations

import argparse
import json
import re
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from build_dependency_graph import normalize_name, resource_hint, singular


API_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"}
RESOURCE_NAMES = {"post", "order", "product", "video", "vehicle", "coupon"}


def operation_match(method: str, path: str, operations: list[dict]):
    """Find an exact or templated OpenAPI/HAR operation match."""
    matches = []
    for operation in operations:
        if operation.get("method", "").upper() != method:
            continue
        template = operation.get("path", "")
        if path == template:
            return operation, {}
        names = re.findall(r"\{([^{}]+)\}", template)
        regex = "^" + re.sub(
            r"\{([^{}]+)\}", r"([^/]+)", re.escape(template).replace(r"\{", "{").replace(r"\}", "}")
        ) + "$"
        found = re.match(regex, path)
        if found:
            values = dict(zip(names, found.groups()))
            matches.append((operation, values))
    return matches[0] if matches else (None, {})


def flatten_values(value, prefix=""):
    """Yield (field path, scalar) pairs; values never leave this process."""
    if isinstance(value, dict):
        for key, child in value.items():
            path = f"{prefix}.{key}" if prefix else str(key)
            yield from flatten_values(child, path)
    elif isinstance(value, list):
        for index, child in enumerate(value):
            yield from flatten_values(child, f"{prefix}.{index}")
    elif isinstance(value, (str, int, float)) and not isinstance(value, bool):
        yield prefix, value


def canonical_id(name: str, operation: dict, *, output=False):
    leaf = name.rsplit(".", 1)[-1]
    key = normalize_name(leaf)
    if key in {"id", "uuid"}:
        parent = name.rsplit(".", 1)[0].rsplit(".", 1)[-1] if "." in name else ""
        resource = singular(parent.lower()) if parent else resource_hint(operation)
        if resource in RESOURCE_NAMES:
            return normalize_name(resource + "_id")
        return None
    if key.endswith("id") and len(key) > 2:
        return key
    return None


def request_scalars(entry: dict, operation: dict, path_values: dict):
    request = entry.get("request", {})
    fields = [(name, value) for name, value in path_values.items()]
    url = urlsplit(request.get("url", ""))
    for name, values in parse_qs(url.query, keep_blank_values=True).items():
        fields.extend((name, value) for value in values)

    post_data = request.get("postData", {})
    text = post_data.get("text")
    if isinstance(text, str):
        try:
            fields.extend(flatten_values(json.loads(text)))
        except (json.JSONDecodeError, TypeError):
            pass
    for item in post_data.get("params", []) or []:
        if item.get("name") and item.get("value") is not None:
            fields.append((item["name"], item["value"]))

    # Keep only identifier-like request fields. Credentials and other payload
    # values are ignored and never emitted into the output report.
    return [(name, value, canonical_id(name, operation))
            for name, value in fields if canonical_id(name, operation)]


def response_scalars(entry: dict, operation: dict):
    response = entry.get("response", {})
    text = response.get("content", {}).get("text")
    if not isinstance(text, str):
        return []
    try:
        value = json.loads(text)
    except (json.JSONDecodeError, TypeError):
        return []
    return [(name, scalar, canonical_id(name, operation, output=True))
            for name, scalar in flatten_values(value)
            if canonical_id(name, operation, output=True)]


def parse_time(entry: dict, fallback: int):
    value = entry.get("startedDateTime")
    if not isinstance(value, str):
        return fallback
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return fallback


def load_har_operations(har_paths, operations, base_url=None):
    records = []
    ignored_values = 0
    configured = urlsplit(base_url) if base_url else None
    for har_path in har_paths:
        har = json.loads(har_path.read_text(encoding="utf-8-sig"))
        entries = har.get("log", {}).get("entries", [])
        for index, entry in enumerate(entries):
            request = entry.get("request", {})
            parsed_url = urlsplit(request.get("url", ""))
            if configured:
                local = {"localhost", "127.0.0.1", "::1"}
                same_host = (parsed_url.hostname in local and configured.hostname in local) or parsed_url.hostname == configured.hostname
                if not same_host or (configured.port and parsed_url.port != configured.port):
                    continue
                api_path = parsed_url.path
                prefix = configured.path.rstrip("/")
                if prefix:
                    if api_path == prefix: api_path = "/"
                    elif api_path.startswith(prefix + "/"): api_path = api_path[len(prefix):]
                    else: continue
            else:
                if parsed_url.hostname not in {"localhost", "127.0.0.1", "::1"}:
                    continue
                api_path = parsed_url.path
            method = request.get("method", "").upper()
            if method not in API_METHODS:
                continue
            operation, path_values = operation_match(method, api_path, operations)
            if not operation:
                continue
            records.append({
                "har_file": har_path.name,
                "entry_index": index,
                "time": parse_time(entry, index),
                "operation_id": operation["id"],
                "method": method,
                "path": api_path,
                "status": entry.get("response", {}).get("status"),
                "request_fields": request_scalars(entry, operation, path_values),
                "response_fields": response_scalars(entry, operation),
            })
    records.sort(key=lambda item: (item["har_file"], item["time"], item["entry_index"]))
    return records


def analyze(records):
    adjacent = Counter()
    pair_order = Counter()
    value_matches = defaultdict(Counter)
    matched_fields = defaultdict(set)

    by_file = defaultdict(list)
    for record in records:
        by_file[record["har_file"]].append(record)

    for har_file, sequence in by_file.items():
        for left, right in zip(sequence, sequence[1:]):
            if left["operation_id"] != right["operation_id"]:
                adjacent[(left["operation_id"], right["operation_id"])] += 1

        for i, producer in enumerate(sequence):
            for consumer in sequence[i + 1:]:
                if producer["operation_id"] != consumer["operation_id"]:
                    pair_order[(producer["operation_id"], consumer["operation_id"])] += 1

        # Compare earlier API responses with later API inputs in the same HAR.
        # Exact values are compared in memory; the report stores only field names
        # and counts, never the values themselves.
        for i, producer in enumerate(sequence):
            produced = producer["response_fields"]
            if not produced:
                continue
            for consumer in sequence[i + 1:]:
                if producer["operation_id"] == consumer["operation_id"]:
                    continue
                consumed_by_key = defaultdict(list)
                for name, value, key in consumer["request_fields"]:
                    if key:
                        consumed_by_key[key].append((name, value))
                for out_name, out_value, out_key in produced:
                    if not out_key:
                        continue
                    for in_name, in_value in consumed_by_key.get(out_key, []):
                        if str(out_value) == str(in_value):
                            pair = (producer["operation_id"], consumer["operation_id"])
                            value_matches[pair][out_key] += 1
                            matched_fields[pair].add((out_name, in_name))

    return {
        "adjacent_pairs": [
            {"from": source, "to": target, "count": count}
            for (source, target), count in sorted(adjacent.items())
        ],
        "value_flow_pairs": [
            {
                "from": source,
                "to": target,
                "value_match_count": sum(counts.values()),
                "matched_identifier_fields": [
                    {"response_field": out_name, "request_field": in_name}
                    for out_name, in_name in sorted(matched_fields[(source, target)])
                ],
            }
            for (source, target), counts in sorted(value_matches.items())
        ],
        "adjacent_counts": adjacent,
        "order_counts": pair_order,
        "value_counts": value_matches,
        "matched_fields": matched_fields,
    }


def enrich_graph(graph, analysis):
    edges = graph.setdefault("edges", [])
    by_pair = {(edge.get("from"), edge.get("to")): edge for edge in edges}
    adjacent_counts = analysis["adjacent_counts"]
    value_counts = analysis["value_counts"]

    # Chronology annotates known edges; only a matched identifier value may
    # introduce a new candidate data-flow edge.
    all_pairs = set(by_pair) | set(value_counts)
    order_counts = analysis["order_counts"]
    for source, target in sorted(all_pairs):
        edge = by_pair.get((source, target))
        matched_fields = sorted(analysis.get("matched_fields", {}).get((source, target), set()))
        target_fields = sorted({request_field for _, request_field in matched_fields})
        if edge is None and (source, target) in value_counts:
            edge = {
                "from": source,
                "to": target,
                "type": "candidate_data_dependency",
                "field": target_fields[0] if len(target_fields) == 1 else "",
                "confidence": "har_observed_candidate",
                "evidence": [],
            }
            edges.append(edge)
            by_pair[(source, target)] = edge
        if edge is None:
            continue
        if not edge.get("field") and len(target_fields) == 1:
            edge["field"] = target_fields[0]
        if matched_fields:
            har_bindings = [
                {
                    "field": request_field,
                    "producer_field": response_field,
                    "producer_field_source": "har_observed_response_value",
                    "consumer_field_source": "har_observed_request_value",
                    "basis": "Exact identifier value equality observed in local HAR captures.",
                }
                for response_field, request_field in matched_fields
            ]
            old_evidence = edge.get("evidence", [])
            edge["evidence"] = har_bindings + [item for item in old_evidence if item not in har_bindings]
            edge["confidence"] = "har_observed_candidate"
        edge["har_evidence"] = {
            "chronological_precedence_count": order_counts.get((source, target), 0),
            "adjacent_call_count": adjacent_counts.get((source, target), 0),
            "matching_identifier_value_count": sum(value_counts.get((source, target), {}).values()),
            "matching_identifier_fields": [
                {"response_field": out_name, "request_field": in_name}
                for out_name, in_name in matched_fields
            ],
            "binding_status": "unique_target_field" if len(target_fields) == 1 else ("ambiguous_target_field" if len(target_fields) > 1 else "no_value_match"),
            "values_redacted": True,
        }
    edges.sort(key=lambda edge: (edge.get("from", ""), edge.get("to", ""), edge.get("field", "")))
    graph["har_evidence_source"] = "HAR chronological order and in-memory identifier equality"
    graph["limitations"] = list(graph.get("limitations", [])) + [
        "HAR precedence shows observed call order, not proof that one operation requires another.",
        "Exact identifier values were compared locally but are not written to reports.",
    ]
    graph["counts"]["edges"] = len(edges)
    graph["counts"]["candidate_edges"] = len(edges)
    return graph


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--har", type=Path, action="append", required=True,
                        help="Local HAR file; may be supplied more than once")
    parser.add_argument("--model", type=Path, default=Path("api-model.json"))
    parser.add_argument("--graph", type=Path, default=Path("dependency-graph.json"))
    parser.add_argument("--output", type=Path, default=Path("har-sequence-evidence.json"))
    parser.add_argument("--enriched-graph", type=Path, default=Path("dependency-graph-enriched.json"))
    parser.add_argument("--base-url", help="Limit evidence to this API origin and optional path prefix")
    args = parser.parse_args()

    model = json.loads(args.model.read_text(encoding="utf-8-sig"))
    graph = json.loads(args.graph.read_text(encoding="utf-8-sig"))
    records = load_har_operations(args.har, model.get("operations", []), args.base_url)
    result = analyze(records)
    report = {
        "report_version": 1,
        "source_har_files": [path.name for path in args.har],
        "matched_api_requests": len(records),
        "operation_ids_observed": sorted({record["operation_id"] for record in records}),
        "adjacent_operation_pairs": result["adjacent_pairs"],
        "chronological_operation_pairs": [
            {"from": source, "to": target, "count": count}
            for (source, target), count in sorted(result["order_counts"].items())
        ],
        "observed_identifier_value_flows": result["value_flow_pairs"],
        "privacy": "Request/response values are compared in memory and omitted from outputs.",
        "limitations": [
            "HAR order is observational evidence and does not prove dependency or causality.",
            "Only local JSON scalar identifiers and URL/path/form inputs are correlated.",
            "HAR entries that do not match an API Model operation are skipped.",
        ],
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    enriched = enrich_graph(graph, result)
    args.enriched_graph.parent.mkdir(parents=True, exist_ok=True)
    args.enriched_graph.write_text(json.dumps(enriched, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"Matched local HAR API requests: {len(records)}")
    print(f"Observed adjacent operation pairs: {len(result['adjacent_pairs'])}")
    print(f"Observed identifier value-flow pairs: {len(result['value_flow_pairs'])}")
    print(f"Wrote: {args.output} and {args.enriched_graph}")


if __name__ == "__main__":
    main()
