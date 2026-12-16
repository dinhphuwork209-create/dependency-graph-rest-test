"""Tạo dependency-graph.json từ api-model.json. Chỉ đọc file cục bộ."""

import argparse
import json
import re
from collections import defaultdict
from pathlib import Path


GENERIC_IDS = {"id", "ids", "uuid"}


def normalize_name(name):
    """Chuẩn hóa tên trường, ví dụ post_id và postId thành postid."""
    return re.sub(r"[^a-z0-9]", "", name.lower())


def is_resource_identifier(name):
    """Chỉ xét ID cụ thể như postId, order_id; bỏ qua id chung chung."""
    normalized = normalize_name(name)
    return (
        normalized not in GENERIC_IDS
        and normalized.endswith("id")
        and len(normalized) > 2
    )


def har_request_count(operation):
    """Số request thực sự quan sát được, không dựa vào việc có dòng CSV."""
    observation = operation.get("har_observation") or {}
    try:
        return int(observation.get("request_count") or 0)
    except (TypeError, ValueError):
        return 0


def singular(value):
    if value.endswith("ies") and len(value) > 3:
        return value[:-3] + "y"
    if value.endswith("s") and not value.endswith("ss"):
        return value[:-1]
    return value


def resource_hint(operation):
    """Best-effort resource name for mapping a creator's generic `id`."""
    operation_id = operation.get("id", "").lower()
    for resource in ("post", "order", "product", "video", "vehicle", "coupon"):
        if resource in re.split(r"[^a-z0-9]+", operation_id):
            return resource
    path_parts = [p for p in operation.get("path", "").strip("/").split("/")
                  if p and "{" not in p]
    for part in reversed(path_parts):
        if part.lower() in {"api", "v1", "v2", "v3", "v4", "identity",
                            "community", "workshop", "user", "shop", "admin"}:
            continue
        candidate = singular(part.lower())
        if candidate in {"post", "order", "product", "video", "vehicle", "coupon"}:
            return candidate
    return None


def identifier_key(name, operation):
    """Normalize concrete IDs and infer resource-specific names for generic id."""
    leaf = name.rsplit(".", 1)[-1]
    normalized = normalize_name(leaf)
    if normalized in GENERIC_IDS:
        # Nested entity ID gives stronger context than the operation name.
        parent = name.rsplit(".", 1)[0].rsplit(".", 1)[-1] if "." in name else ""
        resource = singular(parent.lower()) if parent else resource_hint(operation)
        if resource in {"post", "order", "product", "video", "vehicle", "coupon"}:
            return normalize_name(resource + "_id")
        return None
    if normalized.endswith("id") and len(normalized) > 2:
        return normalized
    return None


def schema_fields(schema, source, prefix=""):
    """Return field name, type, format and provenance from a model schema."""
    fields = []
    if not isinstance(schema, dict):
        return fields
    properties = schema.get("properties", {})
    if isinstance(properties, dict):
        for name, value in properties.items():
            full_name = f"{prefix}.{name}" if prefix else name
            fields.append({
                "name": full_name,
                "type": value.get("type") if isinstance(value, dict) else None,
                "format": value.get("format") if isinstance(value, dict) else None,
                "source": source,
            })
            fields.extend(schema_fields(value, source, full_name))
    if isinstance(schema.get("items"), dict):
        fields.extend(schema_fields(schema["items"], source, prefix))
    for composition in ("allOf", "oneOf", "anyOf"):
        for part in schema.get(composition, []):
            fields.extend(schema_fields(part, source, prefix))
    return fields


def output_identifiers(operation):
    """Collect response IDs and attach HAR evidence only when requests exist."""
    fields = []
    for response in operation.get("responses", []):
        for content in response.get("content", []):
            fields.extend(schema_fields(content.get("schema", {}), "openapi_response_schema"))
    observation = operation.get("har_observation") or {}
    if har_request_count(operation) > 0:
        fields.extend({"name": name, "type": None, "format": None,
                       "source": "har_response_key"}
                      for name in observation.get("response_json_keys", []))

    result = []
    for field in fields:
        key = identifier_key(field["name"], operation)
        if key:
            result.append({**field, "key": key})
    return result


def input_identifiers(operation):
    """Collect ID-shaped API inputs with schema and observation provenance."""
    fields = []
    for parameter in operation.get("parameters", []):
        if parameter.get("name"):
            schema = parameter.get("schema", {})
            fields.append({"name": parameter["name"],
                           "type": schema.get("type"),
                           "format": schema.get("format"),
                           "source": "openapi_parameter"})
    request_body = operation.get("request_body") or {}
    for content in request_body.get("content", []):
        fields.extend(schema_fields(content.get("schema", {}), "openapi_request_schema"))
    observation = operation.get("har_observation") or {}
    if har_request_count(operation) > 0:
        fields.extend({"name": name, "type": None, "format": None,
                       "source": "har_request_field"}
                      for name in observation.get("request_field_names", []))

    result = []
    for field in fields:
        key = identifier_key(field["name"], operation)
        if key:
            result.append({**field, "key": key})
    return result


def compatible_types(producer, consumer):
    """Reject known-incompatible ID types; unknown HAR types stay candidates."""
    out_type = producer.get("type")
    in_type = consumer.get("type")
    aliases = {"int32": "integer", "int64": "integer"}
    out_type = aliases.get(out_type, out_type)
    in_type = aliases.get(in_type, in_type)
    if out_type and in_type:
        if out_type != in_type and {out_type, in_type} != {"integer", "number"}:
            return False
    out_format = producer.get("format")
    in_format = consumer.get("format")
    if out_format and in_format and out_format != in_format:
        return False
    return True


def build_graph(api_model):
    operations = api_model.get("operations", [])
    nodes = []
    edges_by_key = defaultdict(list)
    rejected = []

    for operation in operations:
        operation_id = operation.get("id")
        if not operation_id:
            continue

        nodes.append({
            "id": operation_id,
            "method": operation.get("method", ""),
            "path": operation.get("path", ""),
            "observed_har_requests": har_request_count(operation),
            "schema_status": operation.get("schema_status", "from_openapi"),
        })

    # Only create a data-flow candidate when a response identifier can satisfy
    # an input identifier. An operation that accepts the same ID is treated as
    # an echo/read/update candidate, not as the origin of that ID.
    for producer in operations:
        producer_id = producer.get("id")
        if not producer_id:
            continue
        produced = output_identifiers(producer)
        producer_inputs = input_identifiers(producer)

        for consumer in operations:
            consumer_id = consumer.get("id")
            if not consumer_id or consumer_id == producer_id:
                continue
            consumed = input_identifiers(consumer)

            for output in produced:
                for input_field in consumed:
                    if output["key"] != input_field["key"]:
                        continue
                    if not compatible_types(output, input_field):
                        rejected.append({
                            "from": producer_id,
                            "to": consumer_id,
                            "field": input_field["name"],
                            "reason": "known_type_mismatch",
                            "producer_type": output.get("type"),
                            "consumer_type": input_field.get("type"),
                        })
                        continue

                    if any(source["key"] == output["key"] for source in producer_inputs):
                        rejected.append({
                            "from": producer_id,
                            "to": consumer_id,
                            "field": input_field["name"],
                            "reason": "producer_also_consumes_same_identifier",
                            "producer_field": output["name"],
                        })
                        continue

                    key = (producer_id, consumer_id, output["key"])
                    har_operations_both_observed = (
                        har_request_count(producer) > 0
                        and har_request_count(consumer) > 0
                    )
                    har_fields_both_observed = (
                        output["source"] == "har_response_key"
                        and input_field["source"] == "har_request_field"
                    )
                    evidence = {
                        "field": input_field["name"],
                        "producer_field": output["name"],
                        "producer_field_source": output["source"],
                        "consumer_field_source": input_field["source"],
                        "inferred_resource_id": output["key"],
                        "producer_type": output.get("type"),
                        "consumer_type": input_field.get("type"),
                        "har_observed_for_both_operations": har_operations_both_observed,
                        "matching_fields_observed_in_har": har_fields_both_observed,
                        "har_sequence_order_observed": False,
                        "basis": (
                            "Response identifier and request identifier names align; "
                            "resource and type heuristics were applied."
                        ),
                    }
                    if evidence not in edges_by_key[key]:
                        edges_by_key[key].append(evidence)

    edges = []
    for (source, target, normalized_field), evidence in sorted(edges_by_key.items()):
        edges.append({
            "from": source,
            "to": target,
            "type": "candidate_data_dependency",
            "field": evidence[0]["field"],
            "confidence": "candidate",
            "evidence": evidence,
        })

    edges.sort(key=lambda edge: (edge["from"], edge["to"], edge["field"]))

    return {
        "graph_version": 2,
        "source_model": "api-model.json",
        "counts": {
            "nodes": len(nodes),
            "edges": len(edges),
            "candidate_edges": len(edges),
            "rejected_matches": len(rejected),
            "operations_observed_in_har": sum(
                har_request_count(operation) > 0 for operation in operations
            ),
        },
        "nodes": nodes,
        "edges": edges,
        "rejected_matches": rejected,
        "limitations": [
            "Cạnh vẫn là ứng viên dựa trên tên trường, ngữ cảnh tài nguyên và kiểu dữ liệu.",
            "CSV inventory không giữ thứ tự request HAR nên không chứng minh thứ tự gọi hoặc quan hệ nhân quả.",
            "ID chung chung được ánh xạ sang resource_id chỉ khi có ngữ cảnh tài nguyên đáng tin; cạnh đó vẫn cần rà soát.",
            "HAR chỉ được ghi nhận là quan sát khi har_observation.request_count lớn hơn 0.",
            "Các operation nhận cùng ID mà chúng trả về bị loại khỏi vai trò nguồn để tránh nhầm response echo với nơi tạo ID.",
            "Script không gửi HTTP request và không phát lại traffic.",
        ],
    }


def main():
    parser = argparse.ArgumentParser(
        description="Tạo dependency graph từ api-model.json"
    )
    parser.add_argument(
        "--model",
        type=Path,
        default=Path("api-model.json"),
        help="Đường dẫn API Model JSON",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("dependency-graph.json"),
        help="Đường dẫn file đồ thị đầu ra",
    )
    args = parser.parse_args()

    with args.model.open("r", encoding="utf-8-sig") as file:
        api_model = json.load(file)

    graph = build_graph(api_model)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(graph, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )

    print(f"Created: {args.output}")
    print(f"API nodes: {graph['counts']['nodes']}")
    print(f"Candidate edges: {graph['counts']['candidate_edges']}")
    print(f"Rejected field matches: {graph['counts']['rejected_matches']}")


if __name__ == "__main__":
    main()
