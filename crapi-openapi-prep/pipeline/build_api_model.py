"""Tạo api-model.json từ OpenAPI JSON và endpoint-inventory.csv.

Chương trình chỉ đọc file cục bộ, không gửi HTTP request hay phát lại HAR.
"""

import argparse
import csv
import json
from pathlib import Path


HTTP_METHODS = {
    "get", "post", "put", "patch", "delete", "options", "head"
}


def resolve_ref(value, document):
    """Giải quyết $ref nội bộ dạng #/components/... trong OpenAPI."""
    seen = set()

    while (
        isinstance(value, dict)
        and isinstance(value.get("$ref"), str)
        and value["$ref"].startswith("#/")
        and value["$ref"] not in seen
    ):
        ref = value["$ref"]
        seen.add(ref)
        target = document

        for part in ref[2:].split("/"):
            part = part.replace("~1", "/").replace("~0", "~")
            if isinstance(target, dict):
                target = target.get(part, {})
            else:
                target = {}
                break

        value = target

    return value


def schema_summary(schema, document):
    """Tạo bản tóm tắt schema, giữ lại trường lồng nhau và $ref."""
    ref = schema.get("$ref") if isinstance(schema, dict) else None
    resolved = resolve_ref(schema, document)

    if not isinstance(resolved, dict):
        result = {"type": "unknown"}
        if ref:
            result["$ref"] = ref
        return result

    result = {
        key: resolved[key]
        for key in (
            "type", "format", "description", "enum", "nullable",
            "default", "example", "examples", "minimum", "maximum",
            "exclusiveMinimum", "exclusiveMaximum", "multipleOf",
            "minLength", "maxLength", "minItems", "maxItems",
            "pattern", "readOnly", "writeOnly",
        )
        if key in resolved
    }

    if ref:
        result["$ref"] = ref

    if "items" in resolved:
        result["items"] = schema_summary(resolved["items"], document)

    properties = resolved.get("properties")
    if isinstance(properties, dict):
        required = set(resolved.get("required", []))
        result["required"] = sorted(required)
        result["properties"] = {
            name: {
                **schema_summary(property_schema, document),
                "required": name in required,
            }
            for name, property_schema in properties.items()
        }

    for composition in ("allOf", "oneOf", "anyOf"):
        if composition in resolved:
            result[composition] = [
                schema_summary(part, document)
                for part in resolved[composition]
            ]

    return result


def read_inventory(csv_path):
    """Đọc endpoint-inventory.csv, lập chỉ mục theo method và path."""
    rows = {}

    with csv_path.open("r", encoding="utf-8-sig", newline="") as file:
        reader = csv.DictReader(file)

        if not reader.fieldnames or not {"method", "path"}.issubset(reader.fieldnames):
            raise ValueError(
                "CSV cần có ít nhất hai cột: method và path"
            )

        for row in reader:
            method = (row.get("method") or "").strip().upper()
            path = (row.get("path") or "").strip()

            if method and path:
                rows[(method, path)] = row

    return rows


def summarize_har_observation(row):
    """Giữ lại thống kê HAR đã được tổng hợp trong CSV."""
    raw_count = (row.get("har_requests") or "").strip()

    try:
        request_count = int(raw_count) if raw_count else None
    except ValueError:
        request_count = None

    return {
        "request_count": request_count,
        "statuses": (row.get("har_statuses") or "").strip(),
        "request_field_names": [
            value.strip()
            for value in (row.get("har_input_field_names") or "").split(",")
            if value.strip()
        ],
        "response_json_keys": [
            value.strip()
            for value in (row.get("response_json_keys") or "").split(",")
            if value.strip()
        ],
    }


def parse_inventory_inputs(value):
    """Tách chuỗi kiểu 'id:path, limit:query' thành danh sách tham số."""
    parameters = []

    for item in value.split(","):
        item = item.strip()
        if not item:
            continue

        name, separator, location = item.rpartition(":")
        parameters.append({
            "name": name.strip() if separator else item,
            "in": location.strip() if separator else "unknown",
            "schema": {"type": "unknown"},
        })

    return parameters


def build_api_model(document, inventory):
    operations = []
    openapi_operations = set()
    paths = document.get("paths", {})

    if not isinstance(paths, dict):
        raise ValueError("OpenAPI không có đối tượng `paths` hợp lệ")

    for path, path_item in paths.items():
        if not isinstance(path_item, dict):
            continue

        for method, operation in path_item.items():
            if method.lower() not in HTTP_METHODS:
                continue
            if not isinstance(operation, dict):
                continue

            method_upper = method.upper()
            key = (method_upper, path)
            openapi_operations.add(key)
            inventory_row = inventory.get(key, {})

            # Tham số có thể khai báo ở cấp path hoặc cấp operation.
            parameters = []
            raw_parameters = (
                path_item.get("parameters", [])
                + operation.get("parameters", [])
            )

            for raw_parameter in raw_parameters:
                parameter = resolve_ref(raw_parameter, document)
                if not isinstance(parameter, dict):
                    continue

                parameters.append({
                    "name": parameter.get("name", ""),
                    "in": parameter.get("in", "unknown"),
                    # OpenAPI path parameters are required even if a broken
                    # producer omits the explicit flag in the document.
                    "required": bool(parameter.get("required", parameter.get("in") == "path")),
                    "schema": schema_summary(
                        parameter.get("schema", {}),
                        document,
                    ),
                })

            # Request body và các content type của nó.
            request_body = resolve_ref(
                operation.get("requestBody", {}),
                document,
            )
            request_content = []

            if isinstance(request_body, dict):
                for media_type, media in request_body.get("content", {}).items():
                    request_content.append({
                        "media_type": media_type,
                        "schema": schema_summary(
                            media.get("schema", {}),
                            document,
                        ),
                    })

            # Responses theo status code.
            responses = []

            for status_code, raw_response in operation.get(
                "responses", {}
            ).items():
                response = resolve_ref(raw_response, document)
                response_content = []

                if isinstance(response, dict):
                    for media_type, media in response.get("content", {}).items():
                        response_content.append({
                            "media_type": media_type,
                            "schema": schema_summary(
                                media.get("schema", {}),
                                document,
                            ),
                        })

                responses.append({
                    "status": str(status_code),
                    "description": (
                        response.get("description", "")
                        if isinstance(response, dict)
                        else ""
                    ),
                    "content": response_content,
                })

            source = ["openapi"]
            if inventory_row:
                source.append("har")

            operations.append({
                "id": operation.get("operationId")
                      or f"{method_upper} {path}",
                "method": method_upper,
                "path": path,
                "summary": operation.get("summary", ""),
                "tags": operation.get("tags", []),
                "source": source,
                "parameters": parameters,
                "request_body": (
                    {
                        "required": bool(
                            request_body.get("required", False)
                        ),
                        "content": request_content,
                    }
                    if request_content
                    else None
                ),
                "responses": responses,
                "security": operation.get(
                    "security",
                    document.get("security", []),
                ),
                "har_observation": (
                    summarize_har_observation(inventory_row)
                    if inventory_row
                    else None
                ),
            })

    # Thêm route chỉ có trong CSV/HAR. Schema được để là unknown,
    # vì inventory chỉ có tên trường và thống kê, không có schema đầy đủ.
    for key, row in inventory.items():
        if key in openapi_operations:
            continue

        source_name = (row.get("source") or "").lower()
        if source_name and not source_name.startswith("har"):
            continue

        method, path = key
        operations.append({
            "id": row.get("operation_id")
                  or f"har_only_{method.lower()}_{len(operations) + 1}",
            "method": method,
            "path": path,
            "summary": "",
            "tags": [],
            "source": ["har"],
            "parameters": parse_inventory_inputs(
                row.get("openapi_inputs") or ""
            ),
            "request_body": None,
            "responses": [],
            "security": [],
            "har_observation": summarize_har_observation(row),
            "schema_status": "unknown_from_inventory_only",
        })

    operations.sort(key=lambda item: (item["path"], item["method"]))

    component_schemas = (
        document.get("components", {}).get("schemas", {})
    )

    schemas = [
        {
            "name": name,
            "schema": schema_summary(schema, document),
        }
        for name, schema in component_schemas.items()
    ]

    return {
        "model_version": 1,
        "source": {
            "openapi_version": document.get("openapi"),
            "api_title": document.get("info", {}).get("title", ""),
            "server_urls": [
                server.get("url", "")
                for server in document.get("servers", [])
                if isinstance(server, dict)
            ],
        },
        "counts": {
            "operations": len(operations),
            "openapi_operations": sum(
                "openapi" in item["source"] for item in operations
            ),
            "har_only_operations": sum(
                item["source"] == ["har"] for item in operations
            ),
            "component_schemas": len(schemas),
        },
        "operations": operations,
        "schemas": schemas,
        "limitations": [
            "HAR inventory có tên trường và thống kê, nhưng không có đầy đủ schema payload.",
            "Các route chỉ có trong HAR được giữ lại với schema request/response chưa biết.",
            "Chương trình chỉ đọc file cục bộ, không gửi request hay phát lại traffic.",
        ],
    }


def main():
    parser = argparse.ArgumentParser(
        description="Tạo API Model từ OpenAPI và endpoint-inventory.csv"
    )
    parser.add_argument(
        "--openapi",
        required=True,
        type=Path,
        help="Đường dẫn tới tệp OpenAPI",
    )
    parser.add_argument(
        "--inventory",
        required=True,
        type=Path,
        help="Đường dẫn tới endpoint-inventory.csv",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("api-model.json"),
        help="File JSON đầu ra (mặc định: api-model.json)",
    )
    args = parser.parse_args()

    with args.openapi.open("r", encoding="utf-8-sig") as file:
        document = json.load(file)

    inventory = read_inventory(args.inventory)
    model = build_api_model(document, inventory)

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(model, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )

    print(f"Đã tạo: {args.output}")
    print(f"Số operation: {model['counts']['operations']}")
    print(f"  OpenAPI: {model['counts']['openapi_operations']}")
    print(f"  HAR-only: {model['counts']['har_only_operations']}")
    print(f"Số component schema: {model['counts']['component_schemas']}")


if __name__ == "__main__":
    main()
