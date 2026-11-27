# OpenAPI workflow cho nhiều website

Công cụ quản lý nhiều API độc lập. Mỗi API có một cấu hình `project.json` và thư mục `build/` riêng. Các bước `init`, `build` và preview chỉ đọc OpenAPI/HAR cục bộ, không gửi HTTP request và không phát lại HAR.

## 1. Tạo project cho API

Chạy trong thư mục dự án:

```powershell
python api_project.py init --name crapi --base-url http://localhost:8888 --openapi crapi-openapi-spec.json --har 127.0.0.1.har --har localhost.har
```

`--har` là tùy chọn và có thể dùng nhiều lần. Nếu website không có HAR, bỏ các option `--har`. OpenAPI và HAR được tham chiếu bằng đường dẫn tuyệt đối trong cấu hình; các file đầu vào không bị sao chép.

## 2. Dựng toàn bộ artifacts

```powershell
python api_project.py build --project projects/crapi
```

Kết quả nằm trong `projects/crapi/build/`: inventory, API Model, dependency graph, bằng chứng HAR (nếu có), và request plan. Website khác dùng tên project khác, ví dụ `projects/shop-api`.

## 3. Tạo preview workflow

```powershell
python api_project.py run --project projects/crapi --workflow workflow-example.json
```

Mặc định không gửi request; báo cáo được ghi vào `build/run-report.json`. Thực thi thật chỉ khi thêm `--execute` và chỉ trên API bạn được phép kiểm thử:

```powershell
python api_project.py run --project projects/crapi --workflow workflow-example.json --execute
```

## Các script thành phần

- `prepare_crapi_openapi.py`: đối chiếu OpenAPI với HAR, xuất endpoint inventory; chọn traffic theo host, port và path prefix của `--base-url`.
- `build_api_model.py`: tạo mô hình operation/schema từ OpenAPI và inventory.
- `build_dependency_graph.py`: suy luận các cạnh phụ thuộc ứng viên từ tên trường và schema.
- `har_sequence_analyzer.py`: so sánh luồng ID trong HAR cục bộ, chỉ xuất bằng chứng đã ẩn giá trị.
- `request_builder.py`: tạo request plan từ model và graph.
- `request_runner.py`: preview hoặc thực thi workflow. Host ngoài localhost cần nằm trong allow-list của project; cờ `--execute` vẫn bắt buộc.

## Giới hạn

## Chạy LLM cho project

Sau khi cấu hình `LLM_API_BASE`, `LLM_MODEL`, `LLM_API_KEY`, có thể gọi:

```powershell
python api_project.py llm --project projects/crapi --workflow workflow-llm-example.json --goal "Tạo nội dung kiểm thử vô hại"
```

Lệnh mặc định chỉ preview workflow. Chỉ thêm `--execute` khi muốn gửi request tới API đích và đã được phép kiểm thử. Token API không được gửi cho LLM.

- HAR-only route không có schema đầy đủ; model chỉ biết thông tin inventory quan sát được.
- Dependency graph là giả thuyết từ tên trường/schema và tín hiệu HAR, không chứng minh quan hệ nhân quả.
- Workflow vẫn cần chuẩn bị phù hợp với API, dữ liệu, xác thực và quyền truy cập của từng website.
- Runner hiện hỗ trợ request body JSON và các kiểu xác thực/biến đã biểu diễn trong workflow; API đặc thù có thể cần adapter bổ sung.
- Chỉ dùng `--execute` với hệ thống bạn sở hữu hoặc được cho phép kiểm thử.
