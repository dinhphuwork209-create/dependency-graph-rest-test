# Pipeline kiểm thử API

Công cụ dùng chung để đọc OpenAPI/HAR, tạo API model và dependency graph, kiểm tra artifact, lập kế hoạch luồng request và preview. Điểm vào duy nhất cần dùng là `api_project.py` ở thư mục gốc.

## Chạy crAPI từ đầu

```powershell
python api_project.py auto --project crAPI
```

Lệnh tự tạo inventory, API model, dependency graph, quality report, request plan, exploration plan và preview report trong `crAPI/build/`. Mặc định chỉ preview, không gửi HTTP request.

Khi chạy thật, báo cáo phân nhóm status: 2xx là thành công; 3xx là redirect; 4xx là lỗi phía client; 5xx là lỗi server; 1xx là thông tin chưa kết thúc. Các mã chi tiết như 401, 404, 409, 422, 429, 502, 503 và 504 có nhãn riêng. Mã thực nhận cũng được so với response status khai báo trong OpenAPI. Redirect không tự động đi theo để tránh che mã 3xx ban đầu.

Báo cáo đánh giá thêm assertion và việc tìm thấy ID cần truyền sang bước sau. Preview chỉ dựng request; response được ghi rõ là chưa đánh giá.

Đầu vào crAPI nằm trong `crAPI/inputs/`; cấu hình ở `crAPI/project.json`. Workflow mẫu được lưu riêng tại `examples/crAPI/workflows/`.

## Thêm API khác

```powershell
python api_project.py init --name shop-api --base-url https://api.example.com --openapi C:\data\shop-openapi.json --har C:\data\shop.har
python api_project.py auto --project projects\shop-api
```

Có thể lặp lại `--har` để thêm nhiều HAR hoặc bỏ tùy chọn này nếu chưa có HAR.

## Thực thi request

Chỉ thực thi trên API bạn được phép kiểm thử. Nếu cần xác thực, cấu hình token trước:

```powershell
$env:API_AUTHORIZATION = "Bearer <token>"
```

Sau đó chọn rõ candidate từ báo cáo preview:

```powershell
python api_project.py auto --project crAPI --execute --candidate flow-003
```

Candidate có thao tác ghi dữ liệu cần thêm `--allow-writes`. Candidate ID có thể đổi khi OpenAPI hoặc HAR thay đổi.

Khi chạy workflow đã được rà soát, runner có thể lưu ID trích xuất được để dùng ở lượt sau. State được tách riêng khỏi report và chỉ ghi khi có `--execute`:

```powershell
python api_project.py run --project crAPI --workflow examples/crAPI/workflows/workflow-example.json --execute --state-output crAPI/build/runtime-state.json
```

File state chứa các giá trị response đã chọn (thường là ID), không chứa toàn bộ response body. Giữ file này ở máy cục bộ và không chia sẻ nếu chứa dữ liệu thật.

## LLM đề xuất request kế tiếp

Sau khi đã build artifacts, có thể nhờ LLM chọn một operation từ catalogue đã được pipeline lọc theo input an toàn và dependency graph:

```powershell
$env:LLM_API_BASE = "https://api.openai.com/v1"
$env:LLM_MODEL = "<model-name>"
$env:LLM_API_KEY = "<provider-key>"
python api_project.py recommend --project crAPI --goal "Kiểm tra đơn hàng vừa tạo"
```

Lệnh này gọi LLM provider để lấy **một đề xuất**, nhưng không gửi request tới crAPI. Giá trị input không được gửi cho LLM; LLM chỉ thấy tên field, nguồn biến, status đã phân loại và các cạnh dependency liên quan. Có thể truyền state vừa tạo:

```powershell
python api_project.py recommend --project crAPI --goal "Kiểm tra đơn hàng vừa tạo" --state crAPI/build/runtime-state.json
```

State có thể chứa `available_variables` với `name`, `producer_operation`, `response_path` và `value`; planner bỏ trường `value` trước khi tạo payload gửi LLM. Mã Python chỉ chấp nhận operation trong catalogue và tự kiểm tra nguồn input. Operation ghi dữ liệu được đánh dấu cần duyệt.

Báo cáo đề xuất mặc định nằm tại `crAPI/build/llm-next-request-recommendation.json`.

## LLM loop có giới hạn

Sau khi có state, `llm-loop` gọi LLM để chọn một operation, dựng preview, hoặc thực thi từng request rồi phân tích status/ID trước khi hỏi LLM bước tiếp theo. Mặc định nó chỉ preview **một bước** vì chưa có response thật để tiếp tục:

```powershell
python api_project.py llm-loop --project crAPI --goal "Đọc đơn hàng vừa tạo" --state crAPI/build/runtime-state.json --max-steps 5
```

Chỉ thêm `--execute` khi muốn gửi request tới host trong cấu hình project. Sau mỗi response, LLM nhận status đã phân loại cùng tên JSON keys/biến khả dụng và có thể chọn bước khác. Operation đã thử không được lặp lại trong cùng state. Vòng lặp dừng khi LLM chọn dừng, không còn operation đủ input, gặp lỗi kết nối hoặc hết bước. Thao tác ghi cần thêm `--allow-writes`; state ID lưu tại `crAPI/build/llm-runtime-state.json` và không nằm trong report. Không chạy đồng thời nhiều loop trên cùng state file.

## Đánh giá planner trước khi gọi LLM thật

Các ca JSONL trong `pipeline/evals/llm-planner-eval-cases.jsonl` mô tả mục tiêu, response state giả lập và operation kỳ vọng. Chạy kiểm tra offline:

```powershell
python pipeline/evals/run_llm_planner_eval.py --project crAPI
```

Harness dùng quyết định LLM giả lập để kiểm tra catalogue, dependency availability, không lặp operation, schema đầu ra và không rò ID. Báo cáo nằm ở `crAPI/build/llm-planner-eval-report.json`. Đây là kiểm tra logic/guardrail; chưa đo chất lượng quyết định của model thật.

Khi provider đã được cấu hình, có thể đo chất lượng model trên cùng các nhãn bằng chế độ live:

```powershell
python pipeline/evals/run_llm_planner_eval.py --project crAPI --live
```

Chế độ này gọi LLM provider cho các ca có catalogue operation để so sánh quyết định với nhãn; không gửi request tới crAPI. Cần đặt `LLM_MODEL` và `LLM_API_KEY` (nếu provider từ xa). Báo cáo live được lưu riêng tại `crAPI/build/llm-planner-live-eval-report.json`.

## Cấu trúc thư mục

- `api_project.py`: launcher ổn định để chạy pipeline.
- `pipeline/`: CLI điều phối và các module nền; không cần gọi trực tiếp từng script.
- `pipeline/api_pipeline/explorer/`: planner, tạo seed và executor.
- `crAPI/inputs/`: OpenAPI và HAR đầu vào của crAPI.
- `crAPI/project.json`: URL, đường dẫn input và cấu hình project.
- `projects/`: cấu hình và dữ liệu riêng của API khác.
- `examples/crAPI/workflows/`: workflow mẫu.
- `crAPI/build/`: artifact sinh mới sau mỗi lần chạy.

## Giới hạn

- Luồng tự động dựa trên ID khớp chính xác đã quan sát trong HAR; quan hệ suy luận từ schema chưa tự động thực thi.
- Các luồng ID đã xác nhận có thể được ghép thành workflow tối đa bốn API bước, miễn là API ở giữa nhận ID từ bước trước và cung cấp ID cho bước sau.
- Seed được tạo theo example/default/enum/ràng buộc schema. ID không suy ra được sẽ được đánh dấu thiếu, không tự bịa.
- Request body JSON được hỗ trợ cho luồng tự động; API có media type hoặc xác thực đặc thù có thể cần adapter.
- Dependency graph chứa quan hệ ứng viên, không tự chứng minh quan hệ nhân quả.
- Response chỉ được đánh giá khi request thực sự được gửi; response body không được ghi vào report.

Dưới đây là quy trình chạy bằng PowerShell, theo thứ tự từ kiểm tra crAPI đến để LLM đề xuất và chạy request. Các lệnh này dành cho cấu trúc dự án hiện tại tại C:\Fuzzing\crapi-openapi-prep.

## 1. Mở đúng thư mục dự án

cd C:\Fuzzing\crapi-openapi-prep

Đây là thư mục có api_project.py, pipeline\, crAPI\ và README.md. Hãy chạy các lệnh pipeline từ đây để đường dẫn project được xử lý đúng.

## 2. Kiểm tra crAPI đang hoạt động

Invoke-WebRequest http://127.0.0.1:8888/ -Method Get -TimeoutSec 5

Nếu kết quả có StatusCode : 200, dịch vụ đã phản hồi. Lệnh này chỉ gọi trang gốc; nó không tạo hay sửa dữ liệu. Cấu hình project hiện dùng http://localhost:8888, cùng máy và cùng cổng với địa chỉ 127.0.0.1:8888 bạn vừa chạy.

## 3. Tạo lại các artifact của crAPI

python api_project.py build --project crAPI

Lệnh đọc OpenAPI và HAR trong crAPI\inputs\, rồi dựng API model, dependency graph, báo cáo chất lượng và request plan trong crAPI\build\. Lệnh này không gửi request đến crAPI.

Nếu muốn chạy toàn bộ chuỗi gồm build, lập kế hoạch khám phá và tạo preview:

python api_project.py auto --project crAPI

Mặc định, auto chỉ tạo preview. Nó không gửi request HTTP. Xem các file trong crAPI\build\, đặc biệt là auto-exploration-plan.json và auto-exploration-report.json.

## 4. Kiểm tra planner offline

python pipeline\evals\run_llm_planner_eval.py --project crAPI

Lệnh này kiểm tra các quy tắc chọn API bằng dữ liệu giả lập; không gọi nhà cung cấp LLM và không gửi request đến crAPI. Kết quả nằm ở crAPI\build\llm-planner-eval-report.json.

Đây là bước kiểm tra tùy chọn. Nó đánh giá guardrail của chương trình, chưa cho biết model thật đề xuất tốt đến đâu.

## 5. Cấu hình kết nối LLM

LLM cần cấu hình riêng với crAPI. Ví dụ dưới đây dành cho nhà cung cấp có API tương thích định dạng OpenAI; thay URL và tên model theo nhà cung cấp bạn sử dụng:

$env:LLM_API_BASE = "https://api.openai.com/v1"
$env:LLM_MODEL = "<tên-model>"
$env:LLM_API_KEY = "<khóa-API-nhà-cung-cấp>"

Các biến này chỉ tồn tại trong cửa sổ PowerShell hiện tại. Không gửi khóa API vào chat hoặc đưa vào file báo cáo.

Để kiểm tra biến đã được đặt mà không in khóa ra màn hình:

if ($env:LLM_MODEL) { "LLM_MODEL đã được đặt" } else { "Thiếu LLM_MODEL" }
if ($env:LLM_API_KEY) { "LLM_API_KEY đã được đặt" } else { "Thiếu LLM_API_KEY" }

- LLM_API_BASE: địa chỉ dịch vụ LLM.
- LLM_MODEL: tên model mà dịch vụ đó cung cấp.
- LLM_API_KEY: khóa để xác thực với nhà cung cấp LLM. Đây không phải token crAPI.

## 6. Yêu cầu LLM đề xuất một API

python api_project.py recommend --project crAPI --goal "Kiểm tra một luồng API hợp lệ của crAPI"

Lệnh gửi thông tin cần thiết đến LLM để chọn một operation có thể dùng tiếp theo. Sau đó chương trình tạo preview request và lưu báo cáo ở:

crAPI\build\llm-next-request-recommendation.json

recommend không gửi request đến crAPI. Hãy mở báo cáo và xem operation, đầu vào và preview trước khi chuyển sang chạy thật.

## 7. Chạy vòng LLM ở chế độ preview

python api_project.py llm-loop `
  --project crAPI `
  --goal "Kiểm tra một luồng API hợp lệ của crAPI" `
  --max-steps 5

Mặc định lệnh này chỉ preview bước đầu tiên. --max-steps 5 đặt giới hạn trên cho vòng lặp khi chạy thật; ở chế độ preview chưa có response từ crAPI để LLM phân tích và chọn bước sau.

Báo cáo nằm ở crAPI\build\llm-loop-report.json. Đây là cách xem kế hoạch trước khi gửi request.

## 8. Token xác thực crAPI, nếu API yêu cầu

Token crAPI dùng để gọi một số endpoint được bảo vệ. Nó khác với LLM_API_KEY. Nếu request preview hoặc báo cáo cho biết endpoint cần xác thực, hãy đăng nhập vào crAPI để lấy token theo luồng đăng nhập của ứng dụng, rồi đặt trong PowerShell:

$env:API_AUTHORIZATION = "Bearer <token-crAPI>"

Một số script cũ cũng nhận CRAPI_AUTHORIZATION, nhưng nên dùng API_AUTHORIZATION. Nếu endpoint không yêu cầu đăng nhập thì chưa cần đặt biến này. Không chia sẻ token; nó có thể cấp quyền truy cập vào tài khoản crAPI của bạn.

## 9. Cho LLM chạy request thật và phân tích response

Chỉ chạy lệnh sau sau khi bạn đã xem preview, xác nhận đúng project và chấp nhận các thao tác mà workflow có thể thực hiện:

python api_project.py llm-loop `
  --project crAPI `
  --goal "Kiểm tra một luồng API hợp lệ của crAPI" `
  --execute `
  --max-steps 3 `
  --delay 1

--execute bật gửi request tới URL trong crAPI\project.json. Sau mỗi response, pipeline phân loại status và metadata, cập nhật state cục bộ rồi hỏi LLM nên làm gì tiếp. --max-steps 3 giới hạn số bước; --delay 1 chờ một giây giữa các request.

Báo cáo nằm ở crAPI\build\llm-loop-report.json; state dùng cho lượt chạy được lưu riêng ở crAPI\build\llm-runtime-state.json. Đọc state trước khi dùng lại vì có thể chứa ID lấy từ response.

Không thêm --allow-writes trong lần đầu. Tùy chọn đó cho phép loop chạy operation có thể tạo, sửa hoặc xóa dữ liệu. Chỉ thêm khi bạn đã xem trước operation và chủ động muốn cho phép thao tác đó.

## Các lệnh khác trong pipeline

### Chạy workflow có sẵn

python api_project.py run `
  --project crAPI `
  --workflow examples\crAPI\workflows\workflow-example.json

Mặc định lệnh này chỉ preview workflow.

Muốn gửi workflow thật:

python api_project.py run `
  --project crAPI `
  --workflow examples\crAPI\workflows\workflow-example.json `
  --execute `
  --state-output crAPI\build\runtime-state.json

--state-output lưu các giá trị được trích từ response, thường là ID để dùng ở bước sau. Request có thể thay đổi dữ liệu crAPI, tùy workflow.

### Dùng LLM tạo input cho một workflow cụ thể

python api_project.py llm `
  --project crAPI `
  --workflow examples\crAPI\workflows\workflow-example.json `
  --goal "Tạo dữ liệu thử nghiệm hợp lệ"

Mặc định lệnh preview. Thêm --execute để gửi workflow đã chỉ định tới crAPI. Lệnh này khác llm-loop: nó đi theo workflow được chọn, còn llm-loop để LLM đề xuất operation từng bước dựa trên dependency graph và kết quả trước đó.

### Tạo kế hoạch khám phá từ artifact đã dựng

python api_project.py plan --project crAPI

Lệnh tạo crAPI\build\auto-exploration-plan.json. Nó chỉ lập kế hoạch, không gửi request.

## Nếu sau này thêm website khác

Tạo project riêng, trỏ tới OpenAPI và HAR của website đó:

python api_project.py init `
  --name shop-api `
  --base-url "https://api.example.com" `
  --openapi "C:\data\shop-openapi.json" `
  --har "C:\data\shop.har"

Có thể lặp --har nếu có nhiều file HAR. Sau đó dựng artifact và tạo preview:

python api_project.py auto --project projects\shop-api

File của website mới được lưu trong projects\shop-api\, tách khỏi crAPI\.

Chuỗi nên dùng cho crAPI lúc này: cd → kiểm tra HTTP → build hoặc auto → cấu hình LLM → recommend → xem preview → llm-loop preview → khi đã rà soát xong mới dùng --execute.