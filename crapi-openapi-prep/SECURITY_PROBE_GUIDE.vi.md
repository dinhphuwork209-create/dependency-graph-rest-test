# Hướng dẫn `security_probe.py`

Tài liệu này mô tả CLI của `pipeline/security_probe.py`, các chế độ chạy, ngân sách request và cách đọc tín hiệu xác nhận. Chạy lệnh từ thư mục `crapi-openapi-prep`.

## Cài đặt lệnh cơ bản

```bash
python3 -B pipeline/security_probe.py --help
```

`-B` ngăn Python dùng bytecode cache cũ. Hãy chạy `--help` sau khi cập nhật tool để xem đúng danh sách option trong checkout hiện tại.

## Các chế độ

| Chế độ | Tham số chính | Mục đích |
|---|---|---|
| Suite có sẵn | `--suite FILE` | Chạy các case và probe được khai báo trong JSON suite. Dùng cho kiểm tra xác nhận một endpoint cụ thể. |
| Candidate từ OpenAPI | `--openapi FILE --wordlist-fuzz --wordlist CLASS` | Request Agent chọn endpoint/parameter; runner fuzz giá trị từ file wordlist tương ứng. |
| Cả wordlist | Thêm `--wordlist-all` | Chạy hết file TXT theo các batch nhỏ, lưu tiến độ để tiếp tục nếu bị gián đoạn. |
| Tiếp tục | Thêm `--resume-report REPORT` cùng `--wordlist-all` | Tiếp tục từ offset lưu trong report, không gọi Request Agent lại. |
| Tương quan OAST | `--correlate-report REPORT --oast-events FILE` | Đối chiếu sự kiện DNS của Collaborator với token trong report; không gửi probe mới. |

`--suite` và `--openapi` là hai chế độ loại trừ nhau. `--wordlist` chỉ dùng với OpenAPI discovery. Suite cần một `probe_catalog` hợp lệ nếu case khai báo `probe_ids`.

## Tất cả option

### Input và discovery

| Option | Tham số/giá trị | Ý nghĩa |
|---|---|---|
| `--suite` | Đường dẫn JSON | Chọn suite có sẵn. |
| `--openapi` | Đường dẫn OpenAPI 3.x | Sinh candidate từ path/query/body parameters. Cần `--base-url`, `--allow-host`, `--wordlist-fuzz`, `--wordlist` và `--agents-config`. |
| `--wordlist` | `sqli`, `nosqli`, `command-injection` | Chọn file TXT tương ứng. Tên file mặc định lần lượt là `sqli-wordlist.txt`, `nosqli-wordlist.txt`, `command-injection-wordlist.txt`. |
| `--sqli-technique` | Kỹ thuật SQLi (bảng bên dưới) | Bắt buộc khi chọn `--wordlist sqli`; phân loại và chỉ fuzz các dòng thuộc kỹ thuật đã chọn. Có thể chạy mỗi kỹ thuật thành một lượt riêng. |
| `--wordlist-fuzz` | Không nhận giá trị | Bật fuzz từ TXT. Với OpenAPI, option này là bắt buộc. |
| `--wordlist-dir` | Thư mục | Thư mục chứa các file TXT; mặc định `examples/security-suites`. |
| `--wordlist-limit` | Số nguyên 1–50; mặc định 10 | Số payload tối đa mỗi case trong một batch. |
| `--wordlist-offset` | Số nguyên không âm; mặc định 0 | Vị trí bắt đầu trong file TXT ở chế độ batch thường. Không dùng cùng `--wordlist-all`. |
| `--wordlist-all` | Không nhận giá trị | Lặp qua toàn bộ file TXT theo batch; Request Agent chọn endpoint/parameter một lần. |
| `--resume-report` | Đường dẫn report | Tiếp tục một lần chạy `--wordlist-all` chưa hoàn tất. Cần cả `--openapi` và `--wordlist-all`. |
| `--continue-on-auth-errors` | Không nhận giá trị | Trong `--wordlist-all`, tiếp tục sau response payload 401/403. 429 và lỗi kết nối vẫn có thể dừng run. |
| `--discovery-candidate-limit` | Số nguyên 1–500; mặc định 150 | Giới hạn số candidate gửi cho Request Agent. |
| `--discovery-priority` | `high`, `medium`, `low`; mặc định `medium` | Ngưỡng ưu tiên được fuzz: high chỉ high; medium high+medium; low mọi candidate được chọn test. |
| `--only-case` | Case ID; có thể lặp | Chỉ chạy case ID đó trong OpenAPI mode. Hữu ích để kiểm tra một endpoint đã được chọn. |

Các giá trị của `--sqli-technique`:

| Giá trị | Cách phân loại trong wordlist | Detector / giới hạn xác nhận |
|---|---|---|
| `boolean` | Điều kiện AND/OR/XOR có phép so sánh | Chỉ xác nhận oracle khi có cặp true/false tương ứng và phản hồi true khớp baseline sau chuẩn hóa; từng payload riêng lẻ chỉ là candidate. |
| `union` | Có từ khóa UNION | Xác nhận khi marker delimiter duy nhất từ payload xuất hiện trong response sau khi loại phần input bị phản chiếu; các payload UNION khác chỉ cho tín hiệu candidate. Không trích xuất dữ liệu. |
| `error` | Dòng còn lại thuộc SQLi nhưng không khớp nhóm khác | `confirmed_database_error` chỉ khi baseline không có lỗi DB và payload tạo thông báo lỗi DB đã nhận diện. |
| `conditional-error` | Mẫu CASE/IF/DECODE kết hợp hàm hoặc lỗi DB | Theo dõi riêng; lỗi DB đặc trưng có thể xác nhận SQL error, còn tính chất conditional cần đối chiếu điều kiện true/false và không được kết luận chỉ từ một lỗi. |
| `time` | SLEEP, WAITFOR, BENCHMARK, `PG_SLEEP`, `[SLEEPTIME]` và biến thể | Thay `[SLEEPTIME]` bằng 2 giây; detector chạy các cặp baseline/probe lặp lại. |
| `oob` | Dấu hiệu hàm DNS/file/network hoặc token OAST | Dùng `--oast-domain`; thay `[RANDSTR]` bằng hostname canary. Chỉ callback DNS khớp token mới là confirmed; cần correlation với event log. |
| `stacked` | Dấu `;` nối với dạng lệnh SQL | Đây là hình thức thực thi, không phải oracle riêng. Chỉ báo candidate trừ khi có detector độc lập như lỗi, delay hoặc callback xác nhận. |
| `syntax` | Dấu quote/comment/syntax còn lại | Phát hiện lỗi cú pháp DB đặc trưng; response khác biệt đơn thuần vẫn là candidate. |
| `second-order` | Không lọc được từ một input đơn | Cần suite workflow nhiều bước: lưu giá trị ở một request rồi gọi endpoint khác để kích hoạt. CLI wordlist đơn endpoint sẽ dừng với thông báo cần workflow, không giả vờ đã kiểm tra. |
| `all` | Tất cả 2.475 dòng trong file hiện tại | Chỉ dùng khi chủ động muốn chạy lại toàn wordlist lớn. |

Mỗi lượt SQLi chỉ chọn một kỹ thuật, ví dụ `--sqli-technique boolean`. Có thể chọn endpoint bằng Request Agent như trước; bộ lọc kỹ thuật tác động lên payload sau khi endpoint/parameter đã được chọn. Các placeholder sqlmap phổ biến được giải quyết lúc gửi: `[RANDNUM]`, `[RANDSTR]`, `[SLEEPTIME]`, `[DELIMITER_START]`, `[DELIMITER_STOP]`. Không có placeholder dữ liệu trích xuất nào được lưu vào report.

### Target, agent và report

| Option | Tham số/giá trị | Ý nghĩa |
|---|---|---|
| `--base-url` | URL gốc | Target. Bắt buộc ở OpenAPI mode; suite cũng có thể đặt `base_url` bên trong JSON. |
| `--allow-host` | Hostname chính xác; có thể lặp | Host được phép gửi request. Phải khớp hostname của `--base-url`; không nhập scheme hay path. |
| `--agents-config` | Đường dẫn config | Cấu hình LLM. OpenAPI cần Request Agent để chọn candidate; suite có thể dùng Response Agent để phân tích kết quả. |
| `--no-triage` | Không nhận giá trị | Bỏ Request Agent triage ban đầu trong suite mode. Response Agent vẫn có thể được dùng nếu có config. Không dùng được với OpenAPI discovery. |
| `--output` | Đường dẫn JSON | Nơi ghi report. Nếu bỏ qua, ghi `security-probe-report.json`. |
| `--correlate-report` | Report OAST trước đó | Tạo report tương quan callback; yêu cầu `--oast-events`. |
| `--oast-events` | File JSON array | Log sự kiện Collaborator để dùng cùng `--correlate-report`. |
| `--oast-domain` | Domain Collaborator | Bật probe DNS-only; chỉ probe `oob_dns` được dùng placeholder này. |

### Ngân sách và cách gửi

| Option | Phạm vi/giá trị | Ý nghĩa |
|---|---|---|
| `--execute` | Không nhận giá trị | Cho phép gửi HTTP. Nếu thiếu, tool chỉ validate và ước tính request. |
| `--max-requests` | Số nguyên 1–50; mặc định 25 | Ngân sách request toàn run. |
| `--max-requests-per-case` | Số nguyên 1 đến `--max-requests` | Giới hạn phụ cho mỗi case. |
| `--baseline-samples` | `1` hoặc `2`; mặc định 1 | Số lần gọi baseline. Đặt 2 để kiểm tra độ ổn định trước khi probe. |
| `--confirmations` | Số nguyên 3–5; mặc định 3 | Số cặp control/probe cho time-based detection. Mỗi time probe dùng `2 × confirmations` request. |
| `--timeout` | Giây, 0.1–60; mặc định 8 | Timeout mỗi HTTP request. Phải lớn hơn `delay_seconds` của probe time-based. |
| `--delay` | Giây, 0–30; mặc định 0.5 | Nghỉ giữa request để giảm tải/rate limiting. |
| `--max-stagnant-steps` | Số nguyên 1–10; mặc định 3 | Dừng case sau ngưỡng probe liên tiếp không có tín hiệu trong chế độ có stagnation stop. |
| `--max-consecutive-errors` | Số nguyên 1–10; mặc định 3 | Mở circuit breaker sau số lỗi liên tiếp này. |
| `--allow-state-change` | Không nhận giá trị | Cho phép case được đánh dấu thay đổi trạng thái. Chỉ bật khi đã chủ động chọn case phù hợp trong lab. |
| `-h`, `--help` | Không nhận giá trị | In trợ giúp CLI. |

## Cách tính request

- Một suite case thường dùng `baseline_samples + số probe` request.
- Mỗi probe `time_based` dùng thêm `2 × --confirmations`: một control và một probe cho mỗi cặp.
- Ví dụ: 2 baseline + 2 probe boolean + 1 probe lỗi cú pháp + 3 probe thời gian, mỗi probe thời gian chạy 3 cặp, tổng là `2 + 2 + 1 + (3 × 2 × 3) = 23` request.
- Tổng ngân sách bị giới hạn tối đa 50 request/run. Đặt ngân sách thấp hơn số cần thiết có thể làm case bị dừng giữa chừng/inconclusive.

## Kiểm tra lại lab PortSwigger hiện tại

Suite `examples/security-suites/portswigger-filter-sqli-confirmation.json` hiện chạy baseline, cặp boolean, probe dấu nháy và các time probe PostgreSQL/MySQL/SQL Server. Nếu backend của lab chưa biết, có thể dùng cả ba probe dialect; mỗi probe chỉ tạo delay tối đa 2 giây mỗi lần và chạy theo các cặp control/probe.

### Bước 1: validate, chưa gửi request

```bash
python3 -B pipeline/security_probe.py \
  --suite examples/security-suites/portswigger-filter-sqli-confirmation.json \
  --base-url https://0aa300c304852406813b0c7b002f0073.web-security-academy.net \
  --allow-host 0aa300c304852406813b0c7b002f0073.web-security-academy.net \
  --agents-config crAPI/build/multi-agent-config.json \
  --no-triage \
  --baseline-samples 2 \
  --confirmations 3 \
  --timeout 5 \
  --max-requests 23 --max-requests-per-case 23
```

### Bước 2: chạy các probe

Thêm `--execute` và `--output`:

```bash
python3 -B pipeline/security_probe.py \
  --suite examples/security-suites/portswigger-filter-sqli-confirmation.json \
  --base-url https://0aa300c304852406813b0c7b002f0073.web-security-academy.net \
  --allow-host 0aa300c304852406813b0c7b002f0073.web-security-academy.net \
  --agents-config crAPI/build/multi-agent-config.json \
  --no-triage \
  --baseline-samples 2 \
  --confirmations 3 \
  --timeout 5 \
  --max-requests 23 --max-requests-per-case 23 \
  --execute \
  --output crAPI/build/portswigger-filter-sqli-blind-report.json
```

Nếu biết database, bỏ hai probe dialect còn lại khỏi `probe_ids` trong suite để giảm số request và thời gian. Mỗi probe time-based bị giới hạn ở hai giây, nhưng tổng thời lượng còn phụ thuộc latency và `--delay`.

## Đọc kết quả

- `confirmed_boolean_oracle`: baseline/true/false tạo hành vi phân biệt ổn định sau khi chuẩn hóa phản chiếu input.
- `confirmed_time_based_injection`: các cặp timing lặp lại đạt ngưỡng xác nhận.
- `confirmed_database_error`: probe tạo lỗi DB đặc trưng mà baseline không có.
- `candidate_response_differential`: có khác biệt response nhưng chưa đủ oracle để xác nhận.
- `candidate_boolean_response_differential`, `candidate_union_*`, `candidate_conditional_error`, `candidate_stacked_statement`: tín hiệu chỉ rõ nhóm kỹ thuật; xem là candidate nếu không có confirmation evidence tương ứng.
- `timing_not_confirmed`, `dynamic_baseline_noise`, `request_error`, `max_requests_per_case_reached`: xem là inconclusive; kiểm tra baseline, timeout, dialect và ngân sách.

Report chỉ lưu metadata như status, thời gian, kích thước/hash và detector signals; không lưu response body, payload hay headers.

### Ví dụ chọn một nhóm thay vì fuzz cả SQLi wordlist

Thêm một trong các option sau vào lệnh OpenAPI. Ví dụ boolean:

```bash
--wordlist sqli --sqli-technique boolean
```

Các lượt khác thay `boolean` bằng `union`, `error`, `conditional-error`, `time`, `oob`, `stacked` hoặc `syntax`. Với `oob`, thêm `--oast-domain` và sau khi chạy đối chiếu callback bằng `--correlate-report`/`--oast-events`. `second-order` không phù hợp với chế độ quét từng parameter; cần cấu hình flow nhiều request trước.
