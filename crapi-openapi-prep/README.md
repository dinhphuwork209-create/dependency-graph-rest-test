# API Security Test Workbench

Workbench kiểm thử API dựa trên OpenAPI/HAR, dependency graph và các probe bảo mật được khai báo tường minh. Mục tiêu hiện tại là luyện kiểm thử trên crAPI chạy cục bộ bằng Docker và các lab OWASP PortSwigger Web Security Academy.

## Công cụ làm gì

1. Đọc OpenAPI/HAR và dựng inventory, API model, dependency graph, request plan.
2. Preview hoặc thực thi các request có input đã biết, rồi lưu kết quả và dependency state cục bộ.
3. Khám phá input từ OpenAPI rồi fuzz endpoint/parameter được Request Agent chọn bằng wordlist SQLi, NoSQLi hoặc command injection; suite JSON vẫn được hỗ trợ cho ca đã cấu hình thủ công.
4. Tùy chọn dùng Request Agent để chọn endpoint/input từ OpenAPI và Response Agent để phân tích metadata kết quả.
5. Ghi report đã loại request body, response body, token, cookie và giá trị payload.

LLM không được gửi HTTP request, tạo payload mới hoặc bỏ qua guardrail Python. Khi chạy suite injection, Python giữ quyền quyết định host, method, path, probe ID, số request và việc có cho phép ca có khả năng ghi dữ liệu hay không.

## Thành phần chính

| Thành phần | Vai trò |
|---|---|
| `api_project.py` | CLI chính để build project, chạy workflow, preview và multi-agent API loop. |
| `pipeline/build_api_model.py`, `build_dependency_graph.py` | Chuyển OpenAPI/HAR thành API model và dependency graph. |
| `pipeline/request_runner.py` | Thực thi request bounded; hỗ trợ JSON và multipart, kiểm tra host, không theo redirect, không ghi body/token vào report. |
| `pipeline/api_pipeline/explorer/llm_planner.py` | Chọn operation có input/dependency phù hợp cho API exploration loop. |
| `pipeline/api_pipeline/explorer/agents.py` | Ba vai trò agent cho request thường: Request, Response, Audit. |
| `pipeline/api_pipeline/explorer/security_agents.py` | Prompt và JSON contract riêng cho kiểm thử injection. |
| `pipeline/security_probe.py` | Chạy suite injection baseline/probe, so sánh response và xuất report JSON. |
| `examples/security-suites/` | Cấu hình endpoint/request theo target; payload được tham chiếu từ catalogue dùng chung. |
| `examples/security-suites/injection-payload-catalog.json` | Catalogue payload/probe có gắn nguồn, dùng chung cho SQLi, NoSQLi và OS command injection. |
| `crAPI/inputs/`, `crAPI/project.json` | OpenAPI, HAR và cấu hình target local crAPI. |
| `crAPI/build/` | Artifact/report được tạo từ project; không đưa token/cookie vào đây. |

## Chuẩn bị crAPI

Khởi động crAPI bằng Docker theo hướng dẫn của dự án crAPI, xác nhận API đang nghe tại URL trong `crAPI/project.json` (mặc định `http://localhost:8888`), rồi build model:

```sh
python api_project.py build --project crAPI
```

Build chỉ đọc OpenAPI/HAR, không gửi request tới API.

## Ba agent

Mỗi agent có API base, endpoint path, model và API key riêng trong `crAPI/build/multi-agent-config.json`. Lệnh `multi-agent` sẽ hỏi thông tin chưa được cấu hình; key lưu cục bộ với quyền owner-only trên POSIX. Không chia sẻ file config hoặc key.

```sh
python api_project.py multi-agent \
  --project crAPI \
  --goal "Explore a bounded read-only API flow" \
  --max-steps 3 --delay 1
```

Đổi key từng agent bằng `--change-api-key request` hoặc `response`. Đổi endpoint/model bằng `--reconfigure-agent <role>`. API Authorization cho crAPI không được lưu trong config.

### Vai trò agent khi kiểm thử injection

`pipeline/security_probe.py --openapi ... --agents-config ...` đọc OpenAPI, tạo candidate từ path/query/body parameter và gửi metadata candidate cho Request Agent. Không cần suite JSON ở luồng này. Agent chỉ chọn endpoint/parameter trong danh sách Python dựng từ OpenAPI; Python dựng baseline, nạp wordlist, kiểm tra giới hạn và gửi request. Endpoint login/auth và các route khác đều được xét dựa trên input trong spec.

- **Request Agent:** chỉ chạy một lần để tìm và xếp hạng endpoint/parameter trong candidate list được sinh từ OpenAPI. Agent trả `test`/`skip`, `priority` (`high`/`medium`/`low`) và lý do; không gửi request, không chọn payload, không được tạo endpoint/parameter mới. Python chạy theo wordlist đã chọn. Có thể tắt triage ở legacy `--suite` mode bằng `--no-triage`; OpenAPI mode cần Request Agent để chọn input.
- **Response Agent:** phân biệt lỗi SQL cụ thể, lỗi HTTP chung, lỗi validation 400/422, differential giữa baseline/true/false (xét `baseline_stable`), marker phản chiếu, cặp timing control/probe có lặp lại và trạng thái đối chiếu DNS canary. Nó có thể gợi ý cách diễn giải hoặc bước xác minh tiếp theo; runner không dùng gợi ý đó để chọn probe hay gửi request.
- Các giới hạn host, số request, trạng thái thay đổi và loại probe được kiểm tra trực tiếp trong Python; không cần Audit Agent cho security probe.

Agent chỉ thấy method/path đã cấu hình, probe ID/kind và metadata như status, thời gian, response size/hash, cờ lỗi SQL, marker, thống kê timing (`timing_*`) và trạng thái OAST (`oast_protocol`/`oast_confirmed`). Payload thực tế, response body, API key, bearer token và session cookie không được gửi cho LLM.

## Injection testing

Tham khảo cách PortSwigger dùng baseline, syntax probe, cặp điều kiện true/false, kiểm tra delay có đối chứng và OOB DNS canary; tham khảo cách sqlmap chia kỹ thuật phát hiện theo error-based, boolean-based, time-based và OOB DNS. Workbench hiện triển khai **syntax/error signal, boolean differential, NoSQL operator differential, reflected `echo` marker, bounded time-based paired checks và DNS-only OOB canary correlation**. Đây không phải wrapper cho sqlmap và hiện không làm UNION, stacked query, data extraction, HTTP/SMB callback hay database fingerprinting.

### Cơ chế phát hiện và xác nhận

Mỗi case gửi một baseline rồi các probe đã định nghĩa. Report có HTTP status, thời gian, kích thước/hash response, cờ phát hiện dấu lỗi DB, marker có xuất hiện hay không, thống kê timing (khi dùng `time_based`), trạng thái DNS canary (khi dùng `oob_dns`) và danh sách `confirmed_findings`.

- `confirmed_boolean_oracle`: cặp true/false khớp baseline ở nhánh true và khác biệt ở nhánh false.
- `confirmed_database_error`: baseline không có dấu lỗi DB nhưng syntax probe xuất hiện dấu lỗi DB đặc thù.
- `confirmed_time_based_injection`: chạy lặp cặp control/probe (`--confirmations` từ 3 đến 5, `delay_seconds` từ 0.5 đến 3s, `--timeout` phải lớn hơn `delay_seconds`) và đa số cặp đạt ngưỡng trễ (`max(800ms, delay_seconds * 700ms)`).
- `confirmed_oob_dns_callback`: probe `oob_dns` chỉ gửi nonce ngẫu nhiên `<token>.<oast-domain>` (không mã hóa dữ liệu mục tiêu). Report ban đầu ghi `oast_confirmation_pending`; chỉ chuyển sang xác nhận sau khi đối chiếu exact DNS canary bằng `--correlate-report` và `--oast-events`.
- Các tín hiệu còn lại (`candidate_command_output_marker`, `candidate_response_differential`) là ứng viên cần kiểm tra thủ công. HTML động, timestamp, validation khác nhau, WAF và serializer có thể gây false positive/negative.

Suite JSON mô tả `method`, `path`, headers, body/query, vị trí `inject` (`body.<field>`, `query.<field>` hoặc `cookie.<name>`), baseline và `state_changing`. Danh sách `probe_ids` tham chiếu tới `injection-payload-catalog.json`, nơi mỗi probe có lớp, kỹ thuật, ngữ cảnh áp dụng và nguồn tham khảo. Catalogue hiện gom các nhóm syntax/error, boolean differential, operator differential, marker phản hồi, time-based và DNS canary. Các suite chọn probe theo endpoint/context; không áp toàn bộ payload lên mọi field vì khác DB, cú pháp, kiểu dữ liệu và vị trí ghép query. Runner tự nạp catalogue và kiểm tra ID. Payload không nằm trong report. Header bí mật tham chiếu qua biến môi trường theo dạng `${ENV:NAME}`.

#### Fuzz bằng ba wordlist TXT

Để Request Agent chọn endpoint và parameter trực tiếp từ OpenAPI, chỉ định OpenAPI file, target URL, đúng hostname allowlist, wordlist category và agent config. Candidate list chỉ gồm path/query parameter và scalar property trong JSON/form request body; header chỉ dùng để dựng request baseline, không được chọn làm vị trí inject. Request body baseline được dựng từ schema; giá trị ví dụ/default tùy ý trong spec không được gửi. OpenAPI mode yêu cầu agent config, nhưng dry-run không gửi HTTP request.

```sh
python pipeline/security_probe.py \
  --openapi crAPI/inputs/crapi-openapi-spec.json \
  --base-url http://localhost:8888 --allow-host localhost \
  --wordlist-fuzz --wordlist sqli \
  --agents-config crAPI/build/multi-agent-config.json \
  --wordlist-limit 10 --max-requests 25
```

Thêm `--execute` để gửi request. Các method khác GET bị bỏ khỏi candidate list trừ khi thêm `--allow-state-change`; khi bật cờ đó, chỉ chạy trên dữ liệu lab có thể khôi phục. `--discovery-candidate-limit` giới hạn số endpoint/input metadata gửi cho Request Agent; nếu spec vượt giới hạn, thu hẹp file OpenAPI theo khu vực API cần kiểm tra. Request Agent xếp hạng high/medium/low; `--discovery-priority high` chỉ fuzz hạng high, `medium` chạy high+medium (mặc định), và `low` chạy mọi candidate được đánh dấu test. Báo cáo giữ toàn bộ quyết định và số candidate bị loại bởi ngưỡng. Thêm `--wordlist-all` để Request Agent chọn endpoint/input một lần, rồi Python chạy toàn bộ wordlist theo batch; `--wordlist-limit` đặt số payload mỗi batch và `--max-requests` giới hạn request của từng batch. Chế độ này lưu tiến độ sau mỗi batch và không dừng vì thiếu tín hiệu; runner vẫn dừng khi nhận 429, lỗi xác thực liên tiếp hoặc circuit breaker.

Nếu OpenAPI khai báo HTTP Bearer security, runner lấy header `Authorization` từ biến môi trường `API_AUTHORIZATION`; token không được đưa vào prompt hay report. Các scheme API-key/OAuth chưa được tự cấu hình trong OpenAPI mode.

Legacy mode vẫn nhận `--suite --wordlist-fuzz`; ở chế độ đó suite cung cấp method/path/headers/body và vị trí inject, còn wordlist được suy ra từ class/id hoặc trường `wordlist`.

Mặc định lấy 10 mục mỗi case; `--wordlist-offset` và `--wordlist-limit` cho phép chạy từng batch. Dùng `--wordlist-all` để chạy hết danh sách từ đầu mà không cần tự tăng offset. Nếu bị ngắt do xác thực, rate limit hoặc Ctrl-C, dùng `--resume-report <report.json>` cùng các tùy chọn OpenAPI/wordlist cũ để tiếp tục từ payload đã thử gần nhất; Request Agent không bị gọi lại. Sau khi xác nhận token còn hợp lệ, `--continue-on-auth-errors` cho phép tiếp tục qua response 401/403 do payload; 429 và circuit breaker vẫn dừng. Mỗi giá trị được URL-decode một lần trước khi HTTP client encode theo vị trí inject, để `%3B` trở thành dấu `;` ở phía server. Giới hạn request theo từng batch do `--max-requests` (tối đa 50) và `--max-requests-per-case` kiểm soát. Wordlist command injection hiện rỗng cho tới khi được điền; chạy case thuộc lớp đó sẽ báo lỗi và dừng trước khi gửi request.

Trong OpenAPI mode, Request Agent chọn endpoint/input một lần trước khi validate request budget. Khi fuzz wordlist, Request/Response Agent không được gọi cho từng payload; Python lần lượt chạy payload và kiểm tra response. Sau khi toàn bộ wordlist hoàn tất, Response Agent nhận một bản tóm tắt metadata cho các candidate và ghi assessment vào `response_agent_review`; nếu run chưa hoàn tất thì chưa có review. Trong legacy mode, `--no-triage` tắt bước chọn case.

```sh
python pipeline/security_probe.py \
  --suite examples/security-suites/crapi-injection.json \
  --wordlist-fuzz --wordlist-limit 10 --max-requests 25 \
  --allow-host localhost
```

Thêm `--execute` để gửi request. Kiểm tra host, suite, baseline, vị trí inject và request budget trước khi chạy; một số dòng wordlist có thể tác động dữ liệu hoặc làm chậm endpoint.

### crAPI: SQLi và NoSQLi

OpenAPI trong workspace mô tả hai endpoint phù hợp với challenge crAPI:

- NoSQLi: `POST /community/api/v2/coupon/validate-coupon`, field `coupon_code`.
- SQLi: `POST /workshop/api/shop/apply_coupon`, field `coupon_code`.

Suite nằm tại `examples/security-suites/crapi-injection.json`. NoSQL case thử object operator trên giá trị coupon. Vì OpenAPI khai báo field này là string, server có thể từ chối object ở serializer trước khi tới query; khi đó kết quả chỉ cho biết payload shape đó không đi qua, không chứng minh endpoint không có NoSQLi.

SQLi case so baseline coupon không tồn tại với dấu nháy đơn/đôi. Endpoint apply coupon có khả năng ghi credit hoặc trạng thái coupon, nên case được đánh dấu `state_changing` và bị bỏ qua trừ khi bật `--allow-state-change`. Suite đặt amount 0 và dùng mã không tồn tại để giảm side effect; hãy dùng dữ liệu lab có thể reset.

```sh
export API_AUTHORIZATION='Bearer <token-crAPI>'
python pipeline/security_probe.py \
  --suite examples/security-suites/crapi-injection.json \
  --allow-host localhost --execute --allow-state-change \
  --delay 1 --output crAPI/build/crapi-injection-report.json
```

Để chạy với ba agent đã cấu hình, thêm:

```sh
  --agents-config crAPI/build/multi-agent-config.json
```

### PortSwigger Academy: SQLi và NoSQLi

Mỗi lab cấp một hostname động và có thể cần session cookie. Mở lab trong Burp, lấy hostname chính xác và session cookie của lab hiện hành; thay URL placeholder trong suite hoặc truyền `--base-url`. Cookie chỉ đọc từ environment, không ghi vào suite/report.

```sh
export PORTSWIGGER_COOKIE='session=<active-lab-session>'
python pipeline/security_probe.py \
  --suite examples/security-suites/portswigger-sqli-detection.json \
  --base-url 'https://<active-lab-host>.web-security-academy.net' \
  --allow-host '<active-lab-host>.web-security-academy.net' \
  --execute --delay 1 --output /tmp/portswigger-sqli-report.json
```

Đổi suite sang `portswigger-nosql-detection.json` để chạy syntax/boolean probes cho category filter. Các suite lấy cảm hứng từ [lab NoSQL detection của PortSwigger](https://portswigger.net/web-security/nosql-injection/lab-nosql-injection-detection); nếu request history của lab cho path/query khác, sửa suite theo request đó.

### PortSwigger Academy: command injection

Suite `portswigger-command-injection-detection.json` dùng separator và `echo` một marker ngẫu nhiên, không chạy lệnh đọc file, sửa file, gọi mạng hay tạo delay. Đây là kiểm tra **in-band**: marker chỉ được thấy nếu ứng dụng phản chiếu stdout. Không thấy marker không loại trừ blind command injection.

```sh
python pipeline/security_probe.py \
  --suite examples/security-suites/portswigger-command-injection-detection.json \
  --base-url 'https://<active-lab-host>.web-security-academy.net' \
  --allow-host '<active-lab-host>.web-security-academy.net' \
  --execute --delay 1 --output /tmp/portswigger-command-injection-report.json
```

Suite mẫu dùng request kiểu stock-check phổ biến. Hãy đối chiếu method/path/tên field với request của lab đang chạy trước khi thực thi. Command injection không có endpoint trong API model crAPI hiện tại; chỉ thêm case crAPI nếu phiên bản container của bạn thực sự có challenge/endpoint đó.

### Blind injection: time-based và OOB DNS canary

Các suite mẫu cho blind detection gồm `portswigger-sqli-time-based.json`, `portswigger-command-injection-time-based.json` và `portswigger-command-injection-oob-dns.json`:

- **Time-based:** truyền `--confirmations` (3–5, mặc định 3) và giữ `--timeout` lớn hơn `delay_seconds` (0.5–3s). Mỗi probe `time_based` tốn `2 * confirmations` request (cặp control và probe xen kẽ).
- **OOB DNS canary:** truyền `--oast-domain <collaborator-domain>` khi chạy suite, sau đó đối chiếu offline bằng `--correlate-report <report.json> --oast-events <events.json>`. File events là mảng JSON có `protocol: "DNS"` và `hostname`; chỉ token ngẫu nhiên khớp chính xác mới được xác nhận và dữ liệu thô của event không được lưu vào report.

### Guardrail của probe runner

- Không gửi gì nếu thiếu `--execute` (chế độ dry-run vẫn validate suite, host, placeholder, timing bound và in số request ước tính); mọi hostname cần khai báo chính xác bằng `--allow-host`.
- Hard limit 50 request/suite; timeout tối đa 60 giây; delay giữa request tối đa 30 giây; `delay_seconds` của `time_based` tối đa 3 giây và `--confirmations` trong khoảng 3–5. Redirect không được theo.
- Chốt chống lặp và nhiễu: `--baseline-samples 2` (ổn định baseline; nếu response động thì boolean differential chỉ ở mức `candidate_*`), `--max-requests-per-case`, deduplication khóa cứng `(case_id, inject, probe_id)`, `--max-stagnant-steps` (dừng sớm khi liên tục `no_signal`), tự dừng case khi gặp `429` hoặc `401`/`403` liên tiếp, và `--max-consecutive-errors` (circuit breaker toàn cục khi lỗi kết nối/timeout liên tiếp).
- Report bổ sung `triage_summary`, `stop_reason`, `baseline_stable`, `inconclusive_reasons` và `not_tested_classes` để tránh đánh đồng giữa “bị chặn/chưa test” và “không có lỗ hổng”.
- `cookie.<name>` chỉ nhận giá trị chuỗi an toàn (từ chối `\r`, `\n`, `;`); placeholder `{{OAST_HOST}}` và `{{DELAY_SECONDS}}` chỉ hợp lệ với đúng loại probe tương ứng.
- POST/PUT/PATCH/DELETE mặc định bị xem là có thể thay đổi state. Suite phải đánh dấu `state_changing: false` một cách tường minh cho POST chỉ đọc; các ca có state change cần `--allow-state-change`.
- Không lưu body, payload, Authorization/Cookie headers, bearer token, dữ liệu OAST thô hoặc key agent vào report.
- `--agents-config` bật lời gọi đến ba nhà cung cấp LLM. Khi bỏ tùy chọn này, suite chạy probe tĩnh theo thứ tự khai báo.
- Chỉ chạy trên crAPI local hoặc lab bạn đang được phép kiểm thử. Không dùng suite trên website bên thứ ba.

## API exploration loop

Lệnh `auto` dựng artifact và preview candidate; mặc định không gửi request:

```sh
python api_project.py auto --project crAPI
```

Workflow cụ thể có thể chạy bằng `run`; thao tác ghi cần `--allow-writes`:

```sh
python api_project.py run \
  --project crAPI \
  --workflow examples/crAPI/workflows/workflow-example.json
```

Lệnh `multi-agent` thực thi từng request qua runner, nhận response metadata, cho Response Agent phản hồi Request Agent ở bước kế tiếp, và để Audit Agent rà trước/sau. Khi upload profile video, dùng `--upload-file <video>` cùng `--execute --allow-writes`; loop chỉ cho phép operation upload/convert video đã định trước. Report upload được lưu trong `crAPI/build/multi-agent-security-report.md` và JSON tương ứng.

## Artifact và report

- API model: `crAPI/build/api-model.json`
- Dependency graph: `crAPI/build/dependency-graph-enriched.json`
- Request plan: `crAPI/build/request-plan.json`
- Injection report: đường dẫn truyền vào `--output`
- Multi-agent API report: `crAPI/build/multi-agent-report.json`
- Upload security report: `crAPI/build/multi-agent-security-report.md` và `.json`

Report probe ghi target, suite/case, request count, status/timing/size/hash, detector signal và agent review. Nó không lưu raw HTTP exchange. Giữ mọi runtime state và API/LLM credential ở máy local; không commit session cookie hoặc token.

### Trạng thái phiên làm việc gần nhất

- Đã triển khai chọn endpoint/input đầu phiên trong Request Agent và phân tích metadata bằng Response Agent ở legacy mode. Với OpenAPI wordlist mode, chỉ Request Agent được gọi một lần để chọn candidate; Python chọn wordlist và thực thi theo giới hạn đã đặt.
- Catalogue đã được mở rộng bằng các nhóm probe tương thích với nhiều ngữ cảnh, có tham khảo [PortSwigger SQLi](https://portswigger.net/web-security/sql-injection), [SQLi cheat sheet](https://portswigger.net/web-security/sql-injection/cheat-sheet), [PortSwigger NoSQLi](https://portswigger.net/web-security/nosql-injection), [PortSwigger command injection](https://portswigger.net/web-security/os-command-injection), [OWASP WSTG SQLi](https://wstg.owasp.org/stable/4-Web_Application_Security_Testing/07-Input_Validation_Testing/05-Testing_for_SQL_Injection/), [OWASP WSTG NoSQLi](https://wstg.owasp.org/latest/11-Injection/02-NoSQL_Injection/), [OWASP WSTG command injection](https://wstg.owasp.org/latest/11-Injection/06-Command_Injection/) và bộ sưu tập [OWASP Hunting SQLi](https://hunting.owasp.org/payloads/sql-injection/), [NoSQLi](https://hunting.owasp.org/payloads/nosql-injection/), [command injection](https://hunting.owasp.org/payloads/command-injection/). Danh sách được tuyển chọn theo phạm vi detection hiện tại; không bao gồm payload đọc/trích xuất dữ liệu, sửa dữ liệu, stacked query hay callback mang dữ liệu.
- Các operator NoSQL như `$gt` và `$exists` có thể làm query trả thêm bản ghi; chỉ dùng trên dữ liệu lab có thể bỏ/reset. Đối với mọi probe, ưu tiên so status, kích thước/hash và timing metadata; runner không lưu response body.
- Các suite target-specific tham chiếu probe ID từ catalogue để không nhân bản payload. Tổng request dự tính tăng theo số probe được chọn; ví dụ crAPI cần tối đa 13 request khi dùng `--baseline-samples 2 --allow-state-change`, còn suite command injection time-based có 13 request mặc định với 3 confirmations. Chạy dry-run trước khi thêm probe ID vào suite lớn hơn.
- Catalogue rộng hơn không tự làm kết luận chính xác nếu baseline không đúng, field bị chặn ở validation hoặc payload không khớp cú pháp backend. HTTP 400/422 cần được ghi là inconclusive/validation-blocked, không phải “không có lỗ hổng”.
- Trước lần mở rộng catalogue này, offline suite có 12 unit test và 7 suite mẫu đã qua dry-run validation theo kết quả được ghi nhận trong phiên làm việc. Các thay đổi catalogue/suite hiện tại chưa được dry-run hoặc chạy lại unit test.

Để tránh shell tách tham số thành lệnh riêng khi copy, có thể chạy lệnh crAPI trên một dòng:

```sh
python3 pipeline/security_probe.py --suite examples/security-suites/crapi-injection.json --allow-host localhost --execute --allow-state-change --agents-config crAPI/build/multi-agent-config.json --baseline-samples 2 --max-requests-per-case 8 --max-stagnant-steps 2 --max-consecutive-errors 2 --delay 1 --output crAPI/build/crapi-injection-report.json
```

Nếu viết lệnh nhiều dòng trong shell, dấu `\` phải là ký tự cuối cùng của dòng để nối dòng tiếp theo vào cùng một lệnh. Khi thiếu dấu này, shell vẫn chạy phần lệnh trước đó; các tham số ở dòng sau sẽ thành lệnh riêng.

## Giới hạn hiện tại và bước phát triển tiếp

- Suite là request-based, không tự crawl mọi field trong OpenAPI. Muốn mở rộng endpoint, thêm case JSON có baseline/probes rõ ràng.
- Detector hiện dựa trên DB error pattern, response differential, cặp timing có lặp và đối chiếu DNS canary; chưa có response normalization nâng cao như Burp/sqlmap hay tự lặp baseline cho boolean oracle.
- Chưa hỗ trợ tự poll API Collaborator trực tiếp, multipart injection suite, UNION, stacked query, HTTP/SMB callback hay trích xuất dữ liệu.
- Chạy unit test offline cho probe runner bằng `python3 -m unittest discover -s pipeline/tests -v`.
- LLM agent hỗ trợ chọn/đánh giá probe nhưng không thay thế detector quyết định; mọi kết luận cần xem bằng chứng và tái hiện trong lab.
- `crAPI/build/` được sinh từ OpenAPI/HAR của phiên bản hiện tại; endpoint challenge có thể khác theo tag/image Docker.
