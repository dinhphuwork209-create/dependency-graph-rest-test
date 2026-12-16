# OpenAPI/HAR preparation

- OpenAPI 3.0.1: 40 paths, 44 operations.
- Inventory: 48 routes/operations, including 4 HAR-only routes absent from OpenAPI.
- Selected API server: `http://localhost:8888`.
- HAR API entries: 80; matched to 19 OpenAPI operations (68 requests); HAR-only: 12 requests on 4 routes.
- Filtered likely frontend/static traffic: 35 requests across 13 routes; see `filtered-har-routes.csv`.
- Only names, counts, and status codes are exported; request values, cookies, credentials, and tokens are omitted.
- Read-only preparation: no HTTP calls, replay, or fuzzing.

## HAR routes absent from OpenAPI


- `GET /chatbot/genai/state` — 2 request(s)
- `POST /chatbot/genai/reset` — 1 request(s)
- `POST /identity/api/auth/verify` — 7 request(s)
- `POST /identity/api/v2/user/change-phone-number` — 2 request(s)

Files: `endpoint-inventory.csv` (all OpenAPI operations plus likely API HAR-only routes), `unmapped-har-routes.csv` (unmapped API routes), `filtered-har-routes.csv` (excluded likely frontend/static routes).
