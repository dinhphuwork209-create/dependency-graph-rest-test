# OWASP crAPI — OpenAPI/HAR preparation

- OpenAPI 3.0.1: 40 paths, 44 operations.
- Research inventory: 46 routes/operations, including 2 HAR-only routes absent from OpenAPI.
- Server in spec: `http://localhost:8888`.
- Local HAR API entries: 54; matched to 19 OpenAPI operations (49 requests); HAR-only: 5 requests on 2 routes.
- Only names, counts, and status codes are exported; request values, cookies, credentials, and tokens are omitted.
- Read-only preparation: no HTTP calls, replay, or fuzzing.

## HAR routes absent from OpenAPI


- `POST /identity/api/auth/verify` — 4 request(s)
- `POST /identity/api/v2/user/change-phone-number` — 1 request(s)

Files: `endpoint-inventory.csv` (all OpenAPI operations plus HAR-only routes), `unmapped-har-routes.csv` (HAR-only route details).
