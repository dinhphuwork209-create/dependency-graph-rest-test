# OpenAPI/HAR preparation

- OpenAPI 3.0.1: 40 paths, 44 operations.
- Inventory: 61 routes/operations, including 17 HAR-only routes absent from OpenAPI.
- Selected API server: `http://localhost:8888`.
- HAR API entries: 115; matched to 19 OpenAPI operations (68 requests); HAR-only: 47 requests on 17 routes.
- Only names, counts, and status codes are exported; request values, cookies, credentials, and tokens are omitted.
- Read-only preparation: no HTTP calls, replay, or fuzzing.

## HAR routes absent from OpenAPI


- `GET /%F0%9F%91%A4` — 3 request(s)
- `GET /%F0%9F%A4%96` — 8 request(s)
- `GET /chatbot/genai/state` — 2 request(s)
- `GET /images/favicon.ico` — 2 request(s)
- `GET /images/logo192.png` — 2 request(s)
- `GET /images/seat.svg` — 4 request(s)
- `GET /images/wheel.svg` — 4 request(s)
- `GET /login` — 1 request(s)
- `GET /manifest.json` — 2 request(s)
- `GET /my-profile` — 1 request(s)
- `GET /static/css/main.dd33429d.css` — 2 request(s)
- `GET /static/js/main.8c78208c.js` — 2 request(s)
- `GET /static/media/chatbot.a61725c2f5501ec93ec086b78faf4499.svg` — 2 request(s)
- `GET /static/media/default_profile_pic.ef3972048d3c6a3e08d1.png` — 2 request(s)
- `POST /chatbot/genai/reset` — 1 request(s)
- `POST /identity/api/auth/verify` — 7 request(s)
- `POST /identity/api/v2/user/change-phone-number` — 2 request(s)

Files: `endpoint-inventory.csv` (all OpenAPI operations plus HAR-only routes), `unmapped-har-routes.csv` (HAR-only route details).
