"""JSON calls for OpenAI Chat Completions and Anthropic Messages endpoints."""
from __future__ import annotations

import json
import re
from urllib.parse import urlsplit
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


def complete_json(
    *, base_url: str, endpoint_path: str = "/chat/completions", model: str,
    api_key: str, system: str, payload: dict, timeout: float = 45,
) -> dict:
    user_content = json.dumps(payload, ensure_ascii=False)
    headers = {"Content-Type": "application/json"}
    if urlsplit(endpoint_path.strip()).path.rstrip("/").endswith("/messages"):
        # Native Anthropic Messages API; JSON is requested through the system prompt.
        body = {
            "model": model,
            # Triage may return one decision per OpenAPI candidate. DeepSeek's
            # Anthropic-compatible endpoint can spend part of this budget on
            # reasoning, so 2048 may truncate before emitting any JSON.
            "max_tokens": 8192,
            "system": system,
            "messages": [{"role": "user", "content": user_content}],
        }
        headers["x-api-key"] = api_key
        headers["anthropic-version"] = "2023-06-01"
    else:
        body = {
            "model": model,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user_content},
            ],
            "response_format": {"type": "json_object"},
        }
        if api_key:
            headers["Authorization"] = "Bearer " + api_key
    request = Request(
        endpoint_url(base_url, endpoint_path),
        data=json.dumps(body, ensure_ascii=False).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    try:
        with urlopen(request, timeout=timeout) as response:
            result = json.loads(response.read().decode("utf-8"))
    except HTTPError as error:
        detail = ""
        try:
            error_payload = json.loads(error.read(4096).decode("utf-8", errors="replace"))
            if isinstance(error_payload, dict):
                provider_error = error_payload.get("error", error_payload)
                if isinstance(provider_error, dict):
                    detail = str(provider_error.get("message") or provider_error.get("detail") or "")
                elif isinstance(provider_error, str):
                    detail = provider_error
        except (OSError, UnicodeError, json.JSONDecodeError):
            pass
        detail = " ".join(detail.split())[:500]
        if api_key and detail:
            detail = detail.replace(api_key, "[REDACTED]")
        suffix = f": {detail}" if detail else ""
        raise RuntimeError(f"Agent LLM provider returned HTTP {error.code}{suffix}") from None
    except URLError as error:
        raise RuntimeError(f"Could not connect to agent LLM provider: {error.reason}") from None
    finish_reason = None
    try:
        if urlsplit(endpoint_path.strip()).path.rstrip("/").endswith("/messages"):
            text_blocks = [
                item.get("text", "") for item in result["content"]
                if isinstance(item, dict) and item.get("type") == "text"
            ]
            content = "".join(text_blocks)
            finish_reason = result.get("stop_reason")
        else:
            choice = result["choices"][0]
            content = choice["message"]["content"]
            finish_reason = choice.get("finish_reason")
    except (KeyError, IndexError, TypeError):
        raise ValueError("Agent LLM provider response is missing the expected text content") from None
    parsed = _parse_json_object(content)
    if parsed is None:
        # Do not include provider text in errors; it may contain user data.
        detail = f"content type={type(content).__name__}, length={len(content) if isinstance(content, str) else 'n/a'}"
        if finish_reason:
            detail += f", finish_reason={finish_reason}"
        raise ValueError(f"Agent LLM response did not contain a JSON object ({detail})")
    if not isinstance(parsed, dict):
        raise ValueError("Agent LLM response must be a JSON object")
    return parsed


def _parse_json_object(content):
    """Accept plain JSON, fenced JSON, or a JSON object surrounded by model prose."""
    if not isinstance(content, str):
        return content if isinstance(content, dict) else None
    text = content.strip()
    if not text:
        return None
    fenced = re.fullmatch(r"```(?:json)?\s*(.*?)\s*```", text, flags=re.IGNORECASE | re.DOTALL)
    if fenced:
        text = fenced.group(1).strip()
    try:
        parsed = json.loads(text)
        return parsed if isinstance(parsed, dict) else None
    except json.JSONDecodeError:
        pass

    # Recover an object if a model added a short preamble or trailing explanation.
    for start, char in enumerate(text):
        if char != "{":
            continue
        depth = 0
        in_string = False
        escaped = False
        for end in range(start, len(text)):
            current = text[end]
            if in_string:
                if escaped:
                    escaped = False
                elif current == "\\":
                    escaped = True
                elif current == '"':
                    in_string = False
                continue
            if current == '"':
                in_string = True
            elif current == "{":
                depth += 1
            elif current == "}":
                depth -= 1
                if depth == 0:
                    try:
                        parsed = json.loads(text[start:end + 1])
                    except json.JSONDecodeError:
                        break
                    return parsed if isinstance(parsed, dict) else None
    return None


def endpoint_url(base_url: str, endpoint_path: str) -> str:
    """Join a provider base URL with a path-only chat-completions endpoint."""
    parsed = urlsplit(endpoint_path.strip())
    if parsed.scheme or parsed.netloc or parsed.query or parsed.fragment:
        raise ValueError("LLM endpoint path must be a path, without host, query, or fragment")
    path = parsed.path
    if not path.startswith("/"):
        path = "/" + path
    return base_url.rstrip("/") + path


def require_decision(result: dict, allowed: set[str]) -> tuple[str, str]:
    if set(result) != {"decision", "reason"}:
        raise ValueError("Agent audit response must contain only decision and reason")
    decision, reason = result["decision"], result["reason"]
    if decision not in allowed or not isinstance(reason, str) or not reason.strip() or len(reason) > 500:
        raise ValueError("Agent audit response has invalid decision or reason")
    return decision, reason.strip()
