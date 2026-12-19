"""Google Gemini — the two surfaces the Gemini CLI talks to.

Which one depends on how the CLI authenticates, and one proxy serves both so a
deployment doesn't need to know in advance:

* **API key** (`security.auth.selectedType: gemini-api-key`). The Gemini API
  at generativelanguage.googleapis.com, reached through `@google/genai`:
  `POST /v1beta/models/<model>:streamGenerateContent?alt=sse` (and
  `:generateContent`, `:countTokens`), the key in `x-goog-api-key`. The CLI
  points it here with `GOOGLE_GEMINI_BASE_URL`. Verified against Gemini CLI
  0.74.1 with the base URL on a capture listener.
* **Google login** (`oauth-personal`). Code Assist at
  cloudcode-pa.googleapis.com: `POST /v1internal:<method>`, an OAuth bearer
  token, and the same request wrapped as `{model, project, user_prompt_id,
  request}` — responses as `{response, traceId}`. The CLI points it here with
  `CODE_ASSIST_ENDPOINT`. Read from the 0.74.1 source, not captured: there
  was no login to capture with.

Both base-URL overrides take plain `http://` to any host. The CLI docs say
HTTPS is required off localhost; the code only parses the URL.

The two surfaces have two upstreams, each with its own override:
`UPSTREAM_BASE_URL` for the API and `CODE_ASSIST_BASE_URL` for Code Assist.
They are deliberately not coupled — a login surface that followed the API
override would hand Google OAuth tokens to whatever host that names.

The catch-all refuses everything but GET on paths it has no handler for, as
Grok's does. Code Assist's setup methods (`loadCodeAssist`, `onboardUser`,
quota and settings) carry project IDs and client metadata, never a prompt, so
they are forwarded unchanged — by name, from a list, not by default.
"""

import json
import logging
import os

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response, StreamingResponse

from ..core.redactor import redact
from ..core.session import mapper
from ..core.jsonwalk import redact_json_values
from .base import forward_headers
from .gemini_streaming import de_redact_part, proxy_gemini_stream

NAME = "gemini"
# Bump on every behaviour-affecting deploy so /version proves what's running.
VERSION = "2026-12-19.1"
UPSTREAM_BASE_URL = "https://generativelanguage.googleapis.com"
CODE_ASSIST_BASE_URL = "https://cloudcode-pa.googleapis.com"

# `user-agent` for the same reason as Grok: upstream sees the client, not
# httpx. `authorization` is the login surface's bearer token.
FORWARD_HEADERS = (
    "authorization",
    "content-type",
    "user-agent",
)
# `x-goog-api-key`, `x-goog-api-client`, `x-goog-user-project` and whatever
# else the SDK adds to the family.
FORWARD_HEADER_PREFIXES = ("x-goog-",)

# Code Assist methods that carry no conversation content. Everything else
# under /v1internal: either has a redacting handler below or is refused.
CODE_ASSIST_SETUP_METHODS = (
    "loadCodeAssist",
    "onboardUser",
    "listExperiments",
    "retrieveUserQuota",
    "fetchAdminControls",
    "recordCodeAssistMetrics",
    "getCodeAssistGlobalUserSetting",
    "setCodeAssistGlobalUserSetting",
)

# Part keys that are opaque tokens rather than prose. Redacting one would
# corrupt it — a thought signature that no longer verifies, an image that no
# longer decodes — and neither is where a secret travels as text.
_OPAQUE_PART_KEYS = ("thoughtSignature", "inlineData")

logger = logging.getLogger("pii-proxy")

# Set by register(). Module-level rather than threaded through every helper:
# one process serves exactly one provider, which is what PROVIDER decides.
_client: httpx.AsyncClient = None
_code_assist_client: httpx.AsyncClient = None


def register(app: FastAPI, http_client: httpx.AsyncClient) -> None:
    """Attach the Gemini routes. Order matters — see passthrough."""
    global _client, _code_assist_client
    _client = http_client
    _code_assist_client = httpx.AsyncClient(
        base_url=os.getenv("CODE_ASSIST_BASE_URL") or CODE_ASSIST_BASE_URL,
        timeout=http_client.timeout,
    )

    @app.on_event("shutdown")
    async def _close_code_assist_client():
        await _code_assist_client.aclose()

    for version in ("v1beta", "v1"):
        app.post(f"/{version}/models/{{model_action}}")(proxy_models_action)
    app.post("/v1internal:{method}")(proxy_code_assist)
    # LAST: a catch-all shadows anything declared after it.
    app.api_route("/{path:path}",
                  methods=["GET", "POST", "PUT", "DELETE", "PATCH"])(passthrough)


async def proxy_models_action(model_action: str, request: Request):
    """API-key surface: `<model>:<action>` under /models/."""
    model, _, action = model_action.rpartition(":")
    if action in ("generateContent", "streamGenerateContent"):
        return await _generate(request, _client, request.url.path, wrapped=False,
                               stream=action == "streamGenerateContent", model=model)
    if action == "countTokens":
        return await _count_tokens(request, _client, request.url.path, wrapped=False)
    return _blocked(request.method, request.url.path.lstrip("/"))


async def proxy_code_assist(method: str, request: Request):
    """Login surface: `/v1internal:<method>`."""
    path = f"/v1internal:{method}"
    if method in ("generateContent", "streamGenerateContent"):
        return await _generate(request, _code_assist_client, path, wrapped=True,
                               stream=method == "streamGenerateContent")
    if method == "countTokens":
        return await _count_tokens(request, _code_assist_client, path, wrapped=True)
    if method in CODE_ASSIST_SETUP_METHODS:
        return await _forward_setup(request, path)
    return _blocked(request.method, path.lstrip("/"))


async def _generate(request: Request, client: httpx.AsyncClient, path: str, *,
                    wrapped: bool, stream: bool, model: str | None = None):
    """Redact a generate request, forward it, de-redact the reply."""
    body = await request.body()
    try:
        payload = json.loads(body)
    except json.JSONDecodeError:
        return JSONResponse({"error": "Invalid JSON"}, status_code=400)
    if not isinstance(payload, dict):
        return JSONResponse({"error": "Invalid JSON"}, status_code=400)

    mappings_before = len(mapper.get_mappings_snapshot())

    # Fail CLOSED on any redaction error — forwarding unredacted defeats the
    # whole point of this proxy, so a 500 to the client is the correct mode.
    try:
        if wrapped:
            # The wrapper's own fields (model, project, prompt and session ids)
            # are routing, not prose; only the inner request carries content.
            inner = payload.get("request")
            if not isinstance(inner, dict):
                return _bad_wrapper()
            _redact_generate_request(inner)
        else:
            _redact_generate_request(payload)
        mappings_after = len(mapper.get_mappings_snapshot())
    except Exception:
        logger.exception("Redaction failed — refusing to forward unredacted request")
        return _redaction_failed()

    forward = forward_headers(request, FORWARD_HEADERS, FORWARD_HEADER_PREFIXES)
    inner = payload.get("request") if wrapped else payload
    contents = inner.get("contents") if isinstance(inner, dict) else None
    logger.info(
        "Forwarding generate request: model=%s stream=%s contents=%d new_redactions=%d total_mappings=%d",
        payload.get("model") if wrapped else model,
        stream,
        len(contents) if isinstance(contents, list) else 0,
        mappings_after - mappings_before,
        mappings_after,
    )

    unwrap = "response" if wrapped else None
    if stream:
        return await _handle_streaming(client, path, request.query_params, payload, forward, unwrap)
    return await _handle_non_streaming(client, path, request.query_params, payload, forward, unwrap)


async def _handle_non_streaming(client, path, params, payload, headers, unwrap):
    response = await client.post(path, params=params, json=payload, headers=headers)
    if response.status_code != 200:
        return _upstream_error(response.status_code, response.content)

    result = response.json()
    inner = result.get(unwrap) if unwrap and isinstance(result, dict) else result
    _de_redact_response(inner)
    return JSONResponse(result, status_code=200)


async def _handle_streaming(client, path, params, payload, headers, unwrap):
    response = await client.send(
        client.build_request("POST", path, params=params, json=payload, headers=headers),
        stream=True,
    )
    if response.status_code != 200:
        body = await response.aread()
        await response.aclose()
        return _upstream_error(response.status_code, body)

    return StreamingResponse(
        proxy_gemini_stream(response, unwrap),
        media_type="text/event-stream",
        headers={
            "cache-control": "no-cache",
            "connection": "keep-alive",
        },
    )


async def _count_tokens(request: Request, client: httpx.AsyncClient, path: str, *, wrapped: bool):
    """Count tokens on the redacted text — the count is all that comes back."""
    body = await request.body()
    try:
        payload = json.loads(body)
    except json.JSONDecodeError:
        return JSONResponse({"error": "Invalid JSON"}, status_code=400)
    if not isinstance(payload, dict):
        return JSONResponse({"error": "Invalid JSON"}, status_code=400)

    inner = payload.get("request") if wrapped else payload
    if not isinstance(inner, dict):
        return _bad_wrapper()
    try:
        _redact_generate_request(inner)
    except Exception:
        logger.exception("Redaction failed — refusing to forward unredacted request")
        return _redaction_failed()

    forward = forward_headers(request, FORWARD_HEADERS, FORWARD_HEADER_PREFIXES)
    response = await client.post(path, params=request.query_params, json=payload, headers=forward)
    return _relay(response)


async def _forward_setup(request: Request, path: str):
    """Code Assist setup call: no prose either direction, forwarded as is."""
    forward = forward_headers(request, FORWARD_HEADERS, FORWARD_HEADER_PREFIXES)
    body = await request.body()
    response = await _code_assist_client.post(
        path, params=request.query_params, content=body, headers=forward)
    logger.info("Code Assist setup: %s -> %d", path, response.status_code)
    return _relay(response)


# Request fields that are settings or routing, never prose. Every other
# field is redacted: the ones the CLI sends with prose in them are walked
# below, and one added after this was written is redacted wholesale.
_SETTINGS_FIELDS = ("model", "toolConfig", "safetySettings", "cachedContent",
                    "labels", "session_id")


def _redact_generate_request(req: dict) -> None:
    """Redact a GenerateContentRequest (or a countTokens one) in place."""
    for key, value in req.items():
        if key in _SETTINGS_FIELDS:
            continue
        if key == "contents" and isinstance(value, list):
            req[key] = [_redact_content(content) for content in value]
        elif key == "systemInstruction":
            req[key] = _redact_content(value)
        elif key == "tools" and isinstance(value, list):
            for tool in value:
                _redact_tool(tool)
        elif key == "generationConfig" and isinstance(value, dict):
            # A response schema's descriptions can name a host like any tool's.
            for schema in ("responseSchema", "responseJsonSchema"):
                if schema in value:
                    value[schema] = redact_json_values(value[schema])
        elif key == "generateContentRequest" and isinstance(value, dict):
            # countTokens on the API-key surface can nest a whole request.
            _redact_generate_request(value)
        else:
            req[key] = redact_json_values(value)


def _redact_content(content):
    """One `Content`: {"role": ..., "parts": [...]}. Role is left alone.

    Anything not shaped like that — a bare string systemInstruction, or a
    malformed entry — is redacted wholesale rather than passed through.
    """
    if not isinstance(content, dict) or not isinstance(content.get("parts"), list):
        return redact_json_values(content)
    content["parts"] = [_redact_part(part) for part in content["parts"]]
    return content


def _redact_part(part):
    """One `Part`. Text, call arguments, tool results and code are prose.

    Function names stay as they are — the reply's `functionCall.name` has to
    match a declared tool — and so do the opaque keys. Any key not named here
    is redacted wholesale, so a part shape added after this was written fails
    toward redaction rather than through it.
    """
    if isinstance(part, str):
        return redact(part)
    if not isinstance(part, dict):
        return redact_json_values(part)
    for key, value in part.items():
        if key in _OPAQUE_PART_KEYS or key == "thought":
            continue
        if key == "text" and isinstance(value, str):
            part[key] = redact(value)
        elif key == "functionCall" and isinstance(value, dict):
            if "args" in value:
                value["args"] = redact_json_values(value["args"])
        elif key == "functionResponse" and isinstance(value, dict):
            if "response" in value:
                value["response"] = redact_json_values(value["response"])
            if isinstance(value.get("parts"), list):
                value["parts"] = [_redact_part(p) for p in value["parts"]]
        else:
            part[key] = redact_json_values(value)
    return part


def _redact_tool(tool) -> None:
    """Redact function declarations — a description can name a host.

    Declaration names stay, as in parts. The schemas are redacted wholesale,
    the same way Grok's tool parameters are.
    """
    if not isinstance(tool, dict):
        return
    declarations = tool.get("functionDeclarations")
    if not isinstance(declarations, list):
        return
    for decl in declarations:
        if not isinstance(decl, dict):
            continue
        for key, value in decl.items():
            if key != "name":
                decl[key] = redact_json_values(value)


def _de_redact_response(result) -> None:
    """De-redact a non-streaming GenerateContentResponse in place."""
    if not isinstance(result, dict):
        return
    candidates = result.get("candidates")
    if not isinstance(candidates, list):
        return
    for candidate in candidates:
        content = candidate.get("content") if isinstance(candidate, dict) else None
        parts = content.get("parts") if isinstance(content, dict) else None
        if isinstance(parts, list):
            for part in parts:
                de_redact_part(part)


def _relay(response: httpx.Response) -> Response:
    try:
        return JSONResponse(response.json(), status_code=response.status_code)
    except (json.JSONDecodeError, ValueError):
        return Response(
            content=response.content,
            status_code=response.status_code,
            headers={"content-type": response.headers.get("content-type", "application/json")},
        )


def _upstream_error(status_code: int, body: bytes) -> JSONResponse:
    try:
        error = json.loads(body)
    except (json.JSONDecodeError, ValueError):
        error = {"error": body.decode(errors="replace")}
    return JSONResponse(error, status_code=status_code)


def _bad_wrapper() -> JSONResponse:
    """A body without the shape we redact is refused, not forwarded."""
    return JSONResponse(
        {"error": {"code": 400, "status": "INVALID_ARGUMENT",
                   "message": "Expected a JSON object request; not forwarded."}},
        status_code=400,
    )


def _redaction_failed() -> JSONResponse:
    return JSONResponse(
        {"error": {"code": 500, "status": "INTERNAL",
                   "message": "Redaction failed; request blocked to prevent PII leak."}},
        status_code=500,
    )


def _blocked(method: str, path: str) -> JSONResponse:
    logger.error("Blocked %s /%s — no redacting handler for that path", method, path)
    return JSONResponse(
        {"error": {
            "code": 501,
            "status": "UNIMPLEMENTED",
            "message": (
                f"{method} /{path} is not handled by the PII redaction proxy. "
                f"Unrecognised {method} paths are blocked rather than forwarded unredacted."
            ),
        }},
        status_code=501,
    )


async def passthrough(path: str, request: Request):
    """Transparent passthrough for GET-shaped endpoints we don't redact.

    Everything except GET that reaches here is BLOCKED, for the reason Grok's
    is: a request body is the direction PII travels. GET covers the model
    list and Code Assist's long-running-operation polls (`/v1internal/<op>`),
    which go to the login surface's upstream.
    """
    if request.method != "GET":
        return _blocked(request.method, path)

    client = _code_assist_client if path.startswith("v1internal") else _client

    # The opposite policy to the explicit handlers, on purpose: GET carries
    # no body, so the catch-all copies everything except hop-by-hop.
    passthrough_headers = {}
    for key, value in request.headers.items():
        if key.lower() in ("host", "content-length", "connection", "transfer-encoding"):
            continue
        passthrough_headers[key] = value

    try:
        response = await client.request(
            "GET",
            f"/{path}",
            params=request.query_params,
            headers=passthrough_headers,
        )
    except httpx.HTTPError as e:
        logger.warning("Passthrough to /%s failed: %s", path, e)
        return JSONResponse({"error": str(e)}, status_code=502)

    response_headers = {
        k: v for k, v in response.headers.items()
        if k.lower() not in ("content-length", "connection", "transfer-encoding", "content-encoding")
    }
    logger.info("Passthrough: GET /%s -> %d", path, response.status_code)
    return Response(
        content=response.content,
        status_code=response.status_code,
        headers=response_headers,
    )
