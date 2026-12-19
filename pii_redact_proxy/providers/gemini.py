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
import re

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response, StreamingResponse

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

# Code Assist POST methods that carry no conversation content. Everything
# else under /v1internal: either has a redacting handler below or is refused.
# (`getCodeAssistGlobalUserSetting` is a GET and takes the catch-all.)
CODE_ASSIST_SETUP_METHODS = (
    "loadCodeAssist",
    "onboardUser",
    "listExperiments",
    "retrieveUserQuota",
    "fetchAdminControls",
    "recordCodeAssistMetrics",
    "setCodeAssistGlobalUserSetting",
)

# The API versions the SDK can be set to, and the model names we forward.
API_VERSIONS = ("v1beta", "v1")
_MODEL_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")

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

    app.post("/{version}/models/{model_action}")(proxy_models_action)
    app.post("/v1internal:{method}")(proxy_code_assist)
    # LAST: a catch-all shadows anything declared after it.
    app.api_route("/{path:path}",
                  methods=["GET", "POST", "PUT", "DELETE", "PATCH"])(passthrough)


async def proxy_models_action(version: str, model_action: str, request: Request):
    """API-key surface: `<model>:<action>` under /<version>/models/.

    The upstream path is rebuilt from the parts that matched, never copied
    from the request URL, and a model name outside a plain character set is
    refused — so what is forwarded is exactly what was checked.
    """
    model, _, action = model_action.rpartition(":")
    if version not in API_VERSIONS or not _MODEL_NAME.fullmatch(model):
        return _blocked(request.method, f"{version}/models/{model_action}")
    path = f"/{version}/models/{model}:{action}"
    if action in ("generateContent", "streamGenerateContent"):
        return await _generate(request, _client, path, wrapped=False,
                               stream=action == "streamGenerateContent", model=model)
    if action == "countTokens":
        return await _count_tokens(request, _client, path, wrapped=False)
    return _blocked(request.method, path.lstrip("/"))


async def proxy_code_assist(method: str, request: Request):
    """Login surface: `/v1internal:<method>`."""
    if method in ("generateContent", "streamGenerateContent"):
        return await _generate(request, _code_assist_client, f"/v1internal:{method}",
                               wrapped=True, stream=method == "streamGenerateContent")
    if method == "countTokens":
        return await _count_tokens(request, _code_assist_client, "/v1internal:countTokens",
                                   wrapped=True)
    if method in CODE_ASSIST_SETUP_METHODS:
        return await _forward_setup(request, f"/v1internal:{method}")
    return _blocked(request.method, f"v1internal:{method}")


async def _read_json(request: Request):
    """The request body as a JSON object, or None."""
    try:
        payload = json.loads(await request.body())
    except json.JSONDecodeError:
        return None
    return payload if isinstance(payload, dict) else None


async def _generate(request: Request, client: httpx.AsyncClient, path: str, *,
                    wrapped: bool, stream: bool, model: str | None = None):
    """Redact a generate request, forward it, de-redact the reply."""
    # Streaming is SSE or nothing: without `alt=sse` Google answers with one
    # JSON array, which the stream codec would read as no events at all.
    if stream and request.query_params.get("alt") != "sse":
        return _bad_request("streamGenerateContent needs alt=sse; not forwarded.")

    payload = await _read_json(request)
    if payload is None:
        return JSONResponse({"error": "Invalid JSON"}, status_code=400)

    mappings_before = len(mapper.get_mappings_snapshot())

    # Fail CLOSED on any redaction error — forwarding unredacted defeats the
    # whole point of this proxy, so a 500 to the client is the correct mode.
    try:
        if wrapped:
            if not isinstance(payload.get("request"), dict):
                return _bad_request("Expected a JSON object request; not forwarded.")
            _redact_wrapper(payload)
        else:
            _redact_request(payload)
        mappings_after = len(mapper.get_mappings_snapshot())
    except Exception:
        logger.exception("Redaction failed — refusing to forward unredacted request")
        return _redaction_failed()

    forward = forward_headers(request, FORWARD_HEADERS, FORWARD_HEADER_PREFIXES)
    inner = payload["request"] if wrapped else payload
    contents = inner.get("contents")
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
        return await _handle_streaming(client, path, payload, forward, unwrap)
    return await _handle_non_streaming(client, path, payload, forward, unwrap)


async def _handle_non_streaming(client, path, payload, headers, unwrap):
    response = await client.post(path, json=payload, headers=headers)
    if response.status_code != 200:
        return _upstream_error(response.status_code, response.content)

    result = response.json()
    inner = result.get(unwrap) if unwrap and isinstance(result, dict) else result
    _de_redact_response(inner)
    return JSONResponse(result, status_code=200)


async def _handle_streaming(client, path, payload, headers, unwrap):
    # The query is rebuilt, not copied: `alt` is the only parameter the CLI
    # sends, and a `key=` from some other client must not reach upstream or
    # the access log.
    response = await client.send(
        client.build_request("POST", path, params={"alt": "sse"},
                             json=payload, headers=headers),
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
    payload = await _read_json(request)
    if payload is None:
        return JSONResponse({"error": "Invalid JSON"}, status_code=400)
    if wrapped and not isinstance(payload.get("request"), dict):
        return _bad_request("Expected a JSON object request; not forwarded.")
    try:
        if wrapped:
            _redact_wrapper(payload)
        else:
            _redact_request(payload)
    except Exception:
        logger.exception("Redaction failed — refusing to forward unredacted request")
        return _redaction_failed()

    forward = forward_headers(request, FORWARD_HEADERS, FORWARD_HEADER_PREFIXES)
    response = await client.post(path, json=payload, headers=forward)
    return _relay(response)


async def _forward_setup(request: Request, path: str):
    """Code Assist setup call: no prose either direction, forwarded as is."""
    forward = forward_headers(request, FORWARD_HEADERS, FORWARD_HEADER_PREFIXES)
    body = await request.body()
    response = await _code_assist_client.post(path, content=body, headers=forward)
    logger.info("Code Assist setup: %s -> %d", path, response.status_code)
    return _relay(response)


# The walk below has one rule at every level: a key is either named as left
# alone, named as walked further, or redacted wholesale. Nothing is skipped by
# default, so a field added after this was written fails toward redaction.
# Left-alone keys are settings, routing and identifiers — never prose.

# Code Assist's wrapper around a request.
_WRAPPER_KEEP = ("model", "project", "user_prompt_id", "enabled_credit_types")
# A GenerateContentRequest, or a countTokens one.
_REQUEST_KEEP = ("model", "safetySettings", "cachedContent", "session_id")
# toolConfig: function-calling mode and allowed names. retrievalConfig (the
# user's location and language) and anything else are redacted.
_TOOL_CONFIG_KEEP = ("functionCallingConfig",)
# generationConfig: sampling numbers and enums. stopSequences, schemas and
# anything else are redacted.
_GENERATION_CONFIG_KEEP = ("temperature", "topP", "topK", "candidateCount",
                           "maxOutputTokens", "presencePenalty", "frequencyPenalty",
                           "seed", "responseMimeType", "responseModalities",
                           "responseLogprobs", "logprobs", "thinkingConfig",
                           "mediaResolution")
# Opaque values: redacting one would corrupt it — a thought signature that no
# longer verifies, an image that no longer decodes — and neither carries text.
_PART_KEEP = ("thoughtSignature",)
# inlineData keeps its bytes and type; a displayName is a filename.
_INLINE_DATA_KEEP = ("mimeType", "data")
# Names and ids must survive: a reply's functionCall.name has to match a
# declared tool, and a functionResponse is matched to its call by id.
_CALL_KEEP = ("name", "id")
_DECLARATION_KEEP = ("name",)


def _redact_dict(obj: dict, keep: tuple, walk: dict) -> None:
    """Apply the rule above to one dict in place."""
    for key, value in obj.items():
        if key in keep:
            continue
        handler = walk.get(key)
        obj[key] = handler(value) if handler else redact_json_values(value)


def _redact_wrapper(payload: dict) -> None:
    _redact_dict(payload, _WRAPPER_KEEP, {"request": _redact_request})


def _redact_request(req):
    if not isinstance(req, dict):
        return redact_json_values(req)
    _redact_dict(req, _REQUEST_KEEP, {
        "contents": _redact_contents,
        "systemInstruction": _redact_content,
        "tools": _redact_tools,
        "toolConfig": _redact_tool_config,
        "generationConfig": _redact_generation_config,
        # countTokens on the API-key surface can nest a whole request.
        "generateContentRequest": _redact_request,
    })
    return req


def _redact_contents(contents):
    if not isinstance(contents, list):
        return redact_json_values(contents)
    return [_redact_content(content) for content in contents]


def _redact_content(content):
    """One `Content`: {"role": ..., "parts": [...]}.

    Anything not shaped like that — a bare string systemInstruction, or a
    malformed entry — is redacted wholesale.
    """
    if not isinstance(content, dict):
        return redact_json_values(content)
    _redact_dict(content, ("role",), {"parts": _redact_parts})
    return content


def _redact_parts(parts):
    if not isinstance(parts, list):
        return redact_json_values(parts)
    return [_redact_part(part) for part in parts]


def _redact_part(part):
    """One `Part`. Text, call arguments, tool results and code are prose."""
    if not isinstance(part, dict):
        return redact_json_values(part)
    # `thought` is a flag; left alone only while it is one.
    keep = _PART_KEEP + (("thought",) if isinstance(part.get("thought"), bool) else ())
    _redact_dict(part, keep, {
        "functionCall": _redact_call,
        "functionResponse": _redact_function_response,
        "inlineData": _redact_inline_data,
    })
    return part


def _redact_inline_data(data):
    if not isinstance(data, dict):
        return redact_json_values(data)
    _redact_dict(data, _INLINE_DATA_KEEP, {})
    return data


def _redact_call(call):
    if not isinstance(call, dict):
        return redact_json_values(call)
    _redact_dict(call, _CALL_KEEP, {})
    return call


def _redact_function_response(response):
    if not isinstance(response, dict):
        return redact_json_values(response)
    _redact_dict(response, _CALL_KEEP, {"parts": _redact_parts})
    return response


def _redact_tools(tools):
    if not isinstance(tools, list):
        return redact_json_values(tools)
    return [_redact_tool(tool) for tool in tools]


def _redact_tool(tool):
    """One tool. Declarations keep their names; schemas, descriptions and any
    other tool kind are redacted wholesale, as Grok's tool parameters are."""
    if not isinstance(tool, dict):
        return redact_json_values(tool)
    _redact_dict(tool, (), {
        "functionDeclarations": _redact_declarations,
        "function_declarations": _redact_declarations,
    })
    return tool


def _redact_declarations(declarations):
    if not isinstance(declarations, list):
        return redact_json_values(declarations)
    return [_redact_declaration(decl) for decl in declarations]


def _redact_declaration(decl):
    if not isinstance(decl, dict):
        return redact_json_values(decl)
    _redact_dict(decl, _DECLARATION_KEEP, {})
    return decl


def _redact_tool_config(config):
    if not isinstance(config, dict):
        return redact_json_values(config)
    _redact_dict(config, _TOOL_CONFIG_KEEP, {})
    return config


def _redact_generation_config(config):
    if not isinstance(config, dict):
        return redact_json_values(config)
    _redact_dict(config, _GENERATION_CONFIG_KEEP, {})
    return config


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


def _bad_request(message: str) -> JSONResponse:
    """A request not in the shape we redact is refused, not forwarded."""
    return JSONResponse(
        {"error": {"code": 400, "status": "INVALID_ARGUMENT", "message": message}},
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
