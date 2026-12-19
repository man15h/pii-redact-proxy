"""SSE stream handler for Gemini `streamGenerateContent` — buffer, de-redact, forward.

One codec for both surfaces the Gemini CLI streams from. The API-key surface
sends a `GenerateContentResponse` per event; the Code Assist surface (Google
login) wraps the same object as `{"response": {...}, "traceId": ...}`. The
caller says which with `unwrap`.

Same three rules as the other codecs: one upstream event becomes one
well-formed event, trailing partial placeholders are held back until the next
event completes them, and an exception mid-stream emits a structured error
rather than closing the socket.

Two differences from Chat Completions, both from the wire format:

* Events end at a blank line and may span several `data:` lines. Code Assist
  is read that way by the CLI (it joins the lines before parsing), so this
  joins them too instead of parsing line by line.
* Function calls are not fragmented. A `functionCall` part arrives whole, with
  `args` as a JSON object, so it is de-redacted in place on the event that
  carries it — there is nothing to buffer.

Text is carried per candidate, and separately for thought parts, because the
CLI concatenates those into two different streams. Text still held back at
`finishReason`, or when the stream ends, was never a placeholder and is sent
on, as the Anthropic codec does at `content_block_stop`.
"""

import json
import logging
import re
from collections.abc import AsyncIterator

import httpx

from ..core.redactor import de_redact

logger = logging.getLogger(__name__)

# Trailing incomplete placeholder like "<INTERNAL_HOST" or "<CUSTOM_" — same
# regex as the other codecs; placeholder format is provider-agnostic.
_PARTIAL_PLACEHOLDER = re.compile(r"<[A-Z][A-Z0-9_]*$")


def de_redact_values(obj):
    """Recursively de-redact string values in a JSON-like structure (keys untouched)."""
    if isinstance(obj, str):
        return de_redact(obj)
    if isinstance(obj, dict):
        return {k: de_redact_values(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [de_redact_values(item) for item in obj]
    return obj


def de_redact_part(part) -> None:
    """De-redact one response part in place: text, function calls, code."""
    if not isinstance(part, dict):
        return
    if isinstance(part.get("text"), str):
        part["text"] = de_redact(part["text"])
    call = part.get("functionCall")
    if isinstance(call, dict) and "args" in call:
        call["args"] = de_redact_values(call["args"])
    code = part.get("executableCode")
    if isinstance(code, dict) and isinstance(code.get("code"), str):
        code["code"] = de_redact(code["code"])
    result = part.get("codeExecutionResult")
    if isinstance(result, dict) and isinstance(result.get("output"), str):
        result["output"] = de_redact(result["output"])


def _text_part(text: str, thought: bool) -> dict:
    return {"text": text, "thought": True} if thought else {"text": text}


def _append_text(candidate: dict, text: str, thought: bool) -> None:
    """Put flushed text right after the candidate's last text part of its kind."""
    content = candidate.get("content")
    if not isinstance(content, dict):
        content = candidate["content"] = {"role": "model"}
    parts = content.get("parts")
    if not isinstance(parts, list):
        parts = content["parts"] = []
    for i in range(len(parts) - 1, -1, -1):
        part = parts[i]
        if isinstance(part, dict) and isinstance(part.get("text"), str) \
                and bool(part.get("thought")) == thought:
            part["text"] += text
            return
    parts.append(_text_part(text, thought))


def _format_data(data: dict) -> bytes:
    return f"data: {json.dumps(data)}\n\n".encode()


def _format_raw(raw_data: str) -> bytes:
    """Forward a data payload we couldn't parse as JSON, unmodified."""
    return f"data: {raw_data}\n\n".encode()


async def proxy_gemini_stream(response: httpx.Response, unwrap: str | None = None) -> AsyncIterator[bytes]:
    """Process a Gemini SSE stream, de-redacting text and function-call args."""
    # Split-placeholder carry, keyed by (candidate_index, is_thought).
    carry: dict[tuple[int, bool], str] = {}
    try:
        async for chunk in _process_stream(response, carry, unwrap):
            yield chunk
    except Exception as exc:
        logger.exception("proxy_gemini_stream failed mid-stream: %s", exc)
        try:
            # Google's own error shape. Gemini CLI 0.74.1 does not raise on
            # it; the turn fails and the CLI retries.
            yield _format_data({
                "error": {
                    "code": 500,
                    "status": "INTERNAL",
                    "message": f"PII proxy failed during stream: {type(exc).__name__}: {exc}",
                },
            })
        except Exception:
            logger.exception("Failed to emit SSE error event")
    finally:
        try:
            await response.aclose()
        except Exception:
            pass


async def _process_stream(response: httpx.Response, carry: dict, unwrap: str | None) -> AsyncIterator[bytes]:
    lines: list[str] = []
    async for line in response.aiter_lines():
        if line.startswith("data:"):
            lines.append(line[len("data:"):].strip())
            continue
        if line == "" and lines:
            payload_str = "\n".join(lines)
            lines = []
            for chunk in _emit_event(payload_str, carry, unwrap):
                yield chunk
    # A stream that ends without its trailing blank line still has an event.
    if lines:
        for chunk in _emit_event("\n".join(lines), carry, unwrap):
            yield chunk
    # Text still held back when the stream ends without a finishReason was
    # never a placeholder; it goes out as one last event.
    if carry:
        candidates = []
        for index in sorted({key[0] for key in carry}):
            parts = []
            for thought in (True, False):
                if (index, thought) in carry:
                    parts.append(_text_part(de_redact(carry.pop((index, thought))), thought))
            candidates.append({"index": index, "content": {"role": "model", "parts": parts}})
        data = {"candidates": candidates}
        yield _format_data({unwrap: data} if unwrap else data)


def _emit_event(payload_str: str, carry: dict, unwrap: str | None):
    try:
        data = json.loads(payload_str)
    except json.JSONDecodeError:
        # Unparseable event — forward untouched rather than drop it.
        yield _format_raw(payload_str)
        return

    inner = data.get(unwrap) if unwrap and isinstance(data, dict) else data
    if not isinstance(inner, dict) or not isinstance(inner.get("candidates"), list):
        # No candidates: a usage-only or feedback-only event, or an error.
        # Nothing to de-redact, and suppressing it would lose it.
        yield _format_data(data)
        return

    emit = False
    for position, candidate in enumerate(inner["candidates"]):
        if not isinstance(candidate, dict):
            emit = True
            continue
        index = candidate.get("index", position)
        content = candidate.get("content")
        parts = content.get("parts") if isinstance(content, dict) else None

        if isinstance(parts, list):
            kept = []
            for part in parts:
                if isinstance(part, dict) and isinstance(part.get("text"), str):
                    key = (index, bool(part.get("thought")))
                    text = part["text"]
                    if key in carry:
                        text = carry.pop(key) + text
                    match = _PARTIAL_PLACEHOLDER.search(text)
                    if match:
                        carry[key] = text[match.start():]
                        text = text[:match.start()]
                    if not text and len(part) == 1 + ("thought" in part):
                        # Wholly held back and nothing else on the part — drop
                        # it so the client doesn't append an empty string.
                        continue
                    part["text"] = text
                de_redact_part(part)
                kept.append(part)
            content["parts"] = kept
            if kept:
                emit = True

        if candidate.get("finishReason"):
            # Text still held back at finishReason was never a placeholder —
            # a reply can end in `i <N`. It goes out on this event, after the
            # last text part of its kind, as the Anthropic codec flushes its
            # remainder at content_block_stop.
            for thought in (True, False):
                if (index, thought) in carry:
                    _append_text(candidate, de_redact(carry.pop((index, thought))), thought)
            emit = True

    if emit or "usageMetadata" in inner or "promptFeedback" in inner:
        yield _format_data(data)
