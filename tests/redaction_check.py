"""Goldens for the redaction core itself, run with the real Presidio and spaCy.

The characterization fixtures stub `redactor` out, so they say nothing about
what gets redacted. This does: every secret pattern on the way out, that its
label is never restored on the way back, that a client writing a label gets
the label and not a value, that an email is restored, and the same through a
stream split mid-label.

Each golden is hand-written: input, what the provider sees, what the client
gets back. A golden that moves is a decision; say so in the PR.

Every token below is made up and assembled from parts, so no literal in this
file has a real token's full shape. Agents edit this file behind a live
pii-proxy, and a literal it recognises would be rewritten in transit.

    pip install -r requirements.txt && python -m spacy download en_core_web_sm
    python tests/redaction_check.py
"""
import asyncio
import json
import os
import pathlib
import sys
import tempfile

# A static mapping, standing in for the configured values: they keep their own
# label and stay restored, so this pins that the secret pass runs after them.
CONFIG = (
    "domains: []\nhostnames: []\nusernames: []\npaths: []\n"
    "static_mappings:\n  zz-static-value-0001: <ZZSTATIC>\n"
)

HEX40 = "0123456789abcdef" * 2 + "01234567"
HEX64 = "0123456789abcdef" * 4

NSEC = "nsec1" + "q" * 58
PLANE = "plane_api_" + "0a" * 16
GOOGLE_KEY = "AI" + "za" + "Z" * 35
GOOGLE_ACCESS = "ya" + "29." + "a0_-" * 10
GOOGLE_REFRESH = "1/" + "/0" + "b1" * 30
CLAUDE_OAUTH = "sk-ant-" + "oat01-" + "c2" * 40
CLAUDE_REFRESH = "sk-ant-" + "ort01-" + "d3" * 40
ANTHROPIC_API = "sk-ant-" + "api03-" + "e4" * 40
XAI = "xa" + "i-" + "F5" * 40
OPENAI = "sk-" + "G6" * 12
GITHUB = "gh" + "p_" + "H7" * 18
GITLAB = "gl" + "pat-" + "J8" * 10
UUID = "-".join(["0a1b2c3d", "4e5f", "4a6b", "8c7d", "0123456789ab"])
BASE64 = "aB3/" * 10 + "xY+="
AWS = "AK" + "IA" + "K9" * 8
EMAIL = "someone" + "@" + "example.invalid"

# (name, text the client sends, what the provider must see).
# The client always gets the provider's text back unchanged when it holds
# only secret labels: that is checked for every row below.
SECRETS = [
    ("nostr nsec", f"key {NSEC} end", "key <SECRET_NOSTR_KEY> end"),
    ("plane token", f"t={PLANE}", "t=<SECRET_PLANE_TOKEN>"),
    ("google api key", f"k {GOOGLE_KEY}", "k <SECRET_GOOGLE_API_KEY>"),
    ("google access token", f"Bearer {GOOGLE_ACCESS}", "Bearer <SECRET_GOOGLE_ACCESS_TOKEN>"),
    ("google refresh token", f'"refresh_token":"{GOOGLE_REFRESH}"',
     '"refresh_token":"<SECRET_GOOGLE_REFRESH_TOKEN>"'),
    ("claude login token", f"{CLAUDE_OAUTH} ok", "<SECRET_ANTHROPIC_KEY> ok"),
    ("claude refresh token", f"r {CLAUDE_REFRESH}", "r <SECRET_ANTHROPIC_KEY>"),
    ("anthropic api key", f"k {ANTHROPIC_API}", "k <SECRET_ANTHROPIC_KEY>"),
    ("xai key", f"k {XAI}", "k <SECRET_XAI_KEY>"),
    ("openai key", f"k {OPENAI}", "k <SECRET_OPENAI_KEY>"),
    ("github token", f"k {GITHUB}", "k <SECRET_GITHUB_TOKEN>"),
    ("gitlab token", f"k {GITLAB}", "k <SECRET_GITLAB_TOKEN>"),
    ("aws key", f"k {AWS}", "k <SECRET_AWS_KEY>"),
    ("bearer keyword", f"Authorization: token {HEX40}", "Authorization: token <SECRET_BEARER_TOKEN>"),
    # By name: the shapes with none of their own.
    ("env NAME=value", f"FORGE_TOKEN={HEX40}", "FORGE_TOKEN=<SECRET_VALUE>"),
    ("env hex key", f"NOSTR_PRIVATE_KEY={HEX64}", "NOSTR_PRIVATE_KEY=<SECRET_VALUE>"),
    ("yaml NAME: value", f"deploy_token: {HEX40}", "deploy_token: <SECRET_VALUE>"),
    ("json NAME: value", f'{{"DB_PASSWORD": "{HEX40}"}}', '{"DB_PASSWORD": "<SECRET_VALUE>"}'),
    ("camelCase name", f"apiKey={HEX40}", "apiKey=<SECRET_VALUE>"),
    ("quoted export", f"export APP_SECRET='{HEX40}'", "export APP_SECRET='<SECRET_VALUE>'"),
    # A name in capitals, written as config: the value need not look generated.
    ("env plain password", "DB_PASSWORD=correct-horse", "DB_PASSWORD=<SECRET_VALUE>"),
    ("yaml plain password", "DB_PASSWORD: correct-horse  # rotate\n",
     "DB_PASSWORD: <SECRET_VALUE>  # rotate\n"),
    ("json plain password", '{"DB_PASSWORD": "correct-horse", "n": 1}',
     '{"DB_PASSWORD": "<SECRET_VALUE>", "n": 1}'),
    # Any name, any spacing: the value looks generated.
    ("spaced assignment", f'const apiToken = "{HEX40}";', 'const apiToken = "<SECRET_VALUE>";'),
    ("uuid token", f'"token": "{UUID}"', '"token": "<SECRET_VALUE>"'),
    ("base64 secret", f"client_secret: {BASE64}", "client_secret: <SECRET_VALUE>"),
    # A known shape under a name keeps its own label.
    ("shape under a name", f"PLANE_API_TOKEN={PLANE}", "PLANE_API_TOKEN=<SECRET_PLANE_TOKEN>"),
    ("several in env output", f"FORGE_TOKEN={HEX40}\nNOSTR={NSEC}\n",
     "FORGE_TOKEN=<SECRET_VALUE>\nNOSTR=<SECRET_NOSTR_KEY>\n"),
]

# (name, text) that must reach the provider unchanged.
UNTOUCHED = [
    # The suffix has to end the name.
    ("git config key", "GIT_CONFIG_KEY_0=commit.gpgSign"),
    ("git config keys", "GIT_CONFIG_KEY_10=core.hooksPath\nGIT_CONFIG_COUNT=11"),
    # References, code and comparisons are not values.
    ("shell reference", "FORGE_TOKEN=$FORGE_TOKEN"),
    ("code call", 'api_key = os.environ.get("API_KEY")'),
    ("comparison", 'if key == "abcdefghijkl":'),
    ("short value", "password: hunter2"),
    ("word ending in key", "monkey: bananabanana"),
    # Real lines of code and prose. A label is never restored, so a hit on one
    # of these blanks it for good.
    ("code object key", '{ key: "appearance.mode", value: "system", saved: true },'),
    ("code event key", 'new win.KeyboardEvent("keydown", { key: "ArrowRight" }),'),
    ("code storage key", 'const TOKEN_KEY = "buzz-plugins.github-ci.token.v1";'),
    ("code storage key, path", 'const MAP_KEY = "pii-redact/placeholders/v1";'),
    ("yaml flow key", '- { key: PasswordAuthentication, value: "no" }'),
    ("code parameter type", "suspend fun press(key: RemoteKey, times: Int): Boolean"),
    ("code field type", "secret: Uint8Array,"),
    ("prose after token:", "// path. It needs a token: REQUIRE_SIGNIN_VIEW answers an anonymous"),
    ("code reference in capitals", "  DATABRICKS_TOKEN: GATEWAY_TOKEN,\n"),
    ("code annotation in capitals", 'const FULL_KEY: ChipAddress = {'),
    # Documented as not caught: a bare hex token looks like a commit or an id.
    ("bare 40-hex", f"commit {HEX40}"),
    ("bare 64-hex", f"event {HEX64}"),
    # A label the client writes, for a secret it never sent.
    ("client-written label", "use <SECRET_VALUE> and <SECRET_NOSTR_KEY>"),
    ("short xai-looking id", "x-xai-token-auth: xai-grok-cli"),
]


def check(results, name, ok, detail):
    results.append((name, ok, detail))


def run_stream(chunks):
    """Drive the Chat Completions stream handler with one content delta per chunk."""
    import httpx
    from pii_redact_proxy.providers.chat_completions_streaming import proxy_chat_stream

    lines = [{"choices": [{"index": 0, "delta": {"content": c}}]} for c in chunks]
    lines.append({"choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]})
    body = "".join(f"data: {json.dumps(x)}\n\n" for x in lines) + "data: [DONE]\n\n"
    response = httpx.Response(200, content=body.encode())

    async def collect():
        out = []
        async for raw in proxy_chat_stream(response):
            for line in raw.decode().splitlines():
                if line.startswith("data: {"):
                    delta = json.loads(line[6:])["choices"][0].get("delta", {})
                    out.append(delta.get("content", ""))
        return "".join(out)

    return asyncio.run(collect())


def main() -> int:
    root = pathlib.Path(__file__).resolve().parent.parent
    work = tempfile.mkdtemp()
    pathlib.Path(work, "config.yml").write_text(CONFIG)
    os.chdir(work)
    sys.path.insert(0, str(root))

    from pii_redact_proxy.core import redactor
    from pii_redact_proxy.core.session import mapper

    results = []

    # Email first, so its placeholder is <EMAIL_1> whatever runs after.
    sent = redactor.redact(f"mail {EMAIL} now")
    check(results, "email out", sent == "mail <EMAIL_1> now", sent)
    back = redactor.de_redact("reply to <EMAIL_1>")
    check(results, "email back", back == f"reply to {EMAIL}", back)

    static_out = redactor.redact("ZZ_TOKEN=zz-static-value-0001")
    check(results, "static mapping keeps its label", static_out == "ZZ_TOKEN=<ZZSTATIC>", static_out)
    static_back = redactor.de_redact(static_out)
    check(results, "static mapping still restored",
          static_back == "ZZ_TOKEN=zz-static-value-0001", static_back)

    for name, text, expected in SECRETS:
        sent = redactor.redact(text)
        check(results, f"{name} out", sent == expected, sent)
        back = redactor.de_redact(sent)
        check(results, f"{name} never back", back == expected, back)

    for name, text in UNTOUCHED:
        sent = redactor.redact(text)
        check(results, f"{name} out", sent == text, sent)
        back = redactor.de_redact(text)
        check(results, f"{name} back", back == text, back)

    # No secret value may sit in the mapper, where /mappings and every
    # client's de-redaction read from.
    stored = set(mapper.get_mappings_snapshot())
    leaked = [name for name, text, _ in SECRETS if any(v in text for v in stored)]
    check(results, "no secret in the mapper", not leaked, leaked)

    # Back through a stream, split mid-label: the label is held across chunks
    # and arrives whole, never as a value; the email arrives restored.
    streamed = run_stream(["key is <SECRET_NOS", "TR_KEY> and mail <EMA", "IL_1> done"])
    expected = f"key is <SECRET_NOSTR_KEY> and mail {EMAIL} done"
    check(results, "stream split mid-label", streamed == expected, streamed)

    failures = [r for r in results if not r[1]]
    for name, ok, detail in results:
        print(f"{'ok  ' if ok else 'FAIL'}  {name}" + ("" if ok else f"\n        got: {detail!r}"))
    print(f"\n{len(results)} checks, {len(failures)} failing")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
