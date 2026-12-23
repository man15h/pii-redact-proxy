# pii-redact-proxy

A redacting reverse proxy that sits between an agent and a model provider. It
replaces sensitive strings with stable placeholders on the way out and restores
them on the way back, so a provider never sees the real values and the agent
never sees a placeholder.

Secrets are the exception: they are replaced and never restored. A secret
becomes a fixed label such as `<SECRET_NOSTR_KEY>` or `<SECRET_VALUE>`.
Nothing is stored for it, so a client that writes the label gets the label,
not someone else's secret. The patterns are in `core/secret_patterns.py`; no
value has to be configured for them. They match:

- a token or key with a known shape;
- any value of 8+ characters under a name in capitals ending in `TOKEN`,
  `KEY`, `SECRET` or `PASSWORD`, written as config: `NAME=value`, or
  `NAME: value` with the value quoted or ending the line;
- under any such name, `apiToken` and `deploy_token` included, a value that
  looks generated: a UUID, 20+ letters and digits, or base64.

The rest is left alone on purpose, because code is full of `key: "Enter"` and
a wrong hit is never undone. So a plain-word password under a lowercase name
or after a spaced `=` is not caught, nor is a 40-hex token or a 64-hex key
printed on its own, which looks like a commit hash or an event id.

It started as three near-duplicate FastAPI apps, one per provider. This repo
replaces them with one redaction core and one plugin per wire format, and the
characterization fixtures pin it to what those apps did on the wire.

## Shape

```
pii_redact_proxy/
  core/        session, redactor, recognizers, JSON traversal, ops routes
  providers/   anthropic, chatgpt, gemini, grok — behind one protocol
  __main__.py  PROVIDER=<name> selects the plugin
tests/
  characterization/   golden fixtures + the recorder that produced them
  import_check.py     every import line, with only presidio stubbed
  redaction_check.py  goldens for what is redacted and what comes back
```

```sh
PROVIDER=anthropic python -m pii_redact_proxy
PROVIDER=grok PORT=8083 python -m pii_redact_proxy
PROVIDER=chatgpt PORT=8084 python -m pii_redact_proxy
PROVIDER=gemini PORT=8085 python -m pii_redact_proxy
```

`config.yml` is not in the image. It lists what to redact (domains,
hostnames, usernames, paths, static mappings), so it stays with the
deployment and is mounted at `/app/config.yml`.

Providers differ in wire format and upstream, not in redaction. `grok` is the
OpenAI Chat Completions format pointed at xAI, with Grok Build's own header
family forwarded by prefix and a catch-all that refuses anything but GET on
paths it has no handler for. `chatgpt` is the OpenAI Responses API format
pointed at `chatgpt.com` instead of `api.openai.com`, with the codex-specific
auth headers forwarded wholesale rather than allowlisted (see the module
docstring for why) and the same GET-only catch-all as Grok.

`gemini` serves both surfaces the Gemini CLI uses, so one proxy covers either
way the CLI signs in:

| CLI auth (`selectedType`) | Point the CLI here with | Upstream | Paths |
|---|---|---|---|
| `gemini-api-key` | `GOOGLE_GEMINI_BASE_URL` | `generativelanguage.googleapis.com` | `/{v1beta,v1}/models/<model>:{generateContent,streamGenerateContent,countTokens}` |
| `oauth-personal` | `CODE_ASSIST_ENDPOINT` | `cloudcode-pa.googleapis.com` | `/v1internal:<method>` |

Both CLI variables accept a plain `http://` URL to any host. `UPSTREAM_BASE_URL`
moves the first upstream and `CODE_ASSIST_BASE_URL` the second. They are
independent on purpose: if Code Assist followed the API override, Google OAuth
tokens would go to whatever host that override names. Code Assist's setup methods (`loadCodeAssist`,
`onboardUser`, quota and settings calls) carry no prompt text and are forwarded
unchanged, by name. Every other non-GET path is refused, as in Grok.

What the redaction walk doesn't name is redacted: at every level of a request
a key is either left alone (settings, ids, function names, opaque signatures
and inline data), walked further, or redacted wholesale. The upstream path is
rebuilt from what the route matched, a model name outside `[A-Za-z0-9._-]` is
refused, and the only query parameter forwarded is `alt=sse`, which streaming
requires.

## Tests

The code carries PII correctness, and the parts that matter were hardened by
review before they had tests. So the fixtures were recorded from the original
apps *before* anything moved, and every change has to reproduce them byte for
byte. Gemini never had an original app, so its fixtures are hand-written to
the intended behaviour. How to run them: `tests/characterization/README.md`.

The fixtures stub the redactor, so what it redacts has its own goldens in
`tests/redaction_check.py`, run with the real Presidio: every secret pattern
on the way out, its label left alone on the way back, an email restored, and
both through a stream split mid-placeholder. Its docstring says how to run it.

## Build

`.github/workflows/build.yml` runs the import check, the fixtures and the
redaction goldens on every pull request and push. A push to `main` then
builds `linux/amd64` and pushes `ghcr.io/<owner>/<repo>` as `sha-<commit>` and
`latest`; the job summary prints the digest to pin. Nothing here deploys.
