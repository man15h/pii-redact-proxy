# Characterization fixtures

Golden recordings of how the legacy pii-proxy behaves on the wire, taken
**before** any code moves into this repo. Every later migration PR has to
reproduce them.

## Why record before refactoring

The apps being migrated carry PII correctness with almost no test coverage. A
fixture recorded from refactored code proves only that the refactor agrees with
itself; a fixture recorded from the code in production is the only thing that
can say the refactor changed nothing. So the recorder points at a legacy
checkout, not at this repo — hence `--app-path`.

## What a fixture holds

A redacting proxy has two observable surfaces, and a fixture captures both:

| Key | Meaning |
|-----|---------|
| `request` | what the client sent the proxy |
| `upstream` | what the proxy forwarded — proves the secret was replaced going out |
| `response` | what the proxy returned — proves the placeholder was restored coming back |

Volatile response headers (`date`, `server`, `content-length`,
`transfer-encoding`) are dropped so goldens don't churn.

## Running it

Needs only fastapi + httpx. No Presidio, no spaCy — `redactor` and `session`
are stubbed with a one-line substitution, so what these fixtures characterize
is the *apps*: message traversal, the header allowlist, the catch-all, SSE
carry and tool-call buffering. The recognizers are a separate concern with
their own coverage.

The recorder drives both tree shapes from one fixture set: the legacy tree keeps the
apps flat in a single directory, this repo puts them in a package so they can
share a core. `load_app` detects which it is given and registers the `redactor`
and `session` stubs under both module paths, so a golden never has to be
re-recorded just because a file moved.

### What these cannot see

Stubbing a module means its own import lines never execute. `core/redactor.py`
kept the legacy flat `from recognizers import ...` — correct in a directory of
sibling modules, unresolvable inside a package — and every gate here passed it,
because the file the fixtures load in its place has no such line. The container
was the first thing to actually run it, and it exited 1 on the first pull.

`tests/import_check.py` covers that: presidio is stubbed and nothing else, so
every module in the package is imported for real. The Dockerfile repeats the
check with the real dependencies, so an image that cannot start cannot be
pushed. Both run before these fixtures do — a byte-identical replay proves
nothing about code that will not import.

```sh
python3 -m venv /tmp/piichar && /tmp/piichar/bin/pip install fastapi httpx

# record (only when the baseline itself moves)
/tmp/piichar/bin/python characterize.py record \
    --app-path /path/to/legacy/app

# verify any tree against the goldens
/tmp/piichar/bin/python characterize.py verify --app-path /path/to/some/app
/tmp/piichar/bin/python characterize.py verify --app-path ... --provider openai
```

`verify` exits non-zero on any difference and prints them one per line, keyed
by JSON path.

## The sentinel

The secret is `zz-test-host.invalid` and its placeholder is `<ZZTESTREF_1>`,
deliberately not a realistic-looking placeholder. Agents editing these files
run *behind* a live pii-proxy, so a literal matching a real mapping gets
de-redacted on the way in and re-redacted on the way out, and the fixture stops
saying what it appears to say. Keep both sentinels obviously synthetic.

## The one fixture that records a leak

`anthropic/passthrough-forwards-unredacted` records the secret arriving at the
upstream in the clear. That is the baseline, not a harness fault: the catch-all
forwards unhandled paths with the body untouched, by design. It is the "before"
for the work that closes it, and when that lands the fixture changes — which is
the point. A golden that moves is a decision someone made; a golden that moves
silently is a leak.

## The goldens that no longer match the legacy apps

`anthropic/ops-version` was the first fixture edited by hand rather than
recorded, and the first this tree is *meant* to fail against a legacy
checkout. `/version` gained a second field, `build`, naming the image that is
answering:

```
.response.body.build: added ('unknown')
```

That is the whole expected difference. Verifying the legacy tree therefore
reports `10 cases, 1 differing` and that one line — any other case, or any
other path inside this one, is a regression.

It was edited rather than re-recorded on purpose. Re-recording it from this
repo would have made it a fixture recorded from the refactored code, which
proves only that the refactor agrees with itself, and the rule against that is
the reason these files exist. Editing it says the honest thing instead: this
value is intended, a person chose it, and the legacy apps do not produce it.

Why the field had to exist: the version constant travelled out of the legacy apps
unchanged, so both proxies report the same string and the payload cannot say
which code is serving. Harmless while the extracted proxy is a canary you reach
by a different name; not harmless after cutover, when "which code is answering
on 8082" is the question a rollback decision turns on.

The Grok set has two more, for the same reason. `grok/ops-version` carries the
same `build` edit. `grok/ops-mappings` is the leak being closed: the legacy
module answers `/mappings` with the raw placeholder-to-original map, every
secret the proxy has accumulated, to any LAN caller; the core answers with
placeholders and a four-character preview. The golden holds the core's shape,
edited by hand, so a port that carried the old route across would fail here
rather than ship it. `grok/unhandled-put-blocked` is the third: the branch
refused POST alone and forwarded a PUT body verbatim, so the golden could not
be recorded from it and is written by hand to the 501 the port answers.
Verifying the Grok reference tree therefore reports exactly those three cases
differing — the two ops cases only inside `.response.body`, and the PUT case
recording the secret arriving upstream.

The ChatGPT set has the same three, plus one more of its own.
`chatgpt/ops-version` and `chatgpt/ops-mappings` carry the same two edits as
Grok's, for the same reasons — `version` is unchanged (`2026-05-06-chatgpt.1`,
the string the legacy module actually shipped) but `build` is new, and
`/mappings` moves from the raw leak to the core's hardened shape.
`chatgpt/unhandled-put-blocked` is the same PUT gap as Grok's.
`chatgpt/unhandled-post-blocked` is the one case that is *also* a POST but is
still hand-written rather than recorded: the legacy module did refuse some
POSTs, but only under `/backend-api/codex/*` — a POST anywhere else forwarded
its body verbatim (the withdrawn `chatgpt__passthrough-forwards-unredacted`
fixture, recorded from the legacy apps at this repo's own commit 8efdc83, is that
leak, in evidence, the same way `anthropic/passthrough-forwards-unredacted`
is). The port tightens this to
match Grok's rule — refuse every unhandled non-GET, not just POST under one
prefix — so this golden could not be recorded from the legacy apps either.
`chatgpt/codex-responses`, `chatgpt/codex-responses-streaming-split-placeholder`
and `chatgpt/plugins-get-forwarded` are the three genuinely behavior-preserved
cases: recorded from legacy commit `75edef6^` (module `chatgpt_main`, plus its
`openai_main` and `openai_streaming` siblings the module imports from) and
replayed unchanged through the port. The streaming case has no fixture at any
legacy commit — the app was reviewed but never given one — so this is new
coverage recorded fresh against that same commit rather than carried across
from an existing golden; recording it needed the two sibling modules present
alongside `chatgpt_main.py`, same as running the app for real would.

One gap this set does not close: the exact codex-specific header names a live
Codex CLI sends (`originator`, `chatgpt-account-id`, `x-codex-turn-state`, and
others named in `providers/chatgpt.py`'s module docstring) were not
re-verified against the real binary — no Codex CLI was available in the
environment this port was done in. The header set the fixtures use is the one
the legacy apps' own recorded fixture used (`authorization`, `content-type`, plus a
marker header), carried across rather than freshly captured. This matters less
here than it would for an allowlist-based provider: `chatgpt.py` forwards every
header minus hop-by-hop instead of enumerating one (see the module docstring),
so an un-captured header name cannot be silently dropped — only the fixtures
under-represent what a real client actually sends. Whoever next has access to
the Codex CLI binary should run a capture and diff the real header set against
what's recorded here; if it drifts, re-record and say so in this file the way
the entries above do.

Verifying the ChatGPT reference tree (`--app-path` pointed at the legacy apps
`75edef6^`, with `chatgpt_main.py`, `openai_main.py` and `openai_streaming.py`
all present) therefore reports exactly two cases differing — the two ops cases,
inside `.response.body` only — plus the two hand-written cases
(`unhandled-post-blocked`, `unhandled-put-blocked`) recording the secret
arriving upstream, the same shape as Grok's reference-tree diff.

## Scope

Anthropic, Grok, ChatGPT and Gemini. The Grok goldens have no production baseline to
record from — the legacy branch they come from was reviewed and held
unmerged, and this repo is where it lands — so they were recorded from that
branch (`feat/grok-pii-proxy` at 405277d, module `openai_main`) and the port is
verified against them. The ChatGPT goldens were recorded against the legacy apps
commit `75edef6^` (the parent of the commit that deleted `chatgpt_main.py`
along with `openai_main.py`/`openai_streaming.py` in the Gitea migration) and
the port is verified against them the same way. The OpenAI (API-key) case has
no fixtures yet; it returns with whichever PR brings that half of the split in.
The recorder still drives the legacy tree, so nothing has to be reconstructed
from memory.

Gemini has no legacy app at all, so there is nothing to record from and no
reference leg. Its goldens are hand-written to what the provider is meant to
do. A golden that moves is still a decision, and the fixture diff still shows
it.

```sh
# the Grok reference leg, by hand at review: expect the three hand-edited
# cases differing and nothing else
/tmp/piichar/bin/python characterize.py verify --provider grok \
    --app-path /path/to/legacy-at-405277d/app

# the ChatGPT reference leg: expect the four hand-edited/tightened cases
# differing and nothing else (checkout must include chatgpt_main.py,
# openai_main.py and openai_streaming.py — chatgpt_main imports the other two)
/tmp/piichar/bin/python characterize.py verify --provider chatgpt \
    --app-path /path/to/legacy-at-75edef6~1/app
```

## Adding a case

Append to `cases.py`: the legacy app module to record from (`module` — for
Grok that is `openai_main`, the module the provider was ported out of), the
client request, and the reply the fake upstream should give (a dict for JSON,
a list for SSE; list items may be `(event_name, payload)` pairs where the
stream carries `event:` headers, as Anthropic's does). Then
`record --case <name>`.
