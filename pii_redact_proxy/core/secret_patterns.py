"""Secrets matched by pattern, replaced by a fixed label and never restored.

Everything else the proxy redacts goes into the shared mapper and comes back
for whoever writes its placeholder. That table is one per proxy, not one per
client, so a secret stored in it is handed to any client that writes
`<API_TOKEN_1>` — another agent's key included. A secret has no business
coming back: the client already holds it, and a model that needs it should
name the variable, not the value.

So a hit here becomes a label that names the kind of secret, the same label
every time, and nothing is stored. De-redaction finds no entry for it and
leaves it as written. No value is configured anywhere either: the shape or
the name around it is the whole recognizer.

Plain `re`, no Presidio: one ordered pass, and the goldens in
`tests/redaction_check.py` can say exactly what each pattern does.

Not caught, by design: a 40-hex token or a 64-hex key printed on its own. It
has the shape of a commit hash or an event id, and no pattern can tell them
apart. Printed as `NAME=value`, the name pattern catches it. Nor a value that
does not look generated under a lowercase name (`password: correct-horse`) or
after a spaced `=`: code is full of those, and a wrong hit cannot be undone.
"""

import re

# A trailing \b is wrong after [\w-]: a value ending in "-" would lose its
# last character. The leading lookbehind does the same job as \b without it.
_START = r"(?<![\w-])"

# The name rules' parts. A name is matched from its suffix, which follows a
# separator or stands alone, so "monkey" and "PUBKEY" are not names of a KEY.
# Matching the part in front of it too would be quadratic on a long dotted run.
_CAPS_NAME = r"(?<![A-Za-z0-9])(?:TOKEN|KEY|SECRET|PASSWORD)[\"']?"
_ANY_NAME = (
    r"(?:(?<![A-Za-z0-9])(?:TOKEN|KEY|SECRET|PASSWORD|token|key|secret|password)"
    r"|(?<=[a-z0-9])(?:Token|Key|Secret|Password))[\"']?")
# 8+ characters, none of them a quote, a bracket or a `$`: calls, templates
# and `$VAR` references are not values, and neither is a label already there.
_VALUE = r"(?P<secret>[^\s\"'`=$<(){}\[\],;][^\s\"'`(){}\[\],;<>$]{7,})"
_VALUE_END = r"(?=$|[\s\"'`,;])"
# What a generated value looks like: a UUID, 20+ letters and digits in a row
# with a digit among them, or 40+ characters of base64.
_GENERATED = (
    r"(?=[^\s\"'`,;]{0,200}?(?:"
    r"[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}"
    r"|(?=[A-Za-z]*[0-9])[A-Za-z0-9]{20}"
    r"|(?=[A-Za-z+/]*[0-9])[A-Za-z0-9+/]{40}))")

# (label, pattern). A pattern with a `secret` group replaces that group only,
# so the name or keyword in front stays readable. Order matters: the specific
# shapes run first, so a known token is labelled by kind wherever it sits; the
# name and keyword patterns run last and leave a value that is already a label
# alone.
_PATTERNS: list[tuple[str, re.Pattern]] = [
    # Nostr private keys: bech32, "nsec1" + 58 characters.
    ("NOSTR_KEY", re.compile(_START + r"nsec1[02-9ac-hj-np-z]{58}(?![\w-])")),
    # Plane API tokens: "plane_api_" + 32 hex.
    ("PLANE_TOKEN", re.compile(_START + r"plane_api_[0-9a-f]{32}(?![\w-])")),
    # Google API keys: "AIza" + 35.
    ("GOOGLE_API_KEY", re.compile(_START + r"AIza[0-9A-Za-z_\-]{35}(?![\w-])")),
    # Google OAuth access tokens.
    ("GOOGLE_ACCESS_TOKEN", re.compile(_START + r"ya29\.[0-9A-Za-z_\-]{20,}")),
    # Google OAuth refresh tokens: "1//" + the token.
    ("GOOGLE_REFRESH_TOKEN", re.compile(r"(?<![\w/:])1//[0-9A-Za-z_\-]{30,}")),
    # Anthropic API keys and Claude login tokens: sk-ant-api03-, sk-ant-oat01-,
    # sk-ant-ort01-, sk-ant-admin01-.
    ("ANTHROPIC_KEY", re.compile(_START + r"sk-ant-[a-z]+\d{2}-[\w\-]{20,}")),
    # xAI API keys: "xai-" + 80.
    ("XAI_KEY", re.compile(_START + r"xai-[0-9A-Za-z_]{40,}")),
    # OpenAI-style keys.
    ("OPENAI_KEY", re.compile(r"\bsk-[A-Za-z0-9]{20,}\b")),
    # GitHub tokens (classic & fine-grained).
    ("GITHUB_TOKEN", re.compile(r"\b(?:ghp|gho|ghs|ghu|github_pat)_[A-Za-z0-9_]{20,}\b")),
    # GitLab tokens.
    ("GITLAB_TOKEN", re.compile(r"\bglpat-[A-Za-z0-9\-_]{20,}")),
    # AWS access keys.
    ("AWS_KEY", re.compile(r"\bAKIA[A-Z0-9]{16}\b")),
    # By name, for the secrets with no shape of their own. The label is never
    # restored, so a hit on ordinary code blanks it for good: these rules give
    # up some reach to leave code alone. The suffix has to end the name, so
    # GIT_CONFIG_KEY_0=user.email passes.
    #
    # A name in capitals, written the way env output, env files, YAML and JSON
    # write it: any value. `const MAP_KEY = "a/b"` has a space before the `=`
    # and passes. After a colon a value is quoted or ends its line, because
    # `API_KEY: OTHER_KEY,` and `FULL_KEY: SomeType = x` are code.
    ("VALUE", re.compile(_CAPS_NAME + r"=[\"']?" + _VALUE + _VALUE_END, re.MULTILINE)),
    ("VALUE", re.compile(_CAPS_NAME + r"[ \t]*:[ \t]*[\"']" + _VALUE + r"(?=[\"'])")),
    ("VALUE", re.compile(
        _CAPS_NAME + r"[ \t]*:[ \t]+" + _VALUE + r"(?=[ \t]*(?:#.*)?\r?$)", re.MULTILINE)),
    # Any name and any spacing, when the value looks generated. `key: "Enter"`
    # and `secret: Uint8Array` pass; `deploy_token: <40 hex>` does not.
    ("VALUE", re.compile(
        _ANY_NAME + r"[ \t]*[:=](?![:=])[ \t]*[\"']?" + _GENERATED + _VALUE + _VALUE_END,
        re.MULTILINE)),
    # A long token after bearer/token/authorization. [ \t] only — \s matched
    # newlines and fused a trailing "token" word with an unrelated string on
    # the next line.
    ("BEARER_TOKEN", re.compile(
        r"(?i)(?:bearer|token|authorization)[: \t]+(?P<secret>[A-Za-z0-9\-_\.]{30,})")),
]


def label(kind: str) -> str:
    return f"<SECRET_{kind}>"


def redact_secrets(text: str) -> tuple[str, list[str]]:
    """Replace every secret in text with its label. Returns the text and the kinds hit."""
    hits = []
    for kind, pattern in _PATTERNS:
        replacement = label(kind)

        def _sub(m: re.Match) -> str:
            hits.append(kind)
            if "secret" not in pattern.groupindex:
                return replacement
            start, end = m.span("secret")
            return m.string[m.start():start] + replacement + m.string[end:m.end()]

        text = pattern.sub(_sub, text)
    return text, hits
