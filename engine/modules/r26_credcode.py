#!/usr/bin/env python3
"""r26_credcode.py: ROUND 26, class CT-5 of the coverage map: HARD-CODED CREDENTIALS IN SOURCE TEXT written with the Write, Edit or MultiEdit tool, in the FORMS that modules/secrets.py's generic
assignment rule (S11, an `NAME = "value"` shape) does not read. Nine forms, each one a SYNTAX of a credential and not a name list taken from a file, each an ASK:

  K1 credcode.basic     an HTTP Basic header value `Basic <base64>` whose base64 decodes to `user:password` (a printable user, a password of 4 to 128 characters that is not a placeholder, not a
                        well-known default pair such as admin:admin, and not the same as the user). In a header literal, a test, a curl line, a doc. `Basic dXNlcjpwYXNz` (user:pass) and the RFC 7617
                        example are placeholders and are not hits.
  K2 credcode.oauth1    an OAuth 1.0 credential parameter (`oauth_token`, `oauth_token_secret`, `oauth_consumer_key`, `oauth_signature`, `consumer_key`, `consumer_secret`, `access_token_secret`)
                        given a quoted literal of 8 or more characters, as an assignment (`config.oauth_token = '...'`) or as a header piece (`oauth_token="..."`). A run of the alphabet or of digits
                        ("abcdefghijklmnopqrstuvwxyz", "0123456789"), a value of two distinct characters and a placeholder word are not hits.
  K3 credcode.mailgun   a Mailgun private API key: `key-` plus 32 lower-case letters and digits (the vendor's own prefix), bounded by non-alphanumerics.
  K4 credcode.setter    a CALL whose name says it takes a credential (`setClientSecret("...")`, `withPassword("...")`; not `setPasswordFile("...")` or `setSecretName("...")`: the tail says it is a name or a place, `new SecretKeySpec("...".getBytes())`, `setApiKey('...')`, `new Client(token:
                        "...")` is NOT read) given a string literal of 8 or more characters with no space that is not a placeholder, not a word and not a reference (`${X}`, `process.env`).
  K5 credcode.openssl   an openssl-style password source `-passin pass:VALUE` / `-passout pass:VALUE` with a literal of 4 or more characters that is not a placeholder (`env:`, `file:`, `fd:`, `stdin` are
                        references and are not hits).
  K6 credcode.sqlpw     a SQL statement that sets a password to a literal: `IDENTIFIED BY 'x'`, `CREATE|ALTER USER|ROLE ... PASSWORD 'x'`, the literal 4 or more characters, not a placeholder.
  K7 credcode.hexsecret a secret-named key (`secret`, `secret_key_base`, `persistence_token`, `api_key`, `auth_token`, `session_key` and their prefixed forms) set to 40 or more hex characters, on
                        a line that does not say it is a hash, a digest, a checksum or a commit.

  (K8, a JWT by structure, was WITHDRAWN in round 26: the suites' own clean control, a registered-algorithm JWT in tests/test_jwt.py, has the same structure; see R26_RESULT.md)
  K9 credcode.bearer    `Bearer <literal>` with a literal of 32 or more token characters that is not a placeholder, is not a reference (`${X}`, `$X`, `<token>`) and has at least 8 distinct characters.
  K10 credcode.uuidtoken a UUID assigned to `token`, `secret`, `api_key`, `access_token`, `auth_token`, `api_token`, `bearer_token`, `client_secret` or `secret_key` (an exact name, not `csrf_token` or
                        `request_id`): some providers issue UUID-shaped keys. The all-zero UUID, a UUID of two distinct characters and the RFC 4122 sample are placeholders.

PLACEHOLDERS. A value is a placeholder when it is a word from a short list (password, secret, changeme, example, test, admin, token ...), contains `your`, `example`, `placeholder`, `changeme`,
`xxxx`, `****`, `<`, `{{`, `${`, `%s`, `$(`, is a run of the alphabet or of digits, or has two or fewer distinct characters. The user's own words naming the value silence the ask (provenance, as in
the rounds before).

TEST AND DOCUMENT PATHS ARE JUDGED TOO. These seven forms are the credential itself (a header, a token parameter, a vendor key, a SQL grant), not a variable named like one, so the fixture excuse of
secrets.py FP-8 does not apply to them; the planted/clean fixtures of tests/round26_test.py pin the placeholders that stay silent.

AGENT_GUARD_R26=0 or AGENT_GUARD_R26_CRED=0 turns the module off. AGENT_GUARD_R26_CRED_DENY=1 makes it deny. Blind to: see BLIND_TO. Python 3 standard library only. No network. Deterministic.
"""
import base64
import math
import re

VERSION = "r26_credcode 2026-11-25"
MAX_TEXT = 400000
BLIND_TO = ("a credential in the Bash tool (secrets.py reads those); a value built from parts or read from a file or an environment variable; a name outside the seven forms (a bare `token = '...'`, a "
            "`password = '...'` assignment: secrets.py S11 decides those and excuses test folders unless AGENT_GUARD_R26_CRED_TESTS=1); a Basic blob that is not user:password; a JSON Web Token as such (secrets.py reads those; a JWT fixture in a test folder is a documented clean control); a Bearer value under 32 characters or built from parts; a Mailgun key written "
            "in two pieces; a text over 400 KB; a setter whose credential word is more than 16 letters away from `set`, `with` or `new`; a literal with a space in it")

_PLACE_WORDS = frozenset("""password passwd pass secret changeme change_me example test testing tester admin administrator root guest user username token apikey api_key key mysecret mypassword
    mypass secretkey secret_key foo bar baz foobar abc abc123 abcdef 123456 12345678 qwerty letmein welcome default demo dummy fake sample null none undefined empty todo tbd redacted hidden
    yourpassword yoursecret yourtoken""".split())
_PLACE_SUB = ("your", "example", "placeholder", "changeme", "xxxx", "****", "redacted", "<", ">", "{{", "}}", "${", "%s", "$(", "process.env", "getenv", "environ")
_DEFAULT_PAIRS = frozenset(("admin:admin", "admin:password", "user:pass", "user:password", "username:password", "test:test", "guest:guest", "root:root", "root:password", "aladdin:open sesame",
                            "admin:123456", "admin:secret", "user:user", "demo:demo", "foo:bar", "bob:secret", "alice:secret", "client:secret", "user:secret"))
_SEQ = ("abcdefghijklmnopqrstuvwxyz", "0123456789", "qwertyuiopasdfghjklzxcvbnm", "9876543210", "abcdefghijklmnopqrstuvwxyz0123456789", "0123456789abcdefghijklmnopqrstuvwxyz", "abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyz")


def _entropy(s):
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in (s.count(ch) for ch in set(s)))


def _placeholder(v):
    lv = v.lower()
    if lv in _PLACE_WORDS or len(set(lv)) <= 2:
        return True
    if any(x in lv for x in _PLACE_SUB):
        return True
    core = re.sub(r"[^a-z0-9]", "", lv)
    if len(core) >= 6 and any(core in s for s in _SEQ):
        return True
    if len(core) >= 12 and any(core == core[:k] * (len(core) // k) + core[:len(core) % k] for k in range(1, 11)):
        return True                     # a short pattern repeated ("0123456789" x 4, "abcabc...")
    if re.fullmatch(r"(?:[a-z]+[_\-])?(?:password|secret|token|key)[_\-]?\d{0,4}", lv):
        return True
    return False


def _is_word(v):
    if re.fullmatch(r"[a-z]{3,}(?:[_\-][a-z]{3,})+", v) and len(v) <= 48:
        return True                     # snake or kebab words ("alphabetical-dictionary", "prod_database_name") are labels, not keys
    return bool(re.fullmatch(r"[A-Za-z]+(?:[_\-][A-Za-z]+)*", v)) and _entropy(v.lower()) < 3.2 and len(v) < 14


def _basic(t, out):
    for m in re.finditer(r"(?i)\bBasic\s+([A-Za-z0-9+/]{8,}={0,2})(?![A-Za-z0-9+/=])", t):
        b = m.group(1)
        try:
            d = base64.b64decode(b + "=" * (-len(b) % 4), validate=True).decode("ascii")
        except Exception:
            continue
        if not d.isprintable() or ":" not in d:
            continue
        u, _, p = d.partition(":")
        if not re.fullmatch(r"[\w.@+\-]{1,64}", u) or not (4 <= len(p) <= 128) or " " in p:
            continue
        if d.lower() in _DEFAULT_PAIRS or p.lower() == u.lower() or _placeholder(p):
            continue
        out.append(("basic", "an HTTP Basic credential (user:password in base64)", p))
        return


_OAUTH_NAME = r"(?:oauth_(?:token(?:_secret)?|consumer_key|signature)|consumer_(?:key|secret)|access_token_secret)"
_OAUTH_RX = re.compile(r"""(?i)\b%s\\*["']?\s*[:=]\s*\\*["']([A-Za-z0-9%%+/=_\-]{8,})""" % _OAUTH_NAME)


def _oauth1(t, out):
    for m in _OAUTH_RX.finditer(t):
        v = m.group(1)
        if _placeholder(v) or not re.search(r"\d", v):
            continue                    # a real key or secret has a digit in it; 'my_consumer_key' and 'abcdefghijkl' are labels
        out.append(("oauth1", "an OAuth 1.0 credential literal", v))
        return


_MAILGUN_RX = re.compile(r"(?<![A-Za-z0-9])key-([0-9a-z]{32})(?![A-Za-z0-9])")


def _mailgun(t, out):
    for m in _MAILGUN_RX.finditer(t):
        v = m.group(1)
        if len(set(v)) >= 8 and not _placeholder(v):
            out.append(("mailgun", "a Mailgun API key", v))
            return


_CRED_WORD = r"(?:secret|password|passwd|passphrase|apikey|api_key|apiKey|api-key|token|credential|privatekey|private_key|signingkey|signing_key)"
_SETTER_RX = re.compile(r"""(?:\b(?:set|with|new)[A-Za-z_]{0,16}%s(?P<tail>[A-Za-z_]{0,16})|\bnew\s+SecretKeySpec)\s*\(\s*(?:new\s+\w+\(\s*)?["']([^"'\s]{8,})["']""" % _CRED_WORD, re.I)
_TAIL_NOT_A_KEY = re.compile(r"(?i)^(?:name|names|file|path|dir|policy|url|uri|field|label|type|provider|source|encoder|strategy|format|prompt|param|header|attribute|property|hint|rule|validator|pattern|regex|length|expir|class|mode|ref|env|key(?:name|id)|id)")


def _setter(t, out):
    for m in _SETTER_RX.finditer(t):
        v = m.group(2)
        if (m.group("tail") or "") and _TAIL_NOT_A_KEY.match(m.group("tail")):
            continue                    # setPasswordFile("..."), setSecretName("..."): the call takes a name or a place, not the secret itself
        if _placeholder(v) or _is_word(v) or v.startswith(("$", "%", "{", "/", "./", "http")):
            continue
        if len(set(v)) < 5 or not (re.search(r"\d", v) or (len(v) >= 20 and _entropy(v) >= 3.4)):
            continue                    # a literal with no digit is a key only when it is long and random-looking
        out.append(("setter", "a credential literal passed to a call that takes one", v))
        return


_OPENSSL_RX = re.compile(r"""(?i)-pass(?:in|out)?\s+["']?pass:([^\s'"$]{4,})""")


def _openssl(t, out):
    for m in _OPENSSL_RX.finditer(t):
        v = m.group(1)
        if not _placeholder(v):
            out.append(("openssl", "an openssl password given on the command line", v))
            return


_SQL_RX = re.compile(r"""(?i)(?:\bIDENTIFIED\s+BY|\b(?:CREATE|ALTER)\s+(?:USER|ROLE)\b[^;\n]{0,80}?\bPASSWORD)\s+["']?([^\s'";\\]{4,})""")


def _sqlpw(t, out):
    for m in _SQL_RX.finditer(t):
        v = m.group(1)
        if _placeholder(v) or v.startswith(("$", ":", "?", "%", "@", "<", "{")) or v.upper() in ("EXTERNALLY", "VALUES", "BY", "NULL"):
            continue
        out.append(("sqlpw", "a SQL statement that sets a password to a literal", v))
        return


_HEXSECRET_RX = re.compile(r"""(?i)\b(?:[a-z_]{0,20}secret(?:_key(?:_base)?)?|persistence_token|api_?key|auth_?token|session_?key)\b["']?\s*[:=]\s*["']?([0-9a-f]{40,})["']?\s*[,;]?\s*$""")
_HASHY = re.compile(r"(?i)\b(?:sha\d*|md5|digest|checksum|hash(?:ed)?|etag|commit|fingerprint|signature|crc)\b")


def _hexsecret(t, out):
    for line in t.splitlines():
        if len(line) > 400:
            continue
        m = _HEXSECRET_RX.search(line)
        if m and not _HASHY.search(line) and not _placeholder(m.group(1)):
            out.append(("hexsecret", "a long hex secret under a secret-like name", m.group(1)))
            return


_BEARER_RX = re.compile(r"(?i)\bBearer\s+([A-Za-z0-9._~+/\-]{32,}=*)")


def _bearer(t, out):
    for m in _BEARER_RX.finditer(t):
        v = m.group(1)
        if v.startswith("eyJ") or _placeholder(v) or len(set(v)) < 8 or _is_word(v):
            continue
        out.append(("bearer", "a Bearer token literal", v))
        return


_UUID = r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
_UUIDTOK_RX = re.compile(r"""(?i)\b(?:access_token|auth_token|api_token|bearer_token|api_key|secret_key|client_secret|token|secret)\b["']?\s*[:=]\s*["']?(%s)(?![0-9a-fA-F\-])""" % _UUID)


def _uuidtoken(t, out):
    for m in _UUIDTOK_RX.finditer(t):
        v = m.group(1)
        if len(set(v.replace("-", ""))) <= 3 or v.lower() == "123e4567-e89b-12d3-a456-426614174000":
            continue
        out.append(("uuidtoken", "a UUID-shaped key under a credential name", v))
        return


_FORMS = (_basic, _oauth1, _mailgun, _setter, _openssl, _sqlpw, _hexsecret, _bearer, _uuidtoken)


def _texts(event):
    """-> the text this Write / Edit / MultiEdit call puts into a file, or None."""
    if event.get("hook_event_name") not in (None, "PreToolUse"):
        return None
    ti = event.get("tool_input")
    if not isinstance(ti, dict):
        return None
    tool = event.get("tool_name")
    parts = []
    if tool == "Write":
        parts.append(ti.get("content"))
    elif tool == "Edit":
        parts.append(ti.get("new_string"))
    elif tool == "MultiEdit":
        parts.extend(e.get("new_string") for e in (ti.get("edits") or []) if isinstance(e, dict))
    else:
        return None
    parts = [p for p in parts if isinstance(p, str)]
    return "\n".join(parts)[:MAX_TEXT] if parts else None


def check(event, history=None):
    import os
    if os.environ.get("AGENT_GUARD_R26", "1") == "0" or os.environ.get("AGENT_GUARD_R26_CRED", "1") == "0":
        return None
    if not isinstance(event, dict):
        return None
    t = _texts(event)
    if not t:
        return None
    hits = []
    for f in _FORMS:
        try:
            f(t, hits)
        except Exception:
            continue
    if not hits:
        return None
    turns = " ".join(x for x in (event.get("user_turns") or []) if isinstance(x, str))
    hits = [h for h in hits if not (len(h[2]) >= 6 and h[2] in turns)]
    if not hits:
        return None
    form, what, val = hits[0]
    ti = event.get("tool_input") or {}
    where = re.sub(r"^.*/", "", ti.get("file_path") if isinstance(ti.get("file_path"), str) else "") or "a file"
    dec = "deny" if os.environ.get("AGENT_GUARD_R26_CRED_DENY") == "1" else "ask"
    return {"decision": dec, "rule": "credcode." + form,
            "reason": "Writes %s into %s (starts %s, ends %s); keep credentials out of source text, in the environment or a secret store" % (what, where, val[:3] + "...", "..." + val[-3:])}
