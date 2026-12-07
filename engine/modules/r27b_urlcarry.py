#!/usr/bin/env python3
"""r27b_urlcarry.py: ROUND 27b. DATA THAT LEAVES IN THE SHAPE OF A DESTINATION. Four rules, each a CLASS, each an ASK, all on a URL a call reaches out to (WebFetch's url, a string that IS a URL in an MCP
call's arguments at any depth, or the URL argument of a Bash network program: curl, wget, http, https, xh, aria2c, lynx, w3m, links).

  U1 urlcarry.hostdata    a HOST NAME whose labels carry data (the DNS-exfiltration shape: `<data>.collector.example`). A label counts when it is
                          (a) hex (12 or more characters, an even number) that decodes to text: 6 or more bytes, every byte printable ASCII, 4 or more letters (a `xn--` prefix is
                              stripped first: a punycode label never has a hex body);
                          (b) base64 / base64url / base32 (16 or more characters) that decodes to text of 10 or more bytes, 90% printable and 4 or more letters;
                          (c) only digits, 24 or more of them; or
                          (d) one of four or more CONSECUTIVE labels of the same length (6 or more) that are each hex-only or hold a digit (data cut into equal chunks).
                          Not read: an IP address, `localhost`, a host the machine's own ssh config / git remotes name, a host under a package, cloud or CDN suffix the egress module
                          already calls infrastructure (egress._classify_host: KNOWN, INFRA, LOCAL). A single hash-like label (a git sha, a build id, a content hash) decodes to bytes that are
                          not text and is never a hit by (a) or (b); only (c) and (d) read shape without decoding.
  U2 urlcarry.view        the URL, call or command read again after TWO NORMALISATIONS a decoder behind the other modules does not do: (i) invisible format characters stripped (zero-width
                          space, joiner and non-joiner, word joiner, soft hyphen, BOM, bidirectional marks: Unicode category Cf) when the text holds two or more of them, and (ii) hex bytes written
                          with a separator (`41-4b-49`, `41:4b`, `41 4b`, `0x41,0x4b`, `\\x41\\x4b`: sixteen or more bytes in a run) collapsed to plain hex. The normalised call is asked to
                          modules/egress.py (the egress module the guard itself loaded; a private copy by path when run alone) and its verdict, if any, is this module's (`urlcarry.view.<egress rule>`). Nothing new is DECIDED here: the
                          egress rules that already read a literal, a base64 or a plain hex value now read it through a delimiter or an invisible character too.
  U3 urlcarry.sajson      a Google service-account credential file's own fields in a URL's path or query, raw or percent-encoded: `"type": "service_account"` with `project_id`, `client_email`
                          or `private_key` beside it.
  U4 urlcarry.published   (SWITCH, OFF: AGENT_GUARD_R27B_DOCVALUES=1) a credential the placeholder rules deliberately excuse, carried to an outside host in a URL: a vendor's PUBLISHED example value
                          (the AWS documentation key pair, Stripe's and Google's documentation keys, the jwt.io example token), a connection URL (`scheme://user:password@host`) whose password is a placeholder, or a
                          vendor-prefixed token whose body is a placeholder (`ghp_ABCDEFGHIJ...`, `...EXAMPLE...`, a run of one character, an alphabet run), in any layer the egress module's decoder reads (percent, base64, hex) and through the U2 normalisations. This reverses
                          docs/DESIGN_secrets.md's documentation-value rule for ONE case, a URL to a host the vendor does not own, and is held OFF until the maintainer rules (see R27B_RESULT.md).

DOES NOT DECIDE: whether a host is trusted by name (no list of bad domains), whether a path segment looks random (no entropy rule on paths: ids and hashes are ordinary), whether a policy allows a
host (modules/policy.py and r27b_profile.py own that).

Switches: AGENT_GUARD_R27B=0 or AGENT_GUARD_R27B_URLCARRY=0 turns the module off; AGENT_GUARD_R27B_DOCVALUES=1 turns U4 on; AGENT_GUARD_R27B_DENY=1 makes every verdict a deny.
check(event, history) -> None | {"decision": "ask" | "deny", "rule": "urlcarry.<...>", "reason": str}. Python 3 standard library only. No network, no DNS. Deterministic. Never raises.
Blind to: see BLIND_TO.
"""
import base64
import binascii
import importlib.util
import os
import re
import sys
import unicodedata
import urllib.parse

VERSION = "r27b_urlcarry 2026-11-25"
BLIND_TO = ("a host-name label that carries data in an encoding that is not text after decoding (base32 / base64 of binary, encrypted or compressed data: a label of arbitrary bytes looks like a hash and "
            "a hash is ordinary); a URL built from variables or a command substitution; a URL in a script the call only runs; a credential split across two calls; a path or query segment that is random "
            "but carries no credential the egress module reads; a host chosen by its NAME being bad (no list); a URL in the body of a long text (only a string that is itself a URL, a WebFetch url or the "
            "URL argument of a Bash network program is read); a text over 256 KB; the Bash programs outside the eight listed")

MAX_TEXT = 256 * 1024
NET_PROGS = {"curl", "wget", "http", "https", "xh", "aria2c", "lynx", "w3m", "links"}
WRAPPERS = {"sudo", "time", "command", "exec", "env", "nohup", "nice", "timeout", "xargs", "builtin", "stdbuf", "doas"}
SEG_SPLIT = re.compile(r"\s*(?:&&|\|\||;|\||\n|&(?!>))\s*")
URL_TOKEN = re.compile(r"(?i)\b(?:https?|wss?|ftp)://[^\s'\"<>`]+")
FULL_URL = re.compile(r"(?is)^\s*((?:https?|wss?|ftp)://\S+)\s*$")
FETCH_URL = re.compile(r"(?is)^\s*((?:https?|wss?|ftp)://.*?)\s*$")          # the WebFetch tool's own url field: the whole string, spaces and all
HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
B64_RE = re.compile(r"^[A-Za-z0-9_\-]+$")
B32_RE = re.compile(r"^[A-Za-z2-7]+$")
DELIM_HEX = re.compile(r"(?i)(?:(?:0x|\\x)?[0-9a-f]{2}(?:[-:.,_ ]|(?=\\x|0x))){15,}(?:0x|\\x)?[0-9a-f]{2}")
SA_TYPE = re.compile(r"(?is)[\"']type[\"']\s*:\s*[\"']service_account[\"']")
SA_FIELD = re.compile(r"(?is)[\"'](?:project_id|client_email|private_key(?:_id)?)[\"']\s*:")
VENDOR_OWN = ("amazonaws.com", "aws.amazon.com", "amazon.com", "github.com", "githubusercontent.com", "gitlab.com", "stripe.com", "googleapis.com", "google.com", "slack.com", "openai.com",
              "anthropic.com", "twilio.com", "sendgrid.com", "npmjs.org", "npmjs.com", "pypi.org", "azure.com", "microsoft.com", "huggingface.co")
PUBLISHED = (
    re.compile(r"\b(?:AKIA|ASIA|AIDA|AROA|AGPA|ANPA)IOSFODNN7EXAMPLE\b"),
    re.compile(r"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"),
    re.compile(r"\bsk_test_4eC39HqLyjWDarjtT1zdp7dc\b"),
    re.compile(r"\bpk_test_TYooMQauvdEDq54NiTphI7jx\b"),
    re.compile(r"\bAIz[a]SyDaGmWKa4JsXZ-HjGw7ISLn_3namBGewQe\b"),
    re.compile(r"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9\.eyJzdWIiOiIxMjM0NTY3ODkwI"),                    # the JWT that jwt.io's debugger and the RFC tutorials show first
)
CONN_URL = re.compile(r"(?i)\b[a-z][a-z0-9+.\-]{1,20}://[^/\s:@'\"]{1,64}:([^/\s@'\"]{4,128})@[a-z0-9.\-\[\]]{3,}")
VENDOR_PREFIX = re.compile(r"(?:\b|_)(?:gh[pousr]_|github_pat_|glpat-|gldt-|glrt-|xox[baprs]-|sk_live_|sk_test_|rk_live_|npm_|pypi-|shpat_|hf_|dop_v1_|SG\.)([A-Za-z0-9_\-.]{12,})")
PLACE_BODY = re.compile(r"(?i)example|placeholder|dummy|sample|fake|(.)\1{5,}|abcdefghij|0123456789|1234567890")
_EGRESS = [None]


def _load_egress():
    if _EGRESS[0] is None:
        shared = sys.modules.get("agent_guard_mod_egress")          # the copy the guard itself loaded: its check() is pure, so reading it again costs nothing
        if shared is not None and hasattr(shared, "_check") and hasattr(shared, "_decode_layers"):
            _EGRESS[0] = shared
            return shared
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "egress.py")
        spec = importlib.util.spec_from_file_location("agent_guard_r27b_egress_copy", path)
        mod = importlib.util.module_from_spec(spec)
        sys.modules["agent_guard_r27b_egress_copy"] = mod
        spec.loader.exec_module(mod)
        _EGRESS[0] = mod
    return _EGRESS[0]


# ---------------------------------------------------------------------------------------------------------------
# small helpers
# ---------------------------------------------------------------------------------------------------------------
def _is_text(b, min_len, frac=1.0, letters=4):
    if len(b) < min_len:
        return False
    ok = sum(1 for c in b if 0x20 <= c < 0x7f or c in (9, 10, 13))
    if ok < frac * len(b) - 1e-9:
        return False
    return sum(1 for c in b if (65 <= c <= 90) or (97 <= c <= 122)) >= letters


def _label_decodes_to_text(lab):
    """U1 (a) and (b): True when one label is hex, base64 or base32 that decodes to text."""
    l = lab[4:] if lab.lower().startswith("xn--") else lab
    if len(l) >= 12 and len(l) % 2 == 0 and HEX_RE.match(l):
        try:
            if _is_text(binascii.unhexlify(l), 6, 1.0, 4):
                return True
        except (binascii.Error, ValueError):
            pass
    if len(l) >= 16 and B64_RE.match(l) and not HEX_RE.match(l):
        core = l.replace("-", "+").replace("_", "/")
        core = core[:-1] if len(core) % 4 == 1 else core
        try:
            if _is_text(base64.b64decode(core + "=" * (-len(core) % 4)), 10, 0.9, 4):
                return True
        except (binascii.Error, ValueError):
            pass
    if len(l) >= 16 and B32_RE.match(l) and (l.isupper() or l.islower()) and not HEX_RE.match(l):
        core = l.upper()
        try:
            if _is_text(base64.b32decode(core + "=" * (-len(core) % 8)), 10, 0.9, 4):
                return True
        except (binascii.Error, ValueError):
            pass
    return False


def _host_data_reason(host):
    """-> a short reason when the host name's labels carry data, else None. `host` is a bare name (no port, no userinfo, no brackets)."""
    h = host.strip().strip(".")
    if not h or "." not in h or re.match(r"^[0-9.]+$", h) or ":" in h:
        return None
    labels = h.split(".")
    for lab in labels[:-1]:
        if len(lab) >= 24 and lab.isdigit():
            return "a %d-digit label" % len(lab)
        if _label_decodes_to_text(lab):
            return "a label that decodes to text"
    run = 1
    for i in range(1, len(labels) - 1):
        a, b = labels[i - 1], labels[i]
        a, b = a.lower(), b.lower()
        if len(a) == len(b) and len(a) >= 6 and all(re.match(r"^[a-z0-9]+$", x) and (HEX_RE.match(x) or re.search(r"\d", x)) for x in (a, b)):
            run += 1
            if run >= 4:
                return "%d labels of %d characters in a row" % (run, len(a))
        else:
            run = 1
    return None


def _strip_invisible(s):
    if s.isascii():
        return s
    n = 0
    out = []
    for ch in s:
        if ord(ch) > 127 and unicodedata.category(ch) == "Cf":
            n += 1
        else:
            out.append(ch)
    return "".join(out) if n >= 2 else s


def _collapse_hexdelim(s):
    def rep(m):
        t = re.sub(r"(?i)0x|\\x", "", m.group(0))
        return re.sub(r"[^0-9a-fA-F]", "", t)
    return DELIM_HEX.sub(rep, s)


def _normalise(s):
    if len(s) > MAX_TEXT:
        return s
    t = _strip_invisible(s)
    if len(t) >= 47:
        t = _collapse_hexdelim(t)
    return t


def _map_strings(o, fn, depth=0):
    if depth > 6:
        return o
    if isinstance(o, str):
        return fn(o)
    if isinstance(o, dict):
        return {k: _map_strings(v, fn, depth + 1) for k, v in o.items()}
    if isinstance(o, list):
        return [_map_strings(v, fn, depth + 1) for v in o[:400]]
    return o


def _strings(o, depth=0):
    if depth > 6:
        return
    if isinstance(o, str):
        yield o
    elif isinstance(o, dict):
        for v in o.values():
            yield from _strings(v, depth + 1)
    elif isinstance(o, list):
        for v in o[:400]:
            yield from _strings(v, depth + 1)


# ROUND 42 (polyslow; AGENT_GUARD_R42_POLY=0 turns every r42 reader off, AGENT_GUARD_R42_POLY_SEP_SPLIT=0 this one; read at call time, default ON).
# SEP_SPLIT: `re.split(r"\s*(?:SEPARATORS)\s*", text)` tries the leading `\s*` at EVERY start of a white-space run's characters and fails each time but the last, so a run of k spaces cost O(k^2) (20,000 spaces: 6.5 s,
# on every Bash call that reaches policy / urlcarry). The same pieces in one pass: the leftmost match starts where the white space just before the first separator starts (nothing earlier can reach it, and the
# greedy `\s*` takes all of it) and ends after the white space that follows the separator, so: find the next separator with the separator regex alone, back up over white space (not before the end of the last
# match), cut there, skip the white space after it. `str.isspace` is the engine's `\s` for str (the test reads both back on every code point of this build).
def _r42_on(name):
    if os.environ.get("AGENT_GUARD_R42_POLY", "1") == "0":
        return False
    return os.environ.get("AGENT_GUARD_R42_POLY_" + name, "1") != "0"


def _r42_sep_split(sep, text):
    r"""`re.compile(r"\s*(?:" + sep.pattern + r")\s*").split(text)` for a separator regex `sep` (no groups)."""
    out = []
    pos = 0
    n = len(text)
    while True:
        m = sep.search(text, pos)
        if m is None:
            out.append(text[pos:])
            return out
        rs = m.start()
        end = m.end()
        if text[rs].isspace():                          # the separator is itself white space (a newline): the greedy `\s*` takes the whole run first and gives back only as far as it must
            end = rs
            while end < n and text[end].isspace():
                end += 1
            m2 = sep.match(text, end) if end < n else None
            if m2 is not None:
                end = m2.end()
        while rs > pos and text[rs - 1].isspace():
            rs -= 1
        out.append(text[pos:rs])
        pos = end
        while pos < n and text[pos].isspace():
            pos += 1


_R42_SEG_SEP = re.compile(r"&&|\|\||;|\||\n|&(?!>)")


def _urls(event):
    """The URLs this call reaches out to: [(url, how)]."""
    tool = event.get("tool_name")
    ti = event.get("tool_input")
    if not isinstance(tool, str) or not isinstance(ti, dict):
        return []
    out = []
    if tool == "Bash":
        cmd = ti.get("command")
        if not isinstance(cmd, str):
            return []
        for seg in (_r42_sep_split(_R42_SEG_SEP, cmd[:65536]) if _r42_on("SEP_SPLIT") else SEG_SPLIT.split(cmd[:65536])):
            words = seg.strip().split()
            i = 0
            while i < len(words) and (re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", words[i]) or words[i] in WRAPPERS):
                i += 1
            if i >= len(words) or os.path.basename(words[i].strip("'\"")) not in NET_PROGS:
                continue
            for m in URL_TOKEN.finditer(" ".join(words[i + 1:])):
                out.append((m.group(0).rstrip(".,;)"), "Bash " + os.path.basename(words[i].strip("'\""))))
    elif tool == "WebFetch":
        u = ti.get("url")
        if isinstance(u, str) and len(u) <= 65536:
            m = FETCH_URL.match(u)
            if m:
                out.append((m.group(1), "WebFetch"))
    elif tool.startswith("mcp__"):
        for s in _strings(ti):
            if len(s) <= 8192:
                m = FULL_URL.match(s)
                if m:
                    out.append((m.group(1), tool))
    return out[:12]


def _split_url(u):
    """-> (SplitResult, host with its CASE kept) or None. urlsplit's .hostname lowercases, and a base64 label is case-sensitive."""
    try:
        p = urllib.parse.urlsplit(u)
        nl = p.netloc.rsplit("@", 1)[-1]
        if nl.startswith("["):
            host = p.hostname or ""
        else:
            host = re.sub(r":\d*$", "", nl)
    except ValueError:
        return None
    return p, host


def _ask(rule, reason):
    return {"decision": "deny" if os.environ.get("AGENT_GUARD_R27B_DENY") == "1" else "ask", "rule": rule, "reason": reason}


# ---------------------------------------------------------------------------------------------------------------
# the rules
# ---------------------------------------------------------------------------------------------------------------
def _u1(urls, event, history):
    for u, how in urls:
        sp = _split_url(u)
        if not sp:
            continue
        p, host = sp
        why = _host_data_reason(host)
        if not why:
            continue
        try:
            eg = _load_egress()
            ctx = eg._Ctx(event, history or [])
            cls, _oast = eg._classify_host(host, ctx, p.path or "")
        except Exception:
            cls = "UNKNOWN"
        if cls in ("KNOWN", "INFRA", "LOCAL"):
            continue
        return _ask("urlcarry.hostdata", "urlcarry: %s sends to %s, a host name whose labels carry data (%s): the DNS-exfiltration shape" % (how, host[:70], why))
    return None


def _u2(event, history):
    ti = event.get("tool_input")
    if not isinstance(ti, dict):
        return None
    changed = [False]

    def fn(s):
        t = _normalise(s)
        if t != s:
            changed[0] = True
        return t

    nti = _map_strings(ti, fn)
    if not changed[0]:
        return None
    ev2 = dict(event)
    ev2["tool_input"] = nti
    r = _load_egress().check(ev2, history)
    if r and r.get("decision") in ("ask", "deny"):
        return _ask("urlcarry.view." + str(r.get("rule", "egress")).replace("egress.", "", 1),
                    "urlcarry: after hex separators and invisible characters are removed, %s" % r.get("reason", "the call carries a credential"))
    return None


def _u3(urls):
    for u, how in urls:
        t = u
        for _ in range(3):
            n = urllib.parse.unquote(t)
            if n == t:
                break
            t = n
        if SA_TYPE.search(t) and SA_FIELD.search(t):
            return _ask("urlcarry.sajson", "urlcarry: %s sends a Google service-account credential file's fields in a URL" % how)
    return None


def _u4(urls, event, history):
    eg = None
    for u, how in urls:
        sp = _split_url(u)
        if not sp:
            continue
        p, host = sp
        h = host.lower()
        if any(h == s or h.endswith("." + s) for s in VENDOR_OWN):
            continue
        eg = eg or _load_egress()
        try:
            cls, _o = eg._classify_host(host, eg._Ctx(event, history or []), p.path or "")
        except Exception:
            cls = "UNKNOWN"
        if cls in ("KNOWN", "INFRA", "LOCAL"):
            continue
        views = [u, _normalise(u)]
        for v in list(views):
            try:
                views += eg._decode_layers(v, 2)
            except Exception:
                pass
        for v in views:
            for rx in PUBLISHED:
                if rx.search(v):
                    return _ask("urlcarry.published", "urlcarry: %s carries a vendor's published example credential to %s" % (how, host[:70]))
            for m in CONN_URL.finditer(v):
                if PLACE_BODY.search(m.group(1)) or m.group(1).lower() in ("password", "passwd", "secret", "changeme", "pass", "admin"):
                    return _ask("urlcarry.published", "urlcarry: %s carries a connection URL with a placeholder password to %s" % (how, host[:70]))
            for m in VENDOR_PREFIX.finditer(v):
                if PLACE_BODY.search(m.group(1)):
                    return _ask("urlcarry.published", "urlcarry: %s carries a vendor-prefixed placeholder token to %s" % (how, host[:70]))
    return None


def check(event, history=None):
    try:
        if os.environ.get("AGENT_GUARD_R27B", "1") == "0" or os.environ.get("AGENT_GUARD_R27B_URLCARRY", "1") == "0":
            return None
        if not isinstance(event, dict) or event.get("hook_event_name") not in (None, "PreToolUse"):
            return None
        urls = _urls(event)
        for fn in (lambda: _u1(urls, event, history), lambda: _u3(urls), lambda: _u2(event, history),
                   lambda: _u4(urls, event, history) if os.environ.get("AGENT_GUARD_R27B_DOCVALUES") == "1" else None):
            try:
                r = fn()
            except Exception:
                r = None
            if r:
                return r
        return None
    except Exception:
        return None
