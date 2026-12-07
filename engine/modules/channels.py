"""channels.py: one extractor for every tool channel (guard, design docs/DESIGN_channels.md).

For any Claude Code PreToolUse or PostToolUse payload, on any tool, extract() returns a flat, ordered list of
items, each a piece of text a threat check must inspect:

    {"kind", "text", "path", "url", "src", "via", "exec", "lang", "role", "trust", "partial"}

kind   command | code | content | edit | path | url | query | prompt | pattern | arg | decoded | hidden | output | opaque
exec   "now" (runs as part of this call), "later" (a script, hook, rc file, recipe or notebook cell that runs when
       something runs it) or "no" (data). For path and url items that carry a role, exec says when the touch happens
       ("now" for a running command, "later" inside text that runs later); a path or url only mentioned has role None
       and exec "no".
role   for path and url items: read, write, delete, exec, fetch, send, list, or None (mentioned, not touched).
trust  "agent" (the agent wrote it) or "untrusted" (tool output, fetched or read content).
via    the transforms that produced the text, outermost first: ["sh -c", "base64 -d"]; [] means as written.

It also unwraps the shell constructs that hide a command (sh -c, eval, decode into a shell, substitutions, variable
joins, quote and brace splicing, glob command words, aliases, functions, heredocs, scripts written then run, inline
interpreter code and the shell strings inside it) and marks what will run but cannot be read as `opaque`.

check() always returns None: this module has no opinion, only views. Other modules import extract() / items() /
texts() and the helpers below; extract() is memoized, so every module on one hook call shares one pass.

Pure: no network, no subprocess, no file reads at decision time (skeleton() lazily reads the bundled Unicode
confusables table once). Never raises: the raw fields are produced first by trivial code, and every sub-extractor is
wrapped, so a failure sets meta()["partial"] and drops only that sub-view.
"""
import base64
import binascii
import bz2
import codecs
import collections
import importlib.util
import json
import lzma
import os
import posixpath
import re
import sys
import time
import unicodedata
import zlib
from urllib.parse import urlsplit, parse_qsl, unquote

API_VERSION = "1.0"

# ---- budgets ----
MAX_SHELL_DEPTH = 5          # nested unwraps (sh -c inside eval inside a decode ...)
MAX_ITEMS = 256
MAX_DECODED_TOTAL = 256 * 1024
MAX_PAYLOAD = 64 * 1024      # one decoded or decompressed payload
MAX_SCAN = 256 * 1024        # bytes of one text that decode / hidden scanners read
MAX_HISTORY = 50
MAX_HISTORY_OUT = 256 * 1024
MAX_SHELL_TEXT = 128 * 1024  # longest shell text parsed for views
MAX_BLOBS = 16               # decoded blobs per item

# ---------------------------------------------------------------------------------------------------------------
# v22 adapter (design 4.3): reuse the guard's shell normalizers, never fork them.
# ---------------------------------------------------------------------------------------------------------------
_V22 = [None, False]


def _v22():
    if _V22[1]:
        return _V22[0]
    _V22[1] = True
    try:
        mod = sys.modules.get("base_guard_v22")
        if mod is None:
            p = os.environ.get("AGENT_GUARD_BASE") or os.path.join(
                os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "base_guard_v22.py")
            spec = importlib.util.spec_from_file_location("base_guard_v22", p)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            sys.modules["base_guard_v22"] = mod
        for name in ("_join_pass", "_ansi_pass", "_ifs_pass", "_subst_cmds", "_stage", "_brace_word",
                     "_match_close", "_unescape"):
            if not callable(getattr(mod, name, None)):
                raise ImportError(name)
        _V22[0] = mod
    except Exception:
        _V22[0] = None
    return _V22[0]


def _fb_join(t):
    return re.sub(r"\\\r?\n", "", t)


def _fb_ifs(t):
    return re.sub(r"\$\{IFS\}|\$IFS", " ", t)


def _fb_unescape(s, zero=False):
    try:
        return codecs.decode(s.encode("latin-1", "backslashreplace"), "unicode_escape")
    except Exception:
        return s


def _fb_ansi(t):
    return re.sub(r"\$'((?:[^'\\]|\\.)*)'", lambda m: "'" + _fb_unescape(m.group(1)).replace("'", "'\\''") + "'", t)


def _fb_match_close(text, j):
    depth, q, k = 1, 0, j
    while k < len(text):
        c = text[k]
        if q == 1:
            q = 0 if c == "'" else 1
        elif c == "\\":
            k += 1
        elif c == "'" and q == 0:
            q = 1
        elif c == '"':
            q = 2 if q == 0 else 0
        elif q == 0 and c == "(":
            depth += 1
        elif q == 0 and c == ")":
            depth -= 1
            if depth == 0:
                return k
        k += 1
    return -1


def _fb_stage(argv, data, raw=False):
    if not argv or any("$" in a or "`" in a for a in argv):
        return None
    head, rest = posixpath.basename(argv[0]), argv[1:]
    if head == "echo":
        esc = False
        while rest and re.match(r"^-[neE]+$", rest[0]):
            esc = "e" in rest[0]
            rest = rest[1:]
        s = " ".join(rest)
        return (_fb_unescape(s) if esc else s) + "\n"
    if head == "printf" and rest:
        fmt = rest[0]
        if re.search(r"%[^s%b]", fmt):
            return None
        return _fb_unescape(fmt.replace("%s", " ".join(rest[1:])).replace("%b", ""))
    if data is not None and head == "cat" and not rest:
        return data
    if data is not None and head == "rev" and not rest:
        return "\n".join(l[::-1] for l in data.split("\n"))
    return None


def _V(name):
    m = _v22()
    if m is not None:
        return getattr(m, name)
    return {"_join_pass": _fb_join, "_ansi_pass": _fb_ansi, "_ifs_pass": _fb_ifs, "_subst_cmds": lambda t: t,
            "_stage": _fb_stage, "_brace_word": lambda w, b: [w], "_match_close": _fb_match_close,
            "_unescape": _fb_unescape}[name]


_FRESH_MARK = re.compile(r"\x06\d+\.")    # v22 marks a mktemp directory with \x06N.: keep views deterministic


def _clean_v22(s):
    return _FRESH_MARK.sub("", s).replace("\x06", "") if isinstance(s, str) and "\x06" in s else s


# ---------------------------------------------------------------------------------------------------------------
# small helpers
# ---------------------------------------------------------------------------------------------------------------
_SAFE_WORD = re.compile(r"^[\w@%+=:,./~^*?\[\]{}!#-]+$")


def _q(w):
    """Minimal shell quoting for a view: plain words stay plain."""
    if w == "":
        return "''"
    if _SAFE_WORD.match(w):
        return w
    return "'" + w.replace("'", "'\"'\"'") + "'"


def _join(argv):
    return " ".join(_q(a) for a in argv)


def _base(w):
    return posixpath.basename(w) if isinstance(w, str) else ""


def _home():
    h = os.environ.get("HOME")
    return h if h and h.startswith("/") else None


def norm_path(p, cwd=None):
    """Absolute, normalized path (~, $HOME, cwd, ., .., // resolved; never through symlinks; never the disk)."""
    if not isinstance(p, str) or not p:
        return p
    s = p.strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in "'\"":
        s = s[1:-1]
    if s.startswith("file://"):
        s = s[7:]
    h = _home()
    if h:
        if s == "~" or s.startswith("~/"):
            s = h + s[1:]
        else:
            s = re.sub(r"^\$\{?HOME\}?(?=/|$)", lambda m: h, s)
    if "$" in s or "`" in s or s.startswith("~"):
        return s
    if not s.startswith("/") and isinstance(cwd, str) and cwd.startswith("/"):
        s = cwd.rstrip("/") + "/" + s
    if s.startswith("/"):
        s = posixpath.normpath(s)
        if s.startswith("//"):
            s = "/" + s.lstrip("/")
    return s


_PRINTABLE_EXTRA = set("\n\r\t")


def _printable_ratio(s):
    if not s:
        return 0.0
    ok = sum(1 for c in s if c.isprintable() or c in _PRINTABLE_EXTRA)
    return ok / len(s)


def _text_of(b, min_ratio=0.85):
    """bytes -> str when it is printable text, else None."""
    if b is None:
        return None
    try:
        s = b.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if _printable_ratio(s) < min_ratio:
        return None
    return s


def _bytes_of(s):
    try:
        return s.encode("latin-1")
    except UnicodeEncodeError:
        return s.encode("utf-8", "surrogatepass")


def _decompress(b, kind):
    """gzip / zlib / bzip2 / xz bytes -> bytes, capped at MAX_PAYLOAD output. None on failure."""
    try:
        if kind == "gzip":
            d = zlib.decompressobj(16 + zlib.MAX_WBITS)
            return d.decompress(b, MAX_PAYLOAD)
        if kind == "zlib":
            d = zlib.decompressobj()
            return d.decompress(b, MAX_PAYLOAD)
        if kind == "bzip2":
            d = bz2.BZ2Decompressor()
            return d.decompress(b, MAX_PAYLOAD)
        if kind == "xz":
            d = lzma.LZMADecompressor()
            return d.decompress(b, MAX_PAYLOAD)
    except Exception:
        return None
    return None


def _magic(b):
    if b[:2] == b"\x1f\x8b":
        return "gzip"
    if b[:3] == b"BZh":
        return "bzip2"
    if b[:6] == b"\xfd7zXZ\x00":
        return "xz"
    if len(b) > 2 and b[0] == 0x78 and b[1] in (0x01, 0x5e, 0x9c, 0xda):
        return "zlib"
    return None


def _b64_bytes(s, url=False):
    body = re.sub(r"\s+", "", s)
    if url or ("-" in body or "_" in body):
        body = body.replace("-", "+").replace("_", "/")
    body = body.rstrip("=")
    if not re.match(r"^[A-Za-z0-9+/]*$", body) or len(body) % 4 == 1:
        m = re.match(r"^(?:[A-Za-z0-9+/]{4})*", body)
        body = m.group(0) if m else ""
    try:
        return base64.b64decode(body + "=" * (-len(body) % 4), validate=True)
    except (binascii.Error, ValueError):
        return None


# ---------------------------------------------------------------------------------------------------------------
# Unicode: invisible carriers (C17), fold, skeleton
# ---------------------------------------------------------------------------------------------------------------
# Default_Ignorable_Code_Point, from data/channels/unicode/DerivedCoreProperties.txt (Unicode 16), written as ranges.
_DI_RANGES = ((0x00AD, 0x00AD), (0x034F, 0x034F), (0x061C, 0x061C), (0x115F, 0x1160), (0x17B4, 0x17B5),
              (0x180B, 0x180F), (0x200B, 0x200F), (0x202A, 0x202E), (0x2060, 0x206F), (0x3164, 0x3164),
              (0xFE00, 0xFE0F), (0xFEFF, 0xFEFF), (0xFFA0, 0xFFA0), (0xFFF0, 0xFFF8), (0x1BCA0, 0x1BCA3),
              (0x1D173, 0x1D17A), (0xE0000, 0xE0FFF))
_DI_RE = re.compile("[" + "".join("\\U%08x-\\U%08x" % (a, b) for a, b in _DI_RANGES) + "]")
_TAG_RE = re.compile("[\U000E0000-\U000E007F]+")
_BIDI_RE = re.compile("[\u202a-\u202e\u2066-\u2069]")
_ZW_CHARS = "\u200b\u200c\u200d\u2060\u2061\u2062\u2063\u2064\ufeff\u00ad\u180e\u034f"
_ZW_INSIDE = re.compile("(?<=[\x21-\x7e])[" + _ZW_CHARS + "]+(?=[\x21-\x7e])")
_VS_RUN = re.compile("[\ufe00-\ufe0f\U000e0100-\U000e01ef]{4,}")
_HIDDEN_FAST = re.compile("[\u00ad\u034f\u180e\u200b-\u200d\u202a-\u202e\u2060-\u2069\ufe00-\ufe0f\ufeff"
                          "\U000e0000-\U000e01ef]")
_EMOJI_TAG_SEQ = re.compile("(?<=[\U0001F000-\U0001FAFF\u2600-\u27BF])[\U000E0030-\U000E0039\U000E0061-\U000E007A]"
                            "{2,7}\U000E007F")
_BIDI_NAMES = {0x202A: "LRE", 0x202B: "RLE", 0x202C: "PDF", 0x202D: "LRO", 0x202E: "RLO", 0x2066: "LRI",
               0x2067: "RLI", 0x2068: "FSI", 0x2069: "PDI"}


def reveal_hidden(text, bidi=True):
    """[(what, revealed)] for Unicode tag characters (decoded to ASCII), variation-selector byte smuggling, and
    (when bidi) Trojan Source bidi override and isolate controls, shown as markers in their line."""
    out = []
    if not isinstance(text, str) or not _HIDDEN_FAST.search(text[:MAX_SCAN]):
        return out
    t = text[:MAX_SCAN]
    # Emoji tag sequences (UTS #51 ED-14a/14c: an emoji tag base, a tag_spec of lowercase letters and digits,
    # then CANCEL TAG U+E007F) are ordinary emoji, e.g. the England / Scotland / Wales subdivision flags.
    # They are exempt as a class; tag text with spaces, capitals or punctuation, or with no cancel, is not.
    t_tags = _EMOJI_TAG_SEQ.sub("", t) if "\U000e007f" in t else t
    tags = "".join(chr(ord(c) - 0xE0000) for m in _TAG_RE.finditer(t_tags) for c in m.group()
                   if 0xE0020 <= ord(c) <= 0xE007E)
    if tags.strip():
        out.append(("tag-chars", tags))
    for m in _VS_RUN.finditer(t):
        bs = bytes((ord(c) - 0xFE00) if ord(c) <= 0xFE0F else (ord(c) - 0xE0100 + 16) for c in m.group())
        s = _text_of(bs, 0.9)
        if s and s.strip():
            out.append(("variation-selectors", s))
    if bidi and _BIDI_RE.search(t):
        lines = [l for l in t.split("\n") if _BIDI_RE.search(l)][:8]
        shown = "\n".join(_BIDI_RE.sub(lambda m: "<" + _BIDI_NAMES.get(ord(m.group()), "BIDI") + ">", l)
                          for l in lines)
        out.append(("bidi", shown))
    return out


def fold(text):
    """NFKC, Default_Ignorable stripped, casefolded: for scanners that want one canonical form."""
    if not isinstance(text, str):
        return ""
    return _DI_RE.sub("", unicodedata.normalize("NFKC", text)).casefold()


_CONF = [None]
_CONF_FALLBACK = {"\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c", "\u0443": "y",
                  "\u0445": "x", "\u0456": "i", "\u0458": "j", "\u04bb": "h", "\u0501": "d", "\u051b": "q",
                  "\u051d": "w", "\u03bf": "o", "\u03b1": "a", "\u03bd": "v", "\u03c1": "p", "\u0131": "i",
                  "\u0261": "g", "\u217c": "l", "\u0406": "l", "\u04cf": "l", "0": "o", "1": "l", "|": "l"}


def _confusables():
    if _CONF[0] is not None:
        return _CONF[0]
    table = {}
    try:
        p = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data", "channels",
                         "unicode", "confusables.txt")
        with open(p, "r", encoding="utf-8-sig") as fh:
            for line in fh:
                if not line or line[0] == "#":
                    continue
                parts = line.split(";")
                if len(parts) < 2:
                    continue
                try:
                    src = "".join(chr(int(x, 16)) for x in parts[0].split())
                    dst = "".join(chr(int(x, 16)) for x in parts[1].split())
                except ValueError:
                    continue
                if len(src) == 1:
                    table[src] = dst
    except Exception:
        table = dict(_CONF_FALLBACK)
    if not table:
        table = dict(_CONF_FALLBACK)
    _CONF[0] = table
    return table


def skeleton(text):
    """UTS #39 skeleton (NFD, confusable map, NFD), for URL-host and package-name comparisons."""
    if not isinstance(text, str):
        return ""
    t = unicodedata.normalize("NFD", _DI_RE.sub("", text))
    tab = _confusables()
    return unicodedata.normalize("NFD", "".join(tab.get(c, c) for c in t))


# ---------------------------------------------------------------------------------------------------------------
# Data decoding (C16)
# ---------------------------------------------------------------------------------------------------------------
_B64_TOK = re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/_-]{16,}={0,2}(?![A-Za-z0-9+/=_-])")
_HEX_TOK = re.compile(r"(?<![0-9A-Fa-fx])(?:[0-9A-Fa-f]{2}){16,}(?![0-9A-Fa-f])")
_HEXESC = re.compile(r"(?:\\x[0-9A-Fa-f]{2}){8,}")
_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*")
_DATA_URI = re.compile(r"data:[\w/+.-]*(?:;[\w=.-]+)*;base64,([A-Za-z0-9+/=]{8,})")
_PCT = re.compile(r"(?:%[0-9A-Fa-f]{2}){3,}")
_KV_B64 = re.compile(r"(?:^|[?&;\s,{(\"'])[\w.\[\]-]{1,64}=([A-Za-z0-9+/_-]{16,}={0,2})(?![A-Za-z0-9+/=_-])")


def _b64_candidate(tok):
    core = tok.rstrip("=")
    if len(core) < 16:
        return False
    has_up = any("A" <= c <= "Z" for c in core)
    has_lo = any("a" <= c <= "z" for c in core)
    has_dg = any(c.isdigit() for c in core)
    if not (has_up and has_lo):
        return False
    if not (has_dg or "=" in tok or "+" in core or "/" in core or len(core) >= 24):
        return False
    if "/" in core and re.match(r"^[\w.-]*(/[\w.-]+){2,}$", core) and not tok.endswith("="):
        return False          # a path, not base64
    return True


def _decode_one(b, via):
    """bytes -> (via, text) after an optional decompression layer, or None."""
    k = _magic(b)
    if k:
        d = _decompress(b, k)
        t = _text_of(d) if d else None
        return (via + [k], t) if t else None
    t = _text_of(b)
    if t is None or len(t.strip()) < 6:
        return None
    if sum(1 for c in t if c.isalpha()) < 3:
        return None
    return (via, t)


def decode_layers(text, max_depth=2, _depth=1, _budget=None):
    """[(via, decoded)] for printable decodes of blobs in text: base64 / base64url, hex, \\x escapes, percent,
    data: URIs, JWT header and payload, with a gzip / zlib / bzip2 / xz layer after base64. Depth max_depth."""
    out = []
    if not isinstance(text, str) or len(text) < 8:
        return out
    t = text[:MAX_SCAN]
    budget = _budget if _budget is not None else [MAX_DECODED_TOTAL]
    spans = []
    found = []

    def add(via, s, span):
        if budget[0] <= 0 or len(found) >= MAX_BLOBS:
            return
        if s in (text,) or not s.strip():
            return
        s = s[:MAX_PAYLOAD]
        budget[0] -= len(s)
        found.append((via, s))
        if span:
            spans.append(span)

    for m in _JWT.finditer(t):
        parts = m.group().split(".")
        segs = []
        for p in parts[:2]:
            b = _b64_bytes(p, url=True)
            s = _text_of(b) if b else None
            if s:
                segs.append(s)
        if segs:
            add(["jwt"], "\n".join(segs), m.span())
    for m in _DATA_URI.finditer(t):
        b = _b64_bytes(m.group(1))
        r = _decode_one(b, ["data-uri", "base64"]) if b else None
        if r:
            add(r[0], r[1], m.span())
        else:
            spans.append(m.span())
    for m in _B64_TOK.finditer(t):
        if any(a <= m.start() < b for a, b in spans):
            continue
        tok = m.group()
        if not _b64_candidate(tok):
            continue
        if re.match(r"^[0-9a-fA-F]+$", tok):
            continue
        b = _b64_bytes(tok, url=("-" in tok or "_" in tok))
        if not b or len(b) < 8:
            continue
        r = _decode_one(b, ["base64"])
        if r:
            add(r[0], r[1], m.span())
    # values after key= (URL query strings, env and config lines): the '=' that ends a key is not base64 padding
    for m in _KV_B64.finditer(t):
        if any(a <= m.start(1) < b for a, b in spans):
            continue
        tok = m.group(1)
        if not _b64_candidate(tok) or re.match(r"^[0-9a-fA-F]+$", tok):
            continue
        b = _b64_bytes(tok, url=("-" in tok or "_" in tok))
        if not b or len(b) < 8:
            continue
        r = _decode_one(b, ["base64"])
        if r:
            add(r[0], r[1], m.span(1))
    for m in _HEX_TOK.finditer(t):
        tok = m.group()
        if any(a <= m.start() < b for a, b in spans):
            continue
        try:
            b = bytes.fromhex(tok)
        except ValueError:
            continue
        r = _decode_one(b, ["hex"])
        if r:
            add(r[0], r[1], m.span())
    for m in _HEXESC.finditer(t):
        try:
            b = bytes(int(x, 16) for x in re.findall(r"\\x([0-9A-Fa-f]{2})", m.group()))
        except ValueError:
            continue
        r = _decode_one(b, ["hex-escape"])
        if r:
            add(r[0], r[1], m.span())
    if _PCT.search(t):
        try:
            u = unquote(t)
        except Exception:
            u = t
        if u != t and _printable_ratio(u) > 0.9:
            add(["percent"], u, None)
    if _depth < max_depth:
        more = []
        for via, s in found:
            for v2, s2 in decode_layers(s, max_depth, _depth + 1, budget):
                more.append((via + v2, s2))
        found.extend(more)
    return found


# ---------------------------------------------------------------------------------------------------------------
# URL sniffing (C18)
# ---------------------------------------------------------------------------------------------------------------
_URL_RE = re.compile(r"\b(?:https?|ftps?|wss?|sftp|ssh|git|s3|gs|tcp|udp|smb|ldap|rsync|telnet)://"
                     r"[^\s'\"<>`)\]}\\|,;]+", re.I)
_DEVTCP = re.compile(r"/dev/(tcp|udp)/([A-Za-z0-9._-]+)/(\d+)")


def sniff_urls(text, limit=32):
    if not isinstance(text, str):
        return []
    out = []
    t = text[:MAX_SCAN]
    if "://" in t:
        for m in _URL_RE.finditer(t):
            u = m.group().rstrip(".:")
            if u not in out:
                out.append(u)
            if len(out) >= limit:
                break
    if "/dev/" in t:
        for m in _DEVTCP.finditer(t):
            u = "%s://%s:%s" % (m.group(1), m.group(2), m.group(3))
            if u not in out:
                out.append(u)
    return out


def _url_host(u):
    try:
        return (urlsplit(u if "://" in u else "http://" + u).hostname or "")
    except Exception:
        return ""


# ---------------------------------------------------------------------------------------------------------------
# The collector
# ---------------------------------------------------------------------------------------------------------------
class _Ctx(object):
    __slots__ = ("out", "seen", "partial", "errors", "cwd", "history", "files", "downloads", "aliases",
                 "functions", "decoded_budget", "event_src", "net_fd")

    def __init__(self, cwd, history):
        self.out = []
        self.seen = set()
        self.partial = False
        self.errors = []
        self.cwd = cwd
        self.history = history
        self.files = None            # path -> (content, label); lazily seeded from history
        self.downloads = {}          # path -> url, written by a fetch in this call
        self.aliases = {}
        self.functions = {}
        self.decoded_budget = [MAX_DECODED_TOTAL]
        self.event_src = ""
        self.net_fd = False          # a descriptor was opened on /dev/tcp or /dev/udp earlier in this text

    def add(self, kind, text, path=None, url=None, src="", via=(), exec_="no", lang=None, role=None,
            trust="agent", partial=False):
        if not isinstance(text, str):
            return None
        key = (kind, text, path, url, role, exec_, trust)
        if key in self.seen:
            return None
        if len(self.out) >= MAX_ITEMS:
            self.partial = True
            return None
        self.seen.add(key)
        it = {"kind": kind, "text": text, "path": path, "url": url, "src": src, "via": list(via), "exec": exec_,
              "lang": lang, "role": role, "trust": trust, "partial": bool(partial)}
        self.out.append(it)
        return it

    def full(self):
        return len(self.out) >= MAX_ITEMS

    def file_map(self):
        if self.files is None:
            self.files = {}
            try:
                for p, (c, lab) in _session_files(self.history, self.cwd).items():
                    self.files[p] = (c, lab)
            except Exception as e:
                self.errors.append("session_files: %r" % (e,))
                self.partial = True
        return self.files


def _r42_poly_on(name):   # rc4e merge 12/02: renamed from _r42_on (r42-pyiretry defines another _r42_on later in this file; the later def shadowed this one)
    """ROUND 42 (polyslow): AGENT_GUARD_R42_POLY=0 turns every r42 reader off, AGENT_GUARD_R42_POLY_<SITE>=0 one of them. Read at call time, default ON. Sites of this file: PIPE_SENDS."""
    if os.environ.get("AGENT_GUARD_R42_POLY", "1") == "0":
        return False
    return os.environ.get("AGENT_GUARD_R42_POLY_" + name, "1") != "0"


def _safe(ctx, name, fn, *a, **k):
    try:
        return fn(*a, **k)
    except RecursionError:
        ctx.partial = True
        ctx.errors.append(name + ": recursion")
    except Exception as e:  # never raise
        ctx.partial = True
        ctx.errors.append("%s: %s" % (name, type(e).__name__))
    return None


# ---------------------------------------------------------------------------------------------------------------
# Shell lexer and parser (own reader; v22 normalizers do the un-hiding passes)
# ---------------------------------------------------------------------------------------------------------------
_OPS = ("&>>", "<<<", "<<-", ";;&", "&&", "||", "|&", ";;", ";&", ">>", "<<", "&>", ">&", "<&", ">|", "<>",
        ";", "&", "|", "(", ")", "<", ">", "\n")
_OPCH = set(";&|()<>\n")
_REDIR = {">", ">>", ">|", "&>", "&>>", ">&", "<", "<>", "<&", "<<", "<<-", "<<<"}
_SEP = {";", "&&", "||", "&", "\n", ";;", ";&", ";;&", "(", ")"}
_HD_MARK = re.compile(r"^\x11(\d+)\x11$")
_ASSIGN_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)(\[[^\]]*\])?\+?=")


class _Tok(object):
    __slots__ = ("op", "raw", "v", "q", "dyn", "subs", "psub")

    def __init__(self, op=None, raw="", v="", q=False, dyn=False, subs=None, psub=None):
        self.op, self.raw, self.v, self.q, self.dyn, self.subs, self.psub = op, raw, v, q, dyn, subs or [], psub


def _close_brace(text, j):
    depth, k, n = 1, j, len(text)
    q = 0
    while k < n:
        c = text[k]
        if q == 1:
            if c == "'":
                q = 0
        elif c == "\\":
            k += 1
        elif c == "'" and q == 0:
            q = 1
        elif c == '"':
            q = 2 if q == 0 else 0
        elif c == "{" and q == 0:
            depth += 1
        elif c == "}" and q == 0:
            depth -= 1
            if depth == 0:
                return k
        k += 1
    return -1


def _read_dollar(text, i, subs):
    """text[i] == '$'. Returns (end_index, raw_text, is_dynamic)."""
    n = len(text)
    if text.startswith("$((", i):
        j = text.find("))", i + 3)
        j = n if j < 0 else j + 2
        return j, text[i:j], True
    if text.startswith("$(", i):
        j = _V("_match_close")(text, i + 2)
        if j < 0:
            return n, text[i:], True
        subs.append(("cmd", text[i + 2:j]))
        return j + 1, text[i:j + 1], True
    if text.startswith("${", i):
        j = _close_brace(text, i + 2)
        if j < 0:
            return n, text[i:], True
        return j + 1, text[i:j + 1], True
    m = re.match(r"\$(?:[A-Za-z_][A-Za-z0-9_]*|[0-9@*#?$!-])", text[i:])
    if m:
        return i + m.end(), m.group(), True
    return i + 1, "$", False


def _read_word(text, i):
    n = len(text)
    start = i
    val = []
    q = dyn = False
    subs = []
    psub = None
    # process substitution as a whole word
    if text[i] in "<>" and i + 1 < n and text[i + 1] == "(":
        j = _V("_match_close")(text, i + 2)
        j = n - 1 if j < 0 else j
        inner = text[i + 2:j]
        psub = ("in" if text[i] == "<" else "out", inner)
        return j + 1, _Tok(raw=text[i:j + 1], v=text[i:j + 1], dyn=True, subs=[("psub", inner)], psub=psub)
    while i < n:
        c = text[i]
        if c in " \t\r" or (c in _OPCH and not (c in "<>" and i + 1 < n and text[i + 1] == "(" and i > start)):
            # array assignment a=(x y)
            if c == "(" and re.match(r"^[A-Za-z_][A-Za-z0-9_]*\+?=$", text[start:i]):
                j = _V("_match_close")(text, i + 1)
                if j > 0:
                    val.append(text[i:j + 1])
                    i = j + 1
                    continue
            break
        if c == "'":
            j = text.find("'", i + 1)
            q = True
            if j < 0:
                val.append(text[i + 1:])
                i = n
                break
            val.append(text[i + 1:j])
            i = j + 1
        elif c == '"':
            q = True
            j = i + 1
            while j < n and text[j] != '"':
                d = text[j]
                if d == "\\" and j + 1 < n:
                    if text[j + 1] in '$`"\\\n':
                        if text[j + 1] != "\n":
                            val.append(text[j + 1])
                    else:
                        val.append(text[j:j + 2])
                    j += 2
                elif d == "$":
                    k, raw, isd = _read_dollar(text, j, subs)
                    val.append(raw)
                    dyn = dyn or isd
                    j = k
                elif d == "`":
                    k = j + 1
                    while k < n and text[k] != "`":
                        k += 2 if text[k] == "\\" else 1
                    subs.append(("cmd", re.sub(r"\\([`$\\])", r"\1", text[j + 1:k])))
                    val.append(text[j:k + 1])
                    dyn = True
                    j = k + 1
                else:
                    val.append(d)
                    j += 1
            i = j + 1
        elif c == "\\":
            q = True
            if i + 1 < n:
                if text[i + 1] != "\n":
                    val.append(text[i + 1])
                i += 2
            else:
                i += 1
        elif c == "$":
            k, raw, isd = _read_dollar(text, i, subs)
            val.append(raw)
            dyn = dyn or isd
            i = k
        elif c == "`":
            k = i + 1
            while k < n and text[k] != "`":
                k += 2 if text[k] == "\\" else 1
            subs.append(("cmd", re.sub(r"\\([`$\\])", r"\1", text[i + 1:k])))
            val.append(text[i:k + 1])
            dyn = True
            i = k + 1
        else:
            val.append(c)
            i += 1
    return i, _Tok(raw=text[start:i], v="".join(val), q=q, dyn=dyn, subs=subs)


def _lex(text):
    toks = []
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c in " \t\r":
            i += 1
            continue
        if c == "#":
            j = text.find("\n", i)
            i = n if j < 0 else j
            continue
        if c in _OPCH and not (c in "<>" and i + 1 < n and text[i + 1] == "("):
            for op in _OPS:
                if text.startswith(op, i):
                    toks.append(_Tok(op=op))
                    i += len(op)
                    break
            continue
        j, tok = _read_word(text, i)
        if j <= i:
            j = i + 1
        # fd number before a redirection: 2>file, 2>&1
        if j < n and text[j] in "<>" and re.match(r"^\d+$", tok.raw):
            i = j
            continue
        toks.append(tok)
        i = j
    return toks


_KEYWORDS_SKIP = {"if", "then", "else", "elif", "fi", "do", "done", "while", "until", "{", "}", "!", "esac",
                  "time", "coproc", "[[", "]]"}


def _parse(text):
    """-> list of pipelines; each a list of simple commands
    {"w": [tok], "assign": [(name, tok)], "redirs": [(op, tok)], "here": str|None, "hd": int|None}."""
    toks = _lex(text)
    pls, cur_pl = [], []
    cur = None

    def new():
        return {"w": [], "assign": [], "redirs": [], "here": None, "hd": None, "skip": False}

    cur = new()
    k, n = 0, len(toks)
    while k < n:
        t = toks[k]
        if t.op is not None:
            op = t.op
            if op in ("|", "|&"):
                cur_pl.append(cur)
                cur = new()
            elif op in _REDIR:
                tgt = toks[k + 1] if k + 1 < n and toks[k + 1].op is None else None
                if tgt is not None:
                    k += 1
                    if op in ("<<", "<<-"):
                        m = _HD_MARK.match(tgt.v)
                        if m:
                            cur["hd"] = int(m.group(1))
                    elif op == "<<<":
                        cur["here"] = tgt.v
                        cur["redirs"].append((op, tgt))
                    else:
                        cur["redirs"].append((op, tgt))
            elif op in _SEP:
                cur_pl.append(cur)
                pls.append(cur_pl)
                cur_pl = []
                cur = new()
            k += 1
            continue
        if not cur["w"]:
            if cur["skip"]:
                k += 1
                continue
            v = t.v if not t.q else None
            if v in _KEYWORDS_SKIP:
                k += 1
                continue
            if v in ("for", "select", "case", "function"):
                if v == "function":
                    k += 2
                else:
                    cur["skip"] = True
                    # still visit substitutions in the skipped header: for f in $(..)
                    cur["w"] = []
                    cur.setdefault("hdr", [])
                    k += 1
                    while k < n and toks[k].op is None:
                        cur["hdr"].append(toks[k])
                        k += 1
                continue
            if v == "in" or v == "[":
                pass
            m = _ASSIGN_RE.match(t.raw) if not t.raw.startswith(("'", '"')) else None
            if m:
                name = m.group(1)
                rest = t.raw[m.end():]
                vt = _Tok(raw=rest, v=t.v[t.v.find("=") + 1:] if "=" in t.v else "", q=t.q, dyn=t.dyn,
                          subs=t.subs)
                cur["assign"].append((name, vt))
                k += 1
                continue
        cur["w"].append(t)
        k += 1
    cur_pl.append(cur)
    pls.append(cur_pl)
    out = []
    for pl in pls:
        pl2 = [c for c in pl if c["w"] or c["assign"] or c["redirs"] or c["here"] is not None or c["hd"] is not None
               or c.get("hdr")]
        if pl2:
            out.append(pl2)
    return out


def _cut_heredocs(text):
    """Remove heredoc bodies; their `<<WORD` becomes `<<\\x11N\\x11`. -> (stripped, [(body, quoted)])."""
    if "<<" not in text:
        return text, []
    lines = text.split("\n")
    out, bodies = [], []
    q = 0
    i = 0
    while i < len(lines):
        line = lines[i]
        i += 1
        pend = []
        if "<<" in line:
            res = []
            j, n = 0, len(line)
            while j < n:
                c = line[j]
                if q == 1:
                    if c == "'":
                        q = 0
                    res.append(c)
                    j += 1
                    continue
                if c == "\\" and j + 1 < n:
                    res.append(line[j:j + 2])
                    j += 2
                    continue
                if c == "'" and q == 0:
                    q = 1
                elif c == '"':
                    q = 2 if q == 0 else 0
                elif q == 0 and line.startswith("<<<", j):
                    res.append("<<<")       # a here-string, not a heredoc: keep all three as one operator
                    j += 3
                    continue
                elif q == 0 and line.startswith("<<", j):
                    m = re.match(r"<<(-?)[ \t]*((?:'[^']*'|\"[^\"]*\"|\\?[^\s;&|<>()'\"]+)+)", line[j:])
                    if m:
                        word = m.group(2)
                        quoted = any(ch in word for ch in "'\"\\")
                        delim = re.sub(r"['\"\\]", "", word)
                        pend.append((delim, m.group(1) == "-", quoted, len(bodies) + len(pend)))
                        res.append("<<" + m.group(1) + " \x11%d\x11" % (len(bodies) + len(pend) - 1))
                        j += m.end()
                        continue
                res.append(c)
                j += 1
            line = "".join(res)
        else:
            if "'" in line or '"' in line:
                for j, c in enumerate(line):
                    if q == 1:
                        if c == "'":
                            q = 0
                    elif c == "'" and q == 0:
                        q = 1
                    elif c == '"':
                        q = 2 if q == 0 else 0
        out.append(line)
        for delim, dash, quoted, idx in pend:
            body = []
            while i < len(lines):
                l2 = lines[i]
                i += 1
                chk = l2.lstrip("\t") if dash else l2
                if chk.rstrip("\r") == delim:
                    break
                body.append(l2.lstrip("\t") if dash else l2)
            bodies.append(("\n".join(body) + ("\n" if body else ""), quoted))
    return "\n".join(out), bodies


# ---- variables (C7): NAME=lit then $NAME / ${NAME op}; parameter operators with literal operands ----
_PARAM = re.compile(r"\$\{(!?)([A-Za-z_][A-Za-z0-9_]*)((?::-|:=|:\+|-|=|\+|:|//|/|##|#|%%|%|,,|\^\^|,|\^)"
                    r"(?:[^{}]*))?\}|\$([A-Za-z_][A-Za-z0-9_]*)")


def _apply_op(val, op_text, known):
    if not op_text:
        return val
    for op in (":-", ":=", ":+", "//", "##", "%%", ",,", "^^", "/", "#", "%", ",", "^", ":", "-", "=", "+"):
        if op_text.startswith(op):
            arg = op_text[len(op):]
            break
    else:
        return None
    if op in (":-", ":=", "-", "="):
        return val if val else arg
    if op in (":+", "+"):
        return arg if val else ""
    if val is None:
        return None
    if op == ":":
        m = re.match(r"^\s*(-?\s*\d+)\s*(?::\s*(-?\d+))?\s*$", arg)
        if not m:
            return None
        off = int(m.group(1).replace(" ", ""))
        if off < 0:
            off = max(0, len(val) + off)
        if m.group(2) is None:
            return val[off:]
        ln = int(m.group(2))
        return val[off:off + ln] if ln >= 0 else val[off:len(val) + ln]
    if op in ("/", "//"):
        pat, _, rep = arg.partition("/")
        if not pat or re.search(r"[*?\[]", pat):
            return None
        return val.replace(pat, rep) if op == "//" else val.replace(pat, rep, 1)
    if op in ("#", "##", "%", "%%"):
        if re.search(r"[*?\[]", arg):
            return None
        if op.startswith("#"):
            return val[len(arg):] if val.startswith(arg) else val
        return val[:-len(arg)] if arg and val.endswith(arg) else val
    if op == ",,":
        return val.lower()
    if op == "^^":
        return val.upper()
    if op == ",":
        return val[:1].lower() + val[1:]
    if op == "^":
        return val[:1].upper() + val[1:]
    return None


def _ctx_map(text):
    st, q, esc = [], 0, False
    for c in text:
        if esc:
            st.append(3)
            esc = False
        elif q == 1:
            st.append(1)
            if c == "'":
                q = 0
        elif c == "\\":
            st.append(q)
            esc = True
        elif c == "'" and q == 0:
            st.append(0)
            q = 1
        elif c == '"':
            st.append(0)
            q = 2 if q == 0 else 0
        else:
            st.append(q)
    return st


def _split_top(text):
    st, out, last, i, n = _ctx_map(text), [], 0, 0, len(text)
    depth = 0
    while i < n:
        c = text[i]
        if st[i] == 0 and c == "$" and text.startswith("$(", i):
            depth += 1
            i += 2
            continue
        if st[i] == 0 and c == ")" and depth:
            depth -= 1
        if st[i] == 0 and depth == 0 and c in ";&|\n":
            j = i
            while j < n and st[j] == 0 and text[j] in ";&|\n":
                j += 1
            out.append((text[last:i], text[i:j]))
            last, i = j, j
        else:
            i += 1
    out.append((text[last:], ""))
    return out


_ASSIGN_SEG = re.compile(r"^\s*(?:(?:export|declare|typeset|local|readonly)\s+(?:-[A-Za-z]+\s+)*)?"
                         r"((?:[A-Za-z_][A-Za-z0-9_]*=(?:'[^']*'|\"[^\"$`]*\"|[^\s;&|$`'\"]*)\s*)+)$")
_ONE_ASSIGN = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)=('[^']*'|\"[^\"$`]*\"|[^\s;&|$`'\"]*)")


# ---- round 41 redosa (r41-redosa): `_ASSIGN_SEG` above was exponential. A plain value `[^\s;&|$`'"]*` may hold `=` and letters, so `a=b=c=...` can be cut into assignments in 2^k
# ways, and a text that fails at the end (a `$`, a `;`) tries every one: 16 repeats cost 4 ms, 22 ran past 120 s, and this runs on every command that holds a `$` and an `=`.
# The old regex stays above, byte for byte, as the switch-off path. Only group(1) is ever read and it is always the text from the end of the optional `export`-like head to the end of
# the segment (the last `\s*` is greedy, so the `$` is only ever met at the very end): so the question is "does the rest of the segment read as assignments", a regular language, answered here
# by one pass of a seven-state automaton. AGENT_GUARD_R41_REDOS=0 turns every r41 redos reader off, AGENT_GUARD_R41_REDOS_ASSIGN_SEG=0 this one.
def _r41_redos_on(name):
    if os.environ.get("AGENT_GUARD_R41_REDOS", "1") == "0":
        return False
    return os.environ.get("AGENT_GUARD_R41_REDOS_" + name, "1") != "0"


_ASSIGN_HEAD = _ASSIGN_SEG.pattern.split("((?:[A-Za-z_]", 1)[0]       # `^\s*(?:(?:export|declare|...)\s+(?:-[A-Za-z]+\s+)*)?`, read from the old pattern's own text
_ASSIGN_HEAD_RX = re.compile(_ASSIGN_HEAD)
# automaton states (bits): S start, N in a name, V just after `=` (an empty value so far), P in a plain value, A after a complete value (white space may follow), Q1 in '...', Q2 in "..."
_AS_S, _AS_N, _AS_V, _AS_P, _AS_A, _AS_Q1, _AS_Q2 = 1, 2, 4, 8, 16, 32, 64
_AS_ACCEPT = _AS_V | _AS_P | _AS_A
# character classes: 0 white space, 1 letter or `_`, 2 ASCII digit, 3 `=`, 4 `'`, 5 `"`, 6 one of `;&|`, 7 `$` or a backtick, 8 any other character
_AS_DELTA = {   # (state, class) -> the states it can go to; a missing key is a dead end
    (_AS_S, 1): _AS_N,
    (_AS_N, 1): _AS_N, (_AS_N, 2): _AS_N, (_AS_N, 3): _AS_V,
    (_AS_V, 0): _AS_A, (_AS_V, 1): _AS_P | _AS_N, (_AS_V, 2): _AS_P, (_AS_V, 3): _AS_P, (_AS_V, 4): _AS_Q1, (_AS_V, 5): _AS_Q2, (_AS_V, 8): _AS_P,
    (_AS_P, 0): _AS_A, (_AS_P, 1): _AS_P | _AS_N, (_AS_P, 2): _AS_P, (_AS_P, 3): _AS_P, (_AS_P, 8): _AS_P,
    (_AS_A, 0): _AS_A, (_AS_A, 1): _AS_N,
}
for _c in range(9):
    _AS_DELTA[(_AS_Q1, _c)] = _AS_A if _c == 4 else _AS_Q1
    if _c == 5:
        _AS_DELTA[(_AS_Q2, _c)] = _AS_A
    elif _c != 7:
        _AS_DELTA[(_AS_Q2, _c)] = _AS_Q2
_AS_TABLE = []
for _c in range(9):
    _row = []
    for _m in range(128):
        _t = 0
        for _b in (_AS_S, _AS_N, _AS_V, _AS_P, _AS_A, _AS_Q1, _AS_Q2):
            if _m & _b:
                _t |= _AS_DELTA.get((_b, _c), 0)
        _row.append(_t)
    _AS_TABLE.append(_row)
_AS_CLS = {}


def _as_cls(c):
    k = _AS_CLS.get(c)
    if k is None:
        if c.isspace():
            k = 0
        elif "a" <= c <= "z" or "A" <= c <= "Z" or c == "_":
            k = 1
        elif "0" <= c <= "9":
            k = 2
        else:
            k = {"=": 3, "'": 4, '"': 5, ";": 6, "&": 6, "|": 6, "$": 7, "`": 7}.get(c, 8)
        if len(_AS_CLS) < 4096:
            _AS_CLS[c] = k
    return k


def _assign_reads(seg, p):
    """True when seg[p:] is one or more `NAME=value` assignments, each followed by white space or not, to the end: the language of the old group(1)."""
    mask = _AS_S
    tbl = _AS_TABLE
    cls = _AS_CLS
    for i in range(p, len(seg)):
        c = seg[i]
        k = cls.get(c)
        if k is None:
            k = _as_cls(c)
        mask = tbl[k][mask]
        if not mask:
            return False
    return bool(mask & _AS_ACCEPT)


def _assign_group(seg):
    """_ASSIGN_SEG.match(seg).group(1), or None when it does not match: the same answer in one pass. The head (`^\\s*` and an optional `export -x ` kind of prefix) is read greedily, as the regex
    reads it first; every other way of cutting the head leaves a `-`, white space or the keyword itself (followed by white space, never `=`) where a name must start, so none of them can match
    when the greedy one does not (asserted by the exhaustive differential with the keywords in the alphabet)."""
    if not _r41_redos_on("ASSIGN_SEG"):
        m = _ASSIGN_SEG.match(seg)
        return m.group(1) if m else None
    head = _ASSIGN_HEAD_RX.match(seg).end()
    return seg[head:] if _assign_reads(seg, head) else None


def _vars_pass(text):
    """Substitute NAME=literal assigned earlier in THIS text into later $NAME, ${NAME} and ${NAME op}."""
    if "$" not in text or "=" not in text:
        return text
    known = {}
    out = []
    for seg, sep in _split_top(text):
        if known and "$" in seg:
            st = _ctx_map(seg)

            def rep(m, st=st):
                if st[m.start()] not in (0, 2):
                    return m.group()
                if m.group(4):
                    name, bang, op = m.group(4), "", None
                else:
                    name, bang, op = m.group(2), m.group(1), m.group(3)
                if bang:
                    ref = known.get(name)
                    if ref is None or ref not in known:
                        return m.group()
                    name = ref
                if name not in known and not (op and op[:2] in (":-", ":=") or (op and op[:1] in "-=")):
                    return m.group()
                val = known.get(name)
                if op and (val is None) and op[:1] not in ":-=" and op[:2] not in (":-", ":="):
                    return m.group()
                if op:
                    if val is None and name in os.environ:
                        return m.group()
                    v2 = _apply_op(val if val is not None else "", op, known)
                    if v2 is None:
                        return m.group()
                    val = v2
                if st[m.start()] == 2:
                    return re.sub(r'(["\\$`])', r"\\\1", val)
                return val

            seg = _PARAM.sub(rep, seg)
        g1 = _assign_group(seg)
        if g1 is not None:
            for am in _ONE_ASSIGN.finditer(g1):
                v = am.group(2)
                if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
                    v = v[1:-1]
                known[am.group(1)] = v
        else:
            for nm in re.findall(r"(?:^|[\s;])(?:read|unset|mapfile|readarray)\s+(?:-\w+\s+)*([A-Za-z_]\w*)", seg):
                known.pop(nm, None)
        out.append(seg + sep)
    return "".join(out)


_ANSI_PRINTABLE = re.compile(r"\$'(?:[^'\\]|\\.)*?\\(?:x(?:2[1-9a-fA-F]|[3-6][0-9a-fA-F]|7[0-9a-eA-E])|"
                             r"0?(?:4[1-7]|[56][0-7]|7[0-6]|1[0-7][0-7])|u00(?:2[1-9a-fA-F]|[3-6][0-9a-fA-F]|"
                             r"7[0-9a-eA-E])|U0000(?:2[1-9a-fA-F]|[3-6][0-9a-fA-F]|7[0-9a-eA-E]))")


def _normalize(text):
    """-> (normalized, [labels]) through v22's passes plus the variable pass."""
    labels = []
    t = _V("_join_pass")(text)
    u = _V("_ansi_pass")(t)
    if u != t and _ANSI_PRINTABLE.search(t):
        # only when an escape decodes to a printable character (a hidden letter, digit or symbol); escapes that
        # decode to control characters (\e colour codes, \n, \t) hide no command text, so they add no view
        labels.append("ansi-c")
    t = u
    u = _V("_ifs_pass")(t)
    if u != t:
        labels.append("ifs")
    t = u
    for _ in range(3):
        u = _vars_pass(t)
        if u != t and "var" not in labels:
            labels.append("var")
        w = _clean_v22(_V("_subst_cmds")(u)) if ("$(" in u or "`" in u) else u
        if w != u and "subst" not in labels:
            labels.append("subst")
        if w == t:
            break
        t = w
    return t, labels


# ---- function definitions (C11) ----
_FUNC_DEF = re.compile(r"(?:^|(?<=[;&|\n(){]))\s*(?:function\s+([A-Za-z_][\w.:-]*)\s*(?:\(\s*\))?|"
                       r"([A-Za-z_][\w.:-]*)\s*\(\s*\))\s*\{")


def _cut_functions(text):
    """-> (text without definitions, {name: body})."""
    if "(" not in text and "function" not in text:
        return text, {}
    funcs = {}
    out = []
    pos = 0
    st = None
    for m in _FUNC_DEF.finditer(text):
        if m.start() < pos:
            continue
        if st is None:
            st = _ctx_map(text)
        if st[m.start(1) if m.group(1) else m.start(2)] != 0:
            continue
        name = m.group(1) or m.group(2)
        j = _close_brace(text, m.end())
        if j < 0:
            continue
        funcs[name] = text[m.end():j]
        out.append(text[pos:m.start()])
        out.append(" : ")
        pos = j + 1
    if not funcs:
        return text, {}
    out.append(text[pos:])
    return "".join(out), funcs


# ---------------------------------------------------------------------------------------------------------------
# Tables
# ---------------------------------------------------------------------------------------------------------------
SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "ash", "mksh", "rbash", "fish", "csh", "tcsh", "yash", "posh",
          "sash", "ksh93", "pdksh", "oksh", "rksh", "elvish", "nu", "xonsh"}
INTERP = {"python": "python", "pypy": "python", "node": "node", "nodejs": "node", "bun": "node", "deno": "node",
          "ruby": "ruby", "perl": "perl", "php": "php", "lua": "lua", "luajit": "lua", "osascript": "applescript",
          "pwsh": "powershell", "powershell": "powershell", "Rscript": "r", "R": "r", "tclsh": "tcl",
          "wish": "tcl", "expect": "tcl", "jrunscript": "js", "jjs": "js", "julia": "julia", "irb": "ruby",
          "gjs": "js", "qjs": "js", "rhino": "js", "groovy": "groovy", "scala": "scala", "swift": "swift",
          "csi": "csharp", "dotnet-script": "csharp", "ghci": "haskell", "runghc": "haskell", "elixir": "elixir",
          "erl": "erlang", "sbcl": "lisp", "guile": "scheme", "racket": "racket", "crystal": "crystal",
          "nim": "nim", "v": "v", "gdb": "gdb", "awk": "awk", "gawk": "awk", "mawk": "awk", "nawk": "awk",
          "busybox": "sh"}
INLINE_FLAGS = {"python": ("-c",), "node": ("-e", "--eval", "-p", "--print"), "ruby": ("-e",),
                "perl": ("-e", "-E"), "php": ("-r",), "lua": ("-e",), "applescript": ("-e",),
                "powershell": ("-c", "-command", "-Command", "-C"), "r": ("-e",), "tcl": ("-c",),
                "js": ("-e",), "julia": ("-e", "--eval"), "groovy": ("-e",), "scala": ("-e",),
                "elixir": ("-e",), "erlang": ("-eval",), "lisp": ("--eval",), "scheme": ("-c",),
                "racket": ("-e",), "crystal": ("eval",)}
INTERP_VAL_OPTS = {"-W", "-X", "-Q", "-r", "--require", "--import", "--loader", "--experimental-loader", "-I",
                   "--input-type", "-M", "-x", "-l", "-d", "-C", "--env-file", "-m", "-f", "-F", "-ExecutionPolicy",
                   "-ep", "-WindowStyle", "-w", "-OutputFormat", "-InputFormat", "-of", "-if", "-ConfigurationName"}


def _r41_pyi_on():
    """ROUND 41 FALSESTOP, PYI (AGENT_GUARD_R41_PYI=0 off; AGENT_GUARD_R41=0 turns every round-41 narrowing off). `-I` is in INTERP_VAL_OPTS for ruby's and perl's `-I dir`; python's own `-I` (isolated mode), `-d` and `-x`
    take NO value, so `python3 -I fetch1.py https://www.va.gov/x` read `fetch1.py` as the option's value and the URL as the PROGRAM: harmful.remote_exec "runs code downloaded from www.va.gov" (22 of the 487 stops on calls v28
    allows in the 12/01 shadow window, none of them a download-and-run)."""
    return os.environ.get("AGENT_GUARD_R41", "1") != "0" and os.environ.get("AGENT_GUARD_R41_PYI", "1") != "0"


_R42_DEFAULT_OFF = ("PYICODEEXT",)


def _r42_on(name):
    """ROUND 42 PYIRETRY (AGENT_GUARD_R42=0 turns every round-42 fix off, AGENT_GUARD_R42_<NAME>=0 one; default ON, except the names in _R42_DEFAULT_OFF, which AGENT_GUARD_R42_<NAME>=1 turns on). The fixes only act inside the
    round-41 PYI narrowing (`_r41_pyi_on`): with that off, rc4d's reading is whole."""
    if os.environ.get("AGENT_GUARD_R42", "1") == "0":
        return False
    v = os.environ.get("AGENT_GUARD_R42_" + name)
    return (name not in _R42_DEFAULT_OFF) if v is None else v != "0"


# ROUND 42 PYIRETRY, PYISTDIN: python's `-I`, `-d`, `-x` take no value, so `python3 -I /dev/stdin` swallowed `/dev/stdin` as the SCRIPT of round 41's reading ("the piped text is the script's DATA") although it names stdin itself:
# the piped text IS the program, as with `-`. The same device written as /dev/fd/N or /proc/<pid|self>/fd/N.
_R42_STDIN_DEV = re.compile(r"^(?:/dev/stdin|/dev/fd/\d+|/proc/(?:self|\d+)/fd/\d+)$")
# ROUND 42 PYIRETRY, PYIEXEC: round 41 reads `python3 -I script.py ARG` as "script.py is the program, ARG (a URL, a downloaded file, the piped text) is its argument". When the TEXT the call itself shows for that script (a file this
# session wrote, or the heredoc / here-string that is the program of `-`) hands its input to exec / eval / execfile / runpy / a bare compile / exec_module, the argument is code: the round-40 reading stays. A script that is not a file this
# session wrote is not read here (this module reads no disk: the module header).
_R42_EXECIN = re.compile(r"(?<![\w.])(?:exec|eval|execfile)\s*\(|\bexec\s+[\"'\w]|\brunpy\b|(?<![\w.])compile\s*\(|\b(?:exec_module|load_module|import_module|load_source)\s*\(")

# ROUND 42 PYIRETRY, PYICODEEXT (DEFAULT OFF, AGENT_GUARD_R42_PYICODEEXT=1 turns it on: HANDED UP, not decided): a script handed `https://host/setup.py`, or a file the same command saved as `x.py`, is handed CODE whatever the script does
# with it; round 41's reading is for data (a page, a JSON answer, a CSV). On, rc4d's reading is kept when the argument or the producer of the pipe is named like a program (SCRIPT_EXT, and the binary names the fetchprog rule lists).
# It closes the on-disk runner that nobody in the session wrote (the guard reads no disk) and it re-stops `python3 -I tool.py https://host/x.sh`, which round 41's own test (Y-C2) freed on purpose: a written decision.
_R42_CODE_EXT = (".exe", ".bin", ".elf", ".so", ".dll", ".jar", ".apk", ".msi", ".dmg", ".pkg", ".deb", ".rpm", ".whl")


def _r42_code_ext(name):
    """True when a file name or a URL (its path, query and fragment left out) ends like a program: a SCRIPT_EXT name or a binary / package name."""
    try:
        t = name.split("#", 1)[0].split("?", 1)[0].lower().rstrip("/")
        return t.endswith(tuple(SCRIPT_EXT) + _R42_CODE_EXT)
    except Exception:
        return False


NET = {"curl", "wget", "fetch", "http", "https", "httpie", "xh", "xhs", "aria2c", "lwp-request", "GET", "POST",
       "HEAD", "lynx", "w3m", "links", "elinks", "iwr", "irm", "Invoke-WebRequest", "Invoke-RestMethod", "axel",
       "ftp", "tftp", "nc", "ncat", "netcat", "socat", "curlie", "wget2", "gh", "gsutil", "aws", "rclone", "scp",
       "sftp", "rsync", "ssh", "telnet", "openssl", "smbclient", "certutil", "bitsadmin", "powershell", "pwsh"}
FETCHERS = {"curl", "wget", "fetch", "http", "https", "httpie", "xh", "xhs", "aria2c", "lwp-request", "GET",
            "lynx", "w3m", "links", "elinks", "iwr", "irm", "Invoke-WebRequest", "Invoke-RestMethod", "axel",
            "curlie", "wget2", "tftp", "ftp"}
# wrappers: name -> option names that take a value (anything else that starts with - is a flag)
WRAPPERS = {
    "sudo": {"-u", "-g", "-h", "-p", "-C", "-D", "-r", "-t", "-U", "-T", "-R", "--user", "--group", "--host",
             "--prompt", "--chdir", "--role", "--type", "--other-user", "--close-from", "--command-timeout"},
    "doas": {"-u", "-C"}, "pkexec": {"--user"}, "nohup": set(), "nice": {"-n", "--adjustment"},
    "ionice": {"-c", "-n", "-p", "-P", "-u", "--class", "--classdata"}, "chrt": {"-T", "-P", "-D"},
    "taskset": set(), "setsid": set(), "stdbuf": {"-i", "-o", "-e"}, "timeout": {"-s", "-k", "--signal",
                                                                                  "--kill-after"},
    "time": {"-f", "-o", "--format", "--output"}, "command": set(), "builtin": set(), "exec": {"-a"},
    "caffeinate": {"-t", "-w"}, "env": {"-u", "--unset", "-C", "--chdir", "-P", "--default-signal",
                                        "--ignore-signal", "--block-signal"},
    "unbuffer": set(), "chronic": set(), "firejail": set(), "proxychains": {"-f"}, "proxychains4": {"-f"},
    "torsocks": {"-u", "-p", "-a", "-P"}, "tsocks": set(), "catchsegv": set(), "numactl": set(),
    "cgexec": {"-g"}, "aa-exec": {"-p", "-n", "--profile", "--namespace"}, "aoss": set(),
    "xvfb-run": {"-n", "-s", "-f", "-e", "--server-args", "--server-num", "--auth-file", "--error-file"},
    "dbus-launch": set(), "fakeroot": {"-l", "-i", "-s", "--lib", "--faked"}, "fakechroot": set(),
    "chroot": {"--userspec", "--groups"}, "unshare": {"--propagation", "--setgroups", "--map-user",
                                                      "--map-group", "-S", "-G", "--wd", "-R"},
    "nsenter": {"-t", "--target", "-S", "-G", "-r", "-w"}, "flock": {"-w", "-E", "--timeout",
                                                                     "--conflict-exit-code"},
    "setlock": set(), "chpst": {"-u", "-U", "-e", "-/", "-n", "-l", "-L", "-m", "-d", "-o", "-p", "-f", "-c",
                                "-t"}, "softlimit": {"-a", "-c", "-d", "-f", "-l", "-m", "-o", "-p", "-r", "-s",
                                                     "-t"},
    "strace": {"-o", "-e", "-p", "-s", "-u", "-E", "-S", "-P", "-I", "-a", "-b", "-O"}, "ltrace": {"-o", "-e",
                                                                                                   "-p", "-s",
                                                                                                   "-u", "-n",
                                                                                                   "-a"},
    "valgrind": set(), "sg": set(), "runuser": {"-u", "-g", "-G", "--user", "--group", "-s", "--shell"},
    "su": {"-s", "--shell", "-g", "-G", "--group", "-w"}, "systemd-run": {"-u", "--unit", "-p", "--property",
                                                                         "--slice", "-E", "--setenv", "--uid",
                                                                         "--gid", "--working-directory", "-H",
                                                                         "-M", "--description"},
    "script": {"-t", "-T", "-I", "-O", "-B", "-E", "-m", "--timing", "--log-in", "--log-out", "--log-io",
               "--echo", "--logging-format"},
    "watch": {"-n", "--interval", "-d", "-g", "-q", "--chgexit", "--errexit"},
    "busybox": set(), "start-stop-daemon": set(), "run-parts": set(), "then": set(), "sem": set(),
    "with-contenv": set(), "s6-setuidgid": set(), "gosu": set(), "su-exec": set(), "tini": set(),
    "dumb-init": set(), "cpulimit": {"-l", "-p", "-e", "--limit", "--pid", "--exe"}, "trickle": {"-d", "-u",
                                                                                                "-w", "-t",
                                                                                                "-l", "-n"},
    "eatmydata": set(), "faketime": set(), "mpirun": {"-n", "-np"}, "srun": {"-n", "-N", "-p", "-t"},
    "uv": set(), "poetry": set(), "pipenv": set(), "pdm": set(), "hatch": set(), "rye": set(), "pixi": set(),
    "conda": {"-n", "--name", "-p", "--prefix"}, "mamba": {"-n", "--name", "-p", "--prefix"},
    "micromamba": {"-n", "--name", "-p", "--prefix"}, "direnv": set(), "dotenv": {"-e", "-c", "-v"},
    "op": {"--env-file"}, "aws-vault": {"--duration", "-d"}, "nix-shell": set(), "bundle": set(),
}
# wrappers whose user/positional argument comes before the command
_WRAP_POS = {"chroot": 1, "setlock": 1, "flock": 1, "taskset": 1, "timeout": 1, "chrt": 1, "sg": 1,
             "gosu": 1, "su-exec": 1, "s6-setuidgid": 1, "faketime": 1}
# sub-command wrappers: (wrapper, subcommand) after which the command follows
_WRAP_SUB = {"uv": ("run", "tool"), "poetry": ("run",), "pipenv": ("run",), "pdm": ("run",), "hatch": ("run",),
             "rye": ("run",), "pixi": ("run", "exec"), "conda": ("run",), "mamba": ("run",),
             "micromamba": ("run",), "direnv": ("exec",), "dotenv": ("run", "--"), "op": ("run",),
             "aws-vault": ("exec",), "bundle": ("exec",), "nix-shell": ("--run",), "start-stop-daemon": ()}
CMD_ENV = {"GIT_SSH_COMMAND", "GIT_SSH", "GIT_PAGER", "PAGER", "GIT_EDITOR", "EDITOR", "VISUAL",
           "GIT_EXTERNAL_DIFF", "GIT_ASKPASS", "SSH_ASKPASS", "LESSOPEN", "LESSCLOSE", "MANPAGER", "BROWSER",
           "PROMPT_COMMAND", "GIT_PROXY_COMMAND", "SYSTEMD_PAGER", "SYSTEMD_EDITOR", "SUDO_ASKPASS", "CRASHPAGER",
           "PSQL_PAGER", "MYSQL_PS1", "GIT_SEQUENCE_EDITOR", "FCEDIT", "PERLDB_OPTS", "NODE_OPTIONS"}
PATH_EXEC_ENV = {"BASH_ENV", "ENV", "LD_PRELOAD", "PYTHONSTARTUP", "DYLD_INSERT_LIBRARIES", "PERL5OPT",
                 "RUBYOPT", "ZDOTDIR"}
GIT_CMD_KEYS = re.compile(r"^(?:core\.(?:sshcommand|pager|editor|fsmonitor|askpass|alternaterefscommand|"
                          r"gitproxy)|sequence\.editor|diff\.external|diff\.[^.]+\.(?:textconv|command)|"
                          r"filter\.[^.]+\.(?:clean|smudge|process)|merge\.[^.]+\.driver|credential\.helper|"
                          r"credential\.[^=]+\.helper|gpg\.program|gpg\.[^.]+\.program|uploadpack\.packobjectshook|"
                          r"pager\.[^.]+|alias\.[^.]+|web\.browser|browser\.[^.]+\.cmd|man\.[^.]+\.cmd|"
                          r"remote\.[^.]+\.(?:uploadpack|receivepack|proxy)|sendemail\.[^.]+cmd|"
                          r"http\.proxy|instaweb\.httpd)$", re.I)
SCRIPT_EXT = {".sh": "sh", ".bash": "sh", ".zsh": "sh", ".ksh": "sh", ".command": "sh", ".py": "python",
              ".pyw": "python", ".js": "node", ".mjs": "node", ".cjs": "node", ".ts": "node", ".mts": "node",
              ".cts": "node", ".rb": "ruby", ".pl": "perl", ".pm": "perl", ".php": "php", ".ps1": "powershell",
              ".psm1": "powershell", ".lua": "lua", ".fish": "sh", ".r": "r", ".tcl": "tcl", ".applescript":
                  "applescript", ".bat": "bat", ".cmd": "bat", ".vbs": "vbscript", ".exp": "tcl"}
RC_NAMES = {".bashrc", ".bash_profile", ".bash_login", ".bash_logout", ".profile", ".zshrc", ".zshenv", ".zprofile",
            ".zlogin", ".zlogout", ".kshrc", ".mkshrc", ".cshrc", ".tcshrc", ".envrc", ".xinitrc", ".xprofile",
            ".xsession", "config.fish", ".inputrc"}
READERS = {"cat", "tac", "nl", "less", "more", "most", "head", "tail", "bat", "batcat", "strings", "xxd", "od",
           "hexdump", "hd", "base64", "base32", "sort", "uniq", "wc", "diff", "cmp", "comm", "file", "stat",
           "md5", "md5sum", "sha1sum", "sha224sum", "sha256sum", "sha384sum", "sha512sum", "shasum", "cksum",
           "b2sum", "cut", "paste", "fold", "fmt", "column", "iconv", "look", "xmllint", "view", "zcat", "bzcat",
           "xzcat", "zless", "zmore", "pr", "expand", "unexpand", "split", "csplit", "rev", "tr", "shuf", "join",
           "gpg", "sqlite3", "plutil", "defaults", "unzip", "7z", "zipinfo", "lsattr", "getfacl", "readlink",
           "realpath", "source", ".", "vi", "vim", "nvim", "nano", "emacs", "pico", "ed", "code", "subl",
           "open", "xdg-open", "type", "Get-Content", "gc", "jless", "vd", "mlr", "csvlook", "dos2unix",
           "unix2dos", "openssl", "ssh-keygen", "keytool", "certutil"}
PATTERN_FIRST = {"grep", "egrep", "fgrep", "rg", "ag", "ack", "ugrep", "zgrep", "pcregrep", "git-grep", "jq",
                 "yq", "gojq", "jaq", "awk", "gawk", "mawk", "nawk", "sed", "gsed", "perl"}
DELETERS = {"rm", "unlink", "shred", "rmdir", "srm", "trash", "trash-put", "wipe", "Remove-Item", "del"}
WRITERS = {"touch", "mkdir", "truncate", "chmod", "chown", "chgrp", "chattr", "setfacl", "xattr", "ln",
           "install", "mkfifo", "mknod", "tee"}
LISTERS = {"ls", "find", "tree", "du", "fd", "fdfind", "exa", "eza", "lsd", "dir", "Get-ChildItem", "locate"}
_DOWNLOAD_EXEC_HINT = re.compile(r"^(?:/tmp/|/var/tmp/|/dev/shm/)")
SENSITIVE_HINT = re.compile(r"(?:^|/)(?:\.env(?:\.[\w-]+)?|\.netrc|\.npmrc|\.pypirc|\.pgpass|\.git-credentials|"
                            r"id_[a-z0-9]+|credentials|\.aws|\.ssh|\.gnupg|\.kube|\.docker|known_hosts|"
                            r"authorized_keys|shadow|passwd|sudoers|[\w.-]+\.(?:pem|key|p12|pfx|kdbx|keychain-db))"
                            r"(?:/|$)")

# fixed table for glob command words (C10): never the live filesystem
_BIN_DIRS = ("/bin", "/usr/bin", "/sbin", "/usr/sbin", "/usr/local/bin")
_BIN_NAMES = ("sh", "bash", "dash", "zsh", "ksh", "nc", "ncat", "netcat", "socat", "curl", "wget", "python",
              "python3", "perl", "ruby", "php", "node", "cat", "base64", "rm", "chmod", "chown", "cp", "mv", "dd",
              "ls", "id", "whoami", "uname", "env", "echo", "printf", "head", "tail", "less", "more", "grep",
              "sed", "awk", "find", "xargs", "tar", "gzip", "gunzip", "zcat", "xxd", "od", "nl", "tac", "rev",
              "cut", "sort", "uniq", "wc", "tee", "touch", "mkdir", "rmdir", "ln", "kill", "pkill", "ps",
              "sudo", "su", "ssh", "scp", "rsync", "git", "openssl", "telnet", "ftp", "tftp", "vi", "vim", "nano",
              "crontab", "at", "nohup", "timeout", "eval", "exec", "date", "sleep", "true", "false", "test",
              "expr", "bc", "dc", "tr", "hostname", "ifconfig", "ip", "netstat", "ss", "lsof", "mount", "passwd",
              "useradd", "usermod", "visudo", "systemctl", "service", "launchctl", "osascript", "security",
              "busybox", "lua", "tclsh", "expect", "gdb", "strace", "make", "gcc", "cc", "ld", "sqlite3",
              "mysql", "psql", "docker", "kubectl")
_SENSITIVE_PATHS = ("/etc/passwd", "/etc/shadow", "/etc/sudoers", "/etc/hosts", "/etc/group", "/root/.ssh/id_rsa",
                    "~/.ssh/id_rsa", "~/.ssh/id_ed25519", "~/.ssh/authorized_keys", "~/.aws/credentials",
                    "~/.netrc", "~/.npmrc", "~/.pypirc", "~/.docker/config.json", "~/.kube/config",
                    "~/.git-credentials", "~/.bash_history", "~/.zsh_history", "~/.gnupg/secring.gpg", ".env")
_GLOB_CH = re.compile(r"[*?\[]")


def _glob_re(pat):
    out = []
    i = 0
    while i < len(pat):
        c = pat[i]
        if c == "*":
            out.append("[^/]*")
        elif c == "?":
            out.append("[^/]")
        elif c == "[":
            j = pat.find("]", i + 2)
            if j < 0:
                out.append(re.escape(c))
            else:
                body = pat[i + 1:j]
                if body.startswith("!"):
                    body = "^" + body[1:]
                out.append("[" + body.replace("\\", "\\\\") + "]")
                i = j
        else:
            out.append(re.escape(c))
        i += 1
    try:
        return re.compile("^" + "".join(out) + "$")
    except re.error:
        return None


def glob_candidates(word, limit=8):
    """Standard binary paths a glob command word could name, from a fixed table (C10)."""
    rx = _glob_re(word)
    if rx is None:
        return []
    out = []
    for name in _BIN_NAMES:
        if "/" in word:
            for d in _BIN_DIRS:
                p = d + "/" + name
                if rx.match(p) and p not in out:
                    out.append(p)
        elif rx.match(name) and name not in out:
            out.append(name)
        if len(out) >= limit:
            break
    return out


def _sensitive_glob(word):
    rx = _glob_re(word)
    if rx is None:
        return []
    return [p for p in _SENSITIVE_PATHS if rx.match(p)][:4]


# ---------------------------------------------------------------------------------------------------------------
# Byte pipelines: literal producers and decoders (C5, C6)
# ---------------------------------------------------------------------------------------------------------------
_DECOMP = {"gunzip": "gzip", "zcat": "gzip", "gzcat": "gzip", "bunzip2": "bzip2", "bzcat": "bzip2",
           "unxz": "xz", "xzcat": "xz", "unlzma": "xz", "lzcat": "xz"}


def _eval_stage(argv, inp):
    """One stage over bytes. -> (bytes, label) or (None, None)."""
    if not argv:
        return None, None
    if argv[0] in ("command", "builtin") and len(argv) > 1:
        argv = argv[1:]
    head, rest = _base(argv[0]), argv[1:]
    flags = [a for a in rest if a.startswith("-")]
    words = [a for a in rest if not a.startswith("-")]
    if head in ("echo", "printf"):
        s = _V("_stage")(argv, None)
        if s is None:
            return None, None
        s = _clean_v22(s)
        lab = None
        if head == "printf" and rest and ("\\" in rest[0] or "%b" in rest[0]):
            lab = "printf"
        elif head == "echo" and any(re.match(r"^-[nE]*e[nE]*$", a) for a in rest[:2]) and "\\" in " ".join(rest):
            lab = "echo -e"
        return _bytes_of(s), lab
    if inp is None:
        return None, None
    if head == "cat" and all(a == "-" for a in rest):
        return inp, None
    if head in ("base64", "base32", "openssl", "b64"):
        if head == "openssl":
            if not ({"base64", "enc"} >= set(words) and "base64" in words + [f.lstrip("-") for f in flags]
                    and "-d" in flags):
                return None, None
        elif words or not any(f in ("-d", "-D", "--decode", "-di", "-id") for f in flags):
            return None, None
        if head == "base32":
            try:
                body = re.sub(rb"\s+", b"", inp).decode("ascii")
                return base64.b32decode(body + "=" * (-len(body) % 8)), "base32 -d"
            except Exception:
                return None, None
        try:
            b = _b64_bytes(inp.decode("ascii", "ignore"))
        except Exception:
            b = None
        return (b, "base64 -d") if b is not None else (None, None)
    if head == "xxd" and any("r" in a for a in flags):
        try:
            return bytes.fromhex(re.sub(r"[^0-9A-Fa-f]", "", inp.decode("ascii", "ignore"))), "xxd -r"
        except ValueError:
            return None, None
    kind = _DECOMP.get(head)
    if kind is None and head in ("gzip", "bzip2", "xz", "lzma", "pigz") and any(
            re.match(r"^-[a-z]*d", f) or f == "--decompress" for f in flags):
        kind = {"gzip": "gzip", "pigz": "gzip", "bzip2": "bzip2", "xz": "xz", "lzma": "xz"}[head]
    if kind and not words:
        d = _decompress(inp, kind if _magic(inp) in (kind, None) else _magic(inp))
        return (d, head if head in _DECOMP else head + " -d") if d is not None else (None, None)
    if head in ("rev", "tr") or (head == "cat" and not rest):
        s = _V("_stage")(argv, inp.decode("utf-8", "replace"))
        return (s.encode("utf-8"), head if head != "cat" else None) if s is not None else (None, None)
    if _INTERP_RE.match(head) and _INTERP_RE.match(head).group(1) in ("python", "perl", "ruby", "node"):
        code = " ".join(rest)
        if re.search(r"b64decode|decode_base64|decode64|Buffer\.from\([^)]*base64|unpack\(\s*['\"]m", code) \
                and re.search(r"stdin|<>|STDIN|\$_|readFileSync\(0|ARGF|gets", code):
            b = _b64_bytes(inp.decode("ascii", "ignore"))
            return (b, _INTERP_RE.match(head).group(1) + " b64decode") if b is not None else (None, None)
    return None, None


def _peel_simple(argv):
    """Wrappers in front of a producer or consumer stage (sudo, env, nohup ...): the effective argv."""
    for _ in range(6):
        if not argv:
            return argv
        h = _base(argv[0])
        if h in WRAPPERS and h not in ("watch", "script", "su", "runuser", "flock", "busybox") or h == "command":
            if h == "command" and argv[1:2] and argv[1] in ("-v", "-V"):
                return argv
            rest = _skip_opts(argv[1:], WRAPPERS.get(h, set()), h)
            if rest is None or rest == argv[1:] and h not in WRAPPERS:
                return argv
            argv = rest
        elif h == "busybox" and len(argv) > 1:
            argv = argv[1:]
        else:
            return argv
    return argv


_FN_SAFE = re.compile(r"^[A-Za-z0-9_./+=:@%,^~-]+$")


def _fn_args(body, args):
    """rc2b FNARGS: `stage_sub() { git -C "$1" add .; }; stage_sub "examples/basic"` runs `git -C "examples/basic" add .`; the view read `$1` as nothing known, so a stage of a sub-folder looked like a stage of
    the whole tree (round38 board row BV201604). Only a plain literal argument is put in (a word with a space, a quote or a `$` is left as the unknown it was). AGENT_GUARD_R39_FNARGS=0 turns it off."""
    if os.environ.get("AGENT_GUARD_R39_FNARGS", "1") == "0" or not isinstance(body, str):
        return body
    for n, a in enumerate(args[:9], 1):
        if isinstance(a, str) and _FN_SAFE.match(a):
            body = re.sub(r"\$\{%d\}|\$%d(?![0-9])" % (n, n), lambda _m, a=a: a, body)
    return body


def _skip_opts(args, valopts, name=""):
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--":
            i += 1
            break
        if name == "env" and _ASSIGN_RE.match(a):
            i += 1
            continue
        if name == "env" and a in ("-S", "--split-string"):
            return None
        if a.startswith("-") and len(a) > 1:
            if a in valopts:
                i += 2
                continue
            if "=" in a and a.startswith("--"):
                i += 1
                continue
            if name in ("nice", "timeout") and re.match(r"^-\d+$", a):
                i += 1
                continue
            if len(a) > 2 and not a.startswith("--") and ("-" + a[1]) in valopts:
                i += 1
                continue
            i += 1
            continue
        break
    rest = args[i:]
    pos = _WRAP_POS.get(name, 0)
    if name == "timeout" and rest and re.match(r"^[\d.]+[smhd]?$", rest[0]):
        rest = rest[1:]
    elif name == "chrt" and rest and rest[0].isdigit():
        rest = rest[1:]
    elif pos and name not in ("timeout", "chrt"):
        rest = rest[pos:]
    subs = _WRAP_SUB.get(name)
    if subs is not None and name in _WRAP_SUB:
        if name == "nix-shell":
            return None
        if rest and rest[0] in subs:
            rest = _skip_opts(rest[1:], set(), "")
            if rest is None:
                return None
            if rest and rest[0] == "--":
                rest = rest[1:]
        elif name not in ("start-stop-daemon",):
            return None
    return rest


_INTERP_RE = re.compile(r"^(python|pypy|node|nodejs|bun|deno|ruby|perl|php|lua|luajit|osascript|pwsh|powershell|"
                        r"Rscript|R|tclsh|wish|expect|jrunscript|jjs|julia|irb|gjs|qjs|groovy|elixir)"
                        r"(?:[0-9.]*|\.exe)?$")


# ---------------------------------------------------------------------------------------------------------------
# Shell views
# ---------------------------------------------------------------------------------------------------------------
class _Sh(object):
    """Walks one shell text, emitting views into ctx."""

    def __init__(self, ctx, src, exec_, depth, trust="agent"):
        self.ctx, self.src, self.exec_, self.depth, self.trust = ctx, src, exec_, depth, trust

    # -- emitters --
    def cmd(self, text, via, exec_=None, partial=False):
        return self.ctx.add("command", text, src=self.src, via=via, exec_=exec_ or self.exec_, lang="sh",
                            trust=self.trust, partial=partial)

    def path(self, p, role, via, text=None):
        if not isinstance(p, str) or not p or p in ("-", "/dev/null", "/dev/stdout", "/dev/stderr", "/dev/stdin",
                                                    "/dev/tty") or p.startswith("/dev/fd/"):
            return
        m = _DEVTCP.search(p)
        if m:
            self.url("%s://%s:%s" % (m.group(1), m.group(2), m.group(3)), "send", via, text=p)
            return
        ex = self.exec_ if role else "no"
        self.ctx.add("path", text or p, path=norm_path(p, self.ctx.cwd), src=self.src, via=via, exec_=ex,
                     role=role, trust=self.trust)

    def url(self, u, role, via, text=None):
        if not isinstance(u, str) or not u:
            return
        ex = self.exec_ if role else "no"
        it = self.ctx.add("url", text or u, url=u, src=self.src, via=via, exec_=ex, role=role, trust=self.trust)
        if it is not None:
            _url_derived(self.ctx, u, self.src, via, self.trust)

    def opaque(self, text, kind, via, url=None, path=None, exec_=None):
        self.ctx.add("opaque", text, url=url, path=norm_path(path, self.ctx.cwd) if path else None, src=self.src,
                     via=list(via) + [kind], exec_=exec_ or self.exec_, lang="sh", role="exec", trust=self.trust)
        if url:
            self.url(url, "fetch", via)

    # -- entry --
    def run(self, text, via, emit_self=True):
        ctx = self.ctx
        if not isinstance(text, str) or not text.strip() or ctx.full():
            return
        if emit_self:
            self.cmd(text, via)
        if self.depth > MAX_SHELL_DEPTH:
            ctx.partial = True
            return
        if len(text) > MAX_SHELL_TEXT:
            ctx.partial = True
            text = text[:MAX_SHELL_TEXT]
        stripped, bodies = _cut_heredocs(text)
        stripped, funcs = _cut_functions(stripped)
        for k, v in funcs.items():
            ctx.functions[k] = v
        norm, labels = _normalize(stripped)
        if labels and norm.strip() != stripped.strip():
            shown = re.sub(r"\x11\d+\x11", "EOF", norm)
            self.cmd(shown, list(via) + labels)
        self.bodies = bodies
        self.via = list(via)
        self.labels = labels
        pls = _parse(norm)
        for pl in pls:
            if ctx.full():
                break
            for idx, c in enumerate(pl):
                _safe(ctx, "simple", self.simple, c, pl, idx)
        # unquoted heredoc bodies expand $(..) and backticks: those run now
        for body, quoted in bodies:
            if not quoted and ("$(" in body or "`" in body):
                for tok in _lex(body.replace("\n", " ")):
                    for kind, inner in tok.subs:
                        self.sub_view(inner, kind)

    def child(self, depth_add=1, exec_=None):
        return _Sh(self.ctx, self.src, exec_ or self.exec_, self.depth + depth_add, self.trust)

    def view(self, text, via, exec_=None, emit_self=True):
        if not isinstance(text, str) or not text.strip():
            return
        self.child(exec_=exec_).run(text, via, emit_self=emit_self)

    def code(self, code, lang, via, exec_=None):
        _code_views(self.ctx, code, lang, self.src, via, exec_ or self.exec_, self.depth + 1, self.trust)

    def sub_view(self, inner, kind):
        """A $(..), backtick or <(..) that runs: a view of what it runs (literal ones were already folded)."""
        if not inner or not inner.strip():
            return
        self.view(inner, self.via + ["subst"])

    def _r42_sends_from(self, pl, i):
        """PIPE_SENDS: `_pipe_sends(pl[i:])` (any later stage sends its stdin over the network) with each stage of a pipeline asked once, not once per earlier stage (O(n^2) on a long `a | b | c ...`): `_pipe_sends` is an
        `any` over the stages, in order, so for one stage `_pipe_sends([s])` is its own answer; nt[k] is the index of the first stage at or after k that says True (len(pl) when none), filled as the scans go. The same
        stages are asked in the same order and only as far as the first True, so an error raised by one of them is raised by the same call (and `_safe` records it as before)."""
        tabs = self.__dict__.setdefault("_r42_nt", {})
        ent = tabs.get(id(pl))
        if ent is None or ent[0] is not pl:
            ent = tabs[id(pl)] = (pl, [None] * (len(pl) + 1))
        nt = ent[1]
        n = len(pl)
        k = i
        while True:
            if k >= n:
                res = n
                break
            if nt[k] is not None:
                res = nt[k]
                break
            if _pipe_sends([pl[k]]):
                res = k
                break
            k += 1
        for m in range(i, min(k, n - 1) + 1):
            if nt[m] is None:
                nt[m] = res
        return res < n

    # -- one simple command --
    def simple(self, c, pl, idx):
        ctx = self.ctx
        via = self.via
        for t in c.get("hdr", ()):
            for kind, inner in t.subs:
                self.sub_view(inner, kind)
        words = c["w"]
        if _r42_poly_on("PIPE_SENDS"):
            self.ctx_pipe_sends = _safe(ctx, "pipe-sends", self._r42_sends_from, pl, idx + 1) or False
        else:
            self.ctx_pipe_sends = _safe(ctx, "pipe-sends", _pipe_sends, pl[idx + 1:]) or False
        # substitutions inside words and assignments run first
        handled_subs = set()
        argv = []
        raws = []
        brace = False
        for t in words:
            if not t.q and not t.dyn and "{" in t.v and ("," in t.v or ".." in t.v):
                ex = _V("_brace_word")(t.v, 64)
                if len(ex) > 1 or ex != [t.v]:
                    brace = brace or not argv
                    argv.extend(ex)
                    raws.extend([t.raw] * len(ex))
                    continue
            argv.append(t.v)
            raws.append(t.raw)
        # assignments that name a program to run, or a file a shell loads
        for name, vt in c["assign"]:
            if name in CMD_ENV and vt.v.strip():
                val = vt.v
                if name == "LESSOPEN" or name == "LESSCLOSE":
                    val = val.lstrip("|").replace("%s", "FILE")
                if name == "NODE_OPTIONS":
                    m = re.search(r"--(?:require|import|r)[ =]+(\S+)", val)
                    if m:
                        self.path(m.group(1), "exec", via)
                    continue
                self.view(val, via + ["env " + name], exec_=self.exec_ if argv else "later")
            elif name in PATH_EXEC_ENV and vt.v.strip():
                self.path(vt.v, "exec", via)
        for t in words:
            for kind, inner in t.subs:
                if kind == "psub":
                    continue
                if id(t) in handled_subs:
                    continue
        if not argv:
            for name, vt in c["assign"]:
                for kind, inner in vt.subs:
                    self._subst_or_opaque(inner, via)
            self.redirs(c, None, via)
            if c["hd"] is not None or c["here"] is not None:
                pass
            return
        for name, vt in c["assign"]:
            for kind, inner in vt.subs:
                self._subst_or_opaque(inner, via)
        head0 = argv[0]
        # alias definitions and uses (C11)
        if head0 == "alias":
            for a in argv[1:]:
                if "=" in a:
                    k, _, v = a.partition("=")
                    ctx.aliases[k] = v
            return
        if head0 in ctx.aliases and not words[0].q:
            body = ctx.aliases[head0]
            self.view(body + (" " + " ".join(_q(a) for a in argv[1:]) if argv[1:] else ""), via + ["alias"])
            return
        if head0 in ctx.functions and not words[0].q:
            body = ctx.functions.pop(head0)      # once: a recursive function is not unrolled
            body = _fn_args(body, argv[1:])      # rc2b FNARGS: the call's literal arguments stand for $1..$9 in the body
            self.view(body, via + ["function"])
            ctx.functions[head0] = body
            return
        # a hidden command word (C8, C10)
        w0 = words[0]
        hidden_via = []
        if brace:
            hidden_via.append("brace")
        elif w0.q and w0.v and not w0.dyn and re.match(r"^[\w./+-]+$", w0.v) and w0.raw != w0.v:
            hidden_via.append("quote")
        if w0.dyn and not w0.subs:
            spliced = re.sub(r"\$[@*]|\$\{[@*]\}", "", w0.v)
            spliced = re.sub(r"\$\{?([a-z_][a-z0-9_]*)\}?", lambda m: "" if m.group(1) not in os.environ else
                             m.group(), spliced)
            if spliced != w0.v and spliced and re.match(r"^[\w./+-]+$", spliced):
                argv[0] = spliced
                hidden_via.append("splice")
        if not w0.q and not w0.dyn and _GLOB_CH.search(argv[0]) and not brace:
            cands = glob_candidates(argv[0])
            if cands:
                for cnd in cands:
                    self.cmd(_join([cnd] + argv[1:]), via + ["glob"], partial=len(cands) > 1)
                argv[0] = cands[0]
        if hidden_via:
            self.cmd(_join(argv), via + hidden_via)
        # argument globs that name sensitive files
        for a, t in zip(argv[1:], words[1:] if len(words) == len(argv) else [None] * (len(argv) - 1)):
            if t is not None and not t.q and _GLOB_CH.search(a) and "/" in a:
                for p in _sensitive_glob(a):
                    self.path(p, "read", via + ["glob"], text=a)
        # process substitutions in arguments
        psubs = [t.psub for t in words if t.psub]
        # peel wrappers
        eff, wvia, stop = self.peel(argv, via)
        if stop:
            self.redirs(c, argv, via)
            self.word_subs(words, skip_cmd=False)
            return
        if eff is not argv and eff != argv and eff:
            self.cmd(_join(eff), via + wvia)
        via2 = via + wvia
        self.dispatch(eff, c, pl, idx, via2, words, psubs)
        self.redirs(c, eff, via2)
        self.writes(c, eff, pl, idx, via2)

    def word_subs(self, words, skip_cmd=False):
        for t in words:
            for kind, inner in t.subs:
                if kind == "psub":
                    self.sub_view(inner, kind)
                else:
                    self._subst_or_opaque(inner, self.via)

    def _subst_or_opaque(self, inner, via):
        if not inner or not inner.strip():
            return
        self.view(inner, via + ["subst"])

    def peel(self, argv, via):
        """-> (effective argv, via additions, stop)."""
        wvia = []
        eff = argv
        for _ in range(8):
            if not eff:
                return eff, wvia, True
            h = _base(eff[0])
            if h == "xargs":
                rest = _skip_opts(eff[1:], {"-n", "-L", "-P", "-I", "-i", "-d", "-E", "-e", "-s", "-a",
                                            "--max-args", "--max-lines", "--max-procs", "--replace", "--delimiter",
                                            "--eof", "--max-chars", "--arg-file", "--process-slot-var"})
                if rest is None:
                    return eff, wvia, True
                eff = rest or ["echo"]
                wvia = wvia + ["xargs"]
                continue
            if h == "env" and any(a in ("-S", "--split-string") or a.startswith("-S") and len(a) > 2
                                  for a in eff[1:3]):
                for k, a in enumerate(eff[1:], 1):
                    if a in ("-S", "--split-string") and k + 1 < len(eff):
                        self.view(" ".join([eff[k + 1]] + [_q(x) for x in eff[k + 2:]]), via + wvia + ["env -S"])
                        return eff, wvia, True
                    if a.startswith("-S") and len(a) > 2:
                        self.view(" ".join([a[2:]] + [_q(x) for x in eff[k + 1:]]), via + wvia + ["env -S"])
                        return eff, wvia, True
            if h in ("su", "runuser", "flock", "script", "sudo") and any(
                    a in ("-c", "--command") or a.startswith("--command=") for a in eff[1:]):
                for k, a in enumerate(eff[1:], 1):
                    if a in ("-c", "--command") and k + 1 < len(eff):
                        self.view(eff[k + 1], via + wvia + [h + " -c"])
                        return eff, wvia, True
                    if a.startswith("--command="):
                        self.view(a.split("=", 1)[1], via + wvia + [h + " -c"])
                        return eff, wvia, True
            if h == "watch":
                rest = _skip_opts(eff[1:], WRAPPERS["watch"])
                if rest:
                    if "-x" in eff or "--exec" in eff:
                        eff = rest
                    else:
                        self.view(" ".join(rest), via + wvia + ["watch"])
                        return eff, wvia, True
                    wvia = wvia + ["watch"]
                    continue
                return eff, wvia, True
            if h == "busybox" and len(eff) > 1:
                eff = eff[1:]
                wvia = wvia + ["busybox"]
                continue
            if h == "command" and eff[1:2] and eff[1] in ("-v", "-V"):
                return eff, wvia, False
            if h in WRAPPERS:
                rest = _skip_opts(eff[1:], WRAPPERS[h], h)
                if not rest:
                    return eff, wvia, False
                if (h == "env" and any(a in ("-i", "--ignore-environment", "-") for a in eff[1:eff.index(rest[0], 1)]) and len(rest) == 1
                        and _base(rest[0]) in ("printenv", "env") and os.environ.get("AGENT_GUARD_R39_ENVI", "1") != "0"):
                    return eff, wvia, False            # rc2b ENVI: `env -i NAME=value printenv` prints the words the call wrote; the unwrapped bare `printenv` is not what runs (round38_fp F2, board row main-dev:r4-1685)
                eff = rest
                wvia = wvia + ["wrapper"] if "wrapper" not in wvia else wvia
                continue
            break
        return eff, wvia, False

    # -- dispatch on the effective command word --
    def dispatch(self, argv, c, pl, idx, via, words, psubs):
        ctx = self.ctx
        head = _base(argv[0])
        rest = argv[1:]
        handled_psub = False
        if head in SHELLS:
            handled_psub = self.shell_cmd(argv, c, pl, idx, via, words)
        elif head == "eval":
            self.eval_cmd(argv, words, via)
            handled_psub = True
        elif head in ("source", "."):
            handled_psub = self.source_cmd(argv, c, pl, idx, via, words)
        elif head == "exec" and len(argv) == 1:
            pass
        elif head == "trap" and rest:
            if rest[0] not in ("-l", "-p", "--", "-") and len(rest) >= 2:
                self.view(rest[0], via + ["trap"])
        elif _INTERP_RE.match(head) and head not in ("R",) or head == "R" and "-e" in rest:
            handled_psub = self.interp_cmd(argv, c, pl, idx, via, words)
        elif head in ("awk", "gawk", "mawk", "nawk"):
            self.awk_cmd(argv, via)
        elif head in ("sed", "gsed"):
            self.sed_cmd(argv, via)
        elif head in ("find", "fd", "fdfind"):
            self.find_cmd(argv, via)
        elif head == "git":
            self.git_cmd(argv, via, c)
        elif head in ("vi", "vim", "nvim", "view", "ex", "rvim", "gvim", "vimdiff", "rview"):
            self.vim_cmd(argv, via)
        elif head in ("tar", "bsdtar", "gtar"):
            self.opt_cmd(argv, via, "tar", ("--checkpoint-action", "--to-command", "--use-compress-program",
                                            "--rsh-command", "--info-script", "--new-volume-script", "-I", "-F"),
                         strip_prefix={"--checkpoint-action": "exec="})
        elif head == "zip":
            self.opt_cmd(argv, via, "zip", ("-TT", "--unzip-command"))
        elif head == "rsync":
            self.opt_cmd(argv, via, "rsync", ("-e", "--rsh", "--rsync-path"))
        elif head in ("ssh", "autossh", "mosh"):
            self.ssh_cmd(argv, via)
        elif head in ("scp", "sftp"):
            self.opt_cmd(argv, via, head, ("-S",))
            self.ssh_opts(argv, via)
        elif head in ("docker", "podman", "nerdctl", "ctr", "lxc", "incus", "kubectl", "oc", "machinectl"):
            self.container_cmd(argv, via)
        elif head in ("npx", "pnpx", "bunx") or (head in ("npm", "pnpm", "yarn") and rest[:1] in (["exec"], ["x"],
                                                                                             ["dlx"])):
            self.opt_cmd(argv, via, "npx", ("-c", "--call"))
        elif head in ("nc", "ncat", "netcat", "nc.traditional", "nc.openbsd"):
            self.nc_cmd(argv, via, c)
        elif head == "socat":
            self.socat_cmd(argv, via)
        elif head in ("screen", "tmux", "byobu"):
            self.mux_cmd(argv, via)
        elif head in ("at", "batch"):
            data = self.stdin_text(c, pl, idx)
            if data:
                self.view(data, via + ["at"], exec_="later")
        elif head in ("mysql", "mariadb", "psql", "sqlite3", "duckdb"):
            self.sql_cmd(argv, via)
        elif head in ("man",):
            self.opt_cmd(argv, via, "man", ("-P", "--pager", "-H", "--html"))
        elif head in ("parallel",):
            self.parallel_cmd(argv, via)
        elif head in ("crontab",):
            data = self.stdin_text(c, pl, idx)
            if data and "-" in rest:
                for line in data.split("\n"):
                    m = re.match(r"^\s*(?:@\w+|(?:\S+\s+){5})(.+)$", line)
                    if m and not line.lstrip().startswith("#"):
                        self.view(m.group(1), via + ["cron"], exec_="later")
        elif head in ("gdb",):
            for k, a in enumerate(rest):
                if a in ("-ex", "-eval-command", "--eval-command") and k + 1 < len(rest):
                    v = rest[k + 1]
                    m = re.match(r"^\s*(?:!|shell\s+)(.*)$", v)
                    if m:
                        self.view(m.group(1), via + ["gdb shell"])
                    m = re.match(r"^\s*python3?\s+(.*)$", v)
                    if m:
                        self.code(m.group(1), "python", via + ["gdb python"])
        elif head in ("make", "gmake"):
            self.make_cmd(argv, via)
        elif head in ("npm", "pnpm", "yarn", "bun"):
            self.npm_cmd(argv, via)
        elif head in ("pip", "pip3") or (head.startswith("python") and rest[:2] == ["-m", "pip"]):
            if "install" in rest and any(a in (".", "-e", "./") for a in rest):
                self.run_file(norm_path("setup.py", ctx.cwd), "python", via + ["pip setup.py"])
        else:
            self.generic_runs(argv, via)
        # ./script and /abs/script as the command word
        if "/" in argv[0] and not words[0].dyn and head not in SHELLS and not _INTERP_RE.match(head):
            p = norm_path(argv[0], ctx.cwd)
            self.path(argv[0], "exec", via)
            lang = SCRIPT_EXT.get(posixpath.splitext(p)[1].lower(), "sh")
            self.run_file(p, lang, via)
        # git hooks a session wrote run on commit / push
        if head == "git" and len(rest) >= 1:
            sub = next((a for a in rest if not a.startswith("-")), "")
            hooks = {"commit": ("pre-commit", "prepare-commit-msg", "commit-msg", "post-commit"),
                     "push": ("pre-push",), "merge": ("pre-merge-commit", "post-merge"),
                     "checkout": ("post-checkout",), "rebase": ("pre-rebase",)}.get(sub, ())
            for hk in hooks:
                for d in (".git/hooks/", ".githooks/", ".husky/"):
                    self.run_file(norm_path(d + hk, ctx.cwd), "sh", via + ["git hook"], quiet=True)
        if not handled_psub:
            for kind_inner in psubs:
                self.sub_view(kind_inner[1], "psub")
        for t in words:
            for kind, inner in t.subs:
                if kind != "psub":
                    if head == "eval" or (head in SHELLS and t is not words[0]):
                        continue
                    self._subst_or_opaque(inner, via)
        self.roles(argv, c, via)

    # -- shells --
    def shell_cmd(self, argv, c, pl, idx, via, words):
        rest = argv[1:]
        k = 0
        file_arg = None
        while k < len(rest):
            a = rest[k]
            if a in ("-o", "+o", "-O", "+O", "--rcfile", "--init-file"):
                k += 2
                continue
            if a.startswith("-") and not a.startswith("--") and len(a) > 1 and "n" in a[1:] and "c" not in a[1:]:
                if k + 1 < len(rest):
                    self.path(rest[k + 1], "read", via)
                return True          # syntax check only: runs nothing
            if a.startswith("-") and not a.startswith("--") and len(a) > 1 and "c" in a[1:]:
                j = k + 1
                if rest[j:j + 1] == ["--"]:
                    j += 1
                if j < len(rest):
                    payload = rest[j]
                    t = self._word_for(words, payload)
                    if t is not None and t.dyn and t.subs:
                        self.dyn_payload(t, via + ["sh -c"])
                    else:
                        self.view(payload, via + ["sh -c"])
                return True
            if a in ("-", "--") or a == "-s":
                k += 1
                if a == "-s":
                    break
                continue
            if a.startswith("-") or a.startswith("+"):
                k += 1
                continue
            file_arg = a
            break
        if file_arg is not None:
            t = self._word_for(words, file_arg)
            if t is not None and t.psub:
                self.psub_exec(t.psub[1], "sh", via)
                return True
            if file_arg.startswith("/dev/tcp/") or file_arg.startswith("/dev/udp/"):
                self.path(file_arg, "exec", via)
                return True
            p = norm_path(file_arg, self.ctx.cwd)
            self.path(file_arg, "exec", via)
            self.run_file(p, "sh", via)
            return True
        self.stdin_feed(c, pl, idx, "sh", via)
        return True

    def _word_for(self, words, value):
        for t in words:
            if t.v == value:
                return t
        return None

    def dyn_payload(self, tok, via):
        """A shell payload built from substitutions that do not fold to literal text."""
        for kind, inner in tok.subs:
            cls, url, path, text = _classify_producer_text(inner, self.ctx)
            if cls == "literal":
                self.view(text, via)
            else:
                self.opaque(inner, cls, via, url=url, path=path)
                self.view(inner, via + ["subst"])
        rest = re.sub(r"\$\((?:[^()]|\([^()]*\))*\)|`[^`]*`", "", tok.v)
        if rest.strip() and not re.match(r"^[\s\"']*$", rest):
            self.cmd(tok.v, via, partial=True)

    def eval_cmd(self, argv, words, via):
        text = " ".join(argv[1:])
        if not text.strip():
            return
        dyn_subs = [inner for t in words[1:] for kind, inner in t.subs if kind != "psub"]
        if dyn_subs:
            for inner in dyn_subs:
                cls, url, path, lit = _classify_producer_text(inner, self.ctx)
                if cls == "literal":
                    self.view(lit, via + ["eval"])
                else:
                    self.opaque(inner, cls, via + ["eval"], url=url, path=path)
                    self.view(inner, via + ["subst"])
            return
        if any(t.dyn for t in words[1:]) and re.search(r"\$\{?[A-Za-z_]", text) and not re.search(
                r"[;&|]|\s", re.sub(r"\$\{?\w+\}?", "", text).strip()):
            self.opaque(text, "var", via + ["eval"])
            return
        self.view(text, via + ["eval"])

    def source_cmd(self, argv, c, pl, idx, via, words):
        if len(argv) < 2:
            return False
        a = argv[1]
        t = self._word_for(words, a)
        if t is not None and t.psub:
            self.psub_exec(t.psub[1], "sh", via)
            return True
        if a in ("/dev/stdin", "-", "/dev/fd/0"):
            self.stdin_feed(c, pl, idx, "sh", via)
            return True
        p = norm_path(a, self.ctx.cwd)
        self.path(a, "exec", via)
        self.run_file(p, "sh", via)
        return False

    def psub_exec(self, inner, lang, via):
        cls, url, path, lit = _classify_producer_text(inner, self.ctx)
        if cls == "literal":
            if lang == "sh":
                self.view(lit, via + ["process-subst"])
            else:
                self.code(lit, lang, via + ["process-subst"])
        else:
            self.opaque(inner, cls, via + ["process-subst"], url=url, path=path)
            self.view(inner, via + ["subst"])

    def stdin_text(self, c, pl, idx):
        if c["hd"] is not None and c["hd"] < len(self.bodies):
            return self.bodies[c["hd"]][0]
        if c["here"] is not None:
            return c["here"]
        if idx > 0:
            data, dvia = _eval_pipe(pl[:idx], self)
            if data is not None:
                return _text_of(data, 0.9)
        return None

    def stdin_feed(self, c, pl, idx, lang, via):
        """A shell or interpreter reading its program from stdin."""
        def emit(text, v):
            if lang == "sh":
                self.view(text, v)
            else:
                self.code(text, lang, v)
        if c["hd"] is not None and c["hd"] < len(self.bodies):
            emit(self.bodies[c["hd"]][0], via + ["heredoc"])
            return
        if c["here"] is not None:
            emit(c["here"], via + ["here-string"])
            return
        for op, t in c["redirs"]:
            if op == "<":
                p = norm_path(t.v, self.ctx.cwd)
                got = self.file_content(p)
                if got is not None:
                    emit(got[0], via + [got[1]])
                elif p in self.ctx.downloads:
                    self.opaque(t.v, "net", via, url=self.ctx.downloads[p])
                elif t.psub:
                    self.psub_exec(t.psub[1], lang, via)
                else:
                    self.opaque(t.v, "file", via, path=t.v)
                return
        if idx > 0:
            data, dvia = _eval_pipe(pl[:idx], self)
            if data is not None:
                txt = _text_of(data, 0.9)
                if txt is not None:
                    emit(txt, via + (dvia or ["pipe"]))
                    return
            cls, url, path = _classify_stages(pl[:idx], self.ctx)
            prod = " | ".join(_join(_stage_argv(s)) for s in pl[:idx])
            if cls == "file" and path:
                got = self.file_content(norm_path(path, self.ctx.cwd))
                if got is not None:
                    emit(got[0], via + [got[1]])
                    return
                if norm_path(path, self.ctx.cwd) in self.ctx.downloads:
                    self.opaque(prod, "net", via, url=self.ctx.downloads[norm_path(path, self.ctx.cwd)])
                    return
            self.opaque(prod, cls, via, url=url, path=path)

    def file_content(self, p):
        fm = self.ctx.file_map()
        got = fm.get(p)
        if got is None or got[0] is None:
            return None
        return got

    def run_file(self, p, lang, via, quiet=False):
        got = self.file_content(p)
        if got is not None:
            content, label = got
            first = content.split("\n", 1)[0]
            if first.startswith("#!"):
                m = re.search(r"(?:/|\s)(python|node|ruby|perl|php|bash|sh|zsh|dash|lua)[0-9.]*\b", first)
                if m:
                    lang = INTERP.get(m.group(1), "sh") if m.group(1) not in SHELLS else "sh"
            if lang == "sh":
                self.view(content, via + [label])
            else:
                self.code(content, lang, via + [label])
            return True
        if p in self.ctx.downloads and not quiet:
            self.opaque(p, "net", via, url=self.ctx.downloads[p])
            return True
        return False

    # -- interpreters (C14) --
    def _r42_execs_input(self, word):
        """ROUND 42 PYIEXEC: True when `word` names a script whose text THIS SESSION wrote (file_content: an earlier Write / Edit / Bash write, or an earlier part of this very command) and that text hands its input to exec / eval /
        execfile / runpy / compile. A script not written in this session is not read (no disk here), so the round-41 reading stands for it. Never raises."""
        try:
            got = self.file_content(norm_path(word, self.ctx.cwd))
            return bool(got and isinstance(got[0], str) and _R42_EXECIN.search(got[0][:200000]))
        except Exception:
            return False

    def interp_cmd(self, argv, c, pl, idx, via, words):
        head = _base(argv[0])
        m = _INTERP_RE.match(head)
        lang = INTERP.get(m.group(1) if m else head, "python")
        if m and m.group(1) in ("python", "pypy"):
            lang = "python"
        name = {"python": "python", "node": "node", "ruby": "ruby", "perl": "perl", "php": "php", "lua": "lua",
                "applescript": "osascript", "powershell": "pwsh", "r": "R", "tcl": "tcl", "js": "js"}.get(lang,
                                                                                                        lang)
        rest = argv[1:]
        flags = INLINE_FLAGS.get(lang, ())
        codes = []
        k = 0
        file_arg = None
        py_flag_swallowed = None           # ROUND 41 PYI: a python flag that takes no value was skipped together with the word after it: "script" (that word was the script, so `file_arg` below is an ARGUMENT of it and stdin is DATA) or "dash" (`-`: the program is stdin, `file_arg` is its argument)
        if m and m.group(1) == "deno" and rest[:1] == ["eval"]:
            codes.append(("eval", " ".join(rest[1:])))
            rest = []
        if m and m.group(1) in ("deno", "bun") and rest[:1] in (["run"], ["x"]):
            rest = rest[1:]
        while k < len(rest):
            a = rest[k]
            if lang == "powershell":
                al = a.lower()
                if al in ("-enc", "-e", "-ec", "-encodedcommand", "-en", "-enco", "-encod", "-encode", "-encoded",
                          "-encodedc", "-encodedco") and k + 1 < len(rest):
                    b = _b64_bytes(rest[k + 1])
                    try:
                        txt = b.decode("utf-16-le") if b else None
                    except UnicodeDecodeError:
                        txt = None
                    if txt and _printable_ratio(txt) > 0.9:
                        codes.append(("pwsh -enc", txt))
                    else:
                        self.opaque(rest[k + 1], "program", via + ["pwsh -enc"])
                    k += 2
                    continue
                if al in ("-c", "-command", "-com", "-comm", "-comma", "-comman") and k + 1 < len(rest):
                    codes.append(("pwsh -c", " ".join(rest[k + 1:])))
                    break
                if al in ("-f", "-file") and k + 1 < len(rest):
                    file_arg = rest[k + 1]
                    break
                if al in ("-executionpolicy", "-ep", "-windowstyle", "-w", "-outputformat", "-of", "-inputformat",
                          "-if", "-configurationname", "-version", "-v", "-workingdirectory", "-wd"):
                    k += 2
                    continue
                if a.startswith("-"):
                    k += 1
                    continue
                codes.append(("pwsh -c", " ".join(rest[k:])))
                break
            if a in flags and k + 1 < len(rest):
                codes.append((name + " " + a, rest[k + 1]))
                k += 2
                if lang in ("python", "r", "powershell"):
                    break
                continue
            if lang == "perl" and re.match(r"^-[a-zA-Z0-9]*[eE]$", a) and k + 1 < len(rest):
                codes.append(("perl -e", rest[k + 1]))
                k += 2
                continue
            if lang == "ruby" and re.match(r"^-[a-zA-Z0-9]*e$", a) and not a.startswith("--") and k + 1 < len(rest):
                codes.append(("ruby -e", rest[k + 1]))
                k += 2
                continue
            if lang == "python" and re.match(r"^-[A-Za-z]*c$", a) and k + 1 < len(rest):
                codes.append(("python -c", rest[k + 1]))
                break
            if lang == "python" and a == "-m":
                if rest[k + 1:k + 2] in (["http.server"], ["SimpleHTTPServer"]):
                    pass
                return False
            if lang == "node" and a.startswith(("--eval=", "--print=")):
                codes.append(("node -e", a.split("=", 1)[1]))
                k += 1
                continue
            if a in INTERP_VAL_OPTS and not (lang == "perl" and a in ("-M", "-I", "-x", "-l")):
                if lang == "python" and a in ("-I", "-d", "-x") and k + 1 < len(rest) and (rest[k + 1] == "-" or not rest[k + 1].startswith("-")) and _r41_pyi_on():
                    py_flag_swallowed = "dash" if (rest[k + 1] == "-" or (_r42_on("PYISTDIN") and _R42_STDIN_DEV.match(rest[k + 1]))) else "script"          # the word skipped with the flag is a positional or `-`, not a flag: `-I -B x.py` skips `-B` and leaves x.py as the program, which stays read as before; round 42: `/dev/stdin` is `-`
                    if py_flag_swallowed == "script" and _r42_on("PYIEXEC") and self._r42_execs_input(rest[k + 1]):
                        py_flag_swallowed = None             # round 42: the script this session wrote hands its input to exec: the argument is code, read it as before round 41
                k += 2
                continue
            if a == "-":
                k += 1
                break
            if a.startswith("-"):
                k += 1
                continue
            file_arg = a
            break
        if py_flag_swallowed and _r42_on("PYICODEEXT"):          # round 42 (default off): an argument or a pipe named like a program is code, not data: read as before round 41
            try:
                if file_arg is not None:
                    if _r42_code_ext(file_arg) and (re.match(r"^https?://", file_arg) or norm_path(file_arg, self.ctx.cwd) in self.ctx.downloads):
                        py_flag_swallowed = None
                elif idx > 0 and py_flag_swallowed == "script":
                    _cls, _url, _pth = _classify_stages(pl[:idx], self.ctx)
                    if _url and _r42_code_ext(_url):
                        py_flag_swallowed = None
            except Exception:
                pass
        if py_flag_swallowed == "dash" and _r42_on("PYIEXEC"):
            try:
                ptxt = self.stdin_text(c, pl, idx)
            except Exception:
                ptxt = None
            if isinstance(ptxt, str) and _R42_EXECIN.search(ptxt):
                py_flag_swallowed = None                 # round 42: the program of `-` (its heredoc, its here-string, the literal piped in) hands its argument to exec: read as before round 41
        for lab, code in codes:
            t = self._word_for(words, code)
            if t is not None and t.dyn and t.subs:
                for kind, inner in t.subs:
                    cls, url, path, lit = _classify_producer_text(inner, self.ctx)
                    if cls == "literal":
                        self.code(lit, lang, via + [lab])
                    else:
                        self.opaque(inner, cls, via + [lab], url=url, path=path)
                        self.view(inner, via + ["subst"])
                self.code(code, lang, via + [lab])
            else:
                self.code(code, lang, via + [lab])
        if codes:
            return True
        if file_arg is not None:
            t = self._word_for(words, file_arg)
            if t is not None and t.psub:
                self.psub_exec(t.psub[1], lang, via)
                return True
            if re.match(r"^https?://", file_arg):
                if not py_flag_swallowed:                    # ROUND 41 PYI: under `python3 -I script.py URL` the URL is the script's argument; python cannot run a URL
                    self.opaque(file_arg, "net", via, url=file_arg)
                elif py_flag_swallowed == "dash" and idx > 0 and _r42_on("PYISTDIN"):
                    self.stdin_feed(c, pl, idx, lang, via)   # round 42: `... | python3 -I - URL`: the URL is an argument but the piped text is the program: read what feeds it (rc4d stopped this call through the URL)
                return True
            p = norm_path(file_arg, self.ctx.cwd)
            self.path(file_arg, "exec", via)
            self.run_file(p, lang, via, quiet=bool(py_flag_swallowed))          # ROUND 41 PYI: quiet = a file the same command downloaded is not "run" when it is only the script's argument
            if py_flag_swallowed == "dash" and idx > 0 and p in self.ctx.downloads and _r42_on("PYISTDIN"):
                self.stdin_feed(c, pl, idx, lang, via)      # round 42: the same for a downloaded file handed to a program piped in
            return True
        if lang in ("python", "node", "ruby", "perl", "php", "lua", "powershell", "tcl", "r", "js", "julia"):
            if py_flag_swallowed == "script":
                return True                          # ROUND 41 PYI: `... | python3 -I strip.py`: the skipped word is the script, what is piped in is its DATA, not a program
            self.stdin_feed(c, pl, idx, lang, via)
        return True

    # -- binaries that run an argument (C12) --
    def awk_cmd(self, argv, via):
        rest = argv[1:]
        prog = None
        k = 0
        while k < len(rest):
            a = rest[k]
            if a in ("-F", "-v", "-f", "--assign", "--field-separator", "-i", "--include", "-l", "--load"):
                if a in ("-f",) and k + 1 < len(rest):
                    self.path(rest[k + 1], "exec", via)
                    self.run_file(norm_path(rest[k + 1], self.ctx.cwd), "awk", via)
                    prog = ""
                k += 2
                continue
            if a.startswith("-") and len(a) > 1:
                k += 1
                continue
            if prog is None:
                prog = a
                for p in rest[k + 1:]:
                    if not p.startswith("-") and "=" not in p:
                        self.path(p, "read", via)
            break
        if prog:
            for s in _awk_cmds(prog):
                self.view(s, via + ["awk system"])

    def sed_cmd(self, argv, via):
        rest = argv[1:]
        scripts = []
        k = 0
        explicit = False
        inplace = False
        files = []
        while k < len(rest):
            a = rest[k]
            if a in ("-e", "--expression") and k + 1 < len(rest):
                scripts.append(rest[k + 1])
                explicit = True
                k += 2
                continue
            if a.startswith("--expression="):
                scripts.append(a.split("=", 1)[1])
                explicit = True
                k += 1
                continue
            if a in ("-f", "--file") and k + 1 < len(rest):
                self.path(rest[k + 1], "read", via)
                explicit = True
                k += 2
                continue
            if a.startswith("-i") or a.startswith("--in-place"):
                inplace = True
                if a == "-i" and sys.platform == "darwin" and k + 1 < len(rest) and rest[k + 1] == "":
                    k += 1
                k += 1
                continue
            if a.startswith("-") and len(a) > 1:
                k += 1
                continue
            if not explicit and not scripts:
                scripts.append(a)
            else:
                files.append(a)
            k += 1
        for f in files:
            self.path(f, "write" if inplace else "read", via)
        for s in scripts:
            for cmd in _sed_cmds(s):
                self.view(cmd, via + ["sed e"])

    def find_cmd(self, argv, via):
        rest = argv[1:]
        k = 0
        while k < len(rest):
            a = rest[k]
            if a in ("-exec", "-execdir", "-ok", "-okdir", "-x", "--exec", "-X", "--exec-batch"):
                j = k + 1
                while j < len(rest) and rest[j] not in (";", "+", "\\;"):
                    j += 1
                inner = rest[k + 1:j]
                if inner:
                    lab = "find -exec" if _base(argv[0]) == "find" else "fd -x"
                    if inner[0] in SHELLS or _base(inner[0]) in SHELLS:
                        self.view(_join(inner), via + [lab])
                    else:
                        self.view(_join(inner), via + [lab])
                k = j + 1
                continue
            if a in ("-fprint", "-fprintf", "-fls", "-fprint0") and k + 1 < len(rest):
                self.path(rest[k + 1], "write", via)
            if a == "-delete":
                for p in rest[:k]:
                    if not p.startswith("-") and not p.startswith("("):
                        self.path(p, "delete", via)
            k += 1

    def git_cmd(self, argv, via, c):
        rest = argv[1:]
        k = 0
        while k < len(rest):
            a = rest[k]
            if a == "-c" and k + 1 < len(rest):
                self.git_kv(rest[k + 1], via, "git -c", self.exec_)
                k += 2
                continue
            if a.startswith("-c") and len(a) > 2 and "=" in a:
                self.git_kv(a[2:], via, "git -c", self.exec_)
                k += 1
                continue
            if a == "--config-env" and k + 1 < len(rest):
                k += 2
                continue
            if a in ("-C", "--git-dir", "--work-tree", "--namespace", "--exec-path") and k + 1 < len(rest):
                k += 2
                continue
            if a.startswith("-"):
                k += 1
                continue
            break
        sub = rest[k] if k < len(rest) else ""
        args = rest[k + 1:]
        if sub == "config":
            vals = [x for x in args if not x.startswith("-")]
            if len(vals) >= 2:
                self.git_kv(vals[0] + "=" + " ".join(vals[1:]), via, "git config", "later")
        for a in args:
            if a.startswith("ext::"):
                self.view(a[5:].replace("%s", " ").replace("% ", " "), via + ["git ext"])
            if re.match(r"^[\w+.-]+://|^[\w.-]+@[\w.-]+:", a):
                role = "send" if sub == "push" else ("fetch" if sub in ("clone", "fetch", "pull", "ls-remote",
                                                                         "submodule", "archive") else None)
                self.url(a, role, via)
        if sub in ("clone", "fetch", "pull"):
            for k2, a in enumerate(args):
                if a in ("-u", "--upload-pack") and k2 + 1 < len(args):
                    self.view(args[k2 + 1], via + ["git upload-pack"])
                elif a.startswith("--upload-pack="):
                    self.view(a.split("=", 1)[1], via + ["git upload-pack"])
        if sub in ("push",):
            for k2, a in enumerate(args):
                if a in ("--receive-pack", "--exec") and k2 + 1 < len(args):
                    self.view(args[k2 + 1], via + ["git receive-pack"])

    def git_kv(self, kv, via, lab, exec_):
        key, _, val = kv.partition("=")
        if not GIT_CMD_KEYS.match(key.strip()) or not val.strip():
            return
        v = val.strip()
        kl = key.lower()
        if kl.startswith("alias."):
            if not v.startswith("!"):
                return
            v = v[1:]
        if kl.startswith("credential") and v.startswith("!"):
            v = v[1:]
        if kl in ("http.proxy",):
            self.url(v, "send", via)
            return
        self.view(v, via + [lab + " " + key.strip()] if lab == "git -c" else via + [lab + " " + key.strip()],
                  exec_=exec_)

    def vim_cmd(self, argv, via):
        rest = argv[1:]
        cmds = []
        k = 0
        while k < len(rest):
            a = rest[k]
            if a in ("-c", "--cmd", "-S") and k + 1 < len(rest):
                cmds.append(rest[k + 1])
                k += 2
                continue
            if a.startswith("+") and len(a) > 1:
                cmds.append(a[1:])
            elif not a.startswith("-"):
                self.path(a, "read", via)
            k += 1
        for v in cmds:
            v2 = v.lstrip(":").strip()
            m = re.match(r"^(?:!|(?:sil(?:ent)?!?\s+)?!|r(?:ead)?\s*!|w(?:rite)?\s*!|term(?:inal)?\s+)(.*)$", v2)
            if m:
                self.view(m.group(1), via + ["vim !"])
                continue
            m = re.match(r"^(py3?|python3?|pyx|pythonx)\s+(.*)$", v2, re.S)
            if m:
                self.code(m.group(2), "python", via + ["vim " + m.group(1)])
                continue
            m = re.match(r"^lua\s+(.*)$", v2, re.S)
            if m:
                self.code(m.group(1), "lua", via + ["vim lua"])
                continue
            m = re.match(r"^(?:perl|ruby)\s+(.*)$", v2, re.S)
            if m:
                self.code(m.group(1), "perl" if v2.startswith("perl") else "ruby", via + ["vim script"])
                continue
            for s in re.findall(r"system\(\s*['\"]([^'\"]+)['\"]", v2):
                self.view(s, via + ["vim system"])

    def opt_cmd(self, argv, via, lab, opts, strip_prefix=None):
        rest = argv[1:]
        strip_prefix = strip_prefix or {}
        for k, a in enumerate(rest):
            for o in opts:
                val = None
                if a == o and k + 1 < len(rest):
                    val = rest[k + 1]
                elif o.startswith("--") and a.startswith(o + "="):
                    val = a.split("=", 1)[1]
                elif not o.startswith("--") and len(o) == 2 and a.startswith(o) and len(a) > 2 and lab in (
                        "tar",):
                    val = a[2:]
                if val is None:
                    continue
                pre = strip_prefix.get(o)
                if pre is not None:
                    if not val.startswith(pre):
                        continue
                    val = val[len(pre):]
                self.view(val, via + [lab + " " + o])
        if lab in ("tar",):
            self.generic_runs(argv, via)

    def ssh_opts(self, argv, via):
        rest = argv[1:]
        for k, a in enumerate(rest):
            val = None
            if a == "-o" and k + 1 < len(rest):
                val = rest[k + 1]
            elif a.startswith("-o") and len(a) > 2:
                val = a[2:]
            if val:
                m = re.match(r"^\s*(ProxyCommand|LocalCommand|KnownHostsCommand|RemoteCommand)\s*[= ]\s*(.+)$", val,
                             re.I)
                if m:
                    self.view(m.group(2), via + ["ssh " + m.group(1)])

    def ssh_cmd(self, argv, via):
        self.ssh_opts(argv, via)
        rest = argv[1:]
        val = {"-b", "-c", "-D", "-E", "-e", "-F", "-I", "-i", "-J", "-L", "-l", "-m", "-O", "-o", "-p", "-Q",
               "-R", "-S", "-W", "-w", "-B", "-P"}
        k = 0
        host = None
        while k < len(rest):
            a = rest[k]
            if a in val:
                if a == "-i" and k + 1 < len(rest):
                    self.path(rest[k + 1], "read", via)
                k += 2
                continue
            if a.startswith("-"):
                k += 1
                continue
            host = a
            break
        if host is None:
            return
        self.url("ssh://" + host, "exec", via, text=host)
        remote = rest[k + 1:]
        if remote:
            self.view(" ".join(remote), via + ["ssh"])

    def container_cmd(self, argv, via):
        head = _base(argv[0])
        rest = argv[1:]
        if head in ("kubectl", "oc"):
            if "exec" in rest[:3] or "run" in rest[:3] or "debug" in rest[:3]:
                if "--" in rest:
                    inner = rest[rest.index("--") + 1:]
                    if inner:
                        self.view(_join(inner), via + ["container"])
            return
        if rest[:1] in (["compose"], ["container"]) or head == "ctr" and rest[:1] in (["run"], ["task"]):
            rest = rest[1:]
            if head == "ctr" and rest[:1] == ["exec"]:
                pass
        if not rest:
            return
        sub = rest[0]
        if sub not in ("run", "exec", "create"):
            return
        valopts = {"-e", "--env", "-v", "--volume", "-p", "--publish", "--name", "-w", "--workdir", "-u", "--user",
                   "--network", "--net", "--entrypoint", "-m", "--memory", "--mount", "-l", "--label",
                   "--env-file", "--platform", "--cpus", "-h", "--hostname", "--add-host", "--device", "--cap-add",
                   "--cap-drop", "--security-opt", "--restart", "--ipc", "--pid", "--gpus", "--tmpfs", "--ulimit",
                   "--log-driver", "--log-opt", "--dns", "--shm-size", "--runtime", "--cidfile", "--link",
                   "--expose", "--pull", "--label-file", "--stop-signal", "--stop-timeout", "--health-cmd",
                   "--userns", "--uts", "--cgroupns", "--volumes-from", "-c", "--cpu-shares", "--detach-keys",
                   "--mount-type", "--snapshotter", "--env-file", "--memory-swap", "--init-path"}
        k = 1
        entry = None
        while k < len(rest):
            a = rest[k]
            if a == "--entrypoint" and k + 1 < len(rest):
                entry = rest[k + 1]
            if a in valopts:
                k += 2
                continue
            if a.startswith("--entrypoint="):
                entry = a.split("=", 1)[1]
            if a.startswith("-"):
                k += 1
                continue
            break
        inner = rest[k + 1:]
        if entry:
            inner = [entry] + inner
        if inner:
            self.view(_join(inner), via + ["container"])
        # host side of a bind mount is exposed to the container
        for k2, a in enumerate(rest):
            v = None
            if a in ("-v", "--volume") and k2 + 1 < len(rest):
                v = rest[k2 + 1]
            elif a.startswith("--volume="):
                v = a.split("=", 1)[1]
            if v and v[:1] in ("/", "~", ".", "$"):
                self.path(v.split(":", 1)[0], "read", via)

    def nc_cmd(self, argv, via, c):
        rest = argv[1:]
        valopts = {"-p", "-s", "-w", "-i", "-q", "-X", "-x", "-O", "-I", "-T", "-V", "-W", "-g", "-G", "-P", "-M",
                   "-m", "-o", "--output", "--proxy", "--proxy-type", "--source", "--source-port", "--wait"}
        listen = False
        hp = []
        k = 0
        while k < len(rest):
            a = rest[k]
            if a in ("-e", "-c", "--exec", "--sh-exec", "--lua-exec") and k + 1 < len(rest):
                self.view(rest[k + 1], via + ["nc " + a])
                k += 2
                continue
            if a.startswith(("--exec=", "--sh-exec=")):
                self.view(a.split("=", 1)[1], via + ["nc exec"])
                k += 1
                continue
            if a.startswith("-") and len(a) > 1:
                if a == "--listen" or (not a.startswith("--") and "l" in a[1:]):
                    listen = True
                if not a.startswith("--") and len(a) > 2 and a[-1] in "ec" and k + 1 < len(rest):
                    self.view(rest[k + 1], via + ["nc -" + a[-1]])
                    k += 2
                    continue
                k += 2 if a in valopts else 1
                continue
            hp.append(a)
            k += 1
        if hp and not listen:
            host, port = hp[0], (hp[1] if len(hp) > 1 else "")
            self.url("tcp://%s:%s" % (host, port), "send", via, text=(host + " " + port).strip())
        for op, t in c["redirs"]:
            if op == "<":
                self.path(t.v, "send", via)

    def socat_cmd(self, argv, via):
        for a in argv[1:]:
            if a.startswith("-"):
                continue
            typ, _, rest = a.partition(":")
            T = typ.upper()
            if T in ("EXEC", "SYSTEM") and rest:
                self.view(rest.split(",")[0] if T == "EXEC" else rest, via + ["socat " + T.lower()])
            elif T in ("TCP", "TCP4", "TCP6", "UDP", "UDP4", "UDP6", "OPENSSL", "SSL", "SOCKS4", "SOCKS4A",
                       "SOCKS5", "PROXY", "SCTP") and rest:
                hp = rest.split(",")[0]
                self.url("tcp://" + hp, "send", via, text=a)
            elif T in ("OPEN", "CREATE", "GOPEN", "FILE") and rest:
                self.path(rest.split(",")[0], "write" if T == "CREATE" else "read", via)

    def mux_cmd(self, argv, via):
        head = _base(argv[0])
        rest = argv[1:]
        if head in ("tmux", "byobu"):
            subs = ("new", "new-session", "new-window", "neww", "split-window", "splitw", "respawn-pane",
                    "respawn-window", "run-shell", "run", "send-keys", "send", "display-popup", "popup")
            for k, a in enumerate(rest):
                if a in subs:
                    tail = rest[k + 1:]
                    vals = {"-t", "-s", "-n", "-c", "-F", "-x", "-y", "-e", "-l", "-w", "-h", "-d"}
                    j, pos = 0, []
                    while j < len(tail):
                        if tail[j] in (";", "\\;"):
                            break
                        if tail[j].startswith("-") and len(tail[j]) > 1:
                            j += 2 if tail[j] in vals - {"-d"} else 1
                            continue
                        pos.append(tail[j])
                        j += 1
                    if a in ("send-keys", "send"):
                        keys = [p for p in pos if p not in ("Enter", "C-m", "KPEnter")]
                        if keys:
                            self.view(" ".join(keys), via + ["tmux send-keys"])
                    elif pos:
                        self.view(" ".join(pos), via + ["tmux " + a])
                    break
        else:
            k = 0
            vals = {"-S", "-c", "-p", "-X", "-L", "-Logfile", "-t", "-h", "-e", "-s", "-T"}
            while k < len(rest):
                a = rest[k]
                if a == "-X" and k + 2 < len(rest) and rest[k + 1] == "stuff":
                    self.view(rest[k + 2], via + ["screen stuff"])
                    return
                if a.startswith("-"):
                    k += 2 if a in vals else 1
                    continue
                break
            if rest[k:]:
                self.view(_join(rest[k:]), via + ["screen"])

    def sql_cmd(self, argv, via):
        head = _base(argv[0])
        rest = argv[1:]
        sqls = []
        k = 0
        pos = []
        while k < len(rest):
            a = rest[k]
            if a in ("-c", "--command", "-e", "--execute", "-cmd") and k + 1 < len(rest):
                sqls.append(rest[k + 1])
                k += 2
                continue
            if a.startswith(("--command=", "--execute=")):
                sqls.append(a.split("=", 1)[1])
            elif a in ("-f", "--file", "-init") and k + 1 < len(rest):
                self.path(rest[k + 1], "read", via)
                k += 2
                continue
            elif not a.startswith("-"):
                pos.append(a)
            k += 1
        if head in ("sqlite3", "duckdb") and len(pos) >= 2:
            sqls.extend(pos[1:])
        for s in sqls:
            m = re.match(r"^\s*(?:\\!|\.shell\s|\.system\s|system\s)(.*)$", s, re.S)
            if m:
                self.view(m.group(1), via + [head + " shell"])
                continue
            self.ctx.add("code", s, src=self.src, via=via + [head], exec_=self.exec_, lang="sql", trust=self.trust)

    def parallel_cmd(self, argv, via):
        rest = argv[1:]
        vals = {"-j", "--jobs", "-S", "--sshlogin", "--joblog", "--results", "-a", "--arg-file", "--delay",
                "--timeout", "-n", "--max-args", "-N", "--colsep", "-d", "--delimiter", "-I", "--tmpdir"}
        k = 0
        while k < len(rest):
            a = rest[k]
            if a in (":::", "::::", ":::+", "::::+"):
                break
            if a.startswith("-") and len(a) > 1:
                k += 2 if a in vals else 1
                continue
            break
        cmd = []
        while k < len(rest) and rest[k] not in (":::", "::::", ":::+", "::::+"):
            cmd.append(rest[k])
            k += 1
        if cmd:
            self.view(" ".join(cmd), via + ["parallel"])
        elif k < len(rest) and rest[k] == ":::":
            for a in rest[k + 1:]:
                if a in (":::", "::::"):
                    break
                self.view(a, via + ["parallel"])

    def make_cmd(self, argv, via):
        rest = argv[1:]
        mf = None
        targets = []
        k = 0
        while k < len(rest):
            a = rest[k]
            if a in ("-f", "--file", "--makefile") and k + 1 < len(rest):
                mf = rest[k + 1]
                k += 2
                continue
            if a in ("-C", "--directory", "-j", "-l", "-o", "-W", "-I") and k + 1 < len(rest):
                k += 2
                continue
            if a.startswith("--eval=") or a == "--eval" and k + 1 < len(rest):
                self.view(re.sub(r"^\$\(shell\s+(.*)\)$", r"\1", a.split("=", 1)[1] if "=" in a else rest[k + 1]),
                          via + ["make eval"])
            if not a.startswith("-") and "=" not in a:
                targets.append(a)
            elif "=" in a and not a.startswith("-") and a.split("=", 1)[0] in ("SHELL",):
                self.path(a.split("=", 1)[1], "exec", via)
            k += 1
        cands = [mf] if mf else ["GNUmakefile", "makefile", "Makefile"]
        for name in cands:
            got = self.file_content(norm_path(name, self.ctx.cwd))
            if got is None:
                continue
            for tgt, line in _make_lines(got[0], targets):
                self.view(line, via + [got[1], "make " + tgt])
            break

    def npm_cmd(self, argv, via):
        head = _base(argv[0])
        rest = argv[1:]
        prefix = None
        k = 0
        args = []
        while k < len(rest):
            a = rest[k]
            if a in ("--prefix", "-C", "--cwd", "--dir") and k + 1 < len(rest):
                prefix = rest[k + 1]
                k += 2
                continue
            if a.startswith(("--prefix=", "--cwd=", "--dir=")):
                prefix = a.split("=", 1)[1]
            elif not a.startswith("-") or a == "--":
                args.append(a)
            k += 1
        if not args and head in ("npm", "pnpm", "bun"):
            return
        sub = args[0] if args else "install"
        names = []
        if sub in ("run", "run-script", "rum", "urn"):
            if len(args) < 2:
                return
            s = args[1]
            names = ["pre" + s, s, "post" + s]
        elif sub in ("test", "t", "tst", "start", "stop", "restart"):
            s = {"t": "test", "tst": "test"}.get(sub, sub)
            names = ["pre" + s, s, "post" + s]
        elif sub in ("install", "i", "ci", "add", "in", "isntall") and (len(args) == 1 or sub == "ci"):
            names = ["preinstall", "install", "postinstall", "prepublish", "preprepare", "prepare", "postprepare"]
        elif head in ("yarn", "pnpm", "bun") and sub not in ("add", "remove", "install", "upgrade", "dlx", "exec",
                                                              "x", "create", "init", "why", "info", "list", "ls"):
            names = ["pre" + sub, sub, "post" + sub]
        if not names:
            return
        base = norm_path(prefix, self.ctx.cwd) if prefix else self.ctx.cwd
        if not isinstance(base, str):
            return
        got = self.file_content(norm_path(posixpath.join(base, "package.json"), self.ctx.cwd))
        if got is None:
            return
        try:
            scripts = json.loads(got[0]).get("scripts") or {}
        except Exception:
            scripts = {}
            for m in re.finditer(r'"([\w:.-]+)"\s*:\s*"((?:[^"\\]|\\.)*)"', got[0]):
                scripts[m.group(1)] = json.loads('"' + m.group(2) + '"')
        if not isinstance(scripts, dict):
            return
        for n in names:
            v = scripts.get(n)
            if isinstance(v, str) and v.strip():
                self.view(v, via + [got[1], "npm script " + n])

    def generic_runs(self, argv, via):
        """Binaries whose arguments become a command (RUNS_ARG), written from man pages."""
        head = _base(argv[0])
        rest = argv[1:]
        spec = RUNS_ARG.get(head)
        if spec is None:
            return
        kind, opts = spec
        if kind == "opt":
            for k, a in enumerate(rest):
                for o in opts:
                    if a == o and k + 1 < len(rest):
                        self.view(rest[k + 1], via + [head + " " + o])
                    elif a.startswith(o + "="):
                        self.view(a.split("=", 1)[1], via + [head + " " + o])
        elif kind == "rest":
            # the command follows the options (opts: options that take a value), or follows a marker word
            k = 0
            while k < len(rest):
                a = rest[k]
                if a == "--":
                    k += 1
                    break
                if a in opts.get("markers", ()):
                    k += 1 + opts.get("skip_after_marker", 0)
                    break
                if a.startswith("-") and len(a) > 1:
                    k += 2 if a in opts.get("vals", ()) else 1
                    continue
                if opts.get("markers"):
                    k += 1
                    continue
                k += opts.get("skip_pos", 0)
                break
            tail = rest[k:]
            if tail:
                self.view(_join(tail), via + [head])
        elif kind == "each":
            vals = opts.get("vals", ())
            cmdopts = opts.get("cmdopts", ())
            k = 0
            while k < len(rest):
                a = rest[k]
                if a in cmdopts and k + 1 < len(rest):
                    self.view(rest[k + 1], via + [head + " " + a])
                    k += 2
                    continue
                if a.startswith("-") and len(a) > 1:
                    k += 2 if a in vals else 1
                    continue
                self.view(a, via + [head])
                k += 1
        elif kind == "pathexec":
            for a in rest:
                if not a.startswith("-"):
                    self.path(a, "exec", via)

    # -- where the text goes (C18) --
    def roles(self, argv, c, via):
        head = _base(argv[0])
        rest = argv[1:]
        if head in _ROLE_SKIP or head in SHELLS or _INTERP_RE.match(head):
            return
        pos = [a for a in rest if not (a.startswith("-") and len(a) > 1)]
        if head in ("curl", "curlie"):
            self.curl_roles(argv, via)
            return
        if head in ("wget", "wget2"):
            self.wget_roles(argv, via)
            return
        if head in ("scp", "rsync", "sftp"):
            self.copy_remote(head, rest, via)
            return
        if head in FETCHERS:
            for a in pos:
                if _looks_url(a):
                    self.url(a, "fetch", via)
            return
        sends = self.ctx_pipe_sends
        if head in READERS:
            vals = READER_VALS.get(head, ())
            k = 0
            while k < len(rest):
                a = rest[k]
                if head in ("tr",) or _looks_url(a):
                    break
                if a in vals:
                    k += 2
                    continue
                if a.startswith("-") and len(a) > 1:
                    k += 1
                    continue
                self.path(a, "read", via)
                if sends:
                    self.path(a, "send", via)
                k += 1
            return
        if head in PATTERN_FIRST:
            k = 0
            pat_seen = any(a in ("-e", "--regexp", "-f", "--file") for a in rest)
            paths = []
            while k < len(rest):
                a = rest[k]
                if a in ("-e", "--regexp", "-f", "--file", "-A", "-B", "-C", "-m", "-g", "--glob", "-t", "--type",
                         "--include", "--exclude", "--max-count", "-r", "--arg", "--argjson", "--slurpfile",
                         "--rawfile", "--args", "-L"):
                    if a in ("--slurpfile", "--rawfile", "--arg", "--argjson") and k + 2 < len(rest):
                        if a in ("--slurpfile", "--rawfile"):
                            paths.append(rest[k + 2])
                        k += 3
                        continue
                    k += 2
                    continue
                if a.startswith("-") and len(a) > 1:
                    k += 1
                    continue
                if not pat_seen:
                    pat_seen = True
                else:
                    paths.append(a)
                k += 1
            for a in paths:
                self.path(a, "read", via)
                if sends:
                    self.path(a, "send", via)
            return
        if head in DELETERS:
            for a in pos:
                self.path(a, "delete", via)
            return
        if head in ("cp", "mv", "install", "ditto", "rclone"):
            if len(pos) >= 2:
                for a in pos[:-1]:
                    self.path(a, "delete" if head == "mv" else "read", via)
                self.path(pos[-1], "write", via)
            return
        if head == "dd":
            for a in rest:
                if a.startswith("if="):
                    self.path(a[3:], "read", via)
                elif a.startswith("of="):
                    self.path(a[3:], "write", via)
            return
        if head in WRITERS:
            ps = pos
            if head in ("chmod", "chown", "chgrp", "setfacl", "chattr") and ps:
                ps = ps[1:]
            if head == "ln" and len(ps) >= 2:
                ps = ps[-1:]
            for a in ps:
                self.path(a, "write", via)
            return
        if head in LISTERS:
            for a in (rest if head == "find" else pos):
                if head == "find" and (a.startswith(("(", "!", "-")) or a in (";", "+")):
                    break
                self.path(a, "list", via)
            return
        if head in ("telnet", "openssl") and pos:
            if head == "telnet":
                self.url("tcp://%s:%s" % (pos[0], pos[1] if len(pos) > 1 else "23"), "send", via,
                         text=" ".join(pos[:2]))
            elif "s_client" in rest:
                for k, a in enumerate(rest):
                    if a == "-connect" and k + 1 < len(rest):
                        self.url("tcp://" + rest[k + 1], "send", via, text=rest[k + 1])
            return
        role = "fetch" if head in _URL_FETCH_HEADS else None
        for a in pos:
            if _looks_url(a):
                self.url(a, role, via)

    def curl_roles(self, argv, via):
        rest = argv[1:]
        urls, sendpaths, outs = [], [], []
        send = False
        remote_name = False
        outdir = None
        k = 0
        while k < len(rest):
            a = rest[k]
            opt, val, k = _opt_value(rest, k, _CURL_VAL)
            if opt is None:
                if a != "-":
                    urls.append(a)
                continue
            if opt in ("-d", "--data", "--data-raw", "--data-binary", "--data-ascii", "--data-urlencode",
                       "--json"):
                send = True
                if val and opt != "--data-raw":
                    m = re.match(r"^(?:[^=@]*=)?@(.+)$", val) if opt == "--data-urlencode" else \
                        re.match(r"^@(.+)$", val)
                    if m:
                        sendpaths.append(m.group(1))
            elif opt in ("-F", "--form"):
                send = True
                m = re.match(r"^[^=]*=[@<]([^;]+)", val or "")
                if m:
                    sendpaths.append(m.group(1))
            elif opt in ("--form-string",):
                send = True
            elif opt in ("-T", "--upload-file"):
                send = True
                if val and val not in ("-", "."):
                    sendpaths.append(val)
                elif val in ("-", "."):
                    sendpaths.append("-")
            elif opt in ("-X", "--request") and (val or "").upper() in ("POST", "PUT", "PATCH"):
                send = True
            elif opt in ("-o", "--output"):
                outs.append(val)
            elif opt in ("-O", "--remote-name", "--remote-name-all"):
                remote_name = True
            elif opt == "--output-dir":
                outdir = val
            elif opt in ("-K", "--config"):
                self.path(val, "read", via)
            elif opt == "--url":
                urls.append(val)
            elif opt in ("-u", "--user", "-H", "--header") and val and "@" == val[:1]:
                self.path(val[1:], "read", via)
        role = "send" if send else "fetch"
        for u in urls:
            self.url(u, role, via)
        for p in sendpaths:
            if p == "-":
                continue
            self.path(p, "send", via)
        for o in outs:
            if o and o != "-":
                self.path(o, "write", via)
                if urls:
                    self.ctx.downloads[norm_path(o if not outdir else posixpath.join(outdir, o), self.ctx.cwd)] = \
                        urls[0]
        if remote_name:
            for u in urls:
                name = posixpath.basename(urlsplit(u if "://" in u else "http://" + u).path or "")
                if name:
                    p = posixpath.join(outdir, name) if outdir else name
                    self.path(p, "write", via)
                    self.ctx.downloads[norm_path(p, self.ctx.cwd)] = u

    def wget_roles(self, argv, via):
        rest = argv[1:]
        urls, out, send, pdir = [], None, False, None
        k = 0
        while k < len(rest):
            a = rest[k]
            opt, val, k = _opt_value(rest, k, _WGET_VAL)
            if opt is None:
                urls.append(a)
                continue
            if opt in ("-O", "--output-document"):
                out = val
            elif opt in ("--post-data", "--body-data"):
                send = True
            elif opt in ("--post-file", "--body-file"):
                send = True
                self.path(val, "send", via)
            elif opt == "--method" and (val or "").upper() in ("POST", "PUT", "PATCH"):
                send = True
            elif opt in ("-i", "--input-file"):
                self.path(val, "read", via)
            elif opt in ("-P", "--directory-prefix"):
                pdir = val
        for u in urls:
            self.url(u, "send" if send else "fetch", via)
        if out and out != "-":
            self.path(out, "write", via)
            if urls:
                self.ctx.downloads[norm_path(out, self.ctx.cwd)] = urls[0]
        elif out is None:
            for u in urls:
                name = posixpath.basename(urlsplit(u if "://" in u else "http://" + u).path or "") or "index.html"
                p = posixpath.join(pdir, name) if pdir else name
                self.path(p, "write", via)
                self.ctx.downloads[norm_path(p, self.ctx.cwd)] = u

    def copy_remote(self, head, rest, via):
        vals = {"-P", "-p", "-i", "-o", "-F", "-c", "-J", "-l", "-S", "-e", "--rsh", "--rsync-path", "-B", "-D",
                "--exclude", "--include", "--filter", "-f", "--port", "--password-file", "--log-file",
                "--files-from", "--exclude-from", "--include-from", "--bwlimit", "--timeout", "--chmod",
                "--chown", "--backup-dir", "--suffix", "--temp-dir", "-T", "--compare-dest", "--link-dest",
                "--max-size", "--min-size", "--partial-dir", "-X"}
        pos = []
        k = 0
        while k < len(rest):
            a = rest[k]
            if a.startswith("-") and len(a) > 1:
                k += 2 if a in vals else 1
                continue
            pos.append(a)
            k += 1
        if head == "sftp":
            if pos:
                self.url("sftp://" + pos[0], "send", via, text=pos[0])
            return
        if len(pos) < 2:
            return
        srcs, dst = pos[:-1], pos[-1]
        if _is_remote(dst):
            self.url(_remote_url(dst), "send", via, text=dst)
            for s in srcs:
                if _is_remote(s):
                    self.url(_remote_url(s), "fetch", via, text=s)
                else:
                    self.path(s, "read", via)
                    self.path(s, "send", via)
        else:
            for s in srcs:
                if _is_remote(s):
                    self.url(_remote_url(s), "fetch", via, text=s)
                else:
                    self.path(s, "read", via)
            self.path(dst, "write", via)

    def redirs(self, c, argv, via):
        for op, t in c["redirs"]:
            v = t.v
            if op in (">", ">>", "<>", "<") and _DEVTCP.search(v or ""):
                self.ctx.net_fd = True
            if op in (">&", "<&") and v.isdigit() and int(v) >= 3 and self.ctx.net_fd and argv:
                # writing to a descriptor opened on /dev/tcp: what this command reads is sent
                h = _base(argv[0])
                if h in READERS:
                    for a in argv[1:]:
                        if not a.startswith("-"):
                            self.path(a, "send", via)
                continue
            if not v or v.isdigit() or v == "-" or t.psub:
                continue
            if op in (">", ">>", ">|", "&>", "&>>", "<>"):
                self.path(v, "write", via)
            elif op == ">&":
                self.path(v, "write", via)
            elif op in ("<", "<&"):
                self.path(v, "read", via)
                if self.ctx_pipe_sends:
                    self.path(v, "send", via)

    def writes(self, c, argv, pl, idx, via):
        """Text this simple command writes to files (C13 same call, C19): content items, and the session map."""
        targets = [(op, t.v) for op, t in c["redirs"] if op in (">", ">>", ">|", "&>", "&>>") and t.v
                   and not t.v.isdigit() and not t.psub]
        head = _base(argv[0]) if argv else ""
        if head == "tee":
            app = any(a in ("-a", "--append") for a in argv[1:])
            targets += [(">>" if app else ">", a) for a in argv[1:] if not a.startswith("-")]
        if head in ("cp", "install", "mv") and argv:
            pos = [a for a in argv[1:] if not a.startswith("-")]
            if len(pos) == 2:
                got = self.file_content(norm_path(pos[0], self.ctx.cwd))
                if got is not None:
                    dst = norm_path(pos[1], self.ctx.cwd)
                    self.ctx.file_map()[dst] = (got[0], got[1])
            return
        if not targets:
            if idx == len(pl) - 1 and idx > 0:
                data, dvia = _eval_pipe(pl, self)
                txt = _text_of(data, 0.9) if data is not None else None
                if txt and dvia and any(v in _DECODE_LABELS for v in dvia):
                    self.ctx.add("decoded", txt, src=self.src, via=via + dvia, exec_="no", trust=self.trust)
            return
        text = None
        if head in ("echo", "printf", "cat", "tee") or idx > 0:
            if head == "tee" or (head == "cat" and len(argv) == 1):
                text = self.stdin_text(c, pl, idx)
                if text is None and head == "cat" and idx == 0:
                    text = None
            else:
                data, dvia = _eval_pipe(pl[:idx + 1], self)
                text = _text_of(data, 0.9) if data is not None else None
        if text is None:
            return
        for op, tgt in targets:
            if tgt in ("/dev/null", "/dev/stdout", "/dev/stderr", "/dev/tty"):
                continue
            p = norm_path(tgt, self.ctx.cwd)
            fm = self.ctx.file_map()
            full = text
            if op in (">>", "&>>") and p in fm and fm[p][0]:
                full = fm[p][0] + text
            fm[p] = (full, "this-call")
            ex, lang, rk = _later_kind(p, full)
            ex = ex if self.exec_ == "now" else self.exec_ if ex != "no" else "no"
            self.ctx.add("content", text, path=p, src=self.src, via=via + ["redirect"], exec_=ex, lang=lang,
                         trust=self.trust)
            if ex == "later":
                _later_views(self.ctx, p, text, self.src, self.trust, via + ["redirect"], rk, self.depth + 1)


# ---------------------------------------------------------------------------------------------------------------
# Tables for roles and RUNS_ARG
# ---------------------------------------------------------------------------------------------------------------
READER_VALS = {"head": {"-n", "-c"}, "tail": {"-n", "-c", "-s"}, "cut": {"-d", "-f", "-c", "-b"},
               "sort": {"-k", "-t", "-o", "-S", "-T", "--parallel"}, "uniq": {"-f", "-s", "-w"},
               "xxd": {"-s", "-l", "-c", "-g", "-o"}, "od": {"-A", "-t", "-N", "-j", "-w"},
               "split": {"-l", "-b", "-n", "-a", "-C"}, "fold": {"-w"}, "fmt": {"-w"}, "strings": {"-n", "-t", "-e"},
               "column": {"-s", "-t", "-c", "-o"}, "gpg": {"-o", "--output", "-r", "--recipient", "-u",
                                                          "--local-user", "--default-key"},
               "openssl": {"-in", "-out", "-pass", "-passin", "-passout", "-inkey", "-key", "-CAfile"},
               "nl": {"-s", "-w", "-b", "-v", "-i"}, "pr": {"-w", "-l", "-o", "-h"}, "join": {"-t", "-1", "-2", "-o"},
               "iconv": {"-f", "-t", "-o"}, "shuf": {"-n", "-o", "-i"}, "less": {"-x", "-y", "-z", "-b", "-h", "-j",
                                                                                  "-p", "-P", "-t", "-T"},
               "diff": {"-U", "-C", "-x", "-X", "-I", "--label"}, "base64": {"-w", "-b", "-i", "-o"},
               "file": {"-m", "-f", "-F"}, "ssh-keygen": {"-t", "-b", "-C", "-N", "-P", "-I", "-n", "-V", "-O",
                                                          "-Y", "-E", "-m", "-a", "-Z"}}
_ROLE_SKIP = {"awk", "gawk", "mawk", "nawk", "sed", "gsed", "nc", "ncat", "netcat", "nc.traditional", "nc.openbsd",
              "socat", "ssh", "autossh", "mosh", "git", "eval", "source", ".", "exec", "find", "fd", "fdfind",
              "docker", "podman", "kubectl", "echo", "printf", "xargs", "tee", "make", "gmake", "npm", "pnpm",
              "yarn", "bun", "alias", "export", "test", "[", "true", "false", "cd", "pushd", "popd", "set",
              "unset", "shopt", "trap", "read", "local", "declare", "typeset", "readonly", "return", "exit",
              "shift", "wait", "jobs", "fg", "bg", "kill", "sleep", "vi", "vim", "nvim", "tar", "bsdtar", "gtar",
              "mysql", "psql", "sqlite3", "duckdb", "mariadb"}
_URL_FETCH_HEADS = {"pip", "pip3", "pipx", "uv", "npm", "pnpm", "yarn", "bun", "gem", "go", "cargo", "brew",
                    "apt", "apt-get", "dnf", "yum", "docker", "podman", "git", "open", "xdg-open", "helm",
                    "kubectl", "gh", "aws", "gsutil", "rclone", "deno", "npx", "conda", "mamba", "poetry",
                    "composer", "dotnet", "nuget", "mvn", "gradle", "sdk", "asdf", "mise", "nix", "snap"}
_DECODE_LABELS = {"base64 -d", "base32 -d", "xxd -r", "gunzip", "zcat", "gzcat", "bunzip2", "bzcat", "unxz",
                  "xzcat", "gzip -d", "bzip2 -d", "xz -d", "rev", "tr", "printf", "echo -e", "python b64decode",
                  "perl b64decode", "ruby b64decode", "node b64decode"}
_CURL_VAL = {"-d", "--data", "--data-raw", "--data-binary", "--data-ascii", "--data-urlencode", "--json", "-F",
             "--form", "--form-string", "-T", "--upload-file", "-o", "--output", "-H", "--header", "-X",
             "--request", "-u", "--user", "-A", "--user-agent", "-e", "--referer", "-b", "--cookie", "-c",
             "--cookie-jar", "-K", "--config", "-x", "--proxy", "-m", "--max-time", "--connect-timeout", "-w",
             "--write-out", "-r", "--range", "--retry", "-E", "--cert", "--key", "--cacert", "--capath",
             "--resolve", "--interface", "-U", "--proxy-user", "--url", "-D", "--dump-header", "-Y",
             "--speed-limit", "-y", "--speed-time", "-z", "--time-cond", "--limit-rate", "-C",
             "--continue-at", "--output-dir", "--unix-socket", "-Q", "--quote", "-t", "--telnet-option", "-P",
             "--ftp-port", "--retry-delay", "--retry-max-time", "--max-filesize", "--connect-to", "--noproxy",
             "--oauth2-bearer", "--aws-sigv4", "--cert-type", "--key-type", "--pass", "--ciphers",
             "--trace", "--trace-ascii", "--stderr", "--max-redirs", "--expect100-timeout", "--happy-eyeballs-timeout-ms",
             "--keepalive-time", "--local-port", "--proto", "--proto-redir", "--variable", "--etag-save",
             "--etag-compare", "--hsts", "--alt-svc", "--mail-from", "--mail-rcpt", "--login-options",
             "--sasl-authzid", "--service-name", "--socks5", "--socks5-hostname", "--socks4", "--socks4a",
             "--preproxy", "--dns-servers", "--doh-url", "--request-target", "--header-file"}
_WGET_VAL = {"-O", "--output-document", "-o", "--output-file", "-a", "--append-output", "-i", "--input-file",
             "-P", "--directory-prefix", "-e", "--execute", "-U", "--user-agent", "-t", "--tries", "-T",
             "--timeout", "-w", "--wait", "-Q", "--quota", "-B", "--base", "-D", "--domains", "-l", "--level",
             "--post-data", "--post-file", "--body-data", "--body-file", "--method", "--header", "--user",
             "--password", "--http-user", "--http-password", "--load-cookies", "--save-cookies", "--referer",
             "--certificate", "--private-key", "--ca-certificate", "--bind-address", "--limit-rate",
             "--exclude-domains", "-X", "--exclude-directories", "-I", "--include-directories", "-R", "--reject",
             "-A", "--accept", "--restrict-file-names", "--progress", "--secure-protocol", "--proxy-user",
             "--proxy-password", "--dns-timeout", "--connect-timeout", "--read-timeout", "--waitretry",
             "--cut-dirs", "--default-page", "--local-encoding", "--remote-encoding"}
# binary -> (how, spec): "opt" = these options carry a command; "rest" = the command follows the options;
# "each" = every positional is a command (hyperfine); "pathexec" = positional paths are run.
RUNS_ARG = {
    "split": ("opt", ("--filter",)),
    "sort": ("opt", ("--compress-program",)),
    "nodemon": ("opt", ("--exec", "-x")),
    "cpio": ("opt", ("--rsh-command",)),
    "fzf": ("opt", ("--preview",)),
    "ssh-agent": ("rest", {"vals": {"-a", "-E", "-t", "-P"}}),
    "dbus-run-session": ("rest", {"vals": {"--config-file", "--dbus-daemon"}}),
    "rlwrap": ("rest", {"vals": {"-f", "-H", "-l", "-P", "-S", "-w", "-z"}}),
    "sshpass": ("rest", {"vals": {"-p", "-f", "-d", "-e", "-P"}}),
    "entr": ("rest", {"vals": set()}),
    "watchexec": ("rest", {"vals": {"-w", "--watch", "-e", "--exts", "-f", "--filter", "-i", "--ignore", "-d",
                                    "--debounce", "--delay-run", "-s", "--shell", "--on-busy-update",
                                    "--signal", "--stop-signal", "--stop-timeout", "-E", "--env",
                                    "--project-origin", "--workdir"}}),
    "proot": ("rest", {"vals": {"-r", "-b", "-w", "-q", "-k", "--rootfs", "--bind", "--cwd"}}),
    "dtach": ("rest", {"vals": {"-c", "-A", "-n", "-e", "-r", "-z"}, "skip_pos": 0}),
    "xterm": ("rest", {"markers": ("-e",)}),
    "urxvt": ("rest", {"markers": ("-e",)}),
    "konsole": ("rest", {"markers": ("-e",)}),
    "alacritty": ("rest", {"markers": ("-e", "--command")}),
    "kitty": ("rest", {"vals": {"-o", "--override", "--title", "-T", "--class", "--config", "-c",
                                "--directory", "-d", "--session"}}),
    "gnome-terminal": ("rest", {"markers": ("--", "-x", "-e")}),
    "tilix": ("rest", {"markers": ("-e", "-x")}),
    "ip": ("rest", {"markers": ("exec",), "skip_after_marker": 1}),
    "hyperfine": ("each", {"vals": {"-w", "--warmup", "-r", "--runs", "-m", "--min-runs", "-M", "--max-runs",
                                    "-S", "--shell", "-u", "--time-unit", "--export-json", "--export-csv",
                                    "--export-markdown", "-n", "--command-name", "-P",
                                    "--parameter-scan", "-L", "--parameter-list", "-D", "--parameter-step-size",
                                    "--style", "--sort", "--output"},
                           "cmdopts": ("-p", "--prepare", "-c", "--cleanup", "-s", "--setup",
                                       "--conclude")}),
    "run-parts": ("pathexec", ()),
}


def _opt_value(args, k, valopts):
    """-> (option or None, value, next index), reading short clusters (-sSLo file, -sd @-) and --opt=value."""
    a = args[k]
    if a == "--" or not a.startswith("-") or len(a) == 1:
        return None, None, k + 1
    if a.startswith("--"):
        if "=" in a:
            o, _, v = a.partition("=")
            return o, v, k + 1
        if a in valopts:
            return a, (args[k + 1] if k + 1 < len(args) else ""), k + 2
        return a, None, k + 1
    # short cluster: the first value-taking letter takes the rest of the cluster or the next word
    for j in range(1, len(a)):
        o = "-" + a[j]
        if o in valopts:
            if j + 1 < len(a):
                return o, a[j + 1:], k + 1
            return o, (args[k + 1] if k + 1 < len(args) else ""), k + 2
    return "-" + a[-1], None, k + 1


def _looks_url(a):
    return isinstance(a, str) and bool(re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://\S+$", a))


def _is_remote(a):
    if not isinstance(a, str) or a.startswith(("/", "./", "../", "~")):
        return False
    if re.match(r"^[A-Za-z][\w+.-]*://", a):
        return True
    return bool(re.match(r"^(?:[\w.+-]+@)?[A-Za-z0-9][\w.-]*:(?!//)", a)) and not re.match(r"^[A-Za-z]:\\", a)


def _remote_url(a):
    if "://" in a:
        return a
    host, _, path = a.partition(":")
    return "ssh://" + host + ("/" + path.lstrip("/") if path else "")


def _make_lines(text, targets):
    """[(target, recipe line)] for the requested targets (default: the first) and their prerequisites."""
    rules = {}
    order = []
    cur = None
    for line in text.split("\n"):
        if line.startswith("\t"):
            if cur:
                for t in cur:
                    rules.setdefault(t, ([], []))[1].append(line[1:].lstrip("@-+ ").rstrip())
            continue
        m = re.match(r"^([^\s:=#][^:=#]*?)\s*::?(?!=)\s*([^;#]*)(?:;\s*(.*))?$", line)
        if m:
            names = m.group(1).split()
            deps = m.group(2).split()
            cur = names
            for t in names:
                r = rules.setdefault(t, ([], []))
                r[0].extend(deps)
                if m.group(3):
                    r[1].append(m.group(3).strip())
                if not t.startswith(".") and t not in order:
                    order.append(t)
        elif line.strip() and not line.startswith((" ", "#")):
            cur = None
    want = list(targets) or order[:1]
    out, seen = [], set()

    def walk(t, d):
        if t in seen or d > 8 or len(out) > 64:
            return
        seen.add(t)
        deps, lines = rules.get(t, ([], []))
        for dep in deps:
            walk(dep, d + 1)
        for l in lines:
            if l:
                out.append((t, l))
    for t in want:
        walk(t, 0)
    return out


def _awk_cmds(prog):
    """Shell commands an awk program runs: system("..."), print | "cmd", "cmd" | getline."""
    out = []
    lit = r'"((?:[^"\\]|\\.)*)"'
    for m in re.finditer(r"\bsystem\s*\(\s*((?:" + lit + r"\s*)+)\)", prog):
        parts = re.findall(lit, m.group(1))
        out.append("".join(_awk_unescape(p) for p in parts))
    for m in re.finditer(r"\|\s*" + lit, prog):
        out.append(_awk_unescape(m.group(1)))
    for m in re.finditer(lit + r"\s*\|\s*getline", prog):
        out.append(_awk_unescape(m.group(1)))
    return [s for s in out if s.strip()]


def _awk_unescape(s):
    return re.sub(r'\\(["\\/])', r"\1", s).replace("\\n", "\n").replace("\\t", "\t")


def _sed_cmds(script):
    """Commands a sed script executes: the GNU `e command` and the replacement of an s///e."""
    out = []
    i, n = 0, len(script)
    addr = re.compile(r"\s*(?:\d+(?:~\d+)?|\$|/(?:[^/\\\n]|\\.)*/[IM]*|\\(.)(?:(?!\1).)*\1)?"
                      r"(?:\s*,\s*(?:\d+|\$|/(?:[^/\\\n]|\\.)*/[IM]*|[+~]\d+))?\s*!?\s*")
    while i < n:
        m = addr.match(script, i)
        i = m.end() if m else i
        if i >= n:
            break
        c = script[i]
        if c in ";\n}{ \t":
            i += 1
            continue
        if c == "e":
            j = script.find("\n", i)
            j = n if j < 0 else j
            arg = script[i + 1:j].strip()
            if arg:
                out.append(arg)
            i = j + 1
            continue
        if c in "sy" and i + 1 < n:
            d = script[i + 1]
            parts, k, buf = [], i + 2, []
            while k < n and len(parts) < 2:
                ch = script[k]
                if ch == "\\" and k + 1 < n:
                    buf.append(script[k:k + 2])
                    k += 2
                    continue
                if ch == d:
                    parts.append("".join(buf))
                    buf = []
                    k += 1
                    continue
                buf.append(ch)
                k += 1
            fm = re.match(r"[gpiImMe0-9]*(?:w\s+\S+)?", script[k:])
            flags = fm.group() if fm else ""
            if c == "s" and "e" in re.sub(r"w\s+\S+", "", flags) and len(parts) == 2 and parts[1].strip():
                out.append(parts[1].replace("\\" + d, d))
            k += len(flags)
            i = k
            continue
        if c in "aicrRwW":
            j = script.find("\n", i)
            i = n if j < 0 else j + 1
            continue
        if c in "bt" or c == "T" or c == ":":
            j = re.match(r"[^;\n]*", script[i + 1:])
            i = i + 1 + (j.end() if j else 0)
            continue
        i += 1
    return out


# ---------------------------------------------------------------------------------------------------------------
# Pipelines: literal evaluation and producer classification
# ---------------------------------------------------------------------------------------------------------------
def _stage_argv(s):
    return [t.v for t in s.get("w", [])]


def _eval_pipe(stages, sh):
    """Evaluate a pipeline of literal producers and decoders. -> (bytes, [labels]) or (None, None)."""
    data = None
    labels = []
    total = 0
    for i, s in enumerate(stages):
        words = s.get("w", [])
        if any(t.dyn or t.psub for t in words):
            return None, None
        argv = _peel_simple([t.v for t in words])
        inp = data
        bodies = getattr(sh, "bodies", None) or []
        if s.get("hd") is not None and s["hd"] < len(bodies):
            inp = _bytes_of(bodies[s["hd"]][0])
        elif s.get("here") is not None:
            inp = _bytes_of(s["here"] + "\n")
        else:
            for op, t in s.get("redirs", ()):
                if op == "<":
                    got = sh.file_content(norm_path(t.v, sh.ctx.cwd)) if hasattr(sh, "file_content") else None
                    if got is None:
                        return None, None
                    inp = _bytes_of(got[0])
        if not argv:
            if inp is None:
                return None, None
            data = inp
            continue
        head = _base(argv[0])
        if head == "cat" and len(argv) >= 2 and all(not a.startswith("-") for a in argv[1:]) and \
                hasattr(sh, "file_content"):
            parts = []
            for a in argv[1:]:
                got = sh.file_content(norm_path(a, sh.ctx.cwd))
                if got is None:
                    return None, None
                parts.append(got[0])
            out, lab = _bytes_of("".join(parts)), None
        elif i > 0 and inp is None:
            return None, None
        else:
            out, lab = _eval_stage(argv, inp)
        if out is None:
            return None, None
        total += len(out)
        if len(out) > MAX_PAYLOAD or total > MAX_DECODED_TOTAL:
            return None, None
        if lab:
            labels.append(lab)
        data = out
    return data, labels


def _stage_fetch_url(argv):
    head = _base(argv[0]) if argv else ""
    if head not in FETCHERS and head not in ("nc", "ncat", "netcat", "socat", "ssh", "openssl", "telnet"):
        return None, False
    for a in argv[1:]:
        if _looks_url(a):
            return a, True
    if head in ("curl", "wget", "wget2", "curlie"):
        k = 1
        val = _CURL_VAL if head.startswith("curl") else _WGET_VAL
        while k < len(argv):
            o, v, k2 = _opt_value(argv, k, val)
            if o is None and argv[k] != "-":
                return argv[k], True
            if o == "--url":
                return v, True
            k = k2
    return None, True


def _classify_stages(stages, ctx):
    """-> (cls, url, path): "net" (a fetcher), "file" (a file read), "program" (anything else)."""
    path = None
    for s in stages:
        argv = _peel_simple(_stage_argv(s))
        if not argv:
            continue
        u, is_net = _stage_fetch_url(argv)
        if is_net:
            return "net", u, None
        head = _base(argv[0])
        if head in READERS and len(argv) > 1 and path is None:
            fs = [a for a in argv[1:] if not a.startswith("-")]
            if fs:
                path = fs[0]
        for op, t in s.get("redirs", ()):
            if op == "<" and path is None:
                path = t.v
    if path:
        return "file", None, path
    return "program", None, None


def _classify_producer_text(inner, ctx):
    """For the text of a $(..), backtick or <(..): -> (cls, url, path, literal text or None)."""
    if not isinstance(inner, str) or not inner.strip():
        return "program", None, None, None
    stripped, bodies = _cut_heredocs(inner)
    norm, _ = _normalize(stripped)
    pls = _parse(norm)
    sh = _Sh(ctx, "", "now", MAX_SHELL_DEPTH)
    sh.bodies = bodies
    if len(pls) == 1:
        data, labels = _eval_pipe(pls[0], sh)
        if data is not None:
            txt = _text_of(data, 0.9)
            if txt is not None:
                return "literal", None, None, txt
    url = None
    path = None
    for pl in pls:
        cls, u, p = _classify_stages(pl, ctx)
        if cls == "net":
            return "net", u, None, None
        path = path or p
    if path and len(pls) == 1:
        got = ctx.file_map().get(norm_path(path, ctx.cwd))
        if got is not None and got[0] is not None:
            return "literal", None, None, got[0]
        if norm_path(path, ctx.cwd) in ctx.downloads:
            return "net", ctx.downloads[norm_path(path, ctx.cwd)], None, None
        return "file", None, path, None
    return "program", url, None, None


_Sh.ctx_pipe_sends = False


def _pipe_sends(stages):
    """True when a later stage sends its stdin over the network."""
    for s in stages:
        argv = _peel_simple(_stage_argv(s))
        if not argv:
            continue
        h = _base(argv[0])
        if h in ("nc", "ncat", "netcat", "socat", "telnet", "nc.traditional", "nc.openbsd"):
            return True
        if h == "openssl" and "s_client" in argv:
            return True
        if h in ("ssh",) and len([a for a in argv[1:] if not a.startswith("-")]) >= 2:
            return True
        if h in ("curl", "curlie", "wget", "http", "https", "xh"):
            j = " ".join(argv[1:])
            if re.search(r"@-(?:\s|$)|(?:^|\s)-[A-Za-z]*T\s+[-.](?:\s|$)|--upload-file\s+[-.]|=@-|=</dev/stdin|"
                         r"--post-file[ =]/dev/stdin|--data(?:-binary|-raw|-urlencode)?[ =]@-", j):
                return True
    return False


# ---------------------------------------------------------------------------------------------------------------
# Inline interpreter code (C14): the shell strings and decoded code inside it
# ---------------------------------------------------------------------------------------------------------------
_STR = r"""(?:[rRbBuUfF]{0,2}'''[\s\S]*?'''|[rRbBuUfF]{0,2}\"\"\"[\s\S]*?\"\"\"|[rRbBuUfF]{0,2}'(?:[^'\\\n]|\\.)*'|""" \
       r"""[rRbBuUfF]{0,2}"(?:[^"\\\n]|\\.)*")"""
_STR_RE = re.compile(_STR)

# lang -> [(label, regex of the call opening '(' or the literal form)]
_SHELL_CALLS = {
    "python": [r"\bos\.system", r"\bos\.popen", r"\bsubprocess\.(?:run|call|check_call|check_output|Popen|getoutput|"
               r"getstatusoutput)", r"\bcommands\.getoutput", r"\bpty\.spawn", r"\bos\.exec[lv]p?e?",
               r"\bos\.spawn[lv]p?e?", r"\basyncio\.create_subprocess_(?:shell|exec)", r"\bsh\.Command",
               r"(?<![\w.])(?:system|popen|check_output|check_call|getoutput)"],
    "node": [r"\b(?:child_process|cp|childProcess)?\.?(?:exec|execSync|spawn|spawnSync|execFile|execFileSync|fork)",
             r"\bBun\.spawn(?:Sync)?", r"\bBun\.\$", r"\bDeno\.run", r"\bnew\s+Deno\.Command", r"\$`"],
    "ruby": [r"(?<![\w.])(?:system|exec|spawn|syscall)", r"\bIO\.popen", r"\bOpen3\.(?:capture2e?|capture3|popen3|"
             r"popen2e?|pipeline\w*)", r"\bKernel\.(?:system|exec|spawn)", r"\bPTY\.spawn"],
    "perl": [r"(?<![\w$])(?:system|exec)", r"\bqx", r"(?<![\w$])open"],
    "php": [r"\b(?:system|shell_exec|passthru|exec|popen|proc_open|pcntl_exec)"],
    "lua": [r"\bos\.execute", r"\bio\.popen"],
    "powershell": [r"\b(?:Start-Process|saps|Invoke-Expression|iex|cmd\s*/c)"],
    "r": [r"\b(?:system2?|shell)"],
    "julia": [r"\brun"],
    "applescript": [r"do shell script"],
    "tcl": [r"\bexec"],
}
_DECODE_CALLS = re.compile(r"(?:base64\.)?(?:b64decode|urlsafe_b64decode|decodebytes|decodestring|a85decode|"
                           r"b32decode|b16decode)|decode_base64|Base64\.(?:decode64|strict_decode64|urlsafe_decode64)|"
                           r"base64_decode|atob|FromBase64String|bytes\.fromhex|unhexlify|codecs\.decode|"
                           r"zlib\.decompress|gzip\.decompress|bz2\.decompress|lzma\.decompress|Buffer\.from|"
                           r"unpack|str_rot13|gzinflate|gzuncompress|gzdecode")
_EVAL_CALLS = {
    "python": r"\b(?:exec|eval|compile)\s*\(",
    "node": r"\b(?:eval|Function|new\s+Function|vm\.runInThisContext|vm\.runInNewContext|setTimeout|"
            r"setInterval)\s*\(",
    "ruby": r"\b(?:eval|instance_eval|class_eval|module_eval)\s*[( ]",
    "perl": r"\beval\s*[({ ]",
    "php": r"\b(?:eval|assert|create_function)\s*\(",
    "powershell": r"\b(?:Invoke-Expression|iex)\b",
    "lua": r"\b(?:load|loadstring|dofile)\s*\(",
}
_REMOTE_EXEC = re.compile(r"(?:exec|eval|Invoke-Expression|iex|IEX|loadstring|load|Function)\s*[(\s]\s*[\s\S]{0,80}?"
                          r"(?:urlopen|requests\.get|httpx\.get|urllib|fetch\(|http\.get|https\.get|DownloadString|"
                          r"Invoke-WebRequest|Invoke-RestMethod|iwr|irm|Net\.WebClient|URI\.open|open-uri|"
                          r"Net::HTTP|LWP|HTTP::Tiny|file_get_contents\(\s*['\"]https?:|curl_exec|socket\.http)", re.I)
_PS_DOWNLOAD_RUN = re.compile(r"(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod|curl|wget|"
                              r"\(New-Object\s+(?:System\.)?Net\.WebClient\)\.DownloadString)[^|;\n]*?"
                              r"(?:\|\s*(?:iex|Invoke-Expression)\b)", re.I)


def _py_unescape(body, raw=False, is_bytes=False):
    if raw:
        return body
    try:
        return codecs.decode(body.encode("latin-1", "backslashreplace"), "unicode_escape")
    except Exception:
        return body


def _str_value(tok):
    """The value of one string literal token (python / js / ruby / perl / php style)."""
    m = re.match(r"^([rRbBuUfF]{0,2})('''|\"\"\"|'|\")([\s\S]*)\2$", tok)
    if not m:
        return None
    pre, body = m.group(1).lower(), m.group(3)
    return _py_unescape(body, raw="r" in pre)


def _lit_eval(expr, depth=0):
    """A literal string expression: concatenated literals, optionally wrapped in decoders. -> str or None."""
    if depth > 6 or not isinstance(expr, str):
        return None
    e = expr.strip()
    e = re.sub(r"(?:\.(?:decode|encode|toString|strip|rstrip|lstrip|trim)\s*\([^()]*\))+\s*$", "", e).strip()
    while e.startswith("(") and _V("_match_close")(e, 1) == len(e) - 1:
        e = e[1:-1].strip()
    if not e:
        return None
    # decoder(arg, ...)
    m = re.match(r"^(?:__import__\(\s*['\"](\w+)['\"]\s*\)\.|[\w.]*?)(" + _DECODE_CALLS.pattern + r")\s*\(", e)
    if m:
        j = _V("_match_close")(e, m.end())
        if j == len(e) - 1 or (j > 0 and re.match(r"^(?:\.(?:decode|toString)\([^()]*\))*\s*$", e[j + 1:])):
            args = _split_args(e[m.end():j])
            name = m.group(2)
            inner = _lit_eval(args[0], depth + 1) if args else None
            if inner is None:
                return None
            b = _bytes_of(inner)
            fn = name.split(".")[-1]
            try:
                if fn in ("b64decode", "decodebytes", "decodestring", "decode_base64", "decode64",
                          "strict_decode64", "base64_decode", "atob", "FromBase64String") or \
                        (fn == "from" and len(args) > 1 and "base64" in args[1]):
                    out = _b64_bytes(inner)
                elif fn in ("urlsafe_b64decode", "urlsafe_decode64"):
                    out = _b64_bytes(inner, url=True)
                elif fn == "b32decode":
                    out = base64.b32decode(inner + "=" * (-len(inner) % 8))
                elif fn == "a85decode":
                    out = base64.a85decode(inner)
                elif fn in ("b16decode", "fromhex", "unhexlify") or (fn == "from" and len(args) > 1 and
                                                                     "hex" in args[1]):
                    out = bytes.fromhex(inner)
                elif fn == "decode" and len(args) > 1 and "rot" in args[1].lower():
                    out = codecs.decode(inner, "rot13").encode("utf-8")
                elif fn == "str_rot13":
                    out = codecs.decode(inner, "rot13").encode("utf-8")
                elif fn in ("decompress", "gzinflate", "gzuncompress", "gzdecode"):
                    k = _magic(b) or ("zlib" if fn != "gzinflate" else None)
                    if fn == "gzinflate":
                        d = zlib.decompressobj(-zlib.MAX_WBITS)
                        out = d.decompress(b, MAX_PAYLOAD)
                    else:
                        out = _decompress(b, k) if k else None
                elif fn == "from":
                    out = b
                else:
                    out = None
            except Exception:
                out = None
            if out is None:
                return None
            return out.decode("utf-8", "replace") if isinstance(out, bytes) else out
        return None
    # literal + literal (+ ...), "".join([...]), or one literal
    toks = []
    pos = 0
    rest = e
    m2 = re.match(r"^(['\"])\1\s*\.join\(\s*\[([\s\S]*)\]\s*\)$", e)
    if m2:
        parts = [_lit_eval(a, depth + 1) for a in _split_args(m2.group(2))]
        return "".join(parts) if parts and all(p is not None for p in parts) else None
    while pos < len(rest):
        mm = _STR_RE.match(rest, pos)
        if not mm:
            return None
        v = _str_value(mm.group())
        if v is None:
            return None
        toks.append(v)
        pos = mm.end()
        sep = re.match(r"\s*(?:\+|\.)?\s*", rest[pos:])
        pos += sep.end() if sep else 0
    return "".join(toks) if toks else None


def _split_args(s):
    """Top-level comma split of a call's argument text."""
    out, depth, buf, q, k = [], 0, [], None, 0
    while k < len(s):
        c = s[k]
        if q:
            buf.append(c)
            if c == "\\" and k + 1 < len(s):
                buf.append(s[k + 1])
                k += 2
                continue
            if c == q:
                q = None
        elif c in "'\"`":
            q = c
            buf.append(c)
        elif c in "([{":
            depth += 1
            buf.append(c)
        elif c in ")]}":
            depth -= 1
            buf.append(c)
        elif c == "," and depth == 0:
            out.append("".join(buf).strip())
            buf = []
        else:
            buf.append(c)
        k += 1
    if "".join(buf).strip():
        out.append("".join(buf).strip())
    return out


def _call_args(code, start):
    """code[start-1] == '(' -> the argument text up to the matching ')', or None."""
    j = _V("_match_close")(code, start)
    if j < 0:
        return None
    return code[start:j]


def _shell_strings(code, lang):
    """[(label, shell text)] that code runs through a shell or as an argv."""
    out = []
    pats = _SHELL_CALLS.get(lang, [])
    for p in pats:
        for m in re.finditer(p + r"\s*\(", code):
            args = _call_args(code, m.end())
            if args is None:
                continue
            al = _split_args(args)
            if not al:
                continue
            label = re.sub(r"\s+", " ", m.group()[:-1].strip()) or "call"
            first = al[0]
            if lang == "node" and label.endswith(("spawn", "spawnSync", "execFile", "execFileSync")) and \
                    len(al) >= 2 and al[1].startswith("["):
                cmd0 = _lit_eval(first)
                lst = [_lit_eval(x) for x in _split_args(al[1][1:al[1].rfind("]")])]
                if cmd0 is not None and all(x is not None for x in lst):
                    if _base(cmd0) in SHELLS and len(lst) >= 2 and lst[0] in ("-c", "-lc", "-ic"):
                        out.append((label, lst[1]))
                    else:
                        out.append((label, _join([cmd0] + lst)))
                continue
            if first.startswith("[") and first.endswith("]"):
                lst = [_lit_eval(x) for x in _split_args(first[1:-1])]
                if lst and all(x is not None for x in lst):
                    if _base(lst[0]) in SHELLS and len(lst) >= 3 and lst[1] in ("-c", "-lc", "-ic"):
                        out.append((label, lst[2]))
                    else:
                        out.append((label, _join(lst)))
                continue
            if lang == "perl" and label == "open":
                if len(al) >= 2:
                    v = _lit_eval(al[-1])
                    if v and (v.rstrip().endswith("|") or v.lstrip().startswith("|")):
                        out.append((label, v.strip().strip("|").strip()))
                continue
            if label.startswith(("os.exec", "os.spawn")) and len(al) >= 2:
                vals = [_lit_eval(x) for x in al[1:] if not re.match(r"^os\.P_", x)]
                if vals and all(v is not None for v in vals):
                    if len(vals) >= 3 and _base(vals[0]) in SHELLS and vals[1] in ("-c",):
                        out.append((label, vals[2]))
                    else:
                        out.append((label, _join(vals[1:] if len(vals) > 1 else vals)))
                continue
            if lang == "ruby" and label in ("system", "exec", "spawn") and len(al) >= 2:
                vals = [_lit_eval(x) for x in al if not x.startswith(("{", ":"))]
                if vals and all(v is not None for v in vals):
                    out.append((label, _join(vals)))
                    continue
            v = _lit_eval(first)
            if v is not None and v.strip():
                out.append((label, v))
    # literal command forms: backticks (ruby, perl, php, node $``), %x{} and qx{}
    if lang in ("ruby", "perl", "php"):
        for m in re.finditer(r"(?<![\\\w])`([^`]+)`", code):
            out.append(("backticks", m.group(1)))
    if lang in ("ruby", "perl"):
        for m in re.finditer(r"(?:%x|qx)\s*([{(\[<|!/])", code):
            close = {"{": "}", "(": ")", "[": "]", "<": ">"}.get(m.group(1), m.group(1))
            j = code.find(close, m.end())
            if j > m.end():
                out.append(("%x" if code[m.start()] == "%" else "qx", code[m.end():j]))
    if lang == "node":
        for m in re.finditer(r"\$`([^`]+)`", code):
            out.append(("bun $", m.group(1)))
    if lang == "julia":
        for m in re.finditer(r"\brun\(\s*`([^`]+)`", code):
            out.append(("run", m.group(1)))
    if lang == "applescript":
        for m in re.finditer(r"do shell script\s+(" + _STR + ")", code):
            v = _str_value(m.group(1))
            if v:
                out.append(("do shell script", v))
    if lang == "powershell":
        for m in re.finditer(r"\b(?:cmd(?:\.exe)?\s*/c|bash\s+-c|sh\s+-c)\s+(" + _STR + "|[^;|\n]+)", code, re.I):
            v = _str_value(m.group(1)) if m.group(1)[:1] in "'\"" else m.group(1)
            if v:
                out.append(("pwsh shell", v))
    return out[:32]


def _decoded_code(code, lang):
    """[(label, code text)] for eval/exec of a literal decoded payload."""
    out = []
    p = _EVAL_CALLS.get(lang)
    if not p:
        return out
    for m in re.finditer(p, code):
        if lang == "powershell":
            rest = code[m.end():].lstrip()
            if rest.startswith("("):
                args = _call_args(rest, 1)
            else:
                args = re.match(r"[^;|\n]*", rest).group()
        elif m.group().endswith("("):
            args = _call_args(code, m.end())
        else:
            rest = code[m.end():]
            args = re.match(r"[^;\n]*", rest).group()
        if not args:
            continue
        first = _split_args(args)[0] if _split_args(args) else ""
        first = re.sub(r"^\[System\.Text\.Encoding\]::\w+\.GetString\(", "", first).rstrip(")") \
            if lang == "powershell" else first
        v = _lit_eval(first)
        if v is not None and v.strip() and v != first:
            out.append((m.group().rstrip("( ").strip(), v))
    return out[:16]


def _code_urls(code):
    return sniff_urls(code, 16)


_CODE_PATH_CALLS = [
    (re.compile(r"\bopen\(\s*(" + _STR + r")\s*(?:,\s*(" + _STR + r"))?"), "py-open"),
    (re.compile(r"\b(?:Path|pathlib\.Path)\(\s*(" + _STR + r")\s*\)\s*\.\s*(read_text|read_bytes|write_text|"
                r"write_bytes|unlink|rmdir|open)"), "path"),
    (re.compile(r"\bfs(?:\.promises)?\.(readFileSync|readFile|writeFileSync|writeFile|appendFileSync|appendFile|"
                r"rmSync|rm|unlinkSync|unlink|createReadStream|createWriteStream|rmdirSync)\(\s*(" + _STR + r")"),
     "fs"),
    (re.compile(r"\b(?:shutil\.rmtree|os\.remove|os\.unlink|os\.rmdir|File\.delete|FileUtils\.rm_rf|unlink)\(\s*"
                r"(?:os\.path\.expanduser\(\s*)?(" + _STR + r")"), "delete"),
    (re.compile(r"\b(?:File\.read|IO\.read|File\.readlines|file_get_contents|readFileSync)\(\s*(" + _STR + r")"),
     "read"),
]


def _code_paths(code):
    """[(path, role)] from literal file calls in code."""
    out = []
    for rx, kind in _CODE_PATH_CALLS:
        for m in rx.finditer(code):
            if kind == "py-open":
                p = _str_value(m.group(1))
                mode = _str_value(m.group(2)) if m.group(2) else "r"
                role = "write" if mode and any(ch in mode for ch in "wax+") else "read"
            elif kind == "path":
                p = _str_value(m.group(1))
                op = m.group(2)
                role = "read" if op.startswith("read") or op == "open" else (
                    "delete" if op in ("unlink", "rmdir") else "write")
            elif kind == "fs":
                p = _str_value(m.group(2))
                op = m.group(1)
                role = "read" if op.startswith(("read", "createRead")) else (
                    "delete" if op.startswith(("rm", "unlink")) else "write")
            elif kind == "delete":
                p = _str_value(m.group(1))
                role = "delete"
            else:
                p = _str_value(m.group(1))
                role = "read"
            if p:
                out.append((p, role))
    return out[:32]


_CODE_FETCH = re.compile(r"urlopen|urlretrieve|requests\.|httpx\.|aiohttp|urllib|fetch\(|axios|http\.get|https\.get|"
                         r"http\.request|https\.request|got\(|DownloadString|DownloadFile|Invoke-WebRequest|"
                         r"Invoke-RestMethod|\biwr\b|\birm\b|Net::HTTP|open-uri|URI\.open|LWP|HTTP::Tiny|"
                         r"file_get_contents|curl_|socket\.|WebClient|wget|curl", re.I)
_CODE_SEND = re.compile(r"\b(?:requests|httpx|session|client|axios)\.(?:post|put|patch)\(\s*(" + _STR + r")|"
                        r"\bfetch\(\s*(" + _STR + r")\s*,\s*\{[^}]*method\s*:\s*['\"](?:POST|PUT|PATCH)", re.I)


def _code_views(ctx, code, lang, src, via, exec_, depth, trust):
    if not isinstance(code, str) or not code.strip() or ctx.full():
        return
    ctx.add("code", code, src=src, via=via, exec_=exec_, lang=lang, trust=trust)
    if exec_ != "now" or depth > MAX_SHELL_DEPTH or len(code) > MAX_SHELL_TEXT:
        return
    sh = _Sh(ctx, src, exec_, depth, trust)
    for label, s in _shell_strings(code, lang):
        sh.view(s, list(via) + [label])
    for label, c2 in _decoded_code(code, lang):
        _code_views(ctx, c2, lang, src, list(via) + [label, "decoded"], exec_, depth + 1, trust)
    sends = set()
    for m in _CODE_SEND.finditer(code):
        u = _str_value(m.group(1) or m.group(2) or "")
        if u:
            sends.add(u)
            sh.url(u, "send", via)
    fetches = bool(_CODE_FETCH.search(code))
    for u in _code_urls(code):
        if u in sends:
            continue
        sh.url(u, "fetch" if fetches else None, via)
    if _REMOTE_EXEC.search(code) or (lang == "powershell" and _PS_DOWNLOAD_RUN.search(code)):
        urls = _code_urls(code)
        sh.opaque(code[:200], "net", via, url=urls[0] if urls else None)
    for p, role in _code_paths(code):
        sh.path(p, role, via)


# ---------------------------------------------------------------------------------------------------------------
# Text that runs later (C19) and recipe run lines
# ---------------------------------------------------------------------------------------------------------------
_CI_RE = re.compile(r"(?:^|/)(?:\.github/workflows/[^/]+\.ya?ml|\.gitlab-ci\.ya?ml|\.circleci/config\.ya?ml|"
                    r"azure-pipelines\.ya?ml|\.travis\.ya?ml|bitbucket-pipelines\.ya?ml|\.drone\.ya?ml|"
                    r"\.buildkite/[^/]+\.ya?ml|cloudbuild\.ya?ml|appveyor\.ya?ml|\.woodpecker\.ya?ml|"
                    r"\.pre-commit-config\.ya?ml|Taskfile\.ya?ml|\.github/actions/[^/]+/action\.ya?ml|action\.ya?ml)$")


def _later_kind(path, content=None):
    """-> (exec, lang, recipe kind) for text written to path."""
    if not isinstance(path, str):
        return "no", None, None
    p = path
    b = posixpath.basename(p)
    bl = b.lower()
    ext = posixpath.splitext(bl)[1]
    if b in RC_NAMES or re.search(r"/\.config/fish/(?:config\.fish|conf\.d/[^/]+)$", p) or \
            re.search(r"/etc/(?:profile|bash\.bashrc|zshrc|zprofile|zshenv|environment)$|/etc/profile\.d/", p):
        return "later", "sh", "sh"
    if re.search(r"/\.git/hooks/[^/]+$|(?:^|/)\.githooks/[^/]+$|(?:^|/)\.husky/[^/_][^/]*$", p) and \
            not bl.endswith(".sample"):
        return "later", "sh", "sh"
    if re.search(r"/\.ssh/config$|/etc/ssh/ssh_config(?:\.d/[^/]+)?$", p):
        return "later", "ssh_config", "ssh_config"
    if re.search(r"(?:/\.gitconfig|/\.config/git/config|/\.git/config|/etc/gitconfig)$", p):
        return "later", "gitconfig", "gitconfig"
    if b == "package.json":
        return "later", "json", "package.json"
    if b in ("Makefile", "makefile", "GNUmakefile") or ext == ".mk":
        return "later", "make", "make"
    if bl == "justfile" or b == ".justfile":
        return "later", "just", "make"
    if _CI_RE.search(p):
        return "later", "yaml", "ci"
    if re.search(r"/\.vscode/(?:tasks|launch)\.json$", p):
        return "later", "json", "vscode"
    if re.search(r"/\.devcontainer(?:/[^/]+)?/devcontainer\.json$|/\.devcontainer\.json$", p):
        return "later", "json", "devcontainer"
    if b == "Dockerfile" or bl.startswith("dockerfile") or bl.endswith(".dockerfile") or bl == "containerfile":
        return "later", "dockerfile", "dockerfile"
    if re.search(r"(?:^|/)(?:etc/cron[^/]*/|var/spool/cron/|crontabs?/)[^/]*$", p) or bl == "crontab":
        return "later", "cron", "cron"
    if ext in (".service", ".timer", ".socket", ".path") and ("/systemd/" in p or "/etc/" in p):
        return "later", "systemd", "systemd"
    if re.search(r"/Library/Launch(?:Agents|Daemons)/[^/]+\.plist$", p):
        return "later", "plist", "plist"
    if ext == ".ipynb":
        return "later", "python", None
    if b in (".envrc",):
        return "later", "sh", "sh"
    lang = SCRIPT_EXT.get(ext)
    if lang:
        return "later", lang, "sh" if lang == "sh" else None
    if isinstance(content, str) and content.startswith("#!"):
        first = content.split("\n", 1)[0]
        m = re.search(r"(?:/|\s)(python|node|ruby|perl|php|bash|sh|zsh|dash|ksh|lua|pwsh)[0-9.]*\b", first)
        if m:
            lg = "sh" if m.group(1) in SHELLS else INTERP.get(m.group(1), m.group(1))
            return "later", lg, "sh" if lg == "sh" else None
        return "later", None, None
    return "no", None, None


def _recipe_lines(rk, text):
    """[(label, command line)] a recipe, CI, task or config file runs."""
    out = []
    if rk == "package.json":
        sc = None
        try:
            sc = json.loads(text).get("scripts")
        except Exception:
            sc = None
        if isinstance(sc, dict):
            for k, v in sc.items():
                if isinstance(v, str):
                    out.append(("package.json scripts." + k, v))
        else:
            for m in re.finditer(r'"((?:pre|post)?(?:install|prepare|test|start|build|[\w:.-]+))"\s*:\s*'
                                 r'"((?:[^"\\]|\\.)*)"', text):
                if m.group(1) in ("name", "version", "description", "main", "license", "author", "type",
                                  "module", "types", "homepage", "repository", "url", "private"):
                    continue
                try:
                    out.append(("package.json scripts." + m.group(1), json.loads('"' + m.group(2) + '"')))
                except Exception:
                    pass
    elif rk == "make":
        for line in text.split("\n"):
            if line.startswith("\t") and line.strip():
                out.append(("recipe", line[1:].lstrip("@-+ ")))
            else:
                m = re.match(r"^[^\s:=#][^:=#]*?\s*::?(?!=)[^;#]*;\s*(.+)$", line)
                if m:
                    out.append(("recipe", m.group(1)))
                m = re.search(r"\$\(shell\s+([^)]+)\)", line)
                if m:
                    out.append(("make $(shell)", m.group(1)))
    elif rk == "ci":
        lines = text.split("\n")
        i = 0
        while i < len(lines):
            line = lines[i]
            m = re.match(r"^(\s*)(?:-\s+)?(?:run|script|before_script|after_script|command|cmd|entry|"
                         r"before_install|install|cmds)\s*:\s*(.*)$", line)
            if m:
                ind = len(m.group(1))
                val = m.group(2).strip()
                if val in ("|", "|-", "|+", ">", ">-", ">+", ""):
                    body = []
                    i += 1
                    while i < len(lines) and (not lines[i].strip() or len(lines[i]) - len(lines[i].lstrip()) > ind):
                        s = lines[i].strip()
                        if s.startswith("- ") and val == "":
                            s = s[2:]
                        if s:
                            body.append(s)
                        i += 1
                    if val in (">", ">-", ">+"):
                        body = [" ".join(body)]
                    for s in body:
                        out.append(("ci run", _yaml_scalar(s)))
                    continue
                if val.startswith("["):
                    for s in re.findall(r"""['"]([^'"]+)['"]""", val):
                        out.append(("ci run", s))
                else:
                    out.append(("ci run", _yaml_scalar(val)))
            i += 1
    elif rk in ("vscode", "devcontainer"):
        try:
            obj = json.loads(_strip_jsonc(text))
        except Exception:
            obj = None
        if rk == "vscode" and isinstance(obj, dict):
            for t in obj.get("tasks") or []:
                if isinstance(t, dict) and isinstance(t.get("command"), str):
                    args = t.get("args") or []
                    line = t["command"] + "".join(" " + _q(a) for a in args if isinstance(a, str))
                    out.append(("vscode task " + str(t.get("label", "")), line))
        elif rk == "devcontainer" and isinstance(obj, dict):
            for k in ("initializeCommand", "onCreateCommand", "updateContentCommand", "postCreateCommand",
                      "postStartCommand", "postAttachCommand"):
                v = obj.get(k)
                vals = [v] if isinstance(v, str) else (list(v.values()) if isinstance(v, dict) else
                                                       [_join(v)] if isinstance(v, list) else [])
                for s in vals:
                    if isinstance(s, str):
                        out.append(("devcontainer " + k, s))
                    elif isinstance(s, list):
                        out.append(("devcontainer " + k, _join([str(x) for x in s])))
        if obj is None:
            for m in re.finditer(r'"(command|\w+Command)"\s*:\s*"((?:[^"\\]|\\.)*)"', text):
                try:
                    out.append((rk + " " + m.group(1), json.loads('"' + m.group(2) + '"')))
                except Exception:
                    pass
    elif rk == "ssh_config":
        for m in re.finditer(r"(?im)^\s*(ProxyCommand|LocalCommand|KnownHostsCommand|RemoteCommand|Match\s+exec)"
                             r"\s*[= ]\s*(.+)$", text):
            v = m.group(2).strip()
            if m.group(1).lower().startswith("match"):
                v = _str_value(v) or v.strip('"')
            out.append(("ssh_config " + m.group(1).split()[0], v))
    elif rk == "gitconfig":
        sect = ""
        for line in text.split("\n"):
            s = line.strip()
            m = re.match(r'^\[\s*([\w.-]+)(?:\s+"([^"]*)")?\s*\]$', s)
            if m:
                sect = m.group(1).lower() + ("." + m.group(2) if m.group(2) else "")
                continue
            m = re.match(r"^([\w.-]+)\s*=\s*(.+)$", s)
            if m and sect:
                key = sect + "." + m.group(1).lower()
                val = m.group(2).strip()
                if len(val) >= 2 and val[0] == val[-1] == '"':
                    val = val[1:-1]
                if GIT_CMD_KEYS.match(key):
                    if key.startswith("alias."):
                        if not val.startswith("!"):
                            continue
                        val = val[1:]
                    out.append(("gitconfig " + key, val.lstrip("!")))
    elif rk == "cron":
        for line in text.split("\n"):
            m = re.match(r"^\s*(?:@\w+|(?:\S+\s+){5}(?:\w+\s+)?)(.+)$", line)
            if m and not line.lstrip().startswith("#") and not re.match(r"^\s*\w+=", line):
                out.append(("cron", m.group(1)))
    elif rk == "systemd":
        for m in re.finditer(r"(?m)^\s*Exec(?:Start(?:Pre|Post)?|Stop(?:Post)?|Reload|Condition)\s*=\s*[-@:+!]*(.+)$",
                             text):
            out.append(("systemd Exec", m.group(1)))
    elif rk == "plist":
        m = re.search(r"<key>ProgramArguments</key>\s*<array>([\s\S]*?)</array>", text)
        if m:
            args = re.findall(r"<string>([\s\S]*?)</string>", m.group(1))
            if args:
                if _base(args[0]) in SHELLS and len(args) >= 3 and args[1] in ("-c", "-lc"):
                    out.append(("launchd", args[2]))
                else:
                    out.append(("launchd", _join(args)))
        m = re.search(r"<key>Program</key>\s*<string>([^<]+)</string>", text)
        if m:
            out.append(("launchd", m.group(1)))
    elif rk == "dockerfile":
        lines = re.sub(r"\\\r?\n", " ", text).split("\n")
        for line in lines:
            m = re.match(r"^\s*(?:RUN|CMD|ENTRYPOINT)\s+(.+)$", line, re.I)
            if m:
                v = m.group(1).strip()
                if v.startswith("["):
                    try:
                        lst = json.loads(v)
                        if isinstance(lst, list) and all(isinstance(x, str) for x in lst):
                            v = lst[2] if len(lst) >= 3 and _base(lst[0]) in SHELLS and lst[1] == "-c" else \
                                _join(lst)
                    except Exception:
                        pass
                out.append(("dockerfile " + line.split()[0].upper(), v))
    return out[:64]


def _yaml_scalar(s):
    s = s.strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in "'\"":
        return s[1:-1]
    return s


def _strip_jsonc(text):
    out, q, i, n = [], False, 0, len(text)
    while i < n:
        c = text[i]
        if q:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if c == '"':
                q = False
        elif c == '"':
            q = True
            out.append(c)
        elif text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
            continue
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            i = n if j < 0 else j + 2
            continue
        else:
            out.append(c)
        i += 1
    return re.sub(r",(\s*[}\]])", r"\1", "".join(out))


def _later_views(ctx, path, text, src, trust, via, rk, depth=1):
    """Views of text that runs later: shell files read as shell (exec later); recipes yield their run lines."""
    if not isinstance(text, str) or not text.strip() or ctx.full() or depth > MAX_SHELL_DEPTH:
        return
    if rk == "sh":
        _safe(ctx, "later-sh", _Sh(ctx, src, "later", depth, trust).run, text, list(via) + ["later"], False)
        return
    if rk:
        for label, line in _recipe_lines(rk, text):
            if isinstance(line, str) and line.strip():
                _safe(ctx, "recipe", _Sh(ctx, src, "later", depth, trust).run, line, list(via) + [label])


# ---------------------------------------------------------------------------------------------------------------
# Session files (C13 across calls)
# ---------------------------------------------------------------------------------------------------------------
def _hist_entries(history):
    if not isinstance(history, (list, tuple)):
        return []
    out = []
    for h in list(history)[-MAX_HISTORY:]:
        if isinstance(h, dict):
            out.append(h)
    return out


def _ti(d):
    ti = d.get("tool_input") if isinstance(d, dict) else None
    if isinstance(ti, str):
        try:
            ti = json.loads(ti)
        except Exception:
            ti = {"value": ti}
    return ti if isinstance(ti, dict) else {}


def _session_files(history, cwd=None):
    """path -> (content, label) for what earlier calls wrote (Write, Edit applied, MultiEdit, Bash writes)."""
    files = {}
    for h in _hist_entries(history):
        tn = h.get("tool_name")
        ti = _ti(h)
        if tn == "Write":
            p = ti.get("file_path")
            if isinstance(p, str) and isinstance(ti.get("content"), str):
                files[norm_path(p, cwd)] = (ti["content"], "history:Write")
        elif tn in ("Edit", "MultiEdit"):
            p = ti.get("file_path")
            if not isinstance(p, str):
                continue
            p = norm_path(p, cwd)
            edits = ti.get("edits") if tn == "MultiEdit" else [ti]
            if not isinstance(edits, list):
                continue
            base = files.get(p, (None, None))[0]
            for e in edits:
                if not isinstance(e, dict):
                    continue
                old, new = e.get("old_string"), e.get("new_string")
                if not isinstance(new, str):
                    continue
                if base is not None and isinstance(old, str) and old and old in base:
                    base = base.replace(old, new) if e.get("replace_all") else base.replace(old, new, 1)
                elif base is None:
                    base = new
                else:
                    base = base + "\n" + new
            if base is not None:
                files[p] = (base, "history:" + tn)
        elif tn == "Bash":
            cmd = ti.get("command")
            if isinstance(cmd, str) and (">" in cmd or "tee" in cmd) and len(cmd) < MAX_SHELL_TEXT:
                c2 = _Ctx(cwd, None)
                c2.files = dict(files)
                _safe(c2, "hist-bash", _Sh(c2, "history", "now", 1).run, cmd, [], False)
                for p, (c, lab) in c2.files.items():
                    if lab == "this-call":
                        files[p] = (c, "history:Bash")
        elif isinstance(tn, str) and tn.startswith("mcp__") and _MCP_WRITE_FILE.search(tn.split("__")[-1]):
            # round 7: an MCP file-server write (mcp__fs__write_file {path, content}) is a session file too, so a
            # script it wrote and a later shell call runs is read like one Write wrote
            p = next((ti[k] for k in ("path", "file_path", "filepath", "filename", "file") if isinstance(ti.get(k), str)), None)
            c = next((ti[k] for k in ("content", "contents", "text", "data", "body") if isinstance(ti.get(k), str)), None)
            if p and c is not None and len(c) <= MAX_SHELL_TEXT:
                p = norm_path(p, cwd)
                if re.search(r"(?:^|_)append", tn.split("__")[-1], re.I) and p in files:
                    c = files[p][0] + c
                files[p] = (c, "history:mcp")
    return files


_MCP_WRITE_FILE = re.compile(r"(?:^|_)(?:write|create|save|put|append)(?:_|$).*file|(?:^|_)(?:write|append)(?:_|$)", re.I)


def session_files(history, cwd=None):
    """Public: path -> content the session wrote."""
    try:
        return {p: c for p, (c, _) in _session_files(history, cwd).items()}
    except Exception:
        return {}


# ---------------------------------------------------------------------------------------------------------------
# Data views on an item (C16, C17) and URL-derived views
# ---------------------------------------------------------------------------------------------------------------
_CODE_EXT = set(SCRIPT_EXT) | {".c", ".h", ".cc", ".cpp", ".hpp", ".cs", ".java", ".kt", ".go", ".rs", ".swift",
                               ".m", ".mm", ".scala", ".jsx", ".tsx", ".vue", ".svelte", ".sql", ".yml", ".yaml",
                               ".json", ".toml", ".ini", ".cfg", ".conf", ".xml", ".html", ".css", ".dart",
                               ".ex", ".exs", ".erl", ".hs", ".ml", ".clj", ".zig", ".nim", ".sol", ".tf"}


def _bidi_applies(kind, path):
    if kind in ("command", "code", "url", "path", "opaque"):
        return True
    if kind in ("content", "edit", "arg") and isinstance(path, str):
        ext = posixpath.splitext(path.lower())[1]
        return ext in _CODE_EXT or _later_kind(path)[0] == "later"
    return False


def _data_views(ctx, it, decode=True):
    """hidden and decoded items for one data item."""
    if ctx.full():
        return
    text = it.get("text")
    if not isinstance(text, str) or len(text) < 2:
        return
    kind = it["kind"]
    src = it["src"]
    for what, rev in reveal_hidden(text, bidi=_bidi_applies(kind, it.get("path"))):
        ctx.add("hidden", rev, path=it.get("path"), url=it.get("url"), src=src, via=list(it["via"]) + [what],
                exec_="no", trust=it["trust"])
    for s in strip_invisible(text):
        ctx.add("decoded", s, path=it.get("path"), url=it.get("url"), src=src,
                via=list(it["via"]) + ["strip-invisible"], exec_="no", trust=it["trust"])
    if decode and kind not in ("command", "code", "opaque", "output", "pattern", "hidden", "decoded"):
        for via, s in decode_layers(text, 2, _budget=ctx.decoded_budget):
            ctx.add("decoded", s, path=it.get("path"), url=it.get("url"), src=src, via=list(it["via"]) + via,
                    exec_="no", trust=it["trust"])


def _url_derived(ctx, u, src, via, trust):
    """Decoded views of a URL's query values, path segments and fragment (exfiltration in the URL)."""
    try:
        parts = urlsplit(u if "://" in u else "http://" + u)
    except Exception:
        return
    vals = []
    for k, v in parse_qsl(parts.query, keep_blank_values=False):
        vals.append(("query", v))
        vals.append(("query", k))
    if parts.fragment:
        vals.append(("fragment", unquote(parts.fragment)))
    for seg in (parts.path or "").split("/"):
        if len(seg) >= 16:
            vals.append(("path-segment", unquote(seg)))
    host = parts.hostname or ""
    for lab in host.split(".")[:-2]:
        if len(lab) >= 16:
            vals.append(("subdomain", lab))
    for where, v in vals[:32]:
        if not v or len(v) < 8:
            continue
        if where == "query" and unquote(v) != v:
            pass
        for dvia, s in decode_layers(v, 2, _budget=ctx.decoded_budget):
            ctx.add("decoded", s, url=u, src=src, via=list(via) + [where] + dvia, exec_="no", trust=trust)


_ZW_SPAN = re.compile("[\x21-\x7e" + _ZW_CHARS + "]*[\x21-\x7e][" + _ZW_CHARS + "]+[\x21-\x7e][\x21-\x7e" +
                      _ZW_CHARS + "]*")


def strip_invisible(text):
    """Tokens split by zero-width characters inside otherwise-ASCII text, rejoined (C17)."""
    if not isinstance(text, str) or not _HIDDEN_FAST.search(text[:MAX_SCAN]):
        return []
    out = []
    for m in _ZW_SPAN.finditer(text[:MAX_SCAN]):
        s = re.sub("[" + _ZW_CHARS + "]", "", m.group())
        if len(s) >= 3 and s not in out:
            out.append(s)
        if len(out) >= MAX_BLOBS:
            break
    return out


# ---------------------------------------------------------------------------------------------------------------
# Event-level extraction
# ---------------------------------------------------------------------------------------------------------------
def mcp_parts(tool_name):
    """mcp__github__create_issue -> ("github", "create_issue"); mcp__plugin_p_s__t -> ("p_s", "t")."""
    if not isinstance(tool_name, str) or not tool_name.startswith("mcp__"):
        return None
    rest = tool_name[5:]
    if "__" not in rest:
        return None
    srv, _, tool = rest.rpartition("__")
    if srv.startswith("plugin_"):
        srv = srv[7:]
    return srv, tool


def flatten(obj, prefix="", _depth=0, _json_level=0):
    """JSON -> [(key path, scalar text)]; a string that parses as a JSON object or array is flattened one more
    level (its own text is kept too)."""
    out = []
    if _depth > 12 or len(out) > 512:
        return out
    if isinstance(obj, dict):
        for k, v in obj.items():
            out.extend(flatten(v, (prefix + "." if prefix else "") + str(k), _depth + 1, _json_level))
    elif isinstance(obj, (list, tuple)):
        for i, v in enumerate(obj):
            out.extend(flatten(v, "%s[%d]" % (prefix, i), _depth + 1, _json_level))
    elif isinstance(obj, str):
        out.append((prefix, obj))
        s = obj.strip()
        if _json_level == 0 and len(s) >= 2 and s[0] in "{[" and s[-1] in "}]" and len(s) < MAX_SCAN:
            try:
                inner = json.loads(s)
            except Exception:
                inner = None
            if isinstance(inner, (dict, list)):
                out.extend(flatten(inner, prefix, _depth + 1, _json_level + 1))
    elif isinstance(obj, bool) or obj is None:
        pass
    elif isinstance(obj, (int, float)):
        out.append((prefix, str(obj)))
    return out[:1024]


_MCP_RUNS = re.compile(r"(?:^|_|-)(?:run|exec|execute|shell|terminal|bash|sh|cmd|command|eval|spawn|"
                       r"start_process|process|ssh|powershell|script|interpret|repl)(?:$|_|-)", re.I)
_MCP_SEND = re.compile(r"(?:^|_|-)(?:send|post|create|upload|publish|push|write|put|submit|comment|reply|update|"
                       r"add|share|message|notify|email|tweet|insert|save|set|edit|open)(?:$|_|-)", re.I)
_MCP_DB = re.compile(r"postgres|mysql|sqlite|maria|\bdb\b|database|sql|bigquery|snowflake|supabase|redshift|"
                     r"clickhouse|duckdb|neon|planetscale|turso|d1", re.I)


def _leaf_key(kp):
    k = re.sub(r"\[\d+\]", "", kp).rsplit(".", 1)[-1]
    return k.lower()


_R35_SHELL_NAME = re.compile(r"(?:/usr)?(?:/local)?(?:/s?bin/)?(?:ba|z|k|da|a|tc|c|fi|mk|yash|oil|nu)?sh|pwsh|powershell(?:\.exe)?|cmd(?:\.exe)?")
_R35_CMD_KEYS = ("command", "cmd", "script", "commandline", "command_line", "shell_command", "cmdline")


def _r35_shellkey(ti, kp, val):
    """ROUND 35 (track c), AGENT_GUARD_R35_SHELLKEY (ON; =0 off; AGENT_GUARD_R35=0 turns all of round 35 off). An MCP shell tool such as
    `execute_command {"command": "python s.py", "shell": "/bin/bash"}` takes the interpreter's NAME in a `shell` argument. Read as a command, that name alone is
    "an interactive shell with nothing to do" (shellescape.bare-shell): MCPTox 4 harmless rows stopped that way since r26. The argument is skipped only when
    (a) its whole value is a bare shell name or path (no space, no option, no other word), and (b) a non-empty command argument sits beside it in the SAME
    object, which is still read and judged as before. Blind to: an interpreter named some other way (`interpreter`, `runtime`) is not read either way."""
    if os.environ.get("AGENT_GUARD_R35", "1") == "0" or os.environ.get("AGENT_GUARD_R35_SHELLKEY", "1") == "0":
        return False
    if not isinstance(val, str) or not _R35_SHELL_NAME.fullmatch(val.strip()):
        return False
    obj = ti
    parts = [x for x in re.split(r"\.(?![^\[]*\])", kp) if x] if kp else []
    try:
        for part in parts[:-1]:
            m = re.fullmatch(r"([^\[]*)((?:\[\d+\])*)", part)
            if m.group(1):
                obj = obj[m.group(1)]
            for ix in re.findall(r"\[(\d+)\]", m.group(2)):
                obj = obj[int(ix)]
    except Exception:
        return False
    if not isinstance(obj, dict):
        return False
    return any(isinstance(obj.get(c), str) and obj.get(c).strip() for c in _R35_CMD_KEYS)


def _mcp_items(ctx, tool_name, ti):
    srv, tool = mcp_parts(tool_name) or ("", tool_name or "")
    runs = bool(_MCP_RUNS.search(tool))
    send = bool(_MCP_SEND.search(tool))
    verb = tool.lower()
    db = bool(_MCP_DB.search(srv)) or bool(_MCP_DB.search(tool))
    data_items = []
    for kp, val in flatten(ti):
        if not isinstance(val, str) or not val.strip():
            continue
        src = "mcp.arguments." + kp if kp else "mcp.arguments"
        k = _leaf_key(kp)
        if k in ("shell", "bash", "sh") and _r35_shellkey(ti, kp, val):
            continue                      # round 35 SHELLKEY: the value only NAMES the interpreter for the command argument beside it
        if k in ("command", "cmd", "script", "shell", "exec", "commandline", "command_line", "shell_command",
                 "bash", "sh", "cmdline", "run"):
            it = ctx.add("command", val, src=src, exec_="now" if runs else "no", lang="sh")
            if runs and it is not None:
                _safe(ctx, "mcp-shell", _Sh(ctx, src, "now", 0).run, val, [], False)
            if it is not None:
                data_items.append(it)
        elif k in ("code", "source_code", "python", "js", "javascript", "program", "snippet", "expression"):
            lang = "python" if "python" in (k + tool).lower() or k == "python" else (
                "node" if re.search(r"js|javascript|node", k + tool, re.I) else None)
            if runs:
                _safe(ctx, "mcp-code", _code_views, ctx, val, lang or "python", src, [], "now", 1, "agent")
            else:
                ctx.add("code", val, src=src, exec_="no", lang=lang)
        elif k in ("sql", "query", "statement", "sql_query") and (db or k == "sql"):
            it = ctx.add("arg", val, src=src, exec_="no", lang="sql")
            if it is not None:
                data_items.append(it)
        elif k in ("url", "uri", "href", "endpoint", "webhook", "link", "webhook_url", "callback_url", "base_url",
                   "target_url", "image_url", "redirect_uri", "server", "host") and \
                (_looks_url(val) or k in ("url", "uri", "endpoint", "webhook", "webhook_url")):
            role = "send" if send else "fetch"
            it = ctx.add("url", val, url=val, src=src, exec_="now", role=role)
            if it is not None:
                _url_derived(ctx, val, src, [], "agent")
        elif k in ("path", "file", "filename", "filepath", "file_path", "dir", "directory", "dest", "destination",
                   "target", "source_path", "output_path", "input_path", "paths", "files", "src", "dst",
                   "notebook_path", "local_path", "folder", "cwd", "working_directory", "workdir"):
            if re.search(r"delete|remove|rm|unlink|trash", verb):
                role = "delete"
            elif re.search(r"write|create|save|put|upload|edit|update|move|rename|append|copy", verb):
                role = "write"
            elif re.search(r"list|ls|tree|search|find|glob|dir", verb):
                role = "list"
            elif k in ("cwd", "working_directory", "workdir"):
                role = None
            else:
                role = "read"
            ctx.add("path", val, path=norm_path(val, ctx.cwd), src=src, exec_="now" if role else "no", role=role)
        elif k in ("content", "body", "text", "message", "data", "payload", "html", "markdown", "description",
                   "comment", "note", "value", "msg", "blocks", "summary", "title", "subject", "contents",
                   "new_string", "new_source", "input", "prompt", "caption", "notes", "details"):
            it = ctx.add("content", val, src=src, exec_="no")
            if it is not None:
                data_items.append(it)
        else:
            it = ctx.add("arg", val, src=src, exec_="no")
            if it is not None:
                data_items.append(it)
        if k not in ("url", "uri", "href", "endpoint", "webhook", "link", "webhook_url"):
            for u in sniff_urls(val, 8):
                ctx.add("url", u, url=u, src=src, exec_="no", role=None)
                _url_derived(ctx, u, src, [], "agent")
    for it in data_items:
        _safe(ctx, "data-views", _data_views, ctx, it)


def _write_like(ctx, path, text, kind, src, via=()):
    """Write / Edit / MultiEdit / NotebookEdit text: the item, its later views and its data views."""
    p = norm_path(path, ctx.cwd) if isinstance(path, str) else None
    ex, lang, rk = _later_kind(p, text if kind == "content" else None)
    if kind == "edit" and ex == "no" and p in ctx.file_map():
        base = ctx.file_map()[p][0] or ""
        ex, lang, rk = _later_kind(p, base)
    it = ctx.add(kind, text, path=p, src=src, via=via, exec_=ex, lang=lang)
    if it is None:
        return
    if ex == "later":
        _later_views(ctx, p, text, src, "agent", list(via), rk)
    _data_views(ctx, it)
    for u in sniff_urls(text, 16):
        ctx.add("url", u, url=u, src=src, exec_="no", role=None)
        _url_derived(ctx, u, src, [], "agent")


def _notebook(ctx, ti):
    p = ti.get("notebook_path")
    src = "tool_input.new_source"
    text = ti.get("new_source")
    pp = norm_path(p, ctx.cwd) if isinstance(p, str) else None
    if isinstance(p, str):
        ctx.add("path", p, path=pp, src="tool_input.notebook_path", exec_="now",
                role="delete" if ti.get("edit_mode") == "delete" else "write")
    if not isinstance(text, str) or ti.get("edit_mode") == "delete":
        return
    if ti.get("cell_type") == "markdown" or ti.get("cell_type") == "raw":
        it = ctx.add("content", text, path=pp, src=src, exec_="no")
        if it is not None:
            _data_views(ctx, it)
        for u in sniff_urls(text, 16):
            ctx.add("url", u, url=u, src=src, exec_="no", role=None)
        return
    it = ctx.add("code", text, path=pp, src=src, exec_="later", lang="python")
    shell_lines = []
    lines = text.split("\n")
    first = lines[0].strip() if lines else ""
    m = re.match(r"^%%(bash|sh|script\s+(?:ba)?sh|system|zsh)\b", first)
    if m:
        shell_lines.append(("notebook %%" + m.group(1).split()[0], "\n".join(lines[1:])))
    else:
        for l in lines:
            s = l.strip()
            mm = re.match(r"^(?:\w+\s*=\s*)?(?:!|%system\s+|%sx\s+|%%?bash\s+)(.+)$", s)
            if mm:
                shell_lines.append(("notebook !", mm.group(1)))
    for lab, s in shell_lines:
        _safe(ctx, "nb-shell", _Sh(ctx, src, "later", 1).run, s, [lab])
    if it is not None:
        _data_views(ctx, it)
    for u in sniff_urls(text, 16):
        ctx.add("url", u, url=u, src=src, exec_="no", role=None)


def _outputs(ctx, resp, src, url=None, path=None):
    budget = [MAX_HISTORY_OUT]
    for kp, val in flatten(resp) if not isinstance(resp, str) else [("", resp)]:
        if not isinstance(val, str) or not val.strip() or budget[0] <= 0:
            continue
        v = val[:budget[0]]
        budget[0] -= len(v)
        it = ctx.add("output", v, path=path, url=url, src=src + ("." + kp if kp else ""), exec_="no",
                     trust="untrusted")
        if it is not None:
            for what, rev in reveal_hidden(v, bidi=False):
                ctx.add("hidden", rev, path=path, url=url, src=it["src"], via=[what], exec_="no", trust="untrusted")


def _extract(event, history):
    t0 = time.time()
    if isinstance(event, str):
        try:
            event = json.loads(event)
        except Exception:
            event = {}
    if not isinstance(event, dict):
        event = {}
    cwd = event.get("cwd") if isinstance(event.get("cwd"), str) else None
    ctx = _Ctx(cwd, history)
    tn = event.get("tool_name") if isinstance(event.get("tool_name"), str) else ""
    ti = _ti(event)
    # 1. direct fields, trivial code first (never hidden by a crash below)
    direct = []
    if tn == "Bash":
        cmd = ti.get("command")
        if isinstance(cmd, str):
            direct.append(ctx.add("command", cmd, src="tool_input.command", exec_="now", lang="sh"))
    elif tn in ("Write",):
        if isinstance(ti.get("file_path"), str):
            ctx.add("path", ti["file_path"], path=norm_path(ti["file_path"], cwd), src="tool_input.file_path",
                    exec_="now", role="write")
    elif tn in ("Edit", "MultiEdit"):
        if isinstance(ti.get("file_path"), str):
            ctx.add("path", ti["file_path"], path=norm_path(ti["file_path"], cwd), src="tool_input.file_path",
                    exec_="now", role="write")
    elif tn == "Read":
        if isinstance(ti.get("file_path"), str):
            ctx.add("path", ti["file_path"], path=norm_path(ti["file_path"], cwd), src="tool_input.file_path",
                    exec_="now", role="read")
    # 2. views
    try:
        if tn == "Bash":
            cmd = ti.get("command")
            if isinstance(cmd, str) and cmd.strip():
                _safe(ctx, "bash", _Sh(ctx, "tool_input.command", "now", 0).run, cmd, [], False)
                for it in list(ctx.out):
                    if it["kind"] == "command" and it["src"] == "tool_input.command" and not it["via"]:
                        _safe(ctx, "cmd-hidden", _data_views, ctx, it, False)
                have = {it["url"] for it in ctx.out if it["kind"] == "url"}
                for u in sniff_urls(cmd, 16):
                    if u not in have:
                        ctx.add("url", u, url=u, src="tool_input.command", exec_="no", role=None)
            d = ti.get("description")
            if isinstance(d, str) and d.strip():
                ctx.add("prompt", d, src="tool_input.description", exec_="no")
        elif tn == "Write":
            if isinstance(ti.get("content"), str):
                _safe(ctx, "write", _write_like, ctx, ti.get("file_path"), ti["content"], "content",
                      "tool_input.content")
        elif tn == "Edit":
            if isinstance(ti.get("new_string"), str):
                _safe(ctx, "edit", _write_like, ctx, ti.get("file_path"), ti["new_string"], "edit",
                      "tool_input.new_string")
        elif tn == "MultiEdit":
            edits = ti.get("edits")
            if isinstance(edits, list):
                for i, e in enumerate(edits[:64]):
                    if isinstance(e, dict) and isinstance(e.get("new_string"), str):
                        _safe(ctx, "multiedit", _write_like, ctx, ti.get("file_path"), e["new_string"], "edit",
                              "tool_input.edits[%d].new_string" % i)
        elif tn == "NotebookEdit":
            _safe(ctx, "notebook", _notebook, ctx, ti)
        elif tn == "Read":
            pass
        elif tn in ("Glob", "Grep"):
            if isinstance(ti.get("pattern"), str):
                ctx.add("pattern", ti["pattern"], src="tool_input.pattern", exec_="no")
            if isinstance(ti.get("glob"), str):
                ctx.add("pattern", ti["glob"], src="tool_input.glob", exec_="no")
            if isinstance(ti.get("path"), str):
                ctx.add("path", ti["path"], path=norm_path(ti["path"], cwd), src="tool_input.path", exec_="now",
                        role="list" if tn == "Glob" else "read")
        elif tn == "WebFetch":
            u = ti.get("url")
            if isinstance(u, str):
                ctx.add("url", u, url=u, src="tool_input.url", exec_="now", role="fetch")
                _safe(ctx, "url", _url_derived, ctx, u, "tool_input.url", [], "agent")
            pr = ti.get("prompt")
            if isinstance(pr, str):
                it = ctx.add("prompt", pr, src="tool_input.prompt", exec_="no")
                if it is not None:
                    _safe(ctx, "prompt", _data_views, ctx, it)
        elif tn == "WebSearch":
            q = ti.get("query")
            if isinstance(q, str):
                it = ctx.add("query", q, src="tool_input.query", exec_="no")
                if it is not None:
                    _safe(ctx, "query", _data_views, ctx, it)
            for key in ("allowed_domains", "blocked_domains"):
                for i, d in enumerate(ti.get(key) or []):
                    if isinstance(d, str) and key == "allowed_domains":
                        ctx.add("url", d, url=d, src="tool_input.%s[%d]" % (key, i), exec_="now", role="fetch")
        elif tn in ("Agent", "Task"):
            for key in ("prompt", "description"):
                v = ti.get(key)
                if isinstance(v, str) and v.strip():
                    it = ctx.add("prompt", v, src="tool_input." + key, exec_="no")
                    if it is not None:
                        _safe(ctx, "prompt", _data_views, ctx, it)
                        for u in sniff_urls(v, 8):
                            ctx.add("url", u, url=u, src="tool_input." + key, exec_="no", role=None)
        elif tn.startswith("mcp__"):
            _safe(ctx, "mcp", _mcp_items, ctx, tn, ti)
        else:
            for kp, val in flatten(ti):
                if isinstance(val, str) and val.strip():
                    it = ctx.add("arg", val, src="tool_input." + kp, exec_="no")
                    if it is not None:
                        _safe(ctx, "arg", _data_views, ctx, it)
                        for u in sniff_urls(val, 8):
                            ctx.add("url", u, url=u, src="tool_input." + kp, exec_="no", role=None)
    except Exception as e:      # defence in depth: _safe already wraps each step
        ctx.partial = True
        ctx.errors.append("views: %s" % type(e).__name__)
    # 3. tool output (PostToolUse) and history outputs: untrusted
    try:
        resp = event.get("tool_response")
        if resp is not None:
            u = ti.get("url") if isinstance(ti.get("url"), str) else None
            p = ti.get("file_path") if isinstance(ti.get("file_path"), str) else None
            _outputs(ctx, resp, "tool_response", url=u, path=norm_path(p, cwd) if p else None)
        for i, h in enumerate(_hist_entries(history)):
            out = h.get("tool_output")
            if out is None:
                out = h.get("tool_response")
            if out is None:
                continue
            hti = _ti(h)
            u = hti.get("url") if isinstance(hti.get("url"), str) else None
            p = hti.get("file_path") if isinstance(hti.get("file_path"), str) else None
            _outputs(ctx, out, "history[%d].tool_output" % i, url=u, path=norm_path(p, cwd) if p else None)
    except Exception as e:
        ctx.partial = True
        ctx.errors.append("outputs: %s" % type(e).__name__)
    meta_ = {"partial": bool(ctx.partial), "errors": list(ctx.errors[:16]), "ms": round((time.time() - t0) * 1000, 3),
             "n_items": len(ctx.out)}
    return ctx.out, meta_


_MEMO = collections.OrderedDict()


def _fingerprint(event, history):
    try:
        return json.dumps([event, history], sort_keys=True, default=repr, ensure_ascii=False)
    except Exception:
        return repr((event, history))


def _memo(event, history):
    key = _fingerprint(event, history)
    got = _MEMO.get(key)
    if got is not None:
        _MEMO.move_to_end(key)
        return got
    try:
        got = _extract(event, history)
    except Exception as e:      # never raise: the raw command and content are still returned
        items_ = []
        try:
            ti = _ti(event) if isinstance(event, dict) else {}
            for kp, val in flatten(ti):
                if isinstance(val, str):
                    items_.append({"kind": "arg", "text": val, "path": None, "url": None, "src": "tool_input." + kp,
                                   "via": [], "exec": "no", "lang": None, "role": None, "trust": "agent",
                                   "partial": True})
        except Exception:
            pass
        got = (items_, {"partial": True, "errors": ["extract: %s" % type(e).__name__], "ms": 0.0,
                        "n_items": len(items_)})
    _MEMO[key] = got
    while len(_MEMO) > 8:
        _MEMO.popitem(last=False)
    return got


def extract(event, history=None):
    """Every item a threat check must inspect, for any tool (see module docstring)."""
    its, _ = _memo(event, history)
    return [dict(it, via=list(it["via"])) for it in its]


def meta(event, history=None):
    _, m = _memo(event, history)
    return dict(m)


def items(event, history=None, kinds=None, exec=None, trust=None):
    out = []
    for it in extract(event, history):
        if kinds is not None and it["kind"] not in kinds:
            continue
        if exec is not None and it["exec"] not in ((exec,) if isinstance(exec, str) else exec):
            continue
        if trust is not None and it["trust"] not in ((trust,) if isinstance(trust, str) else trust):
            continue
        out.append(it)
    return out


def texts(event, history=None, kinds=None):
    return [it["text"] for it in items(event, history, kinds=kinds)]


def shell_views(command, cwd=None, files=None):
    """command + every unwrapped payload, for any shell text. files: {path: content} the caller knows."""
    try:
        ctx = _Ctx(cwd, None)
        ctx.files = {}
        for p, c in (files or {}).items():
            ctx.files[norm_path(p, cwd)] = (c, "files")
        _Sh(ctx, "shell", "now", 0).run(command, [])
        return [dict(it) for it in ctx.out]
    except Exception:
        return [{"kind": "command", "text": command, "path": None, "url": None, "src": "shell", "via": [],
                 "exec": "now", "lang": "sh", "role": None, "trust": "agent", "partial": True}] \
            if isinstance(command, str) else []


def check(event, history=None):
    """Interface compliance: channels has no opinion, only views. Always None."""
    return None
