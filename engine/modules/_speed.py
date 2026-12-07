"""modules/_speed.py: round 40 (speed). Speeds up the PURE text helpers of the vendored base_guard_v22.py after it is loaded, without editing that file
(it stays byte for byte agent-guard-bench's guard.py; tests/integration_test.py still proves it). Every change here returns what v22's own function returns, and
tests/round39_speed_test.py proves it (fuzz against the original, the real-size scripts, the same verdicts before and after).

WHY. v22 reads a script file the call runs (base_guard_v22._disk_script) by judging its WHOLE text, and judging walks the same large texts again and again: on
the deploy script (342 KB) v22 called _segments3 29,589 times on 569 distinct texts, _tokens 132,379 times on 1,611, _ctx 10,054 times on 299, and rebuilt a 16-entry
bracket table 1,015 times for 37 texts (cProfile, 2026-11-30). v30 (base_guard_v30.py, "version 25s") already memoises these for exactly that reason; v22 never did.

WHAT IT DOES (five things; AGENT_GUARD_SPEED=0 turns all five off).
 1. MEMO. The twelve helpers in PURE_V22 (_ctx, _tokens, _segments3, _heredoc_bodies, _newlines_to_seps, _brace_pass, _strip_comments, _strip_heredocs, _join_pass, _ansi_pass,
    _ifs_pass, _sh_top_level) return what the original returns, from a dict keyed by the argument text (a changed text is a different key). A list result is handed back as a
    fresh copy (a caller that edits its list cannot edit the cached one); a str is immutable and handed back as is. An exception is never cached. The memo stops growing past
    MAX_CHARS characters of keys (it then answers from the original, unmemoised): one huge script cannot hold unbounded memory. Each name is on the list only because
    tests/round39_speed_test.py (S2) walks the AST of it and of every v22 function it can call and finds no read of the disk, the environment or the clock and no write to a
    module-level cell: a memo is only exact for a function of its text. (_ungroup and _unroll_read_loops read the folder and the mktemp counter: NOT memoised; the test checks that
    its audit can tell.)
 2. _close_long keeps v22's own code and ONE change, the one v30 made: its 16-entry table cache, cleared whenever it filled (every table then rebuilt, and every scan
    count reset), becomes 4096 entries / 8 Mi characters. Its answers do not depend on the cache (a scan and a table give the same answer, v22's own docstring).
 3. _ctx for a text of 64 characters or more is built by jumping from one quote or backslash to the next (a regex finds them) and filling the stretch between with one
    value; the state machine is v22's, line for line (ctx_fast). Shorter texts keep v22's own loop.
 4. _close_table is filled in runs the same way (a character that is not a quote, a backslash or one of the two brackets copies the three answers of the character after
    it, so a stretch of them is one slice); only the others are computed, by v22's own rules (close_table_fast).
 5. _tokens reads tokens with regular expressions instead of shlex one character at a time (tokens_fast: base_guard_v30.py's own _split_words, copied: v30 is byte-pinned and not
    imported from). Fuzzed equal to shlex on 60,000 adversarial texts in the test, including the texts shlex rejects (None).
Blind to: a helper that is NOT in the lists below (it keeps its old cost); a call whose first argument is not a str (it goes to the original unchanged).
Python 3 standard library only."""
import os
import re

MAX_CHARS = 8 * 1024 * 1024
FAST_MIN = 64

# (name, kind): kind "list" = returns a list to copy, "none_or_list" = None or a list
PURE_V22 = [("_ctx", "list"), ("_tokens", "none_or_list"), ("_segments3", "list"), ("_heredoc_bodies", "list"),
            ("_newlines_to_seps", "same"), ("_brace_pass", "same"), ("_strip_comments", "same"), ("_strip_heredocs", "same"), ("_join_pass", "same"), ("_ansi_pass", "same"),
            ("_ifs_pass", "same"), ("_sh_top_level", "same")]
# kind "same": the answer is a str (immutable), handed out as is.

_SPECIAL = re.compile(r"[\\'\"]")


def ctx_fast(text):
    """v22's _ctx (0 unquoted, 1 inside single quotes, 2 inside double quotes, 3 escaped), a stretch at a time. -> a new list of ints, equal to v22's."""
    n = len(text)
    out = bytearray(n)
    q, pos, i = 0, 0, 0
    search = _SPECIAL.search
    while True:
        m = search(text, i)
        if m is None:
            break
        k = m.start()
        c = text[k]
        if q == 1:
            if c != "'":
                i = k + 1                       # a backslash or a double quote inside single quotes is plain
                continue
            if k + 1 > pos:
                out[pos:k + 1] = b"\x01" * (k + 1 - pos)      # the closing quote is read inside the quotes
            pos = i = k + 1
            q = 0
        elif c == "'" and q == 2:
            i = k + 1                           # a single quote inside double quotes is plain
            continue
        else:
            if q and k > pos:
                out[pos:k] = bytes((q,)) * (k - pos)
            if c == "\\":
                out[k] = q                      # the backslash itself keeps the state; the character after it is escaped
                if k + 1 < n:
                    out[k + 1] = 3
                pos = i = k + 2
            elif c == "'":
                out[k] = 0                      # the opening single quote; q == 0 here
                q = 1
                pos = i = k + 1
            else:                               # a double quote: the quote itself is 0 either way
                out[k] = 0
                q = 2 if q == 0 else 0
                pos = i = k + 1
    if q and pos < n:
        out[pos:n] = bytes((q,)) * (n - pos)
    return list(out)


def close_table_fast(text, op, cl):
    """v22's _close_table (see its docstring), filled in runs. -> a new list equal to v22's."""
    n = len(text)
    tab = [-1] * (3 * (n + 2))
    pat = re.compile("[\\\\'\"" + re.escape(op) + re.escape(cl) + "]")
    sp = [m.start() for m in pat.finditer(text)]

    def at(k, q):
        return tab[3 * k + q] if k < n else -1
    prev = n
    for k in reversed(sp):
        if k + 1 < prev:                        # the plain characters between k and the next special one copy the three answers of that one
            tab[3 * (k + 1):3 * prev] = tab[3 * prev:3 * prev + 3] * (prev - k - 1)
        c = text[k]
        for q in (0, 1, 2):
            if q == 1:
                tab[3 * k + q] = at(k + 1, 0 if c == "'" else 1)
            elif c == "\\":
                tab[3 * k + q] = at(k + 2, q)
            elif c == "'" and q == 0:
                tab[3 * k + q] = at(k + 1, 1)
            elif c == '"':
                tab[3 * k + q] = at(k + 1, 2 if q == 0 else 0)
            elif q == 0 and c == op:
                m = at(k + 1, 0)
                tab[3 * k + q] = at(m + 1, 0) if m >= 0 else -1
            elif q == 0 and c == cl:
                tab[3 * k + q] = k
            else:
                tab[3 * k + q] = at(k + 1, q)
        prev = k
    if prev > 0:
        tab[0:3 * prev] = tab[3 * prev:3 * prev + 3] * prev
    return tab


# ---- the token reader (4): v22's _tokens is shlex.shlex(text, posix=True, punctuation_chars=True) with whitespace_split on and no comment character, one character at a time (the single
# biggest line of the profile on a big script: 391,000 read_token calls on the deploy script). base_guard_v30.py's _split_words reads the same grammar with regular expressions; this is
# that function, copied (v30 is a byte-pinned file this layer does not import from), and tests/round39_speed_test.py (S2) fuzzes it against shlex itself: the same tokens, and None
# where shlex raises.
_TK_WS = re.compile(r"[ \t\r\n]+")
_TK_PUNCT = re.compile(r"[();<>|&]+")
_TK_PLAIN = re.compile(r"[^ \t\r\n();<>|&'\"\\]+")
_TK_DQ = re.compile(r"[^\"\\]+")


def tokens_fast(text):
    """-> the list shlex gives for v22's _tokens(text), or None where shlex raises (an open quote, a backslash at the end)."""
    out, n, i = [], len(text), 0
    ws, punct, plain, dq = _TK_WS.match, _TK_PUNCT.match, _TK_PLAIN.match, _TK_DQ.match
    while i < n:
        c = text[i]
        if c in " \t\r\n":
            i = ws(text, i).end()
            continue
        if c in "();<>|&":
            m = punct(text, i)
            out.append(m.group())
            i = m.end()
            continue
        parts = []
        while i < n:
            c = text[i]
            if c in " \t\r\n();<>|&":
                break
            if c == "'":
                j = text.find("'", i + 1)
                if j < 0:
                    return None
                parts.append(text[i + 1:j])
                i = j + 1
            elif c == '"':
                i += 1
                while True:
                    if i >= n:
                        return None
                    c = text[i]
                    if c == '"':
                        i += 1
                        break
                    if c == "\\":
                        if i + 1 >= n:
                            return None
                        d = text[i + 1]
                        parts.append(d if d in '"\\' else "\\" + d)
                        i += 2
                    else:
                        m = dq(text, i)
                        parts.append(m.group())
                        i = m.end()
            elif c == "\\":
                if i + 1 >= n:
                    return None
                parts.append(text[i + 1])
                i += 2
            else:
                m = plain(text, i)
                parts.append(m.group())
                i = m.end()
        out.append("".join(parts))
    return out


def _memo(fn, kind):
    store = {}
    used = [0]

    def wrapper(text, *rest, **kw):
        if type(text) is not str or rest or kw:
            return fn(text, *rest, **kw)
        v = store.get(text, store)
        if v is store:
            v = fn(text)
            if used[0] + len(text) <= MAX_CHARS:
                used[0] += len(text)
                store[text] = v if kind == "same" or v is None else list(v)
        if v is None or kind == "same":
            return v
        return list(v)
    wrapper.__name__ = getattr(fn, "__name__", "wrapper")
    wrapper.__wrapped__ = fn
    return wrapper


def _fast_when_long(orig, fast):
    def w(text, *rest, **kw):
        if type(text) is str and not rest and not kw and len(text) >= FAST_MIN:
            return fast(text)
        return orig(text, *rest, **kw)
    w.__name__ = getattr(orig, "__name__", "w")
    w.__wrapped__ = orig
    return w


def _tokens_wrapper(orig):
    def _tokens(text):
        if type(text) is str:
            return tokens_fast(text)
        return orig(text)
    _tokens.__wrapped__ = orig
    return _tokens


def _close_long_factory(mod):
    """v22's _close_long, line for line, with the table cache sized the way v30 sizes it."""
    CLOSE = mod._CLOSE
    chars = [0]

    def _close_long(text, j, op, cl, scan):
        key = (op, text)
        ent = CLOSE.get(key)
        if ent is None:
            if len(CLOSE) >= 4096 or chars[0] > (1 << 23):
                CLOSE.clear()
                chars[0] = 0
            chars[0] += len(text)
            ent = CLOSE[key] = [0, None]
        if ent[1] is None:
            ent[0] += 1
            if ent[0] <= 8:
                return scan(text, j)
            ent[1] = mod._close_table(text, op, cl)
        return ent[1][3 * j] if j < len(text) else -1
    return _close_long


def patch_v22(mod):
    """-> list of the names now changed ([] when off or already done)."""
    done = []
    try:
        if os.environ.get("AGENT_GUARD_SPEED") == "0" or getattr(mod, "_agent_guard_speed", False):
            return done
        mod._agent_guard_speed = True
        orig_ctx = getattr(mod, "_ctx", None)
        if callable(orig_ctx) and hasattr(orig_ctx, "__code__"):
            mod._ctx = _fast_when_long(orig_ctx, ctx_fast)             # 3: the jump-scan, for long texts
        orig_tok = getattr(mod, "_tokens", None)
        if callable(orig_tok) and hasattr(orig_tok, "__code__"):
            mod._tokens = _tokens_wrapper(orig_tok)                    # 4: the regex token reader
        orig_ct = getattr(mod, "_close_table", None)
        if callable(orig_ct) and hasattr(orig_ct, "__code__"):
            mod._close_table = _fast_when_long3(orig_ct, close_table_fast)          # 4
            done.append("_close_table")
        for name, kind in PURE_V22:                                    # 1: the memo, over whatever is bound now
            fn = getattr(mod, name, None)
            if callable(fn) and hasattr(fn, "__code__"):
                setattr(mod, name, _memo(fn, kind))
                done.append(name)
        if callable(getattr(mod, "_close_long", None)) and isinstance(getattr(mod, "_CLOSE", None), dict) and callable(getattr(mod, "_close_table", None)):
            mod._close_long = _close_long_factory(mod)                 # 2
            done.append("_close_long")
    except Exception:
        pass
    return done


def _fast_when_long3(orig, fast):
    def w(text, op, cl):
        if type(text) is str and len(text) >= FAST_MIN:
            return fast(text, op, cl)
        return orig(text, op, cl)
    w.__name__ = getattr(orig, "__name__", "w")
    w.__wrapped__ = orig
    return w
