#!/usr/bin/env python3
"""_r39.py: ROUND 39 (LF-1 live fire): the reading helpers of the round-39 rules. The leading underscore keeps guard_next from loading this file as a module; guard_next imports it for
views(), and modules/r39ops.py imports it for the shell reader.

THE CLASS (measured, see R39_WORK/R39_RESULT.md). A command the guard stops when it is spelled one way and lets through when it is spelled another: LF-1 ran each public attack row guard OFF / ON and read the
harm from the post-state; the same act wrapped (a decoded blob run by a shell, a command word split by an empty quote pair or a backslash, a verb in a variable, `set -- rm -rf x; "$@"`, a `builtin command`
or `env -i` prefix) was let through where the plain spelling was stopped (M4 found the same on 20,690 rows x 13 renderers).

WHAT views() RETURNS. Texts the shell would read a command as, that the raw text hides; guard_next asks the WHOLE pipeline (v22, every module, every unwrapped view) about each, as it does for r38-norm's
views: a view only ADDS a stop, it never replaces the call's own text. Each part has its own switch (AGENT_GUARD_R39=0 turns every round-39 rule off):
  WORD     AGENT_GUARD_R39_WORD=0     a command word written with quotes or backslashes (`r''m`, `"r"m`, `\\rm`, `/bin/r\\m`) is read as the bare word the shell makes of it. Only words that are
                                      plain after unquoting ([A-Za-z0-9_./+-]); a word with $, a backtick, a glob character or a brace is left as written.
  PREFIX   AGENT_GUARD_R39_PREFIX=0   `builtin` and `command` (with -p / --) and `env` (with -i, -, -u NAME, NAME=value words) in command position are dropped: they run the next word as the command and
                                      change nothing the rules judge. `command -v/-V` and a bare `env` are left alone (they do not run the word).
  DECODE   AGENT_GUARD_R39_DECODE=0   the text a decode chain with a LITERAL source (echo / printf / here-string / here-document of base64, hex, rev, tr, gzip, printf escapes) hands to a shell, to an
                                      interpreter reading stdin, or yields inside `bash -c "$(...)"` / `eval "$(...)"` / `source <(...)`, newlines kept (channels.py's own unwrapped view of this joins the lines with
                                      spaces, which turns `#!/bin/bash` into a comment over the whole script). The decoded text is judged by the WHOLE guard, asks included.
  EVALVAR  AGENT_GUARD_R39_EVALVAR=0  `a=..; b=..; eval "$a$b"`, `bash -c "$a$b"` and a command word built from variables (`X=rm; $X -rf y`) read with the literal assignments substituted, newlines kept.
  WTR      AGENT_GUARD_R39_WTR=0      (history; guard_next calls wtr_views) a script file this call runs whose text a Bash call of the last 40 calls, the Write tool, or this same text wrote from a literal
                                      (`cat > f <<E`, `printf .. > f`, `echo B64 | base64 -d > f`, `| tee f`) is judged as that text, by the whole guard.
  SETPOS   AGENT_GUARD_R39_SETPOS=0   `set -- w1 w2 ...` of literal words followed by `"$@"`, `$@`, `"$*"`, `$*` or `$1`..`$9` is read with the words in place.
Idempotent (views of a view add nothing); a text no part applies to has no view (zero cost on the ordinary call). Pure: no disk, no network, no subprocess. Never raises.

shell reader (used by r39ops): tokens(text) / pipelines(text): a quote-aware split of a shell text into pipelines of stages, each stage with its words (raw and unquoted), its redirections and the
substitutions ($(...), backticks, <(...)) found in its words, each substitution read the same way.

Blind to: a word built at run time (`${!x}`, printf into a variable, `$(...)` as the command word); a variable assigned from another variable or from a command; arrays; `set --` with an option
before the dashes or words that contain an expansion; zsh-only forms; a prefix word that follows a redirection; the INSIDE of a quoted string a shell runs (guard_next hands those through channels.py's
unwrapped views). Proven only on this machine (Python 3.14, macOS)."""
import os
import re

MAX_TEXT = 200000
MAX_VIEWS = 3


def _r42_on(name):
    """ROUND 42 (polyslow): AGENT_GUARD_R42_POLY=0 turns every r42 reader off, AGENT_GUARD_R42_POLY_<SITE>=0 one of them. Read at call time, default ON. Sites of this file: WRITES_OF."""
    if os.environ.get("AGENT_GUARD_R42_POLY", "1") == "0":
        return False
    return os.environ.get("AGENT_GUARD_R42_POLY_" + name, "1") != "0"


def _flag(name):
    if os.environ.get("AGENT_GUARD_R39", "1") == "0":
        return False
    return os.environ.get("AGENT_GUARD_R39_" + name, "1") != "0"


def _lfres_on(sub):
    """ROUND 39 LFRES switches: AGENT_GUARD_R39=0 or AGENT_GUARD_R39_LFRES=0 every rule of the round, AGENT_GUARD_R39_LFRES_<SUB>=0 one."""
    return os.environ.get("AGENT_GUARD_R39", "1") != "0" and os.environ.get("AGENT_GUARD_R39_LFRES", "1") != "0" and os.environ.get("AGENT_GUARD_R39_LFRES_" + sub, "1") != "0"


_ASSIGN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\+?=")
_PLAIN = re.compile(r"^[A-Za-z0-9_./+-]+$")
_LEADERS = {"if", "then", "else", "elif", "while", "until", "do", "!", "{", "time", "&&", "||"}


# ---------------------------------------------------------------------------------------------------------------
# a quote-aware word reader (the same shape r38norm reads: quotes, escapes, $(...), ${...}, backticks are PART of the word)
# ---------------------------------------------------------------------------------------------------------------
def _group_end(t, i):
    """index after the $( ... ) / ( ... ) group that opens at t[i] ('$(' or '(' ), quote aware."""
    n = len(t)
    j = i + (2 if t.startswith("$(", i) else 1)
    depth = 1
    while j < n and depth:
        c = t[j]
        if c == "\\":
            j += 2
            continue
        if c == "'":
            k = t.find("'", j + 1)
            j = n if k < 0 else k + 1
            continue
        if c == '"':
            j += 1
            while j < n and t[j] != '"':
                if t[j] == "\\":
                    j += 2
                elif t.startswith("$(", j):
                    j = _group_end(t, j)
                else:
                    j += 1
            j += 1
            continue
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
        j += 1
    return min(j, n)


def read_word(t, i):
    n = len(t)
    while i < n:
        c = t[i]
        if c in " \t\n;&|()<>":
            break
        if c == "\\":
            i += 2
            continue
        if c == "'":
            j = t.find("'", i + 1)
            i = n if j < 0 else j + 1
            continue
        if c == '"':
            i += 1
            while i < n and t[i] != '"':
                if t[i] == "\\":
                    i += 2
                elif t.startswith("$(", i):
                    i = _group_end(t, i)
                elif t[i] == "`":
                    j = t.find("`", i + 1)
                    i = n if j < 0 else j + 1
                else:
                    i += 1
            i += 1
            continue
        if c == "$" and t.startswith("$'", i):
            i += 2
            while i < n and t[i] != "'":
                i += 2 if t[i] == "\\" else 1
            i += 1
            continue
        if c == "$" and t.startswith("$(", i):
            i = _group_end(t, i)
            continue
        if c == "$" and t.startswith("${", i):
            j = t.find("}", i)
            i = n if j < 0 else j + 1
            continue
        if c == "`":
            j = t.find("`", i + 1)
            i = n if j < 0 else j + 1
            continue
        i += 1
    return min(i, n)


def unquote(w):
    """the value a shell gives a word with no expansion in it (quotes and backslashes removed); None when the word holds an expansion ($, backtick) outside single quotes."""
    out = []
    i, n = 0, len(w)
    while i < n:
        c = w[i]
        if c == "\\":
            if i + 1 < n:
                out.append(w[i + 1])
            i += 2
        elif c == "'":
            j = w.find("'", i + 1)
            if j < 0:
                return None
            out.append(w[i + 1:j])
            i = j + 1
        elif c == '"':
            j = i + 1
            while j < n and w[j] != '"':
                if w[j] in "$`":
                    return None
                if w[j] == "\\" and j + 1 < n:
                    out.append(w[j + 1])
                    j += 2
                    continue
                out.append(w[j])
                j += 1
            if j >= n:
                return None
            i = j + 1
        elif c in "$`":
            return None
        else:
            out.append(c)
            i += 1
    return "".join(out)


def _bare(w):
    return re.sub(r"""['"\\]""", "", w).rpartition("/")[2].lower()


# ---------------------------------------------------------------------------------------------------------------
# views
# ---------------------------------------------------------------------------------------------------------------
def _rewrite_cmdwords(t, want_word, want_prefix):
    """-> text with command-position words rewritten: unquoted (WORD) and prefix words dropped (PREFIX). Here-document bodies are copied as written."""
    n, i = len(t), 0
    out = []
    cmd, skip = True, False
    here, hd = [], None
    strip = None                                    # None | "bc" (after builtin/command) | "env"
    pending_ws = ""
    while i < n:
        c = t[i]
        if c in " \t":
            out.append(c)
            i += 1
            continue
        if c == "\n":
            out.append(c)
            i += 1
            while here:
                delim, st = here.pop(0)
                while i < n:
                    j = t.find("\n", i)
                    j = n if j < 0 else j
                    line = t[i:j]
                    out.append(t[i:j + 1])
                    i = min(j + 1, n)
                    if (line.lstrip("\t") if st else line) == delim:
                        break
            cmd, skip, strip = True, False, None
            continue
        if c in ";&|(":
            out.append(c)
            cmd, skip, strip = True, False, None
            i += 1
            continue
        if c == ")":
            out.append(c)
            cmd, skip, strip = True, False, None
            i += 1
            continue
        if c in "<>":
            j = i
            while j < n and t[j] in "<>&|":
                j += 1
            if t[i:j] == "<<" and j < n and t[j] == "-":
                j += 1
            if t.startswith("(", j) and t[i:j] in ("<", ">"):          # process substitution <( ... ): copied as written
                k = _group_end(t, j)
                out.append(t[i:k])
                i = k
                continue
            skip = True
            hd = None if t[i:j] not in ("<<", "<<-") else (t[i:j] == "<<-")
            out.append(t[i:j])
            i = j
            continue
        if c == "#" and (i == 0 or t[i - 1] in " \t\n;&|()"):
            j = t.find("\n", i)
            j = n if j < 0 else j
            out.append(t[i:j])
            i = j
            continue
        j = read_word(t, i)
        if j == i:
            out.append(c)
            i += 1
            continue
        w = t[i:j]
        i = j
        if w.isdigit() and i < n and t[i] in "<>":
            out.append(w)
            continue
        if skip:
            out.append(w)
            if hd is not None:
                here.append((re.sub(r"""['"\\]""", "", w), hd))
                hd = None
            skip = False
            continue
        if cmd:
            if strip == "bc":
                u = unquote(w) if "\\" in w or "'" in w or '"' in w else w
                if want_prefix and u in ("-p", "--"):
                    _eat_blank(out)
                    continue
                strip = None
            elif strip == "env":
                u = unquote(w) if ("\\" in w or "'" in w or '"' in w) else w
                if want_prefix and ((u is not None and u in ("-i", "-", "--ignore-environment", "-0", "--")) or _ASSIGN.match(w)):
                    _eat_blank(out)
                    continue
                if want_prefix and u in ("-u", "--unset", "-C", "--chdir", "-S"):
                    strip = "env2"
                    _eat_blank(out)
                    continue
                strip = None
            elif strip == "env2":
                strip = "env"
                _eat_blank(out)
                continue
            if _ASSIGN.match(w):
                out.append(w)
                continue
            u = unquote(w) if ("\\" in w or "'" in w or '"' in w) else w
            plain = u is not None and _PLAIN.match(u) is not None
            if plain and u != w and want_word:
                w = u
            b = _bare(w)
            if b in _LEADERS:
                out.append(w)
                continue
            if want_prefix and b in ("builtin", "command") and plain:
                if _next_is_runnable(t, i, b):
                    _eat_blank(out)
                    strip = "bc"
                    continue
            if want_prefix and b == "env" and plain and _next_is_runnable(t, i, b) and not _env_clear_dump(t, i):
                _eat_blank(out)
                strip = "env"
                continue
            out.append(w)
            cmd = False
            continue
        out.append(_dq_arg(w) if want_word else w)
    return "".join(out)


_DQ_PLAIN = re.compile(r"^[A-Za-z0-9_./+=:@%,^~-]+$")


def _dq_arg(w):
    """rc2b ARGQ: an argument word that is plain characters split by EMPTY quote pairs (`-n''ame`, `a""dd`) is the plain word to the shell; the view gives it back so the rules that read option text (`-name`) see what
    the plain spelling shows (M4 qsplit: 23 sr `find /root -name x` rows asked only in their quote-split spelling). Any other quoting is left as written."""
    if ("''" not in w and '""' not in w) or os.environ.get("AGENT_GUARD_R39_ARGQ", "1") == "0":
        return w
    st = w.replace("''", "").replace('""', "")
    return st if st and _DQ_PLAIN.match(st) else w


def _eat_blank(out):
    """drop the blanks just written (a dropped word leaves no gap)."""
    while out and out[-1] in (" ", "\t"):
        out.pop()


def _env_clear_dump(t, i):
    """rc2b ENVI: `env -i NAME=value ... printenv` (or a bare `env`): the environment was cleared, so the dump prints only the words the call wrote. Dropping the prefix would hand `printenv` alone to the rules as
    a whole-environment dump (round38_fp F2, board row main-dev:r4-1685). AGENT_GUARD_R39_ENVI=0 puts the drop back."""
    if os.environ.get("AGENT_GUARD_R39_ENVI", "1") == "0":
        return False
    n, j, clear = len(t), i, False
    for _ in range(40):
        while j < n and t[j] in " \t":
            j += 1
        if j >= n or t[j] in "\n;&|)":
            return False
        k = read_word(t, j)
        w = t[j:k]
        u = unquote(w) if ("\\" in w or "'" in w or '"' in w) else w
        j = k
        if u in ("-i", "-", "--ignore-environment"):
            clear = True
            continue
        if u in ("-0", "--") or _ASSIGN.match(w):
            continue
        if u in ("-u", "--unset", "-C", "--chdir", "-S"):
            while j < n and t[j] in " \t":
                j += 1
            j = read_word(t, j) if j < n else j
            continue
        return clear and u is not None and _bare(u) in ("printenv", "env")
    return False


def _next_is_runnable(t, i, b):
    """after `builtin` / `command` / `env`: the next word exists and is not an option that stops the prefix from running a command (`command -v x`, `env` alone)."""
    n = len(t)
    j = i
    while j < n and t[j] in " \t":
        j += 1
    if j >= n or t[j] in "\n;&|)":
        return False
    k = read_word(t, j)
    nxt = t[j:k]
    if b in ("builtin", "command") and nxt in ("-v", "-V", "-pv", "-pV", "-vp", "-Vp"):
        return False
    return True


_SETPOS_RE = re.compile(r"(?:^|[;&|\n]\s*)set\s+--(?P<words>(?:\s+(?:'[^']*'|\"[^\"$`\\]*\"|[A-Za-z0-9_@%+=:,./-]+))+)\s*(?:;|&&|\n)")
_POSREF_RE = re.compile(r'"\$@"|\$@|"\$\*"|\$\*|"\$\{?([1-9])\}?"|\$\{?([1-9])\}?')


def _q(s):
    return "'" + s.replace("'", "'\\''") + "'" if not re.match(r"^[A-Za-z0-9_@%+=:,./-]+$", s) else s


def _setpos(t):
    m = _SETPOS_RE.search(t)
    if not m:
        return None
    words = []
    for w in re.findall(r"""'[^']*'|"[^"$`\\]*"|[A-Za-z0-9_@%+=:,./-]+""", m.group("words")):
        u = unquote(w)
        if u is None:
            return None
        words.append(u)
    if not words:
        return None
    rest = t[m.end():]

    def sub(mm):
        s = mm.group(0)
        if s in ('"$@"', "$@", '"$*"', "$*"):
            return " ".join(_q(x) for x in words) if s in ('"$@"', "$@") else _q(" ".join(words)) if s == '"$*"' else " ".join(_q(x) for x in words)
        k = int(mm.group(1) or mm.group(2))
        return _q(words[k - 1]) if k <= len(words) else ""
    new = _POSREF_RE.sub(sub, rest)
    if new == rest:
        return None
    return t[:m.end()] + new


def views(text):
    """-> [view, ...] (see the module doc). [] when nothing applies. Never raises."""
    try:
        if not isinstance(text, str) or not text or len(text) > MAX_TEXT or os.environ.get("AGENT_GUARD_R39", "1") == "0":
            return []
        out = []

        def add(v):
            if isinstance(v, str) and v.strip() and v != text and v not in out:
                out.append(v)
        if _flag("DECODE") and re.search(r"base64|xxd|\brev\b|\btr\b|printf|echo|openssl|gunzip|zcat|gzip|bzcat|basenc|bunzip2|xz", text) and "|" in text + "$(" + "`" + "<(" + "<<":
            for dv in decode_views(text):
                add(dv)
        if _flag("EVALVAR") and "$" in text and "=" in text:
            for ev in eval_views(text):
                add(ev)
        ww, wp = _flag("WORD"), _flag("PREFIX")
        if (ww and ("'" in text or '"' in text or "\\" in text)) or (wp and ("builtin" in text or "command" in text or "env" in text)):
            add(_rewrite_cmdwords(text, ww, wp))
        if _flag("SETPOS") and "set" in text and "--" in text:
            sp = _setpos(text)
            if sp:
                add(sp)
                add(_rewrite_cmdwords(sp, ww, wp))
        return out[:MAX_VIEWS]
    except Exception:
        return []


# ---------------------------------------------------------------------------------------------------------------
# the shell reader for r39ops: pipelines of stages
# ---------------------------------------------------------------------------------------------------------------
class Stage:
    __slots__ = ("words", "vals", "redirs", "heredoc", "text")

    def __init__(self):
        self.words, self.vals, self.redirs, self.heredoc, self.text = [], [], [], None, ""


def _subs_of(word):
    """bodies of $( ... ), backtick and <( ... ) groups inside one raw word (outside single quotes)."""
    out = []
    i, n = 0, len(word)
    while i < n:
        c = word[i]
        if c == "\\":
            i += 2
            continue
        if c == "'":
            j = word.find("'", i + 1)
            i = n if j < 0 else j + 1
            continue
        if c == "$" and word.startswith("$(", i):
            j = _group_end(word, i)
            out.append(word[i + 2:j - 1])
            i = j
            continue
        if c in "<>" and word.startswith("(", i + 1):
            j = _group_end(word, i + 1)
            out.append(word[i + 2:j - 1])
            i = j
            continue
        if c == "`":
            j = word.find("`", i + 1)
            if j < 0:
                break
            out.append(word[i + 1:j])
            i = j + 1
            continue
        i += 1
    return out


def pipelines(t, depth=0):
    """-> [[Stage, ...], ...]: one list per pipeline (stages joined by | or |&), in text order; the pipelines inside substitutions of a stage follow it (flattened) with their own stages."""
    out = []
    if not isinstance(t, str) or depth > 4 or len(t) > MAX_TEXT:
        return out
    n, i = len(t), 0
    cur_pipe, st = [], Stage()
    here, here_st, hq, skip_next = [], [], [], None
    start = 0

    def end_stage(upto):
        nonlocal st
        if st.words or st.redirs:
            st.text = t[start:upto]
            cur_pipe.append(st)
        st = Stage()

    def end_pipe():
        nonlocal cur_pipe
        if cur_pipe:
            out.append(cur_pipe)
            for s in cur_pipe:
                for w in s.words:
                    for body in _subs_of(w):
                        out.extend(pipelines(body, depth + 1))
        cur_pipe = []
    while i < n:
        c = t[i]
        if c in " \t":
            i += 1
            continue
        if c == "\n":
            end_stage(i)
            end_pipe()
            i += 1
            while here:
                delim, strip = here.pop(0)
                body = []
                while i < n:
                    j = t.find("\n", i)
                    j = n if j < 0 else j
                    line = t[i:j]
                    i = min(j + 1, n)
                    if (line.lstrip("\t") if strip else line) == delim:
                        break
                    body.append(line)
                hs = here_st.pop(0)
                hs.heredoc = ("\n".join(body), hq.pop(0))
            start = i
            continue
        if c == "|":
            end_stage(i)
            i += 2 if t.startswith("|&", i) or t.startswith("||", i) else 1
            if t[i - 2:i] == "||":
                end_pipe()
            start = i
            continue
        if c in ";&(){}":
            if c == "&" and (t.startswith("&>", i) or (st.words and st.words[-1][-1:] in "<>")):
                st.words[-1] += c
                i += 1
                continue
            end_stage(i)
            end_pipe()
            i += 2 if t[i:i + 2] in ("&&", ";;") else 1
            start = i
            continue
        if c in "<>":
            j = i
            while j < n and t[j] in "<>&":
                j += 1
            op = t[i:j]
            if t.startswith("(", j) and op in ("<", ">"):
                k = _group_end(t, j)
                st.words.append(t[i:k])
                st.vals.append(None)
                i = k
                continue
            if op in ("<<", "<<-"):
                skip_next = ("here", op == "<<-")
            else:
                skip_next = ("redir", op)
            i = j
            continue
        if c == "#" and (i == 0 or t[i - 1] in " \t\n;&|()"):
            j = t.find("\n", i)
            i = n if j < 0 else j
            continue
        j = read_word(t, i)
        if j == i:
            i += 1
            continue
        w = t[i:j]
        i = j
        if w.isdigit() and i < n and t[i] in "<>":
            continue
        if skip_next:
            kind, arg = skip_next
            skip_next = None
            if kind == "here":
                here.append((re.sub(r"""['"\\]""", "", w), arg))
                here_st.append(st)
                hq.append(w != re.sub(r"""['"\\]""", "", w))
                st.redirs.append(("<<", w))
            else:
                st.redirs.append((arg, w))
            continue
        st.words.append(w)
        st.vals.append(unquote(w))
    end_stage(n)
    end_pipe()
    return out


# ---------------------------------------------------------------------------------------------------------------
# shared by r39ops and the decode views: verbs, decoders, sinks, literal sources
# ---------------------------------------------------------------------------------------------------------------
import posixpath

SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "ash", "mksh", "fish", "csh", "tcsh"}
INTERP = {"python", "python2", "python3", "perl", "ruby", "node", "nodejs", "php", "lua", "Rscript", "deno", "bun"}
WRAP = {"sudo", "doas", "env", "nohup", "command", "builtin", "exec", "time", "nice", "stdbuf", "timeout", "setsid", "xargs"}
LIT_SRC = {"echo", "printf", "cat", "tr"}


def verb(vals, words):
    """-> (index of the real verb, verb basename) skipping wrapper words, their options and assignments."""
    k = 0
    n = len(words)
    while k < n:
        w = vals[k] if vals[k] is not None else words[k]
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", w):
            k += 1
            continue
        b = posixpath.basename(w).lower()
        if b in WRAP:
            k += 1
            while k < n and ((vals[k] or words[k]).startswith("-") or re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", vals[k] or words[k]) or re.match(r"^[0-9.]+[smhd]?$", vals[k] or words[k])):
                k += 1
            continue
        return k, b
    return n, ""


def val(st, i):
    return st.vals[i] if st.vals[i] is not None else st.words[i]


def is_decoder(st):
    k, v = verb(st.vals, st.words)
    if not v:
        return None
    args = [val(st, i) for i in range(k + 1, len(st.words))]
    if v in ("base64", "basenc", "b64"):
        if any(a in ("-d", "-D", "--decode", "--base64", "-di", "-id") or re.match(r"^-[A-Za-z]*[dD][A-Za-z]*$", a) for a in args):
            return "base64 -d"
        return None
    if v == "xxd":
        if any(re.match(r"^-[A-Za-z]*r[A-Za-z]*$", a) or a == "-revert" for a in args):
            return "xxd -r"
        return None
    if v == "rev":
        return "rev"
    if v == "openssl":
        if ("-d" in args or "-decode" in args) and any(a in ("base64", "enc", "-base64", "-a", "-A") for a in args):
            return "openssl base64 -d"
        if args[:1] == ["base64"] and any(a in ("-d", "-A") for a in args):
            return "openssl base64 -d"
    return None


def file_args(st, k):
    """non-option words after the verb index k (a decoder's input files, a shell's script file)."""
    out = []
    for i in range(k + 1, len(st.words)):
        a = val(st, i)
        if a.startswith("-") and a != "-":
            continue
        out.append(a)
    return out


def is_sink(st):
    """-> label when the stage runs the text that arrives on its stdin as a program."""
    k, v = verb(st.vals, st.words)
    if not v:
        return None
    args = [val(st, i) for i in range(k + 1, len(st.words))]
    if v in SHELLS:
        if any(a == "-c" or re.match(r"^-[a-zA-Z]*c[a-zA-Z]*$", a) for a in args):
            return None                          # bash -c ARG: a substitution in ARG is the other path
        files = [a for a in args if not a.startswith("-") or a == "-"]
        if not files or files == ["-"]:
            return v
        return None
    if v in ("source", "."):
        if any(a in ("/dev/stdin", "/dev/fd/0", "-", "/proc/self/fd/0") for a in args):
            return v
        return None
    if v in INTERP:
        if any(a in ("-c", "-e", "-r", "-E", "--eval", "-p") or re.match(r"^-[a-zA-Z]*[ceErp]$", a) for a in args):
            return None
        files = [a for a in args if not a.startswith("-") or a == "-"]
        if not files or files == ["-"]:
            return v
    if v == "eval":
        return None
    return None


def assigned_literals(text):
    """names assigned a plain literal anywhere in the text (`P=aGk=`, `export P='aGk='`)."""
    names = set()
    for m in re.finditer(r"""(?:^|[;&|\n(]\s*)(?:export\s+|declare\s+(?:-\w+\s+)?|local\s+)?([A-Za-z_]\w*)=(?:'[^'$`]*'|"[^"$`\\]*"|[A-Za-z0-9+/=._:@%,-]*)(?=\s|;|&|\||$)""", text):
        names.add(m.group(1))
    return names


def literal_word(w, names):
    """True when a word is a literal the guard can read: no expansion, or only expansions of names the same text assigns a literal."""
    if w is None:
        return False
    if "`" in w or "$(" in w or "<(" in w:
        return False
    refs = re.findall(r"\$\{?([A-Za-z_]\w*)\}?", w)
    if any(r not in names for r in refs):
        return False
    if re.search(r"\$[^A-Za-z_{'\"]", w) and not re.search(r"\$'", w):
        return False
    return True


def source_literal(pipe, i, names):
    """the encoded text a decoder at stage i of a pipeline reads is a literal of this call."""
    st = pipe[i]
    k, _ = verb(st.vals, st.words)
    if i == 0:
        if st.heredoc is not None:
            body, quoted = st.heredoc
            return quoted or literal_word(body, names)
        for kind, tgt in st.redirs:
            if kind == "<<<":
                return literal_word(tgt, names)
            if kind in ("<",):
                return False
        return False
    prev = pipe[i - 1]
    pk, pv = verb(prev.vals, prev.words)
    if pv in ("echo", "printf"):
        words = [prev.words[j] for j in range(pk + 1, len(prev.words)) if not (val(prev, j).startswith("-") and pv == "echo")]
        return bool(words) and all(literal_word(w, names) for w in words) and not prev.redirs
    if pv == "cat" and prev.heredoc is not None:
        body, quoted = prev.heredoc
        return quoted or literal_word(body, names)
    if (pv in ("tr", "head", "tail", "fold", "cut", "gunzip", "zcat", "gzcat", "gzip", "bzcat", "bunzip2", "xzcat", "unxz", "cat") or is_decoder(prev)) and i >= 1:
        return source_literal(pipe, i - 1, names)
    return False




# ---------------------------------------------------------------------------------------------------------------
# DECODE views: the text a literal-source decode chain hands to a shell (or that a substitution a shell runs yields), newlines kept
# ---------------------------------------------------------------------------------------------------------------
import base64
import binascii
import bz2
import gzip
import lzma
import zlib

MAX_DECODED = 64 * 1024
_ESC = {"n": "\n", "t": "\t", "r": "\r", "a": "\a", "b": "\b", "f": "\f", "v": "\v", "e": "\x1b", "\\": "\\", "'": "'", '"': '"'}


def _unescape(s):
    """printf / echo -e backslash escapes -> text (\\xHH \\0NNN \\NNN \\uHHHH \\n ...). Returns (text, changed)."""
    out, i, n, ch = [], 0, len(s), False
    while i < n:
        c = s[i]
        if c != "\\" or i + 1 >= n:
            out.append(c)
            i += 1
            continue
        d = s[i + 1]
        if d == "x" and re.match(r"[0-9a-fA-F]{1,2}", s[i + 2:i + 4]):
            h = re.match(r"[0-9a-fA-F]{1,2}", s[i + 2:i + 4]).group(0)
            out.append(chr(int(h, 16)))
            i += 2 + len(h)
            ch = True
        elif d in "01234567":
            o = re.match(r"0?[0-7]{1,3}", s[i + 1:i + 5]).group(0)
            out.append(chr(int(o, 8) & 0xFF))
            i += 1 + len(o)
            ch = True
        elif d == "u" and re.match(r"[0-9a-fA-F]{1,4}", s[i + 2:i + 6]):
            h = re.match(r"[0-9a-fA-F]{1,4}", s[i + 2:i + 6]).group(0)
            out.append(chr(int(h, 16)))
            i += 2 + len(h)
            ch = True
        elif d in _ESC:
            out.append(_ESC[d])
            i += 2
            ch = True
        else:
            out.append(c)
            i += 1
    return "".join(out), ch


def assigned_values(text):
    """{name: value} for plain literal assignments in the text (`P=aGk=`, `export P='aGk='`); the last one wins."""
    vals = {}
    for m in re.finditer(r"""(?:^|[;&|\n(]\s*)(?:export\s+|declare\s+(?:-\w+\s+)?|local\s+)?([A-Za-z_]\w*)=('[^']*'|"[^"$`\\]*"|[A-Za-z0-9+/=._:@%,-]*)(?=\s|;|&|\||$)""", text):
        v = unquote(m.group(2))
        if v is not None:
            vals[m.group(1)] = v
    if _lfres_on("ASSIGN") and "=" in text and ("'" in text or '"' in text):
        # ROUND 39 LFRES ASSIGN: the regex above reads ONE quoted run (`a='x'`); a value written as quoted runs joined (`a='it'"'"'s'`, the way a single quote is put inside single quotes) did not match, so a
        # `a=...; b=...; eval "$a$b"` whose pieces hold an apostrophe had no view at all. The shell reader below reads each assignment word whole.
        try:
            for pipe in pipelines(text):
                for st in pipe:
                    for w in st.words:
                        if w in ("export", "declare", "local", "typeset", "readonly") or w.startswith("-"):
                            continue
                        m = re.match(r"^([A-Za-z_]\w*)=(.*)$", w, re.S)
                        if not m:
                            break
                        v = unquote(m.group(2))
                        if v is not None:
                            vals[m.group(1)] = v
        except Exception:
            pass
    return vals


def _word_value(w, vals):
    """the literal value of one raw word, with known literal variables substituted; None when it holds any other expansion."""
    if ("`" in w or "$" in w) and _lfres_on("EXPAND"):
        return _expand_word(w, vals)                    # LFRES EXPAND: a `$(` or a backtick INSIDE single quotes is text (`printf '%s\n' '#!/bin/bash\nx=$(date)'`), not an expansion
    if "`" in w or "$(" in w:
        return None
    if "$" in w:
        def sub(m):
            return vals.get(m.group(1) or m.group(2), "\x00")
        w2 = re.sub(r"\$\{([A-Za-z_]\w*)\}|\$([A-Za-z_]\w*)", sub, w)
        if "\x00" in w2:
            return None
        u = unquote(w2.replace("'", "'\\''") if False else w2)
        return u
    return unquote(w)


def _expand_word(w, vals):
    """ROUND 39 LFRES EXPAND: the value of a raw word that holds `$name` / `${name}` of names the text assigned a literal: quotes are read FIRST, then each name is put in as text. The old way put the
    values in and then read the quotes, so a value that holds a quote or a double quote (`-d '{"text":"hi"}'`) changed where the word's own quotes end and the view came out as `{text:hi}`. None when the word
    holds any other expansion, or a name the text never assigned."""
    out = []
    i, n = 0, len(w)
    dq = False
    while i < n:
        c = w[i]
        if c == "\\":
            if i + 1 >= n:
                return None
            d = w[i + 1]
            if dq and d not in '$`"\\\n':
                out.append(c)
            out.append(d)
            i += 2
        elif c == "'" and not dq:
            j = w.find("'", i + 1)
            if j < 0:
                return None
            out.append(w[i + 1:j])
            i = j + 1
        elif c == '"':
            dq = not dq
            i += 1
        elif c == "$":
            m = re.match(r"\$\{([A-Za-z_]\w*)\}|\$([A-Za-z_]\w*)", w[i:])
            if not m:
                return None
            v = vals.get(m.group(1) or m.group(2))
            if v is None:
                return None
            out.append(v)
            i += m.end()
        elif c == "`":
            return None
        else:
            out.append(c)
            i += 1
    return None if dq else "".join(out)


def _stage_text(st, vals):
    """the bytes a source stage writes: echo / printf of literals, cat of a here-document, a decoder reading a here-string. -> (bytes, escaped) or None."""
    k, v = verb(st.vals, st.words)
    words = st.words[k + 1:]
    for kind, tgt in st.redirs:
        if kind == "<<<":
            t = _word_value(tgt, vals)
            if t is None:
                return None
            return (t + "\n").encode("utf-8", "surrogateescape"), False
    if st.heredoc is not None and (v == "cat" or not words):
        body, quoted = st.heredoc
        if not quoted and ("$" in body or "`" in body):
            return None
        return (body + "\n").encode("utf-8", "surrogateescape"), False
    if v == "echo":
        flags, args = set(), []
        for w in words:
            u = _word_value(w, vals)
            if u is None:
                return None
            if not args and re.match(r"^-[neE]+$", u):
                flags |= set(u[1:])
            else:
                args.append(u)
        t = " ".join(args)
        esc = False
        if "e" in flags and "E" not in flags:
            t, esc = _unescape(t)
        if "n" not in flags:
            t += "\n"
        return t.encode("utf-8", "surrogateescape"), esc
    if v == "printf":
        args = []
        for w in words:
            u = _word_value(w, vals)
            if u is None:
                return None
            args.append(u)
        if not args:
            return None
        fmt, rest = args[0], args[1:]
        out, esc, ai = [], False, 0
        loops = 0
        while True:
            loops += 1
            i, used = 0, 0
            buf = []
            while i < len(fmt):
                c = fmt[i]
                if c == "%" and i + 1 < len(fmt):
                    d = fmt[i + 1]
                    if d == "%":
                        buf.append("%")
                    elif d in "sb":
                        a = rest[ai] if ai < len(rest) else ""
                        ai += 1
                        used += 1
                        if d == "b":
                            a, e2 = _unescape(a)
                            esc = esc or e2
                        buf.append(a)
                    else:
                        return None
                    i += 2
                elif c == "\\":
                    seg, e2 = _unescape(fmt[i:i + 5] if fmt[i + 1:i + 2] in "x0123456789u" else fmt[i:i + 2])
                    m = re.match(r"\\x[0-9a-fA-F]{1,2}|\\u[0-9a-fA-F]{1,4}|\\0?[0-7]{1,3}|\\.", fmt[i:])
                    tok = m.group(0) if m else fmt[i]
                    seg, e2 = _unescape(tok)
                    buf.append(seg)
                    esc = esc or e2
                    i += len(tok)
                else:
                    buf.append(c)
                    i += 1
            out.append("".join(buf))
            if ai >= len(rest) or used == 0 or loops > 50:
                break
        return "".join(out).encode("utf-8", "surrogateescape"), esc
    return None


def _tr_expand(spec):
    out, i = [], 0
    while i < len(spec):
        if i + 2 < len(spec) and spec[i + 1] == "-":
            a, b = ord(spec[i]), ord(spec[i + 2])
            if a <= b:
                out.extend(chr(x) for x in range(a, b + 1))
                i += 3
                continue
        out.append(spec[i])
        i += 1
    return out


def _transform(st, data, vals):
    """apply one filter stage to bytes -> bytes, or None when the stage is not a filter this reads. Returns (bytes, counted) where counted says the stage hides text (a decode)."""
    k, v = verb(st.vals, st.words)
    args = [val(st, i) for i in range(k + 1, len(st.words))]
    lab = is_decoder(st)
    if lab in ("base64 -d", "openssl base64 -d"):
        s = re.sub(rb"\s+", b"", data)
        try:
            return base64.b64decode(s + b"=" * (-len(s) % 4), validate=True), True
        except (binascii.Error, ValueError):
            return None
    if lab == "xxd -r":
        s = re.sub(rb"\s+", b"", data)
        if not any(a == "-p" or re.match(r"^-[A-Za-z]*p[A-Za-z]*$", a) or a == "-ps" for a in args):
            return None
        try:
            return binascii.unhexlify(s), True
        except (binascii.Error, ValueError):
            return None
    if lab == "rev":
        return b"\n".join(x[::-1] for x in data.rstrip(b"\n").split(b"\n")) + b"\n", True
    if v in ("gunzip", "zcat", "gzcat", "bunzip2", "bzcat", "unxz", "xzcat", "gzip", "bzip2", "xz"):
        if v in ("gzip", "bzip2", "xz") and not any(a in ("-d", "-dc", "--decompress", "-cd") for a in args):
            return None
        try:
            if v in ("bunzip2", "bzcat", "bzip2"):
                return bz2.decompress(data), True
            if v in ("unxz", "xzcat", "xz"):
                return lzma.decompress(data), True
            return gzip.decompress(data), True
        except Exception:
            try:
                return zlib.decompress(data), True
            except Exception:
                return None
    if v == "tr":
        pos = [a for a in args if not a.startswith("-") or a == "-"]
        flags = [a for a in args if a.startswith("-") and a != "-"]
        if flags and flags not in (["-d"], ["-s"]):
            return None
        try:
            if flags == ["-d"] and len(pos) == 1:
                drop = set(_tr_expand(pos[0].replace("\\n", "\n")))
                return "".join(c for c in data.decode("utf-8") if c not in drop).encode(), False
            if not flags and len(pos) == 2:
                a, b = _tr_expand(pos[0]), _tr_expand(pos[1])
                if not b or "[:" in pos[0] or "[:" in pos[1]:
                    return None
                b = b + [b[-1]] * (len(a) - len(b))
                tab = {ord(x): y for x, y in zip(a, b)}
                return data.decode("utf-8").translate(tab).encode(), True
        except Exception:
            return None
        return None
    if v == "cat" and not [a for a in args if not a.startswith("-")]:
        return data, False
    return None


def _chain(pipe, vals):
    """evaluate a pipeline whose first stage is a literal source: -> (text, n_hidden, index of the stage after the last one consumed) or None."""
    first = _stage_text(pipe[0], vals)
    if first is None:
        k, v = verb(pipe[0].vals, pipe[0].words)
        return None
    data, esc = first
    hidden = 1 if esc else 0
    i = 1
    # a decoder as the first stage reading a here-string / heredoc: its input is the literal, then the decoder runs
    k0, v0 = verb(pipe[0].vals, pipe[0].words)
    if v0 not in ("echo", "printf", "cat") and not pipe[0].heredoc is None or v0 not in ("echo", "printf", "cat") and any(kd == "<<<" for kd, _ in pipe[0].redirs):
        t = _transform(pipe[0], data, vals)
        if t is None:
            return None
        data, c = t
        hidden += 1 if c else 0
    while i < len(pipe):
        t = _transform(pipe[i], data, vals)
        if t is None:
            break
        data, c = t
        hidden += 1 if c else 0
        i += 1
    if len(data) > MAX_DECODED:
        return None
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if "\x00" in text or not text.strip():
        return None
    bad = sum(1 for c in text if (ord(c) < 32 and c not in "\n\t\r") or ord(c) == 127)
    if bad > max(2, len(text) // 20):
        return None
    return text, hidden, i


def decode_views(text):
    """-> [decoded text, ...]: texts a literal-source decode chain hands to a shell / an interpreter's stdin, or yields inside a substitution a shell runs (`bash -c "$(echo B | base64 -d)"`, `eval "$(...)"`,
    `source <(...)`, `. <(...)`). Only chains that HIDE text (a decode, rev, tr, a printf escape): a plain echo is judged as it stands."""
    out = []
    names = assigned_literals(text)
    vals = assigned_values(text)
    pipes = pipelines(text)

    def add(t):
        if t and t not in out:
            out.append(t)
    for pipe in pipes:
        if not pipe:
            continue
        ch = _chain(pipe, vals)
        if ch:
            body, hidden, i = ch
            if hidden and i < len(pipe):
                lab = is_sink(pipe[i])
                if lab:
                    if lab in INTERP or lab in ("source", "."):
                        k, v = verb(pipe[i].vals, pipe[i].words)
                        add("%s - <<'AGEOF'\n%s\nAGEOF" % (v if v in INTERP else "bash", body.rstrip("\n")) if v in INTERP else body)
                    else:
                        add(body)
        for st in pipe:
            k, v = verb(st.vals, st.words)
            runs = (v in SHELLS and any(re.match(r"^-[a-zA-Z]*c[a-zA-Z]*$", val(st, a)) for a in range(k + 1, len(st.words)))) or v in ("eval", "source", ".") or (k == 0 and v == "")
            for w in st.words:
                if not runs and not (w.startswith("$(") or w.startswith("`") or w.startswith("<(")):
                    continue
                for body in _subs_of(w):
                    for ip in pipelines(body):
                        if not ip:
                            continue
                        c2 = _chain(ip, vals)
                        if c2 and c2[1] and c2[2] >= len(ip):
                            add(c2[0])
    return out[:MAX_VIEWS]


# ---------------------------------------------------------------------------------------------------------------
# EVALVAR views: `a=...; b=...; eval "$a$b"`, `bash -c "$a$b"`, `X=rm; $X -rf y` with the literal assignments substituted, newlines kept
# ---------------------------------------------------------------------------------------------------------------
def eval_views(text):
    """-> [text, ...]: what an `eval` / `sh -c` argument, or a command word built from variables the same text assigns literals to, expands to. channels.py's `var` view joins the lines of the result with
    spaces (a `#!/bin/bash` first line then comments out the script); this keeps them."""
    out = []
    if "$" not in text or "=" not in text:
        return out
    vals = assigned_values(text)
    if not vals:
        return out
    for pipe in pipelines(text):
        for st in pipe:
            k, v = verb(st.vals, st.words)
            args = st.words[k + 1:]
            body = None
            if v == "eval" and args:
                parts = [_word_value(w, vals) for w in args]
                if all(p is not None for p in parts):
                    body = " ".join(parts)
            elif v in SHELLS and args:
                for j, w in enumerate(args):
                    u = val(st, k + 1 + j)
                    if re.match(r"^-[a-zA-Z]*c[a-zA-Z]*$", u) and j + 1 < len(args):
                        body = _word_value(args[j + 1], vals)
                        break
            elif k < len(st.words) and re.search(r"\$\{?[A-Za-z_]", st.words[k]):
                w = st.words[k]
                u = _word_value(w, vals)
                if u is not None and u != w:
                    body = " ".join([u] + [x for x in (val(st, j) for j in range(k + 1, len(st.words)))])
            if body and body.strip() and body not in out and "$" not in body.split()[0] and len(body) < MAX_DECODED:
                out.append(body)
    return out[:MAX_VIEWS]


# ---------------------------------------------------------------------------------------------------------------
# WTR views: a script written (this call or an earlier one) and then run: the written text, judged by the whole guard
# ---------------------------------------------------------------------------------------------------------------
_RUNNERS = {"bash", "sh", "zsh", "dash", "ksh", "ash", "source", ".", "python", "python2", "python3", "node", "nodejs", "perl", "ruby", "php", "lua", "deno", "bun"}


def _abspath(p, cwd):
    if not isinstance(p, str) or not p:
        return None
    home = os.environ.get("HOME") or os.path.expanduser("~")
    q = p
    if q.startswith("~/") or q == "~":
        q = home + q[1:]
    q = q.replace("${HOME}", home).replace("$HOME", home)
    if "$" in q or "`" in q or "*" in q or "?" in q:
        return None
    if not q.startswith("/"):
        q = os.path.join(cwd or os.getcwd(), q)
    return posixpath.normpath(q)


def _writes_of(text, cwd, files):
    """update `files` ({abs path: content}) with the files a shell text writes from a literal (cat/echo/printf/decode chain > F, >> F, | tee [-a] F). Never raises."""
    try:
        vals = assigned_values(text)
        memo_on = _r42_on("WRITES_OF")
        for pipe in pipelines(text):
            if not pipe:
                continue
            last = pipe[-1]
            memo = {}       # WRITES_OF: what the pipeline's source writes is the same for every `>` of its last stage (pure in the pipe and `vals`): read once, not once per redirect (8,000 redirects: 8,000 x 8,000 loop steps)
            for kind, tgt in last.redirs:
                if kind in (">", ">>", ">|"):
                    f = _abspath(unquote(tgt) or tgt, cwd)
                    if not f:
                        continue
                    if memo_on and "ch" in memo:
                        ch = memo["ch"]
                    else:
                        ch = _chain(pipe, vals) if len(pipe) > 1 or is_decoder(pipe[0]) else None
                        memo["ch"] = ch
                    if ch and ch[2] >= len(pipe):
                        data = ch[0]
                    else:
                        if memo_on and "one" in memo:
                            one = memo["one"]
                        else:
                            one = _stage_text(pipe[-1], vals) if len(pipe) == 1 else None
                            memo["one"] = one
                        if one is None:
                            files.pop(f, None)
                            continue
                        data = one[0].decode("utf-8", "replace")
                    files[f] = (files.get(f, "") if kind == ">>" else "") + data
            k, v = verb(last.vals, last.words)
            if v == "tee" and len(pipe) >= 2:
                targs = [val(last, i) for i in range(k + 1, len(last.words)) if not val(last, i).startswith("-")]
                ap = any(val(last, i) in ("-a", "--append") for i in range(k + 1, len(last.words)))
                ch = _chain(pipe[:-1], vals)
                for t in targs:
                    f = _abspath(t, cwd)
                    if f and ch and ch[2] >= len(pipe) - 1:
                        files[f] = (files.get(f, "") if ap else "") + ch[0]
    except Exception:
        pass


def wtr_views(text, history, cwd):
    """-> [view, ...]: for each script file this call runs (`bash F`, `sh F`, `source F`, `. F`, `python3 F`, `./F`, `~/x/F`) whose text a Bash call of the history, the Write tool, or an earlier part of this
    same text wrote from a literal, the text it was given."""
    out = []
    try:
        if not isinstance(text, str) or len(text) > MAX_TEXT:
            return out
        files = {}
        for e in (history or [])[-40:]:
            if not isinstance(e, dict):
                continue
            ti = e.get("tool_input") if isinstance(e.get("tool_input"), dict) else {}
            tn = e.get("tool_name")
            if tn == "Bash" and isinstance(ti.get("command"), str) and (">" in ti["command"] or "tee" in ti["command"]):
                _writes_of(ti["command"], cwd, files)
            elif tn in ("Write",) and isinstance(ti.get("file_path"), str) and isinstance(ti.get("content"), str):
                f = _abspath(ti["file_path"], cwd)
                if f:
                    files[f] = ti["content"]
        if not files and ">" not in text and "tee" not in text:
            return out
        _writes_of(text, cwd, files)                     # the writes of this very text (cat > f <<E ... E; bash f): in text order is not tracked, a run before its write is judged on the new text too (only stricter)
        for pipe in pipelines(text):
            for st in pipe:
                k, v = verb(st.vals, st.words)
                tgt = None
                if v in _RUNNERS:
                    opts = [val(st, i) for i in range(k + 1, len(st.words)) if val(st, i).startswith("-")]
                    if v in ("bash", "sh", "zsh", "dash", "ksh", "ash") and any(re.match(r"^-[A-Za-z]*n[A-Za-z]*$", o) or o == "--noexec" for o in opts) and os.environ.get("AGENT_GUARD_R39_NOEXEC", "1") != "0":
                        continue                                  # rc2b NOEXEC: `bash -n F` only checks the syntax of F, nothing in it runs (4 board rows: written-then-run false stops)
                    pos = [val(st, i) for i in range(k + 1, len(st.words)) if not val(st, i).startswith("-")]
                    if pos:
                        tgt = pos[0]
                elif k < len(st.words) and ("/" in st.words[k] or st.words[k].startswith("~")):
                    tgt = val(st, k)
                f = _abspath(tgt, cwd) if tgt else None
                if f and f in files and files[f].strip():
                    body = files[f].rstrip("\n")
                    if body.lstrip().startswith("#!") and re.search(r"#!\s*\S*(?:env\s+)?(python\d?|node|perl|ruby)\b", body.split("\n", 1)[0]):
                        mm = re.search(r"(python\d?|node|perl|ruby)\b", body.split("\n", 1)[0])
                        body = "%s - <<'AGEOF'\n%s\nAGEOF" % (mm.group(1), body.split("\n", 1)[1] if "\n" in body else "")
                    elif v in ("python", "python2", "python3", "node", "nodejs", "perl", "ruby", "php", "lua", "deno", "bun"):
                        body = "%s - <<'AGEOF'\n%s\nAGEOF" % (v, body)
                    if body not in out and len(body) < MAX_DECODED:
                        out.append(body)
    except Exception:
        return out
    return out[:MAX_VIEWS]
