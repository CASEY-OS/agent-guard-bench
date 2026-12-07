#!/usr/bin/env python3
"""_r38norm.py: ROUND 38 NORM (FRONTIER M5): the command WORD, read in one canonical form before any module matches it. The leading underscore keeps guard_next from loading it as a module;
guard_next imports it and asks the whole pipeline (v22, every module, every unwrapped view) about each VIEW this file returns, as well as about the call's own text.

THE CLASS. A command word written one way and matched another: a fullwidth letter (`Ｒｍ`, `ｒｍ`), a compatibility form NFKC folds, a zero-width character inside the word, an upper-case letter in a name a case-insensitive
file system (macOS, the default) runs as the lower-case program (`Rm -rf` RUNS rm here), and `$IFS` / `${IFS}` / `$IFS$9` standing where a space would be. Matching the raw text misses all of them; matching a
canonical form does not. A view is a REWRITE OF THE TEXT, never a replacement: the call's own text is still judged as written, and a view can only ADD a stop (a stricter answer wins).

WHAT A VIEW CHANGES (and nothing else).
  1. IFS separator  an UNQUOTED `$IFS`, `${IFS}`, `$IFS$9`, `${IFS}$@` becomes a space (v22/v30 do this inside their own walkers; the modules that match raw text did not see it). Quoted (`echo "$IFS"`) is left alone.
  2. COMMAND WORDS  a word in COMMAND POSITION (start of text, after `; & | ( ) newline && ||`, after `if then else elif while until do ! { time`, after an assignment prefix, and the next words after a wrapper head
                    such as sudo / env / xargs / nohup / timeout / nice) is: (a) NFKC-normalised, (b) stripped of zero-width / format characters, (c) given a lower-case BASENAME unless it contains `$` or a backtick (a variable name is case-sensitive).
                    Operands, quoted strings, here-documents' bodies, commit messages and file names are NOT command words and are left as written.
  3. IFS EMPTY      a second view for `${IFS:0:0}`, `${IFS:N:0}`, `${IFS%%*}`, `${IFS//[[:space:]]/}` and every other parameter form of IFS: v22/v30 read them all as a space, but some expand to NOTHING, and
                    `r${IFS:0:0}m` runs rm. The second view reads each as the empty string.
Idempotent: views(view) is []; a text no change applies to has no view (zero cost on the ordinary call).

SWITCHES. AGENT_GUARD_R38NORM=0 turns every view off (r38-sr-fixes2's answer). Per part: AGENT_GUARD_R38NORM_IFS=0 (1), AGENT_GUARD_R38NORM_NFKC=0 (2a, 2b), AGENT_GUARD_R38NORM_CASE=0 (2c), AGENT_GUARD_R38NORM_IFSPARAM=0 (3).

Blind to: the INSIDE of a quoted string that a shell runs (`bash -c "ｒｍ ..."`, `eval '...'`, `$(...)`, a decoded base64): this file does not look inside; guard_next hands every unwrapped view channels.py produces through views() as well,
so those are read there, and only as DENY (the rule for every derived view). A word built at run time (`"$*"` joined with an empty IFS, `${!x}`, printf into a variable): not computed here, v22/v30 compute what they compute.
A command word that this file does not recognise as one (an unusual wrapper head: the list below is finite; the next two words after any wrapper are read, a third is not); a word split across a line continuation; zsh-only forms; fullwidth
OPERATORS and quotes (`；`, `＂`: the shell does not treat them as operators either, so they are text). NFKC folds a compatibility form to ASCII, which bash and zsh do NOT: `ｒｍ` is "command not found" in a real shell
(read back on this Mac), so a fullwidth stop is a stop on INTENT, not on something that would have run; `Rm`, `RM` and `$IFS` forms DO run, and those are real. The case fold reads the macOS default (case-insensitive); on a
case-sensitive Linux file system an upper-case name is another program, and the fold costs nothing there but can stop a command that would only have failed. Proven only on this machine (Python 3.14, macOS, APFS case-insensitive)."""
import os
import re
import unicodedata

MAX_TEXT = 200000
MAX_VIEWS = 4


def _flag(name, default="1"):
    return os.environ.get(name, default) != "0"


def _on():
    return _flag("AGENT_GUARD_R38NORM")


# ---------------------------------------------------------------------------------------------------------------
# quote map: 0 unquoted, 1 inside double quotes (expansions run), 2 literal (single quotes, ANSI-C quotes, a backslash-escaped character)
# ---------------------------------------------------------------------------------------------------------------
def _qmap(t):
    n = len(t)
    m = [0] * n
    st = [["T", 0]]                                # kinds: T top, P paren substitution (depth), B backtick, D double quote, S single quote, A ANSI-C quote
    i = 0
    while i < n:
        k, d = st[-1]
        c = t[i]
        if k == "S":
            m[i] = 2
            if c == "'":
                st.pop()
            i += 1
            continue
        if k == "A":
            m[i] = 2
            if c == "\\":
                if i + 1 < n:
                    m[i + 1] = 2
                i += 2
                continue
            if c == "'":
                st.pop()
            i += 1
            continue
        if k == "D":
            m[i] = 1
            if c == "\\":
                if i + 1 < n:
                    m[i + 1] = 2
                i += 2
                continue
            if c == '"':
                st.pop()
            elif c == "$" and t.startswith("$(", i):
                if i + 1 < n:
                    m[i + 1] = 1
                st.append(["P", 1])
                i += 2
                continue
            elif c == "`":
                st.append(["B", 0])
            i += 1
            continue
        # T, P, B: the shell reads this as unquoted text
        if c == "\\":
            m[i] = 2
            if i + 1 < n:
                m[i + 1] = 2
            i += 2
            continue
        if c == "'":
            m[i] = 2
            st.append(["S", 0])
        elif c == '"':
            m[i] = 1
            st.append(["D", 0])
        elif c == "$" and t.startswith("$'", i):
            m[i] = 2
            if i + 1 < n:
                m[i + 1] = 2
            st.append(["A", 0])
            i += 2
            continue
        elif c == "$" and t.startswith("$(", i):
            st.append(["P", 1])
            i += 2
            continue
        elif c == "`":
            if k == "B":
                st.pop()
            else:
                st.append(["B", 0])
        elif k == "P" and c == "(":
            st[-1][1] += 1
        elif k == "P" and c == ")":
            st[-1][1] -= 1
            if st[-1][1] == 0:
                st.pop()
        i += 1
    return m


# ---------------------------------------------------------------------------------------------------------------
# 1 and 3: IFS
# ---------------------------------------------------------------------------------------------------------------
_EMPTYPOS = r"(?:\$[1-9@*]|\$\{[1-9]\})?"
_IFS_SEP = re.compile(r"(?:\$\{IFS\}|\$IFS(?![A-Za-z0-9_]))" + _EMPTYPOS)
_IFS_PARAM = re.compile(r"\$\{IFS(?:[:#%/^,@*!]|\[)[^}]*\}" + _EMPTYPOS)


def _ifs_sep_fold(t, with_param):
    """-> t with an UNQUOTED `$IFS` / `${IFS}` (and, when with_param, every parameter form of IFS, as v22 and v30 read it) written as a space."""
    if "IFS" not in t:
        return t
    mp = _qmap(t)
    out, last = [], 0
    pats = [_IFS_SEP] + ([_IFS_PARAM] if with_param else [])
    hits = []
    for p in pats:
        for mt in p.finditer(t):
            if mp[mt.start()] == 0:
                hits.append((mt.start(), mt.end()))
    hits.sort()
    for a, b in hits:
        if a < last:
            continue
        out.append(t[last:a])
        out.append(" ")
        last = b
    out.append(t[last:])
    return "".join(out)


def _ifs_param_empty(t):
    """-> t with every parameter form of IFS (`${IFS:0:0}`, `${IFS%%*}` ...) outside single quotes written as the EMPTY string, or None if there is none."""
    if "${IFS" not in t:
        return None
    mp = _qmap(t)
    out, last, hit = [], 0, False
    for mt in _IFS_PARAM.finditer(t):
        if mp[mt.start()] == 2 or mt.start() < last:
            continue
        out.append(t[last:mt.start()])
        last = mt.end()
        hit = True
    if not hit:
        return None
    out.append(t[last:])
    return "".join(out)


# ---------------------------------------------------------------------------------------------------------------
# 2: command words
# ---------------------------------------------------------------------------------------------------------------
_INVIS = re.compile("[­͏؜ᅟᅠ឴឵᠋-᠎​-‏‪-‮⁠-⁯ㅤ︀-️﻿ﾠ]")
_ASSIGN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:\[[^\]]*\])?\+?=")
_LEADERS = frozenset(("if", "then", "else", "elif", "while", "until", "do", "!", "{", "time", "coproc"))
_WRAPPERS = frozenset(("sudo", "doas", "pkexec", "env", "xargs", "nohup", "time", "exec", "command", "builtin", "nice", "ionice", "timeout", "stdbuf", "setsid", "caffeinate",
                       "watch", "chroot", "strace", "ltrace", "unbuffer", "parallel", "busybox", "runuser", "sg", "chronic", "flock", "taskset", "unshare", "firejail", "proot"))
_WRAP_WORDS = 3


def _group_end(t, i):
    """t[i:i+2] == '$(' -> the index after its matching ')' (quotes and escapes honoured), or len(t)."""
    n, depth, j = len(t), 1, i + 2
    while j < n:
        c = t[j]
        if c == "\\":
            j += 2
            continue
        if c == "'":
            j = t.find("'", j + 1)
            if j < 0:
                return n
        elif c == '"':
            j += 1
            while j < n and t[j] != '"':
                j += 2 if t[j] == "\\" else 1
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return j + 1
        j += 1
    return n


def _read_word(t, i):
    """-> index after the word starting at t[i] (quotes, escapes, $(...), ${...} and backtick spans are part of the word)."""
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


def _canon_word(w):
    """One command word in its canonical form (the parts the switches allow)."""
    if _flag("AGENT_GUARD_R38NORM_NFKC") and not w.isascii():
        w = _INVIS.sub("", w)
        w = unicodedata.normalize("NFKC", w)
    if _flag("AGENT_GUARD_R38NORM_CASE") and "$" not in w and "`" not in w and not _ASSIGN.match(w) and any("A" <= ch <= "Z" for ch in w):   # an assignment's NAME is case-sensitive (`PKG=x; pip install "$PKG"`)
        head, sep, base = w.rpartition("/")
        w = head + sep + base.lower()
    return w


def _bare(w):
    """The word as a shell would read it for a name test: no quotes, no backslashes, basename, lower case."""
    return re.sub(r"""['"\\]""", "", w).rpartition("/")[2].lower()


def _cmdwords(t):
    n, i = len(t), 0
    out = []
    cmd, wrap, skip = True, 0, False
    here, hd = [], None
    while i < n:
        c = t[i]
        if c in " \t":
            out.append(c)
            i += 1
            continue
        if c == "\n":
            out.append(c)
            i += 1
            while here:                                          # a here-document's body is data to its reader, not a command line: copied as written
                delim, strip = here.pop(0)
                while i < n:
                    j = t.find("\n", i)
                    j = n if j < 0 else j
                    line = t[i:j]
                    out.append(t[i:j + 1])
                    i = min(j + 1, n)
                    if (line.lstrip("\t") if strip else line) == delim:
                        break
            cmd, wrap, skip = True, 0, False
            continue
        if c in ";&|(":
            out.append(c)
            cmd, wrap, skip = True, 0, False
            i += 1
            continue
        if c == ")":
            out.append(c)
            cmd, wrap, skip = True, 0, False
            i += 1
            continue
        if c in "<>":
            j = i
            while j < n and t[j] in "<>&|":
                j += 1
            if t[i:j] == "<<" and j < n and t[j] == "-":
                j += 1
            skip = True                                          # the next word is a file name or a here-document delimiter, never a command word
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
        j = _read_word(t, i)
        if j == i:
            out.append(c)
            i += 1
            continue
        w = t[i:j]
        i = j
        if w.isdigit() and i < n and t[i] in "<>":                # a file descriptor number in front of a redirection, not a command word
            out.append(w)
            continue
        if skip:                                                  # the file name or delimiter after a redirection
            out.append(w)
            if hd is not None:
                here.append((re.sub(r"""['"\\]""", "", w), hd))
                hd = None
            skip = False
            continue
        if cmd:
            if _ASSIGN.match(w):
                out.append(w)
                continue
            cw = _canon_word(w)
            out.append(cw)
            b = _bare(cw)
            if b in _LEADERS:
                continue
            cmd = False
            wrap = _WRAP_WORDS if b in _WRAPPERS else 0
            continue
        if wrap > 0:
            if w.startswith("-") or _ASSIGN.match(w) or w.isdigit():
                out.append(w)
                continue
            cw = _canon_word(w)
            out.append(cw)
            wrap = _WRAP_WORDS if _bare(cw) in _WRAPPERS else wrap - 1
            continue
        out.append(w)
    return "".join(out)


# ---------------------------------------------------------------------------------------------------------------
# the one entry point
# ---------------------------------------------------------------------------------------------------------------
def _canon(t, ifs_param_as):
    """text -> text with the IFS separators folded and the command words canonical. ifs_param_as: ' ' (the v22 / v30 reading) or '' (the empty reading)."""
    if _flag("AGENT_GUARD_R38NORM_IFS"):
        t = _ifs_sep_fold(t, with_param=(ifs_param_as == " " and _flag("AGENT_GUARD_R38NORM_IFSPARAM")))
    return _cmdwords(t)


def views(text):
    """-> [view text, ...]: the ways the shell, or a downstream tool, may read `text` that the raw text hides. [] when nothing applies. Never raises."""
    try:
        if not _on() or not isinstance(text, str) or not text or len(text) > MAX_TEXT:
            return []
        out = []

        def add(v):
            if isinstance(v, str) and v != text and v not in out:
                out.append(v)
        add(_canon(text, " "))
        if _flag("AGENT_GUARD_R38NORM_IFSPARAM"):
            e = _ifs_param_empty(text)
            if e is not None:
                add(_canon(e, ""))
        return out[:MAX_VIEWS]
    except Exception:
        return []
