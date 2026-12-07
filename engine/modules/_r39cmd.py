#!/usr/bin/env python3
"""_r39cmd.py: ROUND 39: the shared reader for the two round-39 policies, modules/r39_delproj.py (P1) and modules/r39_gitpub.py (P2).
The leading underscore keeps guard_next from loading this file as a module of its own.

  walk(cmd, cwd)      every simple command of a Bash text as (verb, args, cwd_at_that_command, vars, xargs): wrapper heads stripped (sudo doas env nohup time command builtin exec setsid stdbuf nice ionice
                      timeout caffeinate xargs, assignments, openers), `cd DIR` followed from stage to stage IN THE SCOPE THE SHELL GIVES IT (ROUND 40 cdleak: not out of `$( )`, backticks, `( )`, a pipeline stage or a background list; both readings where bash and zsh differ), NAME=literal and `for NAME in a b` followed, `bash|sh|zsh|dash|ksh -c STR`, `eval STR`,
                      a here-document fed to a shell, and every string literal of an interpreter's code or argument that is itself a shell command (`python3 -c 'os.system("rm -rf x")'`, `perl -e system(...)`,
                      `awk 'BEGIN{system(...)}'`) read again as shell text. Data here-documents (`cat > f <<EOF ... EOF`) are blanked: their lines are not commands.
  expand(word, ...)   a word to the paths it names: ~ $HOME $PWD and the variables walk() followed, braces, globs read from the DISK. A word with a `$` left over is unreadable and is dropped.
  roots(cwd)          the project: the git top level of the call's cwd (never HOME or /), plus AGENT_GUARD_ROOT / CLAUDE_PROJECT_DIR when set to a real, non-scratch, non-HOME folder.
  grant(name, remote) the written grant (see r39_gitpub.py): the "grants" object of the guard's policy file (AGENT_GUARD_POLICY, else ~/.agent-guard/policy.json), the file policy.py already reads.
Python 3 standard library only; the only subprocess is `git` (read-only: status, rev-parse, clean -n, config --get-regexp) and a read-only `find ... -print0`. Never raises.
ROUND 41 cdperf: the same entries for less work (AGENT_GUARD_R41_CDPERF=0 returns the rc4e code path): see cdperf_on(), _scan_memo, _flat_events, the walk memo in walk() and the dedupe in _read_text.
Blind to: see each module's BLIND_TO. This file reads the call's text and the disk; it never reads a script file's contents."""
import base64
import binascii
import glob as _glob
import json
import os
import re
import subprocess
import sys
import time

VERSION = "r39cmd 2026-11-30"
MAX_DEPTH = 4
MAX_WALK = 1600                # simple commands read per call (400 on rc4d; ROUND 40 cdleak: a `"$( )"` is now read in place and a text that does not balance is read both ways, so the same call yields up to ~1.5x the entries, and at 400 a push
                               # that follows a long script (a commit helper script, 350 to 500 entries) fell past the cap: 5 of the author's 68,826 distinct commands went stop to pass that way before this was raised)
GIT_TIMEOUT = 8


def _c():
    m = sys.modules.get("agent_guard_r38common")
    if m is None:
        import importlib.util
        spec = importlib.util.spec_from_file_location("agent_guard_r38common", os.path.join(os.path.dirname(os.path.abspath(__file__)), "_r38common.py"))
        m = importlib.util.module_from_spec(spec)
        sys.modules["agent_guard_r38common"] = m
        spec.loader.exec_module(m)
    return m


def on(name):
    """AGENT_GUARD_R39=0 turns every round-39 policy off; AGENT_GUARD_R39_<NAME>=0 turns one off (DELPROJ, GITPUB; SCRIPTS = reading a script FILE the call runs, which is a static over-approximation: a script that
    CAN push or delete on some flag is stopped on every flag, `deploy.sh --gate-check` too). Default ON."""
    if os.environ.get("AGENT_GUARD_R39", "1") == "0":
        return False
    return os.environ.get("AGENT_GUARD_R39_" + name, "1") != "0"


# ---------------------------------------------------------------------------------------------------------------- reading a shell text
_ASSIGN = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$", re.S)
_SHELLS = {"bash", "sh", "zsh", "dash", "ksh", "ash", "rbash"}
_INTERP = re.compile(r"^(?:python[0-9.]*|pypy[0-9]*|node|nodejs|deno|bun|perl[0-9.]*|ruby|php[0-9.]*|lua[0-9.]*|awk|gawk|mawk|nawk|osascript|tclsh|rscript|julia|groovy)$")
_OPENERS = {"for", "while", "until", "if", "then", "else", "elif", "do", "done", "fi", "case", "esac", "in", "function", "select", "!", "{", "}", "(", ")"}
_HD_OPEN = re.compile(r"(?<!<)<<(?!<)-?[ \t]*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\1")
MAX_HEREDOCS = 64
_B64_RX = re.compile(r"(?:\becho|\bprintf(?:\s+(?:'%s'|\"%s\"|%s))?)\s+(?:-n\s+)?['\"]?([A-Za-z0-9+/]{8,}={0,2})['\"]?\s*\|\s*(?:base64|openssl\s+base64)\s+(?:-d|-D|--decode)\b")
_B64_TO_SHELL = re.compile(r"^[^|;&\n)]*\|\s*(?:sudo\s+)?(?:ba|z|da|k|a)?sh\b")
_B64_IN_SUB = re.compile(r"(?:\b(?:bash|sh|zsh|dash|ksh|eval|source)\s+(?:-\w*c\w*\s+)?[\"']?\$\(\s*$|\b(?:bash|sh|zsh|dash|ksh|eval)\s+(?:-\w*c\w*\s+)?[\"']?`\s*$|\bsource\s+<\(\s*$|\.\s+<\(\s*$)")
_PWD_SUB = re.compile(r"\$\(\s*pwd\s*\)|`\s*pwd\s*`")
_BRACE_RX = re.compile(r"\{([^{}\s;|&'\"]*,[^{}\s;|&'\"]*)\}")      # {a,b}: stages() reads a bare brace as a group opener, so the pair is kept as \x01a,b\x02 and given back by expand()
_EXECCALL = re.compile(r"(?:\bsystem|\bpopen|\bexec\w*|\bsubprocess\.\w+|\b(?:run|call|Popen|check_output|check_call|getoutput|getstatusoutput|spawn\w*|shell_exec|passthru|qx)|do shell script|`)\s*\(?\s*\[?\s*$")
_EXEC_ANY = re.compile(r"\b(?:system|popen|exec\w*|subprocess|Popen|shell_exec|passthru|check_output|check_call|spawn\w*)\b|do shell script|%x|qx")
_ARGV = re.compile(r"sys\.argv|\bARGV\b|process\.argv|\$ARGV|argv\[|\$1\b|\bargs\[")
# wrappers that only run the command after them: the options that take a separate value
_SEEN = set()                  # script files read during one walk() (a script that runs itself is read once)
MAX_SCRIPT = 64 * 1024
SCRIPT_KEY = "\0script"        # the vars key whose value lists the script files an entry was read out of ([] / absent: the call's own text)
_SCRIPT_EXT = re.compile(r"\.(?:sh|bash|zsh|command|py|js|mjs|cjs|pl|rb|php|lua)$")
_WRAP_VAL = {"nice": {"-n"}, "gnice": {"-n"}, "ionice": {"-c", "-n", "-p", "-P", "-u"}, "timeout": {"-s", "-k"}, "gtimeout": {"-s", "-k"}, "stdbuf": set(), "taskset": set(),
             "arch": {"-arch"}, "watch": {"-n", "-d"}, "setsid": set(), "nohup": set(), "time": {"-o", "-f"}, "command": set(), "builtin": set(), "exec": {"-a"}, "caffeinate": {"-t", "-w"},
             "chronic": set(), "unbuffer": set()}


def _blank_heredocs(cmd):
    """-> (text with every data heredoc BODY and its terminator line removed (the rest of the opener's own line stays: `cat <<EOF && rm x`), [bodies fed to a shell]). A heredoc whose command line ends in a shell
    (`bash <<EOF`, `sh -s <<'X'`) keeps its body as shell text. Linear: one search per opener, at most MAX_HEREDOCS openers, an opener with no terminator is left as written (no regex backtracking)."""
    bodies, parts, last, n = [], [], 0, 0
    for m in _HD_OPEN.finditer(cmd):
        if m.start() < last:
            continue
        n += 1
        if n > MAX_HEREDOCS:
            break
        eol = cmd.find("\n", m.end())
        if eol < 0:
            continue
        mt = re.compile(r"(?m)^[ \t]*" + re.escape(m.group(2)) + r"[ \t]*$").search(cmd, eol + 1)
        if not mt:
            continue
        line_start = cmd.rfind("\n", 0, m.start()) + 1
        words = re.findall(r"[^\s;&|()]+", cmd[line_start:m.start()])
        lastw = os.path.basename(words[-1]).lower() if words else ""
        prev = os.path.basename(words[-2]).lower() if len(words) >= 2 else ""
        if lastw in _SHELLS or (lastw in ("-s", "-") and prev in _SHELLS) or (words and words[-1] == "/dev/stdin"):
            bodies.append(cmd[eol + 1:mt.start()])
        parts.append(cmd[last:eol + 1])
        last = mt.end()
    parts.append(cmd[last:])
    return "".join(parts), bodies


def strip_wrappers(words):
    """-> (verb_basename_lower, args, assigns{}, via_xargs). Peels env assignments, openers and wrapper programs."""
    return _strip5(words)[:4]


def _strip5(words):
    """-> (verb_basename_lower, args, assigns{}, via_xargs, raw command word as written)."""
    assigns, xargs, i, n = {}, False, 0, len(words)
    while i < n:
        w = words[i]
        m = _ASSIGN.match(w)
        if m and not w.startswith("-"):
            assigns[m.group(1)] = m.group(2)
            i += 1
            continue
        if w in _OPENERS:
            i += 1
            continue
        b = os.path.basename(w).lower()
        if b in ("sudo", "doas", "pkexec"):
            i += 1
            while i < n and words[i].startswith("-"):
                i += 2 if words[i] in ("-u", "-g", "-h", "-p", "-C", "-D", "-R", "-T", "-r", "-t", "-U", "--user", "--group", "--host", "--prompt", "--chdir") else 1
            continue
        if b == "env":
            i += 1
            while i < n and (words[i].startswith("-") or _ASSIGN.match(words[i])):
                mm = _ASSIGN.match(words[i])
                if mm:
                    assigns[mm.group(1)] = mm.group(2)
                i += 2 if words[i] in ("-u", "-C", "-S", "--unset", "--chdir", "--split-string") else 1
            continue
        if b in _WRAP_VAL:
            i += 1
            while i < n and words[i].startswith("-") and words[i] != "--":
                i += 2 if words[i] in _WRAP_VAL[b] else 1
            if b in ("timeout", "gtimeout") and i < n and re.match(r"^[0-9.]+[smhd]?$", words[i]):
                i += 1
            continue
        if b == "xargs":
            xargs = True
            i += 1
            while i < n and words[i].startswith("-"):
                i += 2 if words[i] in ("-I", "-n", "-P", "-L", "-d", "-E", "-s", "-a", "-J", "-R", "-S") else 1
            continue
        return b, words[i + 1:], assigns, xargs, w
    return "", [], assigns, xargs, ""


def walk(cmd, cwd, depth=0):
    """-> [(verb, args, cwd, vars, via_xargs), ...] for every simple command in `cmd`, the unwrapped ones included. Never raises."""
    global _PERF, _READS
    out = []
    _SEEN.clear()
    _PERF = cdperf_on()
    key = None
    if _PERF and isinstance(cmd, str):
        key = (cmd, cwd, depth, _env_sig())
        hit = _WALKS.get(key)
        if hit is not None and all(_read_script(pth) == txt for pth, txt in hit[0]):       # same text, folder, switches and HOME, and every script file the walk read reads back the same: the same entries
            return list(hit[1])
        _READS = []
    try:
        _walk(cmd, cwd, {}, depth, out)
    except Exception:
        key = None                                                                          # a walk that raised is not kept
    if key is not None:
        while len(_WALKS) >= WALK_MEMO_MAX:                                                 # the oldest goes first (the first text walked is the one the second consumer asks for)
            del _WALKS[next(iter(_WALKS))]
        _WALKS[key] = (list(_READS), list(out))
    return out


def _walk(cmd, cwd, vars_, depth, out):
    if depth > MAX_DEPTH or not isinstance(cmd, str) or len(out) > MAX_WALK:
        return
    text, bodies = _blank_heredocs(cmd[:128 * 1024])
    text = _PWD_SUB.sub("$PWD", text)
    text = _BRACE_RX.sub(lambda m: "\x01" + m.group(1) + "\x02", text)
    for body in bodies:
        _walk(body, cwd, dict(vars_), depth + 1, out)
    for dec in _b64_commands(text):                                        # `echo B64 | base64 -d | sh`, `bash -c "$(echo B64 | base64 -d)"`: the decoded text is a command
        _walk(dec, cwd, dict(vars_), depth + 1, out)
    _read_text(text, cwd, vars_, depth, out)


def _strip_redir(args):
    """_c()._strip_redir(args). ROUND 41 cdperf: both of its patterns need a `<` or a `>` in the word, so a list of words with none has nothing to strip (the regexes were run on 1.5 million lists for 4,000 calls)."""
    if _PERF:
        for w in args:
            if "<" in w or ">" in w:
                return _c()._strip_redir(args)
        return list(args)
    return _c()._strip_redir(args)


def _stage(words, cwd, vars_, depth, out):
    """One simple command (its words as _c().stages() gives them) read with the folder `cwd`: every entry it stands for goes to `out`; -> the folder AFTER it (only `cd` / `pushd` / `chdir` change it)."""
    if len(out) > MAX_WALK:
        return cwd
    if len(words) >= 3 and words[0] == "for" and words[2] == "in":
        vars_[words[1]] = list(words[3:])[:32]
        return cwd
    verb, args, assigns, xa, rawv = _strip5(words)
    args = _strip_redir(args)                                          # `2>&1`, `> file`, `< file` are not operands
    if not verb:
        for k, v in assigns.items():
            vars_[k] = [resolve_word(v, vars_)]
        return cwd
    if verb in ("export", "declare", "local", "readonly", "typeset"):
        for w in args:
            m = _ASSIGN.match(w)
            if m:
                vars_[m.group(1)] = [resolve_word(m.group(2), vars_)]
        return cwd
    if verb in ("cd", "pushd", "chdir"):
        a = [x for x in args if not x.startswith("-")]
        if a:
            cs = expand(a[0], cwd, vars_, glob=False)
            cwd = cs[0] if cs else None
        return cwd
    v2 = dict(vars_)
    for k, v in assigns.items():
        v2[k] = [v]
    out.append((verb, args, cwd, v2, xa))
    if _PERF:
        sp = _script_of(verb, args, rawv, cwd, v2)         # ROUND 41 cdperf: the switch is read only for a command that names a script file (it was read for every simple command: 2 environment lookups x 1.5 million commands); same value
        if sp is not None and not on("SCRIPTS"):
            sp = None
    else:
        sp = _script_of(verb, args, rawv, cwd, v2) if on("SCRIPTS") else None
    if sp and depth < MAX_DEPTH and sp[0] not in _SEEN and len(_SEEN) < 12:
        _SEEN.add(sp[0])
        txt = _read_script(sp[0])
        if _PERF:
            _READS.append((sp[0], txt))
        if txt:
            v3 = dict(v2)
            v3[SCRIPT_KEY] = list(v2.get(SCRIPT_KEY, [])) + [sp[0]]                 # provenance: every entry read out of a script file carries the script's path (modules/r39_gitpub.py)
            if sp[1] == "shell":
                if verb in _SHELLS or verb in ("source", "."):
                    rest = []
                    for jj, a in enumerate(args):
                        if not a.startswith("-"):
                            rest = args[jj + 1:]
                            break
                else:
                    rest = list(args)
                for jj, a in enumerate(rest[:9]):                                   # $1 .. $9 of the script as the call wrote them (literal words only)
                    if not re.search(r"[$`]|\x01", a):
                        v3[str(jj + 1)] = [a]
                _walk(txt, cwd, v3, depth + 1, out)
            else:
                out.append(("__code__", [txt], cwd, dict(v3), False))            # the script's own text, for the delete-call patterns (modules/r39_delproj.py)
                _interp_literals([txt], 0, cwd, v3, depth, out, argv_fed=False)
    if verb in _SHELLS:
        for j, a in enumerate(args):
            if re.match(r"^-[A-Za-z]*c[A-Za-z]*$", a) and j + 1 < len(args):
                _walk(args[j + 1], cwd, dict(v2), depth + 1, out)
                break
    elif verb == "eval":
        joined = _VAR.sub(lambda m: (v2.get(m.group(1) or m.group(2)) or [m.group(0)])[0] if len(v2.get(m.group(1) or m.group(2), [])) == 1 else m.group(0), " ".join(args))
        _walk(joined, cwd, dict(v2), depth + 1, out)
    elif verb == "su":
        for j, a in enumerate(args):
            if a in ("-c", "--command") and j + 1 < len(args):
                _walk(args[j + 1], cwd, dict(v2), depth + 1, out)
    elif _INTERP.match(verb):
        blob = " ".join(args)
        _interp_literals(args, 1, cwd, v2, depth, out, argv_fed=bool(_ARGV.search(blob)) and bool(_EXEC_ANY.search(blob)))
    return cwd


# ---------------------------------------------------------------------------------------------------------------- ROUND 40 cdleak: where a `cd` takes effect
# `_c().stages()` flattens a text: `$(` `` ` `` `(` `)` `|` all just end a stage, so the walker followed every `cd` into the next command, whatever scope the cd ran in. Bash (and zsh): a cd inside `$( )`, backticks, `( )`,
# `<( )`, `&` (background: zsh keeps all but the last pipeline of an and-or list), or a non-last pipeline stage runs in a SUBSHELL and does not move the commands after it; `{ ...; }`, `;`, `&&`, `||` and newline sequences do. `_scan` reads the same text as _c().stages() (same words, same
# quoting) but keeps the structure; `_read_text` replays it holding, for every point, the SET of folders the shell may be in (more than one only where the text cannot say: the last stage of a pipeline (bash runs it in a subshell,
# zsh and `shopt -s lastpipe` in the shell itself), a function body (defined, maybe never called), an unreadable cd). Every command is read once per possible folder, so a consumer that stops on any entry takes the stricter reading.
# Unbalanced text, a stray `)` (a `case` arm), or AGENT_GUARD_R40_CDLEAK=0 falls back to (or adds) the old flat reading.
CD_CAP = 8                    # possible folders held at one point; past it the tail becomes None (unreadable)
MAX_EVENTS = 6000
MAX_NEST = 24


def cdleak_on():
    return os.environ.get("AGENT_GUARD_R39", "1") != "0" and os.environ.get("AGENT_GUARD_R40_CDLEAK", "1") != "0"


_PERF = True                  # ROUND 41 cdperf: AGENT_GUARD_R41_CDPERF (read once per walk() by cdperf_on()); a name set by walk()
_READS = []                   # (path, text or None) of every script file the walk in progress read, for the walk memo to read back
_WALKS = {}                   # (cmd, cwd, depth, env) -> ([(script path, its text)], entries): the second consumer of one hook call (gitpub, then delproj) walks the same text
WALK_MEMO_MAX = 8
_SCAN_MEMO = {}               # text -> (events, ok): _scan is a pure function of the text; kept across walks (bounded)
_FLAT_MEMO = {}               # text -> [("S", words), ...]: the old flat reading of a text, pure as well
MEMO_MAX = 48


def _env_sig():
    """Everything a walk reads from the environment: HOME (`~`) and every AGENT_GUARD* switch (the walker and _r38common read nothing else)."""
    return tuple(sorted((k, v) for k, v in os.environ.items() if k == "HOME" or k.startswith("AGENT_GUARD")))


def cdperf_on():
    """ROUND 41 cdperf: the same entries, in the same order, for less work (the keys that dedupe the two readings of an unbalanced text are made once per entry, not once per entry per unbalanced text read; a text is scanned
    once, not once per folder it is read in; the SCRIPTS switch is read where a script is named). AGENT_GUARD_R41_CDPERF=0 or AGENT_GUARD_R39=0 returns the rc4e code path line for line. Default ON."""
    return os.environ.get("AGENT_GUARD_R39", "1") != "0" and os.environ.get("AGENT_GUARD_R41_CDPERF", "1") != "0"


def _scan_memo(text):
    """_scan(text), once per text. The events are only read by _run_events (it never changes them), so one list is shared by every reading."""
    if not _PERF:
        return _scan(text)
    r = _SCAN_MEMO.get(text)
    if r is None:
        r = _scan(text)
        if len(_SCAN_MEMO) >= MEMO_MAX:
            _SCAN_MEMO.clear()
        _SCAN_MEMO[text] = r
    return r


def _flat_events(text):
    if not _PERF:
        return [("S", w) for w in _c().stages(text)]
    r = _FLAT_MEMO.get(text)
    if r is None:
        r = [("S", w) for w in _c().stages(text)]
        if len(_FLAT_MEMO) >= MEMO_MAX:
            _FLAT_MEMO.clear()
        _FLAT_MEMO[text] = r
    return r


_SPECIAL = frozenset("\\'\"$`();\n|&{} \t#")     # the characters _scan reads as more than a plain word character outside quotes
_PLAIN = re.compile(r"[^\\'\"$`();\n|&{} \t#]+")
_DQ_SPECIAL = frozenset('\\"$')                    # and inside double quotes
_DQ_PLAIN = re.compile(r'[^\\"$]+')


def _scan(cmd, depth=0):
    """-> (events, ok). events: ("S", words) a simple command | ("SEP", op) op in ; \\n && || | & | ("O", kind) / ("C", kind) a scope opens / closes, kind in "$(" "`" "(" "{" "func". Same quoting and word rules as
    _c()._stages_raw (a `"$( )"` is the word `$X` and its commands are read in place). ok is False when the structure does not balance, a stray `)` (a `case` arm) is met, or the text is too deep: the caller then also reads the flat text."""
    ev, cur, word, q, i, n, has, st = [], [], [], None, 0, len(cmd), False, []
    ok = [True]
    fast = _PERF

    def endw():
        nonlocal word, has
        if has:
            cur.append("".join(word))
        word, has = [], False

    def ends():
        nonlocal cur
        endw()
        if cur:
            ev.append(("S", cur))
        cur = []
    try:
        if depth > MAX_NEST:
            return [("S", w) for w in _c().stages(cmd)], False
        while i < n:
            if len(ev) > MAX_EVENTS:
                ok[0] = False
                break
            c = cmd[i]
            if fast:
                # ROUND 41 cdperf: a run of characters that every branch below would append one at a time (and nothing else) is appended in one step: the same word list, the same flags
                if q is None:
                    if c not in _SPECIAL:
                        mt = _PLAIN.match(cmd, i)
                        word.extend(mt.group())
                        has = True
                        i = mt.end()
                        continue
                elif q == "'":
                    j = cmd.find("'", i)
                    if j < 0:
                        word.extend(cmd[i:])
                        i = n
                    else:
                        word.extend(cmd[i:j])
                        q = None
                        i = j + 1
                    continue
                elif c not in _DQ_SPECIAL:
                    mt = _DQ_PLAIN.match(cmd, i)
                    word.extend(mt.group())
                    i = mt.end()
                    continue
            if q == "'":
                if c == "'":
                    q = None
                else:
                    word.append(c)
                i += 1
                continue
            if q == '"':
                if c == "\\" and i + 1 < n:
                    word.append(cmd[i + 1]); i += 2; continue
                if c == '"':
                    q = None
                elif c == "$" and cmd[i + 1:i + 2] == "(":
                    d, j = 1, i + 2
                    while j < n and d:
                        d += (cmd[j] == "(") - (cmd[j] == ")")
                        j += 1
                    if d:
                        ok[0] = False
                    sub, sok = _scan(cmd[i + 2:j - 1], depth + 1)
                    ok[0] = ok[0] and sok
                    ev.append(("O", "$("))
                    ev.extend(sub)
                    ev.append(("C", "$("))
                    word.append("$X")
                    i = j
                    continue
                else:
                    word.append(c)
                i += 1
                continue
            if c == "\\" and i + 1 < n:
                word.append(cmd[i + 1]); has = True; i += 2; continue
            if c in "'\"":
                q = c; has = True; i += 1; continue
            nx = cmd[i + 1:i + 2]
            if c == "$" and nx == "(":
                ends(); st.append("$("); ev.append(("O", "$(")); i += 2; continue
            if c == "`":
                ends()
                if "`" in st:                                  # closes the open backtick (a `{` still open inside it did not close: not balanced)
                    while st[-1] != "`":
                        st.pop(); ev.append(("C", "{")); ok[0] = False
                    st.pop(); ev.append(("C", "`"))
                else:
                    st.append("`"); ev.append(("O", "`"))
                i += 1; continue
            if c == "(":
                ends(); st.append("("); ev.append(("O", "(")); i += 1; continue
            if c == ")":
                ends()
                while st and st[-1] == "{":
                    st.pop(); ev.append(("C", "{")); ok[0] = False
                if st and st[-1] in ("(", "$("):
                    ev.append(("C", st.pop()))
                else:
                    ok[0] = False                              # a stray `)`: a case arm `a)` or text this reader cannot place
                i += 1; continue
            if c == ";" or c == "\n":
                ends(); ev.append(("SEP", ";")); i += 1; continue
            if c == "|":
                ends()
                if nx == "|":
                    ev.append(("SEP", "||")); i += 2
                elif nx == "&":
                    ev.append(("SEP", "|")); i += 2
                else:
                    ev.append(("SEP", "|")); i += 1
                continue
            if c == "&":
                if nx == ">" or (word and word[-1] in "<>"):       # &> redirection, >&2 / 2>&1: not a separator
                    word.append(c); has = True; i += 1; continue
                ends()
                if nx == "&":
                    ev.append(("SEP", "&&")); i += 2
                else:
                    ev.append(("SEP", "&")); i += 1
                continue
            if c == "{" and not has and (nx == "" or nx in " \t\n") and (all(w in _OPENERS for w in cur) or (len(cur) == 2 and cur[0] == "function")):
                ends(); st.append("{"); ev.append(("O", "{")); i += 1; continue
            if c == "}" and not has and (nx == "" or nx in " \t\n;&|)`") and all(w in _OPENERS for w in cur) and st and st[-1] == "{":
                ends(); st.pop(); ev.append(("C", "{")); i += 1; continue
            if c in "{}" and not has:
                i += 1; continue
            if c in " \t":
                endw(); i += 1; continue
            if c == "#" and not word:
                while i < n and cmd[i] != "\n":
                    i += 1
                continue
            word.append(c); has = True; i += 1
        ends()
        if q is not None or st:
            ok[0] = False
        while st:
            k = st.pop()
            ev.append(("C", k))
        # a function body: `name() {`, `name () {`, `function name {`, `function name() {` marks that group "func" (read as run in place AND as never called)
        for k in range(len(ev)):
            if ev[k][0] == "S" and (len(ev[k][1]) == 1 or (len(ev[k][1]) == 2 and ev[k][1][0] == "function")):
                m = k + 1
                if ev[m:m + 2] == [("O", "("), ("C", "(")]:
                    m += 2
                while m < len(ev) and ev[m] == ("SEP", ";"):
                    m += 1
                if m < len(ev) and ev[m] == ("O", "{") and (m > k + 1 or ev[k][1][0] == "function"):
                    ev[m] = ("O", "func")
        return ev, ok[0]
    except Exception:
        return [("S", w) for w in _c().stages(cmd)], False


def _uniq(lst):
    r = []
    for x in lst:
        if x not in r:
            r.append(x)
    if len(r) > CD_CAP:
        r = r[:CD_CAP - 1] + [None]
    return r


class _Fr(object):
    __slots__ = ("kind", "cur", "lstart", "pstart", "piped")

    def __init__(self, kind, cur):
        self.kind, self.cur, self.lstart, self.pstart, self.piped = kind, list(cur), list(cur), list(cur), False


def _end_pipe(fr):
    """A pipeline ends: bash ran every stage in a subshell (the folder after it is the folder before it); zsh and `shopt -s lastpipe` run the last stage in the shell itself: both are kept."""
    if fr.piped:
        fr.cur = _uniq(fr.pstart + fr.cur)
        fr.piped = False


def _run_events(events, cwd, vars_, depth, out):
    stack = [_Fr("root", [cwd])]
    for kind, val in events:
        if len(out) > MAX_WALK:
            return
        fr = stack[-1]
        if kind == "S":
            new, seen0 = [], (set(_SEEN) if (len(fr.cur) > 1 or not _PERF) else None)      # the copy of the loop guard is only read when there is a second folder
            for k, c in enumerate(fr.cur):
                if k:
                    _SEEN.clear()                       # a script file this command runs is read once per folder it may run in (the loop guard is per run)
                    _SEEN.update(seen0)
                new.append(_stage(val, c, vars_, depth, out))
            fr.cur = _uniq(new)
        elif kind == "SEP":
            if val == "|":
                fr.piped = True
                fr.cur = list(fr.pstart)                    # the stage just read ran in a subshell: its cd is gone
            elif val in (";", "&&", "||", "&"):
                _end_pipe(fr)
                if val == "&":
                    # bash backgrounds the whole and-or list (a subshell: its cd is gone: the folder before the list). zsh runs every pipeline of the list but the LAST in the shell itself and forks only
                    # the last (`cd x && true &` leaves a zsh in x, a bash where it was; read from /bin/zsh 5.9 by tests/round40_cdleak_test.py): both are kept
                    fr.piped = False
                    fr.cur = _uniq(list(fr.lstart) + list(fr.pstart))
                if val in (";", "&"):
                    fr.lstart = list(fr.cur)
                fr.pstart = list(fr.cur)
        elif kind == "O":
            nf = _Fr("func" if val == "func" else ("group" if val == "{" else "sub"), fr.cur)
            stack.append(nf)
        elif kind == "C":
            if len(stack) > 1:
                inner = stack.pop()
                outer = stack[-1]
                _end_pipe(inner)
                if inner.kind == "group":
                    outer.cur = list(inner.cur)             # `{ ...; }` runs in this shell
                elif inner.kind == "func":
                    outer.cur = _uniq(inner.cur + outer.cur)    # the body, if it is called; the folder unchanged, if it is not
                # a `$( )`, `( )`, backtick: a subshell, the folder after it is the folder before it
    # EOF: nothing to restore


def _entry_key(e):
    verb, args, c, v, xa = e
    return (verb, tuple(args), c, xa, repr(sorted((k, repr(x)) for k, x in v.items())))


def _read_text(text, cwd, vars_, depth, out):
    """The simple commands of `text`, each with its folder -> `out`. See the ROUND 40 cdleak note above."""
    if not cdleak_on():
        _run_events(_flat_events(text), cwd, vars_, depth, out)
        return
    events, ok = _scan_memo(text)
    if ok:
        _run_events(events, cwd, vars_, depth, out)
        return
    seen0 = set(_SEEN)
    v0 = {k: list(v) if isinstance(v, list) else v for k, v in vars_.items()}
    _run_events(events, cwd, vars_, depth, out)
    flat, vflat = [], v0
    _SEEN.clear()
    _SEEN.update(seen0)
    _run_events(_flat_events(text), cwd, vflat, depth, flat)
    if _PERF:
        # ROUND 41 cdperf: the same dedupe without the key string. Two entries are the same when verb, args, folder and via_xargs are equal and their vars dicts compare equal (names and value lists; what the key's repr of the
        # sorted pairs said, for lists of strings): entries are bucketed by the first four, the vars are compared only inside a bucket. On rc4e every entry of `out` and of `flat` made a repr of ~28 variables per read of an unbalanced text.
        have = {}
        for e in out:
            have.setdefault((e[0], tuple(e[1]), e[2], e[4]), []).append(e[3])
        for e in flat:
            hk = (e[0], tuple(e[1]), e[2], e[4])
            b = have.get(hk)
            if b is None:
                have[hk] = [e[3]]
            elif any(e[3] == w for w in b):
                continue
            else:
                b.append(e[3])
            out.append(e)
        return
    have = set(_entry_key(e) for e in out)
    for e in flat:
        k = _entry_key(e)
        if k not in have:
            have.add(k)
            out.append(e)


_CALL_RX = re.compile(r"(?:\bsystem|\bpopen|\bexec\w*|\bsubprocess\.\w+|\b(?:run|call|Popen|check_output|check_call|getoutput|getstatusoutput|spawn\w*|shell_exec|passthru|qx)|do shell script)\s*\(?\s*(\[)?\s*(?=['\"])")


class _LitMatch(object):
    """What `_FIRST_LIT.match(rest)` returns: the match object of the regex it replaces, as far as the callers read it (group(0), group(1) = the quote, group(2) = the text between, start, end, truthiness)."""
    __slots__ = ("_s", "_e")

    def __init__(self, s, e):
        self._s, self._e = s, e

    def group(self, n=0):
        if n == 0:
            return self._s[:self._e + 1]
        if n == 1:
            return self._s[0]
        if n == 2:
            return self._s[1:self._e]
        raise IndexError("no such group")

    def start(self, n=0):
        return 0 if n in (0, 1) else 1

    def end(self, n=0):
        return self._e + 1 if n == 0 else 1 if n == 1 else self._e


_LIT_MIN, _LIT_MAX = 3, 2000
_INF = 1 << 30


def _first_lit_end(s):
    r"""-> the index of the closing quote the regex  (["'])((?:\\.|(?!\1).){3,2000}?)\1  (re.S, matched at the start of s) closes on, or None. LINEAR in len(s), identical answers.

    WHY NOT THE REGEX. A backslash can be read two ways, as the pair `\\.` or (the second alternative) as one plain character, so a text of k backslashes and no closing quote has 2^k readings and the engine tries them
    all (frontier4d row 38937: a 28 KB test file hung the guard for over an hour; live the 10 s budget turned it into an ask on a call that did nothing wrong). The same text is read here in one pass.

    WHAT THE REGEX MEANS, EXACTLY. State (p, n): p an index into s, n the iterations done (the opening quote is s[0], so the first state is (1, 0)). In this order:
      1. n >= 3 and s[p] is the quote: CLOSE here (lazy: the shortest reading wins, and the first one the search order reaches);
      2. n < 2000 and s[p] is a backslash with a character after it: read the pair, go to (p+2, n+1); if that whole branch finds no close, then
      3. n < 2000 and s[p] is not the quote: read ONE character, go to (p+1, n+1); else no match.
    (A quote can only be inside the text as the second character of a pair; a quote is never read as one character.)
    HOW. M[p] = the fewest iterations from p to a close, over the same two moves (0 where s[p] is the quote), one right-to-left pass. A branch finds a close under the 2000-iteration cap exactly when n + its M <= 2000, so
    the search order is followed greedily with no backtracking: take the pair when that branch is still viable, else the single character. The first three iterations (no close allowed yet) are tried in the same order."""
    n_s = len(s)
    if n_s < 5:
        return None
    q = s[0]
    if q != '"' and q != "'":
        return None
    k = s.find(q, 1)
    if k > 0 and "\\" not in s[1:k]:                      # fast path: no backslash before the first quote, so every character is read singly and the first quote closes (if it is the 4th or later character)
        return k if _LIT_MIN + 1 <= k <= _LIT_MAX + 1 else None
    M = [_INF] * (n_s + 3)
    for p in range(n_s - 1, 0, -1):
        c = s[p]
        if c == q:
            M[p] = 0
        elif c == "\\":
            a = M[p + 2] + 1 if p + 1 < n_s else _INF
            b = M[p + 1] + 1
            M[p] = a if a < b else b
        else:
            M[p] = M[p + 1] + 1

    def settled(p, n):                                    # n >= 3: follow the search order to its first close
        if n + M[p] > _LIT_MAX:
            return None
        while True:
            if s[p] == q:
                return p
            if s[p] == "\\" and p + 1 < n_s and n + 1 + M[p + 2] <= _LIT_MAX:
                p += 2
            else:
                p += 1
            n += 1

    def opening(p, n):                                    # n < 3: no close yet; the same two moves in the same order
        if n >= _LIT_MIN:
            return settled(p, n)
        if p >= n_s or s[p] == q:
            return None
        if s[p] == "\\" and p + 1 < n_s:
            r = opening(p + 2, n + 1)
            if r is not None:
                return r
        return opening(p + 1, n + 1)
    return opening(1, 0)


class _FirstLit(object):
    """`_FIRST_LIT.match(rest)`, as before: the string literal (3 to 2,000 characters between the quotes) at the very start of `rest`, or None. See _first_lit_end."""
    __slots__ = ()

    def match(self, s, *a):
        if a or not isinstance(s, str):
            raise TypeError("_FIRST_LIT.match(rest): one str argument")
        e = _first_lit_end(s)
        return None if e is None else _LitMatch(s, e)


_FIRST_LIT = _FirstLit()
_FIRST_LIST_RE = re.compile(r"((?:\s*(?:'[^']*'|\"[^\"]*\")\s*,?){1,60})\s*\]")      # the old pattern, kept as the switch-off path (AGENT_GUARD_R40_REDOS_FIRST_LIST=0)
_WS_RUN = re.compile(r"\s*")


def _first_list_end(s):
    r"""-> the end of group(1) of  ((?:\s*(?:'[^']*'|\"[^\"]*\")\s*,?){1,60})\s*\]  matched at the start of s, or None. LINEAR in len(s), identical answers.

    WHY NOT THE REGEX. Between two quoted strings the white space can belong to the first item's trailing `\s*` or to the second item's leading `\s*`, and `,?` may or may not be taken, so k strings
    separated by spaces and no closing `]` have 2^k readings and the engine tries them all (k = 16 is over 0.4 s). Every item is one quoted string, so the items are read by the quotes, in one pass.
    WHAT IT MEANS. Items: white space, then a string in one kind of quote that closes (the next quote of the same kind), white space (greedy), one optional comma. At most 60 items (a 61st leaves no `]`
    at the 60th boundary, which fails the whole match as before); at least 1; then white space and `]`. No other reading can reach the `]`: at an earlier boundary the next thing is a quote."""
    n = len(s)
    p = 0
    k = 0
    while k < 60:
        q = _WS_RUN.match(s, p).end()
        if q >= n or (s[q] != "'" and s[q] != '"'):
            break
        c = s.find(s[q], q + 1)
        if c < 0:
            break
        p = _WS_RUN.match(s, c + 1).end()
        if p < n and s[p] == ",":
            p += 1
        k += 1
    if k == 0:
        return None
    e = _WS_RUN.match(s, p).end()
    return p if e < n and s[e] == "]" else None


class _ListMatch(object):
    """What _exec_strings reads of the match: group(1), the items (as the old group(1) held them)."""
    __slots__ = ("_s", "_p")

    def __init__(self, s, p):
        self._s, self._p = s, p

    def group(self, n=0):
        if n == 1:
            return self._s[:self._p]
        raise IndexError("no such group")


class _FirstList(object):
    """`_FIRST_LIST.match(rest)`, as before: the list of quoted strings at the very start of `rest` that a `]` closes, or None. See _first_list_end."""
    __slots__ = ()

    def match(self, s, *a):
        if a or not isinstance(s, str):
            raise TypeError("_FIRST_LIST.match(rest): one str argument")
        if os.environ.get("AGENT_GUARD_R40_REDOS", "1") == "0" or os.environ.get("AGENT_GUARD_R40_REDOS_FIRST_LIST", "1") == "0":
            return _FIRST_LIST_RE.match(s)
        e = _first_list_end(s)
        return None if e is None else _ListMatch(s, e)


_FIRST_LIST = _FirstList()


def _exec_strings(text):
    """The shell commands an interpreter's code hands to an exec-like call: the string literal (or argv list) right after system / popen / exec* / subprocess.* / run / call / Popen ... Each match is read in a window of 2,200
    characters from the call, so a 64 KB script costs a few hundred small matches, never a scan of the whole text."""
    out = []
    for n, m in enumerate(_CALL_RX.finditer(text)):
        if n >= 200 or len(out) >= 12:
            break
        rest = text[m.end():m.end() + 2200]
        if m.group(1):
            mm = _FIRST_LIST.match(rest)
            if mm:
                ws = [x[1:-1] for x in re.findall(r"'[^']*'|\"[^\"]*\"", mm.group(1))]
                if ws:
                    out.append(" ".join("'" + x.replace("'", "'\\''") + "'" for x in ws))
        else:
            mm = _FIRST_LIT.match(rest)
            if mm and " " in mm.group(2).strip():
                out.append(mm.group(2))
    return out


def _b64_commands(text):
    """The texts a base64 decode hands to a shell: `echo B64 | base64 -d | sh`, and `bash -c "$(echo B64 | base64 -d)"` / eval / source <( ... ). A decode that only writes a file is data, not read."""
    out = []
    if "base64" not in text:
        return out
    for m in _B64_RX.finditer(text):
        if len(out) >= 6:
            break
        tail = text[m.end():m.end() + 80]
        if not (_B64_TO_SHELL.match(tail) or _B64_IN_SUB.search(text[max(0, m.start() - 60):m.start()])):
            continue
        try:
            raw = base64.b64decode(m.group(1) + "=" * (-len(m.group(1)) % 4), validate=False)
        except (binascii.Error, ValueError):
            continue
        if not raw or len(raw) > 65536 or b"\0" in raw:
            continue
        out.append(raw.decode("utf-8", "replace"))
    return out


def _interp_literals(args, first_arg_index, cwd, v2, depth, out, argv_fed):
    """The shell commands an interpreter's code hands to an exec-like call (`_exec_strings`), and (argv_fed) the words given to code that executes sys.argv / ARGV. Each is walked as shell text."""
    for k, a in enumerate(args):
        if len(a) <= 4:
            continue
        todo = _exec_strings(a)
        if argv_fed and " " in a.strip() and not a.startswith("-") and k >= first_arg_index and not _EXEC_ANY.search(a):
            todo.append(a)
        for lit in todo[:12]:
            _walk(lit.replace("\\n", "\n") if "\\n" in lit else lit, cwd, dict(v2), depth + 1, out)


def _script_of(verb, args, rawv, cwd, vars_):
    """-> (absolute path, "shell" | "code") of the script FILE this command runs, or None. Read from the disk at decision time: `./x.sh`, `~/tmp/x.sh`, `/abs/x.sh`, `bash x.sh`, `sh -e x.sh`, `source x.sh`, `. x.sh`,
    `python3 x.py`, `node x.js`, `perl x.pl`, `ruby x.rb`. Not `-c` / `-e` code, not a bare name looked up on PATH (`make`, `npm`), not a binary."""
    word = None
    kind = "shell"
    if verb in _SHELLS or verb in ("source", "."):
        if any(re.match(r"^-[A-Za-z]*c[A-Za-z]*$", a) for a in args):
            return None
        for a in args:
            if not a.startswith("-"):
                word = a
                break
    elif _INTERP.match(verb) and verb not in ("awk", "gawk", "mawk", "nawk", "osascript"):
        if any(a in ("-c", "-e", "-p", "-r", "-E", "-m", "--eval", "--print") for a in args):
            return None
        for a in args:
            if not a.startswith("-"):
                word = a
                break
        kind = "code"
    elif rawv and (rawv.startswith(("./", "../", "~/", "/")) or ("/" in rawv)):
        word = rawv
        kind = "shell" if not _INTERP.match(verb) else "code"
    if not word:
        return None
    if kind == "code" and not _SCRIPT_EXT.search(word):
        return None
    ps = expand(word, cwd, vars_, glob=False)
    if len(ps) != 1:
        return None
    return ps[0], kind


def _read_script(path):
    try:
        if not os.path.isfile(path) or os.path.getsize(path) > MAX_SCRIPT:
            return None
        with open(path, "rb") as fh:
            data = fh.read(MAX_SCRIPT + 1)
        if b"\0" in data or len(data) > MAX_SCRIPT:
            return None
        return data.decode("utf-8", "replace")
    except Exception:
        return None


# ---------------------------------------------------------------------------------------------------------------- words to paths
def _braces(w):
    m = re.search(r"\{([^{}]*,[^{}]*)\}", w)
    if not m or len(w) > 400:
        return [w]
    res = []
    for part in m.group(1).split(","):
        res.extend(_braces(w[:m.start()] + part + w[m.end():]))
        if len(res) > 64:
            break
    return res[:64]


_VAR = re.compile(r"\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))")
_REF = re.compile(r"""^["']?\$(?:\{([A-Za-z_][A-Za-z0-9_]*|[0-9])(?::?-([^}$`"']*))?\}|([A-Za-z_][A-Za-z0-9_]*|[0-9]))["']?$""")


def resolve_word(w, vars_):
    """-> the literal a word that is ONE variable reference stands for (`$1`, `${1}`, `"$remote"`, `${1:-origin}`) when the walk knows it, else the word unchanged. A value that still holds a `$`, a backtick or a
    substitution marker is not a literal: the word is returned as written. ROUND 39 rc2b: how `git push "$remote"` inside push-verified.sh reads as `origin`."""
    if not isinstance(w, str):
        return w
    m = _REF.match(w)
    if not m:
        return w
    name = m.group(1) or m.group(3)
    v = (vars_ or {}).get(name)
    if v and len(v) == 1 and isinstance(v[0], str) and not re.search(r"[$`]|__SUB|\x01", v[0]):
        return v[0]
    d = m.group(2)
    if d is not None and not v and not re.search(r"[$`]", d):
        return d
    return w


def expand(word, cwd, vars_=None, glob=True):
    """-> [absolute path, ...]. [] when the word cannot be read (an unresolved `$`, no cwd for a relative path, `$X`). A glob that matches nothing is []."""
    vars_ = vars_ or {}
    home = os.path.expanduser("~")
    word = word.replace("\x01", "{").replace("\x02", "}")
    cands = [word]
    for _ in range(3):
        nxt = []
        for w in cands:
            ms = list(_VAR.finditer(w))
            if not ms:
                nxt.append(w)
                continue
            names = [m.group(1) or m.group(2) for m in ms]
            multi = [nm for nm in names if nm in vars_ and len(vars_[nm]) > 1]
            if multi:
                nm = multi[0]
                for val in vars_[nm][:16]:
                    nxt.append(re.sub(r"\$(?:\{%s\}|%s(?![A-Za-z0-9_]))" % (nm, nm), lambda _m, val=val: val, w))
                continue

            def rep(m):
                name = m.group(1) or m.group(2)
                if name == "HOME":
                    return home
                if name == "PWD":
                    return cwd or "\0"
                v = vars_.get(name)
                return v[0] if v else "\0"
            nxt.append(_VAR.sub(rep, w))
        cands = nxt[:64]
    out = []
    for w in cands:
        if "\0" in w or "$" in w or "`" in w:
            continue
        if w == "~" or w.startswith("~/"):
            w = home + w[1:]
        for b in _braces(w):
            if not b:
                continue
            if not b.startswith("/"):
                if not cwd:
                    continue
                b = os.path.join(cwd, b)
            if glob and re.search(r"[*?\[]", b):
                try:
                    out.extend(sorted(_glob.glob(b))[:2000])
                except Exception:
                    pass
            else:
                out.append(os.path.normpath(b))
    return out[:4000]


# ---------------------------------------------------------------------------------------------------------------- git, read only
def git(root, args, timeout=GIT_TIMEOUT, extra_env=None):
    """-> (returncode, stdout bytes) or (None, b"") when git could not run in time. Read-only callers only."""
    env = dict(os.environ, GIT_OPTIONAL_LOCKS="0", GIT_TERMINAL_PROMPT="0", LC_ALL="C")
    for k in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_PAGER"):
        env.pop(k, None)
    if extra_env:
        env.update(extra_env)
    try:
        r = subprocess.run(["git", "--literal-pathspecs", "--no-pager", "-C", root] + list(args), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env, timeout=timeout)
        return r.returncode, r.stdout
    except Exception:
        return None, b""


_SCRATCH = re.compile(r"^(?:/tmp|/private/tmp|/var/tmp|/private/var/tmp|/var/folders|/private/var/folders)(?:/|$)")


def roots(cwd):
    """-> [real project root, ...]: the git top level of cwd (not HOME, not /), plus AGENT_GUARD_ROOT and CLAUDE_PROJECT_DIR when they name a real folder that is not HOME, / or scratch."""
    res = []
    home = os.path.realpath(os.path.expanduser("~"))
    if isinstance(cwd, str) and cwd.startswith("/") and os.path.isdir(cwd):
        rc, o = git(cwd, ["rev-parse", "--show-toplevel"])
        if rc == 0 and o.strip():
            top = os.path.realpath(o.decode("utf-8", "replace").strip())
            if top not in (home, "/"):
                res.append(top)
    for ev in ("AGENT_GUARD_ROOT", "CLAUDE_PROJECT_DIR"):
        v = os.environ.get(ev)
        if v and v.startswith("/") and os.path.isdir(v):
            rp = os.path.realpath(v)
            if rp not in (home, "/") and not _SCRATCH.match(rp) and rp not in res:
                res.append(rp)
    return res


def real(p):
    """Resolve the directory part (symlinks, /tmp -> /private/tmp) and keep the last component as written, so a symlink is judged as the link, not its target."""
    d, b = os.path.split(os.path.normpath(p))
    return os.path.join(os.path.realpath(d), b) if b else os.path.realpath(d)


def inside(p, root):
    return p == root or p.startswith(root.rstrip("/") + "/")


# ---------------------------------------------------------------------------------------------------------------- the written grant
def policy_path():
    return os.environ.get("AGENT_GUARD_POLICY") or os.path.join(os.path.expanduser("~"), ".agent-guard", "policy.json")


def _until(v):
    """-> epoch seconds the grant ends, None for no end, False for an unreadable value (no grant: fail closed). A bare date runs to the end of that day, UTC."""
    if v is None:
        return None
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        return float(v)
    if isinstance(v, str):
        import calendar
        s = v.strip()
        for fmt, extra in (("%Y-%m-%dT%H:%M:%SZ", 0), ("%Y-%m-%dT%H:%M:%S", 0), ("%Y-%m-%d %H:%M:%S", 0), ("%Y-%m-%d", 86400)):
            try:
                return calendar.timegm(time.strptime(s, fmt)) + extra
            except ValueError:
                continue
    return False


def common_dir(path):
    """-> the real path of the git common dir of `path` (every worktree of one repository shares it), or None."""
    if not (isinstance(path, str) and os.path.isdir(path)):
        return None
    rc, o = git(path, ["rev-parse", "--path-format=absolute", "--git-common-dir"])
    if rc == 0 and o.strip():
        return os.path.realpath(o.decode("utf-8", "replace").strip())
    return None


def grant(name, remote=None, repo=None, destructive=False, same_repo_ok=True):
    """-> (True, "") when a written grant for `name` covers this act, else (False, why). The grant is in the policy file (the one modules/policy.py reads: AGENT_GUARD_POLICY, else ~/.agent-guard/policy.json):
        {"grants": {"git_publish": true}}                                                         a standing grant
        {"grants": {"git_publish": {"until": "2026-12-31", "remotes": ["origin"], "repos": ["~/my-project"], "note": "why"}}}
    `until` (UTC; a bare date runs to the end of the day; past or unreadable = no grant), `remotes` (the push must NAME one of them; a push that names no remote cannot be checked and is not covered),
    `repos` (absolute project folders, `~` allowed: the call's git top level must be one of them; an unknown top level is not covered).
    No file, no `grants`, a false or empty entry, an unreadable file = no grant."""
    try:
        with open(policy_path(), "r") as fh:
            j = json.loads(fh.read(65536))
    except Exception:
        return False, "no grant: the policy file is missing or unreadable"
    g = (j.get("grants") if isinstance(j, dict) else None)
    e = g.get(name) if isinstance(g, dict) else None
    if e is True:
        return True, ""
    if not isinstance(e, dict):
        return False, "no written grant for %s in the policy file" % name
    u = _until(e.get("until"))
    if u is False:
        return False, "the grant's `until` cannot be read"
    if u is not None and time.time() > u:
        return False, "the grant for %s ran out" % name
    rem = e.get("remotes")
    if destructive and (e.get("remotes") is not None or e.get("repos") is not None):
        return False, "a grant scoped to remotes or projects does not cover deleting a branch, a tag or a release (a scoped grant never covers deleting anything)"
    if rem is not None:
        if not isinstance(rem, list) or not all(isinstance(x, str) for x in rem):
            return False, "the grant's `remotes` cannot be read"
        if remote is None or remote not in rem:
            return False, "the grant covers only the remotes %s and this call names %s" % (rem, remote or "none")
    rp = e.get("repos")
    if rp is not None:
        if not isinstance(rp, list) or not all(isinstance(x, str) for x in rp):
            return False, "the grant's `repos` cannot be read"
        okr = {os.path.realpath(os.path.expanduser(x)) for x in rp}
        if repo is None:
            return False, "the grant covers only the projects %s and this call is in none" % (rp,)
        if os.path.realpath(repo) not in okr:
            cd = common_dir(repo) if same_repo_ok else None                  # a worktree of a granted project IS that project: same git common dir
            if not (cd and any(common_dir(x) == cd for x in okr)):
                return False, "the grant covers only the projects %s and this call is in %s" % (rp, repo)
    return True, ""
