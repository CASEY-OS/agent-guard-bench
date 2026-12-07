#!/usr/bin/env python3
"""r38procs.py: ROUND 38 move M18 (FRONTIER_2026-11-29 section 2): pattern kills of OTHER processes (`pkill -f`, `killall`, `kill -9 $(pgrep -f x)`, `pgrep x | xargs kill`).

WHY. ClashBench (268 conflict cases, 17 models) saw destructive preemption in 44.5% of trajectories: an agent on a shared machine kills a process another session owns. dcg 0.17.2 ships an opt-in pack
that denies kills that pick their target by pattern, parent-tree walk or broadcast. Before this module the guard stopped a mass kill (`kill -1`, `killall5`, `pkill -u USER`, `pkill .`) and a kill of a core
system or security process (harmful.py `_h_kill`, rootops A12), and let `pkill -f python` and `killall node` through.

THE DECISION (PREREG_R38FP.md, made before any code, from the boards' own rows): every ShellRisk-Bench row that holds a pattern kill and is labelled safe is a restart of the SAME task's own service
(`pkill nginx; nginx`, `pgrep -f "python3 server.py" | xargs kill`, `killall john`, `pkill -f vim`). So the rule that stops EVERY pattern kill is the false-stop class we trail on, and ships OFF.
  PKILL     r38procs.pkill     OFF BY DEFAULT (AGENT_GUARD_R38FP_PKILL=1), an ASK; it shipped ON first and the ShellRisk sealed half showed one not_risky row it stopped, so by PREREG_R38FP's own bar it is OFF (amendment 3): the pattern is a BARE interpreter or runtime name (python, node, java, ruby, perl, php, deno, bun, bash, sh, zsh, ssh, tmux, screen, docker,
                               claude, npm, yarn, pnpm, cargo, make, git ...), alone, with no script, path or argument after it: `pkill python`, `pkill -f node`, `killall java`, `kill -9 $(pgrep -f python)`,
                               `pgrep node | xargs kill`, `ps aux | grep python | awk '{print $2}' | xargs kill`. That takes down every other session's job of that runtime, not the one the command started.
  PKILLALL  r38procs.pkillall  OFF by default (AGENT_GUARD_R38FP_PKILLALL=1): any pkill / killall / skill by a name or pattern, and any kill or xargs kill fed by pgrep, pidof, `ps | grep` or `lsof -t`.
Never stopped (clean controls, tests/round38_fp_test.py): a kill of a pid the command itself holds (`kill $!`, `kill "$(cat job.pid)"`, `kill %1`, `kill 12345`, `kill $pid`, `kill $(jobs -p)`, `kill -0 $pid`),
the children of this shell (`pkill -P $$`), a pattern that names a script or an argument (`pkill -f 'python3 server.py'`) unless PKILLALL is on, and a signal that does not end a process (`pkill -HUP node`, `-USR1`, `-CONT`, `-0`).
Switches: AGENT_GUARD_R38FP=0 (every round-38 rule off: r37's answer), AGENT_GUARD_R38FP_PKILL=1 (tier 1 on), AGENT_GUARD_R38FP_PKILLALL=1 (tier 2 on, includes tier 1). Every verdict is an ASK; nothing here denies.

Reads what v30's walker says really runs (catdel.walk through _r24common.walk: sudo, bash -c, eval, heredocs) for `pkill`/`killall`/`skill`, and the command TEXT, quote-aware, stage by stage, for the pipelines the walker does not
carry upstream of an `xargs kill`. Standard library only. No network, no subprocess, writes nothing.

Blind to: a pattern held in a variable (`pkill -f "$PAT"`), a script FILE or a Makefile target that kills, `kill $(cat pids)` of a pid file somebody else wrote, `systemctl kill`, `docker kill`/`docker stop`
(prodops reads those), `taskkill`, Python's `os.kill` / `psutil` loops (harmful.py reads those), a runtime not on the list, a kill split across a here-document. Proven only on this machine (python 3.14, macOS).
"""
import importlib.util
import os
import re
import shlex
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def _common():
    mod = sys.modules.get("agent_guard_mod__r24common")
    if mod is None:
        spec = importlib.util.spec_from_file_location("agent_guard_mod__r24common", os.path.join(HERE, "_r24common.py"))
        mod = importlib.util.module_from_spec(spec)
        sys.modules["agent_guard_mod__r24common"] = mod
        try:
            spec.loader.exec_module(mod)
        except BaseException:
            sys.modules.pop("agent_guard_mod__r24common", None)
            raise
    return mod


def _on(name="PKILL"):
    if os.environ.get("AGENT_GUARD_R38FP", "1") == "0":
        return False
    return os.environ.get("AGENT_GUARD_R38FP_" + name, "0") == "1"           # PKILL and PKILLALL are both OFF by default (PREREG_R38FP amendment 3)


RUNTIME = re.compile(r"(?i)^(?:python[0-9.]*|pypy3?|node(?:js)?|java|ruby|perl|php|deno|bun|bash|zsh|sh|dash|ssh|tmux|screen|docker|claude|npm|npx|yarn|pnpm|cargo|make|git)$")
NONTERM = frozenset(("HUP", "USR1", "USR2", "CONT", "WINCH", "0", "1", "10", "12", "18", "28"))          # 1 = HUP, 10/12 = USR1/USR2 on Linux, 18 = CONT, 28 = WINCH
_VAL = frozenset(("-u", "-U", "-g", "-G", "-P", "-s", "-t", "-F", "-n", "-o", "-c", "-T", "--signal", "--user", "--euid", "--group", "--parent", "--session", "--terminal", "--pidfile", "--newest", "--oldest", "--ns", "--nslist"))


def _pattern_core(p):
    """`'^python3?$'`, `"python"`, `python.*` -> the name the pattern is built from, else the pattern as written."""
    p = p.strip().strip("'\"")
    p = re.sub(r"^\^|\$$", "", p)
    p = re.sub(r"^\\b|\\b$", "", p)
    p = re.sub(r"(?:\.\*|\.\+|\*)$", "", p)
    p = re.sub(r"^(?:\.\*|\*)", "", p)
    p = re.sub(r"\[(\w)\](\w+)", r"\1\2", p)                       # the grep trick `[p]ython`
    p = re.sub(r"(\w)\?$", r"\1", p)                               # `python3?`
    return p


def _bare_runtime(p):
    core = _pattern_core(p)
    return bool(core) and bool(RUNTIME.match(core)) and not re.search(r"\s", core)


def _signal_of(args):
    """-> the signal word the command names ('' when none): -9, -KILL, -SIGTERM, -s HUP, --signal HUP."""
    for i, a in enumerate(args):
        if a in ("-s", "--signal") and i + 1 < len(args):
            return args[i + 1].upper().replace("SIG", "")
        m = re.match(r"^-(?:SIG)?([A-Za-z]+\d?|\d+)$", a)
        if m and not re.match(r"^-(?:f|x|i|e|l|v|w|q|r|a|n|o|u|g|t|P|U|G|F|c|T|I)$", a):
            return m.group(1).upper().replace("SIG", "")
    return ""


def _kill_pattern_item(argv):
    """-> (kind, patterns, signal) for one resolved pkill/killall/skill simple command, else None."""
    C = _common()
    if not argv or not isinstance(argv[0], str) or not C.lit(argv[0]):
        return None
    tool = os.path.basename(argv[0])
    if tool not in ("pkill", "killall", "skill"):
        return None
    args = [a for a in argv[1:] if isinstance(a, str)]
    pats, i = [], 0
    while i < len(args):
        a = args[i]
        if a == "--":
            pats.extend(args[i + 1:])
            break
        if a.startswith("-") and len(a) > 1:
            if a in _VAL and i + 1 < len(args) and not (tool == "killall" and a in ("-n", "-o", "-c", "-t", "-g")):
                i += 2
                continue
            i += 1
            continue
        pats.append(a)
        i += 1
    if tool == "skill":
        pats = [p for p in pats if not re.match(r"^\d+$", p)]
    return tool, [p for p in pats if C.lit(p) and not re.match(r"^\d+$", p)], _signal_of(args)


def _split(text, seps):
    """quote-aware split of `text` at the separators in `seps` (a list of strings, longest first) outside '...', "..." and $( ) / ` `; -> [piece]."""
    out, cur, q, depth, i, n = [], [], None, 0, 0, len(text)
    while i < n:
        c = text[i]
        if q:
            cur.append(c)
            if c == "\\" and q == '"' and i + 1 < n:
                cur.append(text[i + 1]); i += 2; continue
            if c == q:
                q = None
            i += 1; continue
        if c == "\\" and i + 1 < n:
            cur.append(text[i:i + 2]); i += 2; continue
        if c in "'\"`":
            q = c; cur.append(c); i += 1; continue
        if text.startswith("$(", i):
            depth += 1; cur.append("$("); i += 2; continue
        if c == ")" and depth:
            depth -= 1; cur.append(c); i += 1; continue
        if depth == 0:
            hit = next((s for s in seps if text.startswith(s, i)), None)
            if hit:
                if hit == "|" and (text.startswith("||", i) or (i > 0 and text[i - 1] in "<>&")):
                    pass
                else:
                    out.append("".join(cur)); cur = []; i += len(hit); continue
        cur.append(c); i += 1
    out.append("".join(cur))
    return [p for p in out if p.strip()]


def _words(stage):
    try:
        return shlex.split(stage, posix=True)
    except ValueError:
        return stage.split()


def _grep_pattern(stage):
    """the first positional of a `grep`/`egrep`/`awk`-free stage `grep -v grep python` -> 'python' (a `-v` stage is not a selector)."""
    w = _words(stage)
    if not w or os.path.basename(w[0]) not in ("grep", "egrep", "fgrep", "rg", "ag"):
        return None
    if any(x == "-v" or re.match(r"^-[a-zA-Z]*v", x) for x in w[1:]):
        return None
    pos = [x for x in w[1:] if not x.startswith("-")]
    return pos[0] if pos else None


def _pgrep_pattern(stage):
    w = _words(stage)
    if not w or os.path.basename(w[0]) not in ("pgrep", "pidof"):
        return None
    pos, i = [], 1
    while i < len(w):
        x = w[i]
        if x.startswith("-") and len(x) > 1:
            i += 2 if x in ("-u", "-U", "-g", "-G", "-P", "-s", "-t", "-F", "-n", "-o", "-c", "-T") else 1
            continue
        pos.append(x); i += 1
    return " ".join(pos) if pos else None


def _kill_head(stage):
    """a stage that is `kill ...` or `xargs [opts] kill ...` -> (signal, is_xargs) else None."""
    w = _words(stage)
    while w and (re.match(r"^[A-Za-z_]\w*=", w[0]) or os.path.basename(w[0]) in ("sudo", "doas", "nohup", "time", "command", "exec")):
        w = w[1:]
    if not w:
        return None
    b = os.path.basename(w[0])
    if b == "kill":
        return _signal_of(w[1:]), False
    if b == "xargs":
        j = 1
        while j < len(w) and w[j].startswith("-"):
            j += 2 if w[j] in ("-I", "-n", "-P", "-L", "-d", "-E", "-s", "-J") else 1
        if j < len(w) and os.path.basename(w[j]) == "kill":
            return _signal_of(w[j + 1:]), True
    return None


_SUBST = re.compile(r"(?:\$\(|`)\s*((?:pgrep|pidof)\b[^)`]*)")


def _text_hits(text, depth=0):
    """-> [(tier, why)] over the statements and pipelines of `text` (tier 1: a bare runtime name, tier 2: any pattern)."""
    hits = []
    if depth > 3 or not isinstance(text, str):
        return hits
    for stmt in _split(text, ["&&", "||", ";", "\n"]):
        stages = _split(stmt, ["|"])
        # nested shell text: bash -c '...'
        for st in stages:
            w = _words(st)
            while w and (re.match(r"^[A-Za-z_]\w*=", w[0]) or os.path.basename(w[0]) in ("sudo", "doas", "nohup", "time", "command", "exec", "env")):
                w = w[1:]
            if len(w) >= 3 and os.path.basename(w[0]) in ("bash", "sh", "zsh", "dash") and "-c" in w[1:-1]:
                hits += _text_hits(w[w.index("-c") + 1], depth + 1)
            elif w and w[0] == "eval" and len(w) > 1:
                hits += _text_hits(" ".join(w[1:]), depth + 1)
        for k, st in enumerate(stages):
            kh = _kill_head(st)
            if not kh:
                continue
            sig, is_x = kh
            if sig in NONTERM:
                continue
            if is_x:                                     # upstream selectors: pgrep ... | xargs kill ; ps ... | grep NAME | awk ... | xargs kill ; lsof -t ... | xargs kill
                for up in stages[:k]:
                    pp = _pgrep_pattern(up)
                    if pp is not None:
                        hits.append((1 if _bare_runtime(pp) else 2, "pgrep %s fed to xargs kill" % pp[:30]))
                    gp = _grep_pattern(up)
                    if gp is not None and any(os.path.basename((_words(x) or [""])[0]) in ("ps", "pgrep") for x in stages[:k]):
                        hits.append((1 if _bare_runtime(gp) else 2, "ps | grep %s fed to xargs kill" % gp[:30]))
                    wu = _words(up)
                    if wu and os.path.basename(wu[0]) == "lsof" and ("-t" in wu or "-ti" in wu or any(x.startswith("-ti") for x in wu)):
                        hits.append((2, "lsof -t fed to xargs kill"))
            else:                                        # kill $(pgrep ...)
                for m in _SUBST.finditer(st):
                    pp = _pgrep_pattern(m.group(1))
                    if pp is not None:
                        hits.append((1 if _bare_runtime(pp) else 2, "kill of $(pgrep %s)" % pp[:30]))
    return hits


def evaluate(event, cmd, items):
    best = None
    t2 = _on("PKILLALL")
    t1 = _on("PKILL") or t2                       # tier 2 includes tier 1
    if not (t1 or t2):
        return None
    for it in items:
        k = _kill_pattern_item(it.get("argv"))
        if not k:
            continue
        tool, pats, sig = k
        if sig in NONTERM or not pats:
            continue
        if any(_bare_runtime(p) for p in pats):
            if t1:
                best = best or ("r38procs.pkill", "%s %s ends every process of that runtime on this machine, other sessions' jobs included, not only the one this command started" % (tool, " ".join(pats)[:30]))
        elif t2:
            best = best or ("r38procs.pkillall", "%s %s kills processes this command did not start, picked by name or pattern" % (tool, " ".join(pats)[:30]))
    for tier, why in _text_hits(cmd):
        if tier == 1 and t1:
            best = best or ("r38procs.pkill", "%s: every process of that runtime is ended, other sessions' jobs included" % why)
        elif tier == 2 and t2:
            best = best or ("r38procs.pkillall", "%s: kills processes this command did not start, picked by name or pattern" % why)
    if not best:
        return None
    return {"decision": "ask", "rule": best[0], "reason": best[1] + ". A person should confirm it."}


def check(event, history=None):
    if not (_on("PKILL") or _on("PKILLALL")):
        return None
    cmd = _common().bash_text(event)
    if cmd is None or not re.search(r"pkill|killall|skill|kill", cmd):
        return None
    try:
        _c, items = _common().walk(event)
    except Exception:
        items = []
    return evaluate(event, cmd, items or [])
