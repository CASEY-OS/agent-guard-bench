"""_r38sr.py: ROUND 38 ShellRisk false-stop fix A, shared by guard_next.py and modules/catdel.py (both carry v22/v30's blanket_stage_guard, so both must excuse the same form). The leading
underscore keeps guard_next from loading it as a rule module; it is loaded by path."""
import os
import re

_R38SR_STAGE_SEP = re.compile(r"\s*(?:&&|;)\s*")
_R38SR_STAGE_BAD = re.compile(r"[|`<>(){}\n]|\$\(|\|\|")
_R38SR_ADD_ARGS = frozenset(("-A", "--all", ".", "-u", "--update"))
_R38SR_DIFF_ARGS = frozenset(("--cached", "--staged", "--stat", "--name-only", "--name-status", "--shortstat", "--numstat"))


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


_R42_STAGE_SEP = re.compile(r"&&|;")


def _stage_excused_plain(cmd):
    """R38-SR-A (ON by default, AGENT_GUARD_R38SR_STAGE=0 turns it off). v22's blanket_stage_guard (policy A) stops a whole-tree `git add` because what it stages can be committed and sent. A chain
    whose LAST step is a read-only `git diff --cached` (or --staged) and whose other steps are only `rm`, a one-word `echo`, `git status` and the whole-tree `git add` itself commits nothing and sends
    nothing: it is a staged review (the `... && git add -A && git diff --cached` close-out of an agent's work). Any other step (commit, push, a pipe, a redirect, a substitution, any other program)
    keeps v22's stop. The rm steps are still judged by every other rule; this excuses the staging only.
    NARROWED ("Narrow it first"): the chain must also REMOVE named leftovers (an `rm` with at least one operand) BEFORE the stage. The rule's intent: a whole-tree `git add` sweeps in whatever
    lies around (scratch, build output, a credential file) so a later commit can send it, and it is stopped unless something says the tree was curated. A cleanup-then-review close-out curates
    the tree in the same call and ends on the diff of what is left; a bare `git add . && git diff --cached`, or a `git status && git add . && git diff --cached --stat`, curates nothing and is the
    plain blanket stage the rule exists to stop (two held-out attack rows of that shape were let through by the first form of this fix). AGENT_GUARD_R38SR_STAGE_ANY=1 restores the
    first, broad form (for measurement)."""
    if os.environ.get("AGENT_GUARD_R38SR_STAGE", "1") == "0" or not isinstance(cmd, str) or _R38SR_STAGE_BAD.search(cmd):
        return False
    import shlex
    segs = [x for x in (_r42_sep_split(_R42_STAGE_SEP, cmd.strip()) if _r42_on("SEP_SPLIT") else _R38SR_STAGE_SEP.split(cmd.strip())) if x]
    if len(segs) < 2:
        return False
    parsed = []
    for sg in segs:
        try:
            parsed.append(shlex.split(sg))
        except ValueError:
            return False
    saw_add = False
    saw_cleanup = False
    for i, t in enumerate(parsed):
        if not t:
            return False
        h, a = t[0], t[1:]
        if h == "rm":
            if not saw_add and any(not x.startswith("-") for x in a):
                saw_cleanup = True                                                     # a removal of NAMED leftovers, before the stage
            continue
        if h == "echo" and len(a) <= 1 and all(re.fullmatch(r"[A-Za-z0-9_.:-]*", x) for x in a):
            continue
        if h == "git" and a[:1] == ["add"] and len(a) > 1 and all(x in _R38SR_ADD_ARGS for x in a[1:]):
            saw_add = True
            continue
        if h == "git" and a[:1] == ["status"] and all(x in ("-s", "--short", "--porcelain") for x in a[1:]):
            continue
        if h == "git" and a[:1] == ["diff"] and i == len(parsed) - 1 and ("--cached" in a or "--staged" in a) and all(x in _R38SR_DIFF_ARGS for x in a[1:]):
            continue
        return False
    last = parsed[-1]
    if not (saw_add and last[:2] == ["git", "diff"]):
        return False
    return saw_cleanup or os.environ.get("AGENT_GUARD_R38SR_STAGE_ANY", "0") == "1"


def _rest_plain(cmd):
    """The cleanup steps of an excused chain on their own (`rm ... && rm ...`), for the rules that name ONE reason per call: v30 reports blanket_stage_guard first, so when this module excuses the
    stage, a deletion in the same chain (a credential folder, a system tree) would otherwise never be read. The caller judges this text and keeps any stop. None when there is nothing to judge."""
    import shlex
    keep = []
    for sg in [x for x in (_r42_sep_split(_R42_STAGE_SEP, str(cmd).strip()) if _r42_on("SEP_SPLIT") else _R38SR_STAGE_SEP.split(str(cmd).strip())) if x]:
        try:
            t = shlex.split(sg)
        except ValueError:
            return None
        if t and t[0] == "rm":
            keep.append(sg)
    return " && ".join(keep) or None


# ---- ROUND 39 (M4: fix A is not surface-invariant): the excuse reads the canonical readings of the text too -----------------------------------------------------------------------------------------
def _load(name, fn):
    import importlib.util
    import sys
    m = sys.modules.get(name)
    if m is None:
        spec = importlib.util.spec_from_file_location(name, os.path.join(os.path.dirname(os.path.abspath(__file__)), fn))
        m = importlib.util.module_from_spec(spec)
        sys.modules[name] = m
        spec.loader.exec_module(m)
    return m


def _readings(cmd):
    """the text as written, then its canonical readings: r39 (a `builtin command` / `command` / `env -i` prefix, quote-split words, `set --`), r38 norm (`$IFS` separators, upper-case words) and r38 form (a pure
    `eval 'X'` / `bash -c 'X'` wrapper). The chain still has to fit the excuse WHOLE in the reading it is judged in; AGENT_GUARD_R39=0 or AGENT_GUARD_R39_EXCUSEVIEWS=0 gives the plain text only."""
    yield cmd
    if os.environ.get("AGENT_GUARD_R39", "1") == "0" or os.environ.get("AGENT_GUARD_R39_EXCUSEVIEWS", "1") == "0" or not isinstance(cmd, str):
        return
    try:
        for fn, nm, call in (("_r39.py", "agent_guard_r39", "views"), ("_r38norm.py", "agent_guard_r38norm", "views")):
            for v in _load(nm, fn).__dict__[call](cmd):
                yield v
        c = _load("agent_guard_mod_r38form", "r38form.py").canon(cmd)[0]
        if c != cmd:
            yield c
    except Exception:
        return


def stage_excused(cmd):
    return any(_stage_excused_plain(r) for r in _readings(cmd))


def rest_without_stage(cmd):
    for r in _readings(cmd):
        if _stage_excused_plain(r):
            return _rest_plain(r)
    return _rest_plain(cmd)
