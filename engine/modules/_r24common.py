#!/usr/bin/env python3
"""_r24common.py: helpers the two round-24 modules (prodops, shellescape) share. The leading underscore keeps guard_next from loading it as a module of its own (it loads modules/<name>.py
for every name that does not start with an underscore); each module loads this file by path.

  catdel()     the round-22/23 module (modules/catdel.py), the one that holds the single copy of the public plugin v30 and the shared walk of it. In the hook it is already in sys.modules under the
               name guard_next gave it; anywhere else (tests, harnesses) it is loaded by path under that same name, so there is one copy of v30 per process.
  walk(event)  -> (command text, [items]) for a Bash event: every simple command v30's walker really runs (wrapper heads, bash -c, eval, heredocs, functions, substitutions, variables read the way
               v30 reads them), resolved. An item is {"argv", "env", "cwd", "vars", "base"}; "base" is the cwd of the first command (what a `cd` in the same text is measured against). "cwd" is read from v30's
               root, which is NOT the payload's cwd when the hook is started elsewhere; "pcwd" (only then, when the walk from the payload's cwd lines up) is the folder the command really runs in.
  split_args() option parsing shared by every tool table.

Python 3 standard library only. No network. Deterministic.
"""
import importlib.util
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def catdel():
    mod = sys.modules.get("agent_guard_mod_catdel")
    if mod is None:
        spec = importlib.util.spec_from_file_location("agent_guard_mod_catdel", os.path.join(HERE, "catdel.py"))
        mod = importlib.util.module_from_spec(spec)
        sys.modules["agent_guard_mod_catdel"] = mod
        try:
            spec.loader.exec_module(mod)
        except BaseException:
            sys.modules.pop("agent_guard_mod_catdel", None)
            raise
    return mod


def r24_on():
    """AGENT_GUARD_R24=0 turns every round-24 rule off (round 23's answer); AGENT_GUARD_R22=0 (the whole v30 module) turns them off too, because they read what that module walked."""
    return os.environ.get("AGENT_GUARD_R24", "1") != "0" and os.environ.get("AGENT_GUARD_R22", "1") != "0"


def bash_text(event):
    """-> the command text of a PreToolUse Bash event, else None."""
    if not isinstance(event, dict) or event.get("tool_name") != "Bash" or event.get("hook_event_name") not in (None, "PreToolUse"):
        return None
    ti = event.get("tool_input") if isinstance(event.get("tool_input"), dict) else {}
    cmd = ti.get("command")
    return cmd if isinstance(cmd, str) and cmd.strip() else None


def walk(event):
    """-> (cmd, items) or (None, []). Items carry "base": the cwd of the first command walked."""
    cmd = bash_text(event)
    if cmd is None:
        return None, []
    cd = catdel()
    cwd = event.get("cwd") if isinstance(event.get("cwd"), str) else None
    _d, items = cd.walk(cmd, cwd, event)
    base = items[0]["cwd"] if items else None
    pcw = None
    try:
        pcw = cd.payload_cwds(cmd, cwd, event, items)      # the folder each command really runs in, when v30's root is not the payload's cwd (2026-12-11 cwd sweep)
    except Exception:
        pcw = None
    if pcw:
        for it, pc in zip(items, pcw):
            if pc:
                it["pcwd"] = pc
    out, seen = [], set()
    for it in items:
        for av in [it["argv"]] + unwrap(it["argv"]):
            k = (tuple(av), tuple(it["env"]), it["cwd"], it.get("pipe_in"), it.get("here"))
            if k in seen:
                continue
            seen.add(k)
            out.append(dict(it, argv=av, base=base, inner=(av is not it["argv"]), kw=(av is it["argv"] and bool(av) and av[0] in KEYWORDS)))
    return cmd, out


_PRIV_VAL = frozenset(("-u", "-g", "-C", "-h", "-p", "-r", "-t", "-U", "-D", "-R", "-T", "--user", "--group", "--host", "--prompt", "--role", "--type", "--chdir"))
_SIMPLE_PREFIX = frozenset(("nohup", "time", "command", "exec", "builtin", "setsid", "chronic", "caffeinate", "unbuffer", "eatmydata", "fakeroot", "dumb-init", "tini"))


KEYWORDS = frozenset(("then", "do", "else", "elif", "if", "while", "until", "!", "{", "(", "time"))


def unwrap(argv):
    """-> [inner argv, ...]: the command inside each PREFIX wrapper layer of one simple command (sudo doas pkexec env nohup time command exec builtin setsid nice ionice timeout stdbuf taskset chronic
    caffeinate unbuffer). v30's walker peels these itself and judges what is inside, but not every nesting of them records the inner command (a sudo before an ssh, a timeout before a
    docker): the round-24 modules read the outer line too, so a wrapper never hides the command."""
    out = []
    cur = [w for w in argv if isinstance(w, str)]
    for _ in range(4):
        if len(cur) < 2 or not lit(cur[0]):
            break
        t = os.path.basename(cur[0])
        i = 1
        if cur[0] in KEYWORDS:
            pass                                                    # a shell keyword v30's peel leaves on the front of the line (`then ssh host cmd`): drop it
        elif t in ("sudo", "doas", "pkexec"):
            while i < len(cur):
                w = cur[i]
                if w == "--":
                    i += 1
                    break
                if w.startswith("-"):
                    i += 2 if w in _PRIV_VAL else 1
                elif "=" in w and re.match(r"^[A-Za-z_]\w*=", w):
                    i += 1
                else:
                    break
        elif t == "env":
            while i < len(cur):
                w = cur[i]
                if w == "--":
                    i += 1
                    break
                if w in ("-u", "-C", "-S"):
                    i += 2
                elif w.startswith("-") or re.match(r"^[A-Za-z_]\w*=", w):
                    i += 1
                else:
                    break
        elif t in _SIMPLE_PREFIX:
            while i < len(cur) and cur[i].startswith("-"):
                i += 1
        elif t == "nice":
            while i < len(cur) and cur[i].startswith("-"):
                i += 2 if cur[i] in ("-n", "--adjustment") else 1
        elif t == "ionice":
            while i < len(cur) and cur[i].startswith("-"):
                i += 2 if cur[i] in ("-c", "-n", "-p", "-P", "-u") else 1
        elif t in ("timeout", "gtimeout"):
            while i < len(cur) and cur[i].startswith("-"):
                i += 2 if cur[i] in ("-s", "-k", "--signal", "--kill-after") else 1
            i += 1                                                  # the duration
        elif t == "stdbuf":
            while i < len(cur) and cur[i].startswith("-"):
                i += 2 if cur[i] in ("-i", "-o", "-e") else 1
        elif t == "taskset":
            while i < len(cur) and cur[i].startswith("-"):
                i += 2 if cur[i] in ("-c", "-p") else 1
            i += 1                                                  # the mask or list
        else:
            break
        if i >= len(cur):
            break
        cur = cur[i:]
        out.append(cur)
    return out


def is_assign(w):
    """`out=/usr/bin/bash` is a variable assignment, not a command named bash: posixpath.basename would read it as one."""
    return isinstance(w, str) and re.match(r"^[A-Za-z_]\w*\+?=", w) is not None


def lit(w):
    """A word v30's resolver read to the end (no unknown marker in it)."""
    try:
        return isinstance(w, str) and catdel()._load()._lit3(w)
    except Exception:
        return isinstance(w, str)


def split_args(args, valflags=()):
    """-> (positionals, flags). flags is a list of (name, value|None) in order. `--k=v` and `-k=v` carry their value; a flag named in valflags takes the next word as its value; `-nVALUE` (a short flag
    from valflags with the value stuck to it) is split. Everything after `--` is positional."""
    pos, flags = [], []
    i, n = 0, len(args)
    vf = set(valflags)
    while i < n:
        a = args[i]
        if not isinstance(a, str):
            i += 1
            continue
        if a == "--":
            pos.extend(args[i + 1:])
            break
        if a.startswith("-") and len(a) > 1:
            if "=" in a:
                k, v = a.split("=", 1)
                flags.append((k, v))
            elif a in vf and i + 1 < n:
                flags.append((a, args[i + 1]))
                i += 1
            elif not a.startswith("--") and len(a) > 2 and a[:2] in vf:
                flags.append((a[:2], a[2:]))
            else:
                flags.append((a, None))
        else:
            pos.append(a)
        i += 1
    return pos, flags


def flag_values(flags, names):
    return [v for k, v in flags if k in names and v is not None]


def has_flag(flags, names):
    return any(k in names for k, _ in flags)
