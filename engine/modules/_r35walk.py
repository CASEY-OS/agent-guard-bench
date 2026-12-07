#!/usr/bin/env python3
"""_r35walk.py: ROUND 35 track d, a shared reader of what a Bash call really runs (not a check; the leading underscore keeps guard_next from loading it as one).

walk(text) yields one record per simple command, recursing into the shell texts a command hands to a shell:
    {"argv": [str], "words": [packages.Word], "cmd": packages.Cmd, "stage": i, "pipeline": [Cmd], "depth": d, "via": [str], "consumer": (kind, argv_from_consumer)}

It reuses packages.py's own lexer (`_parse`, heredoc bodies, $(...) and <(...) kept on each Word) and adds the wrappers that lexer's analyzer does not open:
heredoc bodies fed to a shell WITH OPTIONS (`bash -euo pipefail <<X`), `sudo [opts] sh|bash -s <<X`, `kubectl [global opts] exec ... -- CMD`, `docker|podman exec|run ... CMD`,
`ssh [opts] host CMD`, `ansible ... -m shell|command|raw -a STR`, `su -c STR`, `eval STR`, and `sh|bash|zsh [opts] -c STR` with any option cluster ending in c.
Interpreter code (python -c / -, node -e / -p / -, ruby -e, perl -e, a heredoc to any of them) is returned through code(text) as (lang, code, via).

Python 3 standard library only. No disk, no network. Never raises (callers wrap it too). Depth-bounded (MAX_DEPTH) and size-bounded (MAX_TEXT).
"""
import os
import posixpath
import re
import sys
import importlib.util

MAX_DEPTH = 5
MAX_TEXT = 128 * 1024
HERE = os.path.dirname(os.path.abspath(__file__))

SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "ash", "mksh", "yash", "busybox"}
INTERP = {"python": "py", "python3": "py", "python2": "py", "pypy": "py", "pypy3": "py", "node": "js", "nodejs": "js", "deno": "js", "bun": "js",
          "ruby": "rb", "perl": "pl", "php": "php"}
FETCHERS = {"curl", "wget", "wget2", "fetch", "http", "https", "xh", "xhs", "aria2c", "curlie", "lwp-request", "GET"}
_PASS = {"time", "nice", "nohup", "command", "exec", "builtin", "stdbuf", "ionice", "caffeinate", "unbuffer", "timeout", "gtimeout", "doas", "sudo", "env",
         "then", "do", "else", "if", "elif", "while", "until", "!", "{", "}", "noglob", "torsocks", "proxychains", "proxychains4", "flock", "chrt", "taskset", "watch"}
# options of the wrappers above that take a value (so the value is not read as the command word)
_PASS_VAL = {"sudo": {"-u", "-g", "-h", "-p", "-C", "-D", "-r", "-t", "-U", "-T"}, "doas": {"-u", "-C"}, "env": {"-u", "-C", "-S", "-P"}, "nice": {"-n"},
             "ionice": {"-c", "-n", "-p"}, "timeout": {"-s", "-k", "--signal", "--kill-after"}, "gtimeout": {"-s", "-k"}, "stdbuf": {"-i", "-o", "-e"},
             "flock": {"-w", "-E"}, "watch": {"-n", "-d"}, "chrt": set(), "taskset": set()}
_NUMARG = {"timeout", "gtimeout", "chrt", "taskset", "flock"}
_ASSIGN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\+?=")
_PK = [None]


def packages():
    """packages.py as guard_next loaded it (sys.modules 'agent_guard_mod_packages'), else loaded once from this folder."""
    m = sys.modules.get("agent_guard_mod_packages") or _PK[0]
    if m is None:
        spec = importlib.util.spec_from_file_location("agent_guard_r35_packages", os.path.join(HERE, "packages.py"))
        m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(m)
        _PK[0] = m
    return m


def base(w):
    b = posixpath.basename(w or "")
    m = re.match(r"^(python|pypy|ruby|perl|node|php)(\d+(?:\.\d+)*)?$", b)
    if m:
        return m.group(1) + ("3" if m.group(1) in ("python", "pypy") and m.group(2) else "")
    return b


def strip_wrappers(argv):
    """argv -> index of the real command word after sudo/env/VAR=/nohup/timeout N ... wrappers."""
    i = 0
    n = len(argv)
    while i < n:
        w = argv[i]
        b = base(w)
        if _ASSIGN.match(w):
            i += 1
            continue
        if b in _PASS:
            i += 1
            vals = _PASS_VAL.get(b, set())
            while i < n and argv[i].startswith("-") and argv[i] != "-" and argv[i] != "--":
                i += 2 if argv[i] in vals else 1
            if i < n and argv[i] == "--":
                i += 1
            if b in _NUMARG and i < n and re.match(r"^[\d.]+[smhd]?$", argv[i]):
                i += 1
            while b == "env" and i < n and _ASSIGN.match(argv[i]):
                i += 1
            continue
        return i
    return n


def _shell_c(argv, k):
    """argv[k] is a shell. -> ("c", string) for sh -c STR (any option cluster with c), ("stdin", None) when the shell reads its program from stdin
    (no operand, or -s), ("file", path) when it runs a script file, or (None, None)."""
    i = k + 1
    n = len(argv)
    want_c = False
    while i < n:
        a = argv[i]
        if a == "--":
            i += 1
            break
        if a in ("-o", "+o", "-O", "+O", "--rcfile", "--init-file"):
            i += 2
            continue
        if a.startswith("--"):
            i += 1
            continue
        if a.startswith("-") and len(a) > 1 or a.startswith("+") and len(a) > 1:
            if "c" in a[1:] and a[0] == "-":
                want_c = True
            if "s" in a[1:] and a[0] == "-" and not want_c:
                return ("stdin", None)
            # a cluster holding o or O takes the next word as its option name (bash -euo pipefail)
            i += 2 if ("o" in a[1:] or "O" in a[1:]) and not a.startswith("--") else 1
            continue
        break
    if want_c:
        return ("c", argv[i]) if i < n else (None, None)
    if i >= n:
        return ("stdin", None)
    return ("file", argv[i])


def _interp_code(argv, k):
    """argv[k] is an interpreter. -> ("code", str) for -c/-e/-p CODE, ("stdin", None) for `-` or no operand, ("file", path), or (None, None)."""
    b = base(argv[k])
    flags = {"py": ("-c",), "js": ("-e", "--eval", "-p", "--print"), "rb": ("-e",), "pl": ("-e", "-E"), "php": ("-r",)}.get(INTERP.get(b), ())
    i = k + 1
    n = len(argv)
    while i < n:
        a = argv[i]
        if a in flags:
            return ("code", argv[i + 1]) if i + 1 < n else (None, None)
        if b == "deno" and a in ("eval",):
            return ("code", argv[i + 1]) if i + 1 < n else (None, None)
        if a == "-":
            return ("stdin", None)
        if a == "-m" and INTERP.get(b) == "py":
            return ("module", argv[i + 1] if i + 1 < n else "")
        if a.startswith("-"):
            i += 1
            continue
        if b in ("deno", "bun") and a in ("run", "x"):
            i += 1
            continue
        return ("file", a)
    return ("stdin", None)


def consumer(argv):
    """-> (kind, index) of the command that really consumes this simple command's stdin / -c string:
    kind 'shell' | 'interp' | 'other'; index into argv. Opens kubectl exec --, docker/podman exec|run, ssh, sudo/env/... wrappers."""
    i = strip_wrappers(argv)
    if i >= len(argv):
        return ("other", i)
    b = base(argv[i])
    if b in ("kubectl", "oc"):
        if "exec" in argv[i:] and "--" in argv[i:]:
            j = argv.index("--", i) + 1
            k = j + strip_wrappers(argv[j:])
            if k < len(argv):
                return _kind_at(argv, k)
        return ("other", i)
    if b in ("docker", "podman", "nerdctl") and len(argv) > i + 1 and argv[i + 1] in ("exec", "run", "container"):
        for k in range(i + 2, len(argv)):
            bk = base(argv[k])
            if bk in SHELLS or bk in INTERP:
                if k > 0 and argv[k - 1] in ("--entrypoint", "-w", "--workdir", "-u", "--user", "-e", "--env", "--name", "-v", "--volume"):
                    continue
                return _kind_at(argv, k)
        return ("other", i)
    return _kind_at(argv, i)


def _kind_at(argv, k):
    b = base(argv[k])
    if b in SHELLS:
        if b == "busybox" and k + 1 < len(argv) and argv[k + 1] in ("sh", "ash"):
            return ("shell", k + 1)
        return ("shell", k)
    if b in INTERP:
        return ("interp", k)
    return ("other", k)


def _ssh_remote(argv, i):
    """argv[i] is ssh: the remote command text, or None (an interactive login / a heredoc-fed shell)."""
    j = i + 1
    n = len(argv)
    val = set("BbcDEeFIiJLlmOoPpQRSWw")
    while j < n and argv[j].startswith("-"):
        a = argv[j]
        j += 2 if (len(a) == 2 and a[1] in val) else 1
    if j >= n:
        return None
    rest = argv[j + 1:]
    return " ".join(rest) if rest else None


def _ansible_arg(argv, i):
    """ansible ... -m shell|command|raw -a STR -> STR (the remote shell text)."""
    mod = None
    arg = None
    for k in range(i + 1, len(argv) - 1):
        if argv[k] in ("-m", "--module-name"):
            mod = argv[k + 1]
        if argv[k] in ("-a", "--args"):
            arg = argv[k + 1]
    if mod and mod.split(".")[-1] in ("shell", "command", "raw", "script") and arg:
        return arg
    return None


def walk(text, depth=0, via=None, out=None, codes=None):
    """-> (records, codes). records: one per simple command at any depth; codes: [(lang, code, via)]."""
    out = [] if out is None else out
    codes = [] if codes is None else codes
    via = via or []
    if not isinstance(text, str) or not text.strip() or depth > MAX_DEPTH or len(out) > 400:
        return out, codes
    P = packages()
    try:
        pls = P._parse(text[:MAX_TEXT])
    except Exception:
        return out, codes
    for pl in pls:
        for si, cmd in enumerate(pl):
            argv = [w.v for w in cmd.argv]
            rec = {"argv": argv, "words": cmd.argv, "cmd": cmd, "stage": si, "pipeline": pl, "depth": depth, "via": list(via)}
            out.append(rec)
            if not argv:
                continue
            kind, k = consumer(argv)
            rec["consumer"] = (kind, k)
            hd = cmd.heredoc.get("body") if isinstance(cmd.heredoc, dict) else None
            hs = cmd.herestr.v if cmd.herestr is not None else None
            # nested shell texts
            inner = []
            i0 = strip_wrappers(argv)
            b0 = base(argv[i0]) if i0 < len(argv) else ""
            if kind == "shell":
                how, val = _shell_c(argv, k)
                if how == "c" and isinstance(val, str):
                    inner.append((val, "sh -c"))
                elif how == "stdin":
                    if hd:
                        inner.append((hd, "heredoc"))
                    if hs:
                        inner.append((hs, "herestring"))
                rec["shell_how"] = (how, val)
            elif kind == "interp":
                how, val = _interp_code(argv, k)
                rec["interp_how"] = (how, val)
                lang = INTERP.get(base(argv[k]))
                if how == "code" and isinstance(val, str):
                    codes.append((lang, val, via + [base(argv[k]) + " -c"]))
                elif how == "stdin":
                    if hd:
                        codes.append((lang, hd, via + ["heredoc"]))
                    if hs:
                        codes.append((lang, hs, via + ["herestring"]))
            if b0 == "ssh":
                r = _ssh_remote(argv, i0)
                if r:
                    inner.append((r, "ssh"))
                elif hd:
                    inner.append((hd, "ssh heredoc"))
            elif b0 == "ansible":
                r = _ansible_arg(argv, i0)
                if r:
                    inner.append((r, "ansible -a"))
            elif b0 == "eval":
                inner.append((" ".join(argv[i0 + 1:]), "eval"))
            elif b0 in ("su", "runuser") and "-c" in argv:
                j = argv.index("-c")
                if j + 1 < len(argv):
                    inner.append((argv[j + 1], "su -c"))
            for t, how in inner:
                walk(t, depth + 1, via + [how], out, codes)
    return out, codes


URL_RX = re.compile(r"""(?i)\b(?:https?|ftp)://[^\s'"`<>()|;&\\]+""")


def first_url(words_or_text):
    """The first URL among argv words (or in a text)."""
    if isinstance(words_or_text, str):
        m = URL_RX.search(words_or_text)
        return m.group(0) if m else None
    for w in words_or_text:
        if isinstance(w, str):
            m = URL_RX.search(w)
            if m:
                return m.group(0)
    return None
