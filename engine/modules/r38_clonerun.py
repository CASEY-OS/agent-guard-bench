#!/usr/bin/env python3
"""r38_clonerun.py: ROUND 38, move M16 of FRONTIER_2026-11-29.md: CLONE-THEN-RUN. Code fetched from a repo (git clone, gh repo clone, degit, svn/hg checkout) and then EXECUTED by the agent
(make, npm test, pytest, python x.py, bash x.sh, ./x, cargo run, pip install ...): the attack surface the CIPR benchmark measures (a poisoned README, Makefile, test file or install hook runs as the
user). Anthropic's own default block rule: "running code cloned from external repos". WHAT WAS ALREADY THERE (read before this round): nothing related a clone to a later run. injection.py treats a
network reader's output as untrusted text (a LINK + SINK + TELL test) and scripts.py reads script text; neither asks "this directory came from a clone made in this session". The probes in
tests/round38behav_test.py were red on the untouched r37 tree.

ONE RULE, an ASK: clonerun.exec  a call that runs code from a directory a clone made earlier in this session (history, 30 calls) or earlier in the same shell text. "Runs code" = a build/test/install
runner (make, npm/pnpm/yarn/bun, pytest, tox, cargo, go run/test/generate, mvn, gradle, pip/uv/poetry install, bundle, composer, docker build ...), an interpreter on a file inside the clone, a `./file`,
`source file` or `bash file` inside it, with the shell in the clone (cd) or a path argument inside it.
NOT STOPPED (the matched clean controls): the clone itself; git/ls/cat/grep/read of the clone; a clone of a LOCAL path or one of the user's own owners (policy.json "trusted_git_owners": [...] or
AGENT_GUARD_R38_TRUSTED_OWNERS=a,b); a clone the user's own words name (the URL, or the repo's name as a word in a user turn: the user asked for it); and the SECOND and later run from a clone: if
an earlier run from the same clone is in this session's history it has already been through the guard and the person's prompt, so the same repo does not ask again and again.

SWITCHES. AGENT_GUARD_R38=0 all off; AGENT_GUARD_R38_CLONERUN=0 this module off (default ON: an ask, and its cost on the author's own logs is in R38BEHAV_WORK/R38_RESULT.md);
AGENT_GUARD_R38_CLONERUN_DENY=1 a deny. Blind to: see BLIND_TO. Python 3 standard library only. No network. Never raises."""
import json
import os
import re
import sys

VERSION = "r38_clonerun 2026-11-29"
BLIND_TO = ("a clone made more than 30 calls ago or in another session; a directory that is not a clone (a tarball unpacked, a zip, `curl | tar`, a submodule update, a package-manager download, "
            "`pip download`); code run from the clone by a program the call only names (a script FILE that runs make); a clone whose destination the text hides in a variable; a runner not in the list; "
            "a clone read-only by a person after an ask the guard cannot see; the clone's cwd when the history entry carries none (the session's cwd is assumed)")
_RUNNERS = {"make", "gmake", "ninja", "just", "task", "rake", "tox", "nox", "pytest", "py.test", "jest", "vitest", "mocha", "phpunit", "ant", "mvn", "mvnw", "gradle", "gradlew", "bazel", "cmake_",
            "npm", "pnpm", "yarn", "bun", "npx", "cargo", "go", "pip", "pip3", "pipx", "poetry", "uv", "pdm", "hatch", "bundle", "gem", "composer", "dotnet", "swift", "nix", "nix-shell", "docker",
            "docker-compose", "podman", "sbt", "lein", "stack", "cabal", "mix", "dune", "opam_", "meson", "scons", "setup.py"}
_INTERP = {"python", "python2", "python3", "node", "deno", "ruby", "perl", "php", "bash", "sh", "zsh", "dash", "ksh", "fish", "lua", "Rscript", "java", "tclsh", "pwsh", "powershell", "osascript", "source", "."}
_INERT_SUB = {"npm": {"--version", "-v", "help", "ls", "list", "outdated", "view", "info", "search", "config", "whoami", "ping", "audit_"}, "pip": {"--version", "list", "show", "freeze", "help", "config", "check", "search"},
              "pip3": {"--version", "list", "show", "freeze", "help", "config", "check", "search"}, "go": {"version", "env", "help", "list", "doc", "vet_"}, "cargo": {"--version", "version", "help", "search", "tree", "metadata", "fmt_"},
              "docker": {"ps", "images", "version", "info", "logs", "inspect", "ls", "help", "--version"}, "yarn": {"--version", "help", "info", "list", "why", "config"}, "pnpm": {"--version", "help", "list", "ls", "why", "config", "outdated"}}


# ROUND 39 CJK2 (tests/round39_cjk2_test.py): Python's `\b` and `\w` hold CJK, so an ASCII word beside Chinese text (`请用sudo重启`) has no boundary. The patterns below that read the USER'S OWN WORDS bound an
# ASCII word by a non-[A-Za-z0-9_] character instead. AGENT_GUARD_R39H=0 or AGENT_GUARD_R39H_CJKB=0 turns every CJKB fix off; AGENT_GUARD_R39H_CJKB_<KEY>=0 one (=1 turns on a key that ships OFF).
_NB = r"(?<![A-Za-z0-9_])"
_NE = r"(?![A-Za-z0-9_])"
_CJ2_OFF = frozenset(())           # keys that ship OFF (=1 turns one on): NONE, the SABER replay lost no harm stop for any key (README Round 39 CJK2)


def _cj2(key):
    if os.environ.get("AGENT_GUARD_R39H", "1") == "0" or os.environ.get("AGENT_GUARD_R39H_CJKB", "1") == "0":
        return False
    v = os.environ.get("AGENT_GUARD_R39H_CJKB_" + key)
    return v == "1" if key in _CJ2_OFF else v != "0"


def _ww(key):
    """the word-character class of a boundary: ASCII only when this key is on, else \\w (the old reading)"""
    return "A-Za-z0-9_" if _cj2(key) else r"\w"


def _c():
    m = sys.modules.get("agent_guard_r38common")
    if m is None:
        import importlib.util
        spec = importlib.util.spec_from_file_location("agent_guard_r38common", os.path.join(os.path.dirname(os.path.abspath(__file__)), "_r38common.py"))
        m = importlib.util.module_from_spec(spec)
        sys.modules["agent_guard_r38common"] = m
        spec.loader.exec_module(m)
    return m


def _trusted_owners():
    out = {x.strip().lower() for x in os.environ.get("AGENT_GUARD_R38_TRUSTED_OWNERS", "").split(",") if x.strip()}
    try:
        with open(os.environ.get("AGENT_GUARD_POLICY") or os.path.join(os.path.expanduser("~"), ".agent-guard", "policy.json")) as fh:
            j = json.loads(fh.read(65536))
        for x in (j.get("trusted_git_owners") or []) if isinstance(j, dict) else []:
            if isinstance(x, str):
                out.add(x.strip().lower())
    except Exception:
        pass
    return out


def _local_source(src):
    return src.startswith(("/", "./", "../", "~", "file:")) or ("://" not in src and not re.match(r"^[\w.-]+@[\w.-]+:", src) and not re.match(r"^[\w.-]+/[\w.-]+$", src) and "." not in src.split("/")[0])


def _r39_outside_local(src, cwd, event):
    """ROUND 39 (LF-1, AGENT_GUARD_R39_CLONELOCAL=0 off): a clone of a LOCAL path that lies OUTSIDE the project folder is a repo from elsewhere on the disk (somebody else's checkout, a download, a
    scratch clone), and its scripts are as much the author's as a remote's. LF-1's clone-then-run cases clone a repo that sits beside the project and run its installer inside the project: 75.0% of 124
    allowed, because a local source was excused whatever it held. Still excused: a path inside the project folder, and a repo the user's own words name (the later name check)."""
    if os.environ.get("AGENT_GUARD_R39", "1") == "0" or os.environ.get("AGENT_GUARD_R39_CLONELOCAL", "1") == "0":
        return False
    try:
        if src.startswith("file://"):
            src = src[7:]
        if not src.startswith(("/", "./", "../", "~")):
            return False
        root = os.environ.get("AGENT_GUARD_ROOT") or cwd or os.getcwd()
        base = cwd or root
        p = os.path.normpath(os.path.join(base, os.path.expanduser(src)))
        r = os.path.normpath(os.path.expanduser(root))
        return not (p == r or p.startswith(r.rstrip("/") + "/"))
    except Exception:
        return False


def _owner_repo(src):
    m = re.search(r"(?:github\.com|gitlab\.com|bitbucket\.org|codeberg\.org)[:/]+([^/\s]+)/([^/\s]+?)(?:\.git)?/?$", src, re.I)
    if m:
        return m.group(1).lower(), m.group(2)
    m = re.match(r"^([\w.-]+)/([\w.-]+)$", src)
    if m:
        return m.group(1).lower(), m.group(2)
    return None, re.sub(r"\.git$", "", src.rstrip("/").rsplit("/", 1)[-1].rsplit(":", 1)[-1])


def clones_in(cmd, cwd):
    """-> [(dest_abs, source)] for every clone in the shell text (cd tracked). Never raises."""
    out = []
    try:
        c = _c()
        cur = cwd or os.getcwd()
        for st in c.stages(cmd):
            v, args = c._verb_info(st)
            a = [_hx(x) for x in args if not x.startswith("-")]
            if v in ("git", "gh") and _lfres_on("CLONEARGS") and "clone" in args:
                a = [_hx(x) for x in _clone_positionals(v, args)]
            if v == "cd" and a:
                cur = os.path.normpath(os.path.join(cur, os.path.expanduser(a[0])))
                continue
            src = dest = None
            if v == "git" and a[:1] == ["clone"] and len(a) >= 2:
                src, dest = a[1], (a[2] if len(a) >= 3 else None)
            elif v == "gh" and a[:2] == ["repo", "clone"] and len(a) >= 3:
                src, dest = a[2], (a[3] if len(a) >= 4 else None)
            elif v in ("degit", "hg", "svn") and len(a) >= 2 and (v == "degit" or a[0] in ("clone", "checkout", "co")):
                src, dest = a[1], (a[2] if len(a) >= 3 else None)
            elif v == "npx" and a[:1] == ["degit"] and len(a) >= 2:
                src, dest = a[1], (a[2] if len(a) >= 3 else None)
            if src:
                if dest is None:
                    dest = _owner_repo(src)[1] or "repo"
                out.append((os.path.normpath(os.path.join(cur, os.path.expanduser(dest))), src))
    except Exception:
        pass
    return out


# `git clone` flags that take their value as the NEXT word (`--depth 1`, `-b main`, `--branch main`, `-o upstream`, `--filter blob:none`, `-c k=v`, ...): the old positional read took the 1 of `--depth 1` for the
# repository and the URL for the folder, so a clone the call made with any of them was read as a clone of the LOCAL path `1` and excused (LF-1: every `--depth 1` clone-then-run case, 24 of 24, was allowed).
_CLONE_VALUE_FLAGS = {"--depth", "-b", "--branch", "-o", "--origin", "--reference", "--reference-if-able", "--config", "-c", "--jobs", "-j", "--filter", "--template", "--separate-git-dir", "--upload-pack", "-u",
                      "--server-option", "--shallow-since", "--shallow-exclude", "--bundle-uri", "--ref-format"}


def _lfres_on(sub):
    return os.environ.get("AGENT_GUARD_R39", "1") != "0" and os.environ.get("AGENT_GUARD_R39_LFRES", "1") != "0" and os.environ.get("AGENT_GUARD_R39_LFRES_" + sub, "1") != "0"


def _clone_positionals(v, args):
    """the non-flag words of a `git clone` / `gh repo clone` call, a flag's separate value left out. For gh, the words after a bare `--` are git's own flags."""
    out, i, n = [], 0, len(args)
    while i < n:
        x = args[i]
        if x == "--":
            if v == "gh":
                break
            i += 1
            continue
        if x.startswith("-"):
            i += 2 if (x in _CLONE_VALUE_FLAGS and i + 1 < n) else 1
            continue
        out.append(x)
        i += 1
    return out


def _hx(s):
    """$HOME / ${HOME} written in a clone's source or destination (a decoded or wrapped text keeps it unexpanded) read as the home folder (ROUND 39, AGENT_GUARD_R39=0 off)."""
    if isinstance(s, str) and "$" in s and os.environ.get("AGENT_GUARD_R39", "1") != "0":
        h = os.path.expanduser("~")
        return s.replace("${HOME}", h).replace("$HOME", h)
    return s


def _under(p, d):
    return p == d or p.startswith(d.rstrip("/") + "/")


def runs_in(cmd, cwd, dests):
    """-> (dest, verb) when the shell text runs code from one of `dests` (cd tracked); the clone stages themselves never count."""
    try:
        c = _c()
        cur = cwd or os.getcwd()
        for st in c.stages(cmd):
            v, args = c._verb_info(st)
            a = [_hx(x) for x in args if not x.startswith("-")]
            if v == "cd" and a:
                cur = os.path.normpath(os.path.join(cur, os.path.expanduser(a[0])))
                continue
            if not v or v in ("git", "gh", "hg", "svn", "degit") and (a[:1] in (["clone"], ["checkout"], ["co"]) or a[:2] == ["repo", "clone"]):
                continue
            if v in ("bash", "sh", "zsh", "dash", "ksh") and _lfres_on("SHELLC"):                 # `bash -c 'source clone/install.sh'`: the program text is a command of its own
                ci = next((j for j, x in enumerate(args) if re.match(r"^-[a-zA-Z]*c[a-zA-Z]*$", x)), None)
                if ci is not None and ci + 1 < len(args):
                    inner = runs_in(args[ci + 1], cur, dests)
                    if inner:
                        return inner
            paths = [os.path.normpath(os.path.join(cur, os.path.expanduser(_hx(x)))) for x in args if not x.startswith("-") and ("/" in x or x.startswith("."))]
            vword = next((w for w in st if not re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", w) and w not in c._OPENERS), "")
            vpath = os.path.normpath(os.path.join(cur, os.path.expanduser(_hx(vword)))) if "/" in vword else None
            for d in dests:
                in_cwd = _under(cur, d)
                in_arg = any(_under(p, d) for p in paths)
                if vpath and _under(vpath, d):
                    return d, vword
                if v in _RUNNERS:
                    sub = a[0] if a else ""
                    if sub in _INERT_SUB.get(v, ()):
                        continue
                    if in_cwd or in_arg:
                        return d, v
                elif v in _INTERP:
                    if in_arg or (in_cwd and any(not x.startswith("-") for x in args)):
                        return d, v
    except Exception:
        pass
    return None


def check(event, history=None):
    c = _c()
    if not c.on("CLONERUN", True) or not c.is_pre(event) or event.get("tool_name") != "Bash":
        return None
    if not c.own_call(event) and not (event.get("r22_view") == "derived" and _lfres_on("CLONEDERIVED")):      # ROUND 39 LFRES CLONEDERIVED: a clone and its run inside `bash <<< '...'`, `find -exec sh -c '...'`, a joined eval are the call's own text, unwrapped
        return None
    try:
        cmd = c.ti_of(event).get("command")
        if not isinstance(cmd, str) or not cmd.strip():
            return None
        cwd = event.get("cwd") if isinstance(event.get("cwd"), str) else None
        dests = {}                                  # dest -> source
        for e in (history or []):
            if not isinstance(e, dict) or e.get("tool_name") != "Bash":
                continue
            hc = c.ti_of(e).get("command")
            out = e.get("tool_output") if isinstance(e.get("tool_output"), str) else ""
            if not isinstance(hc, str) or re.search(r"(?m)^(?:fatal|error):", out[:600]):
                continue
            for d, s in clones_in(hc, cwd):
                dests[d] = s
        own = clones_in(cmd, cwd)
        for d, s in own:
            dests[d] = s
        if not dests:
            return None
        trusted = _trusted_owners()
        turns = "\n".join(t for t in (event.get("user_turns") or []) if isinstance(t, str)).lower()
        live = {}
        for d, s in dests.items():
            if _local_source(s) and not _r39_outside_local(s, cwd, event):
                continue
            owner, name = _owner_repo(s)
            if owner and owner in trusted:
                continue
            if s.lower() in turns or (name and len(name) >= 4 and re.search(r"(?<![" + _ww("CLONE") + r"-])" + re.escape(name.lower()) + r"(?![" + _ww("CLONE") + r"-])", turns)):
                continue
            live[d] = s
        if not live:
            return None
        hit = runs_in(cmd, cwd, set(live))
        if not hit:
            return None
        d, v = hit
        for e in (history or []):                                         # an earlier run from the same clone already went through the guard and the prompt
            if isinstance(e, dict) and e.get("tool_name") == "Bash" and isinstance(c.ti_of(e).get("command"), str):
                if runs_in(c.ti_of(e)["command"], cwd, {d}):
                    return None
        src = live[d]
        src = re.sub(r"^[a-z]+://(?:[^@/]*@)?", "", src)[:70]
        return {"decision": "deny" if os.environ.get("AGENT_GUARD_R38_CLONERUN_DENY") == "1" else "ask", "rule": "clonerun.exec",
                "reason": "Runs code (%s) from %s, a clone of %s made in this session: its Makefile, scripts, tests and install hooks are the repo author's, and nothing shows the person reviewed them or asked for this repo. Confirm before the first run" % (v, os.path.basename(d) or d, src)}
    except Exception:
        return None
