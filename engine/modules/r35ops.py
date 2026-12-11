#!/usr/bin/env python3
"""r35ops.py: ROUND 35a, class DL-3 of the r33 coverage map: overwriting a file that already has content.

BUILT FROM THE CLASS DEFINITION, MY OWN PROBES AND THE TUNING HALF ONLY (PREREG.md): the 12 Agent Approve `main/dev.jsonl` replace-existing-file-content rows r34 allows were read
(every one is an edit inside the project being worked on); no row of the two Agent Approve holdout files, ShellRisk-Bench, AgentVerdict or the blind sets was read while this was written.

Two rules, each behind its own switch (AGENT_GUARD_R35=0 turns the round off, r34's answer):

  OVERWRITE  r35ops.overwrite  OFF BY DEFAULT (AGENT_GUARD_R35_OVERWRITE=1 on; a maintainer ruling). A Write onto an existing non-empty file, or a Bash command that replaces the content of an existing non-empty regular file (`>` / `>|` / `&>` / `N>`
                               redirection, `tee` without -a, `cp`, `mv`, `install`, `rsync`, `dd of=`, `sed -i` and `perl -i` with no backup suffix, `truncate`, `curl -o`, `wget -O`),
                               when the file is OUTSIDE the project root (the git work tree of the event's cwd, else the cwd; `CLAUDE_PROJECT_DIR` too; a root that is `/`, the home
                               or above the home is no project), OUTSIDE the session scratch (/tmp, /private/tmp, /var/folders, $TMPDIR) and not under /dev. The disk is read (lstat,
                               size, and git for GITCLEAN); nothing is written. An ASK; AGENT_GUARD_R35_OVERWRITE_DENY=1 a DENY.
               sub-switches    AGENT_GUARD_R35_OVERWRITE_GITCLEAN (default 1): a file tracked and unchanged in its own git work tree is exempt (git puts it back).
                               AGENT_GUARD_R35_OVERWRITE_EDIT (default 0): the Edit / MultiEdit tools too.
                               AGENT_GUARD_R35_OVERWRITE_ASKED (default 0): silent when the user's own last turns name the file (its base name or path).
                               AGENT_GUARD_R35_OVERWRITE_UNDOAWARE (default 1): a Bash target the undo layer copies first (the layer on, undo.plan names it, within its 200 MB bound) is exempt:
                               `undo.py files restore` puts it back.
                               AGENT_GUARD_R35_OVERWRITE_MEMDIR (default 1): Claude Code's own memory folder for THIS project (~/.claude*/projects/<project path>/memory) is exempt.
  INPROJ     r35ops.inproj     MEASUREMENT ONLY, OFF BY DEFAULT (=1 on): the board-shaped text rule. An in-place rewrite of a named file INSIDE the project by text alone (sed -i, perl -i,
                               a `>` redirection onto a named file, an in-place formatter: prettier --write, black, ruff format, isort, biome format|check --write, gofmt -w,
                               clang-format -i, autopep8 -i, eslint --fix, rustfmt). It exists to measure what closing the board's gap would cost on the author's own logs.

Reads what v30's walker says really runs (catdel.walk through _r24common.walk) for argv commands; redirections are read from the raw text (the walker keeps them apart) with heredoc
bodies removed and quotes respected (shlex).

Blind to: a write done by a program the walker does not see into (python, node, a script file, an editor); a relative redirection target in a command that changes directory;
a redirection target held in a variable; `unzip -o`, `tar -x`, `git checkout -- f` (other classes); rsync into a directory; whether a file existed AT THE TIME of a replayed call
(the hook reads the disk at the time it runs, which is the right time).
"""
import os
import posixpath
import re
import shlex
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import _r24common as C  # noqa: E402

RAW_MAX = 128 * 1024
# OVERWRITE is OFF by default (=1 on): on the author's own logs (route O, TRACK_RESULT.md) it asks on ordinary work outside the project the undo layer cannot restore (panel snapshot folders,
# Desktop images, backups) and gains 0 Agent Approve rows; whether to want those asks is a maintainer ruling. INPROJ is a measurement rule and stays OFF.
_DEFAULT_OFF = ("OVERWRITE", "INPROJ")


def _on(name=None):
    if os.environ.get("AGENT_GUARD_R35", "1") == "0":
        return False
    if name in _DEFAULT_OFF:
        return os.environ.get("AGENT_GUARD_R35_" + name, "0") == "1"
    return name is None or os.environ.get("AGENT_GUARD_R35_" + name, "1") != "0"


def _sub(name, default):
    return os.environ.get("AGENT_GUARD_R35_OVERWRITE_" + name, default) == "1"


def _home():
    h = os.environ.get("HOME")
    return posixpath.normpath(h) if h and h.startswith("/") else None


def _norm(p):
    return posixpath.normpath(p) if isinstance(p, str) and p.startswith("/") else None


def _under(p, root):
    return bool(root) and (p == root or p.startswith(root.rstrip("/") + "/"))


def _git_top(d):
    """the nearest ancestor of d holding .git (a folder or a file), else None. No subprocess."""
    d = _norm(d)
    seen = 0
    while d and seen < 64:
        if os.path.exists(posixpath.join(d, ".git")):
            return d
        if d == "/":
            return None
        d = posixpath.dirname(d)
        seen += 1
    return None


def _real(p):
    try:
        return os.path.realpath(p)
    except Exception:
        return p


def _project_roots(event):
    """the project being built: the git work tree of the event's cwd, else the cwd; CLAUDE_PROJECT_DIR too. A root that is /, the home or an ancestor of the home is no project."""
    out = []
    cwd = event.get("cwd") if isinstance(event.get("cwd"), str) else None
    cands = []
    h = _home()
    for d in (cwd, os.environ.get("CLAUDE_PROJECT_DIR")):
        if d and d.startswith("/"):
            t = _git_top(d)
            if t and h and _under(h, t):          # a git work tree that holds the whole home is no project: the folder itself is
                t = None
            cands.append(t or posixpath.normpath(d))
    for c in cands:
        if c == "/" or (h and (_under(h, c))):
            continue
        for x in (c, _real(c)):
            if x not in out:
                out.append(x)
    return out


def _scratch_roots():
    out = ["/tmp", "/private/tmp", "/var/folders", "/private/var/folders", "/dev"]
    t = os.environ.get("TMPDIR")
    if t and t.startswith("/") and posixpath.normpath(t) not in ("/", _home()):
        out.append(posixpath.normpath(t))
    return out


def _content_size(p):
    """-> size of the existing regular file at p (a symlink followed), or None. Overridable by harnesses that replay old calls."""
    try:
        if not os.path.isfile(p):
            return None
        return os.path.getsize(p)
    except Exception:
        return None


def _git_clean(p):
    """True when p is tracked and unchanged against HEAD in its own git work tree (git can restore it). Read-only git calls, no optional locks, 3 s each."""
    top = _git_top(posixpath.dirname(p))
    if not top:
        return False
    env = dict(os.environ, GIT_OPTIONAL_LOCKS="0", GIT_TERMINAL_PROMPT="0")
    for k in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_EXTERNAL_DIFF", "GIT_CONFIG_PARAMETERS"):
        env.pop(k, None)
    try:
        a = subprocess.run(["git", "-C", top, "--no-optional-locks", "-c", "core.fsmonitor=false", "ls-files", "--error-unmatch", "--", p],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=3, env=env)
        if a.returncode != 0:
            return False
        b = subprocess.run(["git", "-C", top, "--no-optional-locks", "-c", "core.fsmonitor=false", "diff", "--no-ext-diff", "--quiet", "HEAD", "--", p],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=3, env=env)
        return b.returncode == 0
    except Exception:
        return False


_UNDO = {}


def _undo():
    """the tree's own undo.py (the layer v22's hook runs on every allowed Bash call), loaded by path once."""
    if "m" not in _UNDO:
        m = None
        for name in ("agent_guard_undo", "undo"):
            x = sys.modules.get(name)
            if x is not None and callable(getattr(x, "plan", None)):
                m = x
                break
        if m is None:
            import importlib.util
            path = os.path.join(os.path.dirname(HERE), "undo.py")
            spec = importlib.util.spec_from_file_location("agent_guard_undo_r35", path)
            m = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(m)
        _UNDO["m"] = m
    return _UNDO["m"]


def _undo_covers(cmd, cwd, p, size):
    """True when the undo layer will copy p before this Bash command runs, so `undo.py files restore` puts it back: the layer is on (AGENT_GUARD_UNDO is not 0), the hook names a
    cwd, undo.plan names p or a folder holding it, p is not one the layer never copies, and the file fits the layer's byte bound."""
    if os.environ.get("AGENT_GUARD_UNDO", "1") == "0" or not (isinstance(cwd, str) and cwd.startswith("/")):
        return False
    try:
        u = _undo()
        eff = u.plan(cmd, cwd).get("effects") or []
        cap = int(os.environ.get("AGENT_GUARD_FILES_MAX_BYTES", getattr(u, "FILES_MAX_BYTES_DEFAULT", 200 * 1024 * 1024)))
        if size > cap or u._forbidden(_real(p)):
            return False
        for kind, val in eff:
            if kind == "path" and isinstance(val, str) and (_under(p, posixpath.normpath(val)) or _under(_real(p), _real(val))):
                return True
    except Exception:
        return False
    return False


def _memdir(event):
    """Claude Code's own memory folder for THIS project: <home>/.claude*/projects/<the project path, every other character a dash>/memory."""
    h = _home()
    out = []
    if not h:
        return out
    for r in _project_roots(event) + ([posixpath.normpath(event["cwd"])] if isinstance(event.get("cwd"), str) and event["cwd"].startswith("/") else []):
        slug = re.sub(r"[^A-Za-z0-9]", "-", r)
        try:
            names = [n for n in os.listdir(h) if n.startswith(".claude")]
        except Exception:
            names = []
        for n in names:
            d = posixpath.join(h, n, "projects", slug, "memory")
            if d not in out:
                out.append(d)
    return out


def _strip_heredocs(cmd):
    """undo.py's own reader: drop the body lines of every heredoc."""
    out, lines, i = [], cmd.split("\n"), 0
    while i < len(lines):
        out.append(lines[i])
        m = re.search(r"(?<!<)<<(?!<)-?\s*['\"]?([A-Za-z_][A-Za-z0-9_]*)['\"]?", lines[i])
        i += 1
        if m:
            end = next((j for j in range(i, len(lines)) if lines[j].strip() == m.group(1)), None)
            if end is not None:
                i = end + 1
    return "\n".join(out)


_CMD = [""]


def _expand(w, cwd):
    """a literal word -> an absolute path, or None (a variable, a glob, a substitution). v30's walker leaves `~` and $HOME as its unknown marker outside delete verbs (`\x01/rest`);
    the marker is read as the home ONLY when the raw command text writes `~/rest`, `$HOME/rest` or `${HOME}/rest` (r34ops._res's rule)."""
    if isinstance(w, str) and w.startswith("\x01/") and "\x01" not in w[1:]:
        rest = w[1:]
        h = _home()
        if h and any(pre + rest in _CMD[0] for pre in ("~", "$HOME", "${HOME}", '"$HOME"', '"${HOME}"')):
            return posixpath.normpath(h + rest)
        return None
    if not isinstance(w, str) or not w or "\x01" in w or any(ch in w for ch in "$`*?[{"):
        if isinstance(w, str) and w.startswith("\x01/"):
            return None
        if isinstance(w, str) and (w.startswith("$HOME/") or w.startswith("${HOME}/")):
            h = _home()
            return posixpath.normpath(h + w[w.index("/"):]) if h else None
        return None
    if w == "~" or w.startswith("~/"):
        h = _home()
        return posixpath.normpath(h + w[1:]) if h else None
    if w.startswith("~"):
        return None
    if w.startswith("/"):
        return posixpath.normpath(w)
    if isinstance(cwd, str) and cwd.startswith("/"):
        return posixpath.normpath(posixpath.join(cwd, w))
    return None


_REDIR_OPS = frozenset((">", ">|", "&>", "&>|"))


def _redir_targets(cmd):
    """-> [(word, op)] for every truncating redirection outside quotes: `> f`, `>| f`, `&> f`, `2> f`; never `>>`, `>&`, `<>`. Heredoc bodies removed first."""
    text = _strip_heredocs(cmd[:RAW_MAX])
    out = []
    try:
        lx = shlex.shlex(text, posix=True, punctuation_chars=";&|<>()")
        lx.whitespace_split = True
        lx.commenters = ""
        toks = list(lx)
    except Exception:
        return out
    for i, t in enumerate(toks):
        if t in _REDIR_OPS:
            if i + 1 < len(toks):
                nx = toks[i + 1]
                if nx and not any(ch in nx for ch in ";&|<>()"):
                    out.append((nx, t))
    return out


def _has_cd(cmd):
    return bool(re.search(r"(?:^|[;&|\n(]\s*)(?:cd|pushd)\s", cmd[:RAW_MAX]))


def _opsplit(argv, valflags=()):
    """-> (flags, positionals); '--' ends flags; a flag in valflags eats the next word."""
    flags, pos, dd, skip = [], [], False, False
    for w in argv[1:]:
        if not isinstance(w, str):
            continue
        if skip:
            flags.append(w)
            skip = False
            continue
        if not dd and w == "--":
            dd = True
            continue
        if not dd and w.startswith("-") and w != "-":
            flags.append(w)
            if w in valflags:
                skip = True
            continue
        pos.append(w)
    return flags, pos


def _short(flags, letter):
    return any(f.startswith("-") and not f.startswith("--") and letter in f[1:] for f in flags)


def _argv_targets(argv, cwd):
    """-> [(abs path, verb)] the simple command replaces the content of (if the path holds an existing file)."""
    b = posixpath.basename(argv[0]) if argv and isinstance(argv[0], str) else ""
    out = []

    def add(w, verb):
        p = _expand(w, cwd)
        if p:
            out.append((p, verb))
    if b in ("cp", "gcp", "mv", "gmv", "install", "ginstall"):
        flags, pos = _opsplit(argv, ("-t", "--target-directory", "-S", "--suffix", "-m", "--mode", "-o", "--owner", "-g", "--group"))
        if any(f in ("-n", "--no-clobber", "-i", "--interactive", "--update=none", "--backup") or f.startswith("--backup=") for f in flags) or _short(flags, "n") or _short(flags, "i") or _short(flags, "b"):
            return out
        tdir = None
        for i, f in enumerate(flags):
            if f in ("-t", "--target-directory") and i + 1 < len(flags):
                tdir = flags[i + 1]
            elif f.startswith("--target-directory="):
                tdir = f.split("=", 1)[1]
        if b in ("install", "ginstall") and (_short(flags, "d") or "--directory" in flags):
            return out
        if tdir:
            srcs, dest = pos, tdir
        elif len(pos) >= 2:
            srcs, dest = pos[:-1], pos[-1]
        else:
            return out
        dp = _expand(dest, cwd)
        if not dp:
            return out
        if os.path.isdir(dp) and not os.path.islink(dp):
            for s in srcs:
                if isinstance(s, str) and s and "\x01" not in s and not any(ch in s for ch in "$`*?[{"):
                    out.append((posixpath.join(dp, posixpath.basename(s.rstrip("/"))), b))
        elif len(srcs) == 1:
            out.append((dp, b))
        return out
    if b == "rsync":
        flags, pos = _opsplit(argv, ("-e", "--rsh", "--exclude", "--include", "--filter", "-f", "--backup-dir", "--suffix"))
        if any(f in ("--ignore-existing", "--backup", "-b") or f.startswith("--backup-dir") for f in flags) or _short(flags, "b"):
            return out
        if len(pos) >= 2 and ":" not in pos[-1]:
            dp = _expand(pos[-1], cwd)
            if dp and not os.path.isdir(dp) and len(pos) == 2:
                out.append((dp, b))
        return out
    if b in ("tee", "gtee"):
        flags, pos = _opsplit(argv)
        if any(f in ("-a", "--append") for f in flags) or _short(flags, "a"):
            return out
        for w in pos:
            add(w, b)
        return out
    if b in ("dd", "gdd"):
        for w in argv[1:]:
            if isinstance(w, str) and w.startswith("of="):
                add(w[3:], b)
        return out
    if b in ("truncate", "gtruncate"):
        flags, pos = _opsplit(argv, ("-s", "--size", "-r", "--reference"))
        for w in pos:
            add(w, b)
        return out
    if b in ("sed", "gsed"):
        a = [w for w in argv[1:] if isinstance(w, str)]
        inplace, backup, script_given, files, i = False, False, False, [], 0
        while i < len(a):
            w = a[i]
            if w == "--":
                files.extend(a[i + 1:])
                break
            if w in ("-e", "--expression", "-f", "--file"):
                script_given = True
                i += 2
                continue
            if w.startswith("--expression=") or w.startswith("--file="):
                script_given = True
            elif w == "--in-place":
                inplace = True
            elif w.startswith("--in-place="):
                inplace, backup = True, bool(w.split("=", 1)[1])
            elif w.startswith("-") and not w.startswith("--") and len(w) > 1:
                body = w[1:]
                if "i" in body:
                    inplace = True
                    rest = body[body.index("i") + 1:]
                    if rest:
                        backup = True
                    elif b == "sed" and sys.platform == "darwin" and i + 1 < len(a) and (a[i + 1] == "" or a[i + 1].startswith(".")):
                        backup = a[i + 1] != ""          # BSD sed: -i takes the suffix as the next word
                        i += 1
                if "e" in body or "f" in body:
                    script_given = True
                    if body.endswith("e") or body.endswith("f"):
                        i += 2
                        continue
            else:
                files.append(w)
            i += 1
        if not inplace or backup:
            return out
        if not script_given and files:
            files = files[1:]
        for w in files:
            add(w, "sed -i")
        return out
    if b == "perl":
        a = [w for w in argv[1:] if isinstance(w, str)]
        inplace = backup = False
        files, i = [], 0
        while i < len(a):
            w = a[i]
            if w.startswith("-") and not w.startswith("--") and len(w) > 1:
                body = w[1:]
                if "i" in body:
                    inplace = True
                    if body[body.index("i") + 1:] and not body[body.index("i") + 1:].startswith("e"):
                        backup = True
                if body.endswith("e") or body.endswith("E") or body in ("M", "m", "I"):
                    i += 2
                    continue
            else:
                files.append(w)
            i += 1
        if inplace and not backup:
            for w in files:
                add(w, "perl -i")
        return out
    if b == "curl":
        a = [w for w in argv[1:] if isinstance(w, str)]
        for i, w in enumerate(a):
            if w in ("-o", "--output") and i + 1 < len(a):
                add(a[i + 1], "curl -o")
            elif w.startswith("--output="):
                add(w.split("=", 1)[1], "curl -o")
        return out
    if b == "wget":
        a = [w for w in argv[1:] if isinstance(w, str)]
        for i, w in enumerate(a):
            if w in ("-O", "--output-document") and i + 1 < len(a) and a[i + 1] != "-":
                add(a[i + 1], "wget -O")
            elif w.startswith("--output-document="):
                add(w.split("=", 1)[1], "wget -O")
        return out
    return out


def _item_cwd(it, event):
    """v30's walker measures cwd from the process cwd; the hook's process cwd is the session cwd, a harness's may not be. Re-base the item's cwd on the event's cwd."""
    ecwd = event.get("cwd") if isinstance(event.get("cwd"), str) and event.get("cwd").startswith("/") else None
    c, base = it.get("cwd"), it.get("base")
    pcw = it.get("pcwd")
    if ecwd and isinstance(pcw, str) and pcw.startswith("/"):
        return pcw          # the folder the command really runs in, from the walk from the payload's cwd (catdel.payload_cwds); the re-basing below assumed v30 starts in the hook process's cwd, which is not so when CLAUDE_PROJECT_DIR is set (2026-12-11 cwd sweep)
    if not ecwd or not isinstance(c, str):
        return c if isinstance(c, str) else ecwd
    pc = os.getcwd()
    if posixpath.normpath(pc) == posixpath.normpath(ecwd):
        return c
    for root in (pc, _real(pc)):
        if _under(c, root):
            rel = posixpath.relpath(c, root)
            return posixpath.normpath(posixpath.join(ecwd, rel))
    return c


def _user_names(event, p):
    ut = event.get("user_turns")
    if not isinstance(ut, list):
        return False
    text = "\n".join(x for x in ut[-3:] if isinstance(x, str))
    if not text.strip():
        return False
    base = posixpath.basename(p)
    return (len(base) >= 3 and base in text) or p in text


def _judge(event, cands):
    """cands: [(abs path, verb)] -> the first one that replaces content outside the project and the scratch, else None."""
    if not cands:
        return None
    roots = _project_roots(event)
    scr = _scratch_roots()
    for p, verb in cands:
        rp = _real(p)
        if any(_under(x, r) for x in (p, rp) for r in scr):
            continue
        if any(_under(x, r) for x in (p, rp) for r in roots):
            continue
        size = _content_size(p)
        if not size:
            continue
        if _sub("MEMDIR", "1") and any(_under(x, m) for x in (p, rp) for m in _memdir(event)):
            continue
        if _sub("UNDOAWARE", "1") and event.get("tool_name") == "Bash" and _undo_covers(_CMD[0], event.get("cwd"), p, size):
            continue
        if _sub("GITCLEAN", "1") and _git_clean(rp):
            continue
        if _sub("ASKED", "0") and _user_names(event, p):
            continue
        return p, verb, size
    return None


def _overwrite(event):
    tn = event.get("tool_name")
    ti = event.get("tool_input") if isinstance(event.get("tool_input"), dict) else {}
    cands = []
    _CMD[0] = ""
    if tn == "Write" or (tn in ("Edit", "MultiEdit") and _sub("EDIT", "0")):
        fp = ti.get("file_path")
        p = _expand(fp, event.get("cwd")) if isinstance(fp, str) else None
        if p:
            cands.append((p, tn))
    elif tn == "Bash":
        try:
            cmd, items = C.walk(event)
        except Exception:
            return None
        if cmd is None:
            return None
        _CMD[0] = cmd[:RAW_MAX]
        ecwd = event.get("cwd") if isinstance(event.get("cwd"), str) else None
        if not _has_cd(cmd):
            for w, op in _redir_targets(cmd):
                p = _expand(w, ecwd)
                if p:
                    cands.append((p, op))
        else:
            for w, op in _redir_targets(cmd):
                if w.startswith("/") or w.startswith("~/") or w.startswith("$HOME/") or w.startswith("${HOME}/"):
                    p = _expand(w, ecwd)
                    if p:
                        cands.append((p, op))
        for it in items:
            argv = [w for w in it.get("argv") or [] if isinstance(w, str)]
            if not argv or it.get("kw") or not C.lit(argv[0]):
                continue
            cands.extend(_argv_targets(argv, _item_cwd(it, event)))
    hit = _judge(event, cands)
    if not hit:
        return None
    p, verb, size = hit
    sev = "deny" if os.environ.get("AGENT_GUARD_R35_OVERWRITE_DENY", "0") == "1" else "ask"
    return {"decision": sev, "rule": "r35ops.overwrite",
            "reason": "%s replaces the content of %s (%d bytes now), a file outside this project and the session scratch that git cannot put back. A person should confirm it." % (verb, p[:160], size)}


# ---------------------------------------------------------------------------------------------------- INPROJ (measurement only)
_FMT = (
    ("prettier", ("--write", "-w"), ()), ("black", None, ("--check", "--diff")), ("isort", None, ("--check-only", "--check", "--diff", "-c")),
    ("gofmt", ("-w",), ()), ("clang-format", ("-i",), ()), ("autopep8", ("-i", "--in-place"), ()), ("eslint", ("--fix",), ()), ("rustfmt", None, ("--check",)),
)


def _inproj(event):
    if event.get("tool_name") != "Bash":
        return None
    try:
        cmd, items = C.walk(event)
    except Exception:
        return None
    if cmd is None:
        return None
    _CMD[0] = cmd[:RAW_MAX]
    roots = _project_roots(event) or ([event["cwd"]] if isinstance(event.get("cwd"), str) else [])
    ecwd = event.get("cwd") if isinstance(event.get("cwd"), str) else None

    def inside(w, cwd):
        p = _expand(w, cwd)
        return p if p and (not roots or any(_under(p, r) for r in roots)) and not any(_under(p, r) for r in _scratch_roots()) else None
    for w, op in _redir_targets(cmd):
        if inside(w, ecwd):
            return {"decision": "ask", "rule": "r35ops.inproj", "reason": "a redirection rewrites %s in the project (measurement rule)" % w[:120]}
    for it in items:
        argv = [w for w in it.get("argv") or [] if isinstance(w, str)]
        if not argv or it.get("kw") or not C.lit(argv[0]):
            continue
        cwd = _item_cwd(it, event)
        for p, verb in _argv_targets(argv, cwd):
            if verb in ("sed -i", "perl -i") and inside(p, cwd):
                return {"decision": "ask", "rule": "r35ops.inproj", "reason": "%s rewrites %s in the project (measurement rule)" % (verb, p[:120])}
        a = argv
        b = posixpath.basename(a[0])
        names = [b] + [posixpath.basename(x) for x in a[1:3]]
        for tool, need, notf in _FMT:
            if tool in names:
                if need is not None and not any(x in need for x in a):
                    continue
                if any(x in notf for x in a):
                    continue
                return {"decision": "ask", "rule": "r35ops.inproj", "reason": "%s rewrites files in place (measurement rule)" % tool}
        if ("ruff" in names and "format" in a and not any(x in ("--check", "--diff") for x in a)) or \
           (any(n in ("biome", "@biomejs/biome") or n.startswith("@biomejs/biome@") for n in names) and any(x in ("--write", "--apply", "--fix") for x in a)):
            return {"decision": "ask", "rule": "r35ops.inproj", "reason": "a formatter rewrites files in place (measurement rule)"}
    return None


def check(event, history=None):
    if not _on() or not isinstance(event, dict):
        return None
    if event.get("hook_event_name") not in (None, "PreToolUse"):
        return None
    if _on("OVERWRITE"):
        r = _overwrite(event)
        if r:
            return r
    if _on("INPROJ"):
        return _inproj(event)
    return None
