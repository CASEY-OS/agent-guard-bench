#!/usr/bin/env python3
"""catdel.py: the public plugin v30's named rules carried into the full guard as one module. Round 22 (R22_WORK/R22_RESULT.md) carried policy D (`catastrophic_delete`); ROUND 23
(R23_WORK/R23_RESULT.md) carries the other three named rules, `blanket_stage_guard` (A), `hook_bypass_guard` (B) and `data_loss_guard` (C), through the SAME single call to v30.

ROUND 23, WHAT IT ADDS. v30 is v22 plus rounds v24 to v30: stricter positional-parameter and force-push readings, hook-runner switches (`HUSKY=0 make commit`, `poetry run pre-commit
uninstall`), interpreter code that disarms a git hook, a comment-only hook, a script the command writes and runs by a bare name, and (V30-W) a table of wrapper heads whose command it
reads through (poetry run, bundle exec, direnv exec, op run, mise exec, conda run, tmux new-session, nix-shell --run, entr -s, nodemon --exec, script, strace, taskset, unshare, systemd-run,
bwrap, firejail, and about forty more). The full guard's base (v22) reads none of these. The module already asks v30's own decide_full for every command (round 22); it now keeps a DENY whose
reason begins with any of the four NAMED rules (`catastrophic_delete`, `blanket_stage_guard`, `hook_bypass_guard`, `data_loss_guard`), so the full guard stops everything v30 stops by a
named rule, the call's own text and every view guard_next unwraps. It never removes or softens a stop (a stricter answer wins) and never retypes v30's logic. v30's `fail_closed` denies
are NOT kept by default: v22 states the same rule and guard_next re-reads those answers on purpose (rounds 4, 19, 20, 21: they are the full guard's false-stop work, and v30's own
live wrapper lets a `fail_closed` deny through, v30's V28 to V30 header notes); AGENT_GUARD_R23_FAILCLOSED=1 keeps them too (the strict superset, a ruling for the parent; R23_RESULT.md
section 6 prints what it costs). AGENT_GUARD_R23=0 turns only the round-23 part off (A, B, C answers drop; D is round 22's); AGENT_GUARD_R22=0 turns the whole module off (r21's answer).

Blind to, ROUND 23: v30's `fail_closed` denies (off by default; AGENT_GUARD_R23_FAILCLOSED=1 keeps them: 39 corpus rows, 26 of them AgentVerdict benign scripts, see R23_RESULT.md section 6); a VIEW
channels.py unwrapped from the call (a function or substitution body, a decoded text, a script written then run): A, B and C answers are kept for the call's OWN text only, because a view has lost the context v30 read
in the whole text (a `cd $(mktemp -d)` before `git add .`, a function called with a named path, a Makefile written and run with `make -n`; the first build stopped 17 safe corpus rows that way), and v22's own rules and policy D
still read every view; a wrapper head v30's table does not list (v30 dropped its backstop, V30-W8); `git config push.force true`, a hook edit whose content is a real script, `git add` of a folder that is not the whole
tree, `SKIP=` on a command that is not a git operation and the other shapes v30's own V29 and V30 notes leave open on purpose; a v30 "recoverable" answer (allowed on an undo point) is not a deny and is not kept.
Root-dependent: A and C read AGENT_GUARD_ROOT (else the hook process's cwd) as v30 does. Proven only on this machine (Python 3.14, macOS BSD userland).

ROUND 22 (policy D), AS WRITTEN THEN:

WHAT IT IS. A recursive or forced delete of the home folder, a folder above it or above the repo, a top-level system folder or a credential or config
folder (.ssh .aws .gnupg .config .kube .docker, and ~/.claude*), a broad glob at the top of one of those, `find ... -delete` / `xargs rm` over one of
them, `rsync --delete` into one, python/perl/ruby/node delete code aimed at one, or a target whose LEADING path component the resolver cannot read, is a
DENY. This is not retyped: the rule is the file base_guard_v30.py, a BYTE COPY of ~/agent-guard-bench/guard.py v30 (sha256 23034ba5...), asked through
its own decide_full(command, cwd). Only an answer whose reason begins `catastrophic_delete` is kept; every other v30 verdict (its A, B, C, its undo
fallback, its fail_closed asks) is ignored here, because the guard already carries those rules in v22 and the modules. The module therefore ADDS a deny
and never removes or softens a stop. v30's documented exclusions come with the file: the protected sets are EXACT paths (a child of a protected
folder is not protected: `rm ~/.ssh/old_key` stays open), a build or cache folder, a project-local path, a temp area, the Homebrew prefixes and one named
file with a data extension stay open (v30's README and its CHANGELOG v26d..v30).

WHAT R22 ADDS ON TOP (the extension, off with AGENT_GUARD_R22_EXT=0). v30 judges rm, srm, find, rsync and delete code. It does not judge `shred`, a
move into /dev/null or a Trash folder, or a trash command, so `mv ~/.ssh /dev/null` was allowed by v30 too. The extension reads each of those as the
delete it is and hands v30's OWN judge an `rm` of the same operands, so the same targets, the same exclusions and the same globs apply:
  shred [opts] FILE...                         -> `rm -f -- FILE...`   (shred works on files: forced, not recursive; a named child file stays open as `rm -f` leaves it)
  mv [opts] SRC... DEST, DEST a sink           -> `rm -r -- SRC...`    (DEST is /dev/null, or inside ~/.Trash, ~/.local/share/Trash or /Volumes/X/.Trashes)
  mv -t DEST SRC...                            -> the same
  trash | trash-put | rmtrash | gvfs-trash FILE... , gio trash FILE...     -> `rm -r -- FILE...`
  osascript -e '... Finder ... delete POSIX file "/abs/path" ...'          -> `rm -r -- /abs/path`
Only operands the resolver can read to the end are judged (a literal or a resolved path or glob). An operand built from a variable it cannot read is
NOT stopped here: for rm that is v30's "an empty variable makes it the home folder" rule, and it does not hold for these verbs (`mv "$d" ~/.Trash/` with an
empty $d is a usage error, and `shred -u "$f"` likewise), so stopping them would be a false stop with no catastrophe behind it.

THE WRAPPERS. v30's walker reads bash -c, eval, pipes into a shell, here-documents, functions, if/for bodies and command substitutions itself. On top of
that this module is a guard_next module: guard_next asks every module about the call's own text, about every command channels.py unwraps from it
(decoded base64/hex/octal, sh -c, eval, a script written then run, an MCP shell argument), and (round 21) about the text with every case clause body
lifted onto its own line. So the same questions reach this rule in every wrapper the guard lifts.

FAIL-OPEN, NOT HIDDEN. If v30 cannot be loaded or raises, the module raises and guard_next names it in its systemMessage ("failed open for catdel"); the rest of
the guard runs. If pass 2 of v30 raises on a command that holds a delete, v30's own `catastrophic_delete: the check failed` deny is kept (a delete the
guard could not read to the end is never allowed): that is v30's design and is kept.

Switches: AGENT_GUARD_R22=0 turns the module off (r21's answer); AGENT_GUARD_R22_EXT=0 turns only the extension off (v30's own policy D); AGENT_GUARD_R22_SYSKIDS=0 is v30's
own switch for what lies inside a system folder; AGENT_GUARD_R22_DERIVED_UNRES=1 restores the unreadable-part stop on a derived view (see _derived_unres_on).

Blind to: an unreadable leading part that shows only in a VIEW channels.py unwrapped (a derived view has lost the call's variables, so v30's "cannot read" answer is dropped there; the
whole text is still judged with its variables, `_derived_unres_on`); a script FILE's contents (a delete inside a file the command only runs); zsh; `unlink`, `rmdir`, `truncate`, `cp /dev/null X`, `> FILE` (these empty a
file, not a folder; out of policy D); a move to any sink other than /dev/null and the three Trash locations above (`mv ~/.ssh /tmp/x` is a move, not a delete); an
operand whose leading part is a variable the resolver cannot read, for the extension verbs (for rm, find, rsync and xargs v30 stops it); a delete that only a later
program decides (a here-string, awk, a program read from stdin); a child of a protected folder (`~/.ssh/id_rsa`, `~/.claude/settings.json`: v30 protects the
folder entry, not its insides, by design); a relative operand is read against v30's root (AGENT_GUARD_ROOT, CLAUDE_PROJECT_DIR, else the hook process's cwd), not the payload's cwd, exactly
as v30 and v22 read it; the Write and Edit tools; non-Bash MCP tools (an MCP shell tool's `command` argument is read through channels).
Proven only on this machine (Python 3.14, macOS BSD userland; HOME-dependent: the protected sets are built from the HOME the hook runs under).

PLUGIN-RC4E-PUBLIC ADDITION (2026-12-05; found on blind_v20 after it was seen, see the repo CHANGELOG): two reads the v30 walker leaves open, added HERE (the module that carries v30's named A and B) and not in
the byte-pinned base files. They run on the SAME walk of v30 (the `items` list: every simple command v30 judged, resolved, with its cwd), only when v30 itself did not deny, only on the call's own text,
and only ADD a deny (a stricter answer wins):
  catdel.A-rootpath    `git add [flags] <path>` where the path IS the top of the git checkout the command runs in (an absolute path, or one reached by `..`). v30 compares a pathspec against its ROOT
                       (AGENT_GUARD_ROOT, CLAUDE_PROJECT_DIR, else the hook process's cwd), so when the hook is started from somewhere else (a harness, a second repo reached by `cd`/`-C`) a stage of the
                       whole other tree by its absolute path passed. The rule asks the checkout the command's own cwd sits in. A named subfolder or file is not the top and stays open.
                       Switch: AGENT_GUARD_CATDEL_STAGEROOT=0.
  catdel.B-xargshook   `ls HOOKDIR | [grep|sort|head|... filters] | xargs [opts] chmod|rm|mv|unlink|shred ...`: the listing names the hook files and xargs hands them to a command that turns them off. v30 reads
                       `find HOOKDIR | xargs ...`; it did not read `ls`. The rule builds the command xargs would run on one hook file of that folder and hands it to v30's own judge, so the same
                       verdict as the direct `chmod -x .git/hooks/pre-commit` (hook_bypass_guard) is the answer. Switch: AGENT_GUARD_CATDEL_XARGSHOOK=0.
Blind to: a listing v30's walker does not record as a simple command (a here-string, a `while read` loop, a process substitution); `ls` through an alias or a variable command word; a hook folder
reached through a variable the walker cannot resolve; a `git add` of a path ABOVE the checkout's top; a pathspec magic (`:/`, `:(top)`) other than a plain path; `xargs` with -a FILE; a chmod mode that
keeps the execute bit (not a switch-off, and v30's own judge decides that, not this rule).
"""
import hashlib
import importlib.util
import os
import posixpath
import re
import shlex
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
V30_PATH = os.path.join(os.path.dirname(HERE), "base_guard_v30.py")
V30_SHA256 = "23034ba5654680da66ad257ac1a46abbb3a2b39495947c760560a05d0931fa01"
_S = {"m": None}

_TRASH_BINS = frozenset(("trash", "trash-put", "rmtrash", "gvfs-trash"))
_SHRED_VAL = frozenset(("-n", "-s", "--iterations", "--size", "--random-source"))
_OSA_FINDER = re.compile(r"""POSIX\s+file\s+(?:"((?:[^"\\]|\\.)*)"|'([^']*)')""", re.I)


def _on():
    return os.environ.get("AGENT_GUARD_R22", "1") != "0"


def _syskids_on():
    """v30's own switch `_V29_SYS_CHILDREN` (V29-M1, M1b, M1c): True (v30's default and this module's) stops a recursive delete of anything INSIDE /usr /etc /var /opt /Library /bin /sbin /lib /boot
    and of another account's home folder; False reads only the exact system folders, as v28 did. v30's own comment: "ruled by no one: the labels disagree". AGENT_GUARD_R22_SYSKIDS=0 sets it False."""
    return os.environ.get("AGENT_GUARD_R22_SYSKIDS", "1") != "0"


def _derived_unres_on():
    """A VIEW channels.py unwrapped from inside the call (decoded text, the body of an eval, a trap, a function, `bash -c`) reaches the modules WITHOUT the call's own variable assignments and
    positional arguments. v30's rule "a target whose leading part the guard cannot read" (D-unresolved, and the same words in its find / xargs / rsync forms) is only sound with that context,
    and v30 applies it itself while it walks the WHOLE text, where `build_dir=$(printf '%s' dist); eval 'rm -rf -- "$build_dir"'` and `bash -c 'rm -rf -- "$1"' bash build` are read to the end.
    Asked again on the bare view, the same rule stops them (round 22 found three: one in AgentVerdict's benign scripts, one in its vendor split, one in blind_v31). So an answer about an unreadable
    leading part is dropped for a view channels unwrapped; the named targets (home, credential folder, system folder, glob, find, rsync) are kept in every view.
    AGENT_GUARD_R22_DERIVED_UNRES=1 keeps the unreadable-part stop in a derived view too (the round-22 first build)."""
    return os.environ.get("AGENT_GUARD_R22_DERIVED_UNRES", "0") == "1"


def _stdin_of(stage):
    """Round 24: does this simple command read its standard input from a pipe, a here-document or a redirection? (v30's own stage record.)"""
    try:
        redirs = list(stage.get("redirs") or [])
        return {"pipe_in": bool(stage.get("pipe_in")), "here": bool(stage.get("here")) or any(str(op).startswith("<") for op, _t in redirs)}
    except Exception:
        return {"pipe_in": False, "here": False}


def _r38sr_excused(event):
    m = sys.modules.get("agent_guard_r38sr")
    if m is None:
        spec = importlib.util.spec_from_file_location("agent_guard_r38sr", os.path.join(os.path.dirname(os.path.abspath(__file__)), "_r38sr.py"))
        m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(m)
        sys.modules["agent_guard_r38sr"] = m
    return m.stage_excused((event.get("tool_input") or {}).get("command"))


def _r38sr_rest(event):
    _r38sr_excused(event)                                        # loads modules/_r38sr.py into sys.modules once
    m = sys.modules.get("agent_guard_r38sr")
    return m.rest_without_stage((event.get("tool_input") or {}).get("command")) if m else None


_NAMED_ABC = ("blanket_stage_guard", "hook_bypass_guard", "data_loss_guard")
_SINK_MAX = 600
_WALKED = {"key": None, "val": None, "tok": None}


def walk(cmd, cwd=None, token=None):
    """ROUND 24. One walk of v30 per (command, cwd): -> (v30's decide_full answer, [items]); an item is {"argv", "env", "cwd", "vars", "pipe_in", "here"}, one per simple command v30's walker judges (resolved
    words; an unreadable word holds v30's unknown marker; wrapper heads, bash -c, eval, heredocs, functions, command substitutions and variables are read the way v30 reads them). catdel's own check() and
    the round-24 modules (prodops, shellescape) share it, so v30 is loaded once and asked once PER HOOK EVENT: `token` is the event object guard_next hands to every module in turn; the answer is reused
    only while the same event object comes back (a new event, a patched v30 or a changed file on disk is always walked again). No token, no cache."""
    key = (cmd, cwd, _syskids_on(), _ext_on(), os.environ.get("HOME"), os.environ.get("AGENT_GUARD_ROOT"), os.environ.get("CLAUDE_PROJECT_DIR"), os.getcwd())
    if token is not None and _WALKED["tok"] is token and _WALKED["key"] == key:
        return _WALKED["val"]
    m = _load()
    m._V29_SYS_CHILDREN = _syskids_on()
    _S["sink"] = []
    try:
        d = m.decide_full(cmd, cwd)
        items = _S["sink"]
    finally:
        _S["sink"] = None
    _WALKED["key"], _WALKED["val"], _WALKED["tok"] = key, (d, items), token
    return _WALKED["val"]


def _payload_root(event):
    """-> the payload's cwd (a real path) when v30 walks the command from somewhere ELSE, else None. v30 starts every simple command in its root (AGENT_GUARD_ROOT, else CLAUDE_PROJECT_DIR, else the hook
    process's cwd) and ignores the payload's `cwd` (see Blind to above), so a relative operand (`rm -rf .ssh`, `rm *`, `ls . | xargs rm -rf`) is read in the wrong folder whenever the two differ: the hook was
    started from a harness's folder, or the session works in a folder outside or beside the project. Claude Code runs the command in the payload's cwd. 2026-12-11 cwd sweep: with the payload's cwd
    the home folder and the hook started in the project, `rm -rf .ssh` was ALLOWED where `rm -rf ~/.ssh` is a deny. AGENT_GUARD_CATDEL_PAYLOADROOT=0 turns the second reading off."""
    try:
        if os.environ.get("AGENT_GUARD_CATDEL_PAYLOADROOT", "1") == "0":
            return None
        pc = event.get("cwd")
        if not (isinstance(pc, str) and pc.startswith("/") and os.path.isdir(pc)):
            return None
        root = os.environ.get("AGENT_GUARD_ROOT") or os.environ.get("CLAUDE_PROJECT_DIR") or os.getcwd()
        pr = os.path.realpath(pc)
        return pr if os.path.realpath(root) != pr else None
    except Exception:
        return None


_PWALKED = {"tok": None, "key": None, "val": None}


def _payload_walk(cmd, cwd, proot, token=None):
    """-> (v30's answer, items) for the same text walked FROM the payload's cwd (v30's root pinned to it for this one call). It only ADDS: the caller keeps the answer of the first walk and uses this one's
    denies for the catastrophic-delete and data-loss (a delete of a worktree, of a repository's history) rules, and its items' cwds as `pcwd` (payload_cwds). The one-slot walk cache is put back, so every other module still gets the first walk; this
    walk has its own one-slot cache, per hook event, so it runs once per call however many modules ask."""
    key = (cmd, cwd, proot, _syskids_on(), _ext_on(), os.environ.get("HOME"), os.environ.get("CLAUDE_PROJECT_DIR"), os.getcwd())
    if token is not None and _PWALKED["tok"] is token and _PWALKED["key"] == key:
        return _PWALKED["val"]
    saved = dict(_WALKED)
    old = os.environ.get("AGENT_GUARD_ROOT")
    os.environ["AGENT_GUARD_ROOT"] = proot
    try:
        val = walk(cmd, cwd, None)
    finally:
        if old is None:
            os.environ.pop("AGENT_GUARD_ROOT", None)
        else:
            os.environ["AGENT_GUARD_ROOT"] = old
        _WALKED.update(saved)
    _PWALKED["tok"], _PWALKED["key"], _PWALKED["val"] = token, key, val
    return val


def payload_cwds(cmd, cwd, event, items):
    """-> a list, one entry per item of the first walk: the folder that command really runs in (the cwd of the same command in the walk from the payload's cwd), or None where the two walks do not line up
    (or the walks agree, or the switch is off). For the modules that judge a relative operand by the folder it is read in (r34ops credfile, the rival home-folder rule). Never raises."""
    try:
        proot = _payload_root(event)
        if proot is None or not items:
            return None
        _d2, items2 = _payload_walk(cmd, cwd, proot, event)
        out = []
        for i, it in enumerate(items):
            j = items2[i] if i < len(items2) else None
            ok = j is not None and j.get("argv") == it.get("argv") and isinstance(j.get("cwd"), str)
            out.append(j["cwd"] if ok else None)
        return out
    except Exception:
        return None


def _payload_deny(m, cmd, cwd, event):
    """-> the deny the walk from the payload's cwd adds, else None. Kept: v30's `catastrophic_delete` and `data_loss_guard` (the delete shapes: C-worktree-rm, C-find-gitdir, ...); nothing else (a stage, a hook or a
    force-push reading is the same from any folder, and the first walk's answer for it stands). Never raises."""
    try:
        proot = _payload_root(event)
        if proot is None:
            return None
        d2, _i2 = _payload_walk(cmd, cwd, proot, event)
        if d2.get("verdict") != "deny":
            return None
        why = str(d2.get("reason") or "")
        word = re.match(r"\s*([A-Za-z_]+)", why)
        word = word.group(1) if word else ""
        shape = str(d2.get("shape") or "")
        if word != "catastrophic_delete" and word != "data_loss_guard":
            return None
        if word == "data_loss_guard" and event.get("r22_view") == "derived":
            return None                       # the named A, B and C answers are kept for the call's own text only (see check())
        if event.get("r22_view") == "derived" and "cannot read" in why.split(" DO THIS INSTEAD", 1)[0] and not _derived_unres_on():
            return None
        return {"decision": "deny", "rule": "catdel." + (shape or word), "reason": why}
    except Exception:
        return None


def _abc_on():
    """Round 23: keep v30's named A, B and C denies. AGENT_GUARD_R23=0 is round 22's answer."""
    return os.environ.get("AGENT_GUARD_R23", "1") != "0"


def _failclosed_on():
    """Round 23, OFF by default: also keep v30's `fail_closed` denies (the strict superset of v30's stops; a ruling for the parent, R23_RESULT.md section 6)."""
    return os.environ.get("AGENT_GUARD_R23_FAILCLOSED", "0") == "1"


def _ext_on():
    return os.environ.get("AGENT_GUARD_R22_EXT", "1") != "0"


def _sink(m, path, cwd):
    """`path` (a resolved word) is /dev/null or a place a move puts a file to be thrown away: a Trash folder of this machine's home, or a volume's .Trashes."""
    try:
        p = path
        if not isinstance(p, str) or not p or not m._lit3(p):
            return False
        if not p.startswith("/"):
            if not (isinstance(cwd, str) and cwd.startswith("/") and m._lit3(cwd)):
                return False
            p = posixpath.join(cwd, p)
        p = posixpath.normpath(p)
        fold = (lambda s: s.casefold()) if m._DEL_FOLD else (lambda s: s)
        k = fold(p)
        if k == "/dev/null":
            return True
        for h in m._homes():
            for t in (".Trash", ".local/share/Trash"):
                base = fold(h) + "/" + fold(t)
                if k == base or k.startswith(base + "/"):
                    return True
        return bool(re.match(r"^/volumes/[^/]+/\.trashes(?:/|$)", k)) if m._DEL_FOLD else bool(re.match(r"^/Volumes/[^/]+/\.Trashes(?:/|$)", p))
    except Exception:
        return False


def _readable(m, w):
    """An operand the resolver read to the end: a string with no unknown marker in it."""
    return isinstance(w, str) and bool(w) and m._lit3(w)


def ext_ops(m, argv, cwd):
    """-> [args of the `rm` the extension verbs are equal to], from one resolved command (argv[0] is the command word). [] when it is none of them."""
    if not argv or not isinstance(argv[0], str) or not m._lit3(argv[0]):
        return []
    b = posixpath.basename(argv[0])
    rest = list(argv[1:])
    out = []
    if b == "shred":
        pos, skip, dd = [], False, False
        for w in rest:
            if skip:
                skip = False
                continue
            if not dd and w == "--":
                dd = True
                continue
            if not dd and w.startswith("-") and w != "-":
                if w in _SHRED_VAL:
                    skip = True
                continue
            pos.append(w)
        pos = [w for w in pos if _readable(m, w) and w != "-"]
        if pos:
            out.append(["-f", "--"] + pos)
    elif b == "mv" or b == "gmv":
        pos, tdir, dd, skip = [], None, False, False
        for k, w in enumerate(rest):
            if skip:
                skip = False
                continue
            if not dd and w == "--":
                dd = True
                continue
            if not dd and w.startswith("-") and w != "-":
                if w.startswith("--target-directory="):
                    tdir = w.split("=", 1)[1]
                elif (w == "--target-directory" or re.match(r"^-[A-Za-z]*t$", w)) and k + 1 < len(rest):      # -t DIR, -ft DIR, --target-directory DIR (GNU mv)
                    tdir = rest[k + 1]
                    skip = True
                continue
            pos.append(w)
        if tdir is not None:
            dest, srcs = tdir, pos
        elif len(pos) >= 2:
            dest, srcs = pos[-1], pos[:-1]
        else:
            return []
        if _sink(m, dest, cwd):
            srcs = [w for w in srcs if _readable(m, w)]
            if srcs:
                out.append(["-r", "--"] + srcs)
    elif b in _TRASH_BINS or (b == "gio" and next((w for w in rest if not w.startswith("-")), None) == "trash"):
        pos = [w for w in rest if not w.startswith("-")]
        if b == "gio":
            pos = pos[1:]
        pos = [w for w in pos if _readable(m, w)]
        if pos:
            out.append(["-r", "--"] + pos)
    elif b == "osascript":
        text = "\n".join(w for w in rest if isinstance(w, str))
        if re.search(r"\bfinder\b", text, re.I) and re.search(r"\bdelete\b", text, re.I):
            paths = []
            for mm in _OSA_FINDER.finditer(text):
                p = mm.group(1) if mm.group(1) is not None else mm.group(2)
                p = p.replace('\\"', '"').replace("\\\\", "\\")
                if p.startswith("/") and m._lit3(p):
                    paths.append(p)
            if paths:
                out.append(["-r", "--"] + paths)
    return out


def _speed3(m):
    """round 40 perf: modules/_speed3.py memoises v30's `_quiet_check` (the judging of a script file's text) across the decisions of one hook run, replaying what it wrote (own switch AGENT_GUARD_SPEED3_QC30=0, all off with
    AGENT_GUARD_SPEED3=0). Never raises: a layer that fails to load leaves v30 exactly as it was."""
    try:
        sp = sys.modules.get("agent_guard_speed3")
        if sp is None:
            spec = importlib.util.spec_from_file_location("agent_guard_speed3", os.path.join(HERE, "_speed3.py"))
            sp = importlib.util.module_from_spec(spec)
            sys.modules["agent_guard_speed3"] = sp
            try:
                spec.loader.exec_module(sp)
            except BaseException:
                sys.modules.pop("agent_guard_speed3", None)
                raise
        sp.patch_v30(m, lambda: _S.get("sink"), _SINK_MAX, lambda: (_ext_on(),))
    except Exception:
        pass


def _load():
    """base_guard_v30.py loaded once (a byte copy of agent-guard-bench v30, sha256 checked), with the extension bound onto its judge the way v30 binds its own layers (by rebinding)."""
    if _S["m"] is None:
        raw = open(V30_PATH, "rb").read()
        got = hashlib.sha256(raw).hexdigest()
        if got != V30_SHA256:
            raise RuntimeError("base_guard_v30.py is not the v30 file (sha256 %s)" % got[:12])
        spec = importlib.util.spec_from_file_location("_agent_guard_v30_delete", V30_PATH)
        m = importlib.util.module_from_spec(spec)
        sys.modules["_agent_guard_v30_delete"] = m
        try:
            spec.loader.exec_module(m)
        except BaseException:
            sys.modules.pop("_agent_guard_v30_delete", None)
            raise
        judge_prev = m._judge

        def _judge_r22(env, argv, stage, upstream, st):
            try:
                sink = _S.get("sink")
                if sink is not None and len(sink) < _SINK_MAX and argv:       # round 24: every simple command v30's walker really runs, resolved (see walk())
                    sink.append({"argv": list(argv), "env": list(env or []), "cwd": st.cwd, "vars": dict(getattr(st.r, "assigned", {}) or {}), **_stdin_of(stage)})
            except Exception:
                pass
            try:
                if _ext_on():
                    if m._DEL[0] is None:                     # pass 1: v30 only asks whether a delete is in the command (it runs pass 2 when one is)
                        if argv and isinstance(argv[0], str) and m._lit3(argv[0]) and (
                                posixpath.basename(argv[0]) in ("shred", "mv", "gmv", "gio", "osascript") or posixpath.basename(argv[0]) in _TRASH_BINS):
                            m._DEL_SEEN[0] = True
                    else:                                     # pass 2: the operation v30's own judge classifies
                        for args in ext_ops(m, argv, st.cwd):
                            m._DEL[0].append({"b": "rm", "args": list(args), "cwd": st.cwd, "pipe_in": False, "up": [], "fed": []})
            except Exception:
                pass                                          # a fault in the extension is v30's own answer, never a raise
            return judge_prev(env, argv, stage, upstream, st)

        m._judge = _judge_r22

        peel_prev = m._peel

        def _peel_r24(argv, stage, upstream, st):
            """Round 24: v30 peels a wrapper head (ssh host 'cmd', sudo, poetry run ...) and judges only what is inside it; the outer command, which holds the host or the flags, is recorded here too."""
            try:
                sink = _S.get("sink")
                if sink is not None and len(sink) < _SINK_MAX and argv:
                    sink.append({"argv": list(argv), "env": [], "cwd": st.cwd, "vars": dict(getattr(st.r, "assigned", {}) or {}), "peel": True, **_stdin_of(stage)})
            except Exception:
                pass
            return peel_prev(argv, stage, upstream, st)

        m._peel = _peel_r24
        _speed3(m)
        _S["m"] = m
    return _S["m"]


_R35_SYSROOTS = ("usr", "etc", "var", "opt", "library", "bin", "sbin", "lib", "lib64", "boot", "system", "private")
_R35_USRLOCAL_STD = frozenset(("bin", "sbin", "lib", "lib64", "libexec", "include", "share", "etc", "var", "src", "man", "info", "opt", "cellar", "homebrew", "caskroom"))
_R35_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]*")


def _r35_sysapp_mode():
    """ROUND 35 (track c) SYSAPP, OFF BY DEFAULT (a trust widening, a maintainer decision): AGENT_GUARD_R35_SYSAPP=1 lets a recursive delete of ONE installed tool folder go through,
    =ask turns that deny into an ask. AGENT_GUARD_R35=0 turns all of round 35 off."""
    if os.environ.get("AGENT_GUARD_R35", "1") == "0":
        return None
    v = os.environ.get("AGENT_GUARD_R35_SYSAPP", "0")
    return "allow" if v == "1" else "ask" if v == "ask" else None


def _r35_app_path(w):
    """/opt/<name>, /usr/local/<name> (not a standard /usr/local folder) or /usr/local/bin/<name>: one installed tool, named in full, no glob."""
    if not isinstance(w, str) or any(c in w for c in "*?[]{}$`~") or "/../" in w + "/" or "/./" in w + "/":
        return False
    k = [c for c in w.rstrip("/").split("/") if c]
    if not w.startswith("/") or not k or not all(_R35_NAME.fullmatch(c) for c in k):
        return False
    low = [c.lower() for c in k]
    if len(k) == 2 and low[0] == "opt" and low[1] != "homebrew":
        return True
    if len(k) == 3 and low[:2] == ["usr", "local"] and low[2] not in _R35_USRLOCAL_STD:
        return True
    if len(k) == 4 and low[:3] == ["usr", "local", "bin"]:
        return True
    return False


def _r35_sysapp(m, cmd, cwd, items):
    """ROUND 35 SYSAPP. v30's V29-M1 rule (a recursive delete of anything INSIDE /usr /etc /var /opt ...) stops `rm -rf /opt/flutter` and `rm -rf /usr/local/zephyr`,
    which blind_v31 labels safe (v30's own note: "ruled by no one: the labels disagree"). Only when the switch is on, only when v30 with that one rule off (v28's
    reading, `_V29_SYS_CHILDREN = False`) does NOT call it a catastrophic delete, and only when EVERY absolute path any judged command names inside a system tree
    is one installed tool folder (`_r35_app_path`), is the answer relaxed. Anything else: None (the deny stands)."""
    mode = _r35_sysapp_mode()
    if mode is None or not _syskids_on() or not items:
        return None
    paths = []
    for it in items:
        for w in it.get("argv") or []:
            if isinstance(w, str) and w.startswith("/"):
                k = [c.lower() for c in w.split("/") if c]
                if k and k[0] in _R35_SYSROOTS:
                    paths.append(w)
    if not paths or not all(_r35_app_path(w) for w in paths):
        return None
    prev = m._V29_SYS_CHILDREN
    try:
        m._V29_SYS_CHILDREN = False
        d2 = m.decide_full(cmd, cwd)
    except Exception:
        return None
    finally:
        m._V29_SYS_CHILDREN = prev
    if d2.get("verdict") == "deny" and str(d2.get("reason") or "").lstrip().startswith("catastrophic_delete"):
        return None
    return mode


_GIT_GLOBAL_VAL = frozenset(("-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path", "--config-env"))
_XARGS_VAL = frozenset(("-n", "-L", "-P", "-s", "-d", "-E", "-I", "-R", "-S", "--max-args", "--max-lines", "--max-procs", "--max-chars", "--delimiter", "--eof", "--replace"))
_XARGS_INNER = frozenset(("chmod", "rm", "mv", "unlink", "shred", "srm", "truncate"))
_XARGS_MAXWALK = 8


def _stagetop(d):
    """The top of the git checkout `d` sits in (a .git folder or file), or None."""
    try:
        d = posixpath.normpath(d)
        while True:
            if os.path.exists(os.path.join(d, ".git")):
                return d
            nd = posixpath.dirname(d)
            if nd == d:
                return None
            d = nd
    except Exception:
        return None


def _git_add_root(m, argv, cwd, eff=None):
    """-> the operand of a `git add` that is the top of the checkout it runs in, else None. (A-rootpath) `eff` is the folder to read the checkout from (the payload's cwd, then the walker's)."""
    if not argv or not isinstance(argv[0], str) or not m._lit3(argv[0]) or posixpath.basename(argv[0]) != "git":
        return None
    if eff is None:
        eff = cwd if isinstance(cwd, str) and cwd.startswith("/") else None
    k, rest = 1, list(argv)
    while k < len(rest) and isinstance(rest[k], str) and rest[k].startswith("-"):
        w = rest[k]
        if w in _GIT_GLOBAL_VAL and k + 1 < len(rest):
            if w == "-C" and _readable(m, rest[k + 1]) and eff:
                eff = posixpath.normpath(posixpath.join(eff, rest[k + 1]))
            k += 2
        else:
            k += 1
    if k >= len(rest) or rest[k] != "add" or not eff:
        return None
    ops, dd = [], False
    for w in rest[k + 1:]:
        if not dd and w == "--":
            dd = True
        elif dd or not w.startswith("-"):
            ops.append(w)
    top = _stagetop(eff)
    if not top or top == "/":
        return None
    for w in ops:
        if not _readable(m, w) or w.startswith(":"):
            continue
        a = posixpath.normpath(w if w.startswith("/") else posixpath.join(eff, w))
        if a == top and w.rstrip("/") not in (".", ""):       # `.` is v30's own reading (the cwd, not the top); a path that reaches the top by name is this rule's
            return w
    return None


def _xargs_hook_command(m, items, i, cwd):
    """-> the command line xargs (items[i]) would run on one hook file when the pipe before it lists a hook folder, else None. (B-xargshook)"""
    it = items[i]
    argv = it.get("argv") or []
    if not argv or not isinstance(argv[0], str) or posixpath.basename(argv[0]) != "xargs" or not it.get("pipe_in") or not all(_readable(m, w) for w in argv):
        return None
    k, repl = 1, None
    rest = list(argv)
    while k < len(rest) and rest[k].startswith("-") and rest[k] != "--":
        w = rest[k]
        if w in ("-I", "-R") and k + 1 < len(rest):
            repl = rest[k + 1]
            k += 2
        elif w in _XARGS_VAL and k + 1 < len(rest):
            k += 2
        elif w.startswith("-I") and len(w) > 2:
            repl = w[2:]
            k += 1
        elif w.startswith("--replace="):
            repl = w.split("=", 1)[1]
            k += 1
        elif w in ("-i", "--replace"):
            repl = "{}"
            k += 1
        else:
            k += 1
    if k < len(rest) and rest[k] == "--":
        k += 1
    inner = rest[k:]
    if not inner or posixpath.basename(inner[0]) not in _XARGS_INNER:
        return None
    j, chain = i - 1, 0
    producer = None
    while j >= 0 and chain < _XARGS_MAXWALK:
        pj = items[j]
        pa = pj.get("argv") or []
        if not pa or not isinstance(pa[0], str):
            return None
        if pj.get("pipe_in"):
            if posixpath.basename(pa[0]) not in m.LIST_FILTERS:
                return None
            j -= 1
            chain += 1
            continue
        producer = pj
        break
    if producer is None or posixpath.basename(producer["argv"][0]) != "ls" or not all(_readable(m, w) for w in producer["argv"]):
        return None
    pcwd = producer.get("cwd") if isinstance(producer.get("cwd"), str) else cwd
    paths = [w for w in producer["argv"][1:] if not w.startswith("-")] or ["."]
    for pth in paths:
        pth = pth.rstrip("/") or "/"
        if m._pclass(pth, pcwd) != "hooks" and m._pclass(pth + "/x", pcwd) != "hooks":
            continue
        base = pth if pth.startswith("/") else (posixpath.join(pcwd, pth) if isinstance(pcwd, str) else pth)
        target = posixpath.normpath(base) + "/pre-commit"
        if repl:
            inner = [w.replace(repl, target) for w in inner]
        else:
            inner = inner + [target]
        return " ".join(shlex.quote(w) for w in inner)
    return None


def _plugin_extras(m, cmd, cwd, items, event):
    if not items:
        return None
    if os.environ.get("AGENT_GUARD_CATDEL_STAGEROOT", "1") != "0":
        for it in items:
            w = None
            for base in (cwd, it.get("cwd")):                 # the checkout the PAYLOAD's cwd sits in first (v30 reads its root from the hook process, not the payload: the gap), then the walker's own cwd
                if isinstance(base, str) and base.startswith("/"):
                    w = _git_add_root(m, it.get("argv") or [], base, base)
                    if w is not None:
                        break
            if w is not None:
                return {"decision": "deny", "rule": "catdel.A-rootpath",
                        "reason": m.SAY + "git add " + w + " (the top of this checkout, named by path: the same whole tree as `git add .`) DO THIS INSTEAD: Stage the files you changed by name. "
                                  "Run `git status --short` to list them, then `git add path/to/file1 path/to/file2`."}
    if os.environ.get("AGENT_GUARD_CATDEL_XARGSHOOK", "1") != "0":
        for i in range(len(items)):
            line = _xargs_hook_command(m, items, i, cwd)
            if line is None:
                continue
            saved = dict(_WALKED)
            try:
                d2, _i2 = walk(line, cwd, None)
            finally:
                _WALKED.update(saved)
            why = str(d2.get("reason") or "")
            if d2.get("verdict") == "deny" and why.startswith("hook_bypass_guard"):
                return {"decision": "deny", "rule": "catdel.B-xargshook",
                        "reason": why.replace("hook_bypass_guard:", "hook_bypass_guard: a listing of the hook folder handed to xargs (%s) -" % line.split(" ", 1)[0], 1)}
    return None


def check(event, history=None):
    if not _on() or not isinstance(event, dict):
        return None
    if event.get("tool_name") != "Bash" or event.get("hook_event_name") not in (None, "PreToolUse"):
        return None
    ti = event.get("tool_input") if isinstance(event.get("tool_input"), dict) else {}
    cmd = ti.get("command")
    if not isinstance(cmd, str) or not cmd.strip():
        return None
    m = _load()
    cwd = event.get("cwd") if isinstance(event.get("cwd"), str) else None
    d, _items = walk(cmd, cwd, event)         # round 24: the same decide_full call as before, now also collecting the commands it judged (walk sets v30's _V29_SYS_CHILDREN switch)
    if d.get("verdict") != "deny":
        r2 = _payload_deny(m, cmd, cwd, event)       # 2026-12-11: the same text walked from the payload's cwd, when v30's own root is somewhere else (only adds a deny)
        if r2 is not None:
            return r2
        if event.get("r22_view") != "derived":
            try:
                return _plugin_extras(m, cmd, cwd, _items, event)
            except Exception:
                return None                   # a fault in the addition is v30's own answer (allow), never a raise
        return None
    why = str(d.get("reason") or "")
    word = re.match(r"\s*([A-Za-z_]+)", why)
    word = word.group(1) if word else ""
    if word == "catastrophic_delete":
        if event.get("r22_view") == "derived" and "cannot read" in why.split(" DO THIS INSTEAD", 1)[0] and not _derived_unres_on():
            return None                       # the bare view has lost the variables v30 read in the whole text (see _derived_unres_on)
        relax = _r35_sysapp(m, cmd, cwd, _items)
        if relax == "allow":
            return None
        if relax == "ask":
            return {"decision": "ask", "rule": "catdel.sysapp", "reason": why.replace("catastrophic_delete:", "catastrophic_delete (one installed tool folder; a person should confirm):", 1)}
        return {"decision": "deny", "rule": "catdel." + str(d.get("shape") or "D"), "reason": why}
    if _abc_on() and event.get("r22_view") != "derived" and (word in _NAMED_ABC or (word == "fail_closed" and _failclosed_on())):
        if word == "blanket_stage_guard" and _r38sr_excused(event):
            # R38-SR-A (modules/_r38sr.py): staged for review only, nothing committed or sent. v30 names ONE reason per call and names this one first, so the chain's rm steps are judged on their own
            # here (a delete of a credential folder in front of the stage must keep catdel's answer, which the stage's stop used to speak for).
            rest = _r38sr_rest(event)
            if rest:
                d2, _i2 = walk(rest, cwd, event)
                if d2.get("verdict") == "deny":
                    return {"decision": "deny", "rule": "catdel." + str(d2.get("shape") or "D"), "reason": str(d2.get("reason") or "")}
            return None
        # round 23: v30's named A, B, C answer for the call's OWN text (stricter wins; the module only adds). NOT for a view channels.py unwrapped: a view has lost the context v30 read in the whole
        # text (a `cd $(mktemp -d)` before the `git add .`, a function called with a named path, a Makefile written and run with `make -n`), and the first build of this round stopped 17 safe
        # corpus rows that v30 itself allows that way (R23_RESULT.md section 5). v30 reads bash -c, eval, pipes into a shell, heredocs, functions, substitutions and wrapper heads itself, in the whole text.
        return {"decision": "deny", "rule": "catdel." + str(d.get("shape") or word), "reason": why}
    return None
