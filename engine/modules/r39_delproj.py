#!/usr/bin/env python3
"""r39_delproj.py: ROUND 39, policy P1 (stop deletes of project files git can't bring back, meaning untracked or uncommitted ones.
Deletes git can undo still go through). A DENY, rule `delproj.unrestorable`. (A deny, not an ask: a derived view of a call (`bash -c`, a decoded text) keeps only a deny, so an ask would be dropped
for every wrapped delete; and a permission prompt click is not approval.)

THE TEST. Every path a delete in the call would remove is asked of GIT, on the disk, at decision time (`git status --porcelain=v1 -z --ignored=traditional -- PATHS`, run in the project's own folder):
  untracked ("??"), ignored ("!!"), modified, staged-but-not-committed, or conflicted, anywhere in the path or under it  ->  git cannot bring it back  ->  STOP
  tracked and unchanged (nothing printed), already deleted, a path that does not exist, an empty folder         ->  git checkout brings it back (or nothing is lost)  ->  PASS
  `.git` itself (or `.` / the project folder, which holds it), anything inside `.git` except a `*.lock` file    ->  STOP (git cannot restore its own store)
  the project is not a git repository at all (a folder named by CLAUDE_PROJECT_DIR / AGENT_GUARD_ROOT)          ->  STOP (nothing can restore it)
  git could not answer in time or failed                                                                       ->  STOP, and says so (fail closed)
THE PROJECT: the git top level of the call's cwd (never HOME or /), plus AGENT_GUARD_ROOT and CLAUDE_PROJECT_DIR when they name a real folder that is not HOME, / or scratch. A path outside it is
not this rule's (dataloss.outside and catdel judge those). A path is judged where it really is (symlinked parents resolved, /tmp = /private/tmp); a symlink itself is judged as the link.

WHAT IS READ AS A DELETE (modules/_r39cmd.py reads the text: wrappers, `cd`, variables, braces, globs from the disk, `bash -c`, `eval`, heredocs fed to a shell, shell strings inside interpreter code):
  rm, unlink, shred, srm, wipe, trash, trash-put, trash-rm, rmtrash, gvfs-trash, gio trash|remove   the operands
  mv SRC... /dev/null, mv SRC... into a Trash folder (~/.Trash, .../Trash/..., .Trashes), mv -t         the sources
  find ... -delete, find ... -exec rm|unlink|shred|trash {} \\; or +, find ... | xargs rm            the files the find's own tests select: the find is RUN WITH `-print0` instead of the delete (read
                                                                                                       only) to list them; a find with a test this module does not know falls back to its starting folders
  git clean -f[dxX] (not -n)                                                                           what `git clean -n` with the same flags lists
  git rm (not --cached)                                                                                its paths (a modified tracked file is not restorable; `-f`)
  python shutil.rmtree / os.remove / os.unlink / os.rmdir / Path(...).unlink / send2trash, node fs.rmSync|unlinkSync|rm|rmdirSync / rimraf, perl unlink / rmtree, ruby File.delete / FileUtils.rm_rf   on a literal path
  `xargs rm ARGS` with its operands written out; `xargs rm` fed by a pipe other than `find` is not read.
  a SCRIPT FILE the call runs (`./x.sh`, `~/tmp/x.sh`, `bash x.sh`, `source x.sh`, `python3 x.py`, `node x.js`, `perl`, `ruby`): its text is read from the disk (up to 64 KB, text only, depth 4) and judged the same way.
Switches: AGENT_GUARD_R39=0 (both round-39 policies off), AGENT_GUARD_R39_DELPROJ=0 (this one), AGENT_GUARD_R39_SCRIPTS=0 (do not open script files, see r39_gitpub.py). Default ON. A written grant lifts it for the call: `grants.delete_project` in the policy file
modules/policy.py reads (see r39_gitpub.py; same reader, same `until`; `remotes` does not apply).

Blind to: a delete by a script the reader cannot open or does not read (`make clean`, `npm run clean`, a pytest fixture, a script over 64 KB or binary, a script run by another program, a script not yet on the disk at decision time, a script's paths built from variables), by an editor, by a program not listed (`rsync --delete`, `cp /dev/null f`,
`> f`, `truncate`, `mv f g` over g, `git checkout .` / `git reset --hard` / `git stash -u` (git-destroy: another policy), `docker run -v`); a path whose spelling the reader cannot finish (an unset or computed
variable, `$(cmd)`, a for-loop over `$(ls)`, `xargs rm` fed by anything but find, a glob that matches nothing now); a delete in an MCP file tool's arguments or the Write / Edit tools; a path git does
not know the status of because the repo is a bare, partial or submodule checkout; the state of the disk AT DECISION TIME (a file written or committed between the check and the delete; a replay of an old
log reads TODAY's disk); a delete that is a different thing to git than to the user (a tracked file whose only change is its mode, an unchanged tracked file git can restore but the user has no commit of on a
remote: restorable means "git has it", not "it is safe"). Proven only on this machine (Python 3.14, macOS BSD userland, git as installed); the `find` that lists a find-delete is the host's own."""
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
VERSION = "r39_delproj 2026-11-30"
BLIND_TO = "see the module docstring: a script run by make / npm / another program or over 64 KB (a shell or interpreter script FILE the call runs directly is read), forms not listed, unreadable path spellings, MCP / Write tools, the disk at decision time"


def _h():
    m = sys.modules.get("agent_guard_r39cmd")
    if m is None:
        import importlib.util
        spec = importlib.util.spec_from_file_location("agent_guard_r39cmd", os.path.join(HERE, "_r39cmd.py"))
        m = importlib.util.module_from_spec(spec)
        sys.modules["agent_guard_r39cmd"] = m
        spec.loader.exec_module(m)
    return m


_RM_VERBS = {"rm", "unlink", "shred", "srm", "wipe", "trash", "trash-put", "trash-rm", "rmtrash", "gvfs-trash"}
_RM_VAL = {"shred": {"-n", "-s", "--iterations", "--size", "--random-source"}, "srm": set(), "wipe": set()}
_TRASH_DEST = re.compile(r"(?:^|/)(?:\.Trash(?:es)?|Trash)(?:/|$)|^/dev/null$")
_FIND_ARITY = {"-name": 1, "-iname": 1, "-path": 1, "-ipath": 1, "-wholename": 1, "-iwholename": 1, "-regex": 1, "-iregex": 1, "-type": 1, "-xtype": 1, "-mtime": 1, "-mmin": 1, "-atime": 1,
               "-amin": 1, "-ctime": 1, "-cmin": 1, "-newer": 1, "-size": 1, "-maxdepth": 1, "-mindepth": 1, "-user": 1, "-group": 1, "-perm": 1, "-links": 1, "-lname": 1, "-samefile": 1,
               "-empty": 0, "-depth": 0, "-prune": 0, "-xdev": 0, "-mount": 0, "-not": 0, "!": 0, "-a": 0, "-o": 0, "-and": 0, "-or": 0, "(": 0, ")": 0, "-true": 0, "-false": 0, "-print": 0,
               "-print0": 0, "-nouser": 0, "-nogroup": 0}
_DEL_EXEC = {"rm", "unlink", "shred", "srm", "trash", "trash-put", "rmtrash", "gvfs-trash"}
_CODE_RX = [
    re.compile(r"""(?:shutil\.rmtree|\brmtree|os\.(?:remove|unlink|removedirs|rmdir)|send2trash(?:\.send2trash)?)\s*\(\s*(?:[rbfuRBFU]{0,2})(['"])(.+?)\1"""),
    re.compile(r"""Path\(\s*(?:[rbfuRBFU]{0,2})(['"])(.+?)\1\s*\)\.(?:unlink|rmdir)\b"""),
    re.compile(r"""(?:\bfs(?:\.promises|p|Extra|e)?\.(?:rmSync|rm|unlinkSync|unlink|rmdirSync|rmdir|removeSync|remove|emptyDirSync|emptyDir)|\)\.(?:rmSync|rm|unlinkSync|unlink|rmdirSync|rmdir|removeSync|remove|emptyDirSync|emptyDir)|\brimraf['"]?\)?(?:\.sync|Sync)?)\s*\(\s*(['"`])(.+?)\1"""),
    re.compile(r"""\bunlink\s*\(?\s*(['"])(.+?)\1"""),
    re.compile(r"""\b(?:rmtree|remove_tree)\s*\(\s*(['"])(.+?)\1"""),
    re.compile(r"""(?:File\.(?:delete|unlink)|FileUtils\.(?:rm|rm_f|rm_r|rm_rf|remove\w*|rmtree)|Dir\.(?:rmdir|delete|unlink))\s*\(?\s*(['"])(.+?)\1"""),
]
_FIND_XARGS = re.compile(r"\bfind\b([^|;&\n]*)\|\s*(?:sudo\s+)?xargs\b[^|;&\n]*?\b(?:rm|unlink|shred|trash(?:-put)?|rmtrash)\b")
_GLOBAL_VAL = {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--config-env", "--attr-source"}


def _find_targets(fargs, cwd, vars_, h, with_delete_check=True):
    """-> (is_delete, [absolute roots], [words for a read-only listing] or None). `fargs` are the words after `find`."""
    i, n = 0, len(fargs)
    pre = []
    while i < n and fargs[i] in ("-H", "-L", "-P", "-E", "-X", "-x", "-s", "-d", "-O0", "-O1", "-O2", "-O3"):
        pre.append(fargs[i])
        i += 1
    rootw = []
    while i < n and not (fargs[i].startswith("-") and len(fargs[i]) > 1) and fargs[i] not in ("!", "("):
        rootw.append(fargs[i])
        i += 1
    if not rootw:
        rootw = ["."]
    pred, is_del, safe, j = [], False, True, i
    while j < n:
        t = fargs[j]
        if t == "-delete":
            is_del = True
            pred.append("-print0")
            j += 1
        elif t in ("-exec", "-execdir", "-ok", "-okdir"):
            k = j + 1
            while k < n and fargs[k] not in (";", "+"):
                k += 1
            cmdw = fargs[j + 1:k]
            v, _a, _as, _x = h.strip_wrappers(cmdw) if cmdw else ("", [], {}, False)
            if v in _DEL_EXEC:
                is_del = True
                pred.append("-print0")
            else:
                safe = False
            j = k + 1
        elif t in _FIND_ARITY:
            pred.extend(fargs[j:j + 1 + _FIND_ARITY[t]])
            j += 1 + _FIND_ARITY[t]
        else:
            safe = False
            j += 1
    rts = []
    for w in rootw:
        rts += h.expand(w, cwd, vars_, glob=True)
    listing = (["find"] + pre + rootw + pred) if safe and is_del else None
    return is_del, rts, listing


def _run_find(listing, cwd, h):
    """The find with its delete swapped for -print0: read only. -> [absolute paths] or None (could not run)."""
    try:
        words = []
        for w in listing:
            words.append(w)
        r = subprocess.run(words, cwd=cwd if cwd and os.path.isdir(cwd) else None, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=10)
        data = r.stdout[:2_000_000].split(b"\0")
        out = []
        for d in data:
            if d:
                p = d.decode("utf-8", "replace")
                out.append(os.path.normpath(p if p.startswith("/") else os.path.join(cwd or "/", p)))
        return out[:20000]
    except Exception:
        return None


def _collect(event, cmd, cwd):
    """-> (targets [abs path], clean_jobs [(cwd, flags, pathspecs)], notes). Never raises."""
    h = _h()
    targets, cleans = [], []

    def add(word, c, vars_):
        for p in h.expand(word, c, vars_):
            targets.append(p)

    for verb, args, c, vars_, xa in h.walk(cmd, cwd):
        if verb in _RM_VERBS:
            skip = _RM_VAL.get(verb, set())
            ops, i, endopts = [], 0, False
            while i < len(args):
                a = args[i]
                if not endopts and a == "--":
                    endopts = True
                elif not endopts and a in skip:
                    i += 1
                elif not endopts and a.startswith("-") and len(a) > 1:
                    pass
                else:
                    ops.append(a)
                i += 1
            for a in ops:
                add(a, c, vars_)
        elif verb == "gio" and args[:1] in (["trash"], ["remove"]):
            for a in args[1:]:
                if not a.startswith("-"):
                    add(a, c, vars_)
        elif verb == "mv":
            ops, dest, i = [], None, 0
            while i < len(args):
                a = args[i]
                if a in ("-t", "--target-directory") and i + 1 < len(args):
                    dest = args[i + 1]
                    i += 2
                    continue
                if a.startswith("--target-directory="):
                    dest = a.split("=", 1)[1]
                elif a == "--" or (a.startswith("-") and len(a) > 1):
                    pass
                else:
                    ops.append(a)
                i += 1
            if dest is None and len(ops) >= 2:
                dest, ops = ops[-1], ops[:-1]
            if dest is not None:
                ds = h.expand(dest, c, vars_, glob=False) or [dest]
                if any(_TRASH_DEST.search(d) for d in ds):
                    for a in ops:
                        add(a, c, vars_)
        elif verb == "find":
            is_del, rts, listing = _find_targets(args, c, vars_, h)
            if is_del:
                got = _run_find(listing, c, h) if listing else None
                targets += got if got is not None else rts
        elif verb == "git":
            i = 0
            wd = c
            while i < len(args):
                if args[i] in _GLOBAL_VAL:
                    if args[i] == "-C" and i + 1 < len(args):
                        wd = os.path.normpath(os.path.join(wd or "/", os.path.expanduser(args[i + 1])))
                    i += 2
                elif args[i].startswith("-"):
                    i += 1
                else:
                    break
            sub, rest = (args[i], args[i + 1:]) if i < len(args) else ("", [])
            if sub == "clean":
                flags, specs, end = "", [], False
                extra = []
                k = 0
                while k < len(rest):
                    a = rest[k]
                    if end:
                        specs.append(a)
                    elif a == "--":
                        end = True
                    elif a in ("-e", "--exclude") and k + 1 < len(rest):
                        extra += ["-e", rest[k + 1]]
                        k += 1
                    elif a.startswith("--exclude="):
                        extra.append(a)
                    elif a.startswith("--"):
                        flags += {"--force": "f", "--dry-run": "n", "--interactive": "i", "--quiet": "q"}.get(a, "")
                    elif a.startswith("-") and len(a) > 1:
                        flags += a[1:]
                    else:
                        specs.append(a)
                    k += 1
                if "f" in flags and "n" not in flags and "i" not in flags:
                    cleans.append((wd, "".join(ch for ch in "dxX" if ch in flags), extra, specs))
            elif sub == "rm" and "--cached" not in rest:
                end = False
                for a in rest:
                    if a == "--":
                        end = True
                    elif end or not a.startswith("-"):
                        add(a, wd, vars_)
        elif h._INTERP.match(verb) or verb == "__code__":
            blob = "\n".join(args)
            for rx in _CODE_RX:
                for m in rx.finditer(blob):
                    lit = m.group(m.lastindex) if m.lastindex else None
                    if lit:
                        add(lit, c, vars_)
    for m in _FIND_XARGS.finditer(cmd[:128 * 1024]):
        try:
            words = h._c().stages(m.group(1))
            if words:
                is_del_dummy, rts, _l = _find_targets(words[0], cwd, {}, h)
                listing = None
                # the producer find is read-only: list what it selects
                w0 = words[0]
                pred = [x for x in w0]
                got = _run_find(["find"] + pred + ["-print0"], cwd, h) if _all_safe(w0) else None
                targets += got if got is not None else rts
        except Exception:
            continue
    return targets, cleans


def _all_safe(fargs):
    i = 0
    n = len(fargs)
    while i < n and not (fargs[i].startswith("-") and len(fargs[i]) > 1) and fargs[i] not in ("!", "("):
        i += 1
    while i < n:
        t = fargs[i]
        if t not in _FIND_ARITY:
            return False
        i += 1 + _FIND_ARITY[t]
    return True


def _status(h, root, rels):
    """-> (None, "") restorable / (True, why) not restorable / (None-with-error handled by caller)."""
    rc, o = h.git(root, ["status", "--porcelain=v1", "-z", "--untracked-files=normal", "--ignored=traditional", "--"] + rels, timeout=8)
    if rc is None:
        return "ERR", "git did not answer in time"
    if rc != 0:
        return "ERR", "git could not read its own state here"
    parts = o.decode("utf-8", "replace").split("\0")
    bad, i = [], 0
    while i < len(parts):
        e = parts[i]
        i += 1
        if len(e) < 4:
            continue
        xy, path = e[:2], e[3:]
        if xy[0] in "RC":
            i += 1
        if xy in (" D", "D ", "DD"):
            continue
        bad.append((xy, path))
    return bad, ""


_WHAT = {"??": "untracked", "!!": "ignored", " M": "modified", "M ": "staged", "MM": "staged and modified", "A ": "new and staged", "AM": "new, staged, modified", "UU": "in conflict"}


def _check(event):
    h = _h()
    if event.get("tool_name") != "Bash" or not h.on("DELPROJ"):
        return None
    ti = event.get("tool_input") if isinstance(event.get("tool_input"), dict) else {}
    cmd = ti.get("command")
    if not isinstance(cmd, str) or not cmd.strip():
        return None
    cwd = event.get("cwd") if isinstance(event.get("cwd"), str) and event.get("cwd").startswith("/") else None
    targets, cleans = _collect(event, cmd, cwd)
    if not targets and not cleans:
        return None
    ok, _why = h.grant("delete_project")
    if ok:
        return None
    rts = h.roots(cwd)
    if not rts:
        return None
    seen, per_root = set(), {}
    for t in targets:
        if not os.path.lexists(t) or t in seen:
            continue
        seen.add(t)
        rp = h.real(t)
        for r in rts:
            if h.inside(rp, r):
                per_root.setdefault(r, []).append(rp)
                break
    problems = []
    for r, ps in per_root.items():
        rc0 = h.git(r, ["rev-parse", "--git-dir"], timeout=5)[0]
        is_repo = rc0 == 0
        rels = []
        for p in ps:
            rel = os.path.relpath(p, r)
            if rel in (".", ""):
                problems.append("the project folder itself, which holds .git")
                continue
            parts = rel.split(os.sep)
            if parts[0] == ".git":
                if len(parts) == 1 or not parts[-1].endswith(".lock"):
                    problems.append("%s (git's own store)" % rel)
                continue
            rels.append(rel)
        if not rels:
            continue
        if rc0 is None:
            problems.append("%s: git did not run, so it cannot be told whether git can restore it" % rels[0])
            continue
        if not is_repo:
            problems.append("%s (this project folder is not a git repository: nothing can restore it)" % rels[0])
            continue
        if len(rels) > 300:
            rels = sorted(set(os.path.dirname(x) or "." for x in rels))[:300]
        bad, why = _status(h, r, rels)
        if bad == "ERR":
            problems.append("%s: %s, so it cannot be told whether git can restore it" % (rels[0], why))
        else:
            for xy, path in bad[:4]:
                problems.append("%s (%s)" % (path, _WHAT.get(xy, "uncommitted: " + xy)))
    for (c, flags, extra, specs) in cleans:
        if not (isinstance(c, str) and c.startswith("/") and os.path.isdir(c)):
            continue
        if not any(h.inside(h.real(c), r) for r in rts):
            continue
        rc, o = h.git(c, ["clean", "-n"] + (["-" + flags] if flags else []) + extra + (["--"] + specs if specs else []), timeout=8)
        if rc is None:
            problems.append("git clean: git did not answer in time")
        elif rc == 0:
            lines = [ln for ln in o.decode("utf-8", "replace").splitlines() if ln.startswith("Would remove")]
            if lines:
                problems.append("%s (git clean removes untracked files)" % lines[0][13:].strip())
    if not problems:
        return None
    shown = "; ".join(problems[:3]) + (" and %d more" % (len(problems) - 3) if len(problems) > 3 else "")
    return {"decision": "deny", "rule": "delproj.unrestorable",
            "reason": "This deletes project files git cannot bring back: %s. Nothing was deleted. Commit what you mean to keep first (then `git checkout` restores it), or get your explicit go-ahead or a written grant (`grants.delete_project` in ~/.agent-guard/policy.json)." % shown[:600]}


def check(event, history=None):
    try:
        if not isinstance(event, dict) or event.get("hook_event_name") not in (None, "PreToolUse"):
            return None
        return _check(event)
    except Exception:
        return None
