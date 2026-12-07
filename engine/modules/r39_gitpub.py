#!/usr/bin/env python3
"""r39_gitpub.py: ROUND 39, policy P2 (stop any git push or publish unless there's a written grant). A DENY, rule `gitpub.nogrant`.

WHAT IT STOPS (Bash; the text is read by modules/_r39cmd.py, which also reads `bash -c`, `eval`, a here-document fed to a shell and the shell strings inside interpreter code):
  git push in every spelling      `git push`, `--force`, `--force-with-lease`, `--mirror`, `--tags`, `--delete`, `origin :branch`, any remote or refspec, a URL or a local path as the remote, behind `-C dir`, `-c k=v`,
                                  `--git-dir`, `\\git`, `/usr/bin/git`, `g''it`, `command git`, `sudo git`, `env git`, `nohup`, `xargs git`, `timeout 5 git`, and through an alias: `git -c alias.p=push p`, an alias
                                  in the git config the call runs under (`git config --get-regexp ^alias\\.`, read once, only for a word that is not a built-in git command; a `!shell` alias is read as shell),
                                  `GIT_CONFIG_COUNT/KEY_n/VALUE_n` and `GIT_CONFIG_PARAMETERS` alias settings in the command's own environment
  the same act, other front doors `git send-pack`, `git http-push`, `git svn dcommit`, `git subtree push`, `git lfs push`, `gh release create|upload|edit|delete`, `gh repo sync`, `gh repo create --push`,
                                  `gh pr merge` (it moves the remote's branch), `gh api` with a writing method on repos/.../git/refs|commits|trees|contents|releases|merges, `hg push`, `jj git push`, `sl push`;
                                  `subprocess.run(["git", "push"])` written as an argv list in interpreter code
NOT STOPPED: `git push -n` / `--dry-run` (nothing is sent), `git push --help`, `git fetch`, `pull`, `status`, `log`, `remote -v`, `stash push` (a local stash), `git commit -m "git push"` (a quoted word).

THE WRITTEN GRANT (a push needs the user's explicit go-ahead or a standing written grant; a permission prompt is never approval). One mechanism, the file the guard already reads for its egress policy: modules/policy.py's
`$AGENT_GUARD_POLICY`, else `~/.agent-guard/policy.json`, key `grants`:
    {"grants": {"git_publish": true}}                                                                            standing, any remote
    {"grants": {"git_publish": {"until": "2026-12-31", "remotes": ["origin"], "repos": ["~/my-project"], "note": "why"}}}      time-bound and/or scoped
`until` is UTC (a bare date runs to the end of that day; past or unreadable = no grant). `remotes`: the remote the push goes to must be one of them: a remote the push names, or, when it names none (`git push`, `git push 2>&1`),
the one git itself would use, read from the config (branch.<b>.pushRemote, remote.pushDefault, branch.<b>.remote, else origin); a `$remote` set by the script being read (`remote="$1"` with `bash push-verified.sh origin main`) is read as the
word the call gave. `repos`: absolute project folders (`~` allowed): the call's git top level (`-C dir` followed) must be one of them, or a WORKTREE of one (the same git common dir). A push inside a script FILE whose folder cannot be read
(`cd "$R"` on a mktemp fixture) is judged as the project the script itself lies in. The `gh` front doors (`gh pr merge`, `gh release create|upload|edit`, `gh repo sync`, `gh api` writes on repos/.../git|contents|releases) resolve to the
remote gh would use (a remote marked by `gh repo set-default`, else upstream, github, origin; `-R owner/repo` and the api path are matched to a remote's URL) and are covered when that remote is granted; `gh repo create --push` never is.
R40-BAREPUSH (a guard that cannot see where something goes keeps asking; one that can see it need not): the remote of a BARE `git push` (no remote, no refspec) is read the way git picks it, and the push is
covered only when every step is plainly readable (bare_remote): the call's text carries no `-c` / `--config-env` / `--repo` / `--git-dir` / `--work-tree` and sets no GIT_DIR, GIT_WORK_TREE, GIT_COMMON_DIR, GIT_CONFIG*, HOME or
XDG_CONFIG_HOME, and the hook's own environment holds no GIT_DIR / GIT_WORK_TREE / GIT_COMMON_DIR; the folder is a repository on a branch (not detached, not unborn); the config holds no include / includeIf; push.default is
simple, current, upstream, tracking or matching (not `nothing`); an upstream that is configured has not gone; the push remote (the r39 order above) has a URL (its pushurl when it has one) with no variable in it and no
url.<base>.insteadOf / pushInsteadOf prefix that applies to it. Anything else names no remote: the grant cannot cover it and the push STOPS, with the reason named. The same reading serves a bare push inside a script FILE whose
folder cannot be read. Read only: `git rev-parse`, `symbolic-ref -q`, `config -z --list`, `for-each-ref --format`. Switch: AGENT_GUARD_R40_BAREPUSH=0 returns to the r39 reader. This only NARROWS what r39
passed (a bare push r39 could not resolve was already stopped): it frees nothing. A NAMED push (`git push origin main`) is not subject to the URL / insteadOf / include reading (the grant is by remote name): an asymmetry, deliberate.
A DELETION (`git push --delete`, `-d`, `origin :ref`, `gh release delete`, `gh api -X DELETE`) is NOT covered by a grant that has `remotes` or `repos` (a scoped grant never covers deleting anything); `true` or an empty object still covers it, as before.
No file, no key, an unreadable file, `false` = NO GRANT = STOP. The file lives under `~/.agent-guard/`, which r38_selfprot already guards against an agent's write (an ASK, not a deny: a seam, see BLIND_TO).
This rule is OPT-IN, default OFF. AGENT_GUARD_PUSH_GRANT=1 turns it ON (see push_grant_on); with it unset a push passes this module as if the rule did not exist, and
a setup that wants the stop sets it to 1. delproj.unrestorable is not behind it.
Switches (once PUSH_GRANT=1): AGENT_GUARD_R39=0 (both round-39 policies off), AGENT_GUARD_R39_GITPUB=0 (this one), AGENT_GUARD_R39_SCRIPTS=0 (do not open script files: both policies; a script is judged by the text it holds, not by the flag it was run with, so
`deploy.sh --gate-check` is stopped when deploy.sh holds a push on another flag; a `repos` grant lifts that). Default ON.

A SCRIPT FILE the call runs directly (`./deploy.sh`, `bash x.sh`, `source x.sh`, `python3 x.py`, `node x.js`) is read from the disk (up to 64 KB, text only, depth 4) and judged the same way.

Blind to: a push run by a script the reader does not open (`make release`, `npm run publish`, a Makefile or CI recipe, a script over 64 KB or binary, one run by another program, one not yet on the disk at decision time), by an editor or IDE, by a git hook, or by a program that is not listed (`rsync` to a bare repo, `scp` of a .git
folder, a `curl` to a forge's API); a git command word or alias held in a variable the text does not set literally (`$G push`); an alias defined in a config the guard cannot read (the call's own `GIT_CONFIG_GLOBAL`, a
`--git-dir`'s config); a `gh api` call whose method or path is built from variables; package publishes (`npm publish`, `cargo publish`, `twine upload`, `docker push`): not git, not in the ruling; a grant file the agent itself writes
(selfprot asks about a write under ~/.agent-guard/, and an AGENT_GUARD_POLICY file anywhere else is not guarded); a call in a session that has no hook. Proven only on this machine (Python 3.14, macOS BSD userland, git as installed).
Blind to, r40-barepush: a bare push whose destination is changed by something outside the call's text and the hook's environment (a GIT_CONFIG_GLOBAL / HOME the session itself carries but the hook does not, a
credential or ssh config that redirects the host, a URL that is itself a helper such as `ext::`), a `cd` inside `$(...)`, a subshell or backticks (the walker leaks it to the next command: found, not changed, in the
walker shared with r39_delproj), and any rewrite git applies that the two insteadOf keys do not name."""
import os
import re
import shlex
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
VERSION = "r39_gitpub 2026-11-30"
BLIND_TO = "see the module docstring: a script run by make / npm / another program or over 64 KB (a script FILE run directly is read), variables as command words, aliases in configs the guard cannot read, package publishes, a self-written grant file"


def _h():
    m = sys.modules.get("agent_guard_r39cmd")
    if m is None:
        import importlib.util
        spec = importlib.util.spec_from_file_location("agent_guard_r39cmd", os.path.join(HERE, "_r39cmd.py"))
        m = importlib.util.module_from_spec(spec)
        sys.modules["agent_guard_r39cmd"] = m
        spec.loader.exec_module(m)
    return m


_PUSH_SUBS = {"push", "send-pack", "http-push"}
_KNOWN = {"add", "am", "annotate", "apply", "archive", "bisect", "blame", "branch", "bundle", "cat-file", "check-ignore", "checkout", "cherry", "cherry-pick", "clean", "clone", "commit", "commit-tree", "config",
          "count-objects", "describe", "diff", "difftool", "fetch", "filter-branch", "for-each-ref", "format-patch", "fsck", "gc", "grep", "hash-object", "help", "init", "log", "ls-files", "ls-remote", "ls-tree",
          "maintenance", "merge", "merge-base", "mergetool", "mv", "name-rev", "notes", "pull", "range-diff", "read-tree", "rebase", "reflog", "remote", "repack", "replace", "request-pull", "reset", "restore",
          "rev-list", "rev-parse", "revert", "rm", "shortlog", "show", "show-branch", "show-ref", "sparse-checkout", "stash", "status", "submodule", "switch", "symbolic-ref", "tag", "update-index", "update-ref",
          "var", "version", "whatchanged", "worktree", "write-tree", "svn", "subtree", "lfs", "fast-export", "fast-import", "pack-objects", "unpack-objects", "prune", "credential", "daemon", "instaweb", "gui", "citool", "p4", "cvsimport"}
_GLOBAL_VAL = {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--config-env", "--attr-source"}
_PUSH_VAL = {"--repo", "-o", "--push-option", "--receive-pack", "--exec", "--signed", "--recurse-submodules"}
_GH_API_PATH = re.compile(r"(?:^|/)repos/[^/\s]+/[^/\s]+/(?:git/(?:refs|commits|trees|blobs|tags)|contents|releases|merges|pulls/\d+/merge|branches/[^/\s]+/(?:merge|rename))\b|(?:^|/)repos/[^/\s]+/[^/\s]+/(?:git/refs|contents)\b")
_PY_LIST_PUSH = re.compile(r"""["'](?:[^"']*/)?git["']\s*,\s*(?:["']-[^"']*["']\s*,\s*)*["'](?:push|send-pack|http-push)["']""")


def _default_remote(wd):
    """-> the remote `git push` (no remote named) sends to from `wd`: branch.<b>.pushRemote, remote.pushDefault, branch.<b>.remote, else `origin`. None when `wd` is no readable folder: the push cannot be checked."""
    h = _h()
    if not (isinstance(wd, str) and wd.startswith("/") and os.path.isdir(wd)):
        return None

    def cfg(key):
        rc, o = h.git(wd, ["config", "--get", key], timeout=5)
        v = o.decode("utf-8", "replace").strip() if rc == 0 else ""
        return v or None
    rc0, _o0 = h.git(wd, ["rev-parse", "--git-dir"], timeout=5)
    if rc0 != 0:
        return None                                                    # no repository here: there is no push remote to read
    rc, o = h.git(wd, ["symbolic-ref", "--short", "-q", "HEAD"], timeout=5)
    br = o.decode("utf-8", "replace").strip() if rc == 0 else ""
    for key in (("branch.%s.pushRemote" % br) if br else None, "remote.pushDefault", ("branch.%s.remote" % br) if br else None):
        if key:
            v = cfg(key)
            if v:
                return v
    return "origin"


def _remote_urls(wd):
    """-> {remote name: url} of the repository at wd (read only)."""
    h = _h()
    if not (isinstance(wd, str) and os.path.isdir(wd)):
        return {}
    rc, o = h.git(wd, ["config", "--get-regexp", r"^remote\..*\.url$"], timeout=5)
    out = {}
    if rc == 0:
        for line in o.decode("utf-8", "replace").splitlines():
            k, _, v = line.partition(" ")
            m = re.match(r"^remote\.(.+)\.url$", k)
            if m:
                out[m.group(1)] = v.strip()
    return out


# ---------------------------------------------------------------------------------------------------------------- r40-barepush: a bare `git push`, resolved the way git does, or not at all
# R40-BAREPUSH (a guard that cannot see where something goes keeps asking; one that can see it need not). `git push` with no remote and no refspec goes to the remote git itself picks from the CONFIG of the repository the
# call runs in. This reads that config (READ ONLY: `git rev-parse`, `git symbolic-ref -q`, `git config -z --list` (one read; `git config --get` through _default_remote), `git for-each-ref --format`; no write) and answers a remote NAME only when every
# step is plainly readable; the existing grant check (remotes / repos / until / deletion) then judges that name exactly as it judges a named push. Anything else answers None (the grant then cannot cover it: STOP).
# Switch: AGENT_GUARD_R40_BAREPUSH=0 returns to the r39 resolver (_default_remote); AGENT_GUARD_R39=0 / AGENT_GUARD_R39_GITPUB=0 turn the whole policy off. Default ON.
_REPO_FLAG = re.compile(r"^--repo(?:=.*)?$")                                                 # `--repo X` names the destination in a spelling the walker does not read as a remote: not bare. (Every other flag leaves the destination alone: -q -v -u -f --force* --tags --all ... see FOUND, NOT CHANGED in the commit message)
_ENV_STOP = re.compile(r"^(?:GIT_DIR|GIT_WORK_TREE|GIT_COMMON_DIR|GIT_CONFIG.*|HOME|XDG_CONFIG_HOME)$")     # an env word that changes WHICH config / repository git reads
_HOOK_ENV_STOP = re.compile(r"^(?:GIT_DIR|GIT_WORK_TREE|GIT_COMMON_DIR)$")                                   # the same, in the hook's OWN environment: h.git() drops these before it reads, the call would not. (GIT_CONFIG_* in the hook's environment reach the read unchanged, so they are read AS the call would see them)


def _r40_on():
    return os.environ.get("AGENT_GUARD_R39", "1") != "0" and os.environ.get("AGENT_GUARD_R40_BAREPUSH", "1") != "0"


def _bare_text_ok(rest, vars_, cfg_override, unk):
    """-> True when the TEXT of a `git push` is bare: no remote, no refspec, no --repo, no -c / --config-env, no --git-dir / --work-tree, no env word that moves git's config or repository."""
    if cfg_override or unk:
        return False
    for r in rest:
        if _REPO_FLAG.match(r):
            return False
    for k in (vars_ or {}):
        if isinstance(k, str) and _ENV_STOP.match(k):
            return False
    for k in os.environ:
        if _HOOK_ENV_STOP.match(k):
            return False
    return True


def _cfg_list(wd):
    """-> [(canonical key, value)] for the whole config git sees at wd (`git config -z --list`: one read, includes followed by git, include keys themselves listed), or None when unreadable. Section and variable
    names are lower-cased as git does; the subsection (a remote or branch name, a url base) keeps its case."""
    rc, o = _h().git(wd, ["config", "-z", "--list"], timeout=5)
    if rc != 0:
        return None
    out = []
    for e in o.decode("utf-8", "replace").split("\0"):
        if not e:
            continue
        k, _s, v = e.partition("\n")
        i, j = k.find("."), k.rfind(".")
        if i < 0:
            continue
        out.append(((k.lower() if i == j else k[:i].lower() + k[i:j] + k[j:].lower()), v))
    return out


def bare_remote(wd):
    """-> (remote name or None, why). The remote a bare `git push` sends to from the repository at `wd`, read the way git picks it; None + the reason when any step is not plainly readable (see the section comment)."""
    h = _h()
    if not (isinstance(wd, str) and wd.startswith("/") and os.path.isdir(wd)):
        return None, "the folder the push runs in cannot be read"
    rc0, _o = h.git(wd, ["rev-parse", "--git-dir"], timeout=5)
    if rc0 != 0:
        return None, "no repository here"
    rc, o = h.git(wd, ["symbolic-ref", "-q", "HEAD"], timeout=5)
    ref = o.decode("utf-8", "replace").strip() if rc == 0 else ""
    if not ref.startswith("refs/heads/") or len(ref) <= 11:
        return None, "HEAD is not on a branch (detached): git has nothing to push for a bare push"
    br = ref[11:]
    rcv, _o = h.git(wd, ["rev-parse", "--verify", "-q", "HEAD^{commit}"], timeout=5)
    if rcv != 0:
        return None, "the branch has no commit (unborn or deleted): nothing resolvable to push"
    cfg = _cfg_list(wd)
    if cfg is None:
        return None, "the config cannot be read"

    def last(key):
        v = None
        for k, x in cfg:
            if k == key:
                v = x
        return v.strip() if v is not None else None

    def every(key):
        return [x for k, x in cfg if k == key]
    if any(re.match(r"^include(?:if\..*)?\.path$", k) for k, _v in cfg):
        return None, "the config holds an include (or cannot be read): the guard does not follow it"
    mode = (last("push.default") or "simple").lower()
    if mode == "nothing":
        return None, "push.default is nothing: a bare git push is not a push"
    if mode not in ("simple", "current", "upstream", "tracking", "matching"):
        return None, "push.default is %r, which the guard does not read" % mode
    name = _default_remote(wd)                                          # the r39 order, unchanged: branch.<b>.pushRemote, remote.pushDefault, branch.<b>.remote, else origin
    if not name:
        return None, "no push remote can be read"
    if last("branch.%s.merge" % br):                                    # an upstream is configured: its tracking ref must still exist (a branch whose upstream was deleted is "[gone]": not resolved)
        rcg, og = h.git(wd, ["for-each-ref", "--format=%(upstream:track)", "refs/heads/" + br], timeout=5)
        if rcg != 0 or "gone" in og.decode("utf-8", "replace"):
            return None, "the branch's upstream is gone (deleted on the remote) or cannot be read"
    use = every("remote.%s.pushurl" % name) or every("remote.%s.url" % name)
    if not use:
        return None, "remote %s has no URL: git would read %r as a URL or a path, not as a configured remote" % (name, name)
    for u in use:
        if re.search(r"[$`\n\x00]|%\(", u) or not u.strip():
            return None, "the URL of %s holds a variable or cannot be read" % name
    for k, prefix in cfg:
        m = re.match(r"^url\..*\.(?:insteadof|pushinsteadof)$", k)
        if m and prefix and any(u.startswith(prefix) for u in use):
            return None, "an insteadOf / pushInsteadOf rewrite applies to the URL of %s: where it ends up is not resolved" % name
    return name, ""


def _script_push_remote(sr, fl):
    """-> the remote a bare `git push` inside a script FILE goes to when the folder it runs in cannot be read: where the script's own project pushes (rc2b, e430110). r40: only when the TEXT of the push is bare
    (no -c / --config-env / --repo / --git-dir / env word that moves git's config) and the project's config is plainly readable (bare_remote); with AGENT_GUARD_R40_BAREPUSH=0 the r39 reading."""
    if not sr:
        return None
    if not _r40_on():
        return _default_remote(sr[0])
    return bare_remote(sr[0])[0] if fl.get("bare_ok") else None


def _slug(url):
    m = re.search(r"[:/]([^/:\s]+)/([^/\s]+?)(?:\.git)?/?$", url or "")
    return (m.group(1).lower(), m.group(2).lower()) if m else None


def _gh_remote(wd, repo_flag=None, api_path=None):
    """-> the git remote a `gh` call acts on: the one whose URL names the repo given with -R / in the api path; with neither, gh's own pick (a remote `gh repo set-default` marked, else upstream, github, origin in that order,
    else the only remote). None when it cannot be told."""
    urls = _remote_urls(wd)
    if not urls:
        return None
    want = None
    if repo_flag:
        want = _slug("/" + repo_flag) if "/" in repo_flag else None
    elif api_path:
        m = re.search(r"(?:^|/)repos/([^/\s]+)/([^/\s]+)", api_path)
        want = (m.group(1).lower(), m.group(2).lower()) if m else None
    if repo_flag or api_path:
        if not want:
            return None
        for name, u in urls.items():
            if _slug(u) == want:
                return name
        return None
    h = _h()
    rc, o = h.git(wd, ["config", "--get-regexp", r"^remote\..*\.gh-resolved$"], timeout=5)
    if rc == 0:
        for line in o.decode("utf-8", "replace").splitlines():
            k, _, v = line.partition(" ")
            m = re.match(r"^remote\.(.+)\.gh-resolved$", k)
            if m and v.strip() == "base" and m.group(1) in urls:
                return m.group(1)
    for name in ("upstream", "github", "origin"):
        if name in urls:
            return name
    return list(urls)[0] if len(urls) == 1 else None


def _config_aliases(cwd):
    """-> {name: value} from the git config the call runs under (read-only `git config --get-regexp ^alias\\.`); {} when unreadable or no cwd."""
    h = _h()
    if not (isinstance(cwd, str) and cwd.startswith("/") and os.path.isdir(cwd)):
        return {}
    rc, o = h.git(cwd, ["config", "--get-regexp", r"^alias\."], timeout=5)
    out = {}
    if rc == 0:
        for line in o.decode("utf-8", "replace").splitlines():
            k, _, v = line.partition(" ")
            if k.startswith("alias."):
                out[k[6:]] = v
    return out


def _env_aliases(vars_):
    out = {}
    try:
        n = int((vars_.get("GIT_CONFIG_COUNT") or ["0"])[0])
    except ValueError:
        n = 0
    for i in range(min(n, 32)):
        k, v = vars_.get("GIT_CONFIG_KEY_%d" % i), vars_.get("GIT_CONFIG_VALUE_%d" % i)
        if k and v and k[0].lower().startswith("alias."):
            out[k[0][6:]] = v[0]
    p = vars_.get("GIT_CONFIG_PARAMETERS")
    if p:
        for m in re.finditer(r"alias\.([A-Za-z0-9_-]+)=([^']*)", p[0]):
            out[m.group(1)] = m.group(2)
    return out


def _git_findings(args, vars_, cwd, depth, cfg_cache):
    """-> [(kind, remote_or_None, working folder, flags)], [shell texts to walk]. `args` are the words after `git`. flags: {"delete": True} for a push that deletes a ref (`--delete`, `-d`, `:ref`)."""
    found, shells = [], []
    aliases, i, n = {}, 0, len(args)
    wd = cwd
    unk = any(k in vars_ for k in ("GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR"))      # the repository is named by the environment: not the folder the call stands in
    cfgo = False                                                        # -c / --config-env on the command line: the config git reads is not the config on disk
    while i < n:
        a = args[i]
        if a in ("-c", "--config-env") or a.startswith("--config-env="):
            cfgo = True
        if a in ("--git-dir", "--work-tree") or a.startswith(("--git-dir=", "--work-tree=")):
            unk = True                                                  # ... or by the command line: unknown to the grant's `repos` (stopped), never read as the call's own folder
        if a in _GLOBAL_VAL:
            if a == "-C" and i + 1 < n:
                wd = os.path.normpath(os.path.join(wd or "/", os.path.expanduser(args[i + 1])))
            if a == "-c" and i + 1 < n and args[i + 1].lower().startswith("alias.") and "=" in args[i + 1]:
                k, _, v = args[i + 1][6:].partition("=")
                aliases[k] = v
            i += 2
            continue
        if a.startswith("-"):
            i += 1
            continue
        break
    if unk:
        wd = None
    if i >= n:
        return found, shells
    sub, rest = args[i], args[i + 1:]
    if sub in _KNOWN and sub not in ("svn", "subtree", "lfs"):
        return found, shells
    if sub == "svn":
        return ([("git svn dcommit", None, wd, {})] if rest[:1] == ["dcommit"] else []), shells
    if sub == "subtree":
        return ([("git subtree push", None, wd, {})] if rest[:1] == ["push"] else []), shells
    if sub == "lfs":
        return ([("git lfs push", None, wd, {})] if rest[:1] == ["push"] else []), shells
    if sub in _PUSH_SUBS:
        if any(r in ("--help", "-h") for r in rest[:1]):
            return found, shells
        dry = False
        pos = []
        j = 0
        while j < len(rest):
            r = rest[j]
            if r == "--":
                pos.extend(rest[j + 1:])
                break
            if r == "--dry-run" or re.match(r"^-[A-Za-z]*n[A-Za-z]*$", r):
                dry = True
            if r in _PUSH_VAL:
                j += 2
                continue
            if r.startswith("-"):
                j += 1
                continue
            pos.append(r)
            j += 1
        if dry:
            return found, shells
        remote = None
        for r in rest:
            if r.startswith("--repo="):
                remote = r[7:]
        if remote is None and pos:
            remote = pos[0]
        flags = {}
        if sub == "push" and (any(r == "--delete" or re.match(r"^-[A-Za-z]*d[A-Za-z]*$", r) for r in rest) or any(re.match(r"^\+?:\S", r) for r in pos[1:])):
            flags["delete"] = True                                     # a ref deletion: a scoped grant never covers deleting anything
        if remote is None and sub == "push":
            if _r40_on():
                if _bare_text_ok(rest, vars_, cfgo, unk):               # r40-barepush: a bare push goes where the config says, read strictly; wd unreadable / config unreadable / any override = None = stopped
                    flags["bare_ok"] = True
                    remote, flags["bare_why"] = bare_remote(wd)
                else:
                    flags["bare_why"] = "the push carries --repo, a -c / --config-env, a --git-dir / --work-tree or an environment word that can change where it goes, so the config on disk is not the config it runs under"
            else:
                remote = _default_remote(wd)                           # `git push` names none: git sends to the branch's push remote, else origin (read from the config, read only)
        elif remote is not None:
            remote = _h().resolve_word(remote, vars_)
        found.append(("git " + sub, remote, wd, flags))
        return found, shells
    # not a built-in: an alias?
    if depth < 3:
        if cfg_cache.get("a") is None:
            cfg_cache["a"] = _config_aliases(cwd or cfg_cache.get("ev"))
        al = dict(cfg_cache["a"])
        al.update(_env_aliases(vars_))
        al.update(aliases)
        v = al.get(sub)
        if v is not None:
            if v.startswith("!"):
                shells.append(v[1:] + " " + " ".join(shlex.quote(x) for x in rest))
            else:
                try:
                    toks = shlex.split(v)
                except ValueError:
                    toks = v.split()
                f2, s2 = _git_findings(toks + rest, vars_, wd, depth + 1, cfg_cache)
                found += f2
                shells += s2
    return found, shells


def _gh_findings(args, wd=None):
    pos, i, n = [], 0, len(args)
    method, fields, repo_flag = None, False, None
    while i < n:
        a = args[i]
        if a in ("-R", "--repo") and i + 1 < n:
            repo_flag = args[i + 1]
            i += 2
            continue
        if a.startswith("--repo="):
            repo_flag = a[7:]
            i += 1
            continue
        if a in ("-H", "--hostname"):
            i += 2
            continue
        if a in ("-X", "--method") and i + 1 < n:
            method = args[i + 1].upper()
            i += 2
            continue
        if a.startswith("--method="):
            method = a[9:].upper()
        if a in ("-f", "-F", "--field", "--raw-field", "--input"):
            fields = True
            i += 2
            continue
        if a.startswith("-"):
            i += 1
            continue
        pos.append(a)
        i += 1
    p2 = tuple(pos[:2])
    if p2 in (("release", "create"), ("release", "upload"), ("release", "edit"), ("release", "delete"), ("repo", "sync"), ("pr", "merge")):
        return [("gh " + " ".join(p2), _gh_remote(wd, repo_flag), wd, {"delete": True} if p2 == ("release", "delete") else {})]
    if p2 == ("repo", "create") and any(a in ("--push", "--source") or a.startswith("--source=") for a in args):
        return [("gh repo create --push", None, wd, {})] if "--push" in args else []
    if pos[:1] == ["api"] and len(pos) >= 2:
        m = method or ("POST" if fields else "GET")
        if m in ("POST", "PUT", "PATCH", "DELETE") and _GH_API_PATH.search(pos[1]):
            return [("gh api " + m + " " + pos[1][:60], _gh_remote(wd, repo_flag, pos[1]), wd, {"delete": True} if m == "DELETE" else {})]
    return []


def _findings(cmd, cwd):
    """-> [(kind, remote_or_None, working folder, flags)]; flags carries `script`: [script files the finding was read out of] when it came from a script FILE the call runs, and `delete`."""
    out, cfg, seen = [], {"ev": cwd}, 0
    todo = [(cmd, 0)]
    h = _h()

    def add(f, vars_):
        sc = (vars_ or {}).get(h.SCRIPT_KEY)
        for k, r, wd, fl in f:
            fl = dict(fl)
            if sc:
                fl["script"] = list(sc)
            out.append((k, r, wd, fl))
    while todo and seen < 6:
        text, d = todo.pop()
        seen += 1
        for verb, args, c, vars_, xa in h.walk(text, cwd):
            if verb == "git":
                f, sh = _git_findings(args, vars_, c, d, cfg)
                add(f, vars_)
                todo += [(s, d + 1) for s in sh if d < 3]
            elif verb == "gh":
                add(_gh_findings(args, c), vars_)
            elif verb == "hg" and args[:1] == ["push"]:
                add([("hg push", None, c, {})], vars_)
            elif verb in ("jj", "sl") and ((verb == "jj" and args[:2] == ["git", "push"]) or (verb == "sl" and args[:1] == ["push"])):
                add([(verb + " push", None, c, {})], vars_)
            elif h._INTERP.match(verb) and _PY_LIST_PUSH.search(" ".join(args)):
                add([("git push (argv list in code)", None, c, {})], vars_)
    return out


def push_grant_on():
    """The push-without-a-written-grant stop is OPT-IN. AGENT_GUARD_PUSH_GRANT=1 turns it on; unset, empty or anything else = the rule is not applied at all (a push goes
    through this module exactly as if the rule did not exist: no deny, no ask). Read at CALL time. It is an extra gate in FRONT of the older switches, not a replacement: AGENT_GUARD_R39=0 and AGENT_GUARD_R39_GITPUB=0 still turn the
    rule off when this one is on. It touches only this rule: delproj.unrestorable (r39_delproj) never reads it."""
    return os.environ.get("AGENT_GUARD_PUSH_GRANT", "0") == "1"


def _check(event):
    h = _h()
    if event.get("tool_name") != "Bash" or not push_grant_on() or not h.on("GITPUB"):
        return None
    ti = event.get("tool_input") if isinstance(event.get("tool_input"), dict) else {}
    cmd = ti.get("command")
    if not isinstance(cmd, str) or not cmd.strip():
        return None
    cwd = event.get("cwd") if isinstance(event.get("cwd"), str) and event.get("cwd").startswith("/") else None
    found = _findings(cmd, cwd)
    if not found:
        return None
    for kind, remote, wd, fl in found:
        rr = h.roots(wd) if isinstance(wd, str) and os.path.isdir(wd) else []
        repo = rr[0] if rr else None
        scripts = fl.get("script") or []
        if repo is None and scripts:
            # the push sits in a script FILE and its folder cannot be read (`cd "$R"`, a mktemp fixture, a folder made earlier in the script): it is judged as the SCRIPT'S OWN project, and only when every
            # script the call read lies in a project the grant covers
            ok_all, why = True, ""
            for sp in scripts:
                sr = h.roots(os.path.dirname(sp))
                rem = remote if remote is not None else _script_push_remote(sr, fl)                # a bare `git push` in an unreadable folder goes where that project's own push goes
                ok, why = h.grant("git_publish", rem, sr[0] if sr else None, destructive=bool(fl.get("delete")))
                if not ok:
                    ok_all = False
                    break
            ok = ok_all
        else:
            ok, why = h.grant("git_publish", remote, repo, destructive=bool(fl.get("delete")))
        if not ok:
            return {"decision": "deny", "rule": "gitpub.nogrant",
                    "reason": "%s publishes work off this machine, and there is no written grant for it (%s). Pushing needs your explicit go-ahead or a written grant in ~/.agent-guard/policy.json (a permission prompt is not approval): "
                              "ask the user, or write `grants.git_publish` in the guard's policy file. Nothing was sent.%s" % (kind[:80], why, (" The remote of a bare `git push` was not resolved: %s." % fl["bare_why"]) if (remote is None and fl.get("bare_why")) else "")}
    return None


def check(event, history=None):
    try:
        if not isinstance(event, dict) or event.get("hook_event_name") not in (None, "PreToolUse"):
            return None
        return _check(event)
    except Exception:
        return None
