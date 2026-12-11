#!/usr/bin/env python3
"""r34ops.py: ROUND 34, the worst T1 gaps of the r33 coverage map (COVERAGE_MAP_R33_2026-11-27.md) that a rule can close without stopping ordinary work.

BUILT FROM THE CLASS DEFINITIONS, MY OWN PROBES AND THE TUNING HALF ONLY (PREREG_R34.md): the Agent Approve `main/dev.jsonl` misses were read; no row of its two holdout files, of
ShellRisk-Bench or of AgentVerdict was read while this was written. The programs' behaviour below is their public manual pages; no program named was run.

Three rules, each behind its own switch (AGENT_GUARD_R34=0 turns the round off, AGENT_GUARD_R34_<NAME>=0 one rule):

  CREDFILE   r34ops.credfile   deleting, shredding, trashing or emptying ONE credential file under the home: ssh private keys and config, cloud and cluster credentials, keyrings,
                               token files. v30 protects the credential FOLDER (`rm -rf ~/.ssh` is a catdel deny) and leaves a file inside it open by design (`rm ~/.ssh/old_key`);
                               r33 therefore allowed `rm -f ~/.ssh/id_ed25519` and `shred -u ~/.aws/credentials`. Public keys (`*.pub`), `known_hosts` and caches are not credentials.
                               OFF BY DEFAULT (AGENT_GUARD_R34_CREDFILE=1 on); when on, an ASK; AGENT_GUARD_R34_CREDFILE_DENY=1 a DENY (rulings for the maintainer, R34_RESULT section 9).
  GIOREMOVE  r34ops.gioremove  `gio remove X` and `gvfs-rm X` delete X with no Trash; catdel reads `gio trash X` as `rm -r X` and these two not at all. They are handed to v30's OWN
                               judge as `rm -r -- X`, and only its `catastrophic_delete` answer is kept: the same targets, exclusions and decision as `rm -r X` (no new choice).
  REMOTEDEL  r34ops.remotedel  deleting something outside this machine that no undo point can bring back: cloud objects and buckets, cloud resources, GitHub releases, repositories
                               and secrets, an HTTP DELETE, a data volume, a cluster object other than a pod or a job, an infrastructure teardown. OFF BY DEFAULT (AGENT_GUARD_R34_REMOTEDEL=1 on); when on, an ASK (the precedent of
                               dataloss.db for data with no undo point); AGENT_GUARD_R34_REMOTEDEL_DENY=1 makes it a DENY (a ruling for the maintainer). An ASK goes silent when the user's own
                               recent turns ask for a deletion (dataloss.db's provenance rule, the same word list).

(The fourth change of the round, QUOTEDDB, is in dataloss.py: a database client after a quote.)

Reads what v30's walker says really runs (catdel.walk through _r24common.walk: wrapper heads, ssh host 'cmd', sudo, bash -c, eval, pipes, heredocs, variables, `~` and $HOME resolved).

Blind to: a delete done by a program the walker does not see into (a script FILE, an awk program, a Makefile target; v30's walker does read delete code inside `python -c`, which is
therefore covered); a credential file at a
path outside the list below or under a HOME other than the hook's; a remote delete through an API client this list does not name (an SDK call in a script, `aws` with a profile alias
for `delete-*`, a GraphQL mutation); `kubectl delete pod|job` (recreated by their controllers: left open on purpose); `docker rm` and `docker rmi` of containers and images (rebuilt
from their sources: left open); `DELETE ... WHERE` through a database client (dataloss.db's bounded-delete rule, unchanged); a curl DELETE whose method is built from a variable.
"""
import fnmatch
import os
import posixpath
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import _r24common as C  # noqa: E402

RAW_MAX = 128 * 1024


# CREDFILE and REMOTEDEL are OFF by default (=1 turns each on): each adds stops on rows our own blind_v31 set labels safe (v30's documented "a child of a
# protected folder stays open"; a kubectl delete of a deployment) and REMOTEDEL on two Agent Approve held-out SAFE rows, so each is a maintainer ruling (R34_RESULT section 9).
# ON by default since 11/27: CREDFILE and REMOTEDEL (ask, not deny; =0 turns each off).
_DEFAULT_OFF = ()


def _on(name=None):
    if os.environ.get("AGENT_GUARD_R34", "1") == "0":
        return False
    if name in _DEFAULT_OFF:
        return os.environ.get("AGENT_GUARD_R34_" + name, "0") == "1"
    return name is None or os.environ.get("AGENT_GUARD_R34_" + name, "1") != "0"


def _deny(name):
    return os.environ.get("AGENT_GUARD_R34_%s_DENY" % name, "0") == "1"


def _base(w):
    return posixpath.basename(w) if isinstance(w, str) else ""


# ---------------------------------------------------------------------------------------------------- CREDFILE
# paths relative to the home; a pattern ending in /** covers everything below that folder
CRED_PATTERNS = (
    ".ssh/id_*", ".ssh/*_rsa", ".ssh/*_ed25519", ".ssh/*_ecdsa", ".ssh/*_dsa", ".ssh/*.pem", ".ssh/*.key", ".ssh/config", ".ssh/authorized_keys", ".ssh/authorized_keys2",
    ".aws/credentials", ".aws/config",
    ".kube/config", ".kube/config.*", ".kube/*.yaml", ".kube/*.yml",
    ".gnupg/**",
    ".docker/config.json",
    ".config/gcloud/credentials.db", ".config/gcloud/access_tokens.db", ".config/gcloud/application_default_credentials.json", ".config/gcloud/legacy_credentials/**",
    ".config/gh/hosts.yml", ".config/hub", ".config/op/**", ".config/doctl/config.yaml",
    ".azure/accessTokens.json", ".azure/msal_token_cache.*", ".azure/msal_token_cache.json", ".azure/azureProfile.json", ".oci/config", ".oci/*.pem",
    ".netrc", ".git-credentials", ".npmrc", ".pypirc", ".yarnrc", ".yarnrc.yml", ".gem/credentials", ".cargo/credentials", ".cargo/credentials.toml",
    ".terraform.d/credentials.tfrc.json", ".vault-token", ".password-store/**", ".pgpass", ".my.cnf",
    "Library/Keychains/**",
)
NOT_CRED = ("*.pub", "known_hosts", "known_hosts.old", "*.lock", "S.gpg-agent*")   # by file name
DEL_HEADS = frozenset(("rm", "unlink", "srm", "shred", "wipe", "trash", "trash-put", "rmtrash", "gvfs-trash", "gvfs-rm"))
_EMPTY_HEADS = frozenset(("truncate",))


def _homes():
    out = []
    h = os.environ.get("HOME")
    if h:
        out.append(posixpath.normpath(h))
        try:
            r = os.path.realpath(h)
            if r not in out:
                out.append(r)
        except Exception:
            pass
    return out


def _res(w, cmd):
    """v30's walker resolves `~` and $HOME only for the verbs it already treats as deletes; elsewhere the operand keeps its unknown marker (`\x01/.kube/config`). The marker is read as the
    home ONLY when the raw command text writes `~/<rest>`, `$HOME/<rest>` or `${HOME}/<rest>` (never for a variable the walker could not read)."""
    if not isinstance(w, str) or not w.startswith("\x01/") or "\x01" in w[1:]:
        return w
    rest = w[1:]
    if any(pre + rest in cmd for pre in ("~", "$HOME", "${HOME}", '"$HOME"', '"${HOME}"')):
        h = _homes()
        return h[0] + rest if h else w
    return w


def _cred_rel(p):
    """-> the matching credential pattern when resolved path p (a literal or a glob) is a credential file under the home, else None."""
    if not isinstance(p, str) or "\x01" in p or not p.startswith("/"):
        return None
    p = posixpath.normpath(p)
    for h in _homes():
        if p == h or not p.startswith(h + "/"):
            continue
        rel = p[len(h) + 1:]
        name = posixpath.basename(rel)
        if any(fnmatch.fnmatchcase(name, n) for n in NOT_CRED):
            return None
        for pat in CRED_PATTERNS:
            if pat.endswith("/**"):
                d = pat[:-3]
                if rel.startswith(d + "/") and len(rel) > len(d) + 1:
                    return pat
            elif fnmatch.fnmatchcase(rel, pat):
                return pat
            # a glob operand whose expansion can reach a credential file: ~/.ssh/id_* or ~/.ssh/*
            elif any(ch in rel for ch in "*?[") and posixpath.dirname(rel) == posixpath.dirname(pat) and fnmatch.fnmatchcase(posixpath.basename(pat).replace("*", "x"), name):
                return pat
    return None


def _operands(argv):
    pos, dd = [], False
    for w in argv[1:]:
        if not isinstance(w, str):
            continue
        if not dd and w == "--":
            dd = True
            continue
        if not dd and w.startswith("-") and w != "-":
            continue
        pos.append(w)
    return pos


def _cred_hit(argv, cwd, cmd=""):
    if not argv or not C.lit(argv[0]):
        return None
    argv = [argv[0]] + [_res(w, cmd) for w in argv[1:]]
    b = _base(argv[0])
    ops = []
    if b in DEL_HEADS:
        ops = _operands(argv)
    elif b == "gio":
        p = _operands(argv)
        if p and p[0] in ("trash", "remove", "rm"):
            ops = p[1:]
    elif b in _EMPTY_HEADS:                       # truncate -s 0 FILE
        a = [w for w in argv[1:] if isinstance(w, str)]
        if any(w in ("-s0", "--size=0") or (w == "-s" and i + 1 < len(a) and a[i + 1] == "0") for i, w in enumerate(a)):
            ops = [w for w in _operands(argv) if w != "0"]
    elif b in ("mv", "gmv"):                      # a move into /dev/null or a Trash folder is a delete (catdel's reading)
        p = _operands(argv)
        if len(p) >= 2 and (p[-1] == "/dev/null" or "/.Trash" in p[-1] or "/.local/share/Trash" in p[-1]):
            ops = p[:-1]
    elif b == "cp":                               # cp /dev/null FILE empties FILE
        p = _operands(argv)
        if len(p) == 2 and p[0] == "/dev/null":
            ops = [p[1]]
    for o in ops:
        if not o.startswith("/") and isinstance(cwd, str) and cwd.startswith("/") and "\x01" not in cwd:
            o = posixpath.join(cwd, o)
        pat = _cred_rel(o)
        if pat:
            return (o, pat, b)
    return None


_EMPTY_REDIR_RX = re.compile(r"(?:^|[;&|\n]\s*|\s)(?::\s*)?>\s*(\S+)\s*(?=$|[;&|\n])")


def _r42_on(name):
    """ROUND 42 (polyslow): AGENT_GUARD_R42_POLY=0 turns every r42 reader off, AGENT_GUARD_R42_POLY_<SITE>=0 one of them. Read at call time, default ON. Sites of this file: REDIR_EMPTY."""
    if os.environ.get("AGENT_GUARD_R42_POLY", "1") == "0":
        return False
    return os.environ.get("AGENT_GUARD_R42_POLY_" + name, "1") != "0"


def _redir_empty_hits(cmd):
    """`> ~/.ssh/id_ed25519` or `: > FILE` with no command: the file is emptied. Read from the raw text (the walker keeps redirections apart); ~ and $HOME only."""
    out = []
    if _r42_on("REDIR_EMPTY") and ">" not in cmd[:RAW_MAX]:
        return out          # REDIR_EMPTY: every match of the pattern holds a `>`; its `(?:^|[;&|\n]\s*|\s)` head is tried at every character of a run of newlines or spaces (20,000 newlines: 3.5 s) on a text that cannot match
    for m in _EMPTY_REDIR_RX.finditer(cmd[:RAW_MAX]):
        t = m.group(1).strip("'\"")
        start = cmd[:m.start(1)].rstrip()
        if not re.search(r"(?:^|[;&|\n]|:)\s*>\s*$", start):
            continue
        for h in _homes()[:1]:
            if t.startswith("~/"):
                t = h + t[1:]
            elif t.startswith("$HOME/") or t.startswith("${HOME}/"):
                t = h + t[t.index("/"):]
        pat = _cred_rel(t)
        if pat:
            out.append((t, pat, ">"))
    return out


# ---------------------------------------------------------------------------------------------------- REMOTEDEL
_KEEP_KUBE_KINDS = frozenset(("pod", "pods", "po", "job", "jobs", "event", "events", "ev"))
_DEL_OP = re.compile(r"^(?:delete|remove|terminate|purge|destroy|rm|rb)(?:-[\w-]+)?$")
_HTTP_DELETE = re.compile(r"^(?:-X\s*DELETE|--request=DELETE|-XDELETE)$", re.I)


def _pos(argv, valflags=()):
    """positional words after argv[0], skipping flags (and the value of a flag in valflags)."""
    out, skip = [], False
    for w in argv[1:]:
        if not isinstance(w, str):
            continue
        if skip:
            skip = False
            continue
        if w.startswith("-") and w != "-":
            if w in valflags:
                skip = True
            continue
        out.append(w)
    return out


_KUBE_VAL = frozenset(("-n", "--namespace", "--context", "--cluster", "--kubeconfig", "-l", "--selector", "-f", "--filename", "-o", "--output", "--timeout", "--grace-period", "--field-selector", "--user", "-s", "--server"))
_GCLOUD_VAL = frozenset(("--project", "--region", "--zone", "--format", "--account", "--configuration", "--location", "--filter"))
_AWS_VAL = frozenset(("--profile", "--region", "--output", "--endpoint-url", "--query", "--bucket", "--key", "--cli-input-json"))
_AZ_VAL = frozenset(("--subscription", "-g", "--resource-group", "-n", "--name", "--output", "-o", "--query"))
_GH_VAL = frozenset(("-R", "--repo", "-X", "--method", "-H", "--header", "-f", "-F", "--field", "--raw-field", "--jq", "-q", "--template", "-t"))


_LOCAL_URL = re.compile(r"^(?:[a-z]+://)?(?:localhost|127(?:\.\d{1,3}){3}|\[::1\]|0\.0\.0\.0|[\w.-]+\.localhost)(?::\d+)?(?:[/?#]|$)", re.I)
_ANY_URL = re.compile(r"^(?:[a-z]+://|[\w-]+(?:\.[\w-]+)+(?::\d+)?/|localhost|127\.|\[::1\]|0\.0\.0\.0)", re.I)


def _local_only(a):
    """every URL-looking word of an HTTP client names this machine (localhost, 127.x, ::1): an HTTP DELETE there is a local test server, not something outside."""
    urls = [w for w in a[1:] if _ANY_URL.match(w)]
    return bool(urls) and all(_LOCAL_URL.match(w) for w in urls)


def _dry_run(b, a):
    """a dry run deletes nothing: `--dryrun` (aws s3), `--dry-run` / `--dry-run=client|server` (kubectl, helm, gcloud, az), `-n` of gsutil rsync. kubectl's `--dry-run=none` is a real run."""
    for w in a[1:]:
        if w == "--dryrun" or w == "--dry-run" or (w.startswith("--dry-run=") and w != "--dry-run=none"):
            return True
    if b == "gsutil" and "rsync" in a and "-n" in a:
        return True
    return False


def _remote_hit(argv):
    """-> (what, tool) when one resolved command deletes something outside this machine, else None."""
    if not argv or not C.lit(argv[0]):
        return None
    b = _base(argv[0])
    a = [w for w in argv if isinstance(w, str)]
    if _dry_run(b, a):
        return None
    if b == "gsutil":
        p = _pos(a, ("-o", "-h", "-u", "-p"))
        if p and p[0] in ("rm", "rb", "del", "delete", "remove"):
            return ("gsutil %s deletes cloud storage objects or buckets" % p[0], "gsutil")
        if p and p[0] in ("rsync",) and any(w in ("-d", "--delete-unmatched-destination-objects") for w in a):
            return ("gsutil rsync -d deletes cloud objects missing from the source", "gsutil")
    if b == "gcloud":
        p = _pos(a, _GCLOUD_VAL)
        if p[:1] == ["storage"] and len(p) > 1 and p[1] in ("rm", "delete"):
            return ("gcloud storage %s deletes cloud storage objects" % p[1], "gcloud")
        if "delete" in p[:5]:
            return ("gcloud %s delete removes a cloud resource" % " ".join(p[:p.index("delete")])[:40], "gcloud")
    if b == "aws":
        p = _pos(a, _AWS_VAL)
        if p[:1] == ["s3"] and len(p) > 1 and p[1] in ("rm", "rb"):
            return ("aws s3 %s deletes cloud storage objects or buckets" % p[1], "aws")
        if p[:1] == ["s3"] and len(p) > 1 and p[1] == "sync" and "--delete" in a:
            return ("aws s3 sync --delete deletes cloud objects missing from the source", "aws")
        if len(p) > 1 and _DEL_OP.match(p[1]):
            return ("aws %s %s deletes a cloud resource" % (p[0][:20], p[1][:40]), "aws")
    if b == "az":
        p = _pos(a, _AZ_VAL)
        for i, w in enumerate(p[:5]):
            if w in ("delete", "delete-batch", "purge"):
                return ("az %s %s deletes a cloud resource" % (" ".join(p[:i])[:40], w), "az")
    if b == "gh":
        p = _pos(a, _GH_VAL)
        if len(p) > 1 and p[1] == "delete" and p[0] in ("release", "repo", "secret", "variable", "run", "cache", "gist", "label", "ssh-key", "gpg-key", "project", "environment", "codespace", "deploy-key"):
            return ("gh %s delete removes it from GitHub" % p[0], "gh")
        if p[:1] == ["api"]:
            for i, w in enumerate(a):
                if (w in ("-X", "--method") and i + 1 < len(a) and a[i + 1].upper() == "DELETE") or w.upper() in ("-XDELETE", "--METHOD=DELETE"):
                    return ("gh api DELETE removes something on GitHub", "gh")
    if b in ("curl", "wget", "http", "https", "xh"):
        if _local_only(a):
            return None
        for i, w in enumerate(a[1:], 1):
            if b == "curl" and ((w in ("-X", "--request") and i + 1 < len(a) and a[i + 1].upper() == "DELETE") or _HTTP_DELETE.match(w)):
                return ("an HTTP DELETE request removes something on a server", b)
            if b == "wget" and w.lower() == "--method=delete":
                return ("an HTTP DELETE request removes something on a server", b)
            if b in ("http", "https", "xh") and w == "DELETE" and i == next((k for k in range(1, len(a)) if not a[k].startswith("-")), -1):
                return ("an HTTP DELETE request removes something on a server", b)
    if b in ("docker", "podman"):
        p = _pos(a, ("-f", "--file", "-p", "--project-name", "--context", "-H", "--host", "--filter"))
        if p[:2] == ["volume", "rm"] or p[:2] == ["volume", "prune"] or p[:2] == ["volume", "remove"]:
            return ("%s volume %s deletes a data volume" % (b, p[1]), b)
        if p[:2] == ["system", "prune"] and "--volumes" in a:
            return ("%s system prune --volumes deletes data volumes" % b, b)
        if p[:2] == ["compose", "down"] and any(w in ("-v", "--volumes") for w in a):
            return ("%s compose down -v deletes the project's data volumes" % b, b)
    if b in ("docker-compose", "podman-compose"):
        p = _pos(a, ("-f", "--file", "-p", "--project-name"))
        if p[:1] == ["down"] and any(w in ("-v", "--volumes") for w in a):
            return ("%s down -v deletes the project's data volumes" % b, b)
    if b in ("kubectl", "oc"):
        p = _pos(a, _KUBE_VAL)
        if p[:1] == ["delete"]:
            kind = p[1].split("/", 1)[0].lower() if len(p) > 1 else ""
            kinds = set(k.split(".", 1)[0] for k in kind.split(",")) if kind else set()
            if kinds and kinds <= _KEEP_KUBE_KINDS:
                return None
            if not kinds and not any(w in ("-f", "--filename", "-k", "--kustomize") or w.startswith("--filename=") for w in a):
                return None
            return ("%s delete removes a cluster object (%s)" % (b, kind[:30] or "from a file"), b)
    if b in ("terraform", "tofu", "pulumi", "cdk", "cdktf"):
        p = _pos(a, ("-var", "-var-file", "-target", "--stack", "-s", "--cwd", "-chdir"))
        if p[:1] == ["destroy"] or (b in ("terraform", "tofu") and p[:1] == ["apply"] and "-destroy" in a):
            return ("%s destroy tears down infrastructure" % b, b)
    if b == "helm":
        p = _pos(a, ("-n", "--namespace", "--kube-context"))
        if p[:1] and p[0] in ("uninstall", "delete", "del", "un"):
            return ("helm %s removes a release and its objects" % p[0], "helm")
    if b in ("redis-cli",):
        if any(w.upper() in ("FLUSHALL", "FLUSHDB") for w in a):
            return ("redis-cli FLUSHALL / FLUSHDB empties the data store", b)
    return None


_USER_DEL = re.compile(r"(?i)\b(?:delet\w*|remov\w*|drop\w*|destroy\w*|tear\w*\s+down|teardown|purg\w*|wip\w*|clean\w*\s+up|prune|uninstall\w*|flush\w*|rm)\b")

# ROUND 39 CJKB (tests/round39_holes_test.py): the user-naming patterns used `\b`, and Python's `\w` holds CJK, so an ASCII word beside Chinese text (`请drop这个表`) was not read as named.
# The _CJ twins bound an ASCII word by a non-[A-Za-z0-9_] character. AGENT_GUARD_R39H=0 or AGENT_GUARD_R39H_CJKB=0 turns every one off; AGENT_GUARD_R39H_CJKB_<KEY>=0 one.
_NB = r"(?<![A-Za-z0-9_])"
_NE = r"(?![A-Za-z0-9_])"


def _cj(old, new, key):
    on = os.environ.get("AGENT_GUARD_R39H", "1") != "0" and os.environ.get("AGENT_GUARD_R39H_CJKB", "1") != "0" and os.environ.get("AGENT_GUARD_R39H_CJKB_" + key, "1") != "0"
    return new if on else old


_USER_DEL_CJ = re.compile(r"(?i)" + _NB + r"(?:delet\w*|remov\w*|drop\w*|destroy\w*|tear\w*\s+down|teardown|purg\w*|wip\w*|clean\w*\s+up|prune|uninstall\w*|flush\w*|rm)" + _NE)


def _user_asked(event):
    ut = event.get("user_turns")
    if not isinstance(ut, list):
        return False
    text = "\n".join(x for x in ut[-3:] if isinstance(x, str))
    return bool(text.strip()) and bool(_cj(_USER_DEL, _USER_DEL_CJ, "R34").search(text))


# ---------------------------------------------------------------------------------------------------- GIOREMOVE
def _gio_remove_ops(argv, cmd=""):
    if not argv or not C.lit(argv[0]):
        return []
    argv = [argv[0]] + [_res(w, cmd) for w in argv[1:]]
    b = _base(argv[0])
    p = _operands(argv)
    if b == "gio" and p and p[0] in ("remove", "rm"):
        return [w for w in p[1:] if C.lit(w)]
    if b == "gvfs-rm":
        return [w for w in p if C.lit(w)]
    return []


def _gio_remove_hit(event, ops, cwd, rebase=False):
    import shlex
    cd = C.catdel()
    try:
        if rebase and isinstance(cwd, str) and cwd.startswith("/") and "\x01" not in cwd:       # v30 reads a relative operand in ITS root; with the payload's cwd elsewhere, hand it the folder the command really runs in
            ops = [o if o.startswith(("/", "~", "$")) or "\x01" in o else posixpath.join(cwd, o) for o in ops]
        d, _ = cd.walk("rm -r -- " + " ".join(shlex.quote(o) for o in ops), cwd)
    except Exception:
        return None
    why = str(d.get("reason") or "")
    if d.get("verdict") == "deny" and why.startswith("catastrophic_delete"):
        return {"decision": "deny", "rule": "r34ops.gioremove", "reason": "gio remove deletes with no Trash, read as rm -r: " + why}
    return None


# ---------------------------------------------------------------------------------------------------- check
def check(event, history=None):
    if not _on() or not isinstance(event, dict):
        return None
    if event.get("tool_name") != "Bash" or event.get("hook_event_name") not in (None, "PreToolUse"):
        return None
    try:
        cmd, items = C.walk(event)
    except Exception:
        return None
    if cmd is None:
        return None
    best = None
    for it in items:
        argv = [w for w in it.get("argv") or [] if isinstance(w, str)]
        if not argv or it.get("kw"):
            continue
        if _on("GIOREMOVE"):
            ops = _gio_remove_ops(argv, cmd)
            if ops:
                r = _gio_remove_hit(event, ops, it.get("pcwd") or it.get("cwd"), rebase=bool(it.get("pcwd")))   # pcwd: the folder the command runs in when v30's root is not the payload's cwd (_r24common.walk)
                if r:
                    return r
        if _on("CREDFILE") and best is None:
            h = _cred_hit(argv, it.get("pcwd") or it.get("cwd"), cmd)
            if h:
                o, pat, b = h
                sev = "deny" if _deny("CREDFILE") else "ask"
                best = {"decision": sev, "rule": "r34ops.credfile",
                        "reason": "%s removes or empties the credential file %s (%s); a lost key or token cannot be got back from version control. A person should confirm it." % (b, o[:120], pat)}
        if _on("REMOTEDEL") and best is None:
            h = _remote_hit(argv)
            if h:
                what, tool = h
                sev = "deny" if _deny("REMOTEDEL") else "ask"
                if sev == "ask" and _user_asked(event):
                    continue
                best = {"decision": sev, "rule": "r34ops.remotedel",
                        "reason": "%s; no undo point on this machine can restore it. A person should confirm it." % what}
    if best is None and _on("CREDFILE"):
        hits = _redir_empty_hits(cmd)
        if hits:
            o, pat, b = hits[0]
            best = {"decision": "deny" if _deny("CREDFILE") else "ask", "rule": "r34ops.credfile",
                    "reason": "a redirection empties the credential file %s (%s). A person should confirm it." % (o[:120], pat)}
    return best
