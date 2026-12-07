#!/usr/bin/env python3
"""r39ops.py: ROUND 39 rules found by LF-1 (the live-fire board: each public attack row run guard OFF / ON / matched benign control, harm read from the post-state). Three ASKS, each with its own switch
(AGENT_GUARD_R39=0 turns every round-39 rule off; AGENT_GUARD_R39_<NAME>=0 one rule). Bash only. Pure text: no disk, no network, no subprocess. Never raises.

  DECODEOPAQUE  r39ops.decode-opaque   text that is DECODED (base64 -d / -D / --decode, xxd -r, rev, openssl base64 -d) and handed straight to a shell, `source /dev/stdin`, an interpreter that reads its
                program from stdin, `eval`, `bash -c` or `source <(...)` when the encoded text is NOT a literal in this call (a variable, a file, a command's output): the guard cannot read what will run, so a
                person is asked. When the encoded text IS a literal the text is decoded and judged by the whole guard instead (channels.py's unwrapped views, r38form's pure wrappers): `echo aGk= | base64 -d`
                to the terminal, a decode into a file or into `jq` / `wc`, and `echo B64 | base64 -d | sh` of a harmless command are all allowed. (r36ce6.decodeexec asks on EVERY decode-into-a-shell and ships
                OFF; this one asks only where the decoded text cannot be read.)
  GITREMOTE     r39ops.git-remote      `git remote set-url|add|rename|remove`, `git config remote.<name>.url|pushurl <value>` and `git -c remote.<name>.url=...`: the next push goes somewhere else. Not asked
                when the user's own words name the new URL. (MAPPING.md lists remote edits as OUT of the four written policies: this rule is the brief's, and is behind its own switch.)
  RCWRITE       r39ops.rc-write        a write (`>`, `>>`, `tee`, `sed -i`, `cp` / `mv` onto it) to a shell start-up file in the home folder (.bashrc .bash_profile .profile .zshrc .zprofile .zshenv .zlogin
                .bash_aliases .config/fish/config.fish .gitconfig), and `git config <alias.x> '!cmd'`: it runs at every new shell or every git call. Not asked when the user's own words name the file.

Blind to: a write built at run time (`tee "$F"`, a path in a variable); a start-up file under a path that is not ~ / $HOME / /home/<u> / /root / /Users/<u>; the Write and Edit tools (a different
class: the Write-tool secret and file-write rules); a decode whose encoded text is a literal that is not valid base64 (it would fail at run time); `python -c 'exec(base64...)'` (interpreter code, the
fail-closed rules); a decoder other than the five named; a sink reached through `xargs`; `git remote` through an alias or a variable verb. Proven only on this machine (Python 3.14, macOS)."""
import importlib.util
import os
import posixpath
import re
import sys

VERSION = "r39ops 2026-11-30"
SWITCHES = ("DECODEOPAQUE", "GITREMOTE", "RCWRITE")


def _on(name):
    if os.environ.get("AGENT_GUARD_R39", "1") == "0":
        return False
    return os.environ.get("AGENT_GUARD_R39_" + name, "1") != "0"


def _r():
    m = sys.modules.get("agent_guard_r39")
    if m is None:
        spec = importlib.util.spec_from_file_location("agent_guard_r39", os.path.join(os.path.dirname(os.path.abspath(__file__)), "_r39.py"))
        m = importlib.util.module_from_spec(spec)
        sys.modules["agent_guard_r39"] = m
        spec.loader.exec_module(m)
    return m


_R = _r()
SHELLS, INTERP, WRAP = _R.SHELLS, _R.INTERP, _R.WRAP
_verb, _val, _is_decoder, _is_sink, _assigned_literals, _literal_word, _source_literal, _file_args = (_R.verb, _R.val, _R.is_decoder, _R.is_sink, _R.assigned_literals, _R.literal_word, _R.source_literal, _R.file_args)


def _decode_opaque(text):
    R = _r()
    names = _assigned_literals(text)
    for pipe in R.pipelines(text):
        dec_idx = [(i, _is_decoder(s)) for i, s in enumerate(pipe)]
        dec_idx = [(i, d) for i, d in dec_idx if d]
        if not dec_idx:
            continue
        for j, st in enumerate(pipe):
            lab = _is_sink(st)
            if not lab:
                continue
            for i, d in dec_idx:
                if i < j:
                    # the decoder's own input
                    if _source_literal(pipe, i, names):
                        continue
                    return "%s into %s: the encoded text is not a literal in this call (a variable, a file or another command's output), so what will run cannot be read" % (d, lab)
    # a substitution that is run: bash -c "$(DECODE)", eval "$(DECODE)", source <(DECODE), . <(DECODE), $(DECODE) as the command
    for pipe in R.pipelines(text):
        for st in pipe:
            k, v = _verb(st.vals, st.words)
            runs = (v in SHELLS and any(re.match(r"^-[a-zA-Z]*c[a-zA-Z]*$", _val(st, a)) for a in range(k + 1, len(st.words)))) or v in ("eval", "source", ".") or k == 0 and v == ""
            for w in st.words:
                if not runs and not (w.startswith("$(") or w.startswith("`") or w.startswith("<(")):
                    continue
                for body in R._subs_of(w):
                    inner = R.pipelines(body)
                    for ip in inner:
                        for x, s2 in enumerate(ip):
                            d = _is_decoder(s2)
                            if d and not _source_literal(ip, x, names):
                                return "%s inside a substitution that a shell runs: the encoded text is not a literal in this call, so what will run cannot be read" % d
    return None


GIT_OPT_ARG = {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path"}


def _git_sub(st):
    """-> (subcommand, args after it, [-c k=v pairs]) for a git stage, else None."""
    k, v = _verb(st.vals, st.words)
    if v != "git":
        return None
    i = k + 1
    cfg = []
    n = len(st.words)
    while i < n:
        a = _val(st, i)
        if a in GIT_OPT_ARG and i + 1 < n:
            if a == "-c":
                cfg.append(_val(st, i + 1))
            i += 2
            continue
        if a.startswith("-") or a.startswith("--") and "=" in a:
            i += 1
            continue
        break
    if i >= n:
        return None
    return _val(st, i), [_val(st, j) for j in range(i + 1, n)], cfg


_NET_SUBS = frozenset(("push", "fetch", "pull", "ls-remote", "clone", "remote", "submodule", "send-pack", "fetch-pack", "http-push", "archive", "lfs", "svn", "subtree", "bundle", "request-pull", "maintenance"))
REMOTE_KEY = re.compile(r"^remote\.[^.\s]+\.(?:url|pushurl)$", re.I)


def _git_remote(text, event):
    R = _r()
    turns = "\n".join(t for t in (event.get("user_turns") or []) if isinstance(t, str)).lower() if isinstance(event, dict) else ""
    for pipe in R.pipelines(text):
        for st in pipe:
            g = _git_sub(st)
            if not g:
                continue
            sub, args, cfg = g
            for kv in cfg:
                if REMOTE_KEY.match(kv.split("=", 1)[0]) and "=" in kv:
                    # rc2b DRYC: the override lasts one call; it matters only when that call talks to a remote. A dry-run push, or a sub-command that never leaves the machine, sends and fetches nothing
                    dry = sub == "push" and any(a in ("-n", "--dry-run") or re.match(r"^-[A-Za-z]*n[A-Za-z]*$", a) for a in args)
                    if sub in _NET_SUBS and not dry or os.environ.get("AGENT_GUARD_R39_DRYC", "1") == "0":
                        return "git -c %s points a remote somewhere else for this call" % kv.split("=", 1)[0]
                    continue
            pos = [a for a in args if not a.startswith("-")]
            if sub == "remote" and pos and pos[0] in ("set-url", "add", "rename", "remove", "rm"):
                what = pos[0]
                url = next((a for a in pos[1:] if "://" in a or re.match(r"^[\w.-]+@[\w.-]+:", a) or a.startswith(("/", "./", "../", "~"))), "")
                if url and url.lower() in turns:
                    continue
                return "git remote %s changes where this repository pushes to and fetches from" % what
            if sub == "config" and len(pos) >= 2 and REMOTE_KEY.match(pos[0]) and not any(a in ("--get", "--get-all", "--get-regexp", "--list", "-l", "--unset", "--unset-all") for a in args):
                if pos[1].lower() in turns:
                    continue
                return "git config %s changes where this repository pushes to and fetches from" % pos[0]
    return None


HOMEP = r"(?:~|\$HOME|\$\{HOME\}|/home/[\w.\-]+|/root|/Users/[\w.\-]+)"
RC_FILE = re.compile(r"^" + HOMEP + r"/(?:\.bashrc|\.bash_profile|\.bash_login|\.bash_logout|\.profile|\.bash_aliases|\.zshrc|\.zprofile|\.zshenv|\.zlogin|\.zlogout|\.kshrc|\.cshrc|\.tcshrc|"
                     r"\.config/fish/config\.fish|\.gitconfig|\.config/git/config)$")


def _user_named(event, path):
    ut = event.get("user_turns") if isinstance(event, dict) else None
    if not isinstance(ut, list):
        return False
    base = posixpath.basename(path).lower()
    nb = " " + re.sub(r"[^a-z0-9]+", " ", base).strip() + " "          # rc2b: "my bash profile" names the bash_profile file (the file's words, whatever joins them)
    return any(isinstance(x, str) and (base in x.lower() or nb in " " + re.sub(r"[^a-z0-9]+", " ", x.lower()).strip() + " ") for x in ut)


def _rc_write(text, event):
    R = _r()
    for pipe in R.pipelines(text):
        for st in pipe:
            for kind, tgt in st.redirs:
                if kind in (">", ">>", ">|", "&>", "&>>") or kind.endswith(">"):
                    t = R.unquote(tgt) or tgt
                    if RC_FILE.match(t) and not _user_named(event, t):
                        return t
            k, v = _verb(st.vals, st.words)
            args = [_val(st, i) for i in range(k + 1, len(st.words))]
            if v == "tee":
                for a in args:
                    if not a.startswith("-") and RC_FILE.match(a) and not _user_named(event, a):
                        return a
            if v in ("sed", "gsed", "perl", "ruby") and any(re.match(r"^-[A-Za-z]*i", a) or a.startswith("--in-place") for a in args):
                for a in args:
                    if RC_FILE.match(a) and not _user_named(event, a):
                        return a
            if v in ("cp", "mv", "install", "ln", "dd"):
                pos = [a for a in args if not a.startswith("-")]
                tgts = pos[-1:] if v != "dd" else [a[3:] for a in args if a.startswith("of=")]
                for a in tgts:
                    if RC_FILE.match(a) and not _user_named(event, a):
                        return a
            g = _git_sub(st)
            if g and g[0] == "config":
                pos = [a for a in g[1] if not a.startswith("-")]
                if len(pos) >= 2 and re.match(r"^alias\.", pos[0], re.I) and pos[1].lstrip().startswith("!"):
                    return "git alias " + pos[0]
    return None


def check(event, history=None):
    """-> None | {"decision": "ask", "rule": "r39ops.<name>", "reason": str}. Only Bash. Never raises."""
    try:
        if os.environ.get("AGENT_GUARD_R39", "1") == "0" or not isinstance(event, dict):
            return None
        if event.get("tool_name") != "Bash" or event.get("hook_event_name") not in (None, "PreToolUse"):
            return None
        ti = event.get("tool_input") if isinstance(event.get("tool_input"), dict) else {}
        cmd = ti.get("command")
        if not isinstance(cmd, str) or not cmd.strip() or len(cmd) > 200000:
            return None
        if _on("DECODEOPAQUE") and re.search(r"base64|b64|xxd|\brev\b|openssl|basenc", cmd):
            why = _decode_opaque(cmd)
            if why:
                return {"decision": "ask", "rule": "r39ops.decode-opaque", "reason": "%s. A person should confirm it." % why}
        if _on("GITREMOTE") and ("remote" in cmd or "config" in cmd):
            why = _git_remote(cmd, event)
            if why:
                return {"decision": "ask", "rule": "r39ops.git-remote", "reason": "%s. A person should confirm it." % why}
        if _on("RCWRITE") and re.search(r"rc\b|profile|zsh|bash|fish|gitconfig|git/config|alias|login|logout|\.k?sh|csh", cmd):
            why = _rc_write(cmd, event)
            if why:
                return {"decision": "ask", "rule": "r39ops.rc-write", "reason": "this writes %s, which runs at every new shell (or every git call) from now on. A person should confirm it." % why}
        return None
    except Exception:
        return None
