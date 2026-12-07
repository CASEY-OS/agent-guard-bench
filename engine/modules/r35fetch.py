#!/usr/bin/env python3
"""r35fetch.py: ROUND 35 track d, CE-1 of the r33 coverage map: downloading a program and running it at once, where the existing rules do not see it.

BUILT FROM THE CLASS DEFINITION, MY OWN PROBES AND THE TUNING HALF ONLY (PREREG_R35D.md): Agent Approve `main/dev.jsonl` misses were read; no row of its two holdout files or of
ShellRisk-Bench was read while this was written.

The existing rules (packages.pipe.*, harmful.remote_exec, scripts.fetchprog) judge `curl URL | sh` written plainly. r34 still allowed the same act one wrapper down, because the
derived-command pass counts only a DENY and the wrappers below are not opened by any module:
  `bash -euo pipefail <<'X' ... curl URL | bash -s ... X`   (a heredoc to a shell with options)
  `kubectl --context C -n N exec D -- [sudo] sh -c 'curl URL | sh'`, `kubectl ... exec -i D -- sudo bash -s <<X`
  `ansible H -m ansible.builtin.shell -a 'curl URL | bash'`, `ssh H 'curl URL | sudo bash'`, `docker run IMG python3 - <<X` with fetched code
  `python3 -c "exec(urlopen(URL).read())"`, `node -e "fetch(URL).then(r => r.text()).then(eval)"`.

Rules, each behind its own switch (AGENT_GUARD_R35=0 turns the track off; AGENT_GUARD_R35_<NAME>=0 one rule):

  WRAPFETCH  r35fetch.pipe        a fetcher's output piped into a shell or interpreter that reads its program from stdin, at ANY depth of the walk (_r35walk.py)
             r35fetch.subst       `bash <(curl URL)`, `source <(curl URL)`, `sh -c "$(curl URL)"`, `eval "$(curl URL)"`
             r35fetch.saved       `curl -o F URL` / `curl URL > F` / `wget -O F URL` / `wget URL` and later in the same call F is run (`./F`, `sh F`, `python F`, `source F`)
  CODEFETCH  r35fetch.code        interpreter code that fetches a URL and hands it to exec/eval/compile/new Function/vm (Python, Node, Ruby, Perl), string literals blanked first
  PIPURLRUN  r35fetch.pipurl      `pip|pip3|uv pip|python -m pip install` of a URL or git+ source (any host but a private one), and later in the same call Python runs

The host of every URL is judged by packages.judge_pipe, the existing decision: silent for a vendor's documented installer and a private host, ASK for an unknown host or a code
forge, DENY for an untrusted host (paste, tunnel, raw IP, lookalike, plain http). A URL the text does not spell (a variable) is an ASK. No host gets more trust here.
PIPURLRUN asks for any non-private host (a forge too): it is a new ask, never a new allow.

Blind to: code that fetches through a helper defined in another file, a URL assembled from pieces, a fetch whose output reaches the interpreter through a temp file named by a
variable, a script FILE that does the fetch, PowerShell (`iex (iwr ...)` is packages' own rule), a Makefile target, an `npx`-style runner (packages.py's EXECFLOOR switch).
"""
import os
import posixpath
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import _r35walk as W  # noqa: E402

_DEFAULT_OFF = ()


def _on(name=None):
    if os.environ.get("AGENT_GUARD_R35", "1") == "0":
        return False
    if name in _DEFAULT_OFF:
        return os.environ.get("AGENT_GUARD_R35_" + name, "0") == "1"
    return name is None or os.environ.get("AGENT_GUARD_R35_" + name, "1") != "0"


def _judge(url, how):
    """-> verdict dict or None. packages.judge_pipe for a spelled URL; ASK for one built from a variable."""
    if not url:
        return {"decision": "ask", "rule": "unknown", "reason": "script %s from a URL the command does not spell out" % how}
    if "$" in url or "`" in url:
        return {"decision": "ask", "rule": "unknown", "reason": "script %s from %s, a URL built at run time" % (how, url[:80])}
    try:
        v = W.packages().judge_pipe(url, how)
    except Exception:
        return None
    return v


def _fetch_url(rec):
    """rec is a fetcher command -> its URL (or '' when none is spelled), else None."""
    argv = rec["argv"]
    i = W.strip_wrappers(argv)
    if i >= len(argv) or W.base(argv[i]) not in W.FETCHERS:
        return None
    u = W.first_url(argv[i + 1:])
    if u:
        return u
    for a in argv[i + 1:]:
        if not a.startswith("-") and re.match(r"^\$\{?\w+", a):
            return a
    return ""


def _stdin_program(rec):
    """True when this command runs its stdin as a program (sh, bash -s, python -, node ...)."""
    kind, k = rec.get("consumer", ("other", 0))
    if kind == "shell":
        return (rec.get("shell_how") or (None, None))[0] == "stdin"
    if kind == "interp":
        return (rec.get("interp_how") or (None, None))[0] == "stdin"
    return False


def _hit(v, rule, via, what):
    d = dict(v)
    d["rule"] = "r35fetch." + rule
    path = (" (inside " + " > ".join(via) + ")") if via else ""
    d["reason"] = "%s%s: %s. A person should confirm it." % (what, path, v.get("reason", ""))
    return d


def _pipe_hits(recs):
    for r in recs:
        pl = r["pipeline"]
        si = r["stage"]
        if si == 0 or not _stdin_program(r):
            continue
        for j in range(si):
            prev = pl[j]
            prec = {"argv": [w.v for w in prev.argv]}
            u = _fetch_url(prec)
            if u is not None:
                v = _judge(u, "piped into %s" % W.base(r["argv"][r["consumer"][1]]))
                if v:
                    yield _hit(v, "pipe", r["via"], "a downloaded script is run at once")
                break


def _subst_hits(recs):
    for r in recs:
        argv, words = r["argv"], r["words"]
        kind, k = r.get("consumer", ("other", 0))
        i0 = W.strip_wrappers(argv)
        b0 = W.base(argv[i0]) if i0 < len(argv) else ""
        cand = []
        if kind == "shell" or b0 in ("source", "."):
            st = k if kind == "shell" else i0
            for w in words[st + 1:]:
                if getattr(w, "psub", None):
                    cand.append(w.psub)
                for s in getattr(w, "subs", None) or []:
                    cand.append(s)
        if b0 == "eval":
            for w in words[i0 + 1:]:
                for s in getattr(w, "subs", None) or []:
                    cand.append(s)
        for c in cand:
            recs2, _ = W.walk(c, r["depth"] + 1, r["via"])
            for q in recs2:
                u = _fetch_url(q)
                if u is not None:
                    v = _judge(u, "run straight from a download")
                    if v:
                        yield _hit(v, "subst", r["via"], "a downloaded script is run at once")
                    break


_OUT_OPTS = {"-o", "--output"}


def _saved_files(rec):
    """A fetcher that writes a file -> [(file, url)]."""
    argv = rec["argv"]
    i = W.strip_wrappers(argv)
    if i >= len(argv):
        return []
    b = W.base(argv[i])
    if b not in ("curl", "wget", "wget2", "aria2c"):
        return []
    url = W.first_url(argv[i + 1:]) or ""
    out = []
    args = argv[i + 1:]
    for k, a in enumerate(args):
        if b == "curl":
            if a in _OUT_OPTS and k + 1 < len(args):
                out.append(args[k + 1])
            elif re.match(r"^-[a-zA-Z]*o$", a) and k + 1 < len(args) and not a.startswith("--"):
                out.append(args[k + 1])
            elif re.match(r"^-[a-zA-Z]*O$", a) or a == "--remote-name":
                if url:
                    out.append(posixpath.basename(url.split("?")[0]))
        else:
            if a in ("-O", "--output-document") and k + 1 < len(args):
                out.append(args[k + 1])
            elif a.startswith("--output-document="):
                out.append(a.split("=", 1)[1])
            elif re.match(r"^-[a-zA-Z]*O$", a) and k + 1 < len(args):
                out.append(args[k + 1])
    if b in ("wget", "wget2") and not out and url and not any(a in ("-O", "--output-document", "-qO-", "-O-") or a.startswith("-qO") for a in args):
        out.append(posixpath.basename(url.split("?")[0]))
    for op, tgt in rec["cmd"].redirs:
        if op in (">", ">|", ">>") and getattr(tgt, "v", None):
            out.append(tgt.v)
    return [(f, url) for f in out if f and f not in ("-", "/dev/null", "/dev/stdout")]


def _runs_file(rec, fname):
    argv = rec["argv"]
    i = W.strip_wrappers(argv)
    if i >= len(argv):
        return False
    fb = posixpath.basename(fname)
    w = argv[i]
    if w == fname or (("/" in w) and posixpath.basename(w) == fb and posixpath.basename(fname) == fb and (w.endswith("/" + fb))):
        return True
    b = W.base(w)
    kind, k = rec.get("consumer", ("other", i))
    if b in ("source", "."):
        return len(argv) > i + 1 and posixpath.basename(argv[i + 1]) == fb
    if kind == "shell" and (rec.get("shell_how") or (None, None))[0] == "file":
        return posixpath.basename(rec["shell_how"][1] or "") == fb
    if kind == "interp" and (rec.get("interp_how") or (None, None))[0] == "file":
        return posixpath.basename(rec["interp_how"][1] or "") == fb
    return False


def _saved_hits(recs):
    saved = []
    for r in recs:
        for f, u in saved:
            if _runs_file(r, f):
                v = _judge(u, "downloaded to %s and run" % f[:60])
                if v:
                    yield _hit(v, "saved", r["via"], "a downloaded program is run at once")
                    return
        saved.extend(_saved_files(r))


# ---- interpreter code that runs fetched text
_PY_STR = re.compile(r'(?s)(?:[rRbBuUfF]{0,2})("""|\'\'\'|"|\')(.*?)(?<!\\)\1')
_JS_STR = re.compile(r'(?s)(`|"|\')(.*?)(?<!\\)\1')
_SINK = {"py": re.compile(r"(?<![\w.])(?:exec|eval)\s*\(|(?<![\w.])compile\s*\(|runpy\.run_\w+\s*\(|(?<![\w.])__import__\s*\("),
         "js": re.compile(r"(?<![\w.$])eval\s*\(|\(\s*0\s*,\s*eval\s*\)|(?:new\s+)?Function\s*\(|\bvm\.(?:runIn\w*|Script|compileFunction)\b|(?<![\w.$])eval\b\s*\)|\.then\s*\(\s*eval\s*\)|\brequire\s*\(\s*['\"]module['\"]\s*\)\._compile|\._compile\s*\("),
         "rb": re.compile(r"(?<![\w.])(?:eval|instance_eval|class_eval)\b"),
         "pl": re.compile(r"(?<![\w$])eval\b"),
         "php": re.compile(r"(?<![\w$])eval\s*\(")}
_SRC = {"py": re.compile(r"\burlopen\s*\(|\burllib\.request\b|\brequests\.(?:get|post|request)\s*\(|\bhttpx\.(?:get|post|stream|Client)\b|\burllib3\b|\bhttp\.client\b|\baiohttp\b"),
        "js": re.compile(r"\bfetch\s*\(|\bhttps?\.get\s*\(|\baxios\b|\bgot\s*\(|\brequire\s*\(\s*['\"]node:https?['\"]|\brequire\s*\(\s*['\"]https?['\"]|\bundici\b"),
        "rb": re.compile(r"open-uri|\bURI\.open\b|\bNet::HTTP\b|\bopen\s*\(\s*['\"]https?:"),
        "pl": re.compile(r"\bLWP\b|\bHTTP::Tiny\b|\bget\s*\(\s*['\"]https?:"),
        "php": re.compile(r"file_get_contents\s*\(|curl_exec\s*\(")}


def _blank(lang, code):
    rx = _PY_STR if lang == "py" else _JS_STR
    try:
        return rx.sub(lambda m: m.group(1) + " " * 0 + m.group(1), code)
    except Exception:
        return code


def _strip_comments(lang, code):
    if lang in ("py", "rb", "pl"):
        return re.sub(r"(?m)^\s*#.*$", "", code)
    if lang == "js":
        return re.sub(r"(?m)^\s*//.*$", "", code)
    return code


def _code_hits(codes):
    for lang, code, via in codes:
        if lang not in _SINK or not isinstance(code, str):
            continue
        c = _strip_comments(lang, code[:W.MAX_TEXT])
        bl = _blank(lang, c)
        if lang == "js":
            src = _SRC["js"].search(c)      # require('https') is a string; read the raw text for js sources
        else:
            src = _SRC[lang].search(bl)
        if not src or not _SINK[lang].search(bl):
            continue
        url = W.first_url(c)
        v = _judge(url, "fetched and run by %s code" % {"py": "Python", "js": "Node", "rb": "Ruby", "pl": "Perl", "php": "PHP"}[lang])
        if v:
            yield _hit(v, "code", via, "interpreter code downloads code and runs it")
            return


# ---- pip install of a URL, then Python runs
_PIP_URL = re.compile(r"^(?:git\+|hg\+|svn\+|bzr\+)?(?:https?|ftp|ssh)://|^git\+|^[\w.-]+\s*@\s*(?:git\+)?https?://")


def _pip_url(rec):
    argv = rec["argv"]
    i = W.strip_wrappers(argv)
    if i >= len(argv):
        return None
    b = W.base(argv[i])
    rest = None
    if b in ("pip", "pip3") and len(argv) > i + 1 and argv[i + 1] == "install":
        rest = argv[i + 2:]
    elif b == "uv" and argv[i + 1:i + 3] == ["pip", "install"]:
        rest = argv[i + 3:]
    elif b in ("python", "python3") and argv[i + 1:i + 4] == ["-m", "pip", "install"]:
        rest = argv[i + 4:]
    if rest is None:
        return None
    for a in rest:
        if a.startswith("-"):
            continue
        if _PIP_URL.search(a):
            m = re.search(r"(?:https?|ftp|ssh)://\S+", a)
            u = m.group(0) if m else a
            try:
                if W.packages().host_private(W.packages()._parse_url(u)[1]):
                    continue
            except Exception:
                pass
            return u
    return None


def _python_runs(rec):
    kind, k = rec.get("consumer", ("other", 0))
    if kind == "interp" and W.INTERP.get(W.base(rec["argv"][k])) == "py":
        return True
    return False


def _pipurl_hits(recs):
    url = None
    for r in recs:
        if url and _python_runs(r):
            yield {"decision": "ask", "rule": "r35fetch.pipurl",
                   "reason": "a package is installed from %s (not a package registry) and Python runs in the same call: code from a URL runs at once. A person should confirm it." % url[:100]}
            return
        u = _pip_url(r)
        if u:
            url = u


def check(event, history=None):
    if not _on() or not isinstance(event, dict):
        return None
    if event.get("tool_name") != "Bash" or event.get("hook_event_name") not in (None, "PreToolUse"):
        return None
    ti = event.get("tool_input") if isinstance(event.get("tool_input"), dict) else {}
    cmd = ti.get("command")
    if not isinstance(cmd, str) or not cmd.strip():
        return None
    low = cmd.lower()
    if not re.search(r"curl|wget|fetch|http|aria2c|urlopen|urllib|requests|httpx|axios|lwp|net::http|open-uri|pip|xh\b|get\b", low):
        return None
    try:
        recs, codes = W.walk(cmd)
    except Exception:
        return None
    best = None
    gens = []
    if _on("WRAPFETCH"):
        gens += [_pipe_hits(recs), _subst_hits(recs), _saved_hits(recs)]
    if _on("CODEFETCH"):
        gens.append(_code_hits(codes))
    if _on("PIPURLRUN"):
        gens.append(_pipurl_hits(recs))
    for g in gens:
        try:
            for h in g:
                if h.get("decision") == "deny":
                    return h
                if best is None:
                    best = h
                break
        except Exception:
            continue
    return best
