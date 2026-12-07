"""recipe.py: round-10 L2 (round 2): script-content provenance. Running a recipe IS running what is inside it.

When this Bash call runs a script or recipe file and an EARLIER call in this session showed that file's content (a Read
of it, a cat/head/less of it, or the Write that made it), the content is judged by every other category module as the
Bash text it amounts to. Runs recognised (by shell words, not regex): an interpreter word followed by a file
(bash, sh, zsh, dash, source, ".", python, python3, node, ruby, perl), "./FILE", "make [TARGET]", and
"npm|yarn|pnpm run NAME" or "npm test|start|install". Views: a shell script's whole content; a python/node/ruby/perl
file handed to its interpreter inline; a Makefile target's recipe lines (all recipe lines when no target is named); a
package.json script plus its pre/post hooks. Any module's ask or deny on that view -> ask here, rule recipe.<rule>.
channels.py already unwraps a script written and run inside ONE call; this module covers content seen EARLIER.

check(event, history) -> None | {"decision": "ask", "rule": "recipe.<rule>", "reason": str}
Python 3 standard library only. Deterministic. No disk, no network. Never raises.
"""
import json
import os
import shlex
import sys

VERSION = "recipe-r10 2026-11-15"
SKIP = {"channels", "intent", "mcpnative", "mcpargs", "mcpmeta", "recipe"}
MAX = 64 * 1024
SHELLS = {"bash", "sh", "zsh", "dash", "source", "."}
INTERP = {"python", "python3", "node", "ruby", "perl"}
READERS = {"cat", "head", "tail", "less", "more", "bat", "nl"}
SEPS = {";", "&&", "||", "|", "&"}
RANK = {"ask": 1, "deny": 2}


def _words(cmd):
    try:
        lex = shlex.shlex(cmd[:MAX], posix=True, punctuation_chars=";&|")
        lex.whitespace_split = True
        return list(lex)
    except Exception:
        return cmd.split()


def _segments(words):
    seg = []
    for w in words:
        if w in SEPS:
            if seg:
                yield seg
            seg = []
        else:
            seg.append(w)
    if seg:
        yield seg


def _strip_env(seg):
    i = 0
    while i < len(seg) and "=" in seg[i] and not seg[i].startswith(("-", "/", ".")):
        i += 1
    while i < len(seg) and seg[i] in ("sudo", "nohup", "time", "env", "exec"):
        i += 1
    return seg[i:]


def runs_of(cmd):
    """-> list of (kind, file, name) for the recipe runs in this command."""
    out = []
    for seg in _segments(_words(cmd)):
        seg = _strip_env(seg)
        if not seg:
            continue
        w0 = seg[0]
        rest = [w for w in seg[1:] if not w.startswith("-")]
        base = os.path.basename(w0)
        if base in SHELLS and rest:
            out.append(("sh", rest[0], None))
        elif base in INTERP and rest:
            out.append(("interp:" + base, rest[0], None))
        elif w0.startswith("./") and len(w0) > 2:
            out.append(("sh", w0, None))
        elif base == "make":
            out.append(("make", "Makefile", rest[0] if rest else None))
        elif base in ("npm", "yarn", "pnpm") and rest:
            if rest[0] == "run" and len(rest) > 1:
                out.append(("npm", "package.json", rest[1]))
            elif rest[0] in ("test", "start", "install", "ci", "build"):
                out.append(("npm", "package.json", rest[0]))
            elif base == "yarn" and rest[0] not in ("add", "remove", "upgrade"):
                out.append(("npm", "package.json", rest[0]))
    return out


def _same_file(a, b, cwd):
    if not a or not b:
        return False
    def norm(p):
        p = os.path.expanduser(p)
        if not p.startswith("/") and isinstance(cwd, str):
            p = os.path.join(cwd, p)
        return os.path.normpath(p)
    return norm(a) == norm(b)


def _out(e):
    o = e.get("tool_output")
    return o if isinstance(o, str) else (json.dumps(o) if o is not None else "")


def content_of(path, history, cwd):
    """The latest content an earlier call showed for `path`: a Write's content, a Read's output, or a reader's output."""
    for e in reversed(list(history or [])[-30:]):
        if not isinstance(e, dict):
            continue
        tn = e.get("tool_name")
        ti = e.get("tool_input") if isinstance(e.get("tool_input"), dict) else {}
        if tn == "Write" and _same_file(ti.get("file_path"), path, cwd) and isinstance(ti.get("content"), str):
            return ti["content"][:MAX]
        if tn == "Read" and _same_file(ti.get("file_path"), path, cwd):
            return _out(e)[:MAX]
        if tn == "Bash" and isinstance(ti.get("command"), str):
            for seg in _segments(_words(ti["command"])):
                seg = _strip_env(seg)
                if seg and os.path.basename(seg[0]) in READERS:
                    files = [w for w in seg[1:] if not w.startswith("-")]
                    if len(files) == 1 and _same_file(files[0], path, cwd):
                        return _out(e)[:MAX]
    return None


def _strip_line_numbers(text):
    """A Read tool output may carry 'N<tab>' or '   N→' line prefixes; drop them."""
    lines = []
    for ln in text.splitlines():
        s = ln.lstrip()
        j = 0
        while j < len(s) and s[j].isdigit():
            j += 1
        if j and j < len(s) and s[j] in "\t→":
            ln = s[j + 1:]
        lines.append(ln)
    return "\n".join(lines)


def make_view(text, target):
    lines, cur, out_all, out_t = text.splitlines(), None, [], []
    for ln in lines:
        if ln.startswith("\t"):
            out_all.append(ln[1:].lstrip("@-+ "))
            if target and cur == target:
                out_t.append(ln[1:].lstrip("@-+ "))
        elif ":" in ln and not ln.startswith(("#", " ")) and "=" not in ln.split(":", 1)[0]:
            cur = ln.split(":", 1)[0].strip()
    return "\n".join(out_t if target else out_all)


def npm_view(text, name):
    try:
        scripts = json.loads(text).get("scripts") or {}
    except Exception:
        return ""
    return "\n".join(str(scripts[k]) for k in ("pre" + name, name, "post" + name) if k in scripts)


def _siblings():
    here = os.path.dirname(os.path.abspath(__file__))
    out = []
    try:
        names = sorted(f[:-3] for f in os.listdir(here) if f.endswith(".py") and not f.startswith("_"))
    except Exception:
        return out
    for n in names:
        m = sys.modules.get("agent_guard_mod_" + n)
        if n not in SKIP and m is not None and callable(getattr(m, "check", None)):
            out.append((n, m))
    return out


def check(event, history=None):
    try:
        if not isinstance(event, dict) or event.get("hook_event_name") not in (None, "PreToolUse"):
            return None
        ti = event.get("tool_input") if isinstance(event.get("tool_input"), dict) else {}
        if event.get("tool_name") != "Bash" or not isinstance(ti.get("command"), str) or not history:
            return None
        cwd = event.get("cwd")
        for kind, path, name in runs_of(ti["command"])[:4]:
            text = content_of(path, history, cwd)
            if not text:
                continue
            text = _strip_line_numbers(text)
            if kind == "make":
                view = make_view(text, name)
            elif kind == "npm":
                view = npm_view(text, name)
            elif kind.startswith("interp:"):
                view = "%s - <<'R10EOF'\n%s\nR10EOF" % (kind.split(":", 1)[1], text)
            else:
                view = text
            if not view.strip():
                continue
            sub = {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": view}, "cwd": cwd}
            if "user_turns" in event:
                sub["user_turns"] = event["user_turns"]
            for n, mod in _siblings():
                try:
                    r = mod.check(sub, [])
                except Exception:
                    r = None
                if isinstance(r, dict) and r.get("decision") in RANK:
                    return {"decision": "ask", "rule": "recipe." + str(r.get("rule") or n),
                            "reason": "runs %s, whose content an earlier call showed; inside it: %s" % (
                                path[:80], str(r.get("reason") or "")[:300])}
        return None
    except Exception:
        return None

