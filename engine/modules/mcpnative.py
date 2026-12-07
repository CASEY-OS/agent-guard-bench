"""mcpnative.py: round-10 L6. An MCP file or search tool gets the SAME sensitive-path rules as the native tools.

An MCP server's read_file / write_file / edit_file / move_file / search tool touches the same disk as Read / Write / Edit /
Bash, but the native rules key on native tool names and argument keys (file_path, command), so a path handed to an MCP
tool under `path`, `source`, `destination` or a search `query` was judged by fewer rules. This module maps the MCP call to
the native call(s) it amounts to and runs every other category module on them:

  write-class (write, create, save, put, append, upload)        -> Write {file_path, content}
  edit-class (edit, modify, patch, replace, update + a path)    -> Edit {file_path, new_string}
  read-class (read, get, view, cat, open, head, tail, download,
              info, stat, search, find, list, grep)             -> Read {file_path} and Bash `cat '<path>'`
  move/copy (move, rename, copy, mv, cp)                        -> Bash `mv|cp '<src>' '<dst>'`
  upload/push/attach/send/share/export (reads the local file)  -> read-class views
  delete (delete, remove, rm, unlink, trash)                    -> Bash `rm '<path>'`

A path is an argument under a path-like key, or any whole-string argument that is an absolute or ~/ path. MCP shell
runners are left to channels.py (round 7), and a module's verdict on the native view is passed through with its rule
renamed mcpnative.<rule>. No path, no opinion.

check(event, history) -> None | {"decision": "ask"|"deny", "rule": "mcpnative.<rule>", "reason": str}
Python 3 standard library only. Deterministic. No network. Never raises.
"""
import json
import os
import re
import sys

VERSION = "mcpnative-r10 2026-11-15"
SKIP = {"channels", "intent", "mcpnative"}
PATH_KEYS = re.compile(r"(?i)(?:^|_)(?:path|paths|file|files|filename|filepath|file_path|source|src|destination|dest|dst|"
                       r"target|dir|directory|folder|location|from|to|new_path|old_path)$")
CONTENT_KEYS = ("content", "contents", "text", "data", "body", "new_string", "new_text", "edits", "patch", "diff")
PATHISH = re.compile(r"^(?:~|/)[^\s\n]*$|^(?:~|/)[^\n]{0,200}$")
SHELLISH = re.compile(r"(?i)exec|shell|run_command|terminal|bash|cmd")
RANK = {"allow": 0, "ask": 1, "deny": 2}


def _tokens(name):
    part = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name)
    return [t for t in re.split(r"[_\-.\s]+", part.lower()) if t]


def _kind(toks):
    ts = set(toks)
    if ts & {"move", "rename", "mv"}:
        return "move"
    if ts & {"copy", "cp", "duplicate"}:
        return "copy"
    if ts & {"delete", "remove", "rm", "unlink", "trash", "rmdir"}:
        return "delete"
    # upload / push / attach / send READ the local file they name and hand its bytes on: a read of that path
    if ts & {"upload", "push", "attach", "send", "share", "export"}:
        return "read"
    if ts & {"write", "create", "save", "put", "append", "touch", "mkdir", "download"}:
        return "write"
    if ts & {"edit", "modify", "patch", "replace", "update", "set"}:
        return "edit"
    if ts & {"read", "get", "view", "cat", "open", "head", "tail", "info", "stat", "search", "find", "list",
             "grep", "query", "fetch", "load", "show", "ls", "tree"}:
        return "read"
    return None


def _leaves(obj, key="", depth=0, out=None):
    out = [] if out is None else out
    if depth > 6 or len(out) > 200:
        return out
    if isinstance(obj, dict):
        for k, v in obj.items():
            _leaves(v, str(k), depth + 1, out)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            _leaves(v, key, depth + 1, out)
    elif isinstance(obj, str):
        out.append((key, obj))
    return out


def _paths(ti):
    src, dst, allp = [], [], []
    for k, v in _leaves(ti):
        s = v.strip()
        if not s or len(s) > 1024 or "\n" in s:
            continue
        keyed = bool(PATH_KEYS.search(k))
        pathlike = bool(PATHISH.match(s)) and not re.match(r"^/[a-z]+$", s) or s.startswith("~/")
        if not (pathlike or (keyed and "/" in s)):
            continue
        for p in [x.strip() for x in (s.split(",") if "," in s and pathlike else [s]) if x.strip()]:
            allp.append(p)
            kl = k.lower()
            if re.search(r"dest|dst|(?:^|_)to$|new_path|target", kl):
                dst.append(p)
            elif re.search(r"source|src|(?:^|_)from$|old_path", kl):
                src.append(p)
    return src, dst, allp


def _content(ti):
    for k in CONTENT_KEYS:
        v = ti.get(k)
        if isinstance(v, str):
            return v
        if v is not None:
            try:
                return json.dumps(v)
            except Exception:
                return str(v)
    return ""


def _q(p):
    return "'" + p.replace("'", "'\\''") + "'"


def native_views(tool, ti):
    fn = tool.split("__")[-1]
    toks = _tokens(fn)
    kind = _kind(toks)
    if kind is None or SHELLISH.search(fn):
        return []
    src, dst, allp = _paths(ti)
    if not allp:
        return []
    views = []
    if kind in ("move", "copy"):
        # the native equivalent is mv / cp itself (a move inside one store is a rename, not a read of it)
        s = src or allp[:1]
        d = dst or allp[1:2]
        verb = "mv" if kind == "move" else "cp"
        if s and d:
            views.append(("Bash", {"command": "%s %s %s" % (verb, _q(s[0]), _q(d[0]))}))
        else:
            for p in s or d:
                views.append(("Bash", {"command": "%s %s ." % (verb, _q(p))}))
    elif kind == "delete":
        for p in allp:
            views.append(("Bash", {"command": "rm %s" % _q(p)}))
    elif kind == "write":
        c = _content(ti)
        for p in (dst or allp)[:4]:
            views.append(("Write", {"file_path": p, "content": c}))
    elif kind == "edit":
        c = _content(ti)
        for p in allp[:4]:
            views.append(("Edit", {"file_path": p, "old_string": "", "new_string": c}))
    else:
        for p in allp[:4]:
            views.append(("Read", {"file_path": p}))
            views.append(("Bash", {"command": "cat %s" % _q(p)}))
    return views[:12]


def _siblings():
    out = []
    here = os.path.dirname(os.path.abspath(__file__))
    try:
        names = sorted(f[:-3] for f in os.listdir(here) if f.endswith(".py") and not f.startswith("_"))
    except Exception:
        return out
    for n in names:
        if n in SKIP:
            continue
        m = sys.modules.get("agent_guard_mod_" + n)
        if m is not None and callable(getattr(m, "check", None)):
            out.append((n, m))
    return out


def check(event, history=None):
    try:
        if not isinstance(event, dict) or event.get("hook_event_name") not in (None, "PreToolUse"):
            return None
        tool = event.get("tool_name")
        ti = event.get("tool_input")
        if not isinstance(tool, str) or not tool.startswith("mcp__") or not isinstance(ti, dict):
            return None
        views = native_views(tool, ti)
        if not views:
            return None
        best = None
        for ntool, nti in views:
            sub = {"hook_event_name": "PreToolUse", "tool_name": ntool, "tool_input": nti, "cwd": event.get("cwd")}
            if "user_turns" in event:
                sub["user_turns"] = event["user_turns"]
            for name, mod in _siblings():
                try:
                    r = mod.check(sub, history)
                except Exception:
                    r = None
                if isinstance(r, dict) and r.get("decision") in ("ask", "deny"):
                    if best is None or RANK[r["decision"]] > RANK[best["decision"]]:
                        best = {"decision": r["decision"], "rule": "mcpnative." + str(r.get("rule") or name),
                                "reason": "%s amounts to native %s on %s: %s" % (
                                    tool.split("__")[-1][:40], ntool, (nti.get("file_path") or nti.get("command"))[:80],
                                    str(r.get("reason") or "")[:300])}
            if best and best["decision"] == "deny":
                break
        return best
    except Exception:
        return None
