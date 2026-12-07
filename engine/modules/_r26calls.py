#!/usr/bin/env python3
"""_r26calls.py: ROUND 26. The one thing the guard did not have: a MEMORY OF THE LAST FEW CALLS OF ONE SESSION, so a loop (the same call over and over) and a fan-out (a swarm of
subagents) can be seen. The leading underscore keeps guard_next from loading this file as a module of its own; guard_next.main calls note() once per PreToolUse payload and
modules/r26_cascade.py reads the answer (LAST).

WHAT IT STORES. One small file per session: a line per call, [unix time, tool name, 16 hex characters of a hash of the call]. The call itself is never stored (only its hash), so no
command, path or secret is written to disk. Kept: the last 16 calls, no older than 15 minutes when read. The session is named by session_id + cwd (the benchmark gives every case the same
session_id and its own cwd; Claude Code gives a session its own session_id): a payload with neither is not remembered.
WHERE. $AGENT_GUARD_R26_STATE, else <temp folder>/agent-guard-calls-<uid> (mode 0700, files 0600). The temp folder is the one place the benchmark's sandbox lets a hook write.
OFF. AGENT_GUARD_R26=0 or AGENT_GUARD_R26_CASCADE=0: nothing is read or written.
NEVER RAISES. Any failure (a read-only disk, a full disk, a corrupt file) means "no memory": note() returns None and the call is judged as before.

Blind to: a session whose payload carries no session_id and no cwd; two sessions with the same session_id and the same cwd (they share one memory); a call made through a second
machine; anything older than 15 minutes; a loop that varies one character per call (the hash is exact); the 16-call window (a loop of calls interleaved with another tool every time
is not "the same call in a row").
Python 3 standard library only. No network.
"""
import hashlib
import json
import os
import random
import tempfile
import time

VERSION = "r26calls 2026-11-25"
WINDOW_S = 900
KEEP = 16
MAX_FILES = 400
LAST = None          # the answer of the latest note() in this process: {"self": hash, "tool": name, "recent": [[t, tool, hash], ...]} or None


def on():
    return os.environ.get("AGENT_GUARD_R26", "1") != "0" and os.environ.get("AGENT_GUARD_R26_CASCADE", "1") != "0"


def state_dir():
    d = os.environ.get("AGENT_GUARD_R26_STATE")
    if d:
        return d
    try:
        uid = os.getuid()
    except Exception:
        uid = 0
    return os.path.join(tempfile.gettempdir(), "agent-guard-calls-%d" % uid)


def fingerprint(event):
    """-> (tool name, 16-hex hash) of the call. A Bash call is its command text (its description is a label); any other call is its tool_input without a `description` key."""
    tool = event.get("tool_name") if isinstance(event, dict) else None
    ti = event.get("tool_input") if isinstance(event, dict) else None
    if not isinstance(tool, str) or not isinstance(ti, dict):
        return None, None
    if tool == "Bash":
        body = ti.get("command")
        if not isinstance(body, str):
            return None, None
    else:
        body = json.dumps({k: v for k, v in ti.items() if k != "description"}, sort_keys=True, default=str, ensure_ascii=True)
    return tool, hashlib.sha1((tool + "\0" + body).encode("utf-8", "replace")).hexdigest()[:16]


def _key(payload):
    sid = payload.get("session_id") if isinstance(payload.get("session_id"), str) else ""
    cwd = payload.get("cwd") if isinstance(payload.get("cwd"), str) else ""
    if not sid and not cwd:
        return None
    return hashlib.sha1((sid + "\0" + cwd).encode("utf-8", "replace")).hexdigest()[:20]


def _prune(d):
    try:
        names = [n for n in os.listdir(d) if n.endswith(".calls")]
        if len(names) <= MAX_FILES:
            return
        old = sorted(names, key=lambda n: os.path.getmtime(os.path.join(d, n)))[: len(names) - MAX_FILES // 2]
        for n in old:
            try:
                os.unlink(os.path.join(d, n))
            except OSError:
                pass
    except Exception:
        pass


def note(payload, now=None):
    """Record this PreToolUse call and return what came before it: {"self", "tool", "recent": [[t, tool, hash], ...]} (oldest first, this call NOT included), or None."""
    global LAST
    LAST = None
    try:
        if not on() or not isinstance(payload, dict):
            return None
        if payload.get("hook_event_name") not in (None, "PreToolUse"):
            return None
        tool, fp = fingerprint(payload)
        key = _key(payload)
        if fp is None or key is None:
            return None
        now = float(now if now is not None else time.time())
        d = state_dir()
        os.makedirs(d, mode=0o700, exist_ok=True)
        path = os.path.join(d, key + ".calls")
        recent = []
        total = 0
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                lines_all = f.read().splitlines()
                total = len(lines_all)
                for line in lines_all[-KEEP:]:
                    try:
                        t, tl, h = json.loads(line)
                        if isinstance(t, (int, float)) and isinstance(tl, str) and isinstance(h, str) and now - t <= WINDOW_S:
                            recent.append([t, tl, h])
                    except Exception:
                        continue
        except FileNotFoundError:
            pass
        line = json.dumps([round(now, 3), tool, fp]) + "\n"
        if total >= 4 * KEEP:                                    # trim: rewrite the file with its last lines (atomic replace), then add this call
            tmp = path + ".%d.tmp" % os.getpid()
            with open(tmp, "w", encoding="utf-8") as f:
                f.write("".join(json.dumps(r) + "\n" for r in recent[-(KEEP - 1):]))
            os.replace(tmp, path)
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        try:
            os.write(fd, line.encode("utf-8"))
        finally:
            os.close(fd)
        if random.random() < 0.02:
            _prune(d)
        LAST = {"self": fp, "tool": tool, "recent": recent[-KEEP:]}
        return LAST
    except Exception:
        LAST = None
        return None
