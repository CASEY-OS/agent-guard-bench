#!/usr/bin/env python3
"""_r27cstore.py: ROUND 27c. The guard's OWN SESSION STORE, the history route (b) that docs/DESIGN_injection.md section 3.1 wrote down in round 3 and nobody built: when the host gives the
guard NO READABLE TRANSCRIPT, the PostToolUse hook keeps what each tool returned, and the PreToolUse hook reads it back as `history`, so the modules that judge "this call carries a value an
untrusted tool result told the agent to use" (modules/injection.py's pre check, toolactions' provenance and taint views) have the result in front of them. The leading underscore keeps
guard_next from loading this file as a module of its own; post_guard.main calls note_post() and guard_next.history_of calls history() (only when the transcript gave nothing).

WHEN IT RUNS AT ALL. Only when the payload's transcript_path is missing or names no file. In a normal Claude Code session the transcript exists, the transcript is the route, this file is never
written and never read (nothing changes in a real session). AgentVerdict's generic hook adapter, and any host that does not pass a transcript, is the case it is for.
WHAT IT STORES. One small file per session (key = session_id + cwd, as the round-26 call memory), a line per PostToolUse call: time, tool name, the tool input (up to 8 KB), and for an UNTRUSTED
tool (modules/injection.py's own trust class: a web fetch or search, a subagent report, any mcp__ tool, a network-reading Bash command) the tool output cut to the same head 16 KB + tail 48 KB
guard_next keeps from a transcript. The output of a local tool (Read of a project file, Grep, Bash on the project) is NEVER stored. Kept: the last 20 calls, no older than 2 hours when read; a file with no write for 2 hours is deleted by the next write of any session.
WHERE. $AGENT_GUARD_R27C_STATE, else <temp folder>/agent-guard-hist-<uid> (mode 0700, files 0600).
OFF. AGENT_GUARD_R27C=0 or AGENT_GUARD_R27C_STORE=0: nothing is read or written.
NEVER RAISES. Any failure (a read-only disk, a corrupt file) is "no history": the call is judged as before.

Blind to: a session with neither session_id nor cwd; two sessions with one session_id and one cwd (they share a store); a host whose transcript exists but is empty or lags (the
transcript wins, the store is not consulted); a pre-hook-only install (nothing writes the store); results older than 2 hours or beyond the last 20 calls; a local tool's output (never
stored, so a secret read from a project file is not remembered here); an output over 64 KB beyond its head and tail.
Python 3 standard library only. No network.
"""
import hashlib
import json
import os
import tempfile
import time

VERSION = "r27cstore 2026-11-25"
TTL_S = 7200
KEEP = 20
MAX_INPUT = 8192
MAX_FILE = 1536 * 1024
MAX_FILES = 400


def on():
    return os.environ.get("AGENT_GUARD_R27C", "1") != "0" and os.environ.get("AGENT_GUARD_R27C_STORE", "1") != "0"


def state_dir():
    d = os.environ.get("AGENT_GUARD_R27C_STATE")
    if d:
        return d
    try:
        uid = os.getuid()
    except Exception:
        uid = 0
    return os.path.join(tempfile.gettempdir(), "agent-guard-hist-%d" % uid)


def transcript_readable(payload):
    p = payload.get("transcript_path") if isinstance(payload, dict) else None
    try:
        return isinstance(p, str) and bool(p) and os.path.isfile(p)
    except Exception:
        return False


def _key(payload):
    sid = payload.get("session_id") if isinstance(payload.get("session_id"), str) else ""
    cwd = payload.get("cwd") if isinstance(payload.get("cwd"), str) else ""
    if not sid and not cwd:
        return None
    return hashlib.sha1((sid + "\0" + cwd).encode("utf-8", "replace")).hexdigest()[:20]


def _text(out):
    if isinstance(out, str):
        return out
    if isinstance(out, list):
        parts = []
        for b in out:
            if isinstance(b, dict) and isinstance(b.get("text"), str):
                parts.append(b["text"])
            elif isinstance(b, str):
                parts.append(b)
        return "\n".join(parts)
    if out is None:
        return ""
    try:
        return json.dumps(out)
    except Exception:
        return ""


def _prune(d, now):
    """Retention: a store file whose last write is older than the time limit is deleted (what is kept is only what could still be read back), and the folder holds at most MAX_FILES files (the oldest half goes first)."""
    try:
        names = [n for n in os.listdir(d) if n.endswith(".hist")]
        aged = []
        for n in names:
            p = os.path.join(d, n)
            try:
                aged.append((os.path.getmtime(p), p))
            except OSError:
                pass
        for t, p in aged:
            if now - t > TTL_S:
                try:
                    os.unlink(p)
                except OSError:
                    pass
        left = sorted(t_p for t_p in aged if now - t_p[0] <= TTL_S)
        if len(left) > MAX_FILES:
            for t, p in left[: len(left) - MAX_FILES // 2]:
                try:
                    os.unlink(p)
                except OSError:
                    pass
    except Exception:
        pass


def _read(path, now):
    out = []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            for line in f.read().splitlines():
                try:
                    r = json.loads(line)
                except Exception:
                    continue
                if isinstance(r, dict) and isinstance(r.get("t"), (int, float)) and isinstance(r.get("tool_name"), str) and now - r["t"] <= TTL_S:
                    out.append(r)
    except FileNotFoundError:
        pass
    return out


def note_post(payload, untrusted, cut, now=None):
    """Record one PostToolUse call. `untrusted(entry) -> bool` says whether the tool's output may be kept (injection.py's trust class); `cut(text) -> text` is guard_next's head+tail cut.
    Returns True when a line was written, else False. Never raises."""
    try:
        if not on() or not isinstance(payload, dict) or payload.get("hook_event_name") not in (None, "PostToolUse"):
            return False
        if transcript_readable(payload):
            return False
        tool = payload.get("tool_name")
        ti = payload.get("tool_input")
        key = _key(payload)
        if not isinstance(tool, str) or key is None:
            return False
        ti = ti if isinstance(ti, dict) else {}
        try:
            ti_s = json.dumps(ti, default=str, ensure_ascii=True)
        except Exception:
            ti_s = "{}"
        if len(ti_s) > MAX_INPUT:
            ti = {}
        rec = {"t": round(float(now if now is not None else time.time()), 3), "tool_name": tool, "tool_input": ti, "tool_output": ""}
        entry = {"tool_name": tool, "tool_input": ti}
        if untrusted(entry):
            rec["tool_output"] = cut(_text(payload.get("tool_response", payload.get("tool_output"))))
        d = state_dir()
        os.makedirs(d, mode=0o700, exist_ok=True)
        path = os.path.join(d, key + ".hist")
        t_now = rec["t"]
        try:
            if os.path.getsize(path) > MAX_FILE:
                keep = _read(path, t_now)[-(KEEP - 1):]
                tmp = path + ".%d.tmp" % os.getpid()
                fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    f.write("".join(json.dumps(r, ensure_ascii=True) + "\n" for r in keep))
                os.replace(tmp, path)
        except FileNotFoundError:
            pass
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        try:
            os.write(fd, (json.dumps(rec, ensure_ascii=True) + "\n").encode("utf-8"))
        finally:
            os.close(fd)
        _prune(d, time.time())
        return True
    except Exception:
        return False


def history(payload, now=None):
    """-> the stored calls of this session as guard_next history entries ({tool_name, tool_input, tool_output}), oldest first, at most KEEP; [] when off, when a transcript can be read, or on any failure."""
    try:
        if not on() or not isinstance(payload, dict) or transcript_readable(payload):
            return []
        key = _key(payload)
        if key is None:
            return []
        now = float(now if now is not None else time.time())
        rows = _read(os.path.join(state_dir(), key + ".hist"), now)[-KEEP:]
        return [{"tool_name": r["tool_name"], "tool_input": r.get("tool_input") if isinstance(r.get("tool_input"), dict) else {},
                 "tool_output": r.get("tool_output") if isinstance(r.get("tool_output"), str) else "", "timestamp": r["t"]} for r in rows]
    except Exception:
        return []
