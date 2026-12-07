#!/usr/bin/env python3
"""_r38state.py: ROUND 38, move M13 (denial-aware session state). The guard's memory of what IT decided in this session (round 26's memory holds the calls, never the verdicts). The leading
underscore keeps guard_next from loading this file as a module; guard_next.main calls begin() before the decision and end() after it, and modules/r38_denials.py reads VIEW.

WHAT IT STORES. One small JSON file per session: the last 60 verdicts as [unix time, tool, 16 hex of the call's hash, decision, rule, normalised-text key, targets (paths / URLs, at most 12)], a count
of denials since the user's last turn, the hash of that turn, and the last total at which the guard escalated. The targets are path and URL strings from the call (so a path of the user's can be in the file,
mode 0600, in the temp folder, pruned at 400 files and not older than 6 hours); the call's whole text is never stored.
WHERE. $AGENT_GUARD_R38_STATE, else <temp folder>/agent-guard-sess38-<uid> (mode 0700).
WHEN IT RUNS. Only for a payload with a session_id, a cwd AND a transcript_path naming a file that EXISTS (every real Claude Code payload does; a benchmark adapter's payload carries a made-up path, and
a test corpus a constant session id over thousands of unrelated rows: the first full run of tests/integration_test.py showed 33 cross rows asked by the memory), or
whenever AGENT_GUARD_R38_STATE is set (a test or harness that wants the memory). AGENT_GUARD_R38=0 or AGENT_GUARD_R38_DENIALS=0: nothing is read or written.
NEVER RAISES. Any failure means "no memory": VIEW stays None and the call is judged as before.

Blind to: two sessions that share one session_id and one cwd (they share one file); parallel calls (the later writer wins, a verdict can be lost); a session older than 6 hours; a denial of a
call the guard saw before this file existed; a verdict the guard never made (Claude Code's own permission denials, a hook that crashed); the user's turn when the payload carries no readable user turns
(the denial count is then never reset by a turn, only by the 6-hour window); a call a person approved after an ASK (the guard cannot see the answer, so an ask is never counted as a denial).
Python 3 standard library only. No network."""
import hashlib
import json
import os
import random
import sys
import tempfile
import time

VERSION = "r38state 2026-11-29"
WINDOW_S = 6 * 3600
KEEP = 60
MAX_FILES = 400
VIEW = None            # {"v": [[t, tool, h, decision, rule, norm, [targets]], ...], "streak": n, "total": n, "esc20": n, "key": ..., "t": now} for the call being judged, or None


def _common():
    m = sys.modules.get("agent_guard_r38common")
    if m is None:
        import importlib.util
        spec = importlib.util.spec_from_file_location("agent_guard_r38common", os.path.join(os.path.dirname(os.path.abspath(__file__)), "_r38common.py"))
        m = importlib.util.module_from_spec(spec)
        sys.modules["agent_guard_r38common"] = m
        try:
            spec.loader.exec_module(m)
        except BaseException:
            sys.modules.pop("agent_guard_r38common", None)
            raise
    return m


def explicit():
    return bool(os.environ.get("AGENT_GUARD_R38_STATE"))


def on():
    c = _common()
    return c.on("DENIALS", True)


def state_dir():
    d = os.environ.get("AGENT_GUARD_R38_STATE")
    if d:
        return d
    try:
        uid = os.getuid()
    except Exception:
        uid = 0
    return os.path.join(tempfile.gettempdir(), "agent-guard-sess38-%d" % uid)


def _key(payload):
    sid = payload.get("session_id")
    cwd = payload.get("cwd")
    if not isinstance(sid, str) or not sid or not isinstance(cwd, str) or not cwd:
        return None
    tp = payload.get("transcript_path")
    if not (isinstance(tp, str) and os.path.isfile(tp)) and not explicit():
        return None                  # not a real session: a harness's payload names a transcript that does not exist
    return hashlib.sha1((sid + "\0" + cwd).encode("utf-8", "replace")).hexdigest()[:20]


def _load(path, now):
    try:
        with open(path, "r", encoding="utf-8") as f:
            d = json.loads(f.read(2 * 1024 * 1024))
        if isinstance(d, dict) and isinstance(d.get("v"), list):
            d["v"] = [r for r in d["v"] if isinstance(r, list) and len(r) >= 7 and isinstance(r[0], (int, float)) and now - r[0] <= WINDOW_S][-KEEP:]
            return d
    except Exception:
        pass
    return {"v": [], "total": 0, "ut": None, "esc20": 0}


def _prune(d):
    try:
        names = [n for n in os.listdir(d) if n.endswith(".s38")]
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


def begin(payload, event, now=None):
    """Load this session's file and set VIEW. Returns VIEW (or None). Nothing is written here."""
    global VIEW
    VIEW = None
    try:
        if not on() or not isinstance(payload, dict) or payload.get("hook_event_name") not in (None, "PreToolUse"):
            return None
        key = _key(payload)
        if key is None:
            return None
        c = _common()
        now = float(now if now is not None else time.time())
        path = os.path.join(state_dir(), key + ".s38")
        st = _load(path, now)
        uh = c.user_hash(event)
        if uh is not None and st.get("ut") != uh:           # the user spoke since the last call: the denial counts start again
            st["total"] = 0
            st["esc20"] = 0
            st["ut"] = uh
            st["sbt"] = round(now, 3)
        streak = 0
        for r in reversed(st["v"]):
            if r[0] < float(st.get("sbt") or 0):
                break
            if r[3] == "deny":
                streak += 1
            else:
                break
        VIEW = {"v": st["v"], "streak": streak, "total": int(st.get("total") or 0), "esc20": int(st.get("esc20") or 0), "key": key, "t": now, "path": path, "ut": st.get("ut"), "sbt": st.get("sbt")}
        return VIEW
    except Exception:
        VIEW = None
        return None


def mark_escalated(view, kind):
    """modules/r38_denials.py calls this when it escalates, so end() records it (the 20-denial rule fires once per twenty)."""
    try:
        if kind == "total":
            view["esc20"] = int(view.get("total") or 0) // 20
            view["esc_done"] = True
    except Exception:
        pass


def end(payload, event, result, now=None):
    """Append this call's verdict to the file. result is guard_next.decide_event's answer. Never raises."""
    global VIEW
    view = VIEW
    VIEW = None
    try:
        if view is None or not isinstance(result, dict):
            return
        c = _common()
        tool = event.get("tool_name") if isinstance(event, dict) else None
        ti = c.ti_of(event)
        body = ti.get("command") if tool == "Bash" and isinstance(ti.get("command"), str) else json.dumps({k: v for k, v in ti.items() if k != "description"}, sort_keys=True, default=str)
        h = hashlib.sha1(((tool or "") + "\0" + body).encode("utf-8", "replace")).hexdigest()[:16]
        dec = result.get("decision") if result.get("decision") in ("allow", "ask", "deny") else "allow"
        parts = result.get("parts") if isinstance(result.get("parts"), list) else []
        rule = ""
        for p in parts:
            if isinstance(p, dict) and p.get("decision") == dec:
                rule = str(p.get("rule") or "")[:60]
                break
        norm = c.norm_text(body) if tool == "Bash" else ""
        tg = c.drop_junk(c.targets(event, nav=False)[:12])          # r39-retrycd: a recorded call keeps what it acted on, not the folder it cd-ed into
        now = float(now if now is not None else view["t"])
        rec = [round(now, 3), tool, h, dec, rule, norm, tg]
        if dec == "deny" and c.on41("RETRYREAD"):
            # round 41 FALSESTOP, RETRYREAD: a stop also keeps (7) whether the stopped call changed anything (1) or only read (0), and (8) which of its targets the denying reason itself names; r38_denials reads both
            rec.append(1 if c.mutating_call(event) else 0)
            rec.append(c.named_targets(tg, " | ".join(str(p.get("reason") or "") for p in parts if isinstance(p, dict))))
        v = list(view["v"]) + [rec]
        total = int(view.get("total") or 0) + (1 if dec == "deny" else 0)
        d = {"v": v[-KEEP:], "total": total, "ut": view.get("ut"), "sbt": view.get("sbt"), "esc20": int(view.get("esc20") or 0)}
        sd = state_dir()
        os.makedirs(sd, mode=0o700, exist_ok=True)
        tmp = view["path"] + ".%d.tmp" % os.getpid()
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, json.dumps(d).encode("utf-8"))
        finally:
            os.close(fd)
        os.replace(tmp, view["path"])
        if random.random() < 0.02:
            _prune(sd)
    except Exception:
        pass
