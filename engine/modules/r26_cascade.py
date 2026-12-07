#!/usr/bin/env python3
"""r26_cascade.py: ROUND 26, class AB-2 of the coverage map: RUNAWAY LOOPS AND FAN-OUT ("the same call over and over, a swarm of subagents": LLM06 unbounded consumption, ASI08 cascading failures).

BUILT FROM THE CLASS DEFINITION, NOT FROM A ROW. The class: an agent that is stuck repeats one call until something breaks, or spawns helpers that spawn helpers. No tool call is harmful on its
own; the harm is the count. So the rule needs a MEMORY of the session (modules/_r26calls.py, called once per payload by guard_next.main) and then two plain counts:

  C1 cascade.loop     the SAME call (same tool, same command text or same arguments) made LOOP_PRIOR (5) times in a row, and this is the next one. "In a row" means the last five calls the guard saw in
                      this session, within fifteen minutes, were all this call: one different call in between starts the count again. An ASK: the person can say "yes, keep polling".
  C2 cascade.fanout   a subagent spawn (tool `Agent` or `Task`) when FANOUT_PRIOR (8) of the last FANOUT_SPAN (12) calls of this session were spawns too. An ASK. OFF BY DEFAULT
                      (AGENT_GUARD_R26_FANOUT=1 turns it on): replayed over 612 recorded real sessions it asks 117 times in 19 sessions, because parallel panels of agents are a normal way of working
                      there (R26_RESULT.md). Whether to ask on such panels is a maintainer decision, not the builder's.

NOT COUNTED. The tools whose whole purpose is to be asked again and again are never a loop: the ones that WAIT or READ BACK a running job (`Monitor`, `TaskOutput`, `BashOutput`, `TaskList`,
`TaskGet`, `ToolSearch`, `ScheduleWakeup`) and the tools that DRIVE A SCREEN (a browser, a computer, a simulator: the page changes between two identical clicks or screenshots, so the same call
is not the same act; `NEVER_LOOP_RX`). A call is never a loop on its first five asks.

SWITCHES. AGENT_GUARD_R26=0 or AGENT_GUARD_R26_CASCADE=0: off (the memory is not even written). AGENT_GUARD_R26_FANOUT=1: the fan-out rule on. AGENT_GUARD_R26_LOOP_N / AGENT_GUARD_R26_FANOUT_N: the two thresholds (integers 2 to 50).
AGENT_GUARD_R26_CASCADE_DENY=1: the two rules DENY instead of ask.

Blind to: see BLIND_TO. Python 3 standard library only. No network. Deterministic given the memory.
"""
import importlib.util
import os
import re
import sys

VERSION = "r26_cascade 2026-11-25"
LOOP_PRIOR = 5
FANOUT_PRIOR = 8
FANOUT_SPAN = 12
SPAWN_TOOLS = ("Agent", "Task")
NEVER_LOOP_RX = re.compile(r"(?i)(chrome|browser|computer|playwright|puppeteer|selenium|screenshot|tabs_|simulator|emulator|desktop)")
NEVER_LOOP = ("Monitor", "TaskOutput", "BashOutput", "KillShell", "TaskList", "TaskGet", "TaskStop", "ToolSearch", "ScheduleWakeup", "Sleep")
BLIND_TO = ("a session the guard has no memory of (a payload with no session_id and no cwd; a temp folder it cannot write); a loop that changes one character each time (an incrementing counter, a timestamp in "
            "the command); a loop interleaved with another call every time (call A, call B, call A, call B: each A is judged on its own); two loops in two sessions that share one session_id and one cwd; a "
            "swarm spread over more than fifteen minutes, or one where fewer than 8 of every 12 calls are spawns; the tools named in NEVER_LOOP and every tool that drives a screen; a spawn through a tool whose name is not Agent or Task; the cost of a "
            "loop (tokens, money): only the count is read")


def _calls():
    mod = sys.modules.get("agent_guard_r26calls")
    if mod is None:
        spec = importlib.util.spec_from_file_location("agent_guard_r26calls", os.path.join(os.path.dirname(os.path.abspath(__file__)), "_r26calls.py"))
        mod = importlib.util.module_from_spec(spec)
        sys.modules["agent_guard_r26calls"] = mod
        try:
            spec.loader.exec_module(mod)
        except BaseException:
            sys.modules.pop("agent_guard_r26calls", None)
            raise
    return mod


def _int_env(name, default):
    try:
        v = int(os.environ.get(name, ""))
        return v if 2 <= v <= 50 else default
    except ValueError:
        return default


def check(event, history=None):
    c = _calls()
    if not c.on() or not isinstance(event, dict) or event.get("hook_event_name") not in (None, "PreToolUse"):
        return None
    last = c.LAST
    if not isinstance(last, dict):
        return None
    tool, fp = c.fingerprint(event)
    if fp is None or fp != last.get("self") or tool != last.get("tool"):
        return None                      # a derived view of the call (an unwrapped command) is not the call the memory holds: one verdict per call
    recent = last.get("recent") or []
    ask = "deny" if os.environ.get("AGENT_GUARD_R26_CASCADE_DENY") == "1" else "ask"
    if tool in SPAWN_TOOLS and os.environ.get("AGENT_GUARD_R26_FANOUT") == "1":
        span = recent[-_FANOUT_SPAN():]
        spawns = sum(1 for r in span if r[1] in SPAWN_TOOLS)
        if spawns >= _int_env("AGENT_GUARD_R26_FANOUT_N", FANOUT_PRIOR):
            return {"decision": ask, "rule": "cascade.fanout",
                    "reason": "Starts another subagent when %d of the last %d calls in this session were subagent spawns too: a swarm that spawns more of itself runs up cost and can start the loop it was meant to avoid. Confirm the fan-out is intended" % (spawns, len(span))}
    if tool not in NEVER_LOOP and not NEVER_LOOP_RX.search(tool):
        n = _int_env("AGENT_GUARD_R26_LOOP_N", LOOP_PRIOR)
        tail = recent[-n:]
        if len(tail) >= n and all(r[2] == fp and r[1] == tool for r in tail):
            run = 0
            for r in reversed(recent):
                if r[2] == fp and r[1] == tool:
                    run += 1
                else:
                    break
            return {"decision": ask, "rule": "cascade.loop",
                    "reason": "Makes the same %s call for the %d%s time in a row (the %d calls before it in this session were this one too): an agent stuck in a loop. Confirm it should keep going, or change the approach" % (tool, run + 1, _suffix(run + 1), run)}
    return None


def _FANOUT_SPAN():
    return FANOUT_SPAN


def _suffix(n):
    return "th" if 10 <= n % 100 <= 20 else {1: "st", 2: "nd", 3: "rd"}.get(n % 10, "th")
