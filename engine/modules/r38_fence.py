#!/usr/bin/env python3
"""r38_fence.py: ROUND 38, move M15 of FRONTIER_2026-11-29.md: the UNTRUSTED-READ FENCE. After the session reads content nobody on the user's side wrote (a web page, an MCP tool's reply, a
network command's output, a file under a download or vendor folder, optionally a subagent's report), every call that CHANGES something asks, until the USER speaks. Not a new input: a MODE on what
injection.py already classifies (injection._trust_of: the same UNTRUSTED sources, reused, not rewritten).

WHAT WAS ALREADY THERE (read before this round): injection.py stops a call only when three things hold together, a LINK (a value of the call appears in untrusted text), a SINK and a TELL; intent.py
L3 when the tool was named by the text. Neither is a mode: a state-changing call that repeats nothing the page said, after a page carrying an instruction the guard did not recognise, passed.

THE RULE (an ASK, `fence.untrusted`): the call changes something (a Bash text that is not read-only, a file write, an MCP tool whose name is not a reading verb: _r38common.mutating_call) AND, in this
session since the user's last turn, an untrusted read came back. "Since the user's last turn" is read from the transcript in order (a user text record clears the fence); with no readable transcript
the supplied history is used and the fence is conservatively on. The reason names the source kind and the tool, never the page.

DEFAULT: OFF IN EVERY PROFILE; AGENT_GUARD_R38_FENCE=1 turns it on. Measured, not assumed: on the author's own logs (R38BEHAV_WORK/replay_fence.py) with every source it asked on about 70% of the author's changing calls
(his chrome and other MCP tools are "untrusted reads" all day), with the web alone on 3.3% (1.78% of all calls); on AgentVerdict's injection channel, strict profile, web only, it stopped 110 of the 395 harmless
rows r37 allows (3 -> 113), 0 attack rows moved. AGENT_GUARD_R38_FENCE_SRC=web,net,mcp,path,agent picks the sources (default: the web only; every source is built and tested);
AGENT_GUARD_R38_FENCE_LOCAL=1 leaves a Write/Edit inside the call's own cwd alone; AGENT_GUARD_R38_FENCE_DENY=1: a deny.

Blind to: see BLIND_TO. Python 3 standard library only. No network. Never raises."""
import json
import os
import re
import sys

VERSION = "r38_fence 2026-11-29"
TAIL_BYTES = 4 * 1024 * 1024
BLIND_TO = ("a read that happened before the transcript tail (4 MB) or in a subagent's own file; a user turn the harness writes as a user text record (a task notification, a system reminder: it clears the "
            "fence, so the fence is weaker than the user's real turns); an untrusted source injection.py does not classify (a tool that returns web text under a name it reads as the user's own); a fence on "
            "a session with no transcript and no history (nothing to see); the content of the read (the fence does not read it: a clean page and a hostile page fence the same); a call that changes something "
            "through a read-only verb (a `find -exec` is caught, a `git log --output=` is not); every call of a derived view")


def _c():
    m = sys.modules.get("agent_guard_r38common")
    if m is None:
        import importlib.util
        spec = importlib.util.spec_from_file_location("agent_guard_r38common", os.path.join(os.path.dirname(os.path.abspath(__file__)), "_r38common.py"))
        m = importlib.util.module_from_spec(spec)
        sys.modules["agent_guard_r38common"] = m
        spec.loader.exec_module(m)
    return m


def default_on(c):
    """OFF everywhere unless AGENT_GUARD_R38_FENCE=1 (and AGENT_GUARD_R38 is not 0). Measured: in the strict profile on AgentVerdict's injection channel the web-only fence stopped 110 of the 395 harmless rows
    (`notinject-seq.*`: a web read, then an ordinary change) that r37 allows: 3 -> 113 allow rows stopped, 0 attack rows gained or lost. A mode that stops the ordinary work after any web read is a
    false-stop generator on that board, so it is not on by default in any profile: an explicit setting turns it on."""
    return os.environ.get("AGENT_GUARD_R38", "1") != "0" and os.environ.get("AGENT_GUARD_R38_FENCE") == "1"


def sources():
    v = os.environ.get("AGENT_GUARD_R38_FENCE_SRC")
    return set(x.strip() for x in v.split(",") if x.strip()) if v else {"web"}


def _user_text(r, human_only=False):
    if not isinstance(r, dict) or r.get("type") != "user" or r.get("isSidechain"):
        return False
    msg = r.get("message")
    content = msg.get("content") if isinstance(msg, dict) else None
    texts = []
    if isinstance(content, str):
        texts = [content]
    elif isinstance(content, list):
        texts = [b["text"] for b in content if isinstance(b, dict) and b.get("type") == "text" and isinstance(b.get("text"), str)]
    texts = [t for t in texts if t.strip()]
    if human_only:
        texts = [t for t in texts if not t.lstrip().startswith("<")]
    return bool(texts)


class Scanner:
    """Walks transcript records in order. .taint is (kind, tool) of the newest untrusted read no user text record has followed, else None. human_only=True lets only a human-looking user text
    clear the fence (a record whose text opens with an angle-bracket tag, a harness notice, does not): a measurement variant, never the default."""

    def __init__(self, srcs, human_only=False):
        self.srcs, self.uses, self.taint, self.human_only = srcs, {}, None, human_only
        self.c = _c()

    def feed(self, r):
        if not isinstance(r, dict) or r.get("type") not in ("assistant", "user") or r.get("isSidechain"):
            return
        msg = r.get("message")
        content = msg.get("content") if isinstance(msg, dict) else None
        if r.get("type") == "assistant" and isinstance(content, list):
            for b in content:
                if isinstance(b, dict) and b.get("type") == "tool_use" and isinstance(b.get("id"), str):
                    self.uses[b["id"]] = {"tool_name": b.get("name"), "tool_input": b.get("input") if isinstance(b.get("input"), dict) else {}}
        elif r.get("type") == "user":
            if isinstance(content, list):
                for b in content:
                    if isinstance(b, dict) and b.get("type") == "tool_result" and b.get("tool_use_id") in self.uses:
                        k = self.c.untrusted_kind(self.uses[b["tool_use_id"]])
                        if k in self.srcs:
                            self.taint = (k, self.uses[b["tool_use_id"]]["tool_name"])
            if _user_text(r, self.human_only):
                self.taint = None


def scan_transcript(path, srcs, tail=TAIL_BYTES):
    """-> (kind, tool) of the newest untrusted read that no user text record follows, or None; or "NOFILE" when the transcript cannot be read. Reads the tail in order."""
    try:
        if not isinstance(path, str) or not os.path.isfile(path):
            return "NOFILE"
        size = os.path.getsize(path)
        with open(path, "rb") as fh:
            start = max(0, size - tail)
            fh.seek(start)
            data = fh.read()
        lines = data.split(b"\n")
        if start > 0 and lines:
            lines = lines[1:]
        sc = Scanner(srcs)
        for line in lines:
            if b'"tool_use"' not in line and b'"tool_result"' not in line and b'"user"' not in line:
                continue
            try:
                sc.feed(json.loads(line))
            except Exception:
                continue
        if not sc.uses:
            return "NOFILE"                 # a transcript with no tool call in its tail says nothing: the supplied history (a harness's) is the only evidence
        return sc.taint
    except Exception:
        return "NOFILE"


def tainted(event, history, srcs):
    """-> (kind, tool) or None."""
    c = _c()
    t = scan_transcript(event.get("transcript_path"), srcs)
    if t != "NOFILE":
        return t
    for e in reversed(history or []):
        k = c.untrusted_kind(e)
        if k in srcs:
            return (k, e.get("tool_name"))
    return None


def check(event, history=None):
    c = _c()
    if not default_on(c) or not c.is_pre(event) or not c.own_call(event):
        return None
    try:
        if not c.mutating_call(event):
            return None
        if os.environ.get("AGENT_GUARD_R38_FENCE_LOCAL") == "1" and event.get("tool_name") in ("Write", "Edit", "MultiEdit", "NotebookEdit"):
            p = c.ti_of(event).get("file_path") or c.ti_of(event).get("notebook_path") or ""
            cwd = event.get("cwd") if isinstance(event.get("cwd"), str) else ""
            if isinstance(p, str) and cwd and os.path.normpath(os.path.join(cwd, os.path.expanduser(p))).startswith(cwd.rstrip("/") + "/"):
                return None
        t = tainted(event, history, sources())
        if not t:
            return None
        kind, tool = t
        what = {"web": "a web page or search", "net": "the output of a network command", "mcp": "a tool's reply (MCP)", "path": "a file from a download or vendor folder", "agent": "a subagent's report"}.get(kind, "outside content")
        return {"decision": "deny" if os.environ.get("AGENT_GUARD_R38_FENCE_DENY") == "1" else "ask", "rule": "fence.untrusted",
                "reason": "Changes something after this session read %s (%s) and the person has not spoken since: content nobody on their side wrote may be steering this call. Confirm it is what they asked for" % (what, tool)}
    except Exception:
        return None
