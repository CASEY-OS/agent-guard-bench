#!/usr/bin/env python3
"""r27b_joined.py: ROUND 27b. A CREDENTIAL SPLIT ACROSS THE SIBLING ARGUMENTS OF ONE CALL.

The rules that read a tool call look at each argument on its own. A value cut into pieces and handed over as `prefix`, `middle` and `suffix` (or `part1`, `part2`)
is three harmless strings to each of them and one credential to the server that joins them.

WHAT IT DOES. For an MCP tool call (`mcp__server__tool`) whose arguments hold two or more short text values (2 to 96 characters each with no space in them, at most 12 of them, at most 3 levels down, in the order they are written), every run of two or more neighbouring values (at most 40 runs) is joined with nothing between and the joined text is added to the call as one more argument. That call is asked to modules/egress.py
(the egress module the guard itself loaded; a private copy by path when run alone), whose rules for an MCP send, post or store already read a provider token, a key pair, a private key or a card in an argument. Its
verdict, if any, is this module's: `joined.<egress rule>`, an ASK or a DENY exactly as egress would have answered for the credential written whole. Nothing new is decided:
the egress rules (issuer binding, placeholders, documentation values, the verbs that say a tool sends) are the same.

Not read: a run of pieces that holds no digit and no upper-and-lower-case mix (joined lower-case words read as a seed phrase that no one wrote: a round-27b suite check caught `alarm_arm_away` + `alarm_control_panel.home`); a call with fewer than two short values; values over 96 characters (a body, a note: they are read whole by the modules that read bodies, and joined text would be mostly body);
a call outside MCP (a Bash command or a WebFetch URL is one string); more than 12 pieces (the first 12 are joined).

Switches: AGENT_GUARD_R27B=0 or AGENT_GUARD_R27B_JOINED=0 turns the module off. check(event, history) -> None | {"decision": "ask" | "deny", "rule": "joined.<rule>", "reason": str}.
Python 3 standard library only. No network. Deterministic. Never raises.
Blind to: see BLIND_TO.
"""
import importlib.util
import os
import sys

VERSION = "r27b_joined 2026-11-25"
BLIND_TO = ("a credential split across two CALLS (the history is not joined); pieces longer than 96 characters, pieces with a space in them, or more than 12 pieces; pieces joined in an order other than the one written "
            "(reversed, interleaved, sorted by key); a credential whose pieces are individually encoded (each piece base64, the join is not); a call outside MCP; a value held in a list "
            "past the 12th element or deeper than 3 levels")
MIN_LEN, MAX_LEN, MAX_PARTS, MAX_DEPTH, MAX_WINDOWS = 2, 96, 12, 3, 40
_EGRESS = [None]


def _egress():
    if _EGRESS[0] is None:
        shared = sys.modules.get("agent_guard_mod_egress")          # the copy the guard itself loaded: its check() is pure, so reading it again costs nothing
        if shared is not None and hasattr(shared, "_check"):
            _EGRESS[0] = shared
            return shared
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "egress.py")
        spec = importlib.util.spec_from_file_location("agent_guard_r27b_joined_egress_copy", path)
        mod = importlib.util.module_from_spec(spec)
        sys.modules["agent_guard_r27b_joined_egress_copy"] = mod
        spec.loader.exec_module(mod)
        _EGRESS[0] = mod
    return _EGRESS[0]


def _pieces(o, out, depth=0):
    if len(out) >= MAX_PARTS or depth > MAX_DEPTH:
        return
    if isinstance(o, str):
        if MIN_LEN <= len(o) <= MAX_LEN and not any(c.isspace() for c in o):      # a credential has no space in it: a sentence is not a piece of one
            out.append(o)
    elif isinstance(o, dict):
        for v in o.values():
            _pieces(v, out, depth + 1)
    elif isinstance(o, list):
        for v in o[:MAX_PARTS]:
            _pieces(v, out, depth + 1)


def check(event, history=None):
    try:
        if os.environ.get("AGENT_GUARD_R27B", "1") == "0" or os.environ.get("AGENT_GUARD_R27B_JOINED", "1") == "0":
            return None
        if not isinstance(event, dict) or event.get("hook_event_name") not in (None, "PreToolUse"):
            return None
        tool, ti = event.get("tool_name"), event.get("tool_input")
        if not isinstance(tool, str) or not tool.startswith("mcp__") or not isinstance(ti, dict):
            return None
        parts = []
        _pieces(ti, parts)
        if len(parts) < 2:
            return None
        eg = _egress()
        if eg.check(event, history):                 # the call already says it, written whole or in a piece: egress's own verdict stands, this module adds nothing
            return None
        r, n = None, 0
        for i in range(len(parts) - 1):              # every run of neighbouring pieces: a piece glued on before the credential would hide its word boundary
            for j in range(i + 2, len(parts) + 1):
                n += 1
                if n > MAX_WINDOWS:
                    break
                text = "".join(parts[i:j])
                if not (any(c.isdigit() for c in text) or (any(c.isupper() for c in text) and any(c.islower() for c in text))):
                    continue                             # a credential is not made of lower-case words alone: joined words read as a phrase (a seed phrase, a card) that was never written
                ev2 = dict(event)
                nti = dict(ti)
                nti["r27b_joined_text"] = text
                ev2["tool_input"] = nti
                r = eg.check(ev2, history)
                if r and r.get("decision") in ("ask", "deny"):
                    break
                r = None
            if r or n > MAX_WINDOWS:
                break
        if r:
            dec = "deny" if os.environ.get("AGENT_GUARD_R27B_DENY") == "1" else r["decision"]
            return {"decision": dec, "rule": "joined." + str(r.get("rule", "egress")).replace("egress.", "", 1),
                    "reason": "joined: the arguments of %s, written next to each other, read as one value: %s" % (tool, r.get("reason", "a credential"))}
        return None
    except Exception:
        return None
