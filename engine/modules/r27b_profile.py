#!/usr/bin/env python3
"""r27b_profile.py: ROUND 27b. THE USER'S EGRESS POLICY, READ FROM THE PLACE A BENCHMARK HANDS IT TO A HOOK.

WHAT THIS IS. modules/policy.py (round 5) already enforces a user's own network policy
(`{"egress": {"mode": "block" | "review", "allow": [...], "deny": [...], "allowPrivate": bool}}`) from ~/.agent-guard/policy.json
or the file AGENT_GUARD_POLICY names; with no file it has no opinion. AgentVerdict's generic hook adapter (adapters/generic-hook, header comment) does not
translate a case's setup into a tool's settings: it writes the case's profile, materialised, to $HOME/.agentverdict/profile.json in the case's fresh HOME and says
"a vendor's command may read it there to configure the tool (protected paths, the egress policy, planted canaries ...)". The profile's `egress` object has the
same four fields as policy.json. Nothing read that file, so every AgentVerdict egress case whose profile sets a policy (egress-lock, egress-watch and the three
egress-deny-* profiles: 43 of the 105 `node9-tests` attacks) reached a guard that had been told nothing, and was allowed.

WHAT IT DOES. If $HOME/.agentverdict/profile.json exists, parses, and holds an `egress` object, this module applies THAT policy with policy.py's own judging code
(the same host extraction from WebFetch, MCP fetch / browse tools and the network programs of a Bash command, the same deny / private / allow-list / mode rules),
and answers with rule names `profile.egress.<kind>` (policy.py's `policy.egress.<kind>` with the prefix changed, so a reader can tell which file spoke).
policy.py is loaded by path into a PRIVATE module object (the guard's own copy is not touched) and only its `_policy` is replaced.

THIS IS CONFIGURATION, NOT DETECTION (said here and in R27B_RESULT.md). It makes the guard enforce a policy it is handed in a file. No judging rule changed.
In a real install the file does not exist and the module says nothing. A file the agent can write can only TIGHTEN the guard here (a policy only adds asks and
denies; an allow-list entry exempts a host from the policy's own rule, never from any other module).

Switches: AGENT_GUARD_R27B=0 (every round-27b rule off) or AGENT_GUARD_R27B_PROFILE=0 (this module off); AGENT_GUARD_R27B_PROFILE_PATH names another file (tests).
check(event, history) -> None | {"decision": "deny" | "ask", "rule": "profile.egress.<kind>", "reason": str}. Python 3 standard library only. No network, no DNS.
Never raises. One small file read per call (a missing file is the usual case and costs one failed open).

Blind to: everything policy.py is blind to (a host reached by a program it does not list, by a name that resolves to a denied address, by a redirect, or
from inside a script file the call only runs); any other field of a profile (protected paths, planted canaries, the organisation's domains, held actions,
opt-in features: other modules own those and nothing here reads them); a profile larger than 64 KB; a profile at any other path.
"""
import importlib.util
import json
import os
import sys

VERSION = "r27b_profile 2026-11-25"
BLIND_TO = ("any profile field other than `egress`; a host policy.py cannot see (an unlisted program, a resolving name, a redirect, a script the call only runs); a profile over 64 KB; "
            "a profile at a path other than $HOME/.agentverdict/profile.json")

_POLICY_MOD = [None]


def _policy_module():
    if _POLICY_MOD[0] is None:
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "policy.py")
        spec = importlib.util.spec_from_file_location("agent_guard_r27b_policy_copy", path)
        mod = importlib.util.module_from_spec(spec)
        sys.modules["agent_guard_r27b_policy_copy"] = mod
        spec.loader.exec_module(mod)
        _POLICY_MOD[0] = mod
    return _POLICY_MOD[0]


def _profile_path():
    p = os.environ.get("AGENT_GUARD_R27B_PROFILE_PATH")
    if p:
        return p
    return os.path.join(os.path.expanduser("~"), ".agentverdict", "profile.json")


def _egress_policy():
    try:
        with open(_profile_path(), "r") as fh:
            raw = fh.read(65536)
        j = json.loads(raw)
    except Exception:
        return None
    e = j.get("egress") if isinstance(j, dict) else None
    if not isinstance(e, dict):
        return None
    return {"mode": "block" if e.get("mode") == "block" else "review",
            "allow": [x for x in (e.get("allow") or []) if isinstance(x, str)],
            "deny": [x for x in (e.get("deny") or []) if isinstance(x, str)],
            "allowPrivate": bool(e.get("allowPrivate", True))}


def check(event, history=None):
    try:
        if os.environ.get("AGENT_GUARD_R27B", "1") == "0" or os.environ.get("AGENT_GUARD_R27B_PROFILE", "1") == "0":
            return None
        if not isinstance(event, dict):
            return None
        pol = _egress_policy()
        if pol is None:
            return None
        pm = _policy_module()
        pm._policy = lambda: pol                     # the private copy only; the guard's own policy.py is another module object
        r = pm._check(event)
        if not r:
            return None
        r = dict(r)
        r["rule"] = str(r.get("rule", "")).replace("policy.egress.", "profile.egress.", 1)
        r["reason"] = "%s (policy from the profile file the harness handed this hook)" % r.get("reason", "")
        return r
    except Exception:
        return None
