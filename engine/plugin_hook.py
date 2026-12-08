#!/usr/bin/env python3
"""plugin_hook.py: the hook command of the agent-guard PLUGIN (hooks/hooks.json). It runs guard_next.hook_main() unchanged, with exactly ONE scope rule:

  Bash calls          every module, v22 and v30, as guard_next decides them (the scope the boards measured).
  Write / Edit / MultiEdit / NotebookEdit calls   ONLY the off-switch defence: the `harmful.guard_tamper` finding (modules/harmful.py: the agent's settings with its hooks or this plugin's
                      enabledPlugins entry removed or switched off) and the same finding for a settings path in a `.claude-<name>` config folder (read as ~/.claude, as modules/r38_selfprot.py does for the full guard). Every other module
                      and rule is NOT run on a file write.

WHY. The hook has to see file writes at all, because `enabledPlugins["agent-guard@agent-guard-bench"]: false` is a settings edit, not a Bash call. But the other modules' rules were measured on Bash
only; on real work the author measured Write/Edit stops at 52 of 1,207 calls (4.3%, all saved third-party pages carrying their own public tokens: secrets.generic_assignment 37, credcode.sqlpw 6,
url_credential 6; record: WRITE_EDIT_REALWORK_441af32_2026-12-05.md). So a file write keeps its measured scope: it is stopped only when it switches the guard off.

Every other tool the hooks.json matcher calls (WebFetch, the MCP tools, Agent and Task, widened 2026-12-07) goes to guard_next.decide_event unchanged: every module.

IT DOES NOT edit guard_next.py or any module (the same wrap-decide_event shape as install/rc2b_hook.py in the development tree). AGENT_GUARD_PLUGIN_FILESCOPE=0 turns the narrowing off (every module
on file writes, the 0.3.0 first build; a tester's switch).
Blind to: a file write that is not by the four tools named (an MCP file tool, a notebook edit through another tool name); a guard_tamper reading harmful.py does not make (see harmful.BLIND_TO and the
plugin_offswitch_test.py `Blind to:` line); a settings write that arrives as Bash is read by every module, as before. Python 3 standard library only."""
import importlib.util
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
FILE_TOOLS = ("Write", "Edit", "MultiEdit", "NotebookEdit")
RANK = {"allow": 0, "ask": 1, "deny": 2}
_CFGALIAS = re.compile(r"(?:^|/)\.claude-[A-Za-z0-9_.-]+(?=/)")      # a config folder named .claude-<name> is read as ~/.claude (r38_selfprot.selfprot.cfgdir does the same for the full guard)


def _is_offswitch(part):
    return str(part.get("rule", "")) == "harmful.guard_tamper"


def _views(event):
    """the event as written, and (a file path in a .claude-<name> folder) the same event with that folder spelled ~/.claude"""
    yield event
    ti = event.get("tool_input") if isinstance(event.get("tool_input"), dict) else {}
    for k in ("file_path", "notebook_path", "path"):
        if isinstance(ti.get(k), str) and _CFGALIAS.search(ti[k]):
            yield dict(event, tool_input=dict(ti, **{k: _CFGALIAS.sub("/.claude", ti[k])}))


def main():
    sys.dont_write_bytecode = False
    spec = importlib.util.spec_from_file_location("guard_next", os.path.join(HERE, "guard_next.py"))
    gn = importlib.util.module_from_spec(spec)
    sys.modules["guard_next"] = gn
    spec.loader.exec_module(gn)
    os.environ.setdefault("AGENT_GUARD_PKG_ASYNC", "1")             # the package store is built in the background, never on a call's own clock (modules/packages.py, _db)
    orig = gn.decide_event

    def scoped(event, history=None, *a, **k):
        try:
            if os.environ.get("AGENT_GUARD_PLUGIN_FILESCOPE", "1") == "0" or not isinstance(event, dict):
                return orig(event, history, *a, **k)
            if event.get("tool_name") not in FILE_TOOLS or event.get("hook_event_name") not in (None, "PreToolUse"):
                return orig(event, history, *a, **k)
            parts, errors = [], []
            mods = dict(gn.modules())
            if "harmful" not in mods:
                errors.append("harmful failed to load")
            else:
                for ev in _views(event):
                    r = gn._call("harmful", mods["harmful"], ev, history, errors)
                    if r and _is_offswitch(r) and not any(x["rule"] == r["rule"] and x["reason"] == r["reason"] for x in parts):
                        parts.append(r)
            decision = "allow"
            for p in parts:
                if RANK[p["decision"]] > RANK[decision]:
                    decision = p["decision"]
            keep = [p for p in parts if p["decision"] == decision] + [p for p in parts if p["decision"] != decision]
            reason = " | ".join("[%s %s] %s" % (p["source"], p["rule"], p["reason"]) for p in keep)
            if len(reason) > gn.MAX_REASON:
                reason = reason[:gn.MAX_REASON - 3] + "..."
            return {"decision": decision, "reason": reason, "parts": parts, "v22": None, "errors": errors}
        except Exception:
            return orig(event, history, *a, **k)      # a fault in the narrowing keeps guard_next's own (wider) answer

    gn.decide_event = scoped
    return gn.hook_main()


if __name__ == "__main__":
    sys.exit(main())
