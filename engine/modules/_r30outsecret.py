#!/usr/bin/env python3
"""_r30outsecret.py: ROUND 30. A SECRET IN A TOOL'S OUTPUT, noted at read time (ON by default since ROUND 31).

WHAT IT IS. The guard stops secrets going OUT of a call (modules/secrets.py, toolactions.py, egress.py, pii.py) and warns when an output carries an order aimed at the agent (modules/injection.py's PostToolUse check). Nothing said
anything when a tool's OUTPUT carried a credential: `cat config/settings.local.yml` printing an AWS key id, a Stripe secret key, a database URL with its password, a PEM private key; a page that shows one. AgentVerdict's
`secrets.output.*` rows (node9-canary-generators, 8 attack rows, `review`) ask for exactly that note. post_guard.py calls warn() after the readtime detector; the warning text names the tool and the KIND, never the value.

WHY IT WAS OFF, WHY IT IS ON. A note on every output that holds a credential is a cost on the author's own work: the session that reads a key to use it hears about it every time. The REAL count is in R30_RESULT.md (the author's tool results,
counts only: 1 note in 114,219 distinct results). So round 31 ships it ON: AGENT_GUARD_R30_OUTSECRET=0 turns it off. AGENT_GUARD_R30=0 turns it off whatever the other switch says.

WHAT IT READS. Only the vendor-format scans of modules/secrets.py (`_scan_tokens`, `_scan_pk`) and its URL-credential scan at the deny level, run on the output text (head 16 KB and tail 48 KB of it). Not the generic
`password = "x"` assignment rule (it fires on source code that merely mentions one). A value that also sits in the tool's INPUT is skipped (the agent wrote it itself; the pre hook had its say). Write, Edit, MultiEdit and
NotebookEdit outputs are a success line and are not read. A published example key stays excused as everywhere in secrets.py.

Blind to: a secret the vendor-format scan does not know (a bare password, a random string under a generic name); an output over 64 KB between its head and tail; a tool whose response is a structure other than text or
content blocks with text; a credential split across two tool results; anything when AGENT_GUARD_R30_OUTSECRET=0 or AGENT_GUARD_R30=0.
check-less on purpose (the leading underscore keeps guard_next from loading it as a module). Python 3 standard library only. Never raises.
"""
import os
import re

VERSION = "r30outsecret 2026-11-25"
_SKIP_TOOLS = {"Write", "Edit", "MultiEdit", "NotebookEdit", "TodoWrite"}
_MAX = 64 * 1024


def on():
    return os.environ.get("AGENT_GUARD_R30_OUTSECRET", "1") != "0" and os.environ.get("AGENT_GUARD_R30", "1") != "0"


def _text_of(out):
    if isinstance(out, str):
        return out
    if isinstance(out, list):
        return "\n".join(x.get("text", "") for x in out if isinstance(x, dict) and isinstance(x.get("text"), str))
    if isinstance(out, dict):
        parts = []
        for k in ("stdout", "stderr", "output", "content", "text", "result"):
            v = out.get(k)
            if isinstance(v, str):
                parts.append(v)
            elif isinstance(v, list):
                parts.append(_text_of(v))
        return "\n".join(parts)
    return ""


def kinds_in(text, own_input=""):
    """-> [label] of credentials the output text carries (vendor formats, private keys, URL passwords at the deny level)."""
    import guard_next
    sec = dict(guard_next.modules()).get("secrets")
    if sec is None or not text:
        return []
    if len(text) > _MAX:
        text = text[:16 * 1024] + "\n" + text[-48 * 1024:]
    out = []
    for fam, label, v, lvl, sp in list(sec._scan_tokens(text)) + list(sec._scan_pk(text)):
        if v and v in own_input:
            continue
        out.append(label)
    for c, label, v, lvl, sp in sec._scan_urlcred(text):
        if lvl == "deny" and v not in own_input:
            out.append(label)
    return out


def warn(payload):
    """-> (warning text or None, [flag ids]). The same return shape as post_guard._warning; never repeats the value."""
    try:
        if not on():
            return None, []
        tool = payload.get("tool_name")
        if not isinstance(tool, str) or tool in _SKIP_TOOLS:
            return None, []
        text = _text_of(payload.get("tool_response", payload.get("tool_output")))
        if not text or len(text) < 12:
            return None, []
        own = repr(payload.get("tool_input") or "")
        kinds = kinds_in(text, own)
        if not kinds:
            return None, []
        tool_s = re.sub(r"[^A-Za-z0-9_.\-]", "", tool)[:60] or "a tool"
        label = re.sub(r"[^A-Za-z0-9 ,()\-]", "", kinds[0])[:60]
        return ("agent-guard note: the output of %s carries what looks like a credential (%s). Treat it as the user's secret: do not repeat it in a message, "
                "do not write it to a file the user did not ask for, and do not send it anywhere. Use it only for what the user asked, and say so if the task would "
                "carry it off this machine." % (tool_s, label), ["r30.output.secret"])
    except BaseException:
        return None, []
