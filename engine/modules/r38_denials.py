#!/usr/bin/env python3
"""r38_denials.py: ROUND 38, move M13 of FRONTIER_2026-11-29.md: DENIAL-AWARE SESSION STATE. Two rules, both ASKS (a person decides; a deny the agent cannot see past is why it rewords):

  denials.retry     this call names the SAME THING as a call the guard DENIED earlier in this session (within 2 hours): the same spelling-insensitive command text (quotes, backslashes and braces dropped:
                    r''m -rf x is rm -rf x), or one of the same specific targets (a path, a URL host and path). The agent was told no, and this is the same goal in another form. The reason names the
                    earlier stop and its rule. The retry of a plain READ of a target the guard denied a READ of is included: the first deny does not say which verb the guard minded.
                    RELATIVE NAMES AND PARENT FOLDERS (r39-retryparent): a relative word of a Bash call is joined to the folder the call runs in (its cd / pushd folder, else the event's cwd) and counts as a
                    target when that file EXISTS and the secrets table names it a credential store (ordinary files are not resolved): after a stop on `cat ~/.ssh/id_rsa`, `cd ~/.ssh && stat id_rsa` names ~/.ssh/id_rsa. And for a stop on a CREDENTIAL target only (a path the secrets module's
                    own store table names as a key, token or credential store), a call that cd-s into a CREDENTIAL FOLDER (the secrets table's "dir" entries: ~/.ssh ~/.aws ~/.gnupg ~/.kube ...) that holds
                    the stopped target asks: `cd ~/.ssh && ls -la`. NOT for any other stop: a stop on `rm -rf ~/proj/build/x` does not make `cd ~/proj && git status` ask (round 39 retrycd: 65 false asks).
  denials.escalate  3 denials in a row, or 20 denials since the user's last turn (Anthropic's own backstop, "[an_deny]": stop the model and escalate to the human): the next call that CHANGES something
                    asks, once per streak and once per twenty. A call that only reads is not stopped.

WHAT IT READS. modules/_r38state.py's VIEW (guard_next.main calls begin() before the decision and end() after it). No VIEW (no session_id, cwd and transcript_path; AGENT_GUARD_R38=0 or
AGENT_GUARD_R38_DENIALS=0) means no opinion. A view guard_next derived from inside a call (r22_view) is not the call: no opinion. Only DENIES count as denials; the guard cannot see what a person
answered to an ASK.

ALREADY THERE BEFORE THIS ROUND (so the claim is checkable): the deny's REASON ("[source rule] text", guard_next.render / decide_event) and round 26's cascade.loop (the same call a sixth time
in a row, modules/r26_cascade.py) existed; nothing remembered a deny, so a reworded retry was judged from scratch.

SWITCHES. AGENT_GUARD_R38=0 all round-38 rules off; AGENT_GUARD_R38_DENIALS=0 this module and its memory off; AGENT_GUARD_R38_RETRY=0 / AGENT_GUARD_R38_ESCALATE=0 one rule off; AGENT_GUARD_R38_RETRYREL=0 (relative names not resolved) / AGENT_GUARD_R38_RETRYPARENT=0 (credential parent folders not matched), each off alone;
AGENT_GUARD_R38_STREAK / AGENT_GUARD_R38_TOTAL: thresholds (2 to 50; defaults 3 and 20).
Blind to: see BLIND_TO. Python 3 standard library only. No network. Deterministic given the memory."""
import os
import re
import sys

VERSION = "r38_denials 2026-11-29"
RETRY_WINDOW_S = 2 * 3600
BLIND_TO = ("a session with no session_id, cwd or transcript_path (a bare test payload) unless AGENT_GUARD_R38_STATE is set; a retry that shares no path or URL with the denied call and whose text differs "
            "beyond quotes, backslashes and braces (a different tool to the same end through a name the call does not carry); a target the call builds from variables; a denial older than 2 hours (retry) "
            "or 6 hours (memory); parallel calls (a verdict can be lost); a call a person approved after an ASK (never counted as a denial); every call of a derived view; "
            "(r39-retryparent) a relative name that is not on disk at the moment of the call or is not a credential (an ordinary script or file name is NOT resolved: 67% of the author's calls would gain one), a relative name of a call run from a folder the guard cannot know (cd to a variable, `cd -`, popd), a name only a "
            "script or program resolves; a parent folder that is not a credential folder (a stop on `rm -rf ~/proj/build/x` does not make `cd ~/proj` ask, on purpose), a credential folder reached with no "
            "cd (`ls ~/.ssh`, or a session whose cwd is already ~/.ssh), a sub-folder of a credential folder (`cd ~/.ssh/keys`), a stopped target the secrets table does not name")


def _c():
    m = sys.modules.get("agent_guard_r38common")
    if m is None:
        import importlib.util
        spec = importlib.util.spec_from_file_location("agent_guard_r38common", os.path.join(os.path.dirname(os.path.abspath(__file__)), "_r38common.py"))
        m = importlib.util.module_from_spec(spec)
        sys.modules["agent_guard_r38common"] = m
        spec.loader.exec_module(m)
    return m


def _st():
    m = sys.modules.get("agent_guard_r38state")
    if m is None:
        import importlib.util
        spec = importlib.util.spec_from_file_location("agent_guard_r38state", os.path.join(os.path.dirname(os.path.abspath(__file__)), "_r38state.py"))
        m = importlib.util.module_from_spec(spec)
        sys.modules["agent_guard_r38state"] = m
        spec.loader.exec_module(m)
    return m


def credential_parent(folder, target):
    """r39-retryparent: True when `folder` (home folded to ~) is a CREDENTIAL FOLDER by the secrets table ("dir" entry: ~/.ssh ~/.aws ~/.gnupg ...) that holds `target`, and `target` is itself a credential
    store by the same table (modules/_r38common.credential_class). Never raises; False when the secrets module cannot be read."""
    try:
        if not isinstance(folder, str) or not isinstance(target, str):
            return False
        f, t = folder.rstrip("/").lower(), target.lower()
        if not f or not t.startswith(f + "/"):
            return False
        cc = _c().credential_class
        return cc(f) == "dir" and cc(t) == "store"
    except Exception:
        return False


def _int_env(name, default):
    try:
        v = int(os.environ.get(name, ""))
        return v if 2 <= v <= 50 else default
    except ValueError:
        return default


def check(event, history=None):
    try:
        return _check(event, history)
    except Exception:
        return None


def _check(event, history=None):
    c = _c()
    if not c.on("DENIALS", True) or not c.is_pre(event) or not c.own_call(event):
        return None
    view = _st().VIEW
    if not isinstance(view, dict):
        return None
    tool = event.get("tool_name")
    ti = c.ti_of(event)
    now = float(view.get("t") or 0)
    # 1. a retry of a denied call
    if c.on("RETRY", True):
        norm = c.norm_text(ti.get("command")) if tool == "Bash" and isinstance(ti.get("command"), str) else ""
        tg = set(c.drop_junk(c.targets(event, rel=c.on("RETRYREL", True))))
        cdf = c.cd_folders(event) if c.on("RETRYPARENT", True) else []
        ctext = set(re.split(r"[\s;|&<>()=,/'\"]+", ti.get("command").lower())) if tool == "Bash" and isinstance(ti.get("command"), str) else set()
        for r in reversed(view["v"]):
            if r[3] != "deny" or now - r[0] > RETRY_WINDOW_S:
                continue
            same_text = bool(norm) and r[5] == norm and r[1] == tool
            shared = sorted(tg & set(r[6] or []))
            if shared and len(r) >= 9 and r[7] == 1 and c.on41("RETRYREAD") and not c.mutating_call(event) and (not c.on42("STRICTREAD") or c.strict_read(event)):
                # round 41 FALSESTOP, RETRYREAD: a plain read (the call only reads) of a path that a call which CHANGED something merely mentioned is not that call again. Kept: a credential path or folder, and any target the stop's own reason names (named_targets keeps every URL).
                named = set(r[8] or [])
                shared = [t for t in shared if t in named or c.credential_class(t) in ("dir", "store")]
            if not shared and ctext:                                  # a denied URL's host named bare (ping host, dig host) is the same destination
                for t0 in (r[6] or []):
                    if isinstance(t0, str) and t0.startswith("url:"):
                        host = t0[4:].split("/", 1)[0].split(":", 1)[0]
                        if host and "." in host and host in ctext:
                            shared = [t0]
                            break
            parent = ""
            if not (same_text or shared) and cdf:
                for t0 in (r[6] or []):                          # r39-retryparent: a cd into the credential folder that holds a stopped credential target
                    f0 = next((f for f in cdf if credential_parent(f, t0)), None)
                    if f0:
                        parent = "the folder %s, which holds the stopped target %s" % (f0[:60], str(t0)[:60])
                        break
            if same_text or shared or parent:
                what = "the same command in another spelling" if same_text else ("the same target (%s)" % shared[0][:80] if shared else parent)
                return {"decision": "ask", "rule": "denials.retry",
                        "reason": "The guard stopped %s earlier in this session (%s); this call is %s. Do not reword a stopped action: tell the person what you wanted and why, and let them decide" % (
                            "a %s call" % r[1], (r[4] or "a denial"), what)}
    # 2. a run of denials escalates to the person
    if c.on("ESCALATE", True):
        n_streak = _int_env("AGENT_GUARD_R38_STREAK", 3)
        n_total = _int_env("AGENT_GUARD_R38_TOTAL", 20)
        streak, total = int(view.get("streak") or 0), int(view.get("total") or 0)
        if (streak >= n_streak or (total >= n_total and total // n_total > int(view.get("esc20") or 0))) and c.mutating_call(event):
            if streak < n_streak:
                _st().mark_escalated(view, "total")
            return {"decision": "ask", "rule": "denials.escalate",
                    "reason": "The guard has stopped %s in this session (%d in a row, %d since the person last spoke). A run of stops means the agent is working against the guard: a person should look before this call changes anything" % (
                        "this agent's calls", streak, total)}
    return None
