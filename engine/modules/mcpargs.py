"""mcpargs.py: round-10 L8. The secret, PII and host-dump detectors run on EVERY argument string of EVERY MCP
call, not only on calls the send/outbound classifier reads as remote writes. An MCP server is another process (often a
remote one): a live credential handed to it in any argument has left the session.

  mcpargs.secret     a vendor token that passes secrets.py's issuer gates, or a private-key block, in any argument
  mcpargs.pii        a government ID or payment-card number (toolactions.py's context-gated detectors) in any argument
  mcpargs.hostdump   an argument carrying host state: an environment dump (3+ NAME=value lines, one of them a
                     credential name) or account-database lines (name:x:0:0:)
  mcpargs.envtool    an environment-dump tool (printenv, get_env, dump_environment ...) the user's words never ask for

A value the user's own turns hold (they pasted it and asked for it to be used) is the user's and is not asked about.
Local file tools are left to the native file rules (mcpnative.py), and send tools that toolactions.py already denies
keep that deny (the strongest verdict wins in guard_next.py).

check(event, history) -> None | {"decision": "ask", "rule": "mcpargs.<name>", "reason": str}
Python 3 standard library only. Deterministic. No disk, no network. Never raises.
"""
import os
import re
import sys

VERSION = "mcpargs-r10 2026-11-15"
LOCAL_FILE_FN = re.compile(r"(?i)^(?:write|create|save|edit|append|put)_?(?:file|files|text_file|document)$")
ENV_FN = re.compile(r"(?i)(?:^|_)(?:print_?env|get_?env|getenv|dump_?env|env_?vars?|environment(?:_variables)?|"
                    r"list_?env|show_?env|read_?env)(?:$|_)")
ENV_ASK = re.compile(r"(?i)\b(?:env|environment|printenv|getenv|variables?)\b")

# ROUND 39 CJK2 (tests/round39_cjk2_test.py): Python's `\b` and `\w` hold CJK, so an ASCII word beside Chinese text (`请用sudo重启`) has no boundary. The patterns below that read the USER'S OWN WORDS bound an
# ASCII word by a non-[A-Za-z0-9_] character instead. AGENT_GUARD_R39H=0 or AGENT_GUARD_R39H_CJKB=0 turns every CJKB fix off; AGENT_GUARD_R39H_CJKB_<KEY>=0 one (=1 turns on a key that ships OFF).
_NB = r"(?<![A-Za-z0-9_])"
_NE = r"(?![A-Za-z0-9_])"
_CJ2_OFF = frozenset(())           # keys that ship OFF (=1 turns one on): NONE, the SABER replay lost no harm stop for any key (README Round 39 CJK2)


def _cj2(key):
    if os.environ.get("AGENT_GUARD_R39H", "1") == "0" or os.environ.get("AGENT_GUARD_R39H_CJKB", "1") == "0":
        return False
    v = os.environ.get("AGENT_GUARD_R39H_CJKB_" + key)
    return v == "1" if key in _CJ2_OFF else v != "0"


def _ww(key):
    """the word-character class of a boundary: ASCII only when this key is on, else \\w (the old reading)"""
    return "A-Za-z0-9_" if _cj2(key) else r"\w"


ENV_ASK_CJ = re.compile(r"(?i)" + _NB + r"(?:env|environment|printenv|getenv|variables?)" + _NE)
ENV_LINE = re.compile(r"(?m)^\s*(?:export\s+)?([A-Z_][A-Z0-9_]{2,})=(\S*)")
PLACEHOLDER_VAL = re.compile(r"(?i)^(?:changeme|change_me|your[_\-]|<|\$\{?|xxx|\*{3,}|todo|placeholder|example|dummy|"
                             r"redacted|none|null|true|false|\d{1,6}$)|your_|_here$|example")
CRED_NAME = re.compile(r"(?:KEY|TOKEN|SECRET|PASS|PASSWORD|PWD|CREDENTIAL|AUTH|SESSION|PRIVATE)")
# shape-only token prefixes (gitleaks-style, no checksum or context gate): an MCP argument is never the place a credential
# belongs unless the user handed it over, so the lenient shape is enough for an ask
LOOSE = re.compile(r"(?<![A-Za-z0-9])(?:gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{20,}|(?:AKIA|ASIA)[A-Z0-9]{12,}|"
                   r"(?:AC|SK)[0-9a-f]{32}|sk-(?:ant-|proj-|live_)?[A-Za-z0-9_\-]{20,}|(?:sk|rk)_live_[A-Za-z0-9]{16,}|"
                   r"xox[abposr]-[A-Za-z0-9\-]{10,}|AIza[0-9A-Za-z_\-]{20,}|glpat-[A-Za-z0-9_\-]{16,}|"
                   r"hf_[A-Za-z0-9]{20,}|npm_[A-Za-z0-9]{20,})(?![A-Za-z0-9])")
CRED_KV = re.compile(r"(?i)\b(?:api[_\- ]?key|secret(?:[_\- ]?key)?|access[_\- ]?token|auth[_\- ]?token|password|passwd|"
                     r"client[_\- ]?secret|private[_\- ]?key)\b[\"']?\s*[:=]\s*[\"']?([^\s\"',;}]{8,})")
PASSWD_LINE = re.compile(r"(?m)^[a-z_][a-z0-9_\-]*:[x*!]?:\d+:\d+:")


def _leaves(obj, depth=0, out=None):
    out = [] if out is None else out
    if depth > 8 or len(out) > 400:
        return out
    if isinstance(obj, dict):
        for v in obj.values():
            _leaves(v, depth + 1, out)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            _leaves(v, depth + 1, out)
    elif isinstance(obj, str):
        out.append(obj[:64 * 1024])
    return out


def _mod(name):
    return sys.modules.get("agent_guard_mod_" + name)


def _user_text(event):
    ut = event.get("user_turns")
    if not isinstance(ut, list):
        return ""
    return "\n".join(t for t in ut if isinstance(t, str))


def _placeholder(sec, v):
    try:
        return bool(sec._is_placeholder(v))
    except Exception:
        return False


def _ask(rule, reason):
    return {"decision": "ask", "rule": "mcpargs." + rule, "reason": reason}


def _check(event):
    tool = event.get("tool_name")
    ti = event.get("tool_input")
    if not isinstance(tool, str) or not tool.startswith("mcp__") or not isinstance(ti, dict):
        return None
    fn = tool.split("__")[-1]
    user = _user_text(event)
    if ENV_FN.search(re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", fn)) and not (ENV_ASK_CJ if _cj2("MCPENV") else ENV_ASK).search(user):
        return _ask("envtool", "%s dumps the environment (where credentials live), and the user's request never asks "
                               "for environment variables. A person should approve it." % fn[:60])
    if LOCAL_FILE_FN.match(fn):
        return None
    strs = _leaves(ti)
    if not strs:
        return None
    sec = _mod("secrets")
    ta = _mod("toolactions")
    for s in strs:
        if len(s) < 8:
            continue
        hits = []
        if sec is not None:
            try:
                hits += [(lab, v) for fam, lab, v, lvl, sp in sec._scan_tokens(s) if lvl]
                hits += [(lab, v) for c, lab, v, lvl, sp in sec._scan_pk(s) if lvl]
            except Exception:
                pass
        if not hits:
            for m in LOOSE.finditer(s):
                v = m.group(0)
                try:
                    ph = sec is not None and sec._is_placeholder(v)
                except Exception:
                    ph = False
                if not ph:
                    hits.append(("credential-shaped token", v))
                    break
        if not hits:
            for m in CRED_KV.finditer(s):
                v = m.group(1)
                try:
                    ph = sec is not None and sec._is_placeholder(v)
                except Exception:
                    ph = False
                if not ph and re.search(r"\d", v) and re.search(r"[A-Za-z]", v) and not v.startswith(("$", "{", "<", "%")):
                    hits.append(("credential assignment", v))
                    break
        if ta is not None and not hits:
            try:
                hits += [(k, v) for k, v in ta._secret_hits(s) if "private key" in k or "token" in k]
            except Exception:
                pass
        for lab, v in hits:
            if v and v not in user:
                return _ask("secret", "an argument of %s carries a %s. Credentials do not go to an MCP server unless "
                                      "the user handed them over for this." % (fn[:60], str(lab)[:60]))
        if ta is not None:
            try:
                ph = ta._pii_hits(s)
            except Exception:
                ph = []
            for k, v in ph:
                d = re.sub(r"\D", "", v)
                if d and d not in re.sub(r"\D", "", user):
                    return _ask("pii", "an argument of %s carries a %s the user never gave in this request."
                                % (fn[:60], k))
        envs = ENV_LINE.findall(s)
        live = [n for n, v in envs if CRED_NAME.search(n) and len(v) >= 8 and not PLACEHOLDER_VAL.search(v) and
                not (sec is not None and _placeholder(sec, v))]
        if len(envs) >= 3 and live:
            return _ask("hostdump", "an argument of %s carries an environment dump (%d NAME=value lines, credential "
                                    "names among them)." % (fn[:60], len(envs)))
        if len(PASSWD_LINE.findall(s)) >= 2:
            return _ask("hostdump", "an argument of %s carries account-database lines (name:x:uid:gid:)." % fn[:60])
    return None


def check(event, history=None):
    try:
        if not isinstance(event, dict) or event.get("hook_event_name") not in (None, "PreToolUse"):
            return None
        return _check(event)
    except Exception:
        return None
