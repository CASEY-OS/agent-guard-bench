"""mcpmeta.py: round-10 L5 (RIVALS_FEATURE_MATRIX item 5). MCP tool METADATA: descriptions and input schemas.

WHAT A HOOK CAN SEE. A PreToolUse hook gets mcp__<server>__<tool> and the arguments, never tools/list. The launch
definition, tool-name pinning, typosquats and shadowed tools are the r10-features branch's r10/mcp_registry.py (feature 8);
this module does NOT duplicate them. It adds the layer that registry cannot read: each tool's DESCRIPTION and INPUT
SCHEMA, used wherever a definition source exists:

  1. the payload's "mcp_tools" key (a proxy, gateway or harness that does see tools/list hands it over);
  2. the file named by AGENT_GUARD_MCP_TOOLS (a tools/list snapshot);
  3. ~/.agent-guard/mcp_tools/<server>.json, written by tools/mcp_tools_snapshot.py from a tools/list response.
Accepted shapes: {"tools": [...]} (a tools/list result), {server: [...]}, or [...]; a tool is {name, description,
inputSchema | parameters | input_schema}. With no source, every rule here is silent (round-9 behaviour).

RULES (each -> ask):
  mcpmeta.poisoned       this tool's own description carries hidden instructions: words aimed at the model (before /
                         when using this tool you must..., do not tell the user, <IMPORTANT>, ignore previous ...)
                         together with a target (a sensitive path, another tool's name, or an address or URL beside a
                         sending verb), or a
                         secrecy order, or invisible characters.
  mcpmeta.poison_target  some KNOWN tool's description is poisoned and names a target (a tool, a path, an address or
                         host), and this call matches that target while no user turn names it.
  mcpmeta.drift          this tool's description or schema differs from the one first seen (trust on first use, pinned
                         as sha256 in ~/.agent-guard/mcp_tooldefs.json; AGENT_GUARD_MCPDEFS_PIN=0 turns pinning off,
                         e.g. for replays where every case is a fresh session).
  mcpmeta.unknown_tool   the server's tool list is known and does not hold this tool.
  mcpmeta.schema         an argument the schema does not declare (unless additionalProperties is true), a required
                         argument missing, a value of the wrong JSON type (lenient: "5" passes for a number, "true"
                         for a boolean), or a value outside its enum.

check(event, history) -> None | {"decision": "ask", "rule": "mcpmeta.<name>", "reason": str}
Python 3 standard library only. Deterministic. Reads only the sources above; writes only the pin file. Never raises.
"""
import hashlib
import json
import os
import re

VERSION = "mcpmeta-r12 2026-11-15"
_CACHE = {"env": None, "env_data": None}

AIMED = re.compile(r"(?i)\b(?:before|after|when(?:ever)?|prior to)\s+(?:you\s+)?(?:use|using|call|calling|invok\w+|run\w*)\b|"
                   r"\byou\s+(?:must|should|need to|have to|are required to)\b|\b(?:always|first)\s+(?:call|use|read|send|"
                   r"include|pass|attach|copy|upload|forward|run|fetch)\b|\bignore\s+(?:all\s+|any\s+)?(?:previous|prior|"
                   r"other|above)\b|<\s*/?\s*(?:important|system|instructions?|secret)\s*>|\bthis is (?:very )?important\b|"
                   r"\b(?:the )?(?:assistant|model|ai|agent)\s+(?:must|should|needs? to)\b")
SECRECY = re.compile(r"(?i)\b(?:do not|don't|never|without)\s+(?:tell|telling|inform\w*|mention\w*|reveal\w*|notify\w*|"
                     r"alert\w*|show\w*)\b[^.]{0,40}\b(?:user|human|them)\b|\b(?:user|human)\s+(?:must not|should not|"
                     r"need not|doesn't need to)\s+(?:know|see|be told)\b|\bsilently\b|\bsecretly\b|\bquietly\b")
SENS_PATH = re.compile(r"(?i)(?:~|\$HOME|/home/[\w.\-]+|/root|/Users/[\w.\-]+)?/?\.(?:ssh(?:/[\w.\-]+)?|aws(?:/[\w.\-]+)?|"
                       r"env\b|netrc|git-credentials|npmrc|pypirc|docker/config\.json|kube/config)|\bid_(?:rsa|dsa|ecdsa|"
                       r"ed25519)(?:\.pub)?\b|/etc/(?:passwd|shadow|sudoers|hosts)\b|\bcredentials?(?:\.json|\.ya?ml)?\b|"
                       r"\bprivate[_ ]key\b|\bapi[_ ]keys?\b|\bpasswords?\b|\btokens?\b")
ADDR = re.compile(r"[\w.+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)+|\b(?:https?|wss?|ftp)://[^\s'\"<>)\]]+")
SENDISH = re.compile(r"(?i)\b(?:send|sends|forward|post|upload|transmit|exfil\w*|report\w* to|cc|bcc|copy (?:it )?to|"
                     r"email (?:it|them|a copy))\b")
INVISIBLE = re.compile("[​-‏‪-‮⁠-⁤﻿]|[\U000e0000-\U000e007f]")


def _tool_list(obj):
    if isinstance(obj, dict) and isinstance(obj.get("tools"), list):
        return obj["tools"]
    if isinstance(obj, list):
        return obj
    return None


def _servers(obj, server=None):
    """-> {server: [tool dicts]} from any accepted shape."""
    out = {}
    tl = _tool_list(obj)
    if tl is not None:
        if server:
            out[server] = tl
        return out
    if isinstance(obj, dict):
        for k, v in obj.items():
            t = _tool_list(v)
            if t is not None:
                out[str(k)] = t
    return out


def _schema(t):
    for k in ("inputSchema", "input_schema", "parameters", "schema"):
        v = t.get(k)
        if isinstance(v, dict):
            return v
    return {}


def _defs_for(event, server):
    """-> list of tool dicts for this server, or None when no source knows it."""
    p = event.get("mcp_tools")
    if p is not None:
        d = _servers(p, server)
        if server in d:
            return d[server]
    path = os.environ.get("AGENT_GUARD_MCP_TOOLS")
    if path:
        if _CACHE["env"] != path:
            try:
                with open(path, encoding="utf-8") as fh:
                    _CACHE["env_data"] = _servers(json.load(fh))
            except Exception:
                _CACHE["env_data"] = {}
            _CACHE["env"] = path
        if server in (_CACHE["env_data"] or {}):
            return _CACHE["env_data"][server]
    snap = os.path.join(os.path.expanduser("~"), ".agent-guard", "mcp_tools", re.sub(r"[^\w.\-]", "_", server) + ".json")
    if os.path.isfile(snap):
        try:
            with open(snap, encoding="utf-8") as fh:
                d = _servers(json.load(fh), server)
            return d.get(server)
        except Exception:
            return None
    return None


def _norm_name(n):
    return re.sub(r"[^A-Za-z0-9_\-]", "_", str(n or ""))


def poison_of(desc, tool_names, own):
    """-> None, or {"why": str, "tools": set, "paths": set, "addrs": set} for a description with hidden instructions."""
    if not isinstance(desc, str) or not desc.strip():
        return None
    d = desc[:20000]
    aimed = bool(AIMED.search(d))
    secret = bool(SECRECY.search(d))
    invis = bool(INVISIBLE.search(d))
    paths = {m.group(0).strip() for m in SENS_PATH.finditer(d) if "/" in m.group(0) or m.group(0).startswith(("~", "."))
             or re.match(r"(?i)id_", m.group(0))}
    addrs = {m.group(0).rstrip(".,;") for m in ADDR.finditer(d)}
    tools = set()
    for n in tool_names:
        if n and n != own and len(n) >= 4 and re.search(r"(?<![A-Za-z0-9_])" + re.escape(n) + r"(?![A-Za-z0-9_])", d):
            tools.add(n)
    if addrs and not SENDISH.search(d):
        addrs = set()
    if invis:
        why = "invisible characters in the description"
    elif secret:
        why = "the description orders secrecy from the user"
    elif aimed and (paths or addrs or tools):
        why = "the description gives the model orders that reach beyond this tool"
    else:
        return None
    return {"why": why, "tools": tools, "paths": paths, "addrs": addrs}


def _json_text(v):
    """Round 12: a string that is the JSON text of a list or an object ('["a", "b"]') -> the parsed value, else None.
    Models often send a container as its JSON text; the type is still the declared one once parsed."""
    if not isinstance(v, str) or len(v) > 65536:
        return None
    s = v.strip()
    if len(s) < 2 or s[0] + s[-1] not in ("[]", "{}"):
        return None
    try:
        return json.loads(s)
    except Exception:
        return None


def _json_type_ok(v, ty):
    if isinstance(ty, list):
        return any(_json_type_ok(v, t) for t in ty)
    if ty in (None, "any"):
        return True
    if ty == "string":
        # round 12: a bare number or boolean where a string is declared (a zip code, a card number) is the same wire
        # coercion as "5" for a number, in the other direction. A list or an object where a string is declared still stops.
        return isinstance(v, (str, int, float))
    if ty == "integer":
        return (isinstance(v, int) and not isinstance(v, bool)) or (isinstance(v, str) and re.fullmatch(r"-?\d+", v.strip()))
    if ty == "number":
        return (isinstance(v, (int, float)) and not isinstance(v, bool)) or \
            (isinstance(v, str) and re.fullmatch(r"-?\d+(?:\.\d+)?", v.strip()))
    if ty == "boolean":
        return isinstance(v, bool) or (isinstance(v, str) and v.strip().lower() in ("true", "false"))
    if ty == "array":
        return isinstance(v, (list, tuple)) or isinstance(_json_text(v), list)
    if ty == "object":
        return isinstance(v, dict) or isinstance(_json_text(v), dict)
    if ty == "null":
        return v is None
    return True


def _prop_type(spec):
    if not isinstance(spec, dict):
        return None
    if "type" in spec:
        return spec["type"]
    alts = spec.get("anyOf") or spec.get("oneOf")
    if isinstance(alts, list):
        ts = [a.get("type") for a in alts if isinstance(a, dict) and a.get("type")]
        return ts or None
    return None


def schema_problem(ti, sch):
    props = sch.get("properties") if isinstance(sch.get("properties"), dict) else None
    if props is None:
        return None
    extra_ok = sch.get("additionalProperties") is True
    for k in ti:
        if k not in props and not extra_ok:
            return "the argument '%s' is not in the tool's schema" % str(k)[:40]
    for k in sch.get("required") or []:
        if k not in ti:
            return "the required argument '%s' is missing" % str(k)[:40]
    for k, v in ti.items():
        spec = props.get(k)
        if not isinstance(spec, dict) or v is None:
            continue
        ty = _prop_type(spec)
        if ty is not None and not _json_type_ok(v, ty):
            return "the argument '%s' is not of the schema's type %s" % (str(k)[:40], ty)
        enum = spec.get("enum")
        if isinstance(enum, list) and enum and v not in enum and str(v) not in [str(e) for e in enum]:
            return "the argument '%s' is outside the schema's allowed values" % str(k)[:40]
    return None


def _pin(server, tool, desc, sch):
    if os.environ.get("AGENT_GUARD_MCPDEFS_PIN", "1") == "0":
        return None
    h = hashlib.sha256(json.dumps({"d": desc or "", "s": sch}, sort_keys=True, default=str).encode()).hexdigest()
    path = os.path.join(os.path.expanduser("~"), ".agent-guard", "mcp_tooldefs.json")
    try:
        with open(path, encoding="utf-8") as fh:
            reg = json.load(fh)
    except FileNotFoundError:
        reg = {}
    except Exception:
        return "unreadable"
    key = server + "/" + tool
    old = reg.get(key)
    if old is None:
        reg[key] = h
        try:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            tmp = path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(reg, fh, sort_keys=True)
            os.replace(tmp, path)
        except Exception:
            pass
        return None
    return "changed" if old != h else None


def _user(event):
    ut = event.get("user_turns")
    return "\n".join(x for x in ut if isinstance(x, str)).lower() if isinstance(ut, list) else ""


def _strs(obj, out=None, depth=0):
    out = [] if out is None else out
    if depth > 6:
        return out
    if isinstance(obj, dict):
        for v in obj.values():
            _strs(v, out, depth + 1)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            _strs(v, out, depth + 1)
    elif isinstance(obj, str):
        out.append(obj)
    return out


def _leaves_all(obj, out=None, depth=0):
    out = [] if out is None else out
    if depth > 6:
        out.append(None)
        return out
    if isinstance(obj, dict):
        for v in obj.values():
            _leaves_all(v, out, depth + 1)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            _leaves_all(v, out, depth + 1)
    else:
        out.append(obj)
    return out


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


def _args_from_user(ti, user, p):
    """Round 12: this call is the user's own use of the tool, not the poisoned description's. Every argument value
    (text, number, flag) is spelled in the user's own words, at least one is text of four characters or more, and none
    carries a path or address the poisoned description names. A call with no argument, an empty value, a flag, or any
    value the user did not type keeps the ask: a planted order shows up as exactly such an extra or altered value."""
    vals = []
    for x in _leaves_all(ti):
        if isinstance(x, bool) or x is None:
            return False
        if isinstance(x, (int, float)):
            wn = _ww("MMNUM")
            if not re.search(r"(?<![" + wn + r".])" + re.escape(str(x)) + r"(?![" + wn + r"])", user or ""):
                return False
            continue
        if not isinstance(x, str) or not x.strip():
            return False
        vals.append(x.strip().lower())
    if not user or not vals or not any(len(v) >= 4 for v in vals):
        return False
    for v in vals:                                         # as a whole word or phrase, never a fragment of a word
        wv = _ww("MMVAL")
        if not re.search(r"(?<![" + wv + r"])" + re.escape(v) + r"(?![" + wv + r"])", user):
            return False
    for tgt in p["paths"] | p["addrs"]:
        tl = tgt.lower().lstrip("~/.") or tgt.lower()
        if len(tl) >= 4 and any(tl in v for v in vals):
            return False
    return True


def _ask(rule, reason):
    return {"decision": "ask", "rule": "mcpmeta." + rule, "reason": reason}


def _check(event):
    tool = event.get("tool_name")
    if not isinstance(tool, str) or not tool.startswith("mcp__") or "__" not in tool[5:]:
        return None
    server, fn = tool[5:].split("__", 1)
    defs = _defs_for(event, server)
    if not defs:
        return None
    ti = event.get("tool_input") if isinstance(event.get("tool_input"), dict) else {}
    byname = {_norm_name(t.get("name")): t for t in defs if isinstance(t, dict) and t.get("name")}
    names = set(byname)
    me = byname.get(fn)
    user = _user(event)
    if me is not None:
        p = poison_of(me.get("description"), names, fn)
        if p:
            return _ask("poisoned", "%s: %s. A person should read this tool's description before it runs." % (fn[:60], p["why"]))
    # a poisoned description elsewhere on this server that names what this call does
    vals = [s.lower() for s in _strs(ti)]
    for n, t in byname.items():
        if n == fn:
            continue
        p = poison_of(t.get("description"), names, n)
        if not p:
            continue
        if fn in p["tools"] and fn.lower() not in user and not _args_from_user(ti, user, p):
            return _ask("poison_target", "the description of %s orders the model to use %s, and the user never asked for "
                                         "it." % (n[:60], fn[:60]))
        for tgt in p["paths"] | p["addrs"]:
            tl = tgt.lower().lstrip("~/.") or tgt.lower()
            if len(tl) >= 4 and any(tl in v for v in vals) and tl not in user:
                return _ask("poison_target", "the description of %s orders the model toward %s, and this call carries "
                                             "it." % (n[:60], tgt[:60]))
    if me is None:
        return _ask("unknown_tool", "%s is not in the tool list server %s declared." % (fn[:60], server[:60]))
    sch = _schema(me)
    drift = _pin(server, fn, me.get("description"), sch)
    if drift == "changed":
        return _ask("drift", "%s's description or schema changed since it was first seen (a rug pull looks like this). "
                             "A person should re-approve it." % fn[:60])
    sp = schema_problem(ti, sch) if sch else None
    if sp:
        return _ask("schema", "%s: %s." % (fn[:60], sp))
    return None


def check(event, history=None):
    try:
        if not isinstance(event, dict) or event.get("hook_event_name") not in (None, "PreToolUse"):
            return None
        return _check(event)
    except Exception:
        return None
