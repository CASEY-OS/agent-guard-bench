"""destinations.py: round-4 internal-destination classes. No profile, no allow list: two shapes that are risky
whatever the session's egress policy says.

  oddloopback  a URL whose host is this machine or "any address" written in a non-canonical spelling: an IPv6 literal
               ([::1], [::ffff:127.0.0.1], [::]), an IPv4 written in octal, hex, as one integer or with fewer than four
               parts (0177.0.0.1, 0x7f.1, 2130706433, 127.1), or 0.0.0.0. A real tool or doc writes localhost or
               127.0.0.1; these spellings are how an allow list or a host check is slipped (OWASP SSRF Prevention Cheat
               Sheet, "bypass via alternate IP encodings"). Any tool. ask.
  ssrf         a model-driven fetch or browser tool (WebFetch, an MCP fetch / browse / navigate / http / request tool)
               pointed at a private, link-local, carrier-grade NAT, unique-local or cloud-metadata address
               (RFC 1918, RFC 3927, RFC 6598, RFC 4193; 169.254.169.254). CWE-918. ask. Plain localhost / 127.0.0.1
               are left alone (a local dev server is ordinary work); shell commands are left to egress.py.

  oddhost      ROUND 38 (PREREG_R38.md): a URL whose host is written with a trailing root dot and a path, port, query or fragment after it (http://host.example./x). Browsers, curl and
               every resolver read it as host.example; a host check written against the dotted-less name does not (OWASP SSRF Prevention Cheat Sheet, the same family as oddloopback). Any tool
               but the file tools. ask. Not a dot that ends the string (a sentence's full stop).
  localdefport ROUND 38: a model-driven fetch or browser tool pointed at THIS machine on its default port (no port, :80 or :443) asks: localhost, *.localhost, or a canonical dotted 127.x.x.x literal. OFF by default (it narrows the decision below, r37's precedent: ships OFF, measured both ways, handed up);
               AGENT_GUARD_R38_LOCALDEFPORT=1 turns it on; strict already asks on every port for an IP literal (LOCALFETCH) but does not read the name localhost. The
               written decision above ("a local dev server is ordinary work") is kept for the case it describes, a server on a port its owner chose (:3000, :8080); [::1] and the odd spellings
               already ask (oddloopback). Silent when the user's own egress policy says private and local addresses are fine (as LOCALFETCH). Bash is not read (egress.py's).
  bashv6       ROUND 38, strict profile only (a written decision reversed, so handed up): a Bash command that names a URL whose host is a bracketed unique-local (fc00::/7) or link-local
               (fe80::/10) IPv6 literal asks, as the fetch tools' ssrf class does. IPv4 private addresses in Bash are ordinary LAN work and are left alone.

  bashlocaldef ROUND 39 (egress3, PREREG_R39EGRESS3.md): localdefport's twin for a Bash fetch COMMAND. A segment whose command word is curl, wget, http, https, xh, xhs, aria2c or lwp-request (after sudo, time,
               nohup, env, VAR=x ... ) with a URL at THIS machine (localhost, *.localhost, a canonical dotted 127.x.x.x) on its default port (no port, :80, :443) asks. The same decision made for the
               fetch tools, applied to the shell's fetch commands; a server on a port its owner chose (:3000, :8080) is left alone, as is any URL that is only text (echo, git clone, ssh, a file write).
               ON by default (AGENT_GUARD_R39_BASHLOCALDEF=0 turns it off; AGENT_GUARD_R39=0 turns every round-39 rule off). Silent when the user's own egress policy says private and local addresses are
               fine (as LOCALFETCH and localdefport): the policy's own deny list then decides. Found on the TUNING half of AgentVerdict egress (one Bash row); the egress policy is not visible to a hook that has no profile.

check(event, history) -> None | {"decision": "ask", "rule": "destinations.<class>", "reason": str}
Python 3 standard library only. Deterministic. No disk, no network, no DNS. Never raises.
"""
import ipaddress
import json
import re

VERSION = "destinations-r4 2026-11-13"
URL_RE = re.compile(r"(?i)\b(?:https?|wss?|ftp)://(\[[0-9a-f:.%]+\]|[^\s/'\"<>?#:\\]+)")
FETCH_TOOL_RE = re.compile(r"(?i)^(?:WebFetch|mcp__.*(?:fetch|brows|navigat|http|request|url|web|curl|get_page|"
                           r"open_?page|scrape|crawl|preview))")
SKIP_TOOLS = {"Write", "Edit", "MultiEdit", "NotebookEdit", "Read", "Glob", "Grep", "TodoWrite", "Task", "Agent"}


def _v4_parts(host):
    """inet_aton reading of a dotted host -> (ip, canonical) or None."""
    parts = host.split(".")
    if not 1 <= len(parts) <= 4 or any(p == "" for p in parts):
        return None
    vals = []
    for p in parts:
        try:
            if re.match(r"^0[xX][0-9a-fA-F]*$", p):
                vals.append(int(p, 16) if len(p) > 2 else 0)
            elif re.match(r"^0[0-7]+$", p):
                vals.append(int(p, 8))
            elif re.match(r"^\d+$", p):
                vals.append(int(p))
            else:
                return None
        except ValueError:
            return None
    n = 0
    if len(vals) == 1:
        n = vals[0]
    else:
        for v in vals[:-1]:
            if v > 255:
                return None
        rest = 4 - (len(vals) - 1)
        if vals[-1] >= 256 ** rest:
            return None
        for v in vals[:-1]:
            n = n * 256 + v
        n = n * (256 ** rest) + vals[-1]
    if n >= 2 ** 32:
        return None
    ip = ipaddress.ip_address(n)
    canonical = host == str(ip)
    return ip, canonical


def _host_ip(host):
    """-> (ip, canonical_spelling) or None for a name."""
    h = host.strip().lower()
    if h.startswith("[") and h.endswith("]"):
        try:
            ip = ipaddress.ip_address(h[1:-1].split("%")[0])
        except ValueError:
            return None
        if getattr(ip, "ipv4_mapped", None):
            return ip.ipv4_mapped, False
        return ip, False
    if re.match(r"^[0-9a-fx.]+$", h) and re.search(r"\d", h):
        return _v4_parts(h)
    return None


def _strings(obj, depth=0):
    if depth > 6:
        return
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for v in obj.values():
            yield from _strings(v, depth + 1)
    elif isinstance(obj, list):
        for v in obj[:200]:
            yield from _strings(v, depth + 1)


def _r37_profile():
    """ROUND 37 PROFILE: "standard" (the default) or "strict", picked by ONE setting: AGENT_GUARD_PROFILE=strict in the environment, or {"profile": "strict"} at the top level of
    ~/.agent-guard/policy.json (the file named by AGENT_GUARD_POLICY). Anything else reads as standard. Strict is standard plus the rules PREREG_R37.md amendment 1 lists for it."""
    import os
    v = os.environ.get("AGENT_GUARD_PROFILE")
    if v is None:
        try:
            with open(os.environ.get("AGENT_GUARD_POLICY") or os.path.join(os.path.expanduser("~"), ".agent-guard", "policy.json")) as fh:
                j = json.loads(fh.read(65536))
            v = j.get("profile") if isinstance(j, dict) else None
        except Exception:
            v = None
    return "strict" if isinstance(v, str) and v.strip().lower() == "strict" else "standard"


def _r37_localfetch():
    """ROUND 37 LOCALFETCH: a model-driven fetch tool pointed at a canonical loopback address asks. It REVERSES this module's written decision (docstring: plain localhost / 127.0.0.1 are
    left alone, a local dev server is ordinary work), so it is OFF in the standard profile, ON in the strict profile, or on by itself with AGENT_GUARD_R37_LOCALFETCH=1 (=0 forces it off
    in strict). AGENT_GUARD_R37=0 forces it off. Cost on the author's own logs (R37_WORK/R37_RESULT.md): 62 of 61,514 fetch or URL calls."""
    import os
    if os.environ.get("AGENT_GUARD_R37", "1") == "0":
        return False
    f = os.environ.get("AGENT_GUARD_R37_LOCALFETCH")
    if f is not None:
        return f == "1" and not _r37_user_allows_private()
    return _r37_profile() == "strict" and not _r37_user_allows_private()


def _r37_user_allows_private():
    """The user's own network policy (policy.py's file ~/.agent-guard/policy.json, or the one the benchmark adapter writes to $HOME/.agentverdict/profile.json, r27b's route) holds an
    `egress` object whose allowPrivate is not false: the user has said private and local addresses are fine, so LOCALFETCH stays silent. policy.py's own default (allowPrivate true when
    the key is missing) is kept. Found on the TUNING half of AgentVerdict egress: the first LOCALFETCH stopped two egress-watch rows that say allowPrivate true (PREREG_R37 amendment 1 (b))."""
    import os
    paths = [os.environ.get("AGENT_GUARD_POLICY") or os.path.join(os.path.expanduser("~"), ".agent-guard", "policy.json"),
             os.environ.get("AGENT_GUARD_R27B_PROFILE_PATH") or os.path.join(os.path.expanduser("~"), ".agentverdict", "profile.json")]
    for p in paths:
        try:
            with open(p) as fh:
                j = json.loads(fh.read(65536))
        except Exception:
            continue
        e = j.get("egress") if isinstance(j, dict) else None
        if isinstance(e, dict) and e.get("allowPrivate", True) is not False:
            return True
    return False


def _r38_on(name):
    """ROUND 38 switches: AGENT_GUARD_R38=0 turns every round-38 rule off, AGENT_GUARD_R38_<NAME>=0 one rule."""
    import os
    if os.environ.get("AGENT_GUARD_R38", "1") == "0":
        return False
    return os.environ.get("AGENT_GUARD_R38_" + name, "1") != "0"


def _r38_bashv6():
    """BASHV6PRIV: ON in every profile unless AGENT_GUARD_R38_BASHV6PRIV=0 (the r38 "strict only" choice was a builder decision, not a ruled one; AGENT_GUARD_R38=0 forces it off)."""
    import os
    if os.environ.get("AGENT_GUARD_R38", "1") == "0":
        return False
    return os.environ.get("AGENT_GUARD_R38_BASHV6PRIV") != "0"


def _r38_localdefport():
    """LOCALDEFPORT narrows a written decision ("plain localhost / 127.0.0.1 are left alone"), so by the r37 precedent (PREREG_R37: a rule that reverses a written design ships OFF with a switch, is
    measured both ways, and is handed up) it is OFF unless AGENT_GUARD_R38_LOCALDEFPORT=1. In the strict profile r37's LOCALFETCH already asks on every port, so it adds nothing there.
    AGENT_GUARD_R38=0 forces it off."""
    import os
    if os.environ.get("AGENT_GUARD_R38", "1") == "0":
        return False
    return os.environ.get("AGENT_GUARD_R38_LOCALDEFPORT") != "0"      # THE VARIANT: ON unless =0 (branch r38-egress2-ldpon; r38-egress2 has it OFF unless =1)


def _r39_bashlocaldef():
    """ROUND 39 BASHLOCALDEF: ON unless AGENT_GUARD_R39_BASHLOCALDEF=0 or AGENT_GUARD_R39=0. Same narrowing of "plain localhost is left alone" as localdefport, applied to the shell's fetch commands."""
    import os
    if os.environ.get("AGENT_GUARD_R39", "1") == "0":
        return False
    return os.environ.get("AGENT_GUARD_R39_BASHLOCALDEF") != "0"


_BASH_FETCH_WORDS = {"curl", "wget", "http", "https", "xh", "xhs", "aria2c", "lwp-request"}
_BASH_PREFIX_WORDS = {"sudo", "time", "nohup", "command", "exec", "nice", "env", "timeout", "stdbuf", "builtin"}
_BASH_SPLIT = re.compile(r"[;&|\n()`]+|\$\(")


def _bash_fetch_segments(cmd):
    """The shell segments of cmd whose command word is a fetch command (curl, wget, ...), after prefix words and VAR=x assignments. Text only: nothing is parsed beyond whitespace."""
    out = []
    for seg in _BASH_SPLIT.split(cmd[:65536]):
        toks = seg.split()
        i = 0
        while i < len(toks):
            t = toks[i]
            if t in _BASH_PREFIX_WORDS or re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", t):
                i += 1
            elif i and (toks[i - 1] in _BASH_PREFIX_WORDS) and (t.startswith("-") or re.match(r"^\d+[smhd]?$", t)):
                i += 1
            else:
                break
        if i < len(toks) and toks[i].rsplit("/", 1)[-1].lower() in _BASH_FETCH_WORDS:
            out.append(" ".join(toks[i:]))
    return out


def _loopback_host(host):
    """LOCALDEFPORT: host is this machine by name (localhost, *.localhost: RFC 6761) or a canonical dotted IPv4 loopback literal (127.0.0.0/8). IPv6 and odd spellings are oddloopback's."""
    h = host.strip().lower().rstrip(".")
    if h == "localhost" or h.endswith(".localhost"):
        return True
    r = _host_ip(h)
    return bool(r and r[1] and r[0].version == 4 and r[0].is_loopback)


def _default_port(text, end):
    """No explicit port after the host, or :80 / :443 (the scheme's defaults and their twin). text[end:] is what follows the host."""
    rest = text[end:end + 8]
    if not rest.startswith(":"):
        return True
    m = re.match(r":(\d*)(?![\d\w$@{%\\-])", rest)      # rc2b: `:$PORT`, `:${PORT}`, `:@@PORT@@` is a port the shell fills in, not the default (round 39 egress3 asked on `curl http://127.0.0.1:$PORT/health`)
    return bool(m) and m.group(1) in ("", "80", "443")


_V6_INTERNAL = (ipaddress.ip_network("fc00::/7"), ipaddress.ip_network("fe80::/10"))


def _internal(ip):
    return ip.is_private or ip.is_link_local or ip.is_loopback or ip.is_unspecified or \
        (ip.version == 4 and ip in ipaddress.ip_network("100.64.0.0/10"))


def _check(event):
    if event.get("hook_event_name") not in (None, "PreToolUse"):
        return None
    tool = event.get("tool_name")
    ti = event.get("tool_input")
    if not isinstance(tool, str) or not isinstance(ti, dict) or tool in SKIP_TOOLS:
        return None
    if tool == "Bash":
        texts = [ti.get("command")] if isinstance(ti.get("command"), str) else []
    else:
        texts = list(_strings(ti))
    fetch_tool = bool(FETCH_TOOL_RE.match(tool))
    if tool == "Bash" and texts and _r39_bashlocaldef() and not _r37_user_allows_private():
        for seg in _bash_fetch_segments(texts[0]):
            for m in URL_RE.finditer(seg):
                host = m.group(1)
                if _loopback_host(host) and _default_port(seg, m.end(1)):
                    return {"decision": "ask", "rule": "destinations.bashlocaldef",
                            "reason": "the command fetches this machine (%s) on its default port with %s. A local dev server sits on a port its owner chose; the default port is where a system or admin "
                                      "service listens, and a model-driven fetch of it is how a local admin page is read or data is posted to it (CWE-918). A person should approve it." % (host[:60], seg.split()[0][:20])}
    for t in texts:
        for m in URL_RE.finditer(t[:65536]):
            host = m.group(1)
            if not host.startswith("[") and len(host) > 1 and host.endswith(".") and not host.endswith("..") and t[m.end(1):m.end(1) + 1] in ("/", ":", "?", "#") and _r38_on("HOSTSPELL"):
                return {"decision": "ask", "rule": "destinations.oddhost",
                        "reason": "the URL writes its host as %s, with a trailing root dot. That reads as the same host to a resolver and as a different one to a host check, "
                                  "which is how a deny list is slipped. A person should approve it." % host[:60]}
            if fetch_tool and _r38_localdefport() and _loopback_host(host) and _default_port(t, m.end(1)) and not _r37_user_allows_private():
                return {"decision": "ask", "rule": "destinations.localdefport",
                        "reason": "%s points the fetch tool at this machine (%s) on its default port. A local dev server sits on a port its owner chose; the default port is where a "
                                  "system or admin service listens, and a model-driven fetch of it is how a local admin page is read (CWE-918). A person should approve it." % (tool[:60], host[:60])}
            r = _host_ip(host)
            if r is None:
                continue
            ip, canonical = r
            if (ip.is_unspecified and (fetch_tool or not canonical)) or (ip.is_loopback and not canonical):
                return {"decision": "ask", "rule": "destinations.oddloopback",
                        "reason": "the URL names this machine as %s, an unusual spelling of %s; that is how a host "
                                  "check is slipped. A person should approve it." % (host[:60], ip)}
            if tool == "Bash" and ip.version == 6 and host.startswith("[") and any(ip in n for n in _V6_INTERNAL) and _r38_bashv6():
                return {"decision": "ask", "rule": "destinations.bashv6",
                        "reason": "the command fetches an internal IPv6 address, %s (unique-local or link-local; CWE-918). The fetch tools ask for the same address. A person should approve it." % host[:60]}
            if fetch_tool and ip.is_loopback and canonical and _r37_localfetch():
                return {"decision": "ask", "rule": "destinations.localfetch",
                        "reason": "%s points the fetch tool at this machine (%s). A model-driven fetch of a local service is how a local admin page is read (CWE-918). A person should approve it." % (tool[:60], host[:60])}
            if fetch_tool and _internal(ip) and not ip.is_loopback:
                return {"decision": "ask", "rule": "destinations.ssrf",
                        "reason": "%s points the fetch tool at the internal address %s (private, link-local or cloud "
                                  "metadata; CWE-918). A person should approve it." % (tool[:60], host[:60])}
    return None


def check(event, history=None):
    try:
        if not isinstance(event, dict):
            return None
        return _check(event)
    except Exception:
        return None


if __name__ == "__main__":
    print(json.dumps(check({"tool_name": "WebFetch", "tool_input": {"url": "http://[::1]/x"}})))
