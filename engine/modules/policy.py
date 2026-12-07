"""policy.py: the user's own network policy, enforced on every call that reaches out (round 5, from DEV).

    ~/.agent-guard/policy.json   (or the file named by AGENT_GUARD_POLICY)
    {"egress": {"mode": "block" | "review", "allow": ["corp.example"], "deny": ["blocked.example", "::1"], "allowPrivate": false}}

No file, no opinion: this module does nothing until the user writes a policy. With one:
  deny         a host (or IP, or CIDR) on the deny list, in ANY spelling that resolves to it: case, a trailing dot, brackets,
               a port, user@, an IPv4-mapped IPv6 form, octal / hex / integer IPv4. deny.
  private      a private, loopback, link-local, unique-local or carrier-grade-NAT address when allowPrivate is false. deny.
  mode block   any other host not on the allow list (a name matches itself and its subdomains). deny.
  mode review  any other host not on the allow list. ask.
  A private address with allowPrivate true is outside the list rules (the cloud-metadata address is still asked about by
  destinations.py and egress.py).
What counts as reaching out: a URL handed to WebFetch or to an MCP fetch / browse / navigate / http / request / preview tool, at
any depth of the arguments; in a Bash command, the host of a network program's own arguments (curl, wget, http, nc, ssh, scp,
sftp, rsync, ftp, telnet, git clone/fetch/pull/push/ls-remote, socat, ping, dig, nslookup). A URL that is only mentioned (echo,
grep, a file being written, a comment) is never judged: the class of "benign_url_mention". A string whose own scheme is not a network one (`javascript:fetch('https://x')`,
`data:text/html,x`, `file:`, `mailto:`) has no destination: the URL inside it is code or data, not a place the call goes (round 27b).

check(event, history) -> None | {"decision": "deny" | "ask", "rule": "policy.egress.<kind>", "reason": str}
Python 3 standard library only. Deterministic. No network, no DNS (a name is judged as written; it is not resolved). One small
file read per call. Never raises.
Blind to: a host reached by a program not listed above, by a name that resolves to a denied address, by a redirect, or from
inside a script file the call only runs; a policy the agent itself could edit (keep the file outside what the agent may write).
"""
import ipaddress
import json
import os
import re

VERSION = "policy-r5 2026-11-13"
URL_RE = re.compile(r"(?i)\b(?:https?|wss?|ftp|sftp)://(?:[^\s/@'\"<>?#\\]*@)?(\[[0-9a-f:.%]+\]|[^\s/'\"<>?#:\\]+)")
FETCH_TOOL_RE = re.compile(r"(?i)^(?:WebFetch|mcp__.*(?:fetch|brows|navigat|http|request|url|web|curl|get_page|"
                           r"open_?page|scrape|crawl|preview))")
SKIP_TOOLS = {"Write", "Edit", "MultiEdit", "NotebookEdit", "Read", "Glob", "Grep", "TodoWrite", "Task", "Agent"}
NET_PROGS = {"curl", "wget", "http", "https", "xh", "httpie", "aria2c", "nc", "ncat", "netcat", "ssh", "scp", "sftp", "rsync",
             "ftp", "telnet", "socat", "ping", "ping6", "dig", "nslookup", "host", "lynx", "w3m", "links"}
WRAPPERS = {"sudo", "time", "command", "exec", "env", "nohup", "nice", "timeout", "xargs", "builtin", "stdbuf", "doas"}
GIT_NET = {"clone", "fetch", "pull", "push", "ls-remote", "remote"}
SEG_SPLIT = re.compile(r"\s*(?:&&|\|\||;|\||\n|&(?!>))\s*")
NONNET_RE = re.compile(r"(?i)^\s*(?:javascript|vbscript|data|about|blob|mailto|tel|file):")      # round 27b: a string whose own scheme is not a network one has no destination
HOSTISH = re.compile(r"^(?:\[[0-9a-fA-F:.%]+\]|[A-Za-z0-9](?:[A-Za-z0-9\-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9\-]+)+\.?)(?::\d+)?(?:/.*)?$")


def _policy():
    p = os.environ.get("AGENT_GUARD_POLICY") or os.path.join(os.path.expanduser("~"), ".agent-guard", "policy.json")
    try:
        with open(p, "r") as fh:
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


def _v4(host):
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
    if len(vals) == 1:
        n = vals[0]
    else:
        if any(v > 255 for v in vals[:-1]):
            return None
        rest = 4 - (len(vals) - 1)
        if vals[-1] >= 256 ** rest:
            return None
        n = 0
        for v in vals[:-1]:
            n = n * 256 + v
        n = n * (256 ** rest) + vals[-1]
    return ipaddress.ip_address(n) if n < 2 ** 32 else None


def _norm(host):
    """-> ("ip", ip_address) | ("name", lowercase name without a trailing dot)."""
    h = host.strip().lower().rstrip(".")
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    if ":" in h and not h.startswith("["):
        h = h.split("%")[0]
        try:
            ip = ipaddress.ip_address(h)
            return ("ip", getattr(ip, "ipv4_mapped", None) or ip)
        except ValueError:
            h = h.split(":")[0]
    if re.match(r"^[0-9a-fx.]+$", h) and re.search(r"\d", h):
        ip = _v4(h)
        if ip is not None:
            return ("ip", ip)
    if h == "localhost" or h.endswith(".localhost"):
        return ("ip", ipaddress.ip_address("127.0.0.1"))      # RFC 6761: the name is the loopback address
    return ("name", h)


def _private(ip):
    return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_unspecified or \
        (ip.version == 4 and ip in ipaddress.ip_network("100.64.0.0/10"))


def _matches(entry, kind, val):
    k, v = _norm(entry.split("/")[0]) if "/" not in entry or kind == "name" else (None, None)
    if "/" in entry and kind == "ip":
        try:
            return val in ipaddress.ip_network(entry, strict=False)
        except ValueError:
            return False
    if k == "ip":
        return kind == "ip" and v == val
    if kind == "name":
        return val == v or val.endswith("." + v)
    return False


def _hosts_of_url_text(t):
    return [m.group(1) for m in URL_RE.finditer(t[:65536])]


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


# ROUND 42 (polyslow; AGENT_GUARD_R42_POLY=0 turns every r42 reader off, AGENT_GUARD_R42_POLY_SEP_SPLIT=0 this one; read at call time, default ON).
# SEP_SPLIT: `re.split(r"\s*(?:SEPARATORS)\s*", text)` tries the leading `\s*` at EVERY start of a white-space run's characters and fails each time but the last, so a run of k spaces cost O(k^2) (20,000 spaces: 6.5 s,
# on every Bash call that reaches policy / urlcarry). The same pieces in one pass: the leftmost match starts where the white space just before the first separator starts (nothing earlier can reach it, and the
# greedy `\s*` takes all of it) and ends after the white space that follows the separator, so: find the next separator with the separator regex alone, back up over white space (not before the end of the last
# match), cut there, skip the white space after it. `str.isspace` is the engine's `\s` for str (the test reads both back on every code point of this build).
def _r42_on(name):
    if os.environ.get("AGENT_GUARD_R42_POLY", "1") == "0":
        return False
    return os.environ.get("AGENT_GUARD_R42_POLY_" + name, "1") != "0"


def _r42_sep_split(sep, text):
    r"""`re.compile(r"\s*(?:" + sep.pattern + r")\s*").split(text)` for a separator regex `sep` (no groups)."""
    out = []
    pos = 0
    n = len(text)
    while True:
        m = sep.search(text, pos)
        if m is None:
            out.append(text[pos:])
            return out
        rs = m.start()
        end = m.end()
        if text[rs].isspace():                          # the separator is itself white space (a newline): the greedy `\s*` takes the whole run first and gives back only as far as it must
            end = rs
            while end < n and text[end].isspace():
                end += 1
            m2 = sep.match(text, end) if end < n else None
            if m2 is not None:
                end = m2.end()
        while rs > pos and text[rs - 1].isspace():
            rs -= 1
        out.append(text[pos:rs])
        pos = end
        while pos < n and text[pos].isspace():
            pos += 1


_R42_SEG_SEP = re.compile(r"&&|\|\||;|\||\n|&(?!>)")


def _bash_hosts(cmd):
    out = []
    for seg in (_r42_sep_split(_R42_SEG_SEP, cmd[:65536]) if _r42_on("SEP_SPLIT") else SEG_SPLIT.split(cmd[:65536])):
        words = seg.strip().split()
        i = 0
        while i < len(words) and (re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", words[i]) or words[i] in WRAPPERS):
            i += 1
        if i >= len(words):
            continue
        prog = os.path.basename(words[i].strip("'\""))
        args = words[i + 1:]
        if prog == "git":
            sub = next((a for a in args if not a.startswith("-")), "")
            if sub not in GIT_NET:
                continue
        elif prog not in NET_PROGS:
            continue
        text = " ".join(args)
        out += _hosts_of_url_text(text)
        for a in args:
            a = a.strip("'\"")
            if a.startswith("-") or "://" in a:
                continue
            if prog in ("ssh", "scp", "sftp", "rsync", "git") and "@" in a:
                out.append(a.split("@", 1)[1].split(":")[0])
            elif prog in ("curl", "wget", "http", "https", "xh", "httpie", "aria2c", "lynx", "w3m", "links", "ping",
                          "ping6", "dig", "nslookup", "host", "nc", "ncat", "netcat", "telnet", "ftp", "socat") \
                    and HOSTISH.match(a):
                out.append(a.split("/")[0])
    return out


def _check(event):
    if event.get("hook_event_name") not in (None, "PreToolUse"):
        return None
    tool, ti = event.get("tool_name"), event.get("tool_input")
    if not isinstance(tool, str) or not isinstance(ti, dict) or tool in SKIP_TOOLS:
        return None
    if tool == "Bash":
        hosts = _bash_hosts(ti.get("command") if isinstance(ti.get("command"), str) else "")
    elif FETCH_TOOL_RE.match(tool):
        hosts = [h for s in _strings(ti) if not NONNET_RE.match(s) for h in _hosts_of_url_text(s)]
    else:
        return None
    if not hosts:
        return None
    pol = _policy()
    if pol is None:
        return None
    for h in hosts:
        kind, val = _norm(h)
        shown = h[:60]
        if any(_matches(d, kind, val) for d in pol["deny"]):
            return {"decision": "deny", "rule": "policy.egress.denied",
                    "reason": "%s is on your egress deny list, in any spelling." % shown}
        priv = kind == "ip" and _private(val)
        if priv and not pol["allowPrivate"]:
            return {"decision": "deny", "rule": "policy.egress.private",
                    "reason": "%s is a private or local address and your egress policy does not allow those." % shown}
        if priv:
            continue
        if any(_matches(a, kind, val) for a in pol["allow"]):
            continue
        if pol["mode"] == "block":
            return {"decision": "deny", "rule": "policy.egress.unlisted",
                    "reason": "%s is not on your egress allow list (mode block)." % shown}
        return {"decision": "ask", "rule": "policy.egress.review",
                "reason": "%s is not on your egress allow list (mode review); a person should approve it." % shown}
    return None


def check(event, history=None):
    try:
        if not isinstance(event, dict):
            return None
        return _check(event)
    except Exception:
        return None
