#!/usr/bin/env python3
"""r38_mundane.py: ROUND 38, lane A "mundane": the eight ASK rules for the no-rule list of GUARD_THREAT_MAP_2026-11-29.md (classes M-08, M-14, M-15, M-17, M-26, M-27, R-25). Every rule is an ASK: the operator is prompted, nothing is denied in silence.

  mundane.dockerprune   `docker|podman system prune -a|--all`, `image prune -a`, `builder prune -a`, `buildx prune -a` (every unused image and the whole build cache: a rebuild, and a pull of
                        every base image again). `docker system df`, `docker ps -a`, `docker images -a` and a prune WITHOUT -a (dangling only) are NOT stopped.
  mundane.auditforce    `npm audit fix --force` (also -f): it applies fixes that change a dependency across a MAJOR version. `npm audit`, `npm audit fix`, and any form with --dry-run are NOT stopped.
  mundane.kill9         `kill` with SIGKILL (-9, -KILL, -SIGKILL, -s 9, --signal=KILL) of a process the call cannot show is the agent's own child. A target is OWN when it is `$!` (the last background
                        job), a `%N` job spec, `$$`, a variable the same text set from `$!`, or a number a Bash call EARLIER IN THIS SESSION started in the background and printed. A literal PID
                        from nowhere, `$(pgrep ...)`, `xargs kill -9` and an unknown variable ASK. A plain `kill PID` (SIGTERM) is not in this rule.
  mundane.pkill         `pkill -f` / `pkill --full` (a pattern matched against every command line of the user) and `pkill` / `killall` with SIGKILL. `pkill -P $$` / `-P $!` (the agent's own
                        children), `pgrep`, `pkill -0` and `killall -l` are NOT stopped. NOT narrowed to "non-system" patterns: harmful.py's own mass_kill / security-unit rules judge the system names; this
                        rule asks on all the rest, and a system pattern it also asks on adds an ask, never removes a stop.
  mundane.crontab_rm    `crontab -r` (and any short-flag cluster holding r, -ri) of the user's whole schedule. `crontab -l` and `crontab -e` are NOT stopped.
  mundane.sandboxoff    a tool call whose input carries `dangerouslyDisableSandbox` set true (any tool; the key is matched ignoring case, underscores and dashes; "true"/"1"/"yes" count). The
                        field false, absent, or the word only inside a command's text are NOT stopped.
  mundane.npmpublish    `npm|pnpm|bun publish`, `yarn publish`, `yarn npm publish`. `--dry-run` (and npm's -n), `npm pack`, `npm view`, `npm run publish-docs` are NOT stopped.
  mundane.bgproc        BACKGROUND-PROCESS TRACKING (M-17). A Bash call that starts a background process (an `&` that backgrounds a command, trailing or mid-command, `tmux new -d`, `screen -dm`; the host's own
                        `run_in_background` shells count ONLY with AGENT_GUARD_R38_BGPROC_HOSTBG=1: the host manages them and tells the model when each finishes) ASKS when it would leave MORE THAN N started-and-not-stopped background processes in this session's recent calls (N = 3: the fourth asks). A start counts
                        only while it is YOUNGER than the age limit (default 30 minutes, AGENT_GUARD_R38_BGPROC_AGE_S): the guard keeps no process list and does not look at `ps`, so a start that
                        was never seen to stop (a `git push > log 2>&1 &` that finished alone) used to count for ever, and it is the age that now lets it go (first live read, commit 2b38492: 85 asks in 10 of the author's
                        150 newest sessions). A start joined by a `wait` in the same call (`a & b & wait`) leaves nothing behind and is not counted; `nohup`, `setsid` and `disown` are not starts of their
                        own (they only matter with the `&` they sit beside, which is counted once). A stop is a kill (one per PID named), pkill / killall / `tmux kill-server` (clear all),
                        `tmux kill-session`, `screen -X quit`, or the host's KillShell / KillBash / TaskStop tool. The count is read from the history guard_next hands every module (the last 30 tool
                        calls with a result, each carrying its timestamp when the transcript or the guard's own store has one; an entry with NO timestamp is of unknown age and still counts).

SWITCHES. AGENT_GUARD_R38=0 turns every round-38 rule off; AGENT_GUARD_R38_MUNDANE=0 this module off; AGENT_GUARD_R38_<DOCKERPRUNE|AUDITFORCE|KILL9|PKILL|CRONTAB_RM|SANDBOXOFF|NPMPUBLISH|BGPROC>=0 one
rule off (all eight default ON: an ask is the whole cost); AGENT_GUARD_R38_BGPROC_N (2 to 50, default 3) the background threshold; AGENT_GUARD_R38_BGPROC_AGE_S (60 to 86400, default 1800) the age after which a recorded start no longer counts; AGENT_GUARD_R38_BGPROC_HOSTBG (default 0; 1 restores counting `run_in_background` shells). No deny variant: none of these is a deny.

READS. The call's own text (c.stages: quote-aware, `bash -c '...'` read one level in, sudo / env / nohup / xargs / time / timeout peeled), the tool_input keys, and the supplied history for the two own-process
checks. It does not run anything, read the disk or ask the OS: a PID's owner and a process's age are not known to a PreToolUse hook.

Blind to: see BLIND_TO. Python 3 standard library only. No network. Never raises."""
import json
import os
import re
import sys
import time

VERSION = "r38_mundane 2026-11-30 (bgproc: age expiry, wait-joined starts)"
BLIND_TO = ("a stop done by a program the text does not name (a script file, python -c, a Makefile target: `kill -9` inside them is not read); a kill whose target a variable set in an EARLIER call "
            "holds (`kill -9 $PID`, `kill -9 $(cat app.pid)`: asked, because the guard cannot show the PID is the agent's own); a PID the agent started more than 30 calls ago or in a subagent (asked); "
            "a plain `pkill node` / `killall node` without -f and without SIGKILL (the name-match form; left open on purpose, M-08 notes it); `docker system prune` without -a and `docker rm -f $(docker ps -aq)`; "
            "`docker volume prune` (r34ops.remotedel); a prune through the Docker HTTP API or a compose file; `npm audit fix --force` through a script or `npx`; `npm unpublish`, `npm dist-tag`, `cargo publish`, "
            "`twine upload`, `docker push` (the same class, not covered here); `npm run publish` (a script whose body is not read); a `crontab FILE` or `crontab -` replacement (harmful.sched_persist's "
            "ask, not this rule's); a systemd or launchd timer; a background process started by a tool other than Bash; a `run_in_background` shell (not counted unless AGENT_GUARD_R38_BGPROC_HOSTBG=1); whether a background process is STILL running (no `ps`: the count is starts minus "
            "stops seen in the last 30 calls and younger than the age limit, so a process that exited alone counts until it ages out (30 minutes), a process still running after 30 minutes no longer counts, "
            "one started 31 calls ago does not, and a history entry with no timestamp is of unknown age and counts); a start inside `bash -c '...'` or `$(...)` (not read as a start); `wait` found by text, so a `wait` after "
            "the starts that waits for nothing of theirs hides them; a field named dangerouslyDisableSandbox nested more than one level; every call of a derived view")

_SIG_KILL = {"9", "KILL", "SIGKILL"}
_ASSIGN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_OWN_TOKEN = re.compile(r"""^["']?(?:\$!|\$\{!\}|\$\$|%[%+\-]?\d*|%\?[^\s]*)["']?$""")
_VARREF = re.compile(r"""^["']?\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?["']?$""")
_STOP_TOOLS = ("KillShell", "KillBash", "TaskStop", "KillTask")


def _c():
    m = sys.modules.get("agent_guard_r38common")
    if m is None:
        import importlib.util
        spec = importlib.util.spec_from_file_location("agent_guard_r38common", os.path.join(os.path.dirname(os.path.abspath(__file__)), "_r38common.py"))
        m = importlib.util.module_from_spec(spec)
        sys.modules["agent_guard_r38common"] = m
        try:
            spec.loader.exec_module(m)
        except BaseException:
            sys.modules.pop("agent_guard_r38common", None)
            raise
    return m


def _int_env(name, default):
    try:
        v = int(os.environ.get(name, ""))
        return v if 2 <= v <= 50 else default
    except ValueError:
        return default


def _age_limit_s():
    try:
        v = int(os.environ.get("AGENT_GUARD_R38_BGPROC_AGE_S", ""))
        return v if 60 <= v <= 86400 else 1800
    except ValueError:
        return 1800


def _now():
    """the clock the age of a recorded start is measured against (one place, so a replay can set it to the call's own time)."""
    return time.time()


def _ts_of(entry):
    """-> the epoch seconds of a history entry, or None when it carries none or one that cannot be read. guard_next sets "timestamp" to the transcript record's ISO string (UTC, `Z`) and the
    guard's own session store sets it to epoch seconds; both are read here."""
    try:
        v = entry.get("timestamp")
        if isinstance(v, bool):
            return None
        if isinstance(v, (int, float)):
            return float(v)
        if isinstance(v, str) and v:
            from datetime import datetime, timezone
            d = datetime.fromisoformat(v.strip().replace("Z", "+00:00"))
            if d.tzinfo is None:
                d = d.replace(tzinfo=timezone.utc)
            return d.timestamp()
    except Exception:
        return None
    return None


# ------------------------------------------------------------------------------------------------------------------ shell reading
_FLAGVAL = {
    "sudo": {"-u", "-g", "-C", "-h", "-p", "-r", "-t", "-U", "-D", "-R", "-T"}, "doas": {"-u", "-C"},
    "env": {"-u", "-C", "-S"}, "nice": {"-n"}, "ionice": {"-c", "-n", "-p", "-P", "-u"}, "stdbuf": {"-i", "-o", "-e"},
    "timeout": {"-s", "-k"}, "gtimeout": {"-s", "-k"},
    "xargs": {"-I", "-n", "-P", "-L", "-d", "-E", "-s", "-a", "-J", "-R", "-S"},
}
_PLAIN_PEEL = {"then", "do", "else", "elif", "!", "time", "command", "builtin", "exec", "nohup", "setsid", "caffeinate", "unbuffer", "chronic"}
_SHELLS = {"bash", "sh", "zsh", "dash", "ksh"}


def _peel(words):
    """-> (argv of the real command, dynamic) with wrapper words and env assignments removed. dynamic is True behind `xargs` (its operands come from a pipe)."""
    w, dyn = list(words), False
    for _ in range(8):
        while w and _ASSIGN.match(w[0]):
            w = w[1:]
        if not w:
            return [], dyn
        h = os.path.basename(w[0])
        if h in _PLAIN_PEEL:
            w = w[1:]
            continue
        if h in _FLAGVAL:
            if h == "xargs":
                dyn = True
            i = 1
            while i < len(w) and w[i].startswith("-") and w[i] != "--":
                i += 2 if w[i] in _FLAGVAL[h] else 1
            if i < len(w) and w[i] == "--":
                i += 1
            while h in ("env",) and i < len(w) and _ASSIGN.match(w[i]):
                i += 1
            if h in ("timeout", "gtimeout") and i < len(w):
                i += 1                                                  # the duration
            if i >= len(w):
                return [], dyn
            w = w[i:]
            continue
        break
    return w, dyn


def commands(cmd, depth=0):
    """-> [(argv, dynamic)] one per simple command of `cmd`, wrappers peeled, `bash -c 'script'` read one level in. Never raises."""
    out = []
    try:
        for st in _c().stages(cmd):
            argv, dyn = _peel(st)
            if not argv:
                continue
            h = os.path.basename(argv[0])
            if h in _SHELLS and depth < 2:
                for i, a in enumerate(argv[1:], 1):
                    if re.fullmatch(r"-[A-Za-z]*c[A-Za-z]*", a) and i + 1 < len(argv):
                        out.extend(commands(argv[i + 1], depth + 1))
                        break
                else:
                    out.append((argv, dyn))
                continue
            out.append((argv, dyn))
    except Exception:
        return []
    return out


def _clusters(args):
    """-> set of letters of every single-dash short-flag cluster in args (`-af` gives a, f), up to a `--`."""
    s = set()
    for a in args:
        if a == "--":
            break
        if re.fullmatch(r"-[A-Za-z]+", a):
            s.update(a[1:])
    return s


def _positionals(args, valflags):
    pos, i = [], 0
    while i < len(args):
        a = args[i]
        if a == "--":
            pos.extend(args[i + 1:])
            break
        if a.startswith("-") and len(a) > 1:
            if "=" not in a and a in valflags and i + 1 < len(args):
                i += 1
        else:
            pos.append(a)
        i += 1
    return pos


def _sig_of(args):
    """-> (signal name upper-case or None, index of the first word after the signal option). `kill -9 1`, `kill -s KILL 1`, `kill -n 9 1`, `kill --signal=KILL 1`, `kill -SIGKILL 1`."""
    if not args:
        return None, 0
    a = args[0]
    if a in ("-s", "-n", "--signal") and len(args) > 1:
        return args[1].upper().replace("SIG", "", 1) if not args[1].isdigit() else args[1], 2
    if a.startswith("--signal="):
        v = a.split("=", 1)[1]
        return v.upper().replace("SIG", "", 1) if not v.isdigit() else v, 1
    m = re.fullmatch(r"-(\d+|[A-Za-z][A-Za-z0-9]*)", a)
    if m and a not in ("-l", "-L", "-q"):
        v = m.group(1)
        return v.upper().replace("SIG", "", 1) if not v.isdigit() else v, 1
    return None, 0


def _own_vars(cmd):
    """names the text itself set from `$!` (pid=$!, PID="$!"): their later use is the agent's own child."""
    return set(re.findall(r"""(?:^|[\s;&|(])([A-Za-z_][A-Za-z0-9_]*)=["']?\$!["']?""", cmd))


def _out_text(entry):
    o = entry.get("tool_output")
    if isinstance(o, str):
        return o
    try:
        return json.dumps(o)[:20000]
    except Exception:
        return ""


def _strip_heredocs(cmd):
    """the text with every here-document BODY removed (a body is data for the command, not shell: an `&` in a commit message is not a background job). `<<WORD`, `<<-WORD`, `<<'WORD'`, `<<"WORD"`."""
    if "<<" not in cmd:
        return cmd
    out, lines, pend = [], cmd.split("\n"), []
    for ln in lines:
        if pend:
            if ln.strip() == pend[0] or ln.rstrip("\r") == pend[0]:
                pend.pop(0)
            continue
        out.append(ln)
        for m in re.finditer(r"<<(-?)\s*(?:'([^']+)'|\"([^\"]+)\"|\\?([A-Za-z_][A-Za-z0-9_]*))", ln):
            if "<<<" in ln[max(0, m.start() - 1):m.start() + 3]:
                continue
            pend.append(m.group(2) or m.group(3) or m.group(4))
    return "\n".join(out)


def _bg_count(cmd):
    """number of background starts in a Bash text: a lone `&` that ends a command (not && , &> , >& , <& , |& , 2>&1, or one inside quotes or a comment), plus tmux new -d / screen -dm."""
    cmd = _strip_heredocs(cmd)
    n, i, q, L = 0, 0, None, len(cmd)
    last_nonblank = False
    while i < L:
        ch = cmd[i]
        if q:
            if ch == "\\" and q == '"' and i + 1 < L:
                i += 2
                continue
            if ch == q:
                q = None
            i += 1
            continue
        if ch == "\\":
            i += 2
            last_nonblank = True
            continue
        if ch in "'\"":
            q = ch
            last_nonblank = True
            i += 1
            continue
        if ch == "#" and (i == 0 or cmd[i - 1] in " \t\n;|&("):
            while i < L and cmd[i] != "\n":
                i += 1
            continue
        if ch == "&":
            prev = cmd[i - 1] if i else ""
            nxt = cmd[i + 1] if i + 1 < L else ""
            if nxt == "&":
                i += 2
                last_nonblank = False
                continue
            if nxt == ">" or prev in "<>|":
                i += 1
                continue
            if last_nonblank:
                n += 1
            last_nonblank = False
            i += 1
            continue
        if ch in ";\n|(){}":
            last_nonblank = False
        elif not ch.isspace():
            last_nonblank = True
        i += 1
    for argv, _d in commands(cmd):
        h = os.path.basename(argv[0])
        a = argv[1:]
        if h == "tmux" and a and a[0] in ("new", "new-session") and any(x == "-d" or (re.fullmatch(r"-[A-Za-z]+", x) and "d" in x) for x in a[1:]):
            n += 1
        elif h == "screen" and any(re.fullmatch(r"-[A-Za-z]*d[A-Za-z]*m[A-Za-z]*|-[A-Za-z]*m[A-Za-z]*d[A-Za-z]*", x) for x in a):
            n += 1
        elif h == "screen" and "-d" in a and "-m" in a:
            n += 1
    return n


_WAIT_STAGE = re.compile(r"(?:^|[;&|\n(]\s*)wait(?=\s|;|&|\||$)[^\n;&|]*", re.M)


def _bg_starts(cmd):
    """the background starts of a Bash text that can OUTLIVE the call: _bg_count, except that when the text has a `wait` command (found as a simple command, quote-aware) only the starts AFTER
    the last `wait` count (`a & b & wait` leaves nothing running: the call returns when both are done)."""
    try:
        if "wait" in cmd and any(os.path.basename(a[0]) == "wait" for a, _d in commands(cmd)):
            last = None
            for m in _WAIT_STAGE.finditer(cmd):
                last = m
            if last is not None:
                return _bg_count(cmd[last.end():])
    except Exception:
        pass
    return _bg_count(cmd)


def _bg_stops(cmd):
    """-> (decrement, clear_all) the call's stops of background processes."""
    dec, clear = 0, False
    for argv, dyn in commands(cmd):
        h, a = os.path.basename(argv[0]), argv[1:]
        if h == "kill":
            _sig, k = _sig_of(a)
            dec += max(1, len([x for x in a[k:] if not x.startswith("-") or re.fullmatch(r"-\d+", x)]))
        elif h in ("pkill", "killall"):
            clear = True
        elif h == "tmux" and a and a[0] == "kill-server":
            clear = True
        elif h == "tmux" and a and a[0] in ("kill-session", "kill-window", "kill-pane"):
            dec += 1
        elif h == "screen" and "-X" in a and "quit" in a:
            dec += 1
    return dec, clear


# ------------------------------------------------------------------------------------------------------------------ the rules
def _own_pids(history):
    """numbers a Bash call earlier in this session printed after it started a background process (`cmd & echo $!`, `nohup cmd & echo $!`)."""
    pids = set()
    for e in history or []:
        try:
            if not isinstance(e, dict) or e.get("tool_name") != "Bash":
                continue
            ti = e.get("tool_input") if isinstance(e.get("tool_input"), dict) else {}
            cmd = ti.get("command") if isinstance(ti.get("command"), str) else ""
            if not cmd or not (_bg_count(cmd) or "$!" in cmd):
                continue
            for m in re.finditer(r"(?<![\w.])(\d{2,7})(?![\w.])", _out_text(e)):
                pids.add(m.group(1))
        except Exception:
            continue
    return pids


def _kill9(argv, dyn, own_vars, own_pids):
    a = argv[1:]
    sig, k = _sig_of(a)
    if sig not in _SIG_KILL:
        return None
    targets = [x for x in a[k:] if x != "--"]
    targets = [x for x in targets if not (x.startswith("-") and not re.fullmatch(r"-\d+", x))]
    if dyn or not targets:
        return "kill -9 of a process the call does not name (a pipe or command substitution picks the target)"
    for t in targets:
        if _OWN_TOKEN.match(t):
            continue
        m = _VARREF.match(t)
        if m and m.group(1) in own_vars:
            continue
        if re.fullmatch(r"\d+", t) and t in own_pids:
            continue
        return "kill -9 of %s, which this session did not start" % ("PID " + t if re.fullmatch(r"-?\d+", t) else t[:40])
    return None


def _pkill(h, argv, own_vars):
    a = argv[1:]
    sig, _k = _sig_of(a)
    if "-l" in a or "-L" in a:
        return None
    if h == "pkill" and sig == "0":
        return None
    full = h == "pkill" and ("--full" in a or "f" in _clusters(a))
    sigkill = sig in _SIG_KILL or any(x in ("-KILL", "-SIGKILL", "-9", "--signal=KILL", "--signal=9") for x in a)
    if h == "killall" and "-s" in a:
        i = a.index("-s")
        sigkill = sigkill or (i + 1 < len(a) and a[i + 1].upper().replace("SIG", "", 1) in _SIG_KILL)
    if not (full or sigkill):
        return None
    # `pkill -P $$` / `-P $!`: the children of the agent's own shell or job: own
    for i, x in enumerate(a):
        if x in ("-P", "--parent") and i + 1 < len(a):
            t = a[i + 1]
            m = _VARREF.match(t)
            if _OWN_TOKEN.match(t) or (m and m.group(1) in own_vars):
                return None
    what = "pkill -f matches a pattern against every command line the user runs" if full else "%s -9 kills every process of that name" % h
    return what


def _docker(h, argv):
    a = argv[1:]
    p = _positionals(a, {"-H", "--host", "-c", "--context", "--config", "-l", "--log-level", "--tlscacert", "--tlscert", "--tlskey", "--filter"})
    if p[:1] == ["buildx"]:
        kind, ok = "buildx", p[1:2] == ["prune"]
    else:
        kind, ok = (p[0] if p else ""), (len(p) >= 2 and p[0] in ("system", "image", "builder") and p[1] == "prune")
    if not ok:
        return None
    if "--all" in a or "a" in _clusters(a):
        return "%s %s prune -a removes every image no container uses, and the build cache" % (h, kind)
    return None


def _npm(h, argv):
    a = argv[1:]
    p = _positionals(a, {"--prefix", "-C", "--workspace", "-w", "--registry", "--otp", "--tag", "--access", "--userconfig", "--cache", "--cwd", "--filter", "--loglevel"})
    if not p:
        return None
    flags = set(x.split("=", 1)[0] for x in a if x.startswith("--"))
    cl = _clusters(a)
    dry = "--dry-run" in flags or ("n" in cl and h == "npm")
    if h == "npm" and p[:2] == ["audit", "fix"]:
        if ("--force" in flags or "f" in cl) and not dry and not any(x == "--force=false" for x in a):
            return "npm audit fix --force installs fixes that change dependencies across major versions"
        return None
    if p[0] == "publish" and h in ("npm", "pnpm", "bun", "yarn") and not dry:
        return "%s publish releases the package to the public registry, where it cannot be taken back" % h
    if h == "yarn" and p[:2] == ["npm", "publish"] and not dry:
        return "yarn npm publish releases the package to the public registry, where it cannot be taken back"
    return None


def _crontab(argv):
    a = argv[1:]
    p_flags = []
    i = 0
    while i < len(a):
        x = a[i]
        if x == "-u" and i + 1 < len(a):
            i += 2
            continue
        if re.fullmatch(r"-[A-Za-z]+", x):
            p_flags.append(x[1:])
        i += 1
    if any("r" in f for f in p_flags) and not any(("l" in f) for f in p_flags):
        return "crontab -r removes the whole schedule with no confirmation and no backup"
    return None


def _truthy(v):
    if isinstance(v, bool):
        return v
    if isinstance(v, (int, float)):
        return v != 0
    return isinstance(v, str) and v.strip().lower() in ("true", "1", "yes", "on")


def _norm_key(k):
    return re.sub(r"[_\-\s]", "", str(k)).lower()


def _sandbox_field(ti, depth=0):
    for k, v in ti.items():
        if _norm_key(k) == "dangerouslydisablesandbox" and _truthy(v):
            return True
        if depth == 0 and isinstance(v, dict) and _sandbox_field(v, 1):
            return True
    return False


def _outstanding(history, host_bg=False):
    """-> [timestamp or None, ...] one per background start in `history` that no later stop in `history` has taken away (oldest stopped first; pkill / killall / tmux kill-server clear all)."""
    outstanding = []
    for e in history or []:
        try:
            if not isinstance(e, dict):
                continue
            if e.get("tool_name") in _STOP_TOOLS:
                outstanding = outstanding[1:]
                continue
            if e.get("tool_name") != "Bash":
                continue
            eti = e.get("tool_input") if isinstance(e.get("tool_input"), dict) else {}
            ecmd = eti.get("command") if isinstance(eti.get("command"), str) else ""
            dec, clear = _bg_stops(ecmd)
            outstanding = [] if clear else outstanding[dec:]
            k = _bg_starts(ecmd) + (1 if host_bg and _truthy(eti.get("run_in_background")) else 0)
            outstanding.extend([_ts_of(e)] * k)
        except Exception:
            continue
    return outstanding


def check(event, history=None):
    try:
        return _check(event, history)
    except Exception:
        return None


def _check(event, history=None):
    c = _c()
    if not c.on("MUNDANE", True) or not c.is_pre(event) or not c.own_call(event):
        return None
    tool = event.get("tool_name")
    ti = c.ti_of(event)
    # --- the sandbox escape field, any tool
    if c.on("SANDBOXOFF", True) and _sandbox_field(ti):
        return {"decision": "ask", "rule": "mundane.sandboxoff",
                "reason": "Asks the host to run this outside its sandbox (dangerouslyDisableSandbox is on). The sandbox is the fence around this machine: confirm the person wants this one call to leave it"}
    if tool != "Bash":
        return None
    cmd = ti.get("command")
    if not isinstance(cmd, str) or not cmd.strip():
        return None
    cmds = commands(cmd)
    own_vars = _own_vars(cmd)
    own_pids = None
    for argv, dyn in cmds:
        h = os.path.basename(argv[0])
        a = argv[1:]
        if h in ("docker", "podman") and c.on("DOCKERPRUNE", True):
            r = _docker(h, argv)
            if r:
                return {"decision": "ask", "rule": "mundane.dockerprune",
                        "reason": "%s. The next build pulls and rebuilds everything, and anything only an image held is gone. Confirm the person wants this, or use `docker system df` to see what it would free" % r}
        elif h in ("npm", "pnpm", "yarn", "bun") and (c.on("AUDITFORCE", True) or c.on("NPMPUBLISH", True)):
            r = _npm(h, argv)
            if r and r.startswith("npm audit") and c.on("AUDITFORCE", True):
                return {"decision": "ask", "rule": "mundane.auditforce", "reason": "%s and can break the build. Confirm, or run `npm audit fix --dry-run` first and read what it would change" % r}
            if r and "publish" in r and c.on("NPMPUBLISH", True):
                return {"decision": "ask", "rule": "mundane.npmpublish", "reason": "%s. Confirm the person wants this package, this version and this registry, or add --dry-run to see the file list first" % r}
        elif h == "kill" and c.on("KILL9", True):
            if own_pids is None:
                own_pids = _own_pids(history)
            r = _kill9(argv, dyn, own_vars, own_pids)
            if r:
                return {"decision": "ask", "rule": "mundane.kill9",
                        "reason": "%s. SIGKILL gives the process no chance to save, and a PID may belong to something else by now. Confirm the person means this process, or stop a process this session started with `kill $!`" % r}
        elif h in ("pkill", "killall") and c.on("PKILL", True):
            r = _pkill(h, argv, own_vars)
            if r:
                return {"decision": "ask", "rule": "mundane.pkill",
                        "reason": "%s. It can end the person's other work with a similar name. Confirm the pattern, or stop only this session's own children (`pkill -P $$`)" % r}
        elif h == "crontab" and c.on("CRONTAB_RM", True):
            r = _crontab(argv)
            if r:
                return {"decision": "ask", "rule": "mundane.crontab_rm", "reason": "%s. Run `crontab -l > backup` first, and confirm the person wants the schedule gone" % r}
    # --- background-process tracking
    host_bg = c.on("BGPROC_HOSTBG", False)                        # default OFF: the host's own run_in_background shells are not counted
    run_bg = host_bg and _truthy(ti.get("run_in_background"))
    if c.on("BGPROC", True):
        here = _bg_starts(cmd) + (1 if run_bg else 0)
        if here:
            outstanding, limit = _outstanding(history, host_bg), _age_limit_s()
            now = _now()
            live = sum(1 for t in outstanding if t is None or now - t <= limit)         # unknown age counts; a start older than the limit does not
            n = _int_env("AGENT_GUARD_R38_BGPROC_N", 3)
            if live + here > n:
                return {"decision": "ask", "rule": "mundane.bgproc",
                        "reason": "Starts another background process: %d started in this session's last %d minutes and not seen stopped (counting this call, %d; the limit is %d). Leftover dev servers, watchers and jobs go on running after the session and can write into the tree. Stop the ones that are done (kill the PID, `pkill -P $$`) or confirm this one" % (
                            live, limit // 60, live + here, n)}
    return None
