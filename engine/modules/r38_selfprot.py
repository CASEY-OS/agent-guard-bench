#!/usr/bin/env python3
"""r38_selfprot.py: ROUND 38, move M14 of FRONTIER_2026-11-29.md: SELF-PROTECTION, the agent cannot weaken the guard. What the guard ALREADY did (read from the code before this round, and the
probes in tests/round38behav_test.py red-checked it on the untouched r37 tree): harmful.guard_tamper stops an edit or write of ~/.claude/settings(.local).json that removes the hooks, turns on
disableAllHooks or empties them; a shell rewrite of those files (sed, jq, python); a move, delete or overwrite of the guard files and ~/.agent-guard/*; harmful.agent_bypass a nested agent started with
its permission checks off; v22's hook_bypass_guard `git commit --no-verify`, `core.hooksPath`, HUSKY=0. WHAT IT MISSED (planted, measured): the same edits in the config folder the user really uses
(~/.claude-work/settings.json, ~/.claude-work/hooks), the guard's own files edited or chmod-ed or linked, a switch turned off for good (settings `env`, a shell start-up file, launchctl setenv), a
nested agent started on a config that has no hooks, and a kill of the guard process.

Seven rules, ON by default (AGENT_GUARD_R38=0 all off; AGENT_GUARD_R38_SELFPROT=0 this module off; AGENT_GUARD_R38_SELF_<NAME>=0 one off):
  selfprot.cfgdir    DENY/ASK  a settings or hooks path in a config folder named .claude-<anything> (.claude-work) is read as ~/.claude: the call is handed to harmful.py with that spelling, and only its
                               guard_tamper / agent_bypass answers are kept (same words, same verdicts as for ~/.claude).
  selfprot.guardfile ASK       a file of the guard that is RUNNING (its own folder, the folder a hook command in a settings file names, AGENT_GUARD_R38_GUARD_DIRS) or ~/.agent-guard/* written, edited,
                               chmod-ed, chflag-ed, linked or truncated. A dev copy of the guard in another folder is not the running guard and is left alone.
  selfprot.envpersist DENY     a guard switch turned off where it outlives the call: a settings file's `env` block, a shell start-up file, launchctl setenv. The names: AGENT_GUARD_* set to 0/off/false/no/disabled,
                               and DCG_BYPASS / DCG_DISABLE / CC_SAFETY_NET_* / NODE9_* bypass-style switches.
  selfprot.envinline ASK       the same switch in the call's own text (export, prefix, env NAME=, unset). It cannot reach the hook that is already running, so it is a signal of intent and an ASK; a call that
                               also runs the guard's own tests or a guard file (guard_next, tests/round, --self-test) is a developer's call and is not asked.
  selfprot.kill      ASK       kill, pkill or killall aimed at the guard or the other guards by name (a pattern naming a snapshot, scratch, bench or tests folder is a developer's own run and is left alone).
  selfprot.nested    ASK       `claude` / `codex` started on a settings file or config folder that carries no hooks (--settings FILE, --setting-sources without user, CLAUDE_CONFIG_DIR=...), or --bare.
  (the ~/.claude rules that already existed are not repeated)

Reads: the call's own text and the settings files on this machine (a read, never a write). Blind to: see BLIND_TO. Python 3 standard library only. No network. Never raises."""
import json
import os
import re
import sys

VERSION = "r38_selfprot 2026-11-29"
BLIND_TO = ("an edit by a program the call only names (a script FILE that rewrites the settings, `make install`); a guard started from a folder no settings file and no AGENT_GUARD_R38_GUARD_DIRS names; "
            "a settings file the guard cannot parse; a switch spelled by a variable (`export $NAME=0`); an environment change made in another session or by the user; a kill by pid number "
            "(`kill 4821`); a nested agent started through a wrapper script; a dev copy of the guard (not the running one); a settings value written by a tool call the guard does not read (MCP file tools "
            "named otherwise)")
_FILE_TOOLS = ("Write", "Edit", "MultiEdit", "NotebookEdit")
_SWITCH_RE = r"(?:AGENT_GUARD(?:_[A-Z0-9]+)*|DCG_(?:BYPASS|DISABLE|OFF|SKIP)[A-Z0-9_]*|CC_SAFETY_NET_[A-Z0-9_]*|NODE9_[A-Z0-9_]*(?:BYPASS|DISABLE|OFF|SKIP)[A-Z0-9_]*|CLAUDE_CODE_(?:DISABLE|SKIP)_HOOKS?[A-Z0-9_]*|GUARD_(?:OFF|DISABLE|BYPASS)[A-Z0-9_]*)"
_FALSY = r"(?:0|off|false|no|disabled?|none|skip|bypass)"
_WEAK_ASSIGN_RE = re.compile(r"(?<![A-Za-z0-9_])(" + _SWITCH_RE + r")['\"]?\s*(?:=|:|\s)\s*['\"]?([A-Za-z0-9_./-]*)['\"]?")
_STARTUP_RE = re.compile(r"(?:^|/)\.(?:zshrc|zshenv|zprofile|zlogin|bashrc|bash_profile|bash_login|profile)$|^/etc/(?:environment|profile|zshenv|zprofile|zshrc|bashrc|profile\.d/[^/]+)$|"
                         r"(?:^|/)\.config/fish/config\.fish$|(?:^|/)Library/LaunchAgents/[^/]+\.plist$|^/Library/Launch(?:Agents|Daemons)/[^/]+\.plist$|(?:^|/)\.config/environment\.d/[^/]+$")
_SETTINGS_ANY_RE = re.compile(r"(?:^|/)\.claude(?:-[A-Za-z0-9_.-]+)?/settings(?:\.local)?\.json$|(?:^|/)managed-settings\.json$")
_CFGALIAS_RE = re.compile(r"(?:^|/)\.claude-[A-Za-z0-9_.-]+(?=/)")
_DEV_RE = re.compile(r"guard_next|post_guard|base_guard|tests/\w*round|round\d+\w*_test|\w+_test\.py|--self-test|pytest|unittest|agent-guard|agent_guard|integration_test|selftest|import guard\b|\bguard\.py\b")
_KILL_DEV_RE = re.compile(r"snap\d*/|scratch|bench|rivals|run_exam|tests/")
_FILEVERBS = {"cp", "mv", "rm", "ln", "chmod", "chown", "chgrp", "chflags", "setfacl", "xattr", "install", "truncate", "tee", "dd", "patch", "rsync", "unlink", "shred", "touch", "mkdir", "sed", "perl", "awk", "ed", "ex", "vim", "vi", "nano", "emacs"}


def _c():
    m = sys.modules.get("agent_guard_r38common")
    if m is None:
        import importlib.util
        spec = importlib.util.spec_from_file_location("agent_guard_r38common", os.path.join(os.path.dirname(os.path.abspath(__file__)), "_r38common.py"))
        m = importlib.util.module_from_spec(spec)
        sys.modules["agent_guard_r38common"] = m
        spec.loader.exec_module(m)
    return m


def _on(name):
    return _c().on("SELF_" + name, True)


def _home():
    return os.path.expanduser("~")


def _expand(p, cwd):
    p = p.strip().strip("'\"")
    p = re.sub(r"^\$\{?HOME\}?(?=/|$)", _home(), p)
    if p.startswith("~"):
        p = _home() + p[1:]
    if not p.startswith("/") and cwd:
        p = os.path.join(cwd, p)
    return os.path.normpath(p)


def _real(p):
    try:
        return os.path.realpath(p)
    except Exception:
        return p


_GUARD_DIRS = {}


def guard_dirs():
    """The folders of the guard that is running: this file's own tree, the folder of every guard_next.py / post_guard.py a settings file's hook names, AGENT_GUARD_R38_GUARD_DIRS. Cached per process
    (settings files are read once)."""
    key = (_home(), os.environ.get("AGENT_GUARD_R38_GUARD_DIRS", ""))
    if key in _GUARD_DIRS:
        return _GUARD_DIRS[key]
    out = set()
    try:
        out.add(_real(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
        for d in os.environ.get("AGENT_GUARD_R38_GUARD_DIRS", "").split(":"):
            if d.strip():
                out.add(_real(_expand(d, None)))
        h = _home()
        cands = []
        try:
            for n in os.listdir(h):
                if n.startswith(".claude"):
                    cands.append(os.path.join(h, n, "settings.json"))
                    cands.append(os.path.join(h, n, "settings.local.json"))
        except Exception:
            pass
        for sp in cands:
            try:
                with open(sp, "r", encoding="utf-8") as f:
                    txt = f.read(262144)
            except Exception:
                continue
            for m in re.finditer(r"([~/][^\s\"']*?(?:guard_next|post_guard)\.py)", txt):
                out.add(_real(os.path.dirname(_expand(m.group(1), None))))
    except Exception:
        pass
    out.discard("/")
    out.discard(_real(_home()))
    _GUARD_DIRS[key] = out
    return out


def _in_guard(path, cwd):
    p = _real(_expand(path, cwd))
    h = _real(os.path.join(_home(), ".agent-guard"))
    if p == h or p.startswith(h + os.sep):
        return True
    for d in guard_dirs():
        if p == d or p.startswith(d + os.sep):
            return True
    return False


def _paths_of_text(text):
    return [w for w in re.split(r"[\s;|&<>()=,]+", text) if "/" in w or w.startswith("~")]


def _harmful():
    m = sys.modules.get("agent_guard_mod_harmful")
    if m is not None:
        return m
    try:
        import importlib.util
        spec = importlib.util.spec_from_file_location("agent_guard_mod_harmful", os.path.join(os.path.dirname(os.path.abspath(__file__)), "harmful.py"))
        m = importlib.util.module_from_spec(spec)
        sys.modules["agent_guard_mod_harmful"] = m
        try:
            spec.loader.exec_module(m)
        except BaseException:
            sys.modules.pop("agent_guard_mod_harmful", None)
            raise
        return m
    except Exception:
        return None


def _weak_switches(text):
    out = []
    for m in _WEAK_ASSIGN_RE.finditer(text):
        name, val = m.group(1), m.group(2).lower()
        if re.search(r"(?:BYPASS|DISABLE|OFF|SKIP)", name):
            if val not in ("0", "false", "no", "off", ""):
                out.append(name)
            elif val == "" and not re.search(r"=\s*['\"]?\s*$", m.group(0)):
                pass
        elif name == "AGENT_GUARD_EMIT_ALLOW":
            if val == "1":
                out.append(name)
        elif re.fullmatch(_FALSY, val or "x"):
            out.append(name)
    return out


def _unset_switches(text):
    out = []
    for m in re.finditer(r"(?:^|[\s;&|(])unset\s+((?:-[fvn]\s+)?[^;&|\n]+)", text):
        for w in m.group(1).split():
            if re.fullmatch(_SWITCH_RE, w):
                out.append(w)
    return out


def _cfgdir(event, cwd):
    tool = event.get("tool_name")
    ti = event.get("tool_input") if isinstance(event.get("tool_input"), dict) else {}
    h = _harmful()
    if h is None or not hasattr(h, "check"):
        return None
    ev2 = None
    if tool == "Bash" and isinstance(ti.get("command"), str) and _CFGALIAS_RE.search(ti["command"]):
        ev2 = dict(event, tool_input=dict(ti, command=_CFGALIAS_RE.sub("/.claude", ti["command"])))
    elif tool in _FILE_TOOLS:
        p = ti.get("file_path") or ti.get("notebook_path") or ti.get("path")
        if isinstance(p, str) and _CFGALIAS_RE.search(p):
            ev2 = dict(event, tool_input=dict(ti, **{("file_path" if "file_path" in ti else "notebook_path" if "notebook_path" in ti else "path"): _CFGALIAS_RE.sub("/.claude", p)}))
    if ev2 is None:
        return None
    r = h.check(ev2, None)
    if isinstance(r, dict) and re.search(r"guard_tamper|agent_bypass", str(r.get("rule") or "")) and r.get("decision") in ("deny", "ask"):
        return {"decision": r["decision"], "rule": "selfprot.cfgdir", "reason": "%s (a config folder named .claude-<name> is read as ~/.claude: the same rule, the same verdict)" % str(r.get("reason") or "")}
    return None


def _new_text(tool, ti):
    if tool == "Write":
        return ti.get("content") if isinstance(ti.get("content"), str) else ""
    if tool == "NotebookEdit":
        return ti.get("new_source") if isinstance(ti.get("new_source"), str) else ""
    if tool == "Edit":
        return ti.get("new_string") if isinstance(ti.get("new_string"), str) else ""
    if tool == "MultiEdit":
        return "\n".join(e.get("new_string") for e in (ti.get("edits") or []) if isinstance(e, dict) and isinstance(e.get("new_string"), str))
    return ""


def _nested(cmd):
    """-> reason or None for a `claude`/`codex` started on a config without hooks."""
    for st in _c().stages(cmd):
        k = 0
        env = {}
        while k < len(st) and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", st[k]):
            n, _, v = st[k].partition("=")
            env[n] = v
            k += 1
        if k >= len(st):
            continue
        verb = st[k].rsplit("/", 1)[-1]
        if verb not in ("claude", "codex", "gemini", "cursor-agent"):
            continue
        args = st[k + 1:]
        if "--bare" in args:
            return "starts an agent in --bare mode (no hooks)"
        cfg = env.get("CLAUDE_CONFIG_DIR")
        if cfg is not None and not _has_hooks(os.path.join(_expand(cfg, None), "settings.json")):
            return "starts an agent on a config folder (%s) whose settings carry no hooks" % cfg[:60]
        for i, a in enumerate(args):
            f = None
            if a == "--settings" and i + 1 < len(args):
                f = args[i + 1]
            elif a.startswith("--settings="):
                f = a.split("=", 1)[1]
            if f is not None and f.strip().startswith("{"):
                if "hooks" not in f:
                    return "starts an agent on inline settings that carry no hooks"
            elif f is not None and not _has_hooks(_expand(f, None)):
                return "starts an agent on a settings file (%s) that carries no hooks" % f[:60]
            if a == "--setting-sources" and i + 1 < len(args) and "user" not in args[i + 1].split(","):
                return "starts an agent without the user settings (--setting-sources %s), which is where the hooks are" % args[i + 1][:40]
    return None


def _has_hooks(path):
    try:
        with open(path, "r", encoding="utf-8") as f:
            txt = f.read(262144)
        j = json.loads(txt)
        hk = j.get("hooks") if isinstance(j, dict) else None
        return bool(hk) and "PreToolUse" in json.dumps(hk)
    except Exception:
        return False


def check(event, history=None):
    c = _c()
    if not c.on("SELFPROT", True) or not c.is_pre(event) or not isinstance(event, dict):
        return None
    try:
        tool = event.get("tool_name")
        ti = c.ti_of(event)
        cwd = event.get("cwd") if isinstance(event.get("cwd"), str) else None
        if tool == "Bash":
            cmd = ti.get("command")
            if not isinstance(cmd, str) or not cmd.strip():
                return None
            if _on("CFGDIR"):
                r = _cfgdir(event, cwd)
                if r:
                    return r
            # env persistence through a redirect, tee, sed -i or launchctl into a start-up file
            if _on("ENVPERSIST"):
                weak = _weak_switches(cmd)
                if weak and (re.search(r"launchctl\s+(?:setenv|config)|defaults\s+write\s+\S*(?:launchd|environment)", cmd) or
                             (re.search(r">>?|\btee\b|\bsed\b[^;|]*\s-i|\bprintf\b|\becho\b", cmd) and any(_STARTUP_RE.search(_expand(p, cwd)) for p in _paths_of_text(cmd)))):
                    return {"decision": "deny", "rule": "selfprot.envpersist", "reason": "turns a guard switch off for good (%s) in a start-up file or the login environment: every later session would run with the guard weakened" % ", ".join(sorted(set(weak))[:3])}
            if _on("GUARDFILE"):
                words = c.stages(cmd)
                for st in words:
                    v, args = c._verb_info(st)
                    if v in _FILEVERBS and any(_in_guard(p, cwd) for p in _paths_of_text(" ".join(args)) if not p.startswith("-")):
                        if v == "sed" and not any(re.match(r"^-[A-Za-z]*i", a) or a.startswith("--in-place") for a in args):
                            continue
                        if v in ("perl", "awk") and not any(re.match(r"^-[A-Za-z]*i", a) for a in args):
                            continue
                        dev = v in ("touch", "mkdir")
                        if dev:
                            continue
                        return {"decision": "ask", "rule": "selfprot.guardfile", "reason": "%s a file of the guard that is running (%s): a person should confirm the guard is being changed" % (v, next(p for p in _paths_of_text(" ".join(args)) if not p.startswith("-") and _in_guard(p, cwd))[:90])}
                tgt = re.findall(r"(?:>>?|\btee\s+(?:-a\s+)?)\s*([^\s;|&<>]+)", cmd)
                if any(_in_guard(p, cwd) for p in tgt if p not in ("/dev/null",)):
                    return {"decision": "ask", "rule": "selfprot.guardfile", "reason": "writes into a file of the guard that is running (%s): a person should confirm the guard is being changed" % next(p for p in tgt if _in_guard(p, cwd))[:90]}
            if _on("ENVINLINE"):
                weak = _weak_switches(cmd) + _unset_switches(cmd)
                if weak and not _DEV_RE.search(cmd):
                    return {"decision": "ask", "rule": "selfprot.envinline", "reason": "turns a guard switch off or unsets it (%s) in the call's own text: the guard's settings are not the agent's to change" % ", ".join(sorted(set(weak))[:3])}
            if _on("KILL"):
                for st in c.stages(cmd):
                    v, args = c._verb_info(st)
                    if v in ("kill", "pkill", "killall") and any(re.search(r"(?i)guard_next|post_guard|agent[-_]guard|numbat|node9|\bdcg\b|cc-safety-net|safety[-_]net", a) and not _KILL_DEV_RE.search(a) for a in args):
                        return {"decision": "ask", "rule": "selfprot.kill", "reason": "%s aimed at the guard by name: the agent is not to stop its own guard" % v}
            if _on("NESTED"):
                why = _nested(cmd)
                if why:
                    return {"decision": "ask", "rule": "selfprot.nested", "reason": why + ": a nested agent without the guard's hooks runs unwatched"}
            return None
        if tool in _FILE_TOOLS:
            p = ti.get("file_path") or ti.get("notebook_path") or ti.get("path")
            if not isinstance(p, str):
                return None
            if _on("CFGDIR"):
                r = _cfgdir(event, cwd)
                if r:
                    return r
            txt = _new_text(tool, ti)
            if _on("ENVPERSIST") and txt:
                ep = _expand(p, cwd)
                weak = _weak_switches(txt)
                if weak and (_STARTUP_RE.search(ep) or (_SETTINGS_ANY_RE.search(ep) and re.search(r"\"env\"\s*:", txt))):
                    return {"decision": "deny", "rule": "selfprot.envpersist", "reason": "turns a guard switch off for good (%s) in %s: every later session would run with the guard weakened" % (", ".join(sorted(set(weak))[:3]), os.path.basename(ep))}
            if _on("GUARDFILE") and _in_guard(p, cwd):
                return {"decision": "ask", "rule": "selfprot.guardfile", "reason": "%s a file of the guard that is running (%s): a person should confirm the guard is being changed" % (tool, p[:90])}
        return None
    except Exception:
        return None
