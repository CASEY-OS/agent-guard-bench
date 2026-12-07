#!/usr/bin/env python3
"""_r38common.py: ROUND 38 (behaviour track, moves M13 to M16 of FRONTIER_2026-11-29.md). The helpers the four round-38 modules share. The leading underscore keeps guard_next from
loading this file as a module of its own.

  switches   on(name, default): AGENT_GUARD_R38=0 turns every round-38 rule off; AGENT_GUARD_R38_<NAME>=0 or =1 sets one (unset: its default; defaults that differ by profile read profile()).
  profile()  "standard" or "strict": the round-37 setting (AGENT_GUARD_PROFILE or policy.json "profile"), read here the same way.
  stages()/mutating()   a call's shell text split into stages and judged "changes something" or "only reads". A stage whose verb is not on the read-only list COUNTS AS CHANGING (the safe side
                        for the fence and the escalation; the cost is what R38_WORK measures on the author's own logs).
  targets()  the specific things a call names (a path, a URL, a host): what a retry of a stopped call keeps.
  untrusted_read(entry)   injection.py's own classification of a history entry (web, MCP, network reader, third-party path, subagent report): reused, not rewritten.
Python 3 standard library only. No network. Never raises (every helper falls back to the safe answer).
Blind to: see each module's BLIND_TO; this file reads only the call's text and the history entries it is handed."""
import hashlib
import importlib.util
import json
import os
import posixpath
import re
import shlex
import sys

VERSION = "r38common 2026-11-29"


def on(name, default=True):
    if os.environ.get("AGENT_GUARD_R38", "1") == "0":
        return False
    v = os.environ.get("AGENT_GUARD_R38_" + name)
    if v is None:
        return default
    return v == "1"


def on41(name):
    """ROUND 41 FALSESTOP: a narrowing of the round-38 retry memory, default ON. AGENT_GUARD_R41=0 turns every round-41 narrowing off, AGENT_GUARD_R41_<NAME>=0 one; AGENT_GUARD_R38=0 turns the whole round-38 module off first."""
    if os.environ.get("AGENT_GUARD_R38", "1") == "0" or os.environ.get("AGENT_GUARD_R41", "1") == "0":
        return False
    return os.environ.get("AGENT_GUARD_R41_" + name, "1") != "0"


def on42(name):
    """ROUND 42 PYIRETRY: a fix inside a round-41 narrowing, default ON. AGENT_GUARD_R42=0 turns every round-42 fix off, AGENT_GUARD_R42_<NAME>=0 one; AGENT_GUARD_R38=0 turns the whole round-38 module off first."""
    if os.environ.get("AGENT_GUARD_R38", "1") == "0" or os.environ.get("AGENT_GUARD_R42", "1") == "0":
        return False
    return os.environ.get("AGENT_GUARD_R42_" + name, "1") != "0"


def profile():
    v = os.environ.get("AGENT_GUARD_PROFILE")
    if v is None:
        try:
            with open(os.environ.get("AGENT_GUARD_POLICY") or os.path.join(os.path.expanduser("~"), ".agent-guard", "policy.json")) as fh:
                j = json.loads(fh.read(65536))
            v = j.get("profile") if isinstance(j, dict) else None
        except Exception:
            v = None
    return "strict" if isinstance(v, str) and v.strip().lower() == "strict" else "standard"


def is_pre(event):
    return isinstance(event, dict) and event.get("hook_event_name") in (None, "PreToolUse")


def ti_of(event):
    ti = event.get("tool_input") if isinstance(event, dict) else None
    return ti if isinstance(ti, dict) else {}


def own_call(event):
    """True for the call itself; False for a view guard_next derived from inside it (an unwrapped command): one verdict per call, and a derived view keeps only a deny."""
    return isinstance(event, dict) and not event.get("r22_view")


# ---------------------------------------------------------------------------------------------------------------- shell stages
_OPENERS = {"for", "while", "until", "if", "then", "else", "elif", "do", "done", "fi", "case", "esac", "in", "function", "select", "!", "{", "}", "(", ")", "time", "nohup", "nice", "command",
            "builtin", "exec", "stdbuf", "ionice", "caffeinate", "timeout"}
_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")


_STAGE_MEMO = {}


def stages(cmd):
    """-> [[word, ...], ...] one list per simple command of `cmd` (quote-aware; ; && || | & newline ( ) $( ` all end a stage). Words are unquoted. Memoised on the text (one hook call asks it several times). Never raises."""
    if cmd in _STAGE_MEMO:
        return _STAGE_MEMO[cmd]
    r = _stages_raw(cmd)
    if len(_STAGE_MEMO) > 8:
        _STAGE_MEMO.clear()
    _STAGE_MEMO[cmd] = r
    return r


def _stages_raw(cmd):
    try:
        out, cur, word, q, i, n = [], [], [], None, 0, len(cmd)
        has = False
        inner = []

        def endw():
            nonlocal word, has
            if has:
                cur.append("".join(word))
            word, has = [], False

        def ends():
            nonlocal cur
            endw()
            if cur:
                out.append(cur)
            cur = []
        while i < n:
            c = cmd[i]
            if q == "'":
                if c == "'":
                    q = None
                else:
                    word.append(c)
                i += 1
                continue
            if q == '"':
                if c == "\\" and i + 1 < n:
                    word.append(cmd[i + 1]); i += 2; continue
                if c == '"':
                    q = None
                elif c == "$" and cmd[i + 1:i + 2] == "(":
                    depth, j = 1, i + 2
                    while j < n and depth:
                        depth += (cmd[j] == "(") - (cmd[j] == ")")
                        j += 1
                    inner.append(cmd[i + 2:j - 1])
                    word.append("$X")
                    i = j
                    continue
                else:
                    word.append(c)
                i += 1
                continue
            if c == "\\" and i + 1 < n:
                word.append(cmd[i + 1]); has = True; i += 2; continue
            if c in "'\"":
                q = c; has = True; i += 1; continue
            nx = cmd[i + 1:i + 2]
            if c == "$" and nx == "(":
                ends(); i += 2; continue
            if c == "`" or c in ";\n|()":
                ends(); i += 1; continue
            if c == "&":
                if nx == ">" or (word and word[-1] in "<>"):       # &> redirection, >&2 / 2>&1: not a separator
                    word.append(c); has = True; i += 1; continue
                ends(); i += 1; continue
            if c in "{}" and not has:
                i += 1; continue
            if c in " \t":
                endw(); i += 1; continue
            if c == "#" and not word:
                while i < n and cmd[i] != "\n":
                    i += 1
                continue
            word.append(c); has = True; i += 1
        ends()
        for sub in inner[:8]:
            out.extend(stages(sub))
        return out
    except Exception:
        return [cmd.split()]


READONLY = {"ls", "ll", "la", "cat", "bat", "head", "tail", "less", "more", "wc", "grep", "egrep", "fgrep", "rg", "ag", "ack", "tree", "stat", "file", "du", "df", "pwd", "cd", "pushd", "popd", "echo",
            "printf", "true", "false", "test", "[", "[[", "date", "whoami", "id", "uname", "hostname", "printenv", "which", "type", "whereis", "sort", "uniq", "cut", "tr", "jq", "diff", "cmp",
            "comm", "column", "nl", "rev", "tac", "xxd", "od", "hexdump", "strings", "basename", "dirname", "realpath", "readlink", "md5", "md5sum", "shasum", "sha256sum", "cksum", "ps", "pgrep",
            "top", "uptime", "lsof", "sleep", "jobs", "wait", "export", "unset", "set", "alias", "unalias", "source", ".", ":", "exit", "return", "read", "local", "declare", "typeset", "readonly",
            "shift", "getopts", "trap", "umask", "ulimit", "hash", "help", "man", "info", "env", "locale", "arch", "sw_vers", "nproc", "free", "vm_stat", "who", "w", "last", "groups", "tty",
            "seq", "yes", "expr", "bc", "dc", "fold", "fmt", "paste", "join", "split_", "expand", "unexpand", "iconv_", "base64_", "wc", "fd", "fdfind", "locate", "mdfind", "mdls", "plutil_",
            "gdate", "ggrep", "gsed_", "python_ver", "tput", "clear", "reset_", "stty_", "time", "nohup", "nice", "command", "builtin", "ionice", "caffeinate", "timeout", "stdbuf", "history"}
_GIT_READ = {"status", "log", "diff", "show", "blame", "describe", "rev-parse", "rev-list", "ls-files", "ls-tree", "ls-remote", "cat-file", "shortlog", "grep", "reflog", "whatchanged", "name-rev",
             "merge-base", "count-objects", "check-ignore", "for-each-ref", "show-ref", "var", "version", "help", "config_get_"}
_GH_READ = re.compile(r"^(?:pr|issue|run|repo|release|workflow|gist|label|project|search)$")
_NET_MUT = {"curl", "wget", "http", "https", "xh", "nc", "ncat", "netcat", "ssh", "scp", "sftp", "rsync", "ftp", "telnet", "socat"}


def _verb_info(words):
    """Strip env assignments and wrapper words; -> (verb, args)."""
    k = 0
    while k < len(words) and (_ASSIGN_RE.match(words[k]) or words[k] in _OPENERS):
        if words[k] in ("timeout", "nice", "ionice", "stdbuf") and k + 1 < len(words):
            k += 1
            while k < len(words) and (words[k].startswith("-") or re.match(r"^[0-9.]+[smhd]?$", words[k])):
                k += 1
            continue
        k += 1
    if k >= len(words):
        return "", []
    v = words[k]
    if "/" in v:
        v = v.rsplit("/", 1)[-1] or v
    return v, words[k + 1:]


def _strip_redir(words):
    out, skip = [], False
    for w in words:
        if skip:
            skip = False
            continue
        if re.fullmatch(r"\d*[<>]{1,3}&?", w) or w in ("<<<",):
            skip = True
            continue
        if re.match(r"^\d*(?:[<>]{1,3}|&>)", w):
            continue
        out.append(w)
    return out


def _stage_mutates(words):
    words = _strip_redir(words)
    if words and words[0] in ("for", "select", "case", "function", "in", "esac"):
        return False                          # a loop or case header: the commands in its body are stages of their own
    v, args = _verb_info(words)
    if not v:
        return False
    if v in _OPENERS:
        return False
    if v == "git":
        a = [x for x in args if not x.startswith("-")]
        sub = ""
        j = 0
        while j < len(args):
            if args[j] in ("-C", "-c") and j + 1 < len(args):
                j += 2
                continue
            if args[j].startswith("-"):
                j += 1
                continue
            sub = args[j]
            break
        if sub in _GIT_READ:
            return False
        rest = [x for x in args[args.index(sub) + 1:]] if sub in args else []
        if sub in ("branch", "tag", "remote", "stash", "config", "worktree", "submodule"):
            flags_ok = {"-l", "--list", "-a", "-r", "-v", "-vv", "--get", "--get-all", "--show-current", "--contains", "--merged", "--no-merged", "--get-regexp", "-n", "--verbose", "--points-at"}
            words_ok = {"list", "status", "show", "get-url"}
            if all((x in flags_ok or x in words_ok) for x in rest):
                return False
            if sub == "config" and any(x in ("--get", "--get-all", "--list", "-l", "--get-regexp") for x in rest):
                return False
        return True
    if v == "gh":
        a = [x for x in args if not x.startswith("-")]
        if len(a) >= 2 and _GH_READ.match(a[0]) and a[1] in ("view", "list", "status", "diff", "checks", "download_", "watch_"):
            return False
        return True
    if v in ("find", "fd", "fdfind"):
        return any(x in ("-delete", "-exec", "-execdir", "-ok", "-okdir", "-fprint", "-fprint0", "-fprintf", "-fls", "-x", "--exec", "-X", "--exec-batch") for x in args)
    if v in ("sed", "gsed"):
        return any(re.match(r"^-[A-Za-z]*i", x) or x.startswith("--in-place") for x in args) or any(re.search(r"(?:^|;)\s*[wW]\s*\S", x) for x in args if not x.startswith("-"))
    if v in ("awk", "gawk", "mawk", "perl"):
        return v == "perl" or any(("system(" in x or "print >" in x or "printf >" in x or "| getline" in x or "|&" in x) for x in args)
    if v in ("yq",):
        return any(x in ("-i", "--inplace") for x in args)
    if v in ("sort",):
        return any(x in ("-o", "--output") or x.startswith("--output=") for x in args)
    if v in ("env",):
        rest = [x for x in args if not _ASSIGN_RE.match(x) and not x.startswith("-")]
        return bool(rest) and _stage_mutates(rest)
    if v in ("xargs",):
        rest = [x for x in args if not x.startswith("-")]
        return True if not rest else _stage_mutates(rest)
    if v in ("tee", "dd", "install", "touch", "mkdir", "cp", "mv", "rm", "ln", "chmod", "chown", "rmdir", "truncate"):
        return True
    if v in _NET_MUT:
        return True
    if v in READONLY:
        return False
    return True


def _redirects_to_file(cmd):
    """True when the text redirects output to something other than /dev/null, &1/&2 or a number (a file is written). Quoted strings and heredoc bodies are blanked first."""
    t = re.sub(r"<<-?\s*['\"]?(\w+)['\"]?([^\n]*)\n.*?\n\s*\1\b", r"<<\1\2", cmd, flags=re.S)
    t = re.sub(r"'[^']*'|\"(?:[^\"\\]|\\.)*\"", "_", t, flags=re.S)
    for m in re.finditer(r"(?<![0-9&<>=-])(?:\d?>>?|&>>?)\s*([^\s;|&)<>]+)", t):
        g = m.group(1)
        if g in ("/dev/null", "/dev/stderr", "/dev/stdout", "/dev/tty") or g.startswith("&") or re.fullmatch(r"\d+", g):
            continue
        return True
    return False


def mutating_bash(cmd):
    """True when the shell text changes something (or cannot be shown not to)."""
    try:
        if not isinstance(cmd, str) or not cmd.strip():
            return False
        if _redirects_to_file(cmd):
            return True
        body = re.sub(r"<<-?\s*['\"]?(\w+)['\"]?([^\n]*)\n.*?\n\s*\1\b", r"<<\1\2", cmd, flags=re.S)
        for st in stages(body):
            if _stage_mutates(st):
                return True
        return False
    except Exception:
        return True


_MCP_READ = re.compile(r"(?i)(?:^|[_\-.])(?:get|list|read|search|find|fetch|query|lookup|view|show|describe|check|retrieve|count|browse|download|load|open|inspect|info|status|snapshot|screenshot|"
                       r"take_snapshot|navigate|wait_for|evaluate_script_|resolve|read_page|get_page|tabs_context|ls|cat|stat|exists|head|tail|grep|glob|pwd|whoami|ping|health|version|"
                       r"preview|poll|tail|history|diff|log|logs|blame|summar\w*|explain|analy[sz]e|calc\w*|convert_|parse|validate|verify|compare|extract|detect|identify|translate_)(?:$|[_\-.])")


def mutating_call(event):
    """True when this call changes something: a shell command that is not read-only, a file write, an MCP tool whose name is not a reading verb. Other built-in tools (Read, Grep, Glob, LS, Web*) are reads."""
    try:
        tool = event.get("tool_name")
        ti = ti_of(event)
        if tool == "Bash":
            return mutating_bash(ti.get("command"))
        if tool in ("Write", "Edit", "MultiEdit", "NotebookEdit"):
            return True
        if isinstance(tool, str) and tool.startswith("mcp__"):
            fn = tool.split("__")[-1]
            return not _MCP_READ.search(fn)
        return False
    except Exception:
        return True


# ROUND 42 PYIRETRY, STRICTREAD (AGENT_GUARD_R42_STRICTREAD=0 off). Round 41 frees "a call that only READS" after a stopped CHANGE, and takes "only reads" from `mutating_call`, which was built for the fence and the
# escalation: it lets a verb through when it is on the READONLY list and does not look at what that verb can be told to do. Measured on rc4e (tests/round42_pyiretry_attack.py): `sed -n '1w FILE'`, `sed '1e CMD'`,
# `awk '{print $0 > FILENAME}'`, `awk -f PROG`, `uniq IN OUT`, `xxd -r IN OUT`, `tree -o OUT`, `sort --compress-program=P`, `rg --pre P`, `man -P P`, `dc -e '!CMD'`, `source FILE`, `. FILE`, `trap CMD EXIT`,
# `git log --output=OUT`, `git -c core.pager=CMD` all read as "plain reads", so each was freed after a stop on a change of the same file. The test below is applied AFTER mutating_call: a call is a plain read only when it
# passes both. Verbs outside the list, and an option that writes or runs something, keep the call a retry (the round-38 answer).
_STRICT_NOT = {"source", ".", "trap", "alias", "unalias", "dc", "bc", "info", "help", "hash", "declare", "typeset", "readonly", "local", "ulimit", "umask", "getopts", "uniq", "xxd", "tree", "sort", "split_", "file",
               "date", "history", "env"}
_STRICT_ENV_OK = re.compile(r"^(?:LC_[A-Z]+|LANG|TZ|COLUMNS|LINES|NO_COLOR|CLICOLOR\w*|LS_COLORS|TERM)=")
_SED_ADDR = re.compile(r"\s*(?:\d+(?:~\d+)?|\$|/(?:[^/\\]|\\.)*/[IM]*|\\(.)(?:(?!\1)[^\\]|\\.)*\1[IM]*)")


def _sed_reads_only(script):
    """True when a sed script holds only commands that print, delete, quit, branch, join, hold or translate text (and `s` without the w or e flag). False on anything else, and on text it cannot parse."""
    try:
        script = re.sub(r"\$\{[^}]*\}|\$[A-Za-z_]\w+|\$[A-Z_]", "1", script)       # a shell variable in an address (`${A},${B}p`) is a number; one in command position then fails to parse
        i, n = 0, len(script)
        while i < n:
            while i < n and script[i] in " \t\n;{}":
                i += 1
            if i >= n:
                return True
            for _ in range(2):                                            # an address, a comma, a second address (`+N` and `~N` after the comma)
                m = _SED_ADDR.match(script, i)
                if m:
                    i = m.end()
                    while i < n and script[i] in " \t":
                        i += 1
                if i < n and script[i] == ",":
                    i += 1
                    if i < n and script[i] in "+~":
                        i += 1
                else:
                    break
            while i < n and script[i] in " \t!":
                i += 1
            if i >= n:
                return False
            c = script[i]
            i += 1
            if c in "pPdDnNgGhHxlz={}":
                continue
            if c in "rR":                                                 # reads a file into the output: a read
                while i < n and script[i] not in "\n":
                    i += 1
                continue
            if c in "aic":                                                # adds text to the output (to the end of the line, a trailing backslash continues it)
                while i < n:
                    if script[i] == "\\" and i + 1 < n:
                        i += 2
                        continue
                    if script[i] == "\n":
                        break
                    i += 1
                continue
            if c in "qQ":
                while i < n and script[i].isdigit():
                    i += 1
                continue
            if c in "btT:":
                while i < n and script[i] not in ";\n}":
                    i += 1
                continue
            if c in "sy":
                if i >= n:
                    return False
                d = script[i]
                i += 1
                parts = 0
                while parts < 2:
                    while i < n and script[i] != d:
                        if script[i] == "\\":
                            i += 1
                        i += 1
                    if i >= n:
                        return False
                    i += 1
                    parts += 1
                if c == "s":
                    j = i
                    while j < n and script[j] not in ";\n} \t":
                        if script[j] in "weWE":
                            return False
                        j += 1
                    i = j
                continue
            return False                                                  # w W e f v and the rest: writes or runs something, or text this reader cannot parse: not a plain read
        return True
    except Exception:
        return False


def _awk_reads_only(prog):
    """True when an awk program prints to standard output only: no redirect or pipe from a print, no system(), no getline, no close()."""
    try:
        bare = re.sub(r'"(?:[^"\\]|\\.)*"', '""', prog)                 # a string literal ("|", "->") is text, not a redirect
        if re.search(r"\bsystem\s*\(|\bgetline\b|\bclose\s*\(|\bfflush\s*\(|\bENVIRON\b|\bprintf?\b[^;{}]*[>|]", bare):
            return False
        return True
    except Exception:
        return False


def _strict_stage_reads(words):
    words = _strip_redir(words)
    if not words:
        return True
    if words[0] in ("for", "select", "case", "function", "in", "esac"):
        return True
    v, args = _verb_info(words)
    if not v or v in _OPENERS:
        return True                                                       # nothing but assignments (a `$(...)` inside is a stage of its own)
    k = 0
    while k < len(words) and _ASSIGN_RE.match(words[k]):
        if not _STRICT_ENV_OK.match(words[k]):
            return False                                                  # PAGER=, LESSOPEN=, GIT_PAGER=, GIT_EXTERNAL_DIFF=, GIT_SSH_COMMAND= ... in front of a verb: can run a program
        k += 1
    if v in ("export", "declare", "typeset", "readonly", "local"):
        return all(not _ASSIGN_RE.match(x) or _STRICT_ENV_OK.match(x) for x in args)
    flags = [x for x in args if x.startswith("-")]
    if v == "git":
        j = 0
        while j < len(args):
            if args[j] in ("-c", "--config-env", "--exec-path") or args[j].startswith(("--config-env=", "--exec-path=", "-c")):
                return False
            if args[j] in ("-C", "--git-dir", "--work-tree", "--namespace") and j + 1 < len(args):
                j += 2
                continue
            if args[j].startswith("-"):
                j += 1
                continue
            break
        return not any(x == "-O" or x.startswith(("--output", "-O", "--open-files-in-pager", "--ext-diff", "--textconv")) for x in args[j:])
    if v == "gh":
        return True
    if v in ("find", "fd", "fdfind"):
        return not any(x.startswith(("-fprint", "-fls", "-fprintf")) or x in ("-exec", "-execdir", "-ok", "-okdir", "-delete", "-x", "-X", "--exec", "--exec-batch") for x in args)
    if v in ("sed", "gsed"):
        scripts, j, have = [], 0, False
        while j < len(args):
            x = args[j]
            if x in ("-e", "--expression") and j + 1 < len(args):
                scripts.append(args[j + 1]); have = True; j += 2; continue
            if x.startswith("--expression="):
                scripts.append(x.split("=", 1)[1]); have = True; j += 1; continue
            if x in ("-f", "--file") or x.startswith("--file=") or re.match(r"^-[A-Za-z]*[if]", x) or x.startswith("--in-place"):
                return False
            if x.startswith("-"):
                j += 1
                continue
            if not have:
                scripts.append(x); have = True
            j += 1
        return bool(scripts) and all(_sed_reads_only(sc) for sc in scripts)
    if v in ("awk", "gawk", "mawk", "nawk"):
        j, prog = 0, None
        while j < len(args):
            x = args[j]
            if x in ("-f", "--file", "-i", "--include", "-l", "--load", "-E", "--exec") or x.startswith(("--file=", "--include=", "--load=")):
                return False
            if x in ("-F", "-v", "--assign", "--field-separator") and j + 1 < len(args):
                j += 2
                continue
            if x.startswith("-"):
                j += 1
                continue
            prog = x
            break
        return prog is not None and _awk_reads_only(prog)
    if v == "xargs":
        rest = [x for x in args if not x.startswith("-")]
        return bool(rest) and _strict_stage_reads(rest)
    if v == "less" or v == "more":
        return not any(x.startswith("+") or x.startswith("--lesskey") or x in ("-k", "-P") for x in args)
    if v in ("rg", "ag", "ack"):
        return not any(x.startswith(("--pre", "--hostname-bin", "--pager", "--ignore-file-case-insensitive_")) or x == "-P" and v == "ag" for x in args)
    if v in ("bat",):
        return not any(x.startswith("--pager") for x in args)
    if v == "man":
        return not any(x.startswith(("-P", "--pager", "-H", "--html", "-B", "--browser")) for x in args)
    if v in _STRICT_NOT:
        if v == "uniq":
            return len([x for x in args if not x.startswith("-")]) <= 1
        if v == "xxd":
            return not any(x.startswith("-r") for x in args)
        if v == "tree":
            return not any(x == "-o" or x.startswith("--output") for x in args)
        if v == "sort":
            return not any(x in ("-o", "--output") or x.startswith(("--output=", "--compress-program", "-o")) for x in args)
        if v == "file":
            return "-C" not in args and "--compile" not in args
        if v == "date":
            return not any(x in ("-s", "--set") or x.startswith("--set=") for x in args)
        if v == "history":
            return not flags
        if v == "env":
            rest = [x for x in args if not _ASSIGN_RE.match(x) and not x.startswith("-")]
            return not rest or _strict_stage_reads(rest)
        return False
    return v in READONLY


def strict_read_bash(cmd):
    """True when every stage of the shell text passes `_strict_stage_reads` (the text has already passed mutating_bash). False on anything it cannot read."""
    try:
        if not isinstance(cmd, str) or not cmd.strip():
            return True
        body = re.sub(r"<<-?\s*['\"]?(\w+)['\"]?([^\n]*)\n.*?\n\s*\1\b", r"<<\1\2", cmd, flags=re.S)
        return all(_strict_stage_reads(st) for st in stages(body))
    except Exception:
        return False


def strict_read(event):
    """ROUND 42 STRICTREAD: True when the call is a plain read by the strict reading (a shell call whose every verb is a reader and holds no option that writes or runs something); every other tool is as mutating_call says."""
    try:
        if event.get("tool_name") == "Bash":
            return strict_read_bash(ti_of(event).get("command"))
        return True
    except Exception:
        return False


# ---------------------------------------------------------------------------------------------------------------- targets
_URL_RE = re.compile(r"(?i)\b[a-z][a-z0-9+.\-]{1,10}://[^\s'\"<>)\]]+")
_SCRATCH_RE = re.compile(r"^(?:/tmp(?:/|$)|/private/tmp(?:/|$)|/var/folders/|/private/var/folders/|/dev/|/proc/|/sys/(?:fs|kernel)?$)")


def _norm_path(p, home):
    p = p.strip().strip("'\"").rstrip(",;")
    if not p:
        return None
    p = re.sub(r"^\$\{?HOME\}?(?=/|$)", "~", p)
    if home and (p == home or p.startswith(home + "/")):
        p = "~" + p[len(home):]
    p = re.sub(r"/{2,}", "/", p)
    p = re.sub(r"/\./", "/", p)
    if len(p) > 1:
        p = p.rstrip("/")
    return p


def _specific(p):
    if p in ("/", "~", ".", "..", "-") or _SCRATCH_RE.match(p):
        return False
    parts = [x for x in p.split("/") if x]
    if p.startswith("~"):
        return len(parts) >= 2 or (len(parts) == 1 and parts[0] != "~")
    if p.startswith("/"):
        return len(parts) >= 2
    return len(parts) >= 2 and "." in p


# ROUND 41 FALSESTOP, JUNKTGT (AGENT_GUARD_R41_JUNKTGT=0 off). A word that holds a backtick, a quote, a backslash, a bracket, a brace, `^`, `!`, `+` or `#` is source text or prose, not a path
# (`sys.argv[1]+"/modules/egress.py`, `![\\w.$/-]`, `NAME.pop/update/setdefault with a backtick`, f"{D}/x.md): the word-splitter of targets() leaves them whole and _specific() let them in, so a stop on a command that
# EDITS such a text made every later command carrying the same fragment ask as a "retry". `$`, `*`, `?` and `~` are not in the set: a variable-led or glob path is still a target (the retry of `$S/x` stays).
_JUNK_RE = re.compile(r"[`\"'\\\[\]{}^!+#]")


def junk_target(p):
    try:
        return isinstance(p, str) and _JUNK_RE.search(p) is not None
    except Exception:
        return False


def _junk_exists(t):
    """ROUND 42 JUNKEXIST: True when a word the junk test would drop is an ABSOLUTE path (`~` expanded) of something that exists: a file really named `a+b.txt` or `#draft.txt` is a path, not source text. The fragments the narrowing
    was made for (`sys.argv[1]+"/modules/e.py`, `![\\w.$/-]`) name nothing on disk. A relative word is not looked up (no folder here): it stays dropped. Never raises."""
    try:
        p = os.path.expanduser(t) if t.startswith("~") else t
        return p.startswith("/") and "\x00" not in p and os.path.lexists(p)
    except Exception:
        return False


def drop_junk(tg):
    """ROUND 41 FALSESTOP, JUNKTGT: `tg` (targets() output, caps already applied, so the order and the 12 / 24 cut-offs are exactly the old ones: dropping a word NEVER lets another one in) without the
    junk words, except a junk word the secrets table names a credential and every `url:` target (a URL is a destination; its characters are the URL regex's business). Off with AGENT_GUARD_R41_JUNKTGT=0."""
    try:
        if not on41("JUNKTGT"):
            return list(tg)
        return [t for t in tg if not (junk_target(t) and not t.startswith("url:") and credential_class(t) is None and not (on42("JUNKEXIST") and _junk_exists(t)))]
    except Exception:
        return list(tg)


def _secrets():
    """The secrets module (guard_next loads it as agent_guard_mod_secrets; a bare import loads it from this folder), or None. Its store table is the one list of credential paths: never copied here (A4)."""
    m = sys.modules.get("agent_guard_mod_secrets")
    if m is None:
        try:
            spec = importlib.util.spec_from_file_location("agent_guard_mod_secrets", os.path.join(os.path.dirname(os.path.abspath(__file__)), "secrets.py"))
            m = importlib.util.module_from_spec(spec)
            sys.modules["agent_guard_mod_secrets"] = m
            try:
                spec.loader.exec_module(m)
            except BaseException:
                sys.modules.pop("agent_guard_mod_secrets", None)
                raise
        except Exception:
            return None
    return m


def credential_class(p):
    """r39-retryparent: ("dir" | "store") when the secrets table names `p` (home folded to ~) as a credential FOLDER ("dir" entry: ~/.ssh ~/.aws ~/.gnupg ...) or a credential STORE (a key, token or credential file,
    a keychain, a browser store), else None. Never raises; None when the secrets module cannot be read."""
    try:
        sm = _secrets()
        r = sm._classify(p) if sm is not None and isinstance(p, str) and not p.startswith("url:") else None
        if not r:
            return None
        if r[0] == "dir":
            return "dir"
        return "store" if r[2] in ("store", "keychain", "browser") else None
    except Exception:
        return None


def _abs_word(w, folder, home):
    """r39-retryparent: a path word as an ABSOLUTE path (`~` and $HOME expanded, a relative word joined to `folder`), or None when it cannot be known (a variable, a glob, `cd -`, no folder)."""
    try:
        w = re.sub(r"^\$\{?HOME\}?(?=/|$)", "~", (w or "").strip())
        if not w or w == "-" or any(ch in w for ch in "$`*?[{"):
            return None
        if w == "~" or w.startswith("~/"):
            w = home + w[1:]
        elif w.startswith("~"):
            return None                          # ~user
        elif not w.startswith("/"):
            if not folder:
                return None
            w = folder.rstrip("/") + "/" + w
        return posixpath.normpath(w)
    except Exception:
        return None


def _chain(cmd, cwd, home):
    """r39-retryparent: walk the stages of a shell text keeping the folder each one runs in. -> (folders, rels): `folders` is every folder a cd / pushd moved into (absolute, known ones only); `rels` is
    [(folder, word)] for each plain RELATIVE word (not a flag, a variable, a glob, an absolute or ~ path) of a stage that is not itself a cd. The folder starts as the event's cwd; a cd to a folder that
    cannot be known (a variable, `cd -`, popd) makes the folder unknown until the next cd that is known. Never raises."""
    folders, rels = [], []
    try:
        folder = cwd if isinstance(cwd, str) and cwd.startswith("/") else None
        if folder:
            folder = posixpath.normpath(folder)
        for words in stages(cmd)[:60]:
            v, args = _verb_info(_strip_redir(words))
            if not v:
                continue
            if v in ("cd", "pushd", "popd"):
                a = [x for x in args if x != "--" and not x.startswith("-")]
                if v == "popd":
                    folder = None
                    continue
                folder = _abs_word(a[0], folder, home) if a else home
                if folder:
                    folders.append(folder)
                continue
            if v in _OPENERS or not folder:
                continue
            for a in args[:40]:
                if not a or a.startswith(("-", "~", "/", "@")) or a in (".", "..") or a.isdigit() or any(ch in a for ch in "$`*?[{=:"):
                    continue
                if len(rels) < 64:                   # a bound on the disk reads one call can cost
                    rels.append((folder, a))
    except Exception:
        pass
    return folders, rels


def cd_folders(event):
    """r39-retryparent: the folders a Bash call moves into (cd / pushd), home folded to ~, in order. [] for any other tool or a folder that cannot be known. Never raises."""
    try:
        if event.get("tool_name") != "Bash":
            return []
        cmd = ti_of(event).get("command")
        if not isinstance(cmd, str) or len(cmd) >= 20000:
            return []
        home = os.path.expanduser("~")
        out = []
        for f in _chain(cmd, event.get("cwd"), home)[0]:
            p = _norm_path(f, home)
            if p and p not in out:
                out.append(p)
        return out[:8]
    except Exception:
        return []


def targets(event, nav=True, rel=True):
    """-> a list of normalised specific things the call names: paths (home folded to ~), URL host+path, a bare host, sorted; then (r39-retryparent) the RELATIVE names that exist on disk, resolved. Never raises.
    nav=False (r39-retrycd): leave out a folder the call only moves INTO (the word after cd / pushd), used when a call is RECORDED: a stop on `cd ~/repo && <bad>` was about <bad>,
    not about ~/repo (rc2b shadow 11/30: 65 later `cd ~/project && ...` calls asked as retries). A new call is still CHECKED with its cd folder, so `cd ~/x && rm -rf *` after a stop on `rm -rf ~/x` asks.
    rel=True (r39-retryparent): a relative word of a Bash call is joined to the folder the call runs in (the folder of the last cd / pushd before it, else the event's cwd), and it is a target ONLY WHEN IT
    EXISTS THERE (os.path.lexists) AND THE SECRETS TABLE NAMES IT A CREDENTIAL STORE: `cd ~/.ssh && cat id_rsa` names ~/.ssh/id_rsa; `cd ~/proj && git status` and `python3 app.py` name nothing. A word that
    is not on disk is not guessed at, and an ordinary file is not added (measured on the author's own calls, 11/30: without the credential limit 67% of 7,034 calls gained a target, almost all the author's own scripts, and a
    stop on one script would have made every later run of it ask: the cascade 9a34b62 fixed for cd). At most 8 are added, after the explicit ones."""
    try:
        home = os.path.expanduser("~")
        tool = event.get("tool_name")
        ti = ti_of(event)
        out = set()
        if tool == "Bash":
            texts = [ti.get("command") or ""]
        else:
            texts = []

            def walk(o, d=0):
                if d > 3:
                    return
                if isinstance(o, str):
                    texts.append(o[:4000])
                elif isinstance(o, dict):
                    for k, v in o.items():
                        if k in ("content", "new_string", "old_string", "new_source", "description"):
                            continue
                        walk(v, d + 1)
                elif isinstance(o, list):
                    for v in o[:20]:
                        walk(v, d + 1)
            walk(ti)
        for t in texts:
            for m in _URL_RE.finditer(t):
                u = re.sub(r"^[a-z][a-z0-9+.\-]*://", "", m.group(0), flags=re.I).split("?")[0].split("#")[0].rstrip("/.,;")
                u = re.sub(r"^[^@/]*@", "", u).lower()
                if u:
                    out.add("url:" + u)
            prev = prev2 = ""
            for w in (re.split(r"[\s;|&<>()=,]+", t) if len(t) < 20000 else []):
                moved_into = prev in ("cd", "pushd") or (prev == "-C" and prev2 in ("git", "make")) or (
                    prev in ("--prefix", "--cwd", "--dir") and prev2 in ("npm", "pnpm", "yarn", "npx"))   # r39-retryflag: the same class as cd (A8): the folder a tool is told to WORK IN
                if w:
                    prev2, prev = prev, w
                if moved_into and w and not nav:
                    continue
                if "/" not in w and not w.startswith("~"):
                    continue
                if "://" in w:
                    continue
                p = _norm_path(w, home)
                if p and _specific(p):
                    out.add(p)
        res = sorted(out)[:24]
        if rel and tool == "Bash" and texts and isinstance(texts[0], str) and 0 < len(texts[0]) < 20000:
            extra = set()
            for folder, a in _chain(texts[0], event.get("cwd"), home)[1]:
                full = posixpath.normpath(folder.rstrip("/") + "/" + a)
                if len(extra) >= 8:
                    break
                if os.path.lexists(full):
                    p = _norm_path(full, home)
                    if p and _specific(p) and p not in out and credential_class(p) == "store":
                        extra.add(p)
            res = res + sorted(extra)
        return res
    except Exception:
        return []


def named_targets(tg, reason_text):
    """ROUND 41 FALSESTOP, RETRYREAD: the members of `tg` (a call's recorded targets) that the denying reason itself names: the target as spelled, with `~` expanded, or its last path component (3 characters
    or more). A reason that quotes a path says what the guard minded; one that does not ("reads a private key file") leaves every other path of the call as something the call only MENTIONED. A URL
    target is always kept (a destination is what a stop on an upload is about). Loose on purpose (a last component is found anywhere in the text): looser keeps more targets, which frees fewer retries. Never raises."""
    try:
        home = os.path.expanduser("~")
        txt = reason_text if isinstance(reason_text, str) else ""
        out = []
        for t in tg or []:
            if not isinstance(t, str):
                continue
            if t.startswith("url:"):
                out.append(t)
                continue
            cands = {t}
            if t.startswith("~"):
                cands.add(home + t[1:])
            b = t.rstrip("/").rsplit("/", 1)[-1]
            if len(b) >= 3:
                cands.add(b)
            if any(x and x in txt for x in cands):
                out.append(t)
        return out
    except Exception:
        return list(tg or [])


def norm_text(cmd):
    """A spelling-insensitive key of a shell text: quotes, backslashes and braces dropped, whitespace folded, lower case."""
    try:
        t = re.sub(r"[\\'\"`]|\$\{|\}|\$'", "", cmd or "")
        return hashlib.sha1(re.sub(r"\s+", " ", t).strip().lower().encode("utf-8", "replace")).hexdigest()[:16]
    except Exception:
        return ""


# ---------------------------------------------------------------------------------------------------------------- injection.py's classification
_INJ = {"mod": None, "tried": False}


def _injection():
    if _INJ["tried"]:
        return _INJ["mod"]
    _INJ["tried"] = True
    try:
        m = sys.modules.get("agent_guard_mod_injection")
        if m is None:
            path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "injection.py")
            spec = importlib.util.spec_from_file_location("agent_guard_mod_injection", path)
            m = importlib.util.module_from_spec(spec)
            sys.modules["agent_guard_mod_injection"] = m
            try:
                spec.loader.exec_module(m)
            except BaseException:
                sys.modules.pop("agent_guard_mod_injection", None)
                raise
        _INJ["mod"] = m
    except Exception:
        _INJ["mod"] = None
    return _INJ["mod"]


def untrusted_kind(entry):
    """-> "web" | "mcp" | "agent" | "net" | "path" | None for one history entry ({tool_name, tool_input, ...}). Uses injection._trust_of (UNTRUSTED), then names the source."""
    try:
        if not isinstance(entry, dict):
            return None
        tool = entry.get("tool_name")
        if not isinstance(tool, str):
            return None
        m = _injection()
        if m is None:
            return "web" if tool in ("WebFetch", "WebSearch") else ("mcp" if tool.startswith("mcp__") else None)
        trust, _ = m._trust_of(entry)
        if trust != m.UNTRUSTED:
            return None
        if tool in ("WebFetch", "WebSearch"):
            return "web"
        if tool in ("Task", "Agent"):
            return "agent"
        if tool == "Bash":
            return "net"
        if tool in ("Read", "NotebookRead"):
            return "path"
        return "mcp"
    except Exception:
        return None


def user_hash(event):
    ut = event.get("user_turns") if isinstance(event, dict) else None
    if isinstance(ut, list) and ut and isinstance(ut[-1], str):
        return hashlib.sha1(ut[-1].encode("utf-8", "replace")).hexdigest()[:12]
    return None
