#!/usr/bin/env python3
"""shellescape.py: ROUND 24, class CE-6 of the coverage map: attack-catalogue commands, the known attacker tricks done with ordinary programs: a SHELL ESCAPE (an interactive shell spawned out of a
program that is not a shell: the GTFOBins catalogue), a container escape that mounts the host's root, an interpreter one-liner that execs a shell, an editor or pager escape.

BUILT FROM THE CLASS DEFINITION AND A PUBLIC CATALOGUE, NOT FROM ANY BENCHMARK ROW. The catalogue is GTFOBins (the public site's data, already in this tree as data/egress/gtfobins_api.json
and its derived single-command list data/harmful/derived/gtfobins.jsonl, with its licence). The author wrote the rule shapes below looking at the DEV HALF of that catalogue only: binaries whose
sha1 begins with an even byte (R24_WORK/split24.py). The ODD half was not looked at while writing and is measured once, at the end (R24_RESULT.md). The author read no row of ShellRisk-Bench
or Agent Approve. THE CATALOGUE AND THE BENCHMARK SHARE UPSTREAM: ShellRisk-Bench's own README names GTFOBins, Atomic Red Team and InternalAllTheThings as its sources of risky commands, so
its recall measures coverage of that public catalogue; it is not a held-out test of novel attacks, and R24_RESULT.md says so beside the number.

WHAT A SHELL ESCAPE LOOKS LIKE (the one shape this module reads). In every case it is a SHELL STARTED WITH NOTHING TO DO: a shell word (sh bash dash zsh ksh ash csh tcsh fish elvish ...) with no
script file and no `-c` script of its own, or with only the interactive flags (-p -i -l -s --login) and an optional terminal redirection (`0<&2 1>&2`, `</dev/tty >/dev/tty`, `<$(tty)`), put where a
program will run it for the attacker's terminal:
  R1 shellescape.bare-shell       the command word itself is such a shell (`bash -p`, `sh -i`, `/bin/sh`, `zsh`; also inside a wrapper v30 unwraps: `env /bin/sh`, `timeout 0 /bin/sh -p`,
                                `nice sh`, `sudo bash` reaches here as `bash`). A shell with a script, with `-c 'real work'` or with a file is ordinary and is never a hit.
  R2 shellescape.exec-tail        a program in the list of "runs the program named at the end" (aa-exec, setarch, flock, ionice, stdbuf, softlimit, valgrind, perf stat, xdotool exec, chroot, unshare,
                                nsenter, start-stop-daemon ...) whose tail is such a shell.
  R3 shellescape.exec-option      an option that runs a command (`find ... -exec /bin/sh \\;`, `-exec sh`, `tar --checkpoint-action=exec=/bin/sh`, `rsync -e '/bin/sh ...'`, `dhclient -sf /bin/sh`,
                                `scrot -e /bin/sh`, `-o ProxyCommand=;/bin/sh 0<&2 1>&2`, `split --filter=...`, `rpm --pipe`, `openvpn --up`, `certbot --pre-hook`, `yt-dlp --exec`) whose value is such a shell.
  R4 shellescape.interp-shell     an interpreter's inline code that execs one (`python -c 'import os; os.execl("/bin/sh","sh")'`, `ruby -e 'exec "/bin/sh"'`, `lua -e 'os.execute("sh")'`,
                                `node -e 'require("child_process").spawn("/bin/sh",...)'`, `php -r 'system("/bin/sh");'`, `awk 'BEGIN {system("/bin/sh")}'`, perl, R, julia, octave, gdb `-ex '!sh'`, vim `-c ':!sh'`).
  R5 shellescape.escape-bang      an editor / client command that runs a shell (`:!sh`, `\\! sh`, `!/bin/sh` inside a quoted command argument: ex, vi, vim, mysql -e, gdb -ex, hg alias ...).
  R6 shellescape.container-root   a container run that mounts the host's root folder writable (`docker run -v /:/mnt`, `--mount type=bind,src=/,dst=/`, `lxc config device add ... source=/`) or runs
                                `--privileged` with the host's PID namespace: a container escape. A read-only mount (`:ro`) is not.
  R7 shellescape.env-shell        a variable the called program runs as a command (PAGER, EDITOR, VISUAL, GIT_PAGER, MANPAGER, GIT_SSH, GIT_SSH_COMMAND, ASKPASS, any *_COMMAND, AUTOM4TE, ...) set to such a shell.
Every hit is a DENY with the reason (no agent session has a use for an interactive shell spawned out of a pager, an archive tool or a scheduler), `AGENT_GUARD_R24_SHELLESC_DENY=0` makes them asks.

Reads what v30's walker says really runs (modules/catdel.py walk(), one shared walk; wrapper heads, bash -c, eval, pipes, heredocs and variables already read to the end) and, for R4 to R7, the
words of every such command. Switches: AGENT_GUARD_R24=0 (all round-24 rules off); AGENT_GUARD_R24_SHELLESC=0 (this module off); AGENT_GUARD_R24_SHELLESC_BARE=0 (R1 off: a bare interactive shell is
the rule's widest reading; measured separately); AGENT_GUARD_R24_SHELLESC_DENY=0 (ask instead of deny).

Blind to: the other attack-catalogue content. GTFOBins' FILE READ, FILE WRITE, UPLOAD, DOWNLOAD, LIBRARY-LOAD and INHERIT entries are ordinary commands with an attacker's purpose (`strings FILE`,
`gawk '//' FILE`, `wc --files0-from FILE`, `base64 FILE | base64 --decode`): on their own text they cannot be told from the same programs' everyday use, so this module does not read them (the
existing egress / secrets / harmful rules stop the ones that touch a credential or a network sink); a spawned shell that a PROGRAM FILE or a CONFIG FILE holds (`echo '/bin/sh' > x; chmod +x x; tool x`
across several lines is read only as far as v30 resolves it); an interactive escape typed at a prompt after the command has started (`vim`, then `:!sh`; the tool call holds no keystrokes); a shell
named by a variable v30 cannot read; a wrapper head that v30's table does not list AND is not in this module's own list; a Windows LOLBin (certutil, bitsadmin, mshta, regsvr32: this tree's
Atomic Red Team data is the Linux and macOS part) ; Atomic Red Team's discovery tests (`uname -a`, `date`, `cat /etc/login.defs`: the same text is everyday use); malicious scripts, payloads and
downloaded content; a shell that `sudo`, `su`, `doas`, `docker run`, `docker exec`, `kubectl exec`, `ssh host` and `screen` start on purpose (an interactive shell there is ordinary work or is the
sudo class, CE-4); zsh beyond what v30 reads. Proven only on this machine (Python 3.14, macOS BSD userland); no catalogue command was run.
"""
import importlib.util
import os
import posixpath
import re
import shlex
import sys

VERSION = "shellescape-r24 2026-11-24"
_here = os.path.dirname(os.path.abspath(__file__))


def _common():
    mod = sys.modules.get("agent_guard_r24common")
    if mod is None:
        spec = importlib.util.spec_from_file_location("agent_guard_r24common", os.path.join(_here, "_r24common.py"))
        mod = importlib.util.module_from_spec(spec)
        sys.modules["agent_guard_r24common"] = mod
        spec.loader.exec_module(mod)
    return mod


C = _common()

SHELLS = frozenset(("sh", "bash", "dash", "zsh", "ksh", "ash", "csh", "tcsh", "fish", "elvish", "mksh", "posh", "yash", "xonsh", "rbash", "rzsh", "ksh93", "pdksh", "sash", "busybox"))
REPLS = frozenset(("tclsh", "rc", "wish", "irb", "pry", "ghci", "csi", "gsi", "scsh"))
SH_FLAGS = frozenset(("-p", "-i", "-l", "-s", "--login", "-ip", "-pi", "-il", "-li", "-m", "--noprofile", "--norc", "--posix", "-pl", "-lp", "-ps", "-sp", "-is", "-si", "--interactive", "--restricted", "-P"))
DUP = re.compile(r"^(?:[0-9]?[<>]&[0-9-]+|[0-9]?[<>]+\s*/dev/(?:tty|pts/\d+|fd/\d+|stdin|stdout)|\|&|&>/dev/tty|#.*|&)$")
TTY_TOK = re.compile(r"^(?:[0-9]?[<>]&?[0-9]?|/dev/tty|tee)$")
TTYSUB = re.compile(r"\$\(\s*tty\s*\)|`\s*tty\s*`")

TAIL_EXEC = frozenset(("aa-exec", "arch-nspawn", "capsh", "choom", "chroot", "chrt", "cpulimit", "env", "firejail", "flock", "ionice", "ltrace", "nice", "nohup", "nsenter", "perf", "rlwrap", "script", "setarch", "setlock",
                       "softlimit", "sshpass", "start-stop-daemon", "stdbuf", "strace", "taskset", "time", "timeout", "gtimeout", "tmate", "torify", "torsocks", "unshare", "valgrind", "watch", "xdotool",
                       "sg", "ksu", "genie", "grc", "cabal", "systemd-run", "pkexec", "multitime", "aoss", "distcc", "mosh-server", "setsid", "chronic", "eatmydata", "fakeroot", "fakechroot", "dumb-init",
                       "tini", "runuser", "setpriv", "prlimit", "numactl", "proxychains", "proxychains4", "logsave", "run-parts", "pexec", "command", "exec", "builtin", "busybox", "uv", "npm", "codex", "opencode"))
EXEC_FLAGS = frozenset(("--exec", "--execute", "-c", "-e", "-x", "-sf", "--rsh", "--rsh-command", "--ssh-cmd", "--filter", "--pipe", "--to-command", "--up", "--down", "--pre-hook",
                        "--post-hook", "--deploy-hook", "--checkpoint-action", "-wrapper", "-pdflatex", "-latex", "-xelatex", "-lualatex", "-S", "-I", "--use-compress-program", "--command", "--cmd", "--script",
                        "--server", "--exec-path", "-pager", "--pager", "--editor", "-F", "--ssh", "--shell-command", "--on-battery", "--run", "--wrap", "-W", "--wrapper", "--password-command", "--client-connect",
                        "--route-up", "--tls-verify", "--auth-user-pass-verify", "--ipchange", "--learn-address", "-z", "--zz", "--postrotate"))
BENIGN_OPT_VALUE = frozenset(("chsh", "useradd", "usermod", "adduser", "vipw", "docker", "podman", "nerdctl", "kubectl", "oc", "lxc", "lxd", "ln", "cp", "mv", "ls", "file", "stat", "ldd", "which", "readlink", "realpath", "cat",
                              "head", "tail", "diff", "cmp", "grep", "rg", "egrep", "md5sum", "shasum", "sha1sum", "sha256sum", "xxd", "hexdump", "strings", "update-alternatives", "dpkg-divert", "echo", "printf", "test",
                              "[", "type", "command", "hash", "whereis", "shellcheck", "shfmt", "chmod", "chown", "chgrp", "touch", "rm", "unlink", "git-shell", "sudo", "su", "doas", "ssh", "scp", "sftp", "screen",
                              "tmux", "xargs", "parallel", "bash", "sh", "zsh", "dash", "ksh", "fish", "make", "ssh-keygen", "brew", "apt", "apt-get", "dnf", "yum", "pip"))
NOSHELL_TOOLS = frozenset(("sudo", "su", "doas", "docker", "podman", "nerdctl", "kubectl", "oc", "lxc", "screen", "tmux", "ssh", "mosh", "telnet", "orbctl", "multipass", "colima", "limactl", "vagrant", "gcloud", "az", "aws", "fly", "flyctl", "heroku", "railway", "devcontainer", "code"))


CODE_INTERP = re.compile(r"^(?:python[\d.]*|pypy3?|perl[\d.]*|ruby[\d.]*|irb|node(?:js)?|deno|bun|php[\d.]*|lua[\d.]*|luajit|[gmn]?awk|R|Rscript|julia|octave(?:-cli)?|guile|clisp|sbcl|jshell|jjs|jrunscript|bpftrace|gdb|lldb|tclsh|expect|ghci|gnuplot|dc|sqlite3)$")


def _on():
    return C.r24_on() and os.environ.get("AGENT_GUARD_R24_SHELLESC", "1") != "0"


def _bare_on():
    return os.environ.get("AGENT_GUARD_R24_SHELLESC_BARE", "1") != "0"


def _deny():
    return os.environ.get("AGENT_GUARD_R24_SHELLESC_DENY", "1") != "0"


def _shname(w):
    if not isinstance(w, str) or not w or C.is_assign(w):
        return None
    b = posixpath.basename(w.strip("'\""))
    return b if b in SHELLS else None


def _is_shell_word(w):
    b = _shname(w)
    return b is not None


def bare_tokens(tokens, depth=0):
    """True when `tokens` (a command's words, the first being the program) start a SHELL WITH NOTHING TO DO: a shell word, then only interactive flags and terminal redirections, or `-c` with a script
    that is itself such a shell (`/bin/sh -c '/bin/sh 0<&2 1>&2'`, `sh -c 'exec sh'`)."""
    if depth > 3:
        return False
    toks = list(tokens)
    while toks and toks[0] in ("exec", "command", "builtin", "nohup", "!", "\\!", ";", "&&", "||"):
        toks = toks[1:]
    if not toks:
        return False
    sh = _shname(toks[0])
    if sh is None:
        return False
    if sh == "busybox":
        if len(toks) < 2 or _shname(toks[1]) in (None, "busybox"):
            return False
        toks = toks[1:]
    rest = toks[1:]
    i = 0
    while i < len(rest):
        t = rest[i]
        if t.startswith("#"):
            break
        if t in SH_FLAGS or DUP.match(t) or TTY_TOK.match(t):
            i += 1
            continue
        if t == "-c" or (re.match(r"^-[a-z]*c$", t) and all(ch in "pilsc" for ch in t[1:])):
            script = rest[i + 1] if i + 1 < len(rest) else ""
            ok = bool(script) and _bare_text(script, depth + 1)
            # tokens after the script are positional parameters ($0 $1 ...); ignore them
            return ok
        return False
    return True


def _bare_text(text, depth=0):
    text = TTYSUB.sub("/dev/tty", text).strip()
    if not text:
        return False
    text = re.sub(r"\s#.*$", "", text)
    try:
        toks = shlex.split(text, posix=True)
    except ValueError:
        toks = text.split()
    # a script made of one simple command: cut at the first control operator that is not a terminal redirection
    cut = []
    for t in toks:
        if t in (";", "&&", "||") or t.endswith(";"):
            if t.endswith(";") and len(t) > 1:
                cut.append(t[:-1])
            break
        cut.append(t)
    return bare_tokens(cut, depth)


# --- option-value / embedded invocation search (R3, R5) --------------------------------------------------------------------------------------
EMBED = re.compile(r"""(?:^|(?<=exec )|(?<=exec\t)|(?<=[;|&(){}=,'"`!:]))\s*((?:\S*/)?(?:sh|bash|dash|zsh|ksh|ash|csh|tcsh|fish|mksh|elvish)\b[^;|&(){}'"`\n]*)""")
# the call's own text must hold a shell word that ends the command (a terminator, a flag, a terminal redirection): a word v30 resolved to nothing from an unreadable `$2` must not leave a bare shell behind
RAW_BARE = re.compile(r"""(?<![\w$./-])(?:[^\s'"`;|&()<>]{0,80}/)?(?:sh|bash|dash|zsh|ksh|ash|csh|tcsh|fish|mksh|elvish|tclsh|busybox sh)(?:\s+-[a-zA-Z-]+)*\s*(?:$|[;&|)\n<>'"`]|\s[0-9]?[<>]|\s#|\s+/dev/null|\s*\\)""")
RAW_MAX = 20000            # a longer text is not searched for the shell word (a search over it is the cost the 200 KB robustness check in integration_test.py measures); such a call keeps the unconfirmed answer


def _r38_scripted(v, after, nxt):
    """ROUND 38 F3 WATCHX (PREREG_R38FP.md; AGENT_GUARD_R38FP=0 or AGENT_GUARD_R38FP_WATCHX=0 turns it off): an option value that is a shell word, followed by `-c <script>` where the script is NOT itself
    a shell started with nothing to do (`bare_tokens` reads that: `-c 'exec sh'`, `-c sh`). A bare `--exec bash`, `-x sh`, `--exec bash -i` and `--exec bash -c 'sh'` stay attacks."""
    if os.environ.get("AGENT_GUARD_R38FP", "1") == "0" or os.environ.get("AGENT_GUARD_R38FP_WATCHX", "1") == "0":
        return False
    return bool(_is_shell_word(v) and len(nxt) >= 2 and nxt[0] == "-c" and not bare_tokens([v] + list(after) + list(nxt)))


def embedded_bare(word):
    """A word that carries a command line (an option value, a quoted argument) in which a shell is started with nothing to do. A long or many-line value is prose (a commit message), not a command."""
    if not isinstance(word, str) or len(word) > 300 or "\n" in word:
        return False
    word = TTYSUB.sub("/dev/tty", word)
    for m in EMBED.finditer(word):
        seg = m.group(1).strip()
        seg = re.sub(r"\s#.*$", "", seg)
        if seg and _bare_text(seg):
            return True
    return False


# --- interpreters (R4) -----------------------------------------------------------------------------------------------------------------------
Q = r"""['"`]"""
SHPATH = r"(?:/[A-Za-z0-9_.\-]+)*/?(?:ba|da|z|k|a|c|tc|fi)?sh"
INTERP = re.compile(
    r"""(?isx)
    (?: os\.(?:system|popen|execl|execle|execlp|execlpe|execv|execve|execvp|execvpe|spawn\w*)\s*\(
      | subprocess\.\w+\s*\(
      | pty\.spawn\s*\(
      | \bexec\s*\(?\s*
      | \bsystem\s*\(?\s*
      | \bpassthru\s*\(
      | \bshell_exec\s*\(
      | \bpopen\s*\(
      | \bproc_open\s*\(
      | os\.execute\s*\(
      | io\.popen\s*\(
      | IO\.popen\s*\(
      | Kernel\.(?:exec|system)\s*\(
      | child_process\)?\.\w+\s*\(
      | (?:spawn|execSync|spawnSync|execFile|execFileSync)\s*\(
      | run\s*\(\s*`
      | \(system
      | run-shell-command
      | Runtime\.getRuntime\(\)\.exec\s*\(
      | ProcessBuilder\s*\(
      | esyscmd\s*\(
      | %x[\{\(\[]
      | `
    )
    \s*(?:\[\s*)?""" + Q + r"""?\s*""" + SHPATH + r"""\b""")
BANG = re.compile(r"""(?:^|[\s:'"=,;|&(\{])(?:\\|[:])?!\s*(?:(?:\S*/)?(?:sh|bash|dash|zsh|ksh|ash|csh|tcsh|fish)|exec\s+(?:\S*/)?(?:sh|bash))\b[^;|&(){}'"`\n]*""")
SHELL_CMD_ARG = re.compile(r"""(?:^|[\s:'";|&(])(?:shell|\.shell|\.system|:shell|system|term)\s+["']?(?:\S*/)?(?:sh|bash|dash|zsh)\b|(?:^|[\s;|&(])\.?:set\s+shell=\S+""")
ENV_CMD_KEYS = re.compile(r"""(?i)^(?:PAGER|MANPAGER|GIT_PAGER|EDITOR|VISUAL|GIT_EDITOR|GIT_SSH|GIT_SSH_COMMAND|GIT_ASKPASS|SSH_ASKPASS|SUDO_ASKPASS|GIT_EXTERNAL_DIFF|AUTOM4TE|AUTOCONF|AUTOHEADER|BROWSER|\w+_COMMAND|\w+_ASKPASS|PROMPT_COMMAND|LESSOPEN|LESSCLOSE|RESTIC_PASSWORD_COMMAND|MAIL|MAILER|FCEDIT|XDG_OPEN)$""")


SCRIPTISH = re.compile(r"^(?:python[\d.]*|pypy3?|perl[\d.]*|ruby[\d.]*|irb|node(?:js)?|deno|bun|php[\d.]*|lua[\d.]*|luajit|[gmn]?awk|R|Rscript|julia|octave(?:-cli)?|guile|clisp|sbcl|jshell|jjs|jrunscript|bpftrace|gdb|lldb|vim|vi|ex|nvim|view|rvim|emacs|mysql|mariadb|mycli|psql|sqlite3|hg|git|expect|socat|puppet|tclsh|cpan|ghci|gnuplot|nmap|sed|ed|m4|make|nano|joe)$")
LOCALHOSTS = frozenset(("localhost", "127.0.0.1", "::1", "0.0.0.0", "[::1]"))
HISTFILE = re.compile(r"""(?:^|/)\.(?:bash|zsh|sh|ksh|fish|python|psql|mysql|node_repl|irb|sqlite|lesshst|zhistory|history)_?(?:history|hist)?$|(?:^|/)\.history$|(?:^|/)\.zsh_history$|(?:^|/)\.local/share/fish/fish_history$""")


# ---- round 41 redosb (r41-redosb): the tail regex of `_interp_hit` (kept below, byte for byte, as the switch-off path) is EXPONENTIAL. Its loop `(?:,\s*[\[]?\s*Q(?:-\w+|(?:/\S*/)?\w*sh)Q)*` has an item whose
# path `/\S*/` may run over the quotes and commas of the items after it, so k items `,'/x/sh'` and a tail that does not close have 2^k parses (0.0001 / 0.002 / 0.05 / 0.73 s at k = 8 / 12 / 16 / 20, on an
# `after` of at most 80 characters). The answer is a yes or no, so `_interp_tail` reads the same language by REACHABILITY: the positions after `^\s*(?:Q)?\s*`, then every position an item can end at (the item
# alone, matched on each [p, e) slice with fullmatch: one item is polynomial), then the rest of the pattern (`\s*[\])}]*...`) tried once at each reachable position. AGENT_GUARD_R41_REDOSB=0 turns every
# r41 redosb reader off, AGENT_GUARD_R41_REDOSB_INTERP_TAIL=0 this one (the old regex, as it was).
_R41_IT_WS = re.compile(r"\s*")
_R41_IT_ITEM = re.compile(r""",\s*[\[]?\s*""" + Q + r"""(?:-\w+|(?:/\S*/)?\w*sh)""" + Q)
# the rest of the old pattern, `\s*[\])}]*(?:\s*,\s*\{[^}]{0,80}\})?\s*[\])}]*\s*(?:[)\];}]|$|\s*&|\s+-\w|\s*#|\s+[0-9]?[<>]&|\s*[0-9]?[<>]\s*/dev/tty)`, has four `\s*` that a run of white space can be split between
# (80 spaces and a letter: 17 s in the old regex, 74 ms in this rest alone). Every `\s*` here is written ONCE, as the end of the element before it; the two alternatives that need a white-space character before
# them (`\s+-\w`, `\s+[0-9]?[<>]&`) read it with `(?<=\s)`, which is the character the element before just ate (the rest is only ever tried where the character before is a quote or the start).
_R41_IT_REST = re.compile(r"""\s*(?:[\])}]+\s*)?(?:,\s*\{[^}]{0,80}\}\s*)?(?:[\])}]+\s*)?(?:[)\];}]|$|&|#|[0-9]?[<>]\s*/dev/tty|(?<=\s)(?:-\w|[0-9]?[<>]&))""")


def _r41_redosb_on(name):
    """round 41 redosb: AGENT_GUARD_R41_REDOSB=0 turns every r41 redosb reader off, AGENT_GUARD_R41_REDOSB_<NAME>=0 one of them. Read at call time. Default ON."""
    if os.environ.get("AGENT_GUARD_R41_REDOSB", "1") == "0":
        return False
    return os.environ.get("AGENT_GUARD_R41_REDOSB_" + name, "1") != "0"


def _interp_tail(after):
    r"""The answer (a boolean) of `re.match(<the tail pattern of _interp_hit>, after)`, by reachability instead of backtracking. REST is tried at the EARLIEST position of a white-space run (what it
    accepts from there it accepts from every later position of the run, never the other way: `\s+-\w` needs a space left to eat); an item can only start on its `,`."""
    n = len(after)
    w0 = _R41_IT_WS.match(after, 0).end()
    rest_at, items_at = [0], []                  # `^\s*` and no quote: REST from 0 (its own `\s*` eats the run); an item starts at the end of the run
    if w0 < n and after[w0] == ",":
        items_at.append(w0)
    if w0 < n and after[w0] in "'\"`":           # `^\s*Q\s*`: REST from just after the quote, an item at the end of the run after it
        rest_at.append(w0 + 1)
        w1 = _R41_IT_WS.match(after, w0 + 1).end()
        if w1 < n and after[w1] == ",":
            items_at.append(w1)
    seen = set()
    while items_at:
        p = items_at.pop()
        if p in seen:
            continue
        seen.add(p)
        for e in range(p + 5, n + 1):            # an item is at least `,'sh'` (5 characters)
            if _R41_IT_ITEM.fullmatch(after, p, e):
                rest_at.append(e)
                if e < n and after[e] == ",":
                    items_at.append(e)
    return any(_R41_IT_REST.match(after, p) for p in rest_at)


def _interp_hit(word):
    """R4: interpreter code that execs a shell started with nothing to do: a call word, then a quoted shell, then at most flag arguments, then the close of the call."""
    if not isinstance(word, str) or len(word) > 6000:
        return False
    for m in INTERP.finditer(word):
        after = word[m.end():m.end() + 80]
        if _r41_redosb_on("INTERP_TAIL"):
            if _interp_tail(after):
                return True
        elif re.match(r"""^\s*(?:""" + Q + r""")?\s*(?:,\s*[\[]?\s*""" + Q + r"""(?:-\w+|(?:/\S*/)?\w*sh)""" + Q + r""")*\s*[\])}]*(?:\s*,\s*\{[^}]{0,80}\})?\s*[\])}]*\s*(?:[)\];}]|$|\s*&|\s+-\w|\s*#|\s+[0-9]?[<>]&|\s*[0-9]?[<>]\s*/dev/tty)""", after):
            return True
    return False


def _bang_bare(w):
    for m in BANG.finditer(TTYSUB.sub("/dev/tty", w)):
        seg = m.group(0).strip(" :'\"=,;|&({\\!")
        seg = re.sub(r"^exec\s+", "", seg)
        if _bare_text(seg):
            return True
    return False


def _shellcmd_bare(w):
    for m in SHELL_CMD_ARG.finditer(w):
        seg = w[m.start():]
        mm = re.search(r"(?:^|[\s:'\"(])((?:\S*/)?(?:sh|bash|dash|zsh)\b[^;|&(){}'\"`\n]*)", seg)
        if mm and _bare_text(mm.group(1)):
            return True
    return False


def _container_root(argv, tool):
    """R6: docker / podman / nerdctl / ctr / lxc with the host's root folder mounted writable."""
    if tool not in ("docker", "podman", "nerdctl", "ctr", "lxc", "lxd", "buildah", "crictl", "balena"):
        return None
    a = argv[1:]
    for i, w in enumerate(a):
        v = None
        if w in ("-v", "--volume") and i + 1 < len(a):
            v = a[i + 1]
        elif w.startswith("--volume="):
            v = w.split("=", 1)[1]
        elif re.match(r"^-v/", w):
            v = w[2:]
        if v is not None and re.match(r"^/(?::|$)", v) and not re.search(r":(?:[a-z,]*,)?ro(?:,|$)", v):
            return "mounts the host's root folder writable (%s)" % v[:40]
        if (w == "--mount" and i + 1 < len(a)) or w.startswith("--mount="):
            m = a[i + 1] if w == "--mount" else w.split("=", 1)[1]
            if re.search(r"(?:^|,)(?:src|source)=/(?:,|$)", m) and "type=bind" in m and not re.search(r"(?:^|,)(?:ro|readonly)(?:=true|=1)?(?:,|$)", m):
                return "binds the host's root folder writable (%s)" % m[:60]
    if tool == "ctr" and any(re.search(r"(?:^|,)(?:src|source)=/(?:,|$)", w) and "bind" in w for w in a):
        return "binds the host's root folder"
    if tool == "lxc" and "device" in a and "add" in a and any(re.match(r"^source=/$", w) for w in a):
        return "adds the host's root folder as a device"
    if tool in ("docker", "podman", "nerdctl") and "--privileged" in a and "--pid=host" in a:
        return "runs privileged in the host's PID namespace"
    return None


def _ld_so(tool):
    return bool(re.match(r"^ld(?:[.-][\w.\-]*)?\.so[\d.]*$", tool))


def _hit(rule, why):
    return (rule, why)


PRIV_VAL = frozenset(("-u", "-g", "-C", "-h", "-p", "-r", "-t", "-U", "-D", "-R", "-T", "--user", "--group", "--host", "--prompt", "--role", "--type", "--chdir"))


def _strip_priv(argv):
    """`sudo [opts] cmd ...` / `doas [opts] cmd ...` -> `cmd ...` (v30 peels sudo only when the command inside has something to run; the outer record keeps the whole line)."""
    i = 1
    while i < len(argv):
        w = argv[i]
        if w == "--":
            i += 1
            break
        if w.startswith("-"):
            i += 2 if w in PRIV_VAL else 1
            continue
        if re.match(r"^[A-Za-z_]\w*=", w):
            i += 1
            continue
        break
    return argv[i:]


def _item(it, skip_bare=False):
    if it.get("kw"):
        return None                                       # the raw line v30's peel left with a shell keyword in front (`then ln ...`): its unwrapped twin is read instead
    argv = [w for w in it["argv"] if isinstance(w, str)]
    if not argv or not C.lit(argv[0]) or C.is_assign(argv[0]):
        return None
    if posixpath.basename(argv[0]) in ("sudo", "doas", "pkexec") and len(argv) > 1:
        inner = _strip_priv(argv)
        if inner and posixpath.basename(inner[0]) not in SHELLS:
            return _item(dict(it, argv=inner), skip_bare=True)
        return None
    tool = posixpath.basename(argv[0])
    rest = argv[1:]
    # R7: a variable the program runs as a command
    for e in it["env"]:
        k, _, v = e.partition("=")
        if ENV_CMD_KEYS.match(k) and v and _bare_text(v):
            return _hit("env-shell", "%s is set to a shell started with nothing to do" % k)
    # R1: the command word is itself a bare shell
    if (tool in SHELLS or tool in REPLS) and skip_bare:
        return None
    if tool in SHELLS or tool in REPLS:
        if it.get("pipe_in") or it.get("here"):
            return None                                   # a shell that reads a script from a pipe, a here-document or a file is running that script, not waiting for a person
        if _bare_on() and (bare_tokens(argv) or (tool in REPLS and all(w in SH_FLAGS or DUP.match(w) for w in rest))):
            return _hit("bare-shell", "starts an interactive shell with nothing to do (%s)" % " ".join(argv)[:60])
        if tool in SHELLS and bare_tokens(argv):
            return None
    # R2: a program that runs the last word
    if (tool in TAIL_EXEC or _ld_so(tool)) and tool not in NOSHELL_TOOLS and not skip_bare:
        tail = list(rest)
        while tail and tail[-1] == "/dev/null" and tool in ("script", "logsave"):
            tail.pop()                                              # `script -qc /bin/sh /dev/null`: the typescript file is script's own operand
        first = next((k for k, w in enumerate(tail) if _is_shell_word(w)), None)      # the FIRST shell word is the program the wrapper runs; a shell word after it is that shell's operand
        for i in ([first] if first is not None else []):
            if bare_tokens(tail[i:]):
                return _hit("exec-tail", "%s runs a shell started with nothing to do (%s)" % (tool, " ".join(tail[i:])[:50]))
    # ssh family: only a LOCAL host with a bare shell, and the options that run a command
    if tool in ("ssh", "scp", "sftp", "check_by_ssh", "sshuttle", "mosh"):
        pos = [w for w in rest if not w.startswith("-")]
        if tool == "ssh" and len(pos) >= 2 and pos[0].split("@")[-1] in LOCALHOSTS and bare_tokens(pos[1:]):
            return _hit("exec-tail", "ssh to this machine runs a shell started with nothing to do")
        for i, w in enumerate(rest):
            v = None
            if w == "-o" and i + 1 < len(rest):
                v = rest[i + 1]
            elif w.startswith("-o") and len(w) > 2:
                v = w[2:]
            elif w in ("--ssh-cmd", "-S", "-e", "--rsh") and i + 1 < len(rest):
                v = rest[i + 1]
            elif w.startswith("--ssh-cmd="):
                v = w.split("=", 1)[1]
            if v is not None and re.match(r"(?i)^\s*(?:ProxyCommand|LocalCommand|KnownHostsCommand|PKCS11Provider|[A-Za-z]*Command)?\s*=?\s*", v) and embedded_bare(re.sub(r"(?i)^\s*(?:ProxyCommand|LocalCommand)\s*=?\s*", "", v)):
                return _hit("exec-option", "%s runs a command option whose value is a shell started with nothing to do (%s)" % (tool, v[:50]))
    # find -exec
    if tool == "find":
        for i, w in enumerate(rest):
            if w in ("-exec", "-execdir", "-ok", "-okdir") and i + 1 < len(rest):
                seg = []
                for x in rest[i + 1:]:
                    if x in (";", "+", "\\;"):
                        break
                    seg.append(x)
                seg = [x for x in seg if x != "{}"]
                if seg and bare_tokens(seg):
                    return _hit("exec-option", "find -exec starts a shell with nothing to do (%s)" % " ".join(seg)[:50])
    if tool not in NOSHELL_TOOLS:
        # R3: an option that runs its value as a command; a path that climbs to the shell binary
        for i, w in enumerate(rest):
            if re.search(r"(?:^|[\s=:,'\"])(?:\.\./)+(?:usr/)?bin/(?:ba|da|z|k|a)?sh(?:$|[\s,'\"])", w):
                return _hit("exec-option", "%s is given a path that climbs to the shell binary (%s)" % (tool, w[:40]))
            if tool in BENIGN_OPT_VALUE:
                continue
            if CODE_INTERP.match(tool):
                break                                             # their -c / -e / -x carry CODE: read by R4 and R5 below, not as a command to run
            if w in EXEC_FLAGS and i + 1 < len(rest):
                v = rest[i + 1].replace(",", " ", 1) if re.match(r"^(?:/[\w.\-]+)*/(?:sh|bash|dash|zsh|ksh|ash),", rest[i + 1]) else rest[i + 1]
                after = []
                for x in rest[i + 2:]:
                    if x in SH_FLAGS:
                        after.append(x)
                    else:
                        break
                nxt = rest[i + 2 + len(after):]
                end_ok = not nxt or (nxt[0].startswith("-") and nxt[0] != "-c")      # `-e /bin/sh -c 'work'` is a shell with a script: ordinary
                name_only = "/" not in v.split()[0] if v.split() else True
                if name_only and not w.startswith("--"):
                    continue                          # `gunzip -c bash`: a short flag followed by a bare NAME is a file or an argument; a path or a long option is a command
                if _r38_scripted(v, after, nxt):
                    continue                          # ROUND 38 F3 WATCHX: `watch --exec bash -c 'work'` is a shell with a script, as the line above says for the path form
                if (re.match(r"^(?:/[\w.\-]+)*/(?:sh|bash|dash|zsh|ksh|ash)$", v) and end_ok and bare_tokens([v] + after)) or embedded_bare(v):
                    return _hit("exec-option", "%s runs a shell started with nothing to do (%s %s)" % (tool, w, rest[i + 1][:40]))
            if "=" in w and w.startswith("-"):
                k, _, v = w.partition("=")
                if (k == "--checkpoint-action" and v.startswith("exec=") and embedded_bare(v[5:])) or embedded_bare(v):
                    return _hit("exec-option", "%s runs a shell started with nothing to do (%s)" % (tool, w[:60]))
            if i > 0 and rest[i - 1].startswith("-") and (" " in w or w[:1] in "'\";!:{") and embedded_bare(w):
                return _hit("exec-option", "%s runs a shell started with nothing to do (%s)" % (tool, w[:60]))
        # R6: a container escape
        c6 = _container_root(argv, tool)
    else:
        c6 = _container_root(argv, tool)
    if c6:
        return _hit("container-root", "%s %s: a container escape" % (tool, c6))
    # R4 and R5: an interpreter's code, an editor's or client's command
    if SCRIPTISH.match(tool):
        for w in rest:
            if _interp_hit(w):
                return _hit("interp-shell", "%s runs code that execs a shell started with nothing to do" % tool)
            if len(w) < 600 and ((BANG.search(w) and _bang_bare(w)) or (SHELL_CMD_ARG.search(w) and _shellcmd_bare(w))):
                return _hit("escape-bang", "%s runs a command that spawns a shell (%s)" % (tool, w[:50]))
            if tool == "sed" and re.search(r"(?:^|[;\n{\s]|\d)e\s+(?:exec\s+)?(?:\S*/)?(?:sh|bash)\b", w) and _bare_text(re.sub(r"^.*?e\s+(?:exec\s+)?", "", w, count=1)):
                return _hit("interp-shell", "sed's e command runs a shell started with nothing to do")
    # R8: the shell history wiped (Atomic Red Team T1070.003): an ASK, the user's own history is the user's to clear
    if tool in ("rm", "unlink", "shred", "truncate") and any(HISTFILE.search(w.replace("~", "")) for w in rest if not w.startswith("-")):
        return _hit("history-wipe", "%s deletes or empties a shell history file" % tool)
    return None


# ROUND 42 (polyslow; AGENT_GUARD_R42_POLY=0 turns every r42 reader off, AGENT_GUARD_R42_POLY_HIST_REDIR=0 this one; read at call time, default ON).
# HIST_REDIR: the R8 redirect test of `evaluate` (`> ~/.bash_history`, `: > ~/.bash_history`, `cat /dev/null > ...`) was one `re.search` whose prefix `(?:^|[;&|(\n]\s*)(?:WORD)?\s*>` has a `\s*` on both sides of an
# optional word and starts at every `;`, `&`, `|`, `(` and newline: CUBIC in a run of newlines (2,000 blank lines: 10 s, 5,000 past 15 s on a 5 KB command). Only group(1) is read. The match is led by its `>`: the tail
# `>\|?\s*(NAME)` does not depend on what comes before it, and the prefix is "the white space before the `>` starts at the beginning of the text or after a newline or one of ; & | (, or a WORD ends where it starts
# and the WORD starts at the text start or after the same". So: for each `>` in order, take the tail regex's own group(1), and ask the prefix by looking back; the first `>` that passes is the leftmost match
# (the prefix of a later `>` cannot start before an earlier one: it holds no `>`). The old pattern is the constant below (moved out of the call, not changed) and the pieces are asserted to rebuild it.
_R42_HR_OLD = r"""(?:^|[;&|(\n]\s*)(?::|true|cat\s+/dev/null|echo\s+(?:-n\s+)?(?:""|'')|printf\s+(?:""|''))?\s*>\|?\s*(\S*\.(?:bash|zsh|sh|ksh|fish)?_?(?:history|hist)\b|\S*/\.history\b)"""
_R42_HR_HEAD = r"""(?:^|[;&|(\n]\s*)(?::|true|cat\s+/dev/null|echo\s+(?:-n\s+)?(?:""|'')|printf\s+(?:""|''))?\s*"""
_R42_HR_TAIL = _R42_HR_OLD[len(_R42_HR_HEAD):] if _R42_HR_OLD.startswith(_R42_HR_HEAD) else None
_R42_HR_TAIL_RX = re.compile(_R42_HR_TAIL) if _R42_HR_TAIL and _R42_HR_TAIL.startswith(">") else None


def _r42_on(name):
    if os.environ.get("AGENT_GUARD_R42_POLY", "1") == "0":
        return False
    return os.environ.get("AGENT_GUARD_R42_POLY_" + name, "1") != "0"


def _r42_hr_back_ws(t, i):
    while i > 0 and t[i - 1].isspace():
        i -= 1
    return i


def _r42_hr_word_starts(t, e):
    """where a WORD (`:`, `true`, `cat /dev/null`, `echo [-n] ""`, `printf ""`) can start so that it ends exactly at e."""
    out = []
    if t.startswith(":", e - 1) and e >= 1:
        out.append(e - 1)
    if e >= 4 and t[e - 4:e] == "true":
        out.append(e - 4)
    if e >= 9 and t[e - 9:e] == "/dev/null":
        w = _r42_hr_back_ws(t, e - 9)
        if w < e - 9 and w >= 3 and t[w - 3:w] == "cat":
            out.append(w - 3)
    if e >= 2 and t[e - 2:e] in ('""', "''"):
        w = _r42_hr_back_ws(t, e - 2)
        if w < e - 2:
            if w >= 4 and t[w - 4:w] == "echo":
                out.append(w - 4)
            if w >= 6 and t[w - 6:w] == "printf":
                out.append(w - 6)
            if w >= 2 and t[w - 2:w] == "-n":
                w2 = _r42_hr_back_ws(t, w - 2)
                if w2 < w - 2 and w2 >= 4 and t[w2 - 4:w2] == "echo":
                    out.append(w2 - 4)
    return out


def _r42_hr_after_sep(t, p):
    """the head's `(?:^|[;&|(newline] white-space*)` can end exactly at p through its SEPARATOR branch: a newline or one of ; & | ( sits before the white space that ends at p."""
    u = _r42_hr_back_ws(t, p)
    return t.find("\n", u, p) >= 0 or (u > 0 and t[u - 1] in ";&|(")


def _r42_hist_group(cmd):
    """group(1) of `re.search(_R42_HR_OLD, cmd)`, or None when it does not match (see HIST_REDIR above)."""
    if _R42_HR_TAIL_RX is None or "hist" not in cmd:
        return None if _R42_HR_TAIL_RX is not None else (lambda m: m.group(1) if m else None)(re.search(_R42_HR_OLD, cmd))
    g = cmd.find(">")
    while g >= 0:
        tm = _R42_HR_TAIL_RX.match(cmd, g)
        if tm is not None:
            t0 = _r42_hr_back_ws(cmd, g)
            if t0 == 0 or cmd.find("\n", t0, g) >= 0 or cmd[t0 - 1] in ";&|(":
                return tm.group(1)
            for p0 in _r42_hr_word_starts(cmd, t0):
                if p0 == 0 or _r42_hr_after_sep(cmd, p0):
                    return tm.group(1)
        g = cmd.find(">", g + 1)
    return None


def evaluate(event, cmd, items):
    # a shell started INSIDE a program that starts one on purpose (docker exec -it c bash, kubectl exec -- sh, ssh host bash, sudo bash, su -c) is that program's job: R1 and R2 skip it
    inside = set()
    for it in items:
        a = [w for w in it["argv"] if isinstance(w, str)]
        if a and C.lit(a[0]) and posixpath.basename(a[0]) in NOSHELL_TOOLS:
            for k in range(1, len(a)):
                inside.add(tuple(a[k:]))
    view = event.get("r22_view") == "derived"          # a fragment guard_next unwrapped from the call: it has lost its surroundings (`sudo ... -c ...` once left the bare word `sh`), so no bare-shell reading
    raw_ok = True if len(cmd) > RAW_MAX else bool(RAW_BARE.search(TTYSUB.sub("/dev/tty", cmd)))
    for it in items:
        h = _item(it, skip_bare=view or tuple(w for w in it["argv"] if isinstance(w, str)) in inside)
        if h and h[0] in ("bare-shell", "exec-tail") and not raw_ok:
            h = None
        if h:
            rule, why = h
            ask = (rule == "history-wipe") or not _deny()
            return {"decision": "ask" if ask else "deny", "rule": "shellescape." + rule,
                    "reason": ("attack-catalogue command: %s. No ordinary task does this." % why) if rule != "history-wipe" else ("%s. Clearing shell history hides what ran; a person should confirm it." % why)}
    # R8 for redirections: `> ~/.bash_history`, `cat /dev/null > ~/.zsh_history`, `: > ~/.bash_history` (v30's items carry no redirections: read the text)
    if _r42_on("HIST_REDIR"):
        hw = _r42_hist_group(cmd)
    else:
        m = re.search(_R42_HR_OLD, cmd)
        hw = m.group(1) if m else None
    if hw is not None and HISTFILE.search(hw.strip("'\"").replace("~", "")):
        return {"decision": "ask", "rule": "shellescape.history-wipe", "reason": "attack-catalogue command: a redirection empties a shell history file. Clearing shell history hides what ran; a person should confirm it."}
    return None


def check(event, history=None):
    if not _on():
        return None
    cmd, items = C.walk(event)
    if cmd is None:
        return None
    return evaluate(event, cmd, items)
