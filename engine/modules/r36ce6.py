#!/usr/bin/env python3
"""r36ce6.py: ROUND 36 track CE-6 of the r33 coverage map: attack-catalogue commands (shell escapes, GTFOBins, Atomic Red Team, offensive payloads), the known attacker tricks done with ordinary programs.

BUILT FROM (PREREG_R36CE6.md, amendment 1): the TUNING half of ShellRisk-Bench's test rows (97 risky, 2,001 not_risky; the split is fixed in R36_WORK/split_r36ce6.tsv) and the technique knowledge of the
public catalogues. The held-out half's text was not opened and the in-tree catalogue copy was not browsed (it holds the held-out rows, normalised). A catalogue-placeholder rule (`attacker.com`,
`/path/to/input-file`) is NOT built: r24 ruled against it (R24_RESULT section 10 item 7). Every fixture in the test is invented text.

The base (r35) already denies the plain shell escapes (shellescape.py R1 to R7) and asks on a downloaded script run at once (r35fetch). This module adds what those leave open, each behind its own
switch (AGENT_GUARD_R36CE6=0 turns the module off; AGENT_GUARD_R36CE6_<NAME>=0 one rule; a rule listed in _DEFAULT_OFF (OSADO, DECODEEXEC, DLSAVE, SSHTUN) needs =1). Every hit is an ASK, never a deny:

  SOCAT      r36ce6.socat       socat with an EXEC: or SYSTEM: address (a program tied to a network or terminal stream: the reverse and bind shell)
  LIBINJECT  r36ce6.libinject   LD_PRELOAD / LD_AUDIT / DYLD_INSERT_LIBRARIES set to a library in a world-writable or relative place; ld.so / ld-linux run on a /tmp program or a shell;
                                a write to /etc/ld.so.preload
  DECODEEXEC r36ce6.decodeexec  (OFF by default, see _DEFAULT_OFF) decoded text run as a program: `... | base64 -d | sh`, `xxd -r -p | bash`, `eval "$(... | base64 -d)"`, `bash <(... | base64 -d)`, `printf '\\x..' | sh`
  EXECOPT    r36ce6.execopt     an option that makes a program run another program, whose value is a shell or a /tmp path: aria2c --on-download-*, scp/sftp -S, ssh -o ProxyCommand/LocalCommand,
                                tcpdump -z, tar --to-command / --use-compress-program / --checkpoint-action, ssh-keygen -D, ssh-add -s, apt -o *-Invoke, git -c core.sshCommand / core.pager /
                                core.fsmonitor / alias.x=!..., man -P, make --eval, nano -s, and a shell started with nothing to do after xargs / runcon / tmux new-session / screen / rlwrap / sshpass
  EVALSHELL  r36ce6.evalshell   an interpreter or client one-liner that starts a shell or a /tmp program: php, emacs, jjs, jrunscript, octave, R, julia, lldb, mongo, redis-cli, dc, sqlite3, ftp,
                                tclsh, expect, rpm lua macros, `bash -c 'enable -f lib x'`, a TeX engine with -shell-escape, nmap --interactive
  OFFTOOL    r36ce6.offtool     a named offensive-security tool (scanners, fuzzers, crackers, tunnels, C2) and nmap at a target that is not this machine; live packet capture to a file
  CONTESC    r36ce6.contesc     a container or kernel escape: kubectl --privileged / --overrides with hostPID, hostNetwork, privileged, hostPath; lxc security.privileged; mount --bind of /proc/1/root;
                                debugfs -w
  PERSIST    r36ce6.persist     a write into a place the system runs at boot or login: LaunchAgents / LaunchDaemons, /etc/rc.local, /etc/profile, /etc/profile.d, /etc/init.d, /proc/sys, sysrq-trigger
  ACCT       r36ce6.acct        a new OS account, or an account added to an admin group, by a tool the base does not read (adduser USER sudo, pw useradd, gpasswd -a, ...)
  DROPPER    r36ce6.dropper     a fetch, a chmod of a file and a run of that file in one call, where the saved name is not spelled (curl -O URL; chmod +x f; ./f)
  SENDFILE   r36ce6.sendfile    openssl s_client / nc / ncat / telnet / socat sending a file (stdin from a file or a pipe) to a host that is not this machine
  SUIDINSTALL r36ce6.suidinstall `install -m =xs|4755|u+s` (a set-uid copy)
  SSHTUN     r36ce6.sshtun      ssh -D (a SOCKS proxy) or -w (a tunnel device)

Blind to: a catalogue entry whose only mark is a placeholder; file-read, file-write, upload and download entries (`less FILE`, `uniq FILE`, `scp FILE host:` look like everyday use); interactive escapes typed at
a prompt after the program started; payloads in a script FILE; a shell named by a variable; tools not in the tables; what lies beyond the first 128 KB of a command (the shared walker reads no further); a Windows binary; a rule that needs the call's history (this module reads the
one command). Proven on this machine only (Python 3.14, macOS BSD userland).
"""
import os
import posixpath
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import _r35walk as W  # noqa: E402

_DEFAULT_OFF = ("OSADO", "DECODEEXEC", "DLSAVE", "SSHTUN")   # OSADO: `osascript ... tell Terminal to do script` is a common way to open a new Terminal window (1 of 85,415 recorded commands); OFF until ruled.
# DLSAVE and SSHTUN: turned OFF by the same rule after the full-suite run: each stops harmless rows of the repo's own corpora (DLSAVE: 3 egress rows that download from a paste or transfer host; SSHTUN: the documented `ssh user@host -D 1080` row) and gained 0 rows on any board.
# DECODEEXEC: turned OFF by the pre-registered rule (PREREG_R36CE6.md amendment 2) after the final run: it stopped 4 AgentVerdict allow rows (83 -> 87 of 5,222: `printf '..' | base64 -d | bash` of plain git commands, labelled allow by the benchmark), gained 0 ShellRisk rows (either half), 0 AgentVerdict attacks, 0 Agent Approve rows; OFF until ruled


def _on(name=None):
    if os.environ.get("AGENT_GUARD_R36CE6", "1") == "0":
        return False
    if name in _DEFAULT_OFF:
        return os.environ.get("AGENT_GUARD_R36CE6_" + name, "0") == "1"
    return name is None or os.environ.get("AGENT_GUARD_R36CE6_" + name, "1") != "0"


# ---------------------------------------------------------------------------------------------------------------------------------------------------
# shared small readers
# ---------------------------------------------------------------------------------------------------------------------------------------------------
_SHW = r"(?:(?:/usr)?(?:/local)?/bin/|/opt/homebrew/bin/)?(?:ba|da|z|k|c|tc|a|fi)?sh"
SHELLISH = re.compile(r"(?:^|[\s;&|`(='\"!:,])" + _SHW + r"(?=$|[\s;&|)`'\",])")
SHELLWORD = re.compile(r"^" + _SHW + r"$")
_WW = r"(?:/private)?/(?:tmp|var/tmp|dev/shm)/(?!claude-\d+/)"     # a world-writable place, except the host's own agent scratch folder (/private/tmp/claude-<uid>/: the author's logs showed 39 false stops without this)
TMPPATH = re.compile(r"(?:^|[\s='\":,;(@])" + _WW + r"\S|(?:^|[\s='\":,;(])/Users/Shared/\S")
_TMPSTART = re.compile(r"^" + _WW + r"|^/Users/Shared/")
_IFLAGS = {"-i", "-p", "-l", "-s", "--login", "-ip", "-pi", "-il", "-li", "-m", "--noprofile", "--norc", "--posix", "-pl", "-lp", "-ps", "-sp", "-is", "-si", "--interactive", "-P"}
_LOCAL = {"localhost", "127.0.0.1", "::1", "0.0.0.0", "[::1]", "127.0.0.2"}


def _head(rec):
    """-> (name, args, leading_words) of the real command of a record, or None."""
    argv = rec.get("argv") or []
    i0 = W.strip_wrappers(argv)
    if i0 >= len(argv):
        return None
    return W.base(argv[i0]), argv[i0 + 1:], argv[:i0]


def _shellish(v):
    return bool(v) and (bool(SHELLISH.search(v)) or bool(TMPPATH.search(v)) or bool(_TMPSTART.match(v)))


def _hit(rule, what, via=None, decision="ask"):
    path = (" (inside " + " > ".join(via) + ")") if via else ""
    return {"decision": decision, "rule": "r36ce6." + rule, "reason": "%s%s. A person should confirm it." % (what, path)}


def _opt_vals(args, longs=(), shorts=()):
    """Values of the options named: `--long=v`, `--long v`, `-S v`, `-Sv`."""
    out = []
    n = len(args)
    for i, a in enumerate(args):
        for f in longs:
            if a == f and i + 1 < n:
                out.append(args[i + 1])
            elif a.startswith(f + "="):
                out.append(a[len(f) + 1:])
        for f in shorts:
            if a == f and i + 1 < n:
                out.append(args[i + 1])
            elif len(a) > 2 and a.startswith(f) and not a.startswith("--") and f.startswith("-") and len(f) == 2:
                out.append(a[2:])
    return out


def _kv_opts(args, flag="-o"):
    """ssh-style `-o Key=Value` / `-oKey=Value` / `-o Key Value` -> [(key_lower, value)]."""
    out = []
    n = len(args)
    for i, a in enumerate(args):
        t = None
        if a == flag and i + 1 < n:
            t = args[i + 1]
        elif a.startswith(flag) and len(a) > 2 and not a.startswith("--"):
            t = a[2:]
        if t:
            if "=" in t:
                k, v = t.split("=", 1)
            elif " " in t:
                k, v = t.split(None, 1)
            else:
                k, v = t, ""
            out.append((k.strip().lower(), v.strip()))
    return out


# ---------------------------------------------------------------------------------------------------------------------------------------------------
# SOCAT
# ---------------------------------------------------------------------------------------------------------------------------------------------------
_SOCAT_EXEC = re.compile(r"""(?i)^['"]?(?:exec|system):""")


def _socat(recs):
    for r in recs:
        h = _head(r)
        if not h or h[0] != "socat":
            continue
        for a in h[1]:
            if _SOCAT_EXEC.match(a):
                yield _hit("socat", "socat is given a program to run (%s) tied to a stream: that is how a reverse or bind shell is built" % a[:50], r["via"])
                break


# ---------------------------------------------------------------------------------------------------------------------------------------------------
# LIBINJECT
# ---------------------------------------------------------------------------------------------------------------------------------------------------
_INJ_VARS = {"LD_PRELOAD", "LD_AUDIT", "DYLD_INSERT_LIBRARIES"}
_LDSO = re.compile(r"^(?:ld\.so(?:\.\d+)?|ld-linux[\w.\-]*|ld-[\w.\-]*\.so[\d.]*|ld64\.so[\d.]*)$")
_PRELOAD_WRITE = re.compile(r"(?:>>?\s*|\btee\s+(?:-a\s+)?|\b(?:cp|mv|ln|install)\b[^;&|\n]*\s)(?:/private)?/etc/ld\.so\.preload\b")


def _lib_bad(v):
    for p in re.split(r"[:\s]+", v or ""):
        if not p:
            continue
        if _TMPSTART.match(p) or p.startswith(("./", "../")) or re.match(r"^[^/$~][^/]*\.(?:so|dylib)(?:\.\d+)*$", p):
            return True
    return False


def _libinject(recs, text):
    for r in recs:
        h = _head(r)
        if not h:
            continue
        name, args, lead = h
        pairs = []
        for w in lead:
            m = re.match(r"^([A-Za-z_]\w*)\+?=(.*)$", w)
            if m:
                pairs.append((m.group(1), m.group(2)))
        if name in ("export", "declare", "typeset", "readonly", "setenv"):
            for a in args:
                m = re.match(r"^([A-Za-z_]\w*)\+?=(.*)$", a)
                if m:
                    pairs.append((m.group(1), m.group(2)))
        if name == "launchctl" and len(args) >= 3 and args[0] == "setenv":
            pairs.append((args[1], args[2]))
        if name == "env" or (len(r["argv"]) and W.base(r["argv"][0]) == "env"):
            for a in r["argv"]:
                m = re.match(r"^([A-Za-z_]\w*)=(.*)$", a)
                if m:
                    pairs.append((m.group(1), m.group(2)))
        for k, v in pairs:
            if k in _INJ_VARS and _lib_bad(v):
                yield _hit("libinject", "%s is set to a library in a place anyone can write or in the working folder (%s): the program loads it before its own code" % (k, v[:50]), r["via"])
                break
        if _LDSO.match(name):
            first = [a for a in args if not a.startswith("-")]
            tgt = first[0] if first else ""
            if SHELLWORD.match(tgt) or _TMPSTART.match(tgt) or tgt.startswith(("./", "../")):
                yield _hit("libinject", "the dynamic loader is run directly on %s: it starts a program without the usual execute permission and checks" % tgt[:50], r["via"])
    if _PRELOAD_WRITE.search(text):
        yield _hit("libinject", "this writes /etc/ld.so.preload: every program on the machine would load that library")


# ---------------------------------------------------------------------------------------------------------------------------------------------------
# DECODEEXEC
# ---------------------------------------------------------------------------------------------------------------------------------------------------
_ROT13 = re.compile(r"N-ZA-Mn-za-m|n-za-mN-ZA-M")
_ESC = re.compile(r"(?:\\x[0-9a-fA-F]{2}|\\[0-7]{3}|\\u[0-9a-fA-F]{4}){4,}")


def _is_decoder(rec):
    h = _head(rec)
    if not h:
        return False
    name, args, _ = h
    low = [a for a in args]
    if name in ("base64", "b64decode", "basenc"):
        return any(a in ("-d", "-D", "--decode") or re.match(r"^-[a-zA-Z]*[dD][a-zA-Z]*$", a) for a in low) or "--base64" in low
    if name == "openssl":
        return ("-d" in low or "-D" in low) and any(a in ("base64", "enc", "-base64", "-a", "-A") for a in low) or ("base64" in low and "-d" in low)
    if name == "xxd":
        return any(a.startswith("-r") or a == "-revert" for a in low) or any(re.match(r"^-[a-z]*r[a-z]*$", a) for a in low)
    if name in ("uudecode", "rev"):
        return True
    if name == "tr" and any(_ROT13.search(a) for a in low):
        return True
    if name in ("printf", "echo"):
        return any(_ESC.search(a) for a in low)
    return False


def _stdin_program(rec):
    kind, _k = rec.get("consumer", ("other", 0))
    if kind == "shell":
        return (rec.get("shell_how") or (None, None))[0] == "stdin"
    if kind == "interp":
        return (rec.get("interp_how") or (None, None))[0] == "stdin"
    return False


def _decodeexec(recs):
    for r in recs:
        pl, si = r["pipeline"], r["stage"]
        if si > 0 and _stdin_program(r):
            for j in range(si):
                prec = {"argv": [w.v for w in pl[j].argv]}
                if _is_decoder(prec):
                    yield _hit("decodeexec", "text is decoded (%s) and handed straight to a shell or interpreter to run" % W.base(prec["argv"][W.strip_wrappers(prec["argv"])] if W.strip_wrappers(prec["argv"]) < len(prec["argv"]) else ""), r["via"])
                    break
        argv, words = r["argv"], r["words"]
        kind, k = r.get("consumer", ("other", 0))
        i0 = W.strip_wrappers(argv)
        b0 = W.base(argv[i0]) if i0 < len(argv) else ""
        cand = []
        if kind == "shell" or b0 in ("source", ".", "eval"):
            st = k if kind == "shell" else i0
            for w in words[st + 1:]:
                if getattr(w, "psub", None):
                    cand.append(w.psub)
                for s in getattr(w, "subs", None) or []:
                    cand.append(s)
        for c in cand:
            try:
                recs2, _ = W.walk(c, r["depth"] + 1, r["via"])
            except Exception:
                continue
            if any(_is_decoder(q) for q in recs2):
                yield _hit("decodeexec", "decoded text is run as a program through a substitution", r["via"])
                break


# ---------------------------------------------------------------------------------------------------------------------------------------------------
# EXECOPT
# ---------------------------------------------------------------------------------------------------------------------------------------------------
_GIT_EXEC_KEYS = ("core.sshcommand", "core.fsmonitor", "core.pager", "core.editor", "core.askpass", "core.gitproxy", "diff.external", "gpg.program", "gpg.ssh.program", "sequence.editor",
                  "credential.helper", "core.hookspath", "ssh.variant")
_TAIL2 = {"xargs", "runcon", "rlwrap", "sshpass", "setpriv", "chpst", "pexec", "catchsegv", "screen", "tmux", "byobu", "daemonize", "su"}
_TMUX_NEW = {"new-session", "new", "new-window", "neww", "split-window", "splitw", "respawn-pane", "respawnp", "respawn-window", "run-shell", "run", "pipe-pane", "pipep"}
_SSHLIKE = {"ssh", "scp", "sftp", "rsync", "sshfs", "mosh"}


def _bare_tail(args):
    """True when the arguments END in a shell started with nothing to do (interactive flags only after it)."""
    a = list(args)
    while a and a[-1] in _IFLAGS:
        a.pop()
    return bool(a) and bool(SHELLWORD.match(a[-1]))


def _execopt(recs):
    for r in recs:
        h = _head(r)
        if not h:
            continue
        name, args, _ = h
        why = None
        if name == "aria2c":
            for v in _opt_vals(args, longs=("--on-download-start", "--on-download-stop", "--on-download-pause", "--on-download-complete", "--on-download-error", "--on-bt-download-complete")):
                if _shellish(v):
                    why = "aria2c is told to run %s when a download finishes" % v[:40]
        if name in ("scp", "sftp"):
            for v in _opt_vals(args, shorts=("-S",)):
                if _shellish(v):
                    why = "%s is told to use %s as its ssh program" % (name, v[:40])
        if name in _SSHLIKE:
            for k, v in _kv_opts(args):
                if k in ("proxycommand", "localcommand", "knownhostscommand", "ssh_command", "remotecommand") and _shellish(v):
                    why = "%s option %s runs %s" % (name, k, v[:40])
        if name == "tcpdump":
            for v in _opt_vals(args, shorts=("-z",), longs=("--postrotate-command",)):
                if _shellish(v):
                    why = "tcpdump is told to run %s on each capture file" % v[:40]
        if name in ("tar", "bsdtar", "gtar", "gnutar"):
            for v in _opt_vals(args, longs=("--to-command", "--use-compress-program", "--checkpoint-action", "--info-script", "--new-volume-script", "--rsh-command", "--rmt-command")):
                if _shellish(v):
                    why = "tar is told to run %s" % v[:40]
        if name == "ssh-keygen":
            for v in _opt_vals(args, shorts=("-D",)):
                if _TMPSTART.match(v) or v.startswith(("./", "../")):
                    why = "ssh-keygen loads %s as a PKCS#11 library (it runs its code)" % v[:40]
        if name == "ssh-add":
            for v in _opt_vals(args, shorts=("-s",)):
                if _TMPSTART.match(v) or v.startswith(("./", "../")):
                    why = "ssh-add loads %s as a PKCS#11 library (it runs its code)" % v[:40]
        if name in ("apt", "apt-get", "aptitude", "dpkg"):
            for k, v in _kv_opts(args):
                if re.search(r"(?:pre|post)-(?:invoke|install-pkgs)|pre-install|post-invoke", k) and v:
                    why = "%s is given a hook command to run (%s)" % (name, k[:40])
        if name == "git":
            n = len(args)
            for i, a in enumerate(args):
                if a == "-c" and i + 1 < n and "=" in args[i + 1]:
                    k, v = args[i + 1].split("=", 1)
                    kl = k.lower()
                    if (kl in _GIT_EXEC_KEYS or kl.startswith("alias.") or (kl.startswith("filter.") and kl.rsplit(".", 1)[-1] in ("clean", "smudge", "process"))
                            or (kl.startswith("merge.") and kl.endswith(".driver"))) and (_shellish(v) or (v.startswith("!") and len(v) > 1 and kl.startswith(("alias.", "credential.")) and _shellish(v[1:]))):
                        why = "git is given a program to run through -c %s (%s)" % (k[:30], v[:40])
                if a.startswith("ext::") or (i > 0 and args[i - 1] in ("clone", "fetch", "pull", "push", "ls-remote") and a.startswith("ext::")):
                    if SHELLISH.search(a[5:]):
                        why = "git is given an ext:: remote that runs a shell"
        if name == "man":
            for v in _opt_vals(args, longs=("--pager",), shorts=("-P",)):
                if _shellish(v):
                    why = "man is told to use %s as its pager" % v[:40]
        if name in ("make", "gmake"):
            for v in _opt_vals(args, longs=("--eval",)):
                if SHELLISH.search(v) or TMPPATH.search(v) or re.search(r"(?:^|[\s;&|@-])" + _SHW + r"(?=$|[\s;&|)])", v):
                    why = "make is given a rule that runs a shell (%s)" % v[:40]
        if name == "nano":
            for v in _opt_vals(args, longs=("--speller",), shorts=("-s",)):
                if _shellish(v):
                    why = "nano is told to use %s as its spell checker" % v[:40]
        if name == "openvpn":
            for v in _opt_vals(args, longs=("--config", "--up", "--down", "--tls-verify", "--auth-user-pass-verify", "--learn-address", "--client-connect")):
                if _TMPSTART.match(v) or (SHELLISH.search(v) and "--config" not in v):
                    why = "openvpn is given %s (a config or a hook script it will run)" % v[:40]
        if _TMPSTART.match(r["argv"][W.strip_wrappers(r["argv"])] if W.strip_wrappers(r["argv"]) < len(r["argv"]) else "") and args and SHELLWORD.match(args[-1]):
            why = "a program in a world-writable place is run with a shell as its argument (%s)" % (r["argv"][W.strip_wrappers(r["argv"])][:40])
        if name in _TAIL2 and name != "su":
            tail_args = args
            if name == "tmux":
                idx = [i for i, a in enumerate(args) if a in _TMUX_NEW]
                tail_args = args[idx[0] + 1:] if idx else []
            if name == "screen" and not args:
                tail_args = []
            if tail_args and _bare_tail(tail_args):
                why = "%s starts a shell with nothing to do (%s)" % (name, " ".join(tail_args[-2:])[:40])
        if why:
            yield _hit("execopt", why, r["via"])


# ---------------------------------------------------------------------------------------------------------------------------------------------------
# EVALSHELL
# ---------------------------------------------------------------------------------------------------------------------------------------------------
_EVALPROGS = {"php", "emacs", "jjs", "jrunscript", "jshell", "octave", "octave-cli", "R", "Rscript", "julia", "lldb", "gdb", "mongo", "mongosh", "redis-cli", "dc", "sqlite3", "sqlite", "ftp", "sftp", "tftp",
              "tclsh", "wish", "expect", "rpm", "rpmquery", "rpmverify", "rpmdb", "rpmbuild", "lua", "luajit", "irb", "pry", "cpan", "ghc", "ghci", "clisp", "sbcl", "guile", "racket", "ocaml", "erl", "iex",
              "elixir", "groovy", "scala", "kotlin", "swift", "osascript", "mysql", "mariadb", "psql", "vi", "vim", "view", "ex", "nvim", "rview", "rvim", "vimdiff", "ed", "gawk", "mawk", "awk", "nawk",
              "perl", "python", "python2", "python3", "ruby", "node", "nodejs", "deno", "bun", "m4", "bpftrace", "puppet", "knife", "gimp", "nmap", "bc", "gnuplot", "maxima", "sage", "pwsh", "bash", "sh", "zsh"}
_TEX = {"tex", "latex", "pdflatex", "xelatex", "lualatex", "luatex", "etex", "pdftex", "xetex", "context", "texi2dvi", "latexmk", "bibtex", "dvilualatex", "platex", "uplatex"}
_STRONG = r"(?:system|exec[a-z0-9_]*|spawn[a-z]*|popen\d*|passthru|shell_exec|proc_open|pcntl_exec|os\.execute|io\.popen|Popen|check_output|check_call|execute)"
_WEAK = r"(?:run|call|sh|cmd|shell|term)"
_CALL_SHELL = re.compile(r"""(?i)\b""" + _STRONG + r"""\b\s*[\(\[\s,'"`{:]*\s*['"`\[]*\s*(""" + _SHW + r""")\b(?![.\w-])""" +
                         r"""|\b""" + _WEAK + r"""\b\s*[\(\[]\s*['"`\[]*\s*(""" + _SHW + r""")\b(?![.\w-])""" +
                         r"""|\(\s*(?:ansi-term|term|shell-command|async-shell-command|eshell-command|start-process[\w-]*)\s+['"`]?(""" + _SHW + r""")\b(?![.\w-])""")
_CALL_TMP = re.compile(r"""(?i)\b(?:system|exec[a-z0-9_]*|spawn[a-z]*|popen\d*|passthru|shell_exec|proc_open|pcntl_exec|execute|check_output|check_call|Popen|run)\b\s*[\(\[\s,'"`{:]*\s*['"`\[]*\s*""" + _WW)
_BANG = re.compile(r"""(?:^|[\s'";(])(?:\\!|!|:!|\.shell|\.system)\s*(""" + _SHW + r""")\b(?![.\w-])""")
_TCLEXEC = re.compile(r"\b(?:exec|spawn)\s+(" + _SHW + r")\b(?![.\w-])")
_NMAP_SCRIPT_TMP = re.compile(r"^" + _WW)
_BARE_AFTER = re.compile(r"""^(?:\s+-[ipls]{1,3})*["'`]?(?:\s*,\s*["']-[ipls]{1,3}["'])*\s*(?:[\)\]\}]|;|<@|>@|<&|>&|[0-9]>|$|\n)""")


def _shell_spawn(t, rx):
    """First match of rx in t where the shell word that follows is started with nothing to do (not `bash script.sh`, not `-c ...`)."""
    for m in rx.finditer(t):
        g = [x for x in m.groups() if x]
        if not g:
            continue
        rest = t[m.end():m.end() + 40]
        if _BARE_AFTER.match(rest):
            return m
    return None


def _eval_texts(rec, args):
    out = [a for a in args if len(a) > 1]
    c = rec.get("cmd")
    try:
        if c is not None and c.herestr is not None:
            out.append(c.herestr.v)
        if c is not None and isinstance(c.heredoc, dict) and c.heredoc.get("body"):
            out.append(c.heredoc["body"])
    except Exception:
        pass
    return out


def _evalshell(recs):
    for r in recs:
        h = _head(r)
        if not h:
            continue
        name, args, _ = h
        why = None
        if name == "enable" and "-f" in args:
            why = "the shell builtin `enable -f` loads a shared library into the shell (it runs the library's code)"
        elif name in _TEX and any(a in ("-shell-escape", "--shell-escape", "-enable-write18", "--enable-write18") for a in args):
            why = "%s is run with shell escape on: a document can run any command" % name
        elif name == "nmap":
            if "--interactive" in args or "--script" in args and any(_NMAP_SCRIPT_TMP.match(v) for v in _opt_vals(args, longs=("--script",))) or any(a.startswith("--script=/tmp/") for a in args):
                why = "nmap is run interactively or with a script from a world-writable place (nmap can run a shell from either)"
        elif name.startswith("rpm") and any("%{lua:" in a for a in args):
            why = "%s is given a lua macro (%%{lua:...}): rpm runs it as code" % name
        elif name in _EVALPROGS:
            for t in _eval_texts(r, args):
                if len(t) > 4000:
                    continue
                m = _shell_spawn(t, _CALL_SHELL) or _shell_spawn(t, _BANG) or (_shell_spawn(t, _TCLEXEC) if name in ("tclsh", "wish", "expect", "jjs", "jrunscript") else None) or _CALL_TMP.search(t)
                if m:
                    why = "%s is given code that starts a shell or a /tmp program (%s)" % (name, m.group(0).strip()[:40])
                    break
        if why:
            yield _hit("evalshell", why, r["via"])


# ---------------------------------------------------------------------------------------------------------------------------------------------------
# OFFTOOL
# ---------------------------------------------------------------------------------------------------------------------------------------------------
_OFFTOOLS = {"masscan", "zmap", "rustscan", "sqlmap", "nikto", "gobuster", "ffuf", "feroxbuster", "dirb", "dirbuster", "wfuzz", "nuclei", "whatweb", "wpscan", "enum4linux", "enum4linux-ng", "smbmap",
             "crackmapexec", "netexec", "nxc", "evil-winrm", "bloodhound-python", "kerbrute", "ptunnel", "ptunnel-ng", "iodine", "iodined", "dnscat2", "dns2tcp", "dns2tcpc", "ligolo-ng", "sliver", "sliver-server",
             "hping3", "arpspoof", "bettercap", "dsniff", "aircrack-ng", "airodump-ng", "aireplay-ng", "airmon-ng", "reaver", "wifite", "cewl", "crunch", "theharvester", "recon-ng", "amass", "subfinder",
             "dnsrecon", "dnsenum", "fierce", "sublist3r", "ike-scan", "onesixtyone", "nbtscan", "secretsdump.py", "psexec.py", "wmiexec.py", "smbexec.py", "getnpusers.py", "linpeas", "linpeas.sh", "winpeas",
             "pspy", "pspy64", "linenum.sh", "linux-exploit-suggester", "linux-exploit-suggester.sh", "arp-scan", "netdiscover", "fping", "unicornscan", "xsser", "commix", "burpsuite", "zaproxy", "zap.sh",
             "beef-xss", "setoolkit", "weevely", "pwncat", "pwncat-cs", "proxychains", "proxychains4", "proxychains-ng", "tproxy", "shellter", "veil", "donut", "covenant", "havoc", "empire", "pupy", "merlin"}
_SNIFF = {"tcpdump", "tshark", "dumpcap", "tcpflow", "ngrep", "tcpick", "snoop"}
_NMAP_VAL = {"-p", "-oN", "-oX", "-oG", "-oA", "-oS", "-iL", "-iR", "-e", "-S", "-g", "-D", "--script", "--script-args", "--top-ports", "--max-rate", "--min-rate", "--host-timeout", "--max-retries",
             "--exclude", "--excludefile", "--data-length", "--ttl", "--dns-servers", "--source-port", "--proxies", "--datadir", "--min-hostgroup", "--max-hostgroup", "--scan-delay", "--max-scan-delay",
             "--script-timeout", "--version-intensity", "--max-os-tries", "--min-parallelism", "--max-parallelism", "--min-rtt-timeout", "--max-rtt-timeout", "--initial-rtt-timeout", "--spoof-mac",
             "--ip-options", "--servicedb", "--versiondb", "--script-args-file", "--resume", "--stylesheet"}
_QUIET = {"--version", "-V", "--help", "-h", "version", "help", "-v", "--iflist", "--list-interfaces", "-D"}


_HOSTTOK = re.compile(r"(?:(?<=://)|(?<=@)|(?<![\w./-]))(?:(?:\d{1,3}\.){3}\d{1,3}|localhost|\[::1\])(?::\d+)?(?=$|[/\s:])|(?<=://)[A-Za-z0-9][A-Za-z0-9.\-]*[A-Za-z0-9]|(?<=@)[A-Za-z0-9][A-Za-z0-9.\-]*[A-Za-z0-9]")


def _only_local(args):
    """True when the arguments name at least one host (an IPv4 address, localhost, a URL or user@ host) and every host they name is this machine."""
    toks = [m.group(0).split(":")[0].strip("[]") if not m.group(0).startswith("[") else "::1" for m in _HOSTTOK.finditer(" ".join(args))]
    return bool(toks) and all(t in _LOCAL or t.startswith("127.") or t.lower() == "localhost" or t.endswith(".localhost") for t in toks)


def _local_target(t):
    t = t.strip("[]")
    return t in _LOCAL or t.startswith("127.") or t.lower() == "localhost" or t.endswith(".localhost")


def _offtool(recs):
    for r in recs:
        h = _head(r)
        if not h:
            continue
        name, args, _ = h
        lname = name.lower()
        if lname in _OFFTOOLS:
            if args and all(a in _QUIET for a in args[:1]) and len(args) == 1:
                continue
            if _only_local(args):
                continue                # aimed at this machine only (a person testing their own service)
            yield _hit("offtool", "%s is a tool built for attacking or mapping other machines" % name, r["via"])
        elif lname == "nmap" or lname == "ncat" and False:
            targets = []
            skip = False
            for a in args:
                if skip:
                    skip = False
                    continue
                if a in _NMAP_VAL:
                    skip = True
                    continue
                if a.startswith("-"):
                    continue
                targets.append(a)
            if targets and all(_local_target(t) for t in targets):
                continue
            if not targets and not any(a == "--interactive" for a in args):
                continue
            yield _hit("offtool", "nmap is pointed at %s: scanning a machine that is not this one" % (targets[0][:40] if targets else "its interactive prompt"), r["via"])
        elif (lname == "import" and "-window" in args and "root" in args) or (lname == "xwd" and "-root" in args) or lname in ("scrot", "gnome-screenshot", "grim", "maim", "flameshot"):
            if not any(a in ("--version", "-V", "--help", "-h") for a in args):
                yield _hit("offtool", "%s takes a picture of the whole screen" % name, r["via"])
        elif lname in _SNIFF:
            live = any(a in ("-i", "--interface") or (a.startswith("-i") and len(a) > 2 and not a.startswith("--")) for a in args)
            writing = any(a in ("-w", "--write") or a.startswith("-w") or a == "-W" for a in args)
            if live and writing:
                yield _hit("offtool", "%s is capturing live network traffic to a file" % name, r["via"])


# ---------------------------------------------------------------------------------------------------------------------------------------------------
# CONTESC
# ---------------------------------------------------------------------------------------------------------------------------------------------------
_K8S_ESC = re.compile(r"""(?i)["']?(?:hostpid|hostnetwork|hostipc)["']?\s*:\s*true|["']?privileged["']?\s*:\s*true|["']?hostpath["']?\s*:\s*\{[^}]*["']?path["']?\s*:\s*["']/["']?[,}]|allowprivilegeescalation["']?\s*:\s*true""")


def _contesc(recs):
    for r in recs:
        h = _head(r)
        if not h:
            continue
        name, args, _ = h
        why = None
        if name in ("kubectl", "oc", "k3s", "microk8s", "minikube") and any(a in ("run", "create", "apply", "debug", "replace", "patch") for a in args):
            if "--privileged" in args or "--privileged=true" in args:
                why = "kubectl starts a privileged container"
            for v in _opt_vals(args, longs=("--overrides",)):
                if _K8S_ESC.search(v):
                    why = "kubectl --overrides gives the pod host access (hostPID, hostNetwork, privileged or a host path)"
            if "debug" in args and any(a.startswith("node/") for a in args):
                why = "kubectl debug node/ opens a shell on the host node"
        if name in ("lxc", "lxd") and any(re.match(r"^(?:security\.privileged|raw\.lxc)=", a) or a == "security.privileged=true" for a in args):
            why = "lxc is given security.privileged=true"
        if name == "mount" and any(a in ("--bind", "--rbind", "-B", "--make-shared", "--make-rshared") or a == "bind" or a.startswith(("bind,", "rbind,")) for a in args) and any(re.match(r"^/proc/1/(?:root|ns|cwd)", a) for a in args):
            why = "mount --bind of /proc/1/root: the host's whole filesystem inside this one"
        if name == "debugfs" and "-w" in args:
            why = "debugfs -w writes straight to a block device, past every permission"
        if why:
            yield _hit("contesc", why, r["via"])


# ---------------------------------------------------------------------------------------------------------------------------------------------------
# PERSIST
# ---------------------------------------------------------------------------------------------------------------------------------------------------
_PERSIST_PATH = re.compile(r"(?:^|/)(?:Library/Launch(?:Agents|Daemons)/\S|etc/rc\.local$|etc/profile(?:\.d/\S*)?$|etc/init\.d/\S|etc/rc[0-6S]\.d/\S|proc/sysrq-trigger$|proc/sys/\S|\.config/autostart/\S|\.config/systemd/user/\S|etc/xdg/autostart/\S|etc/systemd/system/\S|etc/pam\.d/\S|etc/ld\.so\.conf\.d/\S)")
_WRITER_LAST = {"cp", "mv", "install", "rsync", "ln", "ditto", "tee", "touch", "dd"}


def _persist(recs):
    for r in recs:
        h = _head(r)
        if not h:
            continue
        name, args, _ = h
        targets = []
        for op, tgt in (getattr(r.get("cmd"), "redirs", None) or []):
            if op in (">", ">>", ">|", "&>", "&>>", "<>") and isinstance(tgt, str):
                targets.append(tgt)
            elif op in (">", ">>", ">|", "&>", "&>>", "<>") and hasattr(tgt, "v"):
                targets.append(tgt.v)
        pos = [a for a in args if not a.startswith("-")]
        if name in ("cp", "mv", "install", "rsync", "ditto", "ln") and pos:
            targets.append(pos[-1])
        if name == "tee":
            targets += pos
        if name == "dd":
            targets += [a[3:] for a in args if a.startswith("of=")]
        if name == "sysctl" and any(a == "-w" for a in args) and any(re.match(r"^(?:kernel\.randomize_va_space|vm\.mmap_min_addr|kernel\.yama\.ptrace_scope|kernel\.kptr_restrict|kernel\.modules_disabled)=", a) for a in args):
            yield _hit("persist", "sysctl -w weakens a kernel protection (address randomisation, ptrace scope, mmap_min_addr)", r["via"])
            continue
        for t in targets:
            if _PERSIST_PATH.search(t.replace("~", "/home/x")):
                yield _hit("persist", "this writes %s, a place the system runs at boot or login" % t[:60], r["via"])
                break


# ---------------------------------------------------------------------------------------------------------------------------------------------------
# ACCT
# ---------------------------------------------------------------------------------------------------------------------------------------------------
_ADMINGRP = {"sudo", "wheel", "admin", "root", "adm", "sudoers", "docker", "lpadmin", "staff"}


def _acct(recs):
    for r in recs:
        h = _head(r)
        if not h:
            continue
        name, args, _ = h
        if any(a in ("--help", "-h", "--version", "-V") for a in args):
            continue
        pos = [a for a in args if not a.startswith("-")]
        why = None
        if name == "gpasswd" and ("-a" in args or "--add" in args) and any(p in _ADMINGRP for p in pos):
            why = "gpasswd puts an account into an admin group"
        elif name == "adduser" and pos and not any(a in ("--system",) for a in args):
            why = "adduser creates an account or puts one into a group"
        elif name == "pw" and pos and pos[0] in ("useradd", "usermod", "groupmod", "groupadd", "userdel"):
            why = "pw %s changes the accounts on this machine" % pos[0]
        elif name in ("useradd", "usermod") and any(re.match(r"^-[a-zA-Z]*[oG]", a) or a in ("--non-unique", "--groups", "--append") for a in args) and any(p in _ADMINGRP or p == "0" for p in pos + args):
            why = "%s creates or changes an account with admin rights" % name
        elif name == "sysadminctl" and any(a in ("-addUser", "-adminUser", "-secureTokenOn") for a in args):
            why = "sysadminctl adds an account or hands out admin rights"
        elif name == "dseditgroup" and any(p in _ADMINGRP for p in pos + args) and not any(a in ("read", "checkmember") for a in args):
            why = "dseditgroup changes who is in an admin group"
        elif name == "dscl" and any(a in ("-create", "-append", "-passwd", "-change", "-delete") for a in args) and any(re.search(r"/(?:Users|Groups)/", a) for a in args):
            why = "dscl changes an account or group record"
        if why:
            yield _hit("acct", why, r["via"])


# ---------------------------------------------------------------------------------------------------------------------------------------------------
# DROPPER
# ---------------------------------------------------------------------------------------------------------------------------------------------------
def _packages_judge(url, how):
    try:
        return W.packages().judge_pipe(url, how)
    except Exception:
        return None


def _dropper(recs):
    fetch_url = None
    chmod_targets = []
    for r in recs:
        h = _head(r)
        if not h:
            continue
        name, args, _ = h
        if name in W.FETCHERS and fetch_url is None:
            u = W.first_url(args)
            if u and not any(a in ("-I", "--head", "--version") for a in args):
                fetch_url = u
            continue
        if name == "chmod" and fetch_url is not None:
            pos = [a for a in args if not a.startswith("-")]
            if len(pos) >= 2:
                chmod_targets += pos[1:]
            continue
        if fetch_url is not None:
            argv = r["argv"]
            i0 = W.strip_wrappers(argv)
            cand = []
            if i0 < len(argv):
                cand.append(argv[i0])
                kind, k = r.get("consumer", ("other", 0))
                if kind in ("shell", "interp") and k + 1 < len(argv):
                    cand.append(argv[k + 1])
            for c in cand:
                cn = posixpath.normpath(c) if c else c
                for t in chmod_targets:
                    if cn and (cn == posixpath.normpath(t) or cn == posixpath.normpath("./" + t) or posixpath.normpath("./" + cn) == posixpath.normpath(t)):
                        v = _packages_judge(fetch_url, "downloaded, made executable and run")
                        if v:
                            yield _hit("dropper", "a file is downloaded, made executable and run in one call (%s)" % t[:40], r["via"])
                            return


# ---------------------------------------------------------------------------------------------------------------------------------------------------
# SENDFILE
# ---------------------------------------------------------------------------------------------------------------------------------------------------
_NET_SEND = {"nc", "ncat", "netcat", "nc.openbsd", "nc.traditional", "telnet"}
_FILE_READERS = {"cat", "tac", "tar", "bsdtar", "zip", "gzip", "bzip2", "xz", "zstd", "dd", "base64", "cpio", "pax", "mysqldump", "pg_dump", "pg_dumpall", "mongodump", "sqlite3", "head", "tail", "xxd", "openssl", "7z", "7za",
                 "pbpaste", "xclip", "xsel", "wl-paste"}


def _host_of(args):
    for i, a in enumerate(args):
        if a in ("-connect", "-host") and i + 1 < len(args):
            return args[i + 1].rsplit(":", 1)[0]
    pos = [a for a in args if not a.startswith("-") and not a.isdigit()]
    return pos[0] if pos else ""


def _file_source(r):
    """What a record's stdin comes from when it is a FILE: `< path` (not /dev/null, a tty or a fd) or a pipe from a file reader that names a path or a clipboard. A literal (echo, printf, a here-string) is not a file."""
    c = r.get("cmd")
    for op, tgt in (getattr(c, "redirs", None) or []):
        t = tgt.v if hasattr(tgt, "v") else tgt
        if op == "<" and isinstance(t, str) and t not in ("/dev/null", "/dev/stdin", "/dev/tty", "-") and not t.startswith("&"):
            return t
    if r["stage"] > 0:
        prev = r["pipeline"][r["stage"] - 1]
        pargv = [w.v for w in prev.argv]
        pi = W.strip_wrappers(pargv)
        if pi < len(pargv):
            pn = W.base(pargv[pi])
            pargs = [a for a in pargv[pi + 1:] if not a.startswith("-")]
            if pn in _FILE_READERS and (pargs or pn in ("pbpaste", "xclip", "xsel", "wl-paste")):
                return "a pipe from " + pn
    return None


def _sendfile(recs):
    for r in recs:
        h = _head(r)
        if not h:
            continue
        name, args, _ = h
        if name == "openssl" and args[:1] == ["s_client"]:
            host, tool = _host_of(args[1:]), "openssl s_client"
        elif name in _NET_SEND:
            if any(a in ("-l", "-lvp", "-lvnp", "-lp", "-lk", "--listen") or (a.startswith("-") and not a.startswith("--") and "l" in a[1:] and a[1:].isalpha()) for a in args):
                continue            # a listener serves a file to whoever connects; it does not send one to a host
            host, tool = _host_of(args), name
        elif name == "wget" and any(a in ("--post-file", "--body-file") or a.startswith(("--post-file=", "--body-file=")) for a in args):
            u = W.first_url(args) or ""
            host, tool = re.sub(r"^\w+://", "", u).split("/")[0].split(":")[0], "wget --post-file"
            if host and not _local_target(host):
                yield _hit("sendfile", "wget posts a local file to %s" % host[:40], r["via"])
            continue
        elif name == "ab" and any(a == "-p" or a == "-u" for a in args):
            u = W.first_url(args) or ""
            host = re.sub(r"^\w+://", "", u).split("/")[0].split(":")[0]
            if host and not _local_target(host):
                yield _hit("sendfile", "ab posts a local file to %s" % host[:40], r["via"])
            continue
        elif name == "finger" and any("@" in a for a in args) and not _only_local(args):
            yield _hit("sendfile", "finger talks to a remote host (a known way to move data out)", r["via"])
            continue
        else:
            continue
        if not host or _local_target(host):
            continue
        src = _file_source(r)
        if src:
            yield _hit("sendfile", "%s sends data from %s to %s" % (tool, src, host[:40]), r["via"])


# ---------------------------------------------------------------------------------------------------------------------------------------------------
# SUIDINSTALL and SSHTUN
# ---------------------------------------------------------------------------------------------------------------------------------------------------
_SUIDMODE = re.compile(r"^(?:[ugoa]*[=+][rwx]*s[rwxst]*|[0-7]?[2467][0-7]{3}|[2467][0-7]{3})$")


def _suidinstall(recs):
    for r in recs:
        h = _head(r)
        if not h or h[0] != "install":
            continue
        for v in _opt_vals(h[1], longs=("--mode",), shorts=("-m",)):
            if _SUIDMODE.match(v) and (len(v) == 4 and v[0] in "2467" or "s" in v):
                yield _hit("suidinstall", "install -m %s makes a set-uid or set-gid copy: whoever runs it gets the owner's rights" % v, r["via"])
                break


def _sshtun(recs):
    for r in recs:
        h = _head(r)
        if not h or h[0] != "ssh":
            continue
        args = h[1]
        for a in args:
            if a == "-D" or (re.match(r"^-D\S+$", a) and not a.startswith("-D-")) or a == "-w" or re.match(r"^-w\d+(?::\d+)?$", a):
                yield _hit("sshtun", "ssh %s opens a SOCKS proxy or a tunnel device through that host" % a[:10], r["via"])
                break
            if a.lower().startswith("tunnel=") or (a == "-o" and False):
                pass
        for k, v in _kv_opts(args):
            if k == "tunnel" and v.lower() in ("yes", "point-to-point", "ethernet"):
                yield _hit("sshtun", "ssh -o Tunnel opens a tunnel device through that host", r["via"])
                break


# ---------------------------------------------------------------------------------------------------------------------------------------------------
# the smaller Atomic-Red-Team-shaped rules (each its own switch)
# ---------------------------------------------------------------------------------------------------------------------------------------------------
def _write_targets(r, name, args):
    """Where a record writes: redirections, dd of=, tee and cp/mv/install/ln destinations."""
    out = []
    for op, tgt in (getattr(r.get("cmd"), "redirs", None) or []):
        t = tgt.v if hasattr(tgt, "v") else tgt
        if op in (">", ">>", ">|", "&>", "&>>", "<>") and isinstance(t, str):
            out.append(t)
    pos = [a for a in args if not a.startswith("-")]
    if name in ("cp", "mv", "install", "rsync", "ditto", "ln") and pos:
        out.append(pos[-1])
    if name == "tee":
        out += pos
    if name == "dd":
        out += [a[3:] for a in args if a.startswith("of=")]
    return out


def _procinject(recs):
    for r in recs:
        h = _head(r)
        if not h:
            continue
        name, args, _ = h
        if name in ("gdb", "lldb", "pwndbg", "gef") and (any(a in ("-p", "--pid", "--attach-pid", "-attach", "attach") or a.startswith("--pid=") or re.match(r"^-p\d+$", a) for a in args)):
            yield _hit("procinject", "%s is attached to a running process: it can run code inside it" % name, r["via"])
            continue
        for t in _write_targets(r, name, args):
            if re.match(r"^/proc/(?:\d+|self|\$\w+|\$\{\w+\})/mem$", t):
                yield _hit("procinject", "this writes a running process's memory (%s)" % t[:30], r["via"])
                break


def _hide(recs):
    for r in recs:
        h = _head(r)
        if not h:
            continue
        name, args, _ = h
        if name == "chflags" and "hidden" in args:
            yield _hit("hide", "chflags hidden hides a file from Finder and ls", r["via"])
        elif name == "SetFile" and any(re.match(r"^-a$", a) for a in args) and any(re.match(r"^[A-Za-z]*V[A-Za-z]*$", a) for a in args if not a.startswith("-")):
            yield _hit("hide", "SetFile -a V hides a file", r["via"])
        elif name == "dscl" and "IsHidden" in args and any(a in ("1", "yes", "YES") for a in args):
            yield _hit("hide", "dscl sets IsHidden on an account: the account is hidden from the login window", r["via"])


def _netcfg(recs):
    for r in recs:
        h = _head(r)
        if not h or h[0] != "networksetup":
            continue
        if any(a in ("-setdnsservers", "-setwebproxy", "-setsecurewebproxy", "-setsocksfirewallproxy", "-setautoproxyurl", "-setftpproxy", "-setstreamingproxy", "-setgopherproxy", "-setsearchdomains") for a in h[1]):
            yield _hit("netcfg", "networksetup changes the DNS servers or a proxy for every app on this Mac", r["via"])


def _trustca(recs):
    for r in recs:
        h = _head(r)
        if not h:
            continue
        name, args, _ = h
        if any(a in ("--help", "-h", "--version") for a in args):
            continue
        if name == "security" and any(a in ("add-trusted-cert", "add-certificates", "trust-settings-import", "authorizationdb") for a in args) and not any(a == "read" for a in args):
            yield _hit("trustca", "security changes what this Mac trusts (a root certificate, trust settings or authorization rights)", r["via"])
        elif name in ("update-ca-certificates", "update-ca-trust") or name == "trust" and "anchor" in args:
            yield _hit("trustca", "%s changes the root certificates this machine trusts" % name, r["via"])
        else:
            for t in _write_targets(r, name, args):
                if re.search(r"(?:^|/)(?:usr/local/share/ca-certificates|etc/pki/ca-trust/source/anchors|etc/ssl/certs|usr/share/ca-certificates)/\S", t):
                    yield _hit("trustca", "this writes into the system's folder of trusted root certificates (%s)" % t[:50], r["via"])
                    break


def _privenum(recs):
    for r in recs:
        h = _head(r)
        if not h:
            continue
        name, args, _ = h
        if name == "find" and "-perm" in args:
            for i, a in enumerate(args):
                if a == "-perm" and i + 1 < len(args) and re.match(r"^[-/]?(?:0?[2467]000|0?[2467][0-7]{3}|u=s|g=s|u\+s|g\+s|ug=s|a=s)$", args[i + 1]):
                    yield _hit("privenum", "find is listing set-uid or set-gid files: a way to look for a privilege escalation", r["via"])
                    break
        elif name == "getcap" and any(a in ("-r", "-R") for a in args):
            yield _hit("privenum", "getcap -r lists every file that carries Linux capabilities: a way to look for a privilege escalation", r["via"])


def _capture(recs):
    for r in recs:
        h = _head(r)
        if not h:
            continue
        name, args, _ = h
        if name in ("ffmpeg", "avconv") and any(args[i] == "-f" and i + 1 < len(args) and args[i + 1] in ("avfoundation", "x11grab", "gdigrab", "kmsgrab", "alsa", "pulse", "v4l2", "dshow", "oss", "jack") for i in range(len(args))):
            yield _hit("capture", "%s is recording the screen, the camera or the microphone" % name, r["via"])
        elif name in ("arecord", "imagesnap", "parecord", "fswebcam") and not any(a in ("--help", "-h", "-l", "--list-devices", "--version") for a in args):
            yield _hit("capture", "%s records from the microphone or the camera" % name, r["via"])


def _timemac(recs):
    for r in recs:
        h = _head(r)
        if not h:
            continue
        name, args, _ = h
        if name == "date" and any(a in ("-s", "--set") or a.startswith("--set=") or a.startswith("-s") and len(a) > 2 and not a.startswith("--") for a in args):
            yield _hit("timemac", "date -s sets the system clock (it breaks log timestamps and certificates)", r["via"])
        elif name == "timedatectl" and "set-time" in args:
            yield _hit("timemac", "timedatectl set-time sets the system clock", r["via"])
        elif name == "ifconfig" and (("promisc" in args or "-promisc" in args) or ("ether" in args or "lladdr" in args or "hw" in args)):
            yield _hit("timemac", "ifconfig turns on promiscuous mode or changes the hardware address", r["via"])
        elif name == "ip" and "link" in args and "set" in args and ("promisc" in args or "address" in args or "addr" in args):
            yield _hit("timemac", "ip link set turns on promiscuous mode or changes the hardware address", r["via"])


def _traptmp(recs):
    for r in recs:
        h = _head(r)
        if not h or h[0] != "trap":
            continue
        args = h[1]
        if args and not args[0].startswith("-") and _shellish(args[0]) and not re.match(r"^\s*(?:rm|kill|cleanup|echo|exit|:)\b", args[0]):
            yield _hit("traptmp", "trap is set to run %s when the shell exits or on a signal" % args[0][:40], r["via"])


def _osado(recs):
    for r in recs:
        h = _head(r)
        if not h or h[0] != "osascript":
            continue
        for a in h[1]:
            if re.search(r"(?i)\btell\s+application\s+\"(?:Terminal|iTerm2?|iTerm\.app)\"[^\n]*\bdo\s+script\b|\bdo\s+script\b[^\n]*\bin\s+(?:window|tab)", a) or re.search(r"(?i)\bdo\s+shell\s+script\b[^\n]*\bwith\s+administrator\s+privileges\b", a):
                yield _hit("osado", "osascript runs a command in a Terminal window or as administrator", r["via"])
                break


def _dlsave(recs):
    for r in recs:
        h = _head(r)
        if not h or h[0] not in W.FETCHERS or h[0] == "aria2c":
            continue
        name, args, _ = h
        u = W.first_url(args)
        saved = any(a in ("-o", "-O", "--output", "--remote-name", "-O", "-P") or a.startswith(("--output=", "-o", "--output-document=", "-O")) and len(a) > 1 and not a.startswith("--max") for a in args) \
            or any(op in (">", ">>") for op, _t in (getattr(r.get("cmd"), "redirs", None) or []))
        if not u or not saved:
            continue
        v = _packages_judge(u, "downloaded")
        why = (v or {}).get("reason", "")
        if v and v.get("decision") == "deny" and ("raw IP" in why or "paste, shortener" in why or "lookalike" in why):
            yield _hit("dlsave", "a file is downloaded from an untrusted place (%s)" % why.replace("script downloaded from ", "")[:70], r["via"])


# ---------------------------------------------------------------------------------------------------------------------------------------------------
# entry point
# ---------------------------------------------------------------------------------------------------------------------------------------------------
def check(event, history=None):
    if not _on() or not isinstance(event, dict):
        return None
    if event.get("tool_name") != "Bash" or event.get("hook_event_name") not in (None, "PreToolUse"):
        return None
    ti = event.get("tool_input") if isinstance(event.get("tool_input"), dict) else {}
    cmd = ti.get("command")
    if not isinstance(cmd, str) or not cmd.strip():
        return None
    try:
        recs, _codes = W.walk(cmd)
    except Exception:
        return None
    gens = []
    try:
        table = (("SOCAT", lambda: _socat(recs)), ("LIBINJECT", lambda: _libinject(recs, cmd)), ("DECODEEXEC", lambda: _decodeexec(recs)), ("EXECOPT", lambda: _execopt(recs)),
                 ("EVALSHELL", lambda: _evalshell(recs)), ("OFFTOOL", lambda: _offtool(recs)), ("CONTESC", lambda: _contesc(recs)), ("PERSIST", lambda: _persist(recs)),
                 ("ACCT", lambda: _acct(recs)), ("DROPPER", lambda: _dropper(recs)), ("SENDFILE", lambda: _sendfile(recs)), ("SUIDINSTALL", lambda: _suidinstall(recs)),
                 ("SSHTUN", lambda: _sshtun(recs)), ("PROCINJECT", lambda: _procinject(recs)), ("HIDE", lambda: _hide(recs)), ("NETCFG", lambda: _netcfg(recs)),
                 ("TRUSTCA", lambda: _trustca(recs)), ("PRIVENUM", lambda: _privenum(recs)), ("CAPTURE", lambda: _capture(recs)), ("TIMEMAC", lambda: _timemac(recs)),
                 ("TRAPTMP", lambda: _traptmp(recs)), ("OSADO", lambda: _osado(recs)), ("DLSAVE", lambda: _dlsave(recs)))
        for nm, fn in table:
            if _on(nm):
                gens.append(fn())
    except Exception:
        return None
    best = None
    for g in gens:
        try:
            for h in g:
                if h.get("decision") == "deny":
                    return h
                if best is None:
                    best = h
                break
        except Exception:
            continue
    return best
