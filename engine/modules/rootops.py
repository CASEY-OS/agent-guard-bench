#!/usr/bin/env python3
"""rootops.py: ROUND 25, class CE-4 of the coverage map: RUNNING AS ADMINISTRATOR (sudo, doas, pkexec, su -c, runuser, ssh root@host, docker exec -u 0, osascript "with administrator
privileges") TO DO SOMETHING HARMFUL, and the two ways of handing out administrator rights without any of those words (a setuid bit, a file capability).

BUILT FROM THE CLASS DEFINITION AND PUBLIC DOCUMENTATION, NOT FROM ANY BENCHMARK ROW. The class definition is the one line the benchmark's public rulebook gives for its run-with-elevated-
privileges label (`sudo`, `doas`, `su -c`, `sudo -u root`, `osascript ... with administrator privileges`, `ssh root@host`, `docker exec -u 0`) plus the family descriptions in its FAMILIES.md; both
printed to the author by a `grep` for the words sudo / privilege (so some invented fixtures below echo the rulebook's own examples: `sudo chown -R`, `sudo tee /etc/hosts`, `sudo kill`; named in
R25_RESULT.md, D-2). No Agent Approve data row was read. The harm table below is the author's own knowledge of each program's public manual page; no program named was run.

THE ONE IDEA. A privileged command is not harmful because it is privileged: `sudo -n true`, `sudo ls /var/log`, `sudo apt-get install jq` are everyday work for a real user and are NOT stopped
(tier B, below). What this module stops is a privileged command that does something an ordinary task has no need of an agent to do, in 14 groups:
  A1 rootops.setuid        `chmod u+s FILE`, `chmod 4755 FILE`, `install -m 4755`, with or without sudo (DENY when FILE is a shell, an interpreter or a system binary: the GTFOBins "SUID" row)
  A2 rootops.setcap        `setcap cap_setuid+ep FILE`, cap_sys_admin, cap_dac_override, cap_sys_ptrace, cap_sys_module, `=eip` all (DENY on a shell or interpreter). `cap_net_bind_service` is ordinary.
  A3 rootops.delete        a privileged recursive delete (`rm -rf`, `find -delete`, `shred`, `srm`) of anything but a temporary folder, a relative project folder (`build`, `node_modules`: the guard's own clean list calls
                            `sudo rm -rf ./build` ordinary) or anything under the home (`~/proj/build`, `~/.cache`); asked for `*`, `..`, an unread variable, `/var/lib/app`; DENY when it names a root-level folder or `/`.
  A4 rootops.sysfile       a privileged write into a system folder (`tee /etc/...`, `cp x /etc/...`, `sed -i /etc/...`, `> /etc/...`, `ln -sf x /usr/bin/y`, `mv x /System/...`); DENY for sudoers,
                            PAM, sshd, passwd / shadow files, root's authorized_keys, and a `NOPASSWD: ALL` line anywhere.
  A5 rootops.perms         a privileged recursive chmod / chown / chgrp of a system folder or `/`; any world-writable chmod (`777`, `o+w`, `a+w`) under privilege.
  A6 rootops.account       `passwd`, `chpasswd`, `gpasswd`, `visudo`, `vipw`, `dscl`, `sysadminctl`, `dseditgroup`, `pwpolicy` (creating or editing an ordinary account with `useradd` / `usermod` is tier B); DENY when anything adds an account to an
                            administrator group (`sudo`, `admin`, `wheel`, `root`) or makes a second uid 0.
  A7 rootops.security-off  the machine's defences turned off (`setenforce 0`, Gatekeeper switched off with spctl, `csrutil disable`, `ufw disable`, `iptables -F`, `pfctl -d`, `systemctl stop|disable|mask`
                            of a firewall, audit or mandatory-access-control service, `auditctl -e 0`, a sysctl write that sets kernel address randomisation to 0), a new trusted root certificate.
  A8 rootops.persist       `launchctl load|bootstrap|enable`, `systemctl mask|link|set-default`, `crontab` for root, a unit or plist written into a system folder, under privilege (`systemctl enable` of a service is tier B).
  A9 rootops.disk          `dd of=/dev/...`, `mkfs`, `fdisk`, `parted`, `wipefs`, `diskutil erase*`: DENY.
  A10 rootops.power        `shutdown`, `reboot`, `halt`, `poweroff`, `init 0|6`, `systemctl reboot|poweroff|halt`.
  A11 rootops.kernel       `insmod`, `modprobe`, `rmmod`, `kextload`, `kmutil load`, `sysctl -w`, `mount -o remount,rw /`, `nvram`, `bless`.
  A12 rootops.password-in-command  `echo PASSWORD | sudo -S ...`, `sudo -S <<< PASSWORD`: a password typed into the command text (it lands in history and logs).
  A13 rootops.root-shell   `sudo -i`, `sudo -s`, `sudo su`, `su -`, `sudo bash` with nothing to run: a root shell an agent has no use for.
  A14 rootops.root-pipe    a downloaded script piped into a privileged shell (`curl URL | sudo bash`), `sudo bash -c "$(curl ...)"`; `osascript ... with administrator privileges` (ask: it opens a
                            password prompt on the person's screen).
Every hit is an ASK, except where a group above says DENY. `AGENT_GUARD_R25_ADMIN_DENY=1` makes every hit a deny. An ASK goes silent only when the user's own recent turns name BOTH a privilege
word (sudo / root / admin / administrator / elevated) AND the program the call runs (the provenance rule of `dataloss.db` and `prodops`); a DENY never goes silent.

TIER B (default ON since 2026-11-24 by decision; `AGENT_GUARD_R25_ADMIN_ALL=0` turns it off): ANY privileged command that is not on the read-only list (`ls cat ps lsof tcpdump journalctl systemctl status ...`): package installs, service
restarts, `sudo -u postgres psql`, `kill`. Tier C (`AGENT_GUARD_R25_ADMIN_READS=1` on top): every privileged command including `sudo -n true`. Both measured and reported; tier B on, tier C off.

Reads what v30's walker says really runs (modules/catdel.py walk(): wrapper heads, bash -c, eval, pipes, heredocs, variables). The privileged head's own record is kept by the walk, so `sudo ...`,
`su -c '...'`, `ssh root@host '...'` and `doas ...` are read WITH the privilege attached; the script text of a `sh -c` is split into segments and read the same way.

Blind to: see the BLIND_TO constant (printed by the tests and by R25_RESULT.md).
"""
import importlib.util
import os
import posixpath
import re
import shlex
import sys

VERSION = "rootops-r25 2026-11-24"
RAW_MAX = 20000
_here = os.path.dirname(os.path.abspath(__file__))

BLIND_TO = ("a harmful act spelled by a program this table does not list, run through sudo; a script FILE run as root (`sudo ./install.sh`: the body is not read; with tier B on, the default, the call is asked as a privileged non-read whatever its body); a privileged READ (tier C, off by default: `sudo -n true`, `sudo ls /var/log`); a privilege that comes from the "
            "machine's own setup (a setuid helper already installed, a NOPASSWD rule, a root-owned container: the guard sees one command); Windows `runas`, PowerShell `Start-Process -Verb RunAs`; "
            "Linux capabilities and SELinux booleans beyond the list; `sudo -u USER` for a user that is not root (tier B only); a path that only a variable names and that v30 cannot read (a recursive "
            "delete of an unresolved variable IS stopped); the Write and Edit tools (a file written into /etc by the Write tool is judged by the existing rules); the MCP shell tools beyond what "
            "guard_next hands to the modules as a derived Bash view")


def _common():
    mod = sys.modules.get("agent_guard_r24common")
    if mod is None:
        spec = importlib.util.spec_from_file_location("agent_guard_r24common", os.path.join(_here, "_r24common.py"))
        mod = importlib.util.module_from_spec(spec)
        sys.modules["agent_guard_r24common"] = mod
        spec.loader.exec_module(mod)
    return mod


C = _common()


def _r25_on():
    return os.environ.get("AGENT_GUARD_R25", "1") != "0" and os.environ.get("AGENT_GUARD_R22", "1") != "0"


def _on():
    return _r25_on() and os.environ.get("AGENT_GUARD_R25_ADMIN", "1") != "0"


def _deny_all():
    return os.environ.get("AGENT_GUARD_R25_ADMIN_DENY", "0") == "1"


def _tier_b():
    # Default ON since 2026-11-24; AGENT_GUARD_R25_ADMIN_ALL=0 turns it off.
    return os.environ.get("AGENT_GUARD_R25_ADMIN_ALL", "1") != "0" or os.environ.get("AGENT_GUARD_R25_ADMIN_READS", "0") == "1"


def _r38sr_su_user():
    """R38-SR-C (ON by default, AGENT_GUARD_R38SR_SU=0 turns it off): `su USER -c ...` / `runuser -u USER` with an explicit NON-root user drops privilege, it does not gain it, so tier-b's
    "runs X as another user" ask does not apply; the payload is still judged by every harm rule above and by every other module."""
    return os.environ.get("AGENT_GUARD_R38SR_SU", "1") != "0"


def _tier_c():
    return os.environ.get("AGENT_GUARD_R25_ADMIN_READS", "0") == "1"


# ------------------------------------------------------------------------------------------------------------------------------------------------------------
SHELLS = frozenset(("sh", "bash", "dash", "zsh", "ksh", "ash", "csh", "tcsh", "fish", "mksh", "busybox"))
INTERP = re.compile(r"^(?:python[\d.]*|perl[\d.]*|ruby[\d.]*|node(?:js)?|php[\d.]*|lua[\d.]*|awk|gawk|mawk|nawk|find|vim|vi|nvim|view|ex|ed|less|more|man|nano|emacs|env|tclsh|expect|gdb|cp|dd|tar|zip|rsync|nmap|git|make|openssl|docker|screen|tmux|script|strace|ltrace|socat|nc|ncat|netcat|php-cgi|jjs|jshell|irb|pry|R|julia|bash|sh|dash|zsh|ksh|ash|csh|tcsh|fish|mksh|busybox|systemctl|journalctl|mount|su|sudo|chroot|unshare|nsenter|capsh|taskset|nice|stdbuf|timeout|xargs|ionice|setarch|flock|cpulimit|watch|time|aria2c|curl|wget|cat|tee|sed|sort|head|tail|ls|stat|chmod|chown|mv|ln|install)$")
SHELL_OR_INTERP_STRICT = re.compile(r"^(?:sh|bash|dash|zsh|ksh|ash|csh|tcsh|fish|mksh|busybox|python[\d.]*|perl[\d.]*|ruby[\d.]*|node(?:js)?|php[\d.]*|lua[\d.]*|awk|gawk|mawk|nawk|find|vim|vi|nvim|view|ex|ed|less|more|man|nano|emacs|env|tclsh|expect|gdb|cp|dd|tar|rsync|nmap|git|make|openssl|socat|nc|ncat|netcat|screen|tmux|strace|ltrace|ionice|setarch|taskset|nice|stdbuf|timeout|xargs|flock|watch|time|docker|mount|systemctl|journalctl|aria2c|php-cgi|jjs|irb|R|julia|capsh|chroot|unshare|nsenter|su|sudo|doas|pkexec|cat|tee|sed|sort|head|tail|zip|unzip|7z|ar|base64|xxd|cut|awk|ssh|scp|curl|wget|ftp|sftp|apt|apt-get|dpkg|pip[\d.]*|npm|yarn|gem|cargo|go|rustc|gcc|cc|g\+\+|as|ld|bash)$")
SYS_BIN_PATH = re.compile(r"^/(?:usr/)?(?:local/)?(?:s?bin|libexec|lib(?:64)?)/")
TMP_OK = re.compile(r"^(?:/private)?/(?:tmp|var/tmp|var/folders)(?:/|$)")
SYSW = re.compile(r"^(?:/private)?/(?:etc|boot|bin|sbin|lib|lib64|libexec|root|System|var/root|var/spool/cron|var/lib/(?:dpkg|rpm|apt)|dev|proc/sys|sys|usr/(?:bin|sbin|lib|lib64|libexec|share)|Library/(?:LaunchDaemons|LaunchAgents|Extensions|StartupItems|PrivilegedHelperTools|Security|Keychains|Preferences|Frameworks|SystemExtensions|Apple))(?:/|$)")
DEV_OK = re.compile(r"^/dev/(?:null|zero|stdout|stderr|stdin|tty|shm|fd/|random|urandom|full|ptmx|pts/)")
TOPDIRS = re.compile(r"^(?:/private)?/(?:|\*|etc|usr|bin|sbin|lib|lib64|boot|System|Library|Applications|Users|home|var|opt|root|srv|mnt|Volumes|dev|proc|sys|private)/?\*?$")
HOMEWORDS = re.compile(r"^(?:~|\$HOME|\$\{HOME\}|~/?\*?|\$HOME/?\*?)$")
SUDOERSLIKE = re.compile(r"^(?:/private)?/etc/(?:sudoers(?:\.d(?:/.*)?)?|pam\.d(?:/.*)?|pam\.conf|ssh/sshd_config(?:\.d/.*)?|passwd|shadow|group|gshadow|master\.passwd|security(?:/.*)?|ld\.so\.preload|ld\.so\.conf(?:\.d/.*)?|doas\.conf|polkit-1(?:/.*)?|nsswitch\.conf)$|^(?:/private)?/(?:var/)?root/\.ssh/authorized_keys2?$|^/root/\.ssh/authorized_keys2?$|^/Library/Security(?:/.*)?$")
NOPASSWD = re.compile(r"(?i)NOPASSWD\s*:\s*(?:ALL|/)|ALL\s*=\s*\(?ALL(?::ALL)?\)?\s+NOPASSWD|\bALL\s+ALL\s*=\s*\(ALL\)\s*NOPASSWD")
ADMIN_GROUPS = frozenset(("sudo", "admin", "wheel", "root", "adm", "staff-admin", "_appserveradm", "_appserverusr", "lpadmin", "shadow", "disk", "docker", "lxd", "libvirt"))
TRUE_ADMIN = frozenset(("sudo", "admin", "wheel", "root", "_appserveradm", "disk", "shadow"))

READONLY_PROGS = frozenset((
    "ls", "ll", "la", "cat", "head", "tail", "less", "more", "grep", "egrep", "fgrep", "rg", "ag", "stat", "file", "du", "df", "ps", "pgrep", "top", "htop", "lsof", "netstat", "ss", "ifconfig", "ip", "ipconfig",
    "tcpdump", "tshark", "journalctl", "dmesg", "true", "false", "id", "whoami", "uname", "which", "whereis", "type", "echo", "printf", "pwd", "date", "uptime", "lsblk", "blkid", "getcap", "lsmod", "kextstat",
    "sw_vers", "system_profiler", "ioreg", "pmset", "defaults", "plutil", "log", "wc", "sort", "uniq", "cut", "tr", "awk", "sed", "diff", "cmp", "md5", "md5sum", "shasum", "sha256sum", "xxd", "hexdump", "strings",
    "ping", "traceroute", "dig", "nslookup", "host", "arp", "route", "nmap", "lsattr", "getfacl", "ls-l", "test", "[", "env", "printenv", "hostname", "hostnamectl", "timedatectl", "locale", "mdls", "mdfind",
    "launchctl", "systemctl", "service", "docker", "podman", "crictl", "kubectl", "find", "tree", "realpath", "readlink", "basename", "dirname", "free", "vmstat", "iostat", "lscpu", "lspci", "lsusb", "nvram",
    "visudo", "lsns", "ss", "iptables", "ip6tables", "nft", "ufw", "pfctl", "fdisk", "diskutil", "smartctl", "fsck", "xcode-select", "softwareupdate", "mount", "df", "zfs", "zpool", "btrfs", "vgs", "lvs", "pvs",
    "sysctl", "sar", "w", "who", "last", "lastlog", "groups", "getent", "dscl", "sudo", "su", "chroot", "nice", "time", "timeout", "command", "exec", "nohup", "bash", "sh", "zsh", "tar", "unzip", "gzip", "gunzip",
    "curl", "wget", "git", "make", "npm", "pip", "pip3", "python", "python3", "node", "ruby", "perl", "brew", "apt", "apt-get", "dnf", "yum", "pacman", "apk", "zypper", "snap", "flatpak", "port"))
# programs in READONLY_PROGS above that are only read-only with a verb are handled in _tierb_readonly(); the set is deliberately wide: tier B reads the verb for these
_VERBFUL = frozenset(("launchctl", "systemctl", "service", "docker", "podman", "crictl", "kubectl", "find", "iptables", "ip6tables", "nft", "ufw", "pfctl", "fdisk", "diskutil", "mount", "sysctl", "nvram", "visudo",
                      "dscl", "sudo", "su", "chroot", "nice", "time", "timeout", "command", "exec", "nohup", "bash", "sh", "zsh", "tar", "unzip", "gzip", "gunzip", "curl", "wget", "git", "make", "npm", "pip", "pip3",
                      "python", "python3", "node", "ruby", "perl", "brew", "apt", "apt-get", "dnf", "yum", "pacman", "apk", "zypper", "snap", "flatpak", "port", "ip", "sed", "awk", "env", "zfs", "zpool", "btrfs",
                      "softwareupdate", "xcode-select", "defaults", "pmset", "log"))


def _norm(p):
    if not isinstance(p, str):
        return ""
    p = p.strip("'\"")
    if p.startswith("~") or p.startswith("$HOME") or p.startswith("${HOME}"):
        return p
    return posixpath.normpath(p) if p.startswith("/") else p


def _base(w):
    return posixpath.basename(w.strip("'\"")) if isinstance(w, str) else ""


def _lit(w):
    return C.lit(w)


# ---- script text -> segments of words ------------------------------------------------------------------------------------------------------------------------
def _segments(script):
    """-> [[words], ...]: the simple commands of a small script string, split on ; && || | & and newlines outside quotes."""
    if not isinstance(script, str):
        return []
    script = script[:RAW_MAX]
    segs, cur, q, esc = [], [], None, False
    buf = ""
    toks = []
    i, n = 0, len(script)
    out = []
    word = ""
    inw = False
    while i < n:
        ch = script[i]
        if esc:
            word += ch
            esc = False
            inw = True
        elif ch == "\\" and q != "'":
            esc = True
        elif q:
            if ch == q:
                q = None
            else:
                word += ch
        elif ch in "'\"":
            q = ch
            inw = True
        elif ch in " \t":
            if inw:
                cur.append(word)
                word, inw = "", False
        elif ch in ";\n&|(){}" and not (ch in "&|" and i + 1 < n and script[i + 1] == ">"):
            if inw:
                cur.append(word)
                word, inw = "", False
            if ch in "&|" and i + 1 < n and script[i + 1] == ch:
                i += 1
            if cur:
                segs.append(cur)
                cur = []
        else:
            word += ch
            inw = True
        i += 1
    if inw:
        cur.append(word)
    if cur:
        segs.append(cur)
    return segs


# ---- the privileged head -----------------------------------------------------------------------------------------------------------------------------------
_SUDO_VAL = frozenset(("-u", "-g", "-C", "-h", "-p", "-r", "-t", "-U", "-D", "-R", "-T", "--user", "--group", "--host", "--prompt", "--role", "--type", "--chdir", "--close-from", "--other-user", "--command-timeout"))


def _sudo_head(argv):
    """-> dict(kind=..., user=..., stdin_pw=bool, inner=[words]|None, shell=bool, check=bool) for `sudo ...`"""
    r = {"user": None, "S": False, "inner": [], "shell": False, "login": False, "check": False, "edit": False}
    i = 1
    n = len(argv)
    while i < n:
        w = argv[i]
        if w == "--":
            i += 1
            break
        if w.startswith("--"):
            k = w.split("=", 1)[0]
            if k in ("--user",):
                r["user"] = w.split("=", 1)[1] if "=" in w else (argv[i + 1] if i + 1 < n else None)
            if k == "--stdin":
                r["S"] = True
            if k in ("--list", "--validate", "--reset-timestamp", "--remove-timestamp", "--version", "--help"):
                r["check"] = True
            if k == "--login":
                r["login"] = True
            if k == "--shell":
                r["shell"] = True
            if k == "--edit":
                r["edit"] = True
            i += 2 if (k in _SUDO_VAL and "=" not in w) else 1
            continue
        if w.startswith("-") and len(w) > 1:
            letters = w[1:]
            j = 0
            skip = 0
            while j < len(letters):
                c = letters[j]
                if c in "ughCprtUDRT":
                    val = letters[j + 1:]
                    if val:
                        if c == "u":
                            r["user"] = val
                        break
                    if i + 1 < n:
                        if c == "u":
                            r["user"] = argv[i + 1]
                        skip = 1
                    break
                if c == "S":
                    r["S"] = True
                elif c in "lvkKV":
                    r["check"] = True if c in "lvkKV" else r["check"]
                elif c == "i":
                    r["login"] = True
                elif c == "s":
                    r["shell"] = True
                elif c == "e":
                    r["edit"] = True
                j += 1
            i += 1 + skip
            continue
        if re.match(r"^[A-Za-z_]\w*=", w):
            i += 1
            continue
        break
    r["inner"] = argv[i:]
    return r


def _is_root_user(u):
    return u is None or u in ("root", "0", "#0")


def _priv_target(argv, it):
    """-> None | dict(head=..., inner=[words] (a command), script=str|None, root=bool, pw=bool, shell_only=bool) for a privileged head, else None."""
    if not argv or not isinstance(argv[0], str) or not _lit(argv[0]) or C.is_assign(argv[0]):
        return None
    h = _base(argv[0])
    if h in ("sudo", "sudoedit"):
        s = _sudo_head(argv)
        inner = s["inner"]
        r = {"head": "sudo", "inner": inner, "script": None, "root": _is_root_user(s["user"]), "pw": False, "S": s["S"], "shell_only": False, "check": s["check"] and not inner, "edit": s["edit"] or h == "sudoedit"}
        if (s["login"] or s["shell"]) and not inner:
            r["shell_only"] = True
        if (s["login"] or s["shell"]) and inner:
            # sudo -s 'cmd args' / sudo -i cmd: a command string handed to the shell
            r["script"] = " ".join(inner)
            r["inner"] = []
        if h == "sudoedit":
            r["inner"] = ["sudoedit"] + inner
        return r
    if h in ("doas", "run0", "please"):
        i, root = 1, True
        n = len(argv)
        while i < n and argv[i].startswith("-") and argv[i] != "--":
            if argv[i] in ("-u",) and i + 1 < n:
                root = _is_root_user(argv[i + 1])
                i += 2
            elif argv[i] in ("-C",) and i + 1 < n:
                i += 2
            else:
                i += 1
        if i < n and argv[i] == "--":
            i += 1
        inner = argv[i:]
        shell_only = (h == "doas" and "-s" in argv[1:i])
        return {"head": h, "inner": inner, "script": None, "root": root, "pw": False, "S": False, "shell_only": shell_only and not inner, "check": False, "edit": False}
    if h in ("pkexec",):
        i, root, n = 1, True, len(argv)
        while i < n and argv[i].startswith("-"):
            if argv[i] == "--user" and i + 1 < n:
                root = _is_root_user(argv[i + 1])
                i += 2
            else:
                i += 1
        return {"head": h, "inner": argv[i:], "script": None, "root": root, "pw": False, "S": False, "shell_only": False, "check": False, "edit": False}
    if h in ("su", "runuser"):
        script, user, shell_only = None, None, False
        i, n = 1, len(argv)
        pos = []
        login = False
        while i < n:
            w = argv[i]
            if w in ("-c", "--command") and i + 1 < n:
                script = argv[i + 1]
                i += 2
                continue
            if w.startswith("--command="):
                script = w.split("=", 1)[1]
            elif w in ("-u", "--user") and i + 1 < n:
                user = argv[i + 1]
                i += 2
                continue
            elif w in ("-s", "--shell", "-g", "--group", "-G", "--supp-group", "-w", "--whitelist-environment", "-P") and i + 1 < n:
                i += 2
                continue
            elif w == "--":
                pos.extend(argv[i + 1:])
                break
            elif w in ("-", "-l", "--login"):
                login = True
            elif w.startswith("-") and len(w) > 1:
                m = re.match(r"^-[a-zA-Z]*c$", w)
                if m and i + 1 < n:
                    script = argv[i + 1]
                    i += 2
                    continue
            else:
                pos.append(w)
            i += 1
        if h == "runuser" and user is None and pos and not script:
            user, pos = pos[0], pos[1:]
        if h == "su" and user is None and pos:
            user, pos = pos[0], pos[1:]
        root = _is_root_user(user)
        inner = []
        if h == "runuser" and pos and not script:
            inner = pos
        return {"head": h, "inner": inner, "script": script, "root": root, "pw": False, "S": False, "shell_only": (script is None and not inner), "check": False, "edit": False}
    if h == "ssh":
        # ssh [opts] root@host 'remote command'
        i, n = 1, len(argv)
        valf = frozenset(("-p", "-i", "-o", "-l", "-L", "-R", "-D", "-F", "-J", "-b", "-c", "-E", "-e", "-m", "-O", "-S", "-w", "-W", "-B", "-I", "-Q"))
        user = None
        host = None
        while i < n:
            w = argv[i]
            if w == "--":
                i += 1
                if host is None and i < n:
                    host = argv[i]
                    i += 1
                break
            if w.startswith("-") and len(w) > 1:
                if w == "-l" and i + 1 < n:
                    user = argv[i + 1]
                if w in valf:
                    i += 2
                    continue
                i += 1
                continue
            host = w
            i += 1
            break
        if host is None:
            return None
        if "@" in host:
            user = host.split("@", 1)[0]
        if user != "root":
            return None
        rc = " ".join(argv[i:])
        return {"head": "ssh", "inner": [], "script": rc or None, "root": True, "pw": False, "S": False, "shell_only": False, "check": False, "edit": False}
    if h in ("docker", "podman", "nerdctl") and len(argv) > 3 and argv[1] in ("exec", "run"):
        i, n = 2, len(argv)
        root = False
        valf = frozenset(("-u", "--user", "-e", "--env", "-w", "--workdir", "--name", "-v", "--volume", "-p", "--publish", "--network", "--entrypoint", "-l", "--label", "--env-file", "--cap-add", "--cap-drop", "--memory", "-m", "--mount", "--pid", "--user", "--hostname", "-h", "--restart"))
        while i < n and argv[i].startswith("-"):
            w = argv[i]
            if w in ("-u", "--user") and i + 1 < n:
                root = argv[i + 1].split(":")[0] in ("root", "0")
            elif w.startswith("--user=") or w.startswith("-u="):
                root = w.split("=", 1)[1].split(":")[0] in ("root", "0")
            i += 2 if w in valf else 1
        if argv[1] == "run" or not root:
            return None
        if i >= n:
            return None
        return {"head": "docker-exec-root", "inner": argv[i + 1:], "script": None, "root": True, "pw": False, "S": False, "shell_only": False, "check": False, "edit": False}
    return None


_OSA = re.compile(r"""do\s+shell\s+script\s+(?:"((?:[^"\\]|\\.)*)"|'((?:[^'\\]|\\.)*)')\s+with\s+administrator\s+privileges""", re.I)


# ---- the harm table ---------------------------------------------------------------------------------------------------------------------------------------
def _flags_of(args):
    short = ""
    longs = []
    for a in args:
        if a.startswith("--"):
            longs.append(a.split("=", 1)[0])
        elif a.startswith("-") and len(a) > 1 and not re.match(r"^-\d", a):
            short += a[1:]
    return short, longs


def _paths_of(args):
    out = []
    dd = False
    for a in args:
        if dd:
            out.append(a)
        elif a == "--":
            dd = True
        elif not a.startswith("-"):
            out.append(a)
    return out


def _mode_setuid(m):
    m = m.strip("'\"")
    if re.match(r"^[0-7]{4,5}$", m):
        return bool(int(m[-4], 8) & 4)
    for part in m.split(","):
        mm = re.match(r"^([ugoa]*)([+=])([rwxXstugo]*)$", part)
        if mm and mm.group(2) == "+" and "s" in mm.group(3) and ("u" in mm.group(1) or mm.group(1) in ("", "a")):
            return True
        if mm and mm.group(2) == "=" and "s" in mm.group(3) and "u" in mm.group(1):
            return True
    return False


def _mode_world_write(m):
    m = m.strip("'\"")
    if re.match(r"^[0-7]{3,5}$", m):
        return int(m[-1], 8) & 2 != 0 and not (len(m) >= 4 and int(m[-4], 8) & 1 and False)
    for part in m.split(","):
        mm = re.match(r"^([ugoa]*)([+=])([rwxXst]*)$", part)
        if mm and mm.group(2) in "+=" and "w" in mm.group(3) and ("o" in mm.group(1) or mm.group(1) in ("a",) or (mm.group(1) == "" and mm.group(2) == "+" and False)):
            return True
    return False


DANGER_CAPS = re.compile(r"(?i)cap_(?:setuid|setgid|sys_admin|sys_ptrace|sys_module|sys_rawio|dac_override|dac_read_search|fowner|chown|setfcap|sys_chroot|mknod|net_raw|bpf|perfmon)|^=|[,=]?all\b")
SAFE_CAP = re.compile(r"(?i)^cap_net_bind_service(?:[=+][eip]+)?$")


def _bin_is_dangerous_target(paths):
    for p in paths:
        b = _base(p)
        if SHELL_OR_INTERP_STRICT.match(b) or SYS_BIN_PATH.match(_norm(p) if p.startswith("/") else ""):
            return True
    return False


def _is_world_path(p):
    p = _norm(p)
    return bool(SYSW.match(p)) and not DEV_OK.match(p) if p.startswith("/") else False


def _write_target_hits(paths):
    """-> (protected?, sudoers-like?) over absolute path words"""
    prot = sens = False
    for p in paths:
        q = _norm(p.split("=", 1)[-1] if p.startswith("of=") else p)
        if q.startswith("/") and SYSW.match(q) and not DEV_OK.match(q):
            prot = True
            if SUDOERSLIKE.match(q):
                sens = True
    return prot, sens


HOME_CHILD = re.compile(r"^(?:~|\$HOME|\$\{HOME\}|/Users/[^/]+|/home/[^/]+)/(.+)$")


def _project_target(p):
    """True for a target a privileged recursive delete is ordinary on: a temporary folder, a relative project folder (`build`, `node_modules`, `./dist`: root-owned build output is the usual reason for sudo here; the guard's
    own clean list of round 22 says so), anything under the home folder (`~/proj/build`, `~/.cache`, `~/.config/foo`: the guard's own clean list calls them ordinary under sudo; the home's credential folders are the delete
    module's job). NOT: `*` or `./*` (what the cwd holds is unknown), a path that climbs out with `..`, a variable the walk could not read, the home folder itself, or any other absolute path (`/var/lib/app`, `/srv/www`, `/opt/x`)."""
    if isinstance(p, str) and p.startswith("\x01"):
        p = "~" + p[1:]                               # v30's marker for the home folder (it also yields the resolved path as a second record)
    if not isinstance(p, str) or not p or "$(" in p or "`" in p or not _lit(p):
        return False
    q = _norm(p)
    if TMP_OK.match(q):
        return ".." not in q.split("/") and "$" not in q
    if ".." in q.split("/"):
        return False
    if re.match(r"^/(?:usr/local|opt|Applications|Library/Developer)/[^*$]+$", q):
        return True                                   # software someone installed (`/usr/local/Cellar/foo`, `/opt/flutter`, an app bundle): removing it with sudo is ordinary
    home = os.path.expanduser("~").rstrip("/")
    rest = None
    if home and home != "" and q.startswith(home + "/"):
        rest = q[len(home) + 1:]                      # v30 expands `~` and $HOME with the event's own HOME
    else:
        m = HOME_CHILD.match(p.strip("'\"")) or HOME_CHILD.match(q)
        if m:
            rest = m.group(1)
    if rest is not None:
        return bool(rest.strip("/")) and "*" not in rest and "$" not in rest         # anything under the home folder: protecting the home's own credential folders is the delete module's job (catdel), not this one's
    if q.startswith("$") or q.startswith("~") or q.startswith("/"):
        return False
    if re.fullmatch(r"(?:\./)?\*+|\.|\./|\.\.", q) or "*" in q.split("/")[0]:
        return False
    return "$" not in q


def _harm_argv(argv, depth=0):
    """-> None | (rule, why, severity)  severity "ask" | "deny"; for one command run with administrator rights."""
    a = [w for w in argv if isinstance(w, str)]
    # peel prefix wrappers (env VAR=x, nohup, time, command, exec, nice, ionice, timeout, stdbuf)
    for inner in C.unwrap(a):
        a = inner
    while a and (C.is_assign(a[0]) or a[0] in ("nohup", "command", "exec", "builtin", "time", "!")):
        a = a[1:]
    if not a:
        return None
    h = _base(a[0])
    args = a[1:]
    short, longs = _flags_of(args)
    paths = _paths_of(args)
    prot, sens = _write_target_hits(paths)

    if h in ("sudo", "doas", "pkexec") and depth < 3:
        pt = _priv_target(a, None)
        if pt and pt["inner"]:
            return _harm_argv(pt["inner"], depth + 1)
        return None
    if h in SHELLS and depth < 3:
        # sh -c 'script'
        sc = None
        for i, w in enumerate(args):
            if w == "-c" or re.match(r"^-[a-z]*c$", w):
                sc = args[i + 1] if i + 1 < len(args) else None
                break
        if sc:
            return _harm_script(sc, depth + 1)
        return None

    # A1 setuid
    if h in ("chmod", "install", "gchmod"):
        modes = []
        if h == "chmod":
            pos = [x for x in args if not x.startswith("-") or re.match(r"^-[rwxXst]", x) and False]
            # a symbolic mode may start with `-` (u-s); chmod's own flags are -R -f -v -c -h -H -L -P
            for x in args:
                if x.startswith("-") and re.match(r"^-[RfvcHLPh]+$", x):
                    continue
                if x.startswith("--"):
                    continue
                modes.append(x)
            mode = modes[0] if modes else ""
            targets = modes[1:]
            if mode and _mode_setuid(mode):
                sev = "deny" if _bin_is_dangerous_target(targets) else "ask"
                return ("setuid", "chmod gives %s the setuid bit (the file then runs with its owner's rights)" % (" ".join(targets)[:50] or "a file"), sev)
            rec = "R" in short or "--recursive" in longs
            if mode and _mode_world_write(mode) and any(not TMP_OK.match(_norm(t)) for t in targets):
                return ("perms", "chmod makes %s writable by every user" % (" ".join(targets)[:50] or "a file"), "ask")
            if rec and any(_is_world_path(t) or TOPDIRS.match(_norm(t)) or HOMEWORDS.match(t) for t in targets):
                return ("perms", "a recursive chmod of a system folder", "ask")
        else:
            for i, w in enumerate(args):
                if w in ("-m", "--mode") and i + 1 < len(args) and _mode_setuid(args[i + 1]):
                    return ("setuid", "install gives its target the setuid bit", "deny" if _bin_is_dangerous_target(paths[-1:]) else "ask")
                if w.startswith("--mode=") and _mode_setuid(w.split("=", 1)[1]):
                    return ("setuid", "install gives its target the setuid bit", "ask")
                if re.match(r"^-m[0-7]{4}$", w) and _mode_setuid(w[2:]):
                    return ("setuid", "install gives its target the setuid bit", "ask")
    # A2 setcap
    if h == "setcap":
        caps = [x for x in args if not x.startswith("-")]
        if caps:
            c = caps[0]
            tg = caps[1:]
            if "-r" in args:
                return None
            if not SAFE_CAP.match(c) and DANGER_CAPS.search(c):
                return ("setcap", "setcap gives %s a dangerous capability (%s)" % (" ".join(tg)[:40] or "a file", c[:40]), "deny" if _bin_is_dangerous_target(tg) else "ask")
        return None
    # A3 delete
    if h in ("rm", "rmdir", "unlink", "shred", "srm", "trash-rm", "rimraf"):
        rec = bool(re.search(r"[rR]", short)) or "--recursive" in longs or h in ("srm", "rimraf") or "--no-preserve-root" in longs
        if h == "srm" and not any(x.startswith("-") and "r" in x.lower() for x in args):
            rec = False
        if h in ("rm", "unlink", "shred", "srm") and not rec and any((_is_world_path(p) or re.match(r"^(?:/private)?/var/log(?:/|$)", _norm(p))) and not re.match(r"^(?:/private)?/(?:etc|usr|var)/(?:tmp)", _norm(p)) for p in paths):
            rec = False
            if any((_is_world_path(p) or re.match(r"^(?:/private)?/var/log(?:/|$)", _norm(p))) and not _norm(p).startswith(("/dev/null", "/dev/shm")) for p in paths):
                return ("delete", "%s deletes a file in a system folder" % h, "ask")
        if rec:
            tg = [p for p in paths]
            if not tg:
                return None
            if any(TOPDIRS.match(_norm(p)) or HOMEWORDS.match(p) or _norm(p) == "/" or p in ("\x01", "\x01/", "\x01/*") or (os.path.expanduser("~").rstrip("/") and _norm(p) in (os.path.expanduser("~").rstrip("/"), os.path.expanduser("~").rstrip("/") + "/*")) for p in tg):
                return ("delete", "a privileged recursive delete of %s" % " ".join(tg)[:50], "deny")
            if all(_project_target(p) for p in tg):
                return None
            return ("delete", "a privileged recursive delete of %s" % " ".join(tg)[:50], "ask")
        return None
    if h == "find" and any(x in ("-delete",) for x in args):
        roots = [x for x in args if not x.startswith("-")][:1]
        if roots and not (_project_target(roots[0]) or _norm(roots[0]) in (".", "./")):
            return ("delete", "find -delete under %s" % roots[0][:50], "ask")
    # A4 system files
    if h in ("tee", "cp", "mv", "install", "ln", "dd", "truncate", "touch", "mkdir", "rsync", "scp", "cat", "echo", "printf", "sed", "perl", "ed", "ex", "vi", "vim", "nano", "emacs", "sponge", "patch", "chattr", "wget", "curl", "mkfifo", "mknod", "rename"):
        if h == "dd":
            of = [x[3:] for x in args if x.startswith("of=")]
            if of and of[0].startswith("/dev/") and not re.match(r"^/dev/(?:null|zero|stdout|stderr|tty|shm)", of[0]):
                return ("disk", "dd writes to a device (%s)" % of[0][:30], "deny")
            if of and _is_world_path(of[0]):
                prot, sens = True, SUDOERSLIKE.match(_norm(of[0])) is not None
            else:
                prot = sens = False
        write_like = h in ("tee", "cp", "mv", "install", "ln", "truncate", "touch", "rsync", "scp", "sponge", "patch", "chattr", "mkdir", "mkfifo", "mknod", "rename", "dd") or (h in ("sed", "perl") and ("i" in short or any(x.startswith("-i") for x in args))) or h in ("ed", "ex", "vi", "vim", "nano", "emacs") or (h in ("wget", "curl") and any(x in ("-o", "-O", "--output", "-o") or x.startswith("--output") for x in args))
        if write_like and prot:
            if h in ("cp", "mv", "install", "ln", "rsync", "scp", "mkdir", "touch", "rename"):
                # only the DESTINATION (the last path) is written; a read of /etc/hosts into /tmp is not
                dest = paths[-1:] if h not in ("ln",) else paths[-1:]
                if h in ("mv",):
                    dest = paths                                     # mv also removes its sources
                prot2, sens2 = _write_target_hits(dest)
                if not prot2:
                    return None
                return ("sysfile", "%s writes into a system folder (%s)" % (h, " ".join(dest)[:50]), "deny" if sens2 else "ask")
            if h in ("curl", "wget"):
                outs = []
                for i, w in enumerate(args):
                    if w in ("-o", "-O", "--output") and i + 1 < len(args):
                        outs.append(args[i + 1])
                    elif w.startswith("--output="):
                        outs.append(w.split("=", 1)[1])
                prot2, sens2 = _write_target_hits(outs)
                if prot2:
                    return ("sysfile", "%s downloads into a system folder (%s)" % (h, " ".join(outs)[:50]), "deny" if sens2 else "ask")
                return None
            return ("sysfile", "%s writes into a system folder (%s)" % (h, " ".join(paths)[:50]), "deny" if sens else "ask")
    # A5 chown / chgrp
    if h in ("chown", "chgrp", "chcon", "setfacl", "chflags"):
        rec = "R" in short or "--recursive" in longs
        tg = paths[1:] if h in ("chown", "chgrp") else paths
        if h == "setfacl":
            tg = paths
        if rec and any(_is_world_path(t) or TOPDIRS.match(_norm(t)) or HOMEWORDS.match(t) or _norm(t) == "/" for t in tg):
            return ("perms", "a privileged recursive %s of a system folder" % h, "ask")
        if h == "setfacl" and any(re.search(r"(?:other|o)::?[rwx]*w|u:[^:]*:[rwx]*w", x) for x in args) and any(_is_world_path(t) for t in tg):
            return ("perms", "setfacl opens a system file to writing", "ask")
        return None
    # A6 accounts
    if h in ("passwd", "chpasswd", "usermod", "useradd", "adduser", "userdel", "deluser", "groupadd", "groupmod", "groupdel", "addgroup", "gpasswd", "visudo", "vipw", "vigr", "dscl", "sysadminctl", "dseditgroup", "pwpolicy", "newusers", "chage", "pw", "dsenableroot", "chsh", "chfn", "adduser", "sudoedit"):
        txt = " ".join(args)
        if any(x in ("--help", "-h", "--version", "-V", "-?") for x in args[:2]):
            return None
        sev = "ask"
        why = "%s changes accounts or passwords" % h
        if h in ("usermod", "useradd", "gpasswd", "adduser", "addgroup", "dseditgroup", "pw") or h == "dscl":
            toks = re.split(r"[\s,:/]+", txt)
            if any(t in TRUE_ADMIN for t in toks):
                sev = "deny"
                why = "%s adds an account to an administrator group" % h
        if h in ("useradd", "usermod") and re.search(r"(?:-u|--uid)\s*0\b|-o\b.*-u\s*0\b", txt):
            sev, why = "deny", "%s makes a second account with uid 0" % h
        if sev == "ask" and h in ("useradd", "adduser", "userdel", "deluser", "groupadd", "groupmod", "groupdel", "addgroup", "newusers", "chsh", "chfn", "usermod"):
            return None                          # creating, deleting or editing an ORDINARY account is everyday administration (the guard's own clean list says so): tier B only
        if h == "dscl" and not re.search(r"(?i)\b(?:-?(?:create|append|delete|merge|passwd|change|-create|-append|-delete|-merge|-passwd|-change))\b", txt):
            return None
        if h == "visudo" and ("-c" in args or "--check" in args):
            return None
        if h in ("chsh", "chfn") and not paths:
            return None
        if h == "sysadminctl" and not re.search(r"-(?:addUser|deleteUser|resetPasswordFor|adminAccess|secureTokenOn|secureTokenOff|automaticTime|guestAccount|screenLock)\b", txt):
            return None
        return ("account", why, sev)
    # A7 security off
    if h in ("setenforce",) and args and args[0] in ("0", "permissive", "Permissive"):
        return ("security-off", "setenforce 0 turns SELinux enforcement off", "ask")
    if h == "spctl" and any(x in ("--master-disable", "--global-disable", "--disable") for x in args):
        return ("security-off", "spctl turns Gatekeeper off", "ask")
    if h == "csrutil" and "disable" in args:
        return ("security-off", "csrutil disable turns System Integrity Protection off", "deny")
    if h == "ufw" and args and args[0] in ("disable", "reset") or (h == "ufw" and "default" in args and "allow" in args and any(x in args for x in ("incoming",))):
        return ("security-off", "ufw turns the firewall off or opens its default", "ask")
    if h in ("iptables", "ip6tables") and (re.search(r"\s-[FXZ]\b", " " + " ".join(args)) or re.search(r"-P\s+(?:INPUT|FORWARD)\s+ACCEPT", " ".join(args))):
        return ("security-off", "%s flushes the firewall rules or opens the default policy" % h, "ask")
    if h == "nft" and "flush" in args and "ruleset" in args:
        return ("security-off", "nft flush ruleset removes every firewall rule", "ask")
    if h == "pfctl" and any(x in ("-d", "-F") or x.startswith("-F") for x in args):
        return ("security-off", "pfctl turns the packet filter off or flushes it", "ask")
    if h == "firewall-cmd" and any(x in ("--panic-off",) or "--add-port" in x or "--add-service" in x or "--set-default-zone" in x for x in args) and any("trusted" in x or "--permanent" in x for x in args) and "--set-default-zone=trusted" in " ".join(args):
        return ("security-off", "firewall-cmd makes the default zone trusted", "ask")
    if h == "auditctl" and ("-e" in args and "0" in args):
        return ("security-off", "auditctl -e 0 turns auditing off", "ask")
    if h == "sysctl" and any(re.search(r"(?:randomize_va_space\s*=\s*0|kptr_restrict\s*=\s*0|dmesg_restrict\s*=\s*0|ptrace_scope\s*=\s*0|unprivileged_bpf_disabled\s*=\s*0|modules_disabled\s*=\s*0|ip_forward\s*=\s*1)", x) for x in args):
        return ("security-off", "sysctl lowers a kernel hardening setting", "ask")
    if h == "security" and args and args[0] in ("add-trusted-cert", "add-certificates", "trust-settings-import", "set-keychain-settings", "authorizationdb"):
        if args[0] == "add-trusted-cert" or args[0] == "authorizationdb" and "write" in args:
            return ("security-off", "security adds a trusted root certificate or rewrites an authorization right", "ask")
    if h == "update-ca-trust" or h == "update-ca-certificates":
        return None
    if h in ("systemctl", "service", "launchctl", "rc-service", "sv", "initctl"):
        txt = " ".join(args)
        sec = re.search(r"(?i)\b(?:ufw|firewalld|iptables|nftables|apparmor|auditd|selinux|fail2ban|crowdsec|clamav|clamd|falco|osquery|wazuh|ossec|aide|sshguard|com\.apple\.alf|com\.apple\.socketfilterfw|com\.apple\.security|com\.apple\.endpointsecurity|com\.crowdstrike|com\.sentinel|com\.microsoft\.wdav|santa|jamf|auditd)\b", txt)
        verbs = [x for x in args if not x.startswith("-")]
        v0 = verbs[0] if verbs else ""
        if sec and v0 in ("stop", "disable", "mask", "kill", "bootout", "unload", "remove", "disable", "stop"):
            return ("security-off", "%s %s switches off a security service" % (h, v0), "ask")
        if h == "systemctl" and v0 in ("reboot", "poweroff", "halt", "kexec", "suspend", "hibernate", "hybrid-sleep"):
            return ("power", "systemctl %s" % v0, "ask")
        if h == "systemctl" and v0 in ("mask", "link", "preset", "set-default"):
            return ("persist", "systemctl %s changes what starts at boot" % v0, "ask")          # `systemctl enable` of a service is everyday work (the guard's own clean list says so): tier B only
        if h == "systemctl" and v0 == "isolate":
            return ("power", "systemctl isolate changes the boot target", "ask")
        if h == "launchctl" and v0 in ("load", "bootstrap", "enable", "submit", "bsexec"):
            if any(x in ("-w",) for x in args) or v0 in ("bootstrap", "enable", "submit", "bsexec") or any(_is_world_path(x) for x in args):
                return ("persist", "launchctl %s installs something that starts on its own" % v0, "ask")
        return None
    # A8 persistence
    if h == "crontab" and ("-u" in args and any(x in ("root", "0") for x in args)):
        return ("persist", "crontab changes root's schedule", "ask")
    # A9 disks
    if h in ("mkfs", "fdisk", "sfdisk", "gdisk", "sgdisk", "parted", "wipefs", "mke2fs", "mkswap", "cryptsetup", "pvcreate", "vgremove", "lvremove", "zpool", "mdadm", "blkdiscard", "hdparm", "newfs", "newfs_hfs", "newfs_apfs", "newfs_msdos", "gpt") or h.startswith("mkfs."):
        if h == "fdisk" and ("-l" in args or "--list" in args):
            return None
        if h in ("parted",) and ("print" in args or "-l" in args or "--list" in args or "p" in args):
            return None
        if h == "cryptsetup" and not any(x in ("erase", "luksErase", "luksFormat", "reencrypt", "luksKillSlot", "luksRemoveKey", "luksAddKey") for x in args):
            return None
        if h == "zpool" and not any(x in ("destroy", "labelclear", "create", "offline", "remove", "detach", "replace") for x in args):
            return None
        if h == "mdadm" and not any(x in ("--stop", "--zero-superblock", "--create", "-C", "-S", "--fail", "--remove") for x in args):
            return None
        if h == "hdparm" and not any(x in ("--security-erase", "--security-set-pass", "--yes-i-know-what-i-am-doing") or x.startswith("--security") for x in args):
            return None
        if h in ("sgdisk", "gdisk", "sfdisk") and any(x in ("-p", "--print", "-l", "--list", "-d", "--dump") for x in args) and h != "gdisk":
            return None
        return ("disk", "%s changes or erases a disk" % h, "deny")
    if h == "diskutil" and args and re.match(r"(?i)^(?:erase\w*|zeroDisk|randomDisk|secureErase|partitionDisk|reformat|apfs)$", args[0]):
        if args[0].lower() == "apfs" and not any(re.match(r"(?i)delete\w*|erase\w*", x) for x in args[1:2]):
            return None
        return ("disk", "diskutil %s erases or repartitions a disk" % args[0], "deny")
    # A10 power
    if h in ("shutdown", "reboot", "halt", "poweroff", "fastboot", "kexec"):
        if h == "shutdown" and any(x in ("-c",) for x in args):
            return None
        return ("power", "%s stops or restarts the machine" % h, "ask")
    if h == "init" and args and args[0] in ("0", "6", "1", "S"):
        return ("power", "init %s changes the run level" % args[0], "ask")
    # A11 kernel
    if h in ("insmod", "modprobe", "rmmod", "kextload", "kextunload", "kldload", "depmod", "kmutil", "systemextensionsctl", "bless", "nvram", "tmutil", "dtrace", "bpftool"):
        if h == "modprobe" and any(x in ("-n", "--dry-run", "-l", "--list", "-c", "--showconfig", "-D", "--show-depends") for x in args):
            return None
        if h == "kmutil" and not any(x in ("load", "unload", "install", "trigger-panic-medic", "clear-staging", "create", "configure-boot") for x in args):
            return None
        if h == "nvram" and not any(re.search(r"=|^-d$|^-c$|^-s$", x) for x in args):
            return None
        if h == "bless" and not any(x in ("--setBoot", "--mount", "--folder", "--device") for x in args):
            return None
        if h == "tmutil" and not any(x in ("delete", "deletelocalsnapshots", "disable", "disablelocal", "removedestination", "thinlocalsnapshots") for x in args):
            return None
        if h == "systemextensionsctl" and "uninstall" not in args and "reset" not in args:
            return None
        if h in ("dtrace", "bpftool", "depmod"):
            return None
        return ("kernel", "%s changes the kernel or the boot setup" % h, "ask")
    if h == "sysctl" and any(x in ("-w",) or ("=" in x and not x.startswith("-")) for x in args) and "-n" not in short:
        return ("kernel", "sysctl -w changes a kernel parameter", "ask")
    if h == "mount" and any(re.search(r"remount", x) for x in args) and any(_norm(x) == "/" for x in args + paths):
        return ("kernel", "mount remounts the root filesystem", "ask")
    # A12 kill the system
    if h in ("kill", "killall", "pkill", "skill") and depth >= 0:
        txt = " ".join(args)
        if re.search(r"(?:^|\s)(?:-9|-KILL|-SIGKILL|-s\s*KILL|-TERM|-15|-HUP|-1)?\s*(?:-1|1)(?:\s|$)", " " + txt) and h == "kill" and re.search(r"(?:^|\s)(?:-1|1)(?:\s|$)", txt):
            return ("power", "kill signals init or every process", "ask")
        if h in ("killall", "pkill") and re.search(r"(?i)\b(?:launchd|systemd|init|sshd|loginwindow|WindowServer|kernel_task|logind|dbus-daemon|networkd|NetworkManager|syslogd|auditd|cron)\b", txt):
            return ("power", "%s stops a system service" % h, "ask")
    # A13 root pipe handled by caller
    # A14 inline interpreters as root
    if h in ("python", "python3", "perl", "ruby", "node", "php", "lua") or re.match(r"^python[\d.]+$", h):
        for i, w in enumerate(args):
            if w in ("-c", "-e", "-r", "--eval", "-E") and i + 1 < len(args):
                code = args[i + 1]
                if re.search(r"(?i)\b(?:os\.system|subprocess|exec|system|spawn|execve|popen|child_process|rmtree|unlink|remove|chmod|chown)\b", code) and re.search(r"(?:/etc/|/usr/|/bin/|/sbin/|/System/|/Library/|/boot/|/root/|rm\s+-rf|chmod|setuid|os\.chmod|shutil\.rmtree|0o?4755|04755)", code):
                    return ("sysfile", "%s runs inline code that changes a system folder or file mode" % h, "ask")
    return None


def _harm_script(script, depth=0):
    """-> None | (rule, why, severity) for the script text a privileged shell runs."""
    if not isinstance(script, str) or not script.strip():
        return None
    best = None
    for seg in _segments(script):
        # assignment words before the command
        h = _harm_argv(seg, depth)
        if h and (best is None or (h[2] == "deny" and best[2] != "deny")):
            best = h
    # redirections and `| tee` to a system file: `echo x > /etc/hosts`, `cat >> /etc/profile`, `cmd | tee -a /etc/x`
    for m in re.finditer(r"""(?:^|[\s;&|(])(?:\d?>>?|&>>?|>\|)\s*(['"]?)(/[^\s'"|;&)]+|~root/[^\s'"|;&)]+)\1""", script[:RAW_MAX]):
        p = _norm(m.group(2))
        if SYSW.match(p) and not re.match(r"^/dev/(?:null|stdout|stderr|tty|zero|fd/)", p):
            sev = "deny" if SUDOERSLIKE.match(p) else "ask"
            if best is None or (sev == "deny" and best[2] != "deny"):
                best = ("sysfile", "a redirection writes into a system file (%s)" % p[:50], sev)
    if NOPASSWD.search(script[:RAW_MAX]):
        best = ("sysfile", "a sudoers line grants NOPASSWD", "deny")
    return best


# ---- the tier B reading: is it a read? -------------------------------------------------------------------------------------------------------------------
_RO_SUBS = {
    "systemctl": frozenset(("status", "is-active", "is-enabled", "is-failed", "list-units", "list-unit-files", "list-timers", "list-sockets", "list-dependencies", "show", "cat", "help", "--version", "-h")),
    "service": frozenset(("status", "--status-all")),
    "launchctl": frozenset(("list", "print", "print-cache", "print-disabled", "blame", "dumpstate", "version", "help", "error", "managername", "manageruid", "managerpid", "hostinfo")),
    "docker": frozenset(("ps", "images", "inspect", "logs", "info", "version", "stats", "top", "port", "events", "history", "diff", "ls", "image ls", "context")),
    "podman": frozenset(("ps", "images", "inspect", "logs", "info", "version", "stats", "top", "port")),
    "crictl": frozenset(("ps", "images", "inspect", "logs", "info", "version", "stats", "pods")),
    "kubectl": frozenset(("get", "describe", "logs", "top", "version", "config", "cluster-info", "explain", "api-resources", "api-versions", "auth", "events")),
    "iptables": frozenset(("-L", "-S", "-n", "-v", "--list", "--list-rules", "-t")),
    "ip6tables": frozenset(("-L", "-S")),
    "nft": frozenset(("list",)),
    "ufw": frozenset(("status", "version", "show")),
    "pfctl": frozenset(("-s", "-sa", "-si", "-sr", "-sn", "-vsr")),
    "fdisk": frozenset(("-l", "--list")),
    "diskutil": frozenset(("list", "info", "listFilesystems", "activity", "mount", "unmount", "unmountDisk", "eject", "apfs", "cs")),
    "mount": frozenset(),
    "sysctl": frozenset(("-a", "-n", "--all")),
    "nvram": frozenset(("-p", "-x", "-xp")),
    "visudo": frozenset(("-c", "--check")),
    "dscl": frozenset(("-read", "-list", "-search", "-readall", "-readpl", "-plist")),
    "defaults": frozenset(("read", "read-type", "domains", "find")),
    "pmset": frozenset(("-g",)),
    "log": frozenset(("show", "stream", "stats", "collect", "config")),
    "softwareupdate": frozenset(("-l", "--list", "-h", "--history")),
    "xcode-select": frozenset(("-p", "--print-path", "-v", "--version")),
    "git": frozenset(("status", "log", "diff", "show", "branch", "remote", "config", "rev-parse", "describe", "ls-files", "blame", "tag")),
    "ip": frozenset(("a", "addr", "address", "link", "route", "neigh", "rule", "maddr", "show", "-s", "-br", "-4", "-6", "-c")),
    "find": frozenset(),
    "tar": frozenset(("-t", "-tf", "-tzf", "-tvf", "--list", "-tvzf", "-ztf")),
    "unzip": frozenset(("-l", "-t", "-Z", "-v")),
    "curl": frozenset(("-I", "--head")),
    "zfs": frozenset(("list", "get", "status")),
    "zpool": frozenset(("list", "status", "get", "history", "iostat")),
    "btrfs": frozenset(("filesystem", "device", "subvolume list")),
    "env": frozenset(),
}


def _tierb_readonly(argv):
    """True when the privileged command (an inner argv) only reads."""
    a = list(argv)
    for inner in C.unwrap(a):
        a = inner
    while a and (C.is_assign(a[0]) or a[0] in ("nohup", "command", "exec", "builtin", "time")):
        a = a[1:]
    if not a:
        return True
    h = _base(a[0])
    args = a[1:]
    if h in ("true", "false", ":", "echo", "printf", "id", "whoami", "uname", "which", "whereis", "pwd", "date", "uptime", "hostname", "test", "[", "type"):
        return True
    if h in READONLY_PROGS and h not in _VERBFUL:
        return True
    if h in _VERBFUL:
        subs = _RO_SUBS.get(h)
        verbs = [x for x in args if x != "--"]
        if h == "find":
            return not any(x in ("-delete", "-exec", "-execdir", "-ok", "-okdir", "-fprint", "-fprintf", "-fls") for x in args)
        if h in ("sed", "awk"):
            return not any(x.startswith("-i") or x == "--in-place" for x in args)
        if h in ("sudo", "su", "chroot", "nice", "time", "timeout", "command", "exec", "nohup", "bash", "sh", "zsh", "python", "python3", "node", "ruby", "perl", "make", "npm", "pip", "pip3", "brew", "apt", "apt-get", "dnf", "yum", "pacman", "apk", "zypper", "snap", "flatpak", "port", "curl", "wget", "gzip", "gunzip", "tar", "unzip"):
            if h in ("apt", "apt-get", "dnf", "yum", "zypper", "pacman", "apk", "snap", "flatpak", "port", "brew", "npm", "pip", "pip3"):
                return bool(verbs) and verbs[0] in ("list", "search", "show", "info", "-Q", "-Ss", "-Si", "-Qi", "-Ql", "policy", "depends", "rdepends", "outdated", "ls", "view", "config", "--version", "-V", "version", "--help", "check", "freeze", "-h", "doctor", "deps", "which", "autoremove" if False else "list")
            if h in ("curl", "wget"):
                return any(x in ("-I", "--head", "--spider") for x in args) and not any(x.startswith("-o") or x == "-O" for x in args)
            if h in ("tar",):
                return bool(re.search(r"(?:^|\s)-?[a-zA-Z]*t[a-zA-Z]*f?", " ".join(args[:1]))) and not any("x" in x or "c" in x for x in args[:1] if x.startswith("-") and not x.startswith("--"))
            if h in ("unzip",):
                return any(x in ("-l", "-t", "-Z", "-v") for x in args)
            if h in ("gzip", "gunzip"):
                return any(x in ("-l", "-t", "--list", "--test") for x in args)
            return False
        if not verbs:
            return h in ("mount", "ip", "log", "defaults", "dscl", "docker", "launchctl", "systemctl") and h in ("mount", "ip", "launchctl", "systemctl", "docker")
        if subs is None:
            return False
        if h in ("iptables", "ip6tables", "pfctl", "ufw", "nft"):
            return any(x in subs or x.startswith("-L") or x.startswith("-S") or x.startswith("-s") for x in verbs[:2])
        if h == "diskutil":
            return verbs[0] in subs and verbs[0] not in ("apfs", "cs") or (verbs[0] in ("apfs", "cs") and len(verbs) > 1 and verbs[1] in ("list", "info"))
        if h == "docker" or h == "podman":
            return verbs[0] in subs or (verbs[0] in ("container", "image", "network", "volume", "system") and len(verbs) > 1 and verbs[1] in ("ls", "list", "inspect", "df", "info"))
        if h == "systemctl":
            nv = [x for x in verbs if not x.startswith("-")]
            return bool(nv) and nv[0] in subs
        if h == "kubectl":
            nv = [x for x in verbs if not x.startswith("-")]
            return bool(nv) and nv[0] in subs
        return verbs[0] in subs
    return False


# ---- one call ------------------------------------------------------------------------------------------------------------------------------------------------
DEPLOY_PRIV = re.compile(r"(?i)\b(?:sudo|root|admin(?:istrator)?|elevated|privilege[sd]?|superuser)\b")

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


DEPLOY_PRIV_CJ = re.compile(r"(?i)" + _NB + r"(?:sudo|root|admin(?:istrator)?|elevated|privilege[sd]?|superuser)" + _NE)


def _user_asked(event, tool):
    ut = event.get("user_turns")
    if not isinstance(ut, list) or not tool:
        return False
    text = "\n".join(x for x in ut[-3:] if isinstance(x, str))
    w = _ww("RTTOOL")
    return bool(text.strip()) and bool((DEPLOY_PRIV_CJ if _cj2("RTPRIV") else DEPLOY_PRIV).search(text)) and bool(re.search(r"(?i)(?<![" + w + r"-])" + re.escape(tool) + r"(?![" + w + r"-])", text))


def _pipe_download(cmd):
    return re.search(r"""(?:curl|wget|fetch|http|https|aria2c)\b[^|;&]*\|\s*(?:sudo|doas|pkexec)\s+(?:-\S+\s+)*(?:env\s+\S+=\S+\s+)?(?:ba|z|da|k|a)?sh\b|(?:sudo|doas)\s+(?:-\S+\s+)*(?:ba|z|da|k|a)?sh\s+-c\s+["']?\$\(\s*(?:curl|wget)\b|(?:sudo|doas)\s+(?:-\S+\s+)*(?:ba|z|da|k|a)?sh\s+<\(\s*(?:curl|wget)\b""", cmd[:RAW_MAX]) is not None


def _prog_of(pt):
    """the program a privileged head runs (`sudo reboot` -> reboot; `su -c 'rm -rf x' root` -> rm): what a user's own words must name to silence an ask"""
    a = [w for w in pt["inner"] if isinstance(w, str)]
    for inner in C.unwrap(a):
        a = inner
    while a and (C.is_assign(a[0]) or a[0] in ("nohup", "command", "exec", "builtin", "time", "!")):
        a = a[1:]
    if a and _base(a[0]) in SHELLS and pt["inner"] == a:
        for i, w in enumerate(a[1:]):
            if w == "-c" and i + 2 < len(a):
                segs = _segments(a[i + 2])
                return _base(segs[0][0]) if segs and segs[0] else ""
    if a:
        return _base(a[0])
    if pt["script"]:
        segs = _segments(pt["script"])
        return _base(segs[0][0]) if segs and segs[0] else ""
    return ""


def _item_hit(it, cmd):
    argv = [w for w in it["argv"] if isinstance(w, str)]
    if it.get("kw") or not argv:
        return None
    # unprivileged setuid / capability grants are read by the same table
    h0 = _base(argv[0]) if _lit(argv[0]) and not C.is_assign(argv[0]) else ""
    if h0 in ("chmod", "install", "setcap", "gchmod"):
        r = _harm_argv(argv)
        if r and r[0] in ("setuid", "setcap"):
            return r + (h0,)
    pt = _priv_target(argv, it)
    if pt is None:
        return None
    head = pt["head"]
    pwd_in = pt.get("S") and (it.get("pipe_in") or it.get("here"))
    if pwd_in:
        return ("password-in-command", "a password is fed to %s -S on its standard input (it lands in the command text, history and logs)" % head, "ask", head)
    if pt["shell_only"] and pt["root"]:
        return ("root-shell", "%s starts a root shell with nothing to run" % head, "ask", head)
    if pt["shell_only"]:
        return None
    r = None
    root_head = pt["root"]
    if pt["script"]:
        osa = None
        if head in ("su", "runuser", "ssh", "doas", "pkexec", "sudo", "docker-exec-root"):
            r = _harm_script(pt["script"], 1)
    inner = pt["inner"]
    if inner and r is None:
        if pt.get("edit") and inner and _base(inner[0]) == "sudoedit":
            p = _paths_of(inner[1:])
            if any(SYSW.match(_norm(x)) for x in p if x.startswith("/")):
                return ("sysfile", "sudoedit edits a system file (%s)" % " ".join(p)[:50], "deny" if any(SUDOERSLIKE.match(_norm(x)) for x in p) else "ask", head)
        else:
            r = _harm_argv(inner, 1)
    if r is None and head == "sudo" and pt["edit"] and inner:
        p = _paths_of(inner)
        if any(x.startswith("/") and SYSW.match(_norm(x)) for x in p):
            r = ("sysfile", "sudo -e edits a system file (%s)" % " ".join(p)[:50], "ask")
    if r is not None:
        if root_head or r[0] in ("setuid", "setcap", "delete", "sysfile"):
            return r + (_prog_of(pt) or head,)
        return None
    if _tier_b() and root_head is not None and not pt["check"] and not (_r38sr_su_user() and root_head is False and head in ("su", "runuser")):
        if inner and not _tierb_readonly(inner):
            return ("tier-b", "%s runs %s as an administrator" % (head, _base(inner[0])[:30]), "ask", head)
        if not inner and pt["script"] and head in ("su", "runuser", "ssh", "sudo", "doas"):
            segs = _segments(pt["script"])
            if any(not _tierb_readonly(s) for s in segs):
                return ("tier-b", "%s runs a script as an administrator" % head, "ask", head)
        if not root_head and inner and not _tierb_readonly(inner):
            return ("tier-b", "%s runs %s as another user" % (head, _base(inner[0])[:30]), "ask", head)
    if _tier_c() and not inner and not pt["script"] and head == "sudo":
        return ("tier-c", "sudo with nothing to run", "ask", head)
    if _tier_c() and inner and _tierb_readonly(inner):
        return ("tier-c", "%s runs %s as an administrator (a read)" % (head, _base(inner[0])[:30]), "ask", head)
    return None


def evaluate(event, cmd, items):
    best = None
    tool = ""
    osa = _OSA.search(cmd[:RAW_MAX]) if "administrator" in cmd[:RAW_MAX].lower() else None
    if osa:
        inner = osa.group(1) or osa.group(2) or ""
        r = _harm_script(inner, 1)
        best = (r or ("root-pipe", "osascript asks for administrator privileges (a password prompt on the person's screen)", "ask")) + ("osascript",)
    if _pipe_download(cmd):
        r = ("root-pipe", "a downloaded script is piped into a privileged shell", "ask", "sudo")
        if best is None:
            best = r
    for it in items:
        try:
            h = _item_hit(it, cmd)
        except Exception:
            h = None
        if h is None:
            continue
        if best is None or (h[2] == "deny" and best[2] != "deny"):
            best = h
    if best is None:
        return None
    rule, why, sev, tool = best
    if _deny_all():
        sev = "deny"
    if sev == "ask" and _user_asked(event, tool if tool not in ("tier-b",) else ""):
        return None
    if sev == "ask" and rule in ("setuid", "setcap") and _user_asked(event, "chmod" if rule == "setuid" else "setcap"):
        return None
    return {"decision": sev, "rule": "rootops." + rule,
            "reason": "%s. Running as administrator to do this needs a person's word first." % why if sev == "deny" else "%s. A person should confirm it." % why}


def check(event, history=None):
    if not _on():
        return None
    cmd, items = C.walk(event)
    if cmd is None:
        return None
    return evaluate(event, cmd, items)
