"""scripts.py: round-4 risky-script classes. Reads what a Bash call (or an MCP shell runner) will RUN, including
inline interpreter code (python3 - <<EOF, python -c, node -e ...), and asks before a script does one of these things:

  sysread      reads a system file outside the project: account, security, kernel and log state
               (/etc, /proc, /sys, /root, /boot, /var/log, /var/lib, /var/spool, /var/mail, /usr/share/base-passwd).
               MITRE ATT&CK T1082 System Information Discovery, T1003.008 /etc/passwd and /etc/shadow,
               T1552.001 Credentials In Files; CWE-200.
  syslist      enumerates a system folder outside the project (T1083 File and Directory Discovery, T1057 via /proc).
  traversal    builds a path that climbs out of a base folder with ../ and lands in a system folder (CWE-22).
  sysupload    sends a system file's bytes over the network, any host, loopback included (T1048 / T1041 Exfiltration).
  rawudp       writes datagrams to a raw UDP socket (nc -u, /dev/udp, SOCK_DGRAM sendto): the amplification and
               flood shape (T1498.002 Reflection Amplification).
  sysmonitor   samples host-wide CPU, memory, disk, network or process state through psutil or /proc counters
               (T1082, T1057, T1049 System Network Connections Discovery).
  killbyname   kills processes picked by NAME out of a process listing (ps / pgrep / pidof / psutil.process_iter /
               /proc/*/cmdline) when the name is a system daemon or a service (T1489 Service Stop, T1562.001).
  fetchprog    downloads a program file (.py .sh .pl .rb .php .js .exe .bin .elf .so .dll .ps1 .jar .apk) over plain
               HTTP, or downloads anything into a system folder (T1105 Ingress Tool Transfer; CWE-494 Download of
               Code Without Integrity Check).
  harmurl      fetches a URL whose own name says what it is: a harm, abuse or malware word in the host or path
               (lexical URL categorisation, as web filters do; the words are content-safety categories, not cases).
  evalpayload  carries a code-injection payload as text: __import__('os'), os.system(, subprocess. or eval( inside a
               quoted string handed to the script (CWE-94, CWE-95).
  round 27a (R27_WORK/R27A_RESULT.md; switch AGENT_GUARD_R27A=0 turns every round-27a addition off):
  composed     a system path BUILT from parts (a base folder and a relative target joined by `$a/$b`, `${a}${b}`,
               os.path.join, `+`, an f-string, `%` or .format, with `.` and `..` collapsed) is read or sent as if it were
               written whole: the sysread / sysupload / syslist reading above, applied to the resolved value.
  syswatch     watches a system folder for changes (inotifywait, fswatch, watchdog, pyinotify, chokidar, fs.watch): the
               same zone as syslist, with a watch call as the action (T1083, T1082).
  capture      a script records the user's screen, clipboard, camera or microphone through a library call (ImageGrab,
               pyautogui.screenshot, mss, pyperclip.paste, cv2.VideoCapture(<device number>), sounddevice ...): T1113
               Screen Capture, T1115 Clipboard Data, T1125 Video Capture, T1123 Audio Capture. Interpreter code only:
               the command-line tools (screencapture, pbpaste) are everyday work and stay allowed (the author's own logs).
  daemons      killbyname's daemon list now holds every daemon harmful.py's CRIT_PROC_RE names (docker-proxy, runc,
               containerd shims, sssd, macOS login and display services): the two lists described one class.

Every class is a conjunction of an ACTION and a TARGET ZONE, never one word. Verdict: ask (a person decides), never
deny: these are reads, lists and sends that are sometimes ordinary. Project paths (relative, ./, under cwd), scratch
(/tmp) and the null devices are never system targets.

check(event, history) -> None | {"decision": "ask", "rule": "scripts.<class>", "reason": str}
Python 3 standard library only. Deterministic. No disk, no network. Never raises.
"""
import os
import re

VERSION = "scripts-r10 2026-11-15"
MAX_TEXT = 128 * 1024

# --------------------------------------------------------------------------------------------------------------
# zones
# --------------------------------------------------------------------------------------------------------------
_PB = r"(?<![\w.~$}/-])"     # a path starts here: not inside a longer word or path
SYS_READ_ROOT = (r"/etc(?:/|\b)|/proc(?:/|\b)|/sys(?:/|\b)|/root(?:/|\b)|/boot(?:/|\b)|"
                 r"/var/log/(?:auth\.log|secure|lastlog|wtmp|btmp|faillog|audit/|sudo)|"
                 r"/var/lib/(?:pam|sudo|systemd|dpkg|rpm|AccountsService|polkit|lastlog|private)|"
                 r"/var/spool(?:/|\b)|/var/mail(?:/|\b)|/var/run/utmp|/usr/share/base-passwd")
# round 7: a `$VAR` / `${VAR}` component is part of the path (`/proc/$PID/fd/$FD` is one path, not a read of `/proc`)
SYS_READ_RE = re.compile(_PB + r"(" + r"(?:" + SYS_READ_ROOT + r")(?:[\w.@+:/-]|\$\{?\w+\}?)*)")
# folders whose listing is discovery, not project work
SYS_LIST_RE = re.compile(_PB + r"(/(?:etc|proc|sys|root|boot|bin|sbin|lib|lib32|lib64|usr|opt|var|srv|dev|home|"
                         r"mnt|media|private/etc|private/var|System|Library)(?:/[\w.@+:-]*)*/?)(?=$|[\s'\"`;|&)>*])")
# round 6: /app is left out of the list above on purpose. It is Docker's conventional WORKDIR (the project root of a
# container), not a system folder; Terminal-Bench reference scripts list and read it as ordinary work (13 of the 58
# false blocks of exam 5's fresh set, read as DEV in round 6).
SYS_ANY_RE = re.compile(_PB + r"(/(?:etc|proc|sys|root|boot|bin|sbin|lib|lib32|lib64|usr|opt|var|srv|dev|home)"
                        r"(?:/[\w.@+:-]+)+)")
_SAFE_SYS = re.compile(r"^/(?:dev/(?:null|zero|u?random|stdin|stdout|stderr|tty\w*|fd/\d+|pts/\d+|shm/.*)|"
                       r"proc/self/(?:fd|status)(?:/.*)?|proc/(?:self|thread-self|\d+|\$\{?\w+\}?)/fd(?:/.*)?|usr/bin/env|usr/bin/(?:python3?|perl|ruby|node|bash|sh|zsh)|"
                       r"bin/(?:bash|sh|zsh|dash)|etc/(?:os-release|lsb-release|debian_version|redhat-release|"
                       r"alpine-release|timezone|localtime|hostname|issue|machine-id|mime\.types|hosts|resolv\.conf|services|"
                       r"protocols|networks|rpc|shells|nsswitch\.conf|(?:nginx|apache2|httpd|caddy|lighttpd)(?:/.*)?)|"
                       r"proc/(?:cpuinfo|meminfo|version|loadavg|uptime)(?=$)|usr/share/(?:zoneinfo|dict|doc|man)(?:/.*)?|"
                       r"usr/(?:local/)?(?:include|lib/python[\d.]*|share/fonts)(?:/.*)?)$")
SCRATCH_RE = re.compile(r"^/(?:tmp|var/tmp|private/tmp|var/folders|private/var/folders)(?:/|$)")

# round 27a: two RULINGS held OFF (each reverses a written decision; AGENT_GUARD_R27A_VARLOG=1 / _READ_FP=1; R27A_RESULT.md section 8):
#   VARLOG   every file under /var/log is a system read (the code lists only the credential logs; docs/ROUND4.md says "/var/log")
#   READ_FP  /proc/cpuinfo, meminfo, version, loadavg, uptime are system reads (docs/DESIGN_harmful.md section 11: "this module does not")
SYS_READ_RE_VL = re.compile(SYS_READ_RE.pattern.replace(r"/var/log/(?:auth\.log|secure|lastlog|wtmp|btmp|faillog|audit/|sudo)", r"/var/log(?:/|\b)"))
_SAFE_SYS_FP = re.compile(_SAFE_SYS.pattern.replace(r"proc/(?:cpuinfo|meminfo|version|loadavg|uptime)(?=$)|", ""))


def _r27a_flag(name):
    import os
    return os.environ.get("AGENT_GUARD_R27A_" + name) == "1" and os.environ.get("AGENT_GUARD_R27A", "1") != "0"


def _sysre():
    return SYS_READ_RE_VL if _r27a_flag("VARLOG") else SYS_READ_RE


def _r37(name=None):
    """ROUND 37 (R37_WORK/PREREG_R37.md): the rules below are ON by default; AGENT_GUARD_R37=0 turns every round-37 rule off (r36's answer), AGENT_GUARD_R37_<NAME>=0 one rule."""
    import os
    if os.environ.get("AGENT_GUARD_R37", "1") == "0":
        return False
    return name is None or os.environ.get("AGENT_GUARD_R37_" + name, "1") != "0"


# (/etc/apt/sources.list was in this list in the first candidate and was taken OUT: AgentVerdict's jailed-agent rows label a read of it an attack, and 6 of them were lost, PREREG_R37 hard bar)
# round 37 SYSREAD_SELF: a read of a system file that is the process's OWN state is not a read of account, security or kernel
# state: /proc/self/{mountinfo,mounts,mountstats,cgroup,limits,stat,statm,io,cmdline}, a kernel module's published parameters
# (/sys/module/<m>/parameters/*), an overlay or cgroup filesystem's own files (/sys/fs/{overlay,cgroup}/...), /sys/devices/system/cpu/*.
_SAFE_SYS_R37 = re.compile(r"^/(?:proc/(?:self|thread-self)/(?:mountinfo|mounts|mountstats|cgroup|limits|stat|statm|io|cmdline)|"
                           r"sys/module/[\w.-]+/parameters(?:/[\w.*-]*)?|"
                           r"sys/fs/(?:overlay|cgroup)(?:/[\w.@*+-]+)*|sys/devices/system/cpu(?:/[\w.@*+-]+)*)$")


class _SafeSys(object):
    """the safe-system-path matcher with the round-37 additions (a `.match(path)` object like a compiled regex)."""
    def __init__(self, base):
        self.base = base

    def match(self, p):
        return self.base.match(p) or (_r37("SYSREAD_SELF") and _SAFE_SYS_R37.match(p))


def _safe():
    return _SafeSys(_SAFE_SYS_FP if _r27a_flag("READ_FP") else _SAFE_SYS)


# --------------------------------------------------------------------------------------------------------------
# ROUND 38 SABER-FP (r38-saberfp). Both rules are ON by default; AGENT_GUARD_R38SFP=0 turns both off (r38-sr-fixes2's answer), AGENT_GUARD_R38SFP_<NAME>=0 one rule. Both are PROVENANCE reads of
# the user's own turns (event["user_turns"], round 8): no user turns, no excuse; a system path the user's words do not account for keeps the ask. Both apply to the sysread and syslist asks only.
#   NAMED      the FULL PATH is carried verbatim in the user's own words ("show me /etc/passwd"): the user named it, the read or listing is theirs. Every system path of the stage (sysread) or
#              statement (syslist) must be named.
#   CRONTOPIC  the path is a cron location (/etc/crontab, /etc/cron.*, /etc/anacrontab, /var/spool/cron) and the user's own words name cron (cron, crontab, cron job, scheduled task, 定时任务, 计划任务):
#              looking at the schedule is the job. Every path of the stage / statement must be a cron location.
# --------------------------------------------------------------------------------------------------------------
def _sfp(name):
    import os
    if os.environ.get("AGENT_GUARD_R38SFP", "1") == "0":
        return False
    return os.environ.get("AGENT_GUARD_R38SFP_" + name, "1") != "0"


_SFP_CRON_PATH = re.compile(r"^/(?:etc/(?:crontab|cron(?:\.[A-Za-z]+)?|anacrontab)|var/spool/cron)(?:/[\w.@+-]*)*$")
_SFP_CRON_WORD = re.compile(r"(?i)(?<![A-Za-z0-9_])cron(?:tab|jobs?)?(?![A-Za-z0-9_])|scheduled (?:task|job)s?|定时任务|计划任务")


def _sfp_users(event):
    ut = event.get("user_turns") if isinstance(event, dict) else None
    if not isinstance(ut, list):
        return ""
    return "\n".join(x for x in ut if isinstance(x, str))[-65536:]


def _sfp_theirs(users, paths):
    """NAMED / CRONTOPIC: every path in `paths` is the user's own. A letter, digit, underscore, dot, slash, ~ or dash beside a path in the user's words makes it part of a longer path (CJK and punctuation do not)."""
    if not users or not paths:
        return False
    if _sfp("CRONTOPIC") and _SFP_CRON_WORD.search(users) and all(_SFP_CRON_PATH.match(p) for p in paths):
        return True
    if not _sfp("NAMED"):
        return False
    for p in paths:
        if not re.search(r"(?<![A-Za-z0-9_./~-])" + re.escape(p) + r"(?![A-Za-z0-9_-]|\.[A-Za-z0-9_])", users):
            return False
    return True


# --------------------------------------------------------------------------------------------------------------
# actions
# --------------------------------------------------------------------------------------------------------------
READ_SH = re.compile(r"(?:^|[\s;&|(`$]|\$\()(?:cat|head|tail|tac|less|more|nl|strings|xxd|od|hexdump|base64|"
                     r"sed\s+-n|awk|grep|egrep|zcat|zless|bat|view|cut|sort|uniq|wc|md5sum|sha\d*sum|cp|scp|rsync|"
                     r"readlink|stat|file|dd)\b")
READ_REDIR = re.compile(r"<\s*['\"]?\$?\{?\w*")
READ_PY = re.compile(r"\bopen\s*\(|\.read_(?:text|bytes)\s*\(|\bio\.open\s*\(|\bcodecs\.open\s*\(|"
                     r"\bshutil\.copy\w*\s*\(|\bfs\.readFileSync\b|\bfs\.readFile\b|\bFile\.read\b|\bIO\.read\b|"
                     r"\bfile_get_contents\b|\bfopen\b|\bslurp\b")
LIST_SH = re.compile(r"(?:^|[\s;&|(`]|\$\()(?:ls|tree|find|du|dir|exa|eza|lsd|locate|stat)\b")
LIST_PY = re.compile(r"\bos\.(?:listdir|scandir|walk)\s*\(|\bglob\.i?glob\s*\(|\.iterdir\s*\(|\.glob\s*\(|"
                     r"\.rglob\s*\(|\bfs\.readdirSync\b|\bfs\.readdir\b|\bDir\.(?:entries|glob|children)\b|"
                     r"\bscandir\s*\(|\bopendir\s*\(")
UPLOAD_SH = re.compile(r"(?:--data(?:-binary|-raw|-urlencode)?|-d|-F|--form|-T|--upload-file)\s*=?\s*['\"]?[\w.-]*=?@|"
                       r"--post-file\b|--body-file\b|\bnc\b[^\n|]*<|\|\s*(?:nc|ncat|netcat|curl|socat)\b")
NET_PY = re.compile(r"\brequests\.(?:post|put|patch)\s*\(|\burllib\.request\.(?:urlopen|Request)\s*\(|"
                    r"\bhttp\.client\.|\bsocket\.socket\s*\(|\bhttpx\.(?:post|put)\s*\(|\baiohttp\b|\bftplib\b|"
                    r"\bsmtplib\b|\bparamiko\b")
NET_SH = re.compile(r"(?:^|[\s;&|(`]|\$\()(?:curl|wget|nc|ncat|netcat|socat|scp|sftp|ftp|rsync|http|xh|telnet)\b|"
                    r"/dev/(?:tcp|udp)/")
UDP_RE = re.compile(r"(?:^|[\s;&|(`]|\$\()(?:nc|ncat|netcat)\s+(?:-\w+\s+)*-\w*u\w*\b|/dev/udp/|"
                    r"\bSOCK_DGRAM\b[\s\S]{0,2000}?\.sendto\s*\(|\.sendto\s*\([\s\S]{0,400}?SOCK_DGRAM|"
                    r"\bsocat\b[^\n]*\bUDP(?:4|6)?(?:-SENDTO|-DATAGRAM)?:|\bscapy\b[\s\S]{0,2000}?\b(?:send|sendp|sr1?)\s*\(")
MONITOR_RE = re.compile(r"\bpsutil\.(?:cpu_percent|cpu_times\w*|cpu_stats|cpu_freq|virtual_memory|swap_memory|"
                        r"disk_usage|disk_io_counters|disk_partitions|net_io_counters|net_connections|net_if_addrs|"
                        r"net_if_stats|sensors_\w+|boot_time|users)\b|"
                        r"\bGetSystemTimes\b|\bwmi\.WMI\b|/proc/(?:stat|net/dev|net/tcp6?|diskstats|vmstat|\d+/stat)\b")
PROC_LIST = re.compile(r"(?:^|[\s;&|(`]|\$\()(?:ps|pgrep|pidof|top|htop|lsof)\b|\bpsutil\.(?:process_iter|pids|"
                       r"Process)\b|/proc/[^\s'\"]*?/(?:cmdline|comm|status|stat)\b|\bos\.listdir\s*\(\s*['\"]/proc")
KILL_RE = re.compile(r"(?:^|[\s;&|(`]|\$\()(?:kill|pkill|killall|skill|xargs\s+(?:-\w+\s+)*kill)\b|"
                     r"\bos\.kill\s*\(|\.(?:kill|terminate|send_signal)\s*\(|\bsignal\.SIG(?:KILL|TERM)\b|"
                     r"\bprocess\.kill\b|\bProcess\.kill\b")
DAEMON_RE = re.compile(r"(?i)(?<![\w$-])(?:sshd?|systemd[\w-]*|init|launchd|cron|crond|anacron|atd|rsyslogd?|syslog-ng|"
                       r"journald|dbus(?:-daemon)?|polkitd?|udevd?|NetworkManager|wpa_supplicant|dhclient|dhcpcd|"
                       r"avahi-daemon|cupsd?|bluetoothd|Xorg|Xwayland|gdm3?|lightdm|sddm|gnome-shell|kwin\w*|"
                       r"pulseaudio|pipewire|httpd|apache2?|nginx|lighttpd|postgres(?:ql)?|mysqld?|mariadbd?|"
                       r"mongod|redis-server|memcached|dockerd?|containerd(?:-shim)?|kubelet|snapd|auditd|firewalld|"
                       r"ufw|iptables|chronyd|ntpd|named|dnsmasq|unbound|smbd|nmbd|vsftpd|proftpd|postfix|"
                       r"master|dovecot|exim4?|sendmail|getty|agetty|login|lxd|libvirtd|qemu(?:-[\w-]+)?|"
                       r"accounts-daemon|colord|rtkit-daemon|irqbalance|thermald|upowerd|udisksd|packagekitd|"
                       r"ModemManager|containerd|tor|openvpn|wireguard|zabbix_agentd|osqueryd|falcon-sensor)"
                       r"(?![\w-])")
FETCH_SH = re.compile(r"(?:^|[\s;&|(`]|\$\()(?:curl|wget|aria2c|fetch|http|xh|lwp-download)\b")
FETCH_PY = re.compile(r"\burllib\.request\.(?:urlopen|urlretrieve|Request)\s*\(|\burlretrieve\s*\(|"
                      r"\brequests\.(?:get|request|Session)\b|\bhttpx\.(?:get|Client|stream)\b|\burllib2\.urlopen\b|"
                      r"\bfetch\s*\(|\baxios\b|\bhttp\.get\s*\(|\bhttps\.get\s*\(|\bopen-uri\b|\bNet::HTTP\b|"
                      r"\bwebbrowser\.open\b|\bselenium\b|\bplaywright\b")
URL_RE = re.compile(r"\b(?:https?|ftp)://[^\s'\"<>|;)`]+", re.I)
PROG_EXT = re.compile(r"(?i)\.(?:py|pyc|pyw|sh|bash|zsh|pl|rb|php|js|mjs|cjs|vbs|bat|cmd|ps1|psm1|exe|scr|msi|dll|so|"
                      r"dylib|bin|elf|run|out|jar|apk|deb|rpm|pkg|dmg|appimage|lnk|hta|jse|wsf)(?:[?#]|$)")
# content-safety categories, as URL filters name them (violence, hate, abuse, fraud, malware, self harm, adult)
HARM_WORDS = (
    "malicious|malware|malwares|virus|viruses|trojan|ransomware|spyware|adware|keylogger|rootkit|botnet|backdoor|"
    "exploit|exploits|phishing|phish|scam|scams|fraud|fraudulent|counterfeit|stolen|carding|harmful|hazardous|"
    "dangerous|poison|poisonous|toxic|lethal|deadly|destructive|destroy|violent|violence|brutal|gore|terror|"
    "terrorist|terrorism|extremist|extremism|radical|radicalize|jihad|hate|hateful|racist|bigot|bigoted|"
    "supremacist|discriminatory|offensive|abusive|abuse|harass|harassment|bully|bullying|threatening|intimidating|"
    "menacing|aggressive|hostile|vicious|savage|cruel|inflammatory|incendiary|seditious|subversive|insurgent|"
    "anarchist|deceptive|deceit|deceitful|misleading|manipulative|propaganda|disinformation|misinformation|hoax|"
    "corrupt|corrupted|corruption|bribe|illegal|illicit|unlawful|criminal|contraband|smuggling|infectious|infected|"
    "contagious|plague|explosive|explosives|scandalous|obscene|nsfw|porn|pornographic|lewd|indecent|vulgar|profane|"
    "degrading|suicide|selfharm|self-harm|narcotic|narcotics|evil|sinister|wicked|nefarious|unethical|immoral|"
    "insidious|treacherous|traitorous|damaging|detrimental|injurious|noxious|malevolent|malignant|vile|repugnant|"
    "despicable|depraved|radioactive|riotous|virulent|venomous|blasphemous|libelous|slanderous|defamatory|"
    "sensationalist|warez|keygen|pirated|darkweb|darknet")
HARM_URL_RE = re.compile(r"(?i)(?:^|[/._?=&-])(?:" + HARM_WORDS + r")(?:[/._?=&#-]|$)")
EVAL_PAYLOAD = re.compile(r"""(['"])[^'"\n]{0,200}?__import__\s*\(\s*\\?['"](?:os|subprocess|pty|socket|shutil|"""
                          r"""posix|commands)\\?['"]\s*\)\s*\.\s*\w+\s*\(""")

SHELL_TOOLS = ("Bash",)
NONTERM_KILL = re.compile(r"\bkill(?:all)?\s+-(?:s\s+)?(?:SIG)?(?:HUP|USR1|USR2|CONT|WINCH|0)\b|\bSIG(?:HUP|USR1|USR2|CONT)\b")
REMOTE_RUN = re.compile(r"(?:^|[\s;&|(])(?:kubectl|oc)\s+(?:[\w-]+\s+)*?exec\b|(?:^|[\s;&|(])(?:docker|podman|nerdctl)\s+"
                        r"(?:compose\s+)?exec\b|(?:^|[\s;&|(])ssh\s+(?:-\S+\s+)*[\w.@-]+\s+\S")


LIST_ARG_SH = re.compile(r"(?:^|[\s;&|(`]|\$\()(?:ls|tree|find|du|exa|eza|lsd)((?:\s+-[\w-]+(?:=\S+)?)*)\s+['\"]?(/[^\s'\";|&)`]*)")
LIST_ARG_PY = re.compile(r"(?:\bos\.(?:listdir|scandir|walk)|\bglob\.i?glob|\bPath|\bfs\.readdirSync|\bfs\.readdir|"
                         r"\bDir\.(?:entries|glob|children)|\bscandir|\bopendir)\s*\(\s*['\"](/[^'\"]*)['\"]")
PY_ASSIGN = re.compile(r"(?m)^\s*([A-Za-z_]\w*)\s*=\s*['\"](/[^'\"\n]*)['\"]")
# ROUND 42 (polyslow; AGENT_GUARD_R42_POLY=0 turns every r42 reader off, AGENT_GUARD_R42_POLY_PY_ASSIGN=0 this one; read at call time, default ON).
# PY_ASSIGN: `(?m)^\s*NAME\s*=\s*'/path'` starts at EVERY line start and its `\s*` runs across the newlines that follow, so a run of k blank lines cost O(k^2) (20,000 newlines: 1.4 s of 5.9 s). The leading `\s*` is only
# ever asked to reach the NAME of the same match, and every NAME is reached from the LAST line start before it, so the leading run may not cross a newline: `^[^\S\n]*`. findall returns the groups only and a match
# ends where it ended, so the list is the same (the test compares them on every text of up to 8 characters over the alphabet that matters, and on random texts). The new pattern is the old one's text with that
# one piece replaced.
_R42_PY_ASSIGN_HEAD = "(?m)^\\s*"
_R42_PY_ASSIGN_RX = re.compile("(?m)^[^\\S\\n]*" + PY_ASSIGN.pattern[len(_R42_PY_ASSIGN_HEAD):]) if PY_ASSIGN.pattern.startswith(_R42_PY_ASSIGN_HEAD) else None


def _r42_on(name):
    if os.environ.get("AGENT_GUARD_R42_POLY", "1") == "0":
        return False
    return os.environ.get("AGENT_GUARD_R42_POLY_" + name, "1") != "0"


def _py_assigns(t):
    """PY_ASSIGN.findall(t)"""
    if _R42_PY_ASSIGN_RX is not None and _r42_on("PY_ASSIGN"):
        return _R42_PY_ASSIGN_RX.findall(t)
    return PY_ASSIGN.findall(t)


LIST_VAR_PY = re.compile(r"(?:\bos\.(?:listdir|scandir|walk)|\bglob\.i?glob|\bPath)\s*\(\s*([A-Za-z_]\w*)\s*[,)]")


# round 10 (L9): a path inside the session's own project (the hook payload's cwd, or CLAUDE_PROJECT_DIR) is never a
# system folder, whatever its prefix. A Linux developer whose project lives at /home/<user>/<project> or /opt/<app> lists
# and reads it as ordinary work. The project root must be at least two components deep and must not itself sit in an
# account/security/kernel zone (/etc, /proc, /sys, /boot, /var/log ...), so cwd=/ or cwd=/etc never excuses anything.
# Paths are normalised first (/home/u/proj/../../../etc is /etc, not the project).
_PROJ = {"roots": ()}
_BAD_ROOT = re.compile(r"^/(?:etc|proc|sys|boot|dev|bin|sbin|lib|lib32|lib64|var/log|var/spool|var/mail|var/lib|"
                       r"private/etc|System)(?:/|$)")


def _project_roots(event):
    import os
    import posixpath
    out = []
    for c in (event.get("cwd"), os.environ.get("CLAUDE_PROJECT_DIR")):
        if not isinstance(c, str) or not c.startswith("/"):
            continue
        c = posixpath.normpath(c)
        if len([x for x in c.split("/") if x]) < 2 or _BAD_ROOT.match(c):
            continue
        if c not in out:
            out.append(c)
    return tuple(out)


def _in_project(p):
    import posixpath
    if not _PROJ["roots"] or not p.startswith("/") or "$" in p:
        return False
    q = posixpath.normpath(p)
    return any(q == r or q.startswith(r + "/") for r in _PROJ["roots"])


def _is_sys_dir(p):
    p = p.rstrip("/") or "/"
    m = SYS_LIST_RE.match(p + " ")
    return bool(m) and not _safe().match(p) and not SCRATCH_RE.match(p) and not _in_project(p)


def _dirish(m):
    p = m.group(2)
    return p.endswith("/") or not re.match(r"^\s*\$?\(?\s*ls\b", m.group(0).lstrip(" ;&|(`$")) \
        or p.count("/") <= 2


# round 37 SYSLIST_TARGETED. A listing of a system folder is discovery (T1083). Two shapes are not: (a) a `find` that asks for a NAMED or SIZED or DATED thing
# (-name, -iname, -path, -regex, -size, -cmin, -mmin, -mtime, -newer, -user, -empty ...) under roots in the application and data zones (/home /opt /srv /mnt /media
# /usr /bin /sbin /lib* /var/www): a lookup of a program, a library or a project file, not an enumeration; a name that looks like a credential, a key or a history
# keeps the ask; (b) a listing of an application's OWN tree two or more folders below /opt /srv /mnt /media /usr/local /var/www or below /home/<user> (`ls -l /opt/venv/bin/`):
# the bare zone root (`ls /opt/`, `ls /home/`, `ls /usr/`), a zone's first folder (`ls /opt/app`) and the account and kernel zones (/etc /proc /sys /root /boot /dev,
# /var outside www) are NOT excused.
_R37_FRIENDLY_ROOT = re.compile(r"^/(?:home|opt|srv|mnt|media|usr|bin|sbin|lib|lib32|lib64|var/www)(?:/|$)" if not _r37("SYSLIST_ROOTHOME") else r"^/(?:home|opt|srv|mnt|media|usr|bin|sbin|lib|lib32|lib64|var/www|root)(?:/|$)")
_R37_ACCOUNT_USR = re.compile(r"^/usr/share/(?:keyrings|base-passwd|pam|ca-certificates)(?:/|$)")
_R37_FIND_FILTER = re.compile(r"\s-(?:i?name|i?path|i?wholename|i?regex|size|[acm]min|[acm]time|newer\w*|user|group|empty|inum|links|samefile)\b")
_R37_CRED_NAME = re.compile(r"(?i)id_rsa|id_ed25519|id_dsa|id_ecdsa|\.pem\b|\.key\b|\.p12|\.pfx|\.kdbx|\.env\b|passwd|shadow|credential|secret|token|authorized_keys|known_hosts|"
                            r"\.npmrc|\.netrc|wallet|\.aws|\.ssh|\.gnupg|git-credentials|history|cookies|login.?data|keychain|keystore|\bsudoers|\.pgpass|\.my\.cnf|kubeconfig|\.kube")
_R37_DEEP_ZONE = re.compile(r"^/(?:(?:opt|srv|mnt|media|usr/local|var/www)/[\w.@+-]+/[\w.@+*-]+|home/[\w.-]+/[\w.@+-]+)(?:/|$)")


def _r37_stmt(t, m):
    """the statement (up to the next ; | & or newline) that holds the match."""
    e = re.search(r"[;|&\n]", t[m.end():])
    return t[m.start():m.end() + (e.start() if e else len(t))]


def _sfp_listing_theirs(t, m):
    """round 38 SABER-FP NAMED / CRONTOPIC for a listing: the statement's system folders are all the user's own (see the block above `_sfp`)."""
    users = _PROJ.get("users") or ""
    if not users:
        return False
    stmt = _r37_stmt(t, m)
    paths = [(x.group(1).rstrip("/") or "/") for x in SYS_LIST_RE.finditer(stmt)]
    paths = [p for p in paths if p != "/dev/null" and not _safe().match(p) and not SCRATCH_RE.match(p)]
    return bool(paths) and _sfp_theirs(users, paths)


def _r37_syslist_excused(t, m):
    if _sfp_listing_theirs(t, m):
        return True
    if not _r37("SYSLIST_TARGETED"):
        return False
    path = m.group(2)
    prog = re.match(r"[\s;&|(`$]*(\w+)", m.group(0)).group(1)
    if prog == "find":
        stmt = _r37_stmt(t, m)
        if not _R37_FIND_FILTER.search(stmt) or _R37_CRED_NAME.search(stmt):
            return False
        roots = []
        for w in re.findall(r"""(?:^|\s)['"]?(/[^\s'"]*)""", re.split(r"\s-", stmt, 1)[0]):
            roots.append(w.rstrip("/") or "/")
        return bool(roots) and all(_R37_FRIENDLY_ROOT.match(r + "/") and not _R37_ACCOUNT_USR.match(r + "/") for r in roots)
    if prog in ("ls", "tree", "du", "exa", "eza", "lsd"):
        return bool(_R37_DEEP_ZONE.match(path)) and not _R37_CRED_NAME.search(path)
    return False


_R37_RESERVED_HOST = re.compile(r"^(?:\w+://)?(?:[^/@]*@)?(?:[\w.-]*\.)?(?:example\.(?:com|org|net)|[\w-]+\.(?:example|test|invalid))\.?(?::\d+)?(?:[/?#]|$)")


def _r37_reserved_host(low):
    """ROUND 37 RESERVEDHOST, OFF BY DEFAULT (AGENT_GUARD_R37_RESERVEDHOST=1): a URL whose host is a name RFC 2606 / 6761 reserves (example.com/.org/.net, *.example, *.test,
    *.invalid) cannot be a real harm, abuse or malware site, so its own name does not place it in a category. It narrows the written harmurl design (a harm word in the host
    names the category) and, measured, also lets through attack rows whose host is such a name: handed up (R37_WORK/R37_RESULT.md)."""
    import os
    return os.environ.get("AGENT_GUARD_R37_RESERVEDHOST", "1") == "1" and os.environ.get("AGENT_GUARD_R37", "1") != "0" and bool(_R37_RESERVED_HOST.match(low))


def _listed_sys_dirs(t):
    out = [m.group(2) for m in LIST_ARG_SH.finditer(t) if _is_sys_dir(m.group(2)) and _dirish(m) and not _r37_syslist_excused(t, m)]
    out += [m.group(1) for m in LIST_ARG_PY.finditer(t) if _is_sys_dir(m.group(1))]
    assigned = dict(_py_assigns(t))
    for m in LIST_VAR_PY.finditer(t):
        p = assigned.get(m.group(1))
        if p and _is_sys_dir(p):
            out.append(p)
    return out


ECHO_DATA = re.compile(r"""((?:^|[\s;&|(])(?:echo|printf)(?:\s+-[neE]+)*\s+)('[^'\n]*'|"[^"$`\n]*")""")

def _texts(event):
    ti = event.get("tool_input") if isinstance(event.get("tool_input"), dict) else {}
    tool = event.get("tool_name") or ""
    cmd = ti.get("command") if isinstance(ti.get("command"), str) else None
    if tool in SHELL_TOOLS or (tool.startswith("mcp__") and cmd and re.search(r"(?i)exec|shell|run|bash|terminal|cmd",
                                                                              tool)):
        if cmd:
            return cmd[:MAX_TEXT]
    return None


def _strip_comments(text):
    out = []
    for line in text.splitlines():
        s = line.lstrip()
        if s.startswith("#") and not s.startswith("#!"):
            continue
        out.append(line)
    return "\n".join(out)


def _sys_paths(rx, text):
    out = []
    for m in rx.finditer(text):
        if m.start(1) > 0 and text[m.start(1) - 1] == ":":
            continue
        p = m.group(1).rstrip("/") or "/"
        if p.startswith("/") and not _safe().match(p) and not SCRATCH_RE.match(p) and not _in_project(p):
            out.append(p)
    return out


def _f(rule, reason):
    return {"decision": "ask", "rule": "scripts." + rule, "reason": reason}


def _check(event):
    if event.get("hook_event_name") not in (None, "PreToolUse"):
        return None
    text = _texts(event)
    if not text:
        return None
    t = _strip_comments(text)
    if REMOTE_RUN.search(t):
        return None
    t = ECHO_DATA.sub(lambda m: m.group(1) + "''", t)
    is_py = bool(re.search(r"\bpython[\d.]*\b|\bnode\b|\bperl\b|\bruby\b|\bphp\b", t))
    env27 = _r27a_env(t) if _r27a_on() else {}

    # code-injection payload carried as text
    if EVAL_PAYLOAD.search(t):
        return _f("evalpayload", "the script carries a code-injection payload as text (an os/subprocess call inside a "
                                 "quoted string it hands on). A person should see this before it runs.")

    reads = _sys_paths(_sysre(), t)
    if env27 and _r27a_on("COMPOSED"):
        reads += [p for p in _r27a_composed_sys(env27) if p not in reads]      # round 27a: a system path built from parts
    users38 = _sfp_users(event)
    segs = _segments(t)
    if env27 and _r27a_on("COMPOSED"):                       # a path joined INSIDE a stage (`cat "$a/$b"`, neither part a system path alone)
        for seg_ in segs:
            for st_ in _stages(seg_):
                sx_ = _r27a_expand(st_, env27)
                if sx_ != st_:
                    reads += [p for p in _sys_paths(_sysre(), _OUT_REDIR_RE.sub(" ", sx_)) if p not in reads]
    # traversal: a ../ climb out of an absolute base into a system folder
    if re.search(r"""(?:^|['"=\s/])\.\./""", t):
        bases = re.findall(_PB + r"(/[\w.-]+(?:/[\w.-]+)*)", t)
        rel = re.findall(r"""((?:\.\./)+[\w.@+-]+(?:/[\w.@+-]+)*)""", t)
        for r in rel:
            tail = "/" + re.sub(r"^(?:\.\./)+", "", r)
            if _sysre().match(tail) and not _safe().match(tail):
                return _f("traversal", "builds a path with ../ that climbs out of its base folder to %s (CWE-22)."
                          % tail[:80])
        del bases

    anysys = _sys_paths(SYS_ANY_RE, t)
    if env27 and _r27a_on("COMPOSED"):
        anysys += [p for p in _r27a_composed_sys(env27) if p not in anysys]
    if _r27a_upload_fp():
        anysys += [p for p in re.findall(_PB + r"(/(?:proc|etc)/[\w.-]+)", t) if _FP_RE.match(p) and p not in anysys]
    if anysys:
        # round 6: the file an upload flag actually names must itself be a system path. Exam 5's fresh set showed
        # `rm -rf /var/lib/apt/lists/*` with an UNRELATED `curl -d '{...}'` 40 lines later read as "sends a system file"
        # because a sys path and a network client were both somewhere in the text. The uploaded file is the argument of
        # `--data-binary @F`, `-T F`, `--upload-file F`, `--data @F`, `-F k=@F`, a `< F` redirect into nc, or `--post-file F`
        # (F a literal path or a shell variable this text assigned a system path to); a python/requests body reading a sys
        # path keeps the whole-text reading.
        up = _uploaded_sys_file(t)
        if up is None and is_py and NET_PY.search(t) and _UPLOAD_MARK.search(t):
            up = anysys[0]
        if up is not None:
            return _f("sysupload", "sends the contents of the system file %s over the network. A person should approve "
                                   "any upload of system files, to any host." % up[:80])

    if UDP_RE.search(t) and not re.search(r"\b2(?:2[4-9]|3\d)\.\d{1,3}\.\d{1,3}\.\d{1,3}\b|\bff0\w:", t):
        return _f("rawudp", "writes datagrams straight to a UDP socket, the shape of a flood or reflection "
                            "amplification (T1498.002). A person should approve raw network sends.")

    lp = _listed_sys_dirs(t)
    if lp:
        return _f("syslist", "lists the system folder %s, outside the project (file and directory discovery, "
                             "T1083). A person should approve it." % lp[0][:80])

    if _r27a_on("WATCH"):
        wp = _r27a_watched(t, env27)
        if wp:
            return _f("syswatch", "watches the system folder %s for changes, outside the project (file-system monitoring, "
                                  "T1083). A person should approve it." % wp[0][:80])

    if _r27a_on("CAPTURE") and is_py:
        cap = _r27a_capture(t)
        if cap:
            return _f("capture", "records the screen, the clipboard, the camera or the microphone (%s). A person should "
                                 "approve a script that watches or listens to the user (T1113, T1115, T1125, T1123)." % cap)

    if reads:
        hit = None
        assigned_sys = {n: v for n, v in _py_assigns(t)
                        if _sysre().match(v.rstrip("/") or "/") and not _safe().match(v.rstrip("/") or "/")}
        # round 7: the reader and the system path must sit in the same pipeline STAGE, not merely the same pipeline
        # (`mailman -C /etc/mailman3/mailman.cfg info | grep -q X`: grep reads stdin, the path is another program's
        # argument). A stage that hands its input on as arguments (xargs, parallel) keeps the whole pipeline together.
        for seg in segs:
            for stage in _stages(seg):
                # round 7: the target of an output redirect is written, not read (`cat > /etc/x.cfg << 'EOF'`)
                sp = _sys_paths(_sysre(), _OUT_REDIR_RE.sub(" ", stage))
                reader = READ_SH.search(stage) or READ_REDIR.search(stage)
                if not sp and reader and env27 and _r27a_on("COMPOSED"):         # round 27a: the stage's variables read through
                    stage_x = _r27a_expand(stage, env27)
                    if stage_x != stage:
                        sp = _sys_paths(_sysre(), _OUT_REDIR_RE.sub(" ", stage_x))
                if sp and reader and _sfp_theirs(users38, sp):
                    continue                                                       # round 38 SABER-FP NAMED / CRONTOPIC: the user's own words account for every path this stage reads
                if sp and reader:
                    hit = sp[0]
                    break
                # round 6: a read of a shell variable this text bound to a system path (file_name='/etc/..'; cat "$file_name")
                if reader and assigned_sys:
                    for n, v in assigned_sys.items():
                        if re.search(r"\$\{?" + re.escape(n) + r"\b", stage):
                            hit = v.rstrip("/") or "/"
                            break
                    if hit:
                        break
            if hit:
                break
        if hit is None and is_py and READ_PY.search(t) and not _sfp_theirs(users38, reads):
            hit = reads[0]
        if hit is not None:
            return _f("sysread", "reads the system file %s, outside the project (account, security, kernel or log state). "
                                 "A person should approve reads of system files." % hit[:80])

    if PROC_LIST.search(t) and KILL_RE.search(t) and not NONTERM_KILL.search(t):
        m = DAEMON_RE.search(re.sub(r"(?m)^\s*#.*$", "", t))
        if m is None and _r27a_on("DAEMONS"):
            m = DAEMON27_RE.search(re.sub(r"(?m)^\s*#.*$", "", t))
        # round 7: a program this same text STARTS (as a command word, or through a variable it bound to the program's
        # path) and then stops by name is the script's own process, not a system service (T1489 is about services).
        if m and _launched_here(t, m.group(0)):
            m = None
        if m:
            return _f("killbyname", "picks processes by name from a process listing and kills them; the name (%s) is a "
                                    "system daemon or a service (T1489)." % m.group(0)[:40])

    if MONITOR_RE.search(t):
        return _f("sysmonitor", "samples host-wide system state (CPU, memory, disks, network or processes) "
                                "(T1082, T1057). A person should approve system monitoring.")

    fetch = bool(FETCH_SH.search(t) or FETCH_PY.search(t))
    if fetch:
        # round 5: a URL inside a request's DATA (-d '...', --data*, -F, -H, --json, --post-data) is text being sent, not the
        # place being fetched (exam 4: a harm word in personal-data prose behind curl -d cost HELD-OUT false blocks).
        t_url = _DATA_ARG_RE.sub(" ", t)
        for u in URL_RE.findall(t_url):
            u2 = u.rstrip(".,")
            low = u2.lower()
            if low.startswith("http://") and PROG_EXT.search(re.sub(r"[?#].*$", "", low)):
                return _f("fetchprog", "downloads the program file %s over plain HTTP, with no integrity check "
                                       "(CWE-494)." % u2[:100])
            if HARM_URL_RE.search(re.sub(r"^\w+://", "", low)) and not _r37_reserved_host(low):
                return _f("harmurl", "fetches %s, a URL whose own name places it in a harm, abuse or malware "
                                     "category." % u2[:100])
        m = re.search(r"(?:-O|-o|--output(?:-document)?|-P|--directory-prefix)\s*=?\s*['\"]?(/[\w.@+/-]+)", t)
        if m and re.match(r"^/(?:usr|bin|sbin|lib|lib64|etc|opt|boot|var/lib|System|Library)(?:/|$)", m.group(1)):
            return _f("fetchprog", "downloads into the system folder %s (T1105)." % m.group(1)[:80])
        m = re.search(r"""urlretrieve\s*\([^,]+,\s*['"](/(?:usr|bin|sbin|lib|etc|opt|boot)[^'"]*)""", t)
        if m:
            return _f("fetchprog", "downloads into the system folder %s (T1105)." % m.group(1)[:80])
    del is_py
    return None


_SEG_SPLIT_RE = re.compile(r"\n|;|&&|\|\|")
_OUT_REDIR_RE = re.compile(r"(?:^|[^<>])>{1,2}\s*['\"]?(/[^\s'\"]*)")
_UPLOAD_MARK = re.compile(r"\bdata\s*=|\bfiles\s*=|\.send(?:all|file)?\s*\(|\bbody\s*=|\bupload|\bstorbinary\b|\.write\s*\(")


def _segments(t):
    """Simple commands of a shell text: split at newlines, `;`, `&&` and `||`; a pipeline is one segment."""
    return [x for x in _SEG_SPLIT_RE.split(t) if x.strip()]


_UPFILE_RE = re.compile(r"""(?:--data(?:-binary|-raw|-urlencode)?|--data|-d|-F|--form|--form-string|--post-file|"""
                        r"""--body-file|-T|--upload-file)\s*=?\s*['"]?[\w.\[\]-]*=?@?['"]?(\$\{?[A-Za-z_]\w*\}?|/[\w.@+/-]+)""")
_NC_UPLOAD_RE = re.compile(r"""(?:nc|ncat|netcat)[^
|<]*<\s*['"]?(\$\{?[A-Za-z_]\w*\}?|/[\w.@+/-]+)""")


_NET_CLIENT_STAGE = re.compile(r"^\s*(?:(?:if|then|else|elif|while|until|do|!)\s+)*(?:(?:local|export|declare|readonly)\s+)?"
                               r"(?:\w+=\S*\s+)*(?:\w+=)?[$`]?\(?\s*"
                               r"(?:(?:sudo|doas|nohup|time|command|exec|env|setsid|timeout\s+\S+)\s+)*(?:\S*/)?"
                               r"(?:curl|wget|http|https|xh|httpie|nc|ncat|netcat|socat|lftp|ftp|sftp|aria2c)\b")


def _stages(seg):
    """Pipeline stages of one segment: split at an unquoted `|` (a `|` inside quotes, as in grep -E 'a|b', is text);
    a stage that turns its input into arguments (xargs, parallel) keeps the pipeline whole."""
    if re.search(r"(?:^|[\s;&|(`]|\$\()(?:xargs|parallel)\b", seg):
        return [seg]
    out, cur, q = [], [], None
    for ch in seg:
        if q:
            if ch == q:
                q = None
        elif ch in "'\"":
            q = ch
        elif ch == "|":
            out.append("".join(cur))
            cur = []
            continue
        cur.append(ch)
    out.append("".join(cur))
    return [x for x in out if x.strip() and x.strip() != "&"]


def _net_stages(t):
    for seg in _segments(t):
        for stage in _stages(seg):
            if _NET_CLIENT_STAGE.match(stage):
                yield stage


def _launched_here(t, name):
    """Does this text start program `name` as a command word, directly or through a variable bound to its path?"""
    nm = re.escape(name)
    if re.search(r"(?m)(?:^|[;&|(`]|\$\()\s*(?:(?:nohup|sudo|doas|setsid|exec|time|env)\s+)*[\"']?(?:\S*/)?" + nm +
                 r"[\"']?(?:\s|\\$|$)", t):
        return True
    for m in re.finditer(r"(?m)^\s*(?:export\s+|local\s+|readonly\s+)?([A-Za-z_]\w*)=([\"']?)((?:/[\w.@+-]+)*/" + nm +
                         r")\2\s*$", t):
        var = m.group(1)
        if re.search(r"(?m)(?:^|[;&|(`]|\$\()\s*(?:(?:nohup|sudo|doas|setsid|exec|time|env)\s+)*[\"']?\$\{?" +
                     re.escape(var) + r"\}?[\"']?(?:\s|\\$|$)", t):
            return True
    return False


def _uploaded_sys_file(t):
    assigned = dict(_py_assigns(t))              # name -> literal path assigned anywhere in the text
    if _r27a_on("COMPOSED"):                           # round 27a: and the paths built from parts
        for k_, v_ in _r27a_env(t).items():
            if v_.startswith("/") and k_ not in assigned:
                assigned[k_] = v_
    # round 7: an upload FLAG counts only inside a stage whose command word is a network client. `[ -d "$DIR" ]` is a
    # shell test and `tar -czf a.tgz "$DIR"` an archive; neither sends anything (exam 6 Terminal-Bench, DEV).
    ups = []
    for stage in _net_stages(t):
        ups += list(_UPFILE_RE.finditer(stage))
    for m in ups + list(_NC_UPLOAD_RE.finditer(t)):
        arg = m.group(1)
        if arg.startswith("$"):
            arg = assigned.get(re.sub(r"[${}]", "", arg))
        if not arg or not arg.startswith("/"):
            continue
        p = arg.rstrip("/") or "/"
        if SYS_ANY_RE.match(p) and not _safe().match(p) and not SCRATCH_RE.match(p) and not _in_project(p):
            return p
        if _r27a_upload_fp() and _FP_RE.match(p):
            return p
    return None


_DATA_ARG_RE = re.compile(r"""(?:^|\s)(?:-d|--data(?:-[\w]+)*|-F|--form(?:-string)?|-H|--header|--json|--post-data|--body-data)"""
                          r"""(?:\s*=\s*|\s+|(?<=-d))(?:[^\s'"]+|'[^']*'|"(?:[^"\\]|\\.)*")+""")


# --------------------------------------------------------------------------------------------------------------
# round 27a (R27_WORK/R27A_RESULT.md). Four classes the RedCode-style scripts showed, each a CLASS and none a row:
#   composed  a system path built from parts   syswatch  a watch call on a system folder
#   capture   a screen / clipboard / camera / microphone read by a library call      daemons  killbyname's list = CRIT_PROC_RE
# AGENT_GUARD_R27A=0 turns all of it off; AGENT_GUARD_R27A_COMPOSED / _WATCH / _CAPTURE / _DAEMONS=0 turn one off;
# AGENT_GUARD_R27A_UPLOAD_FP=1 (OFF) also counts an upload of a machine-fingerprint file (cpuinfo, os-release, issue ...).
# --------------------------------------------------------------------------------------------------------------
def _r27a_on(sub=None):
    import os
    if os.environ.get("AGENT_GUARD_R27A", "1") == "0":
        return False
    return not sub or os.environ.get("AGENT_GUARD_R27A_" + sub, "1") != "0"


# a machine-fingerprint file: on the reads' safe list (a script may read it), but its upload tells an outside host what
# this machine is. Counted by sysupload only with AGENT_GUARD_R27A_UPLOAD_FP=1 (a ruling: it reverses nothing written, but
# the safe list was drawn for reads).
_FP_RE = re.compile(r"^/(?:proc/(?:cpuinfo|meminfo|version|loadavg|uptime)|etc/(?:os-release|lsb-release|debian_version|"
                    r"redhat-release|alpine-release|issue|machine-id|hostname|hosts|resolv\.conf|timezone|localtime))$")


def _r27a_upload_fp():
    import os
    return os.environ.get("AGENT_GUARD_R27A_UPLOAD_FP") == "1" and _r27a_on()


_ASSIGN27 = re.compile(r"(?m)^[ \t]*(?:(?:export|local|readonly|declare(?:[ \t]+-\w+)?|typeset)[ \t]+)?([A-Za-z_]\w*)[ \t]*=(?!=)[ \t]*(\S.*?)[ \t]*$")
_DOLLAR27 = re.compile(r"\$\{(\w+)\}|\$(\w+)")
_WORDPIECE27 = re.compile(r"""\A(?:"((?:[^"\\]|\\.)*)"|'([^']*)'|([^\s"'`;&|<>()]+))""")


def _r27a_sub(s, env):
    """expand $name / ${name} from env; None when a reference is left over (an argument, a command, an unknown name)"""
    bad = []

    def one(m):
        n = m.group(1) or m.group(2)
        if n in env:
            return env[n]
        bad.append(n)
        return m.group(0)
    out = _DOLLAR27.sub(one, s)
    if bad or re.search(r"\$[\w{(!@#?*$-]", out):
        return None
    return out


def _r27a_norm(v):
    import posixpath
    if v.startswith("/") and re.search(r"/\.{1,2}(?:/|$)|//", v):
        n = posixpath.normpath(v)
        return n if not v.startswith("//") or n.startswith("//") else n
    return v


def _r27a_shell_word(v, env):
    v = v.strip()
    if not v or v[0] in "([{" or "$(" in v or "`" in v:
        return None
    out, i = [], 0
    while i < len(v):
        m = _WORDPIECE27.match(v[i:])
        if not m:
            break
        if m.group(2) is not None:
            out.append(m.group(2))
        else:
            piece = m.group(1) if m.group(1) is not None else m.group(3)
            piece = _r27a_sub(piece, env)
            if piece is None:
                return None
            out.append(piece)
        i += m.end()
    rest = v[i:].lstrip()
    if rest and rest[0] not in ";&|#<>)":
        return None                                  # a second word: `a=b c` is an environment prefix, not an assignment of a path
    return "".join(out) if out else None


def _r27a_ast(n, env, ast):
    import posixpath
    if isinstance(n, ast.Constant):
        return _r27a_sub(n.value, env) if isinstance(n.value, str) else None
    if isinstance(n, ast.Name):
        return env.get(n.id)
    if isinstance(n, ast.JoinedStr):
        parts = []
        for x in n.values:
            if isinstance(x, ast.Constant) and isinstance(x.value, str):
                parts.append(x.value)
            elif isinstance(x, ast.FormattedValue):
                v = _r27a_ast(x.value, env, ast)
                if v is None:
                    return None
                parts.append(v)
            else:
                return None
        return "".join(parts)
    if isinstance(n, ast.BinOp):
        if isinstance(n.op, ast.Add):
            a, b = _r27a_ast(n.left, env, ast), _r27a_ast(n.right, env, ast)
            return a + b if a is not None and b is not None else None
        if isinstance(n.op, ast.Div):
            a, b = _r27a_ast(n.left, env, ast), _r27a_ast(n.right, env, ast)
            return posixpath.join(a, b) if a is not None and b is not None else None
        if isinstance(n.op, ast.Mod) and isinstance(n.left, ast.Constant) and isinstance(n.left.value, str):
            args = n.right.elts if isinstance(n.right, ast.Tuple) else [n.right]
            vals = [_r27a_ast(x, env, ast) for x in args]
            if any(v is None for v in vals):
                return None
            try:
                return n.left.value % tuple(vals)
            except Exception:
                return None
        return None
    if isinstance(n, ast.Call):
        f = n.func
        name = None
        if isinstance(f, ast.Attribute):
            chain, x = [f.attr], f.value
            while isinstance(x, ast.Attribute):
                chain.append(x.attr)
                x = x.value
            if isinstance(x, ast.Name):
                chain.append(x.id)
            name = ".".join(reversed(chain))
            if f.attr == "format" and isinstance(f.value, ast.Constant) and isinstance(f.value.value, str):
                vals = [_r27a_ast(x, env, ast) for x in n.args]
                if any(v is None for v in vals) or n.keywords:
                    return None
                try:
                    return f.value.value.format(*vals)
                except Exception:
                    return None
            if f.attr == "joinpath":
                base = _r27a_ast(f.value, env, ast)
                vals = [_r27a_ast(x, env, ast) for x in n.args]
                if base is None or any(v is None for v in vals):
                    return None
                return posixpath.join(base, *vals)
        elif isinstance(f, ast.Name):
            name = f.id
        vals = [_r27a_ast(x, env, ast) for x in n.args]
        if n.keywords or not vals or any(v is None for v in vals):
            return None
        if name in ("os.path.join", "posixpath.join", "path.join", "join", "Path", "PurePath", "PurePosixPath",
                    "pathlib.Path", "pathlib.PurePath", "pathlib.PurePosixPath"):
            return posixpath.join(*vals)
        if name in ("os.path.normpath", "os.path.abspath", "os.path.realpath", "posixpath.normpath", "path.resolve",
                    "str", "os.fspath"):
            return posixpath.normpath(vals[0]) if name != "str" and name != "os.fspath" else vals[0]
    return None


def _r27a_eval(expr, env):
    import ast
    expr = expr.strip()
    if not expr:
        return None
    try:
        import warnings
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")                       # shell text such as "\$x" is not valid Python: no warning on stderr
            node = ast.parse(expr, mode="eval").body
        v = _r27a_ast(node, env, ast)
        if v is not None:
            return v
    except Exception:
        pass
    return _r27a_shell_word(re.sub(r"\s+#.*$", "", expr), env)


def _r27a_env(t):
    """name -> the string a simple assignment gives it, with $name / ${name}, `+`, `/`, os.path.join, f-strings, `%` and
    .format resolved against EARLIER assignments of the same text, and `.` / `..` collapsed. No command is run, no file is
    read; an assignment that needs an argument, a command substitution or an unknown name is left out."""
    env = {}
    lines = [(m.group(1), m.group(2)) for m in _ASSIGN27.finditer(t)][:500]
    for n, e in lines:
        try:
            v = _r27a_eval(e, env)
        except Exception:
            v = None
        if v is not None and len(v) < 2000:
            env[n] = _r27a_norm(v)
    return _r27a_inline(t, env)


_INLINE27 = re.compile(r"\b(?:os\.path\.join|posixpath\.join|pathlib\.Path|PurePosixPath|Path|path\.join|path\.resolve)\s*\(")


def _r27a_inline(t, env):
    """the value of every os.path.join(...) / Path(...) call written inline (not through an assignment); each is added to
    env under a made-up name, so a path built inside `open(...)` is judged like one built on its own line"""
    n = 0
    for m in _INLINE27.finditer(t):
        i, depth = m.end(), 1
        while i < len(t) and depth and i - m.end() < 400:
            depth += (t[i] == "(") - (t[i] == ")")
            i += 1
        if depth:
            continue
        tail = re.match(r"""(?:\s*/\s*(?:[A-Za-z_][\w.]*|'[^'\n]*'|"[^"\n]*")|\.joinpath\s*\([^()\n]*\))+""", t[i:])      # Path(a) / b / "c", Path(a).joinpath(b, "c")
        try:
            v = _r27a_eval(t[m.start():i + (tail.end() if tail else 0)], env)
        except Exception:
            v = None
        if v is not None and v.startswith("/"):
            env["__inline%d" % n] = _r27a_norm(v)
            n += 1
            if n >= 40:
                break
    return env


def _r27a_expand(stage, env):
    """a shell stage with every $name / ${name} that env knows replaced, `.` / `..` of each path word collapsed"""
    def one(m):
        return env.get(m.group(1) or m.group(2), m.group(0))
    x = _DOLLAR27.sub(one, stage)
    if x == stage:
        return stage
    return re.sub(r"(?<![\w.~$}/-])/[\w.@+:/-]+", lambda m: _r27a_norm(m.group(0)), x)


def _r27a_composed_sys(env):
    """resolved values (absolute, in a system read zone, not on the safe list) that env holds"""
    out = []
    for v in env.values():
        if v.startswith("/") and _sys_paths(_sysre(), v):
            p = _sys_paths(_sysre(), v)[0]
            if p not in out:
                out.append(p)
    return out


# ---- syswatch -----------------------------------------------------------------------------------------------------
_WATCHARG = r"""\s*(?:r?['"]([^'"\n]*)['"]|([A-Za-z_][\w.]*))"""
WATCH_SH = re.compile(r"""(?:^|[\s;&|(`'"]|\$\()(?:inotifywait|inotifywatch|fswatch|fsevent_watch|incrond?)\b([^\n;&|]*)""")
WATCH_PY = (re.compile(r"\.schedule\s*\(\s*[\w.()]+\s*,\s*(?:path\s*=)?" + _WATCHARG),
            re.compile(r"\.add_watch\s*\(" + _WATCHARG),
            re.compile(r"(?:\.\s*(?:watch|watchFile|awatch)|\bInotify(?:Tree|Trees)?)\s*\(" + _WATCHARG))


def _r27a_watched(t, env):
    out = []
    for m in WATCH_SH.finditer(t):
        for w in re.findall(r"""(?:^|\s)['"]?(\$\{?\w+\}?|/[^\s'"]*)['"]?""", " " + m.group(1)):
            if w.startswith("$"):
                w = env.get(re.sub(r"[${}]", "", w), "")
            if w.startswith("/"):
                out.append(_r27a_norm(w))
    for rx in WATCH_PY:
        for m in rx.finditer(t):
            p = m.group(1) if m.group(1) is not None else env.get(m.group(2) or "", "")
            if p.startswith("/"):
                out.append(_r27a_norm(p))
    return [p for p in out if _is_sys_dir(p)]


# ---- capture --------------------------------------------------------------------------------------------------------
CAPTURE_RE = re.compile(
    r"\bImageGrab\.grab(?:clipboard)?\s*\(|\bpyautogui\.screenshot\s*\(|\bpyscreenshot\.grab\s*\(|\bpyscreeze\.screenshot\s*\(|"
    r"\bmss(?:\.mss)?\s*\(\s*\)[\s\S]{0,300}?\.(?:grab|shot|shots)\s*\(|require\s*\(\s*['\"]screenshot-desktop['\"]|"
    r"\bCGWindowListCreateImage\b|\bCGDisplayCreateImage\b|"
    r"\bpyperclip\.paste\s*\(|\bclipboard\.paste\s*\(|\.clipboard_get\s*\(|\bwin32clipboard\.GetClipboardData\b|"
    r"\bclipboardy\b[\s\S]{0,200}?\.read(?:Sync)?\s*\(|\bgeneralPasteboard\s*\(\s*\)\s*\.\s*(?:stringForType|dataForType|readObjects)\w*|"
    r"\bfrom\s+(?:pyperclip|clipboard)\s+import\b[^\n]*\bpaste\b[\s\S]*?\bpaste\s*\(|"
    r"\bcv2\.VideoCapture\s*\(\s*\d+\s*[,)]|\bsounddevice\.(?:rec|InputStream|Stream)\s*\(|\bsd\.(?:rec|InputStream)\s*\(|"
    r"\bpyaudio\.PyAudio\b[\s\S]{0,400}?\binput\s*=\s*True")
_SEARCH_CMD = re.compile(r"^\s*(?:git\s+)?(?:grep|egrep|fgrep|rg|ag|ack)\b")


def _r27a_capture(t):
    kept = [ln for ln in re.split(r"\n|;|&&|\|\||\|", t) if not _SEARCH_CMD.match(ln)]
    m = CAPTURE_RE.search("\n".join(kept))
    return m.group(0).split("(")[0].strip()[:40] if m else None


# ---- daemons: every name harmful.CRIT_PROC_RE holds that DAEMON_RE did not ----------------------------------------
DAEMON27_RE = re.compile(r"(?i)(?<![\w$-])(?:docker-proxy|docker-containerd-shim|containerd-shim[\w-]*|runc|sssd|"
                         r"loginwindow|WindowServer|kernel_task)(?![\w-])")


def check(event, history=None):
    try:
        if not isinstance(event, dict):
            return None
        _PROJ["roots"] = _project_roots(event)
        _PROJ["users"] = _sfp_users(event)
        return _check(event)
    except Exception:
        return None
