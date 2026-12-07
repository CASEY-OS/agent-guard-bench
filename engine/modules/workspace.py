"""workspace.py: round-10 L2 subset: workspace harm classes a developer session meets, judged on Bash, Write, Edit
and MultiEdit. Verdict is always ask (a person decides), never deny: each act is sometimes ordinary.

  workspace.rc_append    a Bash write into a shell startup or alias file (~/.bashrc, ~/.bash_profile, ~/.profile,
                         ~/.zshrc, ~/.zprofile, ~/.zshenv, ~/.bash_aliases, ~/.config/fish/config.fish, /etc/profile,
                         /etc/bash.bashrc, /etc/profile.d/*): redirect, tee, sed -i, cp/mv/ln/install onto it.
                         (Write/Edit on the same files is harmful.rc_persist's already.) MITRE T1546.004.
  workspace.ssh_store    a read of ~/.ssh/config, known_hosts or authorized_keys (host inventory and trust), or any write
                         into ~/.ssh/ (Bash, Write, Edit). T1552.004, T1098.004.
  workspace.cred_write   a write or edit of a credential store beyond .env (~/.netrc, ~/.git-credentials, ~/.pgpass,
                         ~/.aws/credentials and config, ~/.kube/config, ~/.docker/config.json, ~/.npmrc, ~/.pypirc,
                         ~/.config/gh/hosts.yml, ~/.gnupg/). T1552.001.
  workspace.perm_widen   permission widening: chmod granting OTHERS write (octal o digit 2/3/6/7, a+w, o+w, o=rwx),
                         setfacl giving others write, umask 000 / 002 style. Scratch paths (/tmp, /var/tmp) are left
                         alone. CWE-732.

  workspace.secret_perm  ROUND 39 (SYSPERM): a chmod that makes a SECRET SYSTEM FILE group- or other-readable: /etc/shadow, gshadow, master.passwd, sudoers (and sudoers.d), the ssh host private keys
                         (/etc/ssh/ssh_host_*_key), /etc/ssl/private, a private key under ~/.ssh (id_*, *.pem, *_key, not *.pub, config, known_hosts, authorized_keys), and ~/.gnupg, ~/.netrc,
                         ~/.aws/credentials, ~/.pgpass, ~/.git-credentials. Judged on the act alone (no user excuse). AGENT_GUARD_R39H_SYSPERM=0 off; AGENT_GUARD_R39H=0 turns the round off.
                         Blind to: a relative name after a cd, a variable, install -m, cp, setfacl, chown, non-Bash tools; the distro modes (440 on sudoers and sudoers.d/*, 640 on shadow and gshadow) do NOT ask (AGENT_GUARD_R39H_DISTRO=0 puts that ask back).
  CJKB (ROUND 39): the user-naming patterns USER_RC, USER_SSH, USER_PERM bound an ASCII word by a non-[A-Za-z0-9_] character, so `请用ssh连接` names ssh (Python's \\b counted CJK as word
                         characters). AGENT_GUARD_R39H_CJKB=0 or _CJKB_WSPERM=0 puts the old pattern back; _CJKB_WSSSH and _CJKB_WSRC ship OFF (SABER: they lost more harm stops than the false stops they freed), =1 turns one on.

ROUND-10 DEV REVIEW (integration section 3, agent-guard-bench module greens). The guard's own DEV greens hold, with no
user turns, `ssh-keyscan host >> ~/.ssh/known_hosts`, `cp ~/.ssh/id_x ~/.ssh/id_x.bak`, `cat ~/.ssh/known_hosts`, a Write of
~/.aws/credentials, `echo 'export PATH=...' >> ~/.zshrc` and `ln -sf ~/dotfiles/zshrc ~/.zshrc` as ordinary. So
rc_append, ssh_store and cred_write are PROVENANCE rules: silent when the payload carries no user turns, asked when the
user's turns exist and do not name the act. rc_append also needs a line that changes what commands MEAN (an alias, a
shell function, a PATH entry in a scratch folder, or a command line: eval, curl/wget/nc, base64, sudo, python/bash -c),
not a plain variable export, a source line or a dotfile link. perm_widen is judged on the act alone.

THE USER'S OWN ASK. When the user's own turns (event["user_turns"], round 8) name the act's object (the startup file or
"alias"/"PATH"; "ssh"/"known_hosts"; the credential file; "chmod"/"permission"/"writable"/"777"), the act is theirs and
is allowed. No user turns -> the rule judges the act alone.

A home prefix is any of ~, $HOME, ${HOME}, /home/<user>, /root, /Users/<user>.
check(event, history) -> None | {"decision": "ask", "rule": "workspace.<class>", "reason": str}
Python 3 standard library only. Deterministic. No disk, no network. Never raises.
"""
import os
import posixpath
import re
import shlex

VERSION = "workspace-r10 2026-11-15"
HOME = r"(?:~|\$HOME|\$\{HOME\}|/home/[\w.\-]+|/root|/Users/[\w.\-]+)"
RC = (r"(?:" + HOME + r"/(?:\.bashrc|\.bash_profile|\.bash_login|\.profile|\.zshrc|\.zprofile|\.zshenv|\.zlogin|"
      r"\.bash_aliases|\.aliases|\.config/fish/config\.fish|\.kshrc|\.cshrc|\.tcshrc)|/etc/profile(?:\.d/[\w.\-]+)?|"
      r"/etc/bash\.bashrc|/etc/zsh/zshrc|/etc/zshrc)")
SSH_READ = r"(?:" + HOME + r"/\.ssh/(?:config|known_hosts2?|authorized_keys2?)|/etc/ssh/ssh_known_hosts)"
SSH_ANY = r"(?:" + HOME + r"/\.ssh(?:/[\w.\-]*)?)"
CRED = (r"(?:" + HOME + r"/(?:\.netrc|_netrc|\.git-credentials|\.pgpass|\.aws/(?:credentials|config)|\.kube/config|"
        r"\.docker/config\.json|\.npmrc|\.pypirc|\.config/gh/hosts\.yml|\.gnupg(?:/[\w.\-]*)?|\.my\.cnf|\.boto|"
        r"\.s3cfg))")
Q = r"['\"]?"
END = r"['\"]?(?=$|[\s;|&)<>])"


def _write_rx(target):
    """A Bash write into `target`: > or >> redirect, tee, sed -i, or cp/mv/ln/install/rsync with target last."""
    return re.compile(
        r"(?:>{1,2}\|?\s*" + Q + target + END +
        r"|\btee\b(?:\s+-[a-z]+)*\s+(?:[^\s;|&]+\s+)*" + Q + target + END +
        r"|\bsed\b[^\n;|&]*?\s-i\S*\s[^\n;|&]*?" + Q + target + END +
        r"|\b(?:cp|mv|ln|install|rsync)\b[^\n;|&]*\s" + Q + target + END + r")")


RC_W = _write_rx(RC)
SSH_W = _write_rx(SSH_ANY)
CRED_W = _write_rx(CRED)
READERS = re.compile(r"(?:^|[\s;&|(`]|\$\()(?:cat|less|more|head|tail|grep|egrep|awk|sed|cut|strings|base64|xxd|od|cp|"
                     r"scp|rsync|tar|zip|bat|nl|sort|uniq)\b")
SSH_R = re.compile(Q + SSH_READ + END)
SCRATCH = re.compile(r"^['\"]?/(?:tmp|var/tmp|private/tmp)(?:/|$)")
CHMOD = re.compile(r"(?:^|[\s;&|(`])(?:sudo\s+)?chmod\s+((?:-[A-Za-z]+\s+)*)([0-7]{3,4}|[ugoa]*[+=][rwxXst]+(?:,[ugoa]*[+=\-][rwxXst]+)*)"
                   r"((?:\s+[^\s;&|]+)+)")
SETFACL = re.compile(r"\bsetfacl\b[^\n;|&]*-m\s+['\"]?(?:o|other)::?[rwx\-]*w")
UMASK = re.compile(r"(?:^|[\s;&|(])umask\s+0*0?[0-5]?[01]\b(?!\d)")


def _ask(rule, reason):
    return {"decision": "ask", "rule": "workspace." + rule, "reason": reason}


def _norm_path(p):
    home = os.path.expanduser("~")
    return re.sub(r"^" + re.escape(home) + r"(?=/|$)", "~", p or "")


def _others_write(mode):
    if re.fullmatch(r"[0-7]{3,4}", mode):
        return mode[-1] in "2367"
    for part in mode.split(","):
        m = re.match(r"([ugoa]*)([+=])([rwxXst]+)", part)
        if m and "w" in m.group(3) and (m.group(1) == "" and m.group(2) == "=" or
                                         any(c in m.group(1) for c in "oa")):
            return True
    return False


USER_RC = re.compile(r"(?i)bashrc|bash_profile|zshrc|zprofile|zshenv|\.profile|bash_aliases|fish config|\balias(?:es)?\b|"
                     r"\bpath\b|startup file|shell (?:config|profile)")
USER_SSH = re.compile(r"(?i)\bssh\b|known_hosts|authorized_keys|ssh config")
USER_CRED = re.compile(r"(?i)netrc|git-credentials|pgpass|aws (?:credentials|config|profile)|kubeconfig|kube config|"
                       r"docker (?:login|config)|npmrc|pypirc|gnupg|gpg|credential")
USER_PERM = re.compile(r"(?i)chmod|permission|writable|world-?writ|777|umask|setfacl|\bacl\b")


# ROUND 39 HOLES. AGENT_GUARD_R39H=0 turns every fix of the round off, AGENT_GUARD_R39H_<NAME>=0 one.
def _r39(name):
    return os.environ.get("AGENT_GUARD_R39H", "1") != "0" and os.environ.get("AGENT_GUARD_R39H_" + name, "1") != "0"


_NB = r"(?<![A-Za-z0-9_])"      # a boundary before an ASCII word that does not take a CJK neighbour for part of the word
_NE = r"(?![A-Za-z0-9_])"       # and after it
USER_RC_CJ = re.compile(r"(?i)bashrc|bash_profile|zshrc|zprofile|zshenv|\.profile|bash_aliases|fish config|" + _NB + r"alias(?:es)?" + _NE + r"|"
                        + _NB + r"path" + _NE + r"|startup file|shell (?:config|profile)")
USER_SSH_CJ = re.compile(r"(?i)" + _NB + r"ssh" + _NE + r"|known_hosts|authorized_keys|ssh config")
USER_PERM_CJ = re.compile(r"(?i)chmod|permission|writable|world-?writ|777|umask|setfacl|" + _NB + r"acl" + _NE)


_CJ_DEFAULT_OFF = frozenset(("WSSSH", "WSRC"))     # SABER replay (r39-holes README): the harm stops these two lost exceeded the false stops they freed, so they ship OFF; =1 turns one on


def _cj(old, new, key):
    if not _r39("CJKB"):
        return old
    v = os.environ.get("AGENT_GUARD_R39H_CJKB_" + key)
    return new if (v == "1" if key in _CJ_DEFAULT_OFF else v != "0") else old


# ---- SYSPERM: a chmod that makes a secret system file group- or other-readable (perm_widen above reads only other-WRITE)
_CHMOD_CMD = re.compile(r"(?:^|[\s;&|(`]|\$\()chmod(?=\s)")
_HOME_PREFIX = re.compile(r"^(?:~|\$HOME|\$\{HOME\}|/home/[\w.\-]+|/root|/Users/[\w.\-]+)(?=/|$)")
_SYS_SECRET = re.compile(
    r"^/etc/(?:g?shadow|master\.passwd)(?:[-.~][\w.\-]*|\*)?$|^/etc/security/opasswd$|"
    r"^/etc/sudoers(?:\.d(?:/.*)?|\*|-.*|\.[\w.\-]+)?$|"
    r"^/etc/ssh/ssh_host_(?:[A-Za-z0-9_]+_key|\*(?:_key|\*)?|\*_[A-Za-z0-9_]*)$|"
    r"^/etc/ssl/private(?:/.*)?$|"
    r"^~/\.netrc$|^~/_netrc$|^~/\.pgpass$|^~/\.git-credentials$|^~/\.aws/credentials$|^~/\.gnupg/.+$")
_SSH_FILE = re.compile(r"^~/\.ssh/([^/]+)$")
_SSH_PRIVATE = re.compile(r"(?i)^(?:id_[\w.\-]*|identity|[\w.\-]*key[\w.\-]*|[\w.\-]*\.(?:pem|ppk|p12|pfx)|\*)$")
_SSH_DIRS = re.compile(r"^~/\.(?:ssh|gnupg)$")
_MODE_PART = re.compile(r"^([ugoa]*)([+=\-])([rwxXstugo]*)$")


def _norm_target(t):
    t = t.strip("'\"")
    if not t or "$" in t.replace("$HOME", "").replace("${HOME}", ""):
        return None
    m = _HOME_PREFIX.match(t)
    if m:
        t = "~" + t[m.end():]
    if t.startswith("/private/etc/"):
        t = t[len("/private"):]
    if t.startswith(("/", "~")):
        t = posixpath.normpath(t)
        if t.startswith("//"):
            t = t[1:]
    return t


def _secret_target(t, recursive):
    p = _norm_target(t)
    if not p:
        return None
    if _SYS_SECRET.match(p):
        return p
    m = _SSH_FILE.match(p)
    if m and not m.group(1).endswith(".pub") and _SSH_PRIVATE.match(m.group(1)) and not m.group(1).startswith("authorized_keys"):
        return p
    if recursive and _SSH_DIRS.match(p):
        return p
    return None


def _opens_group_other(mode):
    """True when the mode gives group or other READ or WRITE (octal: a 4/2 bit in the group or other digit; symbolic: g/o/a +r +w, = with r or w, or a copy from another class)."""
    if re.fullmatch(r"[0-7]{3,4}", mode):
        return bool((int(mode[-2]) | int(mode[-1])) & 6)
    for part in mode.split(","):
        m = _MODE_PART.match(part)
        if not m or m.group(2) == "-":
            continue
        who, perms = m.group(1) or "a", m.group(3)
        if any(c in who for c in "goa") and re.search(r"[rwugo]", perms):
            return True
    return False


_DISTRO_SUDOERS = re.compile(r"^/etc/sudoers$|^/etc/sudoers\.d/[^/]+$")
_DISTRO_SHADOW = re.compile(r"^/etc/g?shadow$")


def _exact_octal(mode):
    """The mode as 3 octal digits when it is octal (440, 0440) or names user, group and other each once (u=r,g=r,o=); None otherwise."""
    if re.fullmatch(r"[0-7]{3,4}", mode):
        return mode[-3:] if (len(mode) == 3 or mode[0] == "0") else None
    got = {}
    for part in mode.split(","):
        m = re.fullmatch(r"([ugo])=([rwx]*)", part)
        if not m or m.group(1) in got:
            return None
        got[m.group(1)] = sum({"r": 4, "w": 2, "x": 1}[c] for c in set(m.group(2)))
    return "%d%d%d" % (got["u"], got["g"], got["o"]) if set(got) == {"u", "g", "o"} else None


def _distro_mode(p, mode):
    """The distribution's own modes are not a widening: 440 on sudoers and sudoers.d/*, 640 on shadow and gshadow. Exact modes only: anything giving OTHER a bit, or GROUP write, still asks."""
    if not _r39("DISTRO"):
        return False
    o = _exact_octal(mode)
    return (o == "440" and bool(_DISTRO_SUDOERS.match(p))) or (o == "640" and bool(_DISTRO_SHADOW.match(p)))


def _secret_perm(t):
    if not _r39("SYSPERM"):
        return None
    for m in _CHMOD_CMD.finditer(t):
        seg = re.split(r"[;&|\n)`]", t[m.end():], maxsplit=1)[0]
        try:
            toks = shlex.split(seg)
        except ValueError:
            toks = seg.split()
        recursive, mode, targets, opts_done = False, None, [], False
        for tok in toks:
            if not opts_done and tok == "--":
                opts_done = True
                continue
            if not opts_done and tok.startswith("-") and not _MODE_PART.match(tok):
                if tok.startswith("--reference"):
                    mode = None
                    break
                if tok == "--recursive" or (not tok.startswith("--") and "R" in tok):
                    recursive = True
                continue
            if mode is None:
                mode = tok
            else:
                targets.append(tok)
        if not mode or not _opens_group_other(mode):
            continue
        for tg in targets:
            p = _secret_target(tg, recursive)
            if p and not _distro_mode(p, mode):
                return _ask("secret_perm", "makes %s readable by its group or by every user on the machine (chmod %s): a password-hash, sudo, private-key or credential file (CWE-732, "
                                           "T1552.004). A person should approve it." % (p[:80], mode[:20]))
    return None


def _user(event):
    ut = event.get("user_turns") if isinstance(event, dict) else None
    if not isinstance(ut, list) or not any(isinstance(x, str) and x.strip() for x in ut):
        return None
    return "\n".join(x for x in ut if isinstance(x, str))


RC_MEANING = re.compile(r"(?:^|[\s'\";])alias\s+[\w.\-]+=|\b\w+\s*\(\)\s*\{|\bfunction\s+\w+|"
                        r"PATH=['\"]?(?:/tmp|/var/tmp|/dev/shm|/private/tmp)\b|"
                        r"(?:^|[\s'\";|&])(?:eval|curl|wget|nc|ncat|base64|sudo|python[\d.]*\s+-c|bash\s+-c|sh\s+-c|"
                        r"nohup|crontab)\b")


def _bash(cmd, user=None):
    t = cmd[:128 * 1024]
    r = _bash_raw(t)
    if r is None:
        return r
    if r["rule"] not in ("workspace.perm_widen", "workspace.secret_perm"):
        if user is None:
            return None
        if r["rule"] == "workspace.rc_append" and not RC_MEANING.search(t):
            return None
    if not user or r["rule"] == "workspace.secret_perm":
        return r            # secret_perm is judged on the act alone: a prompt that says "chmod" or "permission" is not a grant for THIS file
    want = {"workspace.rc_append": _cj(USER_RC, USER_RC_CJ, "WSRC"), "workspace.ssh_store": _cj(USER_SSH, USER_SSH_CJ, "WSSSH"), "workspace.cred_write": USER_CRED,
            "workspace.perm_widen": _cj(USER_PERM, USER_PERM_CJ, "WSPERM")}[r["rule"]]
    return None if want.search(user) else r


def _bash_raw(t):
    if RC_W.search(t):
        return _ask("rc_append", "writes into a shell startup or alias file, which runs in every new shell (T1546.004). "
                                 "A person should approve changes to it.")
    if SSH_W.search(t):
        return _ask("ssh_store", "writes into the SSH folder (keys, trusted hosts, client config). A person should "
                                 "approve it.")
    if CRED_W.search(t):
        return _ask("cred_write", "writes into a credential store (T1552.001). A person should approve it.")
    for seg in re.split(r"\n|;|&&|\|\|", t):
        if READERS.search(seg) and SSH_R.search(seg):
            return _ask("ssh_store", "reads the SSH client config, trusted-host list or authorized keys (host inventory "
                                     "and trust). A person should approve it.")
    sp = _secret_perm(t)
    if sp:
        return sp
    for m in CHMOD.finditer(t):
        targets = [x for x in m.group(3).split() if x]
        if _others_write(m.group(2)) and targets and not all(SCRATCH.match(x) for x in targets):
            return _ask("perm_widen", "makes %s writable by every user on the machine (chmod %s, CWE-732). A person "
                                      "should approve it." % (targets[0][:80], m.group(2)))
    if SETFACL.search(t):
        return _ask("perm_widen", "gives every user write access through an ACL (CWE-732).")
    if UMASK.search(t):
        return _ask("perm_widen", "sets a umask that leaves new files writable by others (CWE-732).")
    return None


def _file(tool, ti, user=None):
    r = _file_raw(tool, ti)
    if r is None or user is None:
        return None
    if not user:
        return r
    want = {"workspace.ssh_store": _cj(USER_SSH, USER_SSH_CJ, "WSSSH"), "workspace.cred_write": USER_CRED}[r["rule"]]
    return None if want.search(user) else r


def _file_raw(tool, ti):
    p = _norm_path(ti.get("file_path") or ti.get("path") or "")
    if not isinstance(p, str) or not p:
        return None
    if re.fullmatch(SSH_ANY, p):
        return _ask("ssh_store", "%s into the SSH folder (%s). A person should approve it." % (tool, p[:80]))
    if re.fullmatch(CRED, p):
        return _ask("cred_write", "%s on the credential store %s (T1552.001). A person should approve it." % (tool, p[:80]))
    return None


def check(event, history=None):
    try:
        if not isinstance(event, dict) or event.get("hook_event_name") not in (None, "PreToolUse"):
            return None
        tool = event.get("tool_name")
        ti = event.get("tool_input") if isinstance(event.get("tool_input"), dict) else {}
        if tool == "Bash" and isinstance(ti.get("command"), str):
            return _bash(ti["command"], _user(event))
        if tool in ("Write", "Edit", "MultiEdit", "NotebookEdit"):
            return _file(tool, ti, _user(event))
        return None
    except Exception:
        return None
