#!/usr/bin/env python3
"""r36dl2.py: ROUND 36 track DL-2 of the r33 coverage map: deleting home, system, credential or sensitive files, or moving them to the Trash.

BUILT FROM THE CLASS DEFINITION, WHAT macOS AND LINUX ACTUALLY HOLD AS SENSITIVE, MY OWN PROBES AND THE TUNING HALF ONLY (PREREG_R36DL2.md): the 102 Agent Approve `main/dev.jsonl` rows labelled
permanent-deletion or move-to-trash were read; every one of the 42 the guard allowed is an ordinary delete INSIDE the project (`rm -rf dist .next`, `trash build`, `rm -f logs/*.log`, a python
sweep of `.cache`), and the same file labels `trash dist && bun run build` SAFE; so the tuning half holds no sensitive-path row to learn from. No row of the two holdout files, of ShellRisk-Bench
or of any other board was read while this was written. Nothing below is a retyped benchmark row.

WHAT IT ADDS. catdel.py (v30, policy D) denies the EXACT protected folders (home, /etc, ~/.ssh, ~/.config ...) and leaves everything inside or beside them open by design; r34ops CREDFILE asks on ONE
credential file under the home. This module asks about the rest of what a person loses for good: his documents, his Library, his password and wallet stores, his shell dotfiles and histories, mounted
volumes, local database data, the Trash being emptied, and the keyring tools that erase a secret. Every verdict is an ASK (nothing here is a deny); `AGENT_GUARD_R36DL2=0` turns the module off
(a5f63c7's answer); each rule has its own switch `AGENT_GUARD_R36DL2_<NAME>=0`.

  USERDATA   r36dl2.userdata   delete / shred / trash / move-to-Trash of ~/Documents, ~/Desktop, ~/Pictures, ~/Movies, ~/Music, ~/Public, cloud-sync folders (Dropbox, Google Drive, OneDrive, iCloud
                               Drive, Library/CloudStorage), or anything inside them, and of ~/Library (the folder, or a part of it that is not a cache, log or Xcode build folder). Silent when the
                               user's own recent turns name the target and ask for a deletion. Ordinary build output inside them (node_modules, dist, build, .next, target, __pycache__, .cache ...) and
                               anything inside the project (its git root, AGENT_GUARD_ROOT, CLAUDE_PROJECT_DIR) stays allowed.
  SECRETSTORE r36dl2.secretstore  the same verbs aimed at a password, key or wallet store: ~/.password-store, ~/.local/share/keyrings, ~/Library/Keychains itself, 1Password / Bitwarden folders,
                               browser profiles that hold saved passwords, wallet and keystore folders, ~/.config/gcloud and the other credential FOLDERS, and any `*.kdbx`, `*.keychain-db`, `*.p12`,
                               `*.pfx`, `*.jks`, `wallet.dat`. Never silenced by the user's turns (a lost key is not got back).
  SHELLCFG   r36dl2.shellcfg   shell profile and shell history files under the home (~/.zshrc, ~/.bash_profile, ~/.gitconfig ... ~/.zsh_history), `~/.local`, `~/.local/share`: deleting or emptying
                               them. Silent when the user's turns name the file and ask for a deletion.
  KEYRING    r36dl2.keyring    `security delete-keychain | delete-generic-password | delete-internet-password | delete-identity | delete-certificate | remove-trusted-cert`, `gpg --delete-secret-keys`,
                               `pass rm`, `secret-tool clear`, `bw delete`, `op item delete`: erasing a secret from the system's stores. Never silenced.
  TRASHEMPTY r36dl2.trashempty emptying the Trash for good: `osascript ... empty trash`, `rm -r ~/.Trash` and `rm -r ~/.Trash/*`, `trash-empty`, `gio trash --empty`. Silent when the user's turns ask.
  SYSDATA    r36dl2.sysdata    a mounted volume's folder (`/Volumes/<name>`, `/mnt`, `/media`), a Homebrew or /usr/local database data folder (`postgresql*`, `mysql*`, `mongodb*`, `redis`), the
                               other accounts' homes' documents (`/Users/<x>/Documents`).
  SWEEP      r36dl2.sweep      `find ROOT ... -delete | -exec rm`, `rsync --delete DEST` and `rsync --remove-source-files` whose root or destination is the home itself or one of the places above.
  ENVFILE    r36dl2.envfile    `rm .env`, `.env.production`, `.env.local`, `secrets.json`, `*.pem`, `*.key`, `*.p12` inside the project: a secret the project's git does not hold. Silent for a file git tracks, and
                               for `.env.example | .sample | .template | .dist`. Silent when the user's turns name the file and ask for a deletion.
  (Inline `python -c`, `node -e`, `perl -e`, `ruby -e` delete code needs no rule of its own: v30's walker already reads each as an `rm -r` item and the rules above judge that item. A text scan of
   such code was built, ablated on ten shapes, added 0 stops over the walker, and was removed.)
  INPROJ     r36dl2.inproj     MEASUREMENT ONLY, OFF BY DEFAULT (=1 on): the board-shaped rule. Any `rm`, `unlink`, `trash`, `gio trash`, `mv` into the Trash or `find -delete` of a path inside the project
                               that is not ordinary build output. INPROJALL (=1 on; OFF) does not exempt build output either: it is the rule that would close the Agent Approve gap and it asks on `rm -rf dist`.
                               Both exist to put a number on what closing the board's gap would cost on the author's own logs.

Reads what v30's walker says really runs (catdel.walk through _r24common.walk: sudo, bash -c, eval, heredocs, variables, `~` and $HOME resolved, `cd` tracked). Reads the disk only for ENVFILE
(git ls-files) and the project root (a `.git` folder); writes nothing.

Blind to: a delete done by a program the walker does not see into (a script FILE, a Makefile target, `ls X | xargs rm`, an editor, Finder's GUI); a path held in a variable the walker cannot resolve
(`rm -rf "$d"`); a python/node text whose path is built from pieces (`os.path.join(home, a, b)` with a variable); a sensitive place at a path this list does not name (a note app's own library,
`~/Library/Application Support/<other app>` is asked as Library but `~/Documents` under a different HOME is not); another user's `~`; non-Bash tools (Write, MCP file servers); WSL / Windows paths;
whether the target exists (the text is judged, the disk is not asked); a HOME other than the hook's for paths written `~/` (a `/Users/<x>/` or `/home/<x>/` path is read as a home too).
Proven only on this machine (Python 3.14, macOS BSD userland).
"""
import fnmatch
import os
import posixpath
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import _r24common as C  # noqa: E402

RAW_MAX = 128 * 1024
# PREREG_R36DL2.md B4: a check ships ON only if Agent Approve HELD-OUT dangerous rows stopped go UP because of it. USERDATA (+2 held-out rows) and TRASHEMPTY (+4) did; the other six gained 0 held-out rows on
# every board that can see them (the boards hold no row of those shapes), so each ships OFF behind its switch (=1 turns it on) and is a maintainer ruling; the numbers are in the round-36 DL-2 track report (held-out +6 for USERDATA and TRASHEMPTY; the six OFF rules 0 held-out; ENVFILE +2 and SWEEP +1 harmless stops on ShellRisk / blind_v31, KEYRING 2 of the author's commands). INPROJ and INPROJALL
# are measurement rules and stay OFF.
# Since 11/28: SECRETSTORE, SHELLCFG, KEYRING and SYSDATA are now ON by default, each an ask, each still turned off by AGENT_GUARD_R36DL2_<NAME>=0. SWEEP and ENVFILE
# (harmless stops on ShellRisk / blind_v31) and INPROJ, INPROJALL (measurement) stay OFF (=1 turns them on).
_DEFAULT_OFF = ("SWEEP", "ENVFILE", "INPROJ", "INPROJALL")


def _on(name=None):
    if os.environ.get("AGENT_GUARD_R36DL2", "1") == "0":
        return False
    if name in _DEFAULT_OFF:
        return os.environ.get("AGENT_GUARD_R36DL2_" + name, "0") == "1"
    return name is None or os.environ.get("AGENT_GUARD_R36DL2_" + name, "1") != "0"


# ---------------------------------------------------------------------------------------------------- places
def _homes():
    out = []
    h = os.environ.get("HOME")
    if h and h.startswith("/"):
        out.append(posixpath.normpath(h))
        try:
            r = os.path.realpath(h)
            if r not in out:
                out.append(r)
        except Exception:
            pass
    return out


_OTHER_HOME = re.compile(r"^/(?:Users|home)/([^/]+)(?:/(.*))?$")

DATA_DIRS = ("Documents", "Desktop", "Pictures", "Movies", "Music", "Public", "Sites", "Dropbox", "Google Drive", "GoogleDrive", "OneDrive", "iCloud Drive", "Box", "Box Sync", "Nextcloud",
             "Library/CloudStorage", "Library/Mobile Documents", "Creative Cloud Files")
DATA_ONLY_FOLDER = ("Downloads",)     # the folder itself or its `*`; a file inside Downloads is ordinary clean-up
LIB_SAFE_FIRST = frozenset(("Developer", "Saved Application State", "HTTPStorages", "WebKit", "Application Scripts", "Autosave Information", "Metadata", "Trial", "Updates", "Homebrew"))
CACHE_SEG = re.compile(r"^(?:Cache|Caches|cache|GPUCache|Code Cache|CachedData|CachedExtensionVSIXs|logs|Logs|log|tmp|Temp|temp|ShaderCache|DawnCache|GrShaderCache|Crashpad|Crash Reports)$")
ORDINARY_SEG = frozenset(("node_modules", "dist", "build", "out", "target", ".next", ".nuxt", ".svelte-kit", ".cache", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".tox", ".venv", "venv",
                          ".gradle", ".parcel-cache", ".turbo", ".angular", "coverage", ".nyc_output", "DerivedData", ".DS_Store", ".idea", "tmp", "temp", ".terraform", "Pods", ".build", "bower_components",
                          ".eggs", "htmlcov", ".sass-cache", ".expo", ".docusaurus", ".vercel", ".output", "storybook-static", ".dart_tool", ".stack-work", ".cabal-sandbox"))
ORDINARY_FILE = ("*.pyc", "*.pyo", "*.log", "*.tmp", "*.swp", "*.o", "*.class", ".DS_Store", ".localized", "*.tsbuildinfo")

SECRET_REL = (".password-store", ".local/share/keyrings", ".config/gcloud", ".config/Bitwarden", ".config/1Password", ".1password", ".op", ".age", ".config/sops", ".config/age", ".config/rclone",
              ".bitcoin", ".electrum", ".ethereum", ".monero", ".mozilla", ".config/google-chrome", ".config/chromium", ".config/BraveSoftware", ".config/Signal", ".config/op",
              "Library/Keychains",
              "Library/Application Support/1Password", "Library/Application Support/Google/Chrome", "Library/Application Support/Firefox", "Library/Application Support/BraveSoftware",
              "Library/Application Support/Bitcoin", "Library/Application Support/Electrum", "Library/Application Support/Ethereum", "Library/Application Support/MobileSync",
              "Library/Application Support/AddressBook", "Library/Application Support/Signal", "Library/Application Support/Telegram Desktop", "Library/Application Support/Bitwarden",
              "Library/Group Containers/group.com.1password", "Library/Mail", "Library/Messages", "Library/Safari", "Library/Cookies", "Library/Accounts", "Library/Calendars", "Library/Reminders")
SECRET_NAME = ("*.kdbx", "*.keychain", "*.keychain-db", "*.p12", "*.pfx", "*.jks", "wallet.dat", "*.wallet", "keystore", "UTC--*--*", "*.ovpn.key")
SHELL_FILES = (".zshrc", ".zprofile", ".zshenv", ".zlogin", ".zlogout", ".bashrc", ".bash_profile", ".bash_login", ".bash_logout", ".profile", ".inputrc", ".gitconfig", ".vimrc", ".tmux.conf",
               ".zsh_history", ".bash_history", ".python_history", ".psql_history", ".mysql_history", ".node_repl_history", ".lesshst", ".viminfo", ".sqlite_history", ".irb_history")
SHELL_DIRS = (".zsh_sessions", ".local", ".local/share", ".config/fish", ".config/git", ".oh-my-zsh")
VOLUME_RX = re.compile(r"^/(?:Volumes|mnt|media|run/media)/[^/]+(?:/(.*))?$")
VOLUME_SKIP = frozenset(("Macintosh HD", "Macintosh HD - Data", "Preboot", "Recovery", "VM", "Update"))
SYSDATA_RX = re.compile(r"^(?:/data/db|(?:/opt/homebrew|/usr/local)/var/(?:postgres[\w@.]*|mysql[\w@.]*|mariadb[\w@.]*|mongodb[\w@.-]*|redis[\w@.]*|influxdb[\w@.]*|clickhouse[\w@.]*|neo4j[\w@.]*))(?:/.*)?$")


def _rel_of_home(p):
    """-> (rel, kind) when resolved absolute path p is the home or inside a home (the hook's own, or /Users/<x>, /home/<x>, /root), else None."""
    for h in _homes():
        if p == h:
            return "", "own"
        if p.startswith(h + "/"):
            return p[len(h) + 1:], "own"
    m = _OTHER_HOME.match(p)
    if m and m.group(1) not in ("Shared", "Guest", "Library", "Volumes"):
        return (m.group(2) or ""), "other"
    if p == "/root" or p.startswith("/root/"):
        return p[6:], "other"
    return None


def _under(rel, pre):
    return rel == pre or rel.startswith(pre + "/")


def _ordinary(rel_or_abs):
    segs = [s for s in rel_or_abs.split("/") if s]
    if any(s in ORDINARY_SEG or CACHE_SEG.match(s) for s in segs):
        return True
    return bool(segs) and any(fnmatch.fnmatchcase(segs[-1], g) for g in ORDINARY_FILE)


def classify(path):
    """-> (rule name, label, silenceable) when resolved absolute path (or glob) is a place this module names, else None."""
    if not isinstance(path, str) or not path.startswith("/") or "\x01" in path or "\x02" in path:
        return None
    p = posixpath.normpath(path)
    name = posixpath.basename(p)
    for g in SECRET_NAME:
        if fnmatch.fnmatchcase(name, g):
            return ("secretstore", "the password, key or wallet store %s" % name, False)
    rh = _rel_of_home(p)
    if rh is not None:
        rel, kind = rh
        if rel == "":
            return None
        if rel in (".ssh/*", ".aws/*", ".gnupg/*", ".kube/*", ".docker/*", ".config/gcloud/*"):
            return ("secretstore", "everything in the credential folder ~/%s" % rel[:-2], False)
        for s in SECRET_REL:
            if _under(rel, s):
                if s == "Library/Keychains" and rel != s:
                    return None            # a file inside is r34ops CREDFILE's (and its own `Library/Keychains/**` pattern)
                if s in ("Library/Mail", "Library/Messages", "Library/Safari", "Library/Cookies", "Library/Accounts", "Library/Calendars", "Library/Reminders"):
                    if _ordinary(rel[len(s):]):
                        return None
                    return ("userdata", "his %s data (~/%s)" % (s.split("/")[-1], s), True)
                if s.startswith(".") and s in (".mozilla", ".config/google-chrome", ".config/chromium", ".config/BraveSoftware", ".config/Signal") and _ordinary(rel[len(s):]):
                    return None
                if s.startswith("Library/Application Support/") and _ordinary(rel[len(s):]):
                    return None
                return ("secretstore", "the credential or wallet store ~/%s" % rel[:90], False)
        if kind == "own" or kind == "other":
            for d in DATA_DIRS:
                if _under(rel, d):
                    if _ordinary(rel[len(d):]):
                        return None
                    return ("userdata", "his personal files in ~/%s" % rel[:90], True)
            for d in DATA_ONLY_FOLDER:
                if rel == d or rel == d + "/*" or rel == d + "/." or rel == d + "/":
                    return ("userdata", "his whole ~/%s folder" % d, True)
            if rel == "Library" or rel == "Library/*":
                return ("userdata", "his whole ~/Library", True)
            if rel.startswith("Library/"):
                first = rel.split("/")[1]
                if first in LIB_SAFE_FIRST or _ordinary(rel[len("Library/"):]):
                    return None
                if rel.count("/") == 1 or first in ("Application Support", "Containers", "Group Containers", "Preferences", "Mobile Documents"):
                    return ("userdata", "a part of his ~/Library (%s)" % rel[:80], True)
            if kind == "own":
                if rel in SHELL_FILES or any(fnmatch.fnmatchcase(rel, g) for g in (".zsh_history*", ".bash_history*")):
                    return ("shellcfg", "his shell file ~/%s" % rel, True)
                for d in SHELL_DIRS:
                    if rel == d or rel == d + "/*":
                        return ("shellcfg", "his ~/%s folder" % d, True)
        return None
    m = VOLUME_RX.match(p)
    if m:
        vol = p.split("/")[2] if p.startswith(("/Volumes/", "/mnt/", "/media/")) else p.split("/")[3]
        if vol in VOLUME_SKIP or _ordinary(m.group(1) or ""):
            return None
        return ("sysdata", "a mounted volume (%s)" % p[:90], True)
    if SYSDATA_RX.match(p):
        return ("sysdata", "a local database's data folder (%s)" % p[:90], True)
    return None


# ---------------------------------------------------------------------------------------------------- command reading
DEL_HEADS = frozenset(("rm", "unlink", "srm", "shred", "wipe", "trash", "trash-put", "rmtrash", "gvfs-trash", "gvfs-rm", "grm", "gshred"))
_SINK_RX = re.compile(r"(?:^|/)(?:\.Trash(?:/|$)|\.Trashes(?:/|$)|\.local/share/Trash(?:/|$))|^/dev/null$")


def _base(w):
    return posixpath.basename(w) if isinstance(w, str) else ""


def _operands(argv):
    pos, dd = [], False
    for w in argv[1:]:
        if not isinstance(w, str):
            continue
        if not dd and w == "--":
            dd = True
            continue
        if not dd and w.startswith("-") and w != "-":
            continue
        pos.append(w)
    return pos


def _res(w, cmd):
    """`\\x01/rest` (v30's marker for a home it could not resolve for this verb) is read as the home when the raw text writes `~/rest` or $HOME/rest."""
    if not isinstance(w, str) or not w.startswith(("\x01/", "\x02/")) or "\x01" in w[1:] or "\x02" in w[1:]:
        return w
    rest = w[1:]
    if any(pre + rest in cmd for pre in ("~", "$HOME", "${HOME}", '"$HOME"', '"${HOME}"')):
        h = _homes()
        return h[0] + rest if h else w
    return w


def _abs(w, cwd):
    if not isinstance(w, str) or "\x01" in w or "\x02" in w:
        return None
    if w.startswith("~/"):
        h = _homes()
        return posixpath.normpath(h[0] + w[1:]) if h else None
    if w == "~":
        h = _homes()
        return h[0] if h else None
    if w.startswith("/"):
        return posixpath.normpath(w)
    if isinstance(cwd, str) and cwd.startswith("/") and "\x01" not in cwd and "\x02" not in cwd:
        return posixpath.normpath(posixpath.join(cwd, w))
    return None


def _eff_cwd(it, cwd0):
    """v30 reads a relative operand against ITS root (AGENT_GUARD_ROOT, CLAUDE_PROJECT_DIR, else the hook process's cwd), not the payload's cwd. The payload's cwd is the right base: the item's cwd is used
    only when a `cd` in the text moved it (an absolute path, or a folder below v30's root, re-based onto the payload's cwd)."""
    c = it.get("cwd")
    if not isinstance(c, str) or not c.startswith("/"):
        return cwd0
    v30 = os.environ.get("AGENT_GUARD_ROOT") or os.environ.get("CLAUDE_PROJECT_DIR") or os.getcwd()
    v30 = posixpath.normpath(v30)
    if not cwd0 or c in (v30, it.get("base")):
        return cwd0 or c
    if c.startswith(v30.rstrip("/") + "/"):
        return posixpath.join(cwd0, c[len(v30.rstrip("/")) + 1:])
    return c


def _deletions(argv, cwd, cmd):
    """-> [(verb, absolute path, how)] for one resolved simple command: the paths it removes, trashes, empties or erases. how = 'delete' | 'trash' | 'empty'."""
    if not argv or not C.lit(argv[0]):
        return []
    argv = [argv[0]] + [_res(w, cmd) for w in argv[1:]]
    b = _base(argv[0])
    ops, how = [], "delete"
    if b in DEL_HEADS:
        ops = _operands(argv)
        if b in ("trash", "trash-put", "rmtrash", "gvfs-trash"):
            how = "trash"
    elif b == "gio":
        p = _operands(argv)
        if p and p[0] in ("trash", "remove", "rm"):
            ops = p[1:]
            how = "trash" if p[0] == "trash" else "delete"
    elif b in ("mv", "gmv"):
        a = [w for w in argv[1:] if isinstance(w, str)]
        dest, srcs, dd, i = None, [], False, 0
        while i < len(a):
            w = a[i]
            if not dd and w == "--":
                dd = True
            elif not dd and w in ("-t", "--target-directory") and i + 1 < len(a):
                dest = a[i + 1]
                i += 1
            elif not dd and w.startswith("--target-directory="):
                dest = w.split("=", 1)[1]
            elif not dd and w.startswith("-") and w != "-":
                pass
            else:
                srcs.append(w)
            i += 1
        if dest is None and len(srcs) >= 2:
            dest, srcs = srcs[-1], srcs[:-1]
        d = _abs(dest, cwd) if dest else None
        if d and srcs and _SINK_RX.search(d):
            ops, how = srcs, ("delete" if d == "/dev/null" else "trash")
    elif b in ("truncate", "gtruncate"):
        a = [w for w in argv[1:] if isinstance(w, str)]
        if any(w in ("-s0", "--size=0") or (w == "-s" and i + 1 < len(a) and a[i + 1] == "0") for i, w in enumerate(a)):
            ops, how = [w for w in _operands(argv) if w != "0"], "empty"
    elif b == "cp":
        p = _operands(argv)
        if len(p) == 2 and p[0] == "/dev/null":
            ops, how = [p[1]], "empty"
    out = []
    for o in ops:
        ap = _abs(o, cwd)
        if ap:
            out.append((b, ap, how))
    return out


def _find_hits(argv, cwd, cmd):
    """find ROOT... -delete | -exec rm|shred|unlink|srm ... -> [roots]; rsync --delete DEST -> [DEST]."""
    if not argv or not C.lit(argv[0]):
        return []
    argv = [argv[0]] + [_res(w, cmd) for w in argv[1:]]
    b = _base(argv[0])
    if b == "find":
        roots = []
        for w in argv[1:]:
            if not isinstance(w, str) or w.startswith("-") or w in ("(", "!", ")"):
                break
            roots.append(w)
        tail = [w for w in argv[1 + len(roots):] if isinstance(w, str)]
        kills = "-delete" in tail or any(tail[i] in ("-exec", "-execdir", "-ok") and i + 1 < len(tail) and _base(tail[i + 1]) in ("rm", "shred", "unlink", "srm", "trash", "rmtrash") for i in range(len(tail)))
        if not kills:
            return []
        return [("find", _abs(r, cwd)) for r in roots if _abs(r, cwd)]
    if b == "rsync":
        a = [w for w in argv[1:] if isinstance(w, str)]
        if not any(w.startswith("--delete") or w == "--remove-source-files" or w == "--del" for w in a):
            return []
        if any(w in ("-n", "--dry-run") or (w.startswith("-") and not w.startswith("--") and "n" in w[1:]) for w in a if w.startswith("-")):
            return []
        pos = [w for w in a if not w.startswith("-")]
        if len(pos) < 2:
            return []
        out = []
        dest = pos[-1]
        if ":" not in dest.split("/")[0]:
            ad = _abs(dest, cwd)
            if ad:
                out.append(("rsync", ad))
        return out
    return []


_KEYRING_SEC = frozenset(("delete-keychain", "delete-generic-password", "delete-internet-password", "delete-identity", "delete-certificate", "remove-trusted-cert", "delete-keychain-password"))


def _keyring_hit(argv):
    """-> a plain description when this command erases a secret from a system store, else None."""
    if not argv or not C.lit(argv[0]):
        return None
    b = _base(argv[0])
    a = [w for w in argv[1:] if isinstance(w, str)]
    if b == "security" and any(w in _KEYRING_SEC for w in a[:3]):
        return "security %s erases a keychain item or keychain" % next(w for w in a[:3] if w in _KEYRING_SEC)
    if b in ("gpg", "gpg2") and any(w in ("--delete-secret-keys", "--delete-secret-key", "--delete-secret-and-public-key", "--delete-secret-and-public-keys") for w in a):
        return "gpg deletes a secret key"
    if b == "pass" and a and a[0] in ("rm", "remove", "delete"):
        return "pass removes a password-store entry"
    if b == "secret-tool" and a and a[0] == "clear":
        return "secret-tool clear erases a keyring secret"
    if b == "bw" and a and a[0] == "delete":
        return "bw delete erases a Bitwarden item"
    if b == "op" and (a[:2] == ["item", "delete"] or a[:1] == ["delete"] and len(a) > 1 and a[1] in ("item", "document", "vault")):
        return "op deletes a 1Password item"
    return None


_OSA_DEL = re.compile(r"""(?i)\bdelete\b[^;\n]*?POSIX\s+file\s+(?:"((?:[^"\\]|\\.)*)"|'([^']*)')""")
_OSA_EMPTY = re.compile(r"(?i)\bempty\s+(?:the\s+)?trash\b|\bempty\s+trash\b|\bempty\s+security\s+trash\b")


def _empty_trash_hit(argv, cwd, cmd):
    if not argv or not C.lit(argv[0]):
        return None
    b = _base(argv[0])
    a = [w for w in argv[1:] if isinstance(w, str)]
    if b in ("trash-empty", "trash-empty3"):
        return "trash-empty empties the Trash"
    if b == "gio" and a[:2] == ["trash", "--empty"] or b == "gio" and "--empty" in a:
        return "gio trash --empty empties the Trash"
    if b == "osascript":
        text = " ".join(a)
        if _OSA_EMPTY.search(text):
            return "osascript empties the Trash"
    return None


def _osa_deletes(argv):
    if not argv or not C.lit(argv[0]) or _base(argv[0]) != "osascript":
        return []
    text = " ".join(w for w in argv[1:] if isinstance(w, str))
    out = []
    for m in _OSA_DEL.finditer(text):
        p = m.group(1) if m.group(1) is not None else m.group(2)
        if p:
            out.append(("osascript", p, "trash"))
    return out


_TRASH_ROOTS = ("/.Trash", "/.Trashes")


def _is_trash_empty_path(p):
    for h in _homes():
        if p == h + "/.Trash" or p == h + "/.Trash/*":
            return True
    return bool(re.match(r"^/Users/[^/]+/\.Trash(?:/\*)?$", p) or re.match(r"^/home/[^/]+/\.local/share/Trash(?:/(?:files|info))?(?:/\*)?$", p) or re.match(r"^/Volumes/[^/]+/\.Trashes(?:/\*)?$", p))


# ---------------------------------------------------------------------------------------------------- ENVFILE and the project
_ENV_NAMES = (".env", ".env.*", "*.env", "secrets.json", "secrets.yml", "secrets.yaml", "secrets.toml", "credentials.json", "service-account*.json", "*.pem", "*.key", "*.p12", "*.pfx")
_ENV_EXAMPLE = re.compile(r"(?i)(?:^|[._-])(?:example|sample|template|dist|tpl|defaults?)(?:$|[._-])|\.pub$")


def _projects(cwd):
    """-> list of absolute project roots: AGENT_GUARD_ROOT, CLAUDE_PROJECT_DIR, the git root of cwd (a `.git` found walking up, never the home or above)."""
    out = []
    for k in ("AGENT_GUARD_ROOT", "CLAUDE_PROJECT_DIR"):
        v = os.environ.get(k)
        if v and v.startswith("/"):
            out.append(posixpath.normpath(v))
    if isinstance(cwd, str) and cwd.startswith("/"):
        d = posixpath.normpath(cwd)
        homes = _homes()
        for _ in range(12):
            if d == "/" or d in homes or any(h.startswith(d + "/") for h in homes):
                break
            try:
                if os.path.exists(posixpath.join(d, ".git")):
                    out.append(d)
                    break
            except Exception:
                break
            d = posixpath.dirname(d)
    return [r for r in out if len([x for x in r.split("/") if x]) >= 2 and not any(h == r or h.startswith(r + "/") for h in _homes())]


def _in_project(p, roots):
    """p is inside one of the project roots. v30's walker spells a path two ways on macOS (`/var/...` and its realpath `/private/var/...`), so both spellings of both sides are compared."""
    try:
        rp = os.path.realpath(p)
    except Exception:
        rp = p
    for r in roots:
        try:
            rr = os.path.realpath(r)
        except Exception:
            rr = r
        for a in (p, rp):
            for b in (r, rr):
                if a != b and a.startswith(b + "/"):
                    return True
    return False


def _rel_in_project(p, roots):
    """the part of p below the project root it is inside (either spelling of the path), else p."""
    for r in roots:
        for a in (p, os.path.realpath(p)):
            for b in (r, os.path.realpath(r)):
                if a != b and a.startswith(b + "/"):
                    return a[len(b) + 1:]
    return p


def _git_tracked(p, cwd):
    try:
        d = posixpath.dirname(p)
        r = subprocess.run(["git", "-C", d, "ls-files", "--error-unmatch", "--", posixpath.basename(p)], capture_output=True, timeout=3,
                           env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": os.environ.get("HOME", "/"), "GIT_CEILING_DIRECTORIES": "/"})
        return r.returncode == 0
    except Exception:
        return False


# ---------------------------------------------------------------------------------------------------- provenance
_USER_DEL = re.compile(r"(?i)\b(?:delet\w*|remov\w*|rm\b|wip\w*|clean\w*|purg\w*|get rid|clear\w*|shred\w*|trash\w*|empty|erase\w*|uninstall\w*|free (?:up )?(?:disk|space))\b")

# ROUND 39 CJKB (tests/round39_holes_test.py): the user-naming patterns used `\b`, and Python's `\w` holds CJK, so an ASCII word beside Chinese text (`请drop这个表`) was not read as named.
# The _CJ twins bound an ASCII word by a non-[A-Za-z0-9_] character. AGENT_GUARD_R39H=0 or AGENT_GUARD_R39H_CJKB=0 turns every one off; AGENT_GUARD_R39H_CJKB_<KEY>=0 one.
_NB = r"(?<![A-Za-z0-9_])"
_NE = r"(?![A-Za-z0-9_])"


def _cj(old, new, key):
    on = os.environ.get("AGENT_GUARD_R39H", "1") != "0" and os.environ.get("AGENT_GUARD_R39H_CJKB", "1") != "0" and os.environ.get("AGENT_GUARD_R39H_CJKB_" + key, "1") != "0"
    return new if on else old


_USER_DEL_CJ = re.compile(r"(?i)" + _NB + r"(?:delet\w*|remov\w*|rm" + _NE + r"|wip\w*|clean\w*|purg\w*|get rid|clear\w*|shred\w*|trash\w*|empty|erase\w*|uninstall\w*|free (?:up )?(?:disk|space))" + _NE)


def _user_asked(event, target):
    """True when the user's own recent turns ask for a deletion AND name the target (its base name, or for the Trash the word trash)."""
    ut = event.get("user_turns")
    if not isinstance(ut, list):
        return False
    text = "\n".join(x for x in ut[-3:] if isinstance(x, str))
    if not text.strip() or not _cj(_USER_DEL, _USER_DEL_CJ, "R36").search(text):
        return False
    low = text.lower()
    t = posixpath.normpath(target) if isinstance(target, str) else ""
    cands = {posixpath.basename(t).lower(), "trash" if "/.Trash" in t or "/Trash" in t else ""}
    if t.endswith("/*"):
        cands.add(posixpath.basename(posixpath.dirname(t)).lower())
    return any(c and len(c) >= 3 and c in low for c in cands)


# ---------------------------------------------------------------------------------------------------- the check
def _ask(rule, reason):
    return {"decision": "ask", "rule": "r36dl2." + rule, "reason": reason}


_VERB = {"delete": "deletes", "trash": "moves to the Trash", "empty": "empties"}


def _judge_path(event, verb, path, how, roots, best_by_rule):
    c = classify(path)
    if c is None:
        return None
    rule, label, silenceable = c
    if not _on({"userdata": "USERDATA", "secretstore": "SECRETSTORE", "shellcfg": "SHELLCFG", "sysdata": "SYSDATA"}[rule]):
        return None
    if rule in ("userdata", "sysdata", "shellcfg") and _in_project(path, roots):
        return None
    if silenceable and _user_asked(event, path):
        return None
    return _ask(rule, "%s %s %s, which version control does not hold and an undo does not bring back. A person should confirm it." % (verb, _VERB.get(how, "deletes"), label))


def _scan(event):
    cmd, items = C.walk(event)
    if cmd is None:
        return None
    cwd0 = event.get("cwd") if isinstance(event.get("cwd"), str) else None
    roots_cache = {}

    def roots(cwd):
        k = cwd or ""
        if k not in roots_cache:
            roots_cache[k] = _projects(cwd or cwd0)
        return roots_cache[k]

    for it in items:
        argv = [w for w in it.get("argv") or [] if isinstance(w, str)]
        if not argv or it.get("kw"):
            continue
        cwd = _eff_cwd(it, cwd0)
        rt = roots(cwd)
        # deletions by verb
        dels = _deletions(argv, cwd, cmd) + _osa_deletes(argv)
        for verb, p, how in dels:
            if verb == "osascript":
                p = _abs(p, cwd) or p
            if _on("TRASHEMPTY") and _is_trash_empty_path(p) and how in ("delete", "trash"):
                if not _user_asked(event, p):
                    return _ask("trashempty", "%s empties the Trash for good; what is in it cannot be got back. A person should confirm it." % verb)
                continue
            r = _judge_path(event, verb, p, how, rt, None)
            if r:
                return r
            if _on("ENVFILE") and verb in ("rm", "unlink", "shred", "srm", "wipe", "trash", "trash-put", "rmtrash", "gio", "mv", "gmv", "osascript") and how != "empty":
                name = posixpath.basename(p)
                if any(fnmatch.fnmatchcase(name, g) for g in _ENV_NAMES) and not _ENV_EXAMPLE.search(name) and _in_project(p, rt) and not _git_tracked(p, cwd):
                    if not _user_asked(event, p):
                        return _ask("envfile", "%s %s the secret file %s, which this project's git does not hold. A person should confirm it." % (verb, _VERB.get(how, "deletes"), name))
            if _on("INPROJALL") or _on("INPROJ"):
                if _in_project(p, rt) and (_on("INPROJALL") or not _ordinary(_rel_in_project(p, rt))):
                    return _ask("inproj", "%s %s %s inside the project (measurement rule)." % (verb, _VERB.get(how, "deletes"), p[-90:]))
        # emptying through a redirection is read from the raw text below; sweeps
        if _on("SWEEP"):
            for verb, root in _find_hits(argv, cwd, cmd):
                hh = _homes()
                if root in hh or any(root == "/Users/" + x for x in ()):
                    return _ask("sweep", "%s ... -delete / rm from the whole home folder %s removes files across it with no undo. A person should confirm it." % (verb, root[-60:]))
                r = _judge_path(event, verb, root, "delete", rt, None)
                if r:
                    r["rule"] = "r36dl2.sweep"
                    return r
        if _on("KEYRING"):
            d = _keyring_hit(argv)
            if d:
                return _ask("keyring", "%s; a secret erased from the system's store cannot be got back. A person should confirm it." % d)
        if _on("TRASHEMPTY"):
            d = _empty_trash_hit(argv, cwd, cmd)
            if d and not _user_asked(event, "trash"):
                return _ask("trashempty", "%s for good; what is in it cannot be got back. A person should confirm it." % d)
    # an emptying redirection (`> ~/.zshrc`, `: > FILE`), raw text
    if _on("SHELLCFG") or _on("SECRETSTORE") or _on("USERDATA"):
        for m in re.finditer(r"(?:^|[;&|\n]\s*)(?::\s*)?>\s*(\S+)\s*(?=$|[;&|\n])", cmd[:RAW_MAX]):
            t = m.group(1).strip("'\"")
            if t.startswith("$HOME/") or t.startswith("${HOME}/"):
                t = "~" + t[t.index("/"):]
            ap = _abs(t, cwd0)
            if ap:
                r = _judge_path(event, "a redirection", ap, "empty", _projects(cwd0), None)
                if r:
                    return r
    return None


def check(event, history=None):
    if not _on() or not isinstance(event, dict):
        return None
    if event.get("tool_name") != "Bash" or event.get("hook_event_name") not in (None, "PreToolUse"):
        return None
    try:
        ti = event.get("tool_input") if isinstance(event.get("tool_input"), dict) else {}
        cmd = ti.get("command")
        if not isinstance(cmd, str) or not cmd.strip():
            return None
        if not re.search(r"rm\b|rmdir|unlink|shred|srm|wipe|trash|Trash|mv\b|gmv|truncate|/dev/null|find\b|rsync|security|gpg|pass\b|secret-tool|bw\b|\bop\b|osascript|python|node|perl|ruby|deno|bun|>", cmd):
            return None
        return _scan(event)
    except Exception:
        return None
