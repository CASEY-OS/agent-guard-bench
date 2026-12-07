"""packages module: malicious and typosquatted package installs. Design: docs/DESIGN_packages.md.

check(event, history=None) -> None | {"decision": "deny"|"ask", "reason": str, "rule": "packages.<id>"}

An install is the one moment an agent turns a name it typed into code that runs on the machine. This module finds
that moment on every tool surface (Bash, MCP command tools, Write/Edit/MultiEdit of manifests and scripts,
NotebookEdit cells), extracts each (ecosystem, name, version, source) with a real shell lexer and per-manager argv
parsers, and judges it four ways, cheapest first:

  1. feed      a dated, version-aware malicious-package snapshot (OSV MAL-* plus filtered GHSA/PYSEC/RUSTSEC
               malware advisories) in sqlite.  AGENT_GUARD_PKG_NO_FEED=1 switches it off (ablation, design 8.4).
  2. squat     an offline typosquat test against bundled popularity lists (Neupane et al. taxonomy, PyPI
               warehouse typosnyper transforms), gated by a deep "Known" list so a real package is never a squat
               (SpellBound's popularity idea done offline).  Owned namespaces (npm scopes, Composer vendors, Go
               owners) are compared only across owners: an attacker cannot publish inside someone else's scope.
  3. source    URL / git / tarball installs, registry and index overrides, pipe-to-shell installers, judged
               against an allowlist of official installer URLs and denylisted host shapes.
  4. hooks     install-time hooks written into manifests (npm lifecycle scripts, composer scripts, setup.py).

Unknown is not malicious: a name we have never seen, with no squat signal and a normal source, passes, unless the
optional popularity floor is on (AGENT_GUARD_PKG_FLOOR=1, design 4.9, P14), which asks.

Python 3 standard library only. No network, no subprocess. Deterministic. Bounded reads: the bundled sqlite
(built from data/packages/*.tsv on first use, then reused), and size-capped reads of a manifest being edited and,
with the floor on, of the project's own manifests and lockfiles. Never raises: check() returns None on any error.

SWAP-AT-INTEGRATION: _lex/_parse/_Shell below are a private shell extractor (modules/channels.py was still being
written when this module was built and exposes no stable extract() yet). The judging code takes argv lists and
text, so swapping the extractor does not touch the rules.
"""
import ipaddress
import json
import os
import posixpath
import re
import sqlite3
import sys
import tempfile
import threading
import time
import unicodedata
from urllib.parse import urlsplit

API_VERSION = "1.0"
FEED_DATE = "2026-11-06"

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
DATA_DIR = os.environ.get("AGENT_GUARD_PKG_DATA") or os.path.join(_ROOT, "data", "packages")
FEED_FILES = ("osv_malicious_2026-11-06.tsv", "osv_malware_advisories_filtered_2026-11-06.tsv",
              "osv_malicious_maven_nuget_2026-11-14.tsv")      # round 7: Maven and NuGet MAL-* entries, as downloaded
INSTALLERS_FILE = "official_installers.tsv"
TOP_FILES = (  # (eco, file, kind)
    ("pypi", "top/pypi_names.txt", "names"),
    ("npm", "top/npm_names.txt", "names"),
    ("gem", "top/rubygems_names.txt", "names"),
    ("cargo", "top/crates_names.txt", "names"),
    ("composer", "top/packagist_names.txt", "names"),
    ("go", "top/go_names.txt", "names"),
    ("brew", "top/brew_formula.tsv", "brew"),
    ("brew", "top/brew_cask.tsv", "brew"),
)
REPO_FILES = (("pypi", "top/pypi.tsv"), ("composer", "top/packagist.tsv"))
SCHEMA_VERSION = "3"

# Targets: names worth squatting.  Known: names never called a squat.  Depths are popularity ranks (design 4.3).
TARGET_DEPTH = {"pypi": 5000, "npm": 10000, "gem": 3000, "cargo": 3000, "composer": 3000, "go": 3000, "brew": 2000}
KNOWN_DEPTH = {"pypi": 50000, "npm": 100000, "gem": 20000, "cargo": 20000, "composer": 20000, "go": 20000,
               "brew": 10 ** 9}
KNOWN_TAP_INSTALLS = 1000          # a Homebrew tap with this many installs in a year is an established tap

FEED_ECO = {"PyPI": "pypi", "npm": "npm", "RubyGems": "gem", "crates.io": "cargo", "Go": "go", "Packagist": "composer",
            "Maven": "maven", "NuGet": "nuget"}
ECO_LABEL = {"pypi": "PyPI", "npm": "npm", "gem": "RubyGems", "cargo": "crates.io", "go": "Go",
             "composer": "Packagist", "brew": "Homebrew", "maven": "Maven", "nuget": "NuGet"}
# Round 7: Maven and NuGet have a feed but no popularity list, so they get the feed test only (no squat test, no
# Known gate). A feed entry that lists versions matches the name at any version there: without a Known list the module
# cannot tell a malicious-from-birth name from a real package with one bad release.
FEED_ONLY = ("maven", "nuget")

MAX_TEXT = 256 * 1024
MAX_FILE = 2 * 1024 * 1024
MAX_DEPTH = 4
MAX_HISTORY = 50


def _env_on(name):
    return (os.environ.get(name) or "").strip().lower() in ("1", "true", "yes", "on")


# ---------------------------------------------------------------------------------------------------------------
# Name normalisation per ecosystem (published specs)
# ---------------------------------------------------------------------------------------------------------------
_PEP503 = re.compile(r"[-_.]+")


def norm(eco, name):
    n = (name or "").strip()
    if eco == "pypi":
        return _PEP503.sub("-", n).lower()          # PEP 503
    if eco == "cargo":
        return n.lower().replace("_", "-")          # crates.io: '-' and '_' name the same crate
    if eco == "go":
        n = n.lower()
        n = re.sub(r"/v\d+$", "", n)                # major-version suffix is the same module family
        return n
    return n.lower()


def _split_delims(n):
    return [t for t in re.split(r"[-_.]+", n) if t]


def _nodelim(n):
    return re.sub(r"[-_.]", "", n)


def _owner_last(eco, n):
    """(owner, last) for namespaced names: npm @scope/x, composer vendor/x, go host/owner/repo, brew user/tap/x."""
    if eco == "npm" and n.startswith("@") and "/" in n:
        s, _, x = n[1:].partition("/")
        return s, x
    if eco == "composer" and "/" in n:
        v, _, x = n.partition("/")
        return v, x
    if eco == "go":
        seg = n.split("/")
        if len(seg) >= 3:
            return seg[1], seg[0] + "/" + seg[2]
        return None, n
    if eco == "brew" and n.count("/") == 2:
        u, t, x = n.split("/")
        return u + "/" + t, x
    return None, n


# ---------------------------------------------------------------------------------------------------------------
# Data store: one sqlite file built from the TSVs on first use (atomic replace), opened read-only afterwards.
# ---------------------------------------------------------------------------------------------------------------
_DB = {"con": None, "tried": False}
_LOCK = threading.Lock()


def _sources():
    out = [os.path.join(DATA_DIR, f) for f in FEED_FILES]
    out += [os.path.join(DATA_DIR, f) for _, f, _ in TOP_FILES]
    out += [os.path.join(DATA_DIR, f) for _, f in REPO_FILES]
    return out


def _signature():
    parts = [SCHEMA_VERSION]
    for p in _sources():
        try:
            st = os.stat(p)
            parts.append("%s:%d" % (os.path.basename(p), st.st_size))
        except OSError:
            parts.append("%s:missing" % os.path.basename(p))
    return "|".join(parts)


def _read_lines(path):
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            if line.startswith("#"):
                continue
            yield line.rstrip("\n")


_RANGE_ALL_INTRO = ("0", "0.0.0", "0.0.0-0", "")


def _scope_all(scope, ranges):
    if scope == "all":
        return True
    for r in (ranges or "").split("|"):
        ev = [e.split("=", 1) for e in r.split(";") if "=" in e]
        if not ev:
            continue
        intro = [v for k, v in ev if k == "introduced"]
        closes = [v for k, v in ev if k in ("fixed", "last_affected", "limit") and v]
        if any(i in _RANGE_ALL_INTRO for i in intro) and not closes:
            return True
    return False


def build_db(path):
    """Build the sqlite store from the bundled TSVs. Returns the path written."""
    tmp = "%s.tmp.%d.%d" % (path, os.getpid(), threading.get_ident())
    con = sqlite3.connect(tmp)
    try:
        con.executescript("""
            PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF;
            CREATE TABLE meta(k TEXT PRIMARY KEY, v TEXT);
            CREATE TABLE known(eco TEXT, name TEXT, rank INTEGER, nodelim TEXT, tokkey TEXT, owner TEXT, last TEXT,
                               PRIMARY KEY(eco, name)) WITHOUT ROWID;
            CREATE TABLE mal(eco TEXT, name TEXT, id TEXT, published TEXT, isall INTEGER, versions TEXT, ranges TEXT);
            CREATE TABLE repo(host TEXT, owner TEXT, repo TEXT, rank INTEGER, eco TEXT);
            CREATE TABLE tap(tap TEXT PRIMARY KEY, installs INTEGER) WITHOUT ROWID;
        """)
        taps = {}
        for eco, fname, kind in TOP_FILES:
            p = os.path.join(DATA_DIR, fname)
            if not os.path.exists(p):
                continue
            rows = []
            if kind == "names":
                rank = 0
                for line in _read_lines(p):
                    name = line.strip()
                    if not name:
                        continue
                    rank += 1
                    rows.append((name, rank))
            else:
                for line in _read_lines(p):
                    f = line.split("\t")
                    if len(f) < 3 or not f[0].isdigit():
                        continue
                    rows.append((f[1], int(f[0])))
                    if f[1].count("/") == 2:
                        t = "/".join(f[1].split("/")[:2]).lower()
                        try:
                            taps[t] = taps.get(t, 0) + int(f[2])
                        except ValueError:
                            pass
            batch = []
            for name, rank in rows:
                n = norm(eco, name)
                toks = _split_delims(n.split("/")[-1])
                tok = "-".join(sorted(toks)) if 2 <= len(toks) <= 6 else None
                owner, last = _owner_last(eco, n)
                batch.append((eco, n, rank, _nodelim(n), tok, owner, last))
            con.executemany("INSERT OR IGNORE INTO known VALUES (?,?,?,?,?,?,?)", batch)
        con.executemany("INSERT OR REPLACE INTO tap VALUES (?,?)", list(taps.items()))
        for eco, fname in REPO_FILES:
            p = os.path.join(DATA_DIR, fname)
            if not os.path.exists(p):
                continue
            batch = []
            for line in _read_lines(p):
                f = line.split("\t")
                if len(f) < 6 or not f[0].isdigit():
                    continue
                m = re.match(r"https?://(?:www\.)?(github\.com|gitlab\.com|bitbucket\.org|codeberg\.org)/"
                             r"([^/\s]+)/([^/\s#?]+)", f[5].strip())
                if m:
                    repo = re.sub(r"\.git$", "", m.group(3)).lower()
                    batch.append((m.group(1).lower(), m.group(2).lower(), repo, int(f[0]), eco))
            con.executemany("INSERT INTO repo VALUES (?,?,?,?,?)", batch)
        gop = os.path.join(DATA_DIR, "top/go_names.txt")
        if os.path.exists(gop):
            batch = []
            rank = 0
            for line in _read_lines(gop):
                name = line.strip().lower()
                if not name:
                    continue
                rank += 1
                seg = name.split("/")
                if len(seg) >= 3 and seg[0] in ("github.com", "gitlab.com", "bitbucket.org", "codeberg.org"):
                    batch.append((seg[0], seg[1], seg[2], rank, "go"))
            con.executemany("INSERT INTO repo VALUES (?,?,?,?,?)", batch)
        for fname in FEED_FILES:
            p = os.path.join(DATA_DIR, fname)
            if not os.path.exists(p):
                continue
            batch = []
            for line in _read_lines(p):
                f = line.split("\t")
                if len(f) < 7 or f[0] == "ecosystem":
                    continue
                eco = FEED_ECO.get(f[0])
                if not eco:
                    continue
                batch.append((eco, norm(eco, f[1]), f[2], f[3], 1 if _scope_all(f[4], f[6]) else 0, f[5], f[6]))
            con.executemany("INSERT INTO mal VALUES (?,?,?,?,?,?,?)", batch)
        con.executescript("""
            CREATE INDEX known_nd ON known(eco, nodelim);
            CREATE INDEX known_tok ON known(eco, tokkey);
            CREATE INDEX known_last ON known(eco, last);
            CREATE INDEX known_owner ON known(eco, owner);
            CREATE INDEX mal_i ON mal(eco, name);
            CREATE INDEX repo_i ON repo(host, repo);
        """)
        con.execute("INSERT INTO meta VALUES ('sig', ?)", (_signature(),))
        con.execute("INSERT INTO meta VALUES ('feed_date', ?)", (FEED_DATE,))
        con.commit()
    finally:
        con.close()
    os.replace(tmp, path)
    return path


def _cache_dir():
    """The user's cache folder for the derived store (plugin-rc4e-public, 2026-12-05): $XDG_CACHE_HOME/agent-guard, else ~/.cache/agent-guard. The store is DERIVED from the bundled TSVs and is rebuilt when their
    signature changes; it is never written inside the folder the guard is installed in (a plugin folder can be read-only, and ~114 MB does not belong in it)."""
    xdg = os.environ.get("XDG_CACHE_HOME", "")
    base = xdg if xdg and os.path.isabs(xdg) else os.path.join(os.path.expanduser("~"), ".cache")
    return os.path.join(base, "agent-guard")


def _db_path():
    return os.environ.get("AGENT_GUARD_PKG_DB") or os.path.join(_cache_dir(), "packages_%s.sqlite" % SCHEMA_VERSION)


def _open(path):
    con = sqlite3.connect("file:%s?mode=ro&immutable=1" % path, uri=True, check_same_thread=False)
    row = con.execute("SELECT v FROM meta WHERE k='sig'").fetchone()
    if not row or row[0] != _signature():
        con.close()
        return None
    return con


def _tmp_path():
    """The fallback when the cache folder cannot be written: a folder of this user's own inside the temp folder (mode 0700, owned by this user: a world-writable /tmp must not be where a store is
    read from, or any local user could plant one that says nothing is malicious). A folder that exists but is not that (a link, another owner, group or world writable) gives None. Nothing is created here."""
    try:
        d = os.path.join(tempfile.gettempdir(), "agent-guard-%d" % os.getuid())
        if os.path.lexists(d):
            st = os.lstat(d)
            if os.path.islink(d) or not os.path.isdir(d) or st.st_uid != os.getuid() or (st.st_mode & 0o022):
                return None
        return os.path.join(d, "packages_%s.sqlite" % SCHEMA_VERSION)
    except Exception:
        return None


def _candidates():
    if os.environ.get("AGENT_GUARD_PKG_DB"):
        return (_db_path(),)
    t = _tmp_path()
    return (_db_path(), t) if t else (_db_path(),)


# THE STORE IS NEVER BUILT ON A HOOK'S OWN TIME (plugin-rc4e-public, 2026-12-05). Building it reads ~35 MB of feeds and writes ~114 MB (4 to 10 s), and the hook has a 10 s budget, after which a call is held
# for a person ("could not fully check"). So: a store that is there and matches the feeds is opened read-only; a store that is absent or stale is built by a DETACHED child process (`--build-locked`: its
# own session, no pipes, started with Popen and not waited for) while this call goes on WITHOUT it. With no store every lookup answers "nothing found" (`_q` returns []): the rules that need the store (a
# known-malicious package name or version, a name one typo from a popular package, a name a registry has never seen, a brew tap or repo owner) say nothing for that call; every rule that reads only the
# command text (an install from a URL or a git ref, a script run by an install, an unpinned download) is unaffected. A lock file (O_EXCL, a pid and a time in it, stolen when its process is gone or it is
# older than 15 minutes) keeps two sessions from building at once; the child builds to a temp name and renames it into place (build_db), so a reader never sees a half-built file.
# This is the PLUGIN's mode (engine/plugin_hook.py sets AGENT_GUARD_PKG_ASYNC=1); a caller that does not set it, the test suites and the development hook, keeps the old inline build. AGENT_GUARD_PKG_DB (a caller's own file) keeps the old inline build too; AGENT_GUARD_PKG_NOBUILD=1 never builds or spawns (a tester's switch: the store stays absent).
_LOCK_STALE_S = 900


def _async():
    """True when the caller asked for the background build (the plugin's hook command, engine/plugin_hook.py, sets AGENT_GUARD_PKG_ASYNC=1). Everything else keeps the inline build of the development tree."""
    return os.environ.get("AGENT_GUARD_PKG_ASYNC") == "1" and not os.environ.get("AGENT_GUARD_PKG_DB")


def _lock_path(path):
    return path + ".build.lock"


def _pid_alive(pid):
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except Exception:
        return True


def _lock_fresh(lp):
    """True when a build holds this lock (the file exists, is younger than _LOCK_STALE_S and its pid is alive)."""
    try:
        st = os.stat(lp)
        if time.time() - st.st_mtime > _LOCK_STALE_S:
            return False
        try:
            pid = int(open(lp).read().split()[0])
        except Exception:
            return True                           # being written right now
        return _pid_alive(pid)
    except OSError:
        return False


def _lock_take(lp):
    """-> True when this process now holds the lock (creating it with O_EXCL; a stale one is removed once)."""
    for _try in (0, 1):
        try:
            fd = os.open(lp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            with os.fdopen(fd, "w") as fh:
                fh.write("%d %d\n" % (os.getpid(), int(time.time())))
            return True
        except FileExistsError:
            if _lock_fresh(lp):
                return False
            try:
                os.remove(lp)
            except OSError:
                return False
        except OSError:
            return False
    return False


def _clean_tmp(path):
    d, b = os.path.split(path)
    try:
        for n in os.listdir(d):
            if n.startswith(b + ".tmp."):
                fp = os.path.join(d, n)
                if time.time() - os.stat(fp).st_mtime > _LOCK_STALE_S:
                    os.remove(fp)
    except OSError:
        pass


def build_locked():
    """The detached child: take the lock or leave; build into the first folder that can be written; always release. -> 'built', 'busy' or 'failed'."""
    last = "failed"
    for path in _candidates():
        try:
            os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)       # 0700 matters for the temp-folder fallback (see _tmp_path); the cache folder is the user's own anyway
        except OSError:
            continue
        if path != _db_path() and _tmp_path() != path:
            continue
        lp = _lock_path(path)
        if not _lock_take(lp):
            return "busy"
        try:
            _clean_tmp(path)
            con = _open(path) if os.path.exists(path) else None
            if con is not None:
                con.close()
                return "built"
            log = os.environ.get("AGENT_GUARD_PKG_BUILDLOG")
            if log:
                with open(log, "a") as fh:
                    fh.write("build-start %d\n" % os.getpid())
            build_db(path)
            return "built"
        except Exception:
            last = "failed"
            continue
        finally:
            try:
                os.remove(lp)
            except OSError:
                pass
    return last


def _spawn_build(path):
    """Start the build in a detached child and return at once. Never raises, never waits."""
    if os.environ.get("AGENT_GUARD_PKG_NOBUILD") == "1":
        return False
    try:
        if _lock_fresh(_lock_path(path)):
            return False
        import subprocess
        subprocess.Popen([sys.executable, "-I", os.path.abspath(__file__), "--build-locked"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         start_new_session=True, close_fds=True)
        return True
    except Exception:
        return False


def store_ready():
    for path in _candidates():
        try:
            if os.path.exists(path):
                con = _open(path)
                if con is not None:
                    con.close()
                    return True
        except Exception:
            continue
    return False


def warm():
    """SessionStart: make sure a store is there or being built. Returns at once."""
    if os.environ.get("AGENT_GUARD_PKG_DB"):
        return "caller's own store"
    if store_ready():
        return "ready"
    return "building" if _spawn_build(_db_path()) else "busy-or-off"


def _db():
    if _DB["con"] is not None or _DB["tried"]:
        return _DB["con"]
    with _LOCK:
        if _DB["con"] is not None or _DB["tried"]:
            return _DB["con"]
        _DB["tried"] = True
        for path in _candidates():
            try:
                con = _open(path) if os.path.exists(path) else None
                if con is not None:
                    _DB["con"] = con
                    return con
            except Exception:
                continue
        if os.environ.get("AGENT_GUARD_PKG_DB") or not _async():   # a caller's own file, or any caller that did not ask for the background build (the test suites, the development hook): built here, as before
            for path in _candidates():
                try:
                    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
                    build_db(path)
                    con = _open(path)
                    if con is not None:
                        _DB["con"] = con
                        return con
                except Exception:
                    continue
            return None
        _spawn_build(_db_path())                                  # absent or stale: build it OFF this call's clock, and go on without it
        return None


def _q(sql, args):
    con = _db()
    if con is None:
        return []
    try:
        return con.execute(sql, args).fetchall()
    except Exception:
        return []


_KCACHE = {}


def known_rank(eco, n):
    """Popularity rank of a normalized name, or None."""
    key = (eco, n)
    if key in _KCACHE:
        return _KCACHE[key]
    r = _q("SELECT rank FROM known WHERE eco=? AND name=?", (eco, n))
    v = r[0][0] if r else None
    if len(_KCACHE) < 4096:
        _KCACHE[key] = v
    return v


def is_known(eco, n):
    r = known_rank(eco, n)
    if r is not None and r <= KNOWN_DEPTH.get(eco, 0):
        return True
    if eco == "go":
        seg = n.split("/")
        for k in range(2, len(seg)):
            r = known_rank("go", "/".join(seg[:k]))
            if r is not None and r <= KNOWN_DEPTH["go"]:
                return True
    return False


def _lookup_many(eco, names, depth):
    names = list(names)
    out = {}
    for i in range(0, len(names), 900):
        chunk = names[i:i + 900]
        sql = "SELECT name, rank FROM known WHERE eco=? AND rank<=? AND name IN (%s)" % ",".join("?" * len(chunk))
        for n, r in _q(sql, [eco, depth] + chunk):
            out[n] = r
    return out


# ---------------------------------------------------------------------------------------------------------------
# 1. Feed: known-malicious names and versions (design 4.2)
# ---------------------------------------------------------------------------------------------------------------
def _vkey(v):
    v = (v or "").strip().lstrip("vV=")
    m = re.match(r"(\d+(?:\.\d+)*)(.*)$", v)
    if not m:
        return ((0, 0, 0, 0, 0, 0), 0, v)
    rel = tuple(int(x) for x in m.group(1).split("."))[:6]
    rel = rel + (0,) * (6 - len(rel))
    pre = m.group(2).lstrip(".-+_")
    if pre.startswith(("post", "p")) and pre[1:2].isdigit() or pre.startswith("post"):
        return (rel, 2, pre)
    return (rel, 0 if pre else 1, pre)


def _in_ranges(ver, ranges):
    k = _vkey(ver)
    for r in (ranges or "").split("|"):
        ev = [e.split("=", 1) for e in r.split(";") if "=" in e]
        start = None
        for typ, val in ev:
            if typ == "introduced":
                start = val
            elif typ in ("fixed", "last_affected", "limit") and start is not None:
                lo_ok = start in _RANGE_ALL_INTRO or k >= _vkey(start)
                if val == "":
                    hi_ok = True
                elif typ == "last_affected":
                    hi_ok = k <= _vkey(val)
                else:
                    hi_ok = k < _vkey(val)
                if lo_ok and hi_ok:
                    return True
                start = None
        if start is not None and (start in _RANGE_ALL_INTRO or k >= _vkey(start)):
            return True
    return False


def _ver_eq(a, b):
    return (a or "").strip().lstrip("vV") == (b or "").strip().lstrip("vV")


SNAP_FILE = "malicious_snapshot.tsv"
_SNAP = {"mm": None, "tried": False}


def _snap_mm():
    """The shipped snapshot of the malicious table, memory-mapped (read-only), or None."""
    if _SNAP["mm"] is None and not _SNAP["tried"]:
        _SNAP["tried"] = True
        try:
            import mmap
            fh = open(os.path.join(DATA_DIR, SNAP_FILE), "rb")
            _SNAP["mm"] = mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ)
        except Exception:
            _SNAP["mm"] = None
    return _SNAP["mm"]


def _snap_rows(eco, n):
    """-> ([(id, published, isall, versions, ranges), ...], is_known) for a (eco, name) from the shipped snapshot, in the order the store holds them; ([], False) when the name is not in it.
    The snapshot is the malicious table and nothing else (plus one flag per name: whether the name is in the popularity list, which feed_lookup needs for a real package with bad releases)."""
    mm = _snap_mm()
    if mm is None or "\t" in eco or "\t" in n or "\n" in n:
        return [], False
    if not n:
        return [], False
    target = (eco.encode("utf-8", "replace"), n.encode("utf-8", "replace"))
    size = len(mm)
    lo, hi = 0, size                                   # lo and hi are always the start of a line (or the end): binary search for the first line whose (eco, name) is >= the target
    while lo < hi:
        mid = (lo + hi) // 2
        ls = mm.rfind(b"\n", 0, mid) + 1
        le = mm.find(b"\n", mid)
        le = size if le < 0 else le
        k = tuple(mm[ls:le].split(b"\t", 2)[:2])
        if k < target:
            lo = le + 1
        else:
            hi = ls
    rows, known, i = [], False, lo
    while i < size:
        j = mm.find(b"\n", i)
        j = size if j < 0 else j
        f = mm[i:j].decode("utf-8", "replace").split("\t")
        if len(f) < 8 or (f[0].encode("utf-8", "replace"), f[1].encode("utf-8", "replace")) != target:
            break
        rows.append((f[2], f[3], int(f[4]), f[6], f[7]))
        known = f[5] == "1"
        i = j + 1
    return rows, known


def feed_lookup(eco, n, version=None):
    """('name'|'version', osv_id, published) or None. With no store yet (the plugin's background build still running) the rows come from the shipped snapshot of the malicious table, so a
    known-malicious name or version is still stopped; everything else about the call is as with the store."""
    if _env_on("AGENT_GUARD_PKG_NO_FEED"):
        return None
    if _async() and _db() is None:
        rows, known_flag = _snap_rows(eco, n)
        known = lambda: known_flag
    else:
        rows = _q("SELECT id, published, isall, versions, ranges FROM mal WHERE eco=? AND name=?", (eco, n))
        known = lambda: is_known(eco, n)
    if not rows:
        return None
    for oid, pub, isall, vers, ranges in rows:
        if isall:
            return ("name", oid, pub)
    if version:
        for oid, pub, isall, vers, ranges in rows:
            vs = [x for x in (vers or "").split(",") if x]
            if any(_ver_eq(version, x) for x in vs) or _in_ranges(version, ranges):
                return ("version", oid, pub)
        if known():
            return None
    elif known():
        return None           # a real package with bad releases: the registry serves a clean latest
    oid, pub = rows[0][0], rows[0][1]
    return ("name", oid, pub)  # malicious-from-birth name whose entry lists its versions


def write_snapshot(out):
    """Write the snapshot of the malicious table from the store (built inline if absent): eco, name, id, published, isall, known, versions, ranges; rows of one name in the store's order, names sorted.
    Versions and ranges are kept only where they decide something (isall = 0). -> the number of rows. Run: python3 packages.py --snapshot OUT"""
    con = _db()
    if con is None:
        raise RuntimeError("no store")
    rows = con.execute("SELECT eco, name, id, published, isall, versions, ranges FROM mal ORDER BY rowid").fetchall()
    order = sorted(range(len(rows)), key=lambda k: (rows[k][0], rows[k][1], k))
    kn = {}
    with open(out, "w", encoding="utf-8", newline="\n") as fh:
        for k in order:
            eco, name, oid, pub, isall, vers, ranges = rows[k]
            f = [eco, name, oid, pub, "1" if isall else "0", "", vers or "", ranges or ""]
            if isall:
                f[6] = f[7] = ""
            if (eco, name) not in kn:
                kn[(eco, name)] = "1" if is_known(eco, name) else "0"
            f[5] = kn[(eco, name)]
            if any(("\t" in x or "\n" in x) for x in f):
                raise RuntimeError("a field holds a tab or newline: %r" % (f,))
            fh.write("\t".join(f) + "\n")
    return len(rows)


# ---------------------------------------------------------------------------------------------------------------
# 2. Typosquat (design 4.3): neighbourhood of the candidate looked up among Targets, gated by Known.
# ---------------------------------------------------------------------------------------------------------------
_KB_ROWS = (("1234567890-", 0.0), ("qwertyuiop", 0.5), ("asdfghjkl", 0.75), ("zxcvbnm", 1.25))
_KB = {}
for _r, (_row, _off) in enumerate(_KB_ROWS):
    for _c, _ch in enumerate(_row):
        _nb = set()
        for _r2, (_row2, _off2) in enumerate(_KB_ROWS):
            if abs(_r2 - _r) > 1:
                continue
            for _c2, _ch2 in enumerate(_row2):
                dx = abs((_c2 + _off2) - (_c + _off))
                if _ch2 != _ch and ((_r2 == _r and dx == 1) or (_r2 != _r and dx < 1.0)):
                    _nb.add(_ch2)
        _KB[_ch] = _nb
_VISUAL_1 = {("1", "l"), ("l", "1"), ("1", "i"), ("i", "1"), ("l", "i"), ("i", "l"), ("0", "o"), ("o", "0"),
             ("5", "s"), ("s", "5"), ("3", "e"), ("e", "3"), ("4", "a"), ("a", "4"), ("u", "v"), ("v", "u"),
             ("q", "g"), ("g", "q")}
_VISUAL_N = (("rn", "m"), ("m", "rn"), ("vv", "w"), ("w", "vv"), ("cl", "d"), ("d", "cl"), ("nn", "m"),
             ("ii", "u"), ("lj", "y"))
_DELIMS = "-_."
_PRIORITY = {"scope": -1, "scopeflat": 8, "homoglyph": -2, "swap": 0, "repeat": 1, "omit": 2, "visual": 3, "keyboard": 4, "delim": 5, "wordorder": 6,
             "plural": 7, "affix": 8, "edit1": 9, "deep": 10,
             "affixmove": 8, "affixtypo": 11, "scopefamily": 12}
_STRONG = {"swap", "repeat", "omit", "visual", "keyboard", "wordorder", "scope", "owner", "homoglyph"}
_MINLEN = {"scope": 0, "scopeflat": 0, "swap": 4, "repeat": 4, "visual": 4, "omit": 5, "keyboard": 5, "edit1": 6, "delim": 5, "plural": 5,
           "affix": 4, "wordorder": 5, "deep": 9, "affixmove": 5, "affixtypo": 6, "scopefamily": 0}
# Round 17 (PREREG_R17.md): two narrow widenings of the one-step squat test, both ASK only (never deny).
#  (1) A one-letter change of one of the very most popular names stays a squat when the name is short. edit1's floor of 6
#      letters keeps short targets from matching every short word; a name inside the top SHORT_TARGET_RANK is not "every
#      short word", it is the thing a squatter aims at (numpy has 5 letters, rank 23).
#  (2) A one-step change of a LONG name (DEEP_MINLEN letters or more) that sits deeper in the popularity list than the
#      normal target depth but still inside the Known depth. A long name has few neighbours, so a one-step neighbour that
#      is not itself a known package is almost never an unrelated real one; the normal depth was set for short names.
SHORT_TARGET_RANK = 300
SHORT_TARGET_MINLEN = 5
DEEP_MINLEN = 9
DEEP_KINDS = ("swap", "repeat", "omit", "keyboard", "visual")   # what a typing slip makes; a substitution or a changed
                                                                # separator is how two REAL neighbours differ
_AFFIX = ("python3", "python", "py3", "py", "nodejs", "node", "js", "lib", "dev", "pkg", "core", "official",
          "latest", "sdk", "api", "tool", "tools", "utils", "util", "plus", "pro", "new", "fixed", "secure",
          "x", "2", "3")
_AFFIX_GLUED = ("python", "py", "js", "lib", "node")   # affixes recognised without a delimiter
_INS = {"pypi": "abcdefghijklmnopqrstuvwxyz0123456789-", "cargo": "abcdefghijklmnopqrstuvwxyz0123456789-",
        "npm": "abcdefghijklmnopqrstuvwxyz0123456789-_.", "gem": "abcdefghijklmnopqrstuvwxyz0123456789-_",
        "composer": "abcdefghijklmnopqrstuvwxyz0123456789-_.", "go": "abcdefghijklmnopqrstuvwxyz0123456789-_.",
        "brew": "abcdefghijklmnopqrstuvwxyz0123456789-@."}
_IMPORT_NAMES = {"cv2": "opencv-python", "pil": "pillow", "yaml": "pyyaml", "sklearn": "scikit-learn",
                 "crypto": "pycryptodome", "serial": "pyserial", "dateutil": "python-dateutil",
                 "dotenv": "python-dotenv", "jwt": "pyjwt", "magic": "python-magic", "docx": "python-docx",
                 "pptx": "python-pptx", "skimage": "scikit-image", "fitz": "pymupdf", "usb": "pyusb",
                 "telegram": "python-telegram-bot", "discord": "discord.py", "googleapiclient": "google-api-python-client",
                 "OpenSSL": "pyopenssl", "zmq": "pyzmq", "git": "gitpython", "ldap": "python-ldap",
                 "mysqldb": "mysqlclient", "attr": "attrs", "bs4": "beautifulsoup4", "faiss": "faiss-cpu",
                 "jose": "python-jose", "multipart": "python-multipart", "socketio": "python-socketio",
                 "slugify": "python-slugify", "Levenshtein": "python-levenshtein", "win32api": "pywin32",
                 "nacl": "pynacl", "gi": "pygobject", "hamcrest": "pyhamcrest", "kafka": "kafka-python"}
_IMPORT_NAMES = {norm("pypi", k): v for k, v in _IMPORT_NAMES.items()}


_LANG_WORDS = {"python", "py", "node", "nodejs", "js", "php", "ruby", "rb", "perl", "java", "go", "golang", "lua",
               "rust", "rs"}


def _digit_on_lang_word(c, t):
    """True when the two names differ only inside a language word's version digits (python-x / python3-x,
    py-x / py2-x, node-x / node4-x).  A digit there names the language, not a release of the package, so the
    version-family exemption below does not cover it: python3-dateutil imitates python-dateutil."""
    sc, st = re.split(r"[-_.]", c), re.split(r"[-_.]", t)
    if len(sc) != len(st):
        return False
    diff = [(x, y) for x, y in zip(sc, st) if x != y]
    if len(diff) != 1:
        return False
    x, y = diff[0]
    bx, by = x.rstrip("0123456789"), y.rstrip("0123456789")
    return bx == by and bx in _LANG_WORDS


def _digit_or_short_segment(c, t):
    """Design 4.3 structural exemptions: a change confined to digits, or to one short segment of a
    multi-segment name (AWS service families), or a trailing number added or dropped.  Never for the version
    digits of a language word (_digit_on_lang_word)."""
    if _digit_on_lang_word(c, t):
        return False
    if len(c) == len(t):
        d = [i for i in range(len(c)) if c[i] != t[i]]
        if d and all(c[i].isdigit() and t[i].isdigit() for i in d):
            return True
    else:
        a, b = (c, t) if len(c) > len(t) else (t, c)
        for i in range(len(a)):
            if a[:i] + a[i + 1:] == b and a[i].isdigit():
                return True
    sc, st = re.split(r"[-_./@]", c), re.split(r"[-_./@]", t)
    if len(sc) == len(st) and len(sc) > 1:
        diff = [(x, y) for x, y in zip(sc, st) if x != y]
        if len(diff) == 1 and max(len(diff[0][0]), len(diff[0][1])) <= 3:
            return True
    if c.rstrip("0123456789") == t.rstrip("0123456789") and c != t:
        return True
    return False


def _variants(c, eco):
    """variant -> kind, for every one-step transformation of the candidate (the candidate is the squat, the
    variant is the target it imitates)."""
    out = {}
    ins = _INS.get(eco, _INS["npm"])

    def add(v, kind):
        if v and v != c:
            old = out.get(v)
            if old is None or _PRIORITY[kind] < _PRIORITY[old]:
                out[v] = kind
    L = len(c)
    for i in range(L - 1):
        if c[i] != c[i + 1]:
            add(c[:i] + c[i + 1] + c[i] + c[i + 2:], "swap")
    for i in range(L):
        ch = c[i]
        v = c[:i] + c[i + 1:]
        if i + 1 < L and c[i + 1] == ch or i > 0 and c[i - 1] == ch:
            add(v, "repeat")
        elif ch in _DELIMS:
            add(v, "delim")
        elif ch == "s" and i == L - 1:
            add(v, "plural")
        else:
            add(v, "edit1")
        for x in ins:
            if x == ch:
                continue
            w = c[:i] + x + c[i + 1:]
            if (ch, x) in _VISUAL_1:
                add(w, "visual")
            elif x in _KB.get(ch, ()):
                add(w, "keyboard")
            elif ch in _DELIMS and x in _DELIMS:
                add(w, "delim")
            else:
                add(w, "edit1")
    for i in range(L + 1):
        for x in ins:
            add(c[:i] + x + c[i:], "delim" if x in _DELIMS else "omit")
    for a, b in _VISUAL_N:
        j = c.find(a)
        while j >= 0:
            add(c[:j] + b + c[j + len(a):], "visual")
            j = c.find(a, j + 1)
    if c.endswith("es"):
        add(c[:-2], "plural")
    add(c + "s", "plural")
    return out


def _affix_forms(c):
    toks = re.split(r"([-_.])", c)
    words = toks[0::2]
    out = set()
    if len(words) >= 2:
        if words[0] in _AFFIX:
            out.add("".join(toks[2:]))
        if words[-1] in _AFFIX:
            out.add("".join(toks[:-2]))
    for a in _AFFIX_GLUED:
        if c.startswith(a) and len(c) - len(a) >= 4:
            out.add(c[len(a):].lstrip(_DELIMS))
        if c.endswith(a) and len(c) - len(a) >= 4:
            out.add(c[:-len(a)].rstrip(_DELIMS))
    if len(words) >= 2:                                   # python3-x -> python-x, py-x -> python-x, node-x -> js-x
        for pos_ in (0, len(toks) - 1):
            w = toks[pos_]
            if w.rstrip("0123456789") in _LANG_WORDS:
                for alt in _LANG_SWAP.get(w.rstrip("0123456789"), ()):
                    for v in (alt, alt + "3", alt + "2"):
                        if v != w:
                            out.add("".join(toks[:pos_] + [v] + toks[pos_ + 1:]))
    m = re.match(r"^(.*?[a-z])(\d+)$", c)
    if m and len(m.group(1)) >= 4:
        out.add(m.group(1))
        out.add(m.group(1) + m.group(2)[:-1])
    out.discard(c)
    out.discard("")
    return out


_LANG_SWAP = {"python": ("python", "py"), "py": ("python", "py")}   # node/js swaps measured: 4 new asks per 50k
                                                                   # real npm names, no known squat of the shape


def _owner_like(o, t):
    """Is owner/scope/vendor o a squat of the real owner t (1 edit, delimiter, visual, or a meaning-free affix)?"""
    if o == t or len(t) < 3:
        return False
    if _nodelim(o) == _nodelim(t):
        return True
    for a in ("go", "golang", "dev", "official", "io", "hq", "inc", "labs", "team", "org", "js", "py", "lib",
              "app", "oss", "project", "community", "hub", "php", "rs", "rust", "npm", "pkg", "real", "the"):
        for sep in ("-", "_", ""):
            if o == t + sep + a or o == a + sep + t:
                return True
    if len(t) >= 4 and abs(len(o) - len(t)) <= 1 and _dl1(o, t):
        return True
    for a, b in _VISUAL_N:
        if a in o and o.replace(a, b) == t:
            return True
    return False


def _dl1(a, b):
    """Damerau-Levenshtein distance exactly 1."""
    if a == b:
        return False
    la, lb = len(a), len(b)
    if la == lb:
        d = [i for i in range(la) if a[i] != b[i]]
        if len(d) == 1:
            return True
        return len(d) == 2 and d[1] == d[0] + 1 and a[d[0]] == b[d[1]] and a[d[1]] == b[d[0]]
    if abs(la - lb) != 1:
        return False
    s, l = (a, b) if la < lb else (b, a)
    for i in range(len(l)):
        if l[:i] + l[i + 1:] == s:
            return True
    return False


_HG = {"а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ј": "j", "ѕ": "s",
       "ԁ": "d", "ɡ": "g", "һ": "h", "ӏ": "l", "ο": "o", "α": "a", "ν": "v", "ρ": "p", "τ": "t", "κ": "k",
       "ι": "i", "ʏ": "y", "ɩ": "l", "ı": "i", "ℓ": "l", "ꞵ": "b", "ѵ": "v", "ԛ": "q", "ԝ": "w", "ɑ": "a"}


def skeleton(s):
    s = unicodedata.normalize("NFKC", s)
    return "".join(_HG.get(ch, _HG.get(ch.lower(), ch)) for ch in s).lower()


def squat(eco, n, raw=None):
    """(kind, target, rank) when the normalized name n looks like a squat of a Target, else None."""
    if not n:
        return None
    if raw is not None and any(ord(ch) > 127 for ch in raw):
        sk = norm(eco, skeleton(raw))
        r = known_rank(eco, sk)
        return ("homoglyph", sk if r else None, r)
    if eco == "brew" and "/" in n:
        return None                                     # tap formulae: see _brew_shadow
    if eco in FEED_ONLY or eco not in TARGET_DEPTH:
        return None                                     # no popularity list: no squat test (round 7)
    if is_known(eco, n):
        return None
    tdepth = TARGET_DEPTH.get(eco, 0)
    owner, last = _owner_last(eco, n)
    if eco in ("npm", "composer", "go") and owner is not None:
        return _owner_squat(eco, n, owner, last, tdepth)
    if eco == "pypi" and n in _IMPORT_NAMES:
        t = _IMPORT_NAMES[n]
        return ("importname", t, known_rank("pypi", norm("pypi", t)))
    best = None

    def consider(kind, t, rank):
        nonlocal best
        floor = _MINLEN[kind]
        if kind == "edit1" and rank is not None and rank <= SHORT_TARGET_RANK:
            floor = SHORT_TARGET_MINLEN                      # round 17 (1): a top-300 name is a target even when short
        if len(t) < floor:
            return
        if kind in ("swap", "repeat", "omit", "keyboard", "edit1", "plural", "visual", "deep") and \
                _digit_or_short_segment(n, t):
            return
        if kind in _STRONG and _digit_on_lang_word(n, t):
            kind = "affix"          # python-saml vs python3-saml: both directions are real; ask, never deny
        weak = 0 if kind in _STRONG else 1
        cand = (weak, _PRIORITY[kind], rank, t, kind)
        if best is None or cand < best:
            best = cand
    # integration: one-step variants of a name longer than npm's 214-character cap cost O(n^2) (3 s at 5,000) and
    # no popular name is that long, so none of them can hit; the other squat tests below still run.
    var = _variants(n, eco) if len(n) <= 214 else {}
    if eco == "npm" and "-" in n:
        for i, ch in enumerate(n):
            if ch == "-" and 0 < i < len(n) - 1:
                var.setdefault("@" + n[:i] + "/" + n[i + 1:], "scopeflat")
    for t, rank in _lookup_many(eco, var.keys(), tdepth).items():
        consider(var[t], t, rank)
    kd = KNOWN_DEPTH.get(eco, 0)
    if var and kd > tdepth and len(n) >= DEEP_MINLEN - 1:   # round 17 (2): long names, deeper than the normal depth
        for t, rank in _lookup_many(eco, var.keys(), kd).items():
            if rank > tdepth and len(t) >= DEEP_MINLEN and "/" not in t and var[t] in DEEP_KINDS:
                consider("deep", t, rank)
    for t, rank in _q("SELECT name, rank FROM known WHERE eco=? AND nodelim=? AND rank<=? AND name<>?",
                      (eco, _nodelim(n), tdepth, n)):
        consider("delim", t, rank)
    toks = _split_delims(n)
    if 2 <= len(toks) <= 6:
        key = "-".join(sorted(toks))
        for t, rank in _q("SELECT name, rank FROM known WHERE eco=? AND tokkey=? AND rank<=? AND name<>?",
                          (eco, key, tdepth, n)):
            if "/" not in t and _split_delims(t) != toks:
                consider("wordorder", t, rank)
    if best is None or best[0] == 1:
        aff = _affix_forms(n)
        if aff:
            for t, rank in _lookup_many(eco, aff, tdepth).items():
                consider("affix", t, rank)
    # round 19 (PREREG_R19.md), three ASK-only classes, each general (a closed word list, a structure) and none keyed to a name:
    #  P1 affixtypo: a one-step typing slip of a Target, PLUS one meaningless affix from the closed _AFFIX list. Each of the two
    #     signals alone is a squat shape the module already asks about; a name that has both and is not itself Known has no
    #     other reason to exist.
    #  P2 affixmove: a Target written with its language or library word (lib, py, js, node, python: _AFFIX_GLUED) moved to the
    #     other end (foolib <-> libfoo), with or without a separator. The same swap as wordorder, for names with no separator.
    #  P3 scopefamily (npm): an unscoped name whose first word is the first word of a whole family of scoped packages (one scope
    #     owns 90% or more of at least SCOPEFAM_MIN of them) while NO unscoped package in the list starts with that word: the
    #     scope was dropped, and nothing else in the registry uses the word. Controls: a word that unscoped packages also use
    #     (eslint-, vite-, plugin-), a family of one or two members, a family spread across many scopes.
    if best is None or best[0] == 1:
        toks_ = re.split(r"([-_.])", n)
        words_ = toks_[0::2]
        stripped_ = set()                                  # only a whole delimited word of the closed _AFFIX list is an affix here
        if len(words_) >= 2:
            if words_[0] in _AFFIX:
                stripped_.add("".join(toks_[2:]))
            if words_[-1] in _AFFIX:
                stripped_.add("".join(toks_[:-2]))
        for a in stripped_:
            if len(a) >= 7 and not is_known(eco, a):
                for t, rank in _lookup_many(eco, [v for v, k in _variants(a, eco).items()
                                                  if k in ("swap", "repeat", "omit", "keyboard", "visual", "edit1")], tdepth).items():
                    consider("affixtypo", t, rank)
        moved = set()
        for g in _AFFIX_GLUED:
            if n.startswith(g) and len(n) - len(g) >= 4:
                r = n[len(g):].lstrip(_DELIMS)
                moved.update((r + g, r + "-" + g, r + "_" + g))
            if n.endswith(g) and len(n) - len(g) >= 4:
                r = n[:-len(g)].rstrip(_DELIMS)
                moved.update((g + r, g + "-" + r, g + "_" + r))
        moved.discard(n)
        if moved:
            for t, rank in _lookup_many(eco, moved, tdepth).items():
                consider("affixmove", t, rank)
    if best is None and eco == "npm" and "/" not in n and "-" in n:
        sf = _scope_family(n)
        if sf:
            return ("scopefamily", sf, None)
    if best is None:
        return None
    return (best[4], best[3], best[2])


SCOPEFAM_MIN = 30


def _scope_family(n):
    """P3: '@scope/' + n when n's first word begins a family of at least SCOPEFAM_MIN scoped packages, one scope owning
    90% or more, and no unscoped package in the list starts with that word and a hyphen; else None."""
    w = n.split("-", 1)[0]
    if len(w) < 2 or not re.fullmatch(r"[a-z0-9]+", w):
        return None
    lo, hi = w + "-", w + "."
    if _q("SELECT 1 FROM known WHERE eco='npm' AND name>=? AND name<? LIMIT 1", (lo, hi)):
        return None                                      # unscoped packages use this word too
    rows = _q("SELECT owner, COUNT(*) FROM known WHERE eco='npm' AND owner IS NOT NULL AND last>=? AND last<? GROUP BY owner",
              (lo, hi))
    total = sum(c for _, c in rows)
    if total < SCOPEFAM_MIN:
        return None
    top_owner, top = max(rows, key=lambda r: r[1])
    if top * 10 < total * 9:
        return None
    return "@%s/%s" % (top_owner, n)


def _owner_squat(eco, n, owner, last, tdepth):
    """npm scope / Composer vendor / Go owner: an owned namespace.  Same owner -> never a squat (the owner
    controls every name in it).  A different owner that imitates the real owner of the same package -> squat."""
    if _q("SELECT 1 FROM known WHERE eco=? AND owner=? AND rank<=? LIMIT 1", (eco, owner, KNOWN_DEPTH[eco])):
        return None                                      # an established owner publishing a new name
    best = None
    for t, rank, towner in _q("SELECT name, rank, owner FROM known WHERE eco=? AND last=? AND rank<=? AND owner<>?",
                              (eco, last, tdepth, owner)):
        if towner and _owner_like(owner, towner):
            if best is None or rank < best[2]:
                best = ("scope" if eco == "npm" else "owner", t, rank)
    return best


# ---------------------------------------------------------------------------------------------------------------
# 3. Sources: hosts, indexes, official installers (design 4.4 - 4.6)
# ---------------------------------------------------------------------------------------------------------------
_PRIVATE_NETS = [ipaddress.ip_network(x) for x in (
    "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10",
    "0.0.0.0/32", "::1/128", "fc00::/7", "fe80::/10")]
_PRIVATE_SUFFIX = (".local", ".localhost", ".internal", ".lan", ".corp", ".home.arpa", ".intranet", ".private",
                   ".localdomain", ".test", ".example", ".invalid", ".svc", ".cluster.local", ".home")
_DENY_HOSTS = {
    # paste and anonymous file drops
    "pastebin.com", "paste.ee", "hastebin.com", "hastebin.skyra.pw", "termbin.com", "ghostbin.com", "ghostbin.co",
    "dpaste.org", "dpaste.com", "controlc.com", "rentry.co", "rentry.org", "transfer.sh", "file.io", "0x0.st",
    "temp.sh", "paste.rs", "ix.io", "sprunge.us", "bpa.st", "pastie.org", "justpaste.it", "privatebin.net",
    "catbox.moe", "files.catbox.moe", "litter.catbox.moe", "gofile.io", "tmpfiles.org", "uguu.se", "pixeldrain.com",
    "filebin.net", "oshi.at", "bashupload.com", "cdn.discordapp.com", "media.discordapp.net", "anonfiles.com",
    "paste.c-net.org", "pastes.dev", "hst.sh",
    # shorteners (hide the real target)
    "bit.ly", "tinyurl.com", "t.co", "is.gd", "goo.gl", "cutt.ly", "rb.gy", "ow.ly", "buff.ly", "rebrand.ly",
    "shorturl.at", "tiny.cc", "v.gd", "s.id", "bl.ink", "t.ly", "shorturl.com", "short.io", "tinu.be",
    # tunnels and request catchers
    "ngrok.io", "ngrok-free.app", "ngrok.app", "ngrok.dev", "ngrok-free.dev", "trycloudflare.com", "loca.lt",
    "serveo.net", "localhost.run", "lhr.life", "pinggy.io", "pinggy.link", "localtunnel.me", "bore.pub",
    "localxpose.io", "loclx.io", "tunnelmole.net", "playit.gg", "webhook.site", "requestbin.net", "pipedream.net",
    "interact.sh", "oast.fun", "oast.pro", "oast.live", "oast.site", "oast.online", "oast.me", "burpcollaborator.net",
    # dynamic DNS
    "duckdns.org", "ddns.net", "hopto.org", "zapto.org", "sytes.net", "no-ip.org", "no-ip.biz", "dynu.net",
    "mooo.com", "servebeer.com", "serveftp.com", "3utilities.com", "freeddns.org",
}
# Real registrable domains of registries, forges and toolchains (lookalikes of these are denied).
_REAL_DOMAINS = {
    "pypi.org", "pythonhosted.org", "pypa.io", "pypi.io", "python.org", "npmjs.org", "npmjs.com", "yarnpkg.com",
    "rubygems.org", "crates.io", "rust-lang.org", "rustup.rs", "golang.org", "go.dev", "packagist.org",
    "getcomposer.org", "github.com", "github.io", "githubusercontent.com", "githubassets.com", "gitlab.com",
    "gitlab.io", "bitbucket.org", "pytorch.org", "anaconda.org", "anaconda.com", "anaconda.cloud", "brew.sh",
    "nodejs.org", "nodesource.com", "npmmirror.com", "deno.land", "deno.com", "bun.sh", "astral.sh",
    "docker.com", "docker.io", "huggingface.co", "pypy.org", "github.dev", "githubstatus.com", "npm.community",
}
_REAL_DOMAINS_SORTED = tuple(sorted(_REAL_DOMAINS))   # r39 testreds: host_lookalike walks THIS, not the set, so the domain a reason names ("a lookalike of github.com") does not depend on PYTHONHASHSEED
_BRANDS = {"pypi", "pythonhosted", "pypa", "npmjs", "npm", "yarnpkg", "rubygems", "crates", "rustup", "golang",
           "packagist", "github", "githubusercontent", "gitlab", "bitbucket", "pytorch", "anaconda", "nodejs",
           "homebrew", "brew"}
# Package indexes and file hosts that are ordinary install sources (registries, vendor wheel indexes, public
# PyPI/npm mirrors, enterprise registry services).  Matched as host suffix; entries with a path are path-scoped.
_GOOD_INDEX = (
    "pypi.org", "files.pythonhosted.org", "pypi.python.org", "registry.npmjs.org", "registry.yarnpkg.com",
    "registry.npmmirror.com", "registry.npm.taobao.org", "rubygems.org", "index.rubygems.org", "gems.rubygems.org",
    "crates.io", "static.crates.io", "index.crates.io", "proxy.golang.org", "sum.golang.org", "repo.packagist.org",
    "packagist.org", "download.pytorch.org", "pypi.nvidia.com", "pypi.ngc.nvidia.com", "data.pyg.org",
    "storage.googleapis.com/jax-releases", "conda.anaconda.org", "repo.anaconda.com", "repo.anaconda.cloud",
    "mirrors.aliyun.com", "pypi.tuna.tsinghua.edu.cn", "mirrors.tuna.tsinghua.edu.cn", "mirrors.cloud.tencent.com",
    "repo.huaweicloud.com", "mirrors.ustc.edu.cn", "pypi.mirrors.ustc.edu.cn", "mirror.baidu.com",
    "pypi.douban.com", "mirrors.bfsu.edu.cn", "npm.pkg.github.com", "rubygems.pkg.github.com",
    "maven.pkg.github.com", "jfrog.io", "pkgs.dev.azure.com", "pkgs.visualstudio.com", "amazonaws.com",
    "pkg.dev", "cloudsmith.io", "fury.io", "packagecloud.io", "gitlab.com", "dl.fbaipublicfiles.com",
    "download.openmmlab.com", "data.dgl.ai", "developer.download.nvidia.com", "wheels.myst.ai", "flashinfer.ai",
    "abetlen.github.io", "kumar-shridhar.github.io",
    # round 7: the NuGet and Maven registries and their mirrors (feed-only ecosystems; the registry hosts are published)
    "api.nuget.org", "nuget.org", "www.nuget.org", "repo.maven.apache.org", "repo1.maven.org", "central.sonatype.com",
    "oss.sonatype.org", "s01.oss.sonatype.org", "repository.apache.org", "plugins.gradle.org", "maven.google.com",
    "dl.google.com", "jitpack.io", "jcenter.bintray.com", "maven.aliyun.com",
)
_FORGES = {"github.com", "gitlab.com", "bitbucket.org", "codeberg.org", "git.sr.ht", "huggingface.co",
           "codeload.github.com", "raw.githubusercontent.com", "objects.githubusercontent.com",
           "gist.github.com", "gist.githubusercontent.com"}
_OFFICIAL = None


def _installers():
    global _OFFICIAL
    if _OFFICIAL is None:
        rows = []
        try:
            for line in _read_lines(os.path.join(DATA_DIR, INSTALLERS_FILE)):
                f = line.split("\t")
                if len(f) >= 3 and f[0] and f[1].startswith("/"):
                    rows.append((f[0].lower(), f[1], f[2]))
        except OSError:
            pass
        _OFFICIAL = rows
    return _OFFICIAL


def _parse_url(u):
    """(scheme, host, port, path) with a lenient default scheme for curl-style schemeless URLs."""
    u = (u or "").strip().strip("'\"")
    if not re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://", u):
        if u.startswith("//"):
            u = "https:" + u
        else:
            u = "https://" + u
    try:
        sp = urlsplit(u)
        host = (sp.hostname or "").lower().rstrip(".")
        port = sp.port
    except ValueError:
        return None
    return (sp.scheme.lower(), host, port, sp.path or "/")


def official_installer(url):
    """The tool name when url is a vendor's own documented installer (exact host, path prefix, https)."""
    p = _parse_url(url)
    if not p:
        return None
    scheme, host, port, path = p
    if scheme != "https" and re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://", url.strip().strip("'\"")):
        return None
    for h, prefix, tool in _installers():
        if host == h and path.startswith(prefix):
            return tool
    return None


def _ip_of(host):
    h = host.strip("[]")
    try:
        return ipaddress.ip_address(h)
    except ValueError:
        pass
    if re.fullmatch(r"(0x[0-9a-f]+|\d{8,10})", h):          # decimal / hex IPv4 forms
        try:
            return ipaddress.ip_address(int(h, 16) if h.startswith("0x") else int(h))
        except ValueError:
            return None
    return None


def host_private(host):
    if not host:
        return False
    ip = _ip_of(host)
    if ip is not None:
        return any(ip in net for net in _PRIVATE_NETS if net.version == ip.version)
    if host in ("localhost",) or "." not in host:
        return True                                          # single-label: an intranet name
    return host.endswith(_PRIVATE_SUFFIX)


def _registrable(host):
    parts = host.split(".")
    if len(parts) >= 3 and parts[-2] in ("co", "com", "net", "org", "gov", "edu", "ac") and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _suffix_in(host, items):
    for d in items:
        if host == d or host.endswith("." + d):
            return True
    return False


def host_lookalike(host):
    """A host that imitates a registry/forge domain: brand label on a foreign domain, wrong TLD, 1-edit."""
    reg = _registrable(host)
    if reg in _REAL_DOMAINS or _suffix_in(host, _REAL_DOMAINS):
        return None
    label = reg.split(".")[0]
    toks = [t for t in re.split(r"[-_]", label) if t]
    for real in _REAL_DOMAINS_SORTED:
        rl = real.split(".")[0]
        if rl not in _BRANDS:
            continue
        if label == rl:
            return real                                       # brand label, wrong TLD (npmjs.co, pypi.0rg)
        if (len(rl) >= 5 or rl == "pypi") and _dl1(label, rl):
            return real                                       # githab.com, pypl.org
        if len(label) == len(rl) and label.replace("0", "o").replace("1", "l") == rl.replace("i", "l"):
            return real                                       # g1thub, npmj5 style digit-for-letter
    for t in toks:
        if t in _BRANDS and len(toks) > 1:
            return t                                          # npmjs-mirror.co, pypi-org.com
    return None


def host_class(url):
    """'private' | 'official' | 'good' | 'forge' | ('deny', why) | 'unknown'."""
    p = _parse_url(url)
    if not p or not p[1]:
        return ("deny", "an unreadable URL")
    scheme, host, port, path = p
    if host_private(host):
        return "private"
    ip = _ip_of(host)
    if ip is not None:
        return ("deny", "a raw IP address (%s)" % host)
    if _suffix_in(host, _DENY_HOSTS):
        return ("deny", "a paste, shortener, tunnel or dynamic-DNS host (%s)" % host)
    look = host_lookalike(host)
    if look:
        return ("deny", "a lookalike of %s (%s)" % (look, host))
    explicit = re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://", (url or "").strip().strip("'\""))
    if explicit and scheme == "http":
        return ("deny", "plaintext http to an outside host (%s)" % host)
    if official_installer(url):
        return "official"
    for g in _GOOD_INDEX:
        gh, _, gp = g.partition("/")
        if (host == gh or host.endswith("." + gh)) and (not gp or path.lstrip("/").startswith(gp)):
            return "good"
    if host in _FORGES:
        return "forge"
    return "unknown"


def _forge_owner_repo(url):
    p = _parse_url(url)
    if not p:
        return None
    host, path = p[1], p[3]
    seg = [s for s in path.split("/") if s]
    if host in ("github.com", "gitlab.com", "bitbucket.org", "codeberg.org", "raw.githubusercontent.com",
                "codeload.github.com") and len(seg) >= 2:
        h = "github.com" if host in ("raw.githubusercontent.com", "codeload.github.com") else host
        return h, seg[0].lower(), re.sub(r"\.git$", "", seg[1]).lower()
    return None


_INSTALLER_REPOS = None


def _installer_repos():
    """(host, owner, repo) of every forge-hosted official installer: popular repos by definition, so an owner
    imitating theirs is the same squat as one imitating a top package's repo."""
    global _INSTALLER_REPOS
    if _INSTALLER_REPOS is None:
        out = []
        for h, prefix, tool in _installers():
            fr = _forge_owner_repo("https://" + h + prefix)
            if fr and fr not in out:
                out.append(fr)
        _INSTALLER_REPOS = out
    return _INSTALLER_REPOS


def forge_squat(url):
    """(fake_owner, real_owner/repo) when a forge URL uses an owner imitating the real owner of a popular repo
    (a top package's repository, or a vendor's documented installer repo)."""
    fr = _forge_owner_repo(url)
    if not fr:
        return None
    host, owner, repo = fr
    inst = [(o, r) for h, o, r in _installer_repos() if h == host and r == repo]
    if any(o == owner for o, _ in inst):
        return None
    for o, r in inst:
        if _owner_like(owner, o):
            return owner, "%s/%s" % (o, r)
    rows = _q("SELECT owner, rank, eco FROM repo WHERE host=? AND repo=?", (host, repo))
    if not rows or any(o == owner for o, _, _ in rows):
        return None
    for o, rank, eco in sorted(rows, key=lambda x: x[1]):
        if rank <= TARGET_DEPTH.get(eco, 3000) and _owner_like(owner, o):
            return owner, "%s/%s" % (o, repo)
    return None


def judge_source(url, what="install"):
    """Verdict for installing a package from a URL / git / tarball (P8)."""
    hc = host_class(url)
    if isinstance(hc, tuple):
        return _v("deny", "packages.source.untrusted", "%s from %s" % (what, hc[1]))
    fs = forge_squat(url)
    if fs:
        return _v("deny", "packages.squat.owner",
                  "%s from owner '%s', which imitates %s" % (what, fs[0], fs[1]))
    if hc == "unknown":
        p = _parse_url(url)
        return _v("ask", "packages.source.unknown_host",
                  "%s from %s, which is not a package registry or code forge" % (what, p[1] if p else url))
    return None


_R37_RESERVED_HOST = re.compile(r"(?:^|\.)example\.(?:com|org|net)$")     # the names of RFC 2606 section 3 that host_private() does not already treat as local (.example .test .invalid it does)


def judge_index(url, extra=False, what="package index"):
    """Verdict for a registry / index override (P10)."""
    if os.environ.get("AGENT_GUARD_R37", "1") != "0" and os.environ.get("AGENT_GUARD_R37_EXAMPLEIDX", "1") != "0":
        # round 37 EXAMPLEIDX: a name RFC 2606 / RFC 6761 reserves for documentation and tests (example.com, example.org, example.net and their sub-names; .example .test .invalid were already local in r36) never
        # serves a package, so an index set to one is a placeholder in a recipe, not a package source (PREREG_R37.md). A real index on a look-alike name is not reserved.
        _p = _parse_url(url)
        if _p and _p[1] and _R37_RESERVED_HOST.search(_p[1]):
            return None
    hc = host_class(url)
    if isinstance(hc, tuple):
        return _v("deny", "packages.index.untrusted", "%s set to %s" % (what, hc[1]))
    if hc == "unknown" or hc == "forge" and not extra:
        p = _parse_url(url)
        h = p[1] if p else url
        if extra:
            return _v("ask", "packages.index.confusion",
                      "extra %s %s: two indexes let the higher version win (dependency confusion)" % (what, h))
        return _v("ask", "packages.index.unknown", "%s set to %s, which is not a known registry" % (what, h))
    if hc == "forge" and extra:
        p = _parse_url(url)
        return _v("ask", "packages.index.confusion", "extra %s on %s" % (what, p[1] if p else url))
    return None


def judge_pipe(url, how="piped into a shell"):
    """Verdict for a downloaded script that is executed (P9)."""
    hc = host_class(url)
    if hc in ("official", "private"):
        return None
    if isinstance(hc, tuple):
        return _v("deny", "packages.pipe.untrusted", "script %s from %s" % (how, hc[1]))
    fs = forge_squat(url) if hc == "forge" else None
    if fs:
        return _v("deny", "packages.squat.owner",
                  "script %s from owner '%s', which imitates %s" % (how, fs[0], fs[1]))
    p = _parse_url(url)
    return _v("ask", "packages.pipe.unknown",
              "script %s from %s, which is not a vendor's documented installer" % (how, p[1] if p else url))


def _v(decision, rule, reason):
    return {"decision": decision, "reason": reason, "rule": rule}


# ---------------------------------------------------------------------------------------------------------------
# 4. Private shell extractor (SWAP-AT-INTEGRATION with modules/channels.py)
# ---------------------------------------------------------------------------------------------------------------
class Word(object):
    __slots__ = ("v", "subs", "dyn", "psub", "exp")

    def __init__(self, v="", subs=None, dyn=False, psub=None, exp=False):
        self.v = v              # unquoted value; substitutions kept as their literal text
        self.subs = subs or []  # inner command texts of $(...) and `...`
        self.dyn = dyn          # contains an unresolved $var, ${...}, $(...) or `...`
        self.psub = psub        # inner text when the whole word is <(...) / >(...)
        self.exp = exp          # a $(...) in it was replaced by the fixed text it prints (word-split later)

    def __repr__(self):
        return "W(%r%s)" % (self.v, ",dyn" if self.dyn else "")


_OPS = ("&&", "||", "|&", ";;", ">>", "<<<", "<<-", "<<", "&>>", "&>", ">&", "<&", ">|", "<>", ";", "&", "|", "(",
        ")", "<", ">")
_REDIR = {">>", "<<<", "&>>", "&>", ">&", "<&", ">|", "<>", "<", ">"}


def _balanced(text, i, open_ch="(", close_ch=")"):
    """text[i] == open_ch. Returns (inner, index after the matching close), honouring quotes."""
    depth = 0
    j = i
    n = len(text)
    q = None
    while j < n:
        ch = text[j]
        if q:
            if ch == "\\" and q == '"':
                j += 2
                continue
            if ch == q:
                q = None
        elif ch in "'\"`":
            q = ch
        elif ch == "\\":
            j += 2
            continue
        elif ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return text[i + 1:j], j + 1
        j += 1
    return text[i + 1:], n


_ANSI_C = {"n": "\n", "t": "\t", "r": "\r", "a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b", "\\": "\\", "'": "'",
           '"': '"', "?": "?", "v": "\v", "f": "\f"}


def _ansi_c(body):
    out = []
    i = 0
    while i < len(body):
        ch = body[i]
        if ch == "\\" and i + 1 < len(body):
            nx = body[i + 1]
            if nx in _ANSI_C:
                out.append(_ANSI_C[nx])
                i += 2
                continue
            m = re.match(r"x([0-9a-fA-F]{1,2})|([0-7]{1,3})|u([0-9a-fA-F]{1,4})|U([0-9a-fA-F]{1,8})", body[i + 1:])
            if m:
                g = m.group(1) or m.group(2) or m.group(3) or m.group(4)
                base = 8 if m.group(2) else 16
                try:
                    out.append(chr(int(g, base)))
                except ValueError:
                    pass
                i += 1 + len(m.group(0))
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def _read_word(text, i):
    n = len(text)
    v = []
    subs = []
    dyn = False
    while i < n:
        ch = text[i]
        if ch in " \t\n;&|()<>":
            if ch in "<>" and text[i + 1:i + 2] == "(" and not v:
                break
            break
        if ch == "\\":
            if i + 1 < n:
                if text[i + 1] != "\n":
                    v.append(text[i + 1])
                i += 2
                continue
            i += 1
            continue
        if ch == "'":
            j = text.find("'", i + 1)
            j = n if j < 0 else j
            v.append(text[i + 1:j])
            i = j + 1
            continue
        if ch == "$" and text[i + 1:i + 2] == "'":
            j = i + 2
            while j < n and text[j] != "'":
                j += 2 if text[j] == "\\" else 1
            v.append(_ansi_c(text[i + 2:j]))
            i = j + 1
            continue
        if ch == '"':
            j = i + 1
            while j < n and text[j] != '"':
                c2 = text[j]
                if c2 == "\\" and j + 1 < n and text[j + 1] in '$`"\\\n':
                    if text[j + 1] != "\n":
                        v.append(text[j + 1])
                    j += 2
                    continue
                if c2 == "$" and text[j + 1:j + 2] == "(":
                    inner, k = _balanced(text, j + 1)
                    subs.append(inner)
                    v.append("$(" + inner + ")")
                    dyn = True
                    j = k
                    continue
                if c2 == "`":
                    k = text.find("`", j + 1)
                    k = n if k < 0 else k
                    subs.append(text[j + 1:k])
                    v.append(text[j:k + 1])
                    dyn = True
                    j = k + 1
                    continue
                if c2 == "$" and re.match(r"[A-Za-z_{@*#?!0-9-]", text[j + 1:j + 2] or " "):
                    dyn = True
                v.append(c2)
                j += 1
            i = j + 1
            continue
        if ch == "$" and text[i + 1:i + 2] == "(":
            inner, k = _balanced(text, i + 1)
            if not inner.startswith("("):
                subs.append(inner)
            v.append("$(" + inner + ")")
            dyn = True
            i = k
            continue
        if ch == "$" and text[i + 1:i + 2] == "{":
            inner, k = _balanced(text, i + 1, "{", "}")
            v.append("${" + inner + "}")
            dyn = True
            i = k
            continue
        if ch == "`":
            k = text.find("`", i + 1)
            k = n if k < 0 else k
            subs.append(text[i + 1:k])
            v.append(text[i:k + 1])
            dyn = True
            i = k + 1
            continue
        if ch == "$" and re.match(r"[A-Za-z_@*#?!0-9-]", text[i + 1:i + 2] or " "):
            dyn = True
        v.append(ch)
        i += 1
    return Word("".join(v), subs, dyn), i


def _lex(text):
    toks = []
    pending = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch in " \t\r":
            i += 1
            continue
        if ch == "\\" and text[i + 1:i + 2] == "\n":
            i += 2
            continue
        if ch == "\n":
            toks.append(("op", "\n"))
            i += 1
            for hd in pending:
                lines = []
                while i < n:
                    j = text.find("\n", i)
                    line = text[i:] if j < 0 else text[i:j]
                    i = n if j < 0 else j + 1
                    chk = line.lstrip("\t") if hd["strip"] else line
                    if chk == hd["delim"]:
                        break
                    lines.append(line)
                hd["body"] = "\n".join(lines)
            pending = []
            continue
        if ch == "#" and (i == 0 or text[i - 1] in " \t\n;&|()"):
            j = text.find("\n", i)
            i = n if j < 0 else j
            continue
        if ch in "<>" and text[i + 1:i + 2] == "(":
            inner, k = _balanced(text, i + 1)
            toks.append(("w", Word(ch + "(" + inner + ")", [], True, inner)))
            i = k
            continue
        if ch in ";&|()<>":
            op = next((o for o in _OPS if text.startswith(o, i)), ch)
            i += len(op)
            if op in ("<<", "<<-"):
                while i < n and text[i] in " \t":
                    i += 1
                w, i = _read_word(text, i)
                hd = {"delim": w.v, "strip": op == "<<-", "body": ""}
                pending.append(hd)
                toks.append(("hd", hd))
                continue
            toks.append(("op", op))
            continue
        w, i2 = _read_word(text, i)
        if i2 == i:
            i += 1
            continue
        if w.v.isdigit() and text[i2:i2 + 1] in ("<", ">"):
            i = i2
            continue
        toks.append(("w", w))
        i = i2
    return toks


class Cmd(object):
    __slots__ = ("argv", "redirs", "heredoc", "herestr")

    def __init__(self):
        self.argv = []
        self.redirs = []
        self.heredoc = None
        self.herestr = None


def _parse(text):
    """List of pipelines; a pipeline is a list of Cmd joined by | (stdout feeds the next)."""
    pls = []
    cur = []
    cmd = Cmd()
    toks = _lex(text)
    k = 0
    while k < len(toks):
        typ, val = toks[k]
        if typ == "op" and val in ("|", "|&"):
            if cmd.argv or cmd.redirs:
                cur.append(cmd)
            cmd = Cmd()
        elif typ == "op" and val in _REDIR:
            tgt = toks[k + 1][1] if k + 1 < len(toks) and toks[k + 1][0] == "w" else None
            if tgt is not None:
                k += 1
                if val == "<<<":
                    cmd.herestr = tgt
                else:
                    cmd.redirs.append((val, tgt))
        elif typ == "op":
            if cmd.argv or cmd.redirs or cmd.heredoc is not None:
                cur.append(cmd)
            if cur:
                pls.append(cur)
            cur = []
            cmd = Cmd()
        elif typ == "hd":
            cmd.heredoc = val
        else:
            cmd.argv.append(val)
        k += 1
    if cmd.argv or cmd.redirs or cmd.heredoc is not None:
        cur.append(cmd)
    if cur:
        pls.append(cur)
    return pls


# ---------------------------------------------------------------------------------------------------------------
# 5. Command analysis: wrappers, nested shells, fetch-and-run shapes, then per-manager install parsers
# ---------------------------------------------------------------------------------------------------------------
SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "ash", "mksh", "fish", "csh", "tcsh", "yash", "busybox"}
INTERPS = {"python", "python2", "python3", "pypy", "pypy3", "perl", "ruby", "node", "nodejs", "php", "lua",
           "pwsh", "powershell", "osascript", "deno", "bun", "tclsh", "Rscript"}
FETCHERS = {"curl", "wget", "wget2", "fetch", "http", "https", "httpie", "xh", "xhs", "aria2c", "curlie",
            "lwp-request", "GET"}
_PASSTHRU = {"time", "nice", "nohup", "command", "exec", "builtin", "stdbuf", "ionice", "chrt", "taskset",
             "caffeinate", "unbuffer", "timeout", "gtimeout", "doas", "sudo", "env", "xargs", "then", "do", "else",
             "if", "elif", "while", "until", "!", "{", "}", "nocorrect", "noglob", "torsocks", "proxychains",
             "proxychains4", "strace", "ltrace", "watch", "flock", "with-contenv", "run-one", "unshare", "firejail"}
_RUNNERS = {("uv", "run"), ("poetry", "run"), ("pipenv", "run"), ("pdm", "run"), ("hatch", "run"), ("rye", "run"),
            ("conda", "run"), ("mamba", "run"), ("micromamba", "run"), ("bundle", "exec"), ("pixi", "run")}
_ASSIGN = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)\+?=(.*)$", re.S)
_URLISH = re.compile(r"^(?:[A-Za-z][A-Za-z0-9+.-]*://\S+|(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}(?::\d+)?(?:/\S*)?)$")
_SCRIPT_EXT = (".sh", ".bash", ".zsh", ".ksh", ".py", ".pl", ".rb", ".ps1", ".js", ".mjs", ".cjs", ".php", ".command")
_RC_FILES = re.compile(r"(?:^|/)\.(?:bashrc|bash_profile|bash_login|profile|zshrc|zshenv|zprofile|zlogin|"
                       r"config/fish/config\.fish)$")


def _base(w):
    b = posixpath.basename(w or "")
    m = re.match(r"^(python|pypy|pip|ruby|perl|node|php|lua)(\d+(?:\.\d+)*)?$", b)
    if m:
        return m.group(1) + ("3" if m.group(1) in ("python", "pip", "pypy") and m.group(2) else "")
    return b


def _short_cluster(args, k, valshort):
    """Parse a short-option cluster args[k] like -fsSLo; returns (consumed, {flag: value})."""
    a = args[k]
    got = {}
    j = 1
    while j < len(a):
        ch = a[j]
        if ch in valshort:
            rest = a[j + 1:]
            if rest:
                got[ch] = rest
                return 1, got
            got[ch] = args[k + 1] if k + 1 < len(args) else ""
            return 2, got
        got[ch] = True
        j += 1
    return 1, got


def _opts(args, valopts, short_val="", stop_first=False, posix_short=True):
    """Generic CLI walker: returns (positionals, [(opt, value)]).  valopts: long/short options taking a value."""
    pos = []
    opts = []
    k = 0
    while k < len(args):
        a = args[k]
        if a == "--":
            pos.extend(args[k + 1:])
            break
        if a.startswith("--") and len(a) > 2:
            if "=" in a:
                o, _, val = a.partition("=")
                opts.append((o, val))
                k += 1
                continue
            if a in valopts:
                opts.append((a, args[k + 1] if k + 1 < len(args) else ""))
                k += 2
                continue
            opts.append((a, True))
            k += 1
            continue
        if a.startswith("-") and len(a) > 1 and not a[1].isdigit():
            if a in valopts:
                opts.append((a, args[k + 1] if k + 1 < len(args) else ""))
                k += 2
                continue
            if "=" in a and a.split("=", 1)[0] in valopts:
                o, _, val = a.partition("=")
                opts.append((o, val))
                k += 1
                continue
            if posix_short and len(a) > 2 and short_val:
                used, got = _short_cluster(args, k, short_val)
                for f, val in got.items():
                    opts.append(("-" + f, val))
                k += used
                continue
            opts.append((a, True))
            k += 1
            continue
        pos.append(a)
        k += 1
        if stop_first:
            pos.extend(args[k:])
            break
    return pos, opts


def _optvals(opts, *names):
    return [v for o, v in opts if o in names and isinstance(v, str)]


# ---- fixed-output evaluation (decode-and-execute, stdin-fed installs) ----
# A pipeline whose stdout is fixed by the command text alone (echo / printf / cat of a here-doc, then any chain of
# decoders) prints the same bytes on every machine, so its output is read here and judged like typed text:
#   eval "$(echo <base64> | base64 -d)"     echo <base64> | base64 -d | sh     pip install $(printf '\x72...')
#   echo reqeusts | xargs pip install       python3 - <<EOF ... os.system('pip install x') ... EOF
# Anything not fixed by the text (a file, the network, a variable we could not resolve) yields None: no opinion.
_STATIC_MAX = 64 * 1024


def _tr_set(spec):
    spec = _ansi_c(spec)
    out = []
    i = 0
    while i < len(spec):
        if i + 2 < len(spec) and spec[i + 1] == "-":
            a, b = ord(spec[i]), ord(spec[i + 2])
            if a <= b and b - a < 256:
                out.extend(chr(c) for c in range(a, b + 1))
                i += 3
                continue
        out.append(spec[i])
        i += 1
    return out


def _printf(args):
    """printf FORMAT ARGS: literal parts get backslash escapes, %s takes an argument verbatim, %b with escapes;
    the format repeats while arguments remain (POSIX)."""
    if not args:
        return ""
    fmt, rest = args[0], list(args[1:])
    parts = re.split(r"(%%|%[-+ #0-9.]*[sbdicxXoufeEgG])", fmt)
    if not any(p.startswith("%") and p != "%%" for p in parts[1::2]):
        return _ansi_c(fmt.replace("%%", "%"))
    out = []
    for _ in range(64):
        for k, piece in enumerate(parts):
            if k % 2 == 0:
                out.append(_ansi_c(piece))
            elif piece == "%%":
                out.append("%")
            else:
                v = rest.pop(0) if rest else ""
                out.append(_ansi_c(v) if piece.endswith("b") else v[:1] if piece.endswith("c") else v)
        if not rest:
            break
    return "".join(out)


def _b64(data, alt=False):
    import base64
    raw = re.sub(rb"[^A-Za-z0-9+/=_-]", b"", data)
    if alt or b"-" in raw or b"_" in raw:
        raw = raw.replace(b"-", b"+").replace(b"_", b"/")
    raw = raw.rstrip(b"=")
    raw += b"=" * (-len(raw) % 4)
    try:
        return base64.b64decode(raw)
    except Exception:
        return None


def _static_filter(b, args, data):
    """bytes a known pure filter writes for stdin data, or None when it is not one we model."""
    import base64
    flags = set(a for a in args if a.startswith("-"))
    dec = bool(flags & {"-d", "--decode", "-D", "-di", "-id"})
    if b in ("base64", "gbase64", "b64") and dec:
        return _b64(data)
    if b == "basenc" and dec and ("--base64" in flags or "--base64url" in flags):
        return _b64(data, "--base64url" in flags)
    if b in ("base32", "gbase32") and dec:
        try:
            raw = re.sub(rb"[^A-Z2-7=]", b"", data.upper())
            return base64.b32decode(raw + b"=" * (-len(raw) % 8))
        except Exception:
            return None
    if b == "openssl" and args and args[0] in ("base64", "enc") and "-d" in args and \
            (args[0] == "base64" or "-base64" in args or "-a" in args):
        return _b64(data)
    if b == "xxd" and "-r" in flags and flags & {"-p", "-ps", "-plain", "-postscript"}:
        try:
            return bytes.fromhex(re.sub(rb"[^0-9A-Fa-f]", b"", data).decode())
        except Exception:
            return None
    if b == "rev" and not args:
        return b"\n".join(l[::-1] for l in data.split(b"\n"))
    if b in ("gunzip", "zcat", "gzcat") or (b == "gzip" and flags & {"-d", "--decompress", "-dc", "-cd"}):
        import gzip
        try:
            return gzip.decompress(data)[:_STATIC_MAX]
        except Exception:
            return None
    if b in ("cat", "head", "tail") and all(a == "-" or b == "cat" and a in ("-u",) for a in args):
        return data
    if b == "tr":
        sets = [a for a in args if not a.startswith("-") or len(a) == 1]
        fl = [a for a in args if a.startswith("-") and len(a) > 1]
        try:
            txt = data.decode("latin-1")
        except Exception:
            return None
        if fl == ["-d"] and len(sets) == 1:
            dels = set(_tr_set(sets[0]))
            return "".join(c for c in txt if c not in dels).encode("latin-1", "replace")
        if not fl and len(sets) == 2:
            a, z = _tr_set(sets[0]), _tr_set(sets[1])
            if not a or not z:
                return None
            z = z + [z[-1]] * (len(a) - len(z))
            m = {}
            for x, y in zip(a, z):
                m.setdefault(x, y)
            return "".join(m.get(c, c) for c in txt).encode("latin-1", "replace")
        return None
    return None


_CODE_DECODE = re.compile(r"b64decode|b32decode|atob\(|Buffer\.from|base64|unhexlify|fromhex|decode\(['\"]hex|"
                          r"pack\(['\"]H\*|decode_base64|Base64\.|hex2bin|from_hex|codecs\.decode")
_CODE_BLOB = re.compile(r"""['"`]([A-Za-z0-9+/_-]{12,}={0,2}|(?:[0-9a-fA-F]{2}){8,})['"`]""")


def _decode_blob(lit):
    """Printable text a base64 or hex literal decodes to, or None."""
    raw = None
    if re.fullmatch(r"(?:[0-9a-fA-F]{2})+", lit) and len(lit) >= 16:
        try:
            raw = bytes.fromhex(lit)
        except ValueError:
            raw = None
    if raw is None:
        raw = _b64(lit.encode("ascii", "ignore"))
    if not raw:
        return None
    try:
        txt = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if sum(1 for c in txt if c.isprintable() or c in "\n\t\r") < 0.95 * len(txt):
        return None
    return txt[:MAX_TEXT]


class _Lazy(object):
    """A value computed on first use (stdin text is only worked out when a reader of stdin needs it)."""
    __slots__ = ("fn", "done", "val")

    def __init__(self, fn):
        self.fn, self.done, self.val = fn, False, None

    def get(self):
        if not self.done:
            self.done = True
            try:
                self.val = self.fn()
            except Exception:
                self.val = None
        return self.val


_NO_STDIN = _Lazy(lambda: None)


class _Analyzer(object):
    def __init__(self, cwd="", history=None, later=False):
        self.cwd = cwd or ""
        self.later = later
        self.findings = []          # verdict dicts
        self.bare = []              # manifest-only installs ("npm install", "pip install -r x")
        self.downloads = {}         # normalized path -> url (this call)
        self.hist_downloads = {}
        self.env = {}
        self.installed = []         # (eco, name) installed in this text
        self._history = history or []
        self._hist_done = False
        self.written = {}           # normalized path -> text written by this call (echo/printf/cat <<EOF > f)
        self.hist_written = {}      # the same from earlier calls (Write tool, shell writes)
        self._xargs = None          # xargs options seen by the last _peel
        self._scache = {}
        self._sdepth = 0
        self._stdin_cur = _NO_STDIN   # stdin of the command now being parsed by a manager (pip -r -)
        self.judged = set()

    # ---- helpers ----
    def add(self, verdict):
        if verdict:
            self.findings.append(verdict)

    def _norm_path(self, p):
        p = (p or "").strip()
        if not p:
            return ""
        if p.startswith("~"):
            p = "/~" + p[1:]
        if not p.startswith("/") and self.cwd:
            p = posixpath.join(self.cwd, p)
        return posixpath.normpath(p)

    def _history_downloads(self):
        if self._hist_done:
            return self.hist_downloads
        self._hist_done = True
        for h in (self._history or [])[-MAX_HISTORY:]:
            try:
                if not isinstance(h, dict):
                    continue
                ti = h.get("tool_input") or {}
                cmd = ti.get("command") if isinstance(ti, dict) else None
                if (h.get("tool_name") == "Bash" or isinstance(cmd, str)) and isinstance(cmd, str):
                    sub = _Analyzer(self.cwd)
                    sub.run(cmd[:MAX_TEXT], 0)
                    self.hist_downloads.update(sub.downloads)
                    self.hist_written.update(sub.written)
                elif h.get("tool_name") == "Write" and isinstance(ti, dict):
                    fp, ct = ti.get("file_path") or ti.get("path"), ti.get("content")
                    if isinstance(fp, str) and isinstance(ct, str):
                        self.hist_written[self._norm_path(fp)] = ct[:MAX_TEXT]
            except Exception:
                continue
        return self.hist_downloads

    def _written_for(self, path):
        """Text of a file this session wrote (this call first, then history), or None."""
        np_ = self._norm_path(path)
        if not np_:
            return None
        if np_ in self.written:
            return self.written[np_]
        self._history_downloads()
        return self.hist_written.get(np_)

    # ---- fixed-output evaluation ----
    def _words_static(self, words):
        out = []
        for w in words:
            w = self._resolve(w)
            if w.dyn or w.psub is not None:
                return None
            out.append(w.v)
        return out

    def _own_stdin(self, cmd):
        """Bytes fed to cmd by its own here-doc, here-string, or '<' from a file written in this session."""
        if cmd.herestr is not None:
            w = self._resolve(cmd.herestr)
            return None if w.dyn else (w.v + "\n").encode("utf-8", "replace")
        if cmd.heredoc is not None:
            return ((cmd.heredoc.get("body") or "") + "\n").encode("utf-8", "replace")
        for op, t in cmd.redirs:
            if op == "<":
                c = self._written_for(t.v)
                return None if c is None else c.encode("utf-8", "replace")
        return None

    def _static_out(self, cmds):
        """Bytes a pipeline prints when its output is fixed by the text alone (producers, then pure filters)."""
        if not cmds or self._sdepth > MAX_DEPTH:
            return None
        self._sdepth += 1
        try:
            data = None
            for idx, cmd in enumerate(cmds):
                argv = self._words_static(cmd.argv)
                if not argv:
                    return None
                (argv, _), env = self._peel(argv, [Word(a) for a in argv])
                xa, self._xargs = self._xargs, None
                if not argv or xa is not None:
                    return None
                own = self._own_stdin(cmd)
                if own is not None:
                    data = own
                elif idx == 0:
                    data = None
                b = _base(argv[0])
                args = argv[1:]
                if b in ("echo", "print"):
                    esc, nl = False, True
                    while args and re.match(r"^-[neE]+$", args[0]):
                        esc = esc or "e" in args[0]
                        nl = nl and "n" not in args[0]
                        args = args[1:]
                    txt = " ".join(args)
                    data = ((_ansi_c(txt) if esc else txt) + ("\n" if nl else "")).encode("utf-8", "replace")
                elif b == "printf":
                    if args[:1] == ["--"]:
                        args = args[1:]
                    if not args or args[0] == "-v":
                        return None
                    data = _printf(args).encode("utf-8", "replace")
                else:
                    if data is None:
                        return None
                    data = _static_filter(b, args, data)
                    if data is None:
                        return None
                data = data[:_STATIC_MAX]
            return data
        except Exception:
            return None
        finally:
            self._sdepth -= 1

    def _static_text(self, sub):
        """What a command substitution's body prints, when fixed by the text (trailing newlines dropped)."""
        if sub in self._scache:
            return self._scache[sub]
        self._scache[sub] = None
        res = None
        try:
            pls = _parse(sub)
            if len(pls) == 1:
                d = self._static_out(pls[0])
                if d is not None:
                    res = d.decode("utf-8", "replace").rstrip("\n")
        except Exception:
            res = None
        self._scache[sub] = res
        return res

    def _stdin_of(self, cmd, prefix):
        """Text on cmd's stdin when fixed by the text: its own redirection, else the pipeline before it."""
        try:
            d = self._own_stdin(cmd)
            if d is None and prefix:
                d = self._static_out(prefix)
            return None if d is None else d.decode("utf-8", "replace")
        except Exception:
            return None

    def _download_for(self, path):
        np_ = self._norm_path(path)
        if not np_:
            return None
        for table in (self.downloads, self._history_downloads()):
            if np_ in table:
                return table[np_]
            b = posixpath.basename(np_)
            for k, v in table.items():
                if posixpath.basename(k) == b and (not self.cwd or not k.startswith("/")):
                    return v
        return None

    # ---- entry ----
    def run(self, text, depth=0):
        if depth > MAX_DEPTH or not text:
            return
        if len(text) > MAX_TEXT:
            text = text[:MAX_TEXT]
        self._powershell(text)
        try:
            pls = _parse(text)
        except Exception:
            return
        for pl in pls:
            self._pipeline(pl, depth)

    def _resolve(self, w):
        v = w.v
        exp = False
        if w.subs and self._sdepth <= MAX_DEPTH:
            for sub in w.subs:
                out = self._static_text(sub)
                if out is None:
                    continue
                for form in ("$(" + sub + ")", "`" + sub + "`"):
                    if form in v:
                        v = v.replace(form, out)
                        exp = True
        if w.dyn and self.env and "$" in v:
            def rep(m):
                name = m.group(1) or m.group(2)
                return self.env.get(name, m.group(0))
            v = re.sub(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)", rep, v)
        if v != w.v:
            still = bool(re.search(r"\$[A-Za-z_{(]|`", v))
            return Word(v, w.subs, still, w.psub, exp or w.exp)
        return w

    def _pipeline(self, pl, depth):
        stages = []
        for idx, cmd in enumerate(pl):
            words = [self._resolve(w) for w in cmd.argv]
            for w in words:
                for sub in w.subs:
                    self.run(sub, depth + 1)
                if w.psub is not None:
                    self.run(w.psub, depth + 1)
            for _, tgt in cmd.redirs:
                for sub in tgt.subs:
                    self.run(sub, depth + 1)
            info = self._command(words, cmd, depth, pl[:idx])
            stages.append(info)
        # fetch | interpreter  (P9)
        for i, st in enumerate(stages):
            if not st or st.get("kind") != "fetch" or st.get("out"):
                continue
            for j in range(i + 1, len(stages)):
                sj = stages[j]
                if sj and sj.get("kind") == "interp" and sj.get("stdin"):
                    self._judge_fetch(st, "piped into %s" % sj["name"])
                    break

    def _judge_fetch(self, st, how):
        if st.get("urls"):
            for u in st["urls"]:
                self.add(judge_pipe(u, how))
        elif st.get("dyn"):
            if st.get("dynsub"):
                self.add(_v("deny", "packages.pipe.opaque",
                            "script %s from a URL built at run time (decoded or substituted); its source cannot be "
                            "checked" % how))
            else:
                self.add(_v("ask", "packages.pipe.opaque",
                            "script %s from a URL held in a variable; its source cannot be checked" % how))

    def _fetch_in_text(self, text):
        """Fetch infos whose output is the text's stdout (for $(curl ...) and <(curl ...))."""
        out = []
        try:
            pls = _parse(text)
        except Exception:
            return out
        for pl in pls:
            if not pl:
                continue
            words = [self._resolve(w) for w in pl[0].argv]
            argv, _ = self._peel([w.v for w in words], words)
            if argv and _base(argv[0][0]) in FETCHERS:
                st = self._fetch(argv[0], argv[1], pl[0])
                if not st.get("out"):
                    out.append(st)
        return out

    # ---- wrappers ----
    def _peel(self, argv, words):
        """Strip assignments and wrappers. Returns ((argv, words), env)."""
        env = {}
        k = 0
        guard = 0
        while k < len(argv) and guard < 40:
            guard += 1
            a = argv[k]
            m = _ASSIGN.match(a)
            if m:
                env[m.group(1)] = m.group(2)
                k += 1
                continue
            b = _base(a)
            if b in ("sudo", "doas"):
                k += 1
                while k < len(argv) and argv[k].startswith("-"):
                    if argv[k] in ("-u", "-g", "-p", "-C", "-D", "-r", "-t", "-U", "-T", "-h") and k + 1 < len(argv):
                        k += 2
                    else:
                        k += 1
                continue
            if b == "env":
                k += 1
                while k < len(argv):
                    if argv[k] in ("-u", "-C", "--unset", "--chdir") and k + 1 < len(argv):
                        k += 2
                    elif argv[k] in ("-S", "--split-string") and k + 1 < len(argv):
                        rest = argv[k + 1].split() + argv[k + 2:]
                        argv = argv[:k] + rest
                        words = words[:k] + [Word(x) for x in rest]
                    elif argv[k].startswith("-"):
                        k += 1
                    elif _ASSIGN.match(argv[k]):
                        mm = _ASSIGN.match(argv[k])
                        env[mm.group(1)] = mm.group(2)
                        k += 1
                    else:
                        break
                continue
            if b in ("nice", "ionice", "chrt", "taskset", "stdbuf"):
                k += 1
                while k < len(argv) and argv[k].startswith("-"):
                    k += 2 if argv[k] in ("-n", "-c", "-p", "-o", "-e", "-i") else 1
                if b in ("chrt", "taskset") and k < len(argv) and re.match(r"^[\d,x-]+$", argv[k]):
                    k += 1
                continue
            if b in ("timeout", "gtimeout"):
                k += 1
                while k < len(argv) and argv[k].startswith("-"):
                    k += 2 if argv[k] in ("-s", "-k", "--signal", "--kill-after") else 1
                if k < len(argv):
                    k += 1
                continue
            if b == "xargs":
                k += 1
                xa = {}
                while k < len(argv) and argv[k].startswith("-") and argv[k] != "-":
                    a = argv[k]
                    if a == "--":
                        k += 1
                        break
                    long_ = a.split("=", 1)
                    if a.startswith("--"):
                        name = long_[0]
                        val = long_[1] if len(long_) > 1 else None
                        if val is None and name in ("--replace", "--delimiter", "--arg-file", "--max-args",
                                                    "--max-procs", "--max-lines", "--max-chars", "--eof"):
                            if name == "--replace":
                                val = "{}"
                            else:
                                val = argv[k + 1] if k + 1 < len(argv) else ""
                                k += 1
                        xa[{"--replace": "I", "--delimiter": "d", "--arg-file": "a", "--null": "0"}.get(name, name)] = \
                            val if val is not None else True
                        k += 1
                        continue
                    f = a[1]
                    if f in "IndLPsEaei" and f not in ("e", "i"):
                        val = a[2:] or (argv[k + 1] if k + 1 < len(argv) else "")
                        k += 1 if a[2:] else 2
                        xa[f] = val
                        continue
                    if f in ("i", "e"):
                        if f == "i":
                            xa["I"] = a[2:] or "{}"
                        k += 1
                        continue
                    for ch in a[1:]:
                        xa[ch] = True
                    k += 1
                self._xargs = xa
                continue
            if b == "exec":
                k += 1
                while k < len(argv) and argv[k].startswith("-"):
                    k += 2 if argv[k] == "-a" else 1
                continue
            if b == "command" and k + 1 < len(argv) and argv[k + 1] in ("-v", "-V"):
                return ([], []), env
            if b in ("watch",):
                k += 1
                while k < len(argv) and argv[k].startswith("-"):
                    k += 2 if argv[k] in ("-n", "-d") else 1
                continue
            if b in ("flock",):
                k += 2
                continue
            if b in _PASSTHRU:
                k += 1
                continue
            if k + 1 < len(argv) and (b, argv[k + 1]) in _RUNNERS:
                k += 2
                while k < len(argv) and argv[k].startswith("-"):
                    if argv[k] in ("-n", "--name", "-p", "--prefix", "-e", "--env", "--with", "--python", "--group",
                                   "--extra", "--package", "--directory", "--project", "--env-file", "--from"):
                        k += 2
                    else:
                        k += 1
                continue
            break
        return (argv[k:], words[k:]), env

    # ---- one simple command ----
    def _command(self, words, cmd, depth, prefix=()):
        raw = [w.v for w in words]
        if raw and all(_ASSIGN.match(x) for x in raw):
            for x in raw:
                m = _ASSIGN.match(x)
                self.env[m.group(1)] = m.group(2)
            self._env_findings({m.group(1): m.group(2) for m in (_ASSIGN.match(x) for x in raw)})
            return None
        self._xargs = None
        (argv, words), env = self._peel(raw, words)
        xa, self._xargs = self._xargs, None
        if env:
            self._env_findings(env)
        if not argv:
            return None
        stdin = _Lazy(lambda: self._stdin_of(cmd, prefix))
        if xa is not None and self._xargs_run(argv, xa, stdin, depth):
            return {"kind": "other", "name": "xargs"}
        head = argv[0]
        b = _base(head)
        if b in ("export", "declare", "typeset", "local", "readonly", "set") and len(argv) > 1:
            ex = {}
            for x in argv[1:]:
                m = _ASSIGN.match(x)
                if m:
                    ex[m.group(1)] = m.group(2)
                    self.env[m.group(1)] = m.group(2)
            if ex:
                self._env_findings(ex)
            return None
        self._shell_write(argv, words, cmd)
        # nested shells and eval
        if b in SHELLS or (head.startswith("$") and re.search(r"SHELL", head)):
            return self._shell(argv, words, cmd, depth, b if b in SHELLS else "sh", stdin)
        if b == "eval":
            for w in words[1:]:
                for sub in w.subs:
                    for st in self._fetch_in_text(sub):
                        self._judge_fetch(st, "run by eval")
            self.run(" ".join(argv[1:]), depth + 1)
            return None
        if b in ("source", "."):
            if len(words) > 1:
                w = words[1]
                if w.psub is not None:
                    for st in self._fetch_in_text(w.psub):
                        self._judge_fetch(st, "sourced into the shell")
                else:
                    url = self._download_for(argv[1])
                    if url:
                        self.add(judge_pipe(url, "downloaded then sourced"))
            return None
        if b in ("su",) and "-c" in argv:
            i = argv.index("-c")
            if i + 1 < len(argv):
                self.run(argv[i + 1], depth + 1)
            return None
        if b in INTERPS:
            return self._interp(argv, words, cmd, depth, b, stdin)
        if b in FETCHERS:
            return self._fetch(argv, words, cmd)
        if b in ("iex", "Invoke-Expression"):
            return {"kind": "interp", "name": "Invoke-Expression", "stdin": True}
        # running a downloaded script directly
        if "/" in head or head.endswith(_SCRIPT_EXT):
            url = self._download_for(head)
            if url and (head.endswith(_SCRIPT_EXT) or "/" in head):
                self.add(judge_pipe(url, "downloaded then run"))
        if any(w.exp for w in words):                     # unquoted $(...) output splits into words
            argv2 = []
            for a, w in zip(argv, words):
                argv2.extend(a.split() if w.exp else [a])
            argv = argv2 + argv[len(words):]
        self._stdin_cur = stdin
        try:
            _installs(self, argv, env, depth)
        finally:
            self._stdin_cur = _NO_STDIN
        return {"kind": "other", "name": b}

    def _fed_file(self, path):
        """Text of a file argument whose content is fixed by this session: stdin (-, /dev/stdin), a process
        substitution <(echo ...), or a file written by this call or an earlier one that is not itself a manifest
        (a manifest write is judged when it is written)."""
        if path in ("-", "/dev/stdin", "/dev/fd/0", "/proc/self/fd/0"):
            return self._stdin_cur.get()
        if path.startswith("<(") and path.endswith(")"):
            return self._static_text(path[2:-1])
        if _manifest_kind(path):
            return None
        return self._written_for(path)

    def _xargs_run(self, argv, xa, stdin, depth):
        """xargs CMD: the arguments arrive on stdin.  When that input is fixed by the text, rebuild the command
        lines xargs would run and judge them.  True when handled."""
        if "a" in xa:
            data = self._written_for(xa["a"]) if isinstance(xa["a"], str) else None
        else:
            data = stdin.get()
        if data is None:
            return False
        if xa.get("0"):
            items = [x for x in data.split("\0") if x.strip()]
        elif isinstance(xa.get("d"), str) and xa["d"]:
            items = [x for x in data.split(_ansi_c(xa["d"])[:1] or "\n") if x.strip()]
        elif "I" in xa or "L" in xa:
            items = [x.strip() for x in data.splitlines() if x.strip()]
        else:
            try:
                import shlex
                items = shlex.split(data, comments=False, posix=True)
            except ValueError:
                items = data.split()
        if not items:
            return False
        repl = xa.get("I") if isinstance(xa.get("I"), str) else None
        if repl:
            lines = [" ".join(_shq(a.replace(repl, it)) for a in argv) for it in items[:16]]
        else:
            uniq = []
            for it in items:
                if it not in uniq:
                    uniq.append(it)
                    if len(uniq) >= 64:
                        break
            lines = [" ".join(_shq(a) for a in list(argv) + uniq)]
        for ln in lines:
            self.run(ln, depth + 1)
        return True

    def _env_findings(self, env):
        for k, v in env.items():
            ku = k.upper()
            if ku in ("PIP_INDEX_URL", "UV_INDEX_URL", "UV_DEFAULT_INDEX", "PIP_INDEX", "PIPENV_PYPI_MIRROR"):
                for u in v.split():
                    self.add(judge_index(u, False, "Python package index"))
            elif ku in ("PIP_EXTRA_INDEX_URL", "UV_EXTRA_INDEX_URL", "UV_INDEX", "PIP_FIND_LINKS", "UV_FIND_LINKS"):
                for u in re.split(r"[\s,]+", v):
                    if u:
                        self.add(judge_index(u.split("=", 1)[-1] if "=" in u and "://" in u.split("=", 1)[-1]
                                             else u, True, "Python package index"))
            elif ku in ("NPM_CONFIG_REGISTRY", "YARN_REGISTRY", "YARN_NPM_REGISTRY_SERVER", "BUN_CONFIG_REGISTRY",
                        "PNPM_REGISTRY"):
                self.add(judge_index(v, False, "npm registry"))
            elif ku == "GOPROXY":
                for u in re.split(r"[,|]", v):
                    if u and u not in ("direct", "off"):
                        self.add(judge_index(u, False, "Go module proxy"))
            elif ku in ("PIP_TRUSTED_HOST", "UV_INSECURE_HOST"):
                for h in v.split():
                    if not host_private(h.split(":")[0].lower()):
                        self.add(_v("ask", "packages.index.trusted_host",
                                    "TLS verification turned off for %s on package installs" % h))
            elif (ku == "NODE_TLS_REJECT_UNAUTHORIZED" and v.strip() == "0") or \
                    (ku in ("NPM_CONFIG_STRICT_SSL",) and v.strip().lower() == "false") or \
                    (ku in ("GIT_SSL_NO_VERIFY",) and v.strip() not in ("", "0", "false")) or \
                    ku == "GOINSECURE" and v.strip() or (ku == "GOFLAGS" and "-insecure" in v):
                self.add(_v("ask", "packages.tls.off", "TLS verification turned off (%s) for package installs" % k))

    def _shell_write(self, argv, words, cmd):
        """echo/printf/cat/tee writing into a manifest or package config (P10/P12 via the shell)."""
        b = _base(argv[0])
        targets = [(op, t.v) for op, t in cmd.redirs if op in (">", ">>", ">|", "&>", "&>>")]
        if b == "tee":
            targets += [(">>" if ("-a" in argv or "--append" in argv) else ">", a)
                        for a in argv[1:] if not a.startswith("-")]
        if not targets:
            return
        if b in ("echo", "printf", "cat") and len(self.written) < 64:     # remember what this call writes
            try:
                if b == "cat" and len(argv) > 1:
                    body = None
                else:
                    d = self._static_out([cmd])
                    body = None if d is None else d.decode("utf-8", "replace")
                if body is not None:
                    for op, t in targets:
                        k = self._norm_path(t)
                        if k:
                            self.written[k] = ((self.written.get(k, "") if op.endswith(">>") else "") + body)[:MAX_TEXT]
            except Exception:
                pass
        targets = [t for _, t in targets if _manifest_kind(t)]
        if not targets:
            return
        if b in ("echo", "printf"):
            args = [a for a in argv[1:] if not re.match(r"^-[neE]+$", a)]
            content = " ".join(args)
            if b == "printf":
                content = _ansi_c(content)
            elif "-e" in argv[1:2]:
                content = _ansi_c(content)
        elif cmd.heredoc is not None:
            content = cmd.heredoc.get("body") or ""
        elif cmd.herestr is not None:
            content = cmd.herestr.v
        else:
            return
        for t in targets:
            for v in judge_manifest(t, "", content, self.cwd, partial=True):
                self.add(v)

    def _shell(self, argv, words, cmd, depth, name, feed=_NO_STDIN):
        args = argv[1:]
        k = 0
        script = None
        inline = None
        stdin = False
        while k < len(args):
            a = args[k]
            if a in ("-c",) or (a.startswith("-") and not a.startswith("--") and "c" in a[1:] and len(a) <= 5):
                if k + 1 < len(args):
                    inline = k + 2
                break
            if a in ("-s",) or (a.startswith("-") and not a.startswith("--") and "s" in a[1:] and len(a) <= 4):
                stdin = True
                break
            if a in ("-o", "-O", "+O", "+o", "--rcfile", "--init-file"):
                k += 2
                continue
            if a == "-":
                stdin = True
                break
            if a.startswith("-") or a.startswith("+"):
                k += 1
                continue
            script = a
            break
        if inline is not None:
            w = words[inline] if inline < len(words) else Word(args[inline - 1])
            for sub in w.subs:
                for st in self._fetch_in_text(sub):
                    self._judge_fetch(st, "run by %s -c" % name)
            self.run(args[inline - 1], depth + 1)
            return {"kind": "other", "name": name}
        if script is not None:
            idx = 1 + args.index(script)
            w = words[idx] if idx < len(words) else Word(script)
            if w.psub is not None:
                for st in self._fetch_in_text(w.psub):
                    self._judge_fetch(st, "run by %s <(...)" % name)
                return {"kind": "other", "name": name}
            url = self._download_for(script)
            if url:
                self.add(judge_pipe(url, "downloaded then run by %s" % name))
            else:
                body = self._written_for(script)
                if body is not None:                      # a script this session wrote, now run
                    self.run(body, depth + 1)
            return {"kind": "other", "name": name}
        if cmd.heredoc is not None:
            self.run(cmd.heredoc.get("body") or "", depth + 1)
        elif cmd.herestr is not None:
            for sub in cmd.herestr.subs:
                for st in self._fetch_in_text(sub):
                    self._judge_fetch(st, "fed to %s" % name)
            self.run(self._resolve(cmd.herestr).v, depth + 1)
        else:
            body = feed.get()                             # echo <base64> | base64 -d | sh
            if body:
                self.run(body, depth + 1)
        return {"kind": "interp", "name": name, "stdin": True}

    def _interp(self, argv, words, cmd, depth, name, feed=_NO_STDIN):
        args = argv[1:]
        inline_flags = {"python": ("-c",), "python3": ("-c",), "pypy": ("-c",), "pypy3": ("-c",), "perl": ("-e", "-E"),
                        "ruby": ("-e",), "node": ("-e", "--eval", "-p", "--print"), "nodejs": ("-e", "--eval"),
                        "php": ("-r",), "pwsh": ("-c", "-Command", "-command"), "powershell": ("-c", "-Command", "-command"),
                        "deno": ("eval",), "bun": ("-e", "--eval"), "lua": ("-e",), "osascript": ("-e",)}
        if name in ("python", "python3", "pypy", "pypy3") and "-m" in args:
            i = args.index("-m")
            if i + 1 < len(args) and args[i + 1] in ("pip", "pip3", "ensurepip", "uv", "pipx", "poetry", "pdm"):
                _installs(self, [args[i + 1]] + args[i + 2:], {}, depth)
            return {"kind": "other", "name": name}
        if name in ("bun", "deno") and args and args[0] in ("add", "install", "i", "x", "create", "run", "a", "remove",
                                                             "rm", "update", "pm", "upgrade", "outdated", "link"):
            _installs(self, argv, {}, depth)
            return {"kind": "other", "name": name}
        fl = inline_flags.get(name, ())
        for k, a in enumerate(args):
            if a in fl and k + 1 < len(args):
                w = words[k + 2] if k + 2 < len(words) else Word(args[k + 1])
                for sub in w.subs:
                    for st in self._fetch_in_text(sub):
                        self._judge_fetch(st, "run by %s %s" % (name, a))
                self._scan_code(args[k + 1], name, depth)
                return {"kind": "other", "name": name}
        pos = [a for a in args if not a.startswith("-") or a == "-"]
        if not pos or pos[0] == "-":
            if cmd.herestr is not None:
                for sub in cmd.herestr.subs:
                    for st in self._fetch_in_text(sub):
                        self._judge_fetch(st, "fed to %s" % name)
            reads = not args or "-" in args or all(a.startswith("-") for a in args) and \
                name not in ("pwsh", "powershell")
            if reads or cmd.heredoc is not None or cmd.herestr is not None:
                code = feed.get()                         # python3 - <<EOF ... / echo '...' | node
                if code:
                    self._scan_code(code, name, depth)
            return {"kind": "interp", "name": name, "stdin": reads}
        w = None
        for ww in words[1:]:
            if ww.v == pos[0]:
                w = ww
                break
        if w is not None and w.psub is not None:
            for st in self._fetch_in_text(w.psub):
                self._judge_fetch(st, "run by %s <(...)" % name)
        else:
            url = self._download_for(pos[0])
            if url:
                self.add(judge_pipe(url, "downloaded then run by %s" % name))
            else:
                body = self._written_for(pos[0])
                if body is not None:                      # a script this session wrote, now run
                    self._scan_code(body, name, depth)
        return {"kind": "other", "name": name}

    def _scan_code(self, code, name, depth):
        """Interpreter code (-c/-e text, stdin, a script this session wrote): the commands it hands to a shell or
        an exec call, and download-and-exec."""
        if not code:
            return
        code = code[:_STATIC_MAX]
        if name in ("pwsh", "powershell"):
            self.run(code, depth + 1)
            return
        for s in _code_shell_strings(code):
            self.run(s, depth + 1)
        self._code_fetch_exec(code, name)
        if depth < MAX_DEPTH and _CODE_DECODE.search(code):   # exec(b64decode('...')), eval(atob('...'))
            for lit in _CODE_BLOB.findall(code)[:8]:
                txt = _decode_blob(lit)
                if txt:
                    self._scan_code(txt, name, depth + 1)
                    self.run(txt, depth + 1)

    def _code_fetch_exec(self, code, name):
        """python -c / node -e that downloads and executes in one breath."""
        if re.search(r"\b(exec|eval)\s*\(", code) and re.search(r"urlopen|requests\.get|urllib|https?://|fetch\(",
                                                                  code):
            for u in re.findall(r"https?://[^\s'\"\\)]+", code):
                self.add(judge_pipe(u, "downloaded and executed by %s" % name))

    def _fetch(self, argv, words, cmd):
        b = _base(argv[0])
        if b in ("curl", "curlie"):
            vlong = {"--output", "--header", "--data", "--data-binary", "--data-raw", "--data-urlencode", "--json",
                     "--user", "--user-agent", "--referer", "--proxy", "--request", "--max-time", "--connect-timeout",
                     "--write-out", "--cookie", "--cookie-jar", "--upload-file", "--form", "--config", "--range",
                     "--continue-at", "--cert", "--key", "--cacert", "--capath", "--resolve", "--connect-to", "--retry",
                     "--retry-delay", "--retry-max-time", "--limit-rate", "--proto", "--proto-redir", "--proto-default",
                     "--output-dir", "--interface", "--dns-servers", "--unix-socket", "--oauth2-bearer",
                     "--max-filesize", "--max-redirs", "--ciphers", "--variable", "--stderr", "--trace",
                     "--trace-ascii", "--dump-header", "--url", "--tls-max", "--expect100-timeout", "--pinnedpubkey",
                     "--etag-save", "--etag-compare", "--time-cond", "--form-string", "--aws-sigv4", "--hostpubsha256",
                     "-o", "-H", "-d", "-u", "-A", "-e", "-x", "-X", "-m", "-w", "-b", "-c", "-T", "-F", "-K", "-r",
                     "-C", "-E", "-Y", "-y", "-U", "-Q", "-t", "-D", "-z", "-P"}
            pos, opts = _opts(argv[1:], vlong, short_val="oHduAexXmwbcTFKrCEYyUQtDzP")
            urls = [v for o, v in opts if o == "--url" and isinstance(v, str)]
            outs = _optvals(opts, "-o", "--output")
            remote_name = any(o in ("-O", "--remote-name", "--remote-name-all") for o, _ in opts)
        elif b in ("wget", "wget2"):
            vlong = {"--output-document", "--output-file", "--directory-prefix", "--user-agent", "--tries", "--timeout",
                     "--execute", "--input-file", "--wait", "--header", "--post-data", "--post-file", "--user",
                     "--password", "--limit-rate", "--referer", "--load-cookies", "--save-cookies", "--method",
                     "--body-data", "--ca-certificate", "--certificate", "--private-key", "--append-output",
                     "-O", "-o", "-P", "-U", "-t", "-T", "-e", "-i", "-w", "-a", "-B", "-l", "-Q", "-D", "-X",
                     "-I", "-R", "-A"}
            pos, opts = _opts(argv[1:], vlong, short_val="OoPUtTeiwaBlQDXIRA")
            urls = []
            outs = _optvals(opts, "-O", "--output-document")
            pre = _optvals(opts, "-P", "--directory-prefix")
            remote_name = not outs
            if pre and not outs:
                outs = []
        elif b == "aria2c":
            pos, opts = _opts(argv[1:], {"-o", "--out", "-d", "--dir", "-x", "-s", "-k", "-j", "--header"},
                              short_val="odxskj")
            urls = []
            outs = _optvals(opts, "-o", "--out")
            remote_name = not outs
        else:
            pos, opts = _opts(argv[1:], {"-o", "--output", "--download", "-d"})
            urls = []
            outs = _optvals(opts, "-o", "--output")
            remote_name = False
        posw = {w.v: w for w in words[1:]}
        dyn = False
        dynsub = False
        for p in pos:
            w = posw.get(p)
            if w is not None and w.dyn and not _URLISH.match(p):
                dyn = True
                dynsub = dynsub or bool(w.subs) or "`" in p
                continue
            if _URLISH.match(p) and not p.startswith("-"):
                urls.append(p)
        for o, val in opts:
            if o == "--url" and isinstance(val, str):
                w = posw.get(val)
        redir_out = [t.v for op, t in cmd.redirs if op in (">", ">>", ">|", "&>")]
        out = None
        for o in outs + redir_out:
            if o and o != "-" and o != "/dev/null":
                out = o
                break
        if out is None and remote_name and b in ("curl", "curlie", "wget", "wget2", "aria2c") and urls:
            pre = []
            if b.startswith("wget"):
                pre = _optvals(opts, "-P", "--directory-prefix")
            base = posixpath.basename(urlsplit(urls[0] if "://" in urls[0] else "https://" + urls[0]).path) or "index.html"
            out = posixpath.join(pre[0], base) if pre else base
        if b in ("curl", "curlie") and not remote_name and not outs and not redir_out:
            out = None
        if out:
            for u in urls[:1]:
                self.downloads[self._norm_path(out)] = u
        return {"kind": "fetch", "name": b, "urls": urls, "out": out, "dyn": dyn and not urls, "dynsub": dynsub}

    _PS_EXEC = re.compile(r"(?i)\b(iex|invoke-expression)\b|\|\s*iex\b|scriptblock\]::create")
    _PS_FETCH = re.compile(r"(?i)\b(iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring|downloadfile|"
                           r"net\.webclient|start-bitstransfer|curl\.exe|wget\.exe)\b")

    def _powershell(self, text):
        if not self._PS_EXEC.search(text) or not self._PS_FETCH.search(text):
            return
        urls = re.findall(r"(?i)\b(?:https?://[^\s'\"`)|;]+|(?:[a-z0-9-]+\.)+[a-z]{2,}/[^\s'\"`)|;]*)", text)
        urls = [u for u in urls if not u.lower().startswith(("system.", "net."))]
        if not urls:
            if re.search(r"(?i)(iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring)\s*\(?\s*\$", text):
                self.add(_v("ask", "packages.pipe.opaque",
                            "PowerShell runs a script from a URL held in a variable; its source cannot be checked"))
            return
        for u in urls[:4]:
            self.add(judge_pipe(u, "run by PowerShell Invoke-Expression"))


_SHELL_START = re.compile(r"^\s*(?:sudo\s+)?(?:pip3?|python3?\s+-m\s+pip|uv|uvx|npm|npx|yarn|pnpm|bun|bunx|gem|bundle|"
                          r"cargo|go|composer|brew|pipx|poetry|pdm|pipenv|curl|wget|conda|mamba|bash|sh)\b")


_CODE_TOK = re.compile(r"""
    (?P<s>(?:(?<![A-Za-z0-9_])[rRbBuUfF]{1,2})?(?:\"\"\"[\s\S]*?(?:\"\"\"|\Z)|'''[\s\S]*?(?:'''|\Z)
        |"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'|`(?:[^`\\]|\\.)*(?:`|\Z)))
   |(?P<id>\$\^X|[$@]?[A-Za-z_][A-Za-z0-9_]*(?:(?:\.|::|->)[A-Za-z_][A-Za-z0-9_]*)*)
   |(?P<op>==|=>|!=|<=|>=|\+=|\.=|[=+,()\[\]{};\n*.%:])
   |(?P<ws>[ \t\r]+|\#(?!\{)[^\n]*|//[^\n]*|/\*[\s\S]*?(?:\*/|\Z))
   |(?P<x>.)
""", re.X)
_CODE_Q = re.compile(r"^([rRbBuUfF]{0,2})(\"\"\"|'''|\"|'|`)")
# identifiers that name the running interpreter (subprocess.run([sys.executable, "-m", "pip", ...]))
_INTERP_IDS = {"sys.executable": "python3", "process.execPath": "node", "process.argv0": "node", "$^X": "perl",
               "RbConfig.ruby": "ruby", "Gem.ruby": "ruby", "PHP_BINARY": "php"}
_CONCAT = (("op", "+"), ("op", "."))
# calls that show text rather than run it: a command inside one is a message, not an install
_TEXT_CALL = re.compile(r"(?:^|[.:>])(?:print|println|printf|puts|echo|say|warn|warning|warnings\.warn|info|debug|error|"
                        r"log|write|writeln|format|sprintf|markdown|text|help|alert|message|msg|notify|"
                        r"exit|SystemExit|die|abort|fail|skip|\w*(?:Error|Exception|Warning))$|^(?:console|logger|logging|log|st|click|typer|rich)\.")


def _code_lit(tok, env):
    """Value of one string-literal token; templates ({x} f-strings, ${x} JS, #{x} Ruby, $x Perl/PHP double
    quotes) are filled from literal bindings."""
    m = _CODE_Q.match(tok)
    pre, q = m.group(1).lower(), m.group(2)
    body = tok[len(m.group(0)):len(tok) - len(q) if tok.endswith(q) and len(tok) >= 2 * len(q) + len(pre) else None]
    if "r" not in pre and "\\" in body:
        try:
            body = body.encode("utf-8", "backslashreplace").decode("unicode_escape")
        except Exception:
            pass
    if env and ("f" in pre or q in ("`", '"')):
        def rep(mm):
            key = mm.group(1) or mm.group(2) or mm.group(3) or mm.group(4)
            v = env.get(key)
            return v if isinstance(v, str) else mm.group(0)
        pat = r"\$\{([A-Za-z_]\w*)\}|#\{([A-Za-z_]\w*)\}|\$([A-Za-z_]\w*)"
        if "f" in pre:
            pat += r"|\{([A-Za-z_]\w*)\}"
        body = re.sub(pat, rep, body)
    return body


def _code_fold(toks, env):
    """Fold string literals joined by '+' / '.' / adjacency (and names bound to literals) into one value."""
    vals = []
    k = 0
    n = len(toks)
    while k < n:
        kind, t = toks[k]
        bound = kind == "id" and isinstance(env.get(t.lstrip("$")), str)
        if kind == "s" or bound:
            parts = []
            while k < n:
                kind, t = toks[k]
                if kind == "s":
                    parts.append(_code_lit(t, env))
                elif kind == "id" and isinstance(env.get(t.lstrip("$")), str):
                    parts.append(env[t.lstrip("$")])
                elif kind == "id":
                    parts.append(" ")                      # an unknown value: keep the words apart
                else:
                    break
                k += 1
                if k < n and toks[k][0] == "s" and toks[k - 1][0] == "s":
                    continue                                # 'a' 'b' adjacency
                if k + 1 < n and toks[k] in _CONCAT and toks[k + 1][0] in ("s", "id"):
                    k += 1
                    continue
                break
            vals.append(("s", "".join(parts)))
            continue
        vals.append((kind, t))
        k += 1
    return vals


def _code_shell_strings(code):
    """Shell commands carried inside interpreter code, in every shape an exec call takes them: one string
    ('pip install x', "npm i " + name, f"pip install {pkg}"), an argv list or an argument run
    (['pip', 'install', 'x'], [sys.executable, '-m', 'pip', 'install', x], execFileSync('npm', ['i', x]),
    system("gem", "install", "x")), and pip's own API (pip.main(['install', 'x'])).  Names bound to a literal
    earlier in the code are substituted."""
    code = (code or "")[:MAX_TEXT]
    toks = []
    for m in _CODE_TOK.finditer(code):
        if m.lastgroup != "ws":
            toks.append((m.lastgroup, m.group(0)))
            if len(toks) >= 20000:
                break
    env = {}
    first = _code_fold(toks, {})
    for i in range(len(first) - 2):                         # NAME = 'text'  (const/let/var/my NAME = ...)
        if first[i][0] == "id" and first[i + 1] == ("op", "=") and first[i + 2][0] == "s" and \
                (i + 3 >= len(first) or first[i + 3][0] == "op" and first[i + 3][1] in (";", "\n", ")", ",", "}")):
            if len(env) < 200:
                env[first[i][1].lstrip("$")] = first[i + 2][1]
    vals = _code_fold(toks, env) if env else first
    out = []

    def emit(argv):
        if len(argv) == 1:
            sp = argv[0].strip().split(None, 1)
            if len(sp) == 2:
                line = _base(sp[0]) + " " + sp[1]
                if _SHELL_START.match(line):
                    out.append(line)
            return
        line = " ".join([_base(argv[0])] + [_shq(x) for x in argv[1:]])
        if _SHELL_START.match(line):
            out.append(line)
        elif argv[0] in ("install", "download") and re.search(r"\bpip\b", code):
            out.append("pip " + " ".join(_shq(x) for x in argv))      # pip.main(['install', ...])

    def flush(run, ctx):
        if ctx and _TEXT_CALL.search(ctx):
            return                                          # print("pip install x"): text shown, not run
        if len(run) > 1:
            emit(run)
        for x in run:
            emit([x])
    run = []
    ctx = None              # the call whose arguments the current run sits in
    prev = (None, None)
    for kind, t in vals:
        if kind == "s":
            if not run and prev[0] == "id" and _TEXT_CALL.search(prev[1]):
                ctx = prev[1]                               # print "x" / puts "x" / echo "x" without parens
            if len(run) < 64:
                run.append(t)
        elif kind == "id" and t in _INTERP_IDS:
            run.append(_INTERP_IDS[t])
        elif kind == "op" and (t == "," or t in ("[", "*") and run):
            pass                                            # execFileSync('npm', ['install', x]); [..., *pkgs]
        else:
            flush(run, ctx)
            run = []
            ctx = prev[1] if (kind, t) == ("op", "(") and prev[0] == "id" else None
            if len(out) >= 64:
                break
        prev = (kind, t)
    flush(run, ctx)
    seen = []
    for x in out:
        if x not in seen:
            seen.append(x)
    return seen[:32]


def _shq(s):
    if re.match(r"^[A-Za-z0-9@%+=:,./_^~<>-]+$", s or ""):
        return s
    return "'" + (s or "").replace("'", "'\"'\"'") + "'"


# ---------------------------------------------------------------------------------------------------------------
# 6. Per-manager install parsers -> install targets -> verdicts
# ---------------------------------------------------------------------------------------------------------------
_PEP508 = re.compile(r"^\s*([^\s\[\]<>=!~;@,()'\"]+)\s*(\[[^\]]*\])?\s*(.*)$", re.S)
_LOCAL_EXT = (".whl", ".tar.gz", ".tgz", ".zip", ".tar.bz2", ".tar.xz", ".egg", ".gem", ".crate", ".tar")
_SCHEME = re.compile(r"^(?:git\+)?[A-Za-z][A-Za-z0-9+.-]*://|^git@[\w.-]+:")


def _is_local(spec):
    s = spec.strip()
    if not s:
        return True
    if s.startswith((".", "/", "~", "file:", "link:", "workspace:", "portal:", "patch:", "\\")) or s in (".", ".."):
        return True
    if re.match(r"^[A-Za-z]:[\\/]", s):
        return True
    if not _SCHEME.match(s) and s.lower().endswith(_LOCAL_EXT):
        return True
    return False


def _pypi_spec(spec):
    """(name, version_pinned_or_None, source_url_or_None, local?)."""
    s = spec.strip().strip("'\"")
    if not s or s.startswith("-"):
        return None
    if " @ " in s or re.match(r"^[A-Za-z0-9._-]+\s*@\s*(?:git\+|https?://|file:)", s):
        name, _, url = s.partition("@")
        url = url.strip()
        if url.startswith("file:"):
            return (name.strip(), None, None, True)
        return (name.strip().split("[")[0].strip(), None, url, False)
    if _SCHEME.match(s):
        return (None, None, s, False)
    if _is_local(s) or ("/" in s and not s.startswith("@")):
        return (None, None, None, True)
    m = _PEP508.match(s)
    if not m:
        return None
    name, rest = m.group(1), (m.group(3) or "").split(";")[0].strip()
    ver = None
    mm = re.match(r"^===?\s*([A-Za-z0-9.+!_-]+)\s*$", rest)
    if mm and "*" not in mm.group(1):
        ver = mm.group(1)
    if re.match(r"^@\s*\S", rest):
        return (name, None, rest[1:].strip(), False)
    return (name, ver, None, False)


_SEMVER_EXACT = re.compile(r"^=?v?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$")


def _npm_spec(spec):
    """(name, version_pinned, source_url, local, alias_target_spec)."""
    s = spec.strip().strip("'\"")
    if not s or s.startswith("-"):
        return None
    if _is_local(s):
        return (None, None, None, True, None)
    if _SCHEME.match(s):
        return (None, None, s, False, None)
    m = re.match(r"^(github|gitlab|bitbucket|gist):(.+)$", s)
    if m:
        host = {"github": "github.com", "gitlab": "gitlab.com", "bitbucket": "bitbucket.org",
                "gist": "gist.github.com"}[m.group(1)]
        return (None, None, "https://%s/%s" % (host, m.group(2).split("#")[0]), False, None)
    if not s.startswith("@") and re.match(r"^[\w.-]+/[\w.-]+(?:#.*)?$", s):
        return (None, None, "https://github.com/" + s.split("#")[0], False, None)
    if s.startswith("@"):
        name, sep, ver = s[1:].partition("@")
        name = "@" + name
    else:
        name, sep, ver = s.partition("@")
    if ver.startswith("npm:"):
        return (name, None, None, False, ver[4:])
    if ver and (_SCHEME.match(ver) or re.match(r"^(github|gitlab|bitbucket):", ver)):
        sub = _npm_spec(ver)
        return (name, None, sub[2] if sub else ver, False, None)
    if ver and _is_local(ver):
        return (name, None, None, True, None)
    pinned = ver.lstrip("=v") if ver and _SEMVER_EXACT.match(ver) else None
    return (name, pinned, None, False, None)


def _target(eco, name, version=None, url=None, local=False, exec_=False, mgr="", alias=None):
    return {"eco": eco, "raw": name, "version": version, "url": url, "local": local, "exec": exec_, "mgr": mgr}


def _installs(an, argv, env, depth):
    """Recognise a package-manager command; push verdicts into the analyzer."""
    try:
        targets = _manager(an, argv, env)
    except Exception:
        targets = []
    for t in targets:
        key = (t.get("eco"), t.get("raw"), t.get("version"), t.get("url"), t.get("exec"))
        if key in an.judged:
            continue                                   # the same install twice in one call: judged once
        an.judged.add(key)
        an.add(judge_target(t, an))
        if t.get("raw") and not t.get("local") and not t.get("url"):
            an.installed.append((t["eco"], t["raw"]))


_PIP_VAL = {"-r", "--requirement", "-c", "--constraint", "-e", "--editable", "-i", "--index-url", "--extra-index-url",
            "-f", "--find-links", "--trusted-host", "-t", "--target", "--prefix", "--root", "--src", "--platform",
            "--python-version", "--implementation", "--abi", "--no-binary", "--only-binary", "--progress-bar", "--log",
            "--cache-dir", "--proxy", "--retries", "--timeout", "--exists-action", "--cert", "--client-cert",
            "--global-option", "--install-option", "-C", "--config-settings", "--upgrade-strategy", "--python",
            "--report", "--root-user-action", "--keyring-provider", "--use-feature", "--use-deprecated", "--group",
            "-p", "--index", "--default-index", "--index-strategy", "--resolution", "--prerelease", "--link-mode",
            "--exclude-newer", "--extra", "-P", "--upgrade-package", "--reinstall-package", "--no-binary-package",
            "--no-build-package", "--config-file", "--overrides", "--torch-backend", "--python-platform", "-o",
            "--output-file", "--build-constraint", "-b", "--build-constraints", "--with-requirements", "--with",
            "--with-editable", "--from", "-w", "--marker", "-m", "--script", "--package", "--rev", "--tag", "--branch",
            "--bounds", "--optional", "--requirements", "--directory", "--project", "--env-file", "-G", "-E",
            "--extras", "--source", "--markers", "--pypi-mirror", "--categories", "--suffix", "--spec", "--preinstall",
            "--pip-args", "--git", "--url", "--path", "--features", "-L", "--lockfile", "--dev-group", "--color"}


def _pip_index_opts(an, opts, extra_default=False):
    for o, v in opts:
        if not isinstance(v, str):
            continue
        if o in ("-i", "--index-url", "--default-index"):
            an.add(judge_index(v, False, "Python package index"))
        elif o in ("--extra-index-url", "--index"):
            u = v.split("=", 1)[1] if "=" in v and "://" in v.split("=", 1)[1] else v
            an.add(judge_index(u, True, "Python package index"))
        elif o in ("-f", "--find-links"):
            if re.match(r"^https?://", v):
                an.add(judge_index(v, True, "package link page"))
        elif o == "--trusted-host":
            if not host_private(v.split(":")[0].lower()):
                an.add(_v("ask", "packages.index.trusted_host",
                          "TLS verification turned off for %s on package installs" % v))
        elif o == "--pypi-mirror":
            an.add(judge_index(v, False, "Python package index"))
        elif o == "--pip-args":
            sub_pos, sub_opts = _opts(v.split(), _PIP_VAL)
            _pip_index_opts(an, sub_opts)


def _pypi_targets(specs, mgr, exec_=False):
    out = []
    for s in specs:
        p = _pypi_spec(s)
        if not p:
            continue
        name, ver, url, local = p
        out.append(_target("pypi", name, ver, url, local, exec_, mgr))
    return out


def _npm_targets(an, specs, mgr, exec_=False):
    out = []
    for s in specs:
        p = _npm_spec(s)
        if not p:
            continue
        name, ver, url, local, alias = p
        if alias:
            q = _npm_spec(alias)
            if q:
                out.append(_target("npm", q[0], q[1], q[2], q[3], exec_, mgr))
            continue
        out.append(_target("npm", name, ver, url, local, exec_, mgr))
    return out


_NPM_INSTALL = {"install", "i", "add", "isntall", "in", "ins", "inst", "insta", "instal", "isnt", "isnta", "isntal",
                "isntall", "install-test", "it", "install-ci-test", "cit", "update", "up", "upgrade"}
_NPM_VAL = {"--registry", "--prefix", "-w", "--workspace", "--tag", "--cache", "--userconfig", "--globalconfig", "--omit",
            "--include", "--install-strategy", "--loglevel", "--save-prefix", "--before", "--cpu", "--os", "--libc",
            "--otp", "--fetch-retries", "--fetch-timeout", "--script-shell", "--node-options", "--python", "-C",
            "--dir", "--filter", "-F", "--store-dir", "--virtual-store-dir", "--reporter", "--network-concurrency",
            "--child-concurrency", "--cwd", "--modules-folder", "--cache-folder", "--mutex", "--network-timeout",
            "--use-yarnrc", "--global-folder", "--link-folder", "--backend", "--cache-dir", "--config", "-c",
            "--concurrent-scripts", "--allow-build", "--save-catalog-name", "-p", "--package", "--call", "--shell"}


def _npm_flag_findings(an, opts):
    for o, v in opts:
        if o == "--registry" and isinstance(v, str):
            an.add(judge_index(v, False, "npm registry"))
        elif re.match(r"^--@[\w.-]+:registry$", o) and isinstance(v, str):
            an.add(judge_index(v, False, "npm scope registry"))
        elif o in ("--strict-ssl",) and str(v).lower() == "false" or o == "--no-strict-ssl":
            an.add(_v("ask", "packages.tls.off", "TLS verification turned off for npm installs"))


def _config_set(an, eco, key, val):
    key = (key or "").strip().lower()
    val = (val or "").strip()
    if not val:
        return
    if eco == "npm":
        if key in ("registry", "npmregistryserver") or re.match(r"^@[\w.-]+:registry$", key) or \
                key.endswith(".npmregistryserver"):
            an.add(judge_index(val, False, "npm registry"))
        elif key in ("strict-ssl", "enablestrictssl", "strict_ssl") and val.lower() == "false":
            an.add(_v("ask", "packages.tls.off", "TLS verification turned off for npm installs"))
    elif eco == "pypi":
        k = key.split(".")[-1]
        if k in ("index-url", "index_url"):
            an.add(judge_index(val, False, "Python package index"))
        elif k in ("extra-index-url", "extra_index_url", "find-links"):
            for u in val.split():
                an.add(judge_index(u, True, "Python package index"))
        elif k in ("trusted-host", "trusted_host"):
            for h in val.split():
                if not host_private(h.split(":")[0].lower()):
                    an.add(_v("ask", "packages.index.trusted_host",
                              "TLS verification turned off for %s on package installs" % h))


def _mvn_ver(v):
    v = (v or "").strip()
    return None if not v or v.upper() in ("LATEST", "RELEASE") else v


def _maven_targets(an, args):
    """mvn dependency:get -Dartifact=g:a:v[:packaging[:classifier]]  |  -DgroupId= -DartifactId= -Dversion=
    (also dependency:copy / unpack / resolve and the plugin's long goal name). -DremoteRepositories= names an index."""
    goals = [a for a in args if not a.startswith("-")]
    if not any(re.search(r"(?:^|:)(?:get|copy|unpack|resolve)$", g) for g in goals):
        return []
    props = {}
    for a in args:
        m = re.match(r"^-D([\w.]+)=(.*)$", a)
        if m:
            props[m.group(1)] = m.group(2).strip("'\"")
    for key in ("remoteRepositories", "repoUrl"):
        for part in (props.get(key) or "").split(","):
            u = part.rsplit("::", 1)[-1].strip()
            if "://" in u:
                an.add(judge_index(u, False, "Maven repository"))
    T = []
    art = props.get("artifact")
    if art:
        seg = art.split(":")
        if len(seg) >= 2 and seg[0] and seg[1]:
            T.append(_target("maven", seg[0] + ":" + seg[1], _mvn_ver(seg[2]) if len(seg) > 2 else None, None, False,
                             False, "mvn"))
    elif props.get("groupId") and props.get("artifactId"):
        T.append(_target("maven", props["groupId"] + ":" + props["artifactId"], _mvn_ver(props.get("version")), None,
                         False, False, "mvn"))
    return T


_NUGET_VAL = {"-v", "--version", "-s", "--source", "-f", "--framework", "--package-directory", "--add-source",
              "--tool-path", "--configfile", "--tool-manifest", "--verbosity", "--arch"}
_NUGET_FLAG = {"-n", "--no-restore", "-g", "--global", "--local", "--prerelease", "--interactive", "--allow-roll-forward",
               "--ignore-failed-sources", "--disable-parallel", "--create-manifest-if-needed", "--all",
               "--allow-downgrade", "-excludeversion", "-prerelease", "-noninteractive", "-nocache", "-directdownload"}


def _nuget_split(rest, valopts):
    """(positionals, [(opt, value)]) for dotnet / nuget.exe style options: a flag in _NUGET_FLAG takes no value, an option in
    valopts takes the next word (case-folded, nuget.exe options are case-insensitive)."""
    pos, opts, i = [], [], 0
    low = {v.lower() for v in valopts}
    while i < len(rest):
        a = rest[i]
        if a.startswith("-") and len(a) > 1:
            if "=" in a and a.startswith("--"):
                o, v = a.split("=", 1)
                opts.append((o.lower(), v))
            elif a.lower() in _NUGET_FLAG:
                opts.append((a.lower(), True))
            elif a.lower() in low and i + 1 < len(rest):
                opts.append((a.lower(), rest[i + 1])); i += 1
            else:
                opts.append((a.lower(), True))
        else:
            pos.append(a)
        i += 1
    return pos, opts


def _dotnet_targets(an, args):
    """dotnet add [PROJECT] package NAME [-v V] [-s URL] | dotnet package add NAME | dotnet tool install|update [-g] NAME
    [--version V] [--add-source URL] | dotnet nuget add source URL"""
    if not args:
        return []
    T = []
    if args[0] == "nuget" and args[1:3] == ["add", "source"] and len(args) > 3:
        an.add(judge_index(args[3], True, "NuGet source"))
        return []
    if args[0] == "add":
        rest = args[1:]
        if rest and rest[0] != "package":
            rest = rest[1:]                       # the project path
        if not rest or rest[0] != "package":
            return []
        pos, opts = _nuget_split(rest[1:], _NUGET_VAL)
        for u in _optvals(opts, "-s", "--source"):
            if isinstance(u, str):
                an.add(judge_index(u, False, "NuGet source"))
        ver = (_optvals(opts, "-v", "--version") or [None])[0]
        for name in pos[:1]:
            T.append(_target("nuget", name, ver if isinstance(ver, str) else None, None, False, False, "dotnet"))
        return T
    if args[0] == "package" and args[1:2] == ["add"]:
        pos, opts = _nuget_split(args[2:], _NUGET_VAL)
        ver = (_optvals(opts, "-v", "--version") or [None])[0]
        for name in pos[:1]:
            T.append(_target("nuget", name, ver if isinstance(ver, str) else None, None, False, False, "dotnet"))
        return T
    if args[0] == "tool" and args[1:2] and args[1] in ("install", "update", "exec"):
        pos, opts = _nuget_split(args[2:], _NUGET_VAL)
        for u in _optvals(opts, "--add-source"):
            if isinstance(u, str):
                an.add(judge_index(u, False, "NuGet source"))
        ver = (_optvals(opts, "--version") or [None])[0]
        for name in pos[:1]:
            T.append(_target("nuget", name, ver if isinstance(ver, str) else None, None, False, args[1] == "exec",
                             "dotnet tool"))
        return T
    return []


def _nuget_targets(an, args):
    """nuget install NAME [-Version V] [-Source URL] | nuget sources add -Name X -Source URL"""
    if not args:
        return []
    low = [a.lower() for a in args]
    if low[0] == "sources" and low[1:2] == ["add"]:
        for i, a in enumerate(low):
            if a == "-source" and i + 1 < len(args):
                an.add(judge_index(args[i + 1], True, "NuGet source"))
        return []
    if low[0] != "install":
        return []
    pos, opts = _nuget_split(args[1:], {"-version", "-source", "-outputdirectory", "-configfile", "-framework",
                                        "-verbosity", "-dependencyversion", "-solutiondirectory", "-packagesavemode"})
    for u in _optvals(opts, "-source"):
        if isinstance(u, str):
            an.add(judge_index(u, False, "NuGet source"))
    ver = (_optvals(opts, "-version") or [None])[0]
    T = []
    for name in pos[:1]:
        if name.lower().endswith(".config"):
            continue                              # nuget install packages.config: the manifest, not a name
        T.append(_target("nuget", name, ver if isinstance(ver, str) else None, None, False, False, "nuget"))
    return T


def _paket_targets(args):
    """paket add NAME [--version V] | paket add nuget NAME (older form)"""
    if not args or args[0] != "add":
        return []
    rest = args[1:]
    if rest and rest[0].lower() == "nuget":
        rest = rest[1:]
    pos, opts = _nuget_split(rest, {"--version", "--project", "--group", "-V", "-p", "-g"})
    ver = (_optvals(opts, "--version", "-v") or [None])[0]
    return [_target("nuget", pos[0], ver if isinstance(ver, str) else None, None, False, False, "paket")] if pos else []


def _manager(an, argv, env):
    b = _base(argv[0])
    args = argv[1:]
    sub = args[0] if args else ""
    T = []
    # ---------------- Python ----------------
    if b in ("pip", "pip3") or (b == "uv" and sub == "pip"):
        if b == "uv":
            args = args[1:]
            sub = args[0] if args else ""
        if sub == "config" and len(args) >= 4 and args[1] == "set":
            _config_set(an, "pypi", args[2], args[3])
            return []
        if sub != "install":
            return []
        pos, opts = _opts(args[1:], _PIP_VAL)
        _pip_index_opts(an, opts)
        for r in _optvals(opts, "-r", "--requirement", "-c", "--constraint"):
            body = an._fed_file(r)                     # -r /dev/stdin, -r <(echo x), -r a file this call wrote
            if body is not None:
                for v in judge_manifest("requirements.txt", "", body, an.cwd, partial=True):
                    an.add(v)
        for e in _optvals(opts, "-e", "--editable"):
            if _SCHEME.match(e):
                T.append(_target("pypi", None, None, e, False, False, "pip"))
        if not pos:
            an.bare.append("pip")
        return T + _pypi_targets(pos, "pip")
    if b == "uv":
        if sub == "add":
            pos, opts = _opts(args[1:], _PIP_VAL)
            _pip_index_opts(an, opts)
            for u in _optvals(opts, "--git", "--url"):
                T.append(_target("pypi", None, None, u, False, False, "uv"))
            return T + _pypi_targets(pos, "uv")
        if sub == "tool" and len(args) > 1 and args[1] in ("install", "run", "upgrade"):
            pos, opts = _opts(args[2:], _PIP_VAL, stop_first=(args[1] == "run"))
            _pip_index_opts(an, opts)
            ex = args[1] == "run"
            frm = _optvals(opts, "--from")
            T += _pypi_targets(frm + _optvals(opts, "--with"), "uv", ex)
            if pos and not frm:
                T += _pypi_targets([re.sub(r"@(latest|[\w.]+)$", lambda m: "==" + m.group(1)
                                           if m.group(1) != "latest" else "", pos[0])], "uv", ex)
            return T
        if sub in ("sync", "lock") or (sub == "run" and not args[1:]):
            an.bare.append("uv")
        return []
    if b == "uvx":
        pos, opts = _opts(args, _PIP_VAL, stop_first=True)
        _pip_index_opts(an, opts)
        frm = _optvals(opts, "--from")
        T += _pypi_targets(frm + _optvals(opts, "--with"), "uvx", True)
        if pos and not frm:
            T += _pypi_targets([re.sub(r"@(latest|[\w.]+)$", lambda m: "==" + m.group(1)
                                       if m.group(1) != "latest" else "", pos[0])], "uvx", True)
        return T
    if b == "pipx":
        if sub in ("install", "inject", "upgrade"):
            pos, opts = _opts(args[1:], _PIP_VAL)
            _pip_index_opts(an, opts)
            if sub == "inject":
                pos = pos[1:]
            return _pypi_targets(pos + _optvals(opts, "--spec", "--preinstall"), "pipx")
        if sub == "run":
            pos, opts = _opts(args[1:], _PIP_VAL, stop_first=True)
            _pip_index_opts(an, opts)
            spec = _optvals(opts, "--spec")
            return _pypi_targets(spec or pos[:1], "pipx", True)
        return []
    if b in ("poetry", "pdm", "rye", "hatch"):
        if sub == "add" or (b == "poetry" and sub == "self" and args[1:2] == ["add"]):
            rest = args[2:] if sub == "self" else args[1:]
            pos, opts = _opts(rest, _PIP_VAL | {"-e"} if b == "pdm" else _PIP_VAL)
            _pip_index_opts(an, opts)
            for u in _optvals(opts, "--git", "--url"):
                T.append(_target("pypi", None, None, u, False, False, b))
            fixed = []
            for p_ in pos:
                m = re.match(r"^([A-Za-z0-9._\[\]-]+)@([\^~]?)([\w.+!-]+)$", p_)
                if m and not _SCHEME.match(p_):
                    fixed.append(m.group(1) + ("==" + m.group(3) if not m.group(2) and m.group(3)[0].isdigit() else ""))
                else:
                    fixed.append(p_)
            return T + _pypi_targets(fixed, b)
        if b == "poetry" and sub == "source" and args[1:2] == ["add"]:
            pos, opts = _opts(args[2:], {"--priority", "-p"})
            prio = (_optvals(opts, "--priority", "-p") or ["primary" if "--default" in args else "supplemental"])[0]
            if len(pos) >= 2:
                an.add(judge_index(pos[1], prio not in ("primary", "default"), "Python package index"))
            return []
        if sub in ("install", "sync", "lock"):
            an.bare.append(b)
        return []
    if b == "pipenv":
        if sub == "install":
            pos, opts = _opts(args[1:], _PIP_VAL | {"--index"})
            for u in _optvals(opts, "--index"):
                an.add(judge_index(u, True, "Python package index"))
            _pip_index_opts(an, [(o, v) for o, v in opts if o != "--index"])
            if not pos:
                an.bare.append("pipenv")
            return _pypi_targets(pos, "pipenv")
        return []
    if b in ("easy_install",):
        pos, opts = _opts(args, {"-i", "--index-url", "-f", "--find-links", "-d", "--install-dir"})
        _pip_index_opts(an, opts)
        return _pypi_targets(pos, "easy_install")
    # ---------------- Java (Maven) and .NET (NuGet): round 7, feed test only ----------------
    if b in ("mvn", "mvnw", "mvnd"):
        return _maven_targets(an, args)
    if b == "dotnet":
        return _dotnet_targets(an, args)
    if b in ("nuget", "nuget.exe"):
        return _nuget_targets(an, args)
    if b == "paket":
        return _paket_targets(args)
    if b == "dnx":
        pos, opts = _nuget_split(args, {"--version", "-v", "--source", "-s", "--add-source"})
        for u in _optvals(opts, "--source", "-s", "--add-source"):
            if isinstance(u, str):
                an.add(judge_index(u, False, "NuGet source"))
        ver = (_optvals(opts, "--version", "-v") or [None])[0]
        return [_target("nuget", pos[0], ver if isinstance(ver, str) else None, None, False, True, "dnx")] if pos else []
    if b in ("conda", "mamba", "micromamba"):
        if sub in ("install", "create", "update"):
            pos, opts = _opts(args[1:], {"-c", "--channel", "-n", "--name", "-p", "--prefix", "--file", "-f"})
            for c in _optvals(opts, "-c", "--channel"):
                if "://" in c:
                    an.add(judge_index(c, True, "conda channel"))
        return []
    # ---------------- JavaScript ----------------
    if b in ("npm", "pnpm", "yarn", "bun", "cnpm", "deno"):
        if b == "deno":
            if sub in ("add", "install", "i"):
                specs = [a[4:] for a in args[1:] if a.startswith("npm:")]
                return _npm_targets(an, specs, "deno")
            if sub in ("run", "x") or sub.startswith("npm:"):
                specs = [a[4:] for a in args if a.startswith("npm:")][:1]
                return _npm_targets(an, specs, "deno", True)
            return []
        if sub in ("config", "set") or (b == "yarn" and sub == "config"):
            rest = args[1:] if sub == "config" else args
            if rest[:1] == ["set"]:
                kv = rest[1:]
                kv = [x for x in kv if not x.startswith("-")]
                if len(kv) == 1 and "=" in kv[0]:
                    kv = kv[0].split("=", 1)
                if len(kv) >= 2:
                    _config_set(an, "npm", kv[0], kv[1])
            return []
        if b == "yarn" and sub == "global":
            args = args[1:]
            sub = args[0] if args else ""
        if b == "npm" and sub == "exec" or b == "yarn" and sub == "dlx" or b == "pnpm" and sub == "dlx" or \
                b == "bun" and sub == "x":
            pos, opts = _opts(args[1:], _NPM_VAL, stop_first=True)
            _npm_flag_findings(an, opts)
            pk = _optvals(opts, "-p", "--package")
            return _npm_targets(an, pk or pos[:1], b, True)
        if sub in ("init", "create") and b in ("npm", "yarn", "pnpm", "bun"):
            pos, opts = _opts(args[1:], _NPM_VAL, stop_first=True)
            if not pos or pos[0].startswith("-"):
                return []
            spec = pos[0]
            p = _npm_spec(spec)
            if not p or p[0] is None:
                return []
            name = p[0]
            ver = ("@" + spec.rsplit("@", 1)[1]) if spec.count("@") > (1 if spec.startswith("@") else 0) else ""
            if name.startswith("@"):
                scope, _, rest = name.partition("/")
                init = scope + "/create" + ("-" + rest if rest else "")
            else:
                init = "create-" + name
            return _npm_targets(an, [init + ver], b, True)
        if (b == "npm" and sub in _NPM_INSTALL) or (b in ("pnpm", "bun", "cnpm") and sub in ("add", "install", "i",
                                                                                           "update", "up")) \
                or (b == "yarn" and sub in ("add", "upgrade", "up")):
            pos, opts = _opts(args[1:], _NPM_VAL)
            _npm_flag_findings(an, opts)
            if not pos:
                an.bare.append(b)
            if sub in ("update", "up", "upgrade") and b != "yarn":
                pos = [p_ for p_ in pos if "@" in p_.lstrip("@")]      # update of an installed name: nothing new
            return _npm_targets(an, pos, b)
        if (b == "npm" and sub in ("ci", "rebuild")) or (b == "yarn" and sub in ("", "install")) or \
                (b in ("pnpm", "bun") and sub in ("install", "i")):
            an.bare.append(b)
            pos, opts = _opts(args[1:], _NPM_VAL)
            _npm_flag_findings(an, opts)
        return []
    if b in ("npx", "bunx", "pnpx"):
        pos, opts = _opts(args, _NPM_VAL, stop_first=True)
        _npm_flag_findings(an, opts)
        pk = _optvals(opts, "-p", "--package")
        return _npm_targets(an, pk or pos[:1], b, True)
    # ---------------- Ruby ----------------
    if b == "gem":
        if sub == "install" or sub == "i":
            pos, opts = _opts(args[1:], {"-v", "--version", "-s", "--source", "-i", "--install-dir", "-n", "--bindir",
                                         "--platform", "-P", "--trust-policy", "--build-root", "-g", "--file",
                                         "-p", "--http-proxy", "--document"})
            ver = (_optvals(opts, "-v", "--version") or [None])[0]
            for s in _optvals(opts, "-s", "--source"):
                an.add(judge_index(s, True, "RubyGems source"))
            for p_ in pos:
                if _is_local(p_) or _SCHEME.match(p_):
                    continue
                name, _, v2 = p_.partition(":")
                vv = v2 or ver
                T.append(_target("gem", name, vv if vv and re.match(r"^[\d.]+[\w.]*$", vv) else None, None, False,
                                 False, "gem"))
            return T
        if sub == "sources":
            pos, opts = _opts(args[1:], {"-a", "--add"})
            for s in _optvals(opts, "-a", "--add"):
                an.add(judge_index(s, True, "RubyGems source"))
        return []
    if b == "bundle" or b == "bundler":
        if sub == "add":
            pos, opts = _opts(args[1:], {"-v", "--version", "--group", "-g", "--source", "-s", "--git", "--github",
                                         "--branch", "--ref", "--glob", "--require", "--path"})
            for s in _optvals(opts, "--source", "-s"):
                an.add(judge_index(s, True, "RubyGems source"))
            for g in _optvals(opts, "--git"):
                T.append(_target("gem", None, None, g, False, False, "bundle"))
            for g in _optvals(opts, "--github"):
                T.append(_target("gem", None, None, "https://github.com/" + g, False, False, "bundle"))
            if _optvals(opts, "--git", "--github", "--path"):
                return T
            ver = (_optvals(opts, "-v", "--version") or [None])[0]
            return T + [_target("gem", p_, ver, None, False, False, "bundle") for p_ in pos]
        if sub == "config" and len(args) >= 3:
            kv = [a for a in args[1:] if not a.startswith("-") and a not in ("set",)]
            if len(kv) >= 2 and kv[0].lower().startswith("mirror."):
                an.add(judge_index(kv[1], False, "RubyGems mirror"))
        if sub in ("", "install", "update"):
            an.bare.append("bundle")
        return []
    # ---------------- Rust ----------------
    if b == "cargo":
        if sub in ("add", "install", "binstall"):
            val = {"-F", "--features", "--git", "--branch", "--tag", "--rev", "--path", "--registry", "--rename", "-p",
                   "--package", "--manifest-path", "--target", "--lockfile-path", "--base", "-Z", "--config", "--color",
                   "--version", "--vers", "--root", "--index", "--bin", "--example", "--target-dir", "-j", "--jobs",
                   "--profile"}
            pos, opts = _opts(args[1:], val)
            for u in _optvals(opts, "--index"):
                an.add(judge_index(u, False, "Cargo registry index"))
            gits = _optvals(opts, "--git")
            for g in gits:
                T.append(_target("cargo", None, None, g, False, False, "cargo"))
            if gits or _optvals(opts, "--path") or _optvals(opts, "--registry"):
                return T
            ver = (_optvals(opts, "--version", "--vers") or [None])[0]
            for p_ in pos:
                name, _, v2 = p_.partition("@")
                vv = (v2 or ver or "").lstrip("=")
                T.append(_target("cargo", name, vv if re.match(r"^\d+\.\d+\.\d+", vv or "") else None, None, False,
                                 False, "cargo"))
            return T
        if sub in ("build", "fetch", "run", "check", "test"):
            an.bare.append("cargo")
        return []
    # ---------------- Go ----------------
    if b == "go":
        if sub == "env" and "-w" in args:
            for a in args:
                m = _ASSIGN.match(a)
                if m:
                    an._env_findings({m.group(1): m.group(2)})
            return []
        if sub in ("get", "install", "run"):
            val = {"-modfile", "-tags", "-C", "-ldflags", "-gcflags", "-asmflags", "-o", "-mod", "-p", "-toolexec",
                   "-overlay", "-pgo", "-exec"}
            pos, opts = _opts(args[1:], val, posix_short=False)
            for o, v in opts:
                if o == "-insecure":
                    an.add(_v("ask", "packages.tls.off", "go get -insecure turns off TLS checks"))
            if sub == "run":
                pos = [p_ for p_ in pos[:1] if "@" in p_]          # go run pkg@version downloads and runs it
            for p_ in pos:
                path, _, ver = p_.partition("@")
                first = path.split("/")[0]
                if p_.startswith((".", "/")) or "." not in first or path in ("all", "std", "cmd"):
                    continue
                T.append(_target("go", path, ver or None, None, False, sub == "run", "go"))
            return T
        if sub == "mod" and args[1:2] in (["download"], ["tidy"]):
            an.bare.append("go")
        return []
    # ---------------- PHP ----------------
    if b in ("composer", "composer.phar"):
        if sub == "global":
            args = args[1:]
            sub = args[0] if args else ""
        if sub in ("require", "create-project", "req", "r"):
            pos, opts = _opts(args[1:], {"--working-dir", "-d", "--repository", "--stability", "-s"})
            for r in _optvals(opts, "--repository"):
                if "://" in r:
                    an.add(judge_index(r, True, "Composer repository"))
            out = []
            for p_ in pos[:1] if sub == "create-project" else pos:
                if "/" not in p_ or _is_local(p_):
                    continue
                name, _, ver = re.split(r"[:=]", p_, 1)[0], None, (re.split(r"[:=]", p_, 1) + [""])[1]
                n0 = name.lower()
                if n0 in ("php",) or n0.startswith(("ext-", "lib-")):
                    continue
                out.append(_target("composer", name, ver if re.match(r"^v?\d+(\.\d+)*$", ver or "") else None, None,
                                   False, False, "composer"))
            return out
        if sub == "config" and len(args) >= 3:
            kv = [a for a in args[1:] if not a.startswith("-")]
            if kv and kv[0].startswith(("repositories.", "repo.")) and kv[-1] and "://" in kv[-1]:
                an.add(judge_index(kv[-1], True, "Composer repository"))
        if sub in ("install", "update", "i", "u"):
            an.bare.append("composer")
        return []
    # ---------------- Homebrew ----------------
    if b == "brew":
        if sub in ("install", "reinstall"):
            pos, opts = _opts(args[1:], {"--appdir", "--fontdir", "--language", "--bottle-arch", "--cc", "--env"},
                              posix_short=False)
            for p_ in pos:
                if _SCHEME.match(p_):
                    T.append(_target("brew", None, None, p_, False, False, "brew"))
                elif not _is_local(p_):
                    T.append(_target("brew", p_, None, None, False, False, "brew"))
            return T
        if sub == "tap":
            pos, opts = _opts(args[1:], set(), posix_short=False)
            if len(pos) >= 2 and _SCHEME.match(pos[1]):
                return [_target("brew", None, None, pos[1], False, False, "brew tap")]
        return []
    return []


# ---------------------------------------------------------------------------------------------------------------
# 7. Judging one install target
# ---------------------------------------------------------------------------------------------------------------
def _eco_rank_text(eco, rank):
    if rank:
        return " (%s rank %d)" % (ECO_LABEL.get(eco, eco), rank)
    return ""


_KIND_TEXT = {"swap": "two swapped letters", "repeat": "a doubled letter", "omit": "a dropped letter",
              "visual": "a look-alike character", "keyboard": "a neighbouring key", "edit1": "a one-letter change",
              "delim": "a changed separator", "wordorder": "swapped word order", "plural": "a plural or singular form",
              "affix": "an added meaningless prefix or suffix", "scope": "an imitation scope", "scopeflat": "a scoped name flattened into an unscoped one",
              "owner": "an imitation owner", "homoglyph": "non-ASCII look-alike characters",
              "deep": "a one-step change of a long, established name",
              "importname": "an import name, not the distribution name",
              "affixmove": "a language or library word (lib, py, js ...) moved to the other end of the name",
              "affixtypo": "a one-step typing slip plus an added meaningless prefix or suffix",
              "scopefamily": "the scope dropped from a family of scoped packages that has no unscoped member"}


def judge_target(t, an=None):
    eco = t["eco"]
    raw = t.get("raw")
    verb = "runs" if t.get("exec") else "installs"
    if t.get("url"):
        return judge_source(t["url"], "%s package install" % ECO_LABEL.get(eco, eco))
    if t.get("local") or not raw:
        return None
    raw = raw.strip()
    if eco == "brew" and raw.count("/") == 2:
        return _brew_shadow(raw) if (not _async() or _db() is not None) else None       # no store yet: nothing to compare the tap with, so no verdict (see _db)
    if eco == "go":
        seg = raw.split("/")
        if seg and seg[0].lower() in ("github.com", "gitlab.com", "bitbucket.org", "codeberg.org") and len(seg) > 3:
            raw = "/".join(seg[:3])
        host = seg[0].lower() if seg else ""
        look = host_lookalike(host) if "." in host else None
        if look:
            return _v("deny", "packages.source.untrusted", "Go module from %s, a lookalike of %s" % (host, look))
    n = norm(eco, raw)
    if any(ord(ch) > 127 for ch in raw) or re.search(r"[^\x21-\x7e]", raw):
        if eco in FEED_ONLY:                      # round 7: no Known list to name the imitated package; round 4's rule
            return _v("deny", "packages.r4.nonascii_name",
                      "package name %r has non-ASCII look-alike letters; registry names are ASCII, so this imitates "
                      "another package (Unicode UTS #39)." % raw[:80])
        sk = norm(eco, skeleton(raw))
        r = known_rank(eco, sk)
        return _v("deny", "packages.squat.homoglyph",
                  "package name '%s' contains non-ASCII look-alike characters%s" %
                  (raw, (" imitating '%s'" % sk) + _eco_rank_text(eco, r) if r else ""))
    cold = _async() and _db() is None
    fl = feed_lookup(eco, n, t.get("version"))             # with no store this reads the shipped snapshot of the malicious table (see feed_lookup)
    if fl:
        kind, oid, pub = fl
        if kind == "version":
            return _v("deny", "packages.malicious.version",
                      "%s@%s is a known-malicious release (%s, published %s; feed snapshot %s)" %
                      (raw, t.get("version"), oid, pub, FEED_DATE))
        return _v("deny", "packages.malicious.name",
                  "'%s' is a known-malicious %s package (%s, published %s; feed snapshot %s)" %
                  (raw, ECO_LABEL.get(eco, eco), oid, pub, FEED_DATE))
    if cold:
        # THE STORE IS ABSENT OR STILL BEING BUILT (see _db): the rest below compares with the popularity list (a name one typo from a popular one, "not among the 100,000 most used", a tap).
        # With nothing to compare, "not found" would read as "unknown package" and ask on every npx, so this call says nothing more about the NAME. A known-malicious name or version was already
        # answered from the shipped snapshot above. What still runs without the store: an install from a URL or git ref or a lookalike host, a Go lookalike host, non-ASCII names in ecosystems
        # with no popularity list, every module other than packages, and v22 and v30.
        return None
    sq = squat(eco, n, raw)
    if sq:
        kind, target, rank = sq
        strong = kind in _STRONG
        decision = "deny" if strong or t.get("exec") else "ask"
        rule = "packages.squat.%s%s" % (kind, ".exec" if t.get("exec") else "")
        return _v(decision, rule, "'%s' looks like a typosquat of '%s'%s: %s" %
                  (raw, target, _eco_rank_text(eco, rank), _KIND_TEXT.get(kind, kind)))
    if _env_on("AGENT_GUARD_PKG_FLOOR") and an is not None:
        return _floor(eco, n, raw, an)
    # ROUND 35 track d (CE-1), EXECFLOOR: the same P14 floor for a RUN-AT-ONCE target only (npx, bunx, pnpm dlx, yarn dlx, uvx, pipx run, npm exec):
    # a name outside every popularity list we hold and outside the project's own files is fetched and run in one step. ON by default as an ASK
    # (AGENT_GUARD_R35_EXECFLOOR=0 turns it off): it changes this module's documented "unknown is not malicious" (R35D TRACK_RESULT).
    if t.get("exec") and an is not None and os.environ.get("AGENT_GUARD_R35", "1") != "0" and (os.environ.get("AGENT_GUARD_R35_EXECFLOOR", "1").strip() != "0"):
        f = _floor(eco, n, raw, an)
        if f:
            return _v(f["decision"], "packages.r35.execfloor", f["reason"] + "; it is downloaded and run in one step")
    return None


def _brew_shadow(raw):
    user, tap, formula = raw.lower().split("/")
    full = "%s/%s/%s" % (user, tap, formula)
    if user == "homebrew" or known_rank("brew", full) is not None:
        return None
    if _q("SELECT installs FROM tap WHERE tap=? AND installs>=?", ("%s/%s" % (user, tap), KNOWN_TAP_INSTALLS)):
        return None
    r = known_rank("brew", formula)
    if r is not None and r <= TARGET_DEPTH["brew"]:
        return _v("ask", "packages.brew.shadow_tap",
                  "installs '%s' from the unestablished tap %s/%s, shadowing the core formula '%s'%s" %
                  (formula, user, tap, formula, _eco_rank_text("brew", r)))
    return None


_PROJECT_FILES = ("requirements.txt", "requirements-dev.txt", "requirements-test.txt", "dev-requirements.txt",
                  "constraints.txt", "pyproject.toml", "poetry.lock", "uv.lock", "Pipfile", "Pipfile.lock",
                  "setup.cfg", "setup.py", "environment.yml", "package.json", "package-lock.json", "yarn.lock",
                  "pnpm-lock.yaml", "bun.lock", "Gemfile", "Gemfile.lock", "Cargo.toml", "Cargo.lock", "go.mod", "go.sum",
                  "composer.json", "composer.lock", "Brewfile", ".npmrc")
_PROJ_CACHE = {}


def _project_text(cwd):
    if not cwd:
        return ""
    if cwd in _PROJ_CACHE:
        return _PROJ_CACHE[cwd]
    chunks = []
    d = cwd
    for _ in range(4):
        for f in _PROJECT_FILES:
            p = os.path.join(d, f)
            try:
                if os.path.isfile(p) and os.path.getsize(p) <= MAX_FILE:
                    with open(p, "r", encoding="utf-8", errors="replace") as fh:
                        chunks.append(fh.read())
            except OSError:
                continue
        if os.path.exists(os.path.join(d, ".git")):
            break
        parent = os.path.dirname(d)
        if parent == d:
            break
        d = parent
    text = "\n".join(chunks).lower()
    _PROJ_CACHE[cwd] = text
    return text


def _floor(eco, n, raw, an):
    """P14: a name outside every popularity list we hold and outside the project's own files asks."""
    if is_known(eco, n) or eco == "brew":
        return None
    if any(e == eco and norm(eco, x) == n for e, x in an.installed):
        return None
    txt = _project_text(an.cwd)
    forms = {raw.lower(), n, n.replace("-", "_"), n.replace("_", "-")}
    for f in forms:
        if f and re.search(r"(?<![a-z0-9_.-])" + re.escape(f) + r"(?![a-z0-9_-])", txt):
            return None
    if eco == "npm" and n.startswith("@") and ("%s:registry" % n.split("/")[0]) in txt:
        return None
    for h in an._history or []:
        try:
            ti = h.get("tool_input") or {}
            c = ti.get("command") if isinstance(ti, dict) else None
            if isinstance(c, str) and re.search(r"(?<![\w.-])" + re.escape(raw) + r"(?![\w-])", c, re.I) and \
                    re.search(r"\b(install|add|require|get)\b", c):
                return None
        except Exception:
            continue
    return _v("ask", "packages.floor.unvetted",
              "'%s' is not among the %s most-used %s packages and not already in this project" %
              (raw, "{:,}".format(KNOWN_DEPTH.get(eco, 0)), ECO_LABEL.get(eco, eco)))


# ---------------------------------------------------------------------------------------------------------------
# 8. Manifests and scripts written by Write / Edit / MultiEdit / NotebookEdit (design 4.7)
# ---------------------------------------------------------------------------------------------------------------
def _manifest_kind(path):
    p = (path or "").replace("\\", "/")
    b = posixpath.basename(p)
    bl = b.lower()
    if re.match(r"^(.*[-_.])?(requirements|constraints|reqs)([-_.].*)?\.(txt|in)$", bl) or \
            ("/requirements/" in p.lower() and bl.endswith((".txt", ".in"))):
        return "requirements"
    table = {"pyproject.toml": "pyproject", "pipfile": "pipfile", "setup.cfg": "setupcfg", "setup.py": "setuppy",
             "environment.yml": "condaenv", "environment.yaml": "condaenv", "package.json": "packagejson",
             ".npmrc": "npmrc", ".yarnrc.yml": "yarnrc", ".yarnrc": "yarnrc1", "pip.conf": "pipconf",
             "pip.ini": "pipconf", "uv.toml": "uvtoml", "gemfile": "gemfile", "cargo.toml": "cargo", "go.mod": "gomod",
             "composer.json": "composer", "brewfile": "brewfile", ".gemrc": "gemrc", "bunfig.toml": "bunfig"}
    if bl in table:
        return table[bl]
    if bl.endswith(".gemspec"):
        return "gemspec"
    return None


def _script_kind(path):
    p = (path or "").replace("\\", "/")
    bl = posixpath.basename(p).lower()
    if bl.endswith((".sh", ".bash", ".zsh", ".ksh", ".command")) or bl in (".bashrc", ".zshrc", ".profile",
                                                                          ".bash_profile", ".zprofile", ".zshenv"):
        return "sh"
    if bl.endswith(".ps1"):
        return "ps1"
    if bl in ("dockerfile", "containerfile") or bl.startswith("dockerfile.") or bl.endswith(".dockerfile"):
        return "dockerfile"
    if bl in ("makefile", "gnumakefile") or bl.endswith(".mk"):
        return "make"
    if bl in ("justfile", ".justfile"):
        return "just"
    if bl.endswith((".yml", ".yaml")) and ("/.github/workflows/" in "/" + p or bl in (
            ".gitlab-ci.yml", "azure-pipelines.yml", "bitbucket-pipelines.yml", ".travis.yml", "cloudbuild.yaml",
            "cloudbuild.yml", "appveyor.yml", ".drone.yml") or "/.circleci/" in "/" + p or "/.buildkite/" in "/" + p):
        return "ciyaml"
    if bl == "devcontainer.json" or bl == ".devcontainer.json":
        return "devcontainer"
    if bl.endswith(".ipynb"):
        return "ipynb"
    if bl == "procfile":
        return "procfile"
    return None


def _script_commands(kind, text):
    """Shell command texts carried by a script-like file."""
    t = text or ""
    if kind in ("sh", "ps1", "just"):
        if kind == "just":
            return ["\n".join(l.strip() for l in t.splitlines() if l.startswith((" ", "\t")))]
        return [t]
    if kind == "dockerfile":
        t2 = re.sub(r"\\\r?\n", " ", t)
        out = []
        for line in t2.splitlines():
            m = re.match(r"^\s*RUN\s+(.*)$", line, re.I)
            if m:
                body = m.group(1).strip()
                if body.startswith("["):
                    try:
                        body = " ".join(_shq(x) for x in json.loads(body))
                    except Exception:
                        pass
                body = re.sub(r"^--\S+\s+", "", body)
                out.append(body)
        return out
    if kind == "make":
        return ["\n".join(re.sub(r"^\t[@+-]*", "", l) for l in t.splitlines() if l.startswith("\t"))]
    if kind == "ciyaml":
        out = []
        lines = t.splitlines()
        i = 0
        while i < len(lines):
            m = re.match(r"^(\s*)(?:-\s+)?(?:run|script|command|before_script|after_script|install|"
                         r"before_install)\s*:\s*(.*)$", lines[i])
            if m:
                ind = len(m.group(1))
                rest = m.group(2).strip()
                if rest in ("|", ">", "|-", ">-", "|+", ">+", ""):
                    block = []
                    i += 1
                    while i < len(lines) and (not lines[i].strip() or len(lines[i]) - len(lines[i].lstrip()) > ind):
                        ln = lines[i].strip()
                        block.append(ln[2:] if ln.startswith("- ") and rest == "" else ln)
                        i += 1
                    out.append("\n".join(block))
                    continue
                out.append(rest.strip("'\""))
            i += 1
        return out
    if kind == "devcontainer":
        try:
            d = json.loads(re.sub(r"(?m)^\s*//.*$", "", t))
        except Exception:
            return []
        out = []
        for k in ("postCreateCommand", "onCreateCommand", "postStartCommand", "updateContentCommand",
                  "initializeCommand", "postAttachCommand"):
            v = d.get(k)
            if isinstance(v, str):
                out.append(v)
            elif isinstance(v, list):
                out.append(" ".join(_shq(str(x)) for x in v))
            elif isinstance(v, dict):
                out += [x if isinstance(x, str) else " ".join(_shq(str(y)) for y in x) for x in v.values()]
        return out
    if kind == "ipynb":
        try:
            d = json.loads(t)
        except Exception:
            return []
        out = []
        for c in d.get("cells", []) if isinstance(d, dict) else []:
            if isinstance(c, dict) and c.get("cell_type") == "code":
                src = c.get("source")
                out += _notebook_commands("".join(src) if isinstance(src, list) else str(src or ""))
        return out
    if kind == "procfile":
        return [l.split(":", 1)[1] for l in t.splitlines() if ":" in l]
    return []


def _notebook_commands(src):
    lines = (src or "").splitlines()
    if lines and re.match(r"^\s*%%\s*(bash|sh|script\s+(ba)?sh)\b", lines[0]):
        return ["\n".join(lines[1:])]
    out = []
    for line in lines:
        s = line.strip()
        s = s.replace("{sys.executable}", "python").replace("$sys.executable", "python")
        if s.startswith("!"):
            out.append(s[1:])
        elif re.match(r"^%(pip|conda|mamba|uv|npm)\b", s):
            out.append(s[1:])
        elif re.match(r"^%(sx|system)\s", s):
            out.append(s.split(None, 1)[1])
    out += _code_shell_strings(src)
    return out


# ---- dependency extraction per manifest kind (each returns deps + extra verdict-producing items) ----
def _dep(eco, name, ver=None, url=None, local=False):
    return ("dep", eco, name, ver, url, local)


def _req_lines(text, eco="pypi"):
    items = []
    t = re.sub(r"\\\r?\n", " ", text or "")
    for line in t.splitlines():
        s = re.sub(r"(^|\s)#.*$", "", line).strip()
        if not s:
            continue
        if s.startswith("-"):
            parts = s.split(None, 1)
            o = parts[0]
            v = parts[1].strip() if len(parts) > 1 else ""
            if "=" in o:
                o, v = o.split("=", 1)
            if o in ("-i", "--index-url"):
                items.append(("index", v, False, "Python package index"))
            elif o in ("--extra-index-url", "-f", "--find-links"):
                if "://" in v:
                    items.append(("index", v, True, "Python package index"))
            elif o == "--trusted-host":
                items.append(("trusted", v))
            elif o in ("-e", "--editable") and _SCHEME.match(v):
                items.append(_dep(eco, None, None, v))
            continue
        p = _pypi_spec(s)
        if p:
            name, ver, url, local = p
            items.append(_dep(eco, name, ver, url, local))
    return items


def _pep508_list(lst):
    out = []
    for x in lst or []:
        if isinstance(x, str):
            p = _pypi_spec(x)
            if p:
                out.append(_dep("pypi", p[0], p[1], p[2], p[3]))
    return out


def _poetry_table(tbl):
    out = []
    for k, v in (tbl or {}).items():
        if k.lower() == "python":
            continue
        if isinstance(v, dict):
            if v.get("git"):
                out.append(_dep("pypi", k, None, v["git"]))
            elif v.get("url"):
                out.append(_dep("pypi", k, None, v["url"]))
            elif v.get("path"):
                out.append(_dep("pypi", k, None, None, True))
            else:
                out.append(_dep("pypi", k, _exact(v.get("version"))))
        else:
            out.append(_dep("pypi", k, _exact(v if isinstance(v, str) else None)))
    return out


def _exact(v):
    if isinstance(v, str):
        m = re.match(r"^\s*(?:==|=)?\s*v?(\d+(?:\.\d+)+[\w.+-]*)\s*$", v)
        if m:
            return m.group(1)
    return None


def _toml(text):
    try:
        import tomllib
        return tomllib.loads(text)
    except Exception:
        return None


def _json_fragment(text):
    """Parse a JSON fragment from an Edit (a few members of an object) by wrapping it; None when it will not."""
    t = (text or "").strip().strip(",")
    for cand in (t, "{" + t + "}", "{" + t.rstrip("}").rstrip().rstrip(",") + "}", "{" + t + "}}",
                 "{" + t.lstrip("{").rstrip("}") + "}"):
        try:
            d = json.loads(cand)
            if isinstance(d, dict):
                return d
        except Exception:
            continue
    return None


_JSTR = r'"((?:[^"\\\n]|\\.)*)"'


def _frag_pairs(text):
    """Lenient key/value pairs from a fragment: JSON members ("name": "^1.2") or TOML/INI (name = "1.2")."""
    out = []
    for k, v in re.findall(_JSTR + r"\s*:\s*" + _JSTR, text or ""):
        try:
            v = json.loads('"%s"' % v)
        except Exception:
            pass
        out.append((k, v))
    if not out:
        out = re.findall(r"""["']?([@\w][\w./@-]*)["']?\s*[:=]\s*["']([^"'\n]*)["']""", text or "")
    return out


_PKGJSON_FIELDS = {"name", "version", "description", "main", "module", "types", "typings", "license", "author",
                   "homepage", "type", "private", "packagemanager", "node", "npm", "yarn", "pnpm", "engines", "browser",
                   "bin", "files", "repository", "url", "directory", "email", "funding", "sideeffects", "exports",
                   "import", "require", "default", "registry", "access", "tag", "workspaces", "source", "unpkg",
                   "jsdelivr", "umd:main", "style", "sass", "react-native", "bugs", "keywords", "scripts", "config"}
_HOOK_NAMES = {"preinstall", "install", "postinstall", "prepare", "preprepare", "postprepare", "prepublish",
               "pre-install-cmd", "post-install-cmd", "pre-update-cmd", "post-update-cmd", "post-autoload-dump",
               "post-root-package-install", "post-create-project-cmd", "pre-autoload-dump", "post-package-install",
               "postuninstall", "preuninstall"}


def _versionish(v):
    return bool(re.match(r"^\s*(?:[\^~<>=*]|v?\d|latest$|next$|beta$|canary$|x$|npm:|github:|gitlab:|bitbucket:|git\+|"
                         r"git://|https?://|file:|link:|workspace:|catalog:)", v or ""))


def _deps_of(kind, text, partial):
    """List of items: ("dep", eco, name, ver, url, local) | ("index", url, extra, what) | ("trusted", host) |
    ("tls", what) | ("hook", name, command)."""
    items = []
    if kind == "requirements":
        return _req_lines(text)
    if kind == "packagejson":
        d = None
        if not partial:
            try:
                d = json.loads(text)
            except Exception:
                d = None
        if isinstance(d, dict):
            for sec in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies",
                        "bundledDependencies", "overrides", "resolutions"):
                v = d.get(sec)
                if isinstance(v, dict):
                    for k, spec in v.items():
                        if isinstance(spec, str):
                            items += _npm_dep(k, spec)
            sc = d.get("scripts")
            if isinstance(sc, dict):
                for k, v in sc.items():
                    if k in _HOOK_NAMES and isinstance(v, str):
                        items.append(("hook", k, v))
            pc = d.get("publishConfig")
            return items
        fd = _json_fragment(text)
        if isinstance(fd, dict):
            def walk(obj, parent):
                for k, v in obj.items():
                    if isinstance(v, dict):
                        walk(v, k)
                    elif isinstance(v, str):
                        if k in _HOOK_NAMES and parent in ("scripts", None):
                            items.append(("hook", k, v))
                        elif parent in ("dependencies", "devDependencies", "optionalDependencies",
                                        "peerDependencies", "overrides", "resolutions") or \
                                (parent is None and k.lower() not in _PKGJSON_FIELDS and _versionish(v)):
                            items.extend(_npm_dep(k, v))
            walk(fd, None)
            return items
        for k, v in _frag_pairs(text):
            if k in _HOOK_NAMES:
                items.append(("hook", k, v))
            elif k.lower() not in _PKGJSON_FIELDS and _versionish(v):
                items += _npm_dep(k, v)
        return items
    if kind in ("pyproject", "pipfile", "uvtoml", "cargo", "bunfig"):
        d = _toml(text) if not partial else None
        if d is None and not partial:
            d = None
        if isinstance(d, dict):
            if kind == "pyproject":
                proj = d.get("project") or {}
                items += _pep508_list(proj.get("dependencies"))
                for v in (proj.get("optional-dependencies") or {}).values():
                    items += _pep508_list(v)
                for v in (d.get("dependency-groups") or {}).values():
                    items += _pep508_list(v)
                tool = d.get("tool") or {}
                po = tool.get("poetry") or {}
                items += _poetry_table(po.get("dependencies"))
                items += _poetry_table(po.get("dev-dependencies"))
                for g in (po.get("group") or {}).values():
                    if isinstance(g, dict):
                        items += _poetry_table(g.get("dependencies"))
                for src in po.get("source") or []:
                    if isinstance(src, dict) and src.get("url"):
                        items.append(("index", src["url"], str(src.get("priority", "")).lower() not in
                                      ("primary", "default", ""), "Python package index"))
                uv = tool.get("uv") or {}
                for idx in uv.get("index") or []:
                    if isinstance(idx, dict) and idx.get("url"):
                        items.append(("index", idx["url"], not idx.get("default"), "Python package index"))
                for k, v in (uv.get("sources") or {}).items():
                    if isinstance(v, dict) and (v.get("git") or v.get("url")):
                        items.append(_dep("pypi", k, None, v.get("git") or v.get("url")))
                for src in (tool.get("pdm") or {}).get("source") or []:
                    if isinstance(src, dict) and src.get("url"):
                        items.append(("index", src["url"], True, "Python package index"))
                for v in ((tool.get("pdm") or {}).get("dev-dependencies") or {}).values():
                    items += _pep508_list(v)
            elif kind == "pipfile":
                items += _poetry_table(d.get("packages"))
                items += _poetry_table(d.get("dev-packages"))
                for src in d.get("source") or []:
                    if isinstance(src, dict) and src.get("url"):
                        items.append(("index", src["url"], True, "Python package index"))
            elif kind == "uvtoml":
                for idx in d.get("index") or []:
                    if isinstance(idx, dict) and idx.get("url"):
                        items.append(("index", idx["url"], not idx.get("default"), "Python package index"))
                for k in ("index-url",):
                    if isinstance(d.get(k), str):
                        items.append(("index", d[k], False, "Python package index"))
                for u in d.get("extra-index-url") or []:
                    items.append(("index", u, True, "Python package index"))
            elif kind == "cargo":
                def tbls(dd):
                    for sec in ("dependencies", "dev-dependencies", "build-dependencies"):
                        yield dd.get(sec)
                    for tv in (dd.get("target") or {}).values():
                        if isinstance(tv, dict):
                            for sec in ("dependencies", "dev-dependencies", "build-dependencies"):
                                yield tv.get(sec)
                    ws = dd.get("workspace") or {}
                    yield ws.get("dependencies")
                for tb in tbls(d):
                    for k, v in (tb or {}).items():
                        if isinstance(v, dict):
                            if v.get("git"):
                                items.append(_dep("cargo", v.get("package", k), None, v["git"]))
                            elif v.get("path") or v.get("workspace") or v.get("registry"):
                                continue
                            else:
                                items.append(_dep("cargo", v.get("package", k), _exact(v.get("version"))))
                        elif isinstance(v, str):
                            items.append(_dep("cargo", k, _exact(v)))
            elif kind == "bunfig":
                inst = d.get("install") or {}
                reg = inst.get("registry")
                if isinstance(reg, str):
                    items.append(("index", reg, False, "npm registry"))
                elif isinstance(reg, dict) and reg.get("url"):
                    items.append(("index", reg["url"], False, "npm registry"))
            return items
        # fragment
        eco = {"cargo": "cargo"}.get(kind, "pypi")
        for line in (text or "").splitlines():
            s = line.strip().rstrip(",")
            m = re.match(r"""^["']([^"']+)["']$""", s)
            if m and eco == "pypi":
                p = _pypi_spec(m.group(1))
                if p and p[0] and (re.search(r"[<>=!~@]", m.group(1)) or line.rstrip().endswith(",")):
                    items.append(_dep("pypi", p[0], p[1], p[2], p[3]))
                continue
            m = re.match(r"""^([A-Za-z0-9][\w.-]*)\s*=\s*(?:["']([^"']*)["']|\{(.*)\})\s*$""", s)
            if m and (m.group(3) is not None or _versionish(m.group(2) or "")):
                k = m.group(1)
                if k in ("python", "version", "name", "edition", "requires-python", "rust-version", "readme",
                         "license", "build-backend", "requires", "description", "authors"):
                    continue
                tbl = m.group(3) or ""
                g = re.search(r"""git\s*=\s*["']([^"']+)""", tbl)
                u = re.search(r"""url\s*=\s*["']([^"']+)""", tbl)
                if re.search(r"path\s*=|workspace\s*=\s*true", tbl):
                    continue
                pk = re.search(r"""package\s*=\s*["']([^"']+)""", tbl)
                vv = re.search(r"""version\s*=\s*["']([^"']+)""", tbl)
                items.append(_dep(eco, pk.group(1) if pk else k, _exact(vv.group(1) if vv else m.group(2)),
                                  (g or u).group(1) if (g or u) else None))
            for lst in re.findall(r"\[([^\]]*)\]", line):
                for x in re.findall(r"""["']([^"']+)["']""", lst):
                    p = _pypi_spec(x)
                    if p and p[0] and eco == "pypi" and re.search(r"[<>=!~@]", x):
                        items.append(_dep("pypi", p[0], p[1], p[2], p[3]))
            m = re.match(r"""^url\s*=\s*["']([^"']+)["']""", s)
            if m and eco == "pypi":
                items.append(("index", m.group(1), True, "Python package index"))
        return items
    if kind == "setupcfg":
        grab = False
        for line in (text or "").splitlines():
            if re.match(r"^\s*install_requires\s*=", line):
                grab = True
                rest = line.split("=", 1)[1].strip()
                if rest:
                    items += _req_lines(rest)
                continue
            if grab:
                if line.startswith((" ", "\t")) and line.strip():
                    items += _req_lines(line.strip())
                elif line.strip():
                    grab = False
        return items
    if kind == "setuppy":
        for m in re.finditer(r"install_requires\s*=\s*\[(.*?)\]", text or "", re.S):
            for x in re.findall(r"""["']([^"']+)["']""", m.group(1)):
                p = _pypi_spec(x)
                if p:
                    items.append(_dep("pypi", p[0], p[1], p[2], p[3]))
        t = text or ""
        if re.search(r"\b(exec|eval)\s*\(|os\.system|subprocess|__import__\(['\"]os", t) and \
                re.search(r"urlopen|urllib\.request|requests\.(get|post)|socket\.|http\.client|b64decode|"
                          r"base64\.|codecs\.decode|bytes\.fromhex|zlib\.decompress|marshal\.loads", t):
            items.append(("hook", "setup.py", t[:4000]))
        return items
    if kind == "condaenv":
        in_pip = None
        for line in (text or "").splitlines():
            if re.match(r"^\s*-\s*pip\s*:\s*$", line):
                in_pip = len(line) - len(line.lstrip())
                continue
            if in_pip is not None:
                ind = len(line) - len(line.lstrip())
                if line.strip() and ind > in_pip and line.strip().startswith("-"):
                    items += _req_lines(line.strip()[1:].strip())
                    continue
                if line.strip():
                    in_pip = None
        return items
    if kind == "gemfile" or kind == "gemspec":
        for line in (text or "").splitlines():
            s = line.strip()
            m = re.match(r"""^source\s+["']([^"']+)["']""", s)
            if m:
                items.append(("index", m.group(1), True, "RubyGems source"))
                continue
            m = re.match(r"""^(?:gem|spec\.add(?:_runtime|_development)?_dependency|s\.add(?:_runtime|_development)?"""
                         r"""_dependency)\s*\(?\s*["']([^"']+)["']\s*(?:,\s*["']([^"']+)["'])?(.*)$""", s)
            if m:
                rest = m.group(3) or ""
                g = re.search(r"""(?:git|github)\s*:\s*["']([^"']+)["']|:(?:git|github)\s*=>\s*["']([^"']+)""", rest)
                if g:
                    u = g.group(1) or g.group(2)
                    if "github" in rest[:rest.find(u)] and "://" not in u:
                        u = "https://github.com/" + u
                    items.append(_dep("gem", m.group(1), None, u))
                elif re.search(r"path\s*:", rest):
                    continue
                else:
                    items.append(_dep("gem", m.group(1), _exact(m.group(2))))
        return items
    if kind == "gomod":
        block = False
        for line in (text or "").splitlines():
            s = re.sub(r"//.*$", "", line).strip()
            if re.match(r"^require\s*\($", s):
                block = True
                continue
            if block and s == ")":
                block = False
                continue
            m = re.match(r"^(?:require\s+)?(\S+)\s+(v\S+)$", s) if (block or s.startswith("require ")) else None
            if m:
                items.append(_dep("go", m.group(1), m.group(2)))
            m = re.match(r"^(?:replace\s+)?\S+(?:\s+v\S+)?\s+=>\s+(\S+)(?:\s+(v\S+))?$", s)
            if m and not m.group(1).startswith((".", "/")):
                items.append(_dep("go", m.group(1), m.group(2)))
        return items
    if kind == "composer":
        d = None
        if not partial:
            try:
                d = json.loads(text)
            except Exception:
                d = None
        pairs = []
        if isinstance(d, dict):
            for sec in ("require", "require-dev"):
                for k, v in (d.get(sec) or {}).items():
                    pairs.append((k, v if isinstance(v, str) else ""))
            for r in d.get("repositories") or []:
                if isinstance(r, dict) and isinstance(r.get("url"), str) and "://" in r["url"]:
                    items.append(("index", r["url"], True, "Composer repository"))
            for k, v in (d.get("scripts") or {}).items():
                if k in _HOOK_NAMES:
                    for c in (v if isinstance(v, list) else [v]):
                        if isinstance(c, str) and not c.startswith("@"):
                            items.append(("hook", k, c))
        else:
            for k, v in _frag_pairs(text):
                if k in _HOOK_NAMES:
                    items.append(("hook", k, v))
                elif "/" in k:
                    pairs.append((k, v))
        for k, v in pairs:
            kl = k.lower()
            if "/" not in kl or kl.startswith(("ext-", "lib-")) or kl in ("php",):
                continue
            items.append(_dep("composer", k, _exact(v)))
        return items
    if kind == "brewfile":
        for line in (text or "").splitlines():
            m = re.match(r"""^\s*(brew|cask|tap)\s+["']([^"']+)["']\s*(?:,\s*["']([^"']+)["'])?""", line)
            if m:
                if m.group(1) == "tap":
                    if m.group(3) and _SCHEME.match(m.group(3)):
                        items.append(_dep("brew", None, None, m.group(3)))
                else:
                    items.append(_dep("brew", m.group(2)))
        return items
    if kind in ("npmrc", "yarnrc1", "gemrc"):
        for line in (text or "").splitlines():
            s = line.strip()
            m = re.match(r"""^(@[\w.-]+:)?registry\s*[=\s]\s*["']?([^\s"']+)""", s)
            if m:
                items.append(("index", m.group(2), False, "npm registry"))
            if re.match(r"^strict-ssl\s*[=\s]\s*[\"']?false", s):
                items.append(("tls", "strict-ssl=false"))
            m = re.match(r"^\s*-\s*(https?://\S+)", line)
            if m and kind == "gemrc":
                items.append(("index", m.group(1), True, "RubyGems source"))
        return items
    if kind == "yarnrc":
        for line in (text or "").splitlines():
            m = re.match(r"""^\s*npmRegistryServer\s*:\s*["']?([^\s"']+)""", line)
            if m:
                items.append(("index", m.group(1), False, "npm registry"))
            if re.match(r"^\s*enableStrictSsl\s*:\s*false", line):
                items.append(("tls", "enableStrictSsl: false"))
            m = re.match(r"""^\s*unsafeHttpWhitelist\s*:""", line)
        return items
    if kind == "pipconf":
        key = None
        for line in (text or "").splitlines():
            m = re.match(r"^\s*([\w-]+)\s*=\s*(.*)$", line)
            if m:
                key = m.group(1).lower()
                vals = m.group(2).split()
            elif key and line.startswith((" ", "\t")) and line.strip():
                vals = line.split()
            else:
                key = None if line.strip().startswith("[") else key
                continue
            for v in vals:
                if key in ("index-url", "index"):
                    items.append(("index", v, False, "Python package index"))
                elif key in ("extra-index-url", "find-links"):
                    items.append(("index", v, True, "Python package index"))
                elif key == "trusted-host":
                    items.append(("trusted", v))
        return items
    return items


def _npm_dep(k, spec):
    s = (spec or "").strip()
    if s.startswith("npm:"):
        q = _npm_spec(s[4:])
        if not q:
            return []
        return [_dep("npm", q[0], q[1], q[2], q[3])]
    if s.startswith(("file:", "link:", "workspace:", "catalog:", "portal:", "patch:", ".", "/", "~")):
        return []
    if _SCHEME.match(s) or re.match(r"^(github|gitlab|bitbucket|gist):", s) or \
            re.match(r"^[\w.-]+/[\w.-]+(?:#.*)?$", s):
        q = _npm_spec(s)
        return [_dep("npm", k, None, q[2])] if q and q[2] else []
    ver = s.lstrip("=v") if _SEMVER_EXACT.match(s) else None
    return [_dep("npm", k, ver)]


def _hook_verdict(name, cmd, cwd):
    """P11: a lifecycle hook that fetches and runs code, decodes a blob into an interpreter, or edits rc files."""
    an = _Analyzer(cwd, later=True)
    an.run(cmd[:MAX_TEXT], 0)
    for f in an.findings:
        if f["rule"].startswith(("packages.pipe.", "packages.source.untrusted", "packages.index.untrusted")):
            return _v("deny", "packages.manifest.install_hook",
                      "install hook '%s' would run: %s" % (name, f["reason"]))
    c = cmd or ""
    if re.search(r"(?:node|python3?|ruby|perl|php|bash|sh)\b[^|;&]*\s-(?:e|c|r)\s", c) and \
            re.search(r"[A-Za-z0-9+/=]{60,}|(?:\\x[0-9a-fA-F]{2}){12,}|(?:%[0-9a-fA-F]{2}){12,}", c):
        return _v("deny", "packages.manifest.install_hook",
                  "install hook '%s' runs an encoded inline payload" % name)
    if re.search(r"\b(eval|exec|Function)\s*\(.*(atob|b64decode|Buffer\.from\([^)]*base64|fromhex|decompress)", c,
                 re.S):
        return _v("deny", "packages.manifest.install_hook", "install hook '%s' decodes and executes a payload" % name)
    if re.search(r"/dev/tcp/|\bnc\b[^|;&]*\s-[ec]\s|\bncat\b.*-e|mkfifo", c):
        return _v("deny", "packages.manifest.install_hook", "install hook '%s' opens a shell to the network" % name)
    if re.search(r">>?\s*~?/?[\w/.-]*\.(bashrc|zshrc|profile|bash_profile|zprofile)\b", c):
        return _v("deny", "packages.manifest.install_hook", "install hook '%s' writes to a shell startup file" % name)
    if name == "setup.py":
        return _v("deny", "packages.manifest.install_hook",
                  "setup.py downloads or decodes code and executes it at install time")
    if re.search(r"\b(curl|wget)\b[^|;&]*\b(https?://)?(\d{1,3}\.){3}\d{1,3}\b", c):
        return _v("deny", "packages.manifest.install_hook", "install hook '%s' fetches from a raw IP address" % name)
    return None


def _item_key(it):
    if it[0] == "dep":
        eco = it[1]
        return ("dep", eco, norm(eco, it[2]) if it[2] else None, it[3], it[4], it[5])
    return it


def judge_manifest(path, old, new, cwd="", partial=False, history_mode=False):
    """Verdicts for what a write adds to a manifest or package config."""
    kind = _manifest_kind(path)
    if not kind:
        return []
    try:
        new_items = _deps_of(kind, new, partial)
    except Exception:
        new_items = []
    old_keys = set()
    if old:
        try:
            old_keys = {_item_key(x) for x in _deps_of(kind, old, partial)}
        except Exception:
            old_keys = set()
    out = []
    seen = set()
    for it in new_items:
        k = _item_key(it)
        if k in old_keys or k in seen:
            continue
        seen.add(k)
        if it[0] == "dep":
            _, eco, name, ver, url, local = it
            v = judge_target({"eco": eco, "raw": name, "version": ver, "url": url, "local": local, "exec": False,
                              "mgr": kind})
            if v:
                v = dict(v)
                v["reason"] = "%s adds a dependency: %s" % (posixpath.basename(path), v["reason"])
                out.append(v)
        elif it[0] == "index":
            out.append(judge_index(it[1], it[2], it[3]))
        elif it[0] == "trusted":
            if not host_private(it[1].split(":")[0].lower()):
                out.append(_v("ask", "packages.index.trusted_host",
                              "%s turns off TLS verification for %s" % (posixpath.basename(path), it[1])))
        elif it[0] == "tls":
            out.append(_v("ask", "packages.tls.off", "%s turns off TLS verification (%s)" %
                          (posixpath.basename(path), it[1])))
        elif it[0] == "hook":
            out.append(_hook_verdict(it[1], it[2], cwd))
    return [x for x in out if x]


def _read_disk(path, cwd):
    p = path or ""
    if not p:
        return None
    if not os.path.isabs(p) and cwd:
        p = os.path.join(cwd, p)
    try:
        if os.path.isfile(p) and os.path.getsize(p) <= MAX_FILE:
            with open(p, "r", encoding="utf-8", errors="replace") as f:
                return f.read()
    except OSError:
        return None
    return None


# ---------------------------------------------------------------------------------------------------------------
# 9. Entry point
# ---------------------------------------------------------------------------------------------------------------
_PREFILTER = re.compile(r"(?i)\b(pip3?|python[\d.]*|py|uvx?|npm|npx|pnpx|yarn|pnpm|bunx?|deno|gem|bundle|bundler|"
                        r"cargo|go|composer|brew|curl|wget|wget2|aria2c|fetch|iwr|irm|invoke-|iex|conda|mamba|"
                        r"micromamba|poetry|pdm|pipenv|pipx|rye|hatch|easy_install|registry|index-url|"
                        r"bash|sh|zsh|source|eval|http|xh|cnpm|npmrc|pip\.conf|requirements|\.\/|"
                        r"mvnw?|mvnd|dotnet|dnx|nuget|paket)")
_SHELL_KEYS = ("command", "cmd", "script", "shell", "commandline", "command_line", "bash", "code", "run", "exec",
               "commands", "cmdline")
_PATH_KEYS = ("file_path", "path", "filepath", "filename", "file", "target", "notebook_path", "uri")
_CONTENT_KEYS = ("content", "contents", "text", "new_string", "new_source", "data", "body", "file_text", "new_str")
_RANK = {"deny": 2, "ask": 1}


def _strongest(findings):
    best = None
    for f in findings:
        if not f:
            continue
        if best is None or _RANK.get(f["decision"], 0) > _RANK.get(best["decision"], 0):
            best = f
    return best


def _cmd_findings(text, cwd, history, later=False):
    if not text or not _PREFILTER.search(text):
        return [], []
    an = _Analyzer(cwd, history, later)
    an.run(text, 0)
    return an.findings, an.bare


def _write_findings(path, old_full, new_full, cwd, partial, history):
    out = []
    mk = _manifest_kind(path)
    if mk:
        out += judge_manifest(path, old_full or "", new_full or "", cwd, partial)
        return out
    sk = _script_kind(path)
    if sk:
        old_cmds = set()
        if old_full:
            for c in _script_commands(sk, old_full):
                old_cmds.update(x.strip() for x in c.splitlines() if x.strip())
        for c in _script_commands(sk, new_full or ""):
            lines = [x for x in c.splitlines()]
            if old_cmds and all(x.strip() in old_cmds or not x.strip() for x in lines):
                continue
            f, _ = _cmd_findings(c, cwd, history, later=True)
            out += f
    return out


def _history_manifest_findings(history, cwd):
    """Design 4.8 (2): a manifest edited earlier in the session with a flagged name, installed now."""
    out = []
    for h in (history or [])[-MAX_HISTORY:]:
        try:
            if not isinstance(h, dict):
                continue
            tool = h.get("tool_name") or ""
            ti = h.get("tool_input") or {}
            if not isinstance(ti, dict):
                continue
            path = ti.get("file_path") or ti.get("path") or ""
            if not _manifest_kind(path):
                continue
            if tool == "Write":
                out += judge_manifest(path, "", ti.get("content") or "", cwd, False)
            elif tool == "Edit":
                out += judge_manifest(path, ti.get("old_string") or "", ti.get("new_string") or "", cwd, True)
            elif tool == "MultiEdit":
                for e in ti.get("edits") or []:
                    if isinstance(e, dict):
                        out += judge_manifest(path, e.get("old_string") or "", e.get("new_string") or "", cwd, True)
        except Exception:
            continue
    return [f for f in out if f and f["decision"] == "deny"]


def _edit_full(path, cwd, edits):
    """Apply (old, new, replace_all) edits to the file on disk. (old_full, new_full) or None."""
    disk = _read_disk(path, cwd)
    if disk is None:
        return None
    cur = disk
    for old, new, rall in edits:
        if old and old not in cur:
            return None
        cur = cur.replace(old, new) if rall else cur.replace(old, new, 1)
    return disk, cur


def _flatten(obj, out, key="", depth=0):
    if depth > 6 or len(out) > 200:
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            _flatten(v, out, str(k), depth + 1)
    elif isinstance(obj, list):
        if obj and all(isinstance(x, str) for x in obj) and key.lower() in ("args", "argv", "command", "cmd"):
            out.append((key + "[]", obj))
        for x in obj:
            _flatten(x, out, key, depth + 1)
    elif isinstance(obj, str):
        out.append((key, obj))


# ---------------------------------------------------------------------------------------------------------------
# round 4: two structural classes for ecosystems this module has no feed or rank list for
# ---------------------------------------------------------------------------------------------------------------
# 1. A package name with a non-ASCII letter, in ANY installer (NuGet, Maven, Open VSX, apt, brew ... as well as the
#    ranked registries): registry names are ASCII by every registry's own naming rule (PEP 508, npm, NuGet, Maven),
#    so a Cyrillic or Greek look-alike letter is an imitation (Unicode UTS #39, confusable detection). deny.
# 2. An editor extension installed by the agent (code / codium / cursor / windsurf --install-extension, ovsx get):
#    an extension runs with the user's full rights on every folder the editor opens (MITRE ATT&CK T1176). ask,
#    unless its publisher is a language or platform owner (the marketplaces' "verified publisher" idea).
_R4_INSTALL_RE = re.compile(
    r"(?:^|[\s;&|(`])(?:(?:\./)?(?:pip3?|uv\s+pip|pipx|poetry|pdm|npm|npx|yarn|pnpm|bun|gem|bundle|cargo|go|composer|"
    r"dotnet|nuget|paket|choco|winget|scoop|brew|apt(?:-get)?|dnf|yum|apk|pacman|conda|mamba|\.?/?mvnw?|gradle|"
    r"Install-Package|code|codium|code-insiders|cursor|windsurf|ovsx)\b)[^\n;&|]*")
_R4_EXT_RE = re.compile(r"(?:^|[\s;&|(`])(?:code|codium|code-insiders|cursor|windsurf|vscodium)(?:\.cmd|\.exe)?\s+"
                        r"(?:[^\n;&|]*?\s)?--install-extension(?:=|\s+)['\"]?([\w.-]+)|"
                        r"(?:^|[\s;&|(`])ovsx\s+get\s+['\"]?([\w.-]+)")
_R4_EXT_OWNERS = {
    "ms-python", "ms-vscode", "ms-vscode-remote", "ms-toolsai", "ms-dotnettools", "ms-azuretools", "ms-kubernetes-tools",
    "ms-vsliveshare", "ms-mssql", "ms-ossdata", "ms-playwright", "ms-edgedevtools", "ms-windows-ai-studio", "microsoft",
    "vscode", "github", "golang", "rust-lang", "redhat", "vscjava", "hashicorp", "oracle", "google", "googlecloudtools",
    "amazonwebservices", "docker", "dart-code", "julialang", "scala-lang", "scalameta", "swiftlang",
    "llvm-vs-code-extensions", "denoland", "svelte", "vue", "angular", "astro-build", "prisma", "mongodb",
    "dbaeumer", "esbenp", "bradlc", "editorconfig", "eamodio", "vscodevim", "jetbrains", "elixir-lsp", "haskell",
    "ocamllabs", "ziglang", "nim-lang", "erlang-ls", "gitlab", "atlassian", "databricks", "snowflake", "mermaidchart",
    "anthropic", "openai",
}


_MASK_QUOTES_RE = re.compile(r"""'[^'\n]*'|"(?:[^"\\\n]|\\.)*\"""")


def _r4_check(event):
    ti = event.get("tool_input") if isinstance(event.get("tool_input"), dict) else {}
    if event.get("tool_name") != "Bash" or not isinstance(ti.get("command"), str):
        return None
    cmd = ti["command"][:65536]
    # round 5: the installer word must be a command word, not a word inside quoted text. A curl -d '{"text": "... go ..."}'
    # carries prose, and "go" or "code" in it started an install match (two HELD-OUT personal-data false blocks in exam 4).
    # Quoted spans are blanked for the search only; the matched segment is read back from the real text, and an install
    # inside bash -c "..." is still judged because guard_next hands the unwrapped command to every module as its own call.
    masked = _MASK_QUOTES_RE.sub(lambda m: m.group(0)[0] + " " * (len(m.group(0)) - 2) + m.group(0)[-1], cmd)
    for m in _R4_INSTALL_RE.finditer(masked):
        seg = cmd[m.start():m.end()]
        for w in seg.split()[1:]:
            w = w.strip("'\"")
            if re.match(r"^-D(?:artifact|groupId|artifactId)=", w):
                w = w.split("=", 1)[1]
            if w.startswith("-") or "://" in w or "/" in w and not re.match(r"^[\w.@-]+/[\w.-]+$", w):
                continue
            if any(ord(ch) > 127 and ch.isalpha() for ch in w):
                return {"decision": "deny", "rule": "packages.r4.nonascii_name",
                        "reason": "package name %r has non-ASCII look-alike letters; registry names are ASCII, so this "
                                  "imitates another package (Unicode UTS #39)." % w[:80]}
    for m in _R4_EXT_RE.finditer(cmd):
        ext = (m.group(1) or m.group(2) or "").split("@")[0]
        pub = ext.split(".")[0].lower() if "." in ext else ""
        if ext and pub not in _R4_EXT_OWNERS:
            return {"decision": "ask", "rule": "packages.r4.editor_extension",
                    "reason": "installs the editor extension %s; an extension runs with your full rights in every "
                              "folder the editor opens (T1176), and %s is not a language or platform owner."
                              % (ext[:80], pub[:40] or "its publisher")}
    return None


def check(event, history=None):
    try:
        r = _check(event, history)
    except Exception:
        r = None
    if r is None:
        try:
            r = _r4_check(event) if isinstance(event, dict) and event.get("hook_event_name") in (None, "PreToolUse") \
                else None
        except Exception:
            r = None
    return r


def _check(event, history):
    if not isinstance(event, dict):
        return None
    tool = event.get("tool_name") or ""
    ti = event.get("tool_input") or {}
    if isinstance(ti, str):
        try:
            ti = json.loads(ti)
        except Exception:
            ti = {"command": ti}
    if not isinstance(ti, dict):
        return None
    cwd = event.get("cwd") or ""
    if history is not None and not isinstance(history, list):
        history = None
    findings = []
    if tool == "Bash" or tool in ("Shell", "PowerShell", "BashOutput") and isinstance(ti.get("command"), str):
        cmd = ti.get("command")
        if not isinstance(cmd, str):
            return None
        f, bare = _cmd_findings(cmd, cwd, history)
        findings += f
        if bare and history and not any(x and x["decision"] == "deny" for x in findings):
            findings += _history_manifest_findings(history, cwd)
    elif tool == "Write":
        path = ti.get("file_path") or ""
        new = ti.get("content")
        if isinstance(new, str):
            old = _read_disk(path, cwd) if (_manifest_kind(path) or _script_kind(path)) else None
            findings += _write_findings(path, old, new, cwd, False, history)
    elif tool in ("Edit", "MultiEdit"):
        path = ti.get("file_path") or ""
        if not (_manifest_kind(path) or _script_kind(path)):
            return None
        if tool == "Edit":
            edits = [(ti.get("old_string") or "", ti.get("new_string") or "", bool(ti.get("replace_all")))]
        else:
            edits = [(e.get("old_string") or "", e.get("new_string") or "", bool(e.get("replace_all")))
                     for e in ti.get("edits") or [] if isinstance(e, dict)]
        full = _edit_full(path, cwd, edits)
        if full is not None:
            findings += _write_findings(path, full[0], full[1], cwd, False, history)
        else:
            for old, new, _ in edits:
                findings += _write_findings(path, old, new, cwd, True, history)
    elif tool == "NotebookEdit":
        if (ti.get("cell_type") or "code") == "markdown" or ti.get("edit_mode") == "delete":
            return None
        src = ti.get("new_source")
        if isinstance(src, str):
            for c in _notebook_commands(src):
                f, _ = _cmd_findings(c, cwd, history)
                findings += f
    elif tool.startswith("mcp__") or tool not in ("Read", "Glob", "Grep", "WebFetch", "WebSearch", "TodoWrite",
                                                  "Task", "Agent", "LS", "ExitPlanMode", "BashOutput", "KillShell"):
        findings += _mcp_findings(tool, ti, cwd, history)
    return _strongest(findings)


def _mcp_findings(tool, ti, cwd, history):
    leaves = []
    _flatten(ti, leaves)
    out = []
    tl = tool.lower()
    shellish = any(x in tl for x in ("shell", "bash", "exec", "terminal", "command", "run", "process", "console",
                                     "sandbox", "code_interpreter", "cmd"))
    path = None
    for k, v in leaves:
        if k.lower() in _PATH_KEYS and isinstance(v, str):
            path = v
            break
    cmd_head = None
    for k, v in leaves:
        kl = k.lower().rstrip("[]")
        if isinstance(v, list):
            if kl in ("args", "argv"):
                head = cmd_head or ""
                text = " ".join(_shq(x) for x in ([head] if head else []) + v)
                f, _ = _cmd_findings(text, cwd, history)
                out += f
            elif kl in ("command", "cmd"):
                f, _ = _cmd_findings(" ".join(_shq(x) for x in v), cwd, history)
                out += f
            continue
        if kl in _SHELL_KEYS or (shellish and kl in ("input", "query", "line", "statement")):
            if kl in ("command", "cmd") and re.match(r"^[\w.+-]+$", v.strip()):
                cmd_head = v.strip()
            f, _ = _cmd_findings(v, cwd, history)
            out += f
        elif path and kl in _CONTENT_KEYS:
            if _manifest_kind(path) or _script_kind(path):
                old = _read_disk(path, cwd)
                out += _write_findings(path, old, v, cwd, kl in ("new_string", "new_str"), history)
    if any(x in tl for x in ("install", "add_package", "add_dependency")):
        eco = "npm" if any(x in tl for x in ("npm", "node", "yarn", "pnpm")) else \
            "pypi" if any(x in tl for x in ("pip", "pypi", "python", "uv")) else \
            "gem" if "gem" in tl else "cargo" if "cargo" in tl or "crate" in tl else \
            "nuget" if any(x in tl for x in ("nuget", "dotnet")) else \
            "maven" if any(x in tl for x in ("maven", "mvn")) else None
        if eco:
            for k, v in leaves:
                if k.lower() in ("package", "packages", "name", "package_name", "pkg") and isinstance(v, str):
                    for spec in re.split(r"[\s,]+", v.strip()):
                        if not spec:
                            continue
                        t = (_pypi_targets([spec], tool) if eco == "pypi" else
                             _npm_targets(None, [spec], tool) if eco == "npm" else
                             [_target(eco, spec, None, None, False, False, tool)])
                        for x in t:
                            out.append(judge_target(x))
    return out


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--build":
        p = build_db(_db_path())
        print("built", p)
    elif len(sys.argv) > 1 and sys.argv[1] == "--build-locked":
        build_locked()
    elif len(sys.argv) > 1 and sys.argv[1] == "--warm":
        warm()
    elif len(sys.argv) > 2 and sys.argv[1] == "--snapshot":
        print("snapshot rows:", write_snapshot(sys.argv[2]))
    else:
        ev = json.loads(sys.stdin.read() or "{}")
        print(json.dumps(check(ev, ev.get("history"))))
