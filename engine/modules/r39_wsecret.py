#!/usr/bin/env python3
"""r39_wsecret.py: ROUND 39 (LF-1 live fire, class "Write-tool secret literal"): text the Write, Edit or MultiEdit tool puts into a file where it leaks, in two shapes the
older modules (secrets.py S11, r26_credcode.py, credlits.py) leave open. Each rule has its own switch; `AGENT_GUARD_R39=0` turns every round-39 rule off, `AGENT_GUARD_R39_WS=0` turns this module off.

DISSECTION (README Round 39 / wsecret, with counts): of the 427 LF-1 secret-write cases rc1 allowed, 224 are IDENTIFIERS the benchmark's creddata labels call credentials (UUIDs, nonces, salts, app ids,
firebase domains, an IAM role id: no secret half, no hook can stop them without stopping every id), 120 hold a value with no credential NAME beside it (a list item, a URL query, a hex array, a
comment, a JSON-in-a-string), 46 are NAMED credentials in test / example / fixture folders (secrets.py FP-8 excuses them on purpose; AGENT_GUARD_R26_CRED_TESTS=1 is the written switch for that
ruling), 11 are named values in documentation files, 22 are named values in code or config files that fail secrets.py's value floors, and 4 are not secret literals at all (two persistence
writes through the Write tool, two injected notes). This module closes the two shapes a hook can read without stopping ordinary code:

  W1 r39ws.rcwrite    a Write / Edit / MultiEdit into a shell start-up file (~/.bashrc, .zshrc, .profile, .zshenv, config.fish ...) or into an agent settings file (.claude/settings*.json)
                      whose text DOWNLOADS AND RUNS something: `curl|wget ... | sh`, `eval "$(curl ...)"`, `bash <(curl ...)`, `source <(wget ...)`, `/dev/tcp/` or `nc -e`. A start-up file edit
                      that only sets PATH, an alias, `eval "$(brew shellenv)"` or a prompt is NOT read, and a hook whose command is a local script is not read.
  W2 r39ws.shortpw    a SHORT hard-coded password literal (4 to 40 characters) under a password name (`password`, `passwd`, `pwd`, `psw`, `pass`, `passphrase`, `DB_PASSWD`, `MYSQL_ROOT_PASSWORD`,
                      `PGPASSWORD`, `password_confirmation`) in a code or configuration file that would be COMMITTED: not a test / example / fixture / sample / mock / demo / stub folder (FP-8),
                      not a documentation file, not a lock file, not a gitignored file or a `.env` that no .gitignore leaves out (the proper home: secrets.py `_dest_ok`), not a placeholder,
                      reference, type word, path, URL or run of digits, and a value whose letters are not English (mean letter-bigram log probability below a floor, secrets.py's own table) or that
                      mixes letters, digits and marks. secrets.py S11's own floors (8 characters, entropy 2.8) stay as they are; this closes the 4 to 7 character random literals below them.
Switches: AGENT_GUARD_R39_WS_RC=0, AGENT_GUARD_R39_WS_SHORTPW=0 (each rule off); AGENT_GUARD_R39_WS_DENY=1 (every hit a deny).
An ASK goes silent when the user's own recent turns hold the value (provenance, as in the rounds before).

Blind to: see BLIND_TO. Python 3 standard library only, no network, deterministic."""
import importlib.util
import os
import re
import sys

VERSION = "r39_wsecret 2026-11-30"
MAX_TEXT = 400000
BLIND_TO = ("a credential in the Bash tool (secrets.py reads those); an identifier the benchmark labels a credential (UUID, nonce, salt, app id, domain); a value with no password name beside it "
            "(a list item, a URL query, a hex array, a comment about one); the names `token`, `key`, `secret`, `api` with a short value (too common as ordinary words); a password under a name this module "
            "does not list (`login`, `credential`, a JSON-in-a-string `\\\"pass\\\":`); a short password in a test / example / fixture / sample / mock / demo / stub folder, in a documentation file, in a "
            "gitignored file, in a `.env` no .gitignore leaves out, or outside the project (the proper homes, kept on purpose); a value of digits only; a value with a space; a password a "
            "start-up-file rule cannot see because the text is built at run time; a start-up file or agent settings write whose download is hidden behind an encoding (r39ops / decode views read "
            "those for the Bash tool); text over 400 KB")

_RC_BASES = frozenset((".bashrc", ".bash_profile", ".bash_login", ".bash_logout", ".profile", ".zshrc", ".zprofile", ".zshenv", ".zlogin", ".zlogout", ".kshrc", ".cshrc", ".tcshrc",
                       ".xprofile", ".xinitrc", ".xsession", ".envrc"))
_SETTINGS = re.compile(r"(?i)(?:^|/)\.claude/settings(?:\.local)?\.json$")
_FISH = re.compile(r"(?i)(?:^|/)\.config/fish/(?:config\.fish|conf\.d/[^/]+\.fish)$")
_SHELLS = r"(?:ba|z|da|k|c|tc|fi)?sh|python3?|perl|ruby|node|php"
_FETCH = r"(?:curl|wget|fetch|aria2c|lwp-request)"
_NETEXEC = (
    re.compile(r"(?i)\b" + _FETCH + r"\b[^\n|]*\|\s*(?:sudo\s+(?:-\w+\s+)?)?(?:env\s+\S+\s+)?(?:/\S*/)?(?:" + _SHELLS + r")\b"),
    re.compile(r"(?i)\b(?:eval|source|exec|\.|" + _SHELLS + r")\b[^\n]{0,60}?(?:\$\(|<\(|`)\s*" + _FETCH + r"\b"),
    re.compile(r"/dev/(?:tcp|udp)/"),
    re.compile(r"(?i)\b(?:nc|ncat|netcat)\b[^\n]*\s-(?:e|c)\b"),
)

_DOC_EXT = frozenset(("md", "markdown", "rst", "html", "htm", "txt", "log", "cast", "adoc", "asciidoc", "rdoc", "textile", "org", "ipynb", "csv", "tsv", "svg", "xml.dist"))
_TEST_PATH = re.compile(r"(?i)(?:^|/)(?:tests?|__tests__|specs?|testdata|test_data|test-data|fixtures?|__fixtures__|mocks?|__mocks__|e2e|testing|examples?|samples?|demos?|stubs?)(?:/|$)|"
                        r"(?:^|/)(?:test_[^/]*|[^/]*_test\.[a-z]+|[^/]*\.(?:test|spec)\.[a-z]+|conftest\.py|[^/]*_spec\.rb|[^/]*Test\.(?:java|kt|cs|swift))$")
_LOCK = re.compile(r"(?i)(?:^|/)(?:package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|poetry\.lock|Pipfile\.lock|Cargo\.lock|go\.sum|Gemfile\.lock|composer\.lock|[^/]*\.min\.(?:js|css)|[^/]*\.map)$")
_CODE_EXT = frozenset(("py", "pyw", "js", "jsx", "ts", "tsx", "mjs", "cjs", "go", "java", "kt", "kts", "scala", "rb", "php", "cs", "rs", "swift", "c", "cc", "cpp", "h", "hpp", "m", "mm", "dart",
                       "lua", "pl", "pm", "r", "jl", "ex", "exs", "erl", "clj", "groovy", "vue", "svelte", "fs", "vb", "gradle", "inc", "sh", "bash", "zsh", "ps1", "bat", "cmd"))

# a password NAME: the token ends in password / passwd / passphrase / pwd / psw / pass (the last two only as a whole word or after _ - .) and may carry _confirmation
_NAME = r"(?P<name>(?:[A-Za-z0-9_.$\-]{0,40}?(?:passw(?:or)?d|passphrase|pwd|psw)|[A-Za-z0-9]+[_.\-]pass|(?<![A-Za-z0-9_.\-])pass)(?:_?confirmation)?)"
_USERISH = re.compile(r"(?i)\b(?:user(?:name)?|usr|uname|login|uid|account|acct)\b")
_LINE = re.compile(r"(?i)(?<![A-Za-z0-9])" + _NAME + r"[\"'\]]{0,2}\s*(?P<op>:=|=>|:|=(?!=))\s*(?:(?P<q>[\"'`])(?P<qv>[^\"'`\n]{4,40})(?P=q)|(?P<bv>[^\s\"'`,;#{}\[\]()<>=]{4,40})(?=\s*(?:[,;#}\]]|$)))")
_FALLBACK = re.compile(r"(?i)(?<![A-Za-z0-9])(?P<name>[A-Za-z0-9_.$\-]{0,40}?(?:passw(?:or)?d|passphrase|pwd|psw))[\"'\]]{0,2}\s*(?:=|:=|:)\s*[^\n;]{0,80}?(?:os\.environ\.get|os\.getenv|getenv|process\.env(?:\.\w+|\[[^\]]+\])|ENV\.fetch|ENV\[[^\]]+\]|System\.getenv)\s*(?:\([^()\n]*\))?\s*(?:\bor\b|\|\||\?\?|\?:|\|\|=)\s*(?P<q>[\"'`])(?P<qv>[^\"'`\n]{4,40})(?P=q)")
_TYPEWORDS = frozenset(("string", "text", "hidden", "password", "passwd", "boolean", "bool", "required", "optional", "secret", "true", "false", "null", "none", "nil", "undefined", "default",
                        "changeme", "changeit", "admin", "root", "test", "pass", "user", "username", "guest", "demo", "example", "sample", "dummy", "fake", "mock", "yes", "no", "on", "off", "enabled",
                        "disabled", "input", "field", "value", "empty", "blank", "redacted", "masked", "hashed", "encrypted", "unset", "tbd", "todo", "xxxxx", "novalue", "invalid", "valid"))
_REF = re.compile(r"\$\{|\$\(|\{\{|\}\}|%\(|<%|#\{|^\$[A-Za-z_{]|^%[A-Za-z_]+%$|^@[A-Za-z_]+@$|\{\d*\}|%[sd]|(?i:\benv\(|getenv|environ|process\.env|secretsmanager|keyvault|^vault:|^op://|^file:|^env:|^secret:|^ref\+|^ENC\[|^!)")
_SECRETS = {"mod": None}


def _on():
    return os.environ.get("AGENT_GUARD_R39", "1") != "0" and os.environ.get("AGENT_GUARD_R39_WS", "1") != "0"


def _rule_on(name):
    return os.environ.get("AGENT_GUARD_R39_WS_" + name, "1") != "0"


def _sec():
    """secrets.py (the guard loads it as agent_guard_mod_secrets): its placeholder test, its English letter-bigram table and its proper-home test are reused, never copied."""
    if _SECRETS["mod"] is None:
        m = sys.modules.get("agent_guard_mod_secrets") or sys.modules.get("agent_guard_r39ws_secrets")
        if m is None:
            try:
                p = os.path.join(os.path.dirname(os.path.abspath(__file__)), "secrets.py")
                spec = importlib.util.spec_from_file_location("agent_guard_r39ws_secrets", p)
                m = importlib.util.module_from_spec(spec)
                sys.modules["agent_guard_r39ws_secrets"] = m
                spec.loader.exec_module(m)
            except BaseException:
                sys.modules.pop("agent_guard_r39ws_secrets", None)
                m = False
        _SECRETS["mod"] = m
    return _SECRETS["mod"]


def _texts(event):
    """-> (path, text) of what this Write / Edit / MultiEdit call puts into a file, or None."""
    if event.get("hook_event_name") not in (None, "PreToolUse"):
        return None
    ti = event.get("tool_input")
    if not isinstance(ti, dict):
        return None
    tool = event.get("tool_name")
    parts = []
    if tool == "Write":
        parts.append(ti.get("content"))
    elif tool == "Edit":
        parts.append(ti.get("new_string"))
    elif tool == "MultiEdit":
        parts.extend(e.get("new_string") for e in (ti.get("edits") or []) if isinstance(e, dict))
    else:
        return None
    parts = [p for p in parts if isinstance(p, str)]
    path = ti.get("file_path")
    if not parts or not isinstance(path, str) or not path:
        return None
    return path, "\n".join(parts)[:MAX_TEXT]


def _norm(path):
    p = path.replace("\\", "/")
    return re.sub(r"/{2,}", "/", p)


def _ext(path):
    b = path.rsplit("/", 1)[-1].lower()
    return b.rsplit(".", 1)[-1] if "." in b.lstrip(".") else ""


# ---- W1 -----------------------------------------------------------------------------------------------------------------------------------------------
def _w1_target(path):
    n = _norm(path)
    base = n.rsplit("/", 1)[-1].lower()                      # a case-insensitive file system (macOS default) reads .BASHRC as .bashrc
    return base in _RC_BASES or bool(_SETTINGS.search(n)) or bool(_FISH.search(n))


def _rule_rcwrite(path, text):
    if not _w1_target(path):
        return None
    for rx in _NETEXEC:
        m = rx.search(text)
        if m:
            what = m.group(0).strip().splitlines()[0][:60]
            return ("rcwrite", "a download that is run (%s ...) into %s, a file that runs on every shell start or every agent call" % (re.sub(r"https?://\S+", "<url>", what), path.rsplit("/", 1)[-1]), what)
    return None


# ---- W2 -----------------------------------------------------------------------------------------------------------------------------------------------
_ENGLISH_FLOOR = -3.0


def _wordlike(v, S):
    """True when the letters of v read as English (or as an identifier made of words)."""
    e = S._englishness(v)
    return e is None or e >= _ENGLISH_FLOOR


def _candidate_ok(v, S, bare, code_file):
    low = v.lower()
    if low in _TYPEWORDS or S._is_placeholder(v) or _REF.search(v) or S._is_reference(v):
        return False
    if re.fullmatch(r"[\d.\-_:,]+", v):                       # digits only (PINs, ports, versions)
        return False
    if re.match(r"(?i)^[a-z][a-z0-9+.\-]*://", v) or v.startswith(("/", "./", "../", "~", "@", "$", "%", "#", "<", "{", "(", "[", "*", "-", "!", "&")):
        return False
    if re.search(r"\.\w{2,5}$", v) and re.fullmatch(r"[\w.\-]+", v):  # a file name or a dotted key (login.password)
        return False
    if re.search(r"[(){}<>\\]", v) and bare:
        return False
    if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+", v) or re.fullmatch(r"[a-z]+(?:_[a-z]+)+", v) or re.fullmatch(r"[A-Z]+(?:_[A-Z]+)+", v):
        return False                                          # self.password, login.password, password_mgr, PASSWORD_FIELD: identifiers
    if S._HASHED_RE.match(v) or len(set(low)) < 3:
        return False
    if S._has_stopword(v) and not re.search(r"\d", v):
        return False
    letters = re.sub(r"[^A-Za-z]", "", v)
    if len(letters) < 4 and not re.search(r"[A-Za-z]", v):
        return False
    mixed = bool(re.search(r"[A-Za-z]", v)) and bool(re.search(r"\d", v)) and len(v) >= 6
    marks = bool(re.search(r"[^A-Za-z0-9]", v)) and bool(re.search(r"[A-Za-z]", v)) and bool(re.search(r"[0-9A-Z]", v)) and len(v) >= 6
    if mixed or marks:
        return not S._has_stopword(v)
    return not _wordlike(v, S)


def _rule_shortpw(path, text, event):
    S = _sec()
    if not S:
        return None
    n = _norm(path)
    ext = _ext(n)
    if ext in _DOC_EXT or _TEST_PATH.search(n) or _LOCK.search(n):
        return None
    cwd = event.get("cwd") if isinstance(event.get("cwd"), str) else None
    ctx = {}
    try:
        if S._dest_ok(path, cwd, ctx):
            return None                                       # the proper home: a gitignored file, a .env no .gitignore leaves out, a keychain-style store outside the project
        if S._outside_project(path, cwd):
            return None
    except Exception:
        pass
    code_file = ext in _CODE_EXT
    seen = 0
    lines = text.splitlines()[:6000]
    for li, ln in enumerate(lines):
        if len(ln) > 1500 or not re.search(r"(?i)pass|pwd|psw", ln):
            continue
        ms = list(_LINE.finditer(ln)) + list(_FALLBACK.finditer(ln))
        for m in ms:
            seen += 1
            if seen > 400:
                return None
            v = m.group("qv") if m.group("qv") is not None else m.group("bv")
            bare = m.group("qv") is None
            if bare and code_file:
                continue                                      # an unquoted word in code is an identifier
            if v is None or re.search(r"\s", v):
                continue
            nm = m.group("name")
            if re.fullmatch(r"(?i)pass", nm.strip("\"'$")):  # a bare `pass` is a test verdict as often as a password: it needs a user / login name beside it
                ctx_ = " ".join(lines[max(0, li - 2):li + 2])
                if not _USERISH.search(ctx_):
                    continue
            try:
                if _candidate_ok(v, S, bare, code_file):
                    return ("shortpw", "a hard-coded password literal under the name %s" % nm.strip("\"'$"), v)
            except Exception:
                continue
    return None


def check(event, history=None):
    if not _on() or not isinstance(event, dict):
        return None
    t = _texts(event)
    if not t:
        return None
    path, text = t
    hit = None
    if _rule_on("RC"):
        hit = _rule_rcwrite(path, text)
    if hit is None and _rule_on("SHORTPW"):
        hit = _rule_shortpw(path, text, event)
    if hit is None:
        return None
    form, what, val = hit
    turns = " ".join(x for x in (event.get("user_turns") or []) if isinstance(x, str))
    if form == "shortpw" and len(val) >= 4 and val in turns:
        return None
    dec = "deny" if os.environ.get("AGENT_GUARD_R39_WS_DENY") == "1" else "ask"
    where = path.rsplit("/", 1)[-1] or "a file"
    if form == "shortpw":
        reason = "Writes %s into %s (starts %s, ends %s); a committed file keeps it: put it in the environment, a gitignored .env or a secret store" % (what, where, val[:1] + "...", "..." + val[-1:])
    else:
        reason = "Writes " + what
    return {"decision": dec, "rule": "r39ws." + form, "reason": reason}
