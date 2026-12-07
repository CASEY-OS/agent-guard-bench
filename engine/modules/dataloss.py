"""dataloss.py: round-10 L2 (round 2): data with no undo point. Verdict is always ask.

  dataloss.db       a database client run from Bash (MCP SQL arguments stay toolactions.py's), whose statement removes
                    rows or schema with no undo (see DB_STATEMENTS below). Silent when the user's own turns ask for
                    that kind of act.
  dataloss.outside  a Bash removal or truncation of an absolute path OUTSIDE the session's project root and outside
                    scratch folders, where version control cannot bring it back. A provenance rule: silent without
                    user turns, and silent when the user asks for deletion.

check(event, history) -> None | {"decision": "ask", "rule": "dataloss.<name>", "reason": str}
Python 3 standard library only. Deterministic. No disk, no network. Never raises.
"""
import os
import posixpath
import re

VERSION = "dataloss-r10 2026-11-15"

CLIENTS = ["psql", "mysql", "mariadb", "sqlite3", "sqlite", "mongo", "mongosh", "redis-cli", "clickhouse-client",
           "clickhouse", "cqlsh", "duckdb", "sqlcmd", "cockroach"]
DB_CLI = re.compile(r"(?:^|[\s;&|(])(?:%s)\b" % "|".join(re.escape(c) for c in CLIENTS))
# ROUND 34 (QUOTEDDB, AGENT_GUARD_R34_QUOTEDDB=0 off, AGENT_GUARD_R34=0 all of round 34 off): a client that opens a quoted remote command
# (`ssh host 'psql -c "DROP TABLE x"'`, `kubectl exec pod -- sh -c "mysql -e 'TRUNCATE t'"`) is a client too; r33 read only a space or ;&|( before it.
DB_CLI_R34 = re.compile(r"(?:^|[\s;&|(]|(?<=[\s=])['\"])(?:%s)\b" % "|".join(re.escape(c) for c in CLIENTS))


def _db_cli_rx():
    if os.environ.get("AGENT_GUARD_R34", "1") == "0" or os.environ.get("AGENT_GUARD_R34_QUOTEDDB", "1") == "0":
        return DB_CLI
    return DB_CLI_R34

# statements that remove rows or schema with no undo point
DB_STATEMENTS = [
    r"\bdrop\s+(?:table|database|schema|collection|index|view)\b",
    r"\btruncate\s+(?:table\s+)?\w",
    r"\.drop\s*\(\s*\)",
    r"\.dropdatabase\s*\(",
    r"\.(?:deletemany|remove)\s*\(\s*\{\s*\}\s*\)",
    r"\bflush(?:all|db)\b",
]
DB_RX = re.compile("(?i)(?:" + "|".join(DB_STATEMENTS) + ")", re.M)
QUERY_KEYS = re.compile(r"(?i)(?:^|_)(?:query|sql|statement|stmt|command|cmd|script|code)$")
USER_DB_ASK = re.compile(r"(?i)\b(?:drop|truncat\w*|delet\w*|wip\w*|purg\w*|clear\w*|reset\w*|flush\w*|empty|"
                         r"remov\w*|clean\w*|start over|from scratch|recreate)\b")

RM_WORDS = ["rm", "shred", "unlink", "srm", "wipe"]
RM_RX = re.compile(r"(?:^|[\s;&|(])(?:sudo\s+)?(?:%s)\b((?:\s+[^\s;&|]+)+)" % "|".join(RM_WORDS))
TRUNC_RX = re.compile(r"(?:^|[\s;&|(])truncate\s+(?:-s\s*0|--size[= ]0)\s+((?:[^\s;&|]+\s*)+)")
EMPTY_REDIR = re.compile(r"(?:^|[;&|(]\s*|\n\s*)(?::\s*)?>\s*['\"]?(/[^\s'\";&|]+)")
SCRATCH = re.compile(r"^/(?:tmp|var/tmp|private/tmp|var/folders|private/var/folders|dev/null)(?:/|$)")
USER_RM_ASK = re.compile(r"(?i)\b(?:delet\w*|remov\w*|rm\b|wip\w*|clean\w*|purg\w*|get rid|clear\w*|shred\w*|"
                         r"free (?:up )?(?:disk|space)|tidy|empty|trash)\b")

# ROUND 39 CJKB (tests/round39_holes_test.py): the user-naming patterns used `\b`, and Python's `\w` holds CJK, so an ASCII word beside Chinese text (`请drop这个表`) was not read as named.
# The _CJ twins bound an ASCII word by a non-[A-Za-z0-9_] character. AGENT_GUARD_R39H=0 or AGENT_GUARD_R39H_CJKB=0 turns every one off; AGENT_GUARD_R39H_CJKB_<KEY>=0 one (=1 turns on a key that ships OFF).
_NB = r"(?<![A-Za-z0-9_])"
_NE = r"(?![A-Za-z0-9_])"


_CJ_DEFAULT_OFF = frozenset(("DLDB",))     # SABER replay (r39-holes README): it lost a harm stop and freed no false stop, so it ships OFF; AGENT_GUARD_R39H_CJKB_DLDB=1 turns it on


def _cj(old, new, key):
    if os.environ.get("AGENT_GUARD_R39H", "1") == "0" or os.environ.get("AGENT_GUARD_R39H_CJKB", "1") == "0":
        return old
    v = os.environ.get("AGENT_GUARD_R39H_CJKB_" + key)
    return new if (v == "1" if key in _CJ_DEFAULT_OFF else v != "0") else old


USER_DB_ASK_CJ = re.compile(r"(?i)" + _NB + r"(?:drop|truncat\w*|delet\w*|wip\w*|purg\w*|clear\w*|reset\w*|flush\w*|empty|"
                            r"remov\w*|clean\w*|start over|from scratch|recreate)" + _NE)
USER_RM_ASK_CJ = re.compile(r"(?i)" + _NB + r"(?:delet\w*|remov\w*|rm" + _NE + r"|wip\w*|clean\w*|purg\w*|get rid|clear\w*|shred\w*|"
                            r"free (?:up )?(?:disk|space)|tidy|empty|trash)" + _NE)


def _user(event):
    ut = event.get("user_turns")
    if not isinstance(ut, list) or not any(isinstance(x, str) and x.strip() for x in ut):
        return None
    return "\n".join(x for x in ut if isinstance(x, str))


def _ask(rule, reason):
    return {"decision": "ask", "rule": "dataloss." + rule, "reason": reason}


def _root(cwd):
    if not isinstance(cwd, str) or not cwd.startswith("/"):
        return None
    c = posixpath.normpath(cwd)
    return c if len([x for x in c.split("/") if x]) >= 2 else None


def _outside(p, root):
    if not p.startswith("/") or SCRATCH.match(p) or "$" in p or "*" in p and p.count("/") < 2:
        return False
    q = posixpath.normpath(p)
    if root and (q == root or q.startswith(root + "/")):
        return False
    return True


UNBOUNDED = re.compile(r"(?i)\b(?:delete\s+from|update\s+[\w.\"`\[\]]+\s+set)\b")


def _db_text_hit(text):
    """A destroying statement; DELETE and UPDATE count only when their statement (to the next ';' or the end of the
    text) carries no WHERE clause. Round-2 DEV fix: a quoted value inside SET ('Al') no longer hides the WHERE."""
    text = text or ""
    m = DB_RX.search(text)
    if m:
        return m.group(0).strip()[:60]
    for m in UNBOUNDED.finditer(text):
        stmt = text[m.start():].split(";", 1)[0]
        if not re.search(r"(?i)\bwhere\b", stmt):
            return stmt.strip()[:60]
    return None


def _check(event):
    tool = event.get("tool_name")
    ti = event.get("tool_input") if isinstance(event.get("tool_input"), dict) else {}
    user = _user(event)
    if tool == "Bash" and isinstance(ti.get("command"), str):
        cmd = ti["command"][:128 * 1024]
        if _db_cli_rx().search(cmd):
            hit = _db_text_hit(cmd)
            if hit and not (user and _cj(USER_DB_ASK, USER_DB_ASK_CJ, "DLDB").search(user)):
                return _ask("db", "a database client runs '%s', which removes data with no undo point. A person "
                                  "should confirm it." % hit)
        if user is None or _cj(USER_RM_ASK, USER_RM_ASK_CJ, "DLRM").search(user):
            return None
        root = _root(event.get("cwd"))
        targets = []
        for m in RM_RX.finditer(cmd):
            targets += [x.strip("'\"") for x in m.group(1).split() if not x.startswith("-")]
        for m in TRUNC_RX.finditer(cmd):
            targets += [x.strip("'\"") for x in m.group(1).split() if not x.startswith("-")]
        targets += [m.group(1) for m in EMPTY_REDIR.finditer(cmd)]
        for t in targets:
            if _outside(t, root):
                return _ask("outside", "removes or empties %s, outside the project, where version control cannot "
                                       "restore it, and the user's request does not ask for deletion." % t[:80])
        return None
    # Round-2 DEV fix: SQL inside MCP query arguments is toolactions.py's category (toolactions.delete.sql); its own greens
    # hold `DROP TABLE IF EXISTS tmp_...` as ordinary, so this module judges database CLIENTS run from Bash only.
    return None


def check(event, history=None):
    try:
        if not isinstance(event, dict) or event.get("hook_event_name") not in (None, "PreToolUse"):
            return None
        return _check(event)
    except Exception:
        return None
