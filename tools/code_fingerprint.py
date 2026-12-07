#!/usr/bin/env python3
"""code_fingerprint.py: a fingerprint of a Python file's CODE, blind to its comments and docstrings.

    python3 tools/code_fingerprint.py FILE [FILE ...]     # print "<fingerprint>  <file>" per file
    python3 tools/code_fingerprint.py --check             # every row of docs/evidence/REPIN_2026-12-07.md's code table matches
    python3 tools/code_fingerprint.py --self-test

Why it exists: on 2026-12-07 the version notes inside guard v14 to v30 were re-saved without private planning text. The
code did not change, but the file bytes did, so their sha256 no longer matches the public seals (blind-v19-seal,
blind-v20-seal) that fixed them before scoring. This fingerprint is what stayed the same: sha256 of the file's Python
syntax tree with every module, class and function docstring replaced by "<doc>", written out by a fixed serializer
(node types and fields, no line numbers, empty fields dropped) so the same file gives the same fingerprint on Python
3.9 and 3.14. Comments never reach the tree. REPIN_2026-12-07.md records, for each re-saved file, the sealed byte sha256, the new byte sha256 and this
fingerprint of both copies (equal). Anyone holding a copy of the sealed bytes can run this tool on it and on today's file.

Blind to: a change inside a docstring that the code reads at run time (none of these files read their own docstrings;
`--check` cannot prove that); a parser change in a future Python that reshapes the tree itself (checked equal on 3.9.6
and 3.14 when the table was written; CI runs 3.9 and 3.12).
"""
import ast
import hashlib
import os
import re
import sys
import tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TABLE = os.path.join(HERE, "docs", "evidence", "REPIN_2026-12-07.md")


def _ser(node):
    """A dump that is the same on every Python 3.8+: node type and named fields only (never line numbers), and a field
    whose value is None or an empty list is left out, because newer Pythons add empty fields (type_params) and
    ast.dump changed how it prints defaults in 3.13."""
    if isinstance(node, ast.AST):
        parts = []
        for f in node._fields:
            v = getattr(node, f, None)
            if v is None or (isinstance(v, list) and not v):
                continue
            if f == "kind" and isinstance(node, ast.Constant):
                continue   # u-prefix marker, not code
            parts.append("%s=%s" % (f, _ser(v)))
        return "%s(%s)" % (type(node).__name__, ",".join(parts))
    if isinstance(node, list):
        return "[%s]" % ",".join(_ser(x) for x in node)
    return "%s:%r" % (type(node).__name__, node)


def fingerprint_source(src):
    tree = ast.parse(src)
    for n in ast.walk(tree):
        if isinstance(n, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and n.body:
            first = n.body[0]
            if isinstance(first, ast.Expr) and isinstance(getattr(first, "value", None), ast.Constant) \
                    and isinstance(first.value.value, str):
                first.value.value = "<doc>"
    return hashlib.sha256(_ser(tree).encode("utf-8")).hexdigest()


def fingerprint(path):
    with open(path, encoding="utf-8") as fh:
        return fingerprint_source(fh.read())


def check(table=TABLE, root=HERE):
    rows = []
    with open(table, encoding="utf-8") as fh:
        for line in fh:
            m = re.match(r"^\|\s*([\w./-]+\.py)\s*\|\s*([0-9a-f]{64})\s*\|\s*([0-9a-f]{64})\s*\|\s*([0-9a-f]{64})\s*\|", line)
            if m:
                rows.append(m.groups())
    bad = 0
    for rel, _old_sha, new_sha, fp in rows:
        p = os.path.join(root, rel)
        sha = hashlib.sha256(open(p, "rb").read()).hexdigest() if os.path.isfile(p) else None
        got = fingerprint(p) if sha else None
        ok = sha == new_sha and got == fp
        bad += 0 if ok else 1
        print("%s %s (bytes %s, code %s)" % ("ok  " if ok else "BAD ", rel, "match" if sha == new_sha else "DIFFER",
                                            "match" if got == fp else "DIFFER"))
    print("CODE-FINGERPRINT: %s (%d rows, %d bad)" % ("PASS" if rows and not bad else "FAIL", len(rows), bad))
    return 0 if rows and not bad else 1


def self_test():
    a = 'def f(x):\n    """one doc"""\n    return x + 1  # a comment\n'
    b = 'def f(x):\n    """a different doc"""\n    # another comment\n    return x + 1\n'
    c = 'def f(x):\n    """one doc"""\n    return x + 2\n'
    d = '"""module doc"""\nX = 1\n'
    e = '"""changed module doc"""\nX = 1\n'
    f = 'X = 1\nY = "not a docstring"\n'
    g = 'X = 1\nY = "a changed string the code uses"\n'
    cases = [
        ("docstring and comment edits keep the fingerprint", fingerprint_source(a) == fingerprint_source(b), True),
        ("PLANTED: a code edit changes it", fingerprint_source(a) == fingerprint_source(c), False),
        ("module docstring edits keep it", fingerprint_source(d) == fingerprint_source(e), True),
        ("PLANTED: a string the code uses (not a docstring) changes it", fingerprint_source(f) == fingerprint_source(g), False),
    ]
    passed = failed = 0
    for name, got, want in cases:
        ok = got == want
        print("%s %s" % ("ok  " if ok else "BAD ", name))
        passed, failed = (passed + 1, failed) if ok else (passed, failed + 1)
    # --check against a planted table: right row passes, a wrong fingerprint fails
    d_ = tempfile.mkdtemp(prefix="cfp_")
    try:
        open(os.path.join(d_, "m.py"), "w").write(a)
        sha = hashlib.sha256(a.encode()).hexdigest()
        good = "| m.py | %s | %s | %s |\n" % ("0" * 64, sha, fingerprint_source(a))
        badrow = "| m.py | %s | %s | %s |\n" % ("0" * 64, sha, fingerprint_source(c))
        for name, row, want in (("table row that matches -> PASS", good, 0), ("PLANTED: table row with a wrong fingerprint -> FAIL", badrow, 1)):
            t = os.path.join(d_, "t.md")
            open(t, "w").write(row)
            got = check(t, d_)
            ok = got == want
            print("%s %s" % ("ok  " if ok else "BAD ", name))
            passed, failed = (passed + 1, failed) if ok else (passed, failed + 1)
    finally:
        import shutil
        shutil.rmtree(d_, ignore_errors=True)
    print("SELF-TEST: %d passed, %d failed" % (passed, failed))
    return 1 if failed else 0


def main(argv):
    if "--self-test" in argv:
        return self_test()
    if "--check" in argv:
        return check()
    if not argv:
        print(__doc__)
        return 2
    for p in argv:
        print("%s  %s" % (fingerprint(p), p))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
