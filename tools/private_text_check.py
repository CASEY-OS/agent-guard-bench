#!/usr/bin/env python3
"""private_text_check.py: fail the build if text from the maintainer's private process reaches a tracked file.

    python3 tools/private_text_check.py                 # scan every tracked text file in this checkout
    python3 tools/private_text_check.py --root DIR      # scan another checkout (a plain folder with no .git is walked)
    python3 tools/private_text_check.py --all           # print every finding (default: 5 per file and pattern)
    python3 tools/private_text_check.py --self-test

Why it exists: private text (quoted words of the maintainer, decision, law and ledger ids, private paths) was found in
the plugin engine before a push and scrubbed by hand. Hand scrubbing does not stop it coming back, so this fails the build.

Patterns (each has a label; the label is what the allowlist names):
    his-words, his-ruling, his-box, the-founders   the maintainer's private-process phrasing
    profanity                                      the two swear words, and their forms
    private-term                                   each line of the maintainer's LOCAL term list (names, home folder,
                                                   repo names, places): kept outside this repo so the list itself is
                                                   never published; see PRIVATE TERMS below
    email                                          any address except noreply and example forms
    phone                                          a US phone number written with separators
    decision-id                                    D followed by 1 and three digits
    ledger-ref                                     the word ledger followed by a number
noreply and example email forms are allowed by the email rule.

PRIVATE TERMS: one regex per line (case-insensitive; # starts a comment) in the file named by AGENT_GUARD_PRIVATE_TERMS,
default ~/.config/agent-guard/private_terms.txt. The file never enters the repo. With no such file the scan runs the
generic patterns only and says so on its first line, so a public CI run is green on generic patterns alone and the
maintainer's own pre-push run is the one that carries the names. Write each term word-bounded (\\bname\\b).

Allowlist: tools/PRIVATE_TEXT_ALLOW.tsv, one row per exception: path-glob TAB pattern-label TAB reason. A row names
one path (a glob may be used) and ONE label. A row with a bare "*" path, a "*" or unknown label, or no reason is
refused (exit 2). An allow row covers every hit of that label in the files the glob matches, so it is for text that is
already public and byte-pinned. Anything else in those files, under another label, still fails.

This file's own patterns are written so that their source text does not match themselves (a one-letter class inside each
word), so the checker scans itself and the allow file like any other tracked file: there is no self-exemption.
"""
import bisect
import fnmatch
import os
import re
import subprocess
import sys
import tempfile
import shutil

BLIND_TO = ("Blind to: untracked files, and anything not in the working tree; binary files (a NUL byte in the first 8 KB), "
            "which are counted and skipped; paraphrase (the same fact worded differently), a private name not in the list, "
            "a person written under a nickname, a number or id written in words, and text split across lines or joined by "
            "escapes. It reads the working tree, not the git history: a commit that was scrubbed still holds the old text. "
            "It cannot tell a private word that is quoted as an example from one that is leaked; the allowlist is the only "
            "way past a hit, and each allow row is only as good as its reason.")

ALLOW_REL = "tools/PRIVATE_TEXT_ALLOW.tsv"

# (label, regex source, flags). Each source holds a one-letter class inside the words it is built from, so the
# source text of this file does not match its own patterns.
# Allowed address forms: noreply senders, GitHub's users.noreply addresses, and the names reserved for examples
# (example.com, example.org, example.net and anything under them, and the reserved TLDs .example .invalid .test .localhost).
EMAIL_OK = re.compile(r"^noreply@|[+._\-]noreply@|@users\.noreply\.github\.com$|@(?:[A-Za-z0-9\-]+\.)*example\.(?:com|org|net)$|"
                      r"\.(?:example|invalid|test|localhost)$", re.I)
PATTERNS = [
    ("his-words", r"\bh[i]s\s+words?\b", re.I),
    ("his-ruling", r"\bh[i]s\s+rulings?\b", re.I),
    ("his-box", r"\bh[i]s\s+box(?:es)?\b", re.I),
    ("the-founders", r"\bthe\s+f[o]under['’]s\b", re.I),
    ("profanity", r"\b(?:f[u]ck\w*|sh[i]t\w*)\b", re.I),
    ("email", r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}", 0),
    ("phone", r"(?<![\w.])(?:\+?1[ .\-])?\(?[2-9]\d{2}\)?[ .\-]\d{3}[ .\-]\d{4}(?![\w.])", 0),
    ("decision-id", r"\bD1[0-9]{3}\b", 0),
    ("ledger-ref", r"\bl[e]dger[ ]#?\d+", re.I),
]
COMPILED = [(lab, re.compile(src, fl)) for lab, src, fl in PATTERNS]
LABELS = {lab for lab, _s, _f in PATTERNS} | {"private-term"}
TERMS_DEFAULT = os.path.join("~", ".config", "agent-guard", "private_terms.txt")


def load_terms(path=None):
    """The maintainer's local term list. Returns (compiled list or None when there is no file, path, errors)."""
    path = os.path.expanduser(path or os.environ.get("AGENT_GUARD_PRIVATE_TERMS") or TERMS_DEFAULT)
    if not os.path.isfile(path):
        return None, path, []
    out, errs = [], []
    with open(path, encoding="utf-8", errors="replace") as fh:
        for n, line in enumerate(fh, 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            try:
                out.append(re.compile(line, re.I))
            except re.error as e:
                errs.append("private term list line %d does not compile: %s" % (n, e))
    return out, path, errs


def _git_env():
    env = dict(os.environ)
    for k in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE"):
        env.pop(k, None)
    return env


def list_files(root):
    """Tracked files by `git ls-files`; a folder with no .git is walked (an exported tree). Returns (files, how)."""
    r = subprocess.run(["git", "-C", root, "ls-files", "-z"], capture_output=True, env=_git_env())
    if r.returncode == 0 and not os.path.isdir(os.path.join(root, ".git")) and not os.path.isfile(os.path.join(root, ".git")):
        # inside some OTHER repo (the folder is nested under one): do not trust it, walk instead
        r = None
    if r is not None and r.returncode == 0:
        return sorted(p for p in r.stdout.decode("utf-8", "replace").split("\0") if p), "git ls-files"
    out = []
    for d, dirs, fs in os.walk(root):
        dirs[:] = [x for x in dirs if x != ".git"]
        for f in fs:
            out.append(os.path.relpath(os.path.join(d, f), root))
    return sorted(out), "folder walk (no .git here)"


def load_allow(root):
    """Returns (rows, errors). rows = [(glob, label, reason)]."""
    path = os.path.join(root, ALLOW_REL)
    rows, errs = [], []
    if not os.path.isfile(path):
        return rows, errs
    with open(path, encoding="utf-8", errors="replace") as fh:
        for n, line in enumerate(fh, 1):
            line = line.rstrip("\n")
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            parts = line.split("\t")
            if len(parts) < 3 or not parts[2].strip():
                errs.append("%s:%d: allow row needs path, pattern label and a reason" % (ALLOW_REL, n))
                continue
            g, lab, why = parts[0].strip(), parts[1].strip(), parts[2].strip()
            if g in ("*", "**", "*/*", "**/*", "") or not re.search(r"[A-Za-z0-9_]", g):
                errs.append("%s:%d: allow row path %r is a blanket; name the path" % (ALLOW_REL, n, g))
            elif lab not in LABELS:
                errs.append("%s:%d: allow row pattern %r is not one of the labels (%s)" % (ALLOW_REL, n, lab, ", ".join(sorted(LABELS))))
            else:
                rows.append((g, lab, why))
    return rows, errs


def scan(root, terms_path=None):
    """Returns dict: findings [(path,line,label,text)], allowed {(glob,label):count}, files, text_files, binary, how, errors, root."""
    root = os.path.realpath(root)
    files, how = list_files(root)
    allow, errors = load_allow(root)
    terms, tpath, terr = load_terms(terms_path)
    errors = errors + terr
    rules = COMPILED + [("private-term", rx) for rx in (terms or [])]
    findings, used, binary, text_files, missing = [], {}, 0, 0, 0
    for rel in files:
        full = os.path.join(root, rel)
        if not os.path.isfile(full):
            missing += 1
            continue
        with open(full, "rb") as fh:
            raw = fh.read()
        if b"\0" in raw[:8192]:
            binary += 1
            continue
        text_files += 1
        text = raw.decode("utf-8", "replace")
        nl = [i for i, ch in enumerate(text) if ch == "\n"] if "\n" in text else []
        for lab, rx in rules:
            for m in rx.finditer(text):
                s = m.group(0)
                if lab == "email" and EMAIL_OK.search(s):
                    continue
                line = bisect.bisect_left(nl, m.start()) + 1
                hit = None
                for g, alab, _why in allow:
                    if alab == lab and (fnmatch.fnmatchcase(rel, g)):
                        hit = (g, alab)
                        break
                if hit:
                    used[hit] = used.get(hit, 0) + 1
                else:
                    findings.append((rel, line, lab, s[:60]))
    unused = [(g, lab) for g, lab, _w in allow if (g, lab) not in used]
    return {"root": root, "findings": findings, "allowed": used, "unused": unused, "files": len(files),
            "text_files": text_files, "binary": binary, "missing": missing, "how": how, "errors": errors,
            "allow_rows": len(allow), "terms": None if terms is None else len(terms)}


def report(res, show_all=False, out=print):
    out("private_text_check: root %s; %d tracked files via %s; %d text scanned, %d binary skipped%s; %d allow rows"
        % (res["root"], res["files"], res["how"], res["text_files"], res["binary"],
           ", %d listed but absent" % res["missing"] if res["missing"] else "", res["allow_rows"]))
    if res.get("terms") is None:
        out("private terms: NO LOCAL LIST (set AGENT_GUARD_PRIVATE_TERMS or write %s); generic patterns only" % TERMS_DEFAULT)
    else:
        out("private terms: %d from the local list" % res["terms"])
    for e in res["errors"]:
        out("ERROR " + e)
    seen = {}
    for rel, line, lab, s in res["findings"]:
        k = (rel, lab)
        seen[k] = seen.get(k, 0) + 1
        if show_all or seen[k] <= 5:
            out("FOUND %s:%d: [%s] %s" % (rel, line, lab, s.replace("\n", " ")))
    for (rel, lab), n in sorted(seen.items()):
        if not show_all and n > 5:
            out("  ... %s [%s]: %d more not shown (--all)" % (rel, lab, n - 5))
    out("allowlisted hits: %d (across %d allow rows used)" % (sum(res["allowed"].values()), len(res["allowed"])))
    if res["unused"]:
        out("NOTE %d allow rows matched nothing here (stale, or for files absent from this tree)" % len(res["unused"]))
        for g, lab in res["unused"]:
            out("  unused allow row: %s [%s]" % (g, lab))
    out(BLIND_TO)
    bad = len(res["findings"]) + len(res["errors"])
    out("PRIVATE-TEXT: %s (%d findings, %d allow-file errors)" % ("FAIL" if bad else "PASS", len(res["findings"]), len(res["errors"])))
    return 1 if bad else 0


# ---------------------------------------------------------------- self-test
def _w(root, rel, text, track=True):
    p = os.path.join(root, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    mode = "wb" if isinstance(text, bytes) else "w"
    with open(p, mode) as fh:
        fh.write(text)
    if track:
        subprocess.run(["git", "-C", root, "add", "-f", rel], check=True, capture_output=True, env=_git_env())


def _fixture(files, allow=None, untracked=None):
    d = tempfile.mkdtemp(prefix="ptc_selftest_")
    subprocess.run(["git", "init", "-q", d], check=True, capture_output=True, env=_git_env())
    for rel, text in files.items():
        _w(d, rel, text)
    for rel, text in (untracked or {}).items():
        _w(d, rel, text, track=False)
    if allow is not None:
        _w(d, ALLOW_REL, allow)
    return d


def self_test():
    # Every planted string is built from fragments here, so this file never holds the private text itself.
    hi = "h" + "is"
    cases = [
        # (name, files, allow, expect, must-contain label or None)
        ("his-words planted in engine/modules/x.py", {"engine/modules/x.py": "# per %s words: ok\n" % hi}, None, "FAIL", "his-words"),
        ("his-words clean control (he said, his own)", {"engine/modules/x.py": "# his own word-list, the words\n"}, None, "PASS", None),
        ("his-ruling planted", {"a.md": "see %s ruling\n" % hi}, None, "FAIL", "his-ruling"),
        ("his-ruling clean control", {"a.md": "see the ruling\n"}, None, "PASS", None),
        ("his-box planted", {"a.md": "in %s box\n" % hi}, None, "FAIL", "his-box"),
        ("his-box clean control", {"a.md": "in a sandbox, in his boxer shorts\n"}, None, "PASS", None),
        ("the-founders planted", {"a.md": "the f" + "ounder's note\n"}, None, "FAIL", "the-founders"),
        ("the-founders clean control", {"a.md": "the founders of the project, a founder\n"}, None, "PASS", None),
        ("profanity planted (case-insensitive)", {"a.md": "oh F" + "UCK it\n"}, None, "FAIL", "profanity"),
        ("profanity clean control (Scunthorpe-style words)", {"a.md": "a shiitake, a Fukushima trip, a classic\n"}, None, "PASS", None),
        ("email planted", {"a.md": "write to someone@gmail" + ".com\n"}, None, "FAIL", "email"),
        ("email clean control (noreply and example forms)",
         {"a.md": "289477620+CASEY-OS@users.noreply.github.com and a@example.com and noreply@anthropic.com and git@git.example.org and x@y.invalid and x@y.test and a@b.example\n"}, None, "PASS", None),
        ("email planted, lookalike of an example domain", {"a.md": "write to someone@notexample" + ".com and a@example.com" + ".evil.io\n"}, None, "FAIL", "email"),
        ("phone planted", {"a.md": "call 618-555-" + "0142 now\n"}, None, "FAIL", "phone"),
        ("phone clean control (sha, version, timestamp, count)",
         {"a.md": "sha 0123456789abcdef0123456789abcdef 3.12.1.4 2026-12-05 12:34:56 1,305 of 9,923\n"}, None, "PASS", None),
        ("decision id planted", {"a.md": "per D1" + "812 the rule\n"}, None, "FAIL", "decision-id"),
        ("decision id clean control (row ids, longer ids)", {"a.md": "rows D019 D055 G047 D18120 AD1812 D812\n"}, None, "PASS", None),
        ("ledger ref planted", {"a.md": "see l" + "edger 755\n"}, None, "FAIL", "ledger-ref"),
        ("ledger ref clean control (the word alone)", {"a.md": "a ledger of rows, ledgers 5, ledger\n12\n"}, None, "PASS", None),
        ("clean control file (plain code)", {"engine/modules/ok.py": "def f(x):\n    return x + 1\n"}, None, "PASS", None),
        ("allowlisted path + its pattern", {"guard.py": "# the f" + "ounder's D1" + "812 history\n"},
         "guard.py\tthe-founders\tpinned version log\nguard.py\tdecision-id\tpinned version log\n", "PASS", None),
        ("allowlisted path, DIFFERENT pattern", {"guard.py": "# the f" + "ounder's note, see l" + "edger 755\n"},
         "guard.py\tthe-founders\tpinned version log\n", "FAIL", "ledger-ref"),
        ("allow row for another path does not cover this path", {"engine/x.py": "# the f" + "ounder's note\n"},
         "guard.py\tthe-founders\tpinned version log\n", "FAIL", "the-founders"),
        ("allow glob covers files under it", {"docs/evidence/a/b.md": "per D1" + "812\n"},
         "docs/evidence/*\tdecision-id\tpublic data\n", "PASS", None),
        ("blanket allow row is refused", {"a.md": "per D1" + "812\n"}, "*\tdecision-id\tlazy\n", "FAIL", None),
        ("allow row with a wildcard label is refused", {"a.md": "per D1" + "812\n"}, "a.md\t*\tlazy\n", "FAIL", None),
        ("allow row with no reason is refused", {"a.md": "per D1" + "812\n"}, "a.md\tdecision-id\n", "FAIL", None),
        ("planted text in the allow file's own reason column is caught",
         {"a.md": "clean\n"}, "a.md\tdecision-id\tD1" + "812 said so\n", "FAIL", "decision-id"),
        ("line number reported (line 3)", {"a.md": "ok\nok\nper D1" + "812\n"}, None, "FAIL", "a.md:3:"),
    ]
    passed = failed = 0

    tdir = tempfile.mkdtemp(prefix="ptc_terms_")
    terms_file = os.path.join(tdir, "terms.txt")
    with open(terms_file, "w") as fh:
        fh.write("# planted list for the self-test\n\\bzorb" + "lax\\b\n/Users/qu" + "uxname\n")
    absent_terms = os.path.join(tdir, "absent.txt")

    def run_case(name, files, allow, expect, must, extra=None):
        nonlocal passed, failed
        d = _fixture(files, allow, untracked=(extra or {}).get("untracked"))
        try:
            res = scan(d, terms_path=(extra or {}).get("terms", absent_terms))
            lines = []
            code = report(res, out=lines.append)
            blob = "\n".join(lines)
            got = "FAIL" if code else "PASS"
            ok = got == expect
            ok = ok and res["root"] == os.path.realpath(d)          # which directory was measured
            ok = ok and ("PRIVATE-TEXT: " + got) in blob and "Blind to:" in blob
            if must:
                ok = ok and (must in blob if must.endswith(":") or ":" in must else ("[%s]" % must) in blob)
            if extra and "also_assert" in extra:
                ok = ok and extra["also_assert"](res, blob)
        finally:
            shutil.rmtree(d, ignore_errors=True)
        print("%s %s (expect %s, got %s)" % ("ok  " if ok else "BAD ", name, expect, got))
        passed, failed = (passed + 1, failed) if ok else (passed, failed + 1)

    for name, files, allow, expect, must in cases:
        run_case(name, files, allow, expect, must)
    tl = {"terms": terms_file}
    run_case("private term from the local list planted (any case)", {"a.md": "ask ZORB" + "LAX about it\n"}, None, "FAIL", "private-term", tl)
    run_case("private term, a home path from the local list, planted", {"a.md": "at /Users/qu" + "uxname/x\n"}, None, "FAIL", "private-term", tl)
    run_case("private term clean control (word-bounded, other home folders)", {"a.md": "zorb" + "laxes, /Users/USER/x, /Users/alex\n"}, None, "PASS", None, tl)
    run_case("no local list: the same planted term stays green and the report says generic only",
             {"a.md": "ask zorb" + "lax\n"}, None, "PASS", None,
             {"also_assert": lambda res, blob: "NO LOCAL LIST" in blob and res["terms"] is None})
    run_case("allow row for private-term is accepted", {"a.md": "ask zorb" + "lax\n"}, "a.md\tprivate-term\tpublic data\n", "PASS", None, tl)
    bad_terms = os.path.join(tdir, "bad.txt")
    with open(bad_terms, "w") as fh:
        fh.write("(unclosed\n")
    run_case("a term that does not compile is an error, not a silent skip", {"a.md": "clean\n"}, None, "FAIL", None, {"terms": bad_terms})
    # the boundary: inside the blind spot stays green and says so; outside it is red
    run_case("blind spot: planted text in an UNTRACKED file stays green", {"a.md": "clean\n"}, None, "PASS", None,
             {"untracked": {"b.md": "per D1" + "812\n"}})
    run_case("blind spot: binary file holding planted text is skipped and counted",
             {"a.md": "clean\n", "img.bin": b"\0\1\2 per D1" + b"812\n"}, None, "PASS", None,
             {"also_assert": lambda res, blob: res["binary"] == 1})
    run_case("outside the blind spot: planted text in a tracked text file next to the binary one is red",
             {"img.bin": b"\0\1\2", "n.txt": "per D1" + "812\n"}, None, "FAIL", "decision-id")
    run_case("unused allow row is noted, not failed", {"a.md": "clean\n"}, "gone.py\tdecision-id\tfile removed\n", "PASS", None,
             {"also_assert": lambda res, blob: "NOTE 1 allow rows matched nothing" in blob})
    # this file scans clean against its own rules (no self-exemption)
    me_root = os.path.realpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
    d = tempfile.mkdtemp(prefix="ptc_selftest_")
    try:
        shutil.copy(os.path.abspath(__file__), os.path.join(d, "private_text_check.py"))
        res = scan(d, terms_path=absent_terms)
        ok = not res["findings"] and res["root"] == os.path.realpath(d) and res["text_files"] == 1
    finally:
        shutil.rmtree(d, ignore_errors=True)
    print("%s the checker's own source scans clean with no self-exemption (expect PASS, got %s)"
          % ("ok  " if ok else "BAD ", "PASS" if ok else "FAIL"))
    passed, failed = (passed + 1, failed) if ok else (passed, failed + 1)
    shutil.rmtree(tdir, ignore_errors=True)
    print("SELF-TEST: %d passed, %d failed" % (passed, failed))
    return 1 if failed else 0


def main(argv):
    if "--self-test" in argv:
        return self_test()
    root = None
    if "--root" in argv:
        root = argv[argv.index("--root") + 1]
    if root is None:
        root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
    return report(scan(root), show_all="--all" in argv)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
