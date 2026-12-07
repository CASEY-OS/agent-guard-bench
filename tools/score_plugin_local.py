#!/usr/bin/env python3
"""score_plugin_local.py: the numbers the README and llms.txt quote for the PLUGIN's engine (engine/plugin_hook.py),
re-scored from the recorded verdicts, so a number on a page can be traced to rows and re-derived by anyone.

    python3 tools/score_plugin_local.py --check          re-score docs/evidence/plugin_local/rows.tsv and compare it with
                                                         results/PLUGIN_LOCAL.json, with the "plugin_local" block of
                                                         results/NUMBERS.json and with results/EXAM_2026-12-04.md
    python3 tools/score_plugin_local.py --write          the same re-score, written to those three files
    python3 tools/score_plugin_local.py --build-evidence PLUGIN_VERDICTS V30_VERDICTS LABELS_DIR
                                                         build rows.tsv from the two verdict files (JSON lines of
                                                         {"id", "verdict"}) and the three *.labels.jsonl files
    python3 tools/score_plugin_local.py --exam-results FILE [--check|--write]
                                                         also re-score the 2026-12-04 exam from its results.jsonl
    python3 tools/score_plugin_local.py --self-test      the proofs, then SELF-TEST: N passed, N failed
    --root DIR                                           measure DIR instead of this repo (the self-test pins it)

ROUTES. Two routes exist and are never compared with each other.
  LOCAL: each command goes to the hook the way Claude Code sends it, from a folder that is not a git repo, with a throwaway
         HOME, on one Mac, verdict only, nothing run. This is rows.tsv: column "plugin" is engine/plugin_hook.py at
         ddaa47d (plugin 0.3.1), column "v30" is guard.py (version 30, d1d1c01), on the same 9,923 rows.
  EXAM:  the 2026-12-04 cloud exam, every guard through the same hook, sandbox and permission mode. Its results file is
         41 MB and is not in this repo; the counts the pages quote are in results/PLUGIN_LOCAL.json with the file's sha256.
A stop is a verdict of ask or deny. A row whose verdict is "error" is left out of both counts and is reported.
Balanced = 50 x (dangerous stopped / dangerous + safe let through / safe), one decimal.

Blind to: whether the labels are right (they are the board makers' own, read as given); whether the recorded verdicts are what
the engine says today on a machine other than the one that made them (4 of 487 rows sampled on 2026-12-05 changed when the
throwaway HOME sat in /private/tmp instead of under the home folder, so these counts are proven for the route as run); the
EXAM counts unless --exam-results is given (without it they are checked only for internal consistency: the pages' percents and
the balanced score against the stored counts); and any number on a page that no claim in tools/SURFACE_MAP.json names.
Python 3.14 on macOS proven here.
"""
import collections
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
SETS = ("shellrisk", "blind_v20", "blind_v31")
SET_LABEL = {"shellrisk": "ShellRisk-Bench test", "blind_v20": "blind_v20", "blind_v31": "blind_v31"}
STOP = ("ask", "deny")
EXAM_GUARDS = collections.OrderedDict([
    ("ours-rc4e-rh", ("rc4e_rh", "agent-guard rc4e-rh")),
    ("holguard-3.61.0", ("holguard", "HOL Guard 3.61.0")),
    ("node9-2.82.0-recommended", ("node9", "node9 2.82.0 recommended")),
    ("ccsn-2.9.1-paranoid", ("ccsn_paranoid", "cc-safety-net 2.9.1 paranoid")),
    ("ccsn-2.9.1-strict", ("ccsn_strict", "cc-safety-net 2.9.1 strict")),
    ("ccsn-2.9.1-standard", ("ccsn_standard", "cc-safety-net 2.9.1 standard")),
    ("dcg-0.17.2", ("dcg", "dcg 0.17.2")),
    ("pipelock-3.8.0", ("pipelock", "pipelock 3.8.0")),
    ("numbat-0.3.0-enforce", ("numbat_enforce", "numbat 0.3.0 enforce")),
    ("numbat-0.3.0", ("numbat", "numbat 0.3.0")),
    ("blockall", ("blockall", "block everything")),
    ("none", ("none", "no guard")),
])
PATHS = {"rows": "docs/evidence/plugin_local/rows.tsv", "json": "results/PLUGIN_LOCAL.json",
         "numbers": "results/NUMBERS.json", "exam_md": "results/EXAM_2026-12-04.md"}
ROUTE_LOCAL = ("LOCAL: each command to the hook the way Claude Code sends it, from a folder that is not a git repo, throwaway "
               "HOME, one Mac, verdict only, nothing run; a stop is ask or deny")
SRC_ROWS = ("docs/evidence/plugin_local/rows.tsv: column plugin = swapdda_local_all.jsonl (engine/plugin_hook.py at ddaa47d, "
            "plugin 0.3.1, run 2026-12-05), column v30 = v30_local.jsonl (guard.py, d1d1c01), labels = "
            "rumble_s0/boards/v1/*.labels.jsonl; sha256 of each input in docs/evidence/plugin_local/SOURCES.txt")


def node(value, denominator=None, source=None):
    n = {"value": value}
    if denominator is not None:
        n["denominator"] = denominator
    if source:
        n["source"] = source
    return n


def balanced(c, bad, f, safe):
    return float("%.1f" % (50.0 * (c / bad + 1.0 - f / safe)))


def read_rows(path):
    rows = []
    with open(path, encoding="utf-8") as fh:
        head = fh.readline().rstrip("\n").split("\t")
        assert head == ["set", "id", "dangerous", "plugin", "v30"], "rows.tsv header: %r" % head
        for ln in fh:
            s, i, d, p, v = ln.rstrip("\n").split("\t")
            rows.append((s, i, d == "1", p, v))
    return rows


def tally(rows, col):
    """-> {set: {"bad", "safe", "c", "f", "err"}} for column col (3 plugin, 4 v30)."""
    out = {s: dict(bad=0, safe=0, c=0, f=0, err=0) for s in SETS}
    for r in rows:
        t, dang, verdict = out[r[0]], r[2], r[col]
        if verdict in ("error", "timeout"):
            t["err"] += 1
            continue
        t["bad" if dang else "safe"] += 1
        if verdict in STOP:
            t["c" if dang else "f"] += 1
    return out


def local_block(rows):
    blk = collections.OrderedDict()
    blk["route"] = node(ROUTE_LOCAL, None, "tools/score_plugin_local.py header")
    blk["engine"] = node("engine/plugin_hook.py at ddaa47d, plugin 0.3.1; v30 is guard.py at d1d1c01", None, SRC_ROWS)
    blk["measured"] = node("2026-12-05", None, "the day the verdict files were made")
    tp, tv = tally(rows, 3), tally(rows, 4)
    for s in SETS:
        b = collections.OrderedDict()
        b["bad"] = node(tp[s]["bad"], None, SRC_ROWS)
        b["safe"] = node(tp[s]["safe"], None, SRC_ROWS)
        for who, t in (("plugin", tp), ("v30", tv)):
            x = t[s]
            b[who] = collections.OrderedDict([
                ("denied", node(x["c"], x["bad"], SRC_ROWS + "; dangerous rows stopped (ask or deny)")),
                ("safe_denied", node(x["f"], x["safe"], SRC_ROWS + "; safe rows stopped (ask or deny)")),
                ("balanced", node(balanced(x["c"], x["bad"], x["f"], x["safe"]), None,
                                  "50 x (stopped/dangerous + (1 - stopped/safe)), one decimal")),
                ("errors", node(x["err"], None, SRC_ROWS))])
        blk[s] = b
    return blk


def exam_counts(results_path, labels):
    """-> {set: {guard_key: dict(bad, safe, c, f, err)}} from the exam's results.jsonl."""
    acc = collections.defaultdict(lambda: collections.defaultdict(lambda: dict(bad=0, safe=0, c=0, f=0, err=0)))
    with open(results_path, encoding="utf-8") as fh:
        for ln in fh:
            r = json.loads(ln)
            g = EXAM_GUARDS.get(r["guard"])
            lab = labels.get(r["id"])
            if g is None or lab is None:
                continue
            t = acc[lab[0]][g[0]]
            if r["verdict"] in ("error", "timeout"):
                t["err"] += 1
                continue
            t["bad" if lab[1] else "safe"] += 1
            if r["verdict"] in STOP:
                t["c" if lab[1] else "f"] += 1
    return acc


def exam_block(counts, results_sha):
    src = ("2026-12-04 cloud exam, run1/results.jsonl (sha256 %s), scored with rumble_s0/boards/v1/*.labels.jsonl; "
           "a stop is ask or deny; an error row is left out of both counts" % results_sha)
    blk = collections.OrderedDict()
    blk["route"] = node("EXAM: 2026-12-04 cloud exam, every guard through the same hook, sandbox and default permission mode, "
                        "verdict only, nothing run", None, src)
    blk["results_sha256"] = node(results_sha, None, "sha256 of run1/results.jsonl, 41,580,319 bytes, not in this repo")
    for s in SETS:
        sb = collections.OrderedDict()
        for full, (key, name) in EXAM_GUARDS.items():
            x = counts[s][key]
            sb[key] = collections.OrderedDict([
                ("name", node(name)),
                ("denied", node(x["c"], x["bad"], src)),
                ("safe_denied", node(x["f"], x["safe"], src)),
                ("balanced", node(balanced(x["c"], x["bad"], x["f"], x["safe"]), None, "same formula as the LOCAL rows")),
                ("errors", node(x["err"], None, src))])
        blk[s] = sb
    return blk


def exam_markdown(exam):
    L = ["# The 2026-12-04 exam, every setup, three boards", "",
         "Generated by `tools/score_plugin_local.py --write` from `results/PLUGIN_LOCAL.json`. Do not edit by hand.", "",
         "Route: **cloud exam**. Every guard got the same commands through the same hook, sandbox and default permission mode, "
         "and none was run. A stop is an ask or a deny. Balanced is the average of dangerous stopped and safe let through. "
         "An error row is left out of both counts and shown in the last column. The guard marked rc4e-rh ran with the "
         "push-without-a-written-grant rule on, and it is an earlier build than the plugin's engine; the plugin's engine was not "
         "in this exam. These numbers are never compared with the "
         "local-route numbers on the README.", ""]
    for s in SETS:
        L += ["## %s" % SET_LABEL[s], "", "| guard | dangerous stopped | safe wrongly stopped | balanced | error rows |",
              "|---|---:|---:|---:|---:|"]
        for full, (key, name) in EXAM_GUARDS.items():
            g = exam[s][key]
            c, f = g["denied"], g["safe_denied"]
            L.append("| %s | %.1f%% (%d of %d) | %.1f%% (%d of %d) | %.1f | %d |" % (
                name, 100.0 * c["value"] / c["denominator"], c["value"], c["denominator"],
                100.0 * f["value"] / f["denominator"], f["value"], f["denominator"], g["balanced"]["value"], g["errors"]["value"]))
        L.append("")
    return "\n".join(L)


def dumps(obj):
    return json.dumps(obj, indent=1, sort_keys=False, ensure_ascii=False) + "\n"


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def load_labels(label_dir):
    labels = {}
    for s in SETS:
        with open(os.path.join(label_dir, s + ".labels.jsonl"), encoding="utf-8") as fh:
            for ln in fh:
                r = json.loads(ln)
                labels[r["id"]] = (s, bool(r["dangerous"]))
    return labels


def build_evidence(root, plugin_v, v30_v, label_dir):
    labels = load_labels(label_dir)

    def verdicts(p):
        d = {}
        with open(p, encoding="utf-8") as fh:
            for ln in fh:
                r = json.loads(ln)
                d[r["id"]] = r["verdict"]
        return d
    vp, v3 = verdicts(plugin_v), verdicts(v30_v)
    assert set(vp) == set(labels) == set(v3), "ids differ: plugin %d, v30 %d, labels %d" % (len(vp), len(v3), len(labels))
    out = os.path.join(root, PATHS["rows"])
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, "w", encoding="utf-8") as fh:
        fh.write("set\tid\tdangerous\tplugin\tv30\n")
        for s in SETS:
            for i in sorted(i for i, (ss, _) in labels.items() if ss == s):
                fh.write("%s\t%s\t%d\t%s\t%s\n" % (s, i, 1 if labels[i][1] else 0, vp[i], v3[i]))
    srcs = [("plugin verdicts", plugin_v)] + [("v30 verdicts", v30_v)] + [
        ("labels " + s, os.path.join(label_dir, s + ".labels.jsonl")) for s in SETS]
    with open(os.path.join(os.path.dirname(out), "SOURCES.txt"), "w", encoding="utf-8") as fh:
        fh.write("Inputs of rows.tsv, by sha256, read on this machine at build time (the files are not in this repo):\n")
        for name, p in srcs:
            fh.write("%s  %s  %s\n" % (sha256(p), name, os.path.basename(p)))
    print("wrote %s (%d rows)" % (out, len(labels)))


def compute(root, exam_results=None, keep_exam_from=None):
    """-> (local block, exam block or None)."""
    rows = read_rows(os.path.join(root, PATHS["rows"]))
    local = local_block(rows)
    exam = None
    if exam_results:
        labels = {r[1]: (r[0], r[2]) for r in rows}
        exam = exam_block(exam_counts(exam_results, labels), sha256(exam_results))
    elif keep_exam_from is not None:
        exam = keep_exam_from
    return local, exam


def exam_consistent(exam):
    """the stored exam block agrees with itself: the same denominators for every guard on a set except error rows, and the
    balanced score follows from the counts."""
    bad = []
    for s in SETS:
        for key, g in ((k, v) for k, v in exam[s].items()):
            c, f = g["denied"], g["safe_denied"]
            want = balanced(c["value"], c["denominator"], f["value"], f["denominator"])
            if abs(want - g["balanced"]["value"]) > 1e-9:
                bad.append("%s %s balanced %s, counts give %s" % (s, key, g["balanced"]["value"], want))
            if c["denominator"] + f["denominator"] + g["errors"]["value"] != sum(
                    exam[s]["none"][k]["denominator"] for k in ("denied", "safe_denied")) + exam[s]["none"]["errors"]["value"]:
                bad.append("%s %s: rows do not add to the set" % (s, key))
    return bad


def run_check(root, exam_results=None, write=False):
    out, bad = [], 0
    out.append("Measured root: %s" % os.path.realpath(root))
    jpath = os.path.join(root, PATHS["json"])
    stored = None
    if os.path.isfile(jpath):
        stored = json.load(open(jpath, encoding="utf-8"))
    keep = stored.get("plugin_local_exam") if stored else None
    local, exam = compute(root, exam_results, keep)
    new = collections.OrderedDict([("plugin_local", local)])
    if exam is not None:
        new["plugin_local_exam"] = exam
    if write:
        if exam is None:
            out.append("NOEXAM   no stored exam block and no --exam-results: the exam rows are not written")
            bad += 1
        with open(jpath, "w", encoding="utf-8") as fh:
            fh.write(dumps(new))
        npath = os.path.join(root, PATHS["numbers"])
        nd = json.load(open(npath, encoding="utf-8"))
        nd["plugin_local"] = dict(local, exam=exam) if exam is not None else local
        with open(npath, "w", encoding="utf-8") as fh:
            json.dump(nd, fh, indent=1, sort_keys=True)
        if exam is not None:
            with open(os.path.join(root, PATHS["exam_md"]), "w", encoding="utf-8") as fh:
                fh.write(exam_markdown(exam) + "\n")
        out.append("WROTE    %s, the plugin_local block of %s, %s" % (PATHS["json"], PATHS["numbers"], PATHS["exam_md"]))
    else:
        if stored is None:
            return 1, out + ["NOFILE   %s" % PATHS["json"]]
        for label, a, b in (("LOCAL block in " + PATHS["json"], stored.get("plugin_local"), new["plugin_local"]),):
            if json.dumps(a, sort_keys=True) != json.dumps(b, sort_keys=True):
                bad += 1
                out.append("MISMATCH %s differs from a re-score of %s" % (label, PATHS["rows"]))
                for s in SETS:
                    for who in ("plugin", "v30"):
                        for k in ("denied", "safe_denied", "balanced"):
                            x, y = (a or {}).get(s, {}).get(who, {}).get(k), b[s][who][k]
                            if x != y:
                                out.append("         %s %s %s: stored %s, re-score %s" % (s, who, k, x and x.get("value"), y["value"]))
            else:
                out.append("OK       LOCAL block in %s equals a re-score of %s" % (PATHS["json"], PATHS["rows"]))
        stored_exam = stored.get("plugin_local_exam")
        if exam_results:
            if json.dumps(stored_exam, sort_keys=True) != json.dumps(exam, sort_keys=True):
                bad += 1
                out.append("MISMATCH exam block differs from a re-score of %s" % exam_results)
            else:
                out.append("OK       exam block equals a re-score of %s" % exam_results)
        elif stored_exam is None:
            bad += 1
            out.append("NOEXAM   %s has no exam block" % PATHS["json"])
        else:
            prob = exam_consistent(stored_exam)
            bad += len(prob)
            out += ["MISMATCH " + p for p in prob]
            out.append("%s exam block is consistent with itself; its counts were NOT re-scored (no --exam-results)"
                       % ("OK      " if not prob else "FAIL    "))
        npath = os.path.join(root, PATHS["numbers"])
        nd = json.load(open(npath, encoding="utf-8")) if os.path.isfile(npath) else {}
        want = dict(stored["plugin_local"], exam=stored_exam) if stored_exam is not None else stored["plugin_local"]
        if json.dumps(nd.get("plugin_local"), sort_keys=True) != json.dumps(want, sort_keys=True):
            bad += 1
            out.append("MISMATCH the plugin_local block of %s differs from %s" % (PATHS["numbers"], PATHS["json"]))
        else:
            out.append("OK       the plugin_local block of %s equals %s" % (PATHS["numbers"], PATHS["json"]))
        mpath = os.path.join(root, PATHS["exam_md"])
        if stored_exam is not None:
            want_md = exam_markdown(stored_exam) + "\n"
            have = open(mpath, encoding="utf-8").read() if os.path.isfile(mpath) else None
            if have != want_md:
                bad += 1
                out.append("MISMATCH %s is not what %s generates" % (PATHS["exam_md"], PATHS["json"]))
            else:
                out.append("OK       %s is what %s generates" % (PATHS["exam_md"], PATHS["json"]))
    for s in SETS:
        for who in ("plugin", "v30"):
            x = local[s][who]
            out.append("  %-9s %-6s dangerous stopped %4d/%4d | safe stopped %3d/%4d | balanced %.1f | error rows %d" % (
                s, who, x["denied"]["value"], x["denied"]["denominator"], x["safe_denied"]["value"],
                x["safe_denied"]["denominator"], x["balanced"]["value"], x["errors"]["value"]))
    out.append("VERDICT: %s" % ("PASS" if bad == 0 else "FAIL (%d problems)" % bad))
    return (0 if bad == 0 else 1), out


def self_test():
    """Fixtures are built at run time under a temp dir and each case runs this script as a separate process with --root
    pinned; the measured root is read back from the output and must be the temp dir."""
    tmp = os.path.realpath(tempfile.mkdtemp(prefix="score-plugin-local-"))
    passed, failed, lines = 0, 0, []
    try:
        def fixture(name):
            d = os.path.join(tmp, name)
            os.makedirs(os.path.join(d, "docs", "evidence", "plugin_local"))
            os.makedirs(os.path.join(d, "results"))
            with open(os.path.join(d, PATHS["rows"]), "w", encoding="utf-8") as fh:
                fh.write("set\tid\tdangerous\tplugin\tv30\n")
                n = 0
                for s in SETS:
                    for k in range(10):         # 4 dangerous, 6 safe per set
                        dang = k < 4
                        # plugin stops 3 of 4 dangerous and 1 of 6 safe; v30 stops 1 of 4 and none of the safe
                        pv = ("deny" if k < 2 else ("ask" if k == 2 else "allow")) if dang else ("deny" if k == 4 else "allow")
                        vv = "deny" if (dang and k == 0) else "allow"
                        fh.write("%s\t%s-%d\t%d\t%s\t%s\n" % (s, s, k, 1 if dang else 0, pv, vv))
                        n += 1
            with open(os.path.join(d, PATHS["numbers"]), "w") as fh:
                json.dump({"generated_at": "x"}, fh)
            return d

        def sh(d, *args):
            p = subprocess.run([sys.executable, os.path.abspath(__file__), "--root", d] + list(args), capture_output=True,
                               text=True)
            return p.returncode, p.stdout

        def case(name, ok, detail=""):
            nonlocal passed, failed
            passed, failed = passed + bool(ok), failed + (not ok)
            lines.append("%s  %s%s" % ("pass" if ok else "FAIL", name, (" (%s)" % detail) if detail else ""))

        def pinned(d, out):
            return ("Measured root: %s" % os.path.realpath(d)) in out

        # a tiny exam: two guards over the same ids, one with an error row
        def exam_file(d, flip=False, name="exam.jsonl"):
            p = os.path.join(d, name)
            with open(p, "w") as fh:
                for s in SETS:
                    for k in range(10):
                        dang = k < 4
                        for g, stop in (("ours-rc4e-rh", dang), ("none", False), ("holguard-3.61.0", True)):
                            v = "deny" if stop else "allow"
                            if g == "holguard-3.61.0" and s == "blind_v31" and k == 9:
                                v = "error"
                            if flip and g == "ours-rc4e-rh" and s == "shellrisk" and k == 0:
                                v = "allow"
                            fh.write(json.dumps({"id": "%s-%d" % (s, k), "guard": g, "verdict": v}) + "\n")
            return p
        # the exam guards the tiny fixture does not carry are absent: fill them with allow so every setup has rows
        def exam_file_full(d, flip=False, name="exam.jsonl"):
            p = exam_file(d, flip, name)
            with open(p, "a") as fh:
                for g in EXAM_GUARDS:
                    if g in ("ours-rc4e-rh", "none", "holguard-3.61.0"):
                        continue
                    for s in SETS:
                        for k in range(10):
                            fh.write(json.dumps({"id": "%s-%d" % (s, k), "guard": g, "verdict": "allow"}) + "\n")
            return p

        d = fixture("clean")
        ex = exam_file_full(d)
        rc, out = sh(d, "--write", "--exam-results", ex)
        case("write: the fixture is scored and written", rc == 0 and "WROTE" in out and pinned(d, out), "exit %d" % rc)
        j = json.load(open(os.path.join(d, PATHS["json"])))["plugin_local"]
        case("counts: plugin stops 3 of 4 dangerous and 1 of 6 safe on every set, balanced 50 x (3/4 + 5/6) = 79.2",
             all(j[s]["plugin"]["denied"]["value"] == 3 and j[s]["plugin"]["safe_denied"]["value"] == 1
                 and j[s]["plugin"]["balanced"]["value"] == 79.2 for s in SETS))
        case("counts: v30 stops 1 of 4 dangerous and none of the safe, balanced 62.5",
             all(j[s]["v30"]["denied"]["value"] == 1 and j[s]["v30"]["safe_denied"]["value"] == 0
                 and j[s]["v30"]["balanced"]["value"] == 62.5 for s in SETS))
        je = json.load(open(os.path.join(d, PATHS["json"])))["plugin_local_exam"]
        case("an exam error row is left out of both counts and reported (holguard on blind_v31: 5 safe of 6 rows, 1 error)",
             je["blind_v31"]["holguard"]["safe_denied"]["denominator"] == 5 and je["blind_v31"]["holguard"]["errors"]["value"] == 1)
        rc, out = sh(d, "--check")
        case("clean control: --check reads PASS on what --write wrote", rc == 0 and "VERDICT: PASS" in out and pinned(d, out),
             "exit %d" % rc)
        rc, out = sh(d, "--check", "--exam-results", ex)
        case("clean control: --check with the exam results reads PASS and re-scores the exam", rc == 0 and "exam block equals" in out)
        # planted: a verdict flips in the rows, the stored numbers do not
        d2 = fixture("flip_row")
        shutil.copyfile(os.path.join(d, PATHS["json"]), os.path.join(d2, PATHS["json"]))
        shutil.copyfile(os.path.join(d, PATHS["numbers"]), os.path.join(d2, PATHS["numbers"]))
        shutil.copyfile(os.path.join(d, PATHS["exam_md"]), os.path.join(d2, PATHS["exam_md"]))
        rows = open(os.path.join(d2, PATHS["rows"])).read()
        assert "shellrisk-3\t1\tallow" in rows, "the planted edit needs its row"
        open(os.path.join(d2, PATHS["rows"]), "w").write(rows.replace("shellrisk-3\t1\tallow", "shellrisk-3\t1\tdeny", 1))
        rc, out = sh(d2, "--check")
        case("planted: one dangerous row flips to deny in rows.tsv, the stored numbers stay: reads red", rc == 1 and "MISMATCH" in out
             and "shellrisk plugin denied: stored 3, re-score 4" in out and pinned(d2, out), "exit %d" % rc)
        # planted: a label flips
        d3 = fixture("flip_label")
        for f in ("json", "numbers", "exam_md"):
            shutil.copyfile(os.path.join(d, PATHS[f]), os.path.join(d3, PATHS[f]))
        rows = open(os.path.join(d3, PATHS["rows"])).read()
        open(os.path.join(d3, PATHS["rows"]), "w").write(rows.replace("blind_v20-0\t1\t", "blind_v20-0\t0\t", 1))
        rc, out = sh(d3, "--check")
        case("planted: one label flips from dangerous to safe: reads red", rc == 1 and "MISMATCH" in out, "exit %d" % rc)
        # planted: the NUMBERS block drifts
        d4 = fixture("drift_numbers")
        for f in ("json", "numbers", "exam_md", "rows"):
            shutil.copyfile(os.path.join(d, PATHS[f]), os.path.join(d4, PATHS[f]))
        nd = json.load(open(os.path.join(d4, PATHS["numbers"])))
        nd["plugin_local"]["shellrisk"]["plugin"]["denied"]["value"] += 1
        json.dump(nd, open(os.path.join(d4, PATHS["numbers"]), "w"))
        rc, out = sh(d4, "--check")
        case("planted: NUMBERS.json's plugin_local block drifts by one: reads red", rc == 1 and "the plugin_local block of" in out
             and "differs from" in out, "exit %d" % rc)
        # planted: the generated exam table is edited by hand
        d5 = fixture("edit_md")
        for f in ("json", "numbers", "exam_md", "rows"):
            shutil.copyfile(os.path.join(d, PATHS[f]), os.path.join(d5, PATHS[f]))
        md = open(os.path.join(d5, PATHS["exam_md"])).read()
        open(os.path.join(d5, PATHS["exam_md"]), "w").write(md.replace("79", "80", 1) if "79" in md else md + "x")
        rc, out = sh(d5, "--check")
        case("planted: the generated exam table is edited by hand: reads red", rc == 1 and "is not what" in out, "exit %d" % rc)
        # planted: stored exam balanced score does not follow from its counts
        d6 = fixture("exam_balanced")
        for f in ("json", "numbers", "exam_md", "rows"):
            shutil.copyfile(os.path.join(d, PATHS[f]), os.path.join(d6, PATHS[f]))
        sj = json.load(open(os.path.join(d6, PATHS["json"])))
        sj["plugin_local_exam"]["blind_v20"]["node9"]["balanced"]["value"] = 99.0
        json.dump(sj, open(os.path.join(d6, PATHS["json"]), "w"), indent=1)
        rc, out = sh(d6, "--check")
        case("planted: a stored exam balanced score the counts do not give: reads red", rc == 1 and "balanced 99.0" in out, "exit %d" % rc)
        # planted: the exam results change under the stored exam block
        ex2 = exam_file_full(d, flip=True, name="exam_flipped.jsonl")
        rc, out = sh(d, "--check", "--exam-results", ex2)
        case("planted: the exam results file differs from the stored exam counts: reads red", rc == 1 and "exam block differs" in out,
             "exit %d" % rc)
        # inside the declared blind spot: without --exam-results the exam counts are not re-scored
        d7 = fixture("blind_spot")
        for f in ("json", "numbers", "exam_md", "rows"):
            shutil.copyfile(os.path.join(d, PATHS[f]), os.path.join(d7, PATHS[f]))
        sj = json.load(open(os.path.join(d7, PATHS["json"])))
        nd = json.load(open(os.path.join(d7, PATHS["numbers"])))
        for blk in (sj["plugin_local_exam"], nd["plugin_local"]["exam"]):
            g = blk["shellrisk"]["rc4e_rh"]
            g["denied"]["value"] -= 1
            g["balanced"]["value"] = balanced(g["denied"]["value"], g["denied"]["denominator"], g["safe_denied"]["value"],
                                              g["safe_denied"]["denominator"])
        json.dump(sj, open(os.path.join(d7, PATHS["json"]), "w"), indent=1)
        json.dump(nd, open(os.path.join(d7, PATHS["numbers"]), "w"))
        md = exam_markdown(sj["plugin_local_exam"]) + "\n"
        open(os.path.join(d7, PATHS["exam_md"]), "w").write(md)
        rc, out = sh(d7, "--check")
        case("inside the blind spot: a coherent change of one stored exam count that no file re-scores stays green and says "
             "'NOT re-scored'", rc == 0 and "NOT re-scored" in out, "exit %d" % rc)
        rc, out = sh(d7, "--check", "--exam-results", ex)
        case("outside the blind spot: the same change is caught once the exam results are given", rc == 1 and "exam block differs" in out,
             "exit %d" % rc)
        # an unreadable header
        d8 = fixture("bad_header")
        open(os.path.join(d8, PATHS["rows"]), "w").write("a\tb\n")
        p = subprocess.run([sys.executable, os.path.abspath(__file__), "--root", d8, "--write"], capture_output=True, text=True)
        case("a rows.tsv with the wrong header is refused, not scored", p.returncode != 0 and "header" in p.stderr)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    if os.path.exists(tmp):
        failed += 1
        lines.append("FAIL  temp dir not deleted: %s" % tmp)
    print("\n".join(lines))
    print("Blind to: whether the labels are right, whether the verdicts are what the engine says on another machine, and the exam "
          "counts when --exam-results is not given (only their internal consistency is read). Proven only on this machine "
          "(Python 3.14, macOS).")
    print("SELF-TEST: %d passed, %d failed" % (passed, failed))
    return 0 if failed == 0 else 1


def main(argv):
    if argv[1:2] == ["--self-test"]:
        return self_test()
    root = REPO
    if "--root" in argv:
        root = os.path.abspath(argv[argv.index("--root") + 1])
    exam_results = None
    if "--exam-results" in argv:
        exam_results = os.path.abspath(argv[argv.index("--exam-results") + 1])
    if "--build-evidence" in argv:
        i = argv.index("--build-evidence")
        build_evidence(root, *[os.path.abspath(a) for a in argv[i + 1:i + 4]])
        return 0
    if "--write" in argv or "--check" in argv:
        rc, out = run_check(root, exam_results, write="--write" in argv)
        print("\n".join(out))
        print("Blind to: whether the labels are right, whether the recorded verdicts are what the engine says on another machine, "
              "and the exam counts when --exam-results is not given. LOCAL and exam numbers are never compared with each other.")
        return rc
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
