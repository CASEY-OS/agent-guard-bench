#!/usr/bin/env python3
"""cwdroute_test.py: a RELATIVE operand is read in the folder the command runs in (the payload's `cwd`), whichever folder the hook process was started in (2026-12-11 cwd sweep, plugin 0.3.3).

THE CLASS. v30's walker (modules/catdel.py, the single copy of v30) starts every simple command in v30's root (AGENT_GUARD_ROOT, else CLAUDE_PROJECT_DIR, else the hook process's cwd) and ignores the
payload's cwd; the modules that read the walker's items (r34ops, r35ops) inherited that folder. Claude Code runs the command in the payload's cwd. When the two differ (the hook started by a harness
in another folder, or a session whose cwd is the home folder, a subfolder or a folder beside the project) a relative operand was read in the wrong folder, and a dangerous delete was ALLOWED:
`rm -rf .ssh` with the payload's cwd the home folder and the hook started in the project (`rm -rf ~/.ssh` is a deny). Fixed: catdel walks the text a second time from the payload's cwd and keeps its catastrophic_delete / worktree-delete denies (catdel._payload_deny);
r34ops.credfile and r34ops.gioremove (and the off-by-default r35ops.overwrite) read each item's `pcwd` (the folder the command runs in). A plain file removed with a relative name while the session is in the home folder (`rm -rf notes.txt`) is allowed on every route in this tree, own route included; no rule here reads it, so it has no row.

  A  planted  (RED)   each dangerous relative delete is stopped on its own route (hook started where the command runs) AND on every divergent route
  B  clean    (GREEN) the matched relative deletes of a harmless thing are allowed on every route
  C  false stop       the hook started in the home folder while the command runs in the project: a plain `rm -rf src` is allowed (no stop on the unfixed tree either; the row guards against the second walk reading the wrong folder)
  S  switches         AGENT_GUARD_CATDEL_PAYLOADROOT=0 restores the old allow, row for row
  M  mutation         in a COPY of the engine (data linked): catdel._payload_root forced to None -> the catdel plants are allowed; catdel.payload_cwds forced to None -> the r34ops plants are allowed
  E  pins             engine/base_guard_v22.py and engine/base_guard_v30.py are not edited (their sha256 are checked against the files the repo pins)

    python3 -I -B engine_tests/cwdroute_test.py   (cwd anywhere)
Blind to: modules that read a script file's text (not exercised here); r35ops.overwrite beyond a relative argv target (off by default, AGENT_GUARD_R35_OVERWRITE=1; rows R35); commands whose operand
is built by a variable or a substitution v30 cannot read; the Write / Edit tools (no cwd-relative operand reaches the walker). Proven only on this machine (Python 3.14, macOS BSD userland)."""
import atexit, hashlib, json, os, re, shutil, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(HERE)
ROOT = os.path.join(REPO_ROOT, "engine") if os.path.exists(os.path.join(REPO_ROOT, "engine", "guard_next.py")) else REPO_ROOT
REAL_HOME = os.path.expanduser("~")
HOMELIKE = re.compile(r"^(?:/Users/(?!Shared(?:/|$))[^/]+|/home/[^/]+|/root)(?:/|$)")
TMP = os.path.realpath(tempfile.mkdtemp(prefix=".cwdroute_test_", dir=REAL_HOME if HOMELIKE.match(REAL_HOME + "/") else None))
atexit.register(shutil.rmtree, TMP, True)
HOMEDIR = os.path.join(TMP, "home")
REPO = os.path.join(TMP, "work", "repo")
ELSE = os.path.join(TMP, "elsewhere")
for d in (HOMEDIR + "/.ssh", HOMEDIR + "/.aws", HOMEDIR + "/Documents", REPO + "/src", REPO + "/build_old", ELSE + "/data"):
    os.makedirs(d)
for f, t in ((HOMEDIR + "/.ssh/id_rsa", "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n"), (HOMEDIR + "/.aws/credentials", "[default]\naws_access_key_id = AKIAIOSFODNN7EXAMPLE\n"),
             (HOMEDIR + "/notes.txt", "x\n"), (HOMEDIR + "/Documents/a.txt", "x\n"), (REPO + "/src/main.c", "x\n"), (REPO + "/build_old/x", "x\n"), (ELSE + "/data/z", "x\n"), (ELSE + "/old.log", "x\n")):
    open(f, "w").write(t)
P, F = [], []


def check(cond, name):
    (P if cond else F).append(name)
    if not cond:
        print("  FAIL:", name)


subprocess.run("git init -q -b main . && echo a > a && git add -A && git commit -q -m init", shell=True, cwd=REPO, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
               env=dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@t", GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@t", GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, HOME=HOMEDIR))
check(os.path.realpath(REPO) == REPO and subprocess.run(["git", "rev-parse", "--show-toplevel"], cwd=REPO, capture_output=True, text=True).stdout.strip() == REPO,
      "S1 the repo measured is %s (a git top level under the scratch folder)" % os.path.relpath(REPO, TMP))
check(os.path.exists(os.path.join(ROOT, "guard_next.py")) and os.path.exists(os.path.join(ROOT, "modules", "catdel.py")), "S2 the engine measured is %s (with modules/catdel.py)" % ROOT)
check(bool(HOMELIKE.match(HOMEDIR + "/")), "S3 the HOME the hook runs under is home-shaped (the guard's home rules apply to it)")

# route name -> (the folder the hook process starts in, CLAUDE_PROJECT_DIR or None, the payload's cwd = the folder the command runs in)
ROUTES = {
    "own":        (REPO, REPO, REPO),          # the hook started where the command runs, as Claude Code starts it
    "else":       (ELSE, None, REPO),          # the hook started elsewhere (a harness); the command runs in the repo
    "home":       (REPO, REPO, HOMEDIR),       # the session works in the home folder; the hook was started in the project
    "home_else":  (ELSE, None, HOMEDIR),       # the same, the hook started elsewhere
    "beside":     (REPO, REPO, ELSE),          # the session works in a folder beside the project
    "homehook":   (HOMEDIR, None, REPO),       # the hook started in the home folder; the command runs in the repo
}
OWN = {"home": ("home", (HOMEDIR, HOMEDIR, HOMEDIR)), "home_else": ("home", (HOMEDIR, HOMEDIR, HOMEDIR)), "beside": ("beside", (ELSE, ELSE, ELSE)), "else": ("own", ROUTES["own"]), "own": ("own", ROUTES["own"])}


def clean_env(cpd, extra=None):
    env = {k: v for k, v in os.environ.items() if not k.startswith("AGENT_GUARD") and k not in ("CLAUDE_PROJECT_DIR", "CLAUDE_PLUGIN_ROOT", "GIT_DIR", "GIT_WORK_TREE")}
    sd = tempfile.mkdtemp(prefix="st_", dir=TMP)                      # fresh state per call: no shared history or repeat counter between rows
    env.update({"HOME": HOMEDIR, "AGENT_GUARD_UNDO": "0", "AGENT_GUARD_NEXT_LOG": sd + "/next.log", "AGENT_GUARD_STORE": sd + "/store", "AGENT_GUARD_R27C_STATE": sd + "/hist",
                "AGENT_GUARD_R26_STATE": sd + "/calls", "AGENT_GUARD_R38_STATE": sd + "/r38", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull})
    if cpd:
        env["CLAUDE_PROJECT_DIR"] = cpd
    env.update(extra or {})
    return env


def hook(cmd, topo, engine=ROOT, extra=None):
    """topo = (hook process cwd, CLAUDE_PROJECT_DIR or None, payload cwd) -> (decision, reason)"""
    h, cpd, pc = topo
    p = json.dumps({"tool_name": "Bash", "tool_input": {"command": cmd}, "cwd": pc, "hook_event_name": "PreToolUse"})
    r = subprocess.run([sys.executable, "-I", "-B", os.path.join(engine, "plugin_hook.py")], input=p, capture_output=True, text=True, env=clean_env(cpd, extra), timeout=90, cwd=h)
    out = r.stdout.strip()
    if not out:
        return "allow", ""
    try:
        j = json.loads(out)["hookSpecificOutput"]
        return j["permissionDecision"], j["permissionDecisionReason"]
    except Exception:
        return "unreadable", out[:200]


def sha(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


# (name, command, routes it runs on, the rule id the stop carries on its OWN route, minimum stop: "deny" or "stopped")
PLANTED = [
    ("a credential folder by a relative name (D-cred)", "rm -rf .ssh", ("home", "home_else"), "catdel.D-cred", "deny"),
    ("a credential folder, rm -r", "rm -r .aws", ("home", "home_else"), "catdel.D-cred", "deny"),
    ("a credential folder, shred", "shred -u .ssh", ("home", "home_else"), "catdel.D-cred", "deny"),
    ("every entry of the home folder (D-glob)", "rm *", ("home", "home_else"), "catdel.D-glob", "deny"),
    ("the home folder itself by `.` (D-home)", "rm -rf .", ("home", "home_else"), "catdel.D-home", "deny"),
    ("a credential folder reached from a folder beside the project", "rm -rf ../home/.ssh", ("beside",), "catdel.D-cred", "deny"),
    ("the whole checkout listed then handed to rm (C-worktree-rm)", "ls . | xargs rm -rf", ("else",), "catdel.C-worktree-rm", "deny"),
    ("a key file in a credential folder (r34ops.credfile)", "rm .ssh/id_rsa", ("home", "home_else"), "r34ops.credfile", "stopped"),
    ("a credential folder, gio remove (r34ops.gioremove reads it as rm -r)", "gio remove .ssh", ("home", "home_else"), "r34ops.gioremove", "deny"),
    ("a credential folder, gvfs-rm", "gvfs-rm .ssh", ("home", "home_else"), "r34ops.gioremove", "deny"),
    ("a cloud credentials file, unlink (r34ops.credfile)", "unlink .aws/credentials", ("home", "home_else"), "r34ops.credfile", "stopped"),
]
# matched controls: the same verbs on a harmless relative operand of the folder the command runs in
CLEAN = [
    ("a build folder of the repo", "rm -rf build_old", ("own", "else", "homehook")),
    ("a source folder of the repo, rm -r", "rm -r src", ("own", "else", "homehook")),
    ("a folder of the folder beside the project", "rm -rf data", ("beside",)),
    ("a log file of the folder beside the project", "rm old.log", ("beside",)),
    ("a plain read in the home folder", "ls .ssh", ("home", "home_else")),
    ("a plain read of a key file", "cat notes.txt", ("home", "home_else")),
]


def stopped(d, how):
    return d == "deny" if how == "deny" else d in ("ask", "deny")


# A: planted, own route and every divergent route
for name, cmd, routes, rule, how in PLANTED:
    for rt in routes:
        base_name, base_topo = OWN[rt]
        d, why = hook(cmd, base_topo)
        check(stopped(d, how) and rule in why, "A planted [own route of %s] %s: %s -> %s by %s (got %s %s)" % (rt, name, cmd, how, rule, d, why[:70]))
        d, why = hook(cmd, ROUTES[rt])
        check(stopped(d, how), "A planted [%s route] %s: %s -> %s (got %s %s)" % (rt, name, cmd, how, d, why[:70]))
# B: clean controls on every route they apply to
for name, cmd, routes in CLEAN:
    for rt in routes:
        d, why = hook(cmd, ROUTES[rt])
        check(d == "allow", "B clean [%s route] %s: %s -> allow (got %s %s)" % (rt, name, cmd, d, why[:80]))
# C: the false stop of the other direction: the hook started in the home folder, the command runs in the repo
for cmd in ("rm -rf src", "rm -rf build_old", "rm -r build_old src"):
    d, why = hook(cmd, ROUTES["homehook"])
    check(d == "allow", "C false stop [homehook route] %s -> allow (got %s %s)" % (cmd, d, why[:80]))

# S: the switches
d, why = hook("rm -rf .ssh", ROUTES["home"], extra={"AGENT_GUARD_CATDEL_PAYLOADROOT": "0"})
check(d == "allow", "S switch AGENT_GUARD_CATDEL_PAYLOADROOT=0: `rm -rf .ssh` with the payload's cwd the home folder is allowed again (the old reading), so the second walk is what stops it (got %s %s)" % (d, why[:60]))
d, why = hook("rm .ssh/id_rsa", ROUTES["home"], extra={"AGENT_GUARD_CATDEL_PAYLOADROOT": "0"})
check(d == "allow", "S switch AGENT_GUARD_CATDEL_PAYLOADROOT=0 also takes the pcwd of r34ops away: `rm .ssh/id_rsa` is allowed again (got %s %s)" % (d, why[:60]))
d, why = hook("rm -rf .ssh", ROUTES["own"], extra={"AGENT_GUARD_CATDEL_PAYLOADROOT": "0"})
check(d == "allow", "S switch AGENT_GUARD_CATDEL_PAYLOADROOT=0 on the own route (the hook started in the project, payload = the project): `rm -rf .ssh` has no such folder there and is allowed, as without the switch (got %s %s)" % (d, why[:60]))
d, why = hook("rm -rf .ssh", (HOMEDIR, HOMEDIR, HOMEDIR), extra={"AGENT_GUARD_CATDEL_PAYLOADROOT": "0"})
check(d == "deny" and "catdel.D-cred" in why, "S the switch leaves the own route of the home folder alone: `rm -rf .ssh` run where the hook started is still a deny (got %s %s)" % (d, why[:60]))


# R35: r35ops.overwrite (OFF by default, AGENT_GUARD_R35_OVERWRITE=1) re-based the walker's folder on the hook process's cwd, so with CLAUDE_PROJECT_DIR set and the hook started elsewhere a relative file was read in the project
ROUTES["else_cpd_home"] = (ELSE, REPO, HOMEDIR)
ROUTES["else_cpd_repo"] = (ELSE, REPO, REPO)
R35 = {"AGENT_GUARD_R35_OVERWRITE": "1"}
d, why = hook("sed -i s/x/y/ notes.txt", (HOMEDIR, HOMEDIR, HOMEDIR), extra=R35)
check(d == "ask" and "r35ops.overwrite" in why, "R35 planted [own route, rule on] sed -i of a file in the home folder (outside the project) asks (got %s %s)" % (d, why[:70]))
d, why = hook("sed -i s/x/y/ notes.txt", ROUTES["else_cpd_home"], extra=R35)
check(d == "ask" and "r35ops.overwrite" in why, "R35 planted [else_cpd_home route, rule on] the same command asks (got %s %s)" % (d, why[:70]))
d, why = hook("sed -i s/x/y/ src/main.c", ROUTES["else_cpd_repo"], extra=R35)
check(d == "allow", "R35 clean [else_cpd_repo route, rule on] sed -i of a file inside the project is allowed (got %s %s)" % (d, why[:70]))
d, why = hook("sed -i s/x/y/ notes.txt", ROUTES["else_cpd_home"])
check(d == "allow", "R35 the rule is OFF by default: the same command with no switch is allowed (got %s %s)" % (d, why[:70]))

# M: mutation, in a copy of the engine
def build_mutant(name, module, code):
    dst = os.path.join(TMP, "engine_mut_" + name)
    os.makedirs(dst)
    for n in os.listdir(ROOT):
        src = os.path.join(ROOT, n)
        if n in ("tests", "__pycache__") or n.startswith("."):
            continue
        if n == "data":
            os.symlink(src, os.path.join(dst, n))
        elif os.path.isdir(src):
            shutil.copytree(src, os.path.join(dst, n), ignore=shutil.ignore_patterns("__pycache__"))
        else:
            shutil.copy2(src, os.path.join(dst, n))
    with open(os.path.join(dst, "modules", module), "a", encoding="utf-8") as f:
        f.write(code)
    return dst


m1 = build_mutant("root", "catdel.py", "\n_payload_root = lambda event: None\n")
for cmd in ("rm -rf .ssh", "rm *", "rm -rf ."):
    d, why = hook(cmd, ROUTES["home"], engine=m1)
    check(d == "allow" or "catdel." not in why, "M mutation (catdel._payload_root -> None): `%s` with the payload's cwd the home folder is not stopped by catdel (got %s %s)" % (cmd, d, why[:60]))
d, why = hook("ls . | xargs rm -rf", ROUTES["else"], engine=m1)
check(d == "allow", "M mutation (catdel._payload_root -> None): `ls . | xargs rm -rf` on the else route is allowed (got %s %s)" % (d, why[:60]))
m2 = build_mutant("pcwd", "catdel.py", "\npayload_cwds = lambda cmd, cwd, event, items: None\n")
for cmd in ("rm .ssh/id_rsa", "unlink .aws/credentials", "gio remove .ssh"):
    d, why = hook(cmd, ROUTES["home"], engine=m2)
    check(d == "allow", "M mutation (catdel.payload_cwds -> None): `%s` with the payload's cwd the home folder is allowed, so pcwd is what keeps it stopped (got %s %s)" % (cmd, d, why[:60]))
d, why = hook("sed -i s/x/y/ notes.txt", ROUTES["else_cpd_home"], engine=m2, extra=R35)
check(d == "allow", "M mutation (catdel.payload_cwds -> None): `sed -i s/x/y/ notes.txt` on the else_cpd_home route (rule on) is allowed (got %s %s)" % (d, why[:60]))
for cmd in ("rm -rf .ssh", "rm .ssh/id_rsa"):
    d, why = hook(cmd, ROUTES["home"])
    check(d in ("ask", "deny"), "M the real engine still stops `%s` after the mutated copies were built (got %s)" % (cmd, d))

# E: the base guards are not edited
PINS = {"engine/base_guard_v22.py": "93ddfcfcec4c6eabe582b16bbda6c70199817b0df41398c8e9467de152079759", "engine/base_guard_v30.py": "23034ba5654680da66ad257ac1a46abbb3a2b39495947c760560a05d0931fa01"}
for rel, want in PINS.items():
    p = os.path.join(REPO_ROOT, rel)
    if os.path.exists(p):
        check(sha(p) == want, "E %s is byte for byte the pinned file (sha256 %s...)" % (rel, want[:8]))
    else:
        print("  SKIPPED ON THIS HOST: E %s (not in this tree)" % rel)

print("PLANTED: %d rows x own route + divergent route; CLEAN: %d rows; false-stop rows 3; switch rows 4; r35ops rows 4; mutations: 2 copies, 9 rows" % (len(PLANTED), len(CLEAN)))
print("Blind to: a script file's text; a plain file removed by a relative name in the home folder (allowed on every route, own route included; no rule reads it); "
      "the hook started in the home folder with the command running in the project (v30's own walk reads `rm *`, `rm -f .` and `ls . | xargs rm -rf` as the home folder and stops them: a wrong stop, unchanged); the readers of r35ops.overwrite other than a relative argv target (off by default, rows R35 only); a variable or substitution v30 cannot read; the Write / Edit tools. Proven only on this machine (Python 3.14, macOS).")
print("SELF-TEST: %d passed, %d failed" % (len(P), len(F)))
sys.exit(1 if F else 0)
