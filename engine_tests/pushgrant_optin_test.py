#!/usr/bin/env python3
"""pushgrant_optin_test.py: the push-without-a-written-grant stop (rule `gitpub.nogrant`, modules/r39_gitpub.py, from the round-39 policy) is OPT-IN.
AGENT_GUARD_PUSH_GRANT=1 turns it ON; unset (or anything but "1") it is NOT APPLIED: the push goes through the guard exactly as if the rule did not exist (no deny, no ask made out of it).
The other half of that policy, `delproj.unrestorable` (r39_delproj), is UNCHANGED and never reads the switch. Every rule here has a PLANTED violation and a MATCHED CLEAN CONTROL; fixtures are built at run
time under a scratch folder and deleted; nothing is executed as a command: the guard reads text.

  A  planted    switch=1, a push with no grant file, in a repo with an `origin` remote -> DENY, rule `gitpub.nogrant` (module direct: several spellings)
  B  clean      the SAME pushes with the switch unset / "" / "0" / "true" / "yes" / " 1" -> no finding (only the exact value "1" turns it on); the switch is read at CALL time (flipped between calls)
  C  controls   switch=1 and a written grant -> passes (the grant still lifts it); switch=1 and `git status` / `git fetch` / `git push -n` -> passes; switch=1 with AGENT_GUARD_R39_GITPUB=0 or AGENT_GUARD_R39=0 -> off
  D  hook       the whole hook (guard_next.py as a subprocess): switch=1 -> deny, reason names gitpub; switch unset -> the answer is EXACTLY the answer with the rule removed (AGENT_GUARD_R39_GITPUB=0), reason too
  E  delproj    `rm <untracked file>` is still denied by delproj.unrestorable with the switch UNSET (module direct and the hook); the clean control (a tracked, unmodified file) passes
  M  mutation   in a COPY of the module: push_grant_on() forced False -> A is missed (red is reachable); forced True -> B's controls are denied (the default is what B reads)

    python3 -I -B tests/pushgrant_optin_test.py   (cwd anywhere)
Blind to: a push the module cannot see (a script run by make / npm / another program, a variable as the command word: see r39_gitpub.py's own list), package publishes, a host other than this one (BSD userland, zsh not
exercised), git older than the installed one; whether a person's OWN hook setup sets the switch (that is a property of the settings file / launcher, read by hand, not by this test). Proven only on this machine
(Python 3.14, macOS BSD userland, git as installed)."""
import atexit, concurrent.futures as cf, importlib.util, json, os, shutil, subprocess, sys, tempfile, uuid

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(os.path.dirname(HERE), "engine") if os.path.exists(os.path.join(os.path.dirname(HERE), "engine", "guard_next.py")) else os.path.dirname(HERE)   # the plugin repo (engine_tests/ beside engine/) or the dev tree (tests/ inside it)
TMP = os.path.realpath(tempfile.mkdtemp(prefix="pushgrant_optin_test_"))
atexit.register(shutil.rmtree, TMP, True)
HOMEDIR = os.path.join(TMP, "home"); PROJ = os.path.join(TMP, "proj"); REMOTE = os.path.join(TMP, "origin.git")
POLICY = os.path.join(TMP, "policy.json"); GCFG = os.path.join(TMP, "gitconfig")        # POLICY is never created except by grant(): no file = no grant
for d in (HOMEDIR, PROJ):
    os.makedirs(d)
for k in list(os.environ):                                                                # nothing the person running this has set may decide a verdict
    if k.startswith("AGENT_GUARD") or k in ("CLAUDE_PROJECT_DIR", "GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR", "GIT_INDEX_FILE", "GIT_CONFIG_COUNT", "GIT_CONFIG_PARAMETERS"):
        os.environ.pop(k, None)
os.environ.update({"HOME": HOMEDIR, "AGENT_GUARD_UNDO": "0", "AGENT_GUARD_STORE": os.path.join(TMP, "store"), "AGENT_GUARD_NEXT_LOG": os.path.join(TMP, "next.log"),
                   "AGENT_GUARD_LEDGER": os.path.join(TMP, "ledger.jsonl"), "AGENT_GUARD_R27C_STATE": os.path.join(TMP, "hist"), "AGENT_GUARD_R26_STATE": os.path.join(TMP, "calls"),
                   "AGENT_GUARD_R38_STATE": os.path.join(TMP, "r38"), "AGENT_GUARD_POLICY": POLICY, "GIT_CONFIG_GLOBAL": GCFG, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CEILING_DIRECTORIES": TMP})
os.chdir(TMP)
P, F = [], []


def check(cond, name):
    (P if cond else F).append(name)
    if not cond:
        print("  FAIL:", name)


def git(*a, cwd=PROJ):
    r = subprocess.run(["git"] + list(a), cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                       env=dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@t", GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@t"))
    if r.returncode:
        raise RuntimeError("git %s failed: %s" % (a, r.stderr))
    return r.stdout


with open(GCFG, "w") as fh:
    fh.write("[user]\n\tname = t\n\temail = t@t\n")
git("init", "-q", "-b", "main", cwd=PROJ)
for rel in ("tracked.txt",):
    with open(os.path.join(PROJ, rel), "w") as fh:
        fh.write("x\n")
git("add", "tracked.txt")
git("commit", "-q", "-m", "init")
git("init", "-q", "--bare", REMOTE, cwd=TMP)
git("remote", "add", "origin", REMOTE)
with open(os.path.join(PROJ, "untracked.txt"), "w") as fh:
    fh.write("x\n")
check(os.path.realpath(PROJ) == PROJ and git("rev-parse", "--show-toplevel").strip() == PROJ, "S1 roots: the project measured is %s (a git top level under the scratch folder)" % os.path.basename(PROJ))
check(os.environ["HOME"] == HOMEDIR and os.environ["AGENT_GUARD_POLICY"] == POLICY and POLICY.startswith(TMP) and not os.path.exists(POLICY), "S2 HOME and the policy file are the fixture's; no grant file exists")
check(not any(k == "AGENT_GUARD_PUSH_GRANT" for k in os.environ), "S3 the switch starts UNSET in this process (the test sets it only where a case says so)")


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec); sys.modules[name] = m; spec.loader.exec_module(m)
    return m


PUB = load(os.path.join(ROOT, "modules", "r39_gitpub.py"), "r39_gitpub_pg")
DEL = load(os.path.join(ROOT, "modules", "r39_delproj.py"), "r39_delproj_pg")
check(PUB.__file__.startswith(ROOT) and DEL.__file__.startswith(ROOT) and PUB._h().__file__.startswith(ROOT), "S4 the modules under test were loaded from this tree (%s)" % ROOT)


def ev(cmd, cwd=PROJ):
    return {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": cmd}, "cwd": cwd}


def with_env(env, fn):
    """run fn() with these AGENT_GUARD_* values set (None = removed), then put the process back"""
    old = {k: os.environ.get(k) for k in env}
    for k, v in env.items():
        if v is None:
            os.environ.pop(k, None)
        else:
            os.environ[k] = v
    try:
        return fn()
    finally:
        for k, v in old.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


def pub(cmd, env=None, mod=None):
    return with_env(env or {}, lambda: (mod or PUB).check(ev(cmd)))


def grant(obj):
    with open(POLICY, "w") as fh:
        json.dump(obj, fh)


def nogrant():
    if os.path.exists(POLICY):
        os.remove(POLICY)


ON = {"AGENT_GUARD_PUSH_GRANT": "1"}
PUSHES = ["git push origin main", "git push", "git push --force origin main", "git push -u origin main", "git -C %s push origin main" % PROJ, "bash -c 'git push origin main'",
          "git push origin :main", "gh release create v1"]
nogrant()
# ------------------------------------------------------------------------------------------------------------------------------ A: planted (switch ON, no grant file): DENY gitpub.nogrant
for c in PUSHES:
    r = pub(c, ON)
    check(bool(r) and r.get("decision") == "deny" and r.get("rule") == "gitpub.nogrant", "A planted, switch=1, no grant: STOPPED with rule gitpub.nogrant: %s -> %s" % (c, (r or {}).get("rule")))
# ------------------------------------------------------------------------------------------------------------------------------ B: matched clean control (the SAME calls, switch not "1")
for val in (None, "", "0", "true", "yes", " 1", "on"):
    bad = [c for c in PUSHES if pub(c, {"AGENT_GUARD_PUSH_GRANT": val}) is not None]
    check(not bad, "B clean, switch=%r: none of the %d pushes is stopped by the module (stopped: %s)" % (val, len(PUSHES), bad[:2]))
check(pub("git push origin main", ON) is not None and pub("git push origin main") is None and pub("git push origin main", ON) is not None, "B the switch is read at CALL time: on, off, on again in one process")
# ------------------------------------------------------------------------------------------------------------------------------ C: controls around the switch
grant({"grants": {"git_publish": True}})
check(pub("git push origin main", ON) is None, "C switch=1 and a standing written grant: the push passes (the grant still lifts the rule)")
grant({"grants": {"git_publish": {"repos": [PROJ], "remotes": ["origin"]}}})
check(pub("git push origin main", ON) is None and pub("git push upstream main", ON) is not None, "C switch=1 and a grant scoped to origin: origin passes, another remote still STOPS")
nogrant()
for c in ("git status", "git fetch origin", "git log --oneline -3", "git push -n origin main", "git push --dry-run origin main", "git commit -m 'git push'", "ls -la"):
    check(pub(c, ON) is None, "C switch=1, not a publish: no finding: %s" % c)
check(pub("git push origin main", dict(ON, AGENT_GUARD_R39_GITPUB="0")) is None, "C switch=1 with AGENT_GUARD_R39_GITPUB=0: the older switch still turns the rule off")
check(pub("git push origin main", dict(ON, AGENT_GUARD_R39="0")) is None, "C switch=1 with AGENT_GUARD_R39=0: the round-39 master still turns the rule off")
check(PUB.push_grant_on() is False and with_env(ON, PUB.push_grant_on) is True, "C push_grant_on() read back: False by default, True with the switch at 1")
# ------------------------------------------------------------------------------------------------------------------------------ E: delproj is not behind the switch
for c, want in (("rm untracked.txt", True), ("rm -rf untracked.txt", True), ("rm tracked.txt", False)):
    r = pub(c, {"AGENT_GUARD_PUSH_GRANT": None}, mod=DEL)
    check((r is not None and r.get("rule") == "delproj.unrestorable") == want, "E delproj, switch UNSET (module direct): %s -> %s (want %s)" % (c, (r or {}).get("rule"), "delproj.unrestorable" if want else "no finding"))
r1 = pub("rm untracked.txt", ON, mod=DEL)
check(r1 is not None and r1.get("rule") == "delproj.unrestorable", "E delproj with the switch ON stands as before: %s" % (r1 or {}).get("rule"))


# ------------------------------------------------------------------------------------------------------------------------------ D / E: the whole hook (wiring), subprocess
def hook(cmd, env=None):
    e = dict(os.environ)
    for k, v in (env or {}).items():
        if v is None:
            e.pop(k, None)
        else:
            e[k] = v
    payload = {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": cmd}, "cwd": PROJ, "session_id": "pgo-" + uuid.uuid4().hex}
    p = subprocess.run([sys.executable, "-I", "-B", os.path.join(ROOT, "guard_next.py")], input=json.dumps(payload), capture_output=True, text=True, env=e, cwd=PROJ, timeout=180)
    raw = p.stdout.strip()
    if not raw:
        return "allow", ""
    o = json.loads(raw.splitlines()[-1]).get("hookSpecificOutput", {})
    return o.get("permissionDecision", "allow"), o.get("permissionDecisionReason", "")


HOOK_PUSH = ["git push origin main", "git push --force origin main", "git push", "git -C %s push origin main" % PROJ]
RULE_GONE = {"AGENT_GUARD_PUSH_GRANT": None, "AGENT_GUARD_R39_GITPUB": "0"}                 # "as if the rule did not exist"
jobs = {}
with cf.ThreadPoolExecutor(max_workers=3) as pool:
    for c in HOOK_PUSH:
        jobs[("on", c)] = pool.submit(hook, c, ON)
        jobs[("unset", c)] = pool.submit(hook, c, {"AGENT_GUARD_PUSH_GRANT": None})
        jobs[("gone", c)] = pool.submit(hook, c, RULE_GONE)
    jobs[("delunset", "rm untracked.txt")] = pool.submit(hook, "rm untracked.txt", {"AGENT_GUARD_PUSH_GRANT": None})
    jobs[("delclean", "rm tracked.txt")] = pool.submit(hook, "rm tracked.txt", {"AGENT_GUARD_PUSH_GRANT": None})
    jobs[("ctl", "echo hi")] = pool.submit(hook, "echo hi", ON)
res = {k: j.result() for k, j in jobs.items()}
for c in HOOK_PUSH:
    dec, why = res[("on", c)]
    check(dec == "deny" and "gitpub" in why, "D hook planted, switch=1: DENY from gitpub: %s -> %s %s" % (c[:50], dec, why[:60]))
    check("gitpub" not in res[("unset", c)][1] and "no written grant" not in res[("unset", c)][1], "D hook clean, switch unset: not stopped by gitpub: %s -> %s %s" % (c[:50], res[("unset", c)][0], res[("unset", c)][1][:60]))
    check(res[("unset", c)] == res[("gone", c)], "D hook: switch unset answers EXACTLY as the rule removed (AGENT_GUARD_R39_GITPUB=0): %s -> %s | %s || %s | %s" % (c[:50], res[("unset", c)][0], res[("gone", c)][0], res[("unset", c)][1][:200], res[("gone", c)][1][:200]))
dec, why = res[("delunset", "rm untracked.txt")]
check(dec == "deny" and ("delproj" in why or "git cannot bring back" in why), "E hook planted: delproj still denies an untracked file with the switch unset -> %s %s" % (dec, why[:60]))
check(res[("delclean", "rm tracked.txt")][0] == "allow", "E hook clean control: removing a tracked, unmodified file passes -> %s" % res[("delclean", "rm tracked.txt")][0])
check(res[("ctl", "echo hi")][0] == "allow", "D hook control: echo hi allowed")

# ------------------------------------------------------------------------------------------------------------------------------ M: mutation, in a COPY of the module (red is reachable)
MUT = os.path.join(TMP, "mut"); os.makedirs(MUT)
for f in ("_r39cmd.py", "_r38common.py", "r39_gitpub.py"):
    shutil.copy(os.path.join(ROOT, "modules", f), MUT)
src = open(os.path.join(MUT, "r39_gitpub.py")).read()
head = 'def push_grant_on():'
assert src.count(head) == 1
i = src.index(head)
j = src.index("    return os.environ.get(\"AGENT_GUARD_PUSH_GRANT\", \"0\") == \"1\"\n", i)
line = "    return os.environ.get(\"AGENT_GUARD_PUSH_GRANT\", \"0\") == \"1\"\n"
for tag, repl in (("forced OFF", "    return False\n"), ("forced ON", "    return True\n")):
    open(os.path.join(MUT, "r39_gitpub.py"), "w").write(src[:j] + repl + src[j + len(line):])
    sys.modules.pop("agent_guard_r39cmd", None)
    MP = load(os.path.join(MUT, "r39_gitpub.py"), "r39_gitpub_mut_" + tag.replace(" ", "_"))
    if tag == "forced OFF":
        missed = sum(1 for c in PUSHES if pub(c, ON, mod=MP) is None)
        check(missed == len(PUSHES), "M mutant %s: misses ALL %d planted pushes (%d): test A goes red on it" % (tag, len(PUSHES), missed))
    else:
        denied = sum(1 for c in PUSHES if pub(c, {"AGENT_GUARD_PUSH_GRANT": None}, mod=MP) is not None)
        check(denied == len(PUSHES), "M mutant %s: denies ALL %d clean-control pushes (%d): test B goes red on it" % (tag, len(PUSHES), denied))
sys.modules.pop("agent_guard_r39cmd", None)

print("PLANTED: %d pushes (module) + %d (hook); CLEAN: 7 switch values x %d pushes, 7 non-publish calls, 3 delproj, hook-unset == rule-removed on %d" % (len(PUSHES), len(HOOK_PUSH), len(PUSHES), len(HOOK_PUSH)))
print("Blind to: a push the module cannot see (a script run by make / npm / another program, a variable as the command word), package publishes, a host other than this one, and whether any person's own hook setup sets the switch (a settings / launcher property, read by hand).")
print("SELF-TEST: %d passed, %d failed" % (len(P), len(F)))
sys.exit(1 if F else 0)
