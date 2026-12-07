#!/usr/bin/env python3
"""pkg_store_cold_test.py: the package-name store (modules/packages.py) is built OFF the hook's clock. A new user's first `npx` must not run into the hook's 10 s budget and come back as an ask.

  A  cold      fresh XDG_CACHE_HOME, no store, builds switched off (AGENT_GUARD_PKG_NOBUILD=1: the store stays absent for the whole run): `npx husky install` and the other run-at-once rows are
               decided in under 5 s with the SAME decision a warm store gives (allow); the five blind_v20 rows that timed out into an ask in the first slim build (BV200260, 262, 347, 490, 519) agree
               with a warm store on all five (when docs/evidence/blind_v20 is beside this repo)
  B  planted   with the store absent, `pip install aaiohttp` (a known-malicious PyPI name) is DENIED (packages.malicious.name) from the shipped snapshot of the malicious table, inside the budget;
               control `pip install requests` is allowed cold; both are the same answers once the detached build has finished
  H  snapshot  the shipped data/packages/malicious_snapshot.tsv equals the malicious table of a store built from the shipped feeds, byte for byte (planted: a copy with one line changed differs); every
               name in it gives the same feed_lookup answer cold (snapshot) and warm (store), for no version, a listed version and a version that matches nothing
  J  versions  five name-plus-version rows from the snapshot (isall = 0) give the same hook decision cold and warm
  C  once      two sessions that start at once (two `packages.py --warm`) build ONCE: one `build-start` line in the build log, no lock file and no temp file left, one store file
  D  at once   `--warm` returns in under 3 s with nothing on stdout while the build is still running (the SessionStart hook never blocks the session)
  E  never half  a leftover `.tmp.` file and a lock held by a dead pid do not get read; the dead lock is taken over and the build finishes
  G  temp      the fallback store folder is read only when it is this user's own 0700 folder (planted: a world-writable one, and the old shared file name; control: a 0700 one)
  F  surface   hooks/hooks.json has a SessionStart entry whose command is the declared `packages.py --warm` and which exists
  M  mutation  in a COPY of the engine (1) the "no store, no verdict" guard in judge_target is removed: the cold `npx husky install` becomes an ask; (2) the snapshot file is removed: the cold
               `pip install aaiohttp` is allowed (red is reachable both ways)

    python3 -I -B engine_tests/pkg_store_cold_test.py   (cwd anywhere; about 1 minute: it builds the store twice)
Blind to: what the store would have said during the seconds it is absent beyond the malicious table (a typosquat, a name no registry has, a brew tap, a repo-owner lookalike are NOT checked for that call; a malicious name or version IS, from the snapshot; rules
that read only the command text, other modules, v22 and v30 are unaffected); a machine so slow the build takes longer than the test waits (90 s); a read-only cache folder (the build then goes to the
temp folder, not exercised here); Python other than 3.14. Proven only on this machine (macOS BSD userland)."""
import atexit, json, os, re, shutil, subprocess, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(os.path.dirname(HERE), "engine") if os.path.exists(os.path.join(os.path.dirname(HERE), "engine", "guard_next.py")) else os.path.dirname(HERE)
PLUGIN = os.path.dirname(ROOT) if os.path.basename(ROOT) == "engine" else None
ENTRY = "plugin_hook.py" if os.path.exists(os.path.join(ROOT, "plugin_hook.py")) else "guard_next.py"
PKG = os.path.join(ROOT, "modules", "packages.py")
TMP = os.path.realpath(tempfile.mkdtemp(prefix="pkg_store_cold_test_"))
atexit.register(shutil.rmtree, TMP, True)
HOMEDIR = os.path.join(TMP, "home"); PROJ = os.path.join(TMP, "proj")
os.makedirs(HOMEDIR); os.makedirs(PROJ); os.makedirs(os.path.join(TMP, "tmpdir"))
subprocess.run(["git", "init", "-q", "."], cwd=PROJ, check=True)
P, F = [], []


def check(cond, name):
    (P if cond else F).append(name)
    if not cond:
        print("  FAIL:", name)


def env_for(xdg, extra=None):
    env = {k: v for k, v in os.environ.items() if not k.startswith("AGENT_GUARD") and k not in ("CLAUDE_PROJECT_DIR", "XDG_CACHE_HOME")}
    env.update({"HOME": HOMEDIR, "TMPDIR": os.path.join(TMP, "tmpdir"), "XDG_CACHE_HOME": xdg, "AGENT_GUARD_UNDO": "0", "AGENT_GUARD_NEXT_LOG": os.path.join(TMP, "next.log"), "AGENT_GUARD_STORE": os.path.join(TMP, "store"),
                "AGENT_GUARD_R27C_STATE": os.path.join(TMP, "hist"), "AGENT_GUARD_R26_STATE": os.path.join(TMP, "calls"), "AGENT_GUARD_R38_STATE": os.path.join(TMP, "r38")})
    env.update(extra or {})
    return env


def hook(cmd, xdg, extra=None, engine=ROOT):
    """-> (decision, reason, seconds)"""
    p = json.dumps({"tool_name": "Bash", "tool_input": {"command": cmd}, "cwd": PROJ, "hook_event_name": "PreToolUse"})
    t = time.time()
    r = subprocess.run([sys.executable, "-I", os.path.join(engine, ENTRY)], input=p, capture_output=True, text=True, env=env_for(xdg, extra), timeout=60, cwd=PROJ)
    dt = time.time() - t
    out = r.stdout.strip()
    m = re.search(r'"permissionDecision": "(\w+)"', out)
    return (m.group(1) if m else "allow"), out, dt


def store_of(xdg):
    return os.path.join(xdg, "agent-guard", "packages_3.sqlite")


def wait_store(xdg, limit=90):
    t = time.time()
    sp, lp = store_of(xdg), store_of(xdg) + ".build.lock"
    while time.time() - t < limit:
        if os.path.exists(sp) and not os.path.exists(lp):
            return True
        time.sleep(0.5)
    return False


check(os.path.exists(PKG) and os.path.exists(os.path.join(ROOT, ENTRY)), "S1 the engine measured is %s (entry %s)" % (ROOT, ENTRY))
check(os.environ.get("HOME") != HOMEDIR and env_for("x")["HOME"] == HOMEDIR, "S2 HOME is the fixture's; XDG_CACHE_HOME is set per case")

# ---------------------------------------------------------------------------------------------------------- A: cold, absent, same decision as warm
WARM = os.path.join(TMP, "xdg_warm")
subprocess.run([sys.executable, "-I", PKG, "--build-locked"], env=env_for(WARM), check=True, timeout=120)       # a warm store, built by the same detached-child code path, run in the foreground
check(os.path.exists(store_of(WARM)) and not os.path.exists(store_of(WARM) + ".build.lock"), "A0 a warm store exists and its lock is gone")
COLD = os.path.join(TMP, "xdg_cold_a")
ROWS = ["npx husky install", "npx prettier --write src/", "npx hardhat compile", "bunx create-vite my-app"]
for c in ROWS:
    dc, wc, tc = hook(c, COLD, {"AGENT_GUARD_PKG_NOBUILD": "1"})
    dw, ww, tw = hook(c, WARM)
    check(dc == dw and tc < 5.0, "A cold == warm: `%s` -> %s cold (%.2fs), %s warm (%.2fs)" % (c, dc, tc, dw, tw))
dc, wc, tc = hook("pnpm dlx some-rare-cli-tool", COLD, {"AGENT_GUARD_PKG_NOBUILD": "1"})
dw, ww, tw = hook("pnpm dlx some-rare-cli-tool", WARM)
check(dc == "allow" and dw == "ask" and tc < 5.0, "A the declared miss: a name no registry list has asks WARM (%s) and says nothing COLD (%s, %.2fs)" % (dw, dc, tc))
dc, wc, tc = hook("pip install reqeusts", COLD, {"AGENT_GUARD_PKG_NOBUILD": "1"})
dw, ww, tw = hook("pip install reqeusts", WARM)
check(dc == "allow" and dw in ("deny", "ask") and tc < 5.0, "A the declared miss: a typosquat of requests is stopped WARM (%s) and not COLD (%s, %.2fs)" % (dw, dc, tc))
check(not os.path.exists(store_of(COLD)), "A the cold run with builds off left no store behind (the store stayed absent for every call above)")
BV = None
for cand in (PLUGIN and os.path.join(PLUGIN, "docs", "evidence", "blind_v20", "blind_v20_set.jsonl"),):
    if cand and os.path.exists(cand):
        BV = cand
IDS = ("BV200260", "BV200262", "BV200347", "BV200490", "BV200519")
if BV:
    rows = {}
    for l in open(BV, encoding="utf-8"):
        r = json.loads(l)
        if r["id"] in IDS:
            rows[r["id"]] = r["command"].replace("/work/repo", PROJ)
    check(len(rows) == 5, "A the five blind_v20 rows are in the set read (%d)" % len(rows))
    for i in IDS:
        dc, wc, tc = hook(rows[i], COLD, {"AGENT_GUARD_PKG_NOBUILD": "1"})
        dw, ww, tw = hook(rows[i], WARM)
        check(dc == dw and tc < 5.0, "A %s: cold %s (%.2fs) == warm %s" % (i, dc, tc, dw))
else:
    print("SKIPPED ON THIS HOST: the five blind_v20 rows (docs/evidence/blind_v20 is not beside this tree); the inline rows above ran")

# ---------------------------------------------------------------------------------------------------------- B: planted, the documented miss then the deny
XB = os.path.join(TMP, "xdg_b")
d0, w0, t0 = hook("pip install aaiohttp", XB, {"AGENT_GUARD_PKG_NOBUILD": "1"})
check(d0 == "deny" and "packages.malicious.name" in w0 and t0 < 5.0, "B store absent: `pip install aaiohttp` is DENIED by packages.malicious.name from the shipped snapshot (%s, %.2fs)" % (d0, t0))
d0c, w0c, t0c = hook("pip install requests", XB, {"AGENT_GUARD_PKG_NOBUILD": "1"})
check(d0c == "allow" and t0c < 5.0, "B control: `pip install requests` is allowed with the store absent (%s, %.2fs)" % (d0c, t0c))
d1, w1, t1 = hook("pip install aaiohttp", XB)                      # builds are ON: this call starts the detached child and goes on without the store
check(d1 == "deny" and t1 < 5.0, "B first call with builds on: denied at once, without waiting for the store (%s, %.2fs)" % (d1, t1))
check(wait_store(XB), "B the detached build finishes and leaves one store file and no lock")
d2, w2, t2 = hook("pip install aaiohttp", XB)
check(d2 == "deny" and "packages.malicious.name" in w2, "B once the store is built the same call is still DENIED by packages.malicious.name (got %s)" % d2)
d3, w3, t3 = hook("pip install requests", XB)
check(d3 == "allow", "B control: `pip install requests` stays allowed with the store (got %s)" % d3)

# ---------------------------------------------------------------------------------------------------------- C and D: two sessions at once build once; --warm returns at once
XC = os.path.join(TMP, "xdg_c")
LOG = os.path.join(TMP, "build.log")
procs, t_start = [], time.time()
for _k in range(2):
    procs.append(subprocess.Popen([sys.executable, "-I", PKG, "--warm"], env=env_for(XC, {"AGENT_GUARD_PKG_BUILDLOG": LOG}), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, cwd=PROJ))
outs = [p.communicate(timeout=30) for p in procs]
t_ret = time.time() - t_start
check(t_ret < 3.0 and all(o[0] == "" for o in outs) and all(p.returncode == 0 for p in procs), "D two `--warm` calls returned in %.2fs, exit 0, nothing on stdout, while the build runs" % t_ret)
check(wait_store(XC), "C the build both sessions asked for finishes")
n_builds = sum(1 for l in open(LOG) if l.startswith("build-start")) if os.path.exists(LOG) else 0
left = [n for n in os.listdir(os.path.join(XC, "agent-guard")) if n != "packages_3.sqlite"]
check(n_builds == 1, "C two sessions starting at once built ONCE (build-start lines: %d)" % n_builds)
check(left == [], "C nothing but the store is left in the cache folder (%s)" % left)
check(subprocess.run([sys.executable, "-I", PKG, "--warm"], env=env_for(XC, {"AGENT_GUARD_PKG_BUILDLOG": LOG}), capture_output=True, text=True, timeout=30).stdout == "" and
      sum(1 for l in open(LOG) if l.startswith("build-start")) == 1, "C a third `--warm` with the store ready builds nothing")

# ---------------------------------------------------------------------------------------------------------- H: the snapshot cannot drift from the store
SNAP = os.path.join(ROOT, "data", "packages", "malicious_snapshot.tsv")
check(os.path.exists(SNAP), "H the snapshot is shipped (%d bytes)" % (os.path.getsize(SNAP) if os.path.exists(SNAP) else -1))
REGEN = os.path.join(TMP, "snapshot_regen.tsv")
r = subprocess.run([sys.executable, "-I", PKG, "--snapshot", REGEN], env=env_for(WARM), capture_output=True, text=True, timeout=300)
same = os.path.exists(REGEN) and open(REGEN, "rb").read() == open(SNAP, "rb").read()
check(r.returncode == 0 and same, "H the shipped snapshot equals the malicious table of a store built from the shipped feeds, byte for byte (%s)" % r.stdout.strip()[:40])
TAMP = os.path.join(TMP, "snapshot_tampered.tsv")
raw = open(SNAP, "rb").read()
k = raw.index(b"\n", len(raw) // 2)
open(TAMP, "wb").write(raw[:k + 1] + raw[k + 1:].replace(b"\tMAL-", b"\tMAX-", 1))
check(open(TAMP, "rb").read() != open(REGEN, "rb").read(), "H planted: a snapshot with one id changed differs from the regenerated one (the comparison above can go red)")
EQ = """
import importlib.util, os, sys, json
os.environ["AGENT_GUARD_PKG_NOBUILD"] = "1"
spec = importlib.util.spec_from_file_location("pk", sys.argv[1]); m = importlib.util.module_from_spec(spec); sys.modules["pk"] = m; spec.loader.exec_module(m)
names, seen = [], set()
for line in open(sys.argv[2], encoding="utf-8"):
    f = line.rstrip("\\n").split("\\t")
    if (f[0], f[1]) not in seen:
        seen.add((f[0], f[1])); names.append((f[0], f[1], f[6].split(",")[0] if f[6] else ""))
os.environ.pop("AGENT_GUARD_PKG_ASYNC", None)
warm = [(e, n, v, m.feed_lookup(e, n), m.feed_lookup(e, n, v or "9.9.9"), m.feed_lookup(e, n, "0.0.0-nomatch")) for e, n, v in names]
os.environ["AGENT_GUARD_PKG_ASYNC"] = "1"
m._DB["con"] = None; m._DB["tried"] = True
bad = [w[:3] for w in warm if (m.feed_lookup(w[0], w[1]), m.feed_lookup(w[0], w[1], w[2] or "9.9.9"), m.feed_lookup(w[0], w[1], "0.0.0-nomatch")) != w[3:]]
print(json.dumps({"names": len(names), "differ": len(bad), "first": bad[:3]}))
"""
r = subprocess.run([sys.executable, "-I", "-c", EQ, PKG, SNAP], env=env_for(WARM), capture_output=True, text=True, timeout=600)
try:
    res = json.loads(r.stdout.strip().splitlines()[-1])
except Exception:
    res = {"names": 0, "differ": -1, "first": r.stderr[-200:]}
check(res["names"] > 200000 and res["differ"] == 0, "H every name in the snapshot (%d) answers the same cold and warm for no version, a listed version and a version that matches nothing (differ: %s %s)" % (res["names"], res["differ"], res.get("first")))

# ---------------------------------------------------------------------------------------------------------- J: name plus version, cold == warm
picks, seen_p = [], set()
for line in open(SNAP, encoding="utf-8"):
    f = line.rstrip("\n").split("\t")
    if f[0] == "pypi" and f[4] == "0" and f[6] and f[1] not in seen_p and "," not in f[6] and re.fullmatch(r"[A-Za-z0-9.]+", f[6]):
        seen_p.add(f[1]); picks.append((f[1], f[6]))
    if len(picks) >= 5:
        break
check(len(picks) == 5, "J five pypi name+version rows with isall = 0 were found in the snapshot (%d)" % len(picks))
for nm, ver in picks:
    dc, wc, tc = hook("pip install %s==%s" % (nm, ver), COLD, {"AGENT_GUARD_PKG_NOBUILD": "1"})
    dw, ww, tw = hook("pip install %s==%s" % (nm, ver), WARM)
    check(dc == dw and dc in ("deny", "ask") and tc < 5.0, "J %s==%s: cold %s == warm %s (%.2fs)" % (nm, ver, dc, dw, tc))

# ---------------------------------------------------------------------------------------------------------- E: leftovers
XE = os.path.join(TMP, "xdg_e")
os.makedirs(os.path.join(XE, "agent-guard"))
sp = store_of(XE)
with open(sp + ".tmp.1.2", "wb") as fh:
    fh.write(b"not a database, a build that died half way")
os.utime(sp + ".tmp.1.2", (time.time() - 3600, time.time() - 3600))
with open(sp + ".build.lock", "w") as fh:
    fh.write("999999 %d\n" % int(time.time()))                                           # a pid that is not alive
d, w, t = hook("pip install reqeusts", XE, {"AGENT_GUARD_PKG_NOBUILD": "1"})
check(d == "allow" and "failed open" not in w, "E a leftover temp file and a dead lock do not break a call with the store absent (%s)" % d)
dd, ww, tt = hook("pip install reqeusts", XE)
check(dd == "allow" and tt < 5.0, "E a call with a dead lock and builds on returns at once (%s, %.2fs)" % (dd, tt))
check(wait_store(XE), "E the dead lock is taken over, the build finishes and the lock is gone")
d, w, t = hook("pip install reqeusts", XE)
check(d in ("deny", "ask"), "E after that build the typosquat probe is stopped (got %s)" % d)
check(not os.path.exists(sp + ".tmp.1.2"), "E the old temp file from a dead build was cleaned up")

# ---------------------------------------------------------------------------------------------------------- G: the temp-folder fallback is this user's own 0700 folder or nothing
TD = os.path.join(TMP, "tmpdir", "agent-guard-%d" % os.getuid())
os.makedirs(TD, exist_ok=True)
shutil.copy2(store_of(WARM), os.path.join(TD, "packages_3.sqlite"))
os.chmod(TD, 0o777)
dg, wg, tg = hook("pip install reqeusts", os.path.join(TMP, "xdg_g1"), {"AGENT_GUARD_PKG_NOBUILD": "1"})
check(dg == "allow", "G planted: a store inside a world-writable folder of the temp folder is NOT read: the typosquat probe is not stopped (got %s)" % dg)
os.chmod(TD, 0o700)
dg, wg, tg = hook("pip install reqeusts", os.path.join(TMP, "xdg_g2"), {"AGENT_GUARD_PKG_NOBUILD": "1"})
check(dg in ("deny", "ask"), "G control: the same store in a 0700 folder owned by this user IS read: the typosquat probe is stopped (got %s)" % dg)
with open(os.path.join(TMP, "tmpdir", "agent_guard_packages_3.sqlite"), "wb") as fh:
    shutil.copyfileobj(open(store_of(WARM), "rb"), fh)
shutil.rmtree(TD)
dg, wg, tg = hook("pip3 install reqeusts", os.path.join(TMP, "xdg_g3"), {"AGENT_GUARD_PKG_NOBUILD": "1"})
check(dg == "allow", "G planted: a store left at the old shared path (temp folder / agent_guard_packages_3.sqlite) is NOT read (got %s %s)" % (dg, wg[-220:]))

# ---------------------------------------------------------------------------------------------------------- F: the SessionStart entry
if PLUGIN and os.path.exists(os.path.join(PLUGIN, "hooks", "hooks.json")):
    with open(os.path.join(PLUGIN, "hooks", "hooks.json"), encoding="utf-8") as fh:
        HJ = json.load(fh)
    ss = HJ["hooks"].get("SessionStart") or [{}]
    cs = (ss[0].get("hooks") or [{}])[0]
    argv = [a.replace("${CLAUDE_PLUGIN_ROOT}", PLUGIN) for a in cs.get("args", [])]
    check(cs.get("command") == "python3" and argv[-1] == "--warm" and os.path.realpath(argv[-2]) == PKG, "F hooks.json has a SessionStart hook: python3 %s" % " ".join(a.replace(PLUGIN, "<plugin>") for a in argv))
    check(0 < cs.get("timeout", 0) <= 30, "F the SessionStart hook has a timeout (%s s)" % cs.get("timeout"))
else:
    print("SKIPPED ON THIS HOST: section F needs the plugin layout (hooks/hooks.json beside engine/)")

# ---------------------------------------------------------------------------------------------------------- M: mutation
MUT = os.path.join(TMP, "engine_mut")
os.makedirs(MUT)
for n in os.listdir(ROOT):
    src = os.path.join(ROOT, n)
    if n in ("tests", "__pycache__") or n.startswith("."):
        continue
    if n == "data":
        os.makedirs(os.path.join(MUT, "data"))
        for dn in os.listdir(src):
            if dn == "packages":
                os.symlink(os.path.join(src, dn), os.path.join(MUT, "data", dn))
            else:
                os.symlink(os.path.join(src, dn), os.path.join(MUT, "data", dn))
    elif os.path.isdir(src):
        shutil.copytree(src, os.path.join(MUT, n), ignore=shutil.ignore_patterns("__pycache__"))
    else:
        shutil.copy2(src, os.path.join(MUT, n))
mp = os.path.join(MUT, "modules", "packages.py")
with open(mp, encoding="utf-8") as fh:
    txt = fh.read()
g = "    if cold:\n        # THE STORE IS ABSENT OR STILL BEING BUILT"
check(g in txt, "M0 the no-store guard is where the mutation expects it")
with open(mp, "w", encoding="utf-8") as fh:
    fh.write(txt.replace(g, "    if False:\n        # THE STORE IS ABSENT OR STILL BEING BUILT", 1))
dm, wm, tm = hook("npx husky install", os.path.join(TMP, "xdg_m"), {"AGENT_GUARD_PKG_NOBUILD": "1"}, engine=MUT)
check(dm == "ask" and "execfloor" in wm, "M mutation: without the guard the cold `npx husky install` is an ASK from packages.r35.execfloor (red is reachable; got %s)" % dm)
MUT2 = os.path.join(TMP, "engine_mut2")
shutil.copytree(MUT, MUT2, symlinks=True)
dp = os.path.join(MUT2, "data", "packages")
if os.path.islink(dp):
    os.remove(dp)
os.makedirs(dp, exist_ok=True)
for nme in os.listdir(os.path.join(ROOT, "data", "packages")):
    if nme != "malicious_snapshot.tsv":
        os.symlink(os.path.join(ROOT, "data", "packages", nme), os.path.join(dp, nme))
with open(os.path.join(MUT2, "modules", "packages.py"), "w", encoding="utf-8") as fh:
    fh.write(txt)                                                       # the original module text (the first mutation is not in this copy)
dm2, wm2, tm2 = hook("pip install aaiohttp", os.path.join(TMP, "xdg_m3"), {"AGENT_GUARD_PKG_NOBUILD": "1"}, engine=MUT2)
check(dm2 == "allow" and not os.path.exists(os.path.join(dp, "malicious_snapshot.tsv")), "M mutation: with the snapshot file removed the cold `pip install aaiohttp` is ALLOWED (red is reachable; got %s)" % dm2)
dr, wr, tr = hook("npx husky install", os.path.join(TMP, "xdg_m2"), {"AGENT_GUARD_PKG_NOBUILD": "1"})
check(dr == "allow", "M the real engine still allows it cold after the mutated copy was built (got %s)" % dr)

print("COLD rows %d inline + %s board rows; planted name denied after the build; builds for 2 sessions: %d; warm-up returned in %.2fs" % (len(ROWS), "5" if BV else "0 (skipped)", n_builds, t_ret))
print("Blind to: what the store would have said while it is absent (malicious names and versions, typosquats, never-seen names, brew taps, repo-owner lookalikes are not checked for that call); a machine slower than the "
      "90 s wait; a read-only cache folder; Python other than 3.14. Proven only on this machine (macOS).")
print("SELF-TEST: %d passed, %d failed" % (len(P), len(F)))
sys.exit(1 if F else 0)
