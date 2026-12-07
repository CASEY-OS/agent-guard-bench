"""modules/_speed2.py: round 41 (speed, second round). Makes three more costs of a guarded call cheaper WITHOUT changing an answer. v22 and v30 stay byte for byte; no rule, threshold or reason text changes.
Each change has its own switch (AGENT_GUARD_SPEED2_<NAME>=0 turns that one off; AGENT_GUARD_SPEED2=0 turns all of them off) and its own proof in tests/round39_speed2_test.py.

WHY. After round 40 (modules/_speed.py) the nightly deploy-script run still cost 7 to 10 s of CPU through the real hook (its budget is 10 s: an overrun is an ASK that stalls the train). A sampled profile of
the author's real invocations (fresh process, ITIMER_PROF, no per-call hook) shows where the rest goes: v22 judges the 342 KB script's WHOLE text in `_quiet_check` once per decision and guard_next asks v22 about the same call three
times (the call, and two views it unwraps); v22's `_root()` is called 43,668 times by `_R.__init__` (one per command substitution in that script; 14,596 once the repeats are skipped) and `os.getcwd()` alone is 9 to 10 us on an idle host
and several times that under load; and egress's `_path_sens` is called about 2,300 times per call on 300 distinct paths.

WHAT IT DOES.
 ROOT   v22's `_root()` is `AGENT_GUARD_ROOT or CLAUDE_PROJECT_DIR or os.getcwd()`. Same answer, read the same way at every call (the environment is NOT cached: set or unset between two calls and the answer follows at once; the two
        variables are read from os.environ's own dict while it is the stock one, which skips the key encoding and the KeyError of a missing name; any other os.environ is read with .get as the original does). Only
        `os.getcwd()` is cached, under the key (st_dev, st_ino) of `os.stat(".")` (1 us instead of 10 us). The working directory of a process changes only when the process calls chdir (nothing in this tree does; the test
        walks the AST for it), which changes the inode; it also changes when the directory is RENAMED by another process while the hook runs: that case alone returns the old name until the process ends (a hook lives
        under 15 s; named, not closed).
 QC22   v22's `_quiet_check(cmd, root, depth, pos)` (judging the text of a script file read from disk) memoised across decisions. It is a function of its four arguments and of a short list of hidden inputs that the test
        finds by an AST walk of everything it can reach (230 function bodies) and then pins: the mktemp counter `_FRESH_N[0]` (round 41: in the key and REPLAYED to its final value on a hit; round 42 below leaves it out of the key), the three flags `_decide3` computes from the
        decision's own command (`_COUNT_SEEN`, `_OBJ_WRITE`, `_ALLEXPORT`), `_DISK[0]` (the hook's cwd), the value of `_root()`, and the disk (three reader functions: `_disk_read`, `_worktree_dirs`, `_looks_like_file`; every call
        one of them makes while a memoised answer is computed is RECORDED and, on a hit, made again and compared: a file that changed in between is a miss). Everything is in the key or replayed; a miss runs v22's own function.
 QC22N round 42 (r40-qc22; its own switch AGENT_GUARD_SPEED2_QC22N=0 returns to the exact-counter key above): the mktemp counter is NOT in the key when
        the text, the root, the positional list, the hook's folder, the value of `_root()` and everything the judging read from the disk hold no FRESH mark (\\x06). Round 41 keyed the exact counter, and a script judged after another mktemp in the SAME
        decision (or in the next one) met a different counter every time: row 19173 of the author's real commands spent 8.6 s of 11.2 s in v22's judge (r40-perf's in-process attribution of the 35 slowest rows: v22's own judge dominates 18 of them). The one place v22 reads the counter is `_producer`'s mktemp: `_FRESH_N[0] += 1`, then a name
        `FRESH + counter + "." + base`. So a run that starts at another counter makes the same names moved by the difference. The stored entry keeps the names as the stored run made them and the number of names it made (`made`); a hit at another
        counter (1) moves every counted name in the answer by the difference, (2) adds `made` to the counter (what the original does), (3) refuses THAT ENTRY (v22 runs, and its answer is kept BESIDE the entries of the other digit widths, up to PER_KEY of them, never in place of one: the first version kept one entry per key and lost round 41's own repeats on a script that makes a dozen names) when the digit count of any name would differ (the counter 9 -> 10 changes a name's
        length; a width-sensitive caller must not see a name of another length) and (4) is never made when the answer holds a mark of a form that cannot be moved (an escaped \\x06, a mark followed by a digit run with no dot, a counted
        name the run did not make): such an answer is stored under the exact counter, as in round 41. v22's judging writes NO other cell (tests/round39_speed2_test.py T2 and T4: a bytecode walk over everything it reaches and a snapshot of
        every module-level cell around real calls), so the replay is this counter and nothing else.
 QC22W round 42 (its own switch AGENT_GUARD_SPEED2_QC22W=0; default ON = rule 3 above): the digit-count rule is the only part of QC22N that no real v22 answer was found to need (the memo with the rule left out equals the original on every sequence of the test, and
        on the 21 of the author's slow pairs where the rule refuses hits the decision, rule tags and reason hash are identical with and without it) and the only part that costs hits: a script that makes about ten names or more crosses 9 -> 10 (or 99 -> 100) at a
        different offset from another counter, so most shifted hits are refused (70 refusals in the author's 115 slowest pairs, which cost 65.8 s of v22's judge on the 21 pairs concerned against 35.5 s without the rule). It stays ON because the test PLANTS a v22 whose answer depends on the digit
        count and the memo without the rule goes red on it; turning it OFF is a ruling about a dependence nobody has seen in v22, not about one that was disproved.
 PATHSENS egress's `_path_sens(p, ctx)` ("-> (level, label). Never reads the file."): the AST walk finds two function bodies (itself and `_norm_path`), no read of the disk, environment or clock, and three constant lists. Its
        only inputs are `p`, `ctx.home` and `ctx.cwd`; the memo is keyed on those three values (a tuple of two small ints and strings is returned, immutable).
 NOT DONE, on purpose: v30's own `_quiet_check` (catdel's byte-pinned pass). v30 already memoises it inside one decision with a different hidden-input set (`_PREV`, `_V25_FIRED`, `_FRESH_N.sets`, `_ROOT_NOW`) and clears the memo at
        every decision; carrying it across decisions means rewriting what v30's own memo keeps, from outside, behind a 14,000-line file whose functions are redefined version over version. That is the residual of this round.
Blind to: a directory renamed under the process while it runs (ROOT); a hidden input the AST walk cannot see (the test pins the walk's findings and fails when v22 changes); a change to a file on disk made by something that
runs INSIDE the same hook process between two calls (the recorded reads would catch it; a read that does not go through the three recorded functions would not, and the walk finds none); another Python than 3.14 (all of
this is plain Python and was only run on 3.14.5 / macOS); QC22N: an answer that depends on the ORDER in which two counted names sort or on a set's iteration order over names of different counters (names of one run keep their
relative order only while their digit counts match, which is enforced; no such dependence was found in the differential, and the test runs it under several PYTHONHASHSEED values, but it is a measured absence, not a proof); a mark
that reaches the answer by a path other than the text of the judged strings (the test pins the forms found). Python 3 standard library only."""
import os
import re

MIN_CHARS = 2000                # a script text shorter than this is not worth a key
MAX_ENTRIES = 32
PER_KEY = 4                     # entries kept for one counter-free key: one per digit-width class of the counter it was made at (QC22N)
MAX_KEY_CHARS = 16 * 1024 * 1024
PS_MAX = 50000
MARK = "\x06"                   # v22's FRESH: marks a directory mktemp made in the same command
# The two patterns are compiled on first use, not when this module is loaded: tools/build_recache.py --check compares every pattern compiled while the guard LOADS with data/recache/re_cache.bin (a derived file), and a pattern added at load would turn it stale for five
# tiny patterns that only a hit on a script of 2,000 characters or more ever needs.
_PATTERNS = {"counted": "\x06(\\d+)\\.",                            # a mktemp name: FRESH + counter + "." + base (the ONLY place the counter is read: `_producer`)
             "marks": "\x06(?:(\\d+)\\.|[A-Za-z_])"}                # the two forms of a name that carries the mark: counted, or mark + a variable name (+ index), which does not depend on the counter
_RX = {}


def _rx(name):
    r = _RX.get(name)
    if r is None:
        r = _RX[name] = re.compile(_PATTERNS[name])
    return r


def _on(name):
    return os.environ.get("AGENT_GUARD_SPEED2") != "0" and os.environ.get("AGENT_GUARD_SPEED2_" + name) != "0"


# ------------------------------------------------------------------------------------------------------------------ ROOT
def patch_root(mod):
    """mod._root -> the same string. os.getcwd() is cached under the (device, inode) of '.', and the two environment reads go to the environment's own dict (no key encoding, no KeyError) while os.environ is the
    stock one; any other os.environ (a test's replacement) is read with .get as the original does."""
    orig = getattr(mod, "_root", None)
    if not callable(orig) or not hasattr(orig, "__code__"):
        return False
    stat, getcwd = os.stat, os.getcwd
    Environ = getattr(os, "_Environ", None)
    cache = [None, None]                            # (device, inode) -> the path getcwd gave
    keys = [None, None, None]                       # the os.environ object the encoded keys belong to, and the two keys

    def _root():
        env = os.environ
        d = getattr(env, "_data", None)
        if Environ is not None and type(env) is Environ and type(d) is dict:
            if keys[0] is not env:
                keys[1], keys[2] = env.encodekey("AGENT_GUARD_ROOT"), env.encodekey("CLAUDE_PROJECT_DIR")
                keys[0] = env
            v = d.get(keys[1])
            if not v:
                v = d.get(keys[2])
            v = env.decodevalue(v) if v else None
        else:
            v = env.get("AGENT_GUARD_ROOT") or env.get("CLAUDE_PROJECT_DIR")
        if v:
            return v
        try:
            s = stat(".")
        except OSError:
            return getcwd()                         # the original's own answer (and its own error)
        k = (s.st_dev, s.st_ino)
        if cache[0] == k:
            return cache[1]
        v = getcwd()
        cache[0], cache[1] = k, v
        return v
    _root.__wrapped__ = orig
    _root.__doc__ = orig.__doc__
    mod._root = _root
    return True


def _shift_any(o, delta):
    """o (str, tuple, list) with every counted name moved by delta"""
    if isinstance(o, str):
        return _rx("counted").sub(lambda m: "%s%d." % (MARK, int(m.group(1)) + delta), o) if (delta and MARK in o) else o
    if isinstance(o, tuple):
        return tuple(_shift_any(x, delta) for x in o)
    if isinstance(o, list):
        return [_shift_any(x, delta) for x in o]
    return o


# ------------------------------------------------------------------------------------------------------------------ the recorded readers
class _Rec(object):
    """The disk readers of one guard module, wrapped so that every call made while a memoised answer is being computed is recorded (name, args, result) and can be made again to check the disk still says the same."""

    def __init__(self, mod, names):
        self.mod = mod
        self.stack = []                             # one list per memoised computation in progress (nested ones record into every list)
        self.orig = {}
        for n in names:
            fn = getattr(mod, n, None)
            if not callable(fn) or not hasattr(fn, "__code__"):
                raise AttributeError(n)
            self.orig[n] = fn
        for n, fn in self.orig.items():
            setattr(mod, n, self._wrap(n, fn))

    def _wrap(self, name, fn):
        stack = self.stack

        def reader(*a, **k):
            r = fn(*a, **k)
            if stack:
                rec = (name, a, tuple(sorted(k.items())), list(r) if type(r) is list else r)
                for lst in stack:
                    lst.append(rec)
            return r
        reader.__wrapped__ = fn
        reader.__name__ = getattr(fn, "__name__", name)
        reader.__doc__ = getattr(fn, "__doc__", None)
        return reader

    def same(self, reads, delta=0):
        """Make every recorded read again (the ORIGINAL functions) and compare. True when the disk still says what it said. delta: the counter shift of a normalized hit; a path in a recorded read that carries a counted name is read at the moved name."""
        for name, a, k, r in reads:
            if delta:
                a, k = _shift_any(a, delta), _shift_any(k, delta)
            try:
                now = self.orig[name](*a, **dict(k))
            except Exception:
                return False
            if (list(now) if type(now) is list else now) != r:
                return False
        return True


# ------------------------------------------------------------------------------------------------------------------ the _quiet_check memo
def _any_mark(o):
    """does the mark appear anywhere in o (str, list, tuple, dict keys and values)? An escaped mark (the four characters \\x06) counts: it cannot be moved by number."""
    if isinstance(o, str):
        return MARK in o or "\\x06" in o
    if isinstance(o, (list, tuple)):
        return any(_any_mark(x) for x in o)
    if isinstance(o, dict):
        return any(_any_mark(k) or _any_mark(v) for k, v in o.items())
    return False


def _strs(o):
    """every str inside o (str, tuple, list)"""
    if isinstance(o, str):
        return [o]
    if isinstance(o, (list, tuple)):
        return [x for y in o for x in _strs(y)]
    return []


def _movable(strs, c0, made):
    """True when every mark in these strings is one the shift can move: a counted name whose number the run itself made (c0 < number <= c0 + made), or a mark followed by a variable name. A mark of any other shape, an escaped one, or a
    counted name the run did not make (it came from somewhere the key does not cover) is not movable: the answer is then kept under the exact counter."""
    for t in strs:
        if "\\x06" in t:
            return False
        n = t.count(MARK)
        if not n:
            continue
        k = 0
        for m in _rx("marks").finditer(t):
            k += 1
            if m.group(1) is not None and not (c0 < int(m.group(1)) <= c0 + made):
                return False
        if k != n:
            return False
    return True


def _widths_same(c0, c, made):
    """The names a run makes are counter c0+1 .. c0+made. Moved to c they are c+1 .. c+made. True when each of them has the same number of digits (a name's length, and the order two names sort in as text, then do not change)."""
    if made <= 0 or c0 == c:
        return True
    if len(str(c0 + 1)) != len(str(c + 1)):
        return False
    p, a, b = 10, [], []
    while p <= max(c0, c) + made:
        if c0 + 1 < p <= c0 + made:
            a.append(p - c0)
        if c + 1 < p <= c + made:
            b.append(p - c)
        p *= 10
    return a == b


def _patch_quiet_check(mod, state_names, reader_names, tag, norm_on=False, limits=(), width_rule=True):
    """mod._quiet_check(cmd, root, depth, pos) memoised. state_names: the one-cell lists of the module whose value is read at entry (all in the key). limits: integer module constants the judging loads (all in the key: guard_next changes MAX_DEPTH for the deeper re-read). norm_on: the mktemp counter is left out of the key and replayed as a shift (QC22N). width_rule: a normalized hit is refused when a name would change its digit count (QC22W; see the module docstring)."""
    orig = getattr(mod, "_quiet_check", None)
    if not callable(orig) or not hasattr(orig, "__code__"):
        return False
    cells = []
    for n in state_names:
        c = getattr(mod, n, None)
        if not isinstance(c, list) or len(c) != 1:
            return False
        cells.append(c)
    fresh = getattr(mod, "_FRESH_N", None)
    if not isinstance(fresh, list) or len(fresh) != 1:
        return False
    if not all(type(getattr(mod, n, None)) is int for n in limits):
        return False
    rec = _Rec(mod, reader_names)
    store = {}
    used = [0]
    stats = {"hit": 0, "miss": 0, "stale": 0, "norm_hit": 0, "width_miss": 0, "exact_kept": 0}
    root_fn = lambda: mod._root()               # the module's own (possibly patched) _root, read at call time

    def delta_of(normed, c0, c):
        return (c - c0) if normed else 0

    def _quiet_check(cmd, root, depth, pos):
        if type(cmd) is not str or len(cmd) < MIN_CHARS:
            return orig(cmd, root, depth, pos)
        try:
            tp = tuple(pos) if pos is not None else None
            rt = root_fn()
            state = tuple(c[0] for c in cells) + tuple(getattr(mod, n) for n in limits)
            marked = (not norm_on) or MARK in cmd or "\\x06" in cmd or _any_mark((root, tp, rt, state))
            knorm = None if marked else (cmd, root, depth, tp, None, state, rt)
            kexact = (cmd, root, depth, tp, fresh[0], state, rt)
            ents = store.get(knorm) if knorm is not None else None
            key = knorm
            if not ents:
                ents, key = store.get(kexact), kexact
        except Exception:                       # an unhashable argument, or a _root() that raises: the original decides
            return orig(cmd, root, depth, pos)
        refused = False
        if ents:
            c = fresh[0]
            for ent in sorted(ents, key=lambda e: e[4] != c):          # an entry stored at this very counter first: it needs no move (round 41's hits are a subset of these)
                result, made, reads, normed, c0 = ent
                if normed and width_rule and not _widths_same(c0, c, made):
                    refused = True              # a name would change length: not this entry
                    continue
                delta = delta_of(normed, c0, c)
                if rec.same(reads, delta):
                    stats["hit"] += 1
                    if delta:
                        stats["norm_hit"] += 1
                    fresh[0] = c + made         # the mktemp counter the original run would have left: one more per name it made
                    for lst in rec.stack:
                        lst.extend([(nm, _shift_any(a, delta), _shift_any(kw, delta), rv) for nm, a, kw, rv in reads] if delta else reads)           # an enclosing memoised computation depends on these reads too (at the names it has now)
                    return (_shift_any(result[0], delta), _shift_any(result[1], delta)) if delta else result
                stats["stale"] += 1
                ents.remove(ent)
            if not ents:
                store.pop(key, None)
            if refused:
                stats["width_miss"] += 1        # the original decides, and its answer is kept BESIDE the entries of the other digit widths (never in place of them)
        stats["miss"] += 1
        c0 = fresh[0]
        mine = []
        rec.stack.append(mine)
        try:
            result = orig(cmd, root, depth, pos)
        finally:
            rec.stack.pop()
        if type(result) is tuple and len(result) == 2 and type(result[0]) is str and type(result[1]) is str and fresh[0] >= c0:
            made = fresh[0] - c0
            normed = False
            if knorm is not None and not any(_any_mark(r[3]) for r in mine) and _movable(list(result) + [x for r in mine for x in _strs((r[1], r[2]))], c0, made):
                normed = True
            if knorm is not None and not normed:
                stats["exact_kept"] += 1
            if len(store) >= MAX_ENTRIES or used[0] + len(cmd) > MAX_KEY_CHARS:
                store.clear()
                used[0] = 0
            used[0] += len(cmd)
            entry = (result, made, mine, normed, c0)
            if normed:
                lst = store.setdefault(knorm, [])
                lst[:] = [e for e in lst if e[4] != c0]
                lst.append(entry)
                if len(lst) > PER_KEY:
                    del lst[0]
            else:
                store[(cmd, root, depth, tp, c0, state, rt)] = [entry]
        return result
    _quiet_check.__wrapped__ = orig
    _quiet_check.__doc__ = orig.__doc__
    _quiet_check._speed2 = tag
    _quiet_check.norm = bool(norm_on)
    _quiet_check.width_rule = bool(width_rule)
    _quiet_check.stats = stats
    _quiet_check.rec = rec
    _quiet_check.store = store
    mod._quiet_check = _quiet_check
    return True


V22_STATE = ("_COUNT_SEEN", "_OBJ_WRITE", "_ALLEXPORT", "_DISK")
V22_READERS = ("_disk_read", "_worktree_dirs", "_looks_like_file")
V22_LIMITS = ("MAX_DEPTH", "MAX_LITERAL", "MAX_PAYLOADS", "MAX_RECIPE_BYTES", "MAX_RECIPE_LINES", "MAX_SCRIPT", "MAX_UNGROUP", "MAX_UNROLL")      # every integer constant v22's judging loads (tests/round39_speed2_test.py T2 bytecode walk pins the list)


def patch_v22(mod):
    """-> names changed. Called by guard_next right after modules/_speed.py patched the same module."""
    done = []
    try:
        if os.environ.get("AGENT_GUARD_SPEED2") == "0" or getattr(mod, "_agent_guard_speed2", False):
            return done
        mod._agent_guard_speed2 = True
        if _on("ROOT") and patch_root(mod):
            done.append("ROOT")
        if _on("QC22") and _patch_quiet_check(mod, V22_STATE, V22_READERS, "QC22", _on("QC22N"), V22_LIMITS, _on("QC22W")):
            done.append("QC22")
    except Exception:
        pass
    return done


# ------------------------------------------------------------------------------------------------------------------ egress
def patch_egress(mod):
    """egress._path_sens(p, ctx) memoised on (p, ctx.home, ctx.cwd). -> True when patched."""
    try:
        if not _on("PATHSENS") or getattr(mod, "_agent_guard_speed2", False):
            return False
        orig = getattr(mod, "_path_sens", None)
        if not callable(orig) or not hasattr(orig, "__code__"):
            return False
        mod._agent_guard_speed2 = True
        store = {}
        missing = object()

        def _path_sens(p, ctx):
            if type(p) is not str:
                return orig(p, ctx)
            if ctx is None:
                key = (p, None, None, 0)
            else:
                home = getattr(ctx, "home", "")
                cwd = getattr(ctx, "cwd", None)
                if type(home) is not str or (cwd is not None and type(cwd) is not str):
                    return orig(p, ctx)
                key = (p, home, cwd, 1)
            v = store.get(key, missing)
            if v is missing:
                v = orig(p, ctx)
                if len(store) >= PS_MAX:
                    store.clear()
                store[key] = v
            return v
        _path_sens.__wrapped__ = orig
        _path_sens.__doc__ = orig.__doc__
        mod._path_sens = _path_sens
        return True
    except Exception:
        return False
