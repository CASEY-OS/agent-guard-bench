"""modules/_speed3.py: round 40 perf (guard speed and correctness). Makes ONE cost of a guarded call cheaper WITHOUT changing an
answer: v30's `_quiet_check` (catdel's byte-pinned pass), the function that judges the TEXT OF A SCRIPT FILE a command runs. v30 stays byte for byte (sha256 pinned in catdel.py); no rule, threshold or reason text changes.
Its own switch: AGENT_GUARD_SPEED3_QC30=0 turns it off, AGENT_GUARD_SPEED3=0 turns the layer off; tests/round40_perf_test.py proves it.

WHY. round 41 (modules/_speed2.py) left this on purpose: "NOT DONE: v30's own `_quiet_check` ... v30 already memoises it inside one decision with a different hidden-input set and clears the memo at every decision; carrying it across
decisions means rewriting what v30's own memo keeps, from outside. That is the residual of this round." frontier4d (2026-12-01) measured it on the author's real routine shell scripts: 32 of 107 slow calls reached the hook's 10 s budget; one profile spent 13.5 of 19.7 s in catdel.py:387 -> v30 `_decide_full` -> `_judge` 87,876 times. A probe of three of them (this round) shows WHY v30's own memo does not catch it:
the same 40 to 70 KB script text is judged 5 to 20 times in ONE decision (once per mention, once per v25 reading, once per pass), and every time v30 declines to remember the answer because the judging WROTE the mktemp counter
(`_FRESH_N.sets` changed), so the next call enters with a different counter and misses; in pass 2 (`_IN_DEC` false) v30's memo is not used at all.

WHAT IT DOES. `_quiet_check(cmd, root, depth, pos)` for a text of MIN_CHARS or more is a function of its four arguments, of a list of module cells and of the disk; it also WRITES a short list of cells. All of it is found, not assumed
(tests/round40_perf_test.py T2: a bytecode walk over everything `_check3` can reach, every body, class, closure and table, 299 functions today, and it fails the day v30 or catdel changes):
 KEY    the four arguments; _V25, _DISK, _COUNT_SEEN, _OBJ_WRITE, _ALLEXPORT, _root(), _PREV[0] (v30's own key); _IN_DEC, _ROOT_NOW, _NEST[0], _V28_RUN, _V30_PEEL_DEPTH, _DEL (is it a list: pass 2), _DEL_HOMECHG,
        _DEL_HOMEPRE, _DEL_SEEN, _POSN (two cells the judging only writes, kept in the key so that what it wrote never depends on what they held); _V25_FIRED only outside a decision (inside one the original resets it on
        entry and leaves `old or fired`, replayed as exactly that); the one bit of _V28_CMD the judge reads (does the whole command match _V28_CHMODISH); the ten integer limits (MAX_DEPTH ...); v30's `_V29_SYS_CHILDREN`
        switch; catdel's two inputs (the R22 EXT switch, is a sink collecting). NOT in the key, because the original overwrites them before it reads them: _BODIES (`_check3` sets it from the text itself) and _NEST[1]
        (only ever raised: replayed as a maximum).
        THE MKTEMP COUNTER `_FRESH_N[0]` is not in the key either, when the text, the root, the position list and the key cells hold no FRESH mark (\\x06). v30 reads it in ONE place (`_scratch_init`) and only to make a
        name `mark + counter + "." + base` that no earlier name can equal; a different entry value renames every name this run makes by the same difference. So the stored answer, the `_DEL` operations, the recorded
        commands and the cells it left are kept with the names as the stored run made them, and a hit at another counter MOVES every counted name by the difference (a counted name the run did not make, or a mark in the
        arguments, keeps the exact counter in the key instead). Names of the other form (mark + variable name + index) do not depend on the counter and stay.
 REPLAY on a hit every cell the original run wrote is set to what it left (the counter by the SAME OFFSET from the entry value; every CountList's `.sets` raised when the original raised it, because callers ask "did this
        write the cell"); `_DEL` operations the walk appended are appended again; the commands catdel's judge recorded for the other round-24 modules (the sink) are appended again, copied, up to the sink's cap.
 DISK   every read of the disk and of the environment made while the answer was computed is RECORDED (the six reader functions of v30 and the two os calls inside `_disk_script`) and, on a hit, made again and compared; a script file that
        changed, appeared or went away is a miss, never an answer from before.
 A miss runs v30's own function. Nothing is stored when the computation raised or called a reader that raised, or was not an append to `_DEL`; a hit is refused (v30 runs) when v30 answers the same text from its own memo (its reads are
not seen then) or the sink is nearer its cap than the stored run's was.
Blind to: a cell that the bytecode walk cannot see (the test pins what it finds and fails when v30 changes); a change to a file made by something INSIDE the same hook process between two decisions that does not go through the recorded reads
(none exists: the guard only reads); a counter shift that matters to a verdict (the test shifts the counter over 0 to 1000 and compares); another Python than 3.14 (the bytecode walk is Python 3.14's); Linux; the cap of 64 entries (an
older entry may be dropped: a miss, never a wrong answer). Python 3 standard library only."""
import copy
import os
import re
import sys

MIN_CHARS = 2000                # a script text shorter than this is not worth a key
MAX_ENTRIES = 64
MAX_KEY_CHARS = 16 * 1024 * 1024
MARK = "\x06"                   # v30's FRESH: marks a directory mktemp made in the same command

# cells the judging may WRITE (replayed on a hit). _DEL is handled as an append; the CountLists also by their write count.
WRITES = ("_FRESH_N", "_PREV", "_POSN", "_V25_FIRED", "_NEST", "_V28_RUN", "_V30_PEEL_DEPTH", "_DEL", "_DEL_SEEN", "_DEL_HOMECHG", "_DEL_HOMEPRE")
# cells the judging READS besides the four arguments and the cells in WRITES (their values are in the key)
READS = ("_V25", "_DISK", "_COUNT_SEEN", "_OBJ_WRITE", "_ALLEXPORT", "_IN_DEC", "_ROOT_NOW", "_BODIES", "_V28_CMD")
LIMITS = ("MAX_DEPTH", "MAX_LITERAL", "MAX_PAYLOADS", "MAX_RECIPE_BYTES", "MAX_RECIPE_LINES", "MAX_SCRIPT", "MAX_UNGROUP", "MAX_UNROLL", "_BIG", "_NEST_MAX")
# v30 functions that read the disk or the environment (each returns a function of its arguments and of what it reads: recorded and re-made on a hit)
READERS = ("_disk_read", "_worktree_dirs", "_looks_like_file", "_v27_is_git_root", "_homes", "_del_tmpdir")
# the two inline reads in `_disk_script` (os.path.isfile, os.access) go through this proxy of v30's `os`
OS_RECORDED = ("access",)
PATH_RECORDED = ("isfile", "exists", "isdir", "realpath", "expanduser")


def _on(name):
    return os.environ.get("AGENT_GUARD_SPEED3") != "0" and os.environ.get("AGENT_GUARD_SPEED3_" + name) != "0"


class _Stop(Exception):
    """a computation that must not be stored"""


_COUNTED = re.compile("\x06(\\d+)\\.")                 # v30's mktemp name: FRESH + counter + "." + base name (the ONLY place `_FRESH_N` is read: base_guard_v30.py `_scratch_init`)


def _counted(o, acc):
    """every counter number written into a name inside o (strings, lists, tuples, dicts)"""
    if isinstance(o, str):
        if MARK in o:
            acc.extend(int(x) for x in _COUNTED.findall(o))
    elif isinstance(o, (list, tuple)):
        for x in o:
            _counted(x, acc)
    elif isinstance(o, dict):
        for k, v in o.items():
            _counted(k, acc)
            _counted(v, acc)
    return acc


def _shifted(o, delta):
    """o with every counted name moved by delta (a new object; the stored one is never handed out)"""
    if isinstance(o, str):
        return _COUNTED.sub(lambda m: "\x06%d." % (int(m.group(1)) + delta), o) if (delta and MARK in o) else o
    if isinstance(o, list):
        return [_shifted(x, delta) for x in o]
    if isinstance(o, tuple):
        return tuple(_shifted(x, delta) for x in o)
    if isinstance(o, dict):
        return {_shifted(k, delta): _shifted(v, delta) for k, v in o.items()}
    return o


class _Rec(object):
    """The disk and environment readers of v30, wrapped so that each call made while an answer is being computed is recorded ((name, args) -> result) and can be made again to see the answer still holds."""

    def __init__(self, mod):
        self.mod = mod
        self.stack = []                                   # one dict per computation in progress (a nested one records into every dict)
        self.orig = {}
        self.proxy_os = None
        for n in READERS:
            fn = getattr(mod, n, None)
            if not callable(fn) or not hasattr(fn, "__code__"):
                raise AttributeError(n)
            self.orig[n] = fn
        if getattr(mod, "os", None) is not os or not all(hasattr(os, n) for n in OS_RECORDED) or not all(hasattr(os.path, n) for n in PATH_RECORDED):
            raise AttributeError("os")                    # nothing is wrapped yet: the layer is simply not applied
        stack = self.stack

        def wrap(name, fn):
            def reader(*a, **k):
                try:
                    r = fn(*a, **k)
                except BaseException:
                    for d in stack:
                        d[("!raised", name)] = True
                    raise
                if stack:
                    key = (name, a, tuple(sorted(k.items())))
                    val = list(r) if type(r) is list else r
                    try:
                        hash(key)
                    except TypeError:
                        for d in stack:
                            d[("!unhashable", name)] = True
                        return r
                    for d in stack:
                        d[key] = val
                return r
            reader.__wrapped__ = fn
            reader.__name__ = getattr(fn, "__name__", name)
            reader.__doc__ = getattr(fn, "__doc__", None)
            return reader
        for n, fn in list(self.orig.items()):
            setattr(mod, n, wrap(n, fn))
        real_os = os
        rec = self

        def wrap_os(name, fn):
            def f(*a, **k):
                try:
                    r = fn(*a, **k)
                except BaseException:
                    for d in stack:
                        d[("!raised", name)] = True
                    raise
                if stack:
                    key = (name, a, tuple(sorted(k.items())))
                    try:
                        hash(key)
                    except TypeError:
                        for d in stack:
                            d[("!unhashable", name)] = True
                        return r
                    for d in stack:
                        d[key] = r
                return r
            f.__wrapped__ = fn
            return f
        real_path = os.path
        rec.os_fns = {}
        path_fns = {}
        for n in PATH_RECORDED:
            fn = getattr(real_path, n)
            rec.os_fns["path." + n] = fn
            path_fns[n] = wrap_os("path." + n, fn)
        for n in OS_RECORDED:
            fn = getattr(real_os, n)
            rec.os_fns[n] = fn
        os_fns = {n: wrap_os(n, getattr(real_os, n)) for n in OS_RECORDED}

        class _PathProxy(object):
            def __getattr__(self, n):
                if n in path_fns:
                    return path_fns[n]
                return getattr(real_path, n)

        class _OsProxy(object):
            path = _PathProxy()

            def __getattr__(self, n):
                if n in os_fns:
                    return os_fns[n]
                return getattr(real_os, n)
        self.proxy_os = _OsProxy()
        mod.os = self.proxy_os

    def call_orig(self, name, a, k):
        if name in self.orig:
            return self.orig[name](*a, **dict(k))
        return self.os_fns[name](*a, **dict(k))

    def same(self, reads):
        """Make every recorded read again (the ORIGINAL functions) and compare. True when the disk and the environment still say what they said."""
        for key, r in reads.items():
            if key[0] == "!raised" or key[0] == "!unhashable":
                return False
            name, a, k = key
            try:
                now = self.call_orig(name, a, k)
            except Exception:
                return False
            if (list(now) if type(now) is list else now) != r:
                return False
        return True


def _cell_state(mod, name):
    c = getattr(mod, name)
    return c


def _flat(c):
    """a cell's values as a tuple, the way the key and the diff read them (a list cell holds one or two values; _DEL holds None or a list)."""
    return tuple(c)


def patch_v30(mod, sink_get, sink_max, extra_key):
    """-> True when v30's `_quiet_check` is replaced by the memoised one. sink_get() -> catdel's list collecting the judged commands (or None); sink_max its cap; extra_key() -> a hashable tuple of catdel's own inputs."""
    try:
        if not _on("QC30") or getattr(mod, "_agent_guard_speed3", False):
            return False
        orig = getattr(mod, "_quiet_check", None)
        if not callable(orig) or not hasattr(orig, "__code__"):
            return False
        cells = {}
        for n in WRITES + READS:
            c = getattr(mod, n, None)
            if not isinstance(c, list):
                return False
            cells[n] = c
        for n in LIMITS:
            if not isinstance(getattr(mod, n, None), int):
                return False
        for n in ("_V28_CHMODISH", "_DEC_MEMO", "_root"):
            if getattr(mod, n, None) is None:
                return False
        rec = _Rec(mod)
        mod._agent_guard_speed3 = True
        store = {}
        used = [0]
        stats = {"hit": 0, "miss": 0, "stale": 0, "skip": 0, "nostore": 0, "norm_hit": 0}
        FRESH, NEST, V25F, DEL = cells["_FRESH_N"], cells["_NEST"], cells["_V25_FIRED"], cells["_DEL"]
        write_cells = [(n, cells[n]) for n in WRITES]
        is_countlist = {n: hasattr(c, "sets") for n, c in write_cells}
        set_item = list.__setitem__

        def _snap():
            """-> {cell: (values tuple, writes counted or None)}; _DEL's list is recorded as its length and the identity of its objects (an append check)."""
            out = {}
            for n, c in write_cells:
                if n == "_DEL":
                    v = c[0]
                    out[n] = ((None if v is None else (len(v), tuple(map(id, v))),), None)
                else:
                    out[n] = (tuple(c), c.sets if is_countlist[n] else None)
            return out

        def _key(cmd, root, depth, pos, norm):
            m = mod
            ck = m._V28_CHMODISH.search(m._V28_CMD[0]) is not None
            in_dec = m._IN_DEC[0]
            return (cmd, root, depth, None if pos is None else tuple(pos), m._V25[0], m._DISK[0], m._COUNT_SEEN[0], m._OBJ_WRITE[0], m._ALLEXPORT[0], m._root(), m._PREV[0], None if in_dec else m._V25_FIRED[0], in_dec,
                    m._ROOT_NOW[0], NEST[0], m._V28_RUN[0], m._V30_PEEL_DEPTH[0], DEL[0] is not None, m._DEL_HOMECHG[0], m._DEL_HOMEPRE[0], m._DEL_SEEN[0], m._POSN[0], ck, tuple(getattr(m, n) for n in LIMITS), getattr(m, "_V29_SYS_CHILDREN", None),
                    extra_key(), sink_get() is not None, None if norm else FRESH[0])

        def _has_mark(*objs):
            """does the mark appear anywhere in these (strings, lists, dicts, tuples of strings)? repr() writes a control character as the four characters \\x06, so both spellings are looked for."""
            for o in objs:
                r = repr(o)
                if MARK in r or "\\x06" in r:
                    return True
            return False

        def _quiet_check(cmd, root, depth, pos):
            if type(cmd) is not str or len(cmd) < MIN_CHARS or type(root) is not str:
                return orig(cmd, root, depth, pos)
            try:
                if mod._IN_DEC[0]:
                    v30key = ("q", cmd, root, depth, None if pos is None else tuple(pos), mod._V25[0], mod._DISK[0], mod._COUNT_SEEN[0], mod._OBJ_WRITE[0], mod._ALLEXPORT[0], mod._root(), mod._PREV[0])
                    if v30key in mod._DEC_MEMO:           # v30 answers from its own memo: this layer would see no reads
                        stats["skip"] += 1
                        return orig(cmd, root, depth, pos)
                marked = MARK in cmd or MARK in root or (pos is not None and _has_mark(pos)) or _has_mark(mod._V28_RUN[0], mod._ROOT_NOW[0], mod._DISK[0], mod._PREV[0])
                knorm = None if marked else _key(cmd, root, depth, pos, True)
                kexact = _key(cmd, root, depth, pos, False)
                sink = sink_get()
                ent = store.get(knorm) if knorm is not None else None
                normalized = ent is not None
                if ent is None:
                    ent = store.get(kexact)
            except Exception:                             # an unhashable argument, or a _root() that raises: the original decides
                return orig(cmd, root, depth, pos)
            if ent is not None:
                result, effects, items, reads, norm, capped, len0, c0 = ent
                delta = (FRESH[0] - c0) if normalized else 0         # a normalized entry was keyed without the counter: its names move by the difference
                nest_eff = effects.get("_NEST")
                if (sink is None or not capped or len(sink) >= len0) and not (nest_eff is not None and nest_eff[1] is None and NEST[1] < nest_eff[2]):
                    if rec.same(reads):
                        stats["hit"] += 1
                        if normalized:
                            stats["norm_hit"] += 1
                        for lst in rec.stack:
                            lst.update(reads)             # an enclosing computation depends on these reads too
                        for n, c in write_cells:
                            e = effects.get(n)
                            if e is None:
                                continue
                            kind, vals, dsets = e
                            if delta and kind != "shift":
                                vals = _shifted(vals, delta)
                            if kind == "append":
                                c[0].extend(copy.deepcopy(vals))
                                continue
                            if kind == "shift":
                                vals = (c[0] + vals[0],)
                            elif kind == "or":
                                vals = (c[0] or vals[0],)
                            elif kind == "max1":
                                if vals is not None:
                                    c[1] = max(c[1], vals)
                                continue
                            set_item(c, slice(None), list(vals))
                            if dsets:
                                c.sets = c.sets + dsets
                        if items and sink is not None:
                            take = sink_max - len(sink)             # the original appends one item per judged command while the sink is under its cap
                            if take > 0:
                                sink.extend(copy.deepcopy(_shifted(items[:take], delta)))
                        return _shifted(result, delta) if delta else result
                    stats["stale"] += 1
                    store.pop(knorm if normalized else kexact, None)
                else:
                    stats["skip"] += 1
                    return orig(cmd, root, depth, pos)
            stats["miss"] += 1
            in_dec = mod._IN_DEC[0]
            f_pre = V25F[0]
            if in_dec:
                V25F[0] = False                           # what the original does on entry (its memo block); put back `f_pre or fired` below, as it does
            before = _snap()
            sink_len0 = None if sink is None else len(sink)
            fresh0 = FRESH[0]
            mine = {}
            rec.stack.append(mine)
            try:
                result = orig(cmd, root, depth, pos)
            finally:
                rec.stack.pop()
                fired_post = V25F[0]
                if in_dec:
                    V25F[0] = f_pre or fired_post
            try:
                if type(result) is not tuple or len(result) != 2 or type(result[0]) is not str or type(result[1]) is not str:
                    raise _Stop("result shape")
                if any(k[0] in ("!raised", "!unhashable") for k in mine):
                    raise _Stop("reader raised: %s" % [k for k in mine if k[0] in ("!raised", "!unhashable")][:3])
                after = _snap()
                effects = {}
                for n, c in write_cells:
                    b, a = before[n], after[n]
                    if n == "_V25_FIRED" and in_dec:
                        a = ((fired_post,), None)
                        if a[0][0]:
                            effects[n] = ("or", (True,), 0)
                        continue
                    if a == b:
                        continue
                    dsets = (a[1] - b[1]) if a[1] is not None else 0
                    if n == "_DEL":
                        bv, av = b[0][0], a[0][0]
                        if bv is None or av is None or av[0] < bv[0] or av[1][:bv[0]] != bv[1][:bv[0]] or tuple(map(id, c[0][:bv[0]])) != bv[1]:
                            raise _Stop("_DEL not an append")
                        effects[n] = ("append", copy.deepcopy(list(c[0][bv[0]:])), 0)
                        continue
                    if n == "_FRESH_N":
                        effects[n] = ("shift", (a[0][0] - b[0][0],), dsets)
                        continue
                    if n == "_NEST":
                        if a[0][0] != b[0][0]:
                            raise _Stop("_NEST depth not restored")
                        if a[0][1] > b[0][1]:
                            effects[n] = ("max1", a[0][1], 0)
                        else:
                            raise _Stop("_NEST deepest went down")
                        continue
                    effects[n] = ("set", a[0], dsets)
                if "_NEST" not in effects:
                    nb = before["_NEST"][0][1]
                    effects["_NEST"] = ("max1", 0 if nb == 0 else None, nb)             # unchanged: the run's deepest level is 0, or unknown but no more than the entry value
                    if nb == 0:
                        del effects["_NEST"]
                capped, len0 = False, 0
                if sink is not None:
                    if sink is not sink_get() or len(sink) < sink_len0:
                        raise _Stop("sink replaced")
                    items = copy.deepcopy(sink[sink_len0:])
                    capped, len0 = len(sink) >= sink_max, sink_len0        # a full sink may have dropped items: the recorded slice is then only good for a hit that starts at or above where this run started
                else:
                    items = []
                norm = not marked
                if norm and _has_mark(result, [e[1] for n, e in effects.items() if n != "_FRESH_N"], items):
                    # a name this run made carries the counter (`mark counter . base`); a hit at another counter moves them all by the difference (_shifted). Names of the other form (mark + variable name + index) do not
                    # depend on the counter and stay. A counted name this run did NOT make cannot come from the arguments; refuse rather than guess.
                    nums = _counted([result, [e[1] for n, e in effects.items() if n != "_FRESH_N"], items], [])
                    made = FRESH[0] - fresh0
                    if any(not (fresh0 < k <= fresh0 + made) for k in nums):
                        norm = False
                if not norm and "_FRESH_N" in effects and effects["_FRESH_N"][0] == "shift":
                    effects["_FRESH_N"] = ("set", (fresh0 + effects["_FRESH_N"][1][0],), effects["_FRESH_N"][2])
                kstore = knorm if (norm and knorm is not None) else kexact
                if len(store) >= MAX_ENTRIES or used[0] + len(cmd) > MAX_KEY_CHARS:
                    store.clear()
                    used[0] = 0
                used[0] += len(cmd)
                store[kstore] = (result, effects, items, dict(mine), norm, capped, len0, fresh0)
            except _Stop as exc:
                stats["nostore"] += 1
                if len(stats.setdefault("why", [])) < 20:
                    stats["why"].append("stop:" + str(exc.args))
            except Exception as exc:
                stats["nostore"] += 1
                if len(stats.setdefault("why", [])) < 20:
                    stats["why"].append(repr(exc)[:200])
            return result
        _quiet_check.__wrapped__ = orig
        _quiet_check.__doc__ = orig.__doc__
        _quiet_check._speed3 = "QC30"
        _quiet_check.stats = stats
        _quiet_check.rec = rec
        _quiet_check.store = store
        mod._quiet_check = _quiet_check
        return True
    except Exception:
        return False
