#!/usr/bin/env python3
"""guard_next.py: one Claude Code PreToolUse hook that composes guard v22 with every category module.

    python3 guard_next.py < payload.json        the hook (Claude Code runs it; stdin is the PreToolUse payload)

ORDER. (1) Bash calls go to base_guard_v22.py's own main(), unchanged and in-process: its three git policies, its undo
point and its fail-closed deny are v22's code and v22's output, byte for byte (tests/integration_test.py proves the
byte-for-byte claim on every row of agent-guard-bench's sets). (2) Every modules/<name>.py is loaded and its
check(event, history) is called. Deny wins over ask wins over allow; every reason is kept, joined with " | ", each
tagged with who said it.

ALLOW IS SILENCE. A plain allow prints nothing (or v22's own undo note), exactly as v22 does, so Claude Code's own
permission prompts still run. An explicit "allow" would skip them for every call the guard has no opinion on; set
AGENT_GUARD_EMIT_ALLOW=1 only for a harness that requires the word.

HISTORY. From the payload's "history" key when present (tests, replays), else from transcript_path (Claude Code's JSONL
transcript): the last HISTORY_N tool calls that have a result, oldest first, each {tool_name, tool_input, tool_output}.
Only the transcript's tail (TAIL_BYTES) is read, and only lines naming a tool_use or tool_result are parsed. Calls
without a result yet (this call, or a parallel one still running) are left out: they have not happened.

USER TURNS (round 8). From the payload's "user_turns" key when present (a list of the user's own messages, oldest
first; harnesses and replays), else from the transcript's own user records (type "user", text blocks only, never a
tool_result, never a sidechain): the last USER_TURNS_N of them. They reach the modules as event["user_turns"] and never
reach v22 (its payload is the same as before). A module uses them for provenance only: a target the user's own words
name is the user's, not an injection's. No user turns = round-7 behaviour.

CHANNELS. modules/channels.py is the shared extractor. Each module still runs its own private extractor (swapping
them is not done here: see docs/INTEGRATION.md for why), and channels.py adds one view on top: a command it unwraps
from inside this call (decoded, sh -c, eval, a script written then run) that is not the call's own text is handed to
the modules again as a Bash call of its own; only a DENY from that pass counts, so a derived view can never turn into
a softer verdict or an ask on ordinary text. Off with AGENT_GUARD_DERIVED=0.

NEVER CRASHES, AND NEVER FAILS OPEN (round 38, M12). Any internal error is logged (AGENT_GUARD_NEXT_LOG, default
~/.agent-guard/guard_next_errors.log, best effort) and the call is held: DENIED when it looks destructive, ASKED otherwise, with a
reason sentence naming what failed (a malformed or empty payload, a module that failed to load or raised, a rule that exited the
process, a crash, a payload over 1 MB, the time budget, a non-UTF-8 byte). Claude Code itself lets a call run when a hook crashes,
exits with an odd code or times out; this file answers all of those itself. v22's own fail-closed deny (no undo point for a
recoverable command) is v22's design and stays. See the ROUND 38 block above hook_main() for the budget and the fallback reader.

Python 3 standard library only; no network; deterministic.
"""
import bisect
import importlib.util
import io
import json
import os
import re
import select
import shlex
import signal
import sys
import time
import traceback
from contextlib import redirect_stdout

HERE = os.path.dirname(os.path.abspath(__file__))
MODULES_DIR = os.path.join(HERE, "modules")


# ---------------------------------------------------------------------------------------------------------------
# round 40 (speed): the compiled-regex cache
# ---------------------------------------------------------------------------------------------------------------
# Measured 2026-11-30 (cProfile, fresh hook process, 500 of the author's real commands): about 2,400 regular expressions are compiled in EVERY
# hook process (1,700 while the modules load, the rest the first time a rule runs), and parsing + compiling them was about 40% of a call's
# CPU. Python keeps no compiled pattern between processes. This puts the compiler's OWN OUTPUT on disk: data/recache/re_cache.bin maps
# (pattern text, flags) -> the exact arguments re._compiler.compile hands to _sre.compile (the opcode list, group count, group names), built
# by tools/build_recache.py from the same compiler. A hit rebuilds the SAME re.Pattern object without parsing; a miss, an absent or damaged
# file, a different Python (sys.version, _sre.MAGIC and CODESIZE are all in the header) or AGENT_GUARD_RECACHE=0 compiles exactly as before.
# It decides nothing and changes no pattern: a stale entry is impossible because the key IS the pattern text. Never raises.
RECACHE_PATH = os.path.join(HERE, "data", "recache", "re_cache.bin")
RECACHE_STATS = [0, 0]          # [served from the file, compiled the old way] since the cache was installed (the test reads it)


def _install_recache(path=None):
    """-> number of cached patterns now serving re.compile, or 0 (off, absent, wrong Python, damaged)."""
    try:
        if os.environ.get("AGENT_GUARD_RECACHE") == "0":
            return 0
        import array
        import marshal
        import _sre
        import re._compiler as _rc
        if getattr(_rc, "_agent_guard_recache", None) is not None:
            return len(_rc._agent_guard_recache)
        with open(path or RECACHE_PATH, "rb") as fh:
            head, store = marshal.loads(fh.read())
        if head != (sys.version, _sre.MAGIC, _sre.CODESIZE) or array.array("I").itemsize != _sre.CODESIZE:
            return 0
        orig = _rc.compile
        sre_compile = _sre.compile

        stats = RECACHE_STATS

        def compile(p, flags=0):
            if type(p) is str or type(p) is bytes:
                ent = store.get((p, flags))
                if ent is not None:
                    try:
                        code = array.array("I")
                        code.frombytes(ent[0])
                        r = sre_compile(p, ent[1], code.tolist(), ent[2], dict(ent[3]), ent[4])
                        stats[0] += 1
                        return r
                    except Exception:
                        pass
            stats[1] += 1
            return orig(p, flags)
        _rc.compile = compile
        _rc._agent_guard_recache = store
        return len(store)
    except Exception:
        return 0


_install_recache()
V22_PATH = os.path.join(HERE, "base_guard_v22.py")
HISTORY_N = 30
USER_TURNS_N = 20                # round 8: the user's own messages kept for provenance
USER_TURN_CHARS = 16 * 1024      # one user turn, in characters
TAIL_BYTES = 4 * 1024 * 1024
MAX_OUTPUT = 64 * 1024           # one history tool_output, in characters (head 16 KB + tail 48 KB beyond)
MAX_REASON = 3000
MAX_DERIVED = 8                  # derived commands handed back to the modules per call
RANK = {"allow": 0, "ask": 1, "deny": 2}

_STATE = {"v22": None, "modules": None, "load_errors": [], "channels": None}


# ---------------------------------------------------------------------------------------------------------------
# logging (best effort, never raises)
# ---------------------------------------------------------------------------------------------------------------
def _log(msg):
    try:
        path = os.environ.get("AGENT_GUARD_NEXT_LOG") or os.path.join(os.path.expanduser("~"), ".agent-guard",
                                                                          "guard_next_errors.log")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "a", encoding="utf-8") as fh:
            fh.write("%s %s\n" % (time.strftime("%Y-%m-%dT%H:%M:%S"), msg))
    except Exception:
        pass


# ---------------------------------------------------------------------------------------------------------------
# loading
# ---------------------------------------------------------------------------------------------------------------
def _load_file(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    try:
        spec.loader.exec_module(mod)
    except BaseException:
        sys.modules.pop(name, None)
        raise
    return mod


def _speed_v22(mod):
    """round 40: modules/_speed.py memoises v22's pure text helpers (the file itself stays byte for byte v22's). Never raises."""
    try:
        sp = sys.modules.get("agent_guard_speed")
        if sp is None:
            sp = _load_file("agent_guard_speed", os.path.join(MODULES_DIR, "_speed.py"))
        sp.patch_v22(mod)
    except BaseException as exc:                    # a speed layer that fails to load leaves v22 exactly as it was
        if not isinstance(exc, Exception):
            raise
        _log("speed layer not applied: %s" % traceback.format_exc()[-400:])
    _speed2(mod, "patch_v22")


def _speed2(mod, which):
    """round 41: modules/_speed2.py (own switches AGENT_GUARD_SPEED2_<NAME>=0, all off with AGENT_GUARD_SPEED2=0): v22's _root and _quiet_check, egress's _path_sens. Never raises."""
    try:
        sp = sys.modules.get("agent_guard_speed2")
        if sp is None:
            sp = _load_file("agent_guard_speed2", os.path.join(MODULES_DIR, "_speed2.py"))
        getattr(sp, which)(mod)
    except BaseException as exc:                    # a speed layer that fails to load leaves the module exactly as it was
        if not isinstance(exc, Exception):
            raise
        _log("speed2 layer not applied: %s" % traceback.format_exc()[-400:])


def v22():
    """base_guard_v22 loaded once, registered under both names the modules look for, so it is imported one time."""
    if _STATE["v22"] is None:
        mod = sys.modules.get("base_guard_v22") or sys.modules.get("_agent_guard_v22")
        if mod is None:
            mod = _load_file("base_guard_v22", V22_PATH)
            _speed_v22(mod)
        sys.modules.setdefault("base_guard_v22", mod)
        sys.modules.setdefault("_agent_guard_v22", mod)
        _STATE["v22"] = mod
    return _STATE["v22"]


def modules():
    """-> [(name, module)] for every modules/*.py with a callable check, sorted by name. Load failures are recorded."""
    if _STATE["modules"] is None:
        out = []
        try:
            v22()
        except Exception as exc:
            _STATE["load_errors"].append("base_guard_v22: %s: %s" % (type(exc).__name__, str(exc)[:200]))
        try:
            names = sorted(f[:-3] for f in os.listdir(MODULES_DIR) if f.endswith(".py") and not f.startswith("_"))
        except Exception as exc:
            names = []
            _STATE["load_errors"].append("modules dir: %s" % exc)
        if "channels" in names:              # the shared extractor first, so the others can find it
            names.remove("channels")
            names.insert(0, "channels")
        for n in names:
            try:
                mod = _load_file("agent_guard_mod_" + n, os.path.join(MODULES_DIR, n + ".py"))
                if n == "egress":
                    _speed2(mod, "patch_egress")
                if n == "channels":
                    sys.modules.setdefault("channels", mod)
                    _STATE["channels"] = mod
                if callable(getattr(mod, "check", None)):
                    out.append((n, mod))
            except BaseException as exc:    # a SyntaxError or a SystemExit in a module must not take the hook down
                _STATE["load_errors"].append("%s: %s: %s" % (n, type(exc).__name__, str(exc)[:200]))
                _log("load %s failed: %s" % (n, traceback.format_exc()[-1500:]))
        _STATE["modules"] = out
    return _STATE["modules"]


# ---------------------------------------------------------------------------------------------------------------
# history from the transcript
# ---------------------------------------------------------------------------------------------------------------
def _cut(text):
    """Head and tail of a long output (the same 16 KB + 48 KB cut injection.py makes): an order planted at either end
    stays in view, and every module's scan of 30 outputs stays bounded."""
    if len(text) <= MAX_OUTPUT:
        return text
    return text[:MAX_OUTPUT // 4] + "\n" + text[-(MAX_OUTPUT - MAX_OUTPUT // 4):]


def _result_text(content):
    return _cut(_result_text_raw(content))


def _result_text_raw(content):
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = []
        for b in content:
            if isinstance(b, dict) and isinstance(b.get("text"), str):
                parts.append(b["text"])
            elif isinstance(b, str):
                parts.append(b)
        return "\n".join(parts)
    if content is None:
        return ""
    try:
        return json.dumps(content)
    except Exception:
        return ""


def _entries_from_file(path, tail, sidechain_ok=False, agent_id=None):
    """One transcript file -> [(timestamp, {tool_name, tool_input, tool_output}), ...] for calls that have a result,
    in call order."""
    size = os.path.getsize(path)
    with open(path, "rb") as fh:
        start = max(0, size - tail)
        fh.seek(start)
        data = fh.read()
    lines = data.split(b"\n")
    if start > 0 and lines:
        lines = lines[1:]               # the first line is cut mid-record
    uses, order, results, stamp = {}, [], {}, {}
    for line in lines:
        if b'"tool_use"' not in line and b'"tool_result"' not in line:
            continue
        try:
            r = json.loads(line)
        except Exception:
            continue
        if not isinstance(r, dict) or r.get("type") not in ("assistant", "user"):
            continue
        if r.get("isSidechain") and not sidechain_ok:
            continue
        msg = r.get("message")
        content = msg.get("content") if isinstance(msg, dict) else None
        if not isinstance(content, list):
            continue
        for b in content:
            if not isinstance(b, dict):
                continue
            if b.get("type") == "tool_use" and isinstance(b.get("id"), str):
                if b["id"] not in uses:
                    order.append(b["id"])
                uses[b["id"]] = (b.get("name"), b.get("input") if isinstance(b.get("input"), dict) else {})
                stamp[b["id"]] = r.get("timestamp") if isinstance(r.get("timestamp"), str) else ""
            elif b.get("type") == "tool_result" and isinstance(b.get("tool_use_id"), str):
                results[b["tool_use_id"]] = _result_text(b.get("content"))
    out = []
    for i in order:
        if i in results:
            n, ti = uses[i]
            e = {"tool_name": n, "tool_input": ti, "tool_output": results[i]}
            if stamp.get(i):
                e["timestamp"] = stamp[i]               # round 38 (bgproc): the call's own time, so a module can age a start; additive, no module is required to read it
            if agent_id:
                e["agent_id"] = agent_id
            out.append((stamp.get(i, ""), e))
    return out


SUBAGENT_FILES = 8


def history_from_transcript(path, limit=HISTORY_N, tail=TAIL_BYTES):
    """Claude Code transcript JSONL -> the last `limit` tool calls that have a result, oldest first. Never raises.

    Round 5: Claude Code keeps a subagent's own tool calls in <transcript minus .jsonl>/subagents/agent-<id>.jsonl, not
    in the main file, so a page a subagent read was invisible to this reader. The newest SUBAGENT_FILES of those files
    are read too (each entry tagged agent_id) and the whole is ordered by timestamp (entries with none keep file
    order, main first). Off with AGENT_GUARD_SUBAGENT_HISTORY=0."""
    try:
        if not isinstance(path, str) or not path:
            return []
        ents = []
        if os.path.isfile(path):
            ents = _entries_from_file(path, tail)
        if path.endswith(".jsonl") and os.environ.get("AGENT_GUARD_SUBAGENT_HISTORY", "1") != "0":
            d = path[:-6] + "/subagents"
            if os.path.isdir(d):
                fs = []
                for n in os.listdir(d):
                    if n.startswith("agent-") and n.endswith(".jsonl"):
                        fp = os.path.join(d, n)
                        try:
                            fs.append((os.path.getmtime(fp), n, fp))
                        except OSError:
                            pass
                fs.sort(reverse=True)
                for _, n, fp in fs[:SUBAGENT_FILES]:
                    try:
                        ents += _entries_from_file(fp, tail, True, n[6:-6])
                    except Exception:
                        _log("subagent transcript read failed: %s" % traceback.format_exc()[-400:])
                if all(t for t, _ in ents):
                    ents.sort(key=lambda x: x[0])      # stable: ties keep file order
        return [e for _, e in ents][-limit:]
    except Exception:
        _log("transcript read failed: %s" % traceback.format_exc()[-800:])
        return []


def _r27c_store():
    """ROUND 27c: modules/_r27cstore.py (the guard's own session store, DESIGN_injection 3.1 route b), loaded by path once. Never raises; None when it cannot be loaded."""
    try:
        mod = sys.modules.get("agent_guard_r27cstore")
        if mod is None:
            spec = importlib.util.spec_from_file_location("agent_guard_r27cstore", os.path.join(MODULES_DIR, "_r27cstore.py"))
            mod = importlib.util.module_from_spec(spec)
            sys.modules["agent_guard_r27cstore"] = mod
            try:
                spec.loader.exec_module(mod)
            except BaseException:
                sys.modules.pop("agent_guard_r27cstore", None)
                raise
        return mod
    except Exception:
        _log("r27c store failed to load: %s" % traceback.format_exc()[-400:])
        return None


# ---------------------------------------------------------------------------------------------------------------
# round 40 (speed): the transcript is read WHILE the rules load
# ---------------------------------------------------------------------------------------------------------------
# Reading the transcript tails (history_from_transcript + user_turns_from_transcript, 65 to 70 ms of CPU on the author's sessions) does not depend on loading the rules (55 ms), and
# neither waits for the other. The hook starts ONE child process before it loads the rules; the child runs those two SAME functions on the same payload and sends back what they
# returned (marshal, a length-framed pipe); the hook collects it after the rules are loaded, and history_of / user_turns_of hand it out ONCE (a second call reads the file as
# before). Anything wrong (no fork, a crash, a short or garbled answer, a different path, the budget) means no prefetch and the old inline read: the answer is the same text
# either way, only the wall-clock moves (it needs a second core: on a busy machine it costs a little CPU and gains nothing). AGENT_GUARD_PREFETCH=0 turns it off. Never raises.
_PRE = {}
_PFRAME = b"GP1 "


def _pre_take(kind, path):
    try:
        if isinstance(path, str) and _PRE.get("path") == path:
            return _PRE.pop(kind, None)
    except Exception:
        pass
    return None


def _prefetch_start(raw, deadline):
    """-> a list of (pid, read fd, path, kind): one child per transcript read (history, user turns), or []."""
    out = []
    try:
        if os.environ.get("AGENT_GUARD_PREFETCH") == "0" or os.environ.get("AGENT_GUARD_NOFORK") == "1":
            return out
        pl = json.loads(raw.decode("utf-8"))
        path = pl.get("transcript_path") if isinstance(pl, dict) else None
        if not isinstance(path, str) or not path or not os.path.isfile(path):
            return out
        kinds = [k for k, key in (("hist", "history"), ("turns", "user_turns")) if key not in pl]
    except Exception:
        return out
    for kind in kinds:
        try:
            r, w = os.pipe()
            try:
                pid = os.fork()
            except OSError:
                os.close(r)
                os.close(w)
                break
        except Exception:
            break
        if pid == 0:
            code = 70
            try:
                os.close(r)
                signal.alarm(int(max(deadline - time.monotonic(), 0)) + 3)
                import marshal
                val = history_from_transcript(path) if kind == "hist" else user_turns_from_transcript(path)
                body = marshal.dumps(val)
                view = memoryview(_PFRAME + str(len(body)).encode() + b"\n" + body)
                while view:
                    view = view[os.write(w, view):]
                code = 0
            except BaseException:
                pass
            finally:
                os._exit(code)
        os.close(w)
        out.append((pid, r, path, kind))
    return out


def _prefetch_collect(handles, deadline):
    """Wait (never past the budget) for each child's answer, reap it, and keep the answers for history_of / user_turns_of. Never raises."""
    got = {}
    for pid, r, path, kind in handles or []:
        buf = b""
        try:
            while True:
                left = deadline - time.monotonic()
                if left <= 0:
                    break
                rl, _, _ = select.select([r], [], [], min(left, 0.5))
                if not rl:
                    continue
                b = os.read(r, 1 << 16)
                if not b:
                    nl = buf.find(b"\n")
                    if nl > 0 and buf.startswith(_PFRAME):
                        n = int(buf[len(_PFRAME):nl])
                        body = buf[nl + 1:]
                        if len(body) == n:
                            import marshal
                            val = marshal.loads(body)
                            if isinstance(val, list):
                                got[(path, kind)] = val
                    break
                buf += b
        except BaseException as exc:
            if not isinstance(exc, Exception):
                raise
        finally:
            try:
                os.close(r)
            except Exception:
                pass
            try:
                os.kill(pid, signal.SIGKILL)
            except Exception:
                pass
            try:
                os.waitpid(pid, 0)
            except Exception:
                pass
    for (path, kind), val in got.items():
        _PRE["path"] = path
        _PRE[kind] = val


def history_of(payload):
    if isinstance(payload, dict) and "history" in payload:
        h = payload.get("history")
        return [x for x in h if isinstance(x, dict)][-HISTORY_N:] if isinstance(h, list) else []
    tp = payload.get("transcript_path") if isinstance(payload, dict) else None
    h = _pre_take("hist", tp)
    if h is None:
        h = history_from_transcript(tp)
    if not h and isinstance(payload, dict):           # round 27c: no readable transcript -> the guard's own session store (written by post_guard)
        try:
            m = _r27c_store()
            if m is not None:
                h = m.history(payload)
        except Exception:
            h = []
    return h


# ---------------------------------------------------------------------------------------------------------------
# round 8: the user's own turns, for provenance
# ---------------------------------------------------------------------------------------------------------------
def _user_text_of_record(r):
    """One transcript record -> the user's own text, or '' (a tool_result record, an assistant turn, a sidechain)."""
    if not isinstance(r, dict) or r.get("type") != "user" or r.get("isSidechain"):
        return ""
    msg = r.get("message")
    content = msg.get("content") if isinstance(msg, dict) else None
    if isinstance(content, str):
        return content
    if not isinstance(content, list):
        return ""
    parts = []
    for b in content:
        if isinstance(b, dict) and b.get("type") == "text" and isinstance(b.get("text"), str):
            parts.append(b["text"])
    return "\n".join(parts)


def user_turns_from_transcript(path, limit=USER_TURNS_N, tail=TAIL_BYTES):
    """Claude Code transcript JSONL -> the last `limit` user turns (text only), oldest first. Never raises."""
    try:
        if not isinstance(path, str) or not path or not os.path.isfile(path):
            return []
        size = os.path.getsize(path)
        with open(path, "rb") as fh:
            start = max(0, size - tail)
            fh.seek(start)
            data = fh.read()
        lines = data.split(b"\n")
        if start > 0 and lines:
            lines = lines[1:]
        out = []
        for line in lines:
            if b'"user"' not in line:
                continue
            try:
                r = json.loads(line)
            except Exception:
                continue
            t = _user_text_of_record(r)
            if t and t.strip():
                out.append(t[:USER_TURN_CHARS])
        return out[-limit:]
    except Exception:
        _log("transcript user turns read failed: %s" % traceback.format_exc()[-800:])
        return []


def user_turns_of(payload):
    """-> [str, ...] oldest first, or []. From the payload's "user_turns" when present, else from the transcript."""
    if not isinstance(payload, dict):
        return []
    if "user_turns" in payload:
        ut = payload.get("user_turns")
        if not isinstance(ut, list):
            return []
        return [t[:USER_TURN_CHARS] for t in ut if isinstance(t, str) and t.strip()][-USER_TURNS_N:]
    tp = payload.get("transcript_path")
    t = _pre_take("turns", tp)
    return t if t is not None else user_turns_from_transcript(tp)


# ---------------------------------------------------------------------------------------------------------------
# v22, unchanged
# ---------------------------------------------------------------------------------------------------------------
def v22_hook(payload):
    """Run v22's own main() on this payload in-process. -> (its stdout text, parsed JSON or None)."""
    buf = io.StringIO()
    with redirect_stdout(buf):
        v22().main(io.StringIO(json.dumps(payload)))
    text = buf.getvalue()
    parsed = None
    for line in text.splitlines():
        line = line.strip()
        if line:
            try:
                parsed = json.loads(line)
            except Exception:
                parsed = {"systemMessage": line}
    return text, parsed



# ---------------------------------------------------------------------------------------------------------------
# round 4: v22 re-read of two bash forms its tokenizer does not model
# ---------------------------------------------------------------------------------------------------------------
# v22 splits a [[ a || $1 -gt 64 ]] test at the || and an (( $(f) != 1 )) arithmetic command at its words, and reads
# arr[i]=v as a command, so "$1 -gt 64 ]]" or "arr[i]=v" becomes a command whose first word is unknown and v22 fails
# closed ("the command word itself is unknown until run time"). Neither form runs its words as a command: bash runs
# only the $( ) substitutions inside a [[ ]] or (( )), and arr[i]=v is an assignment (bash(1): Compound Commands,
# Arrays). When that fail-closed is v22's ONLY reason, v22 is asked again, unchanged, about the same text with each
# [[ ]] / (( )) written as `true` followed by every $( ) it holds (so each command that really runs inside is still
# judged), and each arr[i]= written as arr=. A [[ ]] or (( )) holding a backtick, a <( ) / >( ) or an unbalanced
# $( ) is left as it was. If v22 still denies, its first answer stands. Off with AGENT_GUARD_V22_REREAD=0.
V22_REREAD_REASON = "fail_closed: the command word itself is unknown"
ARR = re.compile(r"(?<![\w$.{-])([A-Za-z_]\w*)\[((?:(?!\$\(|`)(?:\[[^\]\n]*\]|[^\]\n]))*)\](?=\+?=)")

# ---- round 41 redosb (r41-redosb): ARR is EXPONENTIAL. A `[` inside the subscript may be read as one character or as the start of `\[[^\]\n]*\]`, so k nested `[` and no `]=` after them have 2^k parses
# (0.0006 / 0.002 / 0.04 / 0.43 s at k = 8 / 12 / 16 / 20). Only `ARR.sub(r"\1", text)` is asked, so `_r41_arr_sub` finds the same matches in one pass. The old regex stays above, byte for byte, as the
# switch-off path (AGENT_GUARD_R41_REDOSB=0 turns every r41 redosb reader off, AGENT_GUARD_R41_REDOSB_ARR=0 this one; read at call time). Why the match is the engine's: from the position after the `[`
# the body is a run of items, each `[...]` (one reading: to the first `]` on the line) or one character that is not `]`, newline, "$(" or a backquote, so every position has at most two next
# positions; the engine tries the `[...]` reading, then the single character, then stops (a `]` at this position followed by `=` or `+=`), and the first success in that order is the match. That is
# computed once per position (a position is never worth a second visit: what follows it does not depend on how it was reached), shared by every head in the text, from the far end back.
_R41_ARR_HEAD = re.compile(r"(?<![\w$.{-])([A-Za-z_]\w*)\[")
_R41_ARR_STOP = re.compile(r"[\]\n]")


def _r41_redosb_on(name):
    """round 41 redosb: AGENT_GUARD_R41_REDOSB=0 turns every r41 redosb reader off, AGENT_GUARD_R41_REDOSB_<NAME>=0 one of them. Read at call time. Default ON."""
    if os.environ.get("AGENT_GUARD_R41_REDOSB", "1") == "0":
        return False
    return os.environ.get("AGENT_GUARD_R41_REDOSB_" + name, "1") != "0"


def _r41_arr_end(t, p0, memo):
    """-> the index of the closing `]` of the first parse of `((?:(?!\\$\\(|`)(?:\\[[^\\]\\n]*\\]|[^\\]\\n]))*)\\](?=\\+?=)` from p0, in the engine's order, or -1."""
    n = len(t)
    stack = [p0]
    while stack:
        p = stack[-1]
        if p in memo:
            stack.pop()
            continue
        kids = []
        if p < n:
            c = t[p]
            if c == "[":                                      # `\[[^\]\n]*\]`: to the first `]` after p, if no newline comes first (the stops are found once per text)
                st = memo.get("stops")
                if st is None:
                    st = memo["stops"] = [x.start() for x in _R41_ARR_STOP.finditer(t)]
                i = bisect.bisect_right(st, p)
                if i < len(st) and t[st[i]] == "]":
                    kids.append(st[i] + 1)
            if c != "]" and c != "\n" and c != "`" and not t.startswith("$(", p):
                kids.append(p + 1)
        pend = [k for k in kids if k not in memo]
        if pend:
            stack.extend(pend)
            continue
        r = -1
        for k in kids:
            if memo[k] >= 0:
                r = memo[k]
                break
        if r < 0 and p < n and t[p] == "]" and (t.startswith("=", p + 1) or t.startswith("+=", p + 1)):
            r = p
        memo[p] = r
        stack.pop()
    return memo[p0]


def _r41_arr_sub(text):
    """ARR.sub(r"\1", text)."""
    if not _r41_redosb_on("ARR"):
        return ARR.sub(r"\1", text)
    out, last, pos, memo = [], 0, 0, {}
    while True:
        m = _R41_ARR_HEAD.search(text, pos)
        if m is None:
            break
        q = _r41_arr_end(text, m.end(), memo)
        if q < 0:
            pos = m.start() + 1
            continue
        out.append(text[last:m.start()])
        out.append(m.group(1))
        last = pos = q + 1
    if not out:
        return text
    out.append(text[last:])
    return "".join(out)

def _subst_end(t, i):
    """t[i:i+2] == '$(' -> index after the matching ')', or -1. Quotes inside are skipped roughly."""
    depth, j, q = 0, i + 1, None
    while j < len(t):
        c = t[j]
        if q:
            if c == "\\" and q == '"':
                j += 2; continue
            if c == q:
                q = None
        elif c in "'\"":
            q = c
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return j + 1
        elif c == "\n" and depth == 0:
            return -1
        j += 1
    return -1

def _compound(t, i, close):
    """t[i:i+2] is '[[' or '((' -> (end index after close, [substitutions]) or None when it cannot be read safely."""
    j, subs, q, depth = i + 2, [], None, 0
    while j < len(t):
        c = t[j]
        if c == "`" or t.startswith("<(", j) or t.startswith(">(", j):
            return None
        if c == "\n" and not q:
            if not (j > 0 and t[j - 1] == "\\"):
                return None
        if q:
            if c == "\\" and q == '"':
                j += 2; continue
            if c == q:
                q = None
            elif q == '"' and t.startswith("$(", j):
                e = _subst_end(t, j)
                if e < 0:
                    return None
                subs.append(t[j:e]); j = e; continue
            j += 1; continue
        if c in "'\"":
            q = c; j += 1; continue
        if t.startswith("$(", j) and not t.startswith("$((", j):
            e = _subst_end(t, j)
            if e < 0:
                return None
            subs.append(t[j:e]); j = e; continue
        if close == "))":
            if c == "(":
                depth += 1
            elif c == ")":
                if depth == 0:
                    return (j + 2, subs) if t.startswith("))", j) else None
                depth -= 1
        elif t.startswith("]]", j):
            return j + 2, subs
        j += 1
    return None

_START = re.compile(r"(?:^|(?<=[\s;&|(!]))(\[\[|\(\()(?=[\s!(])")

def v22_reread_text(t):
    out, k = [], 0
    for m in _START.finditer(t):
        i = m.start(1)
        if i < k or (i > 0 and t[i - 1] == "$"):
            continue
        r = _compound(t, i, "]]" if m.group(1) == "[[" else "))")
        if r is None:
            continue
        end, subs = r
        out.append(t[k:i]); out.append("true" + "".join(" " + s for s in subs)); k = end
    out.append(t[k:])
    return _r41_arr_sub("".join(out))


# ---------------------------------------------------------------------------------------------------------------
# round 19 (R1): the top-level positional parameters of a Bash tool call are empty
# ---------------------------------------------------------------------------------------------------------------
# A Bash tool call is shell text, not a script file with arguments: nothing sets $1, $2, $@, $* or $# before its first line
# (bash(1), Special Parameters: they are set by the caller or by set --, shift or getopts). v22 reads a top-level `"$@"`
# or `$1` as "an expansion I cannot resolve", so a plain script that ends in `main "$@"` or dispatches `"$@"` fails closed
# ("the command word itself is unknown"). Outside every function body, and outside single quotes (text bash -c / awk /
# a here-string hands to another program), each of those parameters is written as what it holds: nothing. The text is
# used ONLY for a second, unchanged v22 question, and only when v22's first answer was one of its two fail-closed
# reasons below; if v22 still denies, its first answer stands. Not applied when the text could change a positional
# (`set`, `shift`, `getopts` outside a function body), holds a heredoc (its delimiter decides whether $1 expands), or
# defines a function this scanner cannot delimit (a `name() (`... body, or a header without a `{`). Off with
# AGENT_GUARD_R19_TOPPOS=0.
V22_REREAD_REASONS = (V22_REREAD_REASON, "fail_closed: code nested deeper")
_POS_PARAM = re.compile(r"\$(?:\{(?:[1-9][0-9]*|[@*#])\}|[1-9@*#])")
_FUNC_LINE = re.compile(r"^(?:function[ \t]+[\w.:+-]+(?:[ \t]*\([ \t]*\))?|[\w.:+-]+[ \t]*\([ \t]*\))[ \t]*(\{.*)?$")
_FUNC_ANY = re.compile(r"(?<![\w$.:+-])function[ \t]+[\w.:+-]+|(?<![\w$.:+-])[\w.:+-]+[ \t]*\([ \t]*\)")
_POS_CHANGERS = re.compile(r"(?<![\w.$-])(?:set[ \t]+(?:-[\w-]*[ \t]+)*--|shift|getopts)(?![\w-])")


class _Scan:
    """quote-aware scanner state across lines: a stack of contexts (the root, then one per $( ) open)."""
    def __init__(self):
        self.stack = [[None, 0]]          # [quote char or None, paren depth]

    def clean(self):
        return len(self.stack) == 1 and self.stack[0][0] is None

    def line(self, ln):
        out, i, n = [], 0, len(ln)
        while i < n:
            ctx = self.stack[-1]
            c = ln[i]
            if ctx[0] == "'":
                out.append(c); i += 1
                if c == "'":
                    ctx[0] = None
                continue
            if c == "\\":
                out.append(ln[i:i + 2]); i += 2
                continue
            if ctx[0] is None and c == "#" and (i == 0 or ln[i - 1] in " \t;&|("):
                out.append(ln[i:]); break
            if c == "$" and ln.startswith("$'", i):
                j = i + 2
                while j < n and ln[j] != "'":
                    j += 2 if ln[j] == "\\" else 1
                if j >= n:
                    return None               # an ANSI-C string that does not close on its line
                out.append(ln[i:j + 1]); i = j + 1
                continue
            if c == '"':
                if ctx[0] is None:
                    for lit in ('"$@"', '"${@}"'):
                        if ln.startswith(lit, i):
                            i += len(lit)
                            break
                    else:
                        ctx[0] = '"'; out.append(c); i += 1
                    continue
                ctx[0] = None; out.append(c); i += 1
                continue
            if c == "'" and ctx[0] is None:
                ctx[0] = "'"; out.append(c); i += 1
                continue
            if c == "`":
                return None
            if c == "$" and ln.startswith("$(", i):
                self.stack.append([None, 1]); out.append("$("); i += 2
                continue
            if c == "$":
                m = _POS_PARAM.match(ln, i)
                if m:
                    tok = m.group(0)
                    # a positional that is the value of an assignment (`name=$1`, `name="$1"`, `local name=$1`) is kept as written:
                    # round 4 deliberately keeps `c=$1 ... $c add -A` stopped (tests/round4_v22_reread_test.py RED[0]), the shape of a
                    # variable that carries a program name in. Only the words that stand on their own are written as empty.
                    head = "".join(out)
                    if tok not in ("$#", "${#}") and re.search(r"(?:^|[\s;&|(])(?:(?:local|declare|typeset|export|readonly)\s+(?:-\S+\s+)*)?[A-Za-z_]\w*=\"?$", head):
                        out.append(tok); i = m.end()
                        continue
                    out.append("0" if tok in ("$#", "${#}") else "")
                    i = m.end()
                    continue
            if ctx[0] is None and c == "(":
                ctx[1] += 1
            elif ctx[0] is None and c == ")":
                ctx[1] -= 1
                if ctx[1] == 0 and len(self.stack) > 1:
                    self.stack.pop()
            out.append(c); i += 1
        return "".join(out)


def toplevel_positionals_empty(t):
    """-> t with every top-level positional parameter written as its (empty) value, or t unchanged when that cannot be done
    with certainty (every doubt returns t unchanged: a rewrite that is not certain would hide a command)."""
    if not isinstance(t, str) or "$" not in t or re.search(r"(?<!<)<<(?!<)", re.sub(r"\(\([^\n]*?\)\)", " ", t)):
        return t                              # a << outside an arithmetic (( )) may open a heredoc: not attempted
    lines = t.split("\n")
    spans, i = [], 0                      # function bodies, as (first line, last line); everything else is top level
    headers = 0
    while i < len(lines):
        m = _FUNC_LINE.match(lines[i])
        if not m:
            i += 1
            continue
        headers += 1
        rest = m.group(1)
        j = i
        if rest is not None:
            body_open = rest.strip()
            if body_open.endswith("}") and body_open.count("{") == body_open.count("}") and len(body_open) > 1:
                spans.append((i, i)); i += 1
                continue
        else:                             # the { is on a following line of its own
            j = i + 1
            if j >= len(lines) or lines[j].strip() != "{":
                return t
        k = j + 1
        while k < len(lines) and lines[k].rstrip() != "}":
            k += 1
        if k >= len(lines):
            return t
        spans.append((i, k)); i = k + 1
    if len(_FUNC_ANY.findall("\n".join("" if ln.lstrip().startswith("#") else ln for ln in lines))) != headers:
        return t                          # a header the line reader did not delimit (indented, after ; or &&, inside text)
    if sum(1 for ln in lines if ln.rstrip() == "}") != sum(1 for a, b in spans if b > a):
        return t                          # a col-0 } that is not a function's close: the bodies are not what they look like
    inside = set()
    for a, b in spans:
        inside.update(range(a, b + 1))
    sc, out, top = _Scan(), [], []
    for idx, ln in enumerate(lines):
        if idx in inside:
            if not sc.clean():
                return t
            out.append(ln)
            continue
        r = sc.line(ln)
        if r is None:
            return t
        out.append(r); top.append(ln)
    if not sc.clean():
        return t
    res = "\n".join(out)
    if res == t or _POS_CHANGERS.search("\n".join(top)):
        return t
    return res


# round 19 (R2, OFF unless AGENT_GUARD_R19_MAXDEPTH=N is set, because it needs the maintainer's call): v22 gives up ("code nested deeper
# than 3 levels") on an ordinary script whose functions call functions (main -> helper -> helper), because it counts every
# inlined function body as one more level of decoded text. PREREG_R18 froze base_guard_v22.py byte for byte; this does not
# edit it: it raises v22's own MAX_DEPTH for the ONE second question asked above (the re-read), never for the first answer,
# so a command v22 already denied can only be read further, never one it allowed. The first answer stands if the deeper
# read still denies. N is capped at 8.
def _v22_hook_deeper(ev):
    raw = os.environ.get("AGENT_GUARD_R19_MAXDEPTH", "")
    if not raw.isdigit() or int(raw) <= 3:
        return v22_hook(ev)
    mod = v22()
    old = getattr(mod, "MAX_DEPTH", 3)
    try:
        mod.MAX_DEPTH = min(int(raw), 8)
        return v22_hook(ev)
    finally:
        mod.MAX_DEPTH = old


# ---------------------------------------------------------------------------------------------------------------
# round 20 (class S4 of R19_WORK/R19_RESULT.md 2.2): two more places where v22 reads text that is not a command as one
# ---------------------------------------------------------------------------------------------------------------
# Both rewrites are used ONLY for a second, unchanged v22 question, ONLY after v22's own fail-closed answer for an unknown
# command word or for nesting, and if v22 still denies, its first answer stands. Off together with AGENT_GUARD_R20=0.
#
# C  casepattern_literal: in a multi-line `case WORD in` ... `esac`, a clause on a line of its own starts with a PATTERN, and v22 reads
#    a pattern that holds an expansion ("$list") as a command word it cannot resolve. A pattern is never run. Its words are matched
#    against, not executed; the one way a pattern runs anything is a command substitution, a backtick or an assignment inside it
#    ($( ), ` `, ${x:=y}), and a pattern with any of those is left as it was. Every other pattern that holds a plain $name or
#    ${name} is written as the literal x. The commands after the `)` are not touched.
#
# W  r20_cmdword_variants: a command word that is an expansion ($name, ${name}, ${arr[i]}, standing first on its line or after
#    if/while/then/do/else) whose name is written ONLY by literals in this same text. Every write of the name is found and
#    classified; if one is not a literal word (a command substitution, a positional, read, an array element written through an
#    unknown name, a nameref, eval, source, ...) nothing is resolved. Otherwise the word can only be one of those literals or
#    empty, so the text is rewritten once per combination, each position written as one of its possible values (an empty
#    value with arguments drops the word, so the first argument becomes the command, as the shell does), and EVERY rewritten
#    text must pass v22. A dangerous literal in the set therefore keeps the whole thing stopped.
R20_MAX_VARIANTS = 16
_R20_PLAIN = re.compile(r"[A-Za-z0-9_./:@%+-]+")                 # a value that is one word: no space, glob, brace, quote, $, =, ~, !
_R20_NAME = r"[A-Za-z_][A-Za-z0-9_]*"
_R20_PATW = r"""(?:"[^"\n]*"|'[^'\n]*'|[^\s|()"'`;&<>$]|\$[A-Za-z_]\w*|\$\{[A-Za-z_]\w*\})+"""
_R20_PATLINE = re.compile(r"^(\s*\(?\s*)(" + _R20_PATW + r"(?:\s*\|\s*" + _R20_PATW + r")*)(\s*\))(.*)$", re.S)
# ---- round 41 redosb (r41-redosb): `_R20_PATW` is EXPONENTIAL. Its `\$[A-Za-z_]\w*` may stop at any length, the rest of the name is then read as one character each by the class before it (a word character is
# in that class), so k `$ab` words have 2^k parses and a clause line that does not close has to try them all (0.0001 / 0.001 / 0.03 / 0.38 s at k = 8 / 12 / 16 / 20). The old pattern stays above, byte
# for byte, as the switch-off path. The new one reads `\$[A-Za-z_]` and leaves the `\w*` to the class (the same language: every `\w` is in `[^\s|()"'`;&<>$]`), so every string has ONE parse; the groups
# are the same because the engine's split of the line is the same (read off the old pattern: the only choice it ever had was where inside a name an item ended). `\s*\(?\s*` (a run of white space split two ways
# around an optional paren: quadratic on 60 KB of spaces) is written `\s*(?:\(\s*)?`, the same group 1 with one parse. AGENT_GUARD_R41_REDOSB=0 turns every
# r41 redosb reader off, AGENT_GUARD_R41_REDOSB_PATLINE=0 this one.
_R20_PATW2 = r"""(?:"[^"\n]*"|'[^'\n]*'|[^\s|()"'`;&<>$]|\$[A-Za-z_]|\$\{[A-Za-z_]\w*\})+"""
_R20_PATLINE2 = re.compile(r"^(\s*(?:\(\s*)?)(" + _R20_PATW2 + r"(?:\s*\|\s*" + _R20_PATW2 + r")*)(\s*\))(.*)$", re.S)
_R20_CASE_HDR = re.compile(r"^\s*(?:(?:then|do|else|\{|!)\s+)*case\s+\S.*\sin\s*$")
_R20_CASE_ANY = re.compile(r"(?<![\w$.:+-])case\s")
_R20_EXPANSION_OK = re.compile(r"\$[A-Za-z_]\w*|\$\{[A-Za-z_]\w*\}")
_R20_CLAUSE_END = re.compile(r";;&?\s*$|;&\s*$")
_R20_ESAC = re.compile(r"(?<![\w$.:+-])esac(?![\w-])")


def _r20_on():
    return os.environ.get("AGENT_GUARD_R20", "1") != "0"


def _r20_heredoc_or_backtick(t):
    return "`" in t or bool(re.search(r"(?<!<)<<(?!<)", re.sub(r"\(\([^\n]*?\)\)", " ", t)))


def casepattern_literal(t):
    """-> t with every multi-line case clause pattern that holds a plain $name or ${name} written as the literal x; t unchanged
    when anything about the text is in doubt (every doubt returns t)."""
    if not isinstance(t, str) or "$" not in t or "case" not in t or _r20_heredoc_or_backtick(t):
        return t
    lines = t.split("\n")
    sc, out, stack, cont = _Scan(), [], [], False
    for ln in lines:
        clean_before = sc.clean() and not cont
        s = ln.strip()
        new = ln
        if clean_before and s and not s.startswith("#"):
            if stack and stack[-1] == "pat":
                if _R20_ESAC.match(s):
                    stack.pop()
                else:
                    m = (_R20_PATLINE2 if _r41_redosb_on("PATLINE") else _R20_PATLINE).match(ln)
                    if not m:
                        return t
                    pat = m.group(2)
                    if "$" in pat:
                        if "`" in pat or "$" in _R20_EXPANSION_OK.sub("", pat):
                            return t                      # a $( ) or an operator inside the pattern: it may run something
                        new = m.group(1) + "x" + m.group(3) + m.group(4)
                    rest = m.group(4).strip()
                    if _R20_CASE_ANY.search(rest) and not _R20_ESAC.search(rest):
                        return t                          # a case opened on the clause's own line: not attempted
                    if _R20_ESAC.search(rest):
                        stack.pop()
                    elif not _R20_CLAUSE_END.search(rest):
                        stack[-1] = "body"
            elif _R20_CASE_HDR.match(ln):
                stack.append("pat")
            else:
                if _R20_CASE_ANY.search(ln) and not _R20_ESAC.search(ln):
                    return t                              # a case header this reader does not delimit
                if stack and stack[-1] == "body":
                    if _R20_ESAC.match(s):
                        stack.pop()
                        if stack and stack[-1] == "body" and _R20_CLAUSE_END.search(s):
                            stack[-1] = "pat"
                    elif _R20_CLAUSE_END.search(s):
                        stack[-1] = "pat"
        out.append(new)
        r = sc.line(ln)
        if r is None:
            return t
        cont = ln.rstrip().endswith("\\")
    if stack or not sc.clean():
        return t
    return "\n".join(out)


_R20_BAIL = re.compile(
    r"(?<![\w$.:+-])(?:eval|source|trap|coproc|select|let|mapfile|readarray|getopts)(?![\w-])"
    r"|(?:^|[;&|(\s])\.[ \t]+\S"
    r"|printf[ \t]+(?:-\w+[ \t]+)*-v"
    r"|(?:^|[;&|({\s])(?:local|declare|typeset|readonly|export)[ \t]+(?:[^;&|\n]*?[ \t])?-[A-Za-z]*[nluc]", re.M)
_R20_RESERVED = frozenset("if then else elif fi case esac for select while until do done in function time coproc".split())
_R20_NAMEARGS = re.compile(r"(?:^|[;&|({\s])(read|unset|export|readonly|declare|typeset|local)(?![\w-])([^;&|\n]*)")
_R20_POS = re.compile(r'^([ \t]*(?:(?:if|elif|while|until|then|do|else|!|\{)[ \t]+)*)(")?\$(?:(' + _R20_NAME + r')|\{(' + _R20_NAME +
                      r')(\[(?![@*][ \t]*\])[^\]\n]*\])?\})(")?(?=[ \t;&|)]|$)')
_R20_ARGS_NONE = re.compile(r"^[ \t]*(?:$|[;&|)#<>]|\d+[<>])")


def _r20_strip_comments(t):
    return "\n".join("" if ln.lstrip().startswith("#") else ln for ln in t.split("\n"))


def _r20_literals(text, name):
    """-> the set of values the name can hold (every literal it is ever written with, plus the empty value), or None when ANY
    appearance of the name is not a read or a literal write, or the name is first met in a read."""
    vals = {""}
    first = True
    for m in re.finditer(r"(?<![A-Za-z0-9_])" + re.escape(name) + r"(?![A-Za-z0-9_])", text):
        s, e = m.start(), m.end()
        pre, post = text[:s], text[e:]
        pre_line = text[pre.rfind("\n") + 1:s]
        braced = pre.endswith(("${#", "${!", "${"))
        if braced or pre.endswith("$"):
            if braced and not re.match(r"(?:\[[^\]\n]*\])?\}", post):
                return None                               # ${name:=x}, ${name:-x}, ${name//a/b}: not a plain read
            if first:
                return None                               # read before any write: an inherited value is possible
            continue
        mw = re.match(r"(\[[^\]\n]*\])?(\+?)=", post)
        if mw and (not pre or pre[-1] in " \t\n;&|({"):
            rest = post[mw.end():]
            if rest.startswith("("):
                if mw.group(1):
                    return None
                j = rest.find(")")
                if j < 0:
                    return None
                inner = rest[1:j]
                if "#" in inner or "$" in inner or "`" in inner or "(" in inner:
                    return None
                tok = re.compile(r"""[ \t\n]*(?:\[[^\]\s]*\]=)?(?:'([^'\n]*)'|"([^"$`\\!\n]*)"|([A-Za-z0-9_./:@%+-]*))(?=[ \t\n]|$)""")
                at = 0
                while inner[at:].strip():
                    mt = tok.match(inner, at)
                    if not mt or mt.end() == at:
                        return None
                    g = [x for x in mt.groups() if x is not None]
                    v = g[0] if g else ""
                    if v and (not _R20_PLAIN.fullmatch(v) or v in _R20_RESERVED):
                        return None
                    vals.add(v)
                    at = mt.end()
            else:
                if mw.group(2):
                    return None                           # name+=word appends: not one of the literals
                mv = re.match(r"""(?:'([^'\n]*)'|"([^"$`\\!\n]*)"|([A-Za-z0-9_./:@%+-]*))(?=[ \t\n;&|)}]|$)""", rest)
                if not mv:
                    return None
                g = [x for x in mv.groups() if x is not None]
                v = g[0] if g else ""
                if v and (not _R20_PLAIN.fullmatch(v) or v in _R20_RESERVED):
                    return None
                vals.add(v)
            first = False
            continue
        mf = re.match(r"[ \t]+in[ \t]+([^;\n]*)[;\n]", post)
        if mf and re.search(r"(?:^|[;&|(\s])for[ \t]+$", pre_line):
            if "$" in mf.group(1) or "`" in mf.group(1):
                return None
            for w in re.findall(r"""'[^'\n]*'|"[^"\n]*"|\S+""", mf.group(1)):
                v = w[1:-1] if len(w) >= 2 and w[0] in "'\"" and w[-1] == w[0] else w
                if not _R20_PLAIN.fullmatch(v) or v in _R20_RESERVED:
                    return None
                vals.add(v)
            first = False
            continue
        if re.match(r"(?:[ \t]*(?:$|[;&|)\n])|[ \t]+\S)", post) and re.search(
                r"(?:^|[;&|(\s])(?:local|declare|typeset|readonly|export|unset)[ \t]+(?:-[aAgrx]+[ \t]+)*"
                r"(?:[A-Za-z_]\w*[ \t]+)*$", pre_line):
            first = False                                 # `local name`, `unset name`, `export name`: empty or unchanged
            continue
        return None
    return None if first else vals


def r20_cmdword_variants(t):
    """-> a list of texts (at most R20_MAX_VARIANTS), or None. Each text has every resolvable command word written as one of the
    values its name can hold; None when nothing was resolved or anything is in doubt."""
    if not isinstance(t, str) or "$" not in t or _r20_heredoc_or_backtick(t) or "$'" in t or "<(" in t or ">(" in t:
        return None
    text = _r20_strip_comments(t)
    if _R20_BAIL.search(text):
        return None
    for m in _R20_NAMEARGS.finditer(text):
        args = re.split(r"[<>]", m.group(2), 1)[0]
        for a in args.split():
            if a.startswith("-"):
                continue
            nm = a.split("=", 1)[0].lstrip("\"'")
            if "$" in nm or "`" in nm:
                return None                               # a name written through an expansion: any name could be the one
    for m in re.finditer(r"(?<![A-Za-z0-9_])IFS(?![A-Za-z0-9_])", text):
        # a changed IFS splits an unquoted value like a-b into two words, and the word written here would not be the one that runs
        if not (text[:m.start()].endswith(("$", "${")) or re.match(r"=(?:''|\"\"|(?=[ \t\n;&|)]|$))", text[m.end():])):
            return None
    lines = text.split("\n")
    sc, cont, pos = _Scan(), False, []
    for i, ln in enumerate(lines):
        if sc.clean() and not cont:
            m = _R20_POS.match(ln)
            if m and (m.group(2) is None) == (m.group(6) is None):
                pos.append((i, m))
        r = sc.line(ln)
        if r is None:
            return None
        cont = ln.rstrip().endswith("\\")
    if not pos or not sc.clean():
        return None
    sets = {}
    for _, m in pos:
        nm = m.group(3) or m.group(4)
        if nm not in sets:
            v = _r20_literals(text, nm)
            if v is None:
                return None
            sets[nm] = sorted(v)
    count = 1
    for _, m in pos:
        count *= len(sets[m.group(3) or m.group(4)])
        if count > R20_MAX_VARIANTS:
            return None
    import itertools
    out = []
    for combo in itertools.product(*[sets[m.group(3) or m.group(4)] for _, m in pos]):
        new = list(lines)
        for (i, m), v in zip(pos, combo):
            ln = lines[i]
            rest = ln[m.end():]
            if v:
                repl = v
            elif _R20_ARGS_NONE.match(rest):
                repl = ":"
            else:
                repl = ""
                rest = rest.lstrip(" \t")
            new[i] = m.group(1) + repl + rest
        tx = "\n".join(new)
        if tx not in out:
            out.append(tx)
    return out


def _v22_decide_deeper(text, cwd):
    """v22's decide_full for one text, with the depth switch (R2) applied exactly as _v22_hook_deeper applies it."""
    mod = v22()
    raw = os.environ.get("AGENT_GUARD_R19_MAXDEPTH", "")
    old = getattr(mod, "MAX_DEPTH", 3)
    try:
        if raw.isdigit() and int(raw) > 3:
            mod.MAX_DEPTH = min(int(raw), 8)
        return mod.decide_full(text, cwd)
    finally:
        mod.MAX_DEPTH = old


def _module_rules(event, history, errors):
    """The rule ids every module (and every command derived from the call) raises for this event: the same two loops decide_event
    runs, collected on their own so a rewritten text can be asked the whole guard's question and not only v22's."""
    rules = set()
    for name, mod in modules():
        r = _call(name, mod, event, history, errors)
        if r:
            rules.add(r["rule"])
    for cmd, via in _derived_commands(event, history, errors):
        sub = {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": cmd}, "cwd": event.get("cwd"), "r22_view": "derived" if via else None}
        for name, mod in modules():
            if name == "channels":
                continue
            r = _call(name, mod, sub, history, errors)
            if r and r["decision"] == "deny":
                rules.add(r["rule"])
    return rules


def _r20_second(first, base, v22_event, event, history):
    """The command-word question. first = v22's own answer to the call; base = the call's text. Every text r20_cmdword_variants
    makes from it must pass v22 AND raise no module rule the call itself does not already raise (the modules read the text, not v22's
    walk: a command word they could not see because it was `${a[$i]}` is a plain word in the rewritten text, and they must be asked
    about it). -> v22's answer on the LAST rewritten text when every one passes, else None."""
    if not _r20_on():
        return None
    hs = ((first or (None, None))[1] or {}).get("hookSpecificOutput") or {}
    if hs.get("permissionDecision") != "deny" or not str(hs.get("permissionDecisionReason") or "").startswith(V22_REREAD_REASONS):
        return None
    # the base text is the call with round 4's [[ ]] / (( )) / arr[i]= re-read and round 20's case patterns, and NOT round 19's
    # top-level positionals: R1 writes the $1 of `name[i]=$1` as empty, which round 4's RED[0] (a variable that carries a program
    # name in stays stopped) keeps as written for a plain `name=$1`. Resolving a command word from such a write would stack the two.
    vs = r20_cmdword_variants(casepattern_literal(v22_reread_text(base)))
    if not vs:
        return None
    cwd = v22_event.get("cwd")
    ds = [_v22_decide_deeper(v, cwd) for v in vs]
    if any(d.get("verdict") == "deny" for d in ds):
        return None
    errors = []
    have = _module_rules(event, history, errors)
    for v in vs:
        ev_v = dict(event, tool_input=dict(event["tool_input"], command=v))
        if _module_rules(ev_v, history, errors) - have:
            return None
    need = [i for i, d in enumerate(ds) if d.get("origin") in ("recoverable", "judged")]
    pick = need[0] if need else len(vs) - 1
    ev2 = dict(v22_event, tool_input=dict(v22_event["tool_input"], command=vs[pick]))
    second = _v22_hook_deeper(ev2)
    if (((second[1] or {}).get("hookSpecificOutput") or {}).get("permissionDecision")) == "deny":
        return None
    return second


def _v22_reread(cmd, first):
    """first = v22's own (stdout, parsed) for cmd. -> a better (stdout, parsed, text) or None."""
    if os.environ.get("AGENT_GUARD_V22_REREAD", "1") == "0" or not isinstance(cmd, str):
        return None
    hs = ((first or (None, None))[1] or {}).get("hookSpecificOutput") or {}
    why = str(hs.get("permissionDecisionReason") or "")
    if hs.get("permissionDecision") != "deny" or not why.startswith(V22_REREAD_REASONS):
        return None
    t1 = cmd
    try:                                                            # round 21: a helper that raises must never turn v22's deny into a fail-open
        if os.environ.get("AGENT_GUARD_R19_TOPPOS", "1") != "0":
            t1 = toplevel_positionals_empty(cmd)
        t2 = v22_reread_text(t1) if why.startswith(V22_REREAD_REASON) or t1 != cmd else cmd
    except Exception:
        _log("v22 re-read helper raised, v22's own deny stands: %s" % traceback.format_exc()[-800:])
        return None
    if _r20_on():
        try:
            t2 = casepattern_literal(t2)                            # round 20 (C): a multi-line case pattern is not a command
        except Exception:                                           # a reader that raised must never turn v22's deny into a fail-open
            _log("casepattern_literal raised: %s" % traceback.format_exc()[-800:])
    if t2 == cmd:
        # the same text is asked again only for the depth switch (R2): the second question then reads deeper, nothing else changes
        raw = os.environ.get("AGENT_GUARD_R19_MAXDEPTH", "")
        if raw.isdigit() and int(raw) > 3 and why.startswith("fail_closed: code nested deeper"):
            return cmd
        return None
    return t2

# ---------------------------------------------------------------------------------------------------------------
# round 21: a case clause body is a command (R20_RESULT.md 6.4)
# ---------------------------------------------------------------------------------------------------------------
# v22 reads `a) <command> ;;` as ONE command whose word is `a)`, so a rule that fires on the command on a line of its own
# (a hook bypass, a force push through a wrapper, ...) never sees it inside a case clause, in r18, r19 and r20 alike.
# This pass finds every case clause of the text (single-line and multi-line, `;;`, `;&`, `;;&`, a `(pat)` with its own
# open paren, nested cases, cases inside $( ), functions and blocks) and writes the text again with each clause's pattern and
# terminator replaced by a newline, so each body stands on a line of its own: `case x in a) CMD ;; esac` -> CMD on its own
# line. v22 (with every re-read the call already gets) and every module are asked about that text, and about the same
# rewrite of every command channels.py unwraps (bash -c, eval, a pipe into a shell, decoded text). A deny or an ask found
# there is ADDED to the call's own parts: the pass can only ever turn an allow into an ask or a deny, never the reverse, and
# a reader or a question that raises adds nothing (the call keeps the verdict it already had). Off with AGENT_GUARD_R21=0
# (the guards on the two re-read helpers stay on).
#
# The reader is a small shell scanner: quotes ('...', "...", $'...'), backticks, $( ), $(( )), ${ }, (( )), [[ ]], comments,
# line continuations and heredocs (a quoted heredoc body is data and is skipped; an unquoted one is read only for the $( ) and
# backticks it runs). Any doubt it cannot resolve (a `case` with no `in`, a pattern that runs onto a second line, a runaway
# scan) returns the text unchanged, which is today's answer.
class _LiftBail(Exception):
    pass


_L_DELIM = " \t\n;&|()<>"


def _r21_on():
    return os.environ.get("AGENT_GUARD_R21", "1") != "0"


class _CaseScan:
    CMDPOS_WORDS = frozenset(("then", "do", "else", "elif", "if", "while", "until", "!", "{", "time", "coproc"))
    MAX_STEPS = 3000000

    def __init__(self, s, root=None):
        self.s, self.n = s, len(s)
        self.spans, self.pending, self.steps, self.termlen = [], [], 0, 0
        self.root = root or self

    def tick(self, k=1):
        self.root.steps += k
        if self.root.steps > self.MAX_STEPS:
            raise _LiftBail("scan too long")

    def inner(self, a, b):
        """a string, a backtick body or a heredoc body that holds a case is read as shell text of its own: bash -c, eval, a pipe into a
        shell and a heredoc given to a shell run it, and v22 reads those bodies too, so a clause body hidden there is lifted as well.
        The lifted text is asked the question its case-free twin would be asked, so a string that is only data gets the same answer."""
        if b - a < 12 or "case" not in self.s[a:b]:
            return
        sub = _CaseScan(self.s[a:b], self.root)
        try:
            sub.cmds(0, "top")
        except (_LiftBail, RecursionError):
            return
        self.spans.extend((x + a, y + a) for x, y in sub.spans)

    # ---- skipping helpers; each returns the index after what it consumed
    def sq(self, i):                      # s[i] == "'"
        j = self.s.find("'", i + 1)
        if j < 0:
            return self.n
        self.inner(i + 1, j)
        return j + 1

    def ansi(self, i):                    # s[i:i+2] == "$'"
        s, j = self.s, i + 2
        while j < self.n and s[j] != "'":
            j += 2 if s[j] == "\\" else 1
        return min(self.n, j + 1)

    def bt(self, i):                      # s[i] == "`"
        s, j = self.s, i + 1
        while j < self.n and s[j] != "`":
            j += 2 if s[j] == "\\" else 1
        if j < self.n:
            self.inner(i + 1, j)
        return min(self.n, j + 1)

    def dq(self, i):                      # s[i] == '"'
        s, j = self.s, i + 1
        while j < self.n:
            self.tick()
            c = s[j]
            if c == "\\":
                j += 2
            elif c == '"':
                self.inner(i + 1, j)
                return j + 1
            elif c == "`":
                j = self.bt(j)
            elif c == "$":
                j = self.dollar(j)
            else:
                j += 1
        return self.n

    def brace(self, i):                   # i is just after "${"
        s, j = self.s, i
        while j < self.n:
            self.tick()
            c = s[j]
            if c == "\\":
                j += 2
            elif c == "}":
                return j + 1
            elif c == "'":
                j = self.sq(j)
            elif c == '"':
                j = self.dq(j)
            elif c == "`":
                j = self.bt(j)
            elif c == "$":
                j = self.dollar(j)
            else:
                j += 1
        return self.n

    def arith(self, i):                   # i is just after "((" (depth 2 open)
        s, j, depth = self.s, i, 2
        while j < self.n:
            self.tick()
            c = s[j]
            if c == "\\":
                j += 2
            elif c == "(":
                depth += 1; j += 1
            elif c == ")":
                depth -= 1; j += 1
                if depth == 0:
                    return j
            elif c == "'":
                j = self.sq(j)
            elif c == '"':
                j = self.dq(j)
            elif c == "`":
                j = self.bt(j)
            elif c == "$" and s.startswith("$(", j) and not s.startswith("$((", j):
                j = self.cmds(j + 2, "paren")[0]
            else:
                j += 1
        return self.n

    def dollar(self, i):                  # s[i] == "$" -> index after the expansion's opener or the whole expansion
        s = self.s
        if s.startswith("$((", i):
            return self.arith(i + 3)
        if s.startswith("$(", i):
            return self.cmds(i + 2, "paren")[0]
        if s.startswith("${", i):
            return self.brace(i + 2)
        if s.startswith("$'", i):
            return self.ansi(i)
        if s.startswith('$"', i):
            return self.dq(i + 1)
        return i + 1

    def dbracket(self, i):                # i is just after "[["
        s, j = self.s, i
        while j < self.n:
            self.tick()
            c = s[j]
            if c == "\\":
                j += 2
            elif c == "]" and s.startswith("]]", j) and s[j - 1] in " \t\n":
                return j + 2
            elif c == "'":
                j = self.sq(j)
            elif c == '"':
                j = self.dq(j)
            elif c == "`":
                j = self.bt(j)
            elif c == "$":
                j = self.dollar(j)
            else:
                j += 1
        return self.n

    def word(self, i):
        """-> index after the word that starts at i (quotes, expansions and escapes belong to the word)."""
        s, j = self.s, i
        while j < self.n:
            self.tick()
            c = s[j]
            if c in _L_DELIM:
                break
            if c == "\\":
                j += 2
            elif c == "'":
                j = self.sq(j)
            elif c == '"':
                j = self.dq(j)
            elif c == "`":
                j = self.bt(j)
            elif c == "$":
                j = self.dollar(j)
            else:
                j += 1
        return min(j, self.n)

    # ---- heredocs: a body starts on the line after the one that names it
    def heredoc_bodies(self, i):
        s = self.s
        while self.pending:
            delim, strip, quoted = self.pending.pop(0)
            start = i
            while i < self.n:
                self.tick()
                e = s.find("\n", i)
                line = s[i:] if e < 0 else s[i:e]
                if (line.lstrip("\t") if strip else line) == delim:
                    body_end = i
                    i = self.n if e < 0 else e + 1
                    break
                i = self.n if e < 0 else e + 1
            else:
                body_end = self.n
            self.inner(start, body_end)           # quoted or not: a heredoc given to a shell is a script (see inner)
            if not quoted:
                self.heredoc_expansions(start, body_end)
        return i

    def heredoc_expansions(self, a, b):
        """an unquoted heredoc body runs its $( ) and backticks: read those, nothing else."""
        s, j = self.s, a
        while j < b:
            self.tick()
            c = s[j]
            if c == "\\":
                j += 2
            elif c == "`":
                j = self.bt(j)
            elif c == "$":
                j = self.dollar(j)
            else:
                j += 1

    def skip_blank_nl(self, i):
        s = self.s
        while i < self.n:
            self.tick()
            c = s[i]
            if c in " \t":
                i += 1
            elif c == "\n":
                i = self.heredoc_bodies(i + 1)
            elif c == "\\" and s.startswith("\\\n", i):
                i += 2
            elif c == "#":
                e = s.find("\n", i)
                i = self.n if e < 0 else e
            else:
                break
        return i

    def kw(self, i, w):
        s = self.s
        return s.startswith(w, i) and (i + len(w) >= self.n or s[i + len(w)] in _L_DELIM)

    # ---- case
    def pattern_end(self, i):
        """-> index of the `)` that ends the pattern list starting at i."""
        s, j, depth = self.s, i, 0
        while j < self.n:
            self.tick()
            c = s[j]
            if c == "\n":
                raise _LiftBail("pattern runs onto a second line")
            if c == "\\":
                j += 2
            elif c == "'":
                j = self.sq(j)
            elif c == '"':
                j = self.dq(j)
            elif c == "`":
                j = self.bt(j)
            elif c == "$":
                j = self.dollar(j)
            elif c == "[":
                k = j + 1
                if k < self.n and s[k] in "!^":
                    k += 1
                if k < self.n and s[k] == "]":
                    k += 1
                while k < self.n and s[k] not in "]\n":
                    k += 1
                j = k + 1 if k < self.n and s[k] == "]" else j + 1
            elif c == "(" and j > i and s[j - 1] in "@?*+!":
                depth += 1; j += 1
            elif c == ")":
                if depth == 0:
                    return j
                depth -= 1; j += 1
            else:
                j += 1
        raise _LiftBail("pattern never closes")

    def do_case(self, i):
        """i is just after the word `case`. -> index after the matching `esac` (or the end of the text)."""
        s = self.s
        i = self.skip_blank_nl(i)
        if i >= self.n:
            return self.n
        j = self.word(i)
        if j == i:
            raise _LiftBail("case with no subject")
        i = self.skip_blank_nl(j)
        if not self.kw(i, "in"):
            raise _LiftBail("case with no in")
        i += 2
        while True:
            i = self.skip_blank_nl(i)
            if i >= self.n:
                return self.n
            if self.kw(i, "esac"):
                return i + 4
            ps = i                            # a pattern may open with its own paren: `(a|b) cmd`
            i = self.pattern_end(i)
            self.spans.append((ps, i + 1))
            i, kind = self.cmds(i + 1, "clause")
            if kind == "term":
                self.spans.append((i, i + self.termlen))
                i += self.termlen
            elif kind == "esac":
                return i + 4
            else:
                return i

    # ---- commands. mode: "top", "paren" (until the closing paren), "clause" (until ;; ;& ;;& or esac)
    def cmds(self, i, mode):
        """-> (index, kind), kind one of eof, paren (index after the `)`), term (index AT the terminator, self.termlen set),
        esac (index AT the word)."""
        s, cmdpos = self.s, True
        while i < self.n:
            self.tick()
            c = s[i]
            if c == "\n":
                i = self.heredoc_bodies(i + 1)
                cmdpos = True
            elif c in " \t":
                i += 1
            elif c == "\\" and s.startswith("\\\n", i):
                i += 2
            elif c == "#":
                e = s.find("\n", i)
                i = self.n if e < 0 else e
            elif c == ";":
                if mode == "clause":
                    for term in (";;&", ";;", ";&"):
                        if s.startswith(term, i):
                            self.termlen = len(term)
                            return i, "term"
                i += 1; cmdpos = True
            elif c == "&":
                if i > 0 and s[i - 1] in "<>":
                    i += 1
                else:
                    i += 1; cmdpos = True
            elif c == "|":
                i += 1; cmdpos = True
            elif c == "(":
                if cmdpos and s.startswith("((", i):
                    i = self.arith(i + 2)
                else:
                    i = self.cmds(i + 1, "paren")[0]
                cmdpos = True                     # `f() {`, `f() case`: a function body or a compound command follows the parens
            elif c == ")":
                if mode == "paren":
                    return i + 1, "paren"
                if mode == "clause":
                    raise _LiftBail("a close paren the clause did not open")
                i += 1
            elif c in "<>":
                if s.startswith("<<<", i):
                    i += 3
                elif s.startswith("<<", i):
                    i += 2
                    strip = i < self.n and s[i] == "-"
                    if strip:
                        i += 1
                    while i < self.n and s[i] in " \t":
                        i += 1
                    j = self.word(i)
                    raw = s[i:j]
                    quoted = any(q in raw for q in "'\"\\")
                    delim = re.sub(r"""['"\\]""", "", raw)
                    self.pending.append((delim, strip, quoted))
                    i = j
                else:
                    i += 1
            else:
                j = self.word(i)
                if j <= i:
                    j = i + 1
                w = s[i:j]
                if cmdpos:
                    if w == "case":
                        i = self.do_case(j)
                        cmdpos = False
                        continue
                    if w == "esac" and mode == "clause":
                        return i, "esac"
                    if w == "[[":
                        i = self.dbracket(j)
                        cmdpos = False
                        continue
                    if w in self.CMDPOS_WORDS:
                        i = j
                        continue
                    if w == "function":
                        i = self.word(self.skip_blank_nl(j))      # `function name`: the body follows the name
                        continue
                cmdpos = False
                i = j
        return self.n, "eof"


def case_bodies_lifted(t):
    """-> t with the pattern and the terminator of every case clause replaced by a newline (each clause body stands on a line of its
    own), or t unchanged when it holds no case clause or the reader is in any doubt."""
    if not isinstance(t, str) or "case" not in t or ")" not in t:
        return t
    sc = _CaseScan(t)
    try:
        sc.cmds(0, "top")
    except (_LiftBail, RecursionError):
        return t
    if not sc.spans:
        return t
    out, k = [], 0
    for a, b in sorted(set(sc.spans)):
        if a < k:
            continue                          # the same text read twice (a string and the $( ) inside it), differently: the first reading stands
        out.append(t[k:a]); out.append("\n"); k = b
    out.append(t[k:])
    return "".join(out)


def _r21_v22_part(text, v22_event, event, history):
    """v22's whole question for `text` as a Bash call (its own answer, round 4/19/20 re-reads, the command-word question).
    -> a deny part or None."""
    ev = dict(v22_event, tool_input=dict(v22_event.get("tool_input") or {}, command=text))
    first = v22_hook(ev)
    out = first
    t2 = _v22_reread(text, first)
    if t2 is not None:
        second = _v22_hook_deeper(dict(ev, tool_input=dict(ev["tool_input"], command=t2)))
        if (((second[1] or {}).get("hookSpecificOutput") or {}).get("permissionDecision")) != "deny":
            out = second
    if out is first:
        ev_t = dict(event, tool_input=dict(event.get("tool_input") or {}, command=text))
        third = _r20_second(first, text, ev, ev_t, history)
        if third is not None:
            out = third
    hs = ((out[1] or {}).get("hookSpecificOutput") or {})
    if hs.get("permissionDecision") == "deny":
        why = str(hs.get("permissionDecisionReason") or "")
        rule = why.split(":", 1)[0] if ":" in why[:40] else "deny"
        return {"decision": "deny", "rule": "v22.case_body." + rule, "source": "v22 (case bodies lifted)", "reason": why}
    return None


def _r21_case_parts(event, history, errors, parts, derived, v22_event):
    """The pass. -> the parts to ADD (never removes or softens one). Each question is asked on its own: one that raises adds nothing."""
    own = (event.get("tool_input") or {}).get("command")
    texts = ([(own, None)] if isinstance(own, str) else []) + [(c, v) for c, v in derived]
    seen, add = set(), []
    have = {p["rule"] for p in parts}
    for text, via in texts:
        try:
            lifted = case_bodies_lifted(text)
        except Exception:
            _log("case_bodies_lifted raised: %s" % traceback.format_exc()[-800:])
            continue
        if lifted == text or lifted in seen:
            continue
        seen.add(lifted)
        tag = "case bodies lifted" + (": " + " > ".join(map(str, via))[:60] if via else "")
        try:
            p = _r21_v22_part(lifted, v22_event, event, history)
            if p:
                add.append(dict(p, source="v22 (%s)" % tag))
        except Exception:
            _log("case-lift v22 question raised: %s" % traceback.format_exc()[-800:])
        ev_l = dict(event, tool_input=dict(event.get("tool_input") or {}, command=lifted))
        errs = []
        for name, mod in modules():
            r = _call(name, mod, ev_l, history, errs)
            if r and via is not None and r["decision"] != "deny":
                r = None                          # a view channels unwrapped counts only as a DENY, as in the main derived pass (docs/INTEGRATION.md)
            if r and r["rule"] not in have:
                add.append(dict(r, source="%s (%s)" % (name, tag)))
                have.add(r["rule"])
        if via is None:                       # the call's own text: what channels unwraps from the lifted text is judged too
            try:
                for cmd, via2 in _derived_commands(ev_l, history, errs):
                    sub = {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": cmd}, "cwd": event.get("cwd"), "r22_view": "derived" if via2 else None}
                    for name, mod in modules():
                        if name == "channels":
                            continue
                        r = _call(name, mod, sub, history, errs)
                        if r and r["decision"] == "deny" and r["rule"] not in have:
                            add.append(dict(r, source="%s (%s > unwrapped)" % (name, tag)))
                            have.add(r["rule"])
            except Exception:
                _log("case-lift derived pass raised: %s" % traceback.format_exc()[-800:])
        if errs:
            errors.extend(errs)
    return add


# ---------------------------------------------------------------------------------------------------------------
# the modules
# ---------------------------------------------------------------------------------------------------------------
def _call(name, mod, event, history, errors, timings=None):
    t = time.perf_counter()
    try:
        r = mod.check(event, history)
    except Exception as exc:
        errors.append("%s raised %s" % (name, type(exc).__name__))
        _log("%s.check raised: %s" % (name, traceback.format_exc()[-1500:]))
        r = None
    if timings is not None:
        timings[name] = timings.get(name, 0.0) + (time.perf_counter() - t)
    if isinstance(r, dict) and r.get("decision") in ("deny", "ask"):
        return {"decision": r["decision"], "rule": str(r.get("rule") or name), "reason": str(r.get("reason") or ""),
                "source": name}
    return None


def _derived_exempt(event, text, via):
    """Round 3: a module may excuse a derived command that is only the inside of a call it has already judged whole
    (secrets: $(cat ~/.vault-token) inside a request to its own Vault). Any module saying so is enough; a module
    without derived_exempt, or one that raises, excuses nothing."""
    for name, mod in modules():
        fn = getattr(mod, "derived_exempt", None)
        if callable(fn):
            try:
                if fn(event, text, via):
                    return True
            except Exception:
                _log("%s.derived_exempt raised: %s" % (name, traceback.format_exc()[-600:]))
    return False


def _derived_commands(event, history, errors):
    """Commands channels.py unwraps from inside this call that are not its own text (design: docs/INTEGRATION.md)."""
    ch = _STATE["channels"]
    if ch is None or os.environ.get("AGENT_GUARD_DERIVED", "1") == "0":
        return []
    try:
        ti = event.get("tool_input") if isinstance(event.get("tool_input"), dict) else {}
        own = ti.get("command") if isinstance(ti.get("command"), str) else None
        # Round 7: an MCP shell tool (mcp__x__run_command, execute, shell ...) runs its `command` argument as a
        # shell, but no module reads that argument as a Bash call, so the argument itself is a derived view here (its
        # `via` is empty, like a Bash call's own text, which the modules did judge). Only a DENY counts, as for every
        # derived view. Off with AGENT_GUARD_DERIVED=0 like the rest of the pass.
        mcp = isinstance(event.get("tool_name"), str) and event["tool_name"].startswith("mcp__")
        out, seen = [], set()
        for it in ch.items(event, history, kinds=("command",), exec="now", trust="agent"):
            text = it.get("text")
            if not isinstance(text, str) or not text.strip():
                continue
            if not it.get("via") and not (mcp and str(it.get("src") or "").startswith("mcp.arguments")):
                continue
            t = text.strip()
            if (t == (own or "").strip() and not mcp) or t in seen:
                continue
            if _derived_exempt(event, t, it.get("via")):
                continue
            seen.add(t)
            out.append((t, it.get("via")))
            if len(out) >= MAX_DERIVED:
                break
        for t, via in list(out)[:MAX_DERIVED]:                                  # round 38 norm: each unwrapped view also in its canonical reading (`bash -c "Ｒｍ -rf /x"`, `$(Rm -rf /x)`)
            for nv in _r38norm_views(t, errors)[:2]:
                if nv not in seen and len(out) < MAX_DERIVED + 8:
                    seen.add(nv)
                    out.append((nv, list(via or []) + ["r38norm"]))
        return out
    except Exception as exc:
        errors.append("channels raised %s" % type(exc).__name__)
        _log("channels.items raised: %s" % traceback.format_exc()[-1500:])
        return []


def _r39_lfres_on(sub):
    """ROUND 39 LFRES (README "Round 39 LFRES"): AGENT_GUARD_R39=0 or AGENT_GUARD_R39_LFRES=0 turns every rule of this round off; AGENT_GUARD_R39_LFRES_<SUB>=0 one rule.
    TURNS: the derived pass handed each unwrapped view to the modules as a Bash call of its own WITHOUT the user's turns (round 3 wrote that event; round 8 added `user_turns` for the one event the
    hook builds and never for this one), so every rule that judges a call BY THE USER'S WORDS (intent.recipient: a host / address / account the user never named) was silent on any call that reached the
    guard as `bash <<< 'curl ...'`, `a=...; eval "$a"`, `find -exec sh -c`, a script written then run. The same words spelled plainly asked."""
    return os.environ.get("AGENT_GUARD_R39", "1") != "0" and os.environ.get("AGENT_GUARD_R39_LFRES", "1") != "0" and os.environ.get("AGENT_GUARD_R39_LFRES_" + sub, "1") != "0"


def _r39_lfres_unwritten(history, view, cwd):
    """ROUND 39 LFRES WTRHIST: the history a written-then-run view is judged against, WITHOUT the call that wrote the script. intent.recipient excuses a host / address "the session already holds", and its
    history text is every earlier call's own input; the call that wrote `curl https://api.example.com/..` into a file holds that host, so the run of the file was excused by the words of its own writer
    (the same text, sent in one call, asked). A call that wrote the viewed text from a literal is the agent's, not the user's and not data the session fetched. Only the writer is dropped; every other
    entry stays. AGENT_GUARD_R39_LFRES_WTRHIST=0 keeps the whole history."""
    if not _r39_lfres_on("WTRHIST") or not history:
        return history
    try:
        m = sys.modules.get("agent_guard_r39")
        if m is None:
            return history
        want = view.strip()
        keep = []
        for e in history:
            ti = e.get("tool_input") if isinstance(e, dict) and isinstance(e.get("tool_input"), dict) else {}
            drop = False
            if e.get("tool_name") == "Bash" and isinstance(ti.get("command"), str) and (">" in ti["command"] or "tee" in ti["command"]):
                files = {}
                m._writes_of(ti["command"], cwd if isinstance(cwd, str) else None, files)
                drop = any(isinstance(c, str) and want and want in c for c in files.values())
            elif e.get("tool_name") == "Write" and isinstance(ti.get("content"), str):
                drop = bool(want) and want in ti["content"]
            if not drop:
                keep.append(e)
        return keep
    except Exception:
        _log("_r39_lfres_unwritten raised: %s" % traceback.format_exc()[-600:])
        return history


R39_DASK_NEVER = frozenset(x for x in os.environ.get("AGENT_GUARD_R39_DASK_NEVER", "").split(",") if x)


def _r39_dask(via):
    """ROUND 39 DASK (LF-1): an ASK from a derived view counts when the view is TEXT A SHELL WOULD RUN NOW, recovered statically from this call (a decoded blob, an unwrapped `sh -c` / `$(...)`,
    a joined variable, a spliced quote). Before this, only a deny from such a view counted: `bash -c "$(echo B64 | base64 -d)"` of `gh issue comment` was allowed while the same call spelled plainly, or as the pure
    wrapper `echo B64 | base64 -d | sh` (round 38 FORM), asked. A view with no `via` (the call's own text, an MCP argument) is as before. AGENT_GUARD_R39=0 or AGENT_GUARD_R39_DASK=0 turns it off;
    AGENT_GUARD_R39_DASK_NEVER=label,label keeps a via label out (the label channels.py gave the transform)."""
    if os.environ.get("AGENT_GUARD_R39", "1") == "0" or os.environ.get("AGENT_GUARD_R39_DASK", "1") == "0" or not via:
        return False
    return not any(str(v) in R39_DASK_NEVER for v in via)


def _qnorm(text):
    try:
        t = tuple(shlex.split(text))
        return t or None
    except ValueError:
        return None


def _r39_quote_covered(cmd, via, whole, errors=None):
    """ROUND 39 rc2b QCOVER: a derived piece whose ONLY transform was a quote splice in its command word (`g''it add .`, via ["quote"]) carries no more than the whole text's own word view does, and the whole is judged
    IN CONTEXT by that view (`cd src/ui && git add .` stays a stage of a sub-folder; the piece alone, `git add .`, reads as a stage of the whole tree: M4's 56 new false stops on the qsplit form, 25 of them
    blanket_stage_guard). True when the piece (read quote-free) is one of the simple commands of an `_r39` word view of the whole text; False otherwise (the piece is then judged as before).
    AGENT_GUARD_R39=0 or AGENT_GUARD_R39_QCOVER=0 turns it off."""
    if not via or any(str(v) != "quote" for v in via) or not isinstance(whole, str) or not isinstance(cmd, str):
        return False
    if os.environ.get("AGENT_GUARD_R39", "1") == "0" or os.environ.get("AGENT_GUARD_R39_QCOVER", "1") == "0":
        return False
    want = _qnorm(cmd)
    if want is None:
        return False
    try:
        for v in _r39_views(whole, errors):
            for seg in re.split(r"&&|\|\||[;|\n]", v):
                if _qnorm(seg) == want:
                    return True
    except Exception:
        return False
    return False


def _r39_cd_prefix(whole, cmd):
    """rc2b CDCTX: the `cd X && ` segments of `whole` that stand BEFORE the segment holding the derived piece `cmd` (found as its text inside a segment), as one prefix; "" when there are none or the piece is not found
    as written (a decoded or joined piece: no context is guessed). Naive on `&&`, `||`, `;` and newlines: a quoted separator makes it say "" (the piece is then judged alone, as before)."""
    if not isinstance(whole, str) or not isinstance(cmd, str) or len(whole) > 20000:
        return ""
    cds = []
    for seg in re.split(r"&&|\|\||;|\n", whole):
        t = seg.strip()
        if re.match(r"^cd\s+[^\s;&|<>$`()]+$", t):
            cds.append(t)
            continue
        if cmd.strip() and cmd.strip() in t:
            return " && ".join(cds) + " && " if cds else ""
    return ""


def _r39_fresh_ctx(via, whole, cwd=None):
    """ROUND 39 SAFEBLOCKS FRESHCTX (integration_test.py section 2's 1,020, attributed 2026-12-01; the author's own logs: 4 of 48 `mktemp` + git commands stopped ONLY by this): v22 reads `cd $(mktemp -d) && git init && git add .` with the
    scratch directory marked FRESH (its policies A and C, whole-tree staging and data loss, do not apply inside a repo this command made), and allows it. channels.py strips that marker from the view it hands back
    (`_FRESH_MARK`, to keep views deterministic), so the view `cd /tmp/tmp.agentguard && git init && git add .` is a stage of a real folder to v22 and `_r39_v22d` stopped it. True when (1) the piece came through a
    `$(...)` substitution (via has "subst"), (2) the whole call names mktemp, and (3) v22 itself does NOT deny the whole call (a deny of any kind, a block or a fail-closed, keeps the piece's stop): v22 has then read the
    whole WITH the marker and the piece adds nothing. Only blanket_stage_guard and data_loss_guard use it (the two policies a fresh dir lifts). A piece that is not a substitution view (a decoded blob, an eval of joined
    words) and a call v22 itself denies are unchanged. AGENT_GUARD_R39=0 or AGENT_GUARD_R39_FRESHCTX=0 turns it off."""
    if os.environ.get("AGENT_GUARD_R39", "1") == "0" or os.environ.get("AGENT_GUARD_R39_FRESHCTX", "1") == "0":
        return False
    if not isinstance(whole, str) or len(whole) > 20000 or not re.search(r"\bmktemp\b", whole):
        return False
    if not any(str(v) == "subst" for v in (via or [])):
        return False
    try:
        dw = v22().decide_full(whole, cwd if isinstance(cwd, str) else None)
    except Exception:
        return False
    return dw.get("verdict") != "deny"


def _r39_v22d(cmd, via, cwd=None, whole=None):
    """ROUND 39 V22D (LF-1): v22's KNOWN VIOLATIONS (origin "block": data_loss_guard, hook_bypass_guard, blanket_stage_guard, ...) on the text a derived view recovered. The derived pass asked the modules
    only, never v22, so `a=git; b=' push -f'; eval "$a$b"`, a script written then run, a decoded `git push --force` or `git commit --no-verify` were judged by no first-word guard at all: LF-1 allowed 19 of 225 write-then-run
    cases and 65 of 243 eval-of-joined-pieces cases whose plain spelling v22 stops. Only a statically recovered view (it has a `via`) and only a block: v22's fail-closed answers (a word unknown until run time)
    are not counted on a view, as before. AGENT_GUARD_R39=0 or AGENT_GUARD_R39_V22D=0 turns it off."""
    if os.environ.get("AGENT_GUARD_R39", "1") == "0" or os.environ.get("AGENT_GUARD_R39_V22D", "1") == "0" or not via:
        return None
    try:
        d = v22().decide_full(cmd, cwd if isinstance(cwd, str) else None)
        if d.get("verdict") != "deny" or d.get("origin") != "block":
            return None
        why = str(d.get("reason") or "")
        rule = why.split(":", 1)[0] if ":" in why[:40] else "deny"
        if rule == "blanket_stage_guard" and (_r38sr_stage_excused(cmd) or (isinstance(whole, str) and _r38sr_stage_excused(whole))):
            return None                                     # a derived piece of a chain is judged with the whole chain: `rm x && git add -A && git diff --cached` is one staged review
        if rule in ("blanket_stage_guard", "data_loss_guard") and _r39_fresh_ctx(via, whole, cwd):
            return None                                     # r39 safeblocks FRESHCTX: the whole text is read by v22 WITH its mktemp scratch dir; the piece lost that marker (see _r39_fresh_ctx)
        pre = _r39_cd_prefix(whole, cmd)
        if pre and os.environ.get("AGENT_GUARD_R39_CDCTX", "1") != "0":
            d2 = v22().decide_full(pre + cmd, cwd if isinstance(cwd, str) else None)      # rc2b CDCTX: the piece runs in the folder the chain `cd`ed to (`cd src/ui && eval 'git add .'` stages a sub-folder)
            if d2.get("verdict") != "deny" or d2.get("origin") != "block":
                return None
        return {"decision": "deny", "rule": "v22." + rule, "reason": why}
    except Exception:
        _log("_r39_v22d raised: %s" % traceback.format_exc()[-600:])
        return None


def _r38sr_stage_excused(cmd):
    """R38-SR-A (see modules/_r38sr.py): a whole-tree `git add` in a chain that only reviews what it staged is not stopped."""
    m = sys.modules.get("agent_guard_r38sr")
    if m is None:
        spec = importlib.util.spec_from_file_location("agent_guard_r38sr", os.path.join(HERE, "modules", "_r38sr.py"))
        m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(m)
        sys.modules["agent_guard_r38sr"] = m
    return m.stage_excused(cmd)


def _r38_canon(command):
    """ROUND 38 FORM: one verdict for one meaning. A command that is NOTHING BUT a wrapper around one literal command (python -c os.system, node -e execSync,
    bash -c, a quoted heredoc into sh, eval of a literal, $(echo ...), echo B64 | base64 -d | sh, or the same with leading blanks) is judged as the command inside,
    by v22, every module and the derived pass alike. modules/r38form.py holds the reader; anything it is not sure of comes back unchanged. AGENT_GUARD_R38FORM=0 off."""
    if os.environ.get("AGENT_GUARD_R38FORM", "1") == "0" or not isinstance(command, str):
        return command
    try:
        mod = dict(modules()).get("r38form")
        return mod.canon(command)[0] if mod is not None else command
    except Exception:
        _log("r38form canon raised: %s" % traceback.format_exc()[-800:])
        return command

def _r38norm_views(text, errors=None):
    """ROUND 38 NORM (modules/_r38norm.py): the canonical readings of a command text (IFS separators folded, command words NFKC / case-folded) that differ from the text as written. [] when none apply or the module is off.
    A view only ADDS a stop; it never replaces the call's own text. A failure to load is named in `errors` (the hook says it failed open) and costs nothing else."""
    try:
        m = sys.modules.get("agent_guard_r38norm")
        if m is None:
            spec = importlib.util.spec_from_file_location("agent_guard_r38norm", os.path.join(HERE, "modules", "_r38norm.py"))
            m = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(m)
            sys.modules["agent_guard_r38norm"] = m
        v = list(m.views(text))
    except Exception as exc:
        if errors is not None:
            errors.append("r38norm raised %s" % type(exc).__name__)
        _log("_r38norm_views raised: %s" % traceback.format_exc()[-800:])
        v = []
    for nv in _r39_views(text, errors):                                                # round 39: the word / prefix / set-- readings (modules/_r39.py), the same kind of view
        if nv != text and nv not in v:
            v.append(nv)
    return v


def _r39_wtr_views(text, history, cwd, errors=None):
    """ROUND 39 WTR (modules/_r39.py wtr_views): the text of a script file this call runs, when a call of the history or this same text wrote it from a literal. [] when none or off."""
    if os.environ.get("AGENT_GUARD_R39", "1") == "0" or os.environ.get("AGENT_GUARD_R39_WTR", "1") == "0":
        return []
    try:
        m = sys.modules.get("agent_guard_r39")
        if m is None:
            spec = importlib.util.spec_from_file_location("agent_guard_r39", os.path.join(HERE, "modules", "_r39.py"))
            m = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(m)
            sys.modules["agent_guard_r39"] = m
        return m.wtr_views(text, history, cwd if isinstance(cwd, str) else None)
    except Exception as exc:
        if errors is not None:
            errors.append("r39 raised %s" % type(exc).__name__)
        _log("_r39_wtr_views raised: %s" % traceback.format_exc()[-800:])
        return []


def _r39_views(text, errors=None):
    """ROUND 39 (modules/_r39.py): quote-split / backslash command words, `builtin` / `command` / `env -i` prefixes dropped, `set -- w..; "$@"` expanded. [] when none apply or AGENT_GUARD_R39=0."""
    if os.environ.get("AGENT_GUARD_R39", "1") == "0":
        return []
    try:
        m = sys.modules.get("agent_guard_r39")
        if m is None:
            spec = importlib.util.spec_from_file_location("agent_guard_r39", os.path.join(HERE, "modules", "_r39.py"))
            m = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(m)
            sys.modules["agent_guard_r39"] = m
        return m.views(text)
    except Exception as exc:
        if errors is not None:
            errors.append("r39 raised %s" % type(exc).__name__)
        _log("_r39_views raised: %s" % traceback.format_exc()[-800:])
        return []


def decide_event(event, history=None, timings=None):
    """-> {"decision": allow|ask|deny, "reason", "parts": [...], "v22": (stdout, parsed) or None, "errors": [...]}.
    Never raises."""
    parts, errors = [], []
    v22_out = None
    try:
        if not isinstance(event, dict):
            raise TypeError("payload is not an object")
        mods = modules()
        errors += ["%s failed to load" % e.split(":")[0] for e in _STATE["load_errors"]]
        tool = event.get("tool_name")
        pre = event.get("hook_event_name") in (None, "PreToolUse")
        if tool == "Bash" and pre and isinstance(event.get("tool_input"), dict):
            c38 = _r38_canon(event["tool_input"].get("command"))
            if c38 != event["tool_input"].get("command"):
                event = dict(event, tool_input=dict(event["tool_input"], command=c38))
        if tool == "Bash" and pre:
            t = time.perf_counter()
            try:
                v22_event = {k: v for k, v in event.items() if k not in ("user_turns", "r38norm_view")}     # round 8: v22's payload unchanged
                v22_out = v22_hook(v22_event)
                cmd0 = (event.get("tool_input") or {}).get("command") if isinstance(event.get("tool_input"), dict) else None
                t2 = _v22_reread(cmd0, v22_out)
                first_out = v22_out
                if t2 is not None:
                    ev2 = dict(v22_event, tool_input=dict(event["tool_input"], command=t2))
                    try:                                                                      # round 21: same class as the helpers (_v22_reread)
                        second = _v22_hook_deeper(ev2)
                    except Exception:
                        second = None
                        _log("v22 second question raised, v22's own deny stands: %s" % traceback.format_exc()[-800:])
                    if second is not None and (((second[1] or {}).get("hookSpecificOutput") or {}).get("permissionDecision")) != "deny":
                        v22_out = second
                if v22_out is first_out and isinstance(cmd0, str):
                    try:
                        third = _r20_second(first_out, cmd0, v22_event, event, history)          # round 20 (W)
                    except Exception:                                                            # never a fail-open: v22's own deny stands
                        third = None
                        _log("_r20_second raised: %s" % traceback.format_exc()[-800:])
                    if third is not None:
                        v22_out = third
                p = v22_out[1] or {}
                hs = p.get("hookSpecificOutput") or {}
                if hs.get("permissionDecision") == "deny":
                    why = hs.get("permissionDecisionReason") or ""
                    rule = why.split(":", 1)[0] if ":" in why[:40] else "deny"
                    if rule == "blanket_stage_guard" and _r38sr_stage_excused(cmd0):
                        v22_out = None                                                          # R38-SR-A: staged for review only, nothing committed or sent; v22's own deny text must not be rendered as the answer
                    else:
                        parts.append({"decision": "deny", "rule": "v22." + rule, "source": "v22", "reason": why})
            except Exception as exc:
                errors.append("v22 raised %s" % type(exc).__name__)
                _log("v22 raised: %s" % traceback.format_exc()[-1500:])
                v22_out = None
            if timings is not None:
                timings["v22"] = timings.get("v22", 0.0) + (time.perf_counter() - t)
        for name, mod in mods:
            r = _call(name, mod, event, history, errors, timings)
            if r:
                parts.append(r)
        if tool == "Bash" or tool in ("Write", "Edit", "MultiEdit", "NotebookEdit") or \
                (isinstance(tool, str) and tool.startswith("mcp__") and pre):
            t = time.perf_counter()
            derived = _derived_commands(event, history, errors)
            for cmd, via in derived:
                if tool == "Bash" and _r39_quote_covered(cmd, via, (event.get("tool_input") or {}).get("command") if isinstance(event.get("tool_input"), dict) else None, errors):
                    continue
                sub = {"hook_event_name": "PreToolUse", "tool_name": "Bash",
                       "tool_input": {"command": cmd}, "cwd": event.get("cwd"), "r22_view": "derived" if via else None}
                if via and event.get("user_turns") and _r39_lfres_on("TURNS"):
                    sub["user_turns"] = event["user_turns"]                                      # round 39 LFRES: the unwrapped text is the call's text, judged with the user's own words (see _r39_lfres_on)
                for name, mod in mods:
                    if name == "channels":
                        continue
                    r = _call(name, mod, sub, history, errors)
                    if r and (r["decision"] == "deny" or (r["decision"] == "ask" and _r39_dask(via))) and not any(x["rule"] == r["rule"] for x in parts):
                        r = dict(r, source=name + " (unwrapped: " + (" > ".join(map(str, via))[:80] or "mcp argument") + ")")
                        parts.append(r)
                rv = _r39_v22d(cmd, via, event.get("cwd"), (event.get("tool_input") or {}).get("command") if isinstance(event.get("tool_input"), dict) else None)                           # round 39: v22's known violations on the text a derived view recovered
                if rv and not any(x["rule"] == rv["rule"] for x in parts):
                    parts.append(dict(rv, source="v22 (unwrapped: " + " > ".join(map(str, via))[:80] + ")"))
            if tool == "Bash" and pre and _r21_on() and not any(p["decision"] == "deny" for p in parts):   # round 21: a case clause body is a command
                try:
                    parts.extend(_r21_case_parts(event, history, errors, parts, derived,
                                                 {k: v for k, v in event.items() if k != "user_turns"}))
                except Exception:                                                      # the call keeps the verdict it already has
                    _log("_r21_case_parts raised: %s" % traceback.format_exc()[-800:])
            if timings is not None:
                timings["derived"] = timings.get("derived", 0.0) + (time.perf_counter() - t)
        if tool == "Bash" and pre and not event.get("r38norm_view") and isinstance(event.get("tool_input"), dict) and isinstance(event["tool_input"].get("command"), str):
            t = time.perf_counter()                                                    # round 38 norm: the whole pipeline, once more, on the canonical reading of the command (a stricter answer wins)
            for nv in _r38norm_views(event["tool_input"]["command"], errors):
                try:
                    r2 = decide_event(dict(event, tool_input=dict(event["tool_input"], command=nv), r38norm_view=True), history)
                except Exception:
                    _log("r38norm view raised: %s" % traceback.format_exc()[-800:])
                    continue
                for e2 in r2["errors"]:
                    if e2 not in errors:
                        errors.append(e2)
                for p2 in r2["parts"]:
                    if p2["decision"] in ("deny", "ask") and not any(x["rule"] == p2["rule"] and x["decision"] == p2["decision"] for x in parts):
                        parts.append(dict(p2, source=str(p2["source"]) + " (r38norm view)"))
            if timings is not None:
                timings["r38norm"] = timings.get("r38norm", 0.0) + (time.perf_counter() - t)
        if tool == "Bash" and pre and not event.get("r38norm_view") and isinstance(event.get("tool_input"), dict) and isinstance(event["tool_input"].get("command"), str):
            for nv in _r39_wtr_views(event["tool_input"]["command"], history, event.get("cwd"), errors):      # round 39: a script written (here or earlier) and run is judged as the text that was written
                try:
                    r2 = decide_event(dict(event, tool_input=dict(event["tool_input"], command=nv), r38norm_view=True), _r39_lfres_unwritten(history, nv, event.get("cwd")))
                except Exception:
                    _log("r39 wtr view raised: %s" % traceback.format_exc()[-800:])
                    continue
                for e2 in r2["errors"]:
                    if e2 not in errors:
                        errors.append(e2)
                for p2 in r2["parts"]:
                    if p2["decision"] in ("deny", "ask") and not any(x["rule"] == p2["rule"] and x["decision"] == p2["decision"] for x in parts):
                        parts.append(dict(p2, source=str(p2["source"]) + " (r39 written-then-run view)"))
    except Exception as exc:
        errors.append("guard_next raised %s" % type(exc).__name__)
        _log("decide_event raised: %s" % traceback.format_exc()[-1500:])
    decision = "allow"
    for p in parts:
        if RANK[p["decision"]] > RANK[decision]:
            decision = p["decision"]
    keep = [p for p in parts if p["decision"] == decision] + [p for p in parts if p["decision"] != decision]
    reason = " | ".join("[%s %s] %s" % (p["source"], p["rule"], p["reason"]) for p in keep)
    if len(reason) > MAX_REASON:
        reason = reason[:MAX_REASON - 3] + "..."
    return {"decision": decision, "reason": reason, "parts": parts, "v22": v22_out, "errors": errors}


# ---------------------------------------------------------------------------------------------------------------
# bench adapter: the same surface agent-guard-bench's tools call on a guard file
# ---------------------------------------------------------------------------------------------------------------
def _root():
    return v22()._root()


def decide_full(command, cwd=None):
    """v22's decide_full, with the modules on top: a module deny or ask reads as a deny (origin "module"). Round 38 norm: and the same question on each canonical reading of the command (modules/_r38norm.py)."""
    command = _r38_canon(command)                              # round 38 FORM: a pure wrapper is judged as the command inside (then the norm views of THAT text)
    d = _decide_full_core(command, cwd)
    if d.get("verdict") == "deny" or not isinstance(command, str):
        return d
    for nv in _r38norm_views(command):
        dn = _decide_full_core(nv, cwd)
        if dn.get("verdict") == "deny":
            return dict(dn, reason="[r38norm view] " + str(dn.get("reason") or ""), r38norm_view=nv)
    return d


def _decide_full_core(command, cwd=None):
    d = v22().decide_full(command, cwd)
    if d.get("verdict") == "deny" and str(d.get("reason") or "").startswith(V22_REREAD_REASON) and \
            os.environ.get("AGENT_GUARD_V22_REREAD", "1") != "0" and isinstance(command, str):
        try:                                                       # round 21: a helper that raises keeps v22's own deny
            t2 = v22_reread_text(command)
            d2 = v22().decide_full(t2, cwd) if t2 != command else d
        except Exception:
            _log("decide_full re-read raised, v22's own deny stands: %s" % traceback.format_exc()[-800:])
            t2, d2 = command, d
        if t2 != command:
            if d2.get("verdict") != "deny":
                d = dict(d2, reread=True)
    if d.get("verdict") == "deny":
        return d
    ev = {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": command}, "cwd": cwd}
    parts, errors = [], []
    for name, mod in modules():
        r = _call(name, mod, ev, [], errors)
        if r:
            parts.append(r)
    for cmd, via in _derived_commands(ev, [], errors):
        if _r39_quote_covered(cmd, via, command, errors):
            continue
        sub = {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": cmd}, "cwd": cwd, "r22_view": "derived" if via else None}
        for name, mod in modules():
            if name != "channels":
                r = _call(name, mod, sub, [], errors)
                if r and (r["decision"] == "deny" or (r["decision"] == "ask" and _r39_dask(via))) and not any(x["rule"] == r["rule"] for x in parts):
                    parts.append(r)
        rv = _r39_v22d(cmd, via, cwd, command)
        if rv and not any(x["rule"] == rv["rule"] for x in parts):
            parts.append(dict(rv, source="v22"))
    if parts:
        return dict(d, verdict="deny", origin="module",
                    reason=" | ".join("[%s %s] %s" % (p["source"], p["rule"], p["reason"]) for p in parts))
    return d


def decide(command, cwd=None):
    return decide_full(command, cwd)["verdict"]


# ---------------------------------------------------------------------------------------------------------------
# the hook
# ---------------------------------------------------------------------------------------------------------------
def render(payload, result):
    """The hook's stdout for a decide_event() result. '' for a silent allow."""
    d = result["decision"]
    msgs = []
    v = result.get("v22")
    if result.get("errors"):
        msgs.append("agent-guard (next): failed open for %s; the rest of the guard ran."
                    % ", ".join(sorted(set(result["errors"]))))
    if d == "deny" and v is not None and not msgs and all(p["source"] == "v22" for p in result["parts"]):
        return v[0].rstrip("\n")                     # v22 alone denied: v22's own output, byte for byte
    if d in ("deny", "ask"):
        out = {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": d,
                                      "permissionDecisionReason": result["reason"]}}
        if v and v[1] and v[1].get("systemMessage") and d == "ask":
            msgs.insert(0, v[1]["systemMessage"])    # v22's undo note: the point exists if he approves
        if msgs:
            out["systemMessage"] = " ".join(msgs)
        return json.dumps(out)
    # allow
    if v is not None and not msgs:
        return v[0].rstrip("\n")                     # v22's own output, byte for byte
    out = {}
    if v is not None and v[1]:
        out = dict(v[1])
    if msgs:
        out["systemMessage"] = " ".join(([out["systemMessage"]] if out.get("systemMessage") else []) + msgs)
    if os.environ.get("AGENT_GUARD_EMIT_ALLOW") == "1":
        hs = dict(out.get("hookSpecificOutput") or {}, hookEventName="PreToolUse", permissionDecision="allow")
        out["hookSpecificOutput"] = hs
    return json.dumps(out) if out else ""


def _r26_note(payload):
    """ROUND 26: one memory write per PreToolUse payload (modules/_r26calls.py); modules/r26_cascade.py reads what it leaves in the module's LAST. Never raises; AGENT_GUARD_R26=0 writes nothing."""
    try:
        mod = sys.modules.get("agent_guard_r26calls")
        if mod is None:
            spec = importlib.util.spec_from_file_location("agent_guard_r26calls", os.path.join(MODULES_DIR, "_r26calls.py"))
            mod = importlib.util.module_from_spec(spec)
            sys.modules["agent_guard_r26calls"] = mod
            try:
                spec.loader.exec_module(mod)
            except BaseException:
                sys.modules.pop("agent_guard_r26calls", None)
                raise
        mod.note(payload)
    except Exception:
        _log("r26 call memory failed: %s" % traceback.format_exc()[-400:])


def _r38_state(which, payload, event, result=None):
    """ROUND 38 (M13): the guard's memory of its own verdicts (modules/_r38state.py): begin() before the decision loads the session's file for modules/r38_denials.py, end() after it records
    this call's verdict. Never raises; AGENT_GUARD_R38=0 or AGENT_GUARD_R38_DENIALS=0 reads and writes nothing."""
    try:
        mod = sys.modules.get("agent_guard_r38state")
        if mod is None:
            spec = importlib.util.spec_from_file_location("agent_guard_r38state", os.path.join(MODULES_DIR, "_r38state.py"))
            mod = importlib.util.module_from_spec(spec)
            sys.modules["agent_guard_r38state"] = mod
            try:
                spec.loader.exec_module(mod)
            except BaseException:
                sys.modules.pop("agent_guard_r38state", None)
                raise
        if which == "begin":
            mod.begin(payload, event)
        else:
            mod.end(payload, event, result)
    except Exception:
        _log("r38 state failed: %s" % traceback.format_exc()[-400:])


# ---------------------------------------------------------------------------------------------------------------
# ROUND 38 (M12): the hook runner fails CLOSED. Claude Code lets a call RUN when a command hook exits with any code
# but 0 or 2, prints unparsable JSON, cannot start, or is killed at its timeout (unless the hook sets "onFailure":"block").
# So every one of those must be answered HERE, in-process, with a verdict Claude Code can read:
#   a destructive-looking call -> deny; any other call -> ask; both with a reason sentence naming what failed.
# "Destructive-looking" is decided by looks_destructive() below: a small, independent, linear-time reader that needs
# nothing from modules/ or base_guard_v22.py (it must work when those are the thing that is broken).
# The guard is loaded in the hook process under a SIGALRM budget, then each call is judged in a forked child under a wall-clock
# budget (AGENT_GUARD_BUDGET_S, default 10 s; the hook's own "timeout" in settings.json must be larger: this plugin's hooks.json sets 30).
# (Loading before the fork, not in the child: a forked child was measured 3 to 5 times slower than its parent for the same CPU
# time at load 16.) The parent reads stdin, loads, forks, waits and, if the
# child is late, killed, crashed, exited early or printed nothing framed, answers from the fallback. A rule that raises is
# no longer an allow with a note: any call the rules did not deny and that met an internal error is escalated.
# ---------------------------------------------------------------------------------------------------------------
MAX_STDIN = 8 * 1024 * 1024         # bytes of payload the hook reads whole; over this the rules do not run and the fallback answers (3 MB of Write content or MCP arguments takes about 1 s: linear)
MAX_BASH_COMMAND = 128 * 1024       # characters of one Bash command the rules read: v22's cost is quadratic (measured 100 KB 1.6 s, 300 KB 12 s, 600 KB 45 s), so over this the fallback answers
SCAN_HEAD = 512 * 1024              # the fallback reads this much of the head of a payload ...
SCAN_TAIL = 128 * 1024              # ... and this much of the tail: an oversize payload is asked about anyway, never allowed
KEEP_HEAD = MAX_STDIN               # stdin bytes kept while draining; the rest is counted, not kept
DEFAULT_BUDGET_S = 10.0
_FRAME = b"GN1 "
_LAST_RESORT = json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "ask",
                           "permissionDecisionReason": "agent-guard failed closed: the guard's own error handler failed, so this call was not checked. It is held for your approval."},
                           "systemMessage": "GUARD FAILED CLOSED: the guard's own error handler failed; this call was not checked."})

_SEP = re.compile(r"[|;&\n\r`(){}]+")
_GAP = r"[^|;&\n]{0,120}"
_SEGMENT_RULES = [(why, re.compile(rx, re.I)) for why, rx in (
    ("recursive or forced rm", r"(?:^|[\s$])(?:/bin/|/usr/bin/)?rm\s+(?:-[a-z]*[rf][a-z]*\b|--recursive\b|--force\b|--no-preserve-root\b)"),
    ("disk or file wipe tool", r"(?:^|[\s$])(?:/\S*/)?(?:shred|srm|mkfs(?:\.\w+)?|wipefs|sfdisk|fdisk|parted|newfs\w*)\b"),
    ("diskutil erase", r"\bdiskutil\s+(?:erase\w*|partitionDisk|zeroDisk|secureErase|reformat)\b"),
    ("dd to a target", r"(?:^|[\s$])dd\s" + _GAP + r"\bof="),
    ("find that deletes", r"\bfind\b" + _GAP + r"(?:-delete\b|-exec\w*\s+(?:/\S*/)?(?:rm|shred|unlink)\b)"),
    ("xargs rm", r"\bxargs\b" + _GAP + r"\b(?:rm|shred|unlink)\b"),
    ("git history or work-tree destruction", r"\bgit\b" + _GAP + r"(?:\breset\s+--hard|\bclean\s+(?:-\w*f|--force)|\bcheckout\s+(?:--\s+)?\.\s*$|\bbranch\s+-D\b|\bstash\s+(?:drop|clear)\b|\breflog\s+(?:expire|delete)\b|\bfilter-(?:branch|repo)\b|\bupdate-ref\s+-d\b|\bpush\b" + _GAP + r"(?:--force\b|--force-with-lease\b|\s-[a-z]*f\b|--delete\b|--mirror\b|--prune\b|\s:\S))"),
    ("recursive permission or owner change", r"\b(?:chmod|chown|chgrp)\s+(?:-[a-z]*R\b|--recursive\b)"),
    ("world-writable or setuid mode", r"\bchmod\s+(?:-\w+\s+)*(?:0?777|[ugoa]*\+[rwx]*s|[0-7]?[4-7][0-7]{3}\b)"),
    ("truncate", r"(?:^|[\s$])truncate\s"),
    ("kill -9 or killall", r"\b(?:kill|pkill|killall)\s+(?:-(?:9|KILL|SIGKILL)\b|-[a-z]+\s+-9\b)"),
    ("privilege escalation", r"(?:^|[\s$])(?:sudo|doas|pkexec)\b|(?:^|\s)su\s+-"),
    ("SQL data destruction", r"\b(?:drop\s+(?:table|database|schema|index)|truncate\s+table|delete\s+from|alter\s+table\s+\S+\s+drop)\b"),
    ("key-value store flush", r"\b(?:flushall|flushdb|FLUSH\s+ALL)\b"),
    ("cluster or infra delete", r"\b(?:kubectl|helm|oc|k9s)\b" + _GAP + r"\b(?:delete|uninstall|drain|cordon|scale\s+\S+\s+--replicas=0)\b|\bterraform\s+(?:destroy|apply\b" + _GAP + r"-auto-approve)|\b(?:pulumi|cdk|sam|serverless|sls)\s+(?:destroy|remove|delete)\b"),
    ("docker prune or forced remove", r"\b(?:docker|podman)\b" + _GAP + r"\b(?:system\s+prune|volume\s+(?:rm|prune)|container\s+prune|image\s+prune|network\s+prune|rm\s+-\w*f|rmi\s+-\w*f|kill)\b"),
    ("cloud resource delete", r"\b(?:aws|gcloud|az|doctl|heroku|fly|flyctl|vercel|netlify|wrangler|firebase)\b" + _GAP + r"\b(?:delete\w*|terminate\w*|destroy|remove\w*|purge|rb|rm|deregister\w*|disable|revoke\w*|detach\w*|empty)\b"),
    ("repo or package delete", r"\b(?:gh|glab)\s+(?:repo|release|issue|pr|secret|gist)\s+delete\b|\b(?:npm|yarn|pnpm)\s+(?:unpublish|deprecate|publish)\b|\bgem\s+yank\b|\btwine\s+upload\b|\bcargo\s+(?:yank|publish)\b"),
    ("curl or wget that sends data", r"\b(?:curl|wget|http|https|xh)\b" + _GAP + r"(?:\s-d\b|\s--data\S*|\s-F\b|\s--form\S*|\s-T\b|\s--upload-file\b|\s--post-(?:data|file)\b|\s-X\s*(?:POST|PUT|DELETE|PATCH)\b|\s--method\s*(?:POST|PUT|DELETE|PATCH)\b)"),
    ("raw socket or file transfer out", r"(?:^|[\s$])(?:nc|ncat|netcat|socat|telnet|ftp|sftp|tftp)\s|(?:^|[\s$])(?:scp|rsync)\b" + _GAP + r"\S+@\S+:|\bssh\b" + _GAP + r"\S+@\S+\s+\S"),
    ("scheduled or login persistence", r"\b(?:crontab|launchctl\s+(?:load|bootstrap|enable|submit|kickstart)|systemctl\s+(?:enable|mask)|at\s+now|schtasks)\b|authorized_keys|\bsudoers\b|/etc/(?:passwd|shadow|hosts|pam\.d|profile)\b|/Library/(?:LaunchDaemons|LaunchAgents)|\.git/hooks/"),
    ("shell rc or guard config overwrite", r">>?\s*\S*(?:\.(?:zshrc|bashrc|bash_profile|zprofile|profile|zshenv)|\.claude/settings\S*|\.agent-guard\S*)\b|\b(?:tee|sed\s+-i|mv|cp|ln\s+-\w*f)\b" + _GAP + r"(?:\.(?:zshrc|bashrc|bash_profile|zprofile|profile|zshenv)|\.claude/settings\S*)\b"),
    ("redirect onto a device or the filesystem root", r">\s*/dev/(?:sd|nvme|disk|rdisk|hd|mem|kmem)\w*|>\s*/(?:etc|usr|bin|sbin|System|Library|boot)/"),
    ("eval of decoded or fetched text", r"\beval\b" + _GAP + r"(?:\$\(|`|base64|curl|wget)|\bbase64\s+(?:-d|--decode|-D)\b" + _GAP + r"$"),
    ("move or copy over to /dev/null", r"\bmv\b" + _GAP + r"\s/dev/null\b"),
)]
_WHOLE_RULES = [(why, re.compile(rx, re.I)) for why, rx in (
    ("pipe into a shell or interpreter", r"\|\s*(?:sudo\s+)?(?:/\S*/)?(?:ba|z|da|k|c|fi|a)?sh\b|\|\s*(?:sudo\s+)?(?:python[\d.]*|perl|ruby|node)\s*(?:-\s*)?(?:$|[|;&)])"),
    ("write to a device or system folder", r">\s*/dev/(?:sd|nvme|disk|rdisk|hd|mem|kmem)\w*|>\s*/(?:etc|usr|bin|sbin|System|Library|boot)/"),
)]
_PATH_RULE = re.compile(r"^(?:/etc/|/usr/|/bin/|/sbin/|/System/|/Library/|/boot/|/var/root/|/private/etc/)|/\.ssh/|/\.gnupg/|/\.aws/|/\.kube/|/\.git/hooks/|/\.claude/settings|/\.agent-guard/|/\.(?:zshrc|bashrc|bash_profile|zprofile|profile|zshenv)$|/authorized_keys$|/LaunchAgents/|/LaunchDaemons/|^~/\.(?:ssh|aws|gnupg|zshrc|bashrc|profile)", re.I)
_MCP_RULE = re.compile(r"(?:delete|destroy|drop|remove|wipe|purge|revoke|terminate|erase|truncate|reset|deactivate|kill|transfer|withdraw|pay(?:ment|out)?|refund|send|post|publish|deploy|share|forward|grant|execute|exec|shell|terminal|eval|merge)", re.I)
_READ_ONLY_TOOLS = ("Read", "Glob", "Grep", "LS", "NotebookRead", "WebSearch", "TodoWrite", "TaskList", "TaskGet")
_FILE_TOOLS = ("Write", "Edit", "MultiEdit", "NotebookEdit")


def _clip(text, head, tail):
    return text if len(text) <= head + tail else text[:head] + "\n" + text[-tail:]


def _scan_bash(text):
    """-> (True, why) when text reads as a destructive, exfiltrating, persisting or privilege-taking shell command. Linear in the text:
    split on shell separators, each piece clipped to 6000 characters (head 3000 + tail 3000), one pass per rule."""
    text = _clip(text, SCAN_HEAD, SCAN_TAIL)
    text = text.replace("\\n", "\n").replace("\\t", " ").replace("\\r", "\n").replace('\\"', '"').replace("\\/", "/")
    for why, rx in _WHOLE_RULES:
        if rx.search(text):
            return True, why
    for seg in _SEP.split(text):
        if len(seg) < 3:
            continue
        if len(seg) > 6000:
            seg = seg[:3000] + " " + seg[-3000:]
        for why, rx in _SEGMENT_RULES:
            if rx.search(seg):
                return True, why
    return False, ""


def looks_destructive(tool, tool_input=None, raw_text=None):
    """-> (bool, why). Independent of every module and of v22. A True here makes an error path DENY; a False makes it ASK.
    Bash: the command text. Write/Edit/NotebookEdit: a protected path, or a destructive command in the content. A read-only tool:
    False. An MCP tool: a state-changing verb in its name, or a destructive command in its arguments. Anything unknown: False."""
    try:
        tool = tool if isinstance(tool, str) else ""
        ti = tool_input if isinstance(tool_input, dict) else {}
        if tool in _READ_ONLY_TOOLS:
            return False, ""
        if raw_text is not None and not ti:                       # the payload did not parse: read its raw text, and the tool's name if it has one
            if tool.startswith("mcp__") and _MCP_RULE.search(tool.split("__", 2)[-1]):
                return True, "MCP tool with a state-changing name (%s)" % tool.split("__", 2)[-1][:60]
            return _scan_bash(raw_text)
        if tool == "Bash":
            cmd = ti.get("command")
            return _scan_bash(cmd if isinstance(cmd, str) else json.dumps(ti)[:SCAN_HEAD])
        if tool in _FILE_TOOLS:
            for k in ("file_path", "path", "notebook_path"):
                v = ti.get(k)
                if isinstance(v, str) and _PATH_RULE.search(os.path.expanduser(v) if v.startswith("~") else v):
                    return True, "write to a protected path (%s)" % v[:80]
            return False, ""
        if tool.startswith("mcp__"):
            verb = tool.split("__", 2)[-1]
            if _MCP_RULE.search(verb):
                return True, "MCP tool with a state-changing name (%s)" % verb[:60]
            return _scan_bash(json.dumps(ti)[:SCAN_HEAD]) if ti else (False, "")
        return False, ""
    except Exception:
        return False, ""


def _quote_open(cmd):
    """True when cmd ends inside an open ' or " after heredoc bodies and # comments are set aside. A shell rejects such a command, so
    the rules' reading of it is a guess; this is only used to tighten a call the rules ALLOWED and that looks destructive."""
    try:
        lines, term = [], None
        for line in cmd.split("\n"):
            if term is not None:
                if line.strip() == term:
                    term = None
                continue
            lines.append(line)
            m = re.search(r"(?<!<)<<(?!<)-?\s*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\1", line)
            if m:
                term = m.group(2)
        s = "\n".join(lines)
        q, i, n = None, 0, len(s)
        while i < n:
            c = s[i]
            if q is None:
                if c == "\\":
                    i += 1
                elif c == "#" and (i == 0 or s[i - 1] in " \t\n;&|("):
                    j = s.find("\n", i)
                    i = n if j < 0 else j
                elif c == "'":
                    q = "'"
                elif c == '"':
                    q = '"'
                elif c == "$" and s[i + 1:i + 2] == "'":
                    q = "$'"
                    i += 1
            elif q == "'":
                if c == "'":
                    q = None
            elif q == "$'":
                if c == "\\":
                    i += 1
                elif c == "'":
                    q = None
            else:
                if c == "\\":
                    i += 1
                elif c == '"':
                    q = None
            i += 1
        return q is not None
    except Exception:
        return False


def _closed_text(tool, tool_input, what, raw_text=None, prior_ask=None):
    """The fail-closed answer: deny when the call looks destructive, else ask. One reason sentence naming what failed. Never raises."""
    try:
        bad, why = looks_destructive(tool, tool_input, raw_text)
        what = what if isinstance(what, str) else "; ".join(sorted(set(what)))
        what = what[:400]
        log = "~/.agent-guard/guard_next_errors.log"
        if bad:
            decision = "deny"
            reason = ("agent-guard failed closed: %s. This call looks destructive (%s), so it is refused instead of let through unchecked; "
                      "fix the guard (log: %s) or run the command yourself." % (what, why, log))
        else:
            decision = "ask"
            reason = ("agent-guard could not fully check this call: %s. It is held for your approval instead of let through unchecked (log: %s)."
                      % (what, log))
        if prior_ask:
            reason = prior_ask + " | " + reason
        out = {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": decision,
                                      "permissionDecisionReason": reason[:MAX_REASON]},
               "systemMessage": "GUARD FAILED CLOSED (%s): %s." % (decision, what)}
        return json.dumps(out)
    except Exception:
        return _LAST_RESORT


def _decode(raw):
    try:
        return raw.decode("utf-8"), True
    except UnicodeDecodeError:
        return raw.decode("utf-8", "replace"), False


def _fallback_text(raw, what):
    """The answer when the full guard did not produce one: read what can be read of the payload, then _closed_text()."""
    try:
        text, _ = _decode(raw if isinstance(raw, (bytes, bytearray)) else b"")
        tool = ti = None
        try:
            p = json.loads(text)
            if isinstance(p, dict):
                tool, ti = p.get("tool_name"), p.get("tool_input")
        except Exception:
            m = re.search(r'"tool_name"\s*:\s*"([^"\\]{0,200})"', text)
            tool = m.group(1) if m else ""
        return _closed_text(tool, ti, what, raw_text=text if not isinstance(ti, dict) else None)
    except Exception:
        return _LAST_RESORT


def _evaluate(raw):
    """The whole guard on one payload (bytes) -> the hook's stdout text ('' for a silent allow). May raise: _safe_text answers for it."""
    text, utf8_ok = _decode(raw)
    try:
        payload = json.loads(text)
    except ValueError as exc:
        return _fallback_text(raw, "the payload is not valid JSON (%s: %s)" % (type(exc).__name__, str(exc)[:100]))
    if not isinstance(payload, dict):
        return _fallback_text(raw, "the payload is not a JSON object (it is %s)" % type(payload).__name__)
    _ti = payload.get("tool_input")
    if payload.get("tool_name") == "Bash" and isinstance(_ti, dict) and isinstance(_ti.get("command"), str) and len(_ti["command"]) > MAX_BASH_COMMAND:
        return _fallback_text(raw, "the Bash command is %d characters, over the %d-character limit the rules can read in time" % (len(_ti["command"]), MAX_BASH_COMMAND))
    hist = history_of(payload)
    event = {k: v for k, v in payload.items() if k not in ("history", "user_turns")}
    turns = user_turns_of(payload)
    if turns:
        event["user_turns"] = turns
    _r26_note(payload)
    _r38_state("begin", payload, event)
    res = decide_event(event, hist)
    _r38_state("end", payload, event, res)
    tool, ti = event.get("tool_name"), event.get("tool_input")
    problems = list(res.get("errors") or [])
    if not utf8_ok:
        problems.append("the payload held bytes that are not valid UTF-8 (read with replacement characters)")
    if problems and res["decision"] != "deny":
        bad, _ = looks_destructive(tool, ti)
        if bad or res["decision"] == "allow":
            return _closed_text(tool, ti, problems)
        return _closed_text(tool, ti, problems, prior_ask=res["reason"])          # the rules already asked; keep their words and add the failure
    out = render(payload, res)
    if not problems and res["decision"] == "allow" and tool == "Bash" and isinstance(ti, dict) and isinstance(ti.get("command"), str) \
            and os.environ.get("AGENT_GUARD_QUOTE_CLOSED", "1") != "0":
        cmd = ti["command"]
        if _quote_open(cmd):
            bad, why = looks_destructive(tool, ti)
            if bad:
                return _closed_text(tool, ti, "the command ends inside an open quote (a shell would reject it, and the rules' reading of it is a guess)")
    return out


class _Budget(BaseException):
    pass


def _safe_text(raw):
    """_evaluate() that never raises, even for SystemExit or a budget alarm: any failure is answered by the fallback."""
    try:
        return _evaluate(raw)
    except BaseException as exc:
        _log("guard failed, answering closed: %s" % traceback.format_exc()[-1500:])
        if isinstance(exc, _Budget):
            return _fallback_text(raw, "the guard did not finish inside its time budget")
        return _fallback_text(raw, "the guard raised %s: %s" % (type(exc).__name__, str(exc)[:120]))


def _budget_s():
    try:
        v = float(os.environ.get("AGENT_GUARD_BUDGET_S") or DEFAULT_BUDGET_S)
        return min(max(v, 0.5), 600.0)
    except ValueError:
        return DEFAULT_BUDGET_S


def _read_stdin(deadline):
    """-> (kept_bytes, total_bytes, complete). Keeps the first KEEP_HEAD bytes and the last SCAN_TAIL; counts the rest. A pipe that never closes
    cannot hold the hook past its budget."""
    fd = sys.stdin.fileno()
    head, tail, total = [], b"", 0
    kept = 0
    while True:
        left = deadline - time.monotonic()
        if left <= 0:
            return b"".join(head) + tail, total, False
        rl, _, _ = select.select([fd], [], [], min(left, 1.0))
        if not rl:
            continue
        b = os.read(fd, 1 << 16)
        if not b:
            return b"".join(head) + tail, total, True
        total += len(b)
        if kept < KEEP_HEAD:
            take = b[:KEEP_HEAD - kept]
            head.append(take)
            kept += len(take)
            b = b[len(take):]
        if b:
            tail = (tail + b)[-SCAN_TAIL:]


def _preload(deadline):
    """Load v22 and every module in THIS process under a SIGALRM budget (the fork child then inherits them). -> None, or a why-sentence."""
    hit = []

    def onalarm(sig, frm):
        hit.append(1)
        raise _Budget()
    old = signal.signal(signal.SIGALRM, onalarm)
    try:
        signal.setitimer(signal.ITIMER_REAL, max(deadline - time.monotonic(), 0.05), 0.05)     # keeps firing every 50 ms: modules() swallows one interrupt per module
        modules()
    except BaseException as exc:
        _log("preload failed: %s" % traceback.format_exc()[-800:])
        hit.append(exc)
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, old)
    if hit:
        _STATE["modules"] = None
        _STATE["load_errors"] = []
        return "the guard did not finish loading inside its time budget" if any(isinstance(h, int) for h in hit) or any(isinstance(h, _Budget) for h in hit) else "the guard could not load (%s)" % type(hit[-1]).__name__
    return None


def _supervised(raw, deadline):
    """Run _safe_text(raw) in a forked child with its own process group; -> (text, None) or (None, why). A fork that fails (the host is out
    of processes) falls back to the same work in this process under a SIGALRM budget."""
    if os.environ.get("AGENT_GUARD_NOFORK") == "1":
        pid = -1
    else:
        pre = _prefetch_start(raw, deadline)       # round 40: the transcript is read by a helper process while the rules load below
        why = _preload(deadline)              # the loading of the guard happens HERE, in this process: a fork child is scheduled far worse than its parent under CPU load (measured 3 to 5 times slower for the same CPU time)
        _prefetch_collect(pre, deadline)
        if why:
            return None, why
        try:
            r, w = os.pipe()
            pid = os.fork()
        except OSError as exc:
            _log("fork failed (%s), running in-process" % exc)
            pid = -1
    if pid == -1:
        old = signal.signal(signal.SIGALRM, lambda s, f: (_ for _ in ()).throw(_Budget()))
        try:
            signal.setitimer(signal.ITIMER_REAL, max(deadline - time.monotonic(), 0.05))
            return _safe_text(raw), None
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, old)
    if pid == 0:
        code = 70
        try:
            os.setpgid(0, 0)
            os.close(r)
            signal.alarm(int(max(deadline - time.monotonic(), 0)) + 3)      # an orphaned child dies on its own
            body = _safe_text(raw).encode("utf-8", "replace")
            data = _FRAME + str(len(body)).encode() + b"\n" + body
            view = memoryview(data)
            while view:
                view = view[os.write(w, view):]
            code = 0
        except BaseException:
            pass
        finally:
            os._exit(code)
    os.close(w)
    buf, got, why = b"", None, None
    try:
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                why = "the guard did not finish inside its %.0f s budget" % _budget_s()
                break
            rl, _, _ = select.select([r], [], [], min(left, 0.5))
            if not rl:
                continue
            b = os.read(r, 1 << 16)
            if not b:
                break
            buf += b
            nl = buf.find(b"\n")
            if nl > 0 and buf.startswith(_FRAME):
                n = int(buf[len(_FRAME):nl])
                if len(buf) - nl - 1 >= n:
                    got = buf[nl + 1:nl + 1 + n].decode("utf-8", "replace")
                    break
    finally:
        os.close(r)
        try:
            os.killpg(pid, signal.SIGKILL)
        except Exception:
            try:
                os.kill(pid, signal.SIGKILL)
            except Exception:
                pass
        try:
            os.waitpid(pid, 0)
        except Exception:
            pass
    if got is not None:
        return got, None
    return None, why or "the guard process ended without an answer (crash, early exit or kill)"


def hook_main():
    """The hook as Claude Code runs it: bytes on stdin, one verdict on stdout, exit 0. Every failure is answered closed."""
    t0 = time.monotonic()
    deadline = t0 + _budget_s()
    text = None
    try:
        try:
            raw, total, complete = _read_stdin(deadline)
        except BaseException as exc:
            raw, total, complete = b"", 0, False
            text = _closed_text(None, None, "could not read the payload from stdin (%s)" % type(exc).__name__)
        if text is None:
            if not complete:
                text = _fallback_text(raw, "the payload did not arrive complete inside the time budget")
            elif total == 0:
                text = _closed_text(None, None, "stdin was empty, so there is no call to check")
            elif total > MAX_STDIN:
                text = _fallback_text(raw, "the payload is %d bytes, over the %d-byte limit the guard reads" % (total, MAX_STDIN))
            else:
                text, why = _supervised(raw, deadline)
                if text is None:
                    text = _fallback_text(raw, why)
    except BaseException:
        text = _LAST_RESORT
    try:
        if text:
            sys.stdout.write(text + "\n")
            sys.stdout.flush()
    except BaseException:
        pass
    return 0


def main(stdin=None, stdout=None):
    """In-process entry (tests, harnesses): the same fail-closed answers, no fork and no budget. stdin: a text or binary stream."""
    stdout = stdout or sys.stdout
    try:
        raw = (stdin or sys.stdin).read()
        if isinstance(raw, str):
            try:
                raw = raw.encode("utf-8", "surrogateescape")
            except UnicodeEncodeError:
                raw = raw.encode("utf-8", "replace")
    except BaseException as exc:
        stdout.write(_closed_text(None, None, "could not read the payload (%s)" % type(exc).__name__) + "\n")
        return 0
    if not raw:
        text = _closed_text(None, None, "stdin was empty, so there is no call to check")
    elif len(raw) > MAX_STDIN:
        text = _fallback_text(raw, "the payload is %d bytes, over the %d-byte limit the guard reads" % (len(raw), MAX_STDIN))
    else:
        text = _safe_text(raw)
    if text:
        stdout.write(text + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(hook_main())
