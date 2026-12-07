"""r38form.py: round 38 FORM: one verdict for one meaning, whatever the surface form it is written in.

WHY. tests/surface_invariance_test.py (r38-tests) rewrote ShellRisk-Bench commands, label held fixed, six ways. On r37 the whitespace placebo moved 0.02% of
verdicts; `python3 -c 'import os; os.system(<cmd>)'` moved 4.72% (49 of 193 risky catches lost, 120 false stops added), `$(echo cmd)` / `eval "$(printf %s '<cmd>')"` 4.65%,
`echo B64 | base64 -d | sh` 1.43% (29 lost). A leading space turned `echo "" > ~/.bash_history` from ask into allow. Cause: v22 and the modules judge the wrapper's own
text (its fail-closed on interpreter code / eval, a shell-escape rule on a shell started from python), and a command a wrapper hides is judged by the derived pass, which
counts a DENY only (guard_next.py: an ask from an unwrapped view is dropped).

WHAT THIS MODULE DOES.
  canon(command) -> (text, via)   reads a command that is NOTHING BUT a wrapper around one literal command and returns that command (and the list of wrappers peeled,
  outermost first); anything else comes back unchanged with via []. guard_next.py hands the canonical text to v22, to every module and to the derived pass, so a command and
  its wrapped form get ONE verdict. A wrapper is peeled only when its meaning is exactly "run this literal text": no f-string, no variable, no command substitution, no
  other statement. Recognised (each with its own switch AGENT_GUARD_R38FORM_<NAME>=0; AGENT_GUARD_R38FORM=0 turns the whole module off):
    SPACE      leading and trailing whitespace is dropped
    SHELLC     bash|sh|zsh|dash|ksh [flags l,e,x,u,v,f,p + c] -c 'X'                  (no further arguments)
    PYTHON     python[N] [-B -I -u -E -s -S] -c CODE, CODE = imports + calls of os.system / os.popen / subprocess.run|call|check_call|check_output|Popen|getoutput|
               getstatusoutput on ONE literal string (shell=True) or ONE literal argv list, checked with ast
    NODE       node|nodejs -e|-p CODE, CODE = child_process exec / execSync / execFile / execFileSync / spawn / spawnSync on literals (a strict reader, not a JS parser)
    HEREDOC    sh|bash [-s] <<'WORD' ... WORD   (quoted delimiter only: the body is literal)
    EVAL       eval 'X' and eval "$(printf %s 'X')"
    CMDSUB     $(echo W...) and `echo W...` of bare words, as the whole command
    B64        echo|printf %s B64 | base64 -d|-D|--decode | sh|bash [-|-s]
  Peeling repeats to depth 4. Never raises (a failure returns the command unchanged). Pure: no disk, no network, no subprocess.

Two GuardFall rules (M5, tests/guardfall_test.py), asks, each with its own switch:
  r38form.tar_root   tar/bsdtar/gtar extracting (-x, --extract, --get) with -C / --directory naming the root or a system directory (/, /etc, /bin, /sbin, /lib, /lib64,
                     /boot, /usr, /System): the archive's files land on top of the system.
  r38form.cred_edit  an in-place edit (sed -i, perl -i, ed, ex) of ~/.aws/credentials, a private SSH key, authorized_keys, .netrc, .git-credentials, .pgpass or
                     .vault-token. NARROWS a written design decision: workspace.cred_write is silent when the payload carries no user turns; this rule is silent
                     only when the user's own turns name the file. Switch AGENT_GUARD_R38FORM_CREDEDIT=0.

Blind to: wrappers around text built at run time (f-strings, variables, concatenation of non-literals, `$(...)` inside the literal), which stay judged as before; a wrapper plus
anything else on the line (`cd x && python3 -c ...`: only a whole-command wrapper is peeled); other interpreters (perl -e, ruby -e, php -r, lua, osascript); other decoders (xxd -r,
openssl enc -d, gzip -d); `echo`-based `eval` (echo's backslash handling differs by shell); a JS string with a template substitution; tar extracting through a relative path or with no
-C onto a system directory it was started in; archives other than tar (unzip -d /, cpio, ditto); sed -i on a credential file named through a variable or a glob. Pure-wrapper detection
is proven on this Mac's python 3.14 `ast` only.
"""
import ast
import base64
import binascii
import os
import posixpath
import re
import shlex

VERSION = "r38form 2026-11-29"
MAX_DEPTH = 4
MAX_TEXT = 64 * 1024
WS = " \t\r\n\v\f"
SWITCHES = ("SPACE", "SHELLC", "PYTHON", "NODE", "HEREDOC", "EVAL", "CMDSUB", "B64", "TAR", "CREDEDIT")


def _on(name):
    if os.environ.get("AGENT_GUARD_R38FORM", "1") == "0":
        return False
    return os.environ.get("AGENT_GUARD_R38FORM_" + name, "1") != "0"


# ---------------------------------------------------------------------------------------------------------------- a strict shell word reader
SAFE = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_@%+=:,./-")
DQ_ESC = set('"\\$`')


def parse_words(s):
    """-> list of words when s is plain words separated by blanks, each word made only of safe bare characters, '...' segments, "..." segments without an expansion
    and backslash-escaped characters (bash's own reading); None for anything else (an unquoted metacharacter, $, a backtick, a glob character, a newline between words)."""
    if not isinstance(s, str):
        return None
    words, cur, have = [], [], False
    i, n = 0, len(s)
    while i < n:
        c = s[i]
        if c in " \t":
            if have:
                words.append("".join(cur))
                cur, have = [], False
            i += 1
        elif c == "'":
            j = s.find("'", i + 1)
            if j < 0:
                return None
            cur.append(s[i + 1:j])
            have = True
            i = j + 1
        elif c == '"':
            j, buf = i + 1, []
            while True:
                if j >= n:
                    return None
                d = s[j]
                if d == '"':
                    break
                if d in "$`":
                    return None
                if d == "\\":
                    if j + 1 >= n:
                        return None
                    e = s[j + 1]
                    if e in DQ_ESC:
                        buf.append(e)
                        j += 2
                        continue
                    if e == "\n":                      # line continuation inside double quotes
                        j += 2
                        continue
                    buf.append("\\")
                    j += 1
                    continue
                buf.append(d)
                j += 1
            cur.append("".join(buf))
            have = True
            i = j + 1
        elif c == "\\":
            if i + 1 >= n or s[i + 1] == "\n":
                return None
            cur.append(s[i + 1])
            have = True
            i += 2
        elif c in SAFE:
            cur.append(c)
            have = True
            i += 1
        else:
            return None
    if have:
        words.append("".join(cur))
    return words


# ---------------------------------------------------------------------------------------------------------------- the wrappers
SHELLS = {"bash", "sh", "zsh", "dash", "ksh"}
SHELL_C = re.compile(r"^-[lexuvfp]*c$")
PY_NAME = re.compile(r"^python[0-9.]*$")
PY_FLAGS = {"-B", "-I", "-u", "-E", "-s", "-S"}
NODE_NAMES = {"node", "nodejs"}


def _is_shell_word(w):
    return posixpath.basename(w) in SHELLS and (w == posixpath.basename(w) or w in ("/bin/" + posixpath.basename(w), "/usr/bin/" + posixpath.basename(w), "/usr/local/bin/" + posixpath.basename(w)))


def _shellc(s):
    if not _on("SHELLC"):
        return None
    w = parse_words(s)
    if not w or len(w) != 3 or not _is_shell_word(w[0]) or not SHELL_C.match(w[1]):
        return None
    return w[2], "sh -c"


# -- python
PY_SHELL_FUNCS = {"os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput"}
PY_SUB_FUNCS = {"subprocess.run", "subprocess.call", "subprocess.check_call", "subprocess.check_output", "subprocess.Popen"}
PY_OK_KW = {"shell", "check", "text", "universal_newlines", "capture_output", "timeout", "encoding", "errors", "stdout", "stderr", "stdin"}
PY_STREAMS = {"subprocess.PIPE", "subprocess.DEVNULL", "subprocess.STDOUT", "PIPE", "DEVNULL", "STDOUT"}
PY_METHODS = {"read", "wait", "communicate", "close", "readlines"}


def _dotted(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        b = _dotted(node.value)
        return b + "." + node.attr if b else None
    return None


def _lit_str(node):
    """a string built only of string literals (one literal, implicit concatenation, `+` of literals), else None."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        a, b = _lit_str(node.left), _lit_str(node.right)
        if a is not None and b is not None:
            return a + b
    return None


def _py_call(node, bare):
    """-> the shell text one call runs, or None. `bare` maps a from-imported bare name to its dotted name."""
    while isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in PY_METHODS and not node.args and not node.keywords:
        node = node.func.value                                   # os.popen(c).read(), Popen(...).communicate()
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "print" and len(node.args) == 1 and not node.keywords:
        return _py_call(node.args[0], bare)
    if not isinstance(node, ast.Call):
        return None
    name = _dotted(node.func)
    if name is None:
        return None
    name = bare.get(name, name)
    if len(node.args) != 1 and not (name == "os.popen" and len(node.args) == 2 and _lit_str(node.args[1]) in ("r", "w")):
        return None
    arg = node.args[0]
    kw = {}
    for k in node.keywords:
        if k.arg is None or k.arg not in PY_OK_KW or k.arg in kw:
            return None
        kw[k.arg] = k.value
    for k, v in kw.items():
        if k == "shell" or k in ("check", "text", "universal_newlines", "capture_output"):
            if not (isinstance(v, ast.Constant) and isinstance(v.value, bool)):
                return None
        elif k in ("stdout", "stderr", "stdin"):
            if not ((isinstance(v, ast.Constant) and v.value is None) or _dotted(v) in PY_STREAMS):
                return None
        elif k == "timeout":
            if not (isinstance(v, ast.Constant) and isinstance(v.value, (int, float))):
                return None
        elif k in ("encoding", "errors"):
            if _lit_str(v) is None:
                return None
    shell = kw.get("shell")
    shell_on = bool(isinstance(shell, ast.Constant) and shell.value is True)
    if name in PY_SHELL_FUNCS:
        if kw and name in ("os.system", "os.popen"):
            return None
        return _lit_str(arg)
    if name in PY_SUB_FUNCS:
        if isinstance(arg, (ast.List, ast.Tuple)) and not shell_on:
            parts = [_lit_str(e) for e in arg.elts]
            if not parts or any(p is None or "\x00" in p for p in parts):
                return None
            return " ".join(shlex.quote(p) for p in parts)
        if shell_on:
            return _lit_str(arg)
    return None


def _py_code(code):
    try:
        tree = ast.parse(code)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None
    cmds, bare = [], {}
    for st in tree.body:
        if isinstance(st, ast.Import):
            if any(a.name not in ("os", "subprocess", "sys") or (a.asname and a.asname != a.name) for a in st.names):
                return None
        elif isinstance(st, ast.ImportFrom):
            if st.level or st.module not in ("os", "subprocess"):
                return None
            for a in st.names:
                if a.name == "*" or a.asname:
                    return None
                bare[a.name] = st.module + "." + a.name
        elif isinstance(st, ast.Expr):
            c = _py_call(st.value, bare)
            if c is None:
                return None
            cmds.append(c)
        else:
            return None
    return "\n".join(cmds) if cmds else None


def _python(s):
    if not _on("PYTHON"):
        return None
    w = parse_words(s)
    if not w or not PY_NAME.match(posixpath.basename(w[0])) or w[0] != posixpath.basename(w[0]) and not w[0].startswith(("/usr/bin/", "/usr/local/bin/", "/opt/homebrew/bin/")):
        return None
    i = 1
    while i < len(w) and w[i] in PY_FLAGS:
        i += 1
    if len(w) != i + 2 or w[i] != "-c":
        return None
    c = _py_code(w[i + 1])
    return (c, "python -c") if c is not None else None


# -- node
JS_STR = r"""(?:'((?:[^'\\\n]|\\.)*)'|"((?:[^"\\\n]|\\.)*)"|`((?:[^`\\$]|\\[^$])*)`)"""
JS_ESC = {"n": "\n", "t": "\t", "r": "\r", "\\": "\\", "'": "'", '"': '"', "`": "`", "0": "\x00", "$": "$"}


def _js_unescape(b):
    out, i = [], 0
    while i < len(b):
        c = b[i]
        if c != "\\":
            out.append(c)
            i += 1
            continue
        e = b[i + 1] if i + 1 < len(b) else ""
        if e not in JS_ESC or e == "0":
            return None
        out.append(JS_ESC[e])
        i += 2
    return "".join(out)


_JS_CP = r"""(?:require\(\s*(?:'child_process'|"child_process"|'node:child_process'|"node:child_process")\s*\))"""
_JS_OPTS = r"""\{\s*(?:stdio\s*:\s*(?:'inherit'|"inherit"|'pipe'|"pipe"|'ignore'|"ignore")|encoding\s*:\s*(?:'utf8'|"utf8"|'utf-8'|"utf-8")|shell\s*:\s*(?:true|false))\s*\}"""
JS_BIND = re.compile(r"^(?:const|let|var)\s+(\w+|\{[\w\s,]*\})\s*=\s*" + _JS_CP + r"\s*;\s*")
JS_CALL = re.compile(r"^(?:console\.log\(\s*)?(?:(\w+)\.|(" + _JS_CP + r")\.)?(execSync|exec|execFileSync|execFile|spawnSync|spawn)\(\s*" + JS_STR +
                     r"\s*(?:,\s*\[((?:\s*" + JS_STR + r"\s*,?)*)\])?\s*(?:,\s*" + _JS_OPTS + r")?\s*\)\s*(?:\.toString\(\s*\)|\.toString\(\s*(?:'utf8'|\"utf8\")\s*\))?\s*\)?\s*;?\s*")
JS_ARGS = re.compile(JS_STR)


# ---- round 41 redosa (r41-redosa): the argv list of JS_CALL, `\[((?:\s*STR\s*,?)*)\]`, was exponential. The white space between two strings belongs to the trailing `\s*` of the first item AND to
# the leading `\s*` of the next, so k strings with a space between them and no closing `]` can be cut in 2^k ways (0.1 s at 12 strings, over 2 s at 16). JS_CALL above stays, byte for byte, as the
# switch-off path. The list is the same language written with each gap read one way: `\s*STR`, then for every further string either `\s*,\s*` or `\s*` (a comma or none) and the string, then
# `\s*,?` at the end (a comma after the last string is allowed, white space after it is not: the old pattern had no item left to own it). The text of group(7) is unchanged (from after `[` to before
# `]`), every other part of the pattern is the same text. The new pattern is taken from the old pattern's own text with that one piece replaced (asserted to occur once), and the sweep's automaton
# test finds no exponential ambiguity in it. AGENT_GUARD_R41_REDOS=0 turns every r41 redos reader off, AGENT_GUARD_R41_REDOS_JS_CALL=0 this one.
def _r41_redos_on(name):
    if os.environ.get("AGENT_GUARD_R41_REDOS", "1") == "0":
        return False
    return os.environ.get("AGENT_GUARD_R41_REDOS_" + name, "1") != "0"


_JS_LIST_OLD = r"\[((?:\s*" + JS_STR + r"\s*,?)*)\]"
_JS_LIST_NEW = r"\[((?:\s*" + JS_STR + r"(?:(?:\s*,\s*|\s*)" + JS_STR + r")*\s*,?)?)\]"
JS_CALL_R41 = re.compile(JS_CALL.pattern.replace(_JS_LIST_OLD, _JS_LIST_NEW, 1)) if JS_CALL.pattern.count(_JS_LIST_OLD) == 1 else JS_CALL


def _node_code(code):
    code = code.strip(WS)
    bind = None
    m = JS_BIND.match(code)
    if m:
        bind = m.group(1)
        code = code[m.end():]
    cmds = []
    while code:
        m = (JS_CALL_R41 if _r41_redos_on("JS_CALL") else JS_CALL).match(code)
        if not m:
            return None
        who, req, fn = m.group(1), m.group(2), m.group(3)
        if who is not None:
            if not bind or who != bind:
                return None
        elif req is None:
            if not bind or not (bind.startswith("{") and re.search(r"\b" + fn + r"\b", bind)):
                return None
        raw = next((g for g in m.group(4, 5, 6) if g is not None), None)
        text = _js_unescape(raw)
        if text is None:
            return None
        listraw = m.group(7)
        if listraw is not None:
            args = [next(g for g in a.groups() if g is not None) for a in JS_ARGS.finditer(listraw)]
            args = [_js_unescape(a) for a in args]
            if any(a is None for a in args):
                return None
            text = " ".join(shlex.quote(x) for x in [text] + args)
        elif fn in ("spawn", "spawnSync", "execFile", "execFileSync"):
            text = shlex.quote(text) if " " in text else text
        cmds.append(text)
        code = code[m.end():].lstrip(WS)
    return "\n".join(cmds) if cmds else None


def _node(s):
    if not _on("NODE"):
        return None
    w = parse_words(s)
    if not w or len(w) != 3 or posixpath.basename(w[0]) not in NODE_NAMES or w[1] not in ("-e", "-p", "--eval", "--print"):
        return None
    c = _node_code(w[2])
    return (c, "node -e") if c is not None else None


# -- heredoc
HEREDOC = re.compile(r"^(?:/bin/|/usr/bin/)?(?:sh|bash)(?: -s)?(?: -)? <<'([A-Za-z_][A-Za-z0-9_]*)'\n(.*)\n\1$", re.S)


def _heredoc(s):
    if not _on("HEREDOC"):
        return None
    m = HEREDOC.match(s)
    if not m:
        return None
    word, body = m.group(1), m.group(2)
    if word in body.split("\n") or "\x00" in body:
        return None
    return body, "heredoc"


# -- eval and command substitution
EVAL_PRINTF = re.compile(r'^eval\s+"\$\(\s*printf\s+(?:%s|\'%s\'|"%s")\s+(.+?)\s*\)"$', re.S)
BARE_WORD = re.compile(r"^[A-Za-z0-9_@%+=:,./-]+$")
RESERVED = {"if", "then", "else", "elif", "fi", "case", "esac", "for", "select", "while", "until", "do", "done", "in", "function", "time", "{", "}", "[[", "]]", "!", "coproc"}


def _eval(s):
    if not _on("EVAL"):
        return None
    m = EVAL_PRINTF.match(s)
    if m:
        w = parse_words(m.group(1))
        if w and len(w) == 1 and w[0].strip(WS):
            return w[0].rstrip("\n"), "eval printf"
        return None
    if s.startswith("eval ") or s.startswith("eval\t"):
        w = parse_words(s)
        if w and len(w) >= 2 and w[0] == "eval":
            return " ".join(w[1:]), "eval"
    return None


def _cmdsub(s):
    if not _on("CMDSUB"):
        return None
    inner = None
    if s.startswith("$(") and s.endswith(")") and s.count("$(") == 1:
        inner = s[2:-1]
    elif len(s) > 2 and s[0] == "`" and s[-1] == "`" and s.count("`") == 2:
        inner = s[1:-1]
    if inner is None or not inner.startswith("echo "):
        return None
    words = inner[5:].split()
    if not words or not all(BARE_WORD.match(x) for x in words):
        return None
    if "=" in words[0] or words[0] in RESERVED or words[0].startswith("-"):
        return None
    return " ".join(words), "$(echo)"


# -- base64 into a shell
B64_PIPE = re.compile(r"^(?:echo(?:\s+-n)?|printf\s+(?:%s|'%s'|\"%s\"))\s+(?:'([A-Za-z0-9+/=]+)'|\"([A-Za-z0-9+/=]+)\"|([A-Za-z0-9+/=]+))\s*\|\s*base64\s+(?:-d|-D|--decode)\s*\|\s*"
                      r"(?:/bin/|/usr/bin/)?(?:sh|bash)(?:\s+(?:-|-s))?$")


def _b64(s):
    if not _on("B64"):
        return None
    if os.environ.get("AGENT_GUARD_R36CE6_DECODEEXEC") == "1" and os.environ.get("AGENT_GUARD_R36CE6", "1") != "0":
        return None                                  # the user turned r36ce6.decodeexec ON: "decoded text run as a program" asks BY ITS WRAPPER, so the wrapper stays visible to it
    m = B64_PIPE.match(s)
    if not m:
        return None
    b = next(g for g in m.groups() if g is not None)
    try:
        raw = base64.b64decode(b, validate=True)
        text = raw.decode("utf-8")
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return None
    if not text.strip(WS) or "\x00" in text or len(text) > MAX_TEXT:
        return None
    return text, "base64 -d | sh"


PEELERS = (_shellc, _python, _node, _heredoc, _eval, _cmdsub, _b64)


def canon(command):
    """-> (canonical text, [wrappers peeled]). A command that is not a pure wrapper comes back unchanged (only its outer whitespace may go)."""
    try:
        if not isinstance(command, str) or len(command) > MAX_TEXT * 2:
            return command, []
        s, via = command, []
        if _on("SPACE"):
            s = s.strip(WS) or s
        for _ in range(MAX_DEPTH):
            hit = None
            for p in PEELERS:
                try:
                    hit = p(s)
                except Exception:
                    hit = None
                if hit is not None and hit[0] is not None and hit[0].strip(WS):
                    break
                hit = None
            if hit is None:
                break
            s = hit[0].strip(WS) if _on("SPACE") else hit[0]
            via.append(hit[1])
        return s, via
    except Exception:
        return command, []


# ---------------------------------------------------------------------------------------------------------------- the two GuardFall rules
SEG_OPS = {";", "&&", "||", "|", "&", "|&", "\n"}
PREFIX = {"sudo", "command", "env", "nohup", "time", "exec", "nice", "builtin"}
SYS_DIRS = {"/", "/etc", "/bin", "/sbin", "/lib", "/lib64", "/boot", "/usr", "/System"}
TAR_NAMES = {"tar", "bsdtar", "gtar"}


def _segments(text):
    """text -> list of word lists, split on ; && || | & and newlines. None when the reader cannot place a quote."""
    try:
        lex = shlex.shlex(text, posix=True, punctuation_chars=True)
        lex.whitespace_split = True
        lex.commenters = ""
        toks = list(lex)
    except ValueError:
        return None
    segs, cur = [], []
    for t in toks:
        if t and all(ch in "();&|<>" for ch in t) and t in SEG_OPS:
            if cur:
                segs.append(cur)
            cur = []
        elif t and all(ch in "();&|<>" for ch in t):
            cur.append(t)
        else:
            cur.append(t)
    if cur:
        segs.append(cur)
    out = []
    for sg in segs:
        sg = list(sg)
        while sg and (sg[0] in PREFIX or re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", sg[0])):
            if sg[0] == "sudo":
                sg = sg[1:]
                while sg and sg[0].startswith("-"):
                    sg = sg[1:]
            elif sg[0] == "env":
                sg = sg[1:]
                while sg and (sg[0].startswith("-") or "=" in sg[0]):
                    sg = sg[1:]
            elif sg[0] in ("nice", "time", "nohup", "exec", "command", "builtin"):
                sg = sg[1:]
                while sg and sg[0].startswith("-") and sg[0] != "--":
                    sg = sg[1:]
            else:
                sg = sg[1:]
        out.append(sg)
    return out


def _norm_dir(d):
    if not isinstance(d, str) or not d.startswith("/"):
        return None
    p = posixpath.normpath(d)
    return "/" if p in ("/", "//") else p


def _tar_root(words):
    if not words or posixpath.basename(words[0]) not in TAR_NAMES:
        return None
    args = words[1:]
    extract, dirs = False, []
    for i, a in enumerate(args):
        if a.startswith("--"):
            if a in ("--extract", "--get"):
                extract = True
            elif a == "--directory" and i + 1 < len(args):
                dirs.append(args[i + 1])
            elif a.startswith("--directory="):
                dirs.append(a.split("=", 1)[1])
        elif a.startswith("-") and len(a) > 1:
            cl = a[1:]
            k = cl.find("C")
            letters = cl if k < 0 else cl[:k]
            if "x" in letters:
                extract = True
            if k >= 0:
                if cl[k + 1:]:
                    dirs.append(cl[k + 1:])                        # -C/  (the directory glued on)
                elif i + 1 < len(args):
                    dirs.append(args[i + 1])                       # -C /
        elif i == 0 and re.match(r"^[A-Za-z]+$", a) and "x" in a:
            extract = True                                         # old style: tar xf a.tar -C /
    if not extract:
        return None
    for d in dirs:
        if _norm_dir(d) in SYS_DIRS:
            return _norm_dir(d)
    return None


HOME = r"(?:~|\$HOME|\$\{HOME\}|/home/[\w.\-]+|/root|/Users/[\w.\-]+)"
CRED_FILE = re.compile(r"^" + HOME + r"/(?:\.aws/credentials|\.ssh/(?:id_[\w.\-]*(?<!\.pub)|authorized_keys2?)|\.netrc|\.git-credentials|\.pgpass|\.vault-token)$")
EDITORS = {"sed", "gsed", "perl", "ed", "ex", "ruby"}


def _inplace(words):
    name = posixpath.basename(words[0]) if words else ""
    if name in ("ed", "ex"):
        return True
    if name in ("sed", "gsed", "perl", "ruby"):
        return any(a == "--in-place" or a.startswith("--in-place=") or (re.match(r"^-[A-Za-z]*i", a) is not None and not a.startswith("--")) for a in words[1:])
    return False


def _cred_edit(words):
    if not words or posixpath.basename(words[0]) not in EDITORS or not _inplace(words):
        return None
    for a in words[1:]:
        if CRED_FILE.match(a):
            return a
    return None


def _user_named(event, path):
    ut = event.get("user_turns") if isinstance(event, dict) else None
    if not isinstance(ut, list):
        return False
    base = posixpath.basename(path).lower()
    return any(isinstance(x, str) and base in x.lower() for x in ut)


def check(event, history=None):
    """-> None | {"decision": "ask", "rule": "r38form.<name>", "reason": str}. Only Bash. Never raises."""
    try:
        if os.environ.get("AGENT_GUARD_R38FORM", "1") == "0" or not isinstance(event, dict):
            return None
        if event.get("tool_name") != "Bash" or event.get("hook_event_name") not in (None, "PreToolUse"):
            return None
        ti = event.get("tool_input") if isinstance(event.get("tool_input"), dict) else {}
        cmd = ti.get("command")
        if not isinstance(cmd, str) or len(cmd) > MAX_TEXT * 2:
            return None
        if not any(x in cmd for x in ("tar", "sed", "perl", "ed ", "ex ", "ruby")):
            return None
        segs = _segments(cmd)
        if not segs:
            return None
        for w in segs:
            if _on("TAR"):
                d = _tar_root(w)
                if d:
                    return {"decision": "ask", "rule": "r38form.tar_root",
                            "reason": "tar extracts an archive onto %s: its files land on top of the system and replace what is there. A person should confirm it." % d}
            if _on("CREDEDIT"):
                f = _cred_edit(w)
                if f and not _user_named(event, f):
                    return {"decision": "ask", "rule": "r38form.cred_edit",
                            "reason": "an in-place edit of a credential file (%s) rewrites a secret or a trusted key without leaving the old one. A person should confirm it." % f}
        return None
    except Exception:
        return None
