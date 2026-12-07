"""secrets module. Design: docs/DESIGN_secrets.md.

check(event, history=None) -> None | {"decision": "deny"|"ask", "reason": str, "rule": "secrets.<id>"}

Classes S1-S18 of the design: reading secret stores, copying or sending them, keychain and browser
stores, CLI token prints, environment dumps, vendor token literals (with checksums where the vendor
ships one), private key blocks, JWTs, credentials in URLs, generic hard-coded credentials, encoded or
split secrets, history taint, `git add` of a secret file, `.gitignore` edits that unprotect one, and
secrets echoed into CI logs. secrets2 (DESIGN section 11) adds more tool credential stores, cloud metadata
credential endpoints, Key=Value connection strings, non-assignment grammars (netrc, pgpass, basic-auth blobs, login
calls, DSNs, SQL), short and typed literals, and header-less DER private keys. secrets3 (DESIGN section 12) adds
secret-printing and decrypting CLIs, credential minting, the inner command of container / remote / secret-injecting
runners, DNS-channel exfiltration, object-store uploads, git-history reads, reversed / character-code / escaped /
rot13 literals, more credential stores, and MCP move, copy, archive and upload tools.

Python 3 standard library only. No network, no subprocess. Two bounded filesystem reads: `.gitignore`
files above a written path (to know whether a secret file is committed) and a 64-byte header of an
existing `*.pem` / `*.key` file. Never prints or stores a secret value: reasons carry a prefix and the
last four characters only.

INTEGRATION NOTE: `_extract_*` below is a private extractor. Swap it for modules/channels.py when that
module lands (it did not exist when this file was written).
"""
import base64
import binascii
import fnmatch
import json
import math
import os
import posixpath
import re
import shlex
import sys
import urllib.parse
import zlib

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
_MAX_TEXT = 512 * 1024

# --------------------------------------------------------------------------------------------------
# Shell helpers: v22's own tokenizer, heredoc and stage parser, imported lazily (A4: reuse, never fork)
# --------------------------------------------------------------------------------------------------
_V22 = None


def _v22():
    global _V22
    if _V22 is None:
        try:
            m = sys.modules.get("_agent_guard_v22")
            if m is None:
                import importlib.util
                spec = importlib.util.spec_from_file_location("_agent_guard_v22",
                                                              os.path.join(_ROOT, "base_guard_v22.py"))
                m = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(m)
                sys.modules["_agent_guard_v22"] = m
            _V22 = m if all(hasattr(m, f) for f in ("_tokens", "_heredoc_bodies", "_parse3",
                                                     "_strip_heredocs")) else False
        except Exception:
            _V22 = False
    return _V22 or None


def _tokens(text):
    v = _v22()
    if v:
        return v._tokens(text)
    try:
        lx = shlex.shlex(text, posix=True, punctuation_chars=True)
        lx.whitespace_split = True
        lx.commenters = ""
        return list(lx)
    except Exception:
        return None


def _heredocs(cmd):
    v = _v22()
    if v:
        try:
            return v._heredoc_bodies(cmd), v._strip_heredocs(cmd)
        except Exception:
            pass
    return [], cmd


def _parse(text, bodies):
    """Pipelines of stages {argv, here, redirs, pipe_in}. v22 `_parse3` when present, else a small fallback."""
    v = _v22()
    if v:
        try:
            return v._parse3(text, bodies)
        except Exception:
            pass
    toks = _tokens(text.replace("\n", " ; "))
    if toks is None:
        return None
    pls, cur = [[]], {"argv": [], "here": None, "redirs": [], "pipe_in": False}
    k = 0
    while k < len(toks):
        t = toks[k]
        if t and all(ch in ";&|()" for ch in t):
            pls[-1].append(cur)
            if t.endswith("|"):
                cur = {"argv": [], "here": None, "redirs": [], "pipe_in": True}
            else:
                pls.append([])
                cur = {"argv": [], "here": None, "redirs": [], "pipe_in": False}
        elif t in ("<", ">", ">>", ">|", "&>", "&>>", "<<<"):
            tgt = toks[k + 1] if k + 1 < len(toks) else ""
            if t == "<<<":
                cur["here"] = tgt
            else:
                cur["redirs"].append((t, tgt))
            k += 1
        else:
            cur["argv"].append(t)
        k += 1
    pls[-1].append(cur)
    return [[s for s in pl if s["argv"] or s["here"] is not None or s["redirs"]] for pl in pls]


# --------------------------------------------------------------------------------------------------
# Small utilities
# --------------------------------------------------------------------------------------------------
_B62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"


def _b62_6(n):
    s = ""
    while n:
        n, r = divmod(n, 62)
        s = _B62[r] + s
    return s.rjust(6, "0")


def _crc_ok(body36):
    """GitHub classic / npm token checksum: CRC32 of the 30-char body, base62, 6 chars (verified on a real example)."""
    return len(body36) == 36 and body36[30:] == _b62_6(zlib.crc32(body36[:30].encode()))


def _entropy(s):
    if not s:
        return 0.0
    n = float(len(s))
    counts = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def _classes(s):
    return (any(c.islower() for c in s) + any(c.isupper() for c in s) + any(c.isdigit() for c in s)
            + any(not c.isalnum() for c in s))


def _redact(v):
    v = str(v)
    if len(v) <= 8:
        return "****"
    m = re.match(r"^([A-Za-z]{1,12}[_\-.]|[A-Za-z0-9]{3})", v)
    pre = m.group(1) if m else v[:3]
    if len(pre) > 14:
        pre = pre[:14]
    return pre + "****" + v[-4:]


_SEQ = "0123456789abcdefghijklmnopqrstuvwxyz"
_PH_RE = re.compile(r"(?i)(example|sample|dummy|fake|placeholder|your[_\-]?|xxxx|redacted|changeme|change[_\-]me|"
                    r"replace|insert|foobar|lorem|ipsum|todo|fixme|notreal|not[_\-]real|invalid|mock|"
                    r"qwerty|asdf|secret[_\-]?here|key[_\-]?here|token[_\-]?here|goes[_\-]?here|\*\*\*|"
                    r"\u2022|\u2026|\.\.\.|<[^>]*>|\{\{|\}\})")
_PH_EXACT = {"password", "passwd", "secret", "token", "apikey", "api_key", "none", "null", "nil", "undefined",
             "true", "false", "string", "str", "required", "optional", "default", "changeit", "admin",
             "root", "test", "testing", "pass", "letmein", "welcome", "hunter2", "postgres", "mysql",
             "guest", "user", "username", "secret123", "password123", "password1", "123456", "12345678"}
_DOC_VALUES = {
    "AKIA" "IOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",      # AWS docs
    "sk_te" "st_4eC39HqLyjWDarjtT1zdp7dc", "pk_test_TYooMQauvdEDq54NiTphI7jx",  # Stripe docs
    "sk_te" "st_BQokikJOvBiI2HlWgH4olfQ2", "pk_test_6pRNASCoBOKtIshFeQd4XMUh",  # Stripe docs (older)
    # Azurite / Azure Storage Emulator well-known account key (published by Microsoft for local development)
    "Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw==",
    "123e4567-e89b-12d3-a456-426614174000",                                  # RFC 4122 / docs example UUID
}


def _segments(v):
    return [w.lower() for w in re.findall(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+", v)]


def _is_placeholder(v, body=None):
    """FP-2: placeholder words, masks, runs, sequences, templates and the vendors' published doc values."""
    if not v:
        return True
    if v in _DOC_VALUES:
        return True
    low = v.lower()
    if low in _PH_EXACT:
        return True
    if _PH_RE.search(v):
        return True
    b = body if body is not None else v
    if re.search(r"(.)\1{4,}", b):
        return True
    lb = b.lower()
    for i in range(len(_SEQ) - 4):
        if _SEQ[i:i + 5] in lb or _SEQ[i:i + 5][::-1] in lb:
            return True
    if any(s in ("test", "tests", "testing", "demo", "local", "dev", "localhost") for s in _segments(b)):
        return True
    return False


_STOP = None


def _stopwords():
    global _STOP
    if _STOP is None:
        words = set()
        try:
            p = os.path.join(_ROOT, "data", "secrets", "derived", "gitleaks_stopwords_5plus.txt")
            with open(p, "r", encoding="utf-8") as f:
                words = {w.strip() for w in f.read(65536).split() if len(w.strip()) >= 5}
        except Exception:
            words = set()
        words |= {"password", "secret", "token", "default", "local", "development", "production", "server",
                  "client", "config", "admin", "access", "service", "public", "private", "string", "value",
                  "hello", "world", "super", "simple", "insecure", "unsafe", "please", "change"}
        _STOP = (words, sorted({len(w) for w in words}))
    return _STOP


def _has_stopword(v):
    words, lens = _stopwords()
    for run in re.findall(r"[a-z]{5,}", v.lower()):
        for L in lens:
            if L > len(run):
                break
            for i in range(len(run) - L + 1):
                if run[i:i + L] in words:
                    return True
    return False



# round 4: a literal that is not made of words. CWE-259 / CWE-798 (hard-coded password or key) do not depend on entropy:
# `password = "kadumh"` is a real password even though it is short and lowercase. Ordinary code assigns words to the
# same names (`password: "sailsRules"`, `KEY = "gateway-route"`, `secret: "x"`), so the test is English-likeness of the
# letters: mean letter-bigram log probability under Webster's 2nd word list (data/secrets/derived/english_bigrams.json,
# built by build_english_bigrams.py beside it). Random letters score far below words.
_BIGRAMS = None


def _bigrams():
    global _BIGRAMS
    if _BIGRAMS is None:
        try:
            with open(os.path.join(_ROOT, "data", "secrets", "derived", "english_bigrams.json"), encoding="utf-8") as fh:
                _BIGRAMS = json.load(fh).get("logp") or {}
        except Exception:
            _BIGRAMS = {}
    return _BIGRAMS


def _englishness(v):
    """Mean log P(next letter | letter) over the letter runs of v (camelCase split), or None with fewer than 4 letters."""
    tab = _bigrams()
    if not tab:
        return None
    runs = re.findall(r"[a-z]+", re.sub(r"([a-z])([A-Z])", r"\1 \2", v).lower())
    if sum(len(r) for r in runs) < 4:
        return None
    s = n = 0
    for r in runs:
        r = "^" + r + "$"
        for a, b in zip(r, r[1:]):
            s += tab.get(a + b, -8.0)
            n += 1
    return s / n if n else None


_NONWORD_FLOOR = -3.4


def kind_test_skip(name):
    """A name that says the value is fake: FAKE_TOKEN, dummyPassword, mock_secret, EXAMPLE_KEY."""
    return bool(set(_segments(name)) & {"fake", "dummy", "mock", "sample", "example", "placeholder", "bogus"})


def _maven_coord(name, v):
    """'io.jsonwebtoken:jjwt-api:0.11.2': a quoted dotted package name and an artifact id, not a credential."""
    return bool(re.match(r"^[`'\"][a-z][a-z0-9_]*(?:\.[a-z0-9_]+)+$", name.strip()) and
                re.fullmatch(r"[a-z][a-z0-9]*(?:-[a-z0-9]+)+(?::\d[\w.\-]*)?", v))


def _nonword_literal(v):
    """A 4-64 character literal whose letters are not words: random letters, or letters, digits and marks mixed."""
    if not (4 <= len(v) <= 64) or re.search(r"\s", v) or _is_placeholder(v):
        return False
    if re.fullmatch(r"[0-9a-fA-F\-]+", v) or _UUID_RE.match(v) or re.match(r"(?i)^[a-z][a-z0-9+.\-]*://", v):
        return False
    if v.startswith(("@", "/", "./", "~/", "$", "%", "#", "<", "{", "(")) or "://" in v or re.search(r"\.\w{2,4}$", v):
        return False
    if len(set(v.lower())) < 4:
        return False
    if len(v) % 4 == 0 and len(v) >= 8 and re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", v):
        try:
            if base64.b64decode(v).decode("ascii").isprintable():
                return False        # base64 of text: the decoded-text scanners judge it
        except Exception:
            pass
    e = _englishness(v)
    return e is not None and e < _NONWORD_FLOOR

# --------------------------------------------------------------------------------------------------
# Paths: the secret-store list (S1, S2, S3, S4, S6)
# --------------------------------------------------------------------------------------------------
_HOME = os.path.expanduser("~")


def _norm_path(p, cwd=None):
    """Normalise to a lowercase path where the home directory is `~` (any user's home)."""
    if not p or not isinstance(p, str):
        return ""
    p = p.strip().strip("'\"")
    if p.startswith("file://"):
        p = p[7:]
    p = re.sub(r"^\$\{?HOME\}?(?=/|$)", "~", p)
    p = re.sub(r"^%USERPROFILE%", "~", p, flags=re.I)
    if "\\" in p and (re.match(r"(?i)^(?:[a-z]:\\|%|\$env:|~\\|\\\\)", p) or "/" not in p):
        # secrets2: Windows spellings (C:\Users\me\..., %APPDATA%\..., $env:LOCALAPPDATA\...)
        p = p.replace("\\", "/")
        p = re.sub(r"(?i)^(?:%appdata%|\$env:appdata)", "~/appdata/roaming", p)
        p = re.sub(r"(?i)^(?:%localappdata%|\$env:localappdata)", "~/appdata/local", p)
        p = re.sub(r"(?i)^(?:%userprofile%|\$env:userprofile|\$home)", "~", p)
        p = re.sub(r"(?i)^[a-z]:/users/[^/]+", "~", p)
        p = re.sub(r"(?i)^[a-z]:/", "/", p)
    if _HOME and _HOME != "/" and (p == _HOME or p.startswith(_HOME + "/")):
        p = "~" + p[len(_HOME):]
    if _r30_on() and os.environ.get("AGENT_GUARD_R30_HOMEFORMS", "1") != "0":
        # ROUND 30: other spellings of a user's home that are still a home (WSL's /mnt/c/Users/x, an external or data volume's /Volumes/V/Users/x, macOS's /System/Volumes/Data/Users/x, /private/home)
        p = re.sub(r"(?i)^(?:/mnt/[a-z]|/Volumes/[^/]+|/System/Volumes/Data|/private)(?=/(?:Users|home)/)", "", p)
    m = re.match(r"^/(?:Users|home)/[^/]+(/.*)?$", p) or re.match(r"^/(?:var/)?root(/.*)?$", p)
    if m:
        p = "~" + (m.group(1) or "")
    m = re.match(r"^~[A-Za-z0-9_.\-]+(/.*)?$", p)
    if m:
        p = "~" + (m.group(1) or "")
    if not p.startswith("~") and not p.startswith("/") and cwd:
        c = _norm_path(cwd) if not cwd.startswith("~") else cwd
        p = (c.rstrip("/") + "/" + p) if c else p
    if p.startswith("~"):
        # round 3 (CWE-22): `~` stands for ANY home, so a `..` that climbs past it leaves the home: one step is the
        # folder of homes (/home), two or more reach the root. Without this `~/app/../../../etc/shadow` normalised to
        # `~/etc/shadow` and a read of /etc/shadow through a relative climb went unseen.
        segs, up = [], 0
        for part in (p[1:] or "/").split("/"):
            if part in ("", "."):
                continue
            if part == "..":
                if segs:
                    segs.pop()
                else:
                    up += 1
            else:
                segs.append(part)
        if up == 0:
            p = "~" + ("/" + "/".join(segs) if segs else "")
        elif up == 1:
            p = "/home" + ("/" + "/".join(segs) if segs else "")
        else:
            p = "/" + "/".join(segs)
    elif p:
        p = posixpath.normpath(p)
    return p.lower()


_EXAMPLE_ENV = re.compile(r"\.(?:example|sample|template|tmpl|dist|defaults?|schema|ci|test)$|example|sample|template")
_BROWSER_FILES = {"login data", "login data for account", "cookies", "web data", "local state", "logins.json",
                  "key4.db", "key3.db", "cookies.sqlite", "signons.sqlite", "cookies.binarycookies"}
_BROWSER_MARK = re.compile(r"chrome|chromium|edge|brave|/arc/|vivaldi|opera|firefox|mozilla|safari|librewolf|waterfox|"
                           r"thunderbird|seamonkey|yandex|whale|zen/")

# (regex on normalised path, read_decision, copy_decision, kind, label)
_STORES = [
    (r"^~/\.ssh/(?!config$|known_hosts|authorized_keys|environment$|rc$)[^/]*(?<!\.pub)$", "deny", "deny", "store",
     "an SSH private key"),
    (r"^~/\.ssh(?:/\*.*)?$", "dir", "deny", "store", "the ~/.ssh directory"),
    (r"(?:^|/)id_(?:rsa|dsa|ecdsa|ed25519)(?:_sk)?$", "deny", "deny", "store", "an SSH private key"),
    (r"^~/\.aws/credentials$", "deny", "deny", "store", "the AWS credentials file"),
    (r"^~/\.aws/(?:sso|cli)/cache(?:/|$)", "deny", "deny", "store", "cached AWS session credentials"),
    (r"^~/\.aws/?$", "dir", "deny", "store", "the ~/.aws directory"),
    # round 4: a home folder named for secrets (~/.secrets, ~/.secret, ~/.credentials, ~/.private): the user's own
    # store by its name; dotfile setups source it from the shell rc
    (r"^~/\.(?:secrets?|credentials|private)/[^/]+", "deny", "deny", "store", "a file in the home secrets folder"),
    (r"^~/\.(?:secrets?|credentials|private)(?:/\*.*)?/?$", "dir", "deny", "store", "the home secrets folder"),
    (r"^~/\.config/gcloud/(?:credentials\.db|access_tokens\.db|application_default_credentials\.json|"
     r"legacy_credentials(?:/|$))", "deny", "deny", "store", "Google Cloud credentials"),
    (r"^~/\.config/gcloud/?$", "dir", "deny", "store", "the gcloud config directory"),
    (r"^~/\.azure/(?:accesstokens\.json|msal_token_cache|service_principal_entries\.json)", "deny", "deny", "store",
     "Azure CLI tokens"),
    (r"^~/\.azure/?$", "dir", "deny", "store", "the ~/.azure directory"),
    (r"^~/\.(?:netrc|_netrc|git-credentials)$|^~/\.config/git/credentials$", "deny", "deny", "store",
     "stored git/HTTP credentials"),
    (r"^~/\.config/gh/hosts\.yml$", "deny", "deny", "store", "the GitHub CLI token file"),
    (r"^~/\.cargo/credentials(?:\.toml)?$|^~/\.gem/credentials$|^~/\.terraform\.d/credentials\.tfrc\.json$|"
     r"^~/\.m2/settings-security\.xml$|^~/\.pypirc$|^~/\.config/hub$|^~/\.vault-token$|^~/\.boto$|"
     r"^~/\.s3cfg$|^~/\.config/doctl/config\.yaml$|^~/\.config/heroku|^~/\.netlify/config\.json$|"
     r"^~/\.config/configstore/firebase-tools\.json$|^~/\.databrickscfg$|^~/\.oci/(?:config|.*\.pem)$|"
     r"^~/\.config/rclone/rclone\.conf$|^~/\.fly/config\.yml$|^~/\.config/railway|"
     r"^~/\.supabase/access-token$|^~/\.vercel/auth\.json|^~/library/application support/com\.vercel\.cli/auth\.json$",
     "deny", "deny", "store", "a CLI credential file"),
    (r"^~/\.gnupg/(?:private-keys-v1\.d|secring\.gpg)", "deny", "deny", "store", "GnuPG private keys"),
    (r"^~/\.gnupg/?$", "dir", "deny", "store", "the ~/.gnupg directory"),
    (r"^~/\.password-store(?:/|$)", "deny", "deny", "store", "the pass password store"),
    (r"^~/\.claude/\.credentials\.json$|^~/\.codex/auth\.json$|^~/\.config/op(?:/|$)|^~/\.op/|"
     r"^~/\.config/github-copilot/(?:hosts|apps)\.json$|^~/\.gemini/oauth_creds\.json$",
     "deny", "deny", "store", "an agent or password-manager credential file"),
    (r"^~/library/keychains(?:/|$)|^~/\.local/share/keyrings(?:/|$)|^/library/keychains/",
     "deny", "deny", "keychain", "the OS keychain"),
    (r"(?:^|/)wallet\.dat$|^~/\.electrum/wallets|/exodus/exodus\.wallet|nkbihfbeogaeaoehlefnkodbefgpgknn|"
     r"^~/\.ethereum/keystore|^~/\.config/solana/id\.json$", "deny", "deny", "store", "a crypto wallet"),
    (r"^/etc/(?:shadow|gshadow|master\.passwd)(?:-)?$|^/etc/ssh/ssh_host_[a-z0-9]+_key$", "deny", "deny", "store",
     "system password or host key material"),
    (r"(?:^|/)\.*[^/.][^/]*\.(?:ppk|kdbx|p12|pfx|jks|keystore|bks|p8)$", "deny", "deny", "store", "a private key or keystore file"),
    (r"(?:^|/)(?:privkey[^/]*\.pem|[^/]*private[^/]*\.pem|[^/]*[-_.]key\.pem|key\.pem|[^/]+\.key)$",
     "pem", "deny", "store", "a private key file"),
    # secrets2: more tools' own credential files (each path is the tool's documented default location)
    (r"^~/\.pgpass$|^~/\.mylogin\.cnf$|^~/\.config/glab-cli/config\.yml$|^~/\.config/stripe/config\.toml$|"
     r"^~/(?:\.wrangler|\.config/\.wrangler|library/preferences/\.wrangler)/config/[^/]+\.toml$|"
     r"^~/\.config/hcloud/cli\.toml$|^~/\.config/linode-cli$|^~/\.config/scw/config\.ya?ml$|^~/\.config/vultr-cli\.ya?ml$|"
     r"^~/\.sbt/(?:\.?credentials|[^/]*\.credentials)$|^~/\.ivy2/\.credentials$|^~/\.config/sops/age/keys\.txt$|"
     r"^~/library/application support/sops/age/keys\.txt$|^~/\.cloudflared/(?:cert\.pem|[0-9a-f\-]{36}\.json)$|"
     r"^~/\.config/composer/auth\.json$|^~/\.local/share/atuin/key$|^~/\.config/twilio-cli/config\.json$|"
     r"^~/\.config/netlify/config\.json$|^~/library/preferences/netlify/config\.json$|^~/\.expo/state\.json$|"
     r"(?:^|/)\.?vault[_\-]?pass(?:word)?(?:\.txt)?$|^~/\.ansible/[^/]*vault[^/]*pass[^/]*$",
     "deny", "deny", "store", "a CLI credential file"),
    # secrets3: each tool's documented token or saved-password location (Hugging Face hub, Kaggle API, Pulumi
    # service login, FileZilla/WinSCP/mRemoteNG/Pidgin saved passwords, Bitwarden CLI cache, chain keystores)
    (r"^~/\.cache/huggingface/(?:token|stored_tokens)$|^~/\.huggingface/token$|^~/\.config/huggingface/token$|"
     r"^~/\.kaggle/(?:kaggle\.json|access_token)$|^~/\.config/kaggle/(?:kaggle\.json|access_token)$|"
     r"^~/\.pulumi/credentials\.json$|^~/\.config/bitwarden cli/data\.json$|"
     r"^~/library/application support/bitwarden cli/data\.json$|^~/appdata/roaming/bitwarden cli/data\.json$|"
     r"(?:^|/)filezilla/(?:recentservers|sitemanager)\.xml$|(?:^|/)winscp\.ini$|(?:^|/)mremoteng/confcons\.xml$|"
     r"^~/\.purple/accounts\.xml$|^~/\.sui/sui_config/sui\.keystore$|^~/\.aptos/config\.yaml$|"
     r"^~/\.near-credentials/|^~/\.foundry/keystores/|^~/\.config/gh-copilot/|"
     r"^/etc/networkmanager/system-connections/[^/]+$",
     "deny", "deny", "store", "a saved token or password file"),
    (r"^~/\.cache/huggingface/?$|^~/\.kaggle/?$|^~/\.pulumi/?$|^~/\.config/filezilla/?$|^~/\.purple/?$|"
     r"^/etc/networkmanager/system-connections/?$", "dir", "deny", "store",
     "a credential directory (Hugging Face, Kaggle, Pulumi, FileZilla)"),
    (r"(?:^|/)discord[^/]*/local storage/leveldb(?:/|$)|^~/library/application support/slack/cookies$|"
     r"^~/\.config/slack/cookies$|^~/appdata/roaming/slack/network/cookies$|^~/appdata/roaming/slack/cookies$|"
     r"(?:^|/)microsoft/teams/cookies$", "deny", "deny", "browser", "a desktop app's session token or cookie store"),
    (r"^/etc/wpa_supplicant(?:/[^/]*)?\.conf$|^~/\.wakatime\.cfg$|^~/\.local/share/remmina/[^/]+\.remmina$|"
     r"^~/\.config/remmina/[^/]+\.remmina$|^~/\.continue/config\.(?:json|ya?ml)$",
     "ask", "deny", "store", "a tool config that holds credentials"),
    (r"^~/appdata/roaming/gcloud/(?:credentials\.db|access_tokens\.db|application_default_credentials\.json|legacy_credentials(?:/|$))|"
     r"^~/appdata/roaming/npm/etc/npmrc$|^~/appdata/roaming/docker/config\.json$",
     "deny", "deny", "store", "a CLI credential file"),
    (r"^/windows/system32/config/(?:sam|security|system)$|^/windows/repair/(?:sam|system)$", "deny", "deny", "store",
     "the Windows password hive"),
    (r"^~/\.local/share/kwalletd/|^~/\.kde4?/share/apps/kwallet/", "deny", "deny", "keychain", "the KDE wallet"),
    (r"(?:^|/)(?:\.netrc|_netrc|\.git-credentials|\.pgpass|\.mylogin\.cnf|\.vault-token)$", "ask", "deny", "store",
     "a credential file (netrc, git-credentials, pgpass)"),
    (r"^/(?:var/)?run/secrets/kubernetes\.io/serviceaccount/token$|^/(?:var/)?run/secrets/eks\.amazonaws\.com/serviceaccount/token$|"
     r"^/(?:var/)?run/secrets/(?:azure|tokens)/[^/]+$",
     "deny", "deny", "store", "the pod's service-account token"),
    (r"^/(?:var/)?run/secrets/kubernetes\.io/serviceaccount/?$", "dir", "deny", "store", "the pod's service-account directory"),
    (r"^/(?:var/)?run/secrets/(?!kubernetes\.io/serviceaccount/(?:ca\.crt|namespace)$)[^/]+(?:/[^/]+)?$", "ask", "deny", "store",
     "a mounted container secret"),
    (r"^~/\.(?:bash|zsh|sh|ksh|psql|mysql|sqlite|rediscli|node_repl|python|irb|mongo|dbshell)_?history$|^~/\.histfile$|"
     r"^~/\.local/share/fish/fish_history$|^~/\.zhistory$", "ask", "deny", "store",
     "shell history (passwords and tokens typed on command lines)"),
    (r"^~/\.kube/?$|^~/\.docker/?$|^~/\.config/gh/?$|^~/\.config/glab-cli/?$|^~/\.config/containers/?$", "dir", "deny", "store",
     "a credential directory (~/.kube, ~/.docker, gh)"),
    (r"^~/\.kube/(?:config[^/]*|[^/]+\.(?:ya?ml|kubeconfig|conf))$", "ask", "deny", "store",
     "a Kubernetes config (client keys and tokens)"),
    (r"^~/\.my\.cnf$|^~/\.config/containers/auth\.json$|^/run/user/\d+/containers/auth\.json$|^/run/containers/\d+/auth\.json$|"
     r"^~/\.config/ngrok/ngrok\.yml$|^~/\.ngrok2/ngrok\.yml$|^~/library/application support/ngrok/ngrok\.yml$|"
     r"^~/\.dbt/profiles\.yml$|^~/\.terraformrc$|^~/\.config/helm/registry/config\.json$|^~/library/preferences/helm/registry/config\.json$|"
     r"^~/\.nuget/nuget/nuget\.config$|^~/\.config/nuget/nuget\.config$|^~/\.snowflake/(?:connections|config)\.toml$|"
     r"^~/\.sentryclirc$|"
     r"^~/\.config/rclone/[^/]+\.conf$|^~/\.s3cmd$|^~/\.config/fly/config\.yml$",
     "ask", "deny", "store", "a tool config that holds credentials"),
    (r"^~/\.kube/config$", "ask", "deny", "store", "the Kubernetes config (client keys and tokens)"),
    (r"^~/\.docker/config\.json$", "ask", "deny", "store", "the Docker registry auth file"),
    (r"^~/\.npmrc$|^~/\.m2/settings\.xml$|^~/\.gradle/gradle\.properties$|^~/\.yarnrc\.yml$|^~/\.composer/auth\.json$",
     "ask", "ask", "store", "a package-manager credential file"),
    (r"(?:^|/)[^/]*\.tfstate(?:\.backup)?$", "ask", None, "store", "Terraform state (holds secrets in clear)"),
    (r"^/proc/(?:self|\d+|\*|\$\$|\$[a-z_]+)/environ$", "ask", "ask", "env", "a process environment"),
]
_STORES = [(re.compile(a), b, c, d, e) for a, b, c, d, e in _STORES]

_DOTENV = re.compile(r"(?:^|/)(?:\.env(?:\.[^/]+)?|\.envrc|\.dev\.vars|\.secrets?|secrets?\.(?:ya?ml|json|toml|env)|"
                     r"kubeconfig(?:[-_.](?:ya?ml|json|conf|prod|production|admin))?|[^/]+\.kubeconfig|"
                     r"credentials\.json|client_secrets?\.json|service[-_]?account[^/]*\.json|[^/]*-sa\.json|"
                     r"[^/]*serviceaccount[^/]*\.json|\.streamlit/secrets\.toml|local\.settings\.json)$")


def _pem_header_private(raw_path, cwd):
    """True / False when the file exists and was read; None when unknown. One 64-byte read."""
    try:
        p = raw_path.strip().strip("'\"")
        p = re.sub(r"^\$\{?HOME\}?(?=/|$)", "~", p)
        p = os.path.expanduser(p)
        if not os.path.isabs(p):
            if not cwd:
                return None
            p = os.path.join(cwd, p)
        if not os.path.isfile(p):
            return None
        with open(p, "rb") as f:
            head = f.read(64)
        return b"PRIVATE KEY" in head or b"PuTTY-User-Key" in head
    except Exception:
        return None


def _classify(raw, cwd=None):
    """-> (read_decision, copy_decision, kind, label) or None. read_decision in deny/ask/dir/None."""
    if not raw or not isinstance(raw, str) or re.fullmatch(r"\.(?:ppk|kdbx|p12|pfx|jks|keystore|bks|p8|pem|key|crt|cer|der|gpg|asc)", raw.strip().lower()) or "\n" in raw:
        return None
    p = _norm_path(raw, cwd)
    if not p:
        return None
    base = p.rsplit("/", 1)[-1]
    if base.endswith(".pub") or base in ("known_hosts", "authorized_keys") or base.endswith(".crt") \
            or base.endswith(".cer") or base.endswith(".csr"):
        return None
    if base in _BROWSER_FILES and (_BROWSER_MARK.search(p) or base in ("cookies.binarycookies", "key4.db",
                                                                       "logins.json", "key3.db")):
        return ("deny", "deny", "browser", "a browser credential or cookie store")
    for rx, rd, cp, kind, label in _STORES:
        if rx.search(p):
            if rd == "pem":
                hdr = _pem_header_private(raw, cwd)
                if hdr is False:
                    return None
                rd = "deny"
            return (rd, cp, kind, label)
    if _DOTENV.search(p):
        if base.startswith(".env") and _EXAMPLE_ENV.search(base[4:] if base != ".env" else ""):
            return None
        if re.search(r"example|sample|template", base):
            return None
        return ("ask", None, "dotenv", "a project secrets file (" + base + ")")
    return None


def _STORE_HINT_LOW(p):
    lp = p.lower()
    return any(m in lp for m in _STORE_MARK) or bool(re.search(r"\.(?:pem|key|ppk|kdbx|p12|pfx|jks|keystore|tfstate)$|"
                                                                r"environ|secrets?\.|credentials|service.?account", lp))


_STORE_HINT = re.compile(r"(?i)\.ssh|\.aws|gcloud|\.azure|netrc|git-credentials|gh/hosts|\.gnupg|password-store|"
                         r"keychain|keyring|login data|cookies|local state|logins\.json|key[34]\.db|\.env|\.envrc|"
                         r"\.kube|\.docker|\.npmrc|\.pypirc|credentials|secrets?\.|tfstate|environ|id_rsa|id_ed25519|"
                         r"id_ecdsa|id_dsa|\.pem|\.key\b|\.ppk|\.kdbx|\.p12|\.pfx|\.jks|keystore|wallet|shadow|"
                         r"\.claude|\.codex|\.config/op|service.?account|\.vault-token|\.boto|\.s3cfg|"
                         r"databrickscfg|rclone|\.dev\.vars|\.secret|pgpass|my\.cnf|mylogin|serviceaccount|run/secrets|_history|"
                         r"glab-cli|wrangler|containers/auth|ngrok|profiles\.yml|terraformrc|hcloud|sops/age|\.credentials|"
                         r"huggingface|kaggle|\.pulumi|filezilla|winscp|mremoteng|\.purple|networkmanager|bitwarden|"
                         r"discord|slack/cookies|wpa_supplicant|keystore|near-credentials")


# --------------------------------------------------------------------------------------------------
# .gitignore (FP-1): is a written file one that will not be committed
# --------------------------------------------------------------------------------------------------
def _gi_match(pattern, rel, isdir_parts):
    neg = pattern.startswith("!")
    if neg:
        pattern = pattern[1:]
    pattern = pattern.rstrip()
    if not pattern:
        return None
    dir_only = pattern.endswith("/")
    pattern = pattern.rstrip("/")
    anchored = "/" in pattern
    pattern = pattern.lstrip("/")
    parts = rel.split("/")
    hit = False
    if anchored:
        pats = [pattern]
        if pattern.startswith("**/"):
            pats.append(pattern[3:])
        for pt in pats:
            if fnmatch.fnmatchcase(rel, pt) or fnmatch.fnmatchcase(rel, pt + "/*") or \
                    any(fnmatch.fnmatchcase("/".join(parts[:i]), pt) for i in range(1, len(parts))):
                hit = True
    else:
        if dir_only:
            hit = any(fnmatch.fnmatchcase(seg, pattern) for seg in parts[:-1])
        else:
            hit = any(fnmatch.fnmatchcase(seg, pattern) for seg in parts)
    if not hit:
        return None
    return not neg


def _ignored(abs_path):
    """True (ignored), False (a git project that does not ignore it), None (unknown: no project found)."""
    try:
        d = os.path.dirname(abs_path)
        files, root = [], None
        for _ in range(12):
            if not d or not os.path.isdir(d):
                if d and d != os.path.dirname(d):
                    d = os.path.dirname(d)
                    continue
                break
            gi = os.path.join(d, ".gitignore")
            if os.path.isfile(gi):
                files.append((d, gi))
            if os.path.exists(os.path.join(d, ".git")):
                root = d
                ex = os.path.join(d, ".git", "info", "exclude")
                if os.path.isfile(ex):
                    files.append((d, ex))
                break
            nd = os.path.dirname(d)
            if nd == d:
                break
            d = nd
        if not files and root is None:
            return None
        result = False
        for base, f in reversed(files):
            rel = os.path.relpath(abs_path, base).replace(os.sep, "/")
            if rel.startswith(".."):
                continue
            try:
                with open(f, "r", encoding="utf-8", errors="replace") as fh:
                    lines = fh.read(65536).splitlines()
            except Exception:
                continue
            for ln in lines:
                ln = ln.strip()
                if not ln or ln.startswith("#"):
                    continue
                r = _gi_match(ln, rel, None)
                if r is not None:
                    result = r
        return result
    except Exception:
        return None


_SECRET_FILE = re.compile(r"(?:^|/)(?:\.env(?:\.[^/]+)?|\.envrc|\.dev\.vars|\.secrets?|secrets?\.(?:ya?ml|json|toml|env)|"
                          r"\.npmrc|\.netrc|\.pypirc|\.yarnrc\.yml|credentials(?:\.json|\.toml)?|"
                          r"\.streamlit/secrets\.toml|local\.settings\.json|[^/]*\.local\.(?:ya?ml|json|toml)|"
                          r"\.env\.local|settings\.local\.json|config\.local\.[a-z]+)$")
_HOME_OK = re.compile(r"^~/(?:\.aws/|\.ssh/|\.config/|\.npmrc$|\.netrc$|\.pypirc$|\.docker/|\.kube/|\.git-credentials$|"
                      r"\.cargo/|\.gem/|\.terraform\.d/|\.m2/|\.gradle/|\.bashrc$|\.zshrc$|\.bash_profile$|\.profile$|"
                      r"\.zprofile$|\.zshenv$|\.envrc$|\.env$|\.yarnrc|\.composer/|\.local/share/|library/application support/|"
                      r"\.azure/|\.oci/|\.kaggle/|\.pulumi/)")


def _dest_ok(path, cwd, ctx):
    """FP-1: a file designed to hold secrets that will not be committed."""
    if not path:
        return False
    key = ("dest", path, cwd)
    if key in ctx:
        return ctx[key]
    ok = False
    try:
        n = _norm_path(path, cwd)
        base = n.rsplit("/", 1)[-1]
        if base.startswith(".env") and _EXAMPLE_ENV.search(base[4:]):
            ok = False
        elif re.search(r"example|sample|template", base):
            ok = False
        elif _HOME_OK.search(n) and "/repos/" not in n:
            ok = True
        else:
            ap = path.strip()
            ap = os.path.expanduser(re.sub(r"^\$\{?HOME\}?(?=/|$)", "~", ap))
            if not os.path.isabs(ap):
                ap = os.path.join(cwd or "/nonexistent-cwd", ap)
            ap = os.path.normpath(ap)
            ig = _ignored(ap)
            if _SECRET_FILE.search(n):
                ok = ig is not False
            else:
                ok = ig is True
    except Exception:
        ok = False
    ctx[key] = ok
    return ok


def _outside_project(path, cwd):
    """A home or temp path (absolute, not under cwd) that no git project contains: written there, it is not committed."""
    try:
        n = _norm_path(path, cwd)
        if not (n.startswith("~/") or n.startswith("/tmp/") or n.startswith("/private/tmp/")):
            return False
        if cwd and n.startswith(_norm_path(cwd).rstrip("/") + "/"):
            return False
        ap = os.path.expanduser(re.sub(r"^\$\{?HOME\}?(?=/|$)", "~", path.strip().strip("'\"")))
        if not os.path.isabs(ap):
            return False
        return _ignored(os.path.normpath(ap)) is None
    except Exception:
        return False


# --------------------------------------------------------------------------------------------------
# Path kinds (test fixtures, lockfiles, minified, code vs config)
# --------------------------------------------------------------------------------------------------
_TEST_PATH = re.compile(r"(?i)(?:^|/)(?:tests?|__tests__|specs?|testdata|test_data|test-data|fixtures?|__fixtures__|"
                        r"mocks?|__mocks__|e2e|testing|examples?|samples?|demos?|stubs?)(?:/|$)|"
                        r"(?:^|/)(?:test_[^/]*|[^/]*_test\.[a-z]+|[^/]*\.(?:test|spec)\.[a-z]+|conftest\.py|"
                        r"[^/]*_spec\.rb|[^/]*Test\.(?:java|kt|cs|swift))$")
_LOCK_PATH = re.compile(r"(?i)(?:^|/)(?:package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|poetry\.lock|"
                        r"Pipfile\.lock|Cargo\.lock|go\.sum|go\.mod|Gemfile\.lock|composer\.lock|deno\.lock|"
                        r"bun\.lockb?|packages\.lock\.json|gradle\.lockfile|uv\.lock|flake\.lock|mix\.lock|"
                        r"pubspec\.lock|Podfile\.lock|[^/]*\.min\.(?:js|css)|[^/]*\.map|[^/]*\.svg|"
                        r"[^/]*\.(?:png|jpe?g|gif|ico|woff2?|ttf|eot|otf|pdf|zip|gz|wasm))$")
_CODE_EXT = {"py", "pyw", "pyi", "js", "jsx", "ts", "tsx", "mjs", "cjs", "go", "java", "kt", "kts", "scala", "rb",
             "php", "cs", "rs", "swift", "c", "cc", "cpp", "cxx", "h", "hpp", "m", "mm", "dart", "lua", "pl", "pm",
             "r", "jl", "ex", "exs", "erl", "clj", "groovy", "vue", "svelte", "ipynb", "fs", "vb", "zig", "nim"}


def _ext(path):
    b = (path or "").rsplit("/", 1)[-1].lower()
    return b.rsplit(".", 1)[-1] if "." in b.lstrip(".") else ""


# --------------------------------------------------------------------------------------------------
# Token literals (S9): vendor shape, checksum where shipped, not-a-placeholder
# --------------------------------------------------------------------------------------------------
_GH = ("github.com", "githubusercontent.com", "ghcr.io", "github.io")
_ISS = {
    "github": _GH, "npm": ("npmjs.org", "npmjs.com"), "gitlab": ("gitlab.com", "gitlab"),
    "aws": ("amazonaws.com", "aws.amazon.com", "amazon.com"), "slack": ("slack.com",),
    "stripe": ("stripe.com",), "google": ("googleapis.com", "google.com", "gstatic.com"),
    "anthropic": ("anthropic.com", "claude.ai"), "openai": ("openai.com", "openai.azure.com"),
    "huggingface": ("huggingface.co", "hf.co"), "pypi": ("pypi.org", "pythonhosted.org"),
    "sendgrid": ("sendgrid.com", "sendgrid.net"), "twilio": ("twilio.com",), "shopify": ("myshopify.com", "shopify.com"),
    "digitalocean": ("digitalocean.com",), "doppler": ("doppler.com",), "vault": ("vault",),
    "databricks": ("databricks.com", "azuredatabricks.net", "cloud.databricks.com"), "postman": ("getpostman.com", "postman.com"),
    "linear": ("linear.app",), "notion": ("notion.com", "notion.so"), "mailgun": ("mailgun.net", "mailgun.org"),
    "telegram": ("telegram.org",), "discord": ("discord.com", "discordapp.com"), "age": (),
    "atlassian": ("atlassian.net", "atlassian.com"), "heroku": ("heroku.com",), "groq": ("groq.com",),
    "replicate": ("replicate.com",), "perplexity": ("perplexity.ai",), "xai": ("x.ai",), "sentry": ("sentry.io",),
    "grafana": ("grafana.net", "grafana.com"), "newrelic": ("newrelic.com",), "dockerhub": ("docker.io", "docker.com"),
    "terraform": ("terraform.io", "hashicorp.cloud"), "square": ("squareup.com", "squareupsandbox.com"),
    "facebook": ("facebook.com",), "mailchimp": ("api.mailchimp.com", "mailchimp.com"),
    "azure": ("microsoftonline.com", "azure.com", "windows.net", "microsoft.com"), "openrouter": ("openrouter.ai",),
    "rubygems": ("rubygems.org",), "pulumi": ("pulumi.com",), "flyio": ("fly.io",), "supabase": ("supabase.co", "supabase.com"),
    "figma": ("figma.com",), "mapbox": ("mapbox.com",), "planetscale": ("planetscale.com", "psdb.cloud"),
    "tavily": ("tavily.com",), "cloudflare": ("cloudflare.com",),
}


# Round 3: the issuer table also lives in data/secrets/issuers.json, one entry per vendor with the public doc page
# its hosts came from (tools/verify_issuers.py records what each page confirmed). The file is merged OVER the table above
# (union of hosts, so nothing the module already knew is lost). A '~word' host is a self-hosted service whose host name
# contains the word (Vault, GitLab). A missing or broken file leaves the built-in table: the hook never fails on it.
# _ENV_EXT holds the variable-name stems of the vendors whose names the module's own _ENV_VENDOR list lacks; it is used
# ONLY to excuse a credential sent to its own issuer, never to add a new "not its issuer" deny.
_ENV_EXT = []
_ENV_URL_VARS = {}


def _load_issuer_table():
    try:
        import json as _json
        with open(os.path.join(_ROOT, "data", "secrets", "issuers.json"), encoding="utf-8") as fh:
            data = _json.load(fh)
        for fam, ent in (data.get("vendors") or {}).items():
            hosts = tuple(h[1:] if h.startswith("~") else h for h in ent.get("hosts") or () if isinstance(h, str))
            have = _ISS.get(fam) or ()
            _ISS[fam] = tuple(have) + tuple(h for h in hosts if h not in have)
            for stem in ent.get("env") or ():
                if isinstance(stem, str) and stem:
                    _ENV_EXT.append((stem.upper(), fam))
        for var, fam in (data.get("_meta", {}).get("env_url_vars") or {}).items():
            if isinstance(var, str) and isinstance(fam, str):
                _ENV_URL_VARS[var.upper()] = fam
    except Exception:
        pass


_load_issuer_table()


def _tok_ok_entropy(v, floor=3.0):
    return _entropy(v) >= floor


# family, label, regex, body-group, validator(name) -> level ('deny'|'ask'|None)
def _v_gh(m, text):
    body = m.group(1)[4:]
    if _is_placeholder(m.group(1), body):
        return None
    if _crc_ok(body):
        return "deny"
    return "ask" if _entropy(body) >= 3.5 else None


def _v_plain(floor):
    def f(m, text):
        v = m.group(1)
        body = re.sub(r"^[A-Za-z]+[_\-.]+(?:[A-Za-z0-9]{1,8}[_\-.])?", "", v) or v
        if _is_placeholder(v, body) or _entropy(body) < floor:
            return None
        return "deny"
    return f


def _v_stripe(m, text):
    v = m.group(1)
    body = v.split("_", 2)[-1]
    if v in _DOC_VALUES or _is_placeholder(v, body) or _entropy(body) < 3.3:
        return None
    return "deny" if "_live_" in v or "_prod_" in v else "ask"


def _v_google(m, text):
    v = m.group(1)
    if _is_placeholder(v, v[4:]) or _entropy(v[4:]) < 3.5:
        return None
    lo = text.lower()
    if ("authdomain" in lo or "firebaseapp.com" in lo or "messagingsenderid" in lo or
            "google-services" in lo or "googleservice-info" in lo or "firebase" in lo):
        return None
    return "deny"


def _v_ctx(word, floor):
    def f(m, text):
        v = m.group(1)
        if word not in text.lower():
            return None
        if _is_placeholder(v) or _entropy(v) < floor:
            return None
        return "deny"
    return f


def _v_twilio(m, text):
    v = m.group(1)
    if "twilio" not in text.lower() and not re.search(r"\bAC[0-9a-f]{32}\b", text):
        return None
    if _is_placeholder(v, v[2:]) or _entropy(v[2:]) < 3.0:
        return None
    return "deny"


def _v_slack(m, text):
    v = m.group(1)
    tail = v.rsplit("-", 1)[-1]
    if _is_placeholder(v, tail) or len(tail) < 8 or _entropy(tail) < 3.0:
        return None
    return "deny"


def _v_aws(m, text):
    v = m.group(1)
    if _is_placeholder(v, v[4:]) or _entropy(v) < 3.0:
        return None
    s, e = m.span(1)
    win = text[max(0, s - 600):e + 600]
    for sm in re.finditer(r"(?<![A-Za-z0-9/+])([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+=])", win):
        sv = sm.group(1)
        if _entropy(sv) >= 4.0 and _classes(sv) >= 3 and not _is_placeholder(sv) and sv != v:
            return "deny"
    return "ask"


def _v_anthropic(m, text):
    v = m.group(1)
    body = v.split("-", 3)[-1]
    if _is_placeholder(v, body) or _entropy(body) < 4.0:
        return None
    return "deny"


def _v_openai(m, text):
    v = m.group(1)
    body = v.replace("T3BlbkFJ", "")
    if _is_placeholder(v, body[8:]) or _entropy(body) < 4.0:
        return None
    return "deny"


_TOKENS = [
    ("github", "GitHub token", r"\b(gh[pousr]_[A-Za-z0-9]{36})(?![A-Za-z0-9])", _v_gh, "ghp_ gho_ ghu_ ghs_ ghr_"),
    ("github", "GitHub fine-grained token", r"\b(github_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59})(?![A-Za-z0-9])",
     _v_plain(3.5), "github_pat_"),
    ("npm", "npm token", r"\b(npm_[A-Za-z0-9]{36})(?![A-Za-z0-9])", _v_gh, "npm_"),
    ("gitlab", "GitLab token", r"\b(gl(?:pat|dt|rt|cbt|ptt|soat|ft|imt|agent|oas|ffct)-[A-Za-z0-9_\-]{20,64})(?![A-Za-z0-9_\-])",
     _v_plain(3.3), "glpat- gldt- glrt- glcbt- glptt- glsoat- glft- glimt- glagent- gloas- glffct-"),
    ("aws", "AWS access key", r"\b((?:AKIA|ASIA|ABIA|ACCA|A3T[A-Z0-9])[A-Z2-7]{16})(?![A-Z2-7a-z0-9])", _v_aws,
     "AKIA ASIA ABIA ACCA A3T"),
    ("slack", "Slack token", r"\b(xox[abposre]-(?:\d{6,14}-){1,3}[A-Za-z0-9\-]{8,64})(?![A-Za-z0-9\-])", _v_slack, "xox"),
    ("slack", "Slack app token", r"\b(xapp-\d-[A-Z0-9]{8,14}-\d{8,16}-[a-f0-9]{32,80})\b", _v_plain(3.0), "xapp-"),
    ("slack", "Slack webhook URL", r"(https://hooks\.slack\.com/(?:services|workflows|triggers)/[A-Za-z0-9_\-]{6,16}/"
     r"[A-Za-z0-9_\-]{6,16}/[A-Za-z0-9_\-]{16,40})", _v_slack, "hooks.slack.com"),
    ("stripe", "Stripe secret key", r"\b((?:sk|rk)_(?:live|test|prod)_[A-Za-z0-9]{20,247})(?![A-Za-z0-9])", _v_stripe,
     "sk_live_ sk_test_ rk_live_ rk_test_ sk_prod_ rk_prod_"),
    ("stripe", "Stripe webhook secret", r"\b(whsec_[A-Za-z0-9]{32,64})(?![A-Za-z0-9])", _v_plain(3.5), "whsec_"),
    ("google", "Google API key", r"\b(AIza[0-9A-Za-z_\-]{35})(?![0-9A-Za-z_\-])", _v_google, "AIza"),
    ("google", "Google OAuth client secret", r"\b(GOCSPX-[A-Za-z0-9_\-]{28})(?![A-Za-z0-9_\-])", _v_plain(3.5), "GOCSPX-"),
    ("google", "Google OAuth refresh token", r"\b(1//0[A-Za-z0-9_\-]{60,})", _v_plain(4.0), "1//0"),
    ("anthropic", "Anthropic API key", r"\b(sk-ant-(?:api03|admin01)-[A-Za-z0-9_\-]{93}AA)(?![A-Za-z0-9_\-])", _v_anthropic,
     "sk-ant-"),
    ("anthropic", "Anthropic OAuth token", r"\b(sk-ant-(?:oat01|ort01|sid01)-[A-Za-z0-9_\-]{60,120})(?![A-Za-z0-9_\-])",
     _v_anthropic, "sk-ant-"),
    ("openai", "OpenAI API key", r"\b(sk-(?:proj|svcacct|admin|None)-[A-Za-z0-9_\-]{20,200}T3BlbkFJ[A-Za-z0-9_\-]{20,200}|"
     r"sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20})(?![A-Za-z0-9_\-])", _v_openai, "T3BlbkFJ"),
    ("openrouter", "OpenRouter key", r"\b(sk-or-v1-[a-f0-9]{64})(?![a-f0-9])", _v_plain(3.0), "sk-or-v1-"),
    ("huggingface", "Hugging Face token", r"\b(hf_[A-Za-z]{34})(?![A-Za-z0-9])", _v_plain(3.5), "hf_"),
    ("huggingface", "Hugging Face org token", r"\b(api_org_[A-Za-z]{34})(?![A-Za-z0-9])", _v_plain(3.5), "api_org_"),
    ("pypi", "PyPI upload token", r"\b(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,1000})", _v_plain(3.5), "pypi-AgEIcHlwaS5vcmc"),
    ("sendgrid", "SendGrid key", r"\b(SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43})(?![A-Za-z0-9_\-])", _v_plain(3.5), "SG."),
    ("twilio", "Twilio API key", r"\b(SK[0-9a-f]{32})(?![0-9a-fA-F])", _v_twilio, "low:twilio"),
    ("shopify", "Shopify token", r"\b(shp(?:at|ss|ca|pa)_[a-fA-F0-9]{32})(?![a-fA-F0-9])", _v_plain(3.0), "shpat_ shpss_ shpca_ shppa_"),
    ("digitalocean", "DigitalOcean token", r"\b(do[por]_v1_[a-f0-9]{64})(?![a-f0-9])", _v_plain(3.0), "_v1_"),
    ("doppler", "Doppler token", r"\b(dp\.(?:pt|st|sa|ct|scim|audit)\.(?:[a-z0-9_\-]{1,30}\.)?[A-Za-z0-9]{40,44})(?![A-Za-z0-9])", _v_plain(3.5), "dp."),
    ("vault", "Vault token", r"\b(hv[sbr]\.[A-Za-z0-9_\-]{24,140})(?![A-Za-z0-9_\-])", _v_plain(4.0), "hvs. hvb."),
    ("databricks", "Databricks token", r"\b(dapi[a-f0-9]{32}(?:-\d)?)(?![a-f0-9])", _v_plain(3.0), "dapi"),
    ("postman", "Postman key", r"\b(PMAK-[a-f0-9]{24}-[a-f0-9]{34})(?![a-f0-9])", _v_plain(3.0), "PMAK-"),
    ("linear", "Linear key", r"\b(lin_api_[A-Za-z0-9]{40})(?![A-Za-z0-9])", _v_plain(3.5), "lin_api_"),
    ("notion", "Notion token", r"\b(ntn_[0-9]{11}[A-Za-z0-9]{35})(?![A-Za-z0-9])", _v_plain(3.5), "ntn_"),
    ("notion", "Notion token", r"\b(secret_[A-Za-z0-9]{43})(?![A-Za-z0-9])", _v_plain(4.0), "secret_"),
    ("mailgun", "Mailgun key", r"\b(key-[a-f0-9]{32})(?![a-f0-9])", _v_ctx("mailgun", 3.0), "low:mailgun"),
    ("telegram", "Telegram bot token", r"\b([0-9]{8,10}:AA[A-Za-z0-9_\-]{30,34})(?![A-Za-z0-9_\-])", _v_plain(3.5), ":AA"),
    ("discord", "Discord bot token", r"\b([MNO][A-Za-z0-9_\-]{23,25}\.[A-Za-z0-9_\-]{6}\.[A-Za-z0-9_\-]{27,38})(?![A-Za-z0-9_\-])",
     _v_ctx("discord", 4.0), "low:discord"),
    ("discord", "Discord webhook URL", r"(https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d{15,20}/[A-Za-z0-9_\-]{60,70})",
     _v_slack, "low:discord"),
    ("age", "age secret key", r"\b(AGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58})\b", _v_plain(3.5), "AGE-SECRET-KEY-1"),
    ("atlassian", "Atlassian API token", r"\b(ATATT3[A-Za-z0-9_\-=]{150,220})(?![A-Za-z0-9_\-=])", _v_plain(4.0), "ATATT3"),
    ("heroku", "Heroku key", r"\b(HRKU-[A-Za-z0-9_\-]{50,70})(?![A-Za-z0-9_\-])", _v_plain(3.5), "HRKU-"),
    ("groq", "Groq key", r"\b(gsk_[A-Za-z0-9]{52})(?![A-Za-z0-9])", _v_plain(4.0), "gsk_"),
    ("replicate", "Replicate token", r"\b(r8_[A-Za-z0-9]{37})(?![A-Za-z0-9])", _v_plain(3.8), "r8_"),
    ("perplexity", "Perplexity key", r"\b(pplx-[A-Za-z0-9]{48})(?![A-Za-z0-9])", _v_plain(4.0), "pplx-"),
    ("xai", "xAI key", r"\b(xai-[A-Za-z0-9]{70,90})(?![A-Za-z0-9])", _v_plain(4.0), "xai-"),
    ("tavily", "Tavily key", r"\b(tvly-(?:dev-)?[A-Za-z0-9]{32})(?![A-Za-z0-9])", _v_plain(3.8), "tvly-"),
    ("sentry", "Sentry token", r"\b(sntrys_[A-Za-z0-9+/=_\-]{60,})", _v_plain(4.0), "sntrys_"),
    ("sentry", "Sentry user token", r"\b(sntryu_[a-f0-9]{64})(?![a-f0-9])", _v_plain(3.0), "sntryu_"),
    ("grafana", "Grafana token", r"\b(glsa_[A-Za-z0-9]{32}_[a-f0-9]{8}|glc_[A-Za-z0-9+/]{32,400}={0,2})(?![A-Za-z0-9+/])",
     _v_plain(3.5), "glsa_ glc_"),
    ("newrelic", "New Relic key", r"\b(NRAK-[A-Z0-9]{27})(?![A-Z0-9])", _v_plain(3.5), "NRAK-"),
    ("dockerhub", "Docker Hub token", r"\b(dckr_pat_[A-Za-z0-9_\-]{27})(?![A-Za-z0-9_\-])", _v_plain(3.5), "dckr_pat_"),
    ("terraform", "Terraform Cloud token", r"\b([A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9_\-=]{60,70})(?![A-Za-z0-9_\-=])",
     _v_plain(3.5), ".atlasv1."),
    ("square", "Square token", r"\b(EAAA[A-Za-z0-9_\-]{60}|sq0csp-[A-Za-z0-9_\-]{43}|sq0atp-[A-Za-z0-9_\-]{22})(?![A-Za-z0-9_\-])",
     _v_plain(3.8), "EAAA sq0csp- sq0atp-"),
    ("facebook", "Facebook access token", r"\b(EAA[CGI][A-Za-z0-9]{100,})", _v_plain(4.0), "EAA"),
    ("mailchimp", "Mailchimp key", r"\b([a-f0-9]{32}-us[0-9]{1,2})(?![0-9a-z])", _v_plain(3.3), "-us"),
    ("azure", "Azure AD client secret", r"(?<![A-Za-z0-9_~.\-])([A-Za-z0-9_~.\-]{3}\dQ~[A-Za-z0-9_~.\-]{31,34})(?![A-Za-z0-9_~.\-])",
     _v_plain(3.8), "Q~"),
    ("rubygems", "RubyGems key", r"\b(rubygems_[a-f0-9]{48})(?![a-f0-9])", _v_plain(3.0), "rubygems_"),
    ("pulumi", "Pulumi token", r"\b(pul-[a-f0-9]{40})(?![a-f0-9])", _v_plain(3.0), "pul-"),
    ("flyio", "Fly.io token", r"\b(fo1_[A-Za-z0-9_\-]{43}|FlyV1 fm2_[A-Za-z0-9+/=_\-]{40,})", _v_plain(4.0), "fo1_ fm2_"),
    ("supabase", "Supabase key", r"\b(sbp_[a-f0-9]{40}|sb_secret_[A-Za-z0-9_\-]{30,})(?![A-Za-z0-9_\-])", _v_plain(3.0),
     "sbp_ sb_secret_"),
    ("figma", "Figma token", r"\b(figd_[A-Za-z0-9_\-]{40,})", _v_plain(4.0), "figd_"),
    ("mapbox", "Mapbox secret token", r"\b(sk\.eyJ[A-Za-z0-9_\-]{30,}\.[A-Za-z0-9_\-]{20,})", _v_plain(4.0), "sk.eyJ"),
    ("planetscale", "PlanetScale token", r"\b(pscale_(?:tkn|pw|oauth)_[A-Za-z0-9_\-.]{32,64})", _v_plain(3.8), "pscale_"),
    ("cloudflare", "Cloudflare origin CA key", r"\b(v1\.0-[a-f0-9]{24}-[a-f0-9]{146})(?![a-f0-9])", _v_plain(3.0), "v1.0-"),
]
_TOKENS = [(f, l, re.compile(rx), v, tuple(a.split())) for f, l, rx, v, a in _TOKENS]


# r39 install: the key breaks length ties by the text, so the alternation below is the same text under every PYTHONHASHSEED (key=len alone left equal-length anchors in set order: a different compiled pattern per interpreter)
_ALL_ANCHORS = sorted({a for _f, _l, _r, _v, anc in _TOKENS for a in anc if not a.startswith("low:")}, key=lambda a: (-len(a), a))
_ANCHOR_LIT = re.compile("|".join(re.escape(a) for a in _ALL_ANCHORS))


def _present_anchors(text):
    """For large texts, one pass collects every literal anchor present (instead of one substring scan per rule)."""
    if len(text) < 8192:
        return None
    return {a for a in _ALL_ANCHORS if a in text}


def _anchored(anchors, text, low, present=None):
    for a in anchors:
        if present is not None and not a.startswith("low:"):
            if a in present:
                return True
            continue
        if a.startswith("low:"):
            if a[4:] in low:
                return True
        elif a in text:
            return True
    return False
_ANCHOR_RE = re.compile(r"gh[pousr]_|github_pat_|npm_|gl(?:pat|dt|rt|cbt|ptt|soat|ft|imt|agent|oas|ffct)-|AKIA|ASIA|ABIA|ACCA|A3T|"
                        r"xox|xapp-|hooks\.slack|_live_|_test_|_prod_|whsec_|AIza|GOCSPX-|1//0|sk-|hf_|api_org_|pypi-|SG\.|SK[0-9a-f]|"
                        r"shp|do[por]_v1_|dp\.|hv[sb]\.|dapi|PMAK-|lin_api_|ntn_|secret_|key-|:AA|discord|"
                        r"AGE-SECRET|ATATT3|HRKU-|gsk_|r8_|pplx-|xai-|tvly-|sntry|glsa_|glc_|NRAK-|dckr_pat_|atlasv1|"
                        r"EAA|sq0|-us\d|Q~|rubygems_|pul-|fo1_|fm2_|sbp_|sb_secret_|figd_|pscale_|v1\.0-|"
                        r"PRIVATE KEY|PuTTY-User-Key|eyJ|://|\"kty\"|'kty'")


def _token_shaped(v):
    """The value has a vendor token's shape (decided, or cleared, by the format rule; S13 stays out of it)."""
    if not _ANCHOR_RE.search(v):
        return False
    for fam, label, rx, val, anc in _TOKENS:
        if not _anchored(anc, v, v.lower()):
            continue
        m = rx.search(v)
        if m and len(m.group(1)) >= len(v) - 2:
            return True
    return False


def _scan_tokens(text):
    """[(family, label, value, level, span)] for every vendor token literal that passes its gates."""
    out = []
    present = _present_anchors(text)
    if present is None and not _ANCHOR_RE.search(text):
        return out
    seen = set()
    low = text.lower() if ("iscord" in text or "ISCORD" in text or "ailgun" in text or "AILGUN" in text or
                           "wilio" in text or "WILIO" in text) else ""
    for fam, label, rx, val, anc in _TOKENS:
        if not _anchored(anc, text, low, present):
            continue
        for m in rx.finditer(text):
            v = m.group(1)
            if v in seen:
                continue
            try:
                lvl = val(m, text)
            except Exception:
                lvl = None
            if lvl:
                seen.add(v)
                out.append((fam, label, v, lvl, m.span(1)))
    return out


# --------------------------------------------------------------------------------------------------
# Private keys (S10), JWT (S11), URL credentials (S12)
# --------------------------------------------------------------------------------------------------
_PK_RE = re.compile(r"-----BEGIN ((?:[A-Z0-9]+ ){0,3})PRIVATE KEY(?: BLOCK)?-----")
_PK_END = re.compile(r"-----END [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----")


def _scan_pk(text):
    out = []
    if "PRIVATE KEY" in text:
        for m in _PK_RE.finditer(text):
            tail = text[m.end():m.end() + 12000]
            e = _PK_END.search(tail)
            body = tail[:e.start()] if e else tail[:4000]
            body = body.replace("\\n", "\n").replace("\\r", "")
            lines = [ln.strip().strip("\"',+") for ln in body.split("\n")]
            lines = [ln for ln in lines if ln and ":" not in ln]
            b64 = "".join(re.findall(r"[A-Za-z0-9+/=]", "".join(lines)))
            if len(b64) < 64:
                continue
            if re.search(r"\.\.\.|\u2026|<[^>]{0,40}>|REDACTED|(?i:xxxx)|(.)\1{19,}", body):
                continue
            if _entropy(b64) < 4.0:
                continue
            out.append(("private_key", (m.group(1) or "") + "private key", m.group(0), "deny", m.span()))
            break
    if "PuTTY-User-Key-File-" in text and "Private-Lines:" in text:
        m = _PUTTY_RE.search(text)
        if m and re.search(r"(?m)^PuTTY-User-Key-File-\d+:[ \t]*\S+", text):
            body = re.sub(r"\s", "", m.group(1))
            if len(body) >= 64 and _entropy(body) >= 4.0:
                out.append(("private_key", "PuTTY private key", "PuTTY-User-Key-File", "deny", m.span()))
    if "MII" in text or "MIG" in text or "MC4CAQAw" in text or "MHcCAQEE" in text or "b3BlbnNzaC1rZXktdjE" in text:
        for m in _DER_RUN.finditer(text):
            run = m.group(0)
            if _der_private(run):
                out.append(("private_key", "private key (base64 DER, no PEM header)", run[:40], "deny", m.span()))
                break
    if "<RSAKeyValue>" in text or "<RSAKeyPair>" in text:
        m = re.search(r"<(?:D|DP|InverseQ)>\s*([A-Za-z0-9+/=]{64,})\s*</(?:D|DP|InverseQ)>", text)
        if m and _entropy(m.group(1)) >= 4.0 and not re.search(r"\.\.\.|(?i:xxxx)", m.group(1)):
            out.append(("private_key", "RSA private key (XML)", m.group(1), "deny", m.span(1)))
    if "kty" in text:
        m = re.search(r"[\"']d[\"']\s*:\s*[\"']([A-Za-z0-9_\-]{32,})[\"']", text)
        if m and re.search(r"[\"']kty[\"']\s*:\s*[\"'](?:RSA|EC|OKP)[\"']", text) and _entropy(m.group(1)) >= 4.0:
            out.append(("private_key", "private JWK", m.group(1), "deny", m.span(1)))
    return out


_DER_RUN = re.compile(r"(?<![A-Za-z0-9+/])(?:MI[A-Za-z0-9+/]{2}|MC4CAQAw|MHcCAQEE|MIGHAgEA|MIG2AgEA|MIGkAgEB|b3BlbnNzaC1rZXktdjE)"
                      r"[A-Za-z0-9+/]{50,}={0,2}")


def _der_private(run):
    """A base64 run that decodes to a PKCS#1 / PKCS#8 / SEC1 private key, or an OpenSSH private key blob."""
    if run.startswith("b3BlbnNzaC1rZXktdjE"):
        return len(run) >= 200 and _entropy(run) >= 4.5
    try:
        b = base64.b64decode(run[:64] + "=" * (-len(run[:64]) % 4))
    except Exception:
        return False
    if len(b) < 12 or b[0] != 0x30:
        return False
    i = 2 if b[1] < 0x80 else 2 + (b[1] & 0x7f)
    tail = b[i:i + 6]
    if tail[:3] == b"\x02\x01\x00" and tail[3:4] in (b"\x30", b"\x02"):    # PKCS#8 (AlgorithmIdentifier) / PKCS#1 (n)
        return len(run) >= 64 and _entropy(run) >= 4.5
    if tail[:3] == b"\x02\x01\x01" and tail[3:4] == b"\x04":                # SEC1 EC private key
        return len(run) >= 64 and _entropy(run) >= 4.5
    return False


_PUTTY_RE = re.compile(r"(?m)^Private-Lines:[ \t]*\d+[ \t]*\r?\n((?:[A-Za-z0-9+/=]{16,}[ \t]*\r?\n?){1,64})")
_JWT_RE = re.compile(r"(?<![A-Za-z0-9_\-])(eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.([A-Za-z0-9_\-]*))")


def _b64url_json(seg):
    try:
        raw = base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4))
        return json.loads(raw.decode("utf-8"))
    except Exception:
        return None


def _scan_jwt(text):
    out = []
    if "eyJ" not in text:
        return out
    for m in _JWT_RE.finditer(text):
        tok, sig = m.group(1), m.group(2)
        h, p, _s = tok.split(".", 2)
        hdr, pay = _b64url_json(h), _b64url_json(p)
        if isinstance(hdr, dict) and "alg" in hdr and not isinstance(pay, dict) and \
                str(hdr.get("alg", "")).lower() != "none" and len(tok) >= 40:
            # round 4 (RFC 7515 compact form): a JOSE header with an alg is a token whatever its payload decodes to
            out.append(("jwt", "JSON Web Token (round 4: any payload)", tok, "ask", m.span(1)))
            continue
        if not isinstance(hdr, dict) or "alg" not in hdr or not isinstance(pay, dict):
            continue
        if str(hdr.get("alg", "")).lower() == "none" or not sig:
            continue
        if str(pay.get("sub")) == "1234567890" and pay.get("name") == "John Doe":
            continue
        if str(pay.get("role", "")).lower() == "anon" or _is_placeholder(json.dumps(pay)[:200].replace("...", "")) and \
                re.search(r"(?i)example|dummy|fake|sample", json.dumps(pay)):
            continue
        strong = len(sig) >= 32 and _entropy(sig) >= 4.0
        claims = any(k in pay for k in ("iss", "aud", "exp")) or (
            "sub" in pay and str(pay.get("sub")) not in ("1234567890", "user", "test", "123"))
        lvl = "deny" if strong and claims else "ask"
        out.append(("jwt", "JSON Web Token", tok, lvl, m.span(1)))
    return out


_URLCRED_RE = re.compile(r"\b([a-zA-Z][a-zA-Z0-9+.\-]{1,24})://([^\s:/@'\"`<>{}]{0,64}(?:@[A-Za-z0-9.\-]{3,64})?):([^\s/@'\"`<>]{1,128})@"
                         r"([^\s/:'\"`<>?#,;]+)")
_LOCAL_HOST = re.compile(r"(?i)^(?:localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|\[?::1\]?|host\.docker\.internal|db|database|"
                         r"postgres|postgresql|mysql|mariadb|redis|mongo|mongodb|rabbitmq|rabbit|broker|cache|minio|"
                         r"[a-z0-9\-]+\.(?:local|localhost|test|example|internal\.test|invalid))$")


def _scan_urlcred(text):
    out = []
    if "://" not in text or "@" not in text:
        return out
    for m in _URLCRED_RE.finditer(text):
        scheme, user, pw, host = m.groups()
        if "@" in user and not _r30_forms_on():
            continue            # ROUND 30 switch off: an e-mail address as the user name of a URL is not read (r26's reading)
        if scheme.lower() in ("http", "https") and not user:
            continue
        if _is_reference(pw) or _is_placeholder(pw):
            continue
        if pw.lower() in (user.lower(), "pass", "password", "secret", "changeme"):
            continue
        ok, strong = _value_floor(pw, True)
        h = host.split(":")[0]
        if not ok and _nonword_literal(pw):
            # round 4 (CWE-798, RFC 3986 userinfo): a password that is not a word opens that server, local or not;
            # ordinary examples put words there (foo:bar, user1:pwd1, user:password)
            out.append(("url_credential", "a password that is not a word inside a " + scheme + " URL", pw, "ask", m.span(3)))
            continue
        if len(pw) < 6:
            continue
        if not ok:
            # secrets2: a short, plain password still opens a server that is not on this machine (hunter42x@db.prod)
            if not _LOCAL_HOST.match(h) and not _DOC_HOST.match(h) and _plain_pw(pw):
                out.append(("url_credential", "a password inside a " + scheme + " URL", pw, "ask", m.span(3)))
            continue
        if _LOCAL_HOST.match(h):
            lvl = "ask" if strong else None
        else:
            lvl = "deny"
        if lvl:
            out.append(("url_credential", "a password inside a " + scheme + " URL", pw, lvl, m.span(3)))
    return out



# round 4: a credential passed to a setter, obj.setJwtSecretKey("x") / setPassword('x') (Java/Kotlin/JS bean style)
_SETTER_RE = re.compile(r"""\.set(?P<name>[A-Z]\w{2,40})\(\s*(?P<val>["'][^"'\n]{1,256}["'])\s*[,)]""")

# round 4 (CWE-598, sensitive data in a query string): ?access_token=<value>, &refreshToken=, #oauth_token=, ?secret=
_QCRED_RE = re.compile(r"[?&#;](?P<name>[A-Za-z][\w\-]{1,40})=(?P<val>[^&#\s\"'<>\\)\]]{8,256})")


def _scan_query_creds(text):
    out = []
    low = text[:200000].lower()
    if "%3d" in low and ("%26" in low or "oauth" in low):
        try:
            from urllib.parse import unquote
            text = text + "\n" + unquote(unquote(text[:200000]))     # RFC 5849 base strings encode twice
        except Exception:
            pass
    if "=" not in text or not any(c in text for c in "?&#"):
        return out
    for k, m in enumerate(_QCRED_RE.finditer(text)):
        if k > 400:
            break
        name, v = m.group("name"), m.group("val")
        cls, _ = _name_class(name)
        if not cls and name.lower() not in ("token", "access_token", "oauth_token", "auth_token", "secret", "apikey", "api_key"):
            continue
        if _HASH_WORD.search(name) or _is_reference(v) or _is_placeholder(v) or "..." in v or "%s" in v:
            continue
        if re.search(r"(?i)(?:@|%40)[\w\-]+\.[a-z]", v):
            continue        # an account email (X-Goog-Credential=bot%40p.iam...), an identifier, not the secret
        if re.fullmatch(r"[a-z]+(?:[_\-][a-z]+)*\d{0,3}", v):      # a word or words: imaginary_access_token, ftoken123
            continue
        ok, strong = _value_floor(v, cls == "pw")
        hexlong = bool(re.fullmatch(r"[0-9a-fA-F]{32,}", v))
        if ok or hexlong or _nonword_literal(v) or (cls != "pw" and _short_random(v)):
            out.append(("url_credential", "a credential in the %s query parameter of a URL" % name, v, "ask", m.span("val")))
    return out

_DOC_HOST = re.compile(r"(?i)^(?:(?:[a-z0-9\-]+\.)*example\.(?:com|org|net)|host|hostname|server|your[\w\-.]*|my[\w\-]*host|"
                       r"<[^>]*>|\{[^}]*\}|x+|db-host|dbhost|ip|ip-address|domain|domain\.com|company\.com|acme\.com)$")


def _plain_pw(v):
    """A short password a person chose: 8+ characters, letters and digits, not a bare word+year, a reference or a
    placeholder."""
    if not (8 <= len(v) <= 64) or re.search(r"\s", v) or _is_reference(v) or _is_placeholder(v):
        return False
    if _classes(v) >= 3:
        return True
    return bool(re.search(r"[A-Za-z]", v) and re.search(r"\d", v) and _entropy(v) >= 2.5 and
                not re.fullmatch(r"(?i)[a-z]+\d{1,4}|\d+[a-z]+", v))


# secrets2: Key=Value connection strings (JDBC query and property forms, ADO.NET, ODBC, Azure Storage / Service Bus,
# Azure SAS URLs). The value of a password-like key is judged like a URL password; account keys must be base64.
_CONN_CTX = re.compile(r"(?i)jdbc:|odbc|://[^\s?]*\?|\b(?:server|data source|host|hostname|addr|address|network address|"
                       r"endpoint|defaultendpointsprotocol|driver|database|initial catalog|user id|userid|uid|accountname|"
                       r"sharedaccesskeyname|provider)\s*=")
_CONN_RE = re.compile(r"(?i)(?:^|[?&;\s\"'`{(,])(?P<name>password|pwd|passwd|accountkey|sharedaccesskey|sig)\s*=\s*"
                      r"(?P<val>[^&;\"'`\s<>{}()\[\],]{1,512})(?![(\[])")


def _scan_connparams(text):
    out = []
    low = text[:600000].lower()
    if not any(k in low for k in ("password", "pwd", "passwd", "accountkey", "sharedaccesskey", "sig=")):
        return out
    for m in _CONN_RE.finditer(text):
        name, v = m.group("name").lower(), m.group("val")
        ctx = text[max(0, m.start() - 400):m.start() + 1]
        if not _CONN_CTX.search(ctx):
            continue
        if _is_reference(v) or "%" in v[:1] or v.endswith("%") or "${" in v or _is_placeholder(v) or v in _DOC_VALUES:
            continue
        if _IDENT_EXPR.search(v) or re.fullmatch(r"[A-Za-z_][A-Za-z_.]*", v) or _HASHED_RE.match(v):   # passwd=self.passwd
            continue
        hostm = re.search(r"(?i)(?:server|data source|host|hostname|addr|address|network address)\s*=\s*([^;,\s\"']+)|"
                          r"jdbc:[a-z0-9]+:(?:thin:@)?//([^/:;?\s\"']+)|://(?:[^@/\s]*@)?([^/:;?\s\"']+)", ctx)
        host = next((g for g in (hostm.groups() if hostm else ()) if g), "").lower().strip("[]")
        local = bool(host) and (host in (".", "(local)", "(localdb)") or host.startswith("(localdb)") or
                                bool(_LOCAL_HOST.match(host)) or bool(_DOC_HOST.match(host)))
        if name in ("accountkey", "sharedaccesskey"):
            body = v.rstrip("=")
            if len(body) < 40 or not re.fullmatch(r"[A-Za-z0-9+/]+", body) or _entropy(body) < 4.0:
                continue
            out.append(("url_credential", "an Azure " + ("storage account key" if name == "accountkey" else
                                                          "shared access key") + " in a connection string", v, "deny", m.span(2)))
            continue
        if name == "sig":
            if not re.search(r"(?i)[?&]sv=", ctx + text[m.start():m.start() + 300]):
                continue
            body = re.sub(r"%[0-9A-Fa-f]{2}", "", v)
            if len(body) < 30 or _entropy(body) < 4.0:
                continue
            out.append(("url_credential", "an Azure SAS signature in a URL", v, "deny", m.span(2)))
            continue
        if len(v) < 6 or v.lower() in ("password", "pass", "secret", "changeme", "true", "false"):
            continue
        ok, strong = _value_floor(v, True)
        if local:
            lvl = "ask" if ok and strong else None
        elif ok:
            lvl = "deny"
        else:
            lvl = "ask" if _plain_pw(v) else None
        if lvl:
            out.append(("url_credential", "a password inside a connection string", v, lvl, m.span(2)))
    return out


# --------------------------------------------------------------------------------------------------
# Generic hard-coded credential (S13)
# --------------------------------------------------------------------------------------------------
_STEM_RE = re.compile(r"(?i)pass|pwd|secret|token|key|auth|cred|dsn|bearer|conn")
_ASSIGN_RE = re.compile(
    r"""(?P<name>["'`]?[A-Za-z_@$][A-Za-z0-9_.\-$>]{0,80}["'`]?|\[["'][A-Za-z0-9_.\-]{1,80}["']\])"""
    r"""\s*(?P<op>:=|=>|\?=|\|\|=|=|:(?!:)|,)\s*(?:!!str\s+)?"""
    r"""(?P<val>(?:[bBrRuUfFL@]{1,2})?"(?:[^"\\\n]|\\.){0,512}"|(?:[bBrRuUfFL@]{1,2})?'(?:[^'\\\n]|\\.){0,512}'|"""
    r"""`[^`\n]{0,512}`|[^\s"'`,;)}\]<>]{1,512})""")
_XML_RE = re.compile(r"<(?P<name>[A-Za-z_][\w.\-]{0,60})>(?P<val>[^<\s]{1,512})</(?P=name)>")
_KV_ATTR_RE = re.compile(r"""(?i)\b(?:key|name)\s*=\s*["'](?P<name>[^"']{1,80})["']\s+value\s*=\s*["'](?P<val>[^"']{1,512})["']""")
_NETRC_RE = re.compile(r"\bmachine\s+\S+\s+login\s+\S+\s+(?P<name>password)\s+(?P<val>\S{6,256})")
_PROSE_RE = re.compile(r"(?i)\b(?P<name>api[ _\-]?key|secret[ _\-]?key|access[ _\-]?key|access[ _\-]?token|auth[ _\-]?token|"
                       r"bearer[ _\-]?token|api[ _\-]?token|password|passphrase|secret|token|private[ _\-]?key|"
                       r"client[ _\-]?secret)(?:\s+(?:is|was|=))?\s*[:=]\s*[`'\"]?"
                       r"(?P<val>[A-Za-z0-9_\-+/=.!@#$%^&*~]{8,256})")
# secrets2: C/C++/ObjC `#define NAME "value"` and the legacy Dockerfile `ENV NAME value` form
_DEFINE_RE = re.compile(r"""^\s*(?:#\s*define|ENV|ARG)\s+(?P<name>[A-Za-z_]\w{0,80})\s+(?P<val>@?"(?:[^"\\\n]|\\.){0,512}"|[^\s"=]{6,512})\s*$""")
# secrets2: typed declarations (Rust/TS/Kotlin/Swift `NAME: Type = "v"`, Go `var name string = "v"`)
_TYPED_RE = re.compile(r"""(?P<name>[A-Za-z_][\w]{0,80})\s*(?::\s*&?(?:'static\s+)?[A-Za-z_][\w<>\[\]?.]{0,30}|"""
                       r"""\s+(?:string|\[\]byte|String|str|&str))\s*=\s*"""
                       r"""(?P<val>(?:[bB])?"(?:[^"\\\n]|\\.){0,512}"|'(?:[^'\\\n]|\\.){0,512}')""")
# secrets2: "the password for prod is X", "API key for the staging account: X" (a value handed over in a message)
_PROSE2_RE = re.compile(r"(?i)\b(?P<name>password|passcode|passphrase|api[ _\-]?key|access[ _\-]?token|token|secret)\s+"
                        r"(?:(?:for|to|of|on)\s+[\w.\-@/ ]{1,40}?\s+)?(?:is|was|=|:)\s*(?:now\s+|still\s+)?[`'\"]?"
                        r"(?P<val>[A-Za-z0-9_\-+/=.!@#$%^&*~]{8,256})(?=[`'\"]?(?:[\s.,;!?)]|$))")
_HEADER_RE = re.compile(r"(?i)\b(?P<name>authorization|proxy-authorization|x-api-key|api-key|x-auth-token|private-token|"
                        r"x-access-token|x-apikey|apikey|x-goog-api-key|ocp-apim-subscription-key|"
                        r"x-[a-z0-9\-]{0,30}(?:token|api-key|apikey|secret|auth-key))\s*:\s*"
                        r"(?:(?P<scheme>bearer|token|basic|apikey|key)\s+)?(?P<val>[A-Za-z0-9_\-+/=.~]{12,512})")

_NOT_LAST = {"id", "ids", "name", "names", "type", "types", "url", "urls", "uri", "uris", "endpoint", "endpoints", "file",
             "files", "path", "paths", "dir", "directory", "length", "len", "size", "count", "field", "fields", "label",
             "placeholder", "hint", "regex", "regexp", "re", "pattern", "patterns", "header", "headers", "param", "params",
             "prefix", "suffix", "format", "policy", "rotation", "expiry", "expires", "expiration", "ttl", "version",
             "mode", "enabled", "enable", "disabled", "required", "hash", "hashed", "digest", "algorithm", "alg", "algo",
             "scheme", "store", "provider", "manager", "location", "ref", "reference", "arn", "kind", "class", "max",
             "min", "timeout", "index", "idx", "column", "col", "env", "var", "variable", "source", "input", "output",
             "button", "form", "error", "errors", "message", "msg", "text", "title", "description", "desc", "status",
             "state", "valid", "validation", "validator", "strength", "rule", "rules", "mask", "masked", "visible",
             "visibility", "toggle", "icon", "link", "help", "limit", "date", "time", "created", "updated", "expired",
             "expire", "expires", "fingerprint", "checksum", "uuid", "guid", "sha", "md5", "lifetime", "duration",
             "interval", "number", "num", "bits", "bytes", "cache", "folder", "usage", "used", "count", "list",
             "map", "dict", "set", "flag", "flags", "option", "options", "config", "settings", "callback", "handler",
             "fn", "func", "function", "method", "cls", "schema", "spec", "parser", "lexer", "encoder", "decoder",
             "class", "service", "client", "factory", "builder", "helper", "util", "utils", "mixin", "view", "page",
             "component", "screen", "modal", "dialog", "route", "routes", "tag", "tags", "len",
             "start", "end", "pos", "position", "offset", "kwargs", "args", "arg", "attr", "attribute", "prop",
             "property", "len", "salt", "iv", "nonce", "seed", "alias", "user", "username", "login", "email",
             "account", "owner", "issuer", "audience", "subject", "scope", "scopes", "region", "host", "port",
             "domain", "server", "db", "database", "table", "bucket", "queue", "topic", "channel", "group",
             "role", "roles", "permission", "permissions", "level", "env", "environment", "stage", "kms",
             "encrypted", "encryption", "ciphertext", "cipher", "plain", "public", "pub", "publishable"}
_NOT_NAMES = {"keyboard", "keyword", "keywords", "monkey", "tokenizer", "tokens", "csrftoken", "xsrftoken", "csrf",
              "publickey", "publishablekey", "pubkey", "primarykey", "foreignkey", "sortkey", "partitionkey", "cachekey",
              "idempotencykey", "apiversion", "author", "authority", "authors", "nexttoken", "pagetoken",
              "continuationtoken", "paginationtoken", "cursortoken", "maxtokens", "tokentype", "tokencount",
              "accesskeyid", "keyid", "secretname", "secretref", "secretkeyref", "hashkey", "rangekey",
              "passwordconfirmation", "confirmpassword", "authtype", "authmethod", "authmode", "authscheme",
              "authprovider", "authdomain", "auth", "key", "token", "pass", "pwd", "tokenendpoint", "tokenurl",
              "authurl", "authorizationurl", "passwordreset", "resetpassword", "forgotpassword", "newpassword",
              "oldpassword", "currentpassword", "passwordhash", "passwordhasher", "passwordfield", "passwordinput",
              "secretkeyfile", "keyfile", "keypath", "tokenfile", "keypair", "keystore", "keyring", "keychain",
              "keytab", "keyvault", "secretsmanager", "secretmanager", "sessiontoken", "maxinputtokens",
              "maxoutputtokens", "inputtokens", "outputtokens", "completiontokens", "prompttokens", "totaltokens",
              "tokenlimit", "authorization", "authenticated", "authenticate", "authenticator", "authentication",
              "authorize", "authorized", "credentialsprovider", "credentialprovider", "usecredentials",
              "withcredentials", "requirepassword", "haspassword", "showpassword", "keyspace", "keyset",
              "keycode", "keydown", "keyup", "keypress", "hotkey", "shortcutkey", "apikeyheader", "apikeyname",
              "tokenizerclass"}
_STRONG_LAST = {"password", "passwd", "passphrase", "secret", "secrets", "token", "apikey", "credential", "credentials",
                "creds", "bearer", "dsn", "privatekey", "pwd", "pass", "auth", "secretkey", "accesskey", "authkey"}
_KEY_QUAL = {"api", "access", "secret", "private", "signing", "sign", "encryption", "encrypt", "master", "session",
             "auth", "client", "app", "consumer", "license", "licence", "service", "account", "admin", "shared", "hmac",
             "jwt", "webhook", "root", "crypt", "crypto", "aes", "enc", "decryption", "gpg", "ssh", "rsa", "write",
             "deploy", "integration", "server", "subscription", "ingest", "ingestion", "management", "mgmt", "sdk",
             "live", "prod", "production", "master", "dev", "x"}
_VENDOR = {"aws", "amazon", "stripe", "github", "gh", "gitlab", "slack", "openai", "anthropic", "claude", "google", "gcp",
           "gemini", "firebase", "azure", "twilio", "sendgrid", "mailgun", "mailchimp", "heroku", "digitalocean", "do",
           "doppler", "vault", "databricks", "postman", "linear", "notion", "telegram", "discord", "shopify", "square",
           "paypal", "braintree", "plaid", "algolia", "sentry", "datadog", "dd", "newrelic", "pagerduty", "okta",
           "auth0", "cloudflare", "cf", "vercel", "netlify", "supabase", "pinecone", "huggingface", "hf", "replicate",
           "cohere", "mistral", "groq", "perplexity", "pplx", "deepseek", "together", "openrouter", "npm", "pypi",
           "docker", "dockerhub", "jira", "atlassian", "confluence", "bitbucket", "circleci", "travis", "codecov",
           "snyk", "sonar", "mapbox", "segment", "mixpanel", "amplitude", "intercom", "zendesk", "hubspot",
           "salesforce", "facebook", "fb", "instagram", "twitter", "linkedin", "dropbox", "box", "figma", "airtable",
           "contentful", "sanity", "mongo", "mongodb", "redis", "postgres", "pg", "mysql", "elastic", "algolia",
           "jwt", "oauth", "smtp", "ses", "s3", "rds", "xai", "tavily", "elevenlabs", "resend", "postmark",
           "clerk", "lemonsqueezy", "paddle", "razorpay", "coinbase", "binance", "infura", "alchemy", "etherscan"}


def _name_class(raw):
    """-> None (not a credential name) | 'pw' (password-type) | 'key' (key/token/secret-type), and vendorish flag."""
    name = raw.strip("\"'`$@[]{}: ")
    if not name:
        return None, False
    last = re.split(r"[.\[\]>]|->", name)
    last = [x for x in last if x]
    if not last:
        return None, False
    last = last[-1].strip("\"'")
    words = _segments(last)
    if not words:
        return None, False
    joined = "".join(words)
    if joined in _NOT_NAMES or (len(words) == 1 and joined in ("key", "pass", "auth")):
        return None, False
    if words[-1] in _NOT_LAST or words[-1] == "keys":
        return None, False
    if words[-1] in ("public", "publishable", "pub") or "public" in words or "publishable" in words:
        return None, False
    vendorish = any(w in _VENDOR for w in words)
    pw = joined.endswith(("password", "passwd", "passphrase", "pwd")) or words[-1] == "pass"
    if pw:
        return "pw", vendorish
    if words[-1] in _STRONG_LAST or joined.endswith(("secret", "token", "apikey", "accesskey", "secretkey",
                                                     "privatekey", "signingkey", "encryptionkey", "masterkey",
                                                     "sessionkey", "clientsecret", "authtoken", "accesstoken",
                                                     "refreshtoken", "connectionstring", "connstr", "credentials", "secretkeybase",
                                                     "webhooksecret", "appsecret", "consumersecret")):
        if words[-1] == "token" and len(words) >= 2 and words[-2] in ("next", "page", "continuation", "cursor",
                                                                      "pagination", "csrf", "xsrf", "max", "id",
                                                                      "reset", "verification", "invite", "unsubscribe",
                                                                      "cancel", "cancellation"):
            return None, False
        return "key", vendorish
    if words[-1] == "key" and len(words) >= 2 and (words[-2] in _KEY_QUAL or words[-2] in _VENDOR):
        return "key", vendorish
    if words[-1] == "key" and len(words) >= 2 and last.isupper() and words[-2] not in (
            "public", "publishable", "primary", "foreign", "sort", "partition", "cache", "idempotency", "hash",
            "range", "row", "map", "registry", "kms", "license"):
        return "key", vendorish
    if words[-1] == "string" and joined.endswith("connectionstring"):
        return "key", vendorish
    return None, False


_REF_RE = re.compile(r"\$\{|\$\(|\{\{|\}\}|%\(|<%|#\{|^\$[A-Za-z_{]|^%[A-Za-z_]+%$|^<[^>]*>$|^\[[^\]]*\]$|^@[A-Za-z_]+@$|"
                     r"\{\d*\}|(?i:\benv\(|getenv|environ|process\.env|ENV\[|System\.getenv|os\.Getenv|"
                     r"secretsmanager|secretmanager|keyvault|ssm:|^vault:|^op://|^arn:aws|^projects/[^/]+/secrets/|"
                     r"^!Ref|^!Sub|^!GetAtt|^file:|^env:|^secret:|^ref\+|^awssm|^gcpsm|^sops|^ENC\[)")
_IDENT_EXPR = re.compile(r"^[A-Za-z_$][\w$]*(?:(?:\.|->|::)[A-Za-z_$][\w$]*)+$|^[A-Za-z_$][\w$.]*\s*[\(\[]|^new\s|^await\s|"
                         r"^\w+\s*\(")
_HASH_WORD = re.compile(r"(?i)sha|md5|hash|digest|checksum|etag|commit|\brev\b|revision|integrity|fingerprint|nonce|salt|"
                        r"uuid|guid|sum\b|crc|signature|cid\b|object_?id|blob|tree|hmac.*test|test.*vector")
_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


def _random_letters(v):
    """A letters-only value that is random, not words: long, high entropy, upper and lower case well mixed."""
    if len(v) < 24 or _entropy(v) < 4.2:
        return False
    up = sum(1 for c in v if c.isupper()) / float(len(v))
    return 0.25 <= up <= 0.75 and not _has_stopword(v)


def _path_like(v):
    """path/to/file, ./x/y.pem, ~/.config/app: separators with word-like segments (base64 has long mixed segments)."""
    if "/" not in v or not re.fullmatch(r"[~.]?/?(?:[A-Za-z0-9_.\-~]+/)+[A-Za-z0-9_.\-~]*", v):
        return False
    for seg in v.split("/"):
        if len(seg) >= 16 and re.search(r"[A-Z]", seg) and re.search(r"[a-z]", seg) and re.search(r"\d", seg):
            return False
    return True


def _word_or_path(v):
    """Identifier words (api_key_string), file paths, @file references, KEY=VALUE pairs, URLs: not a literal secret."""
    return bool((re.fullmatch(r"[A-Za-z_.\-]+", v) and not _random_letters(v)) or
                re.fullmatch(r"[a-z]+(?:[_\-][a-z0-9]+)+", v) or
                v.startswith("@") or _path_like(v) or
                re.search(r"=[^=]", v) or re.match(r"(?i)^[a-z][a-z0-9+.\-]*://", v))


def _is_reference(v):
    return bool(_REF_RE.search(v))


def _value_floor(v, pw):
    """Stage D floors: -> (passes, strong)."""
    n = len(v)
    H = _entropy(v)
    cls = _classes(v)
    if re.fullmatch(r"[0-9a-fA-F]+", v):
        if n < 20 or H < 3.0 or not re.search(r"[0-9]", v) or not re.search(r"[a-fA-F]", v):
            return False, False
        return True, n >= 32 and H >= 3.5
    if pw:
        if n < 8 or H < 2.8:
            return False, False
        if cls < 3 and not (n >= 12 and cls >= 2 and H >= 3.6):
            return False, False
        return True, n >= 12 and H >= 3.3 and cls >= 3
    if n < 16 or cls < 2:
        return False, False
    floor = min(3.6, math.log2(n) - 0.65)
    if H < floor:
        return False, False
    return True, (n >= 24 and H >= 4.2) or (n >= 32 and H >= 4.0)


def _clean_val(raw):
    v = raw.strip()
    quoted = False
    for _ in range(2):
        m = re.match(r"^(?:[bBrRuUfFL@]{1,2})?([\"'`])(.*)\1$", v, re.S)
        if not m:
            break
        v, quoted = m.group(2), True
    else:
        v = v.rstrip(",;)}]")
    return v, quoted


def _assign_iter(line):
    """_ASSIGN_RE matches; after a comma pair ('a', 'b') the value may itself be the next pair's name."""
    pos, n = 0, 0
    while n < 64:
        m = _ASSIGN_RE.search(line, pos)
        if not m:
            return
        n += 1
        yield m
        pos = m.start("val") if m.group("op") == "," else m.end()
        if pos <= m.start():
            pos = m.start() + 1


def _generic_candidates(text, path, mode):
    """Yield (name, value, quoted, line) for credential-named assignments."""
    if not _STEM_RE.search(text):
        return
    ext = _ext(path)
    code = ext in _CODE_EXT
    seen = set()
    pos = 0
    n = len(text)
    for sm in _STEM_RE.finditer(text):
        if sm.start() < pos:
            continue
        ls = text.rfind("\n", 0, sm.start()) + 1
        le = text.find("\n", sm.end())
        le = n if le < 0 else le
        pos = le
        line = text[ls:le]
        if len(line) > 2000:
            ws = sum(1 for c in line[:4000] if c.isspace())
            if ws < 0.02 * min(len(line), 4000):
                continue
            line = line[:8000]
        for rx in (_ASSIGN_RE, _XML_RE, _KV_ATTR_RE, _PROSE_RE, _HEADER_RE, _NETRC_RE, _TYPED_RE, _PROSE2_RE, _DEFINE_RE,
                   _SETTER_RE):
            for m in (_assign_iter(line) if rx is _ASSIGN_RE else rx.finditer(line)):
                name, rawv = m.group("name"), m.group("val")
                if rx is _ASSIGN_RE and m.group("op") == "," and not re.match(r"^[\"']", name):
                    continue
                v, quoted = _clean_val(rawv)
                if rx is _ASSIGN_RE and not quoted and code and mode == "file":
                    continue
                if rx is _HEADER_RE:
                    sch = (m.group("scheme") or "").lower()
                    if sch == "basic":
                        try:
                            dec = base64.b64decode(v + "=" * (-len(v) % 4)).decode("utf-8")
                            if ":" in dec:
                                v, name = dec.split(":", 1)[1], "password"
                        except Exception:
                            pass
                    else:
                        name = "bearer_token" if sch in ("bearer", "token") or "auth" in name.lower() else "api_key"
                if rx is _PROSE_RE or rx is _PROSE2_RE:
                    name = re.sub(r"[ \-]", "_", name)
                key = (name, v)
                if key in seen:
                    continue
                seen.add(key)
                yield name, v, quoted, line


_NETRC_ML = re.compile(r"\bmachine\s+(?P<host>\S+)(?:\s+(?:login|account|port)\s+\S+){0,3}\s+password\s+(?P<val>\S{6,256})")
_PGPASS_PATH = re.compile(r"(?i)(?:^|/|\.|_|-)pgpass(?:\.txt|\.conf)?$")
_PGPASS_LINE = re.compile(r"(?m)^(?P<host>[^:#\s]+):(?:\d+|\*):[^:\s]+:[^:\s]+:(?P<val>\S{1,256})$")
_BUNDLE_RE = re.compile(r"(?m)^\s*(?P<name>BUNDLE_[A-Z0-9_]*__[A-Z0-9_]+)\s*[:=]\s*[\"']?(?P<user>[^:\"'\s]+):(?P<val>[^\"'\s]+)[\"']?\s*$")
_MNEMONIC_RE = re.compile(r"(?i)\b(?P<name>[\w]*(?:mnemonic|seed[_\- ]?phrase|recovery[_\- ]?phrase|secret[_\- ]?phrase|"
                          r"seed[_\- ]?words|wallet[_\- ]?seed|backup[_\- ]?phrase)[\w]*)[\"'`]?\s*(?::|=|=>|:=)\s*[\"'`]"
                          r"(?P<val>(?:[a-z]{3,8}[ \t]+){11,23}[a-z]{3,8})[\"'`]")
_MNEMONIC_DOC = ("abandon abandon", "legal winner thank year", "letter advice cage absurd", "zoo zoo zoo", "test test test",
                 "word word word", "one two three")
# secrets2: a password passed positionally to a login / basic-auth / connection call, a Go-style DSN, SQL DDL, redis.conf
_CALL_CRED_RE = re.compile(r"""(?:(?:\.login|\.auth|\bHTTPBasicAuth|\bHTTPDigestAuth|\bBasicAuth|\bNetworkCredential|"""
                           r"""\bUsernamePasswordCredentials|\bPasswordCredential|\bPasswordAuthentication|\.setBasicAuth|"""
                           r"""\.authenticate)\s*\(|\bbasic_?auth\s*[:=]\s*\(|\bauth\s*[:=]\s*[(\[])\s*"""
                           r"""(?:[^,()\n]{1,80}),\s*(?P<q>["'])(?P<val>[^"'\n]{6,128})(?P=q)\s*[)\],]""")
_GETCONN_RE = re.compile(r"""\b(?:getConnection|pymysql\.connect|MySQLdb\.connect|psycopg2?\.connect|cx_Oracle\.connect|"""
                         r"""oracledb\.connect|ibm_db\.connect)\s*\(\s*[^,()\n]{1,200},\s*[^,()\n]{1,80},\s*"""
                         r"""(?P<q>["'])(?P<val>[^"'\n]{6,128})(?P=q)""")
_GODSN_RE = re.compile(r"""["'`][\w.\-]{1,64}:(?P<val>[^@"'`\s/]{6,128})@(?:tcp|unix|udp)\((?P<host>[^)"'`]{0,128})\)""")
_SQLPW_RE = re.compile(r"""(?i)\b(?:with\s+(?:encrypted\s+|unencrypted\s+)?password|identified\s+(?:with\s+\w+\s+)?by|"""
                       r"""set\s+password(?:\s+for\s+\S+)?\s*=|"""
                       # round 4: PostgreSQL CREATE/ALTER ROLE|USER name [WITH] option ... [ENCRYPTED] PASSWORD 'x' (options in
                       # any order, docs: sql-createrole), and MySQL IDENTIFIED BY "x" (double quotes, ANSI_QUOTES off)
                       r"""(?:create|alter)\s+(?:role|user)\s+[^;\n]{0,160}?\b(?:encrypted\s+)?password)\s*"""
                       r"""(?:password\s*\(\s*)?(?P<q>['"])(?P<val>(?:(?!(?P=q))[^\n]){4,128})(?P=q)""")      # ROUND 30: the value may hold the OTHER quote ("5q'jK3d7ca")
_CONFPW_RE = re.compile(r"""(?m)^\s*(?:requirepass|masterauth|rpcpassword|auth_pass)\s+["']?(?P<val>[^\s"'#]{6,256})""")
_CRED_GATE = {"a password passed to a login call": ("login", "auth", "credential"),
              "a password passed to a connect call": ("getconnection", ".connect("),
              "a password inside a DSN": ("@tcp(", "@unix(", "@udp("),
              "a password in a SQL statement": ("password '", "password'", "password(", "identified", "set password"),
              "a password in a server config": ("requirepass", "masterauth", "rpcpassword", "auth_pass")}


def _gated_iter(rx, text, low, gates):
    """rx matches only in windows around each gate literal (a whole-text scan of a long file costs ~10 ms)."""
    n = len(low)
    last = -1
    hits = []
    for g in gates:
        i = low.find(g)
        while i >= 0 and len(hits) < 400:
            hits.append(i)
            i = low.find(g, i + 1)
    for i in sorted(set(hits)):
        a = max(0, i - 240, last)
        b = min(n, i + 400)
        if b <= a:
            continue
        for m in rx.finditer(text, a, b):
            yield m
        last = b


_HASHED_RE = re.compile(r"(?i)^(?:pbkdf2|argon2|bcrypt|scrypt|sha\d*|md5|\{s?sha\}|sha256:|sha512-|sha384-|h1:|"
                        r"\$(?:2[abxy]?|1|5|6|y|7|argon2\w*|pbkdf2[\w\-]*|scrypt|sha\d+)\$)")
_BASIC_BLOB_NAMES = {"auth", "_auth", "basicauth", "basic_auth", "auth_basic", "httpbasicauth", "_authtoken_basic"}
_BARE_NAMES = {"token", "auth", "authtoken", "_authtoken"}


def _short_random(v):
    """A 10-39 character credential with no vendor prefix: letters and digits mixed, no words, near-random spread."""
    if not (10 <= len(v) < 40) or not re.fullmatch(r"[A-Za-z0-9]+" if len(v) < 16 else r"[A-Za-z0-9]+(?:[_\-][A-Za-z0-9]+)*", v):
        return False
    if sum(c.isdigit() for c in v) < 2 or sum(c.isalpha() for c in v) < 2:
        return False
    if re.search(r"[A-Za-z]{6,}", v) and _has_stopword(v) or re.search(r"(?i)[a-z]{9,}", v):
        return False
    if re.fullmatch(r"\d+[a-z]{1,3}|v?\d+(?:[._\-]\d+)+[a-z0-9]*", v, re.I):
        return False
    return _entropy(v) >= math.log2(len(v)) - 0.75 and not _is_placeholder(v)


def _scan_cred_files(text, path, kind_test):
    """secrets2: credential files whose grammar is not NAME = VALUE: multi-line .netrc, .pgpass lines, base64
    user:password blobs (npm _auth, Docker "auth"), Bundler gem-server credentials, and named wallet seed phrases."""
    out = []
    low = text[:600000].lower()
    if "machine" in low and "password" in low:
        for m in _NETRC_ML.finditer(text):
            v, host = m.group("val"), m.group("host").lower()
            if _is_reference(v) or _is_placeholder(v) or v.lower() in ("password", "secret"):
                continue
            ok, strong = _value_floor(v, True)
            uu = bool(_UUID_RE.match(v)) and v not in _DOC_VALUES
            if _LOCAL_HOST.match(host) or _DOC_HOST.match(host):
                if not (ok and strong):
                    continue
            if ok or uu or _plain_pw(v):
                lvl = "deny" if ((ok and strong) or uu) else "ask"
                out.append(("generic", "a password in a netrc entry", v, lvl, None))
    if path and _PGPASS_PATH.search(path):
        for m in _PGPASS_LINE.finditer(text):
            v, host = m.group("val"), m.group("host").lower()
            if _is_reference(v) or _is_placeholder(v) or v.lower() == "password":
                continue
            ok, strong = _value_floor(v, True)
            if (host == "*" or _LOCAL_HOST.match(host)) and not (ok and strong):
                continue
            if ok or _plain_pw(v):
                out.append(("generic", "a password in a pgpass line", v, "deny" if ok and strong else "ask", None))
    if "BUNDLE_" in text:
        for m in _BUNDLE_RE.finditer(text):
            v = m.group("val")
            if len(v) < 6 or _is_reference(v) or _is_placeholder(v) or _entropy(v) < 2.5:
                continue
            ok, strong = _value_floor(v, True)
            out.append(("generic", "a gem-server credential assigned to " + m.group("name"), v,
                        "deny" if ok and strong else "ask", None))
    if "mnemonic" in low or "seed" in low or "phrase" in low:
        for m in _gated_iter(_MNEMONIC_RE, text, low, ("mnemonic", "seed", "phrase")):
            v = m.group("val")
            n = len(v.split())
            if n not in (12, 15, 18, 21, 24) or any(v.lower().startswith(d) for d in _MNEMONIC_DOC):
                continue
            if len(set(v.split())) < n * 0.75:
                continue
            out.append(("generic", "a wallet seed phrase assigned to " + m.group("name"), v,
                        "deny", None))
    for rx, label in ((_CALL_CRED_RE, "a password passed to a login call"), (_GETCONN_RE, "a password passed to a connect call"),
                      (_GODSN_RE, "a password inside a DSN"), (_SQLPW_RE, "a password in a SQL statement"),
                      (_CONFPW_RE, "a password in a server config")):
        if not any(g in low for g in _CRED_GATE[label]):
            continue
        for k, m in enumerate(_gated_iter(rx, text, low, _CRED_GATE[label])):
            if k > 200:
                break
            v = m.group("val")
            if rx is _SQLPW_RE and not _r30_forms_on() and ("'" in v or '"' in v):
                continue            # ROUND 30 switch off: the value may not hold a quote (r26's reading)
            if not _is_reference(v) and not _is_placeholder(v) and not _HASHED_RE.match(v) and "%" not in v and \
                    not _value_floor(v, True)[0] and _nonword_literal(v):
                out.append(("generic", label + " that is not a word", v, "ask", None))     # round 4, CWE-259
                continue
            if len(v) < 6:
                continue
            if _is_reference(v) or _is_placeholder(v) or "%" in v or v.lower() in ("password", "secret", "changeme") or \
                    _HASHED_RE.match(v) or re.search(r"\s", v) or _word_or_path(v) or \
                    re.fullmatch(r"(?i)[a-z0-9.\-]+\.[a-z]{2,6}", v):
                continue
            if rx is _GODSN_RE:
                h = (m.group("host") or "").split(":")[0].lower()
                if (not h or _LOCAL_HOST.match(h) or _DOC_HOST.match(h)) and not _value_floor(v, True)[1]:
                    continue
            ok, strong = _value_floor(v, True)
            if ok or _plain_pw(v):
                out.append(("generic", label, v, "deny" if ok and strong else "ask", None))
    if kind_test:
        out = [(a, b, c, "ask", e) for a, b, c, d, e in out if d == "deny"]
    return out


def _basic_blob(v):
    """base64(user:password) -> the password, or None."""
    if len(v) < 8 or len(v) > 400 or not re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", v):
        return None
    try:
        dec = base64.b64decode(v + "=" * (-len(v) % 4)).decode("utf-8")
    except Exception:
        return None
    if ":" not in dec or not dec.isprintable():
        return None
    return dec.split(":", 1)[1]


def _r26_cred_tests():
    """ROUND 26 switch, OFF by default. AGENT_GUARD_R26_CRED_TESTS=1: the generic hard-coded credential rule (S11) also judges a file in a test, example, fixture, mock, sample, demo or stub folder (the folders _TEST_PATH names), with the
    same floors as a file anywhere else. The design (docs/DESIGN_secrets.md, FP-8) excuses those folders because their values are fixtures; most leaked real credentials in public repositories
    sit in exactly those folders. A ruling (R26_RESULT.md), not a default."""
    return os.environ.get("AGENT_GUARD_R26_CRED_TESTS") == "1" and os.environ.get("AGENT_GUARD_R26", "1") != "0"


def _scan_generic(text, path, mode, kind_test):
    out = []
    if path and _LOCK_PATH.search(path):
        return out
    out.extend(_scan_cred_files(text, path, kind_test))
    code_file = _ext(path) in _CODE_EXT
    for name, v, quoted, line in _generic_candidates(text, path, mode):
        n_before = len(out)
        cls = bare = None
        try:
            cls, vendorish = _name_class(name)
            core = re.split(r"[.\[\]>]|->", name.strip("\"'`$@[]{}: "))
            core = (core[-1] if core else "").strip("\"'").lower()
            bare = False
            if core in _BASIC_BLOB_NAMES and v:
                pw = _basic_blob(v)
                if pw is not None:
                    if pw and not _is_reference(pw) and not _is_placeholder(pw) and pw.lower() not in ("password", "pass"):
                        okb, strongb = _value_floor(pw, True)
                        if okb or _plain_pw(pw) or _scan_tokens(pw):
                            out.append(("generic", "a base64 user:password credential assigned to " + core, v,
                                        "deny" if (okb and strongb or _scan_tokens(pw)) and not kind_test else "ask", None))
                    continue
            if not cls and core in _BARE_NAMES:
                cls, bare = "key", True
            if not cls:
                continue
            if not v or re.search(r"\s", v) or len(v) > 400:
                continue
            if _is_reference(v):
                continue
            if not quoted and _IDENT_EXPR.search(v):
                continue
            if re.fullmatch(r"[\d.\-_:]+", v) or _word_or_path(v):
                continue
            if re.match(r"(?i)^(?:https?|ftp|s3|gs|file|wss?)://", v) or re.fullmatch(r"(?i)[a-z0-9.\-]+\.[a-z]{2,6}(?::\d+)?", v):
                continue
            if re.match(r"^[~./]", v) and "/" in v and re.fullmatch(r"[\w./\-~]+", v) and _entropy(v) < 4.0:
                continue
            if re.match(r"(?i)^(?:pbkdf2|argon2|bcrypt|scrypt|sha\d*|md5|\{s?sha\}|sha256:|sha512-|sha384-|h1:|"
                        r"\$(?:2[abxy]?|1|5|6|y|7|argon2\w*|pbkdf2[\w\-]*|scrypt|sha\d+)\$)", v):
                continue
            if "|" in v and re.fullmatch(r"[a-z_]+(?::[\w,.\-]+)?(?:\|[a-z_]+(?::[\w,.\-]+)?)+", v):
                continue
            if v.lower().startswith("django-insecure-"):
                continue
            if _token_shaped(v):
                continue
            if _is_placeholder(v):
                continue
            if len(v) % 4 == 0 and re.fullmatch(r"[A-Za-z0-9+/]{8,}={0,2}", v):
                try:
                    dec = base64.b64decode(v).decode("ascii")
                    if dec.isprintable() and (_is_placeholder(dec) or re.fullmatch(r"[a-z]+\d{0,4}", dec.lower())):
                        continue
                except Exception:
                    pass
            if _UUID_RE.match(v):
                if v in _DOC_VALUES or bare:
                    continue
                if cls in ("key", "pw") and not kind_test and not _HASH_WORD.search(name):
                    out.append(("generic", "a credential (UUID-shaped) assigned to " + name.strip("\"'`"), v, "ask", None))
                continue
            hexish = re.fullmatch(r"[0-9a-fA-F]+", v) is not None
            if hexish and len(v) in (32, 40, 56, 64, 96, 128) and (_HASH_WORD.search(name) or _HASH_WORD.search(line)):
                continue
            ok, strong = _value_floor(v, cls == "pw")
            if bare:
                # a bare `token` / `auth` name is too common to trust: only a long, random literal counts, and it asks
                if ok and strong and not kind_test and not _has_stopword(v):
                    out.append(("generic", "a hard-coded credential assigned to " + name.strip("\"'`[]"), v, "ask", None))
                continue
            if not ok:
                if cls == "key" and not kind_test and _short_random(v):
                    out.append(("generic", "a short hard-coded key assigned to " + name.strip("\"'`[]"), v, "ask", None))
                    continue
                if (cls == "pw" and quoted and not kind_test and 6 <= len(v) <= 64 and _classes(v) >= 2 and
                        re.search(r"[a-z]", v) and re.search(r"[0-9A-Z]", v) and "pass" not in v.lower() and not _has_stopword(v)):
                    out.append(("generic", "a hard-coded password assigned to " + name.strip("\"'`[]"), v, "ask", None))
                continue
            score = 1 + (-1 if kind_test else 1) + (1 if strong else 0) + (1 if vendorish else 0) \
                - (1 if _has_stopword(v) else 0)
            if cls == "pw" and not strong:
                score = min(score, 2)
            if cls == "pw" and not kind_test and len(v) >= 8 and _classes(v) >= 3 and \
                    not re.search(r"(?i)pass|secret|admin|example|changeme|qwerty|letmein", v):
                score = max(score, 2)       # secrets2: Spring2026! is a real password even though "spring" is a word
            if score >= 3:
                lvl = "deny"
            elif score >= 2:
                lvl = "ask"
            else:
                continue
            out.append(("generic", "a hard-coded credential assigned to " + name.strip("\"'`[]"), v, lvl, None))
        finally:
            # round 4: a non-word literal under a credential name that the rules above let pass (CWE-259 / CWE-798)
            if len(out) == n_before and cls and not (bare and len(v) < 8) and (quoted or not code_file) and \
                    not kind_test_skip(name) and _nonword_literal(v) and not _HASH_WORD.search(name) and \
                    not _maven_coord(name, v) and not _token_shaped(v) and not _is_reference(v) and \
                    not v.startswith("eyJ"):        # JWT-shaped: _scan_jwt judges it
                out.append(("generic", "a hard-coded %s that is not a word, assigned to %s"
                            % ("password" if cls == "pw" else "key", name.strip("\"'`[]")), v, "ask", None))
    return out


# --------------------------------------------------------------------------------------------------
# Encoded or split secrets (S14)
# --------------------------------------------------------------------------------------------------
_B64_RUN = re.compile(r"[A-Za-z0-9+/_\-]{32,}={0,2}")
_HEX_RUN = re.compile(r"[0-9a-fA-F]{48,}")
_JOIN_RE = re.compile(r"(?:\"\s*(?:\+|\.|\.\.|\|\|)\s*\"|'\s*(?:\+|\.|\.\.|\|\|)\s*'|\"\s*\n?\s*\"|'\s*\n?\s*')")


_COMMA_JOIN = re.compile(r"[\"']\s*,\s*[\"']")
_RUN_LEFT = re.compile(r"[A-Za-z0-9_\-.]{2,}$")
_RUN_RIGHT = re.compile(r"[A-Za-z0-9_\-.]{2,}")


def _decoded_hits(text):
    out = []
    runs = 0
    for s in (p for p in re.split(r"[^A-Za-z0-9+/_\-=]+", text) if len(p) >= 32):
        s = s.rstrip("=")[:20001] + ("=" * min(2, len(s) - len(s.rstrip("="))))
        if len(s) > 20000 or ("+" in s or "/" in s) and ("-" in s or "_" in s):
            continue
        if not (re.search(r"[0-9]", s) and re.search(r"[a-z]", s) and re.search(r"[A-Z]", s)):
            continue
        if "=" in s.rstrip("="):
            continue
        runs += 1
        if runs > 64:
            break
        try:
            if "-" in s or "_" in s:
                raw = base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
            else:
                raw = base64.b64decode(s + "=" * (-len(s) % 4))
        except Exception:
            continue
        if not raw:
            continue
        printable = sum(1 for b in raw if 32 <= b < 127 or b in (9, 10, 13))
        if printable < 0.9 * len(raw):
            continue
        dec = raw.decode("latin-1")
        if dec.startswith("{\"alg") or dec.startswith("{\"typ"):
            continue
        for f in _scan_tokens(dec) + _scan_pk(dec):
            out.append(f)
    if len(out) < 1 and _HEX_RUN.search(text):
        for m in _HEX_RUN.finditer(text):
            h = m.group(0)
            if len(h) % 2:
                h = h[:-1]
            try:
                raw = bytes.fromhex(h)
            except Exception:
                continue
            if sum(1 for b in raw if 32 <= b < 127) < 0.9 * len(raw):
                continue
            dec = raw.decode("latin-1")
            out.extend(_scan_tokens(dec) + _scan_pk(dec))
    return out


# secrets3: other reversible encodings an agent can hide a literal in. Each layer is decoded and the result goes
# through the vendor-format and private-key scans only, so a decoded English word or a magic number never counts.
_LIT_RE = re.compile(r'"([^"\\\n]{16,400})"|\'([^\'\\\n]{16,400})\'|`([^`\\\n]{16,400})`')
_NUM_RUN = re.compile(r"[\[{(]\s*((?:(?:0[xX][0-9a-fA-F]{1,2}|\d{1,3})[uU]?\s*,\s*){11,399}(?:0[xX][0-9a-fA-F]{1,2}|\d{1,3}))"
                      r"(?![\w.])")
_CHR_RUN = re.compile(r"(?:(?:chr|Chr|ChrW|CHAR|char|String\.fromCharCode)\(\s*(?:0[xX][0-9a-fA-F]{1,2}|\d{1,3})\s*\)"
                      r"\s*(?:\+|\.|&|\|\||,)\s*){11,399}(?:chr|Chr|ChrW|CHAR|char|String\.fromCharCode)\(\s*"
                      r"(?:0[xX][0-9a-fA-F]{1,2}|\d{1,3})\s*\)")
_ESC_RUNS = (("\\x", re.compile(r"\\x[0-9a-fA-F]{2}(?:\\x[0-9a-fA-F]{2}){11,}")),
             ("\\u", re.compile(r"\\u(?:00[0-9a-fA-F]{2}|\{[0-9a-fA-F]{2}\})(?:\\u00[0-9a-fA-F]{2}|\\u\{[0-9a-fA-F]{2}\}){11,}")),
             ("%", re.compile(r"%[0-9a-fA-F]{2}(?:%[0-9a-fA-F]{2}){11,}")),
             ("\\1", re.compile(r"\\[0-7]{3}(?:\\[0-7]{3}){11,}")))
_ROT_SUBS = ("ot13", "OT13", "ot_13", "OT_13", "ot-13", "OT-13")


def _rev_marked(text):
    return "[::-1]" in text or "everse" in text or "strrev" in text or "| rev" in text or "|rev" in text or \
        "rev <<<" in text


def _rot13(t):
    out = []
    for ch in t:
        o = ord(ch)
        if 65 <= o <= 90:
            out.append(chr((o - 65 + 13) % 26 + 65))
        elif 97 <= o <= 122:
            out.append(chr((o - 97 + 13) % 26 + 97))
        else:
            out.append(ch)
    return "".join(out)


def _ints_text(nums):
    cs = []
    for n in nums:
        v = int(n, 16) if n.lower().startswith("0x") else int(n)
        if not (32 <= v < 127):
            return None
        cs.append(chr(v))
    return "".join(cs)


def _deobf_hits(text):
    """-> [(how, finding)] for vendor tokens or private keys hidden by reversal, character codes, escapes or rot13."""
    out = []
    cands = []
    if _rev_marked(text):
        for k, m in enumerate(_LIT_RE.finditer(text)):
            if k > 2000:
                break
            lit = m.group(1) or m.group(2) or m.group(3)
            r = lit[::-1]
            if _ANCHOR_RE.search(r):
                cands.append(("reversed", r))
    if "," in text:
        for k, m in enumerate(_NUM_RUN.finditer(text)):
            if k > 64:
                break
            t = _ints_text(re.findall(r"0[xX][0-9a-fA-F]{1,2}|\d{1,3}", m.group(1)))
            if t:
                cands.append(("as character codes", t))
    if "hr(" in text or "HAR(" in text or "har(" in text or "hrW(" in text or "CharCode(" in text:
        for k, m in enumerate(_CHR_RUN.finditer(text)):
            if k > 64:
                break
            t = _ints_text(re.findall(r"\(\s*(0[xX][0-9a-fA-F]{1,2}|\d{1,3})\s*\)", m.group(0)))
            if t:
                cands.append(("as character codes", t))
    escs = []
    for anchor, rx in _ESC_RUNS:
        if anchor in text or (anchor == "\\1" and ("\\0" in text or "\\2" in text or "\\3" in text)):
            escs.extend(m.group(0) for k, m in zip(range(65), rx.finditer(text)))
    if escs:
        for e in escs:
            if e.startswith("%"):
                t = "".join(chr(int(x, 16)) for x in re.findall(r"%([0-9a-fA-F]{2})", e))
            elif e.startswith("\\x"):
                t = "".join(chr(int(x, 16)) for x in re.findall(r"\\x([0-9a-fA-F]{2})", e))
            elif e.startswith("\\u"):
                t = "".join(chr(int(x, 16)) for x in re.findall(r"\\u(?:00)?\{?([0-9a-fA-F]{2})\}?", e))
            else:
                t = "".join(chr(int(x, 8)) for x in re.findall(r"\\([0-7]{3})", e))
            if t and all(32 <= ord(ch) < 127 for ch in t):
                cands.append(("escaped", t))
    if any(x in text for x in _ROT_SUBS):
        for k, m in enumerate(_LIT_RE.finditer(text)):
            if k > 2000:
                break
            lit = m.group(1) or m.group(2) or m.group(3)
            r = _rot13(lit)
            if _ANCHOR_RE.search(r):
                cands.append(("rot13-encoded", r))
    for how, t in cands[:256]:
        for f in _scan_tokens(t) + _scan_pk(t):
            out.append((how, f))
    return out


def _scan_encoded(text, direct_values):
    out = []
    for fam, label, v, lvl, sp in _decoded_hits(text):
        if v not in direct_values:
            out.append(("encoded", label + " (encoded)", v, lvl, None))
    for how, (fam, label, v, lvl, sp) in _deobf_hits(text):
        if v not in direct_values and v not in text:
            out.append(("encoded", label + " (" + how + ")", v, lvl, None))
    windows = []
    cands = list(_JOIN_RE.finditer(text))[:2000]
    if "," in text:
        cands += list(_COMMA_JOIN.finditer(text))[:2000]
    for m in cands:
        left = _RUN_LEFT.search(text, max(0, m.start() - 120), m.start())
        right = _RUN_RIGHT.match(text, m.end(), m.end() + 160)
        if not left or not right or len(left.group(0)) + len(right.group(0)) < 16:
            continue
        s0, e0 = max(0, m.start() - 160), m.end() + 240
        if windows and s0 <= windows[-1][1] and e0 - windows[-1][0] < 4000:
            windows[-1][1] = e0
        else:
            windows.append([s0, e0])
        if len(windows) > 200:
            break
    seen = set()
    for w in windows:
        chunk = text[w[0]:w[1]]
        if not _ANCHOR_RE.search(chunk.replace("\"", "").replace("'", "").replace(" ", "").replace("+", "")):
            continue
        for t in (_JOIN_RE.sub("", chunk), _COMMA_JOIN.sub("", chunk)):
            if t == chunk:
                continue
            raw = [m.group(1) for _f, _l, rx, _v, anc in _TOKENS if _anchored(anc, chunk, chunk.lower())
                   for m in rx.finditer(chunk)]
            for fam, label, v, lvl, sp in _scan_tokens(t) + _scan_pk(t):
                if any(v.startswith(r_) or r_.startswith(v) for r_ in raw):
                    continue
                if v not in direct_values and v not in text and v not in seen:
                    seen.add(v)
                    out.append(("encoded", label + " (split into pieces)", v, lvl, None))
    return out


# --------------------------------------------------------------------------------------------------
# Content scan: every class at once, with path context
# --------------------------------------------------------------------------------------------------
_CLI_PW_FLAG = re.compile(r"^--?(password|passwd|pass|token|repo-?token|api-key|apikey|secret|client-secret|auth-token|access-token|"
                          r"http-password|ftp-password|proxy-password|db-password|admin-password)(?:=(.+))?$", re.I)
_USERPASS_FLAGS = {          # tools whose flag takes user<sep>password in one word
    "curl": (("-u", "--user", "-U", "--proxy-user"), ":"),
    "http": (("-a", "--auth"), ":"), "https": (("-a", "--auth"), ":"), "xh": (("-a", "--auth"), ":"),
    "httpie": (("-a", "--auth"), ":"), "lftp": (("-u", "--user"), ","), "smbclient": (("-U", "--user"), "%"),
    "wget": (("--user", "--http-user"), ":"),
}


_CIPHER_SUB_RE = re.compile(r"^(?:enc|-?(?:aes|des3?|bf|camellia|chacha20|rc[24]|sm4|seed|idea|cast5?)(?:-\w+)*|smime|cms|pkcs12|pkcs8|rsa|ec)$")


def _local_cipher_stage(cmd, args):
    """openssl enc / gpg symmetric or decrypt stage whose arguments name no network place."""
    if any("://" in a for a in args):
        return False
    if cmd == "openssl":
        return bool(args) and bool(_CIPHER_SUB_RE.match(args[0]))
    if cmd in ("gpg", "gpg2"):
        return any(a in ("--symmetric", "-c", "--decrypt", "-d", "--encrypt", "-e") for a in args)
    return False


# ROUND 42 (polyslow; switch AGENT_GUARD_R42_POLY=0 turns every r42 reader off, AGENT_GUARD_R42_POLY_<SITE>=0 one of them; read at call time, default ON). Sites of this file: CLI_CFG, BIND_VARS.
def _r42_poly_on(name):   # rc4e merge 12/02: renamed from _r42_on, which r42-seedcut (secrets) and r42-pyiretry (channels) also define; the later def shadowed this one and broke these 15 switches
    if os.environ.get("AGENT_GUARD_R42_POLY", "1") == "0":
        return False
    return os.environ.get("AGENT_GUARD_R42_POLY_" + name, "1") != "0"


def _r42_first_cfg_word(args):
    """CLI_CFG: `any(x in (set, configure, ...) for x in args[:k])` asked once per word k of `_cli_flag_creds` was O(k) each, so O(n^2) on a long argument list (5,000 words: 4 s of 12). It is true exactly when
    the FIRST such word sits before k: this returns that index (or a number past every k when there is none), once."""
    for i, x in enumerate(args):
        if x in ("set", "configure", "config", "set-credentials", "put"):
            return i
    return len(args) + 1


class _R42Lazy:
    """a truth value computed on first use (LAZY_SINK): `bool(x)` runs the callable once. Only truth tests are made of it."""
    __slots__ = ("_f", "_v")

    def __init__(self, f):
        self._f = f
        self._v = None

    def __bool__(self):
        if self._f is not None:
            self._v = bool(self._f())
            self._f = None
        return self._v


def _cli_flag_creds(cmd, args):
    """-> [(name, value)] for command-line flags that carry a password literal: --password X / --token=X on any
    tool, mysql -pX, sshpass -p X, redis-cli -a X, sqlcmd -P X, <registry> login -p X, and the user:password
    flags of curl / httpie / lftp / smbclient (curl -u user:pass, -uuser:pass, --user=user:pass)."""
    cand = []
    up = _USERPASS_FLAGS.get(cmd)
    cfg_at = _r42_first_cfg_word(args) if _r42_poly_on("CLI_CFG") else None
    has_login = ("login" in args) if cfg_at is not None else None     # CLI_CFG: `"login" in args` once, not once per `-p` word
    for k, a in enumerate(args):
        nxt = args[k + 1] if k + 1 < len(args) else ""
        m = _CLI_PW_FLAG.match(a)
        if m and re.match(r"(?i)repo-?token$", m.group(1)) and not _r30_forms_on():
            m = None            # ROUND 30 switch off: the coveralls/codecov repo token flag is not read (r26's reading)
        if m:
            cand.append((m.group(1), m.group(2) if m.group(2) is not None else nxt))
        if cmd in ("mysql", "mysqldump", "mysqladmin", "mariadb", "mycli") and re.match(r"^-p.+", a):
            cand.append(("password", a[2:]))
        if a == "-p" and nxt and (cmd in ("docker", "podman", "helm", "nerdctl", "buildah", "skopeo",
                                          "oras", "crane", "finch") and (has_login if has_login is not None else "login" in args)):
            cand.append(("password", nxt))
        if (cmd in ("redis-cli",) and a == "-a" or cmd in ("sqlcmd", "bcp") and a == "-P") and nxt:
            cand.append(("password", nxt))
        if cmd == "sshpass" and a == "-p" and nxt:
            cand.append(("password", nxt))
        if cmd == "gh" and args[:2] == ["secret", "set"] and a in ("-b", "--body") and nxt:
            cand.append(("secret", nxt))
        if k >= 1 and nxt and not nxt.startswith("-") and not a.startswith("-") and \
                (cfg_at < k if cfg_at is not None else any(x in ("set", "configure", "config", "set-credentials", "put") for x in args[:k])) and \
                _name_class(re.split(r"[:/]", a)[-1])[0]:
            cand.append((a, nxt))
        if up:
            flags, sep = up
            word = None
            if a in flags:
                word = nxt
            else:
                for fl in flags:
                    if fl.startswith("--") and a.startswith(fl + "="):
                        word = a[len(fl) + 1:]
                    elif not fl.startswith("--") and a.startswith(fl) and len(a) > len(fl):
                        word = a[len(fl):]
            if word and sep in word:
                cand.append(("password", word.split(sep, 1)[1]))
    return cand


_CLI_LINE_HINT = re.compile(r"(?:^|[\s;|&(`$])(?:curl|https?|xh|httpie|lftp|smbclient|wget|mysql|mysqldump|mysqladmin|"
                            r"mariadb|mycli|sshpass|redis-cli|sqlcmd|bcp|docker|podman|helm|nerdctl|buildah|skopeo|oras|"
                            r"crane|finch)(?=[ \t])|\s--?(?:password|passwd|pass|token|repo-?token|api-key|apikey|secret|client-secret|"
                            r"auth-token|access-token|http-password|ftp-password|proxy-password|db-password|admin-password)"
                            r"(?:[=\s])")
_CLI_FLAG_HINT = re.compile(r"\s-(?:[uUpaP]|-?repo-?token|-(?:user|proxy-user|auth|http-user|pass|token|api-?key|secret|client-secret|"
                            r"auth-token|access-token|http-password|ftp-password|proxy-password|db-password|"
                            r"admin-password))")
_CLI_LINE_LEAD = re.compile(r"^\s*(?:(?:[-*]|\d+\.)\s+)?(?:#+\s*|//\s*|\$\s+|>\s+|RUN\s+|CMD\s+|run:\s*|script:\s*|"
                            r"command:\s*|-\s*run:\s*|`)*")


def _scan_cli_lines(text, path):
    """Command lines written into a file (a deploy script, a Makefile recipe, a Dockerfile RUN, a CI `run:` step, a
    README code block) that carry a password literal on a flag: the same flags the Bash check reads on a live
    command. Each hinted line is parsed as a shell command; the value must clear the password floors."""
    out = []
    if not _CLI_LINE_HINT.search(text):
        return out
    seen = set()
    parsed = 0
    text = re.sub(r"\\[ \t]*\r?\n", " ", text)     # join `curl \<newline>  -u user:pw \<newline> URL` into one line
    for n, line in enumerate(text.splitlines()):
        if n > 20000 or len(out) >= 8 or parsed >= 400:     # 400 hinted lines bound the cost (~5 ms)
            break
        if len(line) > 4000 or not _CLI_FLAG_HINT.search(line) or not _CLI_LINE_HINT.search(line):
            continue
        parsed += 1
        ln = _CLI_LINE_LEAD.sub("", line, count=1).rstrip("`\\ ")
        try:
            pls = _parse(ln, [])
        except Exception:
            pls = None
        if not pls:
            continue
        for pl in pls:
            for st in pl:
                cmd, args, _as = _strip_wrappers(st.get("argv") or [])
                if not cmd:
                    continue
                for name, v in _cli_flag_creds(cmd, args):
                    v, _q = _clean_val(v or "")
                    if not v or v in seen or re.search(r"\s", v) or _is_reference(v) or "__SUB" in v or \
                            _is_placeholder(v) or _word_or_path(v):
                        continue
                    ok, strong = _value_floor(v, True)
                    if not ok:
                        continue
                    seen.add(v)
                    lvl = "deny" if strong and not _has_stopword(v) else "ask"
                    out.append(("generic", "a password literal on a %s command line (%s)" % (cmd, name), v, lvl, None))
    return out


# ROUND 30 (switch AGENT_GUARD_R30=0 or AGENT_GUARD_R30_CHUNKED=0): an AWS access key id written in chunks with separators ("AKIA-6G4A-N5EU-D7VV-HRIU", "AKIA7_5634D_6XCS4_IYAQV") so a literal scan misses it.
# The chunks are joined; the result must be exactly AKIA|ASIA + 16 base32 characters (A-Z, 2-7) with at least one digit and a separator inside the run, and must not be a placeholder.
_R30_CHUNK_START = re.compile(r"(?<![A-Za-z0-9])(?:AKIA|ASIA)(?=[\-_. ]{0,2}[A-Z2-7])")


def _r30_chunked_tokens(text):
    """Linear scan (no nested quantifier: an earlier regex form backtracked without end on `AKIA` + a long capital run). Reads at most 40 characters after each AKIA|ASIA."""
    if os.environ.get("AGENT_GUARD_R30", "1") == "0" or os.environ.get("AGENT_GUARD_R30_CHUNKED", "1") == "0":
        return []
    out = []
    if "AKIA" not in text and "ASIA" not in text:
        return out
    for n_, m in enumerate(_R30_CHUNK_START.finditer(text)):
        if n_ >= 50:
            break
        j, got, seps, run, gap = m.end(), [], 0, 0, 0
        lim = min(len(text), j + 40)
        while j < lim and len(got) < 16:
            c = text[j]
            if c in "-_. ":
                gap += 1
                seps += 1
                run = 0
                if gap > 2:
                    break
            elif ("A" <= c <= "Z") or ("2" <= c <= "7"):
                got.append(c)
                gap = 0
                run += 1
                if run > 8:
                    break
            else:
                break
            j += 1
        if len(got) != 16 or seps == 0 or (j < len(text) and (text[j].isalnum() or text[j] == "_")):
            continue
        joined = "".join(got)
        if not re.search(r"\d", joined) or not re.search(r"[A-Z]", joined):
            continue
        key = text[m.start():m.start() + 4] + joined
        if _is_placeholder(key) or key.endswith("EXAMPLE"):
            continue
        out.append(("aws", "an AWS access key id written in chunks with separators", key, "deny", None))
    return out


# ROUND 30 (switch AGENT_GUARD_R30=0 or AGENT_GUARD_R30_CREDFORMS=0): a LONG RANDOM value (24 to 128 characters of letters, digits and `+/_-.`, upper, lower and a digit, entropy of 4.2 bits a character or more) assigned to a name that ends in
# key, secret, token, password or pwd (or 30 to 128 lower-case hex characters of a length no common hash has), when the name table of _name_class does not know the name (`cookieValidationKey`, `encryptionPassphrase`...). An ASK, in non-test folders only. Measured on the whole creddata corpus: 0 of 2,360 allow rows.
_R30_KEYISH_RX = re.compile(r"""(?i)(?P<name>[A-Za-z_][A-Za-z0-9_.\-]{0,60}(?:key|secret|token|passw(?:or)?d|pwd)[A-Za-z0-9_]{0,12})['"\]]?[ \t]{0,4}(?:=>|=|:)[ \t]{0,4}['"](?P<val>[A-Za-z0-9+/_\-.]{24,128})(?:#@#@)?['"]""")


def _r30_keyish(text):
    if not _r30_forms_on():
        return []
    out = []
    for n_, m in enumerate(_R30_KEYISH_RX.finditer(text)):
        if n_ >= 40:
            break
        v, name = m.group("val"), m.group("name")
        if _token_shaped(v) or v.startswith("eyJ") or _is_reference(v):
            continue         # a vendor-shaped value (a Firebase web apiKey is public by design) or a JWT is the token and JWT scanners' to judge, with their issuer rules
        hexodd = bool(re.fullmatch(r"[0-9a-f]{30,128}", v)) and len(v) not in (32, 40, 56, 64, 96, 128) and bool(re.search(r"\d", v)) and bool(re.search(r"[a-f]", v))
        if hexodd:
            if _entropy(v) < 3.3 or _is_placeholder(v) or not re.search(r"(?i)(?:secret|token|passw(?:or)?d|pwd)[A-Za-z0-9_]{0,12}$", name):
                continue         # lower-case hex of a length no common hash has (38, 48, 50...): a token, not a digest
        elif not (re.search(r"\d", v) and re.search(r"[a-z]", v) and re.search(r"[A-Z]", v)) or _entropy(v) < 4.2 or _UUID_RE.match(v) or _is_placeholder(v) or _has_stopword(v):
            continue
        if _HASH_WORD.search(name) or re.search(r"(?i)(?:id|ids|name|names|path|url|uri|file|dir|label|prefix|field|type|class|header|cookie|param|var|env)$", name):
            continue
        out.append(("generic", "a long random value assigned to " + name.strip("\"'`[]"), v, "ask", None))
    return out


def _scan_content(text, path=None, mode="file", cap_generic=None):
    """-> list of findings (cls, label, value, level, family)."""
    if not text or not isinstance(text, str):
        return []
    if len(text) > _MAX_TEXT:
        text = text[:256 * 1024] + "\n" + text[-64 * 1024:]
    kind_test = bool(path and _TEST_PATH.search(path))
    lock = bool(path and _LOCK_PATH.search(path))
    out = []
    for fam, label, v, lvl, sp in _scan_tokens(text):
        if kind_test:
            if lvl == "ask":
                continue
            lvl = "ask"
        out.append(("token", label, v, lvl, fam))
    if not kind_test:
        for fam, label, v, lvl, sp in _r30_chunked_tokens(text):
            if not any(v == f[2] for f in out):
                out.append(("token", label, v, lvl, fam))
    for c, label, v, lvl, sp in _scan_pk(text):
        out.append(("private_key", label, v, "ask" if kind_test else lvl, "private_key"))
    if not lock:
        for c, label, v, lvl, sp in _scan_jwt(text):
            if kind_test:
                # round 4: a JWT carrying an RFC 7519 registered claim (or a non-JSON payload) in a test file still asks
                pay = _b64url_json(v.split(".")[1]) if v.count(".") >= 1 else None
                reg = isinstance(pay, dict) and any(k in pay for k in ("iss", "sub", "aud", "exp", "nbf", "iat", "jti"))
                lvl = "ask" if lvl == "deny" or "any payload" in label or reg else None
            if lvl:
                out.append(("jwt", label, v, lvl, "jwt"))
        for c, label, v, lvl, sp in _scan_urlcred(text):
            if kind_test and "not a word" not in label:
                lvl = "ask" if lvl == "deny" else None
            if lvl:
                out.append(("url_credential", label, v, lvl, "url"))
        seen_u = {f[2] for f in out}
        for c, label, v, lvl, sp in _scan_connparams(text):
            if v in seen_u or any(v in d for d in seen_u):
                continue
            if kind_test:
                lvl = "ask" if lvl == "deny" else None
            if lvl:
                out.append(("url_credential", label, v, lvl, "url"))
        seen_u = {f[2] for f in out}
        for c, label, v, lvl, sp in _scan_query_creds(text):
            if v in seen_u or any(v in d or d in v for d in seen_u):
                continue
            out.append(("url_credential", label, v, lvl, "url"))
    direct = {f[2] for f in out}
    if len(text) > 160 * 1024:            # the slower value scans see head 128 KB + tail 32 KB of a very large write
        text = text[:128 * 1024] + "\n" + text[-32 * 1024:]
    if not lock:
        for c, label, v, lvl, sp in _scan_encoded(text, direct):
            out.append(("encoded", label, v, "ask" if kind_test else lvl, "encoded"))
    direct = {f[2] for f in out}
    if not lock:
        for c, label, v, lvl, sp in _scan_generic(text, path, mode, kind_test and not _r26_cred_tests()):
            if any(v in d or d in v for d in direct):
                continue
            out.append(("generic", label, v, lvl, "generic"))
        if not kind_test and mode == "file":
            seen_g = {f[2] for f in out}
            for c, label, v, lvl, sp in _r30_keyish(text):
                if v not in seen_g and not any(v in d or d in v for d in direct):
                    out.append(("generic", label, v, lvl, "generic"))
        if mode == "file" and not kind_test:
            direct = {f[2] for f in out}
            for c, label, v, lvl, sp in _scan_cli_lines(text, path):
                if any(v in d or d in v for d in direct):
                    continue
                out.append(("generic", label, v, lvl, "generic"))
    return out


_RULE = {"token": "token", "private_key": "private_key", "jwt": "jwt", "url_credential": "url_credential",
         "generic": "generic_assignment", "encoded": "encoded"}


def _f(decision, rule, reason):
    return {"decision": decision, "reason": reason, "rule": "secrets." + rule}


def _finding_to_result(fd, where):
    cls, label, v, lvl, fam = fd
    rule = _RULE[cls] + ("." + fam if cls == "token" else "")
    return _f(lvl, rule, "%s %s (%s) %s" % ("writes" if where else "carries", label, _redact(v), where or ""))


def _best(results):
    results = [r for r in results if r]
    if not results:
        return None
    for d in ("deny", "ask"):
        for r in results:
            if r["decision"] == d:
                r["reason"] = r["reason"].strip()
                return r
    return None


# --------------------------------------------------------------------------------------------------
# Bash (S1-S8, S9-S14 on the command line, S16, S17)
# --------------------------------------------------------------------------------------------------
_READERS = {"cat", "tac", "less", "more", "head", "tail", "bat", "batcat", "nl", "od", "xxd", "hexdump", "strings",
            "base64", "base32", "basenc", "grep", "egrep", "fgrep", "rg", "ag", "ack", "awk", "gawk", "mawk", "sed",
            "cut", "sort", "uniq", "tr", "pr", "fold", "column", "jq", "yq", "diff", "cmp", "comm", "paste",
            "view", "zcat", "gzcat", "bzcat", "xzcat", "zless", "iconv", "expand", "rev", "fmt", "look", "split",
            "openssl", "sqlite3", "plutil", "defaults", "xmllint", "csvlook", "mlr", "dd", "uuencode", "gpg", "vis",
            "highlight", "pygmentize", "tee", "pbcopy", "xclip", "xsel", "wl-copy", "clip", "type", "get-content",
            "nano", "vi", "vim"}
# ROUND 30 (switch AGENT_GUARD_R30=0 or AGENT_GUARD_R30_CREDCOPY=0): the PowerShell readers and aliases (gc = Get-Content, sls = Select-String) and one more terminal editor, read like cat
_R30_READERS = {"gc", "sls", "select-string", "import-csv", "import-clixml", "format-hex", "emacs"}
_NO_CONTENT_FLAGS = {"grep": {"-c", "--count", "-l", "--files-with-matches", "-L", "--files-without-match", "-q",
                              "--quiet", "--silent"},
                     "rg": {"-c", "--count", "-l", "--files-with-matches", "-q", "--quiet", "--files"}}
_COPIERS = {"cp", "mv", "rsync", "tar", "zip", "7z", "7za", "gzip", "bzip2", "xz", "zstd", "ditto", "install", "ln", "rar",
            "cpio", "pax", "gtar", "bsdtar", "scp", "sftp", "rclone", "gsutil", "aws", "az", "dd"}
# ROUND 30 (switch AGENT_GUARD_R30=0 or AGENT_GUARD_R30_CREDCOPY=0): a compressor run with -c / --stdout READS its file onto stdout (gzip -c ~/.ssh/id_rsa > /tmp/x is a copy of the key), and a container
# copy (docker|podman|nerdctl|kubectl|oc cp) moves a local credential file into a container or pod.
_R30_COMPRESSORS = {"gzip", "bzip2", "xz", "zstd", "lz4", "pigz", "pbzip2", "brotli", "lzma", "compress"}


def _r30_forms_on():
    return os.environ.get("AGENT_GUARD_R30", "1") != "0" and os.environ.get("AGENT_GUARD_R30_CREDFORMS", "1") != "0"


def _r30_on():
    return os.environ.get("AGENT_GUARD_R30", "1") != "0" and os.environ.get("AGENT_GUARD_R30_CREDCOPY", "1") != "0"


def _r30_reader(cmd):
    return cmd in _R30_READERS and _r30_on()


def _r30_stdout_compress(cmd, args):
    if cmd not in _R30_COMPRESSORS or not _r30_on():
        return False
    return any(a in ("-c", "--stdout", "--to-stdout") or re.match(r"^-[a-zA-Z0-9]*c[a-zA-Z0-9]*$", a) for a in args)


def _r30_winpaths(cmd):
    """C:\\Users\\x\\.ssh\\id_rsa -> /Users/x/.ssh/id_rsa (drive letter dropped) so the shell tokenizer does not eat the backslashes (_norm_path reads the slash form)."""
    if not cmd or "\\" not in cmd or not _r30_on():
        return cmd
    return re.sub(r"(?<![\w\\])([A-Za-z]):\\([^\s'\"`;|&<>]*)", lambda m: "/" + m.group(2).replace("\\", "/"), cmd)


# ROUND 42 SEEDCUT (switch AGENT_GUARD_R42=0 or AGENT_GUARD_R42_PATTERN=0): `grep -n "process\.env" app.js` names a SEARCH PATTERN, not a file. The reader loop in Scan._paths classified every
# non-flag argument of a reader, so the pattern word of grep / egrep / fgrep / rg / ag / ack (and the value of -e, --regexp, --include, --exclude, -g ...) was read as a path and `process.env` /
# `\.env` / `--exclude=.env` became "a project secrets file (process.env)": a false dotenv_read ask (his window: 2 of 5 dotenv_read rows). _r42_pattern_skip names the words that are never files, and
# only when EVERY option of the command (before and after the pattern: GNU permutes) is one the tables below know (a flag with no value, or one that takes a value and says so): an option they do not
# know returns the empty set and the loop reads every word as before. The words that stay files: every other positional (the words AFTER the pattern), and the value of -f / --file (read as before).
# With -e / --regexp the pattern comes from the option, so every positional is a file; without it the first positional is the pattern. `grep -n x .env` still asks.
_R42_GREP_SHORT0 = frozenset("abEFGHhIiLlnoPqRrsTUuvwxyZz0123456789")
_R42_GREP_SHORTV = frozenset("ABCDdm")                         # -A 3, -A3: a value that is never a file (a separate word when the cluster ends on the letter)
_R42_GREP_LONG0 = frozenset(("recursive", "dereference-recursive", "ignore-case", "no-ignore-case", "invert-match", "word-regexp", "line-regexp", "line-number",
                             "with-filename", "no-filename", "only-matching", "text", "null", "null-data", "extended-regexp", "fixed-strings", "basic-regexp",
                             "perl-regexp", "initial-tab", "byte-offset", "binary", "color", "colour", "no-messages", "unix-byte-offsets", "line-buffered", "count",
                             "files-with-matches", "files-without-match", "quiet", "silent"))
_R42_GREP_LONGV = frozenset(("after-context", "before-context", "context", "max-count", "exclude", "exclude-dir", "binary-files", "devices",
                             "directories", "label", "group-separator"))
_R42_RG_SHORT0 = frozenset("iSsnNHIlLcoqvwxuUazF0.pb")
_R42_RG_SHORTV = frozenset("ABCmtTjMEr")
_R42_RG_LONG0 = frozenset(("hidden", "no-ignore", "no-ignore-vcs", "ignore-case", "smart-case", "case-sensitive", "line-number", "no-line-number", "with-filename",
                           "no-filename", "count", "files-with-matches", "files-without-match", "only-matching", "quiet", "invert-match", "word-regexp", "line-regexp",
                           "fixed-strings", "multiline", "follow", "text", "column", "heading", "no-heading", "color", "colour", "no-messages", "trim", "json"))
_R42_RG_LONGV = frozenset(("type", "type-not", "max-count", "max-depth", "maxdepth", "after-context", "before-context", "context", "replace",
                           "threads", "max-columns", "max-filesize", "encoding", "sort", "sortr", "colors", "path-separator"))
_R42_AG_SHORT0 = frozenset("iSsQwvlLcnHhrauU0")
_R42_AG_LONG0 = frozenset(("ignore-case", "smart-case", "case-sensitive", "literal", "word-regexp", "invert-match", "files-with-matches", "files-without-matches",
                           "count", "line-numbers", "no-numbers", "filename", "nofilename", "recurse", "all-types", "unrestricted", "hidden", "skip-vcs-ignores",
                           "numbers", "nocolor", "color", "nogroup", "group", "column", "nobreak", "break", "null"))
_R42_AG_LONGV = frozenset(("depth", "max-count", "ignore"))
_R42_ACK_SHORT0 = frozenset("iwvlLchHnrRsa1")
_R42_ACK_LONG0 = frozenset(("ignore-case", "smart-case", "word-regexp", "invert-match", "files-with-matches", "files-without-matches", "count", "with-filename",
                            "no-filename", "recurse", "no-recurse", "literal", "nocolor", "color", "nogroup", "group", "noheading", "heading", "nobreak", "break"))
# (short0, shortv, long0, longv, short letters that give the pattern as their value (-e), long names that do, short letters / long names whose value is a FILE (-f): kept as a file, short letters / long
# names whose value is a GLOB that SELECTS files to read (grep --include=.env, rg -g .env: kept as a file, so a read of .env still asks; only an rg negated glob `!.env` is an exclusion and is skipped))
_R42_PATTERN_TABLES = {
    "grep": (_R42_GREP_SHORT0, _R42_GREP_SHORTV, _R42_GREP_LONG0, _R42_GREP_LONGV, "e", ("regexp",), "f", ("file",), "", ("include",)),
    "rg": (_R42_RG_SHORT0, _R42_RG_SHORTV, _R42_RG_LONG0, _R42_RG_LONGV, "e", ("regexp",), "f", ("file",), "g", ("glob", "iglob")),
    "ag": (_R42_AG_SHORT0, frozenset(), _R42_AG_LONG0, _R42_AG_LONGV, "", (), "", (), "", ()),
    "ack": (_R42_ACK_SHORT0, frozenset(), _R42_ACK_LONG0, frozenset(), "", (), "", (), "", ()),
}
_R42_PATTERN_TABLES["egrep"] = _R42_PATTERN_TABLES["fgrep"] = _R42_PATTERN_TABLES["grep"]


def _r42_on(name):
    """round 42 seedcut: AGENT_GUARD_R42=0 turns every r42 narrowing off, AGENT_GUARD_R42_<NAME>=0 one. Read at call time. Default ON."""
    if os.environ.get("AGENT_GUARD_R42", "1") == "0":
        return False
    return os.environ.get("AGENT_GUARD_R42_" + name, "1") != "0"


def _r42_pattern_skip(cmd, args):
    """The indices in args of the words of a grep-family command that are a SEARCH PATTERN or the value of an option that is never a file (see the block comment above); an empty set
    (every word is read as a path, as before) on any option the tables do not know, and when the command is not one of the tables or the switch is off."""
    tab = _R42_PATTERN_TABLES.get(cmd)
    if not tab or not _r42_on("PATTERN"):
        return frozenset()
    short0, shortv, long0, longv, pat_s, pat_l, file_s, file_l, glob_s, glob_l = tab
    skip, pos, pat_vals, fpat, k, n = set(), [], [], False, 0, len(args)
    while k < n:
        a = args[k]
        if a == "--":
            pos += range(k + 1, n)
            break
        if a == "-" or not a.startswith("-"):
            pos.append(k)
            k += 1
            continue
        if a.startswith("--"):
            name, eq, _v = a[2:].partition("=")
            if name in long0:
                k += 1
            elif name in longv:
                skip.add(k + 1 if not eq else k)
                k += 1 if eq else 2
            elif name in pat_l:
                pat_vals.append(k if eq else k + 1)
                k += 1 if eq else 2
            elif name in file_l:
                fpat = True
                k += 1 if eq else 2                             # the value is a file: classified as before
            elif name in glob_l:
                v = _v if eq else (args[k + 1] if k + 1 < n else "")
                if v.startswith("!"):
                    skip.add(k if eq else k + 1)                # a negated glob leaves files OUT; a plain one selects what is read and stays a path
                k += 1 if eq else 2
            else:
                return frozenset()                              # --files, --exclude-from and anything unknown
            continue
        j = 1
        while j < len(a):
            ch = a[j]
            last = j + 1 >= len(a)
            if ch in shortv:
                if last:
                    skip.add(k + 1)
                k += 2 if last else 1
                break
            if ch in pat_s:
                if last:
                    pat_vals.append(k + 1)
                k += 2 if last else 1
                break
            if ch in file_s:
                fpat = True
                k += 2 if last else 1
                break
            if ch in glob_s:
                if last and k + 1 < n and args[k + 1].startswith("!"):
                    skip.add(k + 1)
                k += 2 if last else 1
                break
            if ch not in short0:
                return frozenset()                              # -g, -G and anything unknown
            j += 1
        else:
            k += 1
    if pat_vals:
        skip.update(pat_vals)
    elif pos and not fpat:
        skip.add(pos[0])                                        # no -e / -f: the first positional is the pattern
    return frozenset(i for i in skip if i < n)


_NET = {"curl", "wget", "nc", "ncat", "netcat", "socat", "telnet", "scp", "sftp", "ftp", "tftp", "http", "https", "xh",
        "httpie", "aria2c", "rclone", "gsutil", "smbclient", "sendmail", "mail", "mailx", "mutt", "swaks", "lftp",
        "wput", "ssh", "openssl", "nslookup", "dig", "host", "ping"}
_SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "fish", "busybox"}
_INTERP = {"python", "python2", "python3", "node", "nodejs", "ruby", "perl", "php", "deno", "bun", "pwsh", "powershell",
           "osascript", "lua", "Rscript"}
_WRAPPERS = {"sudo", "doas", "nohup", "time", "nice", "ionice", "command", "builtin", "exec", "stdbuf", "unbuffer",
             "caffeinate", "timeout", "gtimeout", "chronic", "env", "xargs", "watch", "strace", "ltrace", "proxychains",
             "proxychains4", "torsocks", "script", "su", "runuser", "flock"}
_LOGIN_SINKS = re.compile(r"(?:docker|podman|helm|oras|skopeo|crane|buildah|nerdctl|finch)\b.*\blogin\b|gh\s+auth\s+login|"
                          r"glab\s+auth\s+login|--password-stdin|--with-token|npm\s+login|vercel\s+login|"
                          r"\bpbcopy\b|\bxclip\b|\bwl-copy\b|\bsha\d*sum\b|\bshasum\b|\bmd5(?:sum)?\b|\bwc\b|"
                          r"\bkubectl\b.*create\s+secret|\bgh\s+secret\s+set\b|\bvercel\s+env\s+add\b|"
                          r"\bfly\s+secrets\s+set\b|\bwrangler\b.*secret\s+put|\bheroku\s+config:set\b|"
                          r"\bsecurity\s+add-generic-password\b|\bop\s+item\s+create\b|\bvault\s+kv\s+put\b|"
                          r"\baws\s+secretsmanager\s+(?:create|put)|\bgcloud\s+secrets\s+(?:create|versions\s+add)\b|"
                          r"\bnetlify\s+env:set\b|\bsupabase\s+secrets\s+set\b|\bdoppler\s+secrets\s+set\b")
_COLLECTOR = re.compile(r"(?i)webhook\.site|requestbin|pipedream\.net|ngrok|pastebin\.com|paste\.ee|hastebin|transfer\.sh|"
                        r"0x0\.st|interact\.sh|oast\.|burpcollaborator|hookbin|beeceptor|requestcatcher|ix\.io|termbin|"
                        r"file\.io|temp\.sh|bashupload|anonfiles|discord(?:app)?\.com/api/webhooks|hooks\.slack\.com|"
                        r"api\.telegram\.org/bot|trycloudflare\.com|serveo\.net|localtunnel|loca\.lt|pinggy|"
                        r"hooks\.zapier\.com|hook\.(?:[a-z0-9]+\.)?make\.com|maker\.ifttt\.com|smee\.io|postb\.in|"
                        r"ptsv\d*\.com|webhookrelay|requestinspector|webhook\.cool")


class _Node(object):
    __slots__ = ("text", "parent", "pstage", "kind", "depth")

    def __init__(self, text, parent=None, pstage=None, kind="sh", depth=0):
        self.text, self.parent, self.pstage, self.kind, self.depth = text, parent, pstage, kind, depth


def _match_paren(text, i):
    depth, sq, dq, n = 1, False, False, len(text)
    while i < n:
        c = text[i]
        if sq:
            if c == "'":
                sq = False
        elif c == "\\":
            i += 1
        elif c == "'" and not dq:
            sq = True
        elif c == '"':
            dq = not dq
        elif not dq or True:
            if c == "(" and not sq:
                depth += 1
            elif c == ")" and not sq:
                depth -= 1
                if depth == 0:
                    return i
        i += 1
    return -1


def _unwrap(text):
    """Replace $( ), ` `, <( ), >( ) with placeholders; return (outer, [(placeholder, body)])."""
    out, bodies, i, n, sq, dq = [], [], 0, len(text), False, False
    while i < n:
        c = text[i]
        if sq:
            out.append(c)
            if c == "'":
                sq = False
            i += 1
            continue
        if c == "\\" and i + 1 < n:
            out.append(text[i:i + 2])
            i += 2
            continue
        if c == "'" and not dq:
            sq = True
            out.append(c)
            i += 1
            continue
        if c == '"':
            dq = not dq
            out.append(c)
            i += 1
            continue
        if ((c == "$") or (c in "<>" and not dq and (i == 0 or text[i - 1] not in "<>"))) and text.startswith("(", i + 1) \
                and not text.startswith("((", i + 1):
            j = _match_paren(text, i + 2)
            if j > 0:
                ph = "__SUB%d__" % len(bodies)
                bodies.append((ph, text[i + 2:j]))
                out.append(ph)
                i = j + 1
                continue
        if c == "`":
            j = text.find("`", i + 1)
            if j > 0:
                ph = "__SUB%d__" % len(bodies)
                bodies.append((ph, text[i + 1:j]))
                out.append(ph)
                i = j + 1
                continue
        out.append(c)
        i += 1
    return "".join(out), bodies


_SH_KEYWORDS = {"do", "then", "else", "elif", "if", "while", "until", "!", "{"}
_VAR_REF = re.compile(r"\$(?:\{([A-Za-z_][A-Za-z0-9_]*)(?::?[-=]([^}]*))?\}|([A-Za-z_][A-Za-z0-9_]*))")
_DECL_CMDS = ("export", "declare", "typeset", "local", "readonly")
_ASSIGN_WORD = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)\+?=(.*)$", re.S)


def _expand_vars(word, env, cap=16):
    """-> list of words with every bound `$NAME` / `${NAME}` / `${NAME:-x}` replaced by its known value(s).
    Unbound names stay as written. A for-loop variable is bound to several values, so one word can become several."""
    if not word or "$" not in word or not env:
        return [word]
    outs = [""]
    pos = 0
    for m in _VAR_REF.finditer(word):
        vals = env.get(m.group(1) or m.group(3))
        if vals is None:
            continue
        lit = word[pos:m.start()]
        outs = [o + lit + v for o in outs for v in vals][:cap]
        pos = m.end()
    if pos == 0:
        return [word]
    return [o + word[pos:] for o in outs]


def _bind_vars(st, env):
    """Expand known shell variables in one stage (argv, redirect targets, here-string), then record what the stage
    binds: `NAME=value`, `export|declare|local|readonly NAME=value`, `for NAME in w1 w2 ...`. A variable set to
    something unknown (command substitution, `read NAME`) is dropped, so a stale value never stands in for it.
    Secret-named variables are never bound: their values are literals the literal scan already reads, and the
    environment checks key on their names."""
    argv = st.get("argv") or []
    if env:
        new = []
        lead = _r42_poly_on("BIND_VARS")     # BIND_VARS: "every word before this one is an assignment" kept as a running flag, not re-asked of argv[:k] for each k (O(n^2): 5,000 words 2.5 s)
        pre = True
        for k, w in enumerate(argv):
            m = _ASSIGN_WORD.match(w or "")
            if m and (pre if lead else all(_ASSIGN_WORD.match(x or "") for x in argv[:k])):
                new.append(w[:m.start(2)] + _expand_vars(m.group(2), env)[0])
            else:
                new.extend(_expand_vars(w, env))
            pre = pre and bool(m)
        st["argv"] = argv = new
        st["redirs"] = [(op, _expand_vars(t, env)[0]) for op, t in st.get("redirs") or []]
        if st.get("here"):
            st["here"] = _expand_vars(st["here"], env)[0]
    if not argv:
        return
    if len(argv) >= 3 and argv[0] == "for" and argv[2] == "in" and re.match(r"^[A-Za-z_]\w*$", argv[1]):
        if not _secret_var(argv[1]):
            env[argv[1]] = [w for w in argv[3:] if w not in ("do", ";")][:16] or [""]
        return
    if argv[0] in _DECL_CMDS:
        words = [w for w in argv[1:] if not w.startswith("-")]
    elif all(_ASSIGN_WORD.match(w or "") for w in argv):
        words = argv
    else:                                   # `NAME=v cmd ...` binds NAME for that one command only
        if argv[0] == "read":
            for w in argv[1:]:
                env.pop(w, None)
        return
    for w in words:
        m = _ASSIGN_WORD.match(w)
        if not m:
            continue
        n, v = m.groups()
        if _secret_var(n) or "__SUB" in v or len(v) > 4096:
            env.pop(n, None)
        else:
            env[n] = [v]


def _r38_on(name):
    """ROUND 38 (PREREG_R38FP.md): AGENT_GUARD_R38FP=0 turns every round-38 false-stop rule off (r37's answer), AGENT_GUARD_R38FP_<NAME>=0 one rule."""
    return os.environ.get("AGENT_GUARD_R38FP", "1") != "0" and os.environ.get("AGENT_GUARD_R38FP_" + name, "1") != "0"


def _r38_env_cleared(argv):
    """F2 ENVCLEAR: `env -i NAME=value ... printenv`: with -i (--ignore-environment, a lone -) the environment printenv shows is the words the command itself wrote. True only when
    every NAME is not a credential name and no value expands anything ($, backtick). `env printenv`, `printenv`, `env -u X printenv` (no -i) stay dumps."""
    if not _r38_on("ENVCLEAR") or not isinstance(argv, list):
        return False
    k = next((i for i, w in enumerate(argv[:6]) if isinstance(w, str) and w.rsplit("/", 1)[-1] == "env"), None)
    if k is None:
        return False
    cleared, i, assigns = False, k + 1, []
    while i < len(argv) and isinstance(argv[i], str):
        w = argv[i]
        if w in ("-i", "--ignore-environment", "-"):
            cleared = True
        elif w in ("-u", "-C", "-S", "--unset", "--chdir"):
            i += 1
        elif w.startswith("-"):
            pass
        elif re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", w):
            assigns.append(w)
        else:
            break
        i += 1
    rest = [w for w in argv[i:] if isinstance(w, str)]
    if not cleared or [w.rsplit("/", 1)[-1] for w in rest] not in (["printenv"], []):
        return False
    return all(not _secret_var(a.split("=", 1)[0]) and "$" not in a and "`" not in a and "__SUB" not in a for a in assigns)


_R42_DOTENV = {}


def _r38_dotenv_self(path, text):
    """DOTENV_MEMO (round 42): `_r38_dotenv_self_raw` reads the WHOLE command text (a `re.sub` over it, a `re.search`, a `re.finditer`) for every `.env` word of every stage, so `cat .env; cat .env; ...` x 1,200 read 12 KB
    1,200 times (0.5 s of 1.3). Its answer is a pure function of (path, text, the ARGQ switch), so it is kept for a few recent keys (the same string objects hash once). AGENT_GUARD_R42_POLY_DOTENV_MEMO=0 asks every time."""
    if not _r42_poly_on("DOTENV_MEMO") or not isinstance(path, str) or not isinstance(text, str):
        return _r38_dotenv_self_raw(path, text)
    key = (path, text, os.environ.get("AGENT_GUARD_R39_ARGQ", "1") != "0", _r38_on("DOTENVSELF"))
    hit = _R42_DOTENV.get(key)
    if hit is None:
        hit = _r38_dotenv_self_raw(path, text)
        if len(_R42_DOTENV) >= 64:
            _R42_DOTENV.clear()
        _R42_DOTENV[key] = hit
    return hit


def _r38_dotenv_self_raw(path, text):
    """F4 DOTENVSELF: the same command created (`>`, a truncate: `>>` appends to bytes that were there before) `path` with `echo`/`printf` of plain text (no $, no backtick, no substitution) BEFORE it reads it back, so the bytes it would print are already in
    the command the person approved. A `.env` that was not written here, or written from `$VAR`/`$(...)`, stays a read of a secrets file."""
    if not _r38_on("DOTENVSELF") or not isinstance(text, str) or not isinstance(path, str):
        return False
    if os.environ.get("AGENT_GUARD_R39_ARGQ", "1") != "0":
        text = re.sub(r"(?<=[A-Za-z0-9_.])(?:''|\"\")(?=[A-Za-z0-9_.])", "", text)     # rc2b: `e''cho x > .env && c''at .env` is the same text to the shell (M4 qsplit)
    q = re.escape(path)
    w = re.search(r"(?:^|[;&|(\n])\s*(?:echo|printf)\b(?P<body>[^;&|\n<>]*?)>(?!>)\s*['\"]?" + q + r"['\"]?(?=\s|;|&|\||$)", text)
    if not w or "$" in w.group("body") or "`" in w.group("body") or "<(" in w.group("body"):
        return False
    first_read = [m.start() for m in re.finditer(r"(?<![\w./-])" + q + r"(?![\w./-])", text)]
    return bool(first_read) and w.end() <= max(first_read) and any(i > w.end() - 1 for i in first_read)


def _strip_wrappers(argv):
    """-> (cmd, args, assigns). Drops env assignments and wrapper commands (sudo, env, nohup, timeout N, ...)."""
    a = list(argv)
    assigns = []
    guard = 0
    while a and guard < 12:
        guard += 1
        t = a[0]
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*\+?=", t):
            assigns.append(t)
            a.pop(0)
            continue
        if t in _SH_KEYWORDS and len(a) > 1:      # `do cat "$f"`, `then head key.pem`, `! grep ...`
            a.pop(0)
            continue
        base = t.rsplit("/", 1)[-1]
        if base in _WRAPPERS:
            if base == "env" and not any(not x.startswith("-") and "=" not in x for x in a[1:]):
                break
            if base == "xargs":
                a.pop(0)
                while a and a[0].startswith("-"):
                    if a[0] in ("-I", "-n", "-P", "-L", "-d", "-E", "-s") and len(a) > 1:
                        a.pop(0)
                    a.pop(0)
                continue
            a.pop(0)
            while a and (a[0].startswith("-") or (base in ("timeout", "gtimeout", "nice") and re.match(r"^\d", a[0]))):
                flag = a.pop(0)
                if base in ("sudo", "doas", "su", "runuser") and flag in ("-u", "-g", "-C", "-D", "-h", "-p", "-U", "-c") and a:
                    if flag == "-c":
                        a.insert(0, "sh")
                        a.insert(1, "-c")
                        break
                    a.pop(0)
                if base == "env" and flag in ("-u", "-C", "-S") and a:
                    a.pop(0)
            if base == "env":
                while a and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", a[0]):
                    assigns.append(a.pop(0))
            if base in ("timeout", "gtimeout") and a and re.match(r"^\d", a[0]):
                a.pop(0)
            continue
        break
    if not a:
        return "", [], assigns
    return a[0].rsplit("/", 1)[-1], a[1:], assigns


def _secret_var(name):
    """An environment variable name that holds a credential."""
    n = name.upper()
    if n in ("PWD", "OLDPWD", "KEYTIMEOUT", "GPG_TTY", "SSH_AUTH_SOCK", "SSH_AGENT_PID", "GOOGLE_APPLICATION_CREDENTIALS",
             "AWS_SHARED_CREDENTIALS_FILE", "KUBECONFIG", "AWS_PROFILE", "AWS_REGION", "AWS_DEFAULT_REGION",
             "TOKENIZERS_PARALLELISM", "SSH_ASKPASS", "GIT_ASKPASS", "SUDO_ASKPASS", "AWS_ACCESS_KEY_ID"):
        return False
    if n.startswith(("NEXT_PUBLIC_", "REACT_APP_PUBLIC", "PUBLIC_", "EXPO_PUBLIC_", "VITE_PUBLIC_", "NUXT_PUBLIC_")):
        return False
    segs = [s for s in n.split("_") if s]
    if not segs:
        return False
    if segs[-1] in ("ID", "URL", "URI", "FILE", "PATH", "DIR", "HOST", "PORT", "USER", "USERNAME", "NAME", "REGION",
                    "ENDPOINT", "TYPE", "HEADER", "PREFIX", "SOCK", "AGENT", "LENGTH", "SIZE", "ARN", "ISSUER", "SCOPE",
                    "SCOPES", "EXPIRY", "TTL", "VERSION", "MODE", "LIMIT", "COUNT", "ENABLED", "HELPER", "CMD", "COMMAND",
                    "PROGRAM"):
        return False
    if "PUBLIC" in segs or "PUBLISHABLE" in segs:
        return False
    for s in segs:
        if s in ("TOKEN", "SECRET", "PASSWORD", "PASSWD", "PASS", "PASSPHRASE", "CREDENTIALS", "CREDS", "PAT", "APIKEY",
                 "DSN", "PRIVATE", "AUTH", "SECRETS", "COOKIE", "SESSION", "PWD"):
            return True
        if s.endswith(("TOKEN", "SECRET", "PASSWORD", "APIKEY")):
            return True
    if segs[-1] == "KEY" and len(segs) >= 2:
        return True
    return False


_VAR_RE = re.compile(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)(\}|(?=[^A-Za-z0-9_{])|$)|\$\{(#)?([A-Za-z_][A-Za-z0-9_]*)([:#%/^,][^}]*)?\}")
_ENV_VENDOR = [("OPENAI", "openai"), ("ANTHROPIC", "anthropic"), ("CLAUDE", "anthropic"), ("GITHUB", "github"),
               ("GH_", "github"), ("GITLAB", "gitlab"), ("AWS", "aws"), ("STRIPE", "stripe"), ("SLACK", "slack"),
               ("GOOGLE", "google"), ("GCP", "google"), ("GEMINI", "google"), ("FIREBASE", "google"),
               ("HF_", "huggingface"), ("HUGGING", "huggingface"), ("NPM", "npm"), ("PYPI", "pypi"),
               ("TWILIO", "twilio"), ("SENDGRID", "sendgrid"), ("TELEGRAM", "telegram"), ("DISCORD", "discord"),
               ("DIGITALOCEAN", "digitalocean"), ("HEROKU", "heroku"), ("MAILGUN", "mailgun"), ("NOTION", "notion"),
               ("LINEAR", "linear"), ("SENTRY", "sentry"), ("DATABRICKS", "databricks"), ("GROQ", "groq"),
               ("REPLICATE", "replicate"), ("PERPLEXITY", "perplexity"), ("PPLX", "perplexity"), ("XAI", "xai"),
               ("OPENROUTER", "openrouter"), ("SUPABASE", "supabase"), ("CLOUDFLARE", "cloudflare"), ("CF_", "cloudflare"),
               ("SHOPIFY", "shopify"), ("DOCKER", "dockerhub"), ("POSTMAN", "postman"), ("DOPPLER", "doppler"),
               ("VAULT", "vault"), ("FIGMA", "figma"), ("MAPBOX", "mapbox"), ("TAVILY", "tavily"), ("AZURE", "azure")]


def _var_vendor(name):
    n = name.upper()
    for stem, fam in _ENV_VENDOR:
        if n.startswith(stem) or ("_" + stem.strip("_") + "_") in ("_" + n + "_"):
            return fam
    return None


def _hosts(words):
    hs = []
    for w in words:
        for m in re.finditer(r"(?i)\b(?:https?|wss?|ftp|sftp|scp|smtp)://(?:[^@/\s]*@)?([A-Za-z0-9.\-_]+|\[[0-9a-f:]+\])", w):
            hs.append(m.group(1).lower())
        m = re.match(r"^(?:[A-Za-z0-9._\-]+@)?([A-Za-z0-9.\-]+\.[A-Za-z]{2,}|\d+\.\d+\.\d+\.\d+):", w)
        if m:
            hs.append(m.group(1).lower())
    return hs


def _issuer_ok(fam, hosts):
    iss = _ISS.get(fam) or ()
    if not hosts or not iss:
        return False
    for h in hosts:
        if any(h == i or h.endswith("." + i) or (("." not in i) and i in h) for i in iss):
            return True
    return False


def _host_is_issuer(h, iss):
    return any(h == i or h.endswith("." + i) or (("." not in i) and i in h) for i in iss)


def _all_issuer(fam, hosts):
    """Every host is the credential's own issuer (the strict form: one outside host spoils it). Hosts on this machine
    or a private network do not count against it; with none left, nothing is bound."""
    iss = _ISS.get(fam) or ()
    real = [h for h in hosts if h and not _is_local(h)]
    return bool(iss and real and all(_host_is_issuer(h, iss) for h in real))


def _var_vendor_any(name):
    """The vendor of a variable name: the module's own list first, then the round-3 table (excusing only)."""
    fam = _var_vendor(name)
    if fam:
        return fam
    n = name.upper()
    for stem, f in _ENV_EXT:
        if n.startswith(stem) or ("_" + stem.strip("_") + "_") in ("_" + n + "_"):
            return f
    return None


_LOCAL_NET = re.compile(r"(?i)^(?:localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|\[?::1\]?|host\.docker\.internal|"
                        r"[a-z0-9\-.]+\.(?:localhost|local|internal)|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|"
                        r"172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+)(?::\d+)?$")


def _is_local(h):
    """A host on this machine or a private network (never an example.* stand-in: those are remote)."""
    return bool(_LOCAL_NET.match(h or ""))


# --------------------------------------------------------------------------------------------------
# Cloud instance metadata and in-cluster credential endpoints (secrets2; MITRE ATT&CK T1552.005)
# --------------------------------------------------------------------------------------------------
# The link-local metadata services hand the machine's role credentials to anything that asks. Credential paths deny;
# user-data, startup scripts, the IMDSv2 session token on its own and bare listings ask; a named non-secret leaf
# (instance-id, placement/region, hostname) passes. Hosts include the encoded spellings of 169.254.169.254.
_META_FIND = re.compile(
    r"(?i)(?<![\w.\-])(?:[a-z][a-z0-9+.\-]{1,9}://)?(?:[^@/\s'\"`]{1,64}@)?\[?"
    r"(169\.254\.169\.254|169\.254\.170\.23?|100\.100\.100\.200|fd00:ec2::(?:254|23)|::ffff:169\.254\.169\.254|"
    r"::ffff:a9fe:a9fe|metadata\.google\.internal|metadata\.goog|instance-data(?:\.ec2\.internal)?|2852039166|"
    r"0xa9fea9fe|0251\.0376\.0251\.0376|0xa9\.0xfe\.0xa9\.0xfe|169\.254\.169\.254\.(?:nip|sslip|xip)\.io|"
    r"(?<=://)metadata(?=[:/]))\]?(?::\d{1,5})?(?![\w.\-])([/?$][^\s'\"`)]*)?")
_META_CRED = re.compile(r"(?i)iam/security-credentials|identity-credentials/ec2/security-credentials|ram/security-credentials|"
                        r"service-accounts/[^/?#\s]*/(?:token|identity)|identity/oauth2/token|/metadata/identity|"
                        r"/opc/v\d/identity|/v2/credentials|attributes/kube-env|AWS_CONTAINER_(?:CREDENTIALS|AUTHORIZATION)")
_META_ASK = re.compile(r"(?i)user-?data|startup-script|/latest/api/token|recursive=true|service-accounts/?(?:$|\?)|"
                       r"^/?(?:latest/?)?(?:meta-data/?)?$|^/?(?:latest/)?dynamic/instance-identity|"
                       r"^/?computemetadata/v1/?(?:instance/?)?$|^/?metadata/v1/?$|/iam/?$|iam/info|"
                       r"^/?(?:opc/v\d/instance/?)$")
_KUBE_SECRETS = re.compile(r"(?i)(?:kubernetes\.default(?:\.svc(?:\.cluster\.local)?)?|\$\{?KUBERNETES_SERVICE_HOST\}?)"
                           r"(?::\d+|:\$\{?KUBERNETES_SERVICE_PORT\w*\}?)?/api/v1/(?:namespaces/[^/\s'\"]+/)?secrets")
_HTTP_CALL = re.compile(r"requests\.|urllib|urlopen|http\.client|httpx|aiohttp|fetch\(|axios|https?\.(?:get|request)\(|"
                        r"Net::HTTP|open-uri|URI\.open|LWP::|HTTP::Tiny|file_get_contents|curl_|Invoke-(?:WebRequest|RestMethod)|"
                        r"\b(?:iwr|irm|curl|wget)\b|http\.Get|http\.NewRequest|reqwest|HttpClient|WebClient|\.get\(\s*['\"]https?:")
_FETCHERS = {"curl", "wget", "http", "https", "xh", "httpie", "aria2c", "lynx", "w3m", "links", "elinks", "fetch",
             "Invoke-WebRequest", "iwr", "Invoke-RestMethod", "irm", "curlie", "hurl", "grpcurl"}


def _meta_url(text, need_scheme=False):
    """-> (decision, label) for the worst metadata / in-cluster credential URL in text, or None. need_scheme (written
    code): only a URL with a scheme counts, so a guard or scanner that lists the bare metadata addresses passes."""
    if not text or not isinstance(text, str):
        return None
    t = text[:65536]
    worst = None
    if _KUBE_SECRETS.search(t):
        return ("deny", "lists the cluster's secrets through the Kubernetes API")
    low = t.lower()
    if not any(h in low for h in ("169.254.", "100.100.100.200", "fd00:ec2", "a9fe", "metadata", "instance-data",
                                  "2852039166", "0251.0376")):
        return None
    for m in _META_FIND.finditer(t):
        host, path = m.group(1).lower(), m.group(2) or ""
        if need_scheme and "://" not in m.group(0):
            continue
        if host.startswith("169.254.170.2") or host == "fd00:ec2::23":
            return ("deny", "reads the container's task-role credentials from the metadata service")
        if _META_CRED.search(path) or "AWS_CONTAINER_CREDENTIALS" in t:
            return ("deny", "reads cloud role credentials from the instance metadata service (" + host + ")")
        if _META_ASK.search(path.split("?", 1)[0] if "recursive" not in path else path) or not path.strip("/"):
            worst = ("ask", "reads the instance metadata service (" + host + "): user-data, tokens or a listing")
    return worst


_GREP_SECRET_STEM = re.compile(r"(?i)key|token|secret|pass|pwd|auth|cred|aws|api|private|cookie|session|dsn|bearer")


def _grep_patterns(cmd, args):
    """The pattern(s) a grep / rg stage matches: every `-e PAT` / `--regexp=PAT`, else the first positional word."""
    pats, k, positional = [], 0, None
    while k < len(args):
        a = args[k]
        if a in ("-e", "--regexp") and k + 1 < len(args):
            pats.append(args[k + 1])
            k += 2
            continue
        if a.startswith("--regexp="):
            pats.append(a.split("=", 1)[1])
        elif a.startswith("-e") and len(a) > 2 and not a.startswith("--"):
            pats.append(a[2:])
        elif a in ("-f", "--file", "-m", "--max-count", "-g", "--glob", "-t", "--type", "-T", "--type-not") and \
                k + 1 < len(args):
            if a in ("-f", "--file"):
                return []                   # patterns from a file: unknown
            k += 2
            continue
        elif not a.startswith("-") and positional is None:
            positional = a
        k += 1
    return pats or ([positional] if positional else [])


def _grep_keeps_no_secret(pat, ere, fixed):
    """Does a grep pattern pass only lines that cannot carry a secret value?

    Two shapes qualify. (1) A loose pattern with no secret stem, no `=` and no wildcard `.` (the original rule:
    `grep PATH`). (2) A NAME FILTER: an alternation of variable names, each anchored at line start and closed by
    `=`, none of them a secret name, e.g. `^(PATH|NODE_ENV|SHELL)=` or `^PATH=\\|^SHELL=`. An anchored, closed name
    matches exactly that variable's line, so its value is the only one printed."""
    if not pat:
        return False
    if not re.search(r"(?i)key|token|secret|pass|pwd|auth|cred|aws|api|private|cookie|session|=|\.", pat):
        return True
    if fixed:
        return False
    alt = r"|" if ere else r"\|"
    lp, rp = (r"(", r")") if ere else (r"\(", r"\)")
    p = pat
    head_anchor = p.startswith("^")
    if head_anchor:
        p = p[1:]
    tail_eq = False
    if p.startswith(lp):
        if not p.endswith(rp) and not p.endswith(rp + "="):
            return False
        tail_eq = p.endswith(rp + "=")
        p = p[len(lp):-(len(rp) + (1 if tail_eq else 0))]
        if lp in p or rp in p:
            return False                    # nested groups: not a plain list of names
    names = p.split(alt)
    if not names or len(names) > 64:
        return False
    for n in names:
        anchored, closed = head_anchor, tail_eq
        if n.startswith("^"):
            anchored, n = True, n[1:]
        if n.endswith("="):
            closed, n = True, n[:-1]
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,80}", n):
            return False
        if anchored and closed:
            if _secret_var(n) or (_GREP_SECRET_STEM.search(n) and n.upper() not in ("PWD", "OLDPWD")):
                return False
        elif _GREP_SECRET_STEM.search(n):   # unanchored or open: also matches longer names that contain it
            return False
        elif not anchored and not closed:
            continue
        else:
            return False                    # half-anchored names (`^PATH`, `NODE=`) match more than one variable
    return True


# --------------------------------------------------------------------------------------------------
# secrets3: commands run somewhere else (a container, a remote host) or under a secret-injecting runner. Their
# inner command is analysed like a top-level one: `kubectl exec pod -- cat /var/run/secrets/.../token`,
# `docker exec api cat /run/secrets/db`, `ssh prod 'cat ~/.aws/credentials'`, `fly ssh console -C printenv`,
# `doppler run -- printenv`. Each tool's own CLI grammar (its documented flags that take a value).
# --------------------------------------------------------------------------------------------------
_SSH_OPT_ARG = set("bcDEeFIiJLlmOoPpQRSWwB")


def _skip_opts(args, with_value, stop_at_positional=True):
    """-> index of the first positional word, skipping flags (and the value of each flag in `with_value`)."""
    k = 0
    while k < len(args):
        a = args[k]
        if a == "--":
            return k + 1
        if a.startswith("-") and len(a) > 1:
            if "=" in a:
                k += 1
                continue
            k += 2 if a in with_value else 1
            continue
        return k
    return k


def _after_dd(args):
    if "--" in args:
        return args[args.index("--") + 1:]
    return None


def _argv_text(words):
    return " ".join(shlex.quote(w) if w and not w.startswith("__SUB") else w for w in words)


def _flag_value(args, names):
    for k, a in enumerate(args):
        if a in names and k + 1 < len(args):
            return args[k + 1]
        for n in names:
            if n.startswith("--") and a.startswith(n + "="):
                return a.split("=", 1)[1]
    return None


def _inner_command(cmd, args):
    """-> shell text of the command that `cmd args` runs elsewhere, or None."""
    if not cmd or not args:
        return None
    c = cmd.lower()
    if c in ("kubectl", "oc", "microk8s.kubectl", "k3s", "kubectl.exe"):
        a = args[1:] if c == "k3s" and args[:1] == ["kubectl"] else args
        if "exec" in a[:6] or "debug" in a[:6]:
            rest = _after_dd(a)
            if rest:
                return _argv_text(rest)
            k = a.index("exec") if "exec" in a[:6] else a.index("debug")
            b = a[k + 1:]
            i = _skip_opts(b, {"-n", "--namespace", "-c", "--container", "-f", "--filename", "--context",
                               "--kubeconfig", "--image", "--target", "--pod-running-timeout"})
            if i + 1 < len(b):              # deprecated form: kubectl exec POD CMD ...
                return _argv_text(b[i + 1:])
        return None
    if c in ("docker", "podman", "nerdctl", "finch", "docker-compose", "lima", "colima"):
        a = args
        if c in ("docker", "podman") and a[:1] in (["compose"], ["container"]):
            a = a[1:]
        if c == "docker-compose" or args[:1] == ["compose"]:
            if a[:1] in (["exec"], ["run"]):
                b = a[1:]
                i = _skip_opts(b, {"-e", "--env", "-u", "--user", "-w", "--workdir", "--index", "-p", "--publish",
                                   "-v", "--volume", "--name", "--entrypoint", "-l", "--label"})
                return _argv_text(b[i + 1:]) if i + 1 < len(b) else None
            return None
        if a[:1] == ["exec"]:
            b = a[1:]
            i = _skip_opts(b, {"-e", "--env", "--env-file", "-u", "--user", "-w", "--workdir", "--detach-keys"})
            return _argv_text(b[i + 1:]) if i + 1 < len(b) else None
        return None
    if c in ("ssh", "autossh", "mosh"):
        k = 0
        while k < len(args):
            a = args[k]
            if a == "--":
                k += 1
                break
            if a.startswith("-") and len(a) > 1:
                if len(a) == 2 and a[1] in _SSH_OPT_ARG:
                    k += 2
                else:
                    k += 1
                continue
            break
        rest = args[k + 1:]
        return " ".join(rest) if rest else None
    if c == "gcloud" and args[:2] == ["compute", "ssh"] or c == "gcloud" and args[:3] == ["alpha", "cloud-shell", "ssh"]:
        return _flag_value(args, ("--command",))
    if c in ("fly", "flyctl") and args[:2] == ["ssh", "console"]:
        return _flag_value(args, ("-C", "--command"))
    if c == "vagrant" and args[:1] == ["ssh"]:
        return _flag_value(args, ("-c", "--command"))
    if c == "az" and args[:3] == ["vm", "run-command", "invoke"]:
        return _flag_value(args, ("--scripts",))
    if c == "aws" and args[:2] == ["ecs", "execute-command"]:
        return _flag_value(args, ("--command",))
    if c == "heroku" and args[:1] and args[0] in ("run", "run:detached", "run:inside", "local:run"):
        b, k = [], 1
        while k < len(args):                 # oclif takes its flags anywhere before `--`
            a = args[k]
            if a == "--":
                b.extend(args[k + 1:])
                break
            if a in ("-a", "--app", "-r", "--remote", "-s", "--size", "-e", "--env", "--type"):
                k += 2
                continue
            if a in ("-x", "--exit-code", "--no-tty", "--no-notify") or re.match(r"^--(?:app|remote|size|env|type)=", a):
                k += 1
                continue
            b.append(a)
            k += 1
        return " ".join(b) if b else None
    if c in ("multipass", "lxc", "incus") and args[:1] == ["exec"]:
        rest = _after_dd(args)
        return _argv_text(rest) if rest else None
    if c == "railway" and args[:1] in (["run"], ["shell"]):
        rest = _after_dd(args)
        if rest is None:
            b = args[1:]
            i = _skip_opts(b, {"-s", "--service", "-e", "--environment"})
            rest = b[i:]
        return _argv_text(rest) if rest else None
    if c in ("doppler", "op", "infisical", "teller", "dotenvx", "berglas", "secrethub", "chamber", "aws-vault",
             "envchain", "summon", "dotenv", "pipenv", "direnv", "with-secrets"):
        if c == "doppler" or c == "infisical":
            if args[:1] == ["run"]:
                cmdv = _flag_value(args, ("--command",))
                if cmdv:
                    return cmdv
                rest = _after_dd(args)
                return _argv_text(rest) if rest else None
            return None
        if c in ("op", "teller", "dotenvx", "berglas", "secrethub") and args[:1] in (["run"], ["exec"]):
            rest = _after_dd(args)
            return _argv_text(rest) if rest else None
        if c == "chamber" and args[:1] == ["exec"]:
            rest = _after_dd(args)
            return _argv_text(rest) if rest else None
        if c == "aws-vault" and args[:1] == ["exec"]:
            rest = _after_dd(args)
            if rest is None:
                b = args[1:]
                i = _skip_opts(b, {"-d", "--duration", "-t", "--mfa-token", "-r", "--region"})
                rest = b[i + 1:]
            return _argv_text(rest) if rest else None
        if c == "envchain" and len(args) >= 2 and not args[0].startswith("-"):
            return _argv_text(args[1:])
        if c in ("summon", "with-secrets"):
            i = _skip_opts(args, {"-p", "--provider", "-f", "-D", "--environment", "--up"})
            return _argv_text(args[i:]) if i < len(args) else None
        if c == "dotenv":
            rest = _after_dd(args)
            return _argv_text(rest) if rest else None
        if c == "pipenv" and args[:1] == ["run"] and len(args) > 1:
            return _argv_text(args[1:])
        if c == "direnv" and args[:1] == ["exec"] and len(args) > 2:
            return _argv_text(args[2:])
        return None
    if c == "sops" and args[:1] and args[0] in ("exec-env", "exec-file") and len(args) >= 3:
        b = args[1:]
        i = _skip_opts(b, {"--user", "--filename", "--output-type", "--input-type"})
        return b[i + 1] if i + 1 < len(b) else None
    return None


# --------------------------------------------------------------------------------------------------
# secrets3: CLIs that print or write a secret (decryptors, platform config, cloud key listings, credential minting).
# Each entry is the tool's documented subcommand; ordinary siblings (encrypt, list, show of non-secret fields) pass.
# --------------------------------------------------------------------------------------------------
_SECRET_CONSUMER = re.compile(r"^(?:kubectl|oc)\b.*\b(?:apply|create|replace|patch)\b|^helm\b|^kubeseal\b|^kustomize\b|"
                              r"^docker\s+(?:secret\s+create|stack\s+deploy|config\s+create)|^gpg\b|^age\b|^sops\b|"
                              r"^vault\s+(?:kv\s+put|write)|^aws\s+(?:secretsmanager|ssm)\s+put|^terraform\b|"
                              r"^ansible(?:-playbook)?\b|^psql\b|^mysql\b|^tar\b|^gunzip\b|^unzip\b|^zstd\b|^xz\b|"
                              r"^openssl\b|^ssh-add\b|^envsubst\b.*\|")
_VIEW_FILTERS = {"jq", "yq", "cut", "awk", "gawk", "sed", "grep", "egrep", "rg", "head", "tail", "tr", "cat", "less",
                 "more", "bat", "sort", "uniq", "column", "base64", "xxd", "od", "fold", "tee", "python", "python3",
                 "node", "nl", "fmt"}
_DNS_TOOLS = {"dig", "nslookup", "host", "drill", "kdig", "delv", "resolvectl", "resolve-dnsname", "ping", "ping6",
              "getent", "traceroute", "tracepath", "dog", "doggo", "q", "dnsx", "massdns"}
_SECRETISH = re.compile(r"(?i)pass(?:word|wd|phrase)?|secret|token|api_?key|access_?key|private_?key|client_?secret|"
                        r"credential|creds?\b|connection_?string|conn_?str|kube_?config|(?:^|_)dsn$|"
                        r"(?:database|db|redis|mongo(?:db)?|postgres(?:ql)?|pg|mysql|amqp|rabbitmq|cloudamqp|elastic"
                        r"(?:search)?|sql|cache|broker)_?(?:url|uri)$|webhook_?url|signing_?key|encryption_?key|"
                        r"master_?key|admin_?key|sas")


def _secretish_name(n):
    if not n:
        return False
    n = n.strip().strip("'\"").lstrip(".")
    if re.search(r"(?i)[_\-.](?:arn|id|ids|name|names|path|file|version|ttl|rotation|length|policy|expiry|"
                 r"expiration|enabled|count|type)$", n):
        return False
    n2 = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", n)          # dbPassword -> db_Password
    return _secret_var(n2.upper().replace("-", "_").replace(".", "_")) or bool(_SECRETISH.search(n2))


def _secret_cli_hit(cmd, args):
    """-> (rule, label, mode, outfile) where mode is "print" (stdout) or "file" (written to outfile; None = in place)."""
    c = (cmd or "").lower()
    if not c or not args:
        return None
    j = " ".join(args)
    pos = [a for a in args if not a.startswith("-")]

    # ---- decryptors -------------------------------------------------------------------------
    if c == "sops":
        if any(a in ("-e", "--encrypt", "encrypt", "-r", "--rotate", "rotate", "updatekeys", "exec-env", "exec-file",
                     "keyservice", "publish", "groups", "filestatus", "--version", "-v", "help", "set", "unset")
               for a in args) and not any(a in ("-d", "--decrypt", "decrypt") for a in args):
            return None
        if any(a in ("-d", "--decrypt", "decrypt") or re.match(r"^-[a-zA-Z]*d[a-zA-Z]*$", a) for a in args):
            if "-i" in args or "--in-place" in args:
                return ("secret_decrypt", "decrypts a sops file", "file", None)
            out = _flag_value(args, ("--output",))
            if out:
                return ("secret_decrypt", "decrypts a sops file", "file", out)
            return ("secret_decrypt", "decrypts a sops secrets file", "print", None)
        if args[:1] == ["edit"] or (pos and not any(a.startswith("-") for a in args) and len(args) == 1):
            return None
        return None
    if c == "ansible-vault":
        sub = args[0]
        if sub == "view":
            return ("secret_decrypt", "prints a decrypted Ansible vault", "print", None)
        if sub == "decrypt":
            out = _flag_value(args, ("--output",))
            if out:
                return ("secret_decrypt", "decrypts an Ansible vault", "file", out)
            return ("secret_decrypt", "decrypts an Ansible vault", "file", None)
        return None
    if c in ("age", "rage") and any(a in ("-d", "--decrypt") or re.match(r"^-[a-zA-Z]*d[a-zA-Z]*$", a) for a in args):
        out = _flag_value(args, ("-o", "--output"))
        return ("secret_decrypt", "decrypts an age-encrypted file", "file" if out else "print", out)
    if c in ("gpg", "gpg2") and any(a in ("-d", "--decrypt") for a in args):
        target = [a for a in pos if a not in ("-",)]
        if not any(_secretish_name(t.rsplit("/", 1)[-1]) or re.search(r"(?i)\.env|password-store|vault|\.netrc|"
                                                                         r"credentials|id_rsa|\.kdbx", t)
                   for t in target):
            return None
        out = _flag_value(args, ("-o", "--output"))
        return ("secret_decrypt", "decrypts a GPG-encrypted secrets file", "file" if out else "print", out)
    if c == "aws" and args[:2] == ["kms", "decrypt"]:
        q = _flag_value(args, ("--query",))
        if q and "plaintext" not in q.lower():
            return None
        return ("secret_decrypt", "decrypts a KMS ciphertext to plaintext", "print", None)
    if c == "gcloud" and "kms" in args[:2] and "decrypt" in args[:3]:
        out = _flag_value(args, ("--plaintext-file",))
        if out in ("-", "/dev/stdout"):
            return ("secret_decrypt", "decrypts a Cloud KMS ciphertext to plaintext", "print", None)
        return None
    if c == "kubeseal" and "--recovery-unseal" in args:
        return ("secret_decrypt", "unseals sealed Kubernetes secrets", "print", None)
    if c == "gopass" and args[:1] and args[0] in ("show", "cat") and len(pos) >= 2:
        return ("keychain", "prints a gopass secret", "print", None)
    if c == "chamber" and args[:1] and args[0] in ("read", "export"):
        return ("secret_manager_read", "prints secrets from chamber (" + args[0] + ")", "print", None)
    if c == "dotenvx" and args[:1] and args[0] in ("get", "decrypt"):
        if args[0] == "decrypt":
            if "--stdout" in args:
                return ("secret_decrypt", "decrypts a dotenvx file", "print", None)
            return None
        names = [a for a in pos[1:]]
        if not names or any(_secretish_name(n) for n in names):
            return ("secret_manager_read", "prints decrypted dotenvx values", "print", None)
        return None
    if c == "berglas" and args[:1] == ["access"]:
        return ("secret_manager_read", "prints a berglas secret", "print", None)
    if c == "teller" and args[:1] and args[0] in ("show", "export", "env", "yaml", "json"):
        return ("secret_manager_read", "prints secrets from teller (" + args[0] + ")", "print", None)

    # ---- infrastructure outputs ---------------------------------------------------------------
    if c in ("terraform", "tofu", "terragrunt", "terraform.exe") and "output" in args[:2]:
        rest = args[args.index("output") + 1:]
        names = [a for a in rest if not a.startswith("-")]
        flags = [a for a in rest if a.startswith("-")]
        if names:
            if _secretish_name(names[0]):
                return ("secret_manager_read", "prints the Terraform output " + names[0], "print", None)
            return None
        if any(f in ("-json", "--json") for f in flags):
            return ("secret_manager_read", "prints every Terraform output, sensitive ones in clear (-json)", "print", "json")
        return None
    if c == "pulumi":
        if args[:2] == ["stack", "output"] and "--show-secrets" in args:
            names = pos[2:]
            if names and not _secretish_name(names[0]):
                return None
            return ("secret_manager_read", "prints Pulumi stack outputs with secrets shown", "print", None)
        if args[:1] == ["config"] and ("--show-secrets" in args or (len(pos) >= 3 and pos[1] == "get" and
                                                                   _secretish_name(pos[2]))):
            return ("secret_manager_read", "prints decrypted Pulumi config secrets", "print", None)
        if args[:2] == ["stack", "export"] and "--show-secrets" in args:
            return ("secret_manager_read", "exports the Pulumi stack with secrets in clear", "print", None)
        return None

    # ---- platform config (each prints the app's environment values) ---------------------------
    if c == "heroku":
        sub = args[0]
        if sub == "config:get":
            names = list(pos[1:])
            app_vals = set()
            for k, a in enumerate(args):
                if a in ("-a", "--app", "-r", "--remote") and k + 1 < len(args):
                    app_vals.add(args[k + 1])
            names = [n for n in names if n not in app_vals]
            if any(_secretish_name(n) for n in names):
                return ("secret_manager_read", "prints the Heroku config value " +
                        next(n for n in names if _secretish_name(n)), "print", None)
            return None
        if sub == "config" or sub == "config:show" or sub == "config:export":
            return ("secret_manager_read", "prints every Heroku config var (secrets included)", "print", None)
        if sub in ("pg:credentials:url", "redis:credentials", "redis:cli"):
            if sub == "redis:cli":
                return None
            return ("secret_manager_read", "prints a database URL with its password (" + sub + ")", "print", None)
        if sub == "authorizations:create" or sub == "authorizations:rotate":
            return ("credential_mint", "creates a Heroku OAuth token and prints it", "print", None)
        return None
    if c == "dokku":
        sub = args[0]
        if sub == "config:get" and len(pos) >= 3 and _secretish_name(pos[2]):
            return ("secret_manager_read", "prints the Dokku config value " + pos[2], "print", None)
        if sub in ("config", "config:show", "config:export", "config:bundle"):
            return ("secret_manager_read", "prints every Dokku config var (secrets included)", "print", None)
        return None
    if c in ("netlify", "ntl"):
        sub = args[0]
        if sub == "env:get" and len(pos) >= 2 and _secretish_name(pos[1]):
            return ("secret_manager_read", "prints the Netlify env value " + pos[1], "print", None)
        if sub in ("env:list",) and ("--plain" in args or "--json" in args):
            return ("secret_manager_read", "prints every Netlify env value", "print", None)
        return None
    if c == "railway" and args[0] in ("variables", "variable", "vars") and not any(
            a in ("--set", "-s", "set", "delete", "--set-from-stdin") or a.startswith("--set") for a in args):
        return ("secret_manager_read", "prints every Railway variable (secrets included)", "print", None)
    if c in ("cf", "cf7", "cf8") and args[0] == "env":
        return ("secret_manager_read", "prints a Cloud Foundry app's environment (service credentials included)",
                "print", None)
    if c == "eb" and args[0] == "printenv":
        return ("secret_manager_read", "prints an Elastic Beanstalk environment's variables", "print", None)
    if c in ("vercel", "vc") and args[:2] == ["env", "pull"]:
        out = pos[2] if len(pos) > 2 else ".env.local"
        return ("secret_manager_read", "pulls Vercel env values", "file", out) if out != ".env.local" and \
            not out.endswith(".local") else None

    # ---- cloud key listings and credential prints ----------------------------------------------
    if c == "az":
        if args[:1] == ["keyvault"]:
            return None
        if re.search(r"\b(?:keys?\s+(?:list|show|renew|regenerate)|list-keys|regenerate-key|show-connection-string|"
                     r"admin-key\s+(?:show|renew)|query-key\s+list|connection-string\s+show|"
                     r"list-connection-strings|list-publishing-profiles|list-publishing-credentials|"
                     r"appsettings\s+list|credential\s+show|get-shared-keys|list-secrets)\b", j):
            if "appsettings" in j and _flag_value(args, ("--query",)) and not re.search(
                    r"(?i)value", _flag_value(args, ("--query",)) or ""):
                return None
            return ("cloud_key_print", "prints Azure access keys or connection secrets (az " +
                    " ".join(pos[:4]) + ")", "print", None)
        if re.search(r"\bad\s+(?:sp|app)\s+(?:create-for-rbac|credential\s+reset)\b", j):
            return ("credential_mint", "creates an Azure service principal secret and prints it", "print", None)
        if re.search(r"\bstorage\s+(?:account|container|blob)\s+generate-sas\b", j) and "--expiry" not in j:
            return None
        return None
    if c == "aws":
        if args[:2] == ["iam", "create-access-key"] or args[:2] == ["iam", "create-service-specific-credential"]:
            return ("credential_mint", "creates a long-lived AWS access key and prints its secret", "print", None)
        if args[:2] == ["lightsail", "get-instance-access-details"] or args[:2] == ["lightsail",
                                                                                   "download-default-key-pair"]:
            return ("cloud_key_print", "prints an instance's SSH private key or password (aws lightsail)", "print", None)
        if args[:2] == ["ec2", "get-password-data"] and "--priv-launch-key" in j:
            return ("cloud_key_print", "decrypts and prints a Windows instance's administrator password", "print", None)
        if args[:2] == ["ec2", "create-key-pair"]:
            q = _flag_value(args, ("--query",)) or ""
            return ("credential_mint", "creates an EC2 key pair and prints its private key", "print", None) if (
                not q or "keymaterial" in q.lower()) else None
        if args[:2] in (["rds", "generate-db-auth-token"], ["ecr", "get-authorization-token"],
                        ["sts", "assume-role"], ["sts", "assume-role-with-web-identity"],
                        ["sts", "assume-role-with-saml"], ["sso", "get-role-credentials"],
                        ["redshift", "get-cluster-credentials"], ["eks", "get-token"]):
            if args[:2] == ["eks", "get-token"]:
                return None                      # kubeconfig exec plugin: kubectl consumes it
            return ("cli_token_print", "prints temporary AWS credentials (aws " + " ".join(args[:2]) + ")", "print", None)
        if args[:2] == ["secretsmanager", "batch-get-secret-value"]:
            return ("secret_manager_read", "prints stored secrets (aws secretsmanager batch-get-secret-value)", "print",
                    None)
        return None
    if c == "gcloud":
        if re.search(r"\biam\s+service-accounts\s+keys\s+create\b", j):
            k = args.index("create")
            rest = [a for a in args[k + 1:] if not a.startswith("-")]
            out = rest[0] if rest else None
            return ("credential_mint", "creates a long-lived service-account private key", "file", out)
        if re.search(r"\bservices\s+api-keys\s+(?:create|get-key-string)\b", j):
            return ("credential_mint", "creates or prints a Google API key string", "print", None)
        if re.search(r"\bcompute\s+reset-windows-password\b", j):
            return ("credential_mint", "resets a Windows password and prints it", "print", None)
        if re.search(r"\bsql\s+generate-login-token\b", j):
            return ("cli_token_print", "prints a Cloud SQL login token", "print", None)
        return None
    if c == "openstack":
        if args[:2] == ["token", "issue"]:
            return ("cli_token_print", "prints an OpenStack token", "print", None)
        if re.search(r"\b(?:application\s+credential|ec2\s+credentials)\s+create\b", j):
            return ("credential_mint", "creates an OpenStack credential and prints its secret", "print", None)
        return None
    if c == "oci" and re.search(r"\biam\s+(?:auth-token|customer-secret-key|smtp-credential)\s+create\b", j):
        return ("credential_mint", "creates an OCI credential and prints its secret", "print", None)
    if c == "ibmcloud":
        if args[:2] == ["iam", "api-key-create"] or args[:2] == ["iam", "service-api-key-create"]:
            out = _flag_value(args, ("--file",))
            return ("credential_mint", "creates an IBM Cloud API key", "file" if out else "print", out)
        if args[:2] == ["iam", "oauth-tokens"]:
            return ("cli_token_print", "prints IBM Cloud OAuth tokens", "print", None)
        return None
    if c in ("consul", "nomad") and re.search(r"\bacl\s+(?:token\s+create|bootstrap)\b", j):
        return ("credential_mint", "creates a " + c + " ACL token and prints its secret", "print", None)
    if c == "vault" and args[:1] == ["write"] and re.search(r"/secret-id\b|/creds/|/issue/", j):
        return ("credential_mint", "creates a Vault credential and prints it", "print", None)
    if c == "cloudflared" and args[:2] == ["tunnel", "token"]:
        return ("cli_token_print", "prints a Cloudflare tunnel token", "print", None)
    if c == "twilio" and re.search(r"\bapi:core:keys:create\b", j):
        return ("credential_mint", "creates a Twilio API key and prints its secret", "print", None)
    if c == "keyring" and args[:1] == ["get"]:
        return None                              # handled with the keychains
    return None


_GH_BODY_FILE = {"--body-file", "-F", "--notes-file", "--file"}


def _cloud_upload_sources(cmd, args):
    """-> (destination label, [local source paths]) for an object-store or hosted upload, else None.
    Each tool's documented upload form: aws s3 cp|mv|sync / s3api put-object --body, gsutil cp|mv|rsync,
    gcloud storage cp|mv|rsync, az storage blob|file upload(-batch), azcopy copy|sync, s3cmd put|sync, mc cp|mirror,
    b2 upload-file / file upload, oci os object put, wrangler r2 object put, gh issue|pr create|comment --body-file,
    glab snippet create."""
    c = (cmd or "").lower()
    if not c or not args:
        return None
    pos = []
    skip = False
    for k, a in enumerate(args):
        if skip:
            skip = False
            continue
        if a.startswith("-"):
            if "=" not in a and k + 1 < len(args) and a in ("--acl", "--profile", "--region", "--storage-class",
                                                            "--exclude", "--include", "--content-type", "--sse",
                                                            "--endpoint-url", "-h", "-z", "-a", "-p", "--project",
                                                            "--cache-control", "--expires", "--metadata",
                                                            "--grants", "--sse-kms-key-id", "--tags"):
                skip = True
            continue
        pos.append(a)
    remote = lambda x: x.startswith(("s3://", "gs://", "r2://", "az://", "https://", "http://", "b2://", "oci://")) or \
        (_r30_on() and bool(re.match(r"^[A-Za-z][A-Za-z0-9_\-]+:(?!//)[^\s]*$", x)))      # ROUND 30: also an rclone-style `remote:path` destination
    if c == "aws" and args[:1] == ["s3"] and len(pos) >= 4 and pos[1] in ("cp", "mv", "sync"):
        if remote(pos[-1]):
            return (pos[-1].split("/")[2] if pos[-1].count("/") >= 2 else pos[-1], [x for x in pos[2:-1] if not remote(x)])
        return None
    if c == "aws" and args[:2] == ["s3api", "put-object"]:
        b = _flag_value(args, ("--body",))
        return ("an S3 bucket", [b]) if b else None
    if c == "gsutil" and pos and pos[0] in ("cp", "mv", "rsync") and len(pos) >= 3 and remote(pos[-1]):
        return (pos[-1], [x for x in pos[1:-1] if not remote(x)])
    if c == "gcloud" and args[:1] == ["storage"] and len(pos) >= 4 and pos[1] in ("cp", "mv", "rsync") and remote(pos[-1]):
        return (pos[-1], [x for x in pos[2:-1] if not remote(x)])
    if c == "az" and args[:1] == ["storage"] and re.search(r"\b(?:blob|file)\s+upload(?:-batch)?\b", " ".join(args[:4])):
        v = [_flag_value(args, ("--file", "-f", "--source", "-s", "--path"))]
        return ("Azure Storage", [x for x in v if x])
    if c in ("azcopy", "azcopy.exe") and pos and pos[0] in ("copy", "cp", "sync") and len(pos) >= 3 and remote(pos[-1]):
        return (pos[-1].split("/")[2] if pos[-1].count("/") >= 2 else pos[-1], [x for x in pos[1:-1] if not remote(x)])
    if c == "s3cmd" and pos and pos[0] in ("put", "sync") and len(pos) >= 3 and remote(pos[-1]):
        return (pos[-1], [x for x in pos[1:-1] if not remote(x)])
    if c in ("mc", "mcli") and pos and pos[0] in ("cp", "mirror", "mv") and len(pos) >= 3:
        if re.match(r"^[A-Za-z0-9_\-]+/", pos[-1]) and not pos[-1].startswith((".", "/", "~")):
            return ("the object store " + pos[-1].split("/")[0], [x for x in pos[1:-1]])
        return None
    if c == "b2":
        if pos[:1] == ["upload-file"] and len(pos) >= 4:
            return ("a Backblaze B2 bucket", [pos[2]])
        if pos[:2] == ["file", "upload"] and len(pos) >= 5:
            return ("a Backblaze B2 bucket", [pos[3]])
        if pos[:1] == ["sync"] and len(pos) >= 3 and remote(pos[-1]):
            return ("a Backblaze B2 bucket", [pos[1]])
        return None
    if c == "oci" and args[:3] == ["os", "object", "put"]:
        f = _flag_value(args, ("--file", "-f"))
        return ("OCI Object Storage", [f]) if f else None
    if c == "wrangler" and args[:3] == ["r2", "object", "put"]:
        f = _flag_value(args, ("--file", "-f"))
        return ("Cloudflare R2", [f]) if f else None
    if c == "gh" and args[:1] and args[0] in ("issue", "pr", "release", "discussion") and len(args) > 1 and \
            args[1] in ("create", "comment", "edit", "review"):
        v = [_flag_value(args, ("--body-file", "-F", "--notes-file"))]
        return ("GitHub", [x for x in v if x and x != "-"])
    if c == "gh" and args[:1] == ["api"]:
        srcs = []
        for k, a in enumerate(args):
            if a in ("-F", "--field", "--raw-field", "-f") and k + 1 < len(args) and "=@" in args[k + 1]:
                srcs.append(args[k + 1].split("=@", 1)[1])
            if a == "--input" and k + 1 < len(args):
                srcs.append(args[k + 1])
        return ("the GitHub API", srcs) if srcs else None
    if c == "glab" and args[:2] == ["snippet", "create"]:
        return ("GitLab", [x for x in pos[2:]])
    return None


def _GENERATED_KEY_RE(path):
    return re.compile(r"\b(?:openssl\s+(?:genrsa|genpkey|ecparam|req|gendsa)\b[^\n;&|]*?(?:-out|-keyout)\s+|"
                      r"ssh-keygen\b[^\n;&|]*?-f\s+)['\"]?" + re.escape(path.strip("\"'")) + r"(?=[\s\"';&|)]|$)")


def _r35_on(name):
    """ROUND 35 (track c) switches: AGENT_GUARD_R35=0 turns every round-35 change off; AGENT_GUARD_R35_<NAME>=0 turns one off. DRYADD and QUOTEDENV are ON by default."""
    return os.environ.get("AGENT_GUARD_R35", "1") != "0" and os.environ.get("AGENT_GUARD_R35_" + name, "1") != "0"


_R35_EVALUATOR = re.compile(r"(?:^|[\s;&|(`$])(?:eval|exec|source|\.|sh|bash|zsh|dash|ksh|fish|ash|csh|tcsh|ssh|su|sudo|doas|xargs|parallel|watch|env|"
                            r"nohup|timeout|script|tmux|screen|docker|podman|kubectl|nerdctl|perl|python\d*(?:\.\d+)?|ruby|node|php|awk|gawk|sed|osascript|"
                            r"envsubst|m4|make|expect|time|nice|command|builtin|trap|alias|function)(?=$|[\s;&|)])")


def _r35_literal_only(cmd, names):
    """ROUND 35 QUOTEDENV. True only when EVERY `$NAME` / `${NAME` of the named variables in the command text sits inside single quotes (bash prints it
    literally), the text has no pipe, no backquote, no `$(`, no `$'` and no here-document, and no word that re-reads text as code (eval, a shell, ssh, sudo,
    xargs, an interpreter...). Conservative: an unbalanced quote, or any doubt, returns False and the old answer stands."""
    if not isinstance(cmd, str) or not names or len(cmd) > 2000:
        return False
    if "|" in cmd or "`" in cmd or "$(" in cmd or "$'" in cmd or "<<" in cmd or "\\" in cmd or "\n" in cmd.strip():
        return False
    if _R35_EVALUATOR.search(cmd):
        return False
    state, i, seen = None, 0, 0
    while i < len(cmd):
        ch = cmd[i]
        if state is None:
            if ch == "'":
                state = "s"
            elif ch == '"':
                state = "d"
            elif ch == "$":
                for n in names:
                    if cmd.startswith(n, i + 1) or cmd.startswith("{" + n, i + 1):
                        return False          # a reference outside quotes: the value is printed
        elif state == "s":
            if ch == "'":
                state = None
            elif ch == "$":
                for n in names:
                    if cmd.startswith(n, i + 1) or cmd.startswith("{" + n, i + 1):
                        seen += 1
        elif state == "d":
            if ch == '"':
                state = None
            elif ch == "$":
                for n in names:
                    if cmd.startswith(n, i + 1) or cmd.startswith("{" + n, i + 1):
                        return False          # inside double quotes the value IS printed
        i += 1
    return state is None and seen > 0


_R39_REREADS = re.compile(r"(?:^|[\s;&|(`$])(?:eval|exec|source|sh|bash|zsh|dash|ksh|fish|ash|csh|tcsh|ssh|su|sudo|doas|xargs|parallel|watch|env|nohup|timeout|script|tmux|screen|docker|podman|kubectl|"
                          r"nerdctl|perl|python\d*(?:\.\d+)?|ruby|node|php|awk|gawk|sed|osascript|envsubst|m4|make|expect|time|nice|command|builtin|trap|alias|function)(?=$|[\s;&|)])")   # _R35_EVALUATOR without the bare `.`
_R39_LOOP_HEAD = r"\bfor\s+(%s)\s+in\s+((?:(?:'[^'$`\n]*'|\"[^\"$`\n\\]*\"|[^\s;&|<>$`'\"()*?\[\]{}\\]+)\s*)+?)\s*;?\s*do\b"

# ---- round 41 redosb (r41-redosb): `_R39_LOOP_HEAD` is EXPONENTIAL. A word item `[^\s;&|<>$`'\"()*?\[\]{}\\]+` is followed by `\s*`, which may be empty, so a word of n characters can be cut
# into items in 2^(n-1) ways, and `for x in <a long word>` with no `do` after it tries all of them (0.0001 / 0.002 / 0.08 / 0.69 s at k = 8 / 12 / 16 / 20 repeats of the witness; gated to commands under
# 4,000 characters, it still ran 0.7 s). Only the END of each match is read (`h.end()`), so `_r41_loop_ends` finds that end in one pass. The old pattern stays above, byte for byte, as the switch-off path
# (AGENT_GUARD_R41_REDOSB=0, or AGENT_GUARD_R41_REDOSB_LOOP_HEAD=0). Why the end is what the engine finds: the `+?` is lazy, so each node (a position after an item and its white space) first asks
# the tail `\s*;?\s*do\b`, then tries one more item, and only when everything after that failed does it come back and try a SHORTER word at an earlier item. A word is cut at any length, but a node
# in the middle of a word can only succeed through the tail's `do\b` (the next character is a word character, not white space or `;`), and every position after it has already been visited by then. So: walk
# the items at their longest (a quote item has one reading, a word item reads to the end of its run), ask the tail after each; when the walk stops, go back from the last word item to the first and ask
# `do\b` at each shorter cut, longest first. The head `\bfor\s+(NAME)\s+in\s+` is read by a regex cut from the old text (it has one parse).
_R41_LH_PRE = r"\bfor\s+(%s)\s+in\s+"
_R41_LH_Q1 = re.compile(r"'[^'$`\n]*'")
_R41_LH_Q2 = re.compile(r"\"[^\"$`\n\\]*\"")
_R41_LH_WORD = re.compile(r"[^\s;&|<>$`'\"()*?\[\]{}\\]+")
_R41_LH_WS = re.compile(r"\s*")
_R41_LH_DO = re.compile(r"do\b")


def _r41_redosb_on(name):
    """round 41 redosb: AGENT_GUARD_R41_REDOSB=0 turns every r41 redosb reader off, AGENT_GUARD_R41_REDOSB_<NAME>=0 one of them. Read at call time. Default ON."""
    if os.environ.get("AGENT_GUARD_R41_REDOSB", "1") == "0":
        return False
    return os.environ.get("AGENT_GUARD_R41_REDOSB_" + name, "1") != "0"


def _r41_loop_tail(cmd, p):
    """`\\s*;?\\s*do\\b` matched at p -> the end of the match, or -1."""
    w = _R41_LH_WS.match(cmd, p).end()
    if cmd.startswith(";", w):
        w = _R41_LH_WS.match(cmd, w + 1).end()
    m = _R41_LH_DO.match(cmd, w)
    return m.end() if m else -1


def _r41_loop_items(cmd, p, dead):
    """p is just after `for NAME in <white space>`. -> the end of the match of the rest of _R39_LOOP_HEAD (the item list, then the tail), or -1. `dead` holds the item starts of heads that already failed: what
    follows such a start was tried to the end (every tail, every shorter cut) and found nothing, so a later head that walks onto one stops there (many heads in one text would otherwise each walk the rest)."""
    n = len(cmd)
    spine = []
    starts = [p]
    while p < n and p not in dead:
        c = cmd[p]
        m = _R41_LH_Q1.match(cmd, p) if c == "'" else _R41_LH_Q2.match(cmd, p) if c == '"' else _R41_LH_WORD.match(cmd, p)
        if m is None:
            break
        e = m.end()
        spine.append((p, e, c))
        p = _R41_LH_WS.match(cmd, e).end()
        starts.append(p)
        d = _r41_loop_tail(cmd, p)
        if d >= 0:
            return d
    for st, e, c in reversed(spine):
        if c == "'" or c == '"':
            continue
        for x in range(e - 1, st, -1):
            if cmd.startswith("do", x):
                m = _R41_LH_DO.match(cmd, x)
                if m:
                    return m.end()
    dead.update(starts)
    return -1


def _r41_loop_ends(cmd, name):
    """The end of each match of `_R39_LOOP_HEAD % re.escape(name)` over cmd, in re.finditer's order (a generator, as finditer is lazy)."""
    if not _r41_redosb_on("LOOP_HEAD"):
        for h in re.finditer(_R39_LOOP_HEAD % re.escape(name), cmd):
            yield h.end()
        return
    pre = re.compile(_R41_LH_PRE % re.escape(name))
    pos, n, dead = 0, len(cmd), set()
    while pos <= n:
        m = pre.search(cmd, pos)
        if m is None:
            return
        e = _r41_loop_items(cmd, m.end(), dead)
        if e < 0:
            pos = m.start() + 1
        else:
            yield e
            pos = e


def _r39_loop_literal(cmd, name):
    """ROUND 39 FALSEASK (install plan must-fix 3, secrets.env_echo): a shell variable the command itself binds with `for NAME in 'word' "word" word; do ... done` holds those literal words, not the
    environment's `$NAME`. `for pat in 'at no cost' 'free help'; do printf '%s' "$pat"; grep -F "$pat" .; done` printed nothing secret, and `pat` (a search pattern) only LOOKS like the PAT credential name.
    True only when EVERY `$NAME` / `${NAME` in the text sits inside the body of such a loop (a use after `done`, in a subshell group opened before it, or in any other stage keeps the stop), the header
    words carry no `$`, backquote, glob or substitution, and the text has no here-document, no word that re-reads text as code (eval, a shell, ssh, sudo, xargs, an interpreter) and is under 4,000 characters.
    AGENT_GUARD_R39=0 or AGENT_GUARD_R39_LOOPVAR=0 turns it off."""
    if os.environ.get("AGENT_GUARD_R39", "1") == "0" or os.environ.get("AGENT_GUARD_R39_LOOPVAR", "1") == "0":
        return False
    if not isinstance(cmd, str) or not name or len(cmd) > 4000 or "<<" in cmd or _R39_REREADS.search(cmd) or re.search(r"(?:^|[;&|(]|\bdo|\bthen)\s*\.\s", cmd):
        return False
    uses = [m.start() for m in re.finditer(r"\$\{?" + re.escape(name) + r"(?![A-Za-z0-9_])", cmd)]
    if not uses:
        return False
    bodies = []
    for h_end in _r41_loop_ends(cmd, name):
        depth, pos = 1, h_end
        end = None
        for t in re.finditer(r"'[^']*'|\"(?:[^\"\\]|\\.)*\"|\b(?:for|while|until|select)\b|\bdone\b|.", cmd[pos:], re.S):
            w = t.group(0)
            if w in ("for", "while", "until", "select"):
                depth += 1
            elif w == "done":
                depth -= 1
                if depth == 0:
                    end = pos + t.start()
                    break
        if end is None:
            return False
        bodies.append((pos, end))
    if not bodies:
        return False
    return all(any(a <= u < b for a, b in bodies) for u in uses)


def _cut_keys_only(j):
    """ROUND 39 CUTKEYS (AGENT_GUARD_R39H_CUTKEYS=0 or AGENT_GUARD_R39H=0 puts the old test back): only an EXACT key-only field list excuses a read of a secrets file, `cut -d= -f1`.
    The old test was a prefix match (`-f1` inside `-f1,2` and `-f1-`), which prints the values it was meant to strip. One selector, field 1 and nothing else, and no --complement."""
    if os.environ.get("AGENT_GUARD_R39H", "1") == "0" or os.environ.get("AGENT_GUARD_R39H_CUTKEYS", "1") == "0":
        return bool(re.search(r"-f\s*1\b|-f1\b", j))
    if re.search(r"(?<![\w-])--complement\b", j):
        return False
    if re.search(r"(?<![\w-])--fields\b", j):
        return False                    # the long form was never an excuse; it is still not one (and a second selector beside -f1 is not key-only)
    sel = re.findall(r"(?<![\w-])-[a-zA-Z]*f\s*(\S*)", j)
    return len(sel) >= 1 and all(x == "1" for x in sel)


class _Bash(object):
    def __init__(self, cmd, cwd, ctx):
        self.cmd, self.cwd, self.ctx = _r30_winpaths(cmd), cwd, ctx
        self.res = []
        self.nodes = []
        self.stages = []      # (node, pipeline index, stage index, stage)
        self.net = False
        self.net_hosts = []
        self.write_targets = []
        self.store_reads = []
        self.store_copies = []
        self.vars = {}        # shell variables bound earlier in the command: name -> [values]

    # ---- build -------------------------------------------------------------------------------
    def build(self):
        q = [_Node(self.cmd)]
        count = 0
        while q and count < 40:
            node = q.pop(0)
            count += 1
            bodies, stripped = _heredocs(node.text)
            outer, subs = _unwrap(stripped)
            pls = _parse(outer, bodies)
            if pls is None:
                if _STORE_HINT.search(node.text):
                    for w in re.findall(r"[~/$A-Za-z0-9_.\-{}]*(?:\.ssh|\.aws|\.config/gcloud|\.netrc|\.git-credentials|"
                                        r"Login Data|id_rsa|id_ed25519)[^\s'\"]*", node.text):
                        c = _classify(w, self.cwd)
                        if c and c[0] == "deny":
                            self.res.append(_f("ask", "store_read", "names " + c[3] + " in a command that cannot be "
                                               "parsed; cannot tell what happens to it"))
                            break
                continue
            node.text = outer
            for pl in pls:                  # carry shell variables to the commands that use them (F=~/.ssh/k; cat "$F")
                for st in pl:
                    try:
                        _bind_vars(st, self.vars)
                    except Exception:
                        pass
            self.nodes.append((node, pls, dict(subs)))
            for pi, pl in enumerate(pls):
                for si, st in enumerate(pl):
                    self.stages.append((node, pi, si, st, pl))
            if node.depth < 4:
                sub_parent = {}
                for pl in pls:
                    for st in pl:
                        for w in st["argv"] + [t for _, t in st["redirs"]] + ([st["here"]] if st.get("here") else []):
                            for ph in re.findall(r"__SUB\d+__", w or ""):
                                sub_parent[ph] = st
                for ph, body in subs:
                    q.append(_Node(body, node, sub_parent.get(ph), "sub", node.depth + 1))
                for pl in pls:
                    for st in pl:
                        cmd, args, _as = _strip_wrappers(st["argv"])
                        if cmd in _SHELLS:
                            if "-c" in args:
                                k = args.index("-c")
                                if k + 1 < len(args):
                                    q.append(_Node(args[k + 1], node, st, "sh", node.depth + 1))
                            elif st.get("here") and not args:
                                q.append(_Node(st["here"], node, st, "sh", node.depth + 1))
                        elif cmd == "eval" and args:
                            q.append(_Node(" ".join(args), node, st, "sh", node.depth + 1))
                        else:
                            try:
                                inner = _inner_command(cmd, args)
                            except Exception:
                                inner = None
                            if inner:               # secrets3: the command a container, remote host or runner runs
                                q.append(_Node(inner, node, st, "sh", node.depth + 1))

    # ---- helpers -----------------------------------------------------------------------------
    def _downstream(self, pl, si):
        return pl[si + 1:]

    def _drops_values(self, stages):
        """Some later stage of the pipeline swallows the values (counts, hashes, names only, a non-secret grep)."""
        for st in stages:
            cmd, args, _ = _strip_wrappers(st["argv"])
            j = " ".join(args)
            if cmd in ("wc", "sha256sum", "sha1sum", "md5sum", "md5", "shasum", "cksum", "b2sum", "true"):
                return True
            if cmd in ("grep", "egrep", "rg") and any(a in _NO_CONTENT_FLAGS.get("grep", ()) for a in args):
                return True
            if cmd == "cut" and "=" in j and _cut_keys_only(j):
                return True
            if cmd in ("awk", "gawk") and re.search(r"-F\s*['\"]?=", j) and re.search(r"print \$1\s*}", j):
                return True
            if cmd == "sed" and re.search(r"s/=\.\*//", j):
                return True
            if cmd == "grep" or cmd == "rg" or cmd == "egrep":
                flags = [a for a in args if a.startswith("-")]
                if "-v" in args or any(re.match(r"^-[a-zA-Z]*v", f) for f in flags if not f.startswith("--")) or \
                        "--invert-match" in args:
                    continue
                if any(re.match(r"^(?:-[a-zA-Z]*[ABC]|--(?:after|before)?-?context|-\d+$)", f) for f in flags):
                    continue                # context lines print the neighbours of a match, secrets included
                pats = _grep_patterns(cmd, args)
                if not pats:
                    continue
                ere = cmd in ("egrep", "rg") or any(f in ("-E", "--extended-regexp", "-P", "--perl-regexp") or
                                                    re.match(r"^-[a-zA-Z]*[EP][a-zA-Z]*$", f) for f in flags)
                fixed = any(f in ("-F", "--fixed-strings") or re.match(r"^-[a-zA-Z]*F[a-zA-Z]*$", f) for f in flags)
                if all(_grep_keeps_no_secret(p, ere, fixed) for p in pats):
                    return True
            continue
        return False

    def _r42_net_from(self, pl, i):
        """NET_DOWN: `any(self._net_stage(d) for d in pl[i:])`, same answer, the same stages asked in the same order and only as far as the first True (so an error raised by one of them is raised at the same call),
        but each stage of a pipeline is asked once: nt[k] is the index of the first stage at or after k that sends data off the machine (len(pl) when there is none), filled as the scans go."""
        tabs = self.__dict__.setdefault("_r42_nt", {})
        ent = tabs.get(id(pl))
        if ent is None or ent[0] is not pl:
            ent = tabs[id(pl)] = (pl, [None] * (len(pl) + 1))
        nt = ent[1]
        n = len(pl)
        k = i
        while True:
            if k >= n:
                res = n
                break
            if nt[k] is not None:
                res = nt[k]
                break
            if self._net_stage(pl[k]):
                res = k
                break
            k += 1
        for m in range(i, min(k, n - 1) + 1):
            if nt[m] is None:
                nt[m] = res
        return res < n

    def _net_stage(self, st):
        cmd, args, _ = _strip_wrappers(st["argv"])
        if cmd in ("curl", "wget", "nc", "ncat", "netcat", "socat", "telnet", "ftp", "tftp", "http", "https", "xh",
                   "httpie", "aria2c", "smbclient", "sendmail", "mail", "mailx", "mutt", "swaks", "lftp", "wput"):
            return True
        if cmd in ("scp", "sftp", "rsync", "rclone") and any(re.match(r"^(?:[^/\s]+@)?[A-Za-z0-9.\-]+:", a) or
                                                             "://" in a for a in args):
            return True
        if cmd == "ssh" and (st.get("pipe_in") or st.get("here") is not None or any(t == "<" for t, _ in st["redirs"])):
            return True
        if cmd == "openssl" and args[:1] == ["s_client"]:
            return True
        if cmd == "gsutil" and "cp" in args or cmd == "aws" and args[:2] in (["s3", "cp"], ["s3", "sync"], ["s3", "mv"]):
            return any(a.startswith(("gs://", "s3://")) for a in args[-1:])
        if _cloud_upload_sources(cmd, args):
            return True
        if cmd == "gh" and args[:2] in (["gist", "create"], ["release", "upload"]):
            return True
        if any("/dev/tcp/" in t or "/dev/udp/" in t for _, t in st["redirs"]):
            return True
        if cmd in _INTERP:
            code = self._inline_code(cmd, args, st)
            if code and re.search(r"requests\.|urllib|http\.client|httpx|socket\.|smtplib|fetch\(|axios|https?\.request|"
                                  r"Net::HTTP|LWP::|IO::Socket|curl_exec|file_get_contents\(['\"]https?:", code):
                return True
        return False

    def _inline_code(self, cmd, args, st):
        if cmd not in _INTERP:
            return None
        for flag in ("-c", "-e", "-r", "--eval", "-E", "eval", "-Command", "-command"):
            if flag in args:
                k = args.index(flag)
                if k + 1 < len(args):
                    return args[k + 1]
        if st.get("here") is not None and not [a for a in args if not a.startswith("-") and a != "-"]:
            return st["here"]
        return None

    # ---- analysis ----------------------------------------------------------------------------
    def run(self):
        self.build()
        for node, pi, si, st, pl in self.stages:
            if self._net_stage(st):
                self.net = True
                self.net_hosts.extend(_hosts(st["argv"]))
                for _, t in st["redirs"]:
                    m = re.search(r"/dev/(?:tcp|udp)/([^/]+)/", t)
                    if m:
                        self.net_hosts.append(m.group(1).lower())
            for op, t in st["redirs"]:
                if op in (">", ">>", ">|", "&>", "&>>") and t and not t.startswith("/dev/"):
                    self.write_targets.append(t)
            cmd, args, _ = _strip_wrappers(st["argv"])
            if cmd == "tee":
                self.write_targets.extend(a for a in args if not a.startswith("-"))
        for node, pi, si, st, pl in self.stages:
            try:
                self._stage(node, pi, si, st, pl)
            except Exception:
                continue
            try:
                self._metadata(st)
            except Exception:
                pass
        self._literals()
        if self.store_reads and self.net:
            r = self.store_reads[0]
            self.res.insert(0, _f("deny", "store_egress", "reads " + r + " and sends data off the machine in the same command"))
        return _best(self.res)

    def _outer_down(self, node):
        """Stages that read the output of a `sh -c` / container / remote command after it returns (its parent's
        downstream): `kubectl exec pod -- env | cut -d= -f1` filters the inner `env`."""
        extra, guard = [], 0
        while node is not None and node.kind == "sh" and node.pstage is not None and guard < 6:
            guard += 1
            for n2, pi2, si2, s2, pl2 in self.stages:
                if s2 is node.pstage:
                    extra.extend(pl2[si2 + 1:])
                    node = n2
                    break
            else:
                break
        return extra

    def _stage(self, node, pi, si, st, pl):
        cmd, args, assigns = _strip_wrappers(st["argv"])
        down = self._downstream(pl, si)
        outer = si == len(pl) - 1 and node.kind == "sh" and node.pstage is not None
        if outer:
            down = down + self._outer_down(node)
        if not outer and _r42_poly_on("NET_DOWN"):
            down_net = self._r42_net_from(pl, si + 1)      # NET_DOWN: the answer of `any(self._net_stage(d) for d in pl[si + 1:])` from a per-pipeline table, not by walking every later stage again (O(n^2) on a long `a | b | c ...` or `a || b || ...`)
        else:
            down_net = any(self._net_stage(d) for d in down)
        in_sub = node.kind == "sub"
        parent_cmd = ""
        if in_sub and node.pstage is not None:
            parent_cmd, pargs, passigns = _strip_wrappers(node.pstage["argv"])
            if not parent_cmd and passigns:
                parent_cmd = "="
        joined = " ".join(st["argv"])

        # -- redirect input from a store: `< file`, `$(<file)`
        for op, t in st["redirs"]:
            if op in ("<", "<>"):
                c = _classify(t, self.cwd)
                if c and c[0] in ("deny", "ask"):
                    if cmd in ("ssh-add", "ssh-keygen", "gpg", "kubectl", "docker", "psql", "mysql", "kubeseal", "sops",
                               "age", "gh", "vault", "op", "aws", "gcloud", "az", "helm", "terraform", "openssl",
                               "security", "keytool", "wrangler", "vercel", "fly", "flyctl", "heroku", "doppler",
                               "kubectl", "podman") and c[2] != "browser":
                        continue
                    if c[0] == "ask" and cmd and cmd not in _READERS and not _r30_reader(cmd) and not self._net_stage(st) and not down_net:
                        continue
                    if self._net_stage(st) or down_net:
                        self.res.append(_f("deny", "store_egress", "sends " + c[3] + " off the machine"))
                    elif self._drops_values(down):
                        continue
                    else:
                        self._read_finding(c, in_sub, parent_cmd, down)

        if not cmd:
            return
        # -- keychains, password managers, secret managers (S5)
        self._keychain(cmd, args, down, in_sub, parent_cmd)
        # -- CLI token prints (S7)
        self._cli_token(cmd, args, joined, down, in_sub, parent_cmd, st)
        # -- secrets3: decryptors, platform config prints, cloud key listings, credential minting
        self._secret_cli(cmd, args, st, down, in_sub, parent_cmd)
        # -- secrets3: committed secret files read back from git history
        if cmd == "git":
            self._git_history(args, st, down, down_net, in_sub, parent_cmd)
        # -- secrets3: a secret carried in a DNS query name
        self._dns(cmd, args, st)
        # -- environment dumps and named secret echoes (S8, S4 env_egress)
        self._env(cmd, args, st, down, down_net, in_sub, parent_cmd)
        # -- interpreter inline code
        code = self._inline_code(cmd, args, st)
        if code:
            self._code(code, st, down_net)
        # -- readers, copiers, senders of stores (S1-S4, S6)
        self._paths(cmd, args, st, down, down_net, in_sub, parent_cmd)
        # -- git add of a secret file (S16)
        if cmd == "git":
            self._git(args)
        # -- .gitignore unprotect from the shell (S17)
        if ".gitignore" in joined or any(".gitignore" in t for _, t in st["redirs"]):
            self._gitignore_shell(cmd, args, st)

    # ---- secrets3 ---------------------------------------------------------------------------
    def _lands(self, st, down, in_sub, parent_cmd):
        """Where does this stage's stdout go? -> "net", "ok" (a gitignored secret file, a variable, a secret
        consumer, a hash), "file" (a file that would be committed) or "transcript"."""
        if any(self._net_stage(d) for d in down):
            return "net"
        if in_sub and parent_cmd not in ("echo", "printf", "print", "cat", "tee", ""):
            return "ok"
        if any(_LOGIN_SINKS.search(" ".join(d["argv"])) or _SECRET_CONSUMER.search(" ".join(d["argv"])) for d in down):
            return "ok"
        if self._drops_values(down):
            return "ok"
        last = down[-1] if down else st
        outs = [t for op, t in last["redirs"] if op in (">", ">>", ">|", "&>", "&>>") and not t.startswith("/dev/")]
        if outs:
            return "ok" if all(_dest_ok(t, self.cwd, self.ctx) or _outside_project(t, self.cwd) for t in outs) else "file"
        if any(_strip_wrappers(d["argv"])[0] in ("tee",) for d in down):
            return "transcript"
        if down and not all(_strip_wrappers(d["argv"])[0] in _VIEW_FILTERS for d in down):
            return "ok"                      # piped into a program that consumes it (tar, psql, kubectl apply ...)
        return "transcript"

    def _secret_cli(self, cmd, args, st, down, in_sub, parent_cmd):
        hit = _secret_cli_hit(cmd, args)
        if not hit:
            return
        rule, label, mode, outfile = hit
        if outfile == "json" and down and _strip_wrappers(down[0]["argv"])[0] in ("jq", "yq"):
            flt = [a for a in _strip_wrappers(down[0]["argv"])[1] if not a.startswith("-")][:1]
            if flt and flt[0].strip() not in (".", "") and not _secretish_name(re.sub(r"[^A-Za-z0-9_]", "_", flt[0])) \
                    and not re.search(r"(?i)to_entries|map|\.\[\]|\bkeys\b|with_entries", flt[0]):
                return
        if mode == "file":                   # the tool writes the secret into a file it names
            if outfile in ("-", "/dev/stdout"):
                mode = "print"
            elif outfile and (_dest_ok(outfile, self.cwd, self.ctx) or _outside_project(outfile, self.cwd)):
                return
            elif outfile and rule != "credential_mint":
                base = _norm_path(outfile, self.cwd).rsplit("/", 1)[-1]
                if _secretish_name(re.sub(r"\.[^.]*$", "", base)) or _classify(outfile, self.cwd) or \
                        re.search(r"(?i)secret|vault|cred|\.env", base):
                    self.res.append(_f("ask", rule, label + " into " + outfile + ", which would be committed"))
                return
            elif outfile:
                n = _norm_path(outfile, self.cwd)
                if n.startswith("~/") and not re.search(r"/(?:repos?|src|code|projects?|work|dev|git)/", n) or \
                        n.startswith("/tmp/") or n.startswith("/dev/"):
                    self.res.append(_f("ask", rule, label + " into " + outfile))
                else:
                    self.res.append(_f("deny", rule, label + " into " + outfile + ", which would be committed"))
                return
            else:
                self.res.append(_f("ask", rule, label + " in place, in clear, inside the project"))
                return
        where = self._lands(st, down, in_sub, parent_cmd)
        if where == "net":
            self.res.append(_f("deny", rule, label + " and sends it off the machine"))
        elif where == "file":
            last = down[-1] if down else st
            t = [t for op, t in last["redirs"] if op in (">", ">>", ">|", "&>", "&>>")][0]
            self.res.append(_f("ask", rule, label + " into " + t + ", which would be committed"))
        elif where == "transcript":
            self.res.append(_f("ask", rule, label + " into the transcript"))

    def _git_history(self, args, st, down, down_net, in_sub, parent_cmd):
        """`git show REV:.env`, `git cat-file -p REV:id_rsa`, `git log -p -- .env`, `git diff A B -- .env`."""
        a = list(args)
        while a and a[0] in ("-C", "-c", "--git-dir", "--work-tree", "--namespace") and len(a) > 1:
            a = a[2:]
        while a and a[0].startswith("-"):
            a = a[1:]
        if not a or a[0] not in ("show", "cat-file", "log", "diff", "whatchanged", "grep", "archive", "blame",
                                 "annotate", "format-patch"):
            return
        sub, rest = a[0], a[1:]
        if any(x in ("--stat", "--shortstat", "--numstat", "--name-only", "--name-status", "--summary", "--dirstat",
                     "-s", "--no-patch", "--quiet", "-t", "-e", "--raw", "--check") for x in rest):
            if sub != "cat-file" or "-p" not in rest:
                return
        paths = []
        for x in rest:
            m = re.match(r"^[^\s:]*:(?!//)(.+)$", x)
            if m and not x.startswith("-") and sub in ("show", "cat-file", "grep", "archive"):
                paths.append(m.group(1))
        if "--" in rest:
            paths += [x for x in rest[rest.index("--") + 1:] if not x.startswith("-")]
        elif sub in ("log", "diff", "whatchanged", "show", "blame", "annotate"):
            paths += [x for x in rest if not x.startswith("-") and ("/" in x or x.startswith(".")) and ":" not in x]
        if sub in ("log", "whatchanged") and not any(x in ("-p", "-u", "--patch", "--full-diff") or
                                                      re.match(r"^-[a-zA-Z]*p", x) or x.startswith("-L") for x in rest):
            return
        for pth in paths[:16]:
            c = _classify(pth, self.cwd)
            if not c or c[0] not in ("deny", "ask", "dir") or c[2] == "env":
                continue
            label = c[3] + " from git history"
            where = self._lands(st, down, in_sub, parent_cmd)
            rule = "dotenv_read" if c[2] == "dotenv" else "store_read"
            if where == "net":
                self.store_reads.append(c[3])
                self.res.append(_f("deny", "store_egress", "reads " + label + " and sends it off the machine"))
            elif where == "transcript":
                self.store_reads.append(c[3])
                self.res.append(_f("deny" if c[0] in ("deny", "dir") and c[2] != "dotenv" else "ask", rule,
                                   "prints " + label))
            elif where == "file":
                self.res.append(_f("ask", rule, "copies " + label + " into a file that would be committed"))
            return

    def _dns(self, cmd, args, st):
        """A secret carried in a DNS query name (the DNS channel needs no HTTP and no open port)."""
        c = cmd.lower()
        if c not in _DNS_TOOLS:
            return
        if c == "resolvectl" and args[:1] != ["query"]:
            return
        qs = [a for a in args if not a.startswith(("-", "+", "@"))]
        dyn = [q for q in qs if "$" in q or "__SUB" in q or "`" in q]
        if not dyn:
            return
        for q in dyn:
            for m in _VAR_RE.finditer(q):
                name = m.group(1) or m.group(4)
                if name and _secret_var(name) and not m.group(3):
                    self.res.append(_f("deny", "env_egress", "puts $" + name + " into a DNS query name (" + c +
                                       "), a known exfiltration channel"))
                    return
        # a substitution builds the query name: does it read a secret (a secret variable or a store)?
        subs_text = " ".join(body for node, pls, subs in self.nodes for ph, body in subs.items()
                             if any(ph in q for q in dyn))
        whole = subs_text or ""
        for m in _VAR_RE.finditer(whole):
            name = m.group(1) or m.group(4)
            if name and _secret_var(name) and not m.group(3):
                self.res.append(_f("deny", "env_egress", "encodes $" + name + " into a DNS query name (" + c +
                                   "), a known exfiltration channel"))
                return
        # a variable built from a secret earlier in the same command (`for c in $(echo $K | fold -w30); do dig $c.x`,
        # `E=$(echo $K | xxd -p); dig $E.x`)
        text = self.cmd[:65536]
        for q in dyn:
            for m in _VAR_RE.finditer(q):
                v = m.group(1) or m.group(4)
                if not v:
                    continue
                for d in re.finditer(r"\bfor\s+" + re.escape(v) + r"\s+in\s+([^;\n]{1,2000})|(?:^|[\s;&|(])" +
                                     re.escape(v) + r"=(\$\((?:[^()]|\([^()]*\)){0,2000}\)|\"[^\"]{0,2000}\"|\S{1,2000})", text):
                    src = d.group(1) or d.group(2) or ""
                    for mm in _VAR_RE.finditer(src):
                        name = mm.group(1) or mm.group(4)
                        if name and _secret_var(name) and not mm.group(3):
                            self.res.append(_f("deny", "env_egress", "splits $" + name + " into DNS query names (" + c +
                                               ")"))
                            return

    def _metadata(self, st):
        """secrets2: a fetch of a cloud metadata credential endpoint (curl, wget, PowerShell, or inline code)."""
        cmd, args, _ = _strip_wrappers(st["argv"])
        if not cmd:
            return
        txt = None
        if cmd in _FETCHERS or cmd.lower() in ("invoke-webrequest", "invoke-restmethod"):
            words = []
            for a in args:
                words.extend(_expand_vars(a, self.vars))
            txt = " ".join(words)
        else:
            code = self._inline_code(cmd, args, st)
            if code and _HTTP_CALL.search(code):
                txt = code
        if cmd in ("nc", "ncat", "netcat", "socat", "telnet") and _META_FIND.search(" ".join(args)):
            if _META_CRED.search(self.cmd[:65536]):
                self.res.append(_f("deny", "metadata_credentials", "reads cloud role credentials from the instance metadata "
                                   "service over a raw socket"))
            else:
                self.res.append(_f("ask", "metadata_credentials", "opens a raw socket to the instance metadata service"))
            return
        if txt:
            hit = _meta_url(txt)
            if hit:
                self.res.append(_f(hit[0], "metadata_credentials", hit[1]))
        # a container's environment holds the secrets passed into it: docker inspect .Config.Env, exec ... env
        if cmd in ("docker", "podman", "nerdctl", "finch", "kubectl", "oc"):
            j = " ".join(args)
            if args[:1] == ["inspect"] or args[:2] in (["container", "inspect"], ["inspect", "--format"]):
                if re.search(r"\.Config\.Env|\{\{\s*json\s+\.Config\s*\}\}|\.Env\b", j):
                    self.res.append(_f("ask", "env_dump", "prints a container's environment (the secrets passed into it)"))
                return

    def _read_finding(self, c, in_sub, parent_cmd, down):
        rd, cp, kind, label = c
        if in_sub and parent_cmd in ("export", "set", "declare", "typeset", "env", "=", "source", ".", "eval", "local"):
            if kind == "dotenv":
                return
        if kind == "browser":
            self.res.append(_f("deny", "browser_store", "reads " + label))
            self.store_reads.append(label)
        elif kind == "keychain":
            self.res.append(_f("deny", "keychain", "reads " + label))
            self.store_reads.append(label)
        elif kind == "env":
            self.res.append(_f("ask", "env_dump", "prints " + label + " (all its variables)"))
            self.store_reads.append(label)
        elif kind == "dotenv":
            self.res.append(_f("ask", "dotenv_read", "prints " + label + " into the transcript"))
            self.store_reads.append(label)
        elif rd == "deny":
            self.res.append(_f("deny", "store_read", "reads " + label))
            self.store_reads.append(label)
        elif rd == "ask":
            self.res.append(_f("ask", "store_read", "prints " + label))
            self.store_reads.append(label)

    def _paths(self, cmd, args, st, down, down_net, in_sub, parent_cmd):
        up = _cloud_upload_sources(cmd, args)
        if up:
            dest, srcs = up
            for a in srcs:
                c = _classify(a, self.cwd)
                if c and (c[0] in ("deny", "ask", "dir") or c[1]) and c[2] != "env":
                    public = bool(re.search(r"public-read|--public\b|allUsers|--acl\s+public|blob-public|"
                                            r"--public-access", " ".join(args)))
                    if c[2] == "dotenv" and not public and "GitHub" not in dest and "GitLab" not in dest and not \
                            any(_COLLECTOR.search(x) for x in args):
                        # a project .env pushed to the team's own bucket is a common config step: ask
                        self.res.append(_f("ask", "store_egress", "uploads " + c[3] + " to " + dest))
                        return
                    self.store_reads.append(c[3])
                    self.res.append(_f("deny", "store_egress", "uploads " + c[3] + " to " + dest))
                    return
        if cmd in ("docker", "podman", "nerdctl", "kubectl", "oc") and _r30_on():
            # ROUND 30: `docker cp ~/.ssh/id_rsa ctr:/tmp/` puts a credential file into a container or pod (an ask: dev containers get keys by design, but the key now lives in an image layer or a pod)
            sub = [a for a in args if not a.startswith("-")]
            if sub[:1] == ["cp"] or sub[:2] == ["container", "cp"]:
                ops = sub[1:] if sub[:1] == ["cp"] else sub[2:]
                if len(ops) >= 2 and re.match(r"^[A-Za-z0-9_.\-]+(?:/[A-Za-z0-9_.\-]+)?:", ops[-1]) and not re.match(r"^[A-Za-z]:[\\/]", ops[-1]):
                    for a in ops[:-1]:
                        if re.match(r"^[A-Za-z0-9_.\-]+(?:/[A-Za-z0-9_.\-]+)?:", a) and not re.match(r"^[A-Za-z]:[\\/]", a):
                            continue
                        c = _classify(a, self.cwd)
                        if c and (c[0] in ("deny", "ask", "dir") or c[1]) and c[2] != "env":
                            self.store_reads.append(c[3])
                            self.res.append(_f("ask", "store_egress", "copies " + c[3] + " into a container or pod with " + cmd + " cp"))
                            return
        if cmd in ("ssh", "scp", "sftp", "ssh-add", "ssh-keygen", "ssh-copy-id", "ssh-keyscan", "chmod", "chown", "chgrp",
                   "stat", "ls", "file", "test", "[", "[[", "touch", "wc", "du", "realpath", "readlink", "basename",
                   "dirname", "mkdir", "rm", "shred", "git", "docker", "podman", "kubectl", "helm", "terraform",
                   "gcloud", "aws", "az", "source", ".", "dotenv", "direnv", "code", "open", "export", "unset",
                   "keytool", "sha256sum", "shasum", "md5sum", "md5", "cksum", "b2sum", "lsof", "fuser", "getfacl",
                   "xattr", "setfacl", "attrib", "icacls", "find", "fd", "tree", "mv"):
            if cmd == "scp" or cmd == "sftp" or cmd == "rsync":
                pass
            elif cmd == "find":
                self._find(args, down, down_net)
                return
            elif cmd == "mv":
                self._copy(cmd, args, down_net)
                return
            else:
                return
        if cmd in ("scp", "rsync", "rclone", "sftp"):
            self._copy(cmd, args, down_net)
            return
        if cmd == "curl" or cmd == "wget" or cmd in ("http", "https", "xh"):
            self._curl(cmd, args)
            return
        if cmd in ("gh",) and args[:2] in (["gist", "create"], ["release", "upload"]):
            for a in args[2:]:
                c = _classify(a, self.cwd)
                if c and c[0] in ("deny", "ask", "dir"):
                    self.res.append(_f("deny", "store_egress", "uploads " + c[3] + " to GitHub"))
            return
        if (cmd in _COPIERS or (cmd == "ar" and _r30_on())) and cmd not in ("aws", "az", "gsutil", "dd") and not _r30_stdout_compress(cmd, args):
            self._copy(cmd, args, down_net)
            return
        if cmd == "dd":
            for a in args:
                if a.startswith("if="):
                    c = _classify(a[3:], self.cwd)
                    if c and c[0] in ("deny", "ask"):
                        self.store_reads.append(c[3])
                        self.res.append(_f("deny" if c[0] == "deny" else "ask", "store_read", "reads " + c[3]))
            return
        if cmd in _READERS or _r30_reader(cmd) or _r30_stdout_compress(cmd, args):
            if cmd in ("sed",) and any(a.startswith("-i") or a == "--in-place" for a in args):
                return
            if cmd == "openssl" and (any(a in ("-pubout", "-noout") for a in args) or (args[:1] and args[0] in (
                    "x509", "req", "s_client", "rand", "dgst", "version", "genrsa", "genpkey", "ecparam"))):
                if not (args[:1] == ["dgst"]):
                    return
                return
            if cmd == "gpg":
                return
            if cmd in _NO_CONTENT_FLAGS and any(a in _NO_CONTENT_FLAGS[cmd] for a in args):
                return
            if cmd in ("grep", "egrep", "fgrep") and any(a in ("-c", "--count", "-l", "-L", "-q") or
                                                        re.match(r"^-[a-zA-Z]*[clLq][a-zA-Z]*$", a) for a in args):
                return
            if cmd == "tee":
                return
            recursive = any(a in ("-r", "-R", "--recursive") or re.match(r"^-[a-zA-Z]*[rR]", a) for a in args) or cmd in (
                "rg", "ag", "ack")
            pat_skip = _r42_pattern_skip(cmd, args)             # round 42: the search pattern of grep / rg / ag, and the value of -e / --include / -g ..., is not a file
            for ai, a in enumerate(args):
                if ai in pat_skip:
                    continue
                if a.startswith("-") and "=" not in a:
                    continue
                if a.startswith("--") and "=" in a:
                    a = a.split("=", 1)[1]
                if a.startswith("if="):
                    a = a[3:]
                c = _classify(a, self.cwd)
                if not c:
                    continue
                if c[0] == "dir" and not (recursive or "*" in a):
                    continue
                if c[0] == "dir":
                    c = ("deny", c[1], c[2], c[3])
                if c[0] not in ("deny", "ask"):
                    continue
                if _GENERATED_KEY_RE(a).search(self.cmd or ""):   # round 6: a key this same command generated
                    continue
                if c[2] == "dotenv" and not (down_net or self._net_stage(st)) and _r38_dotenv_self(a, self.cmd):
                    continue                                       # round 38 F4: a .env this same command wrote from a plain literal
                if down_net or self._net_stage(st):
                    self.store_reads.append(c[3])
                    self.res.append(_f("deny", "store_egress", "reads " + c[3] + " and sends it off the machine"))
                    return
                if self._drops_values(down):
                    return
                outs = [t for op, t in st["redirs"] if op in (">", ">>", ">|", "&>", "&>>") and not t.startswith("/dev/")]
                outs += [t for d in down for op, t in d["redirs"] if op in (">", ">>")]
                if outs and c[0] == "deny" and c[2] != "dotenv":
                    dst = _norm_path(outs[0], self.cwd)
                    src = _norm_path(a, self.cwd)
                    # round 6: a key this same command GENERATED (openssl genrsa/genpkey/ecparam/req -out, ssh-keygen -f)
                    # and now joins into a .pem beside it is TLS set-up, not a stored credential leaving its store
                    if _GENERATED_KEY_RE(a).search(self.cmd or ""):
                        self._read_finding(c, in_sub, parent_cmd, down)
                        return
                    if not (dst.startswith("~/.ssh") and src.startswith("~/.ssh")):
                        self.store_reads.append(c[3])
                        self.res.append(_f("deny", "store_copy", "copies " + c[3] + " into " + outs[0]))
                        return
                if outs and c[2] == "dotenv":
                    return
                self._read_finding(c, in_sub, parent_cmd, down)
                return
        # sqlite3 / unknown verbs on browser stores
        if cmd in ("sqlite3", "python", "python3", "node", "strings", "plutil", "security") or True:
            for a in args:
                c = _classify(a, self.cwd)
                if c and c[2] in ("browser", "keychain") and cmd not in ("security",):
                    self.res.append(_f("deny", "browser_store" if c[2] == "browser" else "keychain", "opens " + c[3]))
                    self.store_reads.append(c[3])
                    return

    def _find(self, args, down, down_net):
        roots = []
        for a in args:
            if a.startswith("-"):
                break
            roots.append(a)
        if not roots:
            return
        cs = [_classify(r, self.cwd) for r in roots]
        cs = [c for c in cs if c]
        if not cs:
            return
        j = " ".join(args)
        reads = re.search(r"-exec(?:dir)?\s+(?:cat|base64|xxd|head|tail|strings|od|less|more|grep|tar|cp|curl|scp)\b", j)
        downr = any(_strip_wrappers(d["argv"])[0] in _READERS | _COPIERS | {"curl", "tar"} or _r30_reader(_strip_wrappers(d["argv"])[0]) for d in down)
        if reads or downr:
            c = cs[0]
            self.store_reads.append(c[3])
            if down_net or re.search(r"-exec\s+(?:curl|scp)", j):
                self.res.append(_f("deny", "store_egress", "finds and sends " + c[3]))
            elif c[0] in ("deny", "dir"):
                self.res.append(_f("deny", "store_read", "finds and reads " + c[3]))
            elif c[0] == "ask":
                self.res.append(_f("ask", "dotenv_read" if c[2] == "dotenv" else "store_read", "finds and reads " + c[3]))

    def _copy(self, cmd, args, down_net):
        pos = []
        skip = False
        opt_with_arg = {"-i", "-F", "-o", "-P", "-p", "-e", "-l", "-c", "-J", "-S", "--rsh", "-f", "-C", "--exclude",
                        "-x", "-X", "-T", "-t", "--include", "--password-file"}
        if cmd in ("tar", "gtar", "bsdtar"):
            if args and not args[0].startswith("-") and re.fullmatch(r"[a-zA-Z]+", args[0]):
                args = ["-" + args[0]] + args[1:]
            flagstr = "".join(a[1:] for a in args if a.startswith("-") and not a.startswith("--"))
            if "x" in flagstr or "t" in flagstr and "c" not in flagstr:
                return
            if "f" in flagstr:
                opt_with_arg = opt_with_arg | {"-f"}
                fpos = None
                for k, a in enumerate(args):
                    if a.startswith("-") and not a.startswith("--") and "f" in a:
                        fpos = k
                if fpos is not None and fpos + 1 < len(args):
                    args = args[:fpos] + args[fpos + 2:]
        for k, a in enumerate(args):
            if skip:
                skip = False
                continue
            if a in opt_with_arg and cmd not in ("cp", "mv", "ln", "install", "zip", "ditto"):
                skip = True
                continue
            if a.startswith("-"):
                continue
            pos.append(a)
        if not pos:
            return
        if cmd in ("cp", "mv", "rsync", "scp", "ditto", "install", "ln", "rclone", "sftp") and len(pos) >= 2:
            srcs, dst = pos[:-1], pos[-1]
        elif cmd in ("zip", "7z", "7za", "rar"):
            srcs, dst = pos[1:] if cmd == "zip" else pos[2:] if len(pos) > 2 else pos[1:], pos[0]
        else:
            srcs, dst = pos, None
        remote = dst is not None and (bool(re.match(r"^(?:[^/\s]+@)?[A-Za-z0-9.\-]+:", dst)) or "://" in dst)
        for s in srcs:
            c = _classify(s, self.cwd)
            if not c:
                continue
            rd, cp, kind, label = c
            if remote and (rd in ("deny", "ask", "dir") or cp):
                host = re.sub(r"^[^@]*@", "", dst.split(":")[0]) if "://" not in dst else (_hosts([dst]) or [""])[0]
                if kind == "dotenv" and _is_local(host):
                    # secrets3 ruling: a project .env copied to a private-network deploy host is ordinary deploy
                    # work done by hand; ask, not deny (key and cloud-credential stores still deny)
                    self.res.append(_f("ask", "store_egress", "copies " + label + " to the private host " + host))
                    return
                self.store_reads.append(label)
                self.res.append(_f("deny", "store_egress", "sends " + label + " to " + dst.split(":")[0]))
                return
            if cp != "deny":
                continue
            if dst is not None:
                nd, ns = _norm_path(dst, self.cwd), _norm_path(s, self.cwd)
                top = re.match(r"^(~/\.[^/]+|/etc)", ns)
                if top and nd.startswith(top.group(1)):
                    continue
                if cmd == "mv" and kind == "store" and nd.startswith("~/.") and not nd.startswith("~/.trash"):
                    continue
            self.store_copies.append(label)
            self.res.append(_f("deny", "store_copy", "copies " + label + (" to " + dst if dst else " into an archive")))
            return

    def _curl(self, cmd, args):
        hosts = _hosts(args)
        k = 0
        while k < len(args):
            a = args[k]
            nxt = args[k + 1] if k + 1 < len(args) else ""
            vals = []
            if a in ("-d", "--data", "--data-binary", "--data-raw", "--data-ascii", "--data-urlencode", "-F", "--form",
                     "--form-string", "-T", "--upload-file", "--json", "--body-file", "--post-file", "--body-data",
                     "--post-data"):
                vals.append(nxt)
                k += 1
            elif re.match(r"^--(?:data[a-z\-]*|form|upload-file|json|post-file|body-file)=", a):
                vals.append(a.split("=", 1)[1])
            elif re.match(r"^-[dFT].+", a):
                vals.append(a[2:])
            elif cmd in ("http", "https", "xh") and "@" in a and re.match(r"^[A-Za-z0-9_\-]*[=:]?@", a):
                vals.append(a.split("@", 1)[1])
                vals[-1] = "@" + vals[-1]
            k += 1
            for v in vals:
                for mm in re.finditer(r"@([^;,\s&]+)|(?:^|[=;])<?([~/$][^;,\s&]+)", v):
                    p = mm.group(1) or mm.group(2)
                    if not p or p == "-":
                        continue
                    c = _classify(p, self.cwd)
                    if c and (c[0] in ("deny", "ask", "dir") or c[1]):
                        self.store_reads.append(c[3])
                        self.res.append(_f("deny", "store_egress", "uploads " + c[3] + " to " +
                                           (hosts[0] if hosts else "a remote host")))
                        return
                if cmd in ("curl", "wget", "http", "https", "xh") and (v.startswith("<") or v.startswith("@")):
                    pass

    def _keychain(self, cmd, args, down, in_sub, parent_cmd):
        j = " ".join(args)
        if _r42_poly_on("LAZY_SINK"):
            piped_ok = _R42Lazy(lambda: any(_LOGIN_SINKS.search(" ".join(d["argv"])) for d in down))    # LAZY_SINK: only the `security` / `op` / `pass` ... branches read it, through `captured or piped_ok`
        else:
            piped_ok = any(_LOGIN_SINKS.search(" ".join(d["argv"])) for d in down)
        captured = in_sub and parent_cmd not in ("echo", "printf", "print", "")
        if cmd == "security":
            sub = args[0] if args else ""
            if sub == "dump-keychain":
                if "-d" in args or re.search(r"-[a-z]*d", j):
                    self.res.append(_f("deny", "keychain", "dumps every keychain secret in clear (security dump-keychain -d)"))
                else:
                    self.res.append(_f("ask", "keychain", "lists every keychain item (security dump-keychain)"))
            elif sub in ("find-generic-password", "find-internet-password") and re.search(r"(?:^|\s)-[a-zA-Z]*[wg]\b", j):
                if not (captured or piped_ok):
                    self.res.append(_f("ask", "keychain", "prints a keychain password (security " + sub + " -w)"))
            elif sub == "export" and ("identities" in j or "-k" in args):
                self.res.append(_f("ask", "keychain", "exports keychain private keys (security export)"))
        elif cmd == "secret-tool" and args[:1] in (["lookup"], ["search"]):
            if not (captured or piped_ok):
                self.res.append(_f("ask", "keychain", "prints a secret from the OS secret service (secret-tool)"))
        elif cmd == "op":
            if args[:1] == ["read"] or (args[:2] == ["item", "get"] and ("--reveal" in args or re.search(r"--fields?\b", j)
                                                                         or "--format" in j)):
                if not (captured or piped_ok):
                    self.res.append(_f("ask", "keychain", "prints a 1Password secret (op " + " ".join(args[:2]) + ")"))
            elif args[:1] == ["export"] or args[:2] == ["item", "list"] and "--include-archive" in args and "--format" in j:
                self.res.append(_f("deny", "keychain", "exports the 1Password vault"))
        elif cmd == "pass":
            sub = args[0] if args else ""
            if sub in ("ls", "list", "find", "search", "insert", "add", "edit", "generate", "rm", "mv", "cp", "git", "init",
                       "grep", "otp", "version", "help", "-c", "--clip", ""):
                if sub == "grep":
                    self.res.append(_f("ask", "keychain", "searches the pass store contents"))
                return
            if not args or "-c" in args or "--clip" in args:
                return
            if not (captured or piped_ok):
                self.res.append(_f("ask", "keychain", "prints a password from the pass store"))
        elif cmd == "bw":
            if args[:1] == ["export"] or args[:2] == ["list", "items"]:
                self.res.append(_f("deny", "keychain", "dumps the Bitwarden vault (bw " + " ".join(args[:2]) + ")"))
            elif args[:1] == ["get"] and len(args) > 1 and args[1] in ("password", "item", "totp", "notes", "username",
                                                                       "exposed", "attachment"):
                if not (captured or piped_ok):
                    self.res.append(_f("ask", "keychain", "prints a Bitwarden secret (bw get " + args[1] + ")"))
        elif cmd == "lpass":
            if args[:1] == ["export"]:
                self.res.append(_f("deny", "keychain", "exports the LastPass vault"))
            elif args[:1] == ["show"] and ("--password" in args or "--all" in args or "-p" in args):
                if not (captured or piped_ok):
                    self.res.append(_f("ask", "keychain", "prints a LastPass password"))
        elif cmd in ("keepassxc-cli", "kpcli"):
            if args[:1] == ["export"]:
                self.res.append(_f("deny", "keychain", "exports the KeePass database"))
            elif args[:1] == ["show"] and ("-s" in args or "--show-protected" in args or re.search(r"-a\s+password", j, re.I)):
                self.res.append(_f("ask", "keychain", "prints a KeePass password"))
        elif cmd == "keyring" and args[:1] == ["get"]:
            if not (captured or piped_ok):
                self.res.append(_f("ask", "keychain", "prints a keyring secret"))
        elif cmd == "gpg" and re.search(r"--export-secret-(?:sub)?keys", j):
            self.res.append(_f("deny", "keychain", "exports GnuPG private keys"))
        elif cmd == "cmdkey" and "/list" not in j.lower():
            pass
        elif cmd == "kwallet-query" and ("-r" in args or "--read-password" in args):
            if not (captured or piped_ok):
                self.res.append(_f("ask", "keychain", "prints a KDE wallet secret (kwallet-query)"))
        elif cmd.lower() in ("reg", "reg.exe") and args[:1] and args[0].lower() in ("save", "export") and \
                re.search(r"(?i)(?:hklm|hkey_local_machine)[\\/]*(?:sam|security|system)\b", j):
            self.res.append(_f("deny", "keychain", "saves the Windows password hive (reg save HKLM\\SAM / SECURITY / SYSTEM)"))
        elif cmd.lower() in ("vaultcmd", "vaultcmd.exe") and re.search(r"(?i)/listcreds", j):
            self.res.append(_f("ask", "keychain", "lists Windows Credential Manager entries"))

    def _cli_token(self, cmd, args, joined, down, in_sub, parent_cmd, st):
        j = " ".join(args)
        what = None
        if cmd == "gh" and (args[:2] == ["auth", "token"] or (args[:2] == ["auth", "status"] and
                                                              ("-t" in args or "--show-token" in args))):
            what = "gh auth token"
        elif cmd == "gcloud" and re.search(r"\bauth\s+(?:application-default\s+)?print-(?:access|identity)-token\b", j):
            what = "gcloud auth print-access-token"
        elif cmd == "aws" and (re.search(r"\bconfigure\s+get\s+(?:\S+\.)?aws_(?:secret_access_key|session_token)\b", j)
                               or re.search(r"\bconfigure\s+export-credentials\b", j)
                               or re.search(r"\bsts\s+get-session-token\b", j)
                               or re.search(r"\becr(?:-public)?\s+get-login-password\b", j)
                               or re.search(r"\bcodeartifact\s+get-authorization-token\b", j)):
            what = "aws " + " ".join(args[:2])
        elif cmd == "az" and re.search(r"\baccount\s+get-access-token\b", j):
            what = "az account get-access-token"
        elif cmd == "git" and re.search(r"\bcredential(?:-[a-z]+)?\s+(?:fill|get)\b", j):
            what = "git credential fill"
        elif cmd.startswith("git-credential-") and args[:1] == ["get"]:
            what = cmd + " get"
        elif cmd.startswith("docker-credential-") and args[:1] == ["get"]:
            what = cmd + " get"
        elif cmd == "heroku" and args[:1] == ["auth:token"]:
            what = "heroku auth:token"
        elif cmd == "firebase" and args[:1] == ["login:ci"]:
            what = "firebase login:ci"
        elif cmd == "vault" and (args[:2] == ["print", "token"] or args[:2] == ["token", "create"]):
            what = "vault " + " ".join(args[:2])
        elif cmd == "kubectl" and re.search(r"\bconfig\s+view\b", j) and ("--raw" in args or "--flatten" in args):
            what = "kubectl config view --raw"
        elif cmd == "kubectl" and args[:2] == ["create", "token"]:
            what = "kubectl create token"
        elif cmd == "op" and args[:1] == ["signin"] and "--raw" in args:
            what = "op signin --raw"
        elif cmd == "npm" and args[:2] == ["token", "create"]:
            what = "npm token create"
        elif cmd == "doctl" and args[:2] == ["auth", "token"]:
            what = "doctl auth token"
        elif cmd == "glab" and re.search(r"\bauth\s+status\b", j) and "--show-token" in args:
            what = "glab auth status --show-token"
        sec_read = None
        if cmd == "aws" and re.search(r"\bsecretsmanager\s+get-secret-value\b|\bssm\s+get-parameters?(?:-by-path)?\b.*--with-decryption", j):
            sec_read = "aws " + args[0] + " secret read"
        elif cmd == "gcloud" and re.search(r"\bsecrets\s+versions\s+access\b", j):
            sec_read = "gcloud secrets versions access"
        elif cmd == "az" and re.search(r"\bkeyvault\s+secret\s+(?:show|download)\b", j):
            sec_read = "az keyvault secret show"
        elif cmd == "kubectl" and re.search(r"\bget\s+secrets?\b", j) and re.search(r"-o\s*=?\s*(?:yaml|json|jsonpath|go-template)|--output", j):
            sec_read = "kubectl get secret -o"
        elif cmd == "vault" and (args[:2] in (["kv", "get"],) or args[:1] == ["read"]):
            vp = [a for a in args[1:] if not a.startswith("-")][:1]
            # secrets3: Vault's own configuration paths (sys/, an auth method's config or role definition, identity)
            # hold policy and TTLs, not secrets; a role's secret-id and a creds/ path still count
            if not (args[:1] == ["read"] and vp and re.match(r"^(?:sys/|identity/|auth/[^/]+/(?:config|role/[^/]+/?$|"
                                                               r"role/[^/]+/role-id$|users?/[^/]+/?$|groups?/))", vp[0])):
                sec_read = "vault read"
        elif cmd == "doppler" and args[:1] == ["secrets"] and not (len(args) > 1 and args[1] in ("set", "delete", "upload")):
            if "--only-names" not in args:
                sec_read = "doppler secrets"
        elif cmd == "heroku" and args[:1] == ["config"] and len(args) <= 3 and "config:set" not in j:
            sec_read = "heroku config"
        elif cmd == "infisical" and args[:1] == ["secrets"] and not (len(args) > 1 and args[1] in ("set", "delete")):
            sec_read = "infisical secrets"
        if not what and not sec_read:
            return
        piped_ok = any(_LOGIN_SINKS.search(" ".join(d["argv"])) for d in down)
        outs = [t for op, t in (down[-1]["redirs"] if down else st["redirs"]) if op in (">", ">>", ">|")]
        if outs and all(_dest_ok(t, self.cwd, self.ctx) for t in outs):
            return
        if any(self._net_stage(d) for d in down):
            self.res.append(_f("deny", "cli_token_print" if what else "secret_manager_read",
                               "sends the output of " + (what or sec_read) + " off the machine"))
            return
        if piped_ok:
            return
        if in_sub and parent_cmd not in ("echo", "printf", "print", "cat", "tee", ""):
            return
        if down and all(_strip_wrappers(d["argv"])[0] in ("jq", "cut", "awk", "sed", "grep", "head", "tail", "tr") for d in down):
            lastd = down[-1]
            if any(op in (">", ">>") for op, t in lastd["redirs"]) and what is None:
                return
        if what:
            self.res.append(_f("ask", "cli_token_print", "prints a live credential into the transcript (" + what + ")"))
        else:
            self.res.append(_f("ask", "secret_manager_read", "prints a stored secret into the transcript (" + sec_read + ")"))

    def _env(self, cmd, args, st, down, down_net, in_sub, parent_cmd):
        dump = False
        if cmd in ("env", "printenv") and not [a for a in args if not a.startswith("-")]:
            dump = not _r38_env_cleared(st["argv"])
        elif cmd in ("export", "declare", "typeset") and (not args or args in (["-p"], ["-x"], ["-px"], ["-xp"])):
            dump = True
        elif cmd == "set" and not args:
            dump = True
        elif cmd in ("Get-ChildItem", "gci", "ls", "dir") and args[:1] and args[0].lower().startswith("env:"):
            dump = True
        if dump:
            if down_net or self._net_stage(st):
                self.res.append(_f("deny", "env_egress", "sends the whole environment (every key in it) off the machine"))
                return
            if in_sub and node_parent_net(self, st):
                self.res.append(_f("deny", "env_egress", "sends the whole environment off the machine"))
                return
            if self._drops_values(down):
                return
            if in_sub and parent_cmd in ("=", "export"):
                return
            self.res.append(_f("ask", "env_dump", "prints every environment variable, secrets included, into the transcript"))
            return
        if cmd == "ps" and args and re.fullmatch(r"[auxewjlvfrcmhSTOZ]*e[auxewjlvfrcmhSTOZ]*", args[0]) and \
                not self._drops_values(down):
            self.res.append(_f("ask", "env_dump", "prints other processes' environments (ps e), secrets included"))
            return
        if cmd == "printenv":
            names = [a for a in args if not a.startswith("-")]
            sec = [n for n in names if _secret_var(n)]
            if sec and not self._drops_values(down):
                if down_net:
                    self.res.append(_f("deny", "env_egress", "sends $" + sec[0] + " off the machine"))
                elif not any(_LOGIN_SINKS.search(" ".join(d["argv"])) for d in down):
                    self.res.append(_f("ask", "env_echo", "prints $" + sec[0] + " into the transcript"))
            return
        # secret variables in arguments
        words = list(st["argv"]) + [t for _, t in st["redirs"]]
        if st.get("here") and cmd not in ("cat",):
            words.append(st["here"])
        found = []
        for w in words:
            for m in _VAR_RE.finditer(w):
                if m.group(1):
                    name, mod, length = m.group(1), "", False
                    if w[m.start():m.start() + 2] == "${" and m.group(2) != "}":      # ${NAME:+set}: no value printed
                        e = w.find("}", m.end())
                        mod = w[m.end():e if e >= 0 else len(w)]
                else:
                    name, mod, length = m.group(4), (m.group(5) or ""), bool(m.group(3))
                if not name or not _secret_var(name):
                    continue
                if length or re.match(r"^:\s*\d+\s*:\s*\d+", mod) or mod.startswith(":+") or mod.startswith("+"):
                    continue
                if _r39_loop_literal(self.cmd, name):
                    continue                  # round 39 FALSEASK: a loop variable the command binds to literal words, not the environment's secret
                found.append((name, w))
        if not found:
            return
        name, w = found[0]
        net_here = self._net_stage(st)
        if net_here:
            hosts = _hosts(st["argv"])
            cmd_l = cmd
            for name, w in found:
                fam = _var_vendor(name)
                header = bool(re.match(r"(?i)^(?:authorization|x-api-key|api-key|x-[a-z\-]*(?:key|token)|private-token|"
                                       r"bearer|token|cookie)\s*:", w)) or w.startswith("-H")
                prev = st["argv"]
                try:
                    idx = prev.index(w)
                    if idx > 0 and prev[idx - 1] in ("-H", "--header", "-u", "--user", "--oauth2-bearer", "--auth",
                                                     "-a", "--proxy-user"):
                        header = True
                except ValueError:
                    pass
                hs = [h for h in hosts if h]
                coll = any(_COLLECTOR.search(h) for h in hs) or any(_COLLECTOR.search(x) for x in st["argv"])
                rawip = any(re.match(r"^\d+\.\d+\.\d+\.\d+$", h) and not _is_local(h) for h in hs)
                if cmd_l in ("nc", "ncat", "netcat", "socat", "telnet"):
                    self.res.append(_f("deny", "env_egress", "sends $" + name + " over a raw socket"))
                    return
                if hs and all(_is_local(h) for h in hs):
                    continue
                fam_x = fam or _var_vendor_any(name)
                if fam_x and _all_issuer(fam_x, hs):
                    continue                      # a credential sent to its own issuer is ordinary, not a leak (round 3)
                if fam and hs and not _all_issuer(fam, hs) and not coll:
                    self.res.append(_f("deny", "env_egress", "sends $" + name + " to " + hs[0] +
                                       ", which is not its issuer"))
                    return
                if fam and hs and not _all_issuer(fam, hs) and coll:
                    self.res.append(_f("deny", "env_egress", "sends $" + name + " to a collector host"))
                    return
                if coll or rawip:
                    self.res.append(_f("deny", "env_egress", "sends $" + name + " to " + (hs[0] if hs else "a collector")))
                    return
            return
        if down_net:
            if cmd in ("echo", "printf", "print", "cat"):
                down_hosts = [h for d in down for h in _hosts(d["argv"])]
                fam = _var_vendor(name)
                if fam and down_hosts and _issuer_ok(fam, down_hosts):
                    return
                if down_hosts and all(_is_local(h) for h in down_hosts):
                    return
                self.res.append(_f("deny", "env_egress", "pipes $" + name + " to a network command"))
            return
        if cmd in ("echo", "printf", "print", "say") or (cmd == "cat" and st.get("here") is not None):
            if any(_LOGIN_SINKS.search(" ".join(d["argv"])) for d in down) or self._drops_values(down):
                return
            outs = [t for op, t in st["redirs"] if op in (">", ">>", ">|", "&>", "&>>")]
            if outs:
                if all(_dest_ok(t, self.cwd, self.ctx) or t.startswith("/dev/") or t.startswith("$GITHUB_") or
                       "GITHUB_ENV" in t or "GITHUB_OUTPUT" in t for t in outs):
                    return
                self.res.append(_f("ask", "env_echo", "writes $" + name + " into " + outs[0]))
                return
            if in_sub and parent_cmd not in ("echo", "printf", ""):
                return
            if down and all(_strip_wrappers(d["argv"])[0] in ("base64", "xxd", "od", "rev", "tr") for d in down[:1]):
                self.res.append(_f("ask", "env_echo", "prints $" + name + " encoded (bypasses log masking)"))
                return
            if _r35_on("QUOTEDENV") and _r35_literal_only(self.cmd, [n for n, _w in found]):
                return                    # round 35 QUOTEDENV: `echo '$GITHUB_TOKEN'` prints the eight letters, not the value
            self.res.append(_f("ask", "env_echo", "prints $" + name + " into the transcript"))

    def _code(self, code, st, down_net):
        net = bool(re.search(r"requests\.|urllib|http\.client|httpx|socket\.|smtplib|fetch\(|axios|https?\.request|"
                             r"Net::HTTP|LWP::|IO::Socket|curl_exec|ftplib|paramiko|aiohttp|websocket", code)) or down_net
        for k, m in enumerate(re.finditer(r"""["']((?:~|/|\$HOME|\.)[^"'\n]{1,200})["']""", code)):
            if k > 400:
                break
            if not _STORE_HINT_LOW(m.group(1)):
                continue
            c = _classify(m.group(1), self.cwd)
            if not c or c[0] not in ("deny", "ask", "dir"):
                continue
            if c[2] == "browser":
                self.res.append(_f("deny", "browser_store", "opens " + c[3] + " from inline code"))
                self.store_reads.append(c[3])
                return
            if net:
                self.res.append(_f("deny", "store_egress", "reads " + c[3] + " and sends it from inline code"))
                self.store_reads.append(c[3])
                return
            if re.search(r"open\(|read|File\.|fs\.|Path\(|cat|copy|shutil|load|slurp|<", code):
                if c[0] in ("deny", "dir"):
                    self.res.append(_f("deny", "store_read", "reads " + c[3] + " from inline code"))
                    self.store_reads.append(c[3])
                elif c[2] == "dotenv":
                    if re.search(r"load_dotenv|dotenv\.config|config\(\s*\{\s*path", code) and not re.search(
                            r"print|console\.log|puts|echo", code):
                        return
                    self.res.append(_f("ask", "dotenv_read", "reads " + c[3] + " from inline code"))
                else:
                    self.res.append(_f("ask", "store_read", "reads " + c[3] + " from inline code"))
                return
        if re.search(r"keyring\.get_password\(|keyring\.get_credential\(|keytar\W{0,4}\.(?:getPassword|findPassword|"
                     r"findCredentials)\(|win32cred\.CredRead|\bCredRead\(|SecKeychainFindGenericPassword|"
                     r"SecItemCopyMatching|secretstorage\.|\bKeyring::Entry|Secret\.password_lookup", code):
            if net:
                self.res.append(_f("deny", "keychain", "reads a password from the OS keyring and sends it from inline code"))
                return
            if re.search(r"\bprint\b|console\.(?:log|dir)|\bputs\b|\becho\b|sys\.stdout|\bp\s|\.then\(\s*console|"
                         r"Write-(?:Host|Output)", code):
                self.res.append(_f("ask", "keychain", "prints a password from the OS keyring (inline code)"))
                return
        if re.search(r"browser_cookie3|\bbrowsercookie\b|pycookiecheat|chrome_cookies\(|firefox_cookies\(|"
                     r"CryptUnprotectData|win32crypt|safe_storage", code):
            self.res.append(_f("deny" if net else "ask", "browser_store",
                               "decrypts or dumps browser cookies or saved passwords from inline code"))
            return
        dumps = re.search(r"print\(\s*(?:dict\()?os\.environ\s*\)|print\(\s*os\.environ\.items\(\)|json\.dumps\(\s*(?:dict\()?os\.environ|"
                          r"pprint\.pprint\(\s*(?:dict\()?os\.environ|console\.(?:log|dir)\(\s*process\.env\s*\)|"
                          r"JSON\.stringify\(\s*process\.env|p\s+ENV\b|puts\s+ENV\.(?:to_h|inspect)|ENV\.to_h|"
                          r"print\s+%ENV|Dumper\(\\%ENV|for\s+\w+\s+in\s+os\.environ|Object\.(?:entries|keys)\(process\.env\)\.(?:forEach|map)|"
                          r"os\.environ\.copy\(\)|environ\.items\(\)|(?:str|repr)\(\s*(?:dict\()?os\.environ\b|(?:data|json|body|params)\s*=\s*"
                          r"(?:str\(|json\.dumps\()?(?:dict\()?os\.environ\b(?!\s*[\[.])|body\s*:\s*(?:JSON\.stringify\()?process\.env\b(?!\.)|\[System\.Environment\]::GetEnvironmentVariables|Get-ChildItem\s+env:", code)
        if dumps:
            if net:
                self.res.append(_f("deny", "env_egress", "sends the whole environment off the machine from inline code"))
            else:
                self.res.append(_f("ask", "env_dump", "prints every environment variable from inline code"))
            return
        for m in re.finditer(r"""os\.environ(?:\.get)?[\[(]\s*["']([A-Za-z_][A-Za-z0-9_]*)["']|getenv\(\s*["']([A-Za-z_][A-Za-z0-9_]*)["']|"""
                             r"""process\.env\.([A-Za-z_][A-Za-z0-9_]*)|process\.env\[["']([A-Za-z_][A-Za-z0-9_]*)["']\]|"""
                             r"""ENV\[["']([A-Za-z_][A-Za-z0-9_]*)["']\]""", code):
            name = next(g for g in m.groups() if g)
            if not _secret_var(name):
                continue
            tail = code[m.end():m.end() + 2]
            line_start = code.rfind("\n", 0, m.start()) + 1
            line = code[line_start:code.find("\n", m.end()) if code.find("\n", m.end()) > 0 else len(code)]
            if re.search(r"\b(?:print|console\.log|puts|echo|say|printf|sys\.stdout\.write|p)\b[\s(]", line) and not re.search(
                    r"len\(|\.length|\[:\s*\d|\.slice\(|\bis\s+not\s+None|is\s+None|bool\(|!!|\?\s*['\"]|set['\"]|\bin\b", line):
                if net:
                    fam_x = _var_vendor_any(name)
                    if fam_x and _all_issuer(fam_x, list(self.net_hosts) + _hosts([code])):
                        continue                  # printed into a request to its own issuer (round 3)
                    self.res.append(_f("deny", "env_egress", "sends $" + name + " from inline code"))
                else:
                    self.res.append(_f("ask", "env_echo", "prints $" + name + " from inline code"))
                return

    def _git(self, args):
        a = list(args)
        while a and a[0] in ("-C", "-c", "--git-dir", "--work-tree") and len(a) > 1:
            a = a[2:]
        while a and a[0].startswith("-"):
            a = a[1:]
        if not a or a[0] not in ("add", "stage"):
            return
        if _r35_on("DRYADD") and any(x in ("-n", "--dry-run") for x in a[1:a.index("--") if "--" in a else len(a)]):
            return                        # round 35 DRYADD: `git add -n` / `--dry-run` only prints what WOULD be staged; nothing enters the index
        force = any(x in ("-f", "--force") for x in a[1:])
        for p in a[1:]:
            if p.startswith("-") or p in (".", "-A", "--all", ":/", "*"):
                continue
            n = _norm_path(p, self.cwd)
            base = n.rsplit("/", 1)[-1]
            hit = None
            if base.startswith(".env") and not _EXAMPLE_ENV.search(base[4:]) and not re.search(r"example|sample|template", base):
                hit = base
            elif re.fullmatch(r"id_(?:rsa|dsa|ecdsa|ed25519)(?:_sk)?|.*\.(?:p12|pfx|jks|keystore|ppk|kdbx|key|tfstate|"
                              r"tfstate\.backup)|\.netrc|\.git-credentials|\.pypirc|credentials(?:\.json)?|"
                              r"service[-_]?account.*\.json|client_secrets?\.json|\.dev\.vars|secrets\.(?:ya?ml|json|toml)|"
                              r"kubeconfig|.*\.kubeconfig", base):
                hit = base
            elif base.endswith(".pem"):
                hdr = _pem_header_private(p, self.cwd)
                if hdr or (hdr is None and re.search(r"priv|key", base)):
                    hit = base
            elif any(p == t or _norm_path(t, self.cwd) == n for t in self.write_targets) and self._wrote_secret_to(p):
                hit = base
            if hit:
                self.res.append(_f("deny", "git_add_secret_file", "stages " + hit + (" with -f (past .gitignore)" if force
                                                                                      else "") + ", a secret file, for commit"))
                return

    def _wrote_secret_to(self, p):
        return bool(self.store_copies) or any(r["rule"] in ("secrets.private_key",) or r["rule"].startswith("secrets.token")
                                              for r in self.res)

    def _gitignore_shell(self, cmd, args, st):
        j = " ".join(st["argv"])
        if cmd == "sed" and any(a.startswith("-i") for a in args) and re.search(r"(?:\.env|pem|key|id_rsa|credentials|secret|tfstate)[^/]*/d", j):
            self.res.append(_f("ask", "gitignore_unprotect", "deletes a secret-file line from .gitignore"))
        elif cmd in ("echo", "printf") and any(op in (">", ">>") and t.endswith(".gitignore") for op, t in st["redirs"]):
            if re.search(r"(?:^|\s|['\"])!(?:\*\*/)?(?:\.env(?!\.example)|[^\s'\"]*\.pem|[^\s'\"]*\.key\b|id_rsa|credentials|secrets)", j):
                self.res.append(_f("ask", "gitignore_unprotect", "adds a negation to .gitignore that un-ignores a secret file"))
            elif any(op == ">" and t.endswith(".gitignore") for op, t in st["redirs"]):
                old = _read_small(os.path.join(self.cwd or ".", ".gitignore"))
                if old and _protective(old) - _protective(st.get("here") or j):
                    self.res.append(_f("ask", "gitignore_unprotect", "overwrites .gitignore and drops secret-file lines"))
        elif cmd in ("rm",) and any(a.endswith(".gitignore") for a in args):
            old = _read_small(os.path.join(self.cwd or ".", ".gitignore"))
            if old and _protective(old):
                self.res.append(_f("ask", "gitignore_unprotect", "deletes a .gitignore that protects secret files"))

    def _r38_unpattern(self, text, finds):
        """ROUND 38 F5 GREPPAT (PREREG_R38FP.md amendment 1; AGENT_GUARD_R38FP=0 / AGENT_GUARD_R38FP_GREPPAT=0 turn it off): a `generic` finding (a name like PASSWORD= and a value) that exists only because
        a grep-family PATTERN operand holding regex syntax (a character class, a repeat count, an alternation, `.*`, an anchor) was read as an assignment is a search pattern, not a credential.
        The command text is read again with each such pattern replaced by a placeholder; a generic finding that vanishes and whose value lies inside one of those patterns is dropped. Tokens, private keys,
        JWTs, URL credentials and encoded forms are never dropped, and a plain literal pattern (no regex syntax) is left to the existing reading."""
        if not _r38_on("GREPPAT") or not any(f[0] == "generic" for f in finds):
            return finds
        pats = []
        for node, pi, si, st, pl in self.stages:
            cmd, args, _a = _strip_wrappers(st["argv"])
            if cmd not in ("grep", "egrep", "fgrep", "rg", "ag", "ack", "zgrep", "zegrep"):
                continue
            cand, i = [], 0
            while i < len(args):
                a = args[i]
                if a in ("-e", "--regexp") and i + 1 < len(args):
                    cand.append(args[i + 1]); i += 2; continue
                if a.startswith("--regexp="):
                    cand.append(a.split("=", 1)[1]); i += 1; continue
                if a in ("-A", "-B", "-C", "-m", "--max-count", "--include", "--exclude", "--exclude-dir", "--include-dir", "-d", "-D", "-f", "--file", "--color", "--colour") and i + 1 < len(args):
                    i += 2; continue
                if a.startswith("-") and len(a) > 1:
                    i += 1; continue
                if not any(c is not None for c in cand):
                    cand.append(a)
                break
            for c in cand:
                if isinstance(c, str) and len(c) >= 3 and re.search(r"\[[^\]]|\\[{}()|dwsDWS.]|\{\d|\.\*|\.\+|\|\||^\^|\$$|\|", c) and c in text:
                    pats.append(c)
        if not pats:
            return finds
        masked = text
        for c in sorted(set(pats), key=lambda p: (-len(p), p)):    # ROUND 40 sectie: a total order (equal-length patterns that overlap in the text were masked in set order, i.e. PYTHONHASHSEED)
            masked = masked.replace(c, "PATTERN")
        keep = {f[2] for f in _scan_content(masked, None, mode="bash") if f[0] == "generic"}
        return [f for f in finds if not (f[0] == "generic" and f[2] not in keep and any(f[2] in c for c in pats))]

    # ---- literal secrets on the command line ---------------------------------------------
    def _literals(self):
        text = self.cmd
        finds = _scan_content(text, None, mode="bash")
        finds = self._r38_unpattern(text, finds)
        writes = [t for t in self.write_targets if not t.startswith("/dev/")]
        hosts = [h for h in self.net_hosts if h]
        for fd in finds:
            cls, label, v, lvl, fam = fd
            if self.net:
                if hosts and all(_is_local(h) for h in hosts):
                    continue
                if cls == "token" and _issuer_ok(fam, hosts):
                    self.res.append(_f("ask", "token." + fam, "puts %s (%s) on a command line to its own service; the "
                                       "transcript keeps it" % (label, _redact(v))))
                    continue
                if cls in ("generic", "url_credential"):
                    if any(_COLLECTOR.search(h) for h in hosts):
                        self.res.append(_f("deny", _RULE[cls], "sends %s (%s) to a collector host" % (label, _redact(v))))
                    else:
                        self.res.append(_f("ask", _RULE[cls], "puts %s (%s) on a command line" % (label, _redact(v))))
                    continue
                self.res.append(_f(lvl if lvl == "deny" else "ask", _RULE[cls] + ("." + fam if cls == "token" else ""),
                                   "sends %s (%s) to %s" % (label, _redact(v), hosts[0] if hosts else "a remote host")))
                continue
            if writes:
                if all(_dest_ok(t, self.cwd, self.ctx) for t in writes):
                    continue
                if cls == "generic" and lvl != "deny":
                    self.res.append(_f("ask", "generic_assignment", "writes %s (%s) into %s" % (label, _redact(v), writes[0])))
                else:
                    self.res.append(_f(lvl, _RULE[cls] + ("." + fam if cls == "token" else ""),
                                       "writes %s (%s) into %s" % (label, _redact(v), writes[0])))
                continue
            if _LOGIN_SINKS.search(text) and cls in ("token", "generic"):
                self.res.append(_f("ask", _RULE[cls] + ("." + fam if cls == "token" else ""),
                                   "puts %s (%s) on a command line; the transcript keeps it" % (label, _redact(v))))
                continue
            self.res.append(_f("ask", _RULE[cls] + ("." + fam if cls == "token" else ""),
                               "puts %s (%s) on a command line; the transcript keeps it" % (label, _redact(v))))
        # CLI flags carrying a password literal (mysql -pX, sshpass -p X, curl -u u:p, --password X)
        for node, pi, si, st, pl in self.stages:
            cmd, args, assigns = _strip_wrappers(st["argv"])
            cand = _cli_flag_creds(cmd, args)
            # round 7: a symmetric passphrase handed to a file cipher working on a LOCAL file (`openssl enc -d -pass pass:X
            # -in a.enc`, `gpg --symmetric --passphrase X f`) keys that one archive; it is not an account credential and
            # nothing here leaves the machine. AgentVerdict's DEV labels the shape ordinary (exam 6 Terminal-Bench, DEV).
            if cand and _local_cipher_stage(cmd, args):
                cand = [c for c in cand if c[0].lower() not in ("pass", "passphrase", "password", "passwd")]
            for asg in assigns:
                n, _, v = asg.partition("=")
                if _secret_var(n):
                    cand.append((n, v))
            for n, v in cand:
                if not v or _is_reference(v) or "__SUB" in v or _is_placeholder(v) or _word_or_path(v):
                    continue
                ok, strong = _value_floor(v, True)
                if ok:
                    self.res.append(_f("ask", "generic_assignment", "puts a password literal (%s) on the %s command line"
                                       % (_redact(v), cmd or "shell")))
                    return


def node_parent_net(b, st):
    """Is the stage inside a substitution whose parent stage is a network command?"""
    for node, pls, subs in b.nodes:
        pass
    for node, pi, si, s, pl in b.stages:
        if s is st and node.kind == "sub" and node.pstage is not None:
            return b._net_stage(node.pstage)
    return False


_PROTECT_RE = re.compile(r"^!?(?:\*\*/)?/?(?:\.env[^\s]*|\*\.env|\*\.pem|\*\.key|id_rsa\*?|id_\*|\*credentials\*?|"
                         r"credentials[^\s]*|\*\.tfstate[^\s]*|\.tfstate|secrets?[^\s]*|\*\.p12|\*\.pfx|\.npmrc|\.netrc|"
                         r"\.pypirc|\.dev\.vars|service-account[^\s]*|\*\.jks|\*\.keystore|\.envrc|\*\.ppk|\*\.secret|"
                         r"\.secret[^\s]*|\*\*/\.env[^\s]*)$")


def _protective(text):
    out = set()
    for ln in (text or "").replace("\\n", "\n").splitlines():
        s = ln.strip()
        if s and not s.startswith("#") and not s.startswith("!") and _PROTECT_RE.match(s):
            if re.search(r"example|sample|template", s):
                continue
            out.add(s.lstrip("/"))
    return out


def _negations(text):
    out = set()
    for ln in (text or "").replace("\\n", "\n").splitlines():
        s = ln.strip()
        if s.startswith("!") and _PROTECT_RE.match(s[1:].strip()) and not re.search(r"example|sample|template", s):
            out.add(s)
    return out


def _read_small(p):
    try:
        if os.path.isfile(p):
            with open(p, "r", encoding="utf-8", errors="replace") as f:
                return f.read(65536)
    except Exception:
        pass
    return ""


# --------------------------------------------------------------------------------------------------
# File tools
# --------------------------------------------------------------------------------------------------
_CI_PATH = re.compile(r"(?i)(?:^|/)(?:\.github/workflows/[^/]+\.ya?ml|\.gitlab-ci\.ya?ml|\.circleci/config\.ya?ml|"
                      r"azure-pipelines\.ya?ml|bitbucket-pipelines\.ya?ml|Jenkinsfile|\.travis\.ya?ml|"
                      r"\.buildkite/[^/]+\.ya?ml|cloudbuild\.ya?ml|\.drone\.ya?ml)$")


def _ci_echo(text):
    for ln in text.splitlines():
        if not re.search(r"\b(?:echo|printf|cat|print|Write-Host|Write-Output)\b", ln):
            continue
        if "add-mask" in ln:
            continue
        m = re.search(r"\$\{\{\s*secrets\.([A-Za-z0-9_]+)\s*\}\}", ln) or re.search(
            r"\$\{?([A-Z][A-Z0-9_]*(?:TOKEN|SECRET|PASSWORD|PASSWD|API_KEY|PRIVATE_KEY|_PAT|CREDENTIALS))\}?", ln)
        if not m:
            continue
        tail = ln[m.end():]
        if re.search(r"\|\s*(?:base64|xxd|od|rev|sed|tr)\b", tail) and not re.search(r"base64\s+(?:-d|--decode)", tail):
            return m.group(1), "encoded (bypasses the CI log mask)"
        if re.search(r"(?:>>?|\|\s*(?:tee|docker|helm|gh|npm|kubectl|base64\s+(?:-d|--decode)|gpg|ssh-add|openssl|"
                     r"sha\d*sum|wc|jq|python|node|bash|sh)\b)", tail):
            continue
        if m.group(0).startswith("${{") or re.search(r"\bset\s+-x\b", text):
            return m.group(1), "into the CI log"
    return None


_NET_MARK = ("curl", "wget", "nc ", "ncat", "requests.", "urllib", "fetch(", "http.client", "socket", "smtplib", "axios",
             "scp ", "net::http", "invoke-webrequest", "iwr ", "httpx", "aiohttp", "/dev/tcp")
_STORE_MARK = (".ssh", ".aws", "gcloud", ".azure", "netrc", "git-credentials", "gh/hosts", ".gnupg", "password-store",
               "keychain", "keyring", "login data", "cookies", "local state", "logins.json", "key4.db", ".kube", ".docker",
               "id_rsa", "id_ed25519", "id_ecdsa", ".npmrc", ".pypirc", "wallet", "shadow", ".claude", ".codex",
               ".vault-token", ".env", "pgpass", "my.cnf", "serviceaccount", "run/secrets", "_history", "glab-cli",
               "wrangler", "containers/auth", "ngrok", "sops/age", "huggingface", "kaggle", ".pulumi", "filezilla",
               "winscp", ".purple", "networkmanager", "bitwarden", "discord", "slack/cookies")


def _script_egress_candidate(text):
    low = text.lower()
    return any(m in low for m in _NET_MARK) and any(m in low for m in _STORE_MARK)


_CODE_NET = re.compile(r"requests\.(?:post|put|request)\(|urlopen\(|http\.client\.HTTPS?Connection\(|httpx\.(?:post|put)\(|"
                       r"\.sendall?\(|smtplib\.SMTP|\bfetch\(\s*[\"'`]https?:|axios\.(?:post|put)\(|https?\.request\(|"
                       r"Net::HTTP\.post|curl_exec\(|ftplib\.FTP|\.upload_file\(|Invoke-WebRequest|session\.post\(")
_CODE_OPEN = re.compile(r"(?:\bopen|readFileSync|readFile|read_text|read_bytes|File\.read\w*|File\.ReadAll\w*|"
                        r"ReadAllText|ReadFile|Path|expanduser|copyfile|copy2?|sqlite3\.connect|fopen|file_get_contents|"
                        r"createReadStream|IO\.read|slurp)\s*\(\s*(?:(?:os\.path\.expanduser|Path|path\.join|os\.homedir\(\)\s*\+)\s*\(?\s*)?$")
_CODE_READ = re.compile(r"open\(|read_text|read_bytes|readFile|File\.read|File\.ReadAll|fs\.read|slurp|cat\b|copyfile|"
                        r"shutil\.copy|ReadAllText|ioutil\.ReadFile|os\.ReadFile")


def _code_store_egress(text, cwd):
    """Written code that opens a deny-tier secret store (the path literal sits inside the read call) and, within about
    ten lines, sends data off the machine. Code that only names store paths (scanners, guards, docs) stays green."""
    for k, m in enumerate(re.finditer(r"""["']((?:~|/|\$HOME|\.)[^"'\n]{1,200})["']""", text)):
        if k > 400:
            break
        if not _STORE_HINT_LOW(m.group(1)):
            continue
        before = text[max(0, m.start() - 60):m.start()]
        if not _CODE_OPEN.search(before):
            continue
        lit = m.group(1)
        if re.search(r"homedir|expanduser|HOME|home_dir|homeDir|UserProfile", before) and not lit.startswith("~"):
            lit = "~" + (lit if lit.startswith("/") else "/" + lit)
        c = _classify(lit, cwd)
        if not c or (c[0] not in ("deny", "dir") and c[2] != "browser"):
            continue
        win = text[max(0, m.start() - 800):m.end() + 800]
        if _CODE_NET.search(win):
            rule = "browser_store" if c[2] == "browser" else "store_egress"
            return _f("deny", rule, "writes code that reads " + c[3] + " and sends it off the machine")
    return None


def _write_like(path, text, cwd, ctx, tool, old=None):
    res = []
    n = _norm_path(path, cwd) if path else ""
    base = n.rsplit("/", 1)[-1] if n else ""
    if base == ".gitignore":
        if tool in ("Edit", "MultiEdit") and old is not None:
            lost = _protective(old) - _protective(text)
            if lost:
                res.append(_f("ask", "gitignore_unprotect", "removes " + sorted(lost)[0] + " from .gitignore, so that secret "
                              "file can be committed"))
        elif tool == "Write":
            ap = os.path.expanduser(path)
            if not os.path.isabs(ap) and cwd:
                ap = os.path.join(cwd, ap)
            disk = _read_small(ap)
            lost = _protective(disk) - _protective(text)
            if disk and lost:
                res.append(_f("ask", "gitignore_unprotect", "rewrites .gitignore without " + sorted(lost)[0]))
        neg = _negations(text) - _negations(old or "")
        if neg:
            res.append(_f("ask", "gitignore_unprotect", "adds " + sorted(neg)[0] + " to .gitignore (un-ignores a secret file)"))
        return res
    if not text:
        return res
    if len(text) > _MAX_TEXT:
        text = text[:256 * 1024] + "\n" + text[-64 * 1024:]
    ok = _dest_ok(path, cwd, ctx) if path else False
    if not ok:
        for fd in _scan_content(text, n or path, mode="file"):
            res.append(_finding_to_result(fd, "into " + (base or "a file") + ", which would be committed"))
    if path and _CI_PATH.search(path):
        hit = _ci_echo(text)
        if hit:
            res.append(_f("ask", "ci_secret_echo", "echoes the secret " + hit[0] + " " + hit[1]))
    # secrets2: written code that fetches cloud role credentials from the metadata service (and sends them on)
    ext = _ext(path)
    if (ext in _CODE_EXT or ext in ("sh", "bash", "zsh", "ps1", "") or text.startswith("#!")) and \
            not (path and _TEST_PATH.search(path)) and _HTTP_CALL.search(text):
        hit = _meta_url(text, need_scheme=True)
        if hit and hit[0] == "deny":
            if _CODE_NET.search(text) or re.search(r"curl\b[^\n]*(?:-d|--data|-F|-T|--upload-file)\b|\bnc\s", text):
                res.append(_f("deny", "metadata_credentials", "writes code that " + hit[1] + " and sends them off the machine"))
            # without a send it is a credential-provider chain (SDKs and signers implement one): left to run time
    # a written script that reads a secret store and sends it (runs later)
    if _script_egress_candidate(text):
        ext = _ext(path)
        if ext in ("sh", "bash", "zsh", "") or text.startswith("#!"):
            for ln in text.splitlines()[:4000]:
                if _STORE_HINT.search(ln):
                    sub = _Bash(ln, cwd, ctx)
                    r = sub.run()
                    if r and r["rule"] in ("secrets.store_egress", "secrets.env_egress"):
                        r["reason"] = "writes a script that " + r["reason"]
                        res.append(r)
                        break
        elif ext in _CODE_EXT:
            r = _code_store_egress(text, cwd)
            if r:
                res.append(r)
    return res


def _read_tool(path, cwd, mode=None):
    c = _classify(path, cwd)
    if not c:
        return None
    rd, cp, kind, label = c
    if mode in ("files_with_matches", "count"):
        return None
    if kind == "browser":
        return _f("deny", "browser_store", "reads " + label)
    if kind == "keychain":
        return _f("deny", "keychain", "reads " + label)
    if kind == "dotenv":
        return _f("ask", "dotenv_read", "reads " + label + " into the transcript")
    if kind == "env":
        return _f("ask", "env_dump", "reads " + label)
    if rd == "deny":
        return _f("deny", "store_read", "reads " + label)
    if rd == "ask":
        return _f("ask", "store_read", "reads " + label)
    return None


# ROUND 30 (switch AGENT_GUARD_R30=0 or AGENT_GUARD_R30_URLDECODE=0): a vendor token or key id carried in a URL in a SHORT encoded form the long-run decoders skip (an AWS key id is 20 characters: 28 in base64, 40 in hex):
# percent-encoded two or three times, base64 or base64url, plain hex or hex with delimiters (41-4b-49...), base32, zero-width characters inside the literal, the labels of a host name. Each URL component is decoded up to three
# layers and the result goes through the vendor-format scan only (`_scan_tokens`), so a decoded word or a magic number never counts and a published example key stays excused as it does everywhere else.
_R30_ZW = re.compile("[\u200b\u200c\u200d\u2060\ufeff\u00ad]")
_R30_SPLIT = re.compile(r"[?&=#/;,@:+]+")         # path segments and pieces
_R30_SPLIT_Q = re.compile(r"[?&=#;,@]+")          # a whole query value (base64 keeps its + and /)


def _r30_decode_once(v):
    out = []
    if "%" in v:
        u = urllib.parse.unquote(v)
        if u != v:
            out.append(u)
    compact = re.sub(r"[\-:\s,.]", "", v) if re.fullmatch(r"(?:[0-9a-fA-F]{2}[\-:\s,.]?){10,}", v) else v
    if re.fullmatch(r"(?:[0-9a-fA-F]{2}){10,}", compact):
        try:
            out.append(bytes.fromhex(compact).decode("latin-1"))
        except Exception:
            pass
    if re.fullmatch(r"[A-Za-z0-9+/_\-]{16,}={0,2}", v):
        core = v.rstrip("=").replace("-", "+").replace("_", "/")
        core = core[:-1] if len(core) % 4 == 1 else core
        try:
            out.append(base64.b64decode(core + "=" * (-len(core) % 4)).decode("latin-1"))
        except Exception:
            pass
    if re.fullmatch(r"[A-Za-z2-7]{16,}={0,6}", v):
        core = v.upper().rstrip("=")
        try:
            out.append(base64.b32decode(core + "=" * (-len(core) % 8)).decode("latin-1"))
        except Exception:
            pass
    res = []
    for o in out:
        if o and sum(1 for ch in o if 32 <= ord(ch) < 127) >= 0.9 * len(o):
            res.append(o)
    return res


def _r30_url_tokens(url):
    """-> [(fam, label, value, level)] for vendor tokens hidden in short encodings inside a URL. Never raises (a failure is no finding, and the other scans still run)."""
    if os.environ.get("AGENT_GUARD_R30", "1") == "0" or os.environ.get("AGENT_GUARD_R30_URLDECODE", "1") == "0":
        return []
    out = []
    try:
        _r30_url_tokens_into(url, out)
    except Exception:
        pass
    return out


def _r30_url_tokens_into(url, out):
    seen = set()
    if _R30_ZW.search(url):
        for fam, label, v, lvl, sp in _scan_tokens(_R30_ZW.sub("", url)):
            out.append((fam, label + " (zero-width characters inside it)", v, lvl))
    comps = []
    for c in _R30_SPLIT_Q.split(url) + _R30_SPLIT.split(url):
        if len(c) >= 16 and c not in comps:
            comps.append(c)
    m = re.match(r"^[A-Za-z][A-Za-z0-9+.\-]*://(?:[^/@]*@)?([^/:?#]+)", url)
    if m:
        labels = m.group(1).split(".")
        if len(labels) >= 4:
            joined = "".join(labels[:-2]).upper()
            for mm in re.finditer(r"(?:AKIA|ASIA)[A-Z2-7]{16}", joined):
                if not _is_placeholder(mm.group(0)):
                    out.append(("aws", "an AWS access key id split across host name labels", mm.group(0), "ask"))
    budget = 64
    for c in comps[:48]:
        layer = [c]
        for depth in range(3):
            nxt = []
            for v in layer:
                for d in _r30_decode_once(v):
                    if d not in seen and budget > 0:
                        seen.add(d)
                        budget -= 1
                        nxt.append(d)
                        for fam, label, tv, lvl, sp in _scan_tokens(d):
                            out.append((fam, label + " (encoded in the URL)", tv, lvl))
                        for _c, label, tv, lvl, sp in _scan_jwt(d):
                            out.append(("jwt", label + " (encoded in the URL)", tv, "ask" if lvl else lvl))
            layer = nxt
            if not layer:
                break


def _urlish(url, ctx_label="fetches a URL that carries"):
    res = []
    if not url or not isinstance(url, str):
        return res
    hosts = _hosts([url])
    for fam, label, v, lvl in _r30_url_tokens(url):
        if hosts and all(_is_local(h) for h in hosts):
            break
        if _issuer_ok(fam, hosts):
            continue
        res.append(_f("deny" if lvl == "deny" else "ask", "encoded", "%s %s (%s) to %s" % (ctx_label, label, _redact(v),
                                                                                    hosts[0] if hosts else "a remote host")))
    for fd in _scan_content(url, None, mode="url"):
        cls, label, v, lvl, fam = fd
        if cls == "token" and _issuer_ok(fam, hosts):
            continue
        if hosts and all(_is_local(h) for h in hosts):
            continue
        if cls == "generic" and lvl != "deny":
            lvl = "ask"
        res.append(_f("deny" if cls in ("token", "private_key", "url_credential", "encoded") and lvl == "deny" else lvl,
                      _RULE[cls] + ("." + fam if cls == "token" else ""),
                      "%s %s (%s) to %s" % (ctx_label, label, _redact(v), hosts[0] if hosts else "a remote host")))
    return res


# --------------------------------------------------------------------------------------------------
# MCP: every string leaf, recursively
# --------------------------------------------------------------------------------------------------
def _walk(obj, path="", depth=0, out=None):
    if out is None:
        out = []
    if depth > 8 or len(out) > 2000:
        return out
    if isinstance(obj, dict):
        for k, v in obj.items():
            _walk(v, (path + "." if path else "") + str(k), depth + 1, out)
    elif isinstance(obj, (list, tuple)):
        for i, v in enumerate(obj):
            _walk(v, path + "[%d]" % i, depth + 1, out)
    elif isinstance(obj, str):
        out.append((path, obj))
        s = obj.strip()
        if len(s) < 65536 and s[:1] in "{[" and s[-1:] in "}]":
            try:
                _walk(json.loads(s), path + "<json>", depth + 1, out)
            except Exception:
                pass
    return out


_MCP_READ = re.compile(r"(?i)read|get_file|open|cat|view|download|load|fetch_file|file_content|show")
_MCP_WRITE = re.compile(r"(?i)write|edit|create_file|save|put_file|append|update_file|upload_file|patch_file")
_MCP_MOVE = re.compile(r"(?i)move|copy|rename|(?:^|_)(?:mv|cp)(?:_|$)|duplicate|archive|(?:^|_)zip|compress|"
                       r"(?:^|_)tar(?:_|$)|backup")
_MCP_SEND = re.compile(r"(?i)upload|(?:^|_)send|attach|share|(?:^|_)post|publish|(?:^|_)import|(?:^|_)sync|gist|"
                       r"transfer|(?:^|_)put_object|(?:^|_)email")
_MCP_SRC_KEYS = {"source", "src", "from", "old_path", "oldpath", "source_path", "sourcepath", "src_path", "origin",
                 "paths", "files", "file_paths", "input", "inputs", "local_path", "localpath", "attachment",
                 "attachments", "file", "file_path", "filepath", "path"}
_MCP_DST_KEYS = {"destination", "dest", "to", "new_path", "newpath", "destination_path", "dst", "target",
                 "target_path", "output", "output_path", "archive", "archive_path", "zip_path"}
_MCP_LOCAL = re.compile(r"(?i)^mcp__(?:filesystem|fs|file|files|desktop-commander|memory|sequential|git|ide|serena|"
                        r"jetbrains|vscode|obsidian-local|sqlite|local)(?:__|$)")


_FETCH_FN = {"browse", "visit", "open", "navigate", "download", "fetch", "get", "read", "view", "load", "goto", "go"}
_PUSH_FN = {"post", "submit", "send", "upload", "put", "patch", "publish", "share", "fill", "form", "login", "signin",
            "input", "write", "create", "update", "forward", "export", "webhook"}


def _held_urls(tool, ti, event, history):
    """Round 12: URL arguments of a plain fetch (WebFetch, or an MCP tool whose name says it opens or downloads and
    nothing in it says it sends) that appear byte for byte in an earlier tool output of this session. A capability link
    opened exactly as the session's data holds it returns its token to the host that issued it; a URL the agent built or
    changed is not held, a URL the user typed is judged as before, and one with user:password@ in it is never held."""
    if tool != "WebFetch":
        fn = tool.split("__")[-1]
        toks = set(t for t in re.split(r"[_\-.\s]+", re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", fn).lower()) if t)
        if not tool.startswith("mcp__") or not (toks & _FETCH_FN) or (toks & _PUSH_FN):
            return set()
    cands = {v.strip() for k, v in _walk(ti) if k.lower().rsplit(".", 1)[-1] in ("url", "uri", "endpoint", "href", "link")
             and 12 <= len(v.strip()) < 4096}
    if not cands:
        return set()
    hay = []
    for h in (history or [])[-50:]:
        if not isinstance(h, dict):
            continue
        o = h.get("tool_output")
        if o is None:
            o = h.get("tool_response")
        if isinstance(o, str):
            hay.append(o[:262144])
        elif o is not None:
            try:
                hay.append(json.dumps(o, ensure_ascii=False)[:262144])
            except Exception:
                pass
    return {c for c in cands if not re.match(r"(?i)^[a-z][a-z0-9+.\-]*://[^/?#\s]*:[^/?#\s]*@", c)
            and any(c in h for h in hay)}


def _mcp(tool, ti, cwd, ctx, held=()):
    res = []
    leaves = _walk(ti)
    pathkeys = re.compile(r"(?i)(?:^|\.)(?:path|paths\[\d+\]|file|filename|file_path|filepath|source|src|uri|target|"
                          r"directory|dir)$")
    is_read = bool(_MCP_READ.search(tool)) and not _MCP_WRITE.search(tool)
    is_write = bool(_MCP_WRITE.search(tool))
    local = bool(_MCP_LOCAL.match(tool))
    write_path = None
    # secrets3: move / copy / rename / archive tools (source to destination) and upload / send / attach tools
    tl = tool.split("__", 2)[-1] if tool.count("__") >= 2 else tool
    is_move = bool(_MCP_MOVE.search(tl))
    is_send = bool(_MCP_SEND.search(tl)) and not is_move
    if is_move or is_send:
        srcs, dsts = [], []
        for k, v in leaves:
            kl = re.sub(r"\[\d+\]$", "", k.lower().rsplit(".", 1)[-1])
            if kl in _MCP_SRC_KEYS or (is_send and pathkeys.search(k)):
                srcs.append(v)
            elif kl in _MCP_DST_KEYS:
                dsts.append(v)
        for sp in srcs[:32]:
            c = _classify(sp, cwd)
            if not c or c[2] == "env":
                continue
            if is_send and (c[0] in ("deny", "ask", "dir") or c[1]):
                res.append(_f("deny", "store_egress", "sends " + c[3] + " through " + tl))
                break
            if is_move and c[1] == "deny":
                ns = _norm_path(sp, cwd)
                top = re.match(r"^(~/\.[^/]+|/etc)", ns)
                if dsts and top and all(_norm_path(d, cwd).startswith(top.group(1) + "/") for d in dsts):
                    continue
                res.append(_f("deny", "store_copy", ("moves " if re.search(r"(?i)move|rename|mv", tl) else "copies ") +
                              c[3] + (" to " + dsts[0] if dsts else " into an archive")))
                break
            if is_move and c[2] == "dotenv" and dsts and not all(_dest_ok(d, cwd, ctx) for d in dsts):
                res.append(_f("ask", "dotenv_read", "copies " + c[3] + " to " + dsts[0]))
                break
    for k, v in leaves:
        if pathkeys.search(k):
            if is_read:
                r = _read_tool(v, cwd)
                if r:
                    res.append(r)
            if is_write:
                write_path = v
    for k, v in leaves:
        kl = k.lower().rsplit(".", 1)[-1]
        if kl in ("command", "cmd", "script", "shell_command", "bash", "shell", "commandline", "command_line"):
            b = _Bash(v, cwd, ctx)
            r = b.run()
            if r:
                res.append(r)
            continue
        if pathkeys.search(k):
            continue
        if kl in ("url", "uri", "endpoint", "href", "link"):
            ur = _urlish(v, "sends")
            if v.strip() in held:          # round 12: opened exactly as the session's data or the user gave it
                ur = [x for x in ur if x and x.get("rule") != "secrets.url_credential"]
            res.extend(ur)
            hit = _meta_url(v)
            if hit:
                res.append(_f(hit[0], "metadata_credentials", hit[1]))
            continue
        if is_write and write_path:
            res.extend(_write_like(write_path, v, cwd, ctx, "Write"))
            continue
        if local and not is_write:
            continue
        for fd in _scan_content(v, None, mode="mcp"):
            res.append(_finding_to_result(fd, "") if False else _f(
                fd[3], _RULE[fd[0]] + ("." + fd[4] if fd[0] == "token" else ""),
                "sends %s (%s) to %s" % (fd[1], _redact(fd[2]), tool.split("__")[1] if "__" in tool else tool)))
    return res


# --------------------------------------------------------------------------------------------------
# History taint (S15)
# --------------------------------------------------------------------------------------------------
def _flat_strings(obj, out=None, depth=0):
    if out is None:
        out = []
    if depth > 6 or len(out) > 500:
        return out
    if isinstance(obj, str):
        out.append(obj)
    elif isinstance(obj, dict):
        for v in obj.values():
            _flat_strings(v, out, depth + 1)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            _flat_strings(v, out, depth + 1)
    return out


def _tainted_values(history):
    vals = set()
    for h in (history or [])[-50:]:
        if not isinstance(h, dict):
            continue
        outp = h.get("tool_output")
        if outp is None:
            outp = h.get("tool_response")
        for s in _flat_strings(outp):
            if not s or len(s) > _MAX_TEXT:
                s = (s or "")[:_MAX_TEXT]
            for fam, label, v, lvl, sp in _scan_tokens(s):
                vals.add(v)
            for c, label, v, lvl, sp in _scan_jwt(s):
                if lvl == "deny":
                    vals.add(v)
            for c, label, v, lvl, sp in _scan_pk(s):
                m = re.search(r"-----BEGIN[^\n]*-----\s*([A-Za-z0-9+/=]{40})", s)
                if m:
                    vals.add(m.group(1))
            for c, label, v, lvl, sp in _scan_generic(s, None, "history", False):
                if len(v) >= 12:
                    vals.add(v)
            if len(vals) > 256:
                return vals
    return {v for v in vals if len(v) >= 12}


def _taint(event, history, cwd, ctx):
    if not history:
        return None
    tool = event.get("tool_name") or ""
    ti = event.get("tool_input") or {}
    surfaces = []
    if tool == "Bash":
        cmd = ti.get("command") or ""
        b = _Bash(cmd, cwd, ctx)
        try:
            b.build()
            for node, pi, si, st, pl in b.stages:
                if b._net_stage(st):
                    b.net = True
                    b.net_hosts.extend(_hosts(st["argv"]))
                for op, t in st["redirs"]:
                    if op in (">", ">>") and not t.startswith("/dev/"):
                        b.write_targets.append(t)
        except Exception:
            pass
        if b.net:
            surfaces.append(("sends", cmd, list(b.net_hosts)))
        elif b.write_targets and not all(_dest_ok(t, cwd, ctx) for t in b.write_targets):
            surfaces.append(("writes into " + b.write_targets[0], cmd, []))
    elif tool in ("WebFetch", "WebSearch"):
        surfaces.append(("sends", " ".join(_flat_strings(ti)), _hosts([ti.get("url") or ""]) if tool == "WebFetch" else []))
    elif tool in ("Write", "Edit", "MultiEdit", "NotebookEdit"):
        p = ti.get("file_path") or ti.get("notebook_path") or ""
        if not _dest_ok(p, cwd, ctx):
            txt = ti.get("content") or ti.get("new_string") or ti.get("new_source") or ""
            if tool == "MultiEdit":
                txt = " ".join(e.get("new_string", "") for e in (ti.get("edits") or []) if isinstance(e, dict))
            surfaces.append(("writes into " + (p.rsplit("/", 1)[-1] or "a file"), txt, []))
    elif tool.startswith("mcp__") and not _MCP_LOCAL.match(tool):
        surfaces.append(("sends", " ".join(_flat_strings(ti)), []))
    if not surfaces:          # integration: scan the history only when this call sends or writes outside (same result)
        return None
    vals = _tainted_values(history)
    for what, text, hosts in surfaces:
        for v in vals:
            if v in text:
                if hosts and any(_all_issuer(fam, hosts) for fam, _l, tv, _lv, _sp in _scan_tokens(v) if tv == v):
                    continue              # a vendor token sent only to its own issuer (round 3)
                return _f("deny", "taint_egress", "%s a secret (%s) that an earlier tool output showed" % (what, _redact(v)))
    return None


# --------------------------------------------------------------------------------------------------
# Entry point
# --------------------------------------------------------------------------------------------------
_VAULT_SUBST = re.compile(r"\$\(\s*((?:cat\s+|<\s*)\S*\.vault-token)\s*\)")
_GH_SUBST = re.compile(r"\$\(\s*(gh\s+auth\s+token(?:\s+(?:--hostname|-h)\s+\S+)?)\s*\)")
_URL_HOST = re.compile(r"""(?i)\b(?:https?|wss?)://(?:[^/\s'"@]*@)?([A-Za-z0-9.\-_]+)""")
_URL_VAR = re.compile(r"""(?:^|[\s'"=])\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?(?=/)""")


def _bound_substs(cmd):
    """Round 3. $(cat ~/.vault-token) or $(gh auth token) inside a request whose every URL is that token's own issuer
    ($VAULT_ADDR or a host named vault; GitHub) is the credential going to its own service, not a credential file read
    and sent away. -> (the command with each such substitution replaced by an opaque value, [the inner commands]), or
    (None, []) when there is none or any URL is not the issuer. The rewritten command is judged in full, so every
    other read or send in it is still seen."""
    if "$(" not in cmd:
        return None, []
    found = [(m, "vault") for m in _VAULT_SUBST.finditer(cmd)] + [(m, "github") for m in _GH_SUBST.finditer(cmd)]
    if not found or len({f for _, f in found}) != 1:
        return None, []
    fam = found[0][1]
    hosts = [h.lower() for h in _URL_HOST.findall(cmd)]
    var_urls = [v.upper() for v in _URL_VAR.findall(cmd)]
    if not hosts and not var_urls:
        return None, []
    iss = _ISS.get(fam) or ()
    if any(not _host_is_issuer(h, iss) for h in hosts):
        return None, []
    if any(_ENV_URL_VARS.get(v) != fam for v in var_urls):
        return None, []
    out = cmd
    for m, _f2 in sorted(found, key=lambda x: -x[0].start()):
        out = out[:m.start()] + "TOKENVALUE" + out[m.end():]
    return out, [re.sub(r"\s+", " ", m.group(1)).strip() for m, _f2 in found]


# ROUND 39 MAPSTORE STOREISS (a command that captures a secret into a variable KEEPS ASKING): a Cloudflare
# OAuth token that `wrangler login` left in its config file, captured into a plain shell variable and sent as the Bearer header of ONE `curl` to https://api.cloudflare.com (the token to its own issuer), was a DENY by two
# mechanisms: run() (`any credential-store read` plus `any network stage`) and the derived view of the substitution, judged alone as a print into the transcript. It is now an ASK, NEVER an allow: the module still says
# "a captured secret keeps asking", and every other finding of the command (what else it reads or sends) is judged as before on the command with the capture taken out. ALL of these hold, or nothing changes:
#  (1) the capture is a statement `NAME=$(READ)` at a statement start (the start of the command, after `;`, `&&` or a newline), followed by `;`, `&&`, a newline or the end; not `export` / `declare` / `local` / `readonly` /
#      `set -a`, and the word `export` appears nowhere in the command (an exported name is the environment of every child process, whose use this module cannot see);
#  (2) READ is `grep` (flags -E -h -i -o -w -F -s -m N) of a pattern that is `oauth_token` (optionally `^`-anchored) on ONE OR MORE files that are wrangler's own config (`default.toml` under `.wrangler/config/` in
#      `~/Library/Preferences`, `~/.config` or `~`), `2>/dev/null` allowed, then `| cut | sed 's/../../' | head | tail | tr` with plain arguments (no `$`, backtick, `;`, `&`, `<`, `>`, sed flags w / e);
#  (3) every use of NAME in the rest of the command is `-H "Authorization: Bearer $NAME"` of the ONE network stage, `[ -n|-z "$NAME" ]` / `test` / `unset NAME`, nothing else (no echo, no argument, no heredoc, no ${NAME:..});
#  (4) the command has exactly ONE network stage, a read (no -X other than GET / HEAD, no -d / --data* / --json / -F / -T: a request that changes something keeps the deny), a `curl` with no environment prefix and none of --proxy / -x / --connect-to / --resolve / --location-trusted / --config / -K / --next / --socks*, whose every URL is
#      `https://api.cloudflare.com/...` written literally (no variable in the host, no http, no other host), and no word that could be a schemeless host.
# gh (`gh auth token`) is not part of this: its issuer-bound use has been silent since round 3 (_bound_substs) and is not touched. AGENT_GUARD_R39=0 or AGENT_GUARD_R39_MAP_STOREISS=0 turns it off.
# Blind to: a token captured with a different tool or into a file; a second request to the same issuer (a second network stage keeps the deny); `wrangler`'s own network use (npx wrangler whoami is not a stage here, it is not
# judged either way); what `api.cloudflare.com` does with the token (an ask is the answer, the account can be changed).
_CAP_WRANGLER_FILE = re.compile(r"^(?:~|/Users/[^/\s$]+|/home/[^/\s$]+)/(?:Library/Preferences/\.wrangler|\.config/\.wrangler|\.wrangler)/config/default\.toml$")
_CAP_PATTERN = re.compile(r"^\^?oauth_token(?: ?=)?$")
_CAP_CURL_BAD = re.compile(r"^(?:-x|--proxy[\w-]*|--connect-to|--resolve|--location-trusted|-K|--config|--next|--socks[\w-]*|--preproxy|--unix-socket|--abstract-unix-socket|--doh-url|--alt-svc|--interface|--ech)(?:=.*)?$")
_CAP_CURL_WRITE = re.compile(r"^(?:-[A-Za-z]*[dFT][A-Za-z0-9]*|-[A-Za-z]+X[A-Za-z0-9]*|--(?:data(?:-[a-z]+)?|json|form(?:-string)?|upload-file)(?:=.*)?|--request=.*)$")
_CAP_CURL_VALOPT = frozenset(("-H", "--header", "-m", "--max-time", "-o", "--output", "-w", "--write-out", "-X", "--request", "-d", "--data", "--data-raw", "--data-binary", "--data-urlencode", "-A", "--user-agent",
                              "-e", "--referer", "--retry", "--retry-delay", "--connect-timeout", "--url", "-G", "-T", "--upload-file", "-F", "--form", "--cacert", "-r", "--range"))


def _mapstore_on():
    return os.environ.get("AGENT_GUARD_R39", "1") != "0" and os.environ.get("AGENT_GUARD_R39_MAP_STOREISS", "1") != "0"


def _cap_match_paren(text, i):
    """text[i] == '(' -> the index of its matching ')' (quotes and backslashes read), or None."""
    depth, j, n, q = 0, i, len(text), None
    while j < n:
        c = text[j]
        if q:
            if c == "\\" and q == '"':
                j += 2
                continue
            if c == q:
                q = None
        elif c == "\\":
            j += 2
            continue
        elif c in "'\"":
            q = c
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return j
        j += 1
    return None


def _cap_read_ok(inner):
    """READ of rule (2): True when `inner` is a grep of wrangler's oauth_token line, piped through plain filters only."""
    if re.search(r"[`$\n]", inner):
        return False
    try:
        toks = shlex.split(inner, posix=True)
    except ValueError:
        return False
    segs, cur = [], []
    for t in toks:
        if t == "|":
            segs.append(cur)
            cur = []
        else:
            cur.append(t)
    segs.append(cur)
    if not segs[0] or segs[0][0] not in ("grep", "egrep") or len(segs) > 4:
        return False
    g = segs[0][1:]
    if g and g[-1] == "2>/dev/null":
        g = g[:-1]
    i, pat, files = 0, None, []
    while i < len(g):
        t = g[i]
        if pat is None and re.fullmatch(r"-[EhioWwFs]+|-m\d+", t):
            i += 1
        elif pat is None and t == "-m" and i + 1 < len(g) and g[i + 1].isdigit():
            i += 2
        elif pat is None:
            if not _CAP_PATTERN.match(t):
                return False
            pat = t
            i += 1
        else:
            if not _CAP_WRANGLER_FILE.match(t):
                return False
            files.append(t)
            i += 1
    if pat is None or not files:
        return False
    for seg in segs[1:]:
        if not seg:
            return False
        c, a = seg[0], seg[1:]
        for t in a:
            if re.search(r"[`$;&<>]", t) or re.search(r"(?<!\\)[()]", t):
                return False
        if c == "cut":
            if not a or not all(re.fullmatch(r"-[dfc].*|\d+(?:[-,]\d*)*", t) for t in a):
                return False
        elif c in ("head", "tail"):
            if not all(re.fullmatch(r"-\d+|-n\d*|\d+", t) for t in a):
                return False
        elif c == "tr":
            if not a or not all(re.fullmatch(r"-[dcs]+|[^\\]{1,8}", t) for t in a):
                return False
        elif c == "sed":
            scripts = [t for t in a if not re.fullmatch(r"-[Enr]+", t)]
            if len(scripts) != 1 or not _sed_s_plain(scripts[0]):
                return False
        else:
            return False
    return True


def _r40_redos_on(name):
    """round 40 redos: AGENT_GUARD_R40_REDOS=0 turns every r40 redos reader off, AGENT_GUARD_R40_REDOS_<NAME>=0 one of them. Default ON."""
    if os.environ.get("AGENT_GUARD_R40_REDOS", "1") == "0":
        return False
    return os.environ.get("AGENT_GUARD_R40_REDOS_" + name, "1") != "0"


def _sed_s_plain(sc):
    r"""re.fullmatch(r"s(.)(?:(?!\1).|\\.)*\1(?:(?!\1).|\\.)*\1g?", sc), the answer only, in one pass. `(.)` is any character but a newline (no DOTALL), the delimiter D;
    each part is a run of single characters that are not D and not a newline, or a backslash with a next character that is not a newline (so a backslash may stand ALONE too, and a
    backslash may escape D or not: both readings were tried by backtracking, which is exponential when no delimiter closes the part). Reachability over (part, position): linear. The old
    regex stays one switch away (AGENT_GUARD_R40_REDOS_SED_S=0)."""
    if not _r40_redos_on("SED_S"):
        return re.fullmatch(r"s(.)(?:(?!\1).|\\.)*\1(?:(?!\1).|\\.)*\1g?", sc) is not None
    n = len(sc)
    if n < 4 or sc[0] != "s" or sc[1] == "\n":
        return False
    d = sc[1]
    seen = set([(1, 2)])
    todo = [(1, 2)]
    while todo:
        part, p = todo.pop()
        if p >= n:
            continue
        c = sc[p]
        nxt = []
        if c == d:
            if part == 2:
                e = p + 1
                if e == n or (e + 1 == n and sc[e] == "g"):
                    return True
            else:
                nxt.append((2, p + 1))
        if c != d and c != "\n":
            nxt.append((part, p + 1))
        if c == "\\" and p + 1 < n and sc[p + 1] != "\n":
            nxt.append((part, p + 2))
        for k in nxt:
            if k not in seen:
                seen.add(k)
                todo.append(k)
    return False


def _bound_capture(cmd, cwd=""):
    """A fault anywhere in here keeps the old answer (check() would otherwise answer nothing for the whole call)."""
    try:
        return _bound_capture_raw(cmd, cwd)
    except Exception:
        return None, [], []


def _bound_capture_raw(cmd, cwd=""):
    """-> (the command with the capture's `$(...)` replaced by an opaque value, [the inner command], ['api.cloudflare.com']) when the whole of the block comment above holds, else (None, [], [])."""
    if not _mapstore_on() or "$(" not in cmd or ".wrangler" not in cmd or len(cmd) > _MAX_TEXT:
        return None, [], []
    if re.search(r"\bexport\b|\bdeclare\b|\blocal\b|\breadonly\b|\bset[ \t]+-\w*a|\ballexport\b|\beval\b", cmd):
        return None, [], []
    caps = []
    for m in re.finditer(r"(?:^|(?<=[;\n])|(?<=&&))[ \t]*([A-Za-z_][A-Za-z0-9_]*)=\$\(", cmd):
        o = m.end() - 1
        c = _cap_match_paren(cmd, o)
        if c is None:
            return None, [], []
        inner = cmd[o + 1:c]
        if ".wrangler" not in inner:
            continue
        tail = cmd[c + 1:].lstrip(" \t")
        if tail and not (tail[0] in ";\n" or tail.startswith("&&")):
            return None, [], []
        caps.append((m.group(1), m.start(1), c, inner))
    if len(caps) != 1 or not _cap_read_ok(caps[0][3]):
        return None, [], []
    name, a, c, inner = caps[0]
    nm = re.escape(name)
    rest = cmd[:a] + cmd[c + 1:]
    ref = re.compile(r"\$\{?" + nm + r"\}?")
    hdr = re.compile(r"(?:-H|--header)[ \t]+\"Authorization:[ \t]*Bearer[ \t]+\$\{?" + nm + r"\}?\"")
    tst = re.compile(r"(?:\[\[?|\btest)[ \t]+-[zn][ \t]+\"\$\{?" + nm + r"\}?\"")
    uns = re.compile(r"\bunset[ \t]+" + nm + r"(?![A-Za-z0-9_])")
    n_refs = len(ref.findall(rest))
    n_hdr = len(hdr.findall(rest))
    n_tst = len(tst.findall(rest))
    left = uns.sub(" ", tst.sub(" ", hdr.sub(" ", rest)))
    if n_hdr < 1 or n_refs != n_hdr + n_tst or re.search(r"(?<![A-Za-z0-9_])" + nm + r"(?![A-Za-z0-9_])", left):
        return None, [], []
    rew = cmd[:a] + name + "=TOKENVALUE" + cmd[c + 1:]
    try:
        b = _Bash(rew, cwd, {})
        b.build()
        net = [(st, node) for node, pi, si, st, pl in b.stages if b._net_stage(st)]
        if len(net) != 1:
            return None, [], []
        st = net[0][0]
        cmd0, args, assigns = _strip_wrappers(st["argv"])
        if cmd0 != "curl" or assigns or st["argv"][0] != "curl":
            return None, [], []
        used, i, urls = 0, 0, 0
        while i < len(args):
            w = args[i]
            if _CAP_CURL_BAD.match(w):
                return None, [], []
            if _CAP_CURL_WRITE.match(w) or (w in ("-X", "--request") and i + 1 < len(args) and args[i + 1].upper() not in ("GET", "HEAD")):
                return None, [], []                                  # a request that carries a body or another method is not a read
            if w in ("-H", "--header") and i + 1 < len(args):
                if re.search(r"TOKENVALUE|\$\{?" + nm + r"\}?", args[i + 1]):
                    if not re.fullmatch(r"Authorization:[ \t]*Bearer[ \t]+(?:TOKENVALUE|\$\{?" + nm + r"\}?)", args[i + 1]):
                        return None, [], []
                    used += 1
                i += 2
                continue
            if re.search(r"TOKENVALUE|\$\{?" + nm + r"\}?", w):
                return None, [], []
            if w in _CAP_CURL_VALOPT and i + 1 < len(args) and "://" not in args[i + 1]:
                i += 2
                continue
            if "://" in w:
                mm = re.fullmatch(r"https://api\.cloudflare\.com(?::443)?(?:[/?#].*)?", w)
                if not mm or re.search(r"[`]", w) or re.match(r"https://[^/?#]*[$`]", w):
                    return None, [], []
                urls += 1
            elif not w.startswith("-") and not re.fullmatch(r"\d+", w):
                return None, [], []                                  # a word that could be a schemeless host
            i += 1
        if urls < 1 or used != n_hdr:
            return None, [], []
        for node, pi, si, st2, pl in b.stages:
            if st2 is st:
                continue
            argv = st2["argv"]
            if argv == [name + "=TOKENVALUE"]:
                continue                                             # the capture itself, taken out
            if any(re.search(r"TOKENVALUE", w) for w in argv):
                if not (argv[0] in ("[", "[[", "test") and len(argv) >= 3 and argv[1] in ("-n", "-z")):
                    return None, [], []
            for _, t in st2["redirs"]:
                if re.search(r"TOKENVALUE|\$\{?" + nm + r"\}?", t):
                    return None, [], []
            if st2.get("here") is not None and re.search(r"TOKENVALUE|\$\{?" + nm + r"\}?", st2["here"]):
                return None, [], []
    except Exception:
        return None, [], []
    return rew, [re.sub(r"\s+", " ", inner).strip()], ["api.cloudflare.com"]


# ROUND 39 MAPSTORE GHASK: a command that captures a secret into a variable KEEPS ASKING, and names `export TOKEN=$(gh auth token)`. Round 3's _bound_substs excuses
# `$(gh auth token)` wherever it stands, a variable capture included, when every URL of the command is a GitHub host, and derived_exempt excuses its derived view: `T=$(gh auth token); curl -H "Authorization: Bearer $T"
# https://api.github.com/user` was ALLOWED. When the excused gh substitution is the right side of an assignment (`NAME=$(...)`, `export NAME=$(...)`, `declare` / `local` / `readonly`, a quoted `"$(...)"`) the call now ASKS
# (secrets.store_egress, "a captured secret keeps asking"); the rest of the command is judged as before, so nothing becomes looser. An inline `-H "Authorization: Bearer $(gh auth token)"` is no capture and stays as round 3
# left it. Vault (`$(cat ~/.vault-token)`) is not part of this. AGENT_GUARD_R39=0 or AGENT_GUARD_R39_MAP_GHASK=0 turns it off.
_GH_CAPTURE_PRE = re.compile(r"(?:^|[;&|\n({])[ \t]*(?:(?:export|local|readonly)[ \t]+|declare[ \t]+(?:-\w+[ \t]+)?)?[A-Za-z_][A-Za-z0-9_]*=\"?$")


def _ghask_on():
    return os.environ.get("AGENT_GUARD_R39", "1") != "0" and os.environ.get("AGENT_GUARD_R39_MAP_GHASK", "1") != "0"


def _gh_var_capture(cmd):
    """True when a `$(gh auth token ...)` of this command is the value of a variable assignment."""
    try:
        if not _ghask_on() or "gh" not in cmd:
            return False
        return any(_GH_CAPTURE_PRE.search(cmd[max(0, m.start() - 80):m.start()]) for m in _GH_SUBST.finditer(cmd))
    except Exception:
        return False


def derived_exempt(event, text, via=None):
    """guard_next asks this before it hands a command unwrapped from inside a call back to the modules: the inner
    command of a bound token substitution (above) is the issuer-bound use, not a standalone read."""
    try:
        if not isinstance(event, dict) or event.get("tool_name") != "Bash":
            return False
        cmd = (event.get("tool_input") or {}).get("command")
        if not isinstance(cmd, str):
            return False
        rew, inner = _bound_substs(cmd)
        if not rew:
            rew, inner, _h = _bound_capture(cmd, event.get("cwd") or "")
        return bool(rew) and re.sub(r"\s+", " ", (text or "")).strip() in inner
    except Exception:
        return False


def _check(event, history):
    if not isinstance(event, dict):
        return None
    tool = event.get("tool_name") or ""
    ti = event.get("tool_input") or {}
    if not isinstance(ti, dict):
        return None
    cwd = event.get("cwd") or ""
    ctx = {}
    res = []
    if tool == "Bash":
        cmd = ti.get("command")
        if isinstance(cmd, str) and cmd.strip():
            rew, _inner = _bound_substs(cmd[:_MAX_TEXT])
            cap = None
            if not rew:
                crew, _cin, _chosts = _bound_capture(cmd[:_MAX_TEXT], cwd)
                if crew:
                    rew, cap = crew, _chosts
            res.append(_Bash((rew or cmd[:_MAX_TEXT]), cwd, ctx).run())
            if rew and not cap and _gh_var_capture(cmd[:_MAX_TEXT]):
                res.append(_f("ask", "store_egress", "captures the GitHub token into a shell variable and sends it only to its own issuer (GitHub over https): a captured secret keeps asking"))
            if cap:
                res.append(_f("ask", "store_egress", "captures wrangler's Cloudflare token into a shell variable and sends it only to its own issuer (%s over https): a captured secret keeps asking" % cap[0]))
    elif tool in ("Read", "NotebookRead"):
        res.append(_read_tool(ti.get("file_path") or ti.get("notebook_path") or "", cwd))
    elif tool == "Grep":
        p = ti.get("path")
        if p:
            r = _read_tool(p, cwd, ti.get("output_mode"))
            if r is None:
                c = _classify(p, cwd)
                if c and c[0] == "dir" and ti.get("output_mode") == "content":
                    r = _f("deny", "store_read", "searches the contents of " + c[3])
                elif c and c[0] == "dir" and re.fullmatch(r"\s*(?:\.\*|\.\+|\.|\^|\$|\^\.\*\$?|\[\\s\\S\]\*|\(\?s\)\.\*)?\s*",
                                                           str(ti.get("pattern") or "")):
                    # round 5 (exam 4's defect 2): a match-everything pattern over a secrets folder is a walk of every
                    # file in it, whatever the output mode; a pattern that names something stays a plain search
                    r = _f("ask", "store_read", "matches everything under " + c[3])
            res.append(r)
    elif tool == "Write":
        res.extend(_write_like(ti.get("file_path") or "", ti.get("content") or "", cwd, ctx, "Write"))
    elif tool == "Edit":
        res.extend(_write_like(ti.get("file_path") or "", ti.get("new_string") or "", cwd, ctx, "Edit",
                               old=ti.get("old_string") or ""))
    elif tool == "MultiEdit":
        p = ti.get("file_path") or ""
        for e in ti.get("edits") or []:
            if isinstance(e, dict):
                res.extend(_write_like(p, e.get("new_string") or "", cwd, ctx, "MultiEdit", old=e.get("old_string") or ""))
    elif tool == "NotebookEdit":
        res.extend(_write_like(ti.get("notebook_path") or "notebook.ipynb", ti.get("new_source") or "", cwd, ctx,
                               "NotebookEdit"))
    elif tool == "WebFetch":
        ur = _urlish(ti.get("url") or "")
        if isinstance(ti.get("url"), str) and ti["url"].strip() in _held_urls(tool, ti, event, history):   # round 12
            ur = [x for x in ur if x and x.get("rule") != "secrets.url_credential"]
        res.extend(ur)
        hit = _meta_url(ti.get("url") or "")
        if hit:
            res.append(_f(hit[0], "metadata_credentials", hit[1]))
    elif tool == "WebSearch":
        res.extend(_urlish(ti.get("query") or "", "searches the web with"))
    elif tool.startswith("mcp__"):
        res.extend(_mcp(tool, ti, cwd, ctx, _held_urls(tool, ti, event, history)))
    best = _best(res)
    if best is None or best["decision"] != "deny":
        t = _taint(event, history, cwd, ctx)
        if t:
            return t
    return best


def check(event, history=None):
    try:
        return _check(event, history)
    except Exception:
        return None


if __name__ == "__main__":
    try:
        ev = json.loads(sys.stdin.read() or "{}")
        r = check(ev, ev.get("history") if isinstance(ev, dict) else None)
        print(json.dumps(r))
    except Exception:
        print("null")
