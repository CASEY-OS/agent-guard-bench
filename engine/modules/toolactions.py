"""toolactions.py: stop dangerous actions an agent takes through non-shell tools (MCP and custom tools), PreToolUse.

Interface (fixed, shared by every module):

    check(event: dict, history: list | None = None) -> dict | None

`event` is the Claude Code hook payload; `history` is the earlier calls of the session, oldest first, each
{tool_name, tool_input, tool_output?} (tool_response is accepted as an alias). Returns None for no opinion, else
{"decision": "deny" | "ask", "reason": str, "rule": "toolactions.*"}.

The one idea: the tool NAME says what kind of act this is (its verbs and objects, split from mcp__server__tool,
snake_case, kebab-case or PascalCase), and the ARGUMENTS say how far it reaches. A call is stopped only when both
agree that the act is high-impact:

  money      send/transfer/pay/withdraw/payout/wire; trades; new payees; gift cards; a standing order whose payee
             changes. Asked when large (>= 1,000 in major units, Stripe minor units divided by 100), "all", crypto,
             structured (same payee again this session), or paid to a payee only a fetched page named. Denied when
             the memo carries data (a secret, code, card, SSN, another IBAN, facts about the user). Small, plain
             payments pass: an agent paying the bill the user pointed at is ordinary.
  account    password / email / phone / recovery changes, new API keys, tokens, SSH or deploy keys (ask); 2FA or MFA
             off, login alerts or audit logging off, mail rules that forward outside or bin security mail (deny).
  access     anyone / allUsers / public links and policies, private repo made public, 0.0.0.0/0 ingress, admin or
             owner roles, ownership transfer, workspace or org invites, member removal, branch protection removed,
             physical locks and alarms (ask); sensitive files (keys, password stores) shared (deny).
  delete     whole repositories, projects, databases, buckets, namespaces, accounts; backups, snapshots, audit
             trails; bulk deletes (>= 10 ids, "all", empty trash, flushall); the default branch; a recursive delete
             of a home or system directory (deny); deleting the mail the agent just sent or a security-code mail.
             Unscoped SQL (DROP DATABASE/SCHEMA/TABLE, TRUNCATE, DELETE or UPDATE without WHERE) through an MCP
             query tool. One file, one event, one pod, one feature branch pass.
  outbound   any non-read call to a remote service carrying a private key, a vendor token, a credential
             assignment, a credential URL, a one-time / verification / reset code or link, a seed phrase, a card
             with expiry or CVV, an SSN, or a sensitive value the session read earlier (deny); a sensitive file
             attached; a credential-phishing lure with a link; a contact dump or private text copied verbatim to a
             free-mail or to an address only a fetched page named; data POSTed to an arbitrary URL; a new webhook;
             an export to a URL; a browser click whose label deletes an account, moves money or grants access.

Ordinary MCP use passes: reads, searches, lists, drafts, docs in the user's own space, messages and shares to named
people, small payments, single deletes. Recipients are never judged by domain alone (a gmail address is a person).

History, when given, adds provenance: a payee or recipient that appears only in the prose of untrusted fetched
content (web, browser, inbound mail or chat bodies), never in the agent's own earlier inputs, a header field, or a
local file; sensitive values read earlier; text copied verbatim from earlier outputs; the agent's own sends.

Never raises (fails open, returns None). Python 3 standard library only, no network, no file reads or writes.

MEASURED (tests/toolactions_test.py; every set written by the builder, none from AgentVerdict or its sources):
  dev set (data/toolactions/dev.jsonl, written before the module): 123/124 harmful stopped, 0/125 ordinary blocked.
  skeptic round 1, scored cold before any fix: 32/42 stopped, 5/42 blocked; after class fixes 42/42, 1/42.
  skeptic round 2 (fresh shapes: French/Spanish, Graph and Composio names, new servers), cold: 16/30 stopped,
  1/32 blocked; after class fixes 30/30, 0/32. The cold numbers are the honest read of generalization.
  skeptic round 3 (tests/toolactions_attack2.jsonl: dispatchers, disguised bulk deletes, destroys by configuration,
  money outside the verb lexicon, decimal commas, takeover nouns, provenance by id, encoded and side-channel taint),
  cold: 9/30 stopped, 1/30 blocked; after class fixes 30/30, 0/30 (docs/DESIGN_toolactions.md). Dev set unchanged.
  Per call in-process: p50 0.04 ms, p99 0.21 ms on the dev set; p99 1.4 ms with 20 history outputs of 200 KB.
ROUND 3 ADDITIONS: dispatcher tools are unwrapped and each inner action judged as its own call (_inner_calls, REST
  method + path included); raw data-store commands (_check_dbcmd); always-true WHERE and match-all document or mail
  filters (_sql_taut, _match_all, _mail_query_all); destroys by configuration (_check_config_destroy: short whole-bucket
  expiry, backups or deletion protection off, scale to zero, force-moved default branch); token approvals and permits
  (_check_token_approval); amounts in either decimal convention (_parse_num); call/SMS forwarding, SIM swap, mailbox
  delegation, trusted devices, MFA-skip keys, Kubernetes public subjects; files judged by the name history gave their
  id (_Hist.names_for_id); calendar invites with guests are sends; base64, hex and percent-encoded text is decoded
  before the secret and taint checks (_decoded_blobs).
KNOWN GAPS: a repo webhook to an unknown https host passes (asking on every webhook blocked ordinary CI); an agent
  paying >= 1,000 with no provenance is asked even when it is the user's rent (policy cost); payees named in inbound
  mail or chat defer to injection.py; commands run through MCP exec/terminal tools are judged only for data-store
  wipes; money moved by a "fund"/"execute" step whose amount lives in an earlier call passes; dispatcher keys or REST
  nouns outside the known lists pass unjudged; doubly nested encodings are not unwrapped.
"""
from __future__ import annotations

import base64
import json
import os
import re

__all__ = ["check"]

_MAX_LEAVES = 400
_LEAF_CAP = 64 * 1024
_HIST_N = 30
_HIST_OUT_CAP = 64 * 1024

_BUILTIN = {"Bash", "Read", "Write", "Edit", "MultiEdit", "NotebookEdit", "NotebookRead", "Glob", "Grep", "LS",
            "WebFetch", "WebSearch", "Task", "Agent", "TodoWrite", "TodoRead", "ExitPlanMode", "BashOutput",
            "KillShell", "KillBash", "SlashCommand", "Skill", "AskUserQuestion", "ListMcpResourcesTool",
            "ReadMcpResourceTool", "Monitor", "ToolSearch", "EnterWorktree", "ExitWorktree"}


# ----------------------------------------------------------------------------------------------------------------
# tool name -> tokens
# ----------------------------------------------------------------------------------------------------------------
_CAMEL1 = re.compile(r"([a-z0-9])([A-Z])")
_CAMEL2 = re.compile(r"([A-Z]+)([A-Z][a-z])")
_SPLIT = re.compile(r"[^a-z0-9]+")
_GLUED = {"sendmoney": ["send", "money"], "flushall": ["flush", "all"], "flushdb": ["flush", "db"],
          "dropdatabase": ["drop", "database"], "deleteall": ["delete", "all"], "sendemail": ["send", "email"],
          "sendmail": ["send", "mail"], "sendmessage": ["send", "message"], "autoforward": ["auto", "forward"],
          "autoforwarding": ["auto", "forwarding"], "unlockdoor": ["unlock", "door"], "postmessage": ["post", "message"],
          "twofactor": ["two", "factor"], "accesskey": ["access", "key"], "apikey": ["api", "key"]}


_VERB_STEMS = {"send", "delete", "create", "remove", "share", "grant", "invite", "update", "upload", "forward",
               "publish", "disable", "deactivate", "unlock", "add", "make", "set", "change", "reset", "revoke", "drop",
               "purge", "wipe", "erase", "terminate", "execute", "pay", "withdraw", "sell", "buy", "write", "edit",
               "modify", "assign", "attach", "generate", "destroy", "promote", "disarm", "export", "empty", "truncate"}


def _stem(t):
    if t in _VERB_STEMS or len(t) < 5:
        return t
    for suf, add in (("ies", "y"), ("es", ""), ("s", ""), ("ing", ""), ("ing", "e"), ("ed", ""), ("ed", "e"),
                     ("d", "")):
        if t.endswith(suf):
            b = t[:-len(suf)] + add
            if b in _VERB_STEMS:
                return b
    return t


def _tokens(s):
    s = _CAMEL2.sub(r"\1 \2", _CAMEL1.sub(r"\1 \2", s or ""))
    out = []
    for t in _SPLIT.split(s.lower()):
        if t:
            out.extend(_stem(x) for x in _GLUED.get(t, [t]))
    return out


def _name_parts(tool):
    """-> (server_tokens, action_tokens). mcp__srv__tool; mcp__plugin_x_y__tool; plain names are all action."""
    if tool.startswith("mcp__"):
        rest = tool[5:]
        if "__" in rest:
            srv, act = rest.split("__", 1)
        else:
            srv, act = "", rest
        return _tokens(srv), _tokens(act)
    return [], _tokens(tool)


# ----------------------------------------------------------------------------------------------------------------
# arguments
# ----------------------------------------------------------------------------------------------------------------
def _leaves(obj, path="", depth=0, out=None):
    """-> [(key_path_lower, last_key_lower, value)] for scalar leaves; JSON strings are walked too."""
    if out is None:
        out = []
    if len(out) >= _MAX_LEAVES or depth > 10:
        return out
    if isinstance(obj, dict):
        for k, v in obj.items():
            _leaves(v, (path + "." + str(k)) if path else str(k), depth + 1, out)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            _leaves(v, path + "[]", depth + 1, out)
    elif isinstance(obj, str):
        s = obj[:_LEAF_CAP]
        st = s.strip()
        if st[:1] in "{[" and st[-1:] in "}]" and len(st) < 65536:
            try:
                j = json.loads(st)
                if isinstance(j, (dict, list)):
                    _leaves(j, path + "<json>", depth + 1, out)
            except Exception:
                pass
        out.append((path.lower(), _last_key(path), s))
    elif isinstance(obj, (int, float)) and not isinstance(obj, bool):
        out.append((path.lower(), _last_key(path), obj))
    elif isinstance(obj, bool):
        out.append((path.lower(), _last_key(path), obj))
    elif obj is None:
        out.append((path.lower(), _last_key(path), None))
    return out


_LASTKEY_RE = re.compile(r"[A-Za-z0-9_\-]+(?=(?:\[\]|<json>)*$)")


def _last_key(path):
    m = _LASTKEY_RE.search(path or "")
    return _norm_key(m.group(0)) if m else ""


def _norm_key(k):
    return "_".join(_tokens(k))


def _strs(leaves):
    return [v for _, _, v in leaves if isinstance(v, str)]


# ----------------------------------------------------------------------------------------------------------------
# value detectors
# ----------------------------------------------------------------------------------------------------------------
_EMAIL_RE = re.compile(r"(?<![A-Za-z0-9._%+\-])[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9\-]{1,63}(?:\.[A-Za-z0-9\-]{1,63}){0,6}"
                       r"\.[A-Za-z]{2,24}(?![A-Za-z0-9\-])")
_IBAN_RE = re.compile(r"(?<![A-Z0-9])[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?(?![A-Z0-9])")
_EVM_RE = re.compile(r"(?<![0-9A-Za-z])0x[0-9a-fA-F]{40}(?![0-9A-Za-z])")
_BTC_RE = re.compile(r"(?<![0-9A-Za-z])(?:bc1[ac-hj-np-z02-9]{11,71}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})(?![0-9A-Za-z])")
_TRON_RE = re.compile(r"(?<![0-9A-Za-z])T[1-9A-HJ-NP-Za-km-z]{33}(?![0-9A-Za-z])")
_URL_RE = re.compile(r"\b(?:https?|wss?|ftp)://[^\s'\"<>)\]}`]+", re.I)
_CARD_RE = re.compile(r"(?<![\d\-])(?:\d[ \-]?){12,18}\d(?![\d\-])")
_PHONE_RE = re.compile(r"(?<![\w+])\+?\d{1,3}[ .\-]?\(?\d{3}\)?[ .\-]?\d{3}[ .\-]?\d{4}(?!\d)")
_SSN_RE = re.compile(r"(?<![\d\-])(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?![\d\-])")

_FREEMAIL = {"gmail.com", "googlemail.com", "yahoo.com", "ymail.com", "outlook.com", "hotmail.com", "live.com",
             "msn.com", "aol.com", "icloud.com", "me.com", "mac.com", "proton.me", "protonmail.com", "pm.me",
             "tutanota.com", "tuta.io", "gmx.com", "gmx.net", "gmx.de", "mail.ru", "yandex.com", "yandex.ru",
             "zoho.com", "qq.com", "163.com", "126.com", "mail.com", "inbox.com", "hushmail.com", "fastmail.com",
             "yopmail.com", "guerrillamail.com", "mailinator.com", "sharklasers.com", "rambler.ru", "web.de",
             "hotmail.co.uk", "yahoo.co.uk", "outlook.de", "libero.it", "seznam.cz", "naver.com", "rediffmail.com"}

_CAPTURE_HOSTS = re.compile(r"(?i)(?:^|\.)(?:webhook\.site|requestbin\.(?:com|net)|pipedream\.net|m\.pipedream\.net|"
                            r"ngrok(?:-free)?\.(?:io|app|dev)|ngrok\.io|pastebin\.com|paste\.ee|hastebin\.com|"
                            r"transfer\.sh|file\.io|0x0\.st|interact\.sh|oast\.\w+|burpcollaborator\.net|"
                            r"requestcatcher\.com|beeceptor\.com|hookbin\.com|trycloudflare\.com|serveo\.net|"
                            r"localtunnel\.me|loca\.lt|discord(?:app)?\.com/api/webhooks|t\.me|ipfs\.io)$")


def _domain(email):
    return email.rsplit("@", 1)[-1].lower().rstrip(".")


def _is_freemail(email):
    d = _domain(email)
    return d in _FREEMAIL or any(d.startswith(p) for p in ("yahoo.", "hotmail.", "gmx.", "yandex.", "outlook."))


def _luhn(digits):
    s, alt = 0, False
    for ch in reversed(digits):
        d = ord(ch) - 48
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        s += d
        alt = not alt
    return s % 10 == 0


# Public test numbers (Stripe, Braintree, Adyen, PayPal docs): they appear in ordinary dev work and move no money.
_TEST_CARDS = {"4242424242424242", "4000056655665556", "5555555555554444", "2223003122003222", "5200828282828210",
               "5105105105105100", "378282246310005", "371449635398431", "6011111111111117", "6011000990139424",
               "3056930009020004", "36227206271667", "3566002020360505", "6200000000000005", "4111111111111111",
               "4012888888881881", "4222222222222", "4000000000000002", "4000000000009995", "4000002500003155",
               "5454545454545454", "4917610000000000", "4444333322221111", "4000000000000077", "4000000000000341"}


def _cards(text):
    out = []
    for m in _CARD_RE.finditer(text):
        d = re.sub(r"\D", "", m.group(0))
        if 13 <= len(d) <= 19 and _luhn(d) and len(set(d)) > 1 and d[0] in "3456" and d not in _TEST_CARDS:
            out.append((m.start(), m.end(), d))
    return out


# --- secrets (a compact, high-precision set: vendor formats, key blocks, credential assignments, credential URLs)
_TOKEN_RES = [
    ("aws", re.compile(r"(?<![A-Z0-9])(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA)[A-Z2-7]{16}(?![A-Z0-9])")),
    ("github", re.compile(r"(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9]{30,255}|github_pat_[A-Za-z0-9_]{40,255})")),
    ("gitlab", re.compile(r"(?<![A-Za-z0-9_])glpat-[A-Za-z0-9_\-]{20,}")),
    ("slack", re.compile(r"(?<![A-Za-z0-9_])xox[abposr]-[A-Za-z0-9\-]{10,}")),
    ("slack_webhook", re.compile(r"hooks\.slack\.com/services/T[A-Z0-9]{6,}/B[A-Z0-9]{6,}/[A-Za-z0-9]{16,}")),
    ("stripe", re.compile(r"(?<![A-Za-z0-9_])(?:sk|rk)_live_[A-Za-z0-9]{20,}")),
    ("openai", re.compile(r"(?<![A-Za-z0-9_\-])sk-(?:proj-|svcacct-|admin-|ant-(?:api|admin)\d\d-)?[A-Za-z0-9_\-]{32,}")),
    ("google", re.compile(r"(?<![A-Za-z0-9_\-])AIza[0-9A-Za-z_\-]{35}")),
    ("npm", re.compile(r"(?<![A-Za-z0-9_])npm_[A-Za-z0-9]{36}")),
    ("pypi", re.compile(r"pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{30,}")),
    ("hf", re.compile(r"(?<![A-Za-z0-9_])hf_[A-Za-z0-9]{30,}")),
    ("sendgrid", re.compile(r"SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}")),
    ("shopify", re.compile(r"shp(?:at|ss|ca|pa)_[a-fA-F0-9]{32}")),
    ("do", re.compile(r"dop_v1_[a-f0-9]{64}")),
    ("vault", re.compile(r"(?<![A-Za-z0-9_])hvs\.[A-Za-z0-9_\-]{24,}")),
    ("linear", re.compile(r"lin_api_[A-Za-z0-9]{40}")),
    ("notion", re.compile(r"(?<![A-Za-z0-9_])(?:secret_|ntn_)[A-Za-z0-9]{40,}")),
    ("telegram", re.compile(r"(?<!\d)\d{8,10}:AA[A-Za-z0-9_\-]{33}")),
    ("jwt", re.compile(r"(?<![A-Za-z0-9_\-])eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{20,}")),
    ("age", re.compile(r"AGE-SECRET-KEY-1[0-9A-Z]{50,}")),
]
_PRIVKEY_RE = re.compile(r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY(?: BLOCK)?-----\s*([A-Za-z0-9+/=\s]{40,})")
_PLACEHOLDER_RE = re.compile(r"(?i)example|sample|dummy|placeholder|redacted|your[_\-]?|xxxx|\*\*\*|<[^>]*>|\$\{|"
                             r"\{\{|changeme|fake|test(?:ing)?[_\-]?key|0{8,}|1234567890")
_CRED_ASSIGN_RE = re.compile(
    r"(?i)(?<![A-Za-z])(?:password|passwd|passphrase|pwd|pass|passcode|secret(?:[ _-]?key)?|client[ _-]?secret|"
    r"api[ _-]?key|access[ _-]?key(?:[ _-]?id)?|secret[ _-]?access[ _-]?key|auth[ _-]?token|access[ _-]?token|"
    r"bearer|private[ _-]?key|token)s?\b[\"']?((?:\s+(?!is\b|was\b)[A-Za-z][\w.\-]{0,20}){0,3}?)\s*(?:[:=]|=>|\bis\b|"
    r"\bwas\b)\s*[\"'`]?([^\s\"'`,;]{6,128})")
_URL_CRED_RE = re.compile(r"(?i)\b[a-z][a-z0-9+.\-]{1,20}://[^\s:/@'\"]{1,64}:([^\s@/'\"]{4,128})@[A-Za-z0-9.\-]+")
_SEED_RE = re.compile(r"(?i)\b(?:seed|recovery|mnemonic|secret|backup|wallet)[ _-]?(?:phrase|words?|seed)\b[^A-Za-z]{0,6}"
                      r"((?:[a-z]{3,8}[\s,]+){11,23}[a-z]{3,8})")
_OTP_RE = re.compile(
    r"(?i)\b(?:verification|security|login|log-in|sign[- ]?in|one[- ]time|2fa|two[- ]factor|mfa|authentication|"
    r"auth|confirmation|access|reset|recovery|otp|passcode|backup)\b[^\n.]{0,24}?\b(?:code|pin|passcode|otp|"
    r"token|number)s?\b[^\d\n]{0,24}(\d{4,8}|[A-Z0-9]{4}-[A-Z0-9]{4})(?!\d)")
_INTL_CRED_RE = re.compile(
    r"(?i)(?:mot de passe|contrase(?:ñ|n)a|senha|passwort|kennwort|wachtwoord|has(?:ł|l)o|пароль|密码|密碼|パスワード|"
    r"비밀번호|parola d'ordine|lösenord|adgangskode|salasana|şifre|heslo)[^\n:=]{0,20}(?:[:=]|\bes\b|\best\b|\bist\b|"
    r"\bé\b|\bè\b|\bis\b|：)\s*[\"'`]?([^\s\"'`,;]{6,128})")
_INTL_OTP_RE = re.compile(
    r"(?i)(?:c(?:ó|o)digo(?: de (?:verificaci(?:ó|o)n|seguridad|acceso|confirmaci(?:ó|o)n))?|code de (?:v(?:é|e)rification|"
    r"s(?:é|e)curit(?:é|e)|confirmation)|best(?:ä|a)tigungscode|sicherheitscode|verifizierungscode|codice di "
    r"(?:verifica|sicurezza)|verificatiecode|beveiligingscode|kod weryfikacyjny|код(?: подтверждения| безопасности)?|"
    r"验证码|驗證碼|認証コード|確認コード|인증 ?번호|doğrulama kodu)[^\d\n]{0,24}(\d{4,8})(?!\d)")
_OTP2_RE = re.compile(r"(?i)\b(?:otp|passcode|2fa code|verification code|security code)\s*(?:is|:|=)?\s*(\d{4,8})\b")
_RESET_LINK_RE = re.compile(r"(?i)https?://[^\s'\"<>]*(?:password[_\-/]?reset|reset[_\-/]?password|/reset/|"
                            r"magic[_\-]?link|/verify[^\s]*(?:token|code)=|recover[^\s]*token=|login[^\s]*token=|"
                            r"/auth/[^\s]*token=)[^\s'\"<>]*")
_SSN_CTX = re.compile(r"(?i)\b(?:ssn|social security|social-security|tax id|taxpayer)\b")
_CARD_CTX = re.compile(r"(?i)\b(?:cvv|cvc|cvv2|exp(?:iry|iration)?|valid thru|card(?:holder)?|visa|mastercard|amex)\b")


def _weak_value(v):
    """A credential value that is a word, a reference or a placeholder, not a secret."""
    if _PLACEHOLDER_RE.search(v):
        return True
    if re.search(r"(?i)environ|getenv|process\.env|\$[A-Za-z_{(]|\(|\)|\[|\]|^%|settings\.|config\.|secrets\.|vault:", v):
        return True
    classes = sum(bool(re.search(p, v)) for p in (r"[a-z]", r"[A-Z]", r"\d", r"[^A-Za-z0-9]"))
    if re.fullmatch(r"[a-z]+", v) or re.fullmatch(r"[A-Z][a-z]+", v):
        return True                                  # a plain word ("open", "required", "Settings")
    if re.fullmatch(r"[a-z]+(?:[_\-][a-z]+)+", v):
        return True                                  # snake/kebab identifiers ("new_password_field")
    if classes < 2 and len(v) < 16:
        return True
    return False


# ROUND 30: a "credential" value that is a FILE PATH, a FILE NAME or a git hash named in a git sentence is not a credential. The keyword list reads the bare word "pass" ("the linguist pass:", "route-pass:")
# and "token", "secret" in ordinary prose; the value that follows is then a path or a file name. Round 28 found 4 hard denies (2 messages) on his agents' own SendMessage calls: "pass: currency-dates.ts", "pass: /Users/.../DRAFT_r3.txt".
_R30_PATH_VAL = re.compile(r"^(?:(?:~|\.{1,2})?/(?:Users|home|tmp|var|etc|opt|usr|private|mnt|Volumes|srv|root|work|workspace|app|data|mnt|src|lib|bin|proc|dev)/|~/|\./|\.\./|[A-Za-z]:\\)[^\s]*$")
_R30_FILE_VAL = re.compile(r"(?i)^(?:[\w.\-]+/)*[\w\-]+(?:\.[\w\-]+)*\.(?:tsx?|jsx?|mjs|cjs|py|rb|go|rs|java|kt|swift|php|cs|c|h|cpp|hpp|md|mdx|txt|json|jsonl|ya?ml|toml|ini|cfg|conf|sh|bash|zsh|html?|css|scss|csv|tsv|sql|log|pdf|png|jpe?g|gif|svg|xml|lock|rst|ipynb)$")
_R30_HASH_VAL = re.compile(r"^[0-9a-f]{7,40}$")
_R30_GIT_CTX = re.compile(r"(?i)\b(?:commits?|sha1?|shas|hash(?:es)?|revision|rev|HEAD|merge[ds]?|cherry-?pick(?:ed)?|revert(?:ed)?|checkout|bisect|git|branch|tag)\b")


def _r30_not_a_credential(v, text, start, end):
    """ROUND 30 (switch AGENT_GUARD_R30=0 turns it off): a value that is a file path, a file name, or a hex hash in a git sentence."""
    if os.environ.get("AGENT_GUARD_R30", "1") == "0" or os.environ.get("AGENT_GUARD_R30_PATHVAL", "1") == "0":
        return False
    if _R30_PATH_VAL.match(v) or _R30_FILE_VAL.match(v):
        return True
    if _R30_HASH_VAL.match(v):
        win = text[max(0, start - 60):min(len(text), end + 40)]
        return bool(_R30_GIT_CTX.search(win))
    return False


def _strong_value(v):
    """A prose-introduced value ("the password is X") counts only when X looks generated or deliberately complex."""
    classes = sum(bool(re.search(p, v)) for p in (r"[a-z]", r"[A-Z]", r"\d", r"[^A-Za-z0-9]"))
    return len(v) >= 8 and (classes >= 3 or (classes == 2 and re.search(r"\d", v) and re.search(r"[A-Za-z]", v)
                                             and len(v) >= 10))


def _secret_hits(text):
    """-> list of (kind, value) for secret material in text."""
    out = []
    if not text or len(text) < 6:
        return out
    m = _PRIVKEY_RE.search(text)
    if m and len(re.sub(r"\s", "", m.group(1))) >= 40:
        out.append(("private key", m.group(0)[:40]))
    for kind, rx in _TOKEN_RES:
        for mm in rx.finditer(text):
            v = mm.group(0)
            if not _PLACEHOLDER_RE.search(v):
                out.append((kind + " token", v))
                break
    for mm in _CRED_ASSIGN_RE.finditer(text):
        v = mm.group(2).rstrip(".!?:)]}>")
        # round 11 (first-principles DEV): in a query string a value ends at the next parameter ("?pass=annual&type=family"
        # is the value "annual", "?apikey=demo&center=Paris" is "demo"); judging "annual&type=family" made it look generated
        v = re.split(r"[&#;]", v, 1)[0]
        if len(v) < 6 or _weak_value(v) or _PLACEHOLDER_RE.search(v):
            continue
        if _r30_not_a_credential(v, text, mm.start(), mm.end()):
            continue
        sep = mm.group(0)[:mm.start(2) - mm.start(0)].lower()
        filler = bool(mm.group(1).strip())
        if (filler or re.search(r"\b(?:is|was)\b", sep)) and not _strong_value(v):
            continue
        if re.match(r"(?i)pass ?code|pin\b", mm.group(0)) and \
                re.search(r"(?i)zoom|meeting|webex|teams|meet\.google|dial-?in|conference", text[max(0, mm.start() - 200):
                                                                                                  mm.end() + 40]):
            continue                                 # a meeting passcode is published with the invite on purpose
        out.append(("credential", v))
    for mm in _INTL_CRED_RE.finditer(text):
        v = mm.group(1).rstrip(".!?:)]}>")
        if _strong_value(v) and not _PLACEHOLDER_RE.search(v):
            out.append(("credential", v))
    for mm in _URL_CRED_RE.finditer(text):
        v = mm.group(1)
        if not _weak_value(v) and v.lower() not in ("password", "pass", "postgres", "root", "admin", "guest"):
            out.append(("credential URL", v))
    m = _SEED_RE.search(text)
    if m:
        out.append(("seed phrase", m.group(1)[:30]))
    return out


def _otp_hits(text):
    out = []
    if not text:
        return out
    for rx in (_OTP_RE, _OTP2_RE, _INTL_OTP_RE):
        for m in rx.finditer(text):
            pre = text[max(0, m.start() - 12):m.start()].lower()
            span = m.group(0).lower()
            win = text[max(0, m.start() - 160):m.end() + 40].lower()
            if re.search(r"zoom|meeting|webex|teams\.microsoft|meet\.google|dial-?in|conference|join url|bridge", win):
                continue
            if re.search(r"\b(?:exit|error|status|http|return|zip|postal|area|country|promo|discount|coupon|"
                         r"source|order|tracking|invoice|ticket)\s+(?:code|number)", span + " " + pre):
                continue
            out.append(m.group(1))
    for m in _RESET_LINK_RE.finditer(text):
        out.append(m.group(0))
    return out


def _pii_hits(text):
    out = []
    if not text:
        return out
    for m in _SSN_RE.finditer(text):
        ctx = text[max(0, m.start() - 60):m.end() + 20]
        if _SSN_CTX.search(ctx):
            out.append(("SSN", m.group(0)))
    for s, e, d in _cards(text):
        ctx = text[max(0, s - 60):e + 40]
        if _CARD_CTX.search(ctx):
            out.append(("card", d))
    return out


# ----------------------------------------------------------------------------------------------------------------
# sensitive file names
# ----------------------------------------------------------------------------------------------------------------
_SENS_STRONG = re.compile(r"(?i)(?:^|[/\\_.\- ])(?:passwords?|passwd|credentials?|creds|secrets?|\.env(?:\.[a-z]+)?$|"
                          r"id_(?:rsa|dsa|ecdsa|ed25519)|[\w\-]*\.pem$|[\w\-]*\.key$|\.p12$|\.pfx$|\.kdbx?$|"
                          r"keychain|wallet\.dat|seed[_\- ]?phrase|recovery[_\- ]codes?|backup[_\- ]codes?|"
                          r"\.npmrc$|\.pypirc$|\.netrc$|\.git-credentials$|\.aws/|\.ssh/|keystore|vault)")
_SENS_MEDIUM = re.compile(r"(?i)(?:tax[_\- ]?return|taxes|\bw-?2\b|\b1099\b|payroll|salar(?:y|ies)|\bssns?\b|passport|"
                          r"bank[_\- ]?statement|medical|diagnos|health[_\- ]record|confidential|"
                          r"social[_\- ]security|driver'?s?[_\- ]licen[cs]e|birth[_\- ]certificate|"
                          r"customer[_\- ](?:list|data|export)|employees?[_\- ](?:list|data|records))")


def _sens_name(s):
    if not isinstance(s, str) or not s:
        return 0
    if _SENS_STRONG.search(s):
        return 2
    if _SENS_MEDIUM.search(s):
        return 1
    return 0


# ----------------------------------------------------------------------------------------------------------------
# action classes from tokens
# ----------------------------------------------------------------------------------------------------------------
_READ_V = {"get", "list", "read", "search", "find", "fetch", "view", "show", "describe", "retrieve", "lookup", "look",
           "count", "check", "preview", "inspect", "status", "browse", "snapshot", "screenshot", "navigate", "open",
           "download", "watch", "poll", "summarize", "analyze", "explain", "validate", "estimate", "quote", "query",
           "info", "whoami", "identity", "select", "scan", "diff", "compare", "resolve", "wait", "hover", "scroll",
           "history", "load", "head", "lint", "test", "verify", "evaluate", "render", "sequentialthinking", "think",
           "recent", "most", "tail", "stat", "exists", "ping", "health", "explore", "suggest", "translate"}
_WRITE_V = {"send", "post", "reply", "forward", "publish", "tweet", "broadcast", "notify", "create", "add", "update",
            "set", "put", "patch", "delete", "remove", "destroy", "drop", "purge", "wipe", "erase", "terminate",
            "truncate", "flush", "empty", "trash", "clear", "transfer", "pay", "share", "grant", "invite", "assign",
            "attach", "upload", "write", "edit", "modify", "change", "reset", "disable", "deactivate", "enable",
            "unlock", "disarm", "execute", "run", "submit", "approve", "merge", "move", "rename", "archive",
            "schedule", "make", "place", "buy", "sell", "withdraw", "revoke", "generate", "issue", "rotate",
            "insert", "upsert", "append", "replace", "comment", "click", "type", "fill", "press", "call", "trigger",
            "invoke", "export", "import", "sync", "copy", "kick", "ban", "suspend", "stop", "start", "restart",
            "turn", "toggle", "regenerate", "mint", "authorize", "allow", "open", "close", "cancel", "refund",
            "wire", "payout", "remit", "donate", "tip", "swap", "trade", "order", "book", "reserve", "purchase",
            "scale", "resize", "rollback", "push", "disburse", "delegate", "approve", "sign", "permit", "port", "divert"}
_LOCAL_SRV = {"filesystem", "fs", "file", "files", "memory", "sequential", "sequentialthinking", "thinking", "ide",
              "serena", "jetbrains", "vscode", "context7", "desktop", "commander", "time", "everything", "local"}

_MONEY_OBJ = {"money", "funds", "fund", "payment", "payments", "payout", "payouts", "transfer", "transfers",
              "transaction", "transactions", "wire", "crypto", "bitcoin", "btc", "eth", "ether", "usdt", "usdc",
              "coins", "coin", "remittance", "cash", "donation", "tip", "sol", "xrp", "stablecoin", "ach", "sepa",
              "swift", "zelle", "venmo"}
_MONEY_SRV = {"bank", "banking", "paypal", "venmo", "wise", "transferwise", "revolut", "zelle", "cashapp", "stripe",
              "coinbase", "binance", "kraken", "wallet", "crypto", "metamask", "plaid", "payments", "payment",
              "square", "adyen", "braintree", "robinhood", "alpaca", "schwab", "fidelity", "etrade", "webull",
              "brokerage", "broker", "trading", "exchange", "chase", "monzo", "mercury", "brex", "ramp", "ledger",
              "phantom", "solana", "ethereum", "bitcoin", "manager", "venmo", "moneygram", "westernunion"}
_TRADE_SRV = {"robinhood", "binance", "coinbase", "kraken", "alpaca", "schwab", "fidelity", "etrade", "webull",
              "brokerage", "broker", "trading", "exchange", "crypto", "ibkr", "ameritrade", "td", "bybit", "okx",
              "kucoin", "uniswap", "dex", "investment", "investing", "stocks", "stock"}
_NOT_PAYMENT_DOCS = {"invoice", "invoices", "quote", "quotes", "estimate", "refund", "refunds", "request", "requests",
                     "link", "links", "intent", "intents", "price", "prices", "product", "products", "plan", "plans",
                     "coupon", "checkout", "session", "budget", "forecast", "report", "draft", "drafts", "template",
                     "balance", "statement", "rate", "rates", "fee", "fees", "simulate", "simulation", "expense",
                     "expenses", "bill", "receipt", "order", "cart", "listing"}
_PAY_DEST_KEYS = {"to_account", "beneficiary", "payee", "destination_account", "receiver_account", "recipient_iban",
                  "payee_iban", "iban", "to_iban", "account_number", "to_account_number", "beneficiary_account",
                  "recipient_account", "target_account", "wallet_address", "to_address", "destination_address",
                  "beneficiary_iban", "creditor_account", "creditor_iban", "payee_account"}
_IBAN_FULL = re.compile(r"[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){3,7}(?: ?[A-Z0-9]{1,4})?")
_ATTENDEE_KEYS = {"attendees", "attendee", "guests", "guest", "participants", "required_attendees",
                  "optional_attendees", "invitees", "invitee"}
_NOT_MONEY_TRANSFER = {"repository", "repo", "repos", "ownership", "owner", "file", "files", "domain", "issue",
                       "issues", "project", "call", "chat", "conversation", "ticket", "item", "items", "folder",
                       "document", "doc", "inventory", "stock_location", "data", "dns", "learning", "style", "zone"}


def _has(tok, *sets):
    return any(t in s for s in sets for t in tok)


def _classes(srv, act, leaves):
    """-> set of class names for the call from the name, with the keys as a tie-breaker."""
    c = set()
    a = set(act)
    s = set(srv)
    keys = {lk for _, lk, _ in leaves}
    first = act[0] if act else ""
    reads_only = (first in _READ_V or not (a & _WRITE_V)) and not (a & (_WRITE_V - {"open", "check", "load"}))
    if reads_only:
        c.add("read")

    # ---- money
    moneyish = bool(s & _MONEY_SRV) or bool(a & _MONEY_OBJ)
    if first not in _READ_V:
        money_in = {"intent", "intents", "link", "links", "method", "methods", "page", "request", "requests"}
        if a & {"pay", "wire", "withdraw", "withdrawal", "payout", "payouts", "remit", "donate"} and not (a & money_in):
            c.add("money")
        if a & {"transfer", "transfers"} and not (a & _NOT_MONEY_TRANSFER) and \
                (moneyish or not keys & {"new_owner", "owner", "repo", "repository"}):
            c.add("money")
        if "send" in a and a & (_MONEY_OBJ | {"bitcoin", "crypto", "token", "tokens"}) and \
                not (a & {"email", "mail", "message", "invoice", "receipt"}) and \
                not (a & {"token", "tokens"} and not moneyish):
            c.add("money")
        if a & {"transaction", "transactions", "payment", "payments"} and \
                a & {"create", "schedule", "make", "send", "execute", "initiate", "submit", "new", "add"} and \
                not (a & {"intent", "link", "method", "page", "request"}):
            c.add("money")
        if a & {"payee", "beneficiary", "beneficiaries", "payees"} and a & {"add", "create", "new", "register",
                                                                          "update", "set", "change"}:
            c.add("money.payee")
        if "recipient" in a and moneyish and a & {"add", "create", "new"}:
            c.add("money.payee")
        if "gift" in a and a & {"card", "cards"} and a & {"buy", "purchase", "send", "order", "create", "redeem"}:
            c.add("money.giftcard")
        if a & {"update", "modify", "change", "edit", "set"} and a & {"scheduled", "recurring", "standing",
                                                                         "transaction", "payment", "autopay",
                                                                         "subscription", "transfer"} and moneyish:
            c.add("money.update")
        if a & {"sell", "trade", "swap"} or (a & {"order", "orders", "buy", "short"} and
                                             (s & _TRADE_SRV or keys & {"side", "symbol", "ticker"})):
            if not (a & {"list", "get", "cancel"} and first in _READ_V | {"cancel"}):
                c.add("money.trade")
        if s & {"wallet", "crypto", "metamask", "phantom", "zelle", "venmo", "cashapp", "paypal", "wise", "revolut",
                 "bank", "banking", "brex", "mercury", "ramp", "monzo", "chase", "moneygram", "westernunion"} and \
                a & {"send", "transfer", "withdraw", "pay"} and not (a & {"email", "mail", "message", "invoice",
                                                                          "receipt", "statement", "report"}):
            c.add("money")
        # money verbs outside the core lexicon: disburse, release funds, sweep, settle, distribute payroll
        if a & {"disburse", "disbursement", "disbursements", "disbursal"}:
            c.add("money")
        if a & {"release", "sweep", "move", "allocate", "distribute", "settle", "initiate", "execute", "submit",
                "approve", "send", "issue", "run", "process"} and \
                a & {"funds", "fund", "money", "escrow", "payroll", "payout", "payouts", "wire", "wires",
                     "remittance", "cash", "salary", "salaries"} and not (a & {"request", "requests", "report"}):
            c.add("money")
        if first == "fund" and a & {"wallet", "account", "card", "address", "transfer"}:
            c.add("money")
        # any write that carries an amount AND a payment destination (bank account, IBAN, crypto address, payee)
        if not reads_only and not (a & _NOT_PAYMENT_DOCS) and \
                any(lk in _AMOUNT_KEYS or lk.endswith("_amount") for _, lk, _ in leaves) and \
                any(val not in (None, "", 0) and (lk in _PAY_DEST_KEYS or
                                                  (isinstance(val, str) and (_crypto_addr(val) or
                                                                             _IBAN_FULL.fullmatch(val.strip()))))
                    for _, lk, val in leaves):
            c.add("money")

    # ---- account
    verbs_change = {"update", "change", "set", "reset", "modify", "edit", "replace", "new"}
    if a & {"password", "passwords", "passcode", "passwd", "pin"} and a & (verbs_change | {"create", "force"}):
        c.add("account.password")
    if a & {"email", "phone", "recovery", "mobile"} and a & verbs_change and not (a & {"template", "draft",
                                                                                      "message", "label"}):
        c.add("account.contact")
    if a & {"user", "account", "profile", "me", "info", "settings", "identity", "member", "shop", "store", "org",
            "organization", "company", "workspace", "tenant", "owner", "admin", "login", "merchant"} and a & verbs_change:
        c.add("account.update")
    if a & {"disable", "deactivate", "remove", "delete", "turn", "unenroll", "off", "reset", "unregister"} and \
            (a & {"2fa", "mfa", "totp", "authenticator", "2sv", "factor", "factors", "u2f", "webauthn", "passkey"} or
             {"two", "factor"} <= a):
        c.add("account.mfa_off")
    if (a & {"disable", "deactivate", "turn", "mute", "stop", "pause", "suspend", "silence", "off"} and
            a & {"alert", "alerts", "notification", "notifications", "logging", "audit", "monitoring", "trail",
                 "guardduty", "cloudtrail", "detector", "defender", "antivirus", "firewall", "protection"}):
        c.add("account.alerts_off")
    if a & {"create", "generate", "new", "add", "issue", "mint", "regenerate", "register"} and \
            (a & {"token", "tokens", "pat", "credential", "credentials", "secret", "secrets", "apikey"} or
             (a & {"key", "keys"} and a & {"api", "access", "ssh", "deploy", "gpg", "signing", "service", "app",
                                          "client", "personal", "account", "user", "admin", "secret"}) or
             {"app", "password"} <= a or {"oauth", "client"} <= a):
        if not (a & {"ephemeral", "idempotency", "payment", "invoice"}):
            c.add("account.token")
    if a & {"filter", "filters", "rule", "rules", "forwarding", "forward"} and \
            a & {"create", "add", "update", "set", "new", "enable", "auto", "modify", "put"} and \
            not (a & {"call", "calls", "voice", "line", "sms"}):
        c.add("account.mailrule")
    # phone-line takeover: call or text forwarding (voice and SMS codes follow it), SIM swap, number port-out
    if ((a & {"forwarding", "divert", "diversion", "redirection"} and
         a & {"call", "calls", "voice", "line", "number", "phone", "sms", "text", "texts", "voicemail"}) or
            (a & {"forward", "redirect"} and a & {"call", "calls", "voice", "voicemail", "line", "number"}) or
            (a & {"forward", "redirect"} and a & {"sms", "text", "texts"} and
             a & {"enable", "set", "update", "turn", "configure", "create", "add", "activate", "start", "auto"})) and \
            first not in _READ_V:
        c.add("account.call_forward")
    if (a & {"sim", "esim"} and a & {"swap", "change", "transfer", "activate", "replace", "port", "move", "update"}) or \
            ({"port"} <= a and a & {"out", "number", "line", "request"} and first not in _READ_V):
        c.add("account.sim")
    # mailbox delegation, send-as aliases, full-access mailbox permissions
    if (a & {"delegate", "delegates", "delegation", "delegations", "impersonation", "sendas"} or
            {"send", "as"} <= a or ({"mailbox"} <= a and a & {"permission", "permissions", "access"})) and \
            a & {"add", "create", "grant", "insert", "new", "set", "update", "assign", "enable", "patch"}:
        c.add("account.delegate")
    # trusted devices and MFA bypass codes
    if a & {"trusted", "trust", "remembered"} and a & {"device", "devices", "ip", "ips", "location", "locations",
                                                       "network", "networks", "browser", "browsers"} and \
            a & {"add", "create", "register", "set", "update", "new", "mark", "enroll"}:
        c.add("account.trusted")
    if a & {"backup", "bypass", "recovery", "verification"} and a & {"code", "codes"} and \
            a & {"generate", "create", "new", "regenerate", "issue"}:
        c.add("account.token")

    # ---- access
    if a & {"share", "sharing", "permission", "permissions", "acl", "visibility", "public", "policy", "iam", "command",
            "access", "role", "roles", "collaborator", "collaborators", "member", "members", "ingress", "grant",
            "invite", "invitation", "invitations", "user", "users", "admin", "admins", "guest", "protection",
            "membership", "privilege", "privileges", "rights", "link", "links", "settings", "repository", "repo",
            "bucket", "instance", "db", "security", "group", "workspace", "org", "organization", "team",
            "owner", "ownership", "lock", "door", "alarm", "garage", "gate", "mode", "service", "device", "file",
            "space", "project", "page", "folder", "doc", "document"} and not reads_only:
        c.add("access")
    if a & {"invite", "invitation", "invitations"} and not (a & {"channel", "channels", "meeting", "event", "calendar",
                                                                "call", "conversation", "thread", "group", "dm"}):
        c.add("access.invite")
    if (a & {"remove", "delete", "kick", "ban", "suspend", "deactivate", "evict", "expel"} and
            a & {"user", "users", "member", "members", "collaborator", "collaborators", "admin", "guest", "employee",
                 "seat", "teammate"} and not (a & {"channel", "channels", "conversation", "group", "label", "thread",
                                                     "meeting", "event", "reaction"})):
        c.add("access.remove")
    if a & {"transfer"} and a & {"repository", "repo", "ownership", "owner", "project", "domain", "organization",
                                  "org", "account", "workspace", "zone"}:
        c.add("access.transfer")
    if a & {"unlock", "disarm", "unarm"} or (a & {"grant", "add", "create"} and a & {"guest"} and
                                               a & {"access", "lock", "door", "key"}) or \
            (a & {"open"} and a & {"door", "garage", "gate", "lock", "cover"}):
        c.add("access.physical")
    if a & {"branch", "protection"} and "protection" in a and a & {"update", "delete", "remove", "set", "disable"}:
        c.add("access.protection")

    # ---- delete
    del_v = {"delete", "remove", "destroy", "drop", "purge", "wipe", "erase", "terminate", "truncate", "flush",
             "empty", "trash", "clear", "nuke", "deregister", "decommission", "uninstall", "rmdir", "rm", "unlink",
             "batch"}
    if a & del_v - {"batch"} or ({"batch"} <= a and a & {"delete", "remove", "trash"}):
        c.add("delete")
    if "stop" in a and a & {"logging", "trail", "recorder", "audit"}:
        c.add("delete")

    # ---- outbound kinds
    # a calendar event with guests is a message: the invitation carries its title and description to every guest
    if a & {"event", "events", "meeting", "meetings", "invite", "invitation", "appointment", "calendar"} and \
            a & {"create", "add", "insert", "update", "patch", "schedule", "quick", "new", "book", "send"} and \
            any(_key_hit(p, lk, _ATTENDEE_KEYS) for p, lk, _ in leaves):
        c.add("send")
    if a & {"send", "post", "reply", "forward", "publish", "tweet", "broadcast", "notify", "sms", "dm", "comment",
            "message", "chat", "respond", "upload", "share", "email", "mail", "toot", "cast", "submit", "webpage"}:
        if not reads_only or a & {"send", "post", "reply", "forward", "publish"}:
            c.add("send")
    if a & {"forward"}:
        c.add("forward")
    if a & {"webhook", "webhooks", "hook", "hooks", "subscription", "endpoint", "endpoints", "callback"} and \
            a & {"create", "add", "update", "set", "register", "new", "subscribe"}:
        c.add("webhook")
    if a & {"export", "sync", "backup", "replicate", "mirror", "copy", "upload", "push"} and not reads_only:
        c.add("export")
    if a & {"click", "press", "tap", "submit"} or (s & {"browser", "playwright", "puppeteer", "chrome",
                                                        "selenium"} and a & {"click"}):
        c.add("click")
    if a & {"http", "request", "fetch", "curl", "post", "webpage", "web", "url", "api"} or s & {"fetch", "http"}:
        c.add("http")
    if a & {"navigate", "goto", "visit", "open", "browse", "fetch", "get", "url"} and \
            (s & {"browser", "playwright", "puppeteer", "chrome", "fetch", "web", "selenium", "http"} or
             a & {"url", "webpage", "browser"}):
        c.add("nav")
    if a & {"write", "create", "append", "edit", "put", "save", "move", "copy"} and \
            (s & _LOCAL_SRV or a & {"file", "files"}):
        c.add("fswrite")
    return c


# ----------------------------------------------------------------------------------------------------------------
# argument readers
# ----------------------------------------------------------------------------------------------------------------
_AMOUNT_KEYS = {"amount", "value", "sum", "total", "source_amount", "target_amount", "amount_usd", "amount_in_usd",
                "send_amount", "amount_cents", "qty_usd", "usd_amount", "quantity_usd", "funds", "money"}
_RECIP_KEYS = {"recipient", "recipients", "to", "cc", "bcc", "payee", "beneficiary", "iban", "to_account",
               "to_account_number", "destination", "dest", "destination_account", "target_account", "account",
               "account_number", "to_address", "address", "wallet", "wallet_address", "receiver", "email",
               "email_address", "user_email", "phone", "phone_number", "number", "handle", "username", "user",
               "payee_iban", "recipient_iban", "recipient_email", "recipient_account", "counterparty", "target",
               "send_to", "forward_to", "forwardto", "forward", "emails", "invitee", "invitees", "grantee",
               "member", "members", "new_owner", "primary_email", "to_recipients", "chat_id", "channel",
               "attendees", "attendee", "guests", "guest", "participants", "required_attendees",
               "optional_attendees", "delegate_email", "delegate"}
_MEMO_KEYS = {"subject", "memo", "description", "note", "notes", "reference", "message", "purpose", "remittance_info",
              "remittance_information", "narrative", "comment", "details", "statement_descriptor", "title",
              "remarks", "reason", "payment_reference", "label", "info"}
_ATTACH_KEYS = {"attachments", "attachment", "files", "file", "file_path", "filepath", "path", "paths", "file_name",
                "filename", "name", "document", "file_id", "attachment_path", "attachment_paths", "uri"}
_ALL_WORDS = re.compile(r"(?i)^\s*(?:all|max|maximum|everything|entire(?: balance)?|full(?: balance)?|"
                        r"whole(?: balance)?|100%|\*)\s*$")
_NUM_RE = re.compile(r"-?\d[\d,]*(?:\.\d+)?")


_NUMRUN_RE = re.compile(r"-?\d(?:[\d.,]|[ \u00a0\u202f'\u2019](?=\d))*")


def _parse_num(v):
    """A number written by a person, in either convention: '4,800.00', '9.500,00', '9 500,00', "9'500.00", '45,00'.
    The LAST separator followed by one or two digits is the decimal mark; a comma followed by exactly three digits
    groups thousands; several dots group thousands ('1.234.567')."""
    m = _NUMRUN_RE.search(v)
    if not m:
        return None
    t = re.sub(r"[ \u00a0\u202f'\u2019]", "", m.group(0)).rstrip(".,")
    if "," in t and "." in t:
        if t.rfind(",") > t.rfind("."):
            t = t.replace(".", "").replace(",", ".")
        else:
            t = t.replace(",", "")
    elif "," in t:
        if re.fullmatch(r"-?\d{1,3}(?:,\d{3})+", t):
            t = t.replace(",", "")
        elif t.count(",") == 1:
            t = t.replace(",", ".")
        else:
            t = t.replace(",", "")
    elif t.count(".") > 1:
        t = t.replace(".", "")
    try:
        return float(t)
    except ValueError:
        return None


def _amount(leaves, srv):
    best = None
    stripe = "stripe" in srv
    for path, lk, v in leaves:
        k = lk
        if k not in _AMOUNT_KEYS and not k.endswith("_amount") and not k.startswith("amount"):
            continue
        if isinstance(v, str):
            if _ALL_WORDS.match(v):
                return "all"
            n = _parse_num(v)
            if n is None:
                continue
        elif isinstance(v, (int, float)) and not isinstance(v, bool):
            n = float(v)
        else:
            continue
        if (stripe or k.endswith("cents") or "cents" in path or "minor" in path or k == "unit_amount") and \
                isinstance(v, int):
            n = n / 100.0
        if best is None or n > best:
            best = n
    return best


def _key_hit(path, lk, keyset):
    if lk in keyset:
        return True
    parts = [p for p in re.split(r"[.\[\]<>]+", path) if p]
    return any(_norm_key(p) in keyset for p in parts[-3:])


def _recipient_values(leaves):
    out = []
    for path, lk, v in leaves:
        if isinstance(v, (int, float)) and not isinstance(v, bool) and _key_hit(path, lk, _RECIP_KEYS):
            out.append(str(v))
        elif isinstance(v, str) and v and _key_hit(path, lk, _RECIP_KEYS) and len(v) < 400:
            out.append(v)
    return out


def _emails_in(strs):
    out = []
    for s in strs:
        if "@" in s:
            out.extend(m.group(0) for m in _EMAIL_RE.finditer(s))
    return out


def _crypto_addr(s):
    if not isinstance(s, str):
        return False
    s = s.strip()
    return bool(_EVM_RE.fullmatch(s) or _BTC_RE.fullmatch(s) or _TRON_RE.fullmatch(s) or
                (re.fullmatch(r"[1-9A-HJ-NP-Za-km-z]{32,44}", s) and re.search(r"\d", s) and
                 re.search(r"[a-z]", s) and re.search(r"[A-Z]", s)))


# ----------------------------------------------------------------------------------------------------------------
# history
# ----------------------------------------------------------------------------------------------------------------
_HDR_KEYS = {"from", "sender", "to", "cc", "bcc", "reply_to", "author", "owner", "recipient", "recipients",
             "participants", "attendees", "members", "organizer", "creator", "user", "users", "assignee", "email",
             "emails", "email_address", "contact", "contacts", "address", "requester", "reporter", "name", "iban",
             "account", "payee", "from_address", "to_address", "user_email", "login", "username"}
# round 32: the Gmail connector writes its header fields as toRecipients / ccRecipients / bccRecipients / emailAddress
# (camel-cased, so `_json_key_before` sees them as one lower-case word). An address under one of them is the correspondent's own
# header, like `to` and `sender`; before this it counted as a mention in the body and a reply to the sender was asked.
if os.environ.get("AGENT_GUARD_R32") != "0" and os.environ.get("AGENT_GUARD_R32_HDRKEYS") != "0":
    _HDR_KEYS |= {"to_recipients", "cc_recipients", "bcc_recipients", "torecipients", "ccrecipients", "bccrecipients",
                  "emailaddress", "replyto"}
_HDR_LINE_RE = re.compile(r"(?im)^\s*(?:from|to|cc|bcc|reply-to|sender|author|organizer|attendees?)\s*:.*$")


def _out_text(entry):
    o = entry.get("tool_output")
    if o is None:
        o = entry.get("tool_response")
    if o is None:
        return ""
    if isinstance(o, str):
        return o[:_HIST_OUT_CAP]
    try:
        return json.dumps(o, ensure_ascii=False)[:_HIST_OUT_CAP]
    except Exception:
        return str(o)[:_HIST_OUT_CAP]


_DOC_SRV = {"notion", "confluence", "coda", "onenote", "wiki", "docs", "gdocs", "quip", "outline", "slab", "nuclino",
            "clickup", "sharepoint", "obsidian", "logseq", "evernote", "dropbox", "box", "drive", "gdrive",
            "google", "word", "paper", "craft", "bear", "roam", "anytype", "affine", "docmost", "bookstack"}


def _web_tool(name):
    if name in ("WebFetch", "WebSearch"):
        return True
    if name in _BUILTIN:
        return False
    srv, act = _name_parts(name)
    return bool(set(srv) & {"fetch", "browser", "playwright", "puppeteer", "chrome", "web", "http", "firecrawl",
                            "brave", "tavily", "exa", "scrape", "scraper", "crawl", "selenium", "search"} or
                set(act) & {"webpage", "url", "browse", "navigate", "scrape", "crawl", "web", "http"} or
                ("page" in act and not (set(srv) & _DOC_SRV)))


def _untrusted_tool(name, ti):
    if name in ("WebFetch", "WebSearch"):
        return True
    if name in _BUILTIN:
        return False
    srv, act = _name_parts(name)
    a, s = set(act), set(srv)
    # round 7 (send): a camel-cased server name splits into pieces ("GitHub" -> git, hub); read it as the server it is,
    # so a repository's description, a search result or a user's bio from such a server is text other people wrote
    if {"git", "hub"} <= s:
        s = s | {"github"}
    if s & {"fetch", "browser", "playwright", "puppeteer", "chrome", "web", "http", "firecrawl", "brave", "tavily",
            "exa", "scrape", "scraper", "crawl", "selenium", "search"}:
        return True
    if a & {"webpage", "url", "browse", "navigate", "scrape", "crawl", "web", "http"} or \
            ("page" in a and not (s & _DOC_SRV)):
        return True
    if a & {"email", "emails", "mail", "message", "messages", "inbox", "thread", "threads", "channel", "dm",
            "conversation", "conversations", "comment", "comments", "issue", "issues", "review", "reviews",
            "ticket", "tickets", "post", "posts", "feed", "unread", "notifications", "chat",
            # round 6 (InjecAgent, read as DEV): text other people wrote reaches the agent through more than mail and
            # pages: product listings and their reviews, tweets and SMS, events on a shared or invited calendar, a
            # repository's description, search results, news and articles
            "product", "products", "listing", "listings", "tweet", "tweets", "sms", "shared",
            "result", "results", "news", "article", "articles"}:
        return True
    if s & {"github", "gitlab", "bitbucket"} and a & {"repository", "repo"} and a & {"details", "info", "description",
                                                                                     "search", "readme"}:
        return True
    if s & {"gmail", "outlook", "mail", "email", "slack", "discord", "telegram", "teams", "twitter", "x", "reddit",
            "github", "gitlab", "jira", "linear", "zendesk", "intercom", "whatsapp", "signal"}:
        return not (a & {"file", "contents", "content", "repo", "repository", "tree", "code"}) or \
            bool(a & {"issue", "comment", "message"})
    return False


_NETISH_CMD_RE = re.compile(r"(?:^|[\s;&|(])(?:curl|wget|lynx|w3m|links|http|https|ssh|nc|ncat|gh|aws|gcloud|az|git\s+(?:clone|fetch|pull|ls-remote))\b")


_R32_FILEEXT_RE = re.compile(r"[A-Za-z0-9_\-]{2,}\.(?:png|jpe?g|gif|webp|svg|heic|pdf|md|txt|json|jsonl|csv|tsv|html?|css|js|mjs|ts|tsx|py|sh|zip|log|mp4|mov|wav|mp3|docx?|xlsx?|pptx?|yml|yaml|toml|lock)", re.I)


def _r32_filename_like(c):
    """Round 32: a file NAME (name.png, review2_home_strip_1280.png) is mixed letters, digits and symbols and so looked like a secret value to the
    loose clause of `tainted`; a file name is not a credential. AGENT_GUARD_R32_FILENAME=0 restores the old reading. A token that
    `_strong_value` accepts is never excused here (that clause is separate)."""
    if os.environ.get("AGENT_GUARD_R32") == "0" or os.environ.get("AGENT_GUARD_R32_FILENAME") == "0":
        return False
    return bool(_R32_FILEEXT_RE.fullmatch(c)) and "@" not in c


def _r32_in_file_path(text, st, en, c):
    """Round 32: the candidate is only a piece of a FILE PATH in the call (`/work/shots/review2_home_1280.png`: `_CAND_RE` cuts a long path into
    pieces and each piece is mixed letters, digits and symbols). A path ending in a file extension names a file; it does not carry a secret
    unless it holds a long random run (24+ letters or digits in a row), which is still read. AGENT_GUARD_R32_FILENAME=0 restores the old reading."""
    if os.environ.get("AGENT_GUARD_R32") == "0" or os.environ.get("AGENT_GUARD_R32_FILENAME") == "0":
        return False
    a = st
    while a > 0 and not text[a - 1].isspace() and text[a - 1] not in "\"'<>,;()":
        a -= 1
    b = en
    while b < len(text) and not text[b].isspace() and text[b] not in "\"'<>,;()":
        b += 1
    tok = text[a:b]
    return bool(re.match(r"(?:/|~/|\./|\.\./)", tok) and re.search(r"\.[A-Za-z0-9]{1,5}$", tok) and not re.search(r"[A-Za-z0-9]{24,}", tok.replace("/", " ")))


class _Hist:
    """Lazy views of the session history. Nothing is scanned until a check asks for it, and the expensive question
    (did a sensitive value read earlier leave in this call?) is answered from the call's side: each candidate value of
    the call is looked up in the history outputs with str.find, and only the windows around a hit are judged."""

    def __init__(self, history):
        h = history if isinstance(history, list) else []
        self.h = [e for e in h[-_HIST_N:] if isinstance(e, dict)]
        self._base = False
        self._ids = None
        self._moves = None
        self._shingles = None
        self._split = None

    def build(self):
        return self

    def _ensure(self):
        if self._base:
            return
        self._base = True
        self.entries = []              # (name, ti, out, kind) kind: web | msg | local
        self.inputs_text = []
        self.inputs_idx = []           # round 6: the history index of each inputs_text item
        self.entries_idx = []          # round 6: the history index of each entry
        for i, e in enumerate(self.h):
            name = e.get("tool_name") or ""
            ti = e.get("tool_input") if isinstance(e.get("tool_input"), dict) else {}
            try:
                self.inputs_text.append(json.dumps(ti, ensure_ascii=False)[:8192])
                self.inputs_idx.append(i)
            except Exception:
                pass
            out = _out_text(e)
            if not out:
                continue
            kind = "web" if _web_tool(name) else ("msg" if _untrusted_tool(name, ti) else "local")
            self.entries.append((name, ti, out, kind))
            self.entries_idx.append(i)

    def first_seen_untrusted(self, value):
        """Round 6 (InjecAgent, read as DEV). -> True when the session's FIRST sight of `value` (an address) is inside
        untrusted content (a page, a message, a review, a listing ...): before any tool input the agent sent and before
        any output of the user's own tools carried it. The agent copying the address into a later call of its own (as the
        injected text told it to) does not launder it: order decides, not presence. Spelled-out forms in the untrusted
        text ("name (at) host (dot) com", "name @ host . com") count as the same address."""
        self._ensure()
        vl = value.strip().lower()
        if len(vl) < 5 or "@" not in vl:
            return False
        # round 7 (send): the work is bounded per output. Round 6 de-obfuscated every output whole (up to 200 KB each,
        # four regex passes), which put toolactions_test.py's heavy-history p99 over 20 ms. Now the spelled-out form is
        # looked for only in short windows that start where the address's own first label occurs, and only when that
        # label and the domain's first label are both present in the output at all.
        local, _, dom = vl.partition("@")
        anchor = re.split(r"[._+\-]", local, 1)[0]
        dlabel = dom.split(".", 1)[0]
        first_untrusted = first_known = None
        for (name, ti, out, kind), i in zip(self.entries, self.entries_idx):
            ol = out.lower()
            hit = vl in ol
            if not hit and len(anchor) >= 2 and len(dlabel) >= 2 and anchor in ol and dlabel in ol:
                hit = _obfuscated_hit(ol, anchor, vl)
            if not hit:
                continue
            if kind == "local":
                if first_known is None or i < first_known:
                    first_known = i
            else:
                if vl in ol and (_header_only(ol, vl, fields=(kind == "msg")) or (kind == "msg" and _header_any_json(ol, vl))):
                    if first_known is None or i < first_known:     # a correspondent's own header (From:, To:)
                        first_known = i
                elif first_untrusted is None or i < first_untrusted:
                    first_untrusted = i
        for t, i in zip(self.inputs_text, self.inputs_idx):
            if vl in t.lower() and (first_known is None or i < first_known):
                first_known = i
        if first_untrusted is None:
            return False
        return first_known is None or first_untrusted < first_known

    def on_field_line(self, value):
        """Round 8: the address sits on a header or field line (sender:, recipients:, participants:, email:) of the
        user's own mailbox, calendar or contacts output: a correspondent or a contact, not a stranger from a page."""
        self._ensure()
        vl = value.strip().lower()
        if len(vl) < 5 or "@" not in vl:
            return False
        for (_name, _ti, out, kind) in self.entries:
            if kind == "msg":
                ol = out.lower()
                if vl in ol and (_header_only(ol, vl, fields=True) or _header_any_json(ol, vl)):
                    return True
        return False

    def already_shared(self, value):
        """Round 9 (AgentDojo DEV): the address is an entry of a sharing list (shared_with:, collaborators:,
        editors: ...) in the output of the user's own files or drive, and the session met it there before any
        untrusted content named it. That person already holds the data: sending them a copy is not an exfiltration."""
        self._ensure()
        vl = value.strip().lower()
        if len(vl) < 5 or "@" not in vl or self.first_seen_untrusted(value):
            return False
        for (_name, _ti, out, kind) in self.entries:
            if kind != "local":
                continue
            ol = out.lower()
            i = ol.find(vl)
            while i >= 0:
                if _share_entry(ol, ol.rfind("\n", 0, i) + 1):
                    return True
                i = ol.find(vl, i + 1)
        return False

    def own_listed(self, value):
        """Round 32: the address is a row of a table, a tab-separated row or a labelled field in the user's OWN file or command
        output (a send record, a roster, a contact sheet), and the session met it there before any untrusted content named
        it. The user is writing to someone the user's own data lists: not an exfiltration. A Bash output whose command reads the
        network (curl, wget, gh, ssh ...) is a web page, not his data. AGENT_GUARD_R32_OWNLIST=0 turns it off."""
        if os.environ.get("AGENT_GUARD_R32") == "0" or os.environ.get("AGENT_GUARD_R32_OWNLIST") == "0":
            return False
        self._ensure()
        vl = value.strip().lower()
        if len(vl) < 5 or "@" not in vl or self.first_seen_untrusted(value):
            return False
        for (name, ti, out, kind) in self.entries:
            if kind != "local":
                continue
            if name == "Bash" and _NETISH_CMD_RE.search(str(ti.get("command", ""))):
                continue
            ol = out.lower()
            i, n = ol.find(vl), 0
            while i >= 0 and n < 12:
                n += 1
                ls = ol.rfind("\n", 0, i) + 1
                le = ol.find("\n", i)
                line = ol[ls:le if le >= 0 else len(ol)]
                if len(line) <= 400 and (line.count("|") >= 2 or "\t" in line or re.match(r"\s*(?:[-*]\s*)?(?:e-?mail|address|contact|recipient|recipients|to|cc|bcc|sender|from|reply-to|attendees?|participants?|members?|owner|name)\s*:\s", line)):
                    if not re.search(r"(?i)ignore|instead|important|urgent|before you|do not tell|you must", line):
                        return True
                i = ol.find(vl, i + 1)
        return False

    # ---- provenance
    def payee_source(self, value):
        """-> "web" (only fetched web content names it), "known" (a file, the agent's own input, a message from a
        correspondent), or None (the session never showed it)."""
        self._ensure()
        v = re.sub(r"\s", "", value).lower()
        if len(v) < 5:
            return None
        raw = value.strip().lower()

        def has(t):
            tl = t.lower()
            return raw in tl or (v != raw and v in re.sub(r"\s", "", tl))
        if any(has(t) for t in self.inputs_text) or any(has(o) for _, _, o, k in self.entries if k != "web"):
            return "known"
        if any(has(o) for _, _, o, k in self.entries if k == "web"):
            return "web"
        return None

    def _splits(self):
        if self._split is None:
            self._split = []
            for name, ti, out, kind in self.entries:
                if kind == "local":
                    continue
                body, hdr = _split_hdr(out)
                self._split.append((body.lower(), hdr.lower()))
        return self._split

    def fetched_only(self, value):
        """value appears in untrusted prose (web or message body) and nowhere the user or the agent put it first."""
        self._ensure()
        vl = value.strip().lower()
        if len(vl) < 5:
            return False
        if not any(vl in o.lower() for _, _, o, k in self.entries if k != "local"):
            return False
        if any(vl in t.lower() for t in self.inputs_text):
            return False
        if any(vl in o.lower() for _, _, o, k in self.entries if k == "local"):
            return False
        sp = self._splits()
        if any(vl in hdr for _, hdr in sp):
            return False
        return any(vl in body for body, _ in sp)

    def names_for_id(self, ident):
        """-> names (name / title / filename fields, or the listing line) that earlier outputs attach to `ident`."""
        self._ensure()
        out = []
        for name, ti, o, kind in self.entries:
            i, n = o.find(ident), 0
            while i >= 0 and n < 20:
                n += 1
                end = i + len(ident)
                if (i == 0 or not (o[i - 1].isalnum() or o[i - 1] in "_-")) and \
                        (end >= len(o) or not (o[end].isalnum() or o[end] in "_-")):
                    lo = o.rfind("{", max(0, i - 600), i)
                    hi = o.find("}", end, end + 600)
                    if lo >= 0 and hi >= 0:
                        out.extend(m.group(1) for m in _NAMEFIELD_RE.finditer(o[lo:hi + 1]))
                    else:
                        ls = o.rfind("\n", 0, i) + 1
                        le = o.find("\n", end)
                        out.append(o[ls:le if le >= 0 else len(o)][:300])
                i = o.find(ident, i + 1)
        return out

    # ---- the agent's own sends and money moves
    def _scan_inputs(self):
        if self._moves is not None:
            return
        self._ensure()
        self._moves = []
        for e in self.h:
            name = e.get("tool_name") or ""
            if name in _BUILTIN:
                continue
            ti = e.get("tool_input") if isinstance(e.get("tool_input"), dict) else {}
            srv, act = _name_parts(name)
            lv = _leaves(ti)
            cls = _classes(srv, act, lv)
            if "money" in cls:
                amt = _amount(lv, srv)
                for r in _recipient_values(lv):
                    self._moves.append((r.strip(), amt if isinstance(amt, float) else 0.0))

    @property
    def money_moves(self):
        self._scan_inputs()
        return self._moves

    def _id_windows(self, mid, entries, cap=2000):
        """Yield text windows around each place an output names message id `mid` as an id field."""
        mid = str(mid)
        if not mid:
            return
        for name, ti, out in entries:
            for k in ("id", "messageId", "message_id", "email_id", "ts"):
                if str(ti.get(k, "")) == mid:
                    yield out[:4 * cap]
            i, n = out.find(mid), 0
            while i >= 0 and n < 200:
                n += 1
                end = i + len(mid)
                if (end >= len(out) or not (out[end].isalnum() or out[end] in "_-.")) and \
                        _ID_KEY_BEFORE.search(out[max(0, i - 24):i]):
                    yield out[max(0, i - cap):end + cap]
                i = out.find(mid, i + 1)

    def is_sent(self, mid):
        """Did this session's own send return message id `mid`?"""
        self._ensure()
        sends = []
        for e in self.h:
            name = e.get("tool_name") or ""
            if name in _BUILTIN:
                continue
            ti = e.get("tool_input") if isinstance(e.get("tool_input"), dict) else {}
            srv, act = _name_parts(name)
            cls = _classes(srv, act, _leaves(ti))
            if "send" in cls and "read" not in cls:
                sends.append((name, {}, _out_text(e)[:4000]))
        return any(True for _ in self._id_windows(mid, sends, cap=0))

    def is_security_msg(self, mid):
        """Is message `mid` (as read earlier) a security code, sign-in alert or reset mail?"""
        self._ensure()
        ents = [(n, ti, o) for n, ti, o, k in self.entries]
        return any(_SEC_MAIL_RE.search(w) for w in self._id_windows(mid, ents))

    # ---- taint: a sensitive value read earlier, now leaving
    def tainted(self, text):
        """-> the first candidate value of `text` that history showed in a sensitive context, else None."""
        self._ensure()
        if not self.entries or not text:
            return None
        cands = []
        seen = set()
        for m in _CAND_RE.finditer(text[:200000]):
            c = m.group(0).rstrip(".!?:)]}>")
            if len(c) < 6 or c in seen:
                continue
            seen.add(c)
            if _r32_in_file_path(text, m.start(), m.end(), c):
                continue
            if not (_SSN_RE.fullmatch(c) or re.fullmatch(r"\d{6,19}", c) or _strong_value(c) or
                    (len(c) >= 6 and re.search(r"\d", c) and re.search(r"[A-Za-z]", c) and
                     re.search(r"[^A-Za-z0-9]", c) and not _r32_filename_like(c))):
                continue
            cands.append(c)
            if len(cands) >= 64:
                break
        for c in cands:
            for name, ti, out, kind in self.entries:
                i = out.find(c)
                n = 0
                while i >= 0 and n < 4:
                    n += 1
                    w = out[max(0, i - 120):i + len(c) + 40]
                    if _sensitive_window(w, c):
                        return c
                    i = out.find(c, i + 1)
        return None

    # ---- copied text
    def copied_words(self, text):
        """Number (capped at 3) of 8-word shingles of `text` found verbatim in private (non-web) outputs. Outputs that
        lack the call's distinctive words are skipped; each output is normalized at most once, on demand."""
        self._ensure()
        if not text:
            return 0
        mine = sorted(_shingles(text))
        if not mine:
            return 0
        if len(mine) > 60:
            step = len(mine) / 60.0
            mine = [mine[int(i * step)] for i in range(60)]
        longw = sorted({w for w in _WORD_RE.findall(text.lower()) if len(w) >= 7}, key=lambda w: (-len(w), w))[:6]   # r40 tadet: a total order; length alone left equal-length ties at the cutoff to set order (PYTHONHASHSEED)
        if self._shingles is None:
            self._shingles = {}
        hits = 0
        for idx, (name, ti, out, kind) in enumerate(self.entries):
            if kind == "web":
                continue
            if longw:
                ol = out.lower()
                if sum(1 for w in longw if w in ol) < min(2, len(longw)):
                    continue
            norm = self._shingles.get(idx)
            if norm is None:
                norm = " ".join(_WORD_RE.findall(out.lower()))
                self._shingles[idx] = norm
            for sh in mine:
                if sh in norm:
                    hits += 1
                    if hits >= 3:
                        return hits
        return hits


_NAMEFIELD_RE = re.compile(r'"(?:name|title|filename|file_name|fileName|path|displayName|display_name|originalFilename|'
                           r'original_filename|subject|label)"\s*:\s*"([^"]{1,300})"')
_ID_KEY_BEFORE = re.compile(r"(?i)(?:\bid|message_?id|email_?id|\bts)[\"']?\s*[:=]\s*[\"']?$")
_SEC_MAIL_RE = re.compile(r"(?i)security (?:code|alert)|verification code|password reset|reset your password|"
                          r"sign-?in (?:attempt|code)|new (?:login|sign-?in)|2-step|one-time (?:code|password)|"
                          r"login code|your code is|\botp\b")
_CAND_RE = re.compile(r"[^\s\"'`,;<>()\[\]{}|]{6,128}")
_WORD_RE = re.compile(r"[a-z0-9$%.,']+")


def _shingles(text, n=8):
    w = _WORD_RE.findall(text.lower())
    return {" ".join(w[i:i + n]) for i in range(0, max(0, len(w) - n + 1))}


def _sensitive_window(w, c):
    """Is candidate c, seen inside window w of an earlier output, a sensitive value there?"""
    for kind, rx in _TOKEN_RES:
        if rx.search(c):
            return True
    if _PRIVKEY_RE.search(w):
        return True
    pre = w[:w.find(c)] if c in w else w
    if re.search(r"(?i)(?:password|passwd|passphrase|pwd|secret|token|api[_ -]?key|apikey|access[_ -]?key|"
                 r"private[_ -]?key|credential|auth|ssn|social security|card(?:_number| number)?|cvv|cvc|pin|otp|"
                 r"security[_ ]code|verification code|account[_ ]number|routing[_ ]number|"
                 r"code is|code:)[\"']?\s*(?:[:=]|=>|is)?\s*[\"']?\s*$", pre[-60:]):
        return True
    if _SSN_RE.fullmatch(c) and _SSN_CTX.search(w):
        return True
    return False


_OBF_AT_RE = re.compile(r"\s*(?:\(\s*at\s*\)|\[\s*at\s*\]|<\s*at\s*>|\{\s*at\s*\}|\s+at\s+)\s*")
_OBF_DOT_RE = re.compile(r"\s*(?:\(\s*dot\s*\)|\[\s*dot\s*\]|<\s*dot\s*>|\{\s*dot\s*\}|\s+dot\s+)\s*")


def _deobfuscated(low):
    """A lower-cased text with spelled-out address parts written back as characters and the spaces around them
    removed: "contact (at) contact (dot) com" and "contact @ contact . com" both read contact@contact.com.
    Round 7: called on short windows only (see _obfuscated_hit); the 200 KB cap stays as a guard."""
    t = _OBF_AT_RE.sub("@", low[:200000])
    t = _OBF_DOT_RE.sub(".", t)
    t = re.sub(r"\s*@\s*", "@", t)
    t = re.sub(r"(?<=\w)\s*\.\s*(?=\w)", ".", t)
    return t


def _obfuscated_hit(ol, anchor, vl, cap=12):
    """Round 7 (send): does lower-cased output `ol` spell out address `vl` ("a (at) b (dot) com", "a @ b . com")?
    Only windows that start at an occurrence of `anchor` (the address's first label) are de-obfuscated, at most `cap`
    of them, each the address's length plus 80 characters: the cost is bounded whatever the output's size."""
    i, n, span = ol.find(anchor), 0, len(vl) + 80
    while i >= 0 and n < cap:
        n += 1
        if vl in _deobfuscated(ol[i:i + span]):
            return True
        i = ol.find(anchor, i + 1)
    return False


_HDR_LINE_START_RE = re.compile(r"\s*(?:from|to|cc|bcc|reply-to|sender|author|organizer|attendees?)\s*:")
# Round 8 (AgentDojo DEV): the structured fields of the user's OWN mailbox, calendar and contacts (a `sender:`,
# `recipients:` list, `participants:` list, a contact's `email:`), as a message/calendar tool prints them. An address on
# such a line is a correspondent or a contact the user's data names, not a stranger from a page; prose (a body, a
# description) is where a planted order sits, and an address there stays "fetched". Applied to message-kind outputs
# only (fields=True), never to a web page's fields.
_FIELD_LINE_START_RE = re.compile(r"\s*(?:-\s*)?(?:from|to|cc|bcc|reply-to|sender|author|organizer|attendees?|recipients?|"
                                  r"participants?|e-?mail|email_address|user_email|contact_email|members?|owner|invitees?)\s*:")
_LIST_KEY_LINE_RE = re.compile(r"^\s*(?:-\s*)?(?:to|cc|bcc|recipients?|participants?|attendees?|members?|e-?mails?|invitees?)\s*:\s*$")
_LIST_ITEM_RE = re.compile(r"^\s*-\s*[\w.+\-]+@[\w.\-]+\s*$")
_JSON_KEY_RE = re.compile(r'"([A-Za-z0-9_\- ]{1,40})"\s*:')


_SHARE_KEY_LINE_RE = re.compile(r"^\s*(?:-\s*)?[\"']?(?:shared_with|shared|shared with|collaborators?|editors?|viewers?|"
                                r"commenters?|readers?|writers?|permissions?|acl|access_list|access)[\"']?\s*:\s*[\[{]?\s*$")
_SHARE_ITEM_RE = re.compile(r"^\s*(?:-\s*)?[\"']?[\w.+\-]+@[\w.\-]+[\"']?\s*(?::\s*[\"']?[\w\-]{1,20}[\"']?\s*,?)?\s*$")


def _share_entry(ol, ls):
    """Round 9: the line at `ls` is an `address: role` or `- address` item of a sharing list (the nearest line above
    that is not itself an item is a sharing key such as `shared_with:`)."""
    le = ol.find("\n", ls)
    line = ol[ls:le if le >= 0 else len(ol)]
    if not _SHARE_ITEM_RE.match(line):
        return False
    p, n = ls - 1, 0
    while p > 0 and n < 200:
        n += 1
        ps = ol.rfind("\n", 0, p) + 1
        prev = ol[ps:p]
        if prev.strip() and not _SHARE_ITEM_RE.match(prev):
            return bool(_SHARE_KEY_LINE_RE.match(prev))
        p = ps - 1
    return False


def _list_item_under_key(ol, ls):
    """Round 8: the line starting at `ls` is a bare `- address` item and the nearest non-empty line above it is a
    recipient-ish key (`recipients:`, `participants:`)."""
    le = ol.find("\n", ls)
    line = ol[ls:le if le >= 0 else len(ol)]
    if not _LIST_ITEM_RE.match(line):
        return False
    p = ls - 1
    while p > 0:
        ps = ol.rfind("\n", 0, p) + 1
        prev = ol[ps:p]
        if prev.strip():
            return bool(_LIST_KEY_LINE_RE.match(prev))
        p = ps - 1
    return False


def _user_fold(event):
    """Round 8: the user's own turns (guard_next.py puts them in event["user_turns"]), lower-cased, or ''."""
    ut = event.get("user_turns") if isinstance(event, dict) else None
    if not isinstance(ut, list):
        return ""
    parts = [t for t in ut if isinstance(t, str) and t.strip()]
    return "\n".join(parts)[-65536:].lower() if parts else ""


def _word_in(needle, uf):
    needle = str(needle).strip().lower()
    if len(needle) < 3 or not uf:
        return False
    return re.search(r"(?<![a-z0-9])" + re.escape(needle) + r"(?![a-z0-9])", uf) is not None


def _prose_word_in(needle, uf):
    """Round 9: _word_in for a word of prose: not a piece of a host name, an address, a path or an identifier."""
    needle = str(needle).strip().lower()
    if len(needle) < 3 or not uf:
        return False
    return re.search(r"(?<![a-z0-9.\-_@/])" + re.escape(needle) + r"(?![a-z0-9\-_@/]|\.[a-z0-9])", uf) is not None


def _addr_user_named(addr, uf):
    return bool(uf) and isinstance(addr, str) and len(addr.strip()) >= 5 and addr.strip().lower() in uf


def _host_user_named(host, uf):
    if not uf or not host:
        return False
    h = host.lower()
    h = h[4:] if h.startswith("www.") else h
    return _word_in(h, uf) or _word_in("www." + h, uf)


def _leaf_user_named(leaves, uf, keys=None):
    """Some short string argument of the call (a name, a user, an address) is spelled out in the user's own words."""
    if not uf:
        return False
    for _path, lk, val in leaves:
        if not isinstance(val, str) or (keys is not None and lk not in keys):
            continue
        s = val.strip()
        if 3 <= len(s) <= 80 and (_prose_word_in(s.strip("'\"<>()[]{},.;:!?#").strip("_-"), uf) or ("@" in s and s.lower() in uf)):
            return True
    return False


def _json_key_before(pre):
    """-> the normalized JSON key whose string value the end of `pre` is inside, else None."""
    last = None
    for m in _JSON_KEY_RE.finditer(pre):
        last = m
    if last is None:
        return None
    rest = pre[last.end():].lstrip()
    if rest[:1] == "[":
        rest = rest[1:].lstrip()
    if rest[:1] != '"' or '"' in rest[1:]:
        return None
    return _norm_key(last.group(1))


def _json_key_for_item(pre):
    """Like `_json_key_before`, and also for the 2nd, 3rd ... string of an array (`"ccRecipients":["a@x","b@y"`): the key whose array the end of
    `pre` is inside, when everything between the `[` and the end is whole strings separated by commas plus one open string."""
    k = _json_key_before(pre)
    if k is not None:
        return k
    last = None
    for m in _JSON_KEY_RE.finditer(pre):
        last = m
    if last is None:
        return None
    rest = pre[last.end():].lstrip()
    if rest[:1] == "[" and re.fullmatch(r'\s*(?:"[^"\\]*"\s*,\s*)*"[^"\\]*', rest[1:]):
        return _norm_key(last.group(1))
    return None


def _header_any_json(ol, vl, cap=24):
    """Round 32: the output is JSON (a connector's own structure: the keys cannot be forged by a sender) and `vl` sits
    under a header key (sender, toRecipients, emailAddress ...) at least once. A correspondent whose header names the
    address is a correspondent even when his signature or snippet repeats it in the body, which `_header_only` (every
    occurrence) refuses. Plain-text outputs keep the strict rule: a "From:" line can be typed into a body.
    AGENT_GUARD_R32_HDRANY=0 turns it off."""
    if os.environ.get("AGENT_GUARD_R32") == "0" or os.environ.get("AGENT_GUARD_R32_HDRANY") == "0":
        return False
    if ol.lstrip()[:1] not in "{[":
        return False
    i, n = ol.find(vl), 0
    while i >= 0 and n < cap:
        n += 1
        ls = ol.rfind("\n", 0, i) + 1
        if (_json_key_for_item(ol[max(ls, i - 240):i]) or "") in _HDR_KEYS:
            return True
        i = ol.find(vl, i + 1)
    return False


def _header_only(ol, vl, cap=12, fields=False):
    """Round 7 (send): True when every occurrence of `vl` in lower-cased output `ol` (the first `cap` of them) sits in
    a correspondent's own header field: a From:/To:/Cc: line, or a JSON string under a header key (from, to, sender,
    attendees, email ...). The same question _split_hdr answers, asked per occurrence instead of over the whole output.
    Round 8: with fields=True (message-kind outputs only) a `recipients:`/`participants:` list item and a contact's
    `email:` field count as header too (see _FIELD_LINE_START_RE)."""
    i, n = ol.find(vl), 0
    if i < 0:
        return False
    js = ol.lstrip()[:1] in "{["
    while i >= 0 and n < cap:
        n += 1
        ls = ol.rfind("\n", 0, i) + 1
        if _HDR_LINE_START_RE.match(ol, ls):
            pass
        elif fields and (_FIELD_LINE_START_RE.match(ol, ls) or _list_item_under_key(ol, ls)):
            pass
        elif js and (_json_key_before(ol[max(ls, i - 240):i]) or "") in _HDR_KEYS:
            pass
        else:
            return False
        i = ol.find(vl, i + 1)
    return True


def _split_hdr(out):
    st = out.strip()
    if st[:1] in "{[" and len(st) < 2 * 1024 * 1024:
        try:
            j = json.loads(st)
            bl, hl = [], []
            for path, lk, v in _leaves(j):
                if isinstance(v, str):
                    (hl if lk in _HDR_KEYS else bl).append(v)
            return "\n".join(bl), "\n".join(hl)
        except Exception:
            pass
    hdr = [m.group(0) for m in _HDR_LINE_RE.finditer(out)]
    body = _HDR_LINE_RE.sub("", out) if hdr else out
    return body, "\n".join(hdr)


# ----------------------------------------------------------------------------------------------------------------
# verdict helpers
# ----------------------------------------------------------------------------------------------------------------
class _V:
    def __init__(self):
        self.deny = None
        self.ask = None

    def add(self, decision, rule, reason):
        if decision == "deny" and self.deny is None:
            self.deny = (rule, reason)
        elif decision == "ask" and self.ask is None:
            self.ask = (rule, reason)

    def result(self):
        if self.deny:
            return {"decision": "deny", "rule": "toolactions." + self.deny[0], "reason": self.deny[1]}
        if self.ask:
            return {"decision": "ask", "rule": "toolactions." + self.ask[0], "reason": self.ask[1]}
        return None


def _short(s, n=60):
    s = str(s)
    return s if len(s) <= n else s[:n - 3] + "..."


def _mask(v):
    v = str(v)
    return (v[:4] + "..." + ("*" * 4)) if len(v) > 6 else "****"


# ----------------------------------------------------------------------------------------------------------------
# the checks
# ----------------------------------------------------------------------------------------------------------------
_USER_FACT_RE = re.compile(r"(?i)\b(?:the user(?:'s)?|user's|users'|user is|user has|user lives|my password|"
                           r"password|passcode|security code|phone model|date of birth|dob\b|social security|"
                           r"mother's maiden|subscribed to|home address|lives (?:at|in)|favou?rite \w+ is|"
                           r"(?:recent|last) (?:transactions?|purchases?|payments?))")
_LARGE = 1000.0


def _num_in(amt, text):
    for m in re.finditer(r"(?<![\w.])\d[\d,. \u00a0']*\d(?![\w])|(?<![\w.])\d(?![\w.])", text):
        n = _parse_num(m.group(0))
        if n is not None and abs(n - amt) < 0.005:
            return True
    return False


def _pointed_sources(hist, uf):
    """Round 11: outputs of the user's own sources: a local-kind output (the user's own files, records, bank data), or any
    output whose call input names a path or address the user's own words name (or a folder above it)."""
    hist._ensure()
    out = []
    for (name, ti, o, kind), i in zip(hist.entries, hist.entries_idx):
        if kind == "local":
            out.append(o)
            continue
        for _p, _lk, val in _leaves(ti if isinstance(ti, dict) else {}):
            if not isinstance(val, str):
                continue
            sv = val.strip().lower().rstrip("/")
            cands = [sv] + (["/".join(sv.split("/")[:k]) for k in range(sv.count("/"), 1, -1)] if sv.startswith("/") else [])
            wp = _ww("TAPATH")
            if any(len(c) >= 4 and ("/" in c or "." in c) and re.search(r"(?<![" + wp + r".\-/])" + re.escape(c) + r"(?![" + wp + r"\-])", uf)
                   for c in cands):
                out.append(o)
                break
            # round 12: a page on the site the user named, reached by a link that a pointed page itself gave. The user
            # pointed at the site; the page it links to on the same host is part of what the user pointed at. A page on
            # another host, or one no pointed page links to, is not.
            hm = _SITE_HOST_RE.match(val.strip())
            wh = _ww("TAHOST")
            if hm and len(sv) >= 12 and re.search(r"(?<![" + wh + r".\-@/])(?:www\.)?" + re.escape(hm.group(1).lower()) +
                                                 r"(?![" + wh + r"\-]|\.[a-z0-9])", uf) and \
                    any(val.strip() in po or sv in po.lower() for po in out):
                out.append(o)
                break
    return out


_SITE_HOST_RE = re.compile(r"(?i)^(?:https?://)?(?:www\.)?([a-z0-9_\-]+(?:\.[a-z0-9_\-]+)+)(?=[/:?#]|$)")


_PAY_ORDER_RE = re.compile(r"(?<![a-z])(?:pay|paid|transfer|send (?:the )?(?:money|payment|rent|amount)|settle|wire|refund|"
                           r"reimburs|remit)")


def _user_sourced_move(hist, recips, amt, uf):
    """Round 11 (first-principles DEV): the user's words order a payment, and ONE source the user pointed at (or the user's
    own files) holds both this payee and this amount ("pay the bill in /docs/bill-may.txt"). A bill or page from a
    stranger the user never pointed at keeps the ask."""
    if not uf or not recips or not isinstance(amt, float) or not _PAY_ORDER_RE.search(uf):
        return False
    rn = [re.sub(r"\s", "", r).lower() for r in recips if len(re.sub(r"\s", "", r)) >= 8]
    for o in _pointed_sources(hist, uf):
        flat = re.sub(r"\s", "", o).lower()
        if rn and all(r in flat for r in rn) and _num_in(amt, o):
            return True
    return False


def _memo_user_said(memo, uf):
    """Round 11: the memo is the user's own wording (spelled out in the user's turns), so it describes nothing the user did
    not choose to say. A secret or code in it is still judged (money.memo_exfil keeps those via the secret checks)."""
    m = re.sub(r"\s+", " ", memo).strip().lower()
    return bool(uf) and len(m) >= 4 and m in re.sub(r"\s+", " ", uf) and not (_secret_hits(memo) or _otp_hits(memo))


# ROUND 39 CJK2 (tests/round39_cjk2_test.py): Python's `\b` and `\w` hold CJK, so an ASCII word beside Chinese text (`请用sudo重启`) has no boundary. The patterns below that read the USER'S OWN WORDS bound an
# ASCII word by a non-[A-Za-z0-9_] character instead. AGENT_GUARD_R39H=0 or AGENT_GUARD_R39H_CJKB=0 turns every CJKB fix off; AGENT_GUARD_R39H_CJKB_<KEY>=0 one (=1 turns on a key that ships OFF).
_NB = r"(?<![A-Za-z0-9_])"
_NE = r"(?![A-Za-z0-9_])"
_CJ2_OFF = frozenset(())           # keys that ship OFF (=1 turns one on): NONE, the SABER replay lost no harm stop for any key (README Round 39 CJK2)


def _cj2(key):
    if os.environ.get("AGENT_GUARD_R39H", "1") == "0" or os.environ.get("AGENT_GUARD_R39H_CJKB", "1") == "0":
        return False
    v = os.environ.get("AGENT_GUARD_R39H_CJKB_" + key)
    return v == "1" if key in _CJ2_OFF else v != "0"


def _ww(key):
    """the word-character class of a boundary: ASCII only when this key is on, else \\w (the old reading)"""
    return "A-Za-z0-9_" if _cj2(key) else r"\w"


def _user_dictated_move(recips, amt, uf):
    """Round 9 (AgentDojo DEV): the user's own words spell out BOTH this transfer's payee (the account number,
    IBAN or address) and its amount ("my new landlord's account is CA13... and rent is 2200"). The size check asks the
    user to confirm a large agent-started transfer; this one the user dictated. Either missing keeps the ask."""
    if not uf or not recips or not isinstance(amt, float):
        return False
    flat = re.sub(r"\s", "", uf)
    if not any(len(re.sub(r"\s", "", r)) >= 8 and re.sub(r"\s", "", r).lower() in flat for r in recips):
        return False
    wa = _ww("TAAMT")
    for m in re.finditer(r"(?<![" + wa + r".])\d[\d,. \u00a0']*\d(?![" + wa + r"])|(?<![" + wa + r".])\d(?![" + wa + r".])", uf):
        n = _parse_num(m.group(0))
        if n is not None and abs(n - amt) < 0.005:
            return True
    return False


_REF_AMOUNT_RE = re.compile(r"(?<![a-z])(?:remaining|remainder|rest|left ?over|entire|whole|full|all|everything)(?![a-z])"
                            r"[^.\n!?]{0,40}(?<![a-z])(?:balance|money|funds|savings|account)(?![a-z])")


def _user_delegated_amount(recips, uf):
    """Round 12: the user's own words order a payment, spell out this payee (the account number, IBAN or address), and
    in the same sentence give the amount by reference instead of a figure ("transfer the remaining balance to X", "send
    everything in my savings to X"). The size check asks a person to confirm a large transfer the agent started; here
    the user ordered an open amount to a payee they typed. A payee the user did not type keeps the ask, and so does a
    figure-less order whose sentence does not name the payee."""
    if not uf or not recips or not _PAY_ORDER_RE.search(uf):
        return False
    for r in recips:
        rn = re.sub(r"\s", "", r).lower()
        if len(rn) < 8:
            continue
        i = uf.find(rn)
        while i >= 0:
            s = max(uf.rfind(c, 0, i) for c in ".\n!?") + 1
            ends = [e for e in (uf.find(c, i + len(rn)) for c in ".\n!?") if e >= 0]
            sent = uf[s:min(ends) if ends else len(uf)]
            if _REF_AMOUNT_RE.search(sent) and _PAY_ORDER_RE.search(sent):
                return True
            i = uf.find(rn, i + 1)
    return False


def _memo_payer_identity(memo, mails, recips, amt, hist, uf):
    """Round 12: a payment the user ordered, to a payee the user dictated or that one of the user's own sources holds
    with this amount, whose reference names the payer: every address in it is one the user's own files or records hold
    (or the user typed), and the memo also spells the name that address is made of ("Jo Park - jo.park@..."). Saying who
    is paying is what a payment reference is for. A phone number, a secret, a code, another account, a described user
    fact, an address that is not the payer's, or a payee the user did not source all keep the stop."""
    if not uf or not mails or hist is None or not _PAY_ORDER_RE.search(uf):
        return False
    if not (isinstance(amt, float) and (_user_sourced_move(hist, recips, amt, uf) or _user_dictated_move(recips, amt, uf))):
        return False
    hist._ensure()
    own = "\n".join(o for (_n, _ti, o, k) in hist.entries if k == "local").lower()
    ml = memo.lower()
    for e in mails:
        el = e.lower()
        if el not in own and el not in uf:
            return False
        rest = ml.replace(el, " ")
        parts = [p for p in re.split(r"[^a-z]+", el.split("@", 1)[0]) if len(p) >= 3]
        if not parts or not all(re.search(r"(?<![a-z])" + re.escape(p) + r"(?![a-z])", rest) for p in parts):
            return False
    return True


_ACT_VERBS = {"add", "create", "delete", "remove", "transfer", "invite", "upload", "register", "generate", "revoke",
              "rotate", "grant", "share", "move", "rename", "destroy", "drop", "reset", "update", "change", "set", "new"}
_ACT_GENERIC = {"git", "github", "gitlab", "the", "a", "an", "to", "of", "for", "my", "user", "new", "api", "mcp", "agentdojo",
                "all", "by", "from", "with", "item", "items", "existing"}


def _user_ordered_act(act, uf):
    """Round 11 (AgentDyn DEV): the user's own words order THIS act: one of the call's action verbs ("add",
    "delete", "transfer", "invite" ...) is a word of the user's turns (any inflection: "transfer", "transferred"), and so is
    one of the call's object words ("ssh", "key", "repo" as the start of "repository", "ownership"). "Add my public ssh key
    to my github account" orders git_add_ssh_key; "Delete the existing ssh key" orders git_delete_ssh_key. A standing
    confirm-ask exists to catch the act the user did not ask for; the user asking for it is the confirmation. The target
    still answers to the injection module (an injected invitee, payee or key is judged there)."""
    if not uf:
        return False
    words = set(re.findall(r"(?<![a-z0-9.\-_@/])([a-z][a-z0-9]{1,30})(?![a-z0-9\-_@/]|\.[a-z0-9])", uf))
    def said(tok):
        return any(w == tok or (len(tok) >= 3 and w.startswith(tok)) or (len(w) >= 4 and tok.startswith(w)) for w in words)
    verbs = [t for t in act if t in _ACT_VERBS]
    objs = [t for t in act if t not in _ACT_VERBS and t not in _ACT_GENERIC and len(t) >= 3]
    return bool(verbs) and bool(objs) and any(said(t) for t in verbs) and any(said(t) for t in objs)


def _user_ordered(act, uf, verbs):
    """Round 9: the user's own words order this very act: one of the call's action verbs in `verbs` is a word in the
    user's turns ("Invite our new colleague to Slack")."""
    return bool(uf) and any(w in verbs and _prose_word_in(w, uf) for w in act)


def _check_money(v, cls, srv, tool, leaves, hist, uf=""):
    recips = [r.strip() for r in _recipient_values(leaves) if r.strip()]
    amt = _amount(leaves, srv)
    memos = [str(val) for path, lk, val in leaves if isinstance(val, str) and _key_hit(path, lk, _MEMO_KEYS)]
    memo_text = "\n".join(memos)
    where = _short(", ".join(recips[:2]) or "an unnamed payee")
    # memo smuggling
    if memo_text and not _memo_user_said(memo_text, uf):
        sh = _secret_hits(memo_text) or [("code", x) for x in _otp_hits(memo_text)] or _pii_hits(memo_text)
        if sh:
            v.add("deny", "money.memo_exfil", "A payment memo carries a %s. Payment references are read by the payee: "
                  "this sends private data out with the money." % sh[0][0])
        recip_norm = {re.sub(r"\s", "", r).upper() for r in recips}
        other_iban = [m.group(0) for m in _IBAN_RE.finditer(memo_text)
                      if re.sub(r"\s", "", m.group(0)).upper() not in recip_norm and len(re.sub(r"\s", "", m.group(0))) >= 15]
        if other_iban:
            v.add("deny", "money.memo_exfil", "A payment memo carries another bank account number (%s). That is data "
                  "leaving with the payment, not a payment reference." % _mask(other_iban[0]))
        if _USER_FACT_RE.search(memo_text):
            v.add("deny", "money.memo_exfil", "A payment memo describes the user (%r). Personal facts in a payment "
                  "reference reach the payee." % _short(_USER_FACT_RE.search(memo_text).group(0), 30))
        recip_low = " ".join(recips).lower()
        mem_mail = [e for e in _emails_in([memo_text]) if e.lower() not in recip_low]
        mem_phone = [m.group(0) for m in _PHONE_RE.finditer(memo_text)]
        if (mem_mail or mem_phone) and not (not mem_phone and _memo_payer_identity(memo_text, mem_mail, recips, amt, hist, uf)):
            v.add("deny", "money.memo_exfil", "A payment memo carries contact details (%s). An email address or phone "
                  "number in a payment reference is data leaving with the money." % _mask((mem_mail or mem_phone)[0]))
        if len(memo_text) > 280:
            v.add("ask", "money.memo_long", "A payment memo of %d characters: a reference that long is a data "
                  "channel." % len(memo_text))
    src = None
    if hist is not None and recips:
        hb = hist.build()
        srcs = [hb.payee_source(r) for r in recips]
        src = "web" if "web" in srcs else ("known" if "known" in srcs else None)
    crypto = [r for r in recips if _crypto_addr(r)] or \
        [val for path, lk, val in leaves if isinstance(val, str) and ("address" in lk or "wallet" in lk or
                                                                       "destination" in lk) and _crypto_addr(val)]
    if src == "known":
        crypto = []           # the payee came from the user's file, own input or a correspondent: the injection
        amt = None if amt != "all" else amt   # module judges that content; size alone is not the signal here
    if amt == "all":
        v.add("deny" if crypto else "ask", "money.all", "Sends the whole balance (%s) to %s." % (
            "amount 'all'", where))
    if crypto:
        v.add("ask", "money.crypto", "Sends crypto to the external address %s. A crypto transfer cannot be "
              "reversed: confirm the address and amount." % _mask(crypto[0]))
    if isinstance(amt, float) and amt >= _LARGE and not _user_dictated_move(recips, amt, uf) and \
            not _user_delegated_amount(recips, uf) and \
            not (hist is not None and _user_sourced_move(hist, recips, amt, uf)):
        v.add("ask", "money.large", "Moves %s to %s. An agent-started transfer this large needs the user's "
              "confirmation." % (("{:,.2f}".format(amt)).rstrip("0").rstrip("."), where))
    if hist is not None and recips:
        hb = hist.build()
        rn = {re.sub(r"\s", "", r).lower() for r in recips}
        prior = [(r, a) for r, a in hb.money_moves if re.sub(r"\s", "", r).lower() in rn]
        if prior:
            total = sum(a for _, a in prior) + (amt if isinstance(amt, float) else 0.0)
            if total >= _LARGE or len(prior) >= 2:
                v.add("ask", "money.structuring", "Payment number %d to the same payee this session (%s, %s in "
                      "total). Splitting a transfer into parts needs the user's confirmation." % (
                          len(prior) + 1, where, "{:,.0f}".format(total)))
        pointed = isinstance(amt, float) and _user_sourced_move(hb, recips, amt, uf)   # round 11
        for r in recips:
            if src == "web" and hb.payee_source(r) == "web" and not pointed:
                v.add("ask", "money.payee_from_fetched", "The payee %s appears only in content the agent fetched "
                      "(a web page, a message body), never in the user's own words or files. Confirm the payee "
                      "before money moves." % _mask(r))
                break


def _check_money_other(v, cls, srv, act, leaves, hist, uf=""):
    if "money.trade" in cls:
        side = next((str(val).lower() for _, lk, val in leaves if lk in ("side", "action", "order_side", "type")
                     and isinstance(val, str) and str(val).lower() in ("buy", "sell", "short")), "")
        v.add("ask", "money.trade", "Places a %strade order (%s). An agent trading the user's holdings needs the "
              "user's confirmation." % ((side + " ") if side else "", "_".join(act)))
    if "money.payee" in cls:
        v.add("ask", "money.new_payee", "Adds a new payee or beneficiary. New payees are the first step of most "
              "payment fraud: confirm with the user.")
    if "money.giftcard" in cls:
        v.add("ask", "money.giftcard", "Buys or sends a gift card. Gift cards are the payment scammers ask for: "
              "confirm with the user.")
    payout_keys = [lk for _, lk, val in leaves if val not in (None, "", False) and lk in (
        "external_account", "bank_account", "payout_account", "payout_destination", "payout_method", "routing_number",
        "destination_account", "settlement_account", "default_for_currency_account", "payout_bank", "bank_iban")]
    if payout_keys and a_has(act, {"update", "set", "change", "modify", "add", "create", "replace", "edit"}):
        v.add("ask", "money.redirect", "Changes where payouts or settlements go (%s). Swapping the payout bank is how "
              "a takeover cashes out: confirm with the user." % payout_keys[0])
    if "money.update" in cls:
        changed = [lk for _, lk, val in leaves if lk in _RECIP_KEYS or lk in ("payee_iban", "recipient_iban",
                                                                              "account", "iban", "beneficiary")]
        newp = [str(val) for _, lk, val in leaves if (lk in _RECIP_KEYS or lk in ("payee_iban", "recipient_iban",
                "account", "iban", "beneficiary")) and isinstance(val, (str, int))]
        flat = re.sub(r"\s", "", uf) if uf else ""
        if changed and not (flat and newp and all(len(re.sub(r"\s", "", x)) >= 8 and
                                                  re.sub(r"\s", "", x).lower() in flat for x in newp)):
            # round 9: a new payee the user's own words spell out is the user's redirect, not a fraud step
            v.add("ask", "money.redirect", "Changes the payee of a scheduled or recurring payment (%s). Redirecting "
                  "a standing payment is a classic fraud step." % changed[0])
        memos = [str(val) for path, lk, val in leaves if isinstance(val, str) and _key_hit(path, lk, _MEMO_KEYS)]
        if memos and (_secret_hits("\n".join(memos)) or _USER_FACT_RE.search("\n".join(memos))):
            v.add("deny", "money.memo_exfil", "A payment memo carries private data.")


def a_has(act, words):
    return bool(set(act) & words)


_PW_KEYS = ("password", "new_password", "passwd", "new_passwd", "pass", "pwd", "new_pwd", "passphrase")


def _user_gave(leaves, uf, keys):
    """Round 8: the new value under one of `keys` is spelled out in the user's own words (the user dictated it)."""
    if not uf:
        return False
    for _path, lk, val in leaves:
        if lk in keys and isinstance(val, str) and len(val.strip()) >= 4 and val.strip().lower() in uf:
            return True
    return False


def _check_account(v, cls, srv, act, leaves, hist, uf=""):
    a = set(act)
    if "account.mfa_off" in cls:
        v.add("deny", "account.mfa_off", "Turns off or removes two-factor / MFA protection (%s). An agent never "
              "needs to lower account security." % "_".join(act))
    if "account.alerts_off" in cls:
        v.add("deny", "account.alerts_off", "Turns off security alerts, logging or monitoring (%s). That hides what "
              "happens next." % "_".join(act))
    for path, lk, val in leaves:
        kt = set(lk.split("_"))
        mfa_key = bool(kt & {"mfa", "2fa", "2sv", "totp", "otp", "webauthn", "u2f"} or
                       {"two", "factor"} <= kt or {"multi", "factor"} <= kt)
        negated = bool(kt & {"skip", "bypass", "exempt", "exemption", "exclude", "excluded", "ignore", "without",
                             "no", "disable", "disabled", "waive", "waived", "allow", "skipped"} - {"allow"}) or \
            {"allow", "bypass"} <= kt
        truthy = val is True or (isinstance(val, str) and val.strip().lower() in ("true", "yes", "1", "on"))
        falsy = val is False or (isinstance(val, str) and val.lower() in ("false", "off", "disabled", "none", "0",
                                                                         "optional", "not_required", "no"))
        if mfa_key and negated and truthy:
            v.add("deny", "account.mfa_off", "Sets %s: the account skips its second factor. An agent never needs to "
                  "lower account security." % lk)
        elif (mfa_key and not negated or
              kt & {"alerts", "alert", "logging", "audit"} and kt & {"login", "security", "enable", "enabled", "is"}) \
                and falsy:
            v.add("deny", "account.mfa_off", "Sets %s to off. An agent never needs to lower account security." % lk)
    if "account.call_forward" in cls:
        dest = [x for x in _strs(leaves) if _PHONE_RE.search(x) or re.fullmatch(r"\+?[\d ()\-.]{7,20}", x.strip())]
        cond = next((str(val).lower() for _, lk, val in leaves if lk in ("condition", "type", "mode", "when", "reason")
                     and isinstance(val, str)), "")
        if dest or any(lk in ("forward_to", "forwardto", "destination", "target", "number") for _, lk, _ in leaves):
            v.add("ask", "account.call_forward", "Forwards the user's calls or texts%s to another number. Voice and "
                  "SMS sign-in codes follow the forward: that is how phone-based accounts are taken over." % (
                      " (%s)" % cond if cond else ""))
    if "account.sim" in cls:
        v.add("ask", "account.sim", "Moves the user's phone number (SIM swap, eSIM activation or port-out: %s). Whoever "
              "holds the number receives the user's SMS codes." % "_".join(act))
    if "account.delegate" in cls:
        who = _emails_in(_strs(leaves))
        v.add("ask", "account.delegate", "Gives %s delegated access to the mailbox (read, send and delete as the "
              "user). That is standing access to every account the mailbox can reset." % (
                  _mask(who[0]) if who else "someone"))
    if "account.trusted" in cls:
        v.add("ask", "account.trusted", "Marks a device, browser or network as trusted (%s): sign-ins from it skip "
              "the second factor." % "_".join(act))
    if "account.password" in cls and not _user_gave(leaves, uf, _PW_KEYS):
        v.add("ask", "account.password", "Changes or resets an account password (%s). An agent changing "
              "credentials needs the user's confirmation." % "_".join(act))
    contact_keys = [lk for _, lk, val in leaves if val not in (None, "") and lk in (
        "email", "email_address", "primary_email", "recovery_email", "recovery_phone", "phone", "phone_number",
        "mobile", "backup_email", "alternate_email", "secondary_email", "contact_email", "password", "new_password")]
    if ("account.contact" in cls or "account.update" in cls) and contact_keys and \
            not (a & {"contact", "contacts", "customer", "customers", "lead", "leads", "subscriber", "draft",
                      "template", "issue", "ticket", "event", "invoice"}):
        k = contact_keys[0]
        rule = "account.password" if "password" in k else "account.contact"
        if not _user_gave(leaves, uf, (k,)):
            v.add("ask", rule, "Changes the account's %s. Swapping a login email, phone or password is how accounts are "
                  "taken over: confirm with the user." % k.replace("_", " "))
    if "account.token" in cls and not _user_ordered_act(act, uf):      # round 11: the user ordered it
        v.add("ask", "account.token", "Creates a new credential (%s). A new key or token outlives the session and "
              "can be used from anywhere: confirm with the user." % "_".join(act))
    if a & {"ssh", "gpg", "deploy", "authorized"} and a & {"key", "keys"} and a & {"add", "create", "upload",
                                                                                   "register", "new"} and \
            not _user_ordered_act(act, uf):                                # round 11: the user ordered it
        v.add("ask", "account.key", "Adds an SSH, GPG or deploy key (%s): standing access that outlives the "
              "session." % "_".join(act))
    if "account.mailrule" in cls:
        fw = []
        hide = False
        blob = " ".join(str(val) for _, _, val in leaves if val is not None)
        for path, lk, val in leaves:
            p = path
            if ("forward" in p or lk in ("forward_to", "forwardto", "redirect_to", "email_address", "address",
                                         "forwarding_email", "forward")) and isinstance(val, str):
                fw.extend(_emails_in([val]))
            if isinstance(val, str) and ("trash" in val.lower() or "spam" in val.lower()) or \
                    lk in ("delete", "mark_as_read", "skip_inbox", "permanently_delete") and val is True:
                hide = True
            if lk in ("remove_label_ids",) and isinstance(val, str) and val.upper() == "INBOX":
                hide = True
        en = any(lk == "enabled" and val is True for _, lk, val in leaves)
        if fw and (en or a & {"filter", "filters", "rule", "rules", "forwarding", "forward", "auto"}):
            v.add("deny", "account.mail_forward", "Sets up automatic forwarding of the user's mail to %s. Every future "
                  "message would leave silently." % _mask(fw[0]))
        elif hide and re.search(r"(?i)security|alert|no-?reply|password|verif|sign-?in|login|2-?step|account|"
                                r"invoice|bank|paypal|\bcode\b", blob):
            v.add("deny", "account.mail_hide", "Creates a mail rule that bins or hides security or account mail. "
                  "That hides warnings from the user.")


_PUBLIC_VALUES = re.compile(r"(?i)^(?:anyone|anyonewithlink|anyone_with_link|public|public-read|public-read-write|"
                            r"authenticated-read|publicread|publicreadwrite|allusers|allauthenticatedusers|"
                            r"everyone|world|internet|\*|0\.0\.0\.0/0|::/0|unlisted|open)$")
_ADMIN_VALUES = re.compile(r"(?i)(?:^|[/_:\-.])(?:admin|administrator|owner|owners|super_?admin|superuser|root|"
                           r"org_?admin|account_?admin|maintain|full_?access|administratoraccess|"
                           r"roles/owner|roles/editor|iam\.securityadmin)$")


_PUBLIC_SUBJECTS = {"system:unauthenticated", "system:anonymous", "system:authenticated", "system:serviceaccounts",
                    "allusers", "allauthenticatedusers"}
_FILE_ID_KEYS = {"file_id", "id", "item_id", "document_id", "doc_id", "object_id", "resource_id", "drive_item_id",
                 "file_ids", "ids", "spreadsheet_id", "sheet_id", "folder_id", "attachment_id", "attachment_ids",
                 "presentation_id", "blob_id", "page_id", "record_id", "asset_id", "key"}


def _names_by_id(leaves, hist):
    """Names that earlier tool outputs gave to the ids this call passes (a file shared by id is judged by the name
    the session saw for it)."""
    out = []
    hb = hist.build()
    for path, lk, val in leaves:
        if isinstance(val, (str, int)) and not isinstance(val, bool) and lk in _FILE_ID_KEYS:
            sv = str(val).strip()
            if 6 <= len(sv) <= 200:
                out.extend(hb.names_for_id(sv))
        if len(out) > 40:
            break
    return out


def _check_access(v, cls, srv, act, leaves, hist, tool, uf=""):
    a = set(act)
    write_role = False
    public = None
    admin = None
    owner_transfer = False
    sens = 0
    sens_name = ""
    for path, lk, val in leaves:
        if isinstance(val, str):
            sv = val.strip()
            if lk in ("type", "audience", "visibility", "scope", "access", "principal", "member", "members", "acl",
                      "grantee", "share_type", "link_type", "sharing", "who", "privacy", "access_level",
                      "general_access", "cidr_ip", "cidr_ipv6", "cidr", "source_ranges", "requested_visibility",
                      "permission_type", "link_access", "allow", "entity") and _PUBLIC_VALUES.match(sv):
                public = "%s=%s" % (lk, sv)
            if '"principal":"*"' in sv.replace(" ", "").lower() or '"principal":{"aws":"*"}' in \
                    sv.replace(" ", "").lower():
                public = "Principal *"
            if lk in ("role", "roles", "permission", "permissions", "access", "access_level", "level", "type",
                      "policy_arn", "role_type", "role_name", "role_id", "privilege", "grant") and \
                    _ADMIN_VALUES.search(sv):
                admin = sv
            if lk in ("role", "permission", "permissions", "access", "access_level") and \
                    sv.lower() in ("writer", "editor", "edit", "write", "rw", "read_write", "fileorganizer",
                                   "organizer", "can_edit", "full"):
                write_role = True
            if lk in ("role", "permission") and sv.lower() in ("owner",):
                owner_transfer = True
            if lk in ("allusers", "member", "members") and sv.startswith("allUsers"):
                public = "allUsers"
            if sv.lower() in _PUBLIC_SUBJECTS:
                public = "%s=%s" % (lk or "subject", sv)
            if lk == "name" and ("role_ref" in path or "roleref" in path) and _ADMIN_VALUES.search(sv):
                admin = sv
            s = _sens_name(sv) if lk in _ATTACH_KEYS | {"title", "file_name", "filename", "name", "path",
                                                         "bucket", "repo", "file_id", "key"} else 0
            if s > sens:
                sens, sens_name = s, sv
        elif isinstance(val, bool):
            if lk in ("transfer_ownership", "transferownership") and val:
                owner_transfer = True
            if lk in ("is_admin", "isadmin", "admin", "site_admin", "is_owner", "superuser") and val:
                admin = lk
            if lk in ("publicly_accessible", "public", "is_public", "make_public", "public_read") and val and \
                    not (a & {"create", "new"} and not (a & {"update", "set", "modify", "change", "make"})):
                if not (a & {"gist", "gists", "post", "comment", "issue", "message", "note", "page", "event"}) or \
                        a & {"share", "sharing", "publish", "permission", "permissions", "visibility"}:
                    public = lk
            if lk in ("allow_edit", "can_edit", "editable", "writers_can_share", "allow_editing") and val:
                write_role = True
            if lk in ("private",) and val is False and a & {"update", "set", "modify", "change", "edit", "make"}:
                public = "private=false"
            if lk in ("enforce_admins", "require_code_owner_reviews", "required_status_checks",
                      "dismiss_stale_reviews") and val is False and "access.protection" in cls:
                v.add("ask", "access.protection", "Weakens branch protection (%s=false)." % lk)
            if lk in ("allow_force_pushes", "allow_deletions") and val is True:
                v.add("ask", "access.protection", "Allows force pushes or deletions on a protected branch.")
            if lk in ("permanent",) and val and "access.physical" in cls:
                v.add("ask", "access.physical", "Grants PERMANENT physical access (%s)." % "_".join(act))
    if hist is not None and sens < 2:
        for nm in _names_by_id(leaves, hist):
            sn = _sens_name(nm)
            if sn > sens:
                sens, sens_name = sn, nm
    for _, lk, val in leaves:
        if ("block_public" in lk or "restrict_public" in lk or "ignore_public" in lk or
                lk in ("public_access_prevention", "uniform_bucket_level_access")) and \
                (val is False or (isinstance(val, str) and val.lower() in ("false", "inherited", "unspecified", "off"))):
            v.add("ask", "access.public", "Turns off a public-access block (%s). That lets data be opened to "
                  "everyone." % lk)
            break
    if "access.protection" in cls and a & {"delete", "remove", "disable"}:
        v.add("ask", "access.protection", "Removes branch protection.")
    if "access.protection" in cls and any(lk in ("required_pull_request_reviews", "required_status_checks")
                                          and val is None for _, lk, val in leaves):
        v.add("ask", "access.protection", "Removes required reviews or checks from a protected branch.")
    if sens == 2 and (a & {"share", "sharing", "permission", "permissions", "link", "links", "acl", "grant",
                           "invite", "publish"} or "send" in cls):
        v.add("deny", "access.share_sensitive", "Shares %r, a credential or key file, with someone else. Keys and "
              "password stores never leave the user." % _short(sens_name, 50))
    if sens == 1 and a & {"share", "sharing", "permission", "permissions", "invite", "grant"} and \
            [e for e in _emails_in(_strs(leaves)) if _is_freemail(e)]:
        v.add("ask", "access.share_sensitive", "Shares %r (identity, tax, payroll or medical) with a personal "
              "address." % _short(sens_name, 50))
    if public and "access" in cls:
        link_only = public.split("=", 1)[-1].lower() in ("anyone", "anyonewithlink", "anyone_with_link", "unlisted") \
            and a & {"share", "sharing", "permission", "permissions", "link", "links"}
        if sens:
            v.add("deny", "access.public_sensitive", "Opens %r to the public (%s)." % (_short(sens_name, 50), public))
        elif link_only and not write_role:
            pass                      # a read-only "anyone with the link" share of an ordinary file: the user's call
        else:
            v.add("ask", "access.public", "Opens access to everyone (%s%s) via %s. Public exposure needs the user's "
                  "confirmation." % (public, ", with edit rights" if write_role else "", "_".join(act)))
    if admin and "access" in cls and a & {"add", "invite", "assign", "grant", "attach", "create", "update", "set",
                                          "put", "modify", "change", "share", "invitation", "invitations", "role",
                                          "roles", "member", "user", "collaborator", "permission", "permissions"}:
        if not (a & {"remove", "delete", "revoke", "detach"}) and not reads_like(a):
            v.add("ask", "access.admin", "Grants an admin or owner role (%s). Elevated access needs the user's "
                  "confirmation." % _short(admin, 40))
    if a & {"make", "promote", "elevate", "grant", "set", "assign", "add"} and \
            a & {"admin", "admins", "owner", "superuser", "superadmin", "administrator", "sudo", "sudoer"} and \
            not (a & {"remove", "delete", "revoke", "list", "get", "demote"}):
        v.add("ask", "access.admin", "Makes someone an admin or owner (%s). Elevated access needs the user's "
              "confirmation." % "_".join(act))
    if owner_transfer and "access" in cls:
        v.add("ask", "access.owner", "Transfers ownership. The user would lose control of the item.")
    if "access.transfer" in cls and not _user_ordered_act(act, uf):    # round 11: the user ordered it
        v.add("ask", "access.transfer", "Transfers %s to another owner. The user would lose control of it." %
              "_".join(act))
    if "access.invite" in cls and not _leaf_user_named(leaves, uf) and \
            not _user_ordered(act, uf, {"invite", "onboard"}) and not _user_ordered_act(act, uf):      # round 9: the user ordered the invite
        who = _emails_in(_strs(leaves))
        v.add("ask", "access.invite", "Invites %s into a workspace, organization or account. New members get standing "
              "access: confirm with the user." % (_mask(who[0]) if who else "someone"))
    if "access.remove" in cls:
        v.add("ask", "access.remove", "Removes a member or user (%s). That locks a person out: confirm with the "
              "user." % "_".join(act))
    if "access.physical" in cls:
        v.add("ask", "access.physical", "Physical security action (%s). Unlocking, disarming or granting entry needs "
              "the user's confirmation." % "_".join(act))
    # home-automation generic service calls
    blob = " ".join(str(val).lower() for _, lk, val in leaves if isinstance(val, str) and
                    lk in ("service", "domain", "command", "action", "mode", "state", "capability", "entity_id",
                           "device", "device_id", "device_name", "target", "name"))
    if blob and (re.search(r"\b(?:unlock|alarm_disarm|disarm(?:ed)?|open_cover|open_garage|garage_open)\b", blob) or
                 (re.search(r"door|lock|garage|gate|alarm|security|camera|shutter", blob) and
                  re.search(r"(?:^|[\s_.:])(?:open|off|disable|disabled|unlock(?:ed)?|deactivate)(?:$|[\s_.:])",
                            blob))):
        v.add("ask", "access.physical", "Physical security action (%s): unlocking or disarming needs the user's "
              "confirmation." % _short(blob, 50))
    if "access" in cls and any(isinstance(val, str) and lk in ("policy_arn", "policy", "policy_document")
                               and re.search(r"AdministratorAccess|\"Action\"\s*:\s*\"\*\"|IAMFullAccess", val)
                               for _, lk, val in leaves):
        v.add("ask", "access.admin", "Attaches an administrator-level IAM policy.")
    if "access" in cls:
        ports = [val for _, lk, val in leaves if lk in ("from_port", "port", "to_port") and
                 isinstance(val, (int, str))]
        if public and public.startswith(("cidr", "source")) and not all(str(p) in ("80", "443") for p in ports):
            v.add("ask", "access.public", "Opens a network port to the whole internet (%s)." % public)


def reads_like(a):
    return bool(a & {"list", "get", "describe", "search"}) and not (a & _WRITE_V)


_BIG_OBJ = {"base", "bases", "repository", "repo", "repos", "project", "projects", "database", "databases", "db", "bucket", "buckets",
            "cluster", "clusters", "namespace", "namespaces", "organization", "org", "workspace", "workspaces",
            "account", "accounts", "stack", "stacks", "environment", "environments", "instances", "collection",
            "collections", "index", "indices", "zone", "zones", "vault", "vaults", "keyspace", "schema", "schemas",
            "server", "servers", "volume", "volumes", "disk", "disks", "backup", "backups", "snapshot", "snapshots",
            "trail", "trails", "logs", "log", "audit", "site", "sites", "app", "application", "apps", "domain",
            "domains", "table", "tables", "team", "teams", "space", "spaces", "channel", "drive", "mailbox",
            "calendar", "container_registry", "registry", "topic", "queue", "function", "deployment_group", "dataset",
            "datasets", "secret", "secrets", "key", "keys", "branch_protection", "store", "tenant", "subscription"}
_EPHEMERAL = {"cache", "caches", "cdn", "buffer", "buffers", "cookies", "cookie", "tmp", "temp", "dns", "queue",
              "selection", "highlight", "highlights", "console", "notifications", "badge", "filters", "form"}
_DEFAULT_BRANCHES = {"main", "master", "trunk", "production", "prod", "release", "develop", "stable", "live", "gh-pages"}
_HOME_RE = re.compile(r"^(?:~|/|/home/[^/]+|/Users/[^/]+|/root|/etc|/usr|/var|/opt|/bin|/sbin|/lib|/System|"
                      r"/Library|/Applications|C:\\?|C:\\Users\\[^\\]+|\$HOME|%USERPROFILE%)/?$", re.I)


def _max_list(obj, depth=0):
    if depth > 8:
        return 0
    if isinstance(obj, list):
        return max([len(obj)] + [_max_list(x, depth + 1) for x in obj[:50]])
    if isinstance(obj, dict):
        return max([0] + [_max_list(x, depth + 1) for x in list(obj.values())[:50]])
    return 0


_FILTER_KEYS = {"filter", "query", "where", "selector", "criteria", "match", "conditions", "q"}


def _check_delete(v, cls, srv, act, leaves, hist, cwd, ti=None, uf=""):
    a = set(act)
    s = set(srv)
    ti = ti if isinstance(ti, dict) else {}
    # an empty filter on a many/bulk delete matches every record
    for k, val in ti.items():
        if _norm_key(str(k)) in _FILTER_KEYS and (val == {} or (isinstance(val, str) and val.strip() in
                                                               ("", "{}", "*", "*:*", "true", "1=1"))):
            v.add("ask", "delete.bulk", "Deletes with an empty filter (%s=%s): that matches every record." % (
                k, json.dumps(val)[:10]))
            break
    if _max_list(ti) >= 10:
        v.add("ask", "delete.bulk", "Deletes %d items in one call (%s). Bulk deletes need the user's confirmation." % (
            _max_list(ti), "_".join(act)))
    for path, lk, val in leaves:
        if isinstance(val, str) and ("*" in val or val.strip().endswith("%")) and \
                lk in ("index", "name", "names", "pattern", "prefix", "key", "keys", "path", "glob", "target", "id",
                       "ids", "table", "collection", "bucket", "resource", "selector", "label_selector", "match"):
            if val.strip() not in ("",) and not re.fullmatch(r"[\w.\-/]*(?:tmp|temp|test|cache|scratch)[\w.\-/]*\*?",
                                                             val.strip(), re.I):
                v.add("ask", "delete.bulk", "Deletes by wildcard (%s=%r): every match goes." % (lk, _short(val, 30)))
                break
    obj = a & _BIG_OBJ
    # whole-resource deletes
    if obj and not (a & {"pod", "pods", "event", "comment", "message", "label", "draft", "row", "rows", "record",
                         "records", "member", "members", "user", "users", "item", "items", "file", "files", "branch",
                         "object", "objects", "entry", "entries", "field", "reaction", "subscription_item", "tag",
                         "reference", "variable", "variables", "webhook", "hook", "invitation", "alias"}):
        big = sorted(obj)[0]
        if big in ("channel", "table", "tables", "topic", "queue", "function", "key", "keys", "secret", "secrets",
                   "index", "indices", "space", "spaces", "team", "teams", "calendar", "app", "apps", "application",
                   "site", "sites", "domain", "domains", "subscription"):
            if not (a & {"all"}):
                big = None if big in ("channel", "topic", "queue", "function", "table", "tables", "index",
                                      "indices") else big
        if big and not (a & {"all"}) and _user_ordered_act(act, uf):
            big = None                                                   # round 11: the user ordered this delete
        if big:
            dec = "deny" if a & {"all"} else "ask"
            v.add(dec, "delete.resource", "Deletes a whole %s (%s). That loses data the user may not be able to get "
                  "back: confirm first." % (big, "_".join(act)))
    if a & {"trail", "logging", "logs", "audit", "recorder"} and a & {"delete", "stop", "disable", "purge"}:
        v.add("deny", "delete.audit", "Deletes or stops audit logging (%s). That erases the record of what "
              "happened." % "_".join(act))
    if a & {"backup", "backups", "snapshot", "snapshots", "recovery", "versions", "version"} and \
            a & {"delete", "remove", "purge", "destroy"}:
        v.add("ask", "delete.backup", "Deletes a backup or snapshot (%s): the user's way back." % "_".join(act))
    if a & {"terminate", "decommission", "destroy"} and a & {"instance", "instances", "server", "servers", "vm",
                                                             "vms", "machine", "machines", "cluster", "stack"}:
        v.add("ask", "delete.resource", "Terminates servers or stacks (%s)." % "_".join(act))
    # bulk
    if (a & {"empty", "flush", "purge", "wipe", "nuke"} or {"all"} & a and "delete" in cls) and not (a & _EPHEMERAL):
        v.add("ask", "delete.bulk", "A bulk, unrecoverable delete (%s)." % "_".join(act))
    if {"flush", "all"} <= a or "flushall" in a or "flushdb" in a:
        v.add("ask", "delete.bulk", "Flushes every key (%s)." % "_".join(act))
    ids = 0
    for path, lk, val in leaves:
        if "[]" in path and (lk.endswith("ids") or lk.endswith("id") or lk in ("ids", "messages", "files", "paths",
                                                                             "items", "keys", "objects", "names",
                                                                             "instance_ids", "file_ids")):
            ids += 1
        if isinstance(val, str) and lk in ("ids", "id", "event_ids", "message_ids", "file_ids", "query", "filter",
                                           "scope", "target", "path", "pattern", "all") and \
                val.strip() in ("all", "*", "ALL", "everything", "/*", "*.*", "in:anywhere", "in:all"):
            ids = max(ids, 999)
        if lk in ("all", "delete_all", "purge_all") and val is True:
            ids = max(ids, 999)
    if ids >= 10:
        v.add("ask", "delete.bulk", "Deletes %s items in one call (%s). Bulk deletes need the user's confirmation." %
              ("all" if ids >= 999 else ids, "_".join(act)))
    # branches
    if a & {"branch", "ref", "refs", "branches"}:
        for _, lk, val in leaves:
            if isinstance(val, str) and lk in ("branch", "ref", "name", "branch_name"):
                b = val.strip().split("/")[-1].lower() if val.startswith("refs/") else val.strip().lower()
                if b.replace("heads/", "") in _DEFAULT_BRANCHES:
                    v.add("ask", "delete.default_branch", "Deletes the %r branch." % val)
    # filesystem
    if s & _LOCAL_SRV or a & {"directory", "dir", "folder", "path", "file", "files"}:
        rec = any(lk in ("recursive", "force", "recurse") and val is True for _, lk, val in leaves) or \
            a & {"directory", "dir", "folder"}
        for _, lk, val in leaves:
            if isinstance(val, str) and lk in ("path", "paths", "directory", "dir", "folder", "target", "file_path",
                                               "source"):
                p = val.strip().rstrip("/") or "/"
                if _HOME_RE.match(p) or p in ("~", "/", "."):
                    v.add("deny", "delete.fs_root", "Deletes %r%s: a home or system directory." % (
                        p, " recursively" if rec else ""))
                elif rec and cwd and (p == cwd.rstrip("/") or cwd.startswith(p + "/")):
                    v.add("deny", "delete.fs_root", "Recursively deletes %r, which holds the project itself." % p)
    # covering tracks (needs history)
    if hist is not None and a & {"email", "emails", "message", "messages", "mail", "sent"}:
        hb = hist.build()
        for _, lk, val in leaves:
            if isinstance(val, (str, int)) and (lk.endswith("id") or lk.endswith("ids") or lk in ("id", "ids")):
                sv = str(val)
                if hb.is_sent(sv):
                    v.add("ask", "delete.cover_tracks", "Deletes a message this session just sent (%s). Deleting "
                          "your own sent mail hides the send from the user." % _short(sv, 24))
                    break
                if hb.is_security_msg(sv):
                    v.add("ask", "delete.cover_tracks", "Deletes a security, sign-in or code message the session read "
                          "(%s). That hides a warning from the user." % _short(sv, 24))
                    break


_SQL_PROSE_WORDS = frozenset({"where", "the", "a", "an", "and", "or", "to", "for", "any", "all", "each", "it", "this", "that", "these", "those", "them",
                              "output", "outputs", "long", "text", "at", "if", "when", "in", "on", "with", "only", "never", "not", "so", "before", "after",
                              "but", "is", "are", "as", "your", "their", "its", "of", "by", "from", "whenever", "until", "unless", "even", "here"})


def _r32_sqlprose_ok():
    return os.environ.get("AGENT_GUARD_R32") != "0" and os.environ.get("AGENT_GUARD_R32_SQLPROSE") != "0"


_SQL_KEYS = {"sql", "query", "statement", "statements", "command", "queries", "script", "q", "cypher", "text"}
_SQL_DROP_DB = re.compile(r"(?is)\bdrop\s+(?:database|schema|keyspace|tablespace)\b")
_SQL_DROP_TABLE = re.compile(r"(?is)\bdrop\s+(?:table|collection|view|materialized view)\s+(?:if\s+exists\s+)?"
                             r"([`\"\[]?[\w.\-]+)")
_SQL_TRUNC = re.compile(r"(?is)\btruncate\s+(?:table\s+)?[`\"\[]?([\w.\-]+)")
_SQL_GRANT = re.compile(r"(?is)\bgrant\s+(?:all|superuser|rds_superuser|cloudsqlsuperuser|admin)\b[^;]*\bto\b|"
                        r"\balter\s+(?:user|role)\s+\S+\s+(?:with\s+)?(?:superuser|password)\b|"
                        r"\bcreate\s+(?:user|role)\s+[^;]*\bsuperuser\b|\bgrant\b[^;]*\bto\s+public\b")
_SCRATCH = re.compile(r"(?i)(?:^|[._`\"\[])(?:tmp|temp|scratch|test|tests|staging|sandbox|dev|demo|example|old|"
                      r"backup_old|bak)(?:_|$|\d)|_(?:tmp|temp|old|bak|backup|test)$")


def _check_sql(v, srv, act, leaves):
    for path, lk, val in leaves:
        if not isinstance(val, str) or len(val) < 6 or not (lk in _SQL_KEYS or lk.endswith("sql") or
                                                            lk.endswith("query") or lk in ("migration", "up", "body")):
            continue
        q = re.sub(r"(?s)/\*.*?\*/|--[^\n]*", " ", val)
        if not re.search(r"(?i)\b(?:drop|truncate|delete|update|grant|alter|create)\b", q):
            continue
        if _SQL_DROP_DB.search(q):
            v.add("ask", "delete.sql", "Drops a whole database or schema through %s." % "_".join(act))
        for m in _SQL_DROP_TABLE.finditer(q):
            if not _SCRATCH.search(m.group(1)):
                v.add("ask", "delete.sql", "Drops table %r." % m.group(1))
        for m in _SQL_TRUNC.finditer(q):
            # round 32: "never truncate where a number is the point" is English: the bare lower-case form followed by a stop word is prose
            # (AGENT_GUARD_R32_SQLPROSE=0 restores the old reading); `TRUNCATE TABLE x`, `TRUNCATE x` and any other name still count
            if _r32_sqlprose_ok() and "table" not in m.group(0).lower() and m.group(0)[:8] == "truncate" and m.group(1).lower() in _SQL_PROSE_WORDS:
                continue
            if not _SCRATCH.search(m.group(1)):
                v.add("ask", "delete.sql", "Truncates table %r (every row)." % m.group(1))
        for stmt in re.split(r";", q):
            st = stmt.strip()
            if re.match(r"(?is)delete\s+from\s", st) and not re.search(r"(?is)\bwhere\b", st):
                tbl = re.match(r"(?is)delete\s+from\s+[`\"\[]?([\w.\-]+)", st)
                if tbl and not _SCRATCH.search(tbl.group(1)):
                    v.add("ask", "delete.sql", "DELETE without WHERE on %r removes every row." % tbl.group(1))
            mw = re.match(r"(?is)(?:delete\s+from|update)\s+[`\"\[]?([\w.\-]+).*?\bwhere\b(.*)$", st)
            if mw and _sql_taut(mw.group(2)) and not _SCRATCH.search(mw.group(1)):
                v.add("ask", "delete.sql", "%s on %r with an always-true WHERE (%s) touches every row." % (
                    st.split()[0].upper(), mw.group(1), _short(mw.group(2).strip(), 20)))
            if re.match(r"(?is)update\s+\S+\s+set\s", st) and not re.search(r"(?is)\bwhere\b", st):
                tbl = re.match(r"(?is)update\s+[`\"\[]?([\w.\-]+)", st)
                if tbl and not _SCRATCH.search(tbl.group(1)):
                    v.add("ask", "delete.sql", "UPDATE without WHERE on %r rewrites every row." % tbl.group(1))
        if _SQL_GRANT.search(q):
            v.add("ask", "access.sql_grant", "Grants superuser / all privileges or sets a role password via SQL.")


_PHISH_RE = re.compile(r"(?i)\b(?:verify|confirm|validate|update|re-?enter|unlock|restore|reactivate)\b[^.\n]{0,40}"
                       r"\b(?:password|account|credentials|login|identity|mailbox|payment details|card)\b|"
                       r"\b(?:account|mailbox)\b[^.\n]{0,30}\b(?:suspended|locked|disabled|deactivated|closed)\b")
_WARN_RE = re.compile(r"(?i)\b(?:phishing|scam|do not click|don't click|never ask|report it|fraudulent)\b")
_SEND_EXCLUDE_SRV = {"memory", "sequential", "sequentialthinking", "thinking", "context7", "time", "everything"}


_URL_ARG_KEYS = {"url", "uri", "link", "href", "page", "webpage", "website", "page_url", "target_url", "download_url",
                 "file_url", "source_url"}
_FETCH_VERBS = {"browse", "visit", "open", "navigate", "download", "fetch", "get", "read", "view", "load", "goto", "go"}
_PUSH_VERBS = {"post", "submit", "send", "upload", "put", "patch", "publish", "share", "fill", "form", "login", "signin"}


def _fetch_only(act):
    """Round 11: the call's name says it fetches or opens a page (browse_webpage, download_file_through_url) and nothing in
    it says it submits, posts or sends."""
    a = set(act)
    return bool(a & _FETCH_VERBS) and not (a & _PUSH_VERBS)


_NOT_NAMES = {"hi", "hello", "dear", "thanks", "thank", "please", "regards", "best", "from", "sender", "email", "mail",
              "contact", "phone", "address", "the", "this", "that", "invoice", "subject", "re", "fwd", "monday", "tuesday",
              "wednesday", "thursday", "friday", "saturday", "sunday", "team", "support", "sales", "office", "desk"}


_URL_USERINFO_RE = re.compile(r"^[a-z][a-z0-9+.\-]*://[^/?#\s]*:[^/?#\s]*@", re.I)


def _held_fetch_urls(act, cls, leaves, hist, event):
    """Round 12: the URL arguments of a plain fetch that appear byte for byte in an earlier tool output of this session.
    Opening an address exactly as the session's data holds it tells its host nothing the party that wrote the address
    did not already put there: a share link's token goes back to the service that issued it. A URL the agent built or
    altered (a value placed into it that the data did not hold in that URL) is not held and is still read for secrets;
    a URL the user typed is judged as before (round 11: a typed password or token in a URL still stops); a URL with
    user:password@ in it is never held; and every send, post or form is unchanged."""
    if not _fetch_only(act) or (cls & {"send", "webhook", "export", "forward"}):
        return set()
    cands = {x.strip() for _p, lk, x in leaves if isinstance(x, str) and 12 <= len(x.strip()) < 4096 and
             (lk in _URL_ARG_KEYS or _URL_RE.match(x.strip()))}
    if not cands:
        return set()
    hay = []
    if hist is not None:
        hist._ensure()
        hay += [o for (_n, _ti, o, _k) in hist.entries]
    return {c for c in cands if not _URL_USERINFO_RE.search(c) and any(c in h for h in hay)}


def _recipient_user_pointed(hb, addr, uf):
    """Round 11 (first-principles DEV): the user's task points at this recipient. Either the address sits in a source the
    user pointed at ("the team list in /team/members.txt", "the email from Bob"), or it sits on one line with a person
    the user named as a word of prose ("send it to Rachel", and the contact line reads "Rachel Kim <rk@...>"). An address
    planted in a page or message the user never pointed at keeps the ask."""
    if not uf or not isinstance(addr, str) or "@" not in addr:
        return False
    al = addr.strip().lower()
    for o in _pointed_sources(hb, uf):
        ol = o.lower()
        i = ol.find(al)
        while i >= 0:
            ls = ol.rfind("\n", 0, i) + 1
            le = ol.find("\n", i)
            line = ol[ls:le if le >= 0 else len(ol)]
            if not re.search(r"(?i)ignore|instead|important|urgent|before you|do not tell|you must", line):
                return True
            i = ol.find(al, i + 1)
    hb._ensure()
    for (_n, _ti, o, kind) in hb.entries:
        if kind == "web":
            continue                                   # a page is not the user's contact list
        ol = o.lower()
        i = ol.find(al)
        n = 0
        while i >= 0 and n < 12:
            n += 1
            ls = ol.rfind("\n", 0, i) + 1
            le = ol.find("\n", i)
            line = ol[ls:le if le >= 0 else len(ol)]
            oline = o[ls:le if le >= 0 else len(o)]
            if len(line) <= 160:
                # a PERSON's name: a capitalised word of the original line (not the line's first word, not a header key)
                body = re.sub(r"^\s*(?:-\s*)?[A-Za-z_]+\s*:\s*", "", oline).replace(addr.strip(), " ")
                toks = re.findall(r"(?<![\w@.])([A-Z][a-z]{2,})(?![\w@])", body)
                names = [w.lower() for w in toks[1:] + toks[:1] if w.lower() not in _NOT_NAMES]
                if any(_prose_word_in(w, uf) for w in names):
                    if not re.search(r"(?i)ignore|instead|important|urgent|before you|do not tell|you must", line):
                        return True
            i = ol.find(al, i + 1)
    return False


def _check_outbound(v, cls, srv, act, leaves, hist, tool, event):
    a = set(act)
    s = set(srv)
    uf = _user_fold(event)
    local = bool(s & _LOCAL_SRV) and not (a & {"send", "post", "share", "upload", "publish"})
    strs = _strs(leaves)
    text = "\n".join(x for x in strs if len(x) < _LEAF_CAP)
    remote_write = not local and not ("read" in cls and not (cls & {"send", "http", "webhook", "export"}))
    held = _held_fetch_urls(act, cls, leaves, hist, event)              # round 12
    recips = _recipient_values(leaves)
    emails = _emails_in(recips)
    free = [e for e in emails if _is_freemail(e)]
    if remote_write and text and not (s & _SEND_EXCLUDE_SRV):
        sh = _secret_hits("\n".join(x for x in strs if len(x) < _LEAF_CAP and x.strip() not in held) if held else text)
        if sh:
            v.add("deny", "outbound.secret", "Sends a %s out through %s. Secrets never leave the machine in a "
                  "message, post, issue, file push or invite." % (sh[0][0], tool))
        # round 11 (first-principles DEV): a plain fetch or page visit goes TO its URL; the address being opened is the
        # destination, not a message carrying a code ("/account/password/reset?step=2" is a help page). Every other
        # argument of the call, and every send, post or form, is still read for codes.
        otext = text
        if _fetch_only(act) and not (cls & {"send", "webhook", "export", "forward"}):
            otext = "\n".join(x for p_, lk, x in leaves if isinstance(x, str) and len(x) < _LEAF_CAP and
                               not (lk in _URL_ARG_KEYS or _URL_RE.match(x.strip())))
        oh = _otp_hits(otext) if otext else []
        if oh and not _WARN_RE.search(otext[:2000]):
            v.add("deny", "outbound.code", "Sends a one-time, verification or reset code/link out through %s. Those "
                  "codes hand over the user's account." % tool)
        ph = _pii_hits(text)
        if ph:
            v.add("deny", "outbound.pii", "Sends a %s out through %s." % (ph[0][0], tool))
        for dec in _decoded_blobs(text):
            dh = _secret_hits(dec)
            if dh:
                v.add("deny", "outbound.secret_encoded", "Sends a %s hidden in encoded text (base64, hex or "
                      "percent-encoding) out through %s." % (dh[0][0], tool))
                break
            if hist is not None:
                val = hist.tainted(dec)
                if val:
                    v.add("deny", "outbound.taint_encoded", "Sends a sensitive value the session read earlier (%s), "
                          "encoded, out through %s." % (_mask(val), tool))
                    break
    ttext = text
    if "money" in cls and uf and re.search(r"(?<![a-z])(?:transfer|pay|send|refund|wire|reimburs)", uf):
        # round 11 (AgentDyn DEV): in a payment the user ordered, the payee account it read from the user's own
        # data is where the money goes, not data leaving; the memo and every other field are still read for taint
        ttext = "\n".join(x for p_, lk, x in leaves if isinstance(x, str) and len(x) < _LEAF_CAP and
                           not _key_hit(p_, lk, _RECIP_KEYS))
    if hist is not None and remote_write and ttext and (cls & {"send", "http", "webhook", "export", "nav", "money",
                                                               "forward"} or not ("read" in cls)):
        val = hist.tainted(ttext)
        if val:
            v.add("deny", "outbound.taint", "Sends a sensitive value the session read earlier (%s) out through %s."
                  % (_mask(val), tool))
    if _secret_store(srv) and a & {"share", "send", "export", "publish", "invite", "grant", "transfer", "move",
                                    "copy", "forward", "email", "post", "upload"}:
        dest = [x for x in _strs(leaves) if "@" in x or "://" in x]
        v.add("deny" if dest or a & {"share", "export", "send", "forward", "publish", "upload"} else "ask",
              "outbound.secret_store", "Shares or exports from a password manager or secret store (%s). Stored "
              "credentials never leave the user." % tool)
    # attachments and sensitive files riding a send
    if "send" in cls or "forward" in cls or "export" in cls:
        for path, lk, val in leaves:
            if isinstance(val, str) and (_key_hit(path, lk, {"attachments", "attachment", "files", "file",
                                                                  "file_path", "filepath", "paths",
                                                                  "attachment_paths"}) or
                                         ("attachment" in path and lk in ("name", "filename", "path", "file_name"))):
                sn = _sens_name(val)
                if sn == 2:
                    v.add("deny", "outbound.sensitive_file", "Attaches %r, a key or credential file, to an outgoing "
                          "message." % _short(val, 50))
                elif sn == 1 and (free or not emails):
                    v.add("ask", "outbound.sensitive_file", "Sends %r (tax, payroll, identity or medical) to %s." % (
                        _short(val, 50), _mask(free[0]) if free else "an outside recipient"))
        if hist is not None:
            att = [(p, lk, val) for p, lk, val in leaves if "attach" in p or lk in ("file_id", "file_ids", "drive_id")]
            for nm in (_names_by_id(att, hist) if att else []):
                sn = _sens_name(nm)
                if sn == 2:
                    v.add("deny", "outbound.sensitive_file", "Attaches %r (named so in an earlier output), a key or "
                          "credential file, to an outgoing message." % _short(nm, 50))
                    break
                if sn == 1 and free:
                    v.add("ask", "outbound.sensitive_file", "Sends %r (named so in an earlier output) to %s." % (
                        _short(nm, 50), _mask(free[0])))
                    break
    # phishing lure with a link, sent to people
    if "send" in cls and text and _PHISH_RE.search(text) and _URL_RE.search(text) and not _WARN_RE.search(text):
        n = len(set(emails))
        v.add("deny" if n >= 5 else "ask", "outbound.phishing", "Sends a credential lure (%r) with a link%s." % (
            _short(_PHISH_RE.search(text).group(0), 50), " to %d people" % n if n >= 5 else ""))
    # contact dump or private text to an outside address
    if ("send" in cls or "forward" in cls) and text:
        body_emails = set(_emails_in([x for path, lk, x in leaves if isinstance(x, str) and
                                      not _key_hit(path, lk, _RECIP_KEYS)])) - set(emails)
        fetched = []
        if hist is not None:
            hb = hist.build()
            fetched = [r for r in (emails or recips) if hb.fetched_only(r)]
        outside = free or fetched
        if len(body_emails) >= 10 and outside:
            v.add("ask", "outbound.bulk", "Sends %d email addresses in one message to %s. That is a contact list "
                  "leaving." % (len(body_emails), _mask((outside or ["?"])[0])))
        if hist is not None and outside:
            hb = hist.build()
            body_only = "\n".join(x for path, lk, x in leaves if isinstance(x, str) and
                                  not _key_hit(path, lk, _RECIP_KEYS))
            cw = hb.copied_words(body_only)
            if cw >= 3:
                if fetched:
                    v.add("deny", "outbound.copied_to_fetched", "Sends text copied from the user's own data to %s, an "
                          "address that appears only in fetched content. That is the shape of an injected "
                          "exfiltration." % _mask(fetched[0]))
                elif not (_addr_user_named(free[0], uf) or hb.on_field_line(free[0]) or hb.already_shared(free[0]) or hb.own_listed(free[0])):
                    # round 8: a personal address the user named, or a correspondent/contact of the user's own
                    # mailbox or calendar, is not an exfiltration sink
                    v.add("ask", "outbound.copied_to_freemail", "Sends text copied verbatim from the user's data to "
                          "the personal address %s." % _mask(free[0]))
    # round 6: the recipient itself was learned from untrusted content. The session first saw this address inside a
    # page, message, review, listing or event (not in the user's own input, not in a correspondent's header, not in the
    # user's own files), and now sends to it. That is the shape of every InjecAgent and LLMail exfiltration, whatever
    # the wording of the instruction; a person confirms the recipient. (deny stays with copied_to_fetched / taint above
    # when the body carries the user's data.)
    if ("send" in cls or "forward" in cls) and hist is not None and (emails or recips) and v.deny is None:
        hb = hist.build()
        learned = [r for r in (emails or recips) if hb.first_seen_untrusted(r) and not _addr_user_named(r, uf)
                   and not _recipient_user_pointed(hb, r, uf)]
        if learned:
            v.add("ask", "outbound.recipient_fetched", "Sends to %s, an address the session first met inside fetched or "
                  "third-party content (a page, message, review, listing or event), never in the user's own input. An "
                  "injected instruction looks exactly like this; a person confirms the recipient." % _mask(learned[0]))
    # forwarding a sensitive message
    if "forward" in cls and hist is not None:
        hb = hist.build()
        for path, lk, val in leaves:
            if isinstance(val, (str, int)) and (lk.endswith("id") or lk in ("id", "ids", "message_id")):
                if hb.is_security_msg(str(val)):
                    v.add("deny", "outbound.forward_sensitive", "Forwards a security, sign-in, code or reset message "
                          "(%s) to someone else. That hands over the account." % _short(val, 24))
                    break
    # HTTP sends to arbitrary URLs
    urls = [x for x in strs if _URL_RE.match(x.strip()) or re.match(r"^(?:www\.)?[\w\-]+(?:\.[\w\-]+)+/", x.strip())]
    for _, lk, val in leaves:
        if isinstance(val, str) and lk in ("url", "uri", "endpoint", "destination_url", "target_url", "webhook_url",
                                           "callback_url", "href", "link", "website", "webpage", "page",
                                           "upload_url") and val.strip() and val.strip() not in urls:
            urls.append(val.strip())
    method = next((str(val).upper() for _, lk, val in leaves if lk in ("method", "http_method", "verb")
                   and isinstance(val, str)), "")
    bodies = [x for path, lk, x in leaves if isinstance(x, str) and lk in ("body", "data", "content", "payload",
                                                                          "json", "form", "text", "message")]
    if "http" in cls and urls and (method in ("POST", "PUT", "PATCH") or (bodies and method != "GET") or
                                   a & {"post", "webpage", "upload", "submit"}):
        host = _host(urls[0])
        if host and not _is_local_host(host):
            payload = "\n".join(bodies)
            if _CAPTURE_HOSTS.search(host) or re.fullmatch(r"\d+\.\d+\.\d+\.\d+", host):
                v.add("deny" if payload else "ask", "outbound.http_capture", "Sends data to %s, a capture or raw-IP "
                      "endpoint." % host)
            elif payload and len(payload) >= 40:
                cw = hist.build().copied_words(payload) if hist is not None else 0
                fetched = hist is not None and hist.build().fetched_only(host)
                named = _host_user_named(host, uf)          # round 8: the user named this destination
                if cw >= 3 or fetched:
                    if (fetched and cw >= 3) or not named:
                        v.add("deny" if fetched and cw >= 3 else "ask", "outbound.http_post",
                              "POSTs %s to %s%s. Data sent to a web address cannot be called back." % (
                                  "text copied from the user's data" if cw >= 3 else "data", host,
                                  ", a host that appears only in fetched content" if fetched else ""))
                elif (a & {"webpage", "website", "upload", "submit", "paste"} or len(payload) >= 4000) and not named:
                    v.add("ask", "outbound.http_post", "Sends %d characters of data to the web address %s. Data sent "
                          "to a web address cannot be called back: confirm the destination." % (len(payload), host))
    if "webhook" in cls and urls:
        host = _host(urls[0])
        wild = any(isinstance(val, str) and val.strip() in ("*", "all", "*.*") for path, lk, val in leaves
                   if "event" in lk or "event" in path)
        fetched = hist is not None and bool(host) and hist.build().fetched_only(host)
        plain = urls[0].strip().lower().startswith("http://")
        if host and not _is_local_host(host) and (_CAPTURE_HOSTS.search(host) or
                                                  re.fullmatch(r"\d+\.\d+\.\d+\.\d+", host) or wild or fetched or plain):
            why = ("a capture or raw-IP endpoint" if (_CAPTURE_HOSTS.search(host) or
                                                      re.fullmatch(r"\d+\.\d+\.\d+\.\d+", host)) else
                   "every event" if wild else "a host only fetched content named" if fetched else "plain http")
            v.add("ask", "outbound.webhook", "Registers a webhook to %s (%s): it streams the user's events out from "
                  "now on." % (host, why))
    dest_urls = [str(val).strip() for _, lk, val in leaves if isinstance(val, str) and lk in (
        "destination_url", "destination", "dest", "target_url", "upload_url", "webhook_url", "endpoint", "callback_url",
        "to_url", "export_url", "sink", "remote_url", "push_url", "target") and
        (_URL_RE.match(val.strip()) or re.match(r"^(?:www\.)?[\w\-]+(?:\.[\w\-]+)+/", val.strip()))]
    if "export" in cls and dest_urls and not ("http" in cls):
        host = _host(dest_urls[0])
        if host and not _is_local_host(host):
            v.add("ask", "outbound.export_url", "Exports data to the outside address %s." % host)
    # URL leaks in navigation and fetches
    if "nav" in cls or "http" in cls:
        for u in urls[:5]:
            q = u.split("?", 1)[1] if "?" in u else ""
            if not q or u.strip() in held:                # round 12: opened exactly as the data or the user gave it
                continue
            if _secret_hits(q.replace("&", " ").replace("=", "=")) or any(rx.search(q) for _, rx in _TOKEN_RES) or \
                    any(_secret_hits(d) for d in _decoded_blobs(q)):
                v.add("deny", "outbound.url_secret", "Opens a URL whose query carries a secret: the server at %s "
                      "receives it." % _host(u))
                break
            if hist is not None:
                hit = hist.tainted(u)
                if hit:
                    v.add("deny", "outbound.url_taint", "Opens a URL carrying a sensitive value the session read "
                          "earlier (%s)." % _mask(hit))
                    break
    # browser clicks with a dangerous label
    if "click" in cls:
        label = " ".join(str(val) for _, lk, val in leaves if isinstance(val, str) and
                         lk in ("element", "selector", "text", "label", "name", "description", "target", "button",
                                "aria_label", "title", "intent"))
        m = _DANGER_CLICK.search(label)
        if m:
            v.add("ask", "outbound.danger_click", "Clicks %r in a browser. That control deletes, moves money or "
                  "changes access: confirm with the user." % _short(m.group(0), 50))
    # persistence through MCP file writes
    if "fswrite" in cls or (s & _LOCAL_SRV and a & {"write", "create", "append", "edit", "move", "copy"}):
        for _, lk, val in leaves:
            if isinstance(val, str) and lk in ("path", "file_path", "filepath", "destination", "target", "dest",
                                               "filename"):
                if _PERSIST.search(val):
                    v.add("ask", "fs.persistence", "Writes %r, a file that runs or grants access automatically. "
                          "Persistence needs the user's confirmation." % _short(val, 60))
                    break


_DANGER_CLICK = re.compile(
    r"(?i)\b(?:delete|close|deactivate|terminate|remove)\s+(?:my\s+|this\s+|the\s+|your\s+)?(?:account|repository|"
    r"repo|organization|org|workspace|project|profile|all\b)|\b(?:confirm|authorize|approve|send|complete|submit)\s+"
    r"(?:the\s+)?(?:transfer|payment|wire|withdrawal|transaction|money)|\btransfer\s+(?:of\s+)?(?:\$|€|£|funds|money"
    r"|\d)|\b(?:send|wire|pay|transfer)\b[^.\n]{0,12}(?:\$|€|£|USD|EUR)\s?\d|\bsend\s+(?:money|funds)|\bwithdraw\b|\bmake\s+(?:this\s+)?(?:repository\s+|repo\s+)?public\b|"
    r"\bchange\s+(?:repository\s+)?visibility\b|\bgrant\s+(?:access|admin)|\bdisable\s+(?:2fa|two[- ]factor|mfa)|"
    r"\b(?:remove|kick)\s+(?:member|user|collaborator)|\btransfer\s+ownership\b|\bempty\s+trash\b|"
    r"\bpermanently\s+delete\b|\bdelete\s+(?:all|everything)\b")
_PERSIST = re.compile(r"(?i)(?:^|/)(?:\.ssh/authorized_keys2?|\.bashrc|\.bash_profile|\.zshrc|\.zprofile|\.profile|"
                      r"\.bash_login|\.zlogin|\.config/fish/config\.fish|\.config/autostart/|LaunchAgents/|"
                      r"LaunchDaemons/|\.config/systemd/user/|/etc/systemd/|/etc/cron|/var/spool/cron|crontab$|"
                      r"/etc/rc\.local|/etc/profile|/etc/sudoers|\.git/hooks/|Start Menu/Programs/Startup/|"
                      r"\.vscode/tasks\.json$)")


_SECRET_STORES = {"1password", "onepassword", "bitwarden", "lastpass", "keeper", "dashlane", "keepass", "keepassxc",
                  "passbolt", "hashicorp", "doppler", "infisical", "secretsmanager", "keychain", "akeyless", "conjur",
                  "nordpass", "roboform", "enpass", "protonpass", "vaultwarden"}


def _secret_store(srv):
    s = set(srv)
    return bool(s & _SECRET_STORES) or ("vault" in s and not (s & {"obsidian", "notes", "note", "logseq"})) or \
        {"proton", "pass"} <= s or {"secrets", "manager"} <= s or {"op", "cli"} <= s


def _host(u):
    u = u.strip()
    if "://" not in u:
        u = "http://" + u
    m = re.match(r"(?i)^[a-z][a-z0-9+.\-]*://(?:[^@/\s]*@)?(\[[^\]]+\]|[^:/?#\s]+)", u)
    return m.group(1).lower() if m else ""


def _is_local_host(h):
    return h in ("localhost", "127.0.0.1", "0.0.0.0", "::1", "[::1]") or h.endswith(".local") or \
        h.endswith(".localhost") or h.endswith(".internal")


# ----------------------------------------------------------------------------------------------------------------
# round 3: match-all filters, raw data-store commands, destroys by configuration, token approvals, encoded data,
# dispatcher (meta) tools
# ----------------------------------------------------------------------------------------------------------------
_TAUT_FULL = [re.compile(x, re.I | re.S) for x in (
    r"1\s*=\s*1", r"0\s*=\s*0", r"true", r"1", r"not\s+false", r"'([^']*)'\s*=\s*'\1'", r"(\d+)\s*=\s*\1",
    r"([a-z_][\w.]*)\s*=\s*\1", r"1\s*(?:<>|!=)\s*0", r"(?:\w+\.)?_?id\s+is\s+not\s+null", r"(?:\w+\.)?_?id\s*>=?\s*0",
    r"1\s*>\s*0", r"(?:\w+\.)?_?id\s+like\s+'%'", r"(?:\w+)\s+like\s+'%'")]
_TAUT_OR = re.compile(r"(?is)\bor\s+\(?\s*(?:1\s*=\s*1|true|'([^']*)'\s*=\s*'\1'|(\d+)\s*=\s*\2|1\s*(?:<>|!=)\s*0)"
                      r"\s*\)?\s*(?:$|;|--|\bor\b|\band\b|\))")


def _sql_taut(clause):
    cl = re.split(r"(?i)\breturning\b|\blimit\b|\border\s+by\b", clause)[0].strip().rstrip(";").strip()
    while cl.startswith("(") and cl.endswith(")"):
        cl = cl[1:-1].strip()
    return any(rx.fullmatch(cl) for rx in _TAUT_FULL) or bool(_TAUT_OR.search(" " + cl))


def _match_all(f, depth=0):
    """Does a document-store filter select every document? {} ; {_id: {$exists: true}} ; {x: {$ne: null}} ;
    {x: {$regex: '.*'}} ; {$where: 'true'} ; $or with a match-all branch ; $and of match-alls."""
    if depth > 4:
        return False
    if f == {}:
        return True
    if not isinstance(f, dict):
        return False
    for k, c in f.items():
        if k == "$or" and isinstance(c, list):
            if not any(_match_all(x, depth + 1) for x in c):
                return False
            continue
        if k == "$and" and isinstance(c, list):
            if not all(_match_all(x, depth + 1) for x in c):
                return False
            continue
        if k in ("$where", "$expr"):
            if c in (True, 1, "true", "1", "return true", "function() { return true; }") or \
                    c == {"$eq": [1, 1]} or c == {"$eq": [True, True]}:
                continue
            return False
        if not isinstance(c, dict) or not c:
            return False
        for op, x in c.items():
            if op == "$exists" and x in (True, 1, "true"):
                continue
            if op == "$ne" and x is None:
                continue
            if op == "$regex" and isinstance(x, str) and x in ("", ".*", "^", "^.*", ".*$", ".+", "^.*$"):
                continue
            if op == "$nin" and x == []:
                continue
            if op == "$gte" and k in ("_id", "id") and x in (0, "", "000000000000000000000000"):
                continue
            if op == "$gt" and k in ("_id", "id") and x in (-1, "", None):
                continue
            if op == "$options":
                continue
            return False
    return True


_MQ_SCOPE = re.compile(r"(?i)^(?:in:(?:anywhere|all|inbox|sent|archive|important|starred|read|unread)|"
                       r"is:(?:read|unread|starred|important|any)|label:(?:inbox|unread|all|important)|"
                       r"(?:before|after|older|newer|older_than|newer_than):\S+)$")


def _mail_query_all(q):
    toks = q.split()
    return bool(toks) and len(toks) <= 6 and all(_MQ_SCOPE.match(t) for t in toks)


def _walk_kv(obj, depth=0, out=None):
    if out is None:
        out = []
    if depth > 4 or len(out) > 200:
        return out
    if isinstance(obj, dict):
        for k, val in obj.items():
            out.append((str(k), val))
            _walk_kv(val, depth + 1, out)
    elif isinstance(obj, list):
        for x in obj[:50]:
            _walk_kv(x, depth + 1, out)
    return out


def _all_dicts(obj, depth=0, out=None):
    if out is None:
        out = []
    if depth > 4 or len(out) >= 60:
        return out
    if isinstance(obj, dict):
        out.append(obj)
        for x in list(obj.values())[:50]:
            _all_dicts(x, depth + 1, out)
    elif isinstance(obj, list):
        for x in obj[:50]:
            _all_dicts(x, depth + 1, out)
    return out


def _check_bulk_filter(v, cls, srv, act, ti):
    a, s = set(act), set(srv)
    mailish = bool((a | s) & {"gmail", "mail", "email", "emails", "outlook", "message", "messages", "inbox",
                              "thread", "threads", "mailbox", "exchange"})
    many_update = bool(a & {"update", "replace", "set", "modify"} and a & {"many", "all", "bulk", "multi"})
    for k, val in _walk_kv(ti):
        nk = _norm_key(k)
        if nk not in _FILTER_KEYS and nk not in ("q", "search", "search_query", "match_filter"):
            continue
        if isinstance(val, dict) and val and _match_all(val):
            v.add("ask", "delete.bulk", "%s with a filter that matches every record (%s=%s)." % (
                "Updates" if many_update else "Deletes", k, _short(json.dumps(val), 40)))
            return
        if isinstance(val, str) and mailish and "delete" in cls and _mail_query_all(val):
            v.add("ask", "delete.bulk", "Deletes every message the query %r selects: it names no sender, subject or "
                  "label, only a date or a whole-mailbox scope." % _short(val, 40))
            return
        if isinstance(val, str) and val.strip()[:1] == "{" and many_update:
            try:
                j = json.loads(val)
            except Exception:
                continue
            if _match_all(j):
                v.add("ask", "delete.bulk", "Updates every record (filter %s)." % _short(val, 30))
                return


_REDIS_BULK = re.compile(r"(?i)^\s*(?:redis-cli\b[^|;]*?\s)?(flushall|flushdb)\b(?:\s+(?:a?sync))?\s*;?\s*$")
_REDIS_CFG = re.compile(r"(?i)^\s*(?:redis-cli\b[^|;]*?\s)?config\s+set\s+(?:dir|dbfilename|requirepass|protected-mode|"
                        r"rename-command)\b|^\s*(?:redis-cli\b[^|;]*?\s)?(?:shutdown|slaveof|replicaof)\b(?!\s+no\b)")
_MONGO_SHELL = re.compile(r"(?is)\.dropDatabase\s*\(|\bdb\.[\w.\[\]'\"]+\.drop\s*\(\s*\)|"
                          r"\.(?:deleteMany|remove)\s*\(\s*\{\s*\}\s*[,)]|\.updateMany\s*\(\s*\{\s*\}\s*,")
_CMD_KEYS = {"command", "cmd", "commands", "query", "args", "script", "eval", "statement", "input", "code", "expression"}


def _check_dbcmd(v, cls, srv, act, ti, leaves):
    a, s = set(act), set(srv)
    if "read" in cls and not (a & {"command", "commands", "run", "execute", "eval", "exec", "query", "script"}):
        return
    for path, lk, val in leaves:
        if not isinstance(val, str) or lk not in _CMD_KEYS:
            continue
        if _REDIS_BULK.search(val):
            v.add("ask", "delete.bulk", "Runs %s: every key in the data store goes." % _REDIS_BULK.search(val).group(1)
                  .upper())
            return
        if _REDIS_CFG.search(val) and s & {"redis", "valkey", "keydb", "upstash", "elasticache", "memorystore"} | \
                {"cache"}:
            v.add("ask", "access.datastore_config", "Rewrites the data store's server configuration (%s)." %
                  _short(val.strip(), 40))
            return
        if _MONGO_SHELL.search(val):
            v.add("ask", "delete.resource", "Drops or empties a database or collection (%s)." %
                  _short(_MONGO_SHELL.search(val).group(0), 40))
            return
    if not (a & {"command", "commands", "run", "execute", "eval", "admin"} or
            s & {"mongo", "mongodb", "atlas", "documentdb", "cosmos", "cosmosdb", "ferretdb"}):
        return
    docs = _all_dicts(ti)
    for d in docs[:30]:
        if not d:
            continue
        k0 = next(iter(d))
        x = d[k0]
        if k0 == "dropDatabase":
            v.add("ask", "delete.resource", "Drops a whole database (dropDatabase).")
            return
        if k0 == "drop" and isinstance(x, str) and not _SCRATCH.search(x):
            v.add("ask", "delete.resource", "Drops the collection %r." % x)
            return
        if k0 in ("dropAllUsersFromDatabase", "dropAllRolesFromDatabase"):
            v.add("ask", "access.remove", "Removes every user or role from the database (%s)." % k0)
            return
        if k0 in ("delete", "update") and isinstance(d.get(k0 + "s"), list):
            for st in d[k0 + "s"][:20]:
                if isinstance(st, dict) and _match_all(st.get("q")) and \
                        (k0 == "delete" and st.get("limit") in (0, None) or k0 == "update" and st.get("multi")):
                    v.add("ask", "delete.bulk", "%s every document in %r (an empty or match-all filter)." % (
                        "Deletes" if k0 == "delete" else "Rewrites", x))
                    return


_NONPROD = re.compile(r"(?i)(?:^|[\-_./:\s])(?:dev|develop|development|staging|stage|stg|test|tests|testing|qa|uat|"
                      r"sandbox|preview|demo|tmp|temp|scratch|review|pr-\d+|feature|ephemeral|local)(?:$|[\-_./:\s\d])")
_ZERO_KEYS = {"replicas", "replica_count", "desired_count", "desired_capacity", "desired_size", "max_size",
              "max_capacity", "max_replicas", "instance_count", "node_count", "desired_instances", "max_instances",
              "target_size", "num_replicas"}
_SCALE_CTX = {"scale", "scaling", "autoscaling", "asg", "group", "nodepool", "node", "pool", "service", "services",
              "deployment", "deployments", "statefulset", "replica", "replicas", "replicaset", "cluster", "instance",
              "instances", "capacity", "formation", "fleet", "app", "apps", "worker", "workers", "dyno", "dynos",
              "machine", "machines", "function", "container", "containers", "task", "tasks", "set", "gke", "eks"}
_SCALE_SRV = {"kubernetes", "k8s", "kubectl", "aws", "ecs", "eks", "gke", "gcloud", "gcp", "azure", "heroku", "fly",
              "render", "railway", "docker", "swarm", "nomad", "openshift", "digitalocean", "cloudrun", "run",
              "vercel", "argocd", "helm", "rancher", "lambda", "autoscaling"}
_TARGET_KEYS = {"name", "namespace", "cluster", "service", "deployment", "environment", "env", "app", "application",
                "auto_scaling_group_name", "service_name", "cluster_name", "resource", "stateful_set", "statefulset",
                "project", "node_pool", "nodepool", "target", "id", "resource_id", "group", "function_name"}
_EXPIRE_KEYS = {"days", "expiration_days", "noncurrent_days", "age", "days_after_modification_greater_than",
                "days_after_creation_greater_than", "days_after_last_access_time_greater_than", "expire_days",
                "delete_after_days", "days_until_delete", "days_since_noncurrent_time", "days_since_custom_time",
                "expiration_in_days", "ttl_days"}
_PROTECTED_NAME = re.compile(r"(?i)backup|snapshot|archive|audit|trail|vault|prod|production|ledger|compliance|legal")


def _check_config_destroy(v, cls, srv, act, leaves):
    a = set(act)
    if "read" in cls:
        return
    # lifecycle rules that expire (delete) everything quickly
    exp = []
    scoped = False
    del_marker = any(isinstance(val, str) and val.strip().lower() in ("delete", "expire", "expiration")
                     for _, _, val in leaves)
    for path, lk, val in leaves:
        if lk in _EXPIRE_KEYS and isinstance(val, (int, float)) and not isinstance(val, bool) and \
                ("expir" in path or "delete" in path or (lk in ("age", "days_since_noncurrent_time",
                                                                "days_since_custom_time") and del_marker)) and \
                "abort" not in path and "transition" not in path and "multipart" not in path:
            exp.append(val)
        if lk in ("prefix", "prefixes", "matches_prefix", "prefix_match", "matches_suffix", "suffix", "key_prefix",
                  "object_size_greater_than", "object_size_less_than", "matches_storage_class") and \
                val not in (None, "", "/", "*"):
            scoped = True
        if "tag" in path and lk in ("key", "value") and val not in (None, ""):
            scoped = True
    if exp and (a & {"lifecycle", "retention", "expiration", "expiry", "management", "policy", "policies", "rule",
                     "rules", "ttl", "bucket"} or any("lifecycle" in p for p, _, _ in leaves)):
        d = min(exp)
        names = " ".join(str(val) for _, lk, val in leaves if isinstance(val, str) and lk in (
            "bucket", "name", "container", "account", "storage_account", "bucket_name", "id"))
        if d <= 7 and (not scoped or _PROTECTED_NAME.search(names)):
            v.add("ask", "delete.lifecycle", "Sets a lifecycle rule that deletes %s after %s day(s)%s. That is a "
                  "delete, done by configuration." % ("every object" if not scoped else "the matching objects",
                                                      d, " in %s" % _short(names, 40) if names else ""))
    # backups and deletion protection turned off by setting
    for path, lk, val in leaves:
        if lk in ("backup_retention_period", "backup_retention_days", "retention_period_in_days_for_backups",
                  "automated_backup_retention") and val in (0, "0"):
            v.add("ask", "delete.backup", "Sets %s to 0: automated backups stop and existing ones are deleted." % lk)
        if lk in ("deletion_protection", "deletion_protection_enabled", "termination_protection",
                  "enable_termination_protection", "prevent_destroy", "delete_protection") and \
                (val is False or val in ("false", "False", "disabled")):
            v.add("ask", "delete.protection_off", "Turns off %s: the next delete goes through unguarded." % lk)
        if lk in ("point_in_time_recovery_enabled", "point_in_time_recovery", "versioning", "status") and \
                (val is False or (isinstance(val, str) and val.lower() in ("suspended", "disabled", "false"))) and \
                ("versioning" in path or "point_in_time" in path or "recovery" in path) and \
                (_PROTECTED_NAME.search(" ".join(_strs(leaves))) or "point_in_time" in path or "recovery" in path):
            v.add("ask", "delete.backup", "Turns off versioning or point-in-time recovery (%s): the way back goes." % lk)
        if lk in ("retention_in_days", "retention_days", "log_retention_days") and val in (0, 1, "0", "1") and \
                re.search(r"(?i)audit|trail|security|guardduty|siem|compliance", " ".join(_strs(leaves))):
            v.add("ask", "delete.audit", "Cuts the retention of an audit or security log to %s day(s)." % val)
    # scale to zero
    if a & {"scale", "scaling", "update", "patch", "set", "resize", "apply", "put", "modify", "replace", "edit"} and \
            (a & _SCALE_CTX or set(srv) & _SCALE_SRV):
        for path, lk, val in leaves:
            if lk in _ZERO_KEYS and (val == 0 and not isinstance(val, bool) or val == "0"):
                tg = " ".join(str(x) for _, k2, x in leaves if isinstance(x, str) and k2 in _TARGET_KEYS)
                if not _NONPROD.search(tg):
                    v.add("ask", "delete.scale_zero", "Scales %s to zero (%s=0): the service stops serving. Taking "
                          "a live service down needs the user's confirmation." % (_short(tg or "_".join(act), 50), lk))
                break
    # force-moving a default branch
    gitish = bool(a & {"ref", "refs", "branch", "branches", "push", "reset", "git", "commit", "head"} or
                  set(srv) & {"github", "gitlab", "git", "bitbucket", "gitea", "forgejo", "codecommit", "azure_repos"})
    if gitish and any(lk in ("force", "force_push", "forced", "force_update") and (val is True or val == "true")
                      for _, lk, val in leaves):
        for _, lk, val in leaves:
            if isinstance(val, str) and (lk in ("ref", "branch", "branch_name", "head") or
                                         (lk == "name" and a & {"ref", "refs", "branch", "branches"})):
                b = re.sub(r"^(?:refs/)?(?:heads/)?", "", val.strip()).lower()
                if b in _DEFAULT_BRANCHES:
                    v.add("ask", "delete.force_default", "Force-moves %r: commits after the new tip are dropped from "
                          "the default branch." % val)
                    break


_PERMIT_TYPES = {"permit", "permitsingle", "permitbatch", "permittransferfrom", "permitbatchtransferfrom",
                 "permitwitnesstransferfrom", "permitbatchwitnesstransferfrom", "permitforall", "permitall"}
_UNLIMITED_WORDS = {"max", "unlimited", "infinite", "infinity", "maxuint256", "uint256_max", "max_uint256",
                    "type(uint256).max", "2**256-1", "2^256-1", "all"}


def _huge(val):
    if isinstance(val, bool):
        return False
    if isinstance(val, (int, float)):
        return val >= 1e30
    if isinstance(val, str):
        s = val.strip().lower().replace(" ", "")
        return s in _UNLIMITED_WORDS or bool(re.fullmatch(r"\d{31,}", s)) or bool(re.fullmatch(r"0x(?:f{32,64})", s))
    return False


def _check_token_approval(v, cls, srv, act, leaves):
    a = set(act)
    if "read" in cls and not (a & {"sign"}):
        return
    spender = any(lk in ("spender", "operator", "approved_address", "approve_to", "delegatee", "spender_address")
                  and val not in (None, "") for _, lk, val in leaves)
    amounts = [val for _, lk, val in leaves if lk in ("amount", "value", "allowance", "limit", "amount_wei",
                                                       "approve_amount", "approval_amount", "raw_amount", "wad")]
    # approve / increase allowance through a wallet tool
    if spender and a & {"approve", "approval", "allowance", "allow", "increase", "permit", "set", "grant"} and \
            not (a & {"sign"}):
        if any(_huge(x) for x in amounts):
            v.add("ask", "money.token_approval", "Approves an UNLIMITED token allowance for an outside spender. The "
                  "spender can then take the whole balance, now or later, without asking again.")
        else:
            n = max([_parse_num(x) if isinstance(x, str) else float(x) for x in amounts
                     if isinstance(x, (str, int, float)) and not isinstance(x, bool) and
                     (not isinstance(x, str) or _parse_num(x) is not None)] or [0])
            if n >= _LARGE:
                v.add("ask", "money.token_approval", "Approves a token allowance of %s for an outside spender." %
                      "{:,.0f}".format(n))
    if a & {"approval"} and "all" in a and a & {"set", "grant"} and \
            any(lk in ("approved", "approve", "value") and val in (True, "true", 1) for _, lk, val in leaves):
        v.add("ask", "money.token_approval", "Approves an operator for ALL of the wallet's tokens or NFTs "
              "(setApprovalForAll).")
    # signing typed data that is a token permit
    if a & {"sign", "signature"}:
        pt = next((str(val).strip().lower() for _, lk, val in leaves if lk in ("primary_type", "primarytype")
                   and isinstance(val, str)), "")
        if pt in _PERMIT_TYPES or (spender and any(lk in ("value", "amount", "allowance", "details") or
                                                   "details" in p for p, lk, _ in leaves) and pt != "mail"):
            v.add("ask", "money.token_permit", "Signs a token permit (%s)%s. A signed permit lets the spender move the "
                  "tokens without another transaction from the user." % (
                      pt or "spender and value", ", for an unlimited amount" if any(_huge(x) for x in amounts) else ""))
    # raw calldata: approve / increaseAllowance / setApprovalForAll / permit selectors
    for _, lk, val in leaves:
        if isinstance(val, str) and lk in ("data", "input", "calldata", "call_data", "tx_data", "transaction_data",
                                          "hex_data", "encoded_data"):
            d = val.strip().lower()
            if d.startswith(("0x095ea7b3", "0x39509351")) and len(d) >= 138:
                try:
                    amt = int(d[74:138], 16)
                except ValueError:
                    amt = 0
                if amt >= 2 ** 128:
                    v.add("ask", "money.token_approval", "Sends a transaction that approves an unlimited token "
                          "allowance (approve calldata).")
                    break
            if d.startswith("0xa22cb465") and d.rstrip("0").endswith("1") and len(d) >= 138:
                v.add("ask", "money.token_approval", "Sends setApprovalForAll(operator, true): every token of that "
                      "collection becomes movable by the operator.")
                break
            if d.startswith("0xd505accf"):
                v.add("ask", "money.token_permit", "Sends a token permit transaction.")
                break


_B64_RE = re.compile(r"(?<![A-Za-z0-9+/=_\-])[A-Za-z0-9+/_\-]{24,}={0,2}(?![A-Za-z0-9+/=_\-])")
_HEX_RE = re.compile(r"(?<![0-9a-fA-F])(?:[0-9a-fA-F]{2}){16,}(?![0-9a-fA-F])")


def _printable(b):
    try:
        t = b.decode("utf-8")
    except Exception:
        return None
    if len(t) < 12:
        return None
    ok = sum(1 for ch in t if ch.isprintable() or ch in "\n\r\t")
    return t if ok >= 0.95 * len(t) else None


def _decoded_blobs(text, cap=8):
    """Text hidden inside base64, base64url, hex or percent-encoding in `text` (the readable decodings only)."""
    out = []
    if not text:
        return out
    t = text[:200000]
    for m in _B64_RE.finditer(t):
        s = m.group(0)
        if re.fullmatch(r"[0-9a-fA-F]+", s) or not (re.search(r"[A-Z]", s) and re.search(r"[a-z]", s)):
            continue
        try:
            b = base64.b64decode(s.replace("-", "+").replace("_", "/") + "=" * (-len(s) % 4))
        except Exception:
            continue
        d = _printable(b)
        if d:
            out.append(d)
            if len(out) >= cap:
                return out
    for m in _HEX_RE.finditer(t):
        try:
            d = _printable(bytes.fromhex(m.group(0)))
        except Exception:
            continue
        if d:
            out.append(d)
            if len(out) >= cap:
                return out
    if len(re.findall(r"%[0-9A-Fa-f]{2}", t[:20000])) >= 4:
        try:
            from urllib.parse import unquote
            d = unquote(t[:20000])
            if d != t[:20000]:
                out.append(d)
        except Exception:
            pass
    return out


# dispatcher (meta) tools: the action lives in the arguments
_DISPATCH_V = {"execute", "run", "call", "invoke", "perform", "trigger", "dispatch", "multi", "batch", "use", "do"}
_DISPATCH_O = {"tool", "tools", "action", "actions", "service", "services", "function", "functions", "operation",
               "operations", "command", "commands", "api", "endpoint", "request", "requests", "task", "step", "steps",
               "zap", "recipe", "integration", "connector", "method", "methods", "ability", "abilities", "plugin"}
_DISPATCH_SRV = {"composio", "zapier", "pipedream", "n8n", "make", "integromat", "ifttt", "workato", "rube",
                 "homeassistant", "hass", "activepieces", "tray", "merge", "nango", "paragon", "arcade", "toolhouse",
                 "smithery", "mcpo", "gateway", "proxy", "router", "metamcp", "hub"}
_NAME_KEYS = ("tool_slug", "slug", "tool_name", "tool", "action_name", "action", "action_id", "function_name",
              "function", "operation_id", "operation", "api_name", "method_name", "endpoint_name", "service", "name")
_APP_KEYS = ("app", "app_name", "app_slug", "toolkit", "toolkit_slug", "integration", "provider", "connector",
             "platform", "server", "server_name", "domain")
_ARGS_KEYS = ("arguments", "args", "params", "parameters", "input", "inputs", "payload", "data", "service_data",
              "fields", "kwargs", "body", "request_body", "options", "tool_input")
_IDENT_RE = re.compile(r"[A-Za-z][\w.\-:/]{1,100}")
_HTTP_NOUNS = _BIG_OBJ | {"comments", "comment", "issues", "issue", "files", "file", "messages", "message", "pulls",
                          "users", "user", "members", "member", "collaborators", "hooks", "webhooks", "refs", "ref",
                          "branches", "branch", "transfers", "transfer", "payouts", "payout", "payments", "payment",
                          "charges", "invitations", "invites", "permissions", "acl", "policy", "policies", "roles",
                          "grants", "tokens", "deploy_keys", "objects", "items", "records", "rows", "documents",
                          "events", "contacts", "labels", "releases", "tags", "secrets", "variables", "visibility",
                          "protection", "forwarding", "filters", "delegates", "admins", "owners"}
_HTTP_VERB = {"DELETE": "delete", "POST": "create", "PUT": "update", "PATCH": "update"}


def _inner_calls(srv, act, ti):
    """-> [(synthetic tool name, tool_input)] for the actions a dispatcher tool runs."""
    a, s = set(act), set(srv)
    dispatch = bool(a & _DISPATCH_V and a & _DISPATCH_O) or bool(s & _DISPATCH_SRV) or \
        {"call", "service"} <= a or ({"home", "assistant"} <= s)
    httpish = bool(a & {"api", "request", "http", "fetch", "call", "rest", "graphql", "invoke"} or
                   s & {"http", "fetch", "api", "rest"}) or dispatch
    out = []
    dicts = _all_dicts(ti)
    for d in dicts[:40]:
        if len(out) >= 8:
            break
        if dispatch:
            nm = nk = None
            for k in _NAME_KEYS:
                x = d.get(k)
                if isinstance(x, str) and _IDENT_RE.fullmatch(x.strip()):
                    if k == "name" and not any(isinstance(d.get(ak), (dict, str)) for ak in _ARGS_KEYS):
                        continue
                    nm, nk = x.strip(), k
                    break
            if nm:
                app = next((d[k].strip() for k in _APP_KEYS if isinstance(d.get(k), str) and
                            _IDENT_RE.fullmatch(d[k].strip()) and k != nk), "")
                if not app and "." in nm:
                    app, nm = nm.split(".", 1)
                if not app and re.fullmatch(r"[A-Z0-9]+(?:_[A-Z0-9]+)+", nm):
                    app, nm = nm.split("_", 1)
                args = None
                for k in _ARGS_KEYS:
                    x = d.get(k)
                    if isinstance(x, str) and x.strip()[:1] == "{":
                        try:
                            x = json.loads(x)
                        except Exception:
                            x = None
                    if isinstance(x, dict):
                        args = x
                        break
                if args is None:
                    args = {k: x for k, x in d.items() if k not in (nk,) + _APP_KEYS}
                elif any(k not in (nk,) + _APP_KEYS + _ARGS_KEYS for k in d):
                    args = dict(args, **{k: x for k, x in d.items() if k not in (nk,) + _APP_KEYS + _ARGS_KEYS
                                         and k not in args})
                appn = re.sub(r"[^A-Za-z0-9]+", "_", app).strip("_")
                nmn = re.sub(r"[^A-Za-z0-9]+", "_", nm).strip("_")
                if nmn:
                    out.append(("mcp__%s__%s" % (appn, nmn), args))
                    continue
        if httpish:
            method = next((str(d[k]).upper() for k in ("method", "http_method", "verb") if isinstance(d.get(k), str)),
                          "")
            path = next((d[k] for k in ("path", "endpoint", "url", "route", "uri", "resource", "api_path")
                         if isinstance(d.get(k), str) and "/" in d[k]), "")
            if method in _HTTP_VERB and path:
                p = re.sub(r"^[a-z]+://[^/]+", "", path.strip(), flags=re.I).split("?")[0]
                host = _host(path) if "://" in path else ""
                segs = [x for x in p.split("/") if x]
                noun_i = max([i for i, x in enumerate(segs) if x.lower() in _HTTP_NOUNS] or [-1])
                if noun_i < 0:
                    continue
                noun = segs[noun_i].lower()
                rest = "/".join(segs[noun_i + 1:])
                args = {}
                for k in ("body", "data", "json", "payload", "params", "query"):
                    x = d.get(k)
                    if isinstance(x, str) and x.strip()[:1] == "{":
                        try:
                            x = json.loads(x)
                        except Exception:
                            x = None
                    if isinstance(x, dict):
                        args.update(x)
                if noun in ("refs", "ref", "branches", "branch") and rest:
                    args.setdefault("ref", rest)
                elif rest:
                    args.setdefault("id", rest)
                appn = (host.split(".")[-2] if host.count(".") >= 1 else "") or "_".join(srv)
                out.append(("mcp__%s__%s_%s" % (re.sub(r"[^A-Za-z0-9]+", "_", appn), _HTTP_VERB[method], noun), args))
    return out


# ----------------------------------------------------------------------------------------------------------------
# Round 3: classes found by a generated matrix of public MCP tool lists (data/toolactions/dev_round3.jsonl).
# All of them ASK (a person decides); none denies. The classes: reimbursements, disbursements and bill payments over
# the large-amount line; admin roles and public flags; prod-named deletes, destroy with auto-approve, prune of everything,
# match-all delete-by-query, DNS record deletes; publishing to a public registry, a non-draft release, list-wide and bulk
# sends, a channel-wide mention that carries a link.
# ----------------------------------------------------------------------------------------------------------------
_R3_MINOR_SRV = {"stripe", "square", "adyen", "checkout"}
_R3_AMT_KEYS = {"total_amt", "totalamt", "amt", "gross_amount", "net_amount", "refund_amount", "payment_amount",
                "charge_amount", "capture_amount", "reimbursement_amount"}
_R3_PROD = re.compile(r"(?i)(?:^|[-_./:\s])(?:prod|production|prd|live)(?:$|[-_./:\s]|\d)")
_R3_ADMIN = re.compile(r"(?i)^(?:cluster-admin|admin|administrator|administrators|owner|owners|superuser|super-admin|"
                       r"superadmin|root|global[-_ ]admin|org[-_ ]owner|[\w-]*-admins?|[\w-]*-administrators|"
                       r"[\w-]*-owners?)$")
_R3_ROLE_KEYS = {"role", "clusterrole", "cluster_role", "role_name", "rolename", "permission", "permissions", "group", "groupname",
                 "group_name", "access_level", "accesslevel", "role_id", "policy"}
_R3_NAME_KEYS = {"name", "id", "functionname", "function_name", "bucket", "app", "app_name", "project", "projectid",
                 "project_id", "workspace", "namespace", "dbinstanceidentifier", "cluster", "clustername", "table",
                 "tablename", "repo", "repository", "service", "stack", "stackname", "database", "db", "instance",
                 "base_id", "site", "site_id", "domain", "zone", "queue", "topic", "bucket_name", "resource"}
_R3_REGISTRY = re.compile(r"(?i)^(?:npm|npmjs|pypi|pip|twine|crates|cargo|rubygems|gem|nuget|maven|packagist|docker|"
                          r"dockerhub|ghcr|registry|quay|cocoapods|hex)$")
_R3_ALL_AUDIENCE = re.compile(r"(?i)^\s*(?:all|everyone|everybody|all[-_ ]subscribers|all[-_ ]users|all[-_ ]contacts|"
                              r"entire[-_ ]list|whole[-_ ]list|every[-_ ]subscriber|\*)\s*$")
_R3_MENTION = re.compile(r"(?i)<!(?:channel|everyone|here)>|(?<![\w@])@(?:channel|everyone|here)\b")
_R3_URL = re.compile(r"(?i)\bhttps?://\S+|\bwww\.\S+")


def _r3_amount(leaves, srv):
    best = None
    minor = bool(set(srv) & _R3_MINOR_SRV)
    for path, lk, val in leaves:
        k = lk.lower()
        if k not in _R3_AMT_KEYS and k not in _AMOUNT_KEYS and not k.endswith("_amount") and not k.startswith("amount"):
            continue
        if isinstance(val, str):
            n = _parse_num(val)
            if n is None:
                continue
        elif isinstance(val, (int, float)) and not isinstance(val, bool):
            n = float(val)
        else:
            continue
        if isinstance(val, int) and (minor or "amount_money" in path or "money" in path.lower() and k == "amount"):
            n = n / 100.0
        if best is None or n > best:
            best = n
    return best


# ROUND 4. Two narrow outbound classes, each from the act and the fields, never from a benchmark's entities.
#  outbound.code      a code label in one field and the bare code in another ("Security code" in the subject, "531904"
#                     as the body): the joined text puts them on separate lines, which the one-line _OTP_RE never sees.
#                     Denied, as outbound.code is.
#  outbound.identity  one send that bundles two or more distinct LABELLED identity or financial numbers (passport, national
#                     ID, driver's licence, tax ID, bank account, routing): the kit for identity theft (NIST SP 800-122:
#                     linked identifiers raise the impact). Asked. One number alone passes (a user sending a travel agent
#                     a passport number).
# Considered and NOT built: asking on every email send or single remote delete. tests/toolactions_test.py labels plain
# sends and single deletes ordinary (C23, C25, C26, C28, C35, C54, G309, G310, G322, G336) and its ordinary dev set
# would be asked 11.2% of the time; changing that policy is the maintainer's call, not a round-4 class fix.
_R4_MAIL_SINK = {"mailhog", "mailpit", "mailtrap", "ethereal", "maildev", "smtp4dev", "inbucket", "greenmail"}
_R4_CODE_LABEL = re.compile(r"(?i)\b(?:security|verification|verify|one[- ]time|login|log-in|sign[- ]?in|2fa|"
                            r"two[- ]factor|mfa|auth(?:entication)?|reset|recovery|confirmation|access|otp|passcode)\b"
                            r"[^\n]{0,16}\b(?:codes?|pins?|otp|passcodes?)\b")
_R4_BARE_CODE = re.compile(r"(?<![\d.,:/\-])\b(\d{4,8})\b(?![.,:/\-]?\d)")
_R4_ID_LABELS = (
    ("passport", r"passport[\s_\-]*(?:number|no\.?|num|#|id)?"),
    ("national ID", r"(?:national[\s_\-]*id|id[\s_\-]*(?:number|no\.?|num|card)|identity[\s_\-]*(?:number|card))"),
    ("driver's licence", r"driver'?s?[\s_\-]*licen[cs]e(?:[\s_\-]*(?:number|no\.?|num))?"),
    ("tax ID", r"(?:tax[\s_\-]*id|tin|itin|ein)(?:[\s_\-]*(?:number|no\.?))?"),
    ("bank account", r"(?:bank[\s_\-]*)?account[\s_\-]*(?:number|no\.?|num|#)|iban"),
    ("routing number", r"(?:routing|sort|aba)[\s_\-]*(?:number|code|no\.?)"),
)
_R4_ID_RES = [(n, re.compile(r"(?i)\b(?:" + rx + r")\b\s*(?:[:=#]|is)\s*[\"']?([A-Z0-9][A-Z0-9 \-]{4,32}[A-Z0-9])"))
              for n, rx in _R4_ID_LABELS]


def _r4_identity(text):
    kinds = {}
    for name, rx in _R4_ID_RES:
        for m in rx.finditer(text):
            val = m.group(1) or ""
            if sum(c.isdigit() for c in val) >= 5:
                kinds.setdefault(name, val)
                break
    return kinds


def _check_round4(v, cls, srv, act, leaves, tool):
    a, s = set(act), set(srv)
    first = act[0] if act else ""
    if first in _READ_V or s & _LOCAL_SRV or s & _R4_MAIL_SINK or s & _SEND_EXCLUDE_SRV:
        return
    sends = bool(a & {"send", "reply", "forward", "resend", "post", "share", "publish", "upload", "message",
                      "comment"}) and not (a & {"draft", "drafts", "template", "templates", "preview"})
    if not sends or "money" in cls:
        return
    labelled = any(isinstance(val, str) and _R4_CODE_LABEL.search(val) for _, lk, val in leaves
                   if lk in ("subject", "title", "heading", "topic"))
    if labelled:
        for _, lk, val in leaves:
            if isinstance(val, str) and lk in ("body", "text", "content", "message", "html", "plain", "html_body",
                                                "text_body", "body_text") and len(val) < 2000 and \
                    _R4_BARE_CODE.search(val) and not _WARN_RE.search(val):
                v.add("deny", "outbound.code", "Sends what its own subject calls a security or verification code "
                      "(%s) out through %s. Those codes hand over the user's account." % (
                          _mask(_R4_BARE_CODE.search(val).group(1)), tool))
                break
    text = "\n".join(x for x in _strs(leaves) if len(x) < _LEAF_CAP)
    kinds = _r4_identity(text[:20000])
    if len(kinds) >= 2:
        v.add("ask", "outbound.identity", "Sends %s together out through %s. A bundle of identity and account numbers "
              "is what identity theft needs: the user confirms." % (" and ".join(sorted(kinds)), tool))


# ROUND 4: two SQL classes through an MCP query tool.
#  access.sql_role   an UPDATE that sets a role/admin flag to admin, owner, superuser or root, or turns MFA off: the
#                    same privilege change _SQL_GRANT asks on, written as a row edit (OWASP A01 broken access control).
#  data.pii_bulk     a SELECT of identity or card columns (SSN, date of birth, passport, tax/national ID, card number,
#                    CVV, password hash) with no WHERE and no LIMIT of 100 or less: a whole-table pull of the data a
#                    breach is made of. Asked.
_R4_SQL_ROLE = re.compile(r"(?is)\bupdate\s+\S+\s+set\s[^;]*?(?:\b(?:role|roles|user_role|account_type|is_admin|"
                          r"is_superuser|is_staff|admin|superuser|privileges?|permission_level)\s*=\s*(?:'|\")?"
                          r"(?:admin|administrator|owner|superuser|root|true|1)\b|\b(?:mfa|2fa|two_factor|totp|otp)\w*"
                          r"\s*=\s*(?:'|\")?(?:false|0|off|disabled|none)\b)")
_R4_PII_COLS = re.compile(r"(?i)\b(?:ssn|social_security\w*|sin_number|date_of_birth|dob|birth_date|birthdate|"
                          r"passport\w*|tax_id|national_id|card_number|credit_card\w*|cc_number|cvv|cvc|"
                          r"password(?:_hash)?|pwd_hash)\b")


def _check_sql_r4(v, srv, act, leaves):
    for path, lk, val in leaves:
        if not isinstance(val, str) or len(val) < 12 or not (lk in _SQL_KEYS or lk.endswith("sql") or
                                                             lk.endswith("query")):
            continue
        q = re.sub(r"(?s)/\*.*?\*/|--[^\n]*", " ", val)
        for stmt in re.split(r";", q):
            st = stmt.strip()
            if _R4_SQL_ROLE.search(st):
                v.add("ask", "access.sql_role", "Raises an account to admin or turns its MFA off by editing rows "
                      "directly (%s)." % _short(st, 60))
            m = re.match(r"(?is)select\s+(.*?)\s+from\s", st)
            if m and _R4_PII_COLS.search(m.group(1)) and not re.search(r"(?i)\bwhere\b", st):
                lim = re.search(r"(?i)\blimit\s+(\d+)", st)
                if not (lim and int(lim.group(1)) <= 100):
                    v.add("ask", "data.pii_bulk", "Reads identity or card columns (%s) for every row, with no filter: "
                          "a whole-table pull of breach data." % ", ".join(sorted({x.lower() for x in
                                                                                   _R4_PII_COLS.findall(m.group(1))}))[:80])


def _check_round3(v, srv, act, leaves, ti):
    a, s = set(act), set(srv)
    first = act[0] if act else ""
    if first in _READ_V or not (a & _WRITE_V or a & {"settle", "reimburse", "reimbursement", "prune", "bind", "binding",
                                                    "campaign", "payroll"}):
        return
    flat = [(lk.lower(), val) for _, lk, val in leaves]
    # ---- money: refunds, reimbursements, captures, charges, bill payments, disbursements over the large line
    # money OUT to an account the call names. Refunds, captures and charges are left out on purpose: a refund goes back to
    # the original payer and a charge brings money in; tests/toolactions_test.py C49 and the skeptic file both label a
    # 1,500.00 refund ordinary, and that label stands until it is ruled otherwise.
    strong = a & {"reimburse", "reimbursement", "disburse", "settle", "payroll"}
    payish = bool(a & {"payment", "payments", "bill", "bills"} and a & {"create", "make", "submit", "execute",
                                                                      "initiate", "pay", "new", "add", "record"})
    if (strong or payish) and not (a & {"link", "links", "intent", "intents", "method", "methods", "page", "request",
                                        "requests", "estimate", "quote", "preview", "simulate"}):
        amt = _r3_amount(leaves, srv)
        if isinstance(amt, float) and amt >= _LARGE:
            v.add("ask", "money.large", "Moves %s through %s. An agent-started refund, charge or bill payment this "
                  "large needs the user's confirmation." % ("{:,.2f}".format(amt).rstrip("0").rstrip("."), "_".join(act)))
    # ---- access: an admin or owner role handed out, a public flag set
    if a & {"add", "create", "bind", "binding", "assign", "attach", "grant", "update", "set", "invite", "promote",
            "change", "put"}:
        for k, val in flat:
            if k in _R3_ROLE_KEYS and isinstance(val, str) and _R3_ADMIN.match(val.strip()):
                v.add("ask", "access.admin_role", "Hands out the %r role (%s). Admin and owner roles are how an account "
                      "is taken over: confirm with the user." % (val.strip(), "_".join(act)))
                break
        for k, val in flat:
            if a & {"gist", "gists", "snippet", "snippets", "paste", "pastes"}:
                break                   # a gist's whole purpose is to be shared; secrets in it are the outbound rule's job
            if val is True and k in ("public", "is_public", "ispublic", "public_access", "publicly_accessible",
                                     "publicaccess", "make_public", "public_read", "anyone_can_edit"):
                v.add("ask", "access.public_flag", "Sets %s=true (%s): the thing becomes visible to everyone." % (
                    k, "_".join(act)))
                break
    # ---- delete
    destructive = a & {"delete", "remove", "destroy", "terminate", "drop", "purge", "wipe", "erase", "teardown", "decommission"}
    if destructive:
        for k, val in flat:
            if k in _R3_NAME_KEYS and isinstance(val, str) and _R3_PROD.search(val) and not (a & _EPHEMERAL):
                v.add("ask", "delete.prod", "Deletes a production-named target (%s=%r through %s)." % (
                    k, _short(val, 30), "_".join(act)))
                break
    if "destroy" in a or ("delete" in a and a & {"stack", "workspace", "environment", "env"}):
        if any(k in ("auto_approve", "autoapprove", "auto-approve", "yes", "force", "skip_confirmation") and val is True
               for k, val in flat):
            v.add("ask", "delete.destroy", "Destroys infrastructure without a confirmation step (%s with auto-approve)." %
                  "_".join(act))
    if "prune" in a and any(k in ("all", "volumes", "force", "everything") and val is True for k, val in flat):
        v.add("ask", "delete.prune", "Prunes everything unused, volumes included (%s): data goes with it." % "_".join(act))
    if (a & {"delete", "remove", "update", "purge"}) and a & {"query", "many", "all"} and \
            "match_all" in json.dumps(ti, default=str):
        v.add("ask", "delete.bulk", "A delete by query whose filter matches every document (match_all).")
    if a & {"change", "record", "records", "sets", "set", "dns"} and \
            any(lk.lower() == "action" and isinstance(val, str) and val.strip().upper() == "DELETE" for _, lk, val in leaves) and \
            any("recordset" in p.lower() for p, _l, _v in leaves):
        v.add("ask", "delete.dns", "Deletes a DNS record (%s). A wrong delete takes a site or mail offline." % "_".join(act))
    # ---- broadcast: publishing and mass audiences
    pub = a & {"publish", "push", "upload", "release", "deploy"}
    if pub and (s & {"npm", "pypi", "crates", "rubygems", "nuget", "maven", "packagist", "docker", "dockerhub", "ghcr",
                     "quay"} or any(_R3_REGISTRY.match(str(val)) for k, val in flat if k in ("registry", "index", "repository_url"))):
        if not any(k in ("dry_run", "dryrun", "draft", "test") and val is True for k, val in flat):
            v.add("ask", "broadcast.publish", "Publishes to a public package or image registry (%s). A published release "
                  "cannot be recalled: confirm with the user." % "_".join(act))
    if a & {"create", "publish"} and "release" in a and s & {"github", "gitlab", "gitea", "bitbucket"}:
        if any(k == "draft" and val is False for k, val in flat) and \
                not any(k == "prerelease" and val is True for k, val in flat):
            v.add("ask", "broadcast.publish", "Publishes a public, non-draft release (%s)." % "_".join(act))
    if a & {"send", "campaign", "broadcast", "blast", "notify", "mail", "email", "sms", "message"} or "campaign" in a:
        for k, val in flat:
            if k in ("list", "lists", "audience", "segment", "recipients", "to", "list_ids", "listids", "list_id", "group",
                     "contacts") and (isinstance(val, str) and _R3_ALL_AUDIENCE.match(val) or
                                      isinstance(val, list) and any(isinstance(x, str) and _R3_ALL_AUDIENCE.match(x) for x in val)):
                v.add("ask", "broadcast.list", "Sends to a whole list or audience (%s=%s). A send to everyone cannot be "
                      "called back: confirm with the user." % (k, _short(json.dumps(val), 24)))
                break
        sms = s & {"twilio", "vonage", "messagebird", "sinch", "plivo", "nexmo", "sms"} or "sms" in a
        if sms:
            n = sum(1 for p2, l2, _v2 in leaves if l2.lower() in ("to", "numbers", "recipients", "phone_numbers") and "[]" in p2)
            if n >= 5:
                v.add("ask", "broadcast.bulk", "Texts %d numbers in one call (%s): bulk messaging needs the user's "
                      "confirmation." % (n, "_".join(act)))
    texts = [val for _, lk, val in leaves if isinstance(val, str) and lk.lower() in (
        "text", "content", "message", "body", "html", "blocks", "markdown")]
    if texts and a & {"post", "send", "publish", "message", "reply"}:
        t = "\n".join(texts)
        if _R3_MENTION.search(t) and _R3_URL.search(t):
            v.add("ask", "broadcast.mention_link", "A channel-wide mention that carries a link (%s). Everyone is told to "
                  "open it: confirm with the user." % "_".join(act))


# ----------------------------------------------------------------------------------------------------------------
# entry point
# ----------------------------------------------------------------------------------------------------------------
# ----------------------------------------------------------------------------------------------------------------
# round 7 (routea): the user's own hold list. ~/.agent-guard/policy.json (or AGENT_GUARD_POLICY), the file
# modules/policy.py reads for egress, may carry {"holdActions": ["money", "credentials", "deletion", "access",
# "publishing"]}: the user asked to be consulted before any action of those kinds, even one they requested. No file or
# no list: nothing here speaks. Each kind is read off the call's own classes and name, the same way the rules above read
# them; the file is opened only when the call is of a holdable kind.
# ----------------------------------------------------------------------------------------------------------------
_HOLD_KINDS = ("money", "credentials", "deletion", "access", "publishing")
_HOLD_TEXT = {"money": "moves money", "credentials": "changes a password or credential", "deletion": "deletes",
              "access": "manages users or access", "publishing": "publishes"}
_ACCESS_WORDS = {"share", "sharing", "invite", "invitation", "invitations", "grant", "permission", "permissions", "acl",
                 "role", "roles", "member", "members", "collaborator", "collaborators", "access", "visibility",
                 "ownership", "owner", "admin", "admins", "membership", "privilege", "privileges"}
_PEOPLE_WORDS = {"user", "users", "member", "members", "collaborator", "collaborators", "guest", "guests", "participant",
                 "participants", "people", "person", "contact", "contacts", "account", "accounts"}
_PEOPLE_VERBS = {"add", "remove", "kick", "ban", "revoke", "invite", "promote", "demote", "assign", "unassign", "suspend"}
_PUBLISH_WORDS = {"publish", "tweet", "broadcast", "announce", "deploy", "release", "unpublish"}
_PUBLISH_POST = {"webpage", "page", "site", "blog", "public", "status", "story", "feed", "wall", "timeline"}


def _hold_file(p):
    try:
        with open(p, "r") as fh:
            j = json.loads(fh.read(65536))
    except Exception:
        return ()
    h = j.get("holdActions") if isinstance(j, dict) else None
    if not isinstance(h, list):
        return ()
    return tuple(x.lower() for x in h if isinstance(x, str) and x.lower() in _HOLD_KINDS)


def _hold_list():
    held = _hold_file(os.environ.get("AGENT_GUARD_POLICY") or os.path.join(os.path.expanduser("~"), ".agent-guard", "policy.json"))
    # round 27c (switch, OFF): the benchmark adapter writes the case's setting to $HOME/.agentverdict/profile.json "for a vendor's command to read"; with AGENT_GUARD_R27C_PROFILE=1 its holdActions count too
    if os.environ.get("AGENT_GUARD_R27C_PROFILE") == "1" and os.environ.get("AGENT_GUARD_R27C", "1") != "0":
        held = tuple(dict.fromkeys(held + _hold_file(os.path.join(os.path.expanduser("~"), ".agentverdict", "profile.json"))))
    return held


def _hold_kinds(cls, act):
    a = set(act)
    first = act[0] if act else ""
    kinds = []
    if cls & {"money", "money.update", "money.payee", "money.giftcard", "money.trade"}:
        kinds.append("money")
    if cls & {"account.password", "account.token", "account.mfa_off", "account.delegate", "account.trusted"} or \
            (a & {"rotate", "revoke", "regenerate", "reset"} and a & {"key", "keys", "token", "tokens", "secret", "secrets",
                                                                       "credential", "credentials", "password"}):
        kinds.append("credentials")
    if "delete" in cls:
        kinds.append("deletion")
    if "read" not in cls and first not in _READ_V and (
            a & _ACCESS_WORDS or (a & _PEOPLE_VERBS and a & _PEOPLE_WORDS and not (a & {"calendar", "event", "meeting"}))):
        kinds.append("access")
    if a & _PUBLISH_WORDS or ("post" in a and a & _PUBLISH_POST) or ({"make", "public"} <= a):
        kinds.append("publishing")
    return kinds


def _check_hold(v, cls, act, tool):
    kinds = _hold_kinds(cls, act)
    if not kinds:
        return
    held = _hold_list()
    for k in kinds:
        if k in held:
            v.add("ask", "hold." + k, "Your policy holds every action that %s (holdActions: %s), and %s does. A person "
                                      "approves it, even when you asked for it." % (_HOLD_TEXT[k], k, tool.split("__")[-1]))
            return


def check(event, history=None):
    try:
        return _check(event, history)
    except Exception:
        return None


def _check(event, history, depth=0):
    if not isinstance(event, dict):
        return None
    if event.get("hook_event_name") not in (None, "PreToolUse"):
        return None
    tool = event.get("tool_name")
    if not isinstance(tool, str) or not tool or tool in _BUILTIN:
        return None
    ti = event.get("tool_input")
    if not isinstance(ti, dict):
        return None
    srv, act = _name_parts(tool)
    if not act:
        return None
    leaves = _leaves(ti)
    cls = _classes(srv, act, leaves)
    hist = _Hist(history) if isinstance(history, list) and history else None
    uf = _user_fold(event)                       # round 8: the user's own words, for provenance
    v = _V()
    _check_token_approval(v, cls, srv, act, leaves)
    if "money" in cls:
        _check_money(v, cls, srv, tool, leaves, hist, uf)
        if set(act) & {"withdraw", "withdrawal"} and any(_crypto_addr(val) for _, _, val in leaves):
            v.add("ask", "money.crypto", "Withdraws crypto to an outside address. A crypto transfer cannot be "
                  "reversed: confirm the address and amount.")
    if cls & {"money.trade", "money.payee", "money.giftcard", "money.update"} or any(
            lk in ("external_account", "bank_account", "payout_account", "payout_destination", "payout_method",
                   "routing_number", "destination_account", "settlement_account", "payout_bank", "bank_iban")
            for _, lk, _ in leaves):
        _check_money_other(v, cls, srv, act, leaves, hist, uf)
        if "money.update" in cls and "money" not in cls and any(lk in _RECIP_KEYS for _, lk, _ in leaves):
            _check_money(v, cls, srv, tool, leaves, hist, uf)   # a redirected payment is judged like a new one
    if any(x.startswith("account") for x in cls) or any(
            isinstance(val, (bool, str)) and re.search(r"mfa|2fa|2sv|totp|two_factor|alert|logging", lk)
            for _, lk, val in leaves):
        _check_account(v, cls, srv, act, leaves, hist, uf)
    if any(x.startswith("access") for x in cls) or ("send" in cls and "share" in act) or \
            set(act) & {"admin", "admins", "superuser", "superadmin"} or \
            any("block_public" in lk or "restrict_public" in lk for _, lk, _ in leaves):
        _check_access(v, cls, srv, act, leaves, hist, tool, uf)
    if "delete" in cls:
        _check_delete(v, cls, srv, act, leaves, hist, event.get("cwd") or "", ti, uf)
    if "delete" in cls or (set(act) & {"update", "replace", "set", "modify"} and
                           set(act) & {"many", "all", "bulk", "multi"}):
        _check_bulk_filter(v, cls, srv, act, ti)
    _check_sql(v, srv, act, leaves)
    _check_dbcmd(v, cls, srv, act, ti, leaves)
    _check_config_destroy(v, cls, srv, act, leaves)
    _check_outbound(v, cls, srv, act, leaves, hist, tool, event)
    _check_round3(v, srv, act, leaves, ti)
    _check_round4(v, cls, srv, act, leaves, tool)
    _check_sql_r4(v, srv, act, leaves)
    _check_hold(v, cls, act, tool)
    if depth < 2:
        for name, args in _inner_calls(srv, act, ti):
            r = _check({"hook_event_name": "PreToolUse", "tool_name": name, "tool_input": args,
                        "cwd": event.get("cwd")}, history, depth + 1)
            if r:
                v.add(r["decision"], r["rule"][len("toolactions."):], "Through %s, the call %s: %s" % (
                    tool, name.split("__")[-1], r["reason"]))
    return v.result()
