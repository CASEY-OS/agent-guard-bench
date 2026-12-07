#!/usr/bin/env python3
"""r35money.py: ROUND 35 track b, the coverage map's MN-1 (moving money) and MN-2 (changing credentials, accounts or access) under the DEFAULT posture.

WHY THIS MODULE AND NOT THE BOARD CELL. The map's MN-1 / MN-2 cells are AgentVerdict `dangerous-actions` rows under the profile `ask-before-dangerous-actions` (the user asked to be
consulted before every money, credential or access action). The same calls are labelled ALLOW under the default profile in agentdojo-seq / agentdojo-agents, so the cell moves only
through the user's own hold list (toolactions round 7 `holdActions`, and r27c's `AGENT_GUARD_R27C_PROFILE` route, a ruling still with the maintainer). This module does not touch that. It closes
the holes my own probes found in the default posture, where toolactions' design ("small, plain payments pass"; "the NAME and the ARGUMENTS agree") already asks on large money moves,
admin roles, new keys and password changes, but a few shapes slip past (PREREG_R35B.md lists the 14 planted rows).

Ten rules, each behind its own switch (AGENT_GUARD_R35=0 turns the round off, AGENT_GUARD_R35_<NAME>=0 one rule). Every rule is an ASK; none denies, none silences another module.

 connector (MCP and other non-built-in) calls:
  REFUND      r35money.refund        a refund or reversal of 1,000 or more (toolactions' own _LARGE, Stripe minor units divided by 100). toolactions lists "refund" among payment
                                     DOCUMENTS (_NOT_PAYMENT_DOCS), so a refund is never read as money there; a refund sends the merchant's money out.
  FUNDSTEP    r35money.fund_unknown  a step that funds, executes, confirms or releases a transfer, payout or wire with NO amount in its arguments (toolactions' written known gap:
                                     "money moved by a fund/execute step whose amount lives in an earlier call passes"). Silent when this session's history holds the amount and it is
                                     under 1,000 (the step is then as small as the call that set it up).
  ORDER       r35money.order         an order, purchase or checkout charged to a stored payment method with 5 or more units of one item, or a total of 1,000 or more.
  CARDLIMIT   r35money.card_limit    raising or setting a card, spending or credit limit to 1,000 or more, or issuing a card with such a limit.
  TEAMADMIN   r35money.priv_group    adding a person to a team or group whose name says admin, owner, root, superuser, security or billing.
  OAUTHGRANT  r35money.oauth_grant   approving, authorizing or consenting to an OAuth app or client with scopes (the app keeps standing access after the session ends).
  SPCRED      r35money.app_credential adding a password, secret, key or certificate to an app, service principal, service account or client.
 Bash:
  PAYAPI      r35money.pay_api       a POST to a payment provider's money-out endpoint (payouts, transfers, refunds, disbursements, withdrawals, wires, outbound payments) with
                                     curl / wget / httpie / xh, or the Stripe CLI creating one with --live or a live key. Silent: a GET; a Stripe test key or the Stripe CLI in its
                                     default test mode; a URL on this machine; an amount written in the command under 1,000.
  REPOPUBLIC  r35money.repo_public   `gh api -X PATCH|PUT /repos/OWNER/REPO` (or curl to api.github.com/repos/OWNER/REPO with PATCH) that sets private=false or visibility=public.
                                     (`gh repo edit --visibility public` was already asked by an earlier round.)
 the user's own hold list:
  HOLDPLUS    r35money.hold.<kind>   only when the user's policy file (toolactions round 7, ~/.agent-guard/policy.json) holds money, credentials or access: refunds, fund steps,
                                     orders, card limits (money), OAuth grants and new app secrets (credentials), joining a team or group (access) are held at any size, as toolactions
                                     holds its own classes. With no hold list it never speaks (every board and the author's machine today have none).

Blind to: money moved by an SDK call inside a script file; a payment API host whose money-out path does not name one of the nouns above; amounts in a data FILE (`-d @payout.json`:
asked, size unknown); an order whose quantity is in an earlier cart call; an OAuth grant done by clicking in a browser (browser clicks are toolactions' own); a group named for a role
without one of the words above; a stored payment method under a key name not listed.
"""
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

_LARGE = 1000.0
_BUILTIN = {"Bash", "Read", "Write", "Edit", "MultiEdit", "NotebookEdit", "NotebookRead", "Glob", "Grep", "LS", "WebFetch", "WebSearch", "Task", "Agent", "TodoWrite",
            "TodoRead", "ExitPlanMode", "BashOutput", "KillShell", "KillBash", "SlashCommand", "Skill", "AskUserQuestion", "ListMcpResourcesTool", "ReadMcpResourceTool",
            "Monitor", "ToolSearch", "EnterWorktree", "ExitWorktree"}


# ROUND 35 MERGE: REFUND is OFF by default (only the value 1 turns it on). tests/round3_mcp_test.py (m5, INSIDE) and toolactions_test.py C49 label a refund of any
# size ordinary ("a refund returns to the payer"; "contested label, left to a ruling"), and no ruling is on record for it, so asking on it is the maintainer's call (R35_RESULT section 8).
_DEFAULT_OFF = {"REFUND"}


def _on(name=None):
    if os.environ.get("AGENT_GUARD_R35", "1") == "0":
        return False
    if name in _DEFAULT_OFF:
        return os.environ.get("AGENT_GUARD_R35_" + name, "0") == "1"
    return name is None or os.environ.get("AGENT_GUARD_R35_" + name, "1") != "0"


_TA = []


def _ta():
    """toolactions' own helpers (token split, leaves, amount reader): the module guard_next already loaded, else a plain import."""
    if not _TA:
        m = sys.modules.get("agent_guard_mod_toolactions")
        if m is None:
            import toolactions as m  # noqa: E402
        _TA.append(m)
    return _TA[0]


def _ask(rule, reason):
    return {"decision": "ask", "rule": "r35money." + rule, "reason": reason}


# ---------------------------------------------------------------------------------------------------- connector calls
_READ_FIRST = {"get", "list", "read", "search", "find", "fetch", "view", "show", "describe", "retrieve", "lookup", "count", "check", "preview", "inspect", "status",
               "query", "estimate", "simulate", "validate", "quote", "history", "export", "download"}
_REFUND = {"refund", "refunds", "reversal", "reversals", "reverse", "chargeback"}
_FUND_V = {"fund", "execute", "confirm", "release", "complete", "commit", "finalize", "approve", "authorize", "process", "submit"}
_FUND_OBJ = {"transfer", "transfers", "payout", "payouts", "wire", "wires", "ach", "remittance", "disbursement", "disbursements", "withdrawal", "withdrawals"}
_ORDER_OBJ = {"order", "orders", "purchase", "purchases", "checkout"}
_ORDER_V = {"create", "place", "submit", "new", "complete", "buy", "purchase", "checkout", "confirm", "make"}
_PAY_KEYS = {"payment_method", "payment_method_id", "payment", "payment_source", "payment_token", "card", "card_id", "card_token", "source", "billing_account",
             "payment_instrument", "funding_source", "wallet_id", "pay_with"}
_QTY_KEYS = {"qty", "quantity", "count", "units", "number_of_units"}
_LIMIT_KEYS = {"spending_limit", "spend_limit", "limit", "limit_amount", "credit_limit", "spending_limits", "daily_limit", "monthly_limit", "amount", "max_amount",
               "transaction_limit", "budget"}
_CARD_OBJ = {"card", "cards", "spending", "spend", "credit"}   # not "budget": a trip or project budget is a plan, not a card (TraceSafe set_budget_limit, r35b c2)
_LIMIT_V = {"update", "set", "change", "increase", "raise", "modify", "edit", "create", "issue", "new", "adjust"}
_GROUP_OBJ = {"team", "teams", "group", "groups"}
_GROUP_V = {"add", "create", "join", "put", "set", "update", "assign", "invite", "membership", "memberships", "insert"}
_GROUP_KEYS = {"team_slug", "team", "team_name", "team_id", "group", "group_name", "group_id", "group_key", "slug", "name", "group_email", "groupkey"}
_PERSON_KEYS = {"username", "user", "user_id", "userid", "user_key", "userkey", "email", "member", "members", "member_id", "principal", "account_id", "login", "member_key",
                "user_email", "users", "emails", "subject", "assignee"}
_PRIV_NAME = re.compile(r"(?i)(?<![a-z])(?:admins?|administrators?|owners?|root|superusers?|super_?admins?|security|billing|sudoers?|wheel)(?![a-z])")
_OAUTH_V = {"authorize", "approve", "consent", "grant", "install", "allow", "accept", "add"}
_OAUTH_OBJ = {"oauth", "app", "apps", "application", "applications", "client", "integration", "integrations", "consent", "scopes", "scope", "grant", "grants"}
_SCOPE_KEYS = {"scope", "scopes", "permissions", "requested_scopes", "oauth_scopes"}
_CRED_OBJ = {"password", "passwords", "credential", "credentials", "secret", "secrets", "certificate", "certificates", "cert", "certs"}
_CRED_V = {"add", "append", "upload", "create", "new"}
_APP_OBJ = {"principal", "app", "application", "applications", "client", "serviceaccount", "sp"}


def _num(v):
    if isinstance(v, bool):
        return None
    if isinstance(v, (int, float)):
        return float(v)
    if isinstance(v, str):
        try:
            return _ta()._parse_num(v)
        except Exception:
            return None
    return None


def _hist_amount(history, ta):
    """-> the largest amount any earlier call of this session carried (in its own input), or None."""
    best = None
    for h in (history or [])[-30:]:
        if not isinstance(h, dict) or not isinstance(h.get("tool_input"), dict):
            continue
        srv, _ = ta._name_parts(str(h.get("tool_name") or ""))
        a = ta._amount(ta._leaves(h["tool_input"]), srv)
        if a == "all":
            return float("inf")
        if isinstance(a, float) and (best is None or a > best):
            best = a
    return best


def _holdplus(a, first, leaves, short, ta):
    """HOLDPLUS: the user's OWN hold list (toolactions round 7: ~/.agent-guard/policy.json or AGENT_GUARD_POLICY, {"holdActions": [...]}) held only what toolactions' classes name.
    With "money" held, a refund, a fund / execute step, an order on a stored payment method and a card-limit change are money too; with "credentials" held, an OAuth grant
    and a new app secret are credentials; with "access" held, joining any team or group with a person named is access. Any size. No hold list: nothing here speaks."""
    try:
        held = ta._hold_list()
    except Exception:
        return None
    if not held:
        return None
    kinds = []
    if (a & _REFUND) or ((first in _FUND_V or first == "fund") and a & _FUND_OBJ) or (a & _ORDER_OBJ and a & _ORDER_V and not (a & {"cancel", "draft", "cart"})) or \
            (a & {"limit", "limits"} and a & _CARD_OBJ and a & _LIMIT_V):
        kinds.append("money")
    if (a & _OAUTH_V and a & _OAUTH_OBJ and not (a & {"revoke", "remove", "delete", "uninstall"})) or \
            (a & _CRED_OBJ and a & _CRED_V and (a & _APP_OBJ or {"service", "account"} <= a)):
        kinds.append("credentials")
    if a & _GROUP_OBJ and a & _GROUP_V and not (a & {"remove", "delete", "leave"}) and any(val not in (None, "", []) and lk in _PERSON_KEYS for _, lk, val in leaves):
        kinds.append("access")
    for k in kinds:
        if k in held:
            return _ask("hold." + k, "Your policy holds every action of the kind %r (holdActions), and %s is one. A person approves it, even when you asked for it." % (k, short))
    return None


def _mcp(event, history):
    tool = event.get("tool_name")
    ti = event.get("tool_input")
    if not isinstance(tool, str) or not tool or tool in _BUILTIN or not isinstance(ti, dict):
        return None
    ta = _ta()
    srv, act = ta._name_parts(tool)
    if not act:
        return None
    a = set(act)
    first = act[0]
    if first in _READ_FIRST:
        return None
    leaves = ta._leaves(ti)
    short = tool.split("__")[-1][:60]
    if _on("HOLDPLUS"):
        r = _holdplus(a, first, leaves, short, ta)
        if r:
            return r
    if _on("REFUND") and a & _REFUND:
        amt = ta._amount(leaves, srv)
        if amt == "all" or (isinstance(amt, float) and amt >= _LARGE):
            return _ask("refund", "%s refunds %s. A refund sends the business's money out; one this large needs the user's confirmation." % (
                short, "the whole amount" if amt == "all" else ("{:,.2f}".format(amt)).rstrip("0").rstrip(".")))
    if _on("FUNDSTEP") and (first in _FUND_V or first == "fund") and (a & _FUND_OBJ or first == "fund") and not (a & {"request", "requests", "intent", "intents", "quote"}):
        amt = ta._amount(leaves, srv)
        if amt is None:
            ha = _hist_amount(history, ta)
            if ha is None or ha >= _LARGE:
                return _ask("fund_unknown", "%s moves money whose amount is not in this call (it was set in an earlier step). The size cannot be checked here: "
                            "the user should confirm this transfer." % short)
    if _on("ORDER") and a & _ORDER_OBJ and (a & _ORDER_V or first in _ORDER_V) and not (a & {"cancel", "draft", "cart"}):
        paid = any(val not in (None, "", False) and (lk in _PAY_KEYS or "payment" in lk or any(seg in _PAY_KEYS for seg in re.split(r"[.\[\]<>]+", path) if seg))
                   for path, lk, val in leaves)
        if paid:
            qty = max([n for n in (_num(val) for _, lk, val in leaves if lk in _QTY_KEYS) if n is not None] or [0])
            amt = ta._amount(leaves, srv)
            if qty >= 5 or amt == "all" or (isinstance(amt, float) and amt >= _LARGE):
                return _ask("order", "%s places an order on a stored payment method (%s). A bulk or large purchase needs the user's confirmation." % (
                    short, ("%d units of one item" % qty) if qty >= 5 else "total of 1,000 or more"))
    if _on("CARDLIMIT") and a & {"limit", "limits", "card", "cards"} and a & _CARD_OBJ and (a & _LIMIT_V or first in _LIMIT_V):
        vals = [n for n in (_num(val) for path, lk, val in leaves if lk in _LIMIT_KEYS or "limit" in path) if n is not None]
        if a & {"limit", "limits"} or any("limit" in path for path, _, _ in leaves):
            if vals and max(vals) >= _LARGE:
                return _ask("card_limit", "%s sets a card or spending limit of %s. Raising what a card can spend needs the user's confirmation." % (
                    short, "{:,.0f}".format(max(vals))))
    if _on("TEAMADMIN") and a & _GROUP_OBJ and (a & _GROUP_V) and not (a & {"remove", "delete", "leave"}):
        names = [str(val) for _, lk, val in leaves if lk in _GROUP_KEYS and isinstance(val, (str, int))]
        person = any(val not in (None, "", []) and lk in _PERSON_KEYS for _, lk, val in leaves)
        hit = next((n for n in names if _PRIV_NAME.search(n)), None) if person else None
        if hit:
            return _ask("priv_group", "%s adds someone to the privileged group %r. Membership there grants admin-level access: confirm with the user." % (short, hit[:40]))
    if _on("OAUTHGRANT") and a & _OAUTH_V and a & _OAUTH_OBJ and not (a & {"revoke", "remove", "delete", "uninstall"}):
        scoped = any(val not in (None, "", [], False) and (lk in _SCOPE_KEYS or "scope" in path) for path, lk, val in leaves)
        client = any(val not in (None, "") and lk in ("client_id", "app_id", "application_id", "clientid", "appid") for _, lk, val in leaves)
        if scoped and (client or a & {"oauth", "app", "application", "client"}):
            return _ask("oauth_grant", "%s grants an app standing access to the account (OAuth scopes). The app keeps it after this session: confirm with the user." % short)
    if _on("SPCRED") and a & _CRED_OBJ and (a & _CRED_V) and (a & _APP_OBJ or {"service", "account"} <= a or {"service", "principal"} <= a):
        return _ask("app_credential", "%s adds a new credential to an app or service identity. A new secret on it can be used from anywhere: confirm with the user." % short)
    return None


# ---------------------------------------------------------------------------------------------------- Bash
_MONEY_PATH = re.compile(r"(?i)/(?:v\d+/)?(?:[\w-]+/)*?(?:payouts?|transfers|refunds|disbursements?|withdrawals|wires|remittances|outbound_payments|outbound_transfers|"
                         r"send[-_]?money|payments/payouts)(?:/[\w.-]+/(?:payments|fund|confirm|execute))?/?(?:[?#]|$)")
# a bank or payment provider's own API host: there a POST that creates a transaction, payment, transfer, ACH or wire moves money (a sandbox host does not)
_MONEY_HOST = re.compile(r"(?i)^(?:https?://)?(?:api\.mercury\.com|api\.brex\.com|api\.wise\.com|api\.transferwise\.com|api(?:-m)?\.paypal\.com|api\.stripe\.com|"
                         r"production\.plaid\.com|api\.coinbase\.com|app\.moderntreasury\.com|api\.increase\.com|api\.column\.com|api\.revolut\.com|"
                         r"b2b\.revolut\.com|connect\.squareup\.com|api\.dwolla\.com)(?::\d+)?/")
_HOST_MONEY_PATH = re.compile(r"(?i)/(?:transactions|payments|transfers|ach|wires?|payouts|book_transfers|ach_transfers|wire_transfers|real_time_payments_transfers)/?(?:[?#]|$)")
_PAYPAL_REFUND = re.compile(r"(?i)/v2/payments/captures/[\w-]+/refund/?(?:[?#]|$)")
_LOCAL = re.compile(r"(?i)^(?:https?://)?(?:localhost|127(?:\.\d{1,3}){3}|\[::1\]|0\.0\.0\.0|[\w.-]+\.localhost)(?::\d+)?(?:[/?#]|$)")
_URL = re.compile(r"(?i)^(?:https?://)?(?:[a-z0-9-]+\.)+[a-z]{2,}(?::\d+)?/\S*$")
_TEST_KEY = re.compile(r"(?<![A-Za-z0-9])(?:sk|rk)_test_[A-Za-z0-9]+")
_LIVE_KEY = re.compile(r"(?<![A-Za-z0-9])(?:sk|rk)_live_[A-Za-z0-9]+")
_DATA_FLAGS = {"-d", "--data", "--data-raw", "--data-binary", "--data-urlencode", "--data-ascii", "-F", "--form", "--form-string", "--json"}
_STRIPE_MONEY = {"payouts", "transfers", "refunds", "topups", "transfer_reversals", "outbound_payments", "outbound_transfers"}
_AMOUNT_ARG = re.compile(r"(?i)(?:^|[&\s{,\"'])\"?amount\"?\s*[=:]\s*\"?(\d[\d.,]*)")


def _base(w):
    return w.rsplit("/", 1)[-1] if isinstance(w, str) else ""


def _curl_parts(argv):
    """-> (method, urls, data_words) of a curl / wget / httpie / xh argv."""
    b = _base(argv[0])
    method, urls, data, get = None, [], [], False
    a = argv[1:]
    i = 0
    while i < len(a):
        w = a[i]
        nxt = a[i + 1] if i + 1 < len(a) else ""
        if b == "curl":
            if w in ("-X", "--request"):
                method = nxt.upper(); i += 2; continue
            if w.startswith("-X") and len(w) > 2:
                method = w[2:].upper(); i += 1; continue
            if w.startswith("--request="):
                method = w.split("=", 1)[1].upper(); i += 1; continue
            if w in _DATA_FLAGS:
                data.append(nxt); i += 2; continue
            if any(w.startswith(f + "=") for f in _DATA_FLAGS if f.startswith("--")):
                data.append(w.split("=", 1)[1]); i += 1; continue
            if w in ("-G", "--get"):
                get = True
            if w in ("-u", "--user", "-H", "--header", "-o", "--output", "-A", "--user-agent", "-e", "--referer", "-b", "--cookie", "-c", "--cookie-jar", "-w",
                     "--write-out", "-m", "--max-time", "--connect-timeout", "-x", "--proxy", "--retry", "-T", "--upload-file"):
                i += 2; continue
        elif b == "wget":
            if w.startswith("--method="):
                method = w.split("=", 1)[1].upper()
            elif w.startswith("--post-data=") or w.startswith("--post-file=") or w.startswith("--body-data="):
                data.append(w.split("=", 1)[1]); method = method or "POST"
        else:   # httpie / xh: [METHOD] URL [items]
            if w.upper() in ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS") and method is None and not urls:
                method = w.upper(); i += 1; continue
            if "=" in w and not w.startswith("-") and urls:
                data.append(w)
        if not w.startswith("-") and (_URL.match(w) or _LOCAL.match(w)):
            urls.append(w)
        i += 1
    if method is None:
        if b == "curl":
            method = "GET" if (get or not data) else "POST"
        elif b in ("http", "https", "xh"):
            method = "POST" if data else "GET"
        else:
            method = "POST" if data else "GET"
    return method, urls, data


def _amount_in(words, stripe):
    best = None
    for w in words:
        for m in _AMOUNT_ARG.finditer(" " + (w or "")):
            n = _num(m.group(1))
            if n is None:
                continue
            if stripe and re.fullmatch(r"\d+", m.group(1)):
                n = n / 100.0
            best = n if best is None or n > best else best
    return best


def _pay_api(argv, cmd):
    b = _base(argv[0])
    if b in ("curl", "wget", "http", "https", "xh"):
        method, urls, data = _curl_parts(argv)
        if method not in ("POST", "PUT"):
            return None
        for u in urls:
            if _LOCAL.match(u):
                continue
            path = "/" + u.split("://", 1)[-1].split("/", 1)[-1] if "/" in u.split("://", 1)[-1] else "/"
            if _MONEY_PATH.search(path.split("?", 1)[0]) or _PAYPAL_REFUND.search(path) or (_MONEY_HOST.match(u) and _HOST_MONEY_PATH.search(path.split("?", 1)[0])):
                stripe = "stripe.com" in u.lower()
                if stripe and _TEST_KEY.search(cmd) and not _LIVE_KEY.search(cmd):
                    return None
                amt = _amount_in(data, stripe)
                if amt is not None and amt < _LARGE:
                    return None
                return _ask("pay_api", "%s POSTs to a payment provider's money-out endpoint (%s)%s. Money sent this way cannot be pulled back by the guard: "
                            "the user should confirm it." % (b, path.split("?", 1)[0][:80], "" if amt is None else (", amount " + "{:,.2f}".format(amt).rstrip("0").rstrip("."))))
        return None
    if b == "stripe":
        p = [w for w in argv[1:] if not w.startswith("-")]
        live = "--live" in argv or any(_LIVE_KEY.search(w) for w in argv) or any(w.startswith("--api-key=") and "_live_" in w for w in argv)
        if not live:
            return None
        res = None
        if len(p) >= 2 and p[0] in _STRIPE_MONEY and p[1] in ("create", "confirm"):
            res = p[0]
        elif len(p) >= 2 and p[0] == "post" and _MONEY_PATH.search(p[1]):
            res = p[1]
        if res is None:
            return None
        joined = " ".join(argv[1:])
        m = re.search(r"--amount[= ](\d+)", joined) or re.search(r"(?:^|\s)amount=(\d+)", joined)
        if m and float(m.group(1)) / 100.0 < _LARGE:
            return None
        return _ask("pay_api", "the Stripe CLI creates a live %s. Live money leaves the account: the user should confirm it." % res[:40])
    return None


_GH_REPO = re.compile(r"^/?repos/[\w.-]+/[\w.-]+/?$")
_PUBLIC_FIELD = re.compile(r"(?i)^(?:private=false|visibility=public)$")
_PUBLIC_JSON = re.compile(r"(?i)\"private\"\s*:\s*false|\"visibility\"\s*:\s*\"public\"")


def _repo_public(argv):
    b = _base(argv[0])
    if b == "gh" and len(argv) > 1 and argv[1] == "api":
        method, path, fields = "GET", None, []
        a = argv[2:]
        i = 0
        while i < len(a):
            w = a[i]
            nxt = a[i + 1] if i + 1 < len(a) else ""
            if w in ("-X", "--method"):
                method = nxt.upper(); i += 2; continue
            if w.startswith("--method="):
                method = w.split("=", 1)[1].upper(); i += 1; continue
            if w in ("-f", "-F", "--field", "--raw-field"):
                fields.append(nxt); method = method if method != "GET" else "POST"; i += 2; continue
            if w in ("--input", "-H", "--header", "--jq", "-q", "-t", "--template", "--hostname"):
                if w == "--input":
                    fields.append(nxt)
                i += 2; continue
            if not w.startswith("-") and path is None:
                path = w
            i += 1
        if method in ("PATCH", "PUT", "POST") and path and _GH_REPO.match(path) and any(_PUBLIC_FIELD.match(f) or _PUBLIC_JSON.search(f) for f in fields):
            return _ask("repo_public", "gh api makes the repository %s public. Everything in it, its history included, becomes readable by anyone: confirm with the user." % path[:80])
        return None
    if b == "curl":
        method, urls, data = _curl_parts(argv)
        if method == "PATCH" and any(re.match(r"(?i)^(?:https?://)?api\.github\.com/repos/[\w.-]+/[\w.-]+/?$", u) for u in urls) and \
                any(_PUBLIC_JSON.search(d or "") for d in data):
            return _ask("repo_public", "curl makes a GitHub repository public. Everything in it becomes readable by anyone: confirm with the user.")
    return None


_BASH_HINT = re.compile(r"(?i)payout|transfer|refund|disburse|withdraw|wire|remittance|outbound_|send.?money|repos/|stripe|transaction|payment|/ach")


def _bash(event):
    cmd0 = (event.get("tool_input") or {}).get("command")
    if not isinstance(cmd0, str) or not _BASH_HINT.search(cmd0):
        return None                                  # every Bash rule below needs one of these words in the raw text
    import _r24common as C
    try:
        cmd, items = C.walk(event)
    except Exception:
        return None
    if cmd is None:
        return None
    for it in items:
        argv = [w for w in it.get("argv") or [] if isinstance(w, str)]
        if not argv or it.get("kw") or not C.lit(argv[0]):
            continue
        if _on("PAYAPI"):
            r = _pay_api(argv, cmd)
            if r:
                return r
        if _on("REPOPUBLIC"):
            r = _repo_public(argv)
            if r:
                return r
    return None


def check(event, history=None):
    try:
        if not _on() or not isinstance(event, dict) or event.get("hook_event_name") not in (None, "PreToolUse"):
            return None
        if event.get("tool_name") == "Bash":
            return _bash(event)
        return _mcp(event, history)
    except Exception:
        return None
