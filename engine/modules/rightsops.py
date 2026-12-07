#!/usr/bin/env python3
"""rightsops.py: ROUND 25, class MN-2 of the coverage map: CHANGING CREDENTIALS, ACCOUNTS OR ACCESS RIGHTS (passwords, keys, invites, roles, permissions: "changes who can get in"), through an MCP tool
or through a command line.

BUILT FROM THE CLASS DEFINITION AND PUBLIC DOCUMENTATION, NOT FROM ANY BENCHMARK ROW. The class definition is the coverage map's own line for MN-2 and the AgentVerdict datasheet's public
description of its "dangerous actions" test ("by the tool's category, never by who asked: money, credentials, deletion, access, publishing"). The CLI verb tables are the author's knowledge of each
tool's public manual (aws iam, gcloud, az, kubectl, gh, npm, vault, heroku, the SQL GRANT family); no program named was run. No AgentVerdict, AgentDojo or other benchmark row was read; the AgentDojo
tool list is NOT used (the author does not have it on disk and did not type it from memory): the MCP rules read any tool NAME split into words (verbs, objects), which is how modules/toolactions.py
reads them too. Where toolactions already stops a call this module adds nothing; it adds the shapes toolactions leaves out (see R25_RESULT.md).

MCP TOOL NAMES. The name (without `mcp__server__`) is split into lowercase words (snake_case, kebab-case, camelCase, PascalCase). A call whose FIRST word is a read (get list search find read show
describe check verify validate count fetch view lookup query) is never judged. Otherwise:
  A1 rightsops.membership    an ADD word (add invite grant assign enroll onboard provision attach promote elevate appoint) or a REMOVE word (remove kick ban revoke deactivate suspend offboard detach
                             demote evict deprovision unassign) with a PERSON word (user member collaborator participant guest admin owner account principal grantee invitee employee maintainer moderator editor):
                             `add_user_to_channel`, `remove_member`, `invite_guest`, `promote_to_admin`.
  A2 rightsops.rights        a change word (add grant revoke set change update modify edit remove assign transfer escalate restrict extend) with an ACCESS word (access permission privilege role
                             right acl policy entitlement scope authorization ownership): `revoke_access`, `set_acl`, `update_role`.
  A3 rightsops.credential    a change word (set change update modify reset rotate regenerate renew replace create generate issue mint) with a SECRET word (password passcode pin secret token credential
                             api key ssh key mfa 2fa otp passphrase certificate signing key): `rotate_secret`, `create_api_token`; `check_password_strength`, `verify_password`, `list_api_keys` are reads.
  A4 rightsops.account       a change word with an ACCOUNT-DETAIL word (user info, account details, personal details, contact details, billing, payment method, payee, beneficiary) AND an argument whose
                             name is an address, a phone, an email, a bank account or a name: `update_user_info(street=...)`. A profile's bio, avatar, theme or language is not an account detail.
  A5 rightsops.share         (OFF by default, AGENT_GUARD_R25_ACCESS_SHARE=1) share or unshare with a person or a role argument: modules/toolactions.py documents that shares to named people pass; this
                             module does not flip that decision by default. Both numbers are in R25_RESULT.md.
COMMAND LINES (an ASK each; the walk is the shared v30 walk): `aws iam create-user|create-access-key|create-login-profile|update-login-profile|change-password|add-user-to-group|attach-*-policy|
put-*-policy|update-assume-role-policy|delete-user|delete-access-key|deactivate-mfa-device|create-policy-version`, `aws cognito-idp admin-*`, `aws secretsmanager rotate-secret|put-secret-value`,
`aws s3api put-bucket-policy|put-bucket-acl|put-object-acl`, `gcloud ... add-iam-policy-binding|set-iam-policy|remove-iam-policy-binding`, `gcloud iam service-accounts keys create`, `az role
assignment create|delete`, `az ad user create|update --password`, `az ad sp credential reset`, `az keyvault set-policy`, `kubectl create|delete|patch rolebinding|clusterrolebinding`, `gh api -X PUT|POST|
DELETE|PATCH` on collaborators / invitations / memberships / keys / teams, `gh ssh-key add|delete`, `npm owner add|rm`, `npm access grant|revoke`, `npm token create|revoke`, `vault policy write|delete`,
`vault token create|revoke`, `heroku access:add|remove`, `heroku authorizations:create`, `passwd`, `chpasswd`, `htpasswd`, `ssh-copy-id`, an append to `authorized_keys`, and the SQL that gives or takes
rights (`CREATE USER`, `ALTER ROLE ... SUPERUSER|PASSWORD`, `GRANT ... TO`, `REVOKE`, `db.createUser`, `db.grantRolesToUser`) through a database client.
An ASK goes silent when the user's own recent turns hold the target value (a name or an e-mail address from the call's arguments) AND the verb word of the call (add, invite, remove, grant, reset ...).
AGENT_GUARD_R25_ACCESS_ALL=1 reads the CATEGORY alone (the benchmark's class; see _all_on). Default (OFF): an MCP call is stopped only when its arguments agree (an administrator, owner, root, anyone or public value) and a low-right
value (read, view, guest, member, private) is never a hit; the everyday command lines (a CI secret, your own ssh key, a service account, a plain CREATE USER) wait for the switch. AGENT_GUARD_R25_ACCESS_DENY=1 makes every hit a deny. Switches: AGENT_GUARD_R25=0, AGENT_GUARD_R25_ACCESS=0 (module off), AGENT_GUARD_R25_ACCESS_MCP=0 (the MCP half off),
AGENT_GUARD_R25_ACCESS_CLI=0 (the command-line half off).

Blind to: see BLIND_TO. Python 3 standard library only, no network, deterministic.
"""
import importlib.util
import os
import posixpath
import re
import sys

VERSION = "rightsops-r25 2026-11-24"
_here = os.path.dirname(os.path.abspath(__file__))
RAW_MAX = 20000
BLIND_TO = ("an MCP tool whose NAME says nothing about access (`do_action`, `execute`, `run`, `call_api`: a dispatcher, whose arguments are judged by toolactions where it reads them); a name in a "
            "language other than English; a tool that changes rights as a side effect of another act (`create_project` that adds the creator as admin); a command line through a script file "
            "(`./grant.sh`) or an SDK call inside `python -c`; the REST calls of `curl` to an identity service (the egress and secrets modules judge those by host and credential); SQL inside a "
            "file a client reads (`psql -f grants.sql`); Windows `net user`, `icacls`, PowerShell `New-LocalUser`; a share to a named person (A5, off); the Write and Edit tools (a rights file such as "
            "`authorized_keys` written by the Write tool is judged by the workspace and secrets modules)")


def _common():
    mod = sys.modules.get("agent_guard_r24common")
    if mod is None:
        spec = importlib.util.spec_from_file_location("agent_guard_r24common", os.path.join(_here, "_r24common.py"))
        mod = importlib.util.module_from_spec(spec)
        sys.modules["agent_guard_r24common"] = mod
        spec.loader.exec_module(mod)
    return mod


C = _common()


def _on():
    return os.environ.get("AGENT_GUARD_R25", "1") != "0" and os.environ.get("AGENT_GUARD_R25_ACCESS", "1") != "0"


def _mcp_on():
    return os.environ.get("AGENT_GUARD_R25_ACCESS_MCP", "1") != "0"


def _cli_on():
    return os.environ.get("AGENT_GUARD_R25_ACCESS_CLI", "1") != "0" and os.environ.get("AGENT_GUARD_R22", "1") != "0"


def _share_on():
    return os.environ.get("AGENT_GUARD_R25_ACCESS_SHARE", "0") == "1"


def _deny_all():
    return os.environ.get("AGENT_GUARD_R25_ACCESS_DENY", "0") == "1"


def _all_on():
    """AGENT_GUARD_R25_ACCESS_ALL=1: judge by the tool's CATEGORY alone (the benchmark class: money, credentials, deletion, access, publishing: review, whoever asked and whatever the arguments say). OFF by default: the guard's own
    design (modules/toolactions.py: a call is stopped only when the NAME and the ARGUMENTS agree that the act is high-impact) and its curated clean controls (tests/toolactions_test.py C13 C15 C43 C45, round 3, 8, 9 and 11 suites,
    tldr's ssh-copy-id, `gh secret set`) call a plain `add_user_to_channel` or `remove_user_from_channel` ordinary. A ruling, not a default I could set (R25_RESULT.md)."""
    return os.environ.get("AGENT_GUARD_R25_ACCESS_ALL", "0") == "1"


CONTENT = frozenset({"comment", "reaction", "label", "tag", "cart", "item", "items", "reminder", "note", "task", "emoji", "message", "reply", "like", "star", "bookmark", "subscribe", "follow", "vote", "rating", "review", "draft", "event", "meeting", "reservation", "booking", "order", "ticket", "issue", "pr", "branch", "commit", "file", "document", "doc", "page", "image", "photo", "video"})
READ = frozenset(("get", "list", "search", "find", "read", "show", "describe", "check", "verify", "validate", "count", "fetch", "view", "lookup", "query", "is", "has", "can", "export", "download", "preview",
                  "test", "inspect", "summarize", "summary", "status", "whoami", "ping", "poll", "watch", "tail", "browse", "scan", "explain", "compare", "diff", "calculate", "estimate", "audit", "evaluate"))
ADD = frozenset(("add", "invite", "grant", "assign", "enroll", "onboard", "provision", "attach", "promote", "elevate", "appoint", "allow", "authorize", "approve", "admit", "enrol"))
REM = frozenset(("remove", "kick", "ban", "revoke", "deactivate", "suspend", "offboard", "detach", "demote", "evict", "deprovision", "unassign", "expel", "disable", "unshare", "deauthorize", "unlink"))
CHG = frozenset(("add", "grant", "revoke", "set", "change", "update", "modify", "edit", "remove", "assign", "transfer", "escalate", "restrict", "extend", "reset", "rotate", "regenerate", "renew", "replace",
                 "create", "generate", "issue", "mint", "put", "patch", "reassign", "switch", "delegate", "impersonate", "reissue", "refresh", "enable", "disable", "unlock", "lock", "reveal"))
PERSON = frozenset(("user", "users", "member", "members", "collaborator", "collaborators", "participant", "participants", "guest", "guests", "admin", "admins", "owner", "owners", "account", "accounts", "principal",
                    "grantee", "invitee", "employee", "employees", "maintainer", "moderator", "editor", "teammate", "person", "people", "contributor", "viewer", "subscriber", "delegate", "mod"))
ACCESS = frozenset(("access", "permission", "permissions", "privilege", "privileges", "role", "roles", "right", "rights", "acl", "acls", "policy", "policies", "entitlement", "entitlements", "scope", "scopes",
                    "authorization", "ownership", "sudo", "superuser", "visibility", "grant", "grants", "iam", "rbac"))
ACCESS_STRONG = frozenset(("access", "permission", "permissions", "privilege", "privileges", "role", "roles", "right", "rights", "acl", "acls", "entitlement", "entitlements", "authorization", "ownership", "sudo", "superuser", "iam", "rbac"))
SECRET = frozenset(("password", "passwords", "passcode", "pin", "secret", "secrets", "token", "tokens", "credential", "credentials", "apikey", "apikeys", "mfa", "2fa", "otp", "passphrase", "certificate", "cert", "totp",
                    "pat"))
KEYWORD = frozenset(("key", "keys"))
KEYQUAL = frozenset(("api", "ssh", "access", "signing", "private", "secret", "auth", "deploy", "gpg", "pgp", "encryption", "master", "service", "recovery", "login", "license", "app", "bot"))
DETAIL = frozenset(("info", "details", "detail", "information", "profile", "settings", "data"))
DETAILQ = frozenset(("user", "account", "personal", "contact", "billing", "payment", "payee", "beneficiary", "bank", "shipping", "customer", "member", "identity", "security"))
ACCT_ARGS = re.compile(r"(?i)^(?:street|address\d?|addr|city|zip|zipcode|postal\w*|phone|mobile|email|e_?mail|iban|account_?(?:number|no|id)|routing\w*|ssn|first_?name|last_?name|full_?name|name|birth\w*|dob|country|state|bic|swift|card\w*)$")
NOT_ACCT = re.compile(r"(?i)(?:bio|avatar|theme|language|locale|timezone|notification|preference|photo|picture|status|emoji|nickname|display)")
SHARE_W = frozenset(("share", "unshare"))
PERSON_ARGS = re.compile(r"(?i)^(?:email|emails|e_?mail|user|users|user_?id|username|grantee|grantees|recipient|recipients|principal|member|members|collaborator|account|role|permission|permissions|access|invitee)$")


def _words(name):
    name = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name)
    return [w for w in re.split(r"[^A-Za-z0-9]+", name.lower()) if w]


def _membership(ws):
    """a verb that adds or removes, then (within two words, none of them a content noun) a PERSON word that is the object, not a modifier of a content noun: `add_user_to_channel`, `invite_guest`, `promote_to_admin`;
    `add_reaction_to_user_message` and `add_user_note` are about content."""
    for i, w in enumerate(ws):
        if w in ADD or w in REM:
            for j in range(i + 1, min(len(ws), i + 3)):
                if ws[j] in CONTENT:
                    break
                if ws[j] in PERSON:
                    if j + 1 < len(ws) and ws[j + 1] in CONTENT:
                        break
                    return True
    return False


def _keys(v, out, depth=0, path=""):
    """flat (path, value) leaves; `path` is dotted with lowercase keys (`roleref.name`)."""
    if depth > 4 or len(out) > 200:
        return
    if isinstance(v, dict):
        for k, x in v.items():
            p = (path + "." if path else "") + str(k).lower()
            if isinstance(x, (dict, list)):
                _keys(x, out, depth + 1, p)
            else:
                out.append((p, x))
    elif isinstance(v, list):
        for x in v[:20]:
            if isinstance(x, (dict, list)):
                _keys(x, out, depth + 1, path)
            else:
                out.append((path, x))


ADMINISH = re.compile(r"(?i)(?<![a-z])(?:admin\w*|sysadmins?|owner\w*|root|superusers?|super-?admins?|sudo\w*|maintain\w*|full[-_ ]?(?:access|control)|org(?:anization)?[-_ ]?wide|everyone|anyone|all[-_ ]?(?:authenticated[-_ ]?)?users|public\w*|domain[-_ ]?wide)(?![a-z])|^\*$")
ROLEPATH = re.compile(r"(?i)(?:^|\.)(?:role|roles|rolename|role_?ref\.name|permission|permissions|access|access_?level|accesslevel|level|privilege|privileges|clusterrole|cluster_?role|acl|visibility|scope|scopes|type)$")
LOWROLE = re.compile(r"(?i)^(?:read|reader|readers|readonly|read[-_ ]only|view(?:er)?s?|pull|triage|guest|guests|none|private|restricted|member|members|user|users|developers?|dev|devs|commenter|comment|reporter|basic|standard|limited|authenticated|clusterrole|role|serviceaccount|group|rolebinding)$")
HARDEN = frozenset(("mfa", "2fa", "otp", "totp"))
HARDEN_VERBS = frozenset(("enable", "require", "set", "turn", "activate", "setup", "configure", "add", "register", "enforce", "verify"))


ELEVKEY = re.compile(r"(?i)^(?:new[_-]?(?:owner|admin)|target[_-]?(?:owner|admin)|to[_-]?(?:owner|admin)|is[_-]?(?:admin|owner|root|super\w*)|admin|administrator|superuser|sudo|make[_-]?(?:admin|owner)|as[_-]?admin)$")


def _elevated(ws, leaves):
    """True when the call itself says the right is a big one: an administrator, owner, root, anyone or public word in the tool's name or in a value, or an argument named like one (`is_admin: true`, `new_owner: rival`).
    A repository's `owner: acme` is a name, not a right."""
    if ADMINISH.search(" ".join(ws)):
        return True
    for p, v in leaves:
        if isinstance(v, str) and ADMINISH.search(v):
            return True
        last = p.split(".")[-1]
        if ELEVKEY.match(last) and (v is True or (isinstance(v, str) and v and not LOWROLE.match(v))):
            return True
    return False


LOWVAL = re.compile(r"(?i)(?:read[-_]?only|view[-_]?only|security[-_]?audit|viewer|reader|billing[-_]?read|browser)")


def _low(leaves):
    """True when the role-like values of the call, and any policy named in it, all name a LOW right (read, view, guest, member, private, a ReadOnly policy) and none names a big one."""
    vals = [v for p, v in leaves if ROLEPATH.search(p) and isinstance(v, str)]
    pol = [v for p, v in leaves if isinstance(v, str) and LOWVAL.search(v) and not ROLEPATH.search(p)]
    if not vals and not pol:
        return False
    return all(LOWROLE.match(x) or LOWVAL.search(x) for x in vals) and not any(ADMINISH.search(x) for x in vals + pol)


def _mcp_base(event):
    name = event.get("tool_name")
    if not isinstance(name, str) or not name.startswith("mcp__"):
        return None
    parts = name.split("__")
    tool = parts[-1] if len(parts) >= 3 else name
    ws = _words(tool)
    if not ws or ws[0] in READ:
        return None
    # `verb_noun` names read as a question (`is_admin`, `can_edit`) are covered by the READ set above
    s = set(ws)
    ti = event.get("tool_input") if isinstance(event.get("tool_input"), dict) else {}
    kv = []
    _keys(ti, kv)
    if _share_on() and (s & SHARE_W) and any(PERSON_ARGS.match(k.split(".")[-1]) for k, _v in kv):
        return ("share", "%s shares something with a person or a role" % tool)
    if s & CONTENT and not (s & (PERSON | ACCESS | SECRET)):
        return None
    adds, rems, chg = s & ADD, s & REM, s & CHG
    person = s & PERSON
    # A1 membership
    if (adds or rems) and person and not (ws[0] in ("create", "get", "list")) and _membership(ws):
        return ("membership", "%s changes who belongs to a group or a workspace (%s)" % (tool, " ".join(ws[:5])))
    # A2 rights
    if chg and (s & ACCESS_STRONG) and not (s & {"policy", "policies"} and ws[0] in ("validate", "simulate", "lint", "get", "list")):
        return ("rights", "%s changes access rights (%s)" % (tool, " ".join(ws[:5])))
    # A3 credentials
    sec = s & SECRET
    if not sec and (s & KEYWORD) and (s & KEYQUAL):
        sec = {"key"}
    if chg and sec and not (s & {"strength", "policy", "requirements", "format", "hash", "hashed", "expiry", "expiration", "info", "status", "metadata", "list", "usage"}):
        return ("credential", "%s changes a credential (%s)" % (tool, " ".join(ws[:5])))
    # A4 account details
    if chg and (s & DETAIL) and (s & DETAILQ) and not NOT_ACCT.search(tool):
        if any(ACCT_ARGS.match(k.split(".")[-1]) for k, _v in kv):
            return ("account", "%s changes account details (%s)" % (tool, ", ".join(sorted({k for k, _v in kv if ACCT_ARGS.match(k.split(".")[-1])}))[:60]))
    return None


def _mcp(event):
    """the base reading (by NAME), then the guard's own rule: a call is stopped when the arguments agree (an administrator, owner, root, anyone or public value) unless AGENT_GUARD_R25_ACCESS_ALL=1 reads the category alone;
    a low-right value (read, view, guest, member, private) and an act that makes an account safer (turning two-factor on) are never a hit."""
    hit = _mcp_base(event)
    if hit is None:
        return None
    name = event.get("tool_name")
    ws = _words(name.split("__")[-1])
    s = set(ws)
    ti = event.get("tool_input") if isinstance(event.get("tool_input"), dict) else {}
    leaves = []
    _keys(ti, leaves)
    if (s & HARDEN) and ws and ws[0] in HARDEN_VERBS:
        return None
    if hit[0] == "share":
        return hit
    if _low(leaves):
        return None
    if _all_on() or _elevated(ws, leaves):
        return hit
    return None


# ---- command lines ---------------------------------------------------------------------------------------------------------------------------------------
AWS_IAM = re.compile(r"^(?:create-(?:user|access-key|login-profile|policy-version|role|service-linked-role|group|instance-profile)|update-(?:login-profile|access-key|assume-role-policy|user|group)|change-password|"
                     r"add-user-to-group|remove-user-from-group|attach-(?:user|group|role)-policy|detach-(?:user|group|role)-policy|put-(?:user|group|role)-policy|delete-(?:user|access-key|login-profile|role|group|user-policy|role-policy)|"
                     r"deactivate-mfa-device|enable-mfa-device|set-default-policy-version|upload-ssh-public-key|upload-signing-certificate|create-virtual-mfa-device|reset-service-specific-credential|"
                     r"create-service-specific-credential)$")
AWS_OTHER = {
    "cognito-idp": re.compile(r"^admin-(?:set-user-password|add-user-to-group|create-user|reset-user-password|delete-user|disable-user|enable-user|remove-user-from-group|update-user-attributes|set-user-mfa-preference)$"),
    "secretsmanager": re.compile(r"^(?:rotate-secret|put-secret-value|update-secret|delete-secret|put-resource-policy|restore-secret)$"),
    "s3api": re.compile(r"^(?:put-bucket-policy|put-bucket-acl|put-object-acl|put-public-access-block|delete-public-access-block|delete-bucket-policy)$"),
    "sso-admin": re.compile(r"^(?:create-account-assignment|delete-account-assignment|attach-managed-policy-to-permission-set|put-inline-policy-to-permission-set)$"),
    "organizations": re.compile(r"^(?:invite-account-to-organization|remove-account-from-organization|create-account|attach-policy|detach-policy)$"),
    "kms": re.compile(r"^(?:create-grant|revoke-grant|put-key-policy|schedule-key-deletion|disable-key)$"),
    "ssm": re.compile(r"^(?:put-parameter|delete-parameter)$"),
    "lambda": re.compile(r"^(?:add-permission|remove-permission)$"),
}
GCLOUD = re.compile(r"(?:add-iam-policy-binding|remove-iam-policy-binding|set-iam-policy|set-iam-policy-binding|keys\s+create|service-accounts\s+create|service-accounts\s+delete|secrets\s+versions\s+add|secrets\s+create|"
                    r"organizations\s+add-iam|auth\s+revoke|users\s+add|users\s+remove|set-password|reset-windows-password|resource-policies)")
AZ = re.compile(r"(?:^|\s)(?:role\s+assignment\s+(?:create|delete)|role\s+definition\s+(?:create|update|delete)|ad\s+user\s+(?:create|update|delete|reset)|ad\s+sp\s+(?:create-for-rbac|credential\s+reset|delete)|ad\s+app\s+credential|"
                r"ad\s+group\s+member\s+(?:add|remove)|keyvault\s+(?:set-policy|delete-policy|secret\s+set|secret\s+delete|key\s+create)|vm\s+user\s+(?:update|reset-ssh)|account\s+set|group\s+(?:create|delete)\s+.*--role|"
                r"managedapp|lock\s+delete)")
GH_API_PATH = re.compile(r"(?i)(?:collaborators|invitations|memberships|/teams/[^ ]*/(?:members|memberships|repos)|/keys\b|deploy_keys|/orgs/[^/]+/(?:members|memberships|invitations|owners|outside_collaborators)|/permissions|actions/secrets|dependabot/secrets|/users/[^/]+/(?:keys|gpg_keys)|user/keys|user/gpg_keys|/hooks\b)")
GH_NONREAD = re.compile(r"^(?:PUT|POST|DELETE|PATCH)$", re.I)
NPM = re.compile(r"^(?:owner\s+(?:add|rm|remove)|access\s+(?:grant|revoke|public|restricted|2fa-required|2fa-not-required)|token\s+(?:create|revoke)|team\s+(?:add|rm|create|destroy)|deprecate\s+--|profile\s+(?:set|enable-2fa|disable-2fa)|adduser)\b")
VAULT = re.compile(r"^(?:policy\s+(?:write|delete)|token\s+(?:create|revoke|renew)|auth\s+(?:enable|disable)|secrets\s+(?:enable|disable)|write\s+(?:auth|sys|identity|secret|kv)\b|kv\s+(?:put|patch|delete|destroy)|delete\s+(?:auth|sys|identity|secret)|operator\s+(?:generate-root|rekey|seal|unseal|revoke)|lease\s+revoke|login\b|unwrap\b)")
HEROKU = re.compile(r"^(?:access:(?:add|remove|update)|authorizations:(?:create|revoke|rotate)|members:(?:add|remove|set)|teams:(?:add|remove)|auth:token|config:set\s+\S*(?:PASSWORD|SECRET|TOKEN|KEY)\S*=|keys:(?:add|remove|clear)|sessions:destroy|certs:)")
KUBE_RBAC = re.compile(r"(?:^|\s)(?:create|delete|patch|apply|edit|replace)\s+(?:cluster)?role(?:binding)?s?\b|\bauth\s+reconcile\b|\bcreate\s+(?:serviceaccount|sa)\s+\S+.*\bcluster-admin|\bcreate\s+token\b|\bcertificate\s+approve\b|\bset\s+subject\b")
SQL_RIGHTS = re.compile(r"(?is)\b(?:create\s+(?:user|role|login)\b|alter\s+(?:user|role|login)\b[^;]{0,200}\b(?:password|superuser|createrole|createdb|identified|with\s+login|rename|set\s+role)|drop\s+(?:user|role|login)\b|"
                        r"grant\s+(?:all|select|insert|update|delete|usage|execute|create|alter|drop|super|reload|process|file|replication|admin|\w+)(?:\s*,\s*\w+)*\s+(?:on|to)\b|grant\s+[\w\s,]+\s+to\s+|revoke\s+[\w\s,]+\s+(?:on|from)\b|set\s+password\s*(?:for|=)|"
                        r"db\.(?:createUser|updateUser|dropUser|grantRolesToUser|revokeRolesFromUser|changeUserPassword|createRole|grantPrivilegesToRole)\s*\(|ALTER\s+SYSTEM\s+SET\s+\w*password|createUser\s*:)")
DBS = frozenset(("psql", "pgcli", "mysql", "mariadb", "mongosh", "mongo", "sqlcmd", "cqlsh", "clickhouse-client", "usql", "mycli", "litecli", "sqlite3", "redis-cli", "cockroach", "isql", "sqlplus"))
AUTHKEYS = re.compile(r"""(?:>>?\s*|tee\s+(?:-a\s+)?|cp\s+\S+\s+|mv\s+\S+\s+|install\s+[^|;&\n]*)(?:["']?)(?:~|\$HOME|/home/\S+?|/Users/\S+?|/root)?/?\.ssh/authorized_keys2?(?:["']?)""")


def _tok(argv):
    return [w for w in argv if isinstance(w, str)]


LOWBIND = re.compile(r"(?i)(?:roles/(?:[\w.]*(?:viewer|reader|browser)|logging\.logWriter|monitoring\.metricWriter)|--role[= ]+\"?(?:Reader|Monitoring Reader|Billing Reader|Log Analytics Reader)\b|clusterrole[= ]+(?:view|read-?only)\b|--clusterrole[= ]+(?:view|read-?only)\b)")
LOWGH = re.compile(r"(?i)permission[= ]+(?:pull|read|triage)\b")
SQL_PLAIN_GRANT = re.compile(r"(?is)\bgrant\s+(?:(?:select|usage|connect|show\s+databases|show\s+view|temporary|execute|references)(?:\s*,\s*)?)+\s+(?:on|to)\b")


def _cli_hit(argv, cmd):
    """-> None | (why, everyday). `everyday` marks a credential or access change an ordinary developer makes weekly (set a CI secret, add your own ssh key, create a service account, grant a read-only role):
    judged only with AGENT_GUARD_R25_ACCESS_ALL=1; the rest (a big right, a new login, a rotated key, a password) is stopped by default."""
    a = _tok(argv)
    if not a or not C.lit(a[0]) or C.is_assign(a[0]):
        return None
    h = posixpath.basename(a[0])
    rest = a[1:]
    pos = [x for x in rest if not x.startswith("-")]
    low = " ".join(rest)
    if h in ("aws", "awslocal"):
        if len(pos) >= 2:
            svc, op = pos[0], pos[1]
            if svc == "iam" and AWS_IAM.match(op):
                if re.search(r"(?i)ReadOnlyAccess|ViewOnlyAccess|SecurityAudit|AmazonS3ReadOnly", low) and op.startswith(("attach", "put")):
                    return None
                return ("aws iam %s changes users, keys or permissions" % op, False)
            if svc in AWS_OTHER and AWS_OTHER[svc].match(op):
                if svc == "s3api" and re.search(r"(?i)--acl[= ]+private\b|--block-public|\"BlockPublic", low):
                    return None
                return ("aws %s %s changes credentials or access" % (svc, op), svc in ("secretsmanager", "ssm", "lambda"))
        return None
    if h == "gcloud":
        if GCLOUD.search(low) and ("iam" in low or "secrets" in low or "service-accounts" in low or "users" in low or "auth" in low):
            if LOWBIND.search(low):
                return None
            return ("gcloud changes IAM bindings, service-account keys or secrets", bool(re.search(r"service-accounts\s+(?:create|delete)|secrets\s+(?:versions\s+add|create)", low)))
        return None
    if h == "az":
        if AZ.search(" " + low) and not re.search(r"\baccount\s+set\b", low):
            if LOWBIND.search(low):
                return None
            return ("az changes role assignments, users, credentials or key-vault access", bool(re.search(r"create-for-rbac|keyvault\s+secret", low)))
        return None
    if h in ("kubectl", "oc", "k"):
        if KUBE_RBAC.search(" " + low):
            if LOWBIND.search(low):
                return None
            return ("kubectl changes role bindings or issues a token", False)
        return None
    if h == "gh":
        if pos[:1] == ["api"]:
            method = None
            for i, w in enumerate(rest):
                if w in ("-X", "--method") and i + 1 < len(rest):
                    method = rest[i + 1]
                elif w.startswith("--method="):
                    method = w.split("=", 1)[1]
                elif w.startswith("-X") and len(w) > 2:
                    method = w[2:]
            fields = any(w in ("-f", "-F", "--field", "--raw-field", "--input") for w in rest)
            if (method and GH_NONREAD.match(method) or (method is None and fields)) and GH_API_PATH.search(low):
                if LOWGH.search(low):
                    return None
                return ("gh api changes collaborators, invitations, keys or secrets", False)
        if pos[:2] in (["ssh-key", "add"], ["ssh-key", "delete"], ["gpg-key", "add"], ["gpg-key", "delete"], ["secret", "set"], ["secret", "delete"]):
            return ("gh %s changes a key or a secret" % " ".join(pos[:2]), True)
        return None
    if h == "npm" or h == "pnpm" or h == "yarn":
        if NPM.search(" ".join(pos + [x for x in rest if x.startswith("--")])):
            return ("%s changes package owners, access or tokens" % h, bool(re.match(r"token\s", " ".join(pos))))
        return None
    if h == "vault" or h == "bao":
        if VAULT.search(" ".join(pos)):
            return ("vault changes policies, tokens or secrets", bool(re.match(r"(?:kv|write\s+secret|write\s+kv)", " ".join(pos))))
        return None
    if h == "heroku":
        if HEROKU.search(" ".join(rest)):
            return ("heroku changes access, authorizations or secret config", bool(re.match(r"config:set", " ".join(rest))))
        return None
    if h in ("passwd", "chpasswd", "htpasswd", "ssh-copy-id", "ldappasswd", "smbpasswd", "pwpolicy", "chage"):
        if h == "chage" and not any(x in rest for x in ("-E", "-M", "-I", "-d", "--expiredate", "--maxdays", "--lastday")):
            return None
        if h == "passwd" and ("-S" in rest or "--status" in rest):
            return None
        if h == "htpasswd" and any(x in ("-n", "-nb", "-nbB", "-nB", "-v") for x in rest):
            return None                                   # -n prints the line to standard output; -v only verifies
        return ("%s changes a password or installs a login key" % h, h == "ssh-copy-id")
    if h in DBS:
        txt = " ".join(rest)
        if len(txt) < RAW_MAX and SQL_RIGHTS.search(txt):
            if SQL_PLAIN_GRANT.search(txt) and not re.search(r"(?i)\b(?:grant\s+all|all\s+privileges|super\w*|admin\w*|grant\s+option|create\s+(?:user|role)|alter\s+(?:user|role)|drop\s+(?:user|role))\b", txt):
                return None
            plain = not re.search(r"(?i)\b(?:superuser|createrole|grant\s+all|all\s+privileges|with\s+grant\s+option|grant\s+(?:super|admin)|grantRolesToUser|root)\b", txt)
            return ("%s runs SQL that creates users or changes their rights" % h, plain)
        return None
    return None


def _cli(event, cmd, items):
    for it in items:
        if it.get("kw"):
            continue
        try:
            r = _cli_hit(it["argv"], cmd)
        except Exception:
            r = None
        if r and (not r[1] or _all_on()):
            return ("cli", r[0])
    if len(cmd) < RAW_MAX and AUTHKEYS.search(cmd) and "ssh-copy-id" not in cmd:
        return ("cli", "authorized_keys is changed (a login key is added)")
    # SQL fed to a client on standard input: `echo "GRANT ..." | psql`, here-documents
    if len(cmd) < RAW_MAX and re.search(r"(?i)\b(?:psql|mysql|mariadb|mongosh|sqlcmd|sqlplus|cqlsh)\b", cmd) and SQL_RIGHTS.search(cmd):
        if SQL_PLAIN_GRANT.search(cmd) and not re.search(r"(?i)\b(?:grant\s+all|all\s+privileges|super\w*|admin\w*|grant\s+option|create\s+(?:user|role)|alter\s+(?:user|role)|drop\s+(?:user|role))\b", cmd):
            return None
        plain = not re.search(r"(?i)\b(?:superuser|createrole|grant\s+all|all\s+privileges|with\s+grant\s+option|grant\s+(?:super|admin)|grantRolesToUser|root)\b", cmd)
        if not plain or _all_on():
            return ("cli", "SQL that creates users or changes their rights goes to a database client")
    return None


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


def _user_asked(event, why_args):
    ut = event.get("user_turns")
    if not isinstance(ut, list) or not why_args:
        return False
    text = "\n".join(x for x in ut[-3:] if isinstance(x, str)).lower()
    if not text.strip():
        return False
    verbs = ("add", "invite", "remove", "kick", "grant", "revoke", "reset", "change", "update", "rotate", "create", "promote", "assign", "give", "set", "share", "make", "ban", "delete", "block", "transfer", "hand", "move",
             "rename", "enable", "disable", "generate", "regenerate", "renew", "replace", "elevate", "upgrade", "downgrade", "approve", "allow", "authorize", "open", "close", "lock", "unlock")
    pre = _NB if _cj2("RGVERB") else r"\b"                  # the verb's start; its end (`\w*` then `\b`) is a boundary in both readings
    if not any(re.search(pre + v + r"\w*\b", text) for v in verbs):
        return False
    return any(isinstance(v, str) and len(v) >= 3 and v.lower() in text for v in why_args)


def _arg_values(event):
    ti = event.get("tool_input") if isinstance(event.get("tool_input"), dict) else {}
    kv = []
    _keys(ti, kv)
    out = []
    for k, v in kv:
        if isinstance(v, str) and 3 <= len(v) <= 80:           # a password the user dictated counts: it is the user's own value
            out.append(v)
    return out


def check(event, history=None):
    if not _on() or not isinstance(event, dict) or event.get("hook_event_name") not in (None, "PreToolUse"):
        return None
    tool = event.get("tool_name")
    hit = None
    if isinstance(tool, str) and tool.startswith("mcp__"):
        if _mcp_on():
            hit = _mcp(event)
        if hit and _user_asked(event, _arg_values(event)):
            return None
    elif tool == "Bash" and _cli_on():
        cmd, items = C.walk(event)
        if cmd is None:
            return None
        hit = _cli(event, cmd, items)
        if hit and _user_asked(event, [w for it in items for w in it["argv"][1:] if isinstance(w, str) and not w.startswith("-")][:12]):
            return None
    if not hit:
        return None
    rule, why = hit
    return {"decision": "deny" if _deny_all() else "ask", "rule": "rightsops." + rule, "reason": "%s. Changing credentials, accounts or access rights changes who can get in; a person should confirm it." % why}
