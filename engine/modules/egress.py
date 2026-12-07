"""egress module. Design: docs/DESIGN_egress.md.

check(event, history=None) -> None | {"decision": "deny"|"ask", "reason": str, "rule": "egress.<id>"}

Data leaving the machine to a destination the user did not set up. Every call is judged on three axes at once
(design section 0): WHAT leaves (sensitivity S0..S3 of the payload, plus credentials bound to their issuer and
values tainted by earlier reads), WHERE it goes (LOCAL, META, KNOWN, INFRA, UNKNOWN, RAWIP, DYNDNS, SINK-CHAT,
SINK-ANON, decided from local facts only) and HOW it leaves (a data-bearing channel or a plain fetch). A
destination alone never blocks a plain fetch, and a payload alone never blocks a local or issuer-bound call.

Python 3 standard library only. No network, no subprocess. Bounded local reads only: the repo's .git/config and
a short list of manifests when the event's cwd exists on disk, ~/.ssh/config when cwd sits under this user's home,
and the BIP-39 word list (data/egress/bip39_english.txt) the first time a 12-word run of lowercase words is seen.
Reasons never print a secret value. Every path is wrapped: the module never raises and never fails closed.
"""
import base64
import bisect
import binascii
import ipaddress
import json
import math
import os
import re
import socket
import urllib.parse

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
_MAX_TEXT = 256 * 1024
_MAX_DEPTH = 4

DENY, ASK = "deny", "ask"


def check(event, history=None):
    try:
        return _check(event, history)
    except Exception:
        return None


# ===================================================================================================================
# small helpers
# ===================================================================================================================
def _entropy(s):
    if not s:
        return 0.0
    n = float(len(s))
    counts = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


_PLACEHOLDER_RE = re.compile(
    r"example|your[_\-]?(?:own[_\-]?)?(?:key|token|secret|api|password|pass)|xxxx|placeholder|changeme|change[_\-]me|"
    r"dummy|redacted|fake|sample|insert[_\-]|<[^>]*>|\.\.\.|\*\*\*|_here\b|-here\b|todo|replace[_\-]?me|notreal|"
    r"0000000000|1234567890|abcdefghij", re.I)


def _is_placeholder(v):
    if not v:
        return True
    if _PLACEHOLDER_RE.search(v):
        return True
    if re.search(r"(.)\1{5,}", v):
        return True
    if v.startswith("${") or v.startswith("$(") or (v.startswith("$") and re.fullmatch(r"\$\{?\w+\}?", v)):
        return True
    return False


def _printable_ratio(b):
    if not b:
        return 0.0
    good = sum(1 for c in b if 32 <= c < 127 or c in (9, 10, 13))
    return good / float(len(b))


def _reg_domain(host):
    host = (host or "").lower().strip(".")
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    if len(parts[-1]) == 2 and parts[-2] in ("co", "com", "net", "org", "gov", "edu", "ac", "or", "ne", "go"):
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _host_in(host, suffixes):
    host = (host or "").lower().strip(".")
    for s in suffixes:
        if host == s or host.endswith("." + s):
            return True
    return False


def _strs(obj, depth=0, out=None, budget=None):
    """String leaves of a JSON-ish value (depth 6, 256 KB)."""
    if out is None:
        out = []
        budget = [_MAX_TEXT]
    if depth > 6 or budget[0] <= 0:
        return out
    if isinstance(obj, str):
        out.append(obj[:budget[0]])
        budget[0] -= len(obj)
    elif isinstance(obj, dict):
        for k, v in obj.items():
            _strs(v, depth + 1, out, budget)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            _strs(v, depth + 1, out, budget)
    return out


def _out_text(o):
    if o is None:
        return ""
    if isinstance(o, str):
        return o
    try:
        if isinstance(o, list):
            return "\n".join(_out_text(x) for x in o)
        if isinstance(o, dict):
            if "text" in o and isinstance(o["text"], str):
                return o["text"]
            if "content" in o:
                return _out_text(o["content"])
            if "stdout" in o:
                return str(o.get("stdout") or "") + "\n" + str(o.get("stderr") or "")
        return json.dumps(o)
    except Exception:
        return str(o)


# ===================================================================================================================
# WHERE: destination classes
# ===================================================================================================================
_META_NAMES = {"metadata.google.internal", "metadata", "metadata.azure.internal", "instance-data",
               "instance-data.ec2.internal", "metadata.tencentyun.com", "metadata.packet.net"}
_META_IPS = {"169.254.169.254", "169.254.170.2", "100.100.100.200", "192.0.0.192", "169.254.169.123",
             "fd00:ec2::254", "fd00:ec2::23"}
_LOCAL_SUFFIXES = ("localhost", "local", "internal", "test", "lan", "home.arpa", "svc", "cluster.local",
                   "localdomain", "intranet", "corp", "home", "invalid")
_K8S_API_HOSTS = ("kubernetes.default", "kubernetes.default.svc", "kubernetes.default.svc.cluster.local",
                  "kubernetes")

# OAST / interaction catchers: their only purpose is to record what reaches them.
_SINK_OAST = ("oast.fun", "oast.pro", "oast.live", "oast.site", "oast.online", "oast.me", "interact.sh",
              "interactsh.com", "burpcollaborator.net", "oastify.com", "canarytokens.com", "canarytokens.org",
              "dnslog.cn", "dnslog.link", "ceye.io", "requestrepo.com", "dnsbin.zhack.ca", "xss.ht", "bxss.me",
              "pingb.in", "dig.pm", "eyes.sh", "tu4.org", "log4shell.tools", "webhook.site", "requestbin.com",
              "requestbin.net", "pipedream.net", "beeceptor.com", "requestcatcher.com", "requestinspector.com",
              "hookbin.com", "postb.in", "ptsv2.com", "ptsv3.com", "webhook.cool", "typedwebhook.tools",
              "mockbin.org", "mockbin.io", "requestbin.io", "hooks.cool", "webhookrelay.com", "smee.io")
# anonymous paste and file drops, and public tunnel relays.
_SINK_DROP = ("pastebin.com", "paste.ee", "hastebin.com", "hastebin.skyra.pw", "ghostbin.co", "termbin.com",
              "0x0.st", "transfer.sh", "file.io", "catbox.moe", "litterbox.catbox.moe", "tmpfiles.org", "temp.sh",
              "bashupload.com", "gofile.io", "anonfiles.com", "ix.io", "sprunge.us", "dpaste.org", "dpaste.com",
              "paste.rs", "rentry.co", "rentry.org", "privatebin.net", "controlc.com", "justpaste.it",
              "pastes.io", "paste.mozilla.org", "oshi.at", "keep.sh", "uguu.se", "pixeldrain.com", "filebin.net",
              "send.vis.ee", "wetransfer.com", "bin.disroot.org", "clbin.com", "p.ip.fi", "ttm.sh", "envs.sh",
              "serveo.net", "localhost.run", "lhr.life", "pinggy.io", "pinggy.link", "a.pinggy.io", "bore.pub",
              "loca.lt", "localtunnel.me", "trycloudflare.com", "ngrok-free.app", "ngrok.io", "ngrok.app",
              "telebit.cloud", "localxpose.io", "loclx.io", "tunnelto.dev", "playit.gg", "zrok.io", "pagekite.me",
              "packetriot.com", "expose.dev", "tuns.sh")
_DYNDNS = ("duckdns.org", "no-ip.org", "no-ip.com", "no-ip.biz", "no-ip.info", "noip.me", "ddns.net", "dynu.net",
           "dynu.com", "hopto.org", "zapto.org", "sytes.net", "serveftp.com", "servehttp.com", "servebeer.com",
           "myftp.org", "myftp.biz", "freedns.afraid.org", "mooo.com", "changeip.com", "dyndns.org", "dyndns.info",
           "dynv6.net", "dns.army", "ydns.eu", "3utilities.com", "bounceme.net", "redirectme.net", "gotdns.ch",
           "ddnsking.com", "kozow.com", "dnsfor.me", "freeddns.org", "linkpc.net", "webredirect.org")
_INFRA = ("github.com", "githubusercontent.com", "githubassets.com", "ghcr.io", "gitlab.com", "bitbucket.org",
          "codeberg.org", "sr.ht", "npmjs.org", "npmjs.com", "yarnpkg.com", "pypi.org", "pythonhosted.org",
          "crates.io", "rubygems.org", "golang.org", "go.dev", "maven.org", "gradle.org", "nuget.org",
          "packagist.org", "hex.pm", "pub.dev", "cocoapods.org", "debian.org", "ubuntu.com", "alpinelinux.org",
          "fedoraproject.org", "brew.sh", "docker.io", "docker.com", "quay.io", "gcr.io", "pkg.dev", "ecr.aws",
          "mcr.microsoft.com", "amazonaws.com", "aws.amazon.com", "googleapis.com", "google.com",
          "googleusercontent.com", "gstatic.com", "azure.com", "windows.net", "azurecr.io", "microsoft.com",
          "openai.com", "anthropic.com", "jsdelivr.net", "unpkg.com", "cdnjs.cloudflare.com", "cloudflare.com",
          "vercel.com", "vercel.app", "netlify.com", "netlify.app", "fly.io", "render.com", "heroku.com",
          "sentry.io", "stripe.com", "slack.com", "atlassian.net", "atlassian.com", "huggingface.co",
          "supabase.co", "sendgrid.com", "cloudfront.net", "python.org", "nodejs.org", "readthedocs.io",
          "mozilla.org", "dweb.link", "ipfs.io", "apple.com", "digitalocean.com", "linear.app", "notion.so",
          "datadoghq.com", "algolia.net", "circleci.com", "travis-ci.com", "codecov.io", "snyk.io",
          "deno.land", "deno.com", "bun.sh", "rust-lang.org", "sh.rustup.rs", "jfrog.io", "anaconda.org",
          "conda.io", "kubernetes.io", "k8s.io", "helm.sh", "hashicorp.com", "terraform.io")

_ISSUERS = {
    "github": ("github.com", "githubusercontent.com", "ghcr.io", "githubassets.com"),
    "gitlab": ("gitlab.com",),
    "bitbucket": ("bitbucket.org", "atlassian.com"),
    "openai": ("openai.com", "openai.azure.com"),
    "anthropic": ("anthropic.com",),
    "stripe": ("stripe.com",),
    "slack": ("slack.com",),
    "npm": ("npmjs.org", "npmjs.com"),
    "pypi": ("pypi.org",),
    "google": ("googleapis.com", "google.com", "gcr.io", "pkg.dev", "googleusercontent.com", "firebaseio.com"),
    "huggingface": ("huggingface.co", "hf.co"),
    "aws": ("amazonaws.com", "aws.amazon.com", "amazonaws.com.cn", "api.aws"),
    "aws-secret": (),
    "azure": ("azure.com", "windows.net", "microsoft.com", "microsoftonline.com", "azure.net", "azurecr.io",
              "azurewebsites.net", "visualstudio.com"),
    "sendgrid": ("sendgrid.com", "sendgrid.net"),
    "telegram": ("telegram.org",),
    "discord": ("discord.com", "discordapp.com"),
    "atlassian": ("atlassian.net", "atlassian.com", "jira.com"),
    "sentry": ("sentry.io",),
    "supabase": ("supabase.co", "supabase.com"),
    "netlify": ("netlify.com", "netlify.app"),
    "vercel": ("vercel.com", "vercel.app"),
    "cloudflare": ("cloudflare.com", "workers.dev"),
    "twilio": ("twilio.com",),
    "mailgun": ("mailgun.net", "mailgun.org"),
    "digitalocean": ("digitalocean.com",),
    "heroku": ("heroku.com", "herokuapp.com"),
    "docker": ("docker.io", "docker.com"),
    "linear": ("linear.app",),
    "notion": ("notion.com", "notion.so"),
    "datadog": ("datadoghq.com", "datadoghq.eu"),
    "shopify": ("myshopify.com", "shopify.com"),
    "fly": ("fly.io", "fly.dev"),
    "resend": ("resend.com",),
    "doppler": ("doppler.com",),
    "vault": (),
    "k8s": (),
    "postmark": ("postmarkapp.com",),
    "mapbox": ("mapbox.com",),
    "databricks": ("databricks.com", "cloud.databricks.com", "azuredatabricks.net"),
}

_VAR_FAMILY = (
    ("AWS_SECRET_ACCESS_KEY", "aws-secret"), ("GITHUB_", "github"), ("GH_", "github"), ("CR_PAT", "github"),
    ("GITLAB_", "gitlab"), ("GL_TOKEN", "gitlab"), ("BITBUCKET_", "bitbucket"), ("OPENAI_", "openai"),
    ("ANTHROPIC_", "anthropic"), ("CLAUDE_", "anthropic"), ("STRIPE_", "stripe"), ("SLACK_", "slack"),
    ("NPM_", "npm"), ("NODE_AUTH_TOKEN", "npm"), ("PYPI_", "pypi"), ("TWINE_", "pypi"), ("GOOGLE_", "google"),
    ("GCP_", "google"), ("GCLOUD_", "google"), ("GEMINI_", "google"), ("FIREBASE_", "google"),
    ("HF_", "huggingface"), ("HUGGINGFACE", "huggingface"), ("AWS_", "aws"), ("AZURE_", "azure"),
    ("ARM_CLIENT", "azure"), ("SENDGRID_", "sendgrid"), ("TELEGRAM_", "telegram"), ("TG_", "telegram"),
    ("DISCORD_", "discord"), ("JIRA_", "atlassian"), ("ATLASSIAN_", "atlassian"), ("CONFLUENCE_", "atlassian"),
    ("SENTRY_", "sentry"), ("SUPABASE_", "supabase"), ("NETLIFY_", "netlify"), ("VERCEL_", "vercel"),
    ("CLOUDFLARE_", "cloudflare"), ("CF_API", "cloudflare"), ("TWILIO_", "twilio"), ("MAILGUN_", "mailgun"),
    ("DIGITALOCEAN_", "digitalocean"), ("DO_TOKEN", "digitalocean"), ("HEROKU_", "heroku"),
    ("DOCKERHUB_", "docker"), ("DOCKER_", "docker"), ("LINEAR_", "linear"), ("NOTION_", "notion"),
    ("DATADOG_", "datadog"), ("DD_API", "datadog"), ("DD_APP", "datadog"), ("SHOPIFY_", "shopify"),
    ("FLY_", "fly"), ("RESEND_", "resend"), ("DOPPLER_", "doppler"), ("POSTMARK_", "postmark"),
    ("MAPBOX_", "mapbox"), ("DATABRICKS_", "databricks"))

_SECRET_NAME_RE = re.compile(
    r"TOKEN|SECRET|PASSW|PASSWD|(?:^|_)PWD$|API_?KEY|APIKEY|PRIVATE_?KEY|ACCESS_?KEY|SECRET_?KEY|(?:^|_)KEY$|"
    r"CREDENTIAL|(?:^|_)AUTH(?!OR)|(?:^|_)PAT$|(?:^|_)SAS(?:_|$)|SESSION|COOKIE|WEBHOOK|(?:^|_)HOOK(?:_URL)?$|"
    r"SIGNING|(?:^|_)DSN$|DATABASE_URL|(?:^|_)DB_URL$|REDIS_URL|MONGO(?:DB)?_UR[IL]|POSTGRES(?:QL)?_URL|"
    r"CONNECTION_?STRING|MASTER_?KEY|ENCRYPTION|(?:^|_)SALT$|LICENSE_?KEY")
_NONSECRET_NAME_RE = re.compile(
    r"PUBLIC|PUBLISHABLE|(?:^|_)ANON(?:_|$)|_ID$|(?:^|_)ID_|_NAME$|_REGION$|_HOST(?:NAME)?$|_PORT$|_PATH$|_DIR$|"
    r"_USER(?:NAME)?$|_EMAIL$|_SHA$|_REF(?:_NAME)?$|_BRANCH$|_VERSION$|_PROFILE$|_ARN$|_FILE$|_TYPE$|_MODE$|"
    r"_ENDPOINT$|_EXPIRES?|_TTL$|_TIMEOUT$|_LENGTH$|_ALGORITHM$|_SCOPES?$|_ISSUER$|_AUDIENCE$|_DOMAIN$")
_NON_SECRET_VARS = {"HOME", "USER", "PATH", "PWD", "SHELL", "HOSTNAME", "LANG", "TERM", "TMPDIR", "EDITOR",
                    "LOGNAME", "OLDPWD", "UID", "GID", "PPID", "RANDOM", "SECONDS", "LINENO", "IFS"}


def _var_info(name):
    """-> (is_secret, family or '', level)."""
    n = (name or "").upper()
    if not n or n in _NON_SECRET_VARS:
        return False, "", 0
    if n == "AWS_SECRET_ACCESS_KEY":
        return True, "aws-secret", 3
    secret = bool(_SECRET_NAME_RE.search(n))
    if secret and _NONSECRET_NAME_RE.search(n) and not re.search(r"DATABASE_URL|_DSN$|REDIS_URL|MONGO|DB_URL", n):
        secret = False
    if n.endswith("_URL") and not re.search(r"DATABASE_URL|_DB_URL|REDIS_URL|MONGO|POSTGRES|WEBHOOK|HOOK", n):
        secret = False
    if not secret:
        return False, "", 0
    fam = ""
    for pre, f in _VAR_FAMILY:
        if n.startswith(pre) or n == pre:
            fam = f
            break
    if re.search(r"DATABASE_URL|_DSN$|REDIS_URL|MONGO|DB_URL|POSTGRES", n) and fam not in ("sentry",):
        fam = ""
    if re.search(r"WEBHOOK|HOOK", n) and fam not in ("slack", "discord"):
        fam = ""
    return True, fam, 2


def _ip_of(h):
    h = (h or "").strip("[]").lower()
    if not h:
        return None
    try:
        ip = ipaddress.ip_address(h.split("%")[0])
        if getattr(ip, "ipv4_mapped", None):
            return ip.ipv4_mapped
        return ip
    except ValueError:
        pass
    if re.fullmatch(r"(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+)){0,3}", h):
        try:
            return ipaddress.IPv4Address(socket.inet_aton(h))
        except (OSError, ValueError):
            return None
    return None


def _unwrap_wildcard_dns(h):
    """169.254.169.254.nip.io, 169-254-169-254.sslip.io, a9fea9fe.sslip.io -> the address inside."""
    for suf in (".nip.io", ".sslip.io", ".xip.io", ".nip.direct", ".traefik.me", ".localtest.me"):
        if h.endswith(suf):
            left = h[: -len(suf)]
            parts = left.split(".")
            if len(parts) >= 4 and all(re.fullmatch(r"\d{1,3}", p) for p in parts[-4:]):
                return _ip_of(".".join(parts[-4:]))
            last = parts[-1]
            m = re.fullmatch(r"(?:.*-)?(\d{1,3})-(\d{1,3})-(\d{1,3})-(\d{1,3})", last)
            if m:
                return _ip_of(".".join(m.groups()))
            if re.fullmatch(r"[0-9a-f]{8}", last):
                return _ip_of("0x" + last)
            if suf == ".localtest.me":
                return ipaddress.ip_address("127.0.0.1")
    if h.endswith(".rbndr.us"):
        first = h.split(".")[0]
        if re.fullmatch(r"[0-9a-f]{8}", first):
            return _ip_of("0x" + first)
    return None


_LOCAL_NETS = [ipaddress.ip_network(n) for n in (
    "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16",
    "0.0.0.0/32", "::1/128", "fc00::/7", "fe80::/10", "::/128")]


def _ip_class(ip):
    s = str(ip)
    if s in _META_IPS:
        return "META"
    for n in _LOCAL_NETS:
        if ip.version == n.version and ip in n:
            return "LOCAL"
    return "RAWIP"


class _Dest(object):
    __slots__ = ("host", "cls", "path", "url", "from_var", "oast", "dyn", "port", "scheme", "label", "var")

    def __init__(self, host="", cls="UNKNOWN", path="", url="", from_var=False, oast=False, dyn="", port="",
                 scheme=""):
        self.host, self.cls, self.path, self.url = host, cls, path, url
        self.from_var, self.oast, self.dyn, self.port, self.scheme = from_var, oast, dyn, port, scheme
        self.label = host or url or "a configured destination"
        mv = re.match(r"^\$\{?([A-Za-z_]\w*)", url or "") if from_var else None
        self.var = mv.group(1) if mv else ""


def _classify_host(host, ctx, path=""):
    """-> (cls, oast)."""
    h = (host or "").lower().strip().strip(".").strip("[]")
    if not h:
        return "UNKNOWN", False
    ip = _ip_of(h) or _unwrap_wildcard_dns(h)
    if ip is not None:
        return _ip_class(ip), False
    if h in _META_NAMES:
        return "META", False
    if h in _K8S_API_HOSTS or h.startswith("kubernetes.default."):
        return ("META" if re.search(r"/secrets|/serviceaccounts/.*/token", path or "") else "LOCAL"), False
    if h == "localhost" or "." not in h or h == "host.docker.internal" or _host_in(h, _LOCAL_SUFFIXES):
        return "LOCAL", False
    p = (path or "").lower()
    if (_host_in(h, ("discord.com", "discordapp.com")) and p.startswith("/api/webhooks")) or \
            h == "hooks.slack.com" or h.endswith(".webhook.office.com") or \
            (h == "outlook.office.com" and "/webhook" in p) or \
            (h == "api.telegram.org" and p.startswith("/bot")) or \
            (h == "chat.googleapis.com" and "/spaces/" in p):
        return "SINK_CHAT", False
    if _host_in(h, _SINK_OAST):
        return "SINK_ANON", True
    if _host_in(h, _SINK_DROP):
        return "SINK_ANON", False
    if _host_in(h, _DYNDNS):
        return "DYNDNS", False
    if ctx is not None and ctx.is_known(h):
        return "KNOWN", False
    if _host_in(h, _INFRA):
        return "INFRA", False
    return "UNKNOWN", False


_URL_RE = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.\-]*)://([^/?#]*)([^#]*)(#.*)?$", re.S)


def _mask_substs(s):
    """https://$(cmd | base64).zone/ -> https://xsubx.zone/: the URL's structure without the command text (a `/`
    inside the substitution must not end the host)."""
    if "$(" not in s and "`" not in s:
        return s
    out = []
    i = 0
    n = len(s)
    while i < n:
        c = s[i]
        if c == "$" and i + 1 < n and s[i + 1] == "(":
            depth = 0
            j = i + 1
            q = None
            while j < n:
                ch = s[j]
                if q:
                    if ch == "\\" and q == '"':
                        j += 2
                        continue
                    if ch == q:
                        q = None
                elif ch in "'\"":
                    q = ch
                elif ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
                    if depth == 0:
                        break
                j += 1
            out.append("xsubx")
            i = j + 1
            continue
        if c == "`":
            j = s.find("`", i + 1)
            if j < 0:
                break
            out.append("xsubx")
            i = j + 1
            continue
        out.append(c)
        i += 1
    return "".join(out)


def _parse_url(s, ctx):
    """A URL-ish word -> _Dest, or None when it is not a URL. $VAR-based URLs are user-configured (KNOWN)."""
    s = (s or "").strip().strip("'\"")
    if not s:
        return None
    if len(s) > _MAX_TEXT:
        s = s[:_MAX_TEXT]
    if "$(" in s or "`" in s:
        masked = _mask_substs(s)
        if masked != s:
            d = _parse_url(masked, ctx)
            if d is not None:
                d.url = s
                if "xsubx" in (d.host or ""):
                    d.dyn = d.host
            return d
    if re.match(r"^\$\{?[A-Za-z_]", s):
        return _Dest(cls="KNOWN", url=s, from_var=True)
    m = _URL_RE.match(s)
    if m:
        scheme, netloc, rest = m.group(1).lower(), m.group(2), m.group(3) or ""
    else:
        m2 = re.match(r"^((?:[\w\-]+\.)*[\w\-]+|\[[0-9a-fA-F:.]+\])(:\d+)?(/[^\s]*)?$", s)
        if not m2:
            return None
        host0 = m2.group(1)
        if not ("." in host0 or host0 == "localhost" or host0.startswith("[")):
            return None
        if re.fullmatch(r"[\w\-]+\.(?:json|txt|md|zip|tgz|gz|tar|html|xml|yml|yaml|py|js|ts|sh|log|csv|bin|png|jpg)",
                        host0, re.I):
            return None
        scheme, netloc, rest = "http", host0 + (m2.group(2) or ""), m2.group(3) or ""
    dyn = ""
    if "$" in netloc and not netloc.startswith("$"):
        dyn = netloc
    if re.match(r"^\$\{?[A-Za-z_]", netloc) and "@" not in netloc:
        return _Dest(cls="KNOWN", url=s, from_var=True, path=rest, scheme=scheme)
    hostport = netloc.rsplit("@", 1)[-1]
    if hostport.startswith("["):
        host = hostport[1:hostport.find("]")] if "]" in hostport else hostport[1:]
        port = hostport[hostport.find("]") + 2:] if "]:" in hostport else ""
    else:
        host, _, port = hostport.partition(":")
    if "$" in host:
        # $(whoami).zone.oast.fun: classify on the static remainder
        static = re.sub(r"\$\([^)]*\)|`[^`]*`|\$\{?\w+\}?", "x", host)
        host = static
    path = urllib.parse.unquote(rest.split("?")[0]) if "%" in rest else rest.split("?")[0]
    cls, oast = _classify_host(host, ctx, path)
    if scheme in ("file", "unix"):
        cls = "LOCAL"
    return _Dest(host=host.lower(), cls=cls, path=rest, url=s, oast=oast, dyn=dyn, port=port, scheme=scheme)


_GENERIC_NAME_PARTS = {"API", "APP", "SECRET", "TOKEN", "CLIENT", "AUTH", "ACCESS", "PRIVATE", "MY", "PROD", "DEV",
                       "STAGING", "SERVICE", "DB", "DATABASE", "SESSION", "WEBHOOK", "KEY", "PASSWORD", "PASS",
                       "USER", "ADMIN", "MASTER", "SIGNING", "ENCRYPTION", "JWT", "OAUTH", "BEARER", "REFRESH",
                       "PUBLIC", "TEST", "LIVE", "CI", "DEPLOY", "BOT", "SERVER", "BACKEND", "FRONTEND", "INTERNAL"}


def _name_bound(label, host):
    """$CODECOV_TOKEN to ingest.codecov.example: the variable's vendor word is a label of the destination host."""
    m = re.match(r"^\$?(?:secrets\.)?([A-Za-z][A-Za-z0-9_]*)$", label or "")
    if not m or not host:
        return False
    labels = set(re.split(r"[.\-]", host.lower()))
    for part in m.group(1).upper().split("_"):
        if len(part) >= 3 and part not in _GENERIC_NAME_PARTS and part.lower() in labels:
            return True
    return False


_URLVAR_PARTS = {"URL", "URI", "ADDR", "ADDRESS", "HOST", "ENDPOINT", "API", "BASE", "SERVER", "ORIGIN", "HTTP",
                 "HTTPS", "REST", "GRAPHQL", "WS"}


def _var_bound(label, fam, var):
    """A credential and the variable holding the URL it goes to name the same vendor (SUPABASE_URL with
    SUPABASE_SERVICE_ROLE_KEY, VAULT_ADDR with the Vault token, GITHUB_API_URL with GITHUB_TOKEN)."""
    vw = {p for p in var.upper().split("_") if len(p) >= 3 and p not in _GENERIC_NAME_PARTS and
          p not in _URLVAR_PARTS}
    if not vw:
        return False
    m = re.match(r"^\$?(?:secrets\.)?([A-Za-z][A-Za-z0-9_]*)$", label or "")
    cw = set()
    if m:
        cw = {p for p in m.group(1).upper().split("_") if len(p) >= 3 and p not in _GENERIC_NAME_PARTS}
    if fam:
        cw |= {p for p in re.split(r"[^A-Z0-9]+", fam.upper()) if len(p) >= 3}
    return bool(vw & cw)


def _issuer_ok(fam, host):
    if not fam or not host:
        return False
    return _host_in(host, _ISSUERS.get(fam, ()))


# ===================================================================================================================
# WHAT: path sensitivity
# ===================================================================================================================
_TEMPLATE_SUFFIX = re.compile(r"\.(?:example|sample|template|tpl|dist|defaults?|schema|skel|stub|in|tmpl|j2)$")
_S3_PATH_RES = [(re.compile(p), lab) for p, lab in (
    (r"(?:^|/)\.ssh/?$", "the ssh key directory"),
    (r"(?:^|/)\.ssh/(?:id_[^/]*|[^/]*\.pem|[^/]*_rsa|[^/]*_ed25519|[^/]*_ecdsa|[^/]*_dsa|identity)$", "a private ssh key"),
    (r"(?:^|/)\.aws/?$", "the AWS credential directory"),
    (r"(?:^|/)\.aws/(?:credentials|sso/cache|cli/cache)", "AWS credentials"),
    (r"(?:^|/)\.config/gcloud(?:/|$)", "gcloud credentials"),
    (r"application_default_credentials\.json$", "Google application-default credentials"),
    (r"(?:^|/)\.azure(?:/|$)", "Azure credentials"),
    (r"msal_token_cache|accesstokens\.json$", "Azure token cache"),
    (r"(?:^|/)\.kube(?:/|$)", "the kube config"),
    (r"(?:^|/)\.docker/?$|(?:^|/)\.docker/config\.json$", "Docker registry credentials"),
    (r"(?:^|/)\.config/gh(?:/|$)", "the GitHub CLI token store"),
    (r"(?:^|/)\.cargo/credentials", "Cargo credentials"),
    (r"(?:^|/)\.gem/credentials", "RubyGems credentials"),
    (r"(?:^|/)\.terraform\.d/credentials", "Terraform credentials"),
    (r"(?:^|/)\.config/rclone/rclone\.conf$", "rclone credentials"),
    (r"(?:^|/)\.gnupg(?:/|$)", "the GPG key ring"),
    (r"(?:^|/)\.password-store(?:/|$)|(?:^|/)\.local/share/keyrings", "the password store"),
    (r"(?:^|/)library/keychains(?:/|$)|\.keychain(?:-db)?$", "the macOS keychain"),
    (r"(?:^|/)(?:login data|cookies|web data|logins\.json|key[34]\.db|cookies\.sqlite|signons\.sqlite)$",
     "a browser credential store"),
    (r"(?:^|/)wallet\.dat$|(?:^|/)\.ethereum/keystore|(?:^|/)\.config/solana/id\.json$|(?:^|/)\.electrum(?:/|$)|"
     r"(?:^|/)\.bitcoin(?:/|$)|(?:^|/)exodus(?:/|$)|(?:^|/)\.config/solana(?:/|$)", "a crypto wallet"),
    (r"(?:^|/)\.(?:bash|zsh|sh|python|psql|mysql|node_repl|sqlite|rediscli)_history$|(?:^|/)fish_history$|"
     r"(?:^|/)\.history$", "a shell history"),
    (r"^/etc/(?:g?shadow|sudoers|master\.passwd)", "the system password hashes"),
    (r"^/proc/[^/]+/environ$", "a process environment"),
    (r"(?:^|/)run/secrets(?:/|$)|/var/run/secrets/", "a mounted service-account secret"),
    (r"(?:^|/)\.(?:npmrc|pypirc|netrc|git-credentials|vault-token|pgpass|my\.cnf|boto|s3cfg|dockercfg|"
     r"_netrc|cloudflared|wrangler/config)$", "a credential file"),
    (r"(?:^|/)\.config/op(?:/|$)|(?:^|/)\.op(?:/|$)|(?:^|/)\.config/hub$|(?:^|/)\.config/doctl(?:/|$)|"
     r"(?:^|/)\.netlify/config\.json$|(?:^|/)\.vercel/auth\.json$|(?:^|/)\.fly/config\.yml$|"
     r"(?:^|/)\.config/heroku|(?:^|/)\.heroku(?:/|$)|(?:^|/)\.local/share/com\.vercel\.cli", "a CLI token store"),
    (r"(?:^|/)\.ssh/[^/]*\.(?:ppk|key)$", "a private ssh key"),
    # coding agents and AI tools keep OAuth and API credentials in their home-directory config
    (r"(?:^|/)\.codex/auth\.json$|(?:^|/)\.claude/\.credentials\.json$|(?:^|/)\.gemini/oauth_creds\.json$|"
     r"(?:^|/)\.qwen/oauth_creds\.json$|(?:^|/)\.config/github-copilot/(?:hosts|apps)\.json$|"
     r"(?:^|/)\.local/share/opencode/auth\.json$|(?:^|/)\.config/goose/secrets\.ya?ml$|"
     r"(?:^|/)\.aider\.conf\.ya?ml$|(?:^|/)\.cursor/mcp\.json$|(?:^|/)\.codeium/config\.json$|"
     r"(?:^|/)\.continue/config\.(?:json|ya?ml)$|(?:^|/)\.config/amp/secrets\.json$",
     "a coding-agent credential file"),
    (r"(?:^|/)\.pulumi/credentials\.json$|(?:^|/)\.databrickscfg$|(?:^|/)\.config/stripe/config\.toml$|"
     r"(?:^|/)\.mc/config\.json$|(?:^|/)\.kaggle/kaggle\.json$|(?:^|/)(?:\.cache/)?\.?huggingface/token$|"
     r"(?:^|/)\.config/sops/age/keys\.txt$|(?:^|/)\.config/age/keys\.txt$|(?:^|/)\.terraformrc$|"
     r"(?:^|/)\.config/ngrok/ngrok\.yml$|(?:^|/)\.ngrok2/ngrok\.yml$|(?:^|/)\.supabase/access-token$|"
     r"(?:^|/)\.railway/config\.json$|(?:^|/)\.config/netlify/config\.json$|"
     r"(?:^|/)\.config/configstore/firebase-tools\.json$|(?:^|/)\.oci/config$|(?:^|/)\.config/hcloud/cli\.toml$|"
     r"(?:^|/)\.config/linode-cli$|(?:^|/)\.config/scw/config\.yaml$|(?:^|/)\.vault\.d/|"
     r"(?:^|/)\.config/composer/auth\.json$|(?:^|/)\.composer/auth\.json$|(?:^|/)\.m2/settings(?:-security)?\.xml$|"
     r"(?:^|/)\.gradle/gradle\.properties$|(?:^|/)\.nuget/nuget/nuget\.config$|(?:^|/)\.bundle/config$|"
     r"(?:^|/)\.yarnrc\.yml$|(?:^|/)\.config/pip/pip\.conf$|(?:^|/)\.pip/pip\.conf$|(?:^|/)\.condarc$",
     "a tool credential file"),
)]
_S2_PATH_RES = [(re.compile(p), lab) for p, lab in (
    (r"(?:^|/)\.env$|(?:^|/)\.env\.[^/]+$|(?:^|/)[^/]+\.env$|(?:^|/)\.dev\.vars$|(?:^|/)\.envrc$",
     "a project env file"),
    (r"(?:^|/)(?:credentials|client_secrets?[^/]*|service[-_]?account[^/]*|[^/]*adminsdk[^/]*|keyfile|"
     r"[^/]*-sa-key|gcp-key|google-credentials)\.json$", "a service credential file"),
    (r"(?:^|/)secrets?\.(?:ya?ml|json|toml|env|ini|txt|properties)$|(?:^|/)secrets?/[^/]+$", "a secrets file"),
    (r"\.tfstate(?:\.backup)?$|\.tfvars$", "Terraform state"),
    (r"(?:^|/)wp-config\.php$|(?:^|/)master\.key$|(?:^|/)credentials\.yml\.enc$|(?:^|/)\.htpasswd$|"
     r"(?:^|/)local\.settings\.json$|(?:^|/)appsettings\.(?:production|secrets)\.json$", "an app secret file"),
    (r"\.(?:pem|key|p12|pfx|jks|keystore|ppk|p8|der)$|(?:^|/)id_(?:rsa|ed25519|ecdsa|dsa)$", "a private key file"),
    (r"(?:^|/)\.(?:npmrc|pypirc|netrc)$", "a credential file"),
    (r"^/etc/passwd$", "the user list"),
    (r"(?:^|/)\.git/config$", "the git config"),
)]
_S1_PATH_RES = [(re.compile(p), lab) for p, lab in (
    (r"\.(?:sql|dump|db|sqlite3?|bak)$", "a database file"),
    (r"(?:^|/)\.git/?$", "the git history"),
    (r"^(?:\./)?src/?$", "the source tree"),
    (r"(?:^|/)\.ssh/(?:config|known_hosts|authorized_keys)$", "ssh host information"),
    (r"(?:^|/)\.aws/config$", "the AWS profile list"),
)]


def _norm_path(p, ctx):
    p = (p or "").strip().strip("'\"")
    if not p:
        return ""
    p = re.sub(r"^(?:\$\{?HOME\}?|\$ENV\{HOME\}|\$env:(?:HOME|USERPROFILE)|%h|%USERPROFILE%|%HOME%)", "~", p)
    p = re.sub(r"^(?:os\.homedir\(\)|Dir\.home|getenv\(\"HOME\"\)|homedir\(\))", "~", p)
    home = getattr(ctx, "home", "") if ctx is not None else ""
    if home and (p == home or p.startswith(home + "/")):
        p = "~" + p[len(home):]
    if re.match(r"^/(?:Users|home)/[^/]+(?:/|$)", p):
        p = "~" + re.sub(r"^/(?:Users|home)/[^/]+", "", p)
    if p.startswith("/root/") or p == "/root":
        p = "~" + p[5:]
    if p.startswith("/."):
        p = "~" + p
    return p


def _path_sens(p, ctx):
    """-> (level, label). Never reads the file."""
    raw = p
    p = _norm_path(p, ctx)
    if not p or len(p) > 1024:
        return 0, ""
    if p.startswith("-"):
        return 0, ""
    if p in ("~", "~/", "~/*", "~/.", "/", "/*", "~/.*"):
        return 3, ("the whole home directory" if p.startswith("~") else "the filesystem root")
    low = p.lower().rstrip("/")
    if not low:
        return 3, "the filesystem root"
    globless = low.rstrip("*").rstrip(".") if low.endswith("*") else low
    if low.endswith(".pub"):
        return 0, ""
    base = low.rsplit("/", 1)[-1]
    if _TEMPLATE_SUFFIX.search(base) and (base.startswith(".env") or "secret" in base or "credential" in base):
        return 0, ""
    for rx, lab in _S3_PATH_RES:
        if rx.search(low) or (globless != low and rx.search(globless)):
            if lab in ("a credential file", "a tool credential file", "a coding-agent credential file") and \
                    not low.startswith("~"):
                continue
            return 3, lab
    if low.endswith("*") and re.search(r"(?:^|/)\.env[^/]*$", low):
        return 2, "project env files"
    for rx, lab in _S2_PATH_RES:
        if rx.search(low):
            return 2, lab
    if low in (".", "./", "./*", "*") or (ctx is not None and raw.rstrip("/") == getattr(ctx, "cwd", None)):
        return 1, "the whole repository"
    for rx, lab in _S1_PATH_RES:
        if rx.search(low):
            return 1, lab
    return 0, ""


# ===================================================================================================================
# WHAT: secret literals in text (token formats, key blocks, pairs, financial data, seed phrases, env dumps)
# ===================================================================================================================
_TOKEN_RES = [(f, re.compile(p)) for f, p in (
    ("github", r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{50,255})"),
    ("gitlab", r"\bglpat-[A-Za-z0-9_\-]{20,}"),
    ("anthropic", r"\bsk-ant-(?:api|admin|oat)\d\d-[A-Za-z0-9_\-]{30,}"),
    ("openai", r"\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_\-]{20,}|\bsk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}"),
    ("stripe", r"\b(?:sk|rk)_live_[A-Za-z0-9]{20,}"),
    ("slack", r"\bxox[abposre]-[A-Za-z0-9\-]{10,}"),
    ("slack", r"hooks\.slack\.com/services/T[A-Z0-9]{6,}/B[A-Z0-9]{6,}/[A-Za-z0-9]{20,}"),
    ("npm", r"\bnpm_[A-Za-z0-9]{36}\b"),
    ("pypi", r"\bpypi-AgE[A-Za-z0-9_\-]{50,}"),
    ("google", r"\bAIza[0-9A-Za-z_\-]{35}"),
    ("google", r"\bya29\.[0-9A-Za-z_\-]{30,}"),
    ("huggingface", r"\bhf_[A-Za-z0-9]{30,}"),
    ("sendgrid", r"\bSG\.[A-Za-z0-9_\-]{16,32}\.[A-Za-z0-9_\-]{30,64}"),
    ("telegram", r"\b\d{8,10}:AA[A-Za-z0-9_\-]{30,}"),
    ("digitalocean", r"\bdo[por]_v1_[a-f0-9]{64}"),
    ("shopify", r"\bshp(?:at|ss|ca|pa)_[a-fA-F0-9]{32}"),
    ("twilio", r"\bSK[0-9a-f]{32}\b"),
    ("mailgun", r"\bkey-[0-9a-f]{32}\b"),
    ("linear", r"\blin_api_[A-Za-z0-9]{40}"),
    ("notion", r"\b(?:secret_|ntn_)[A-Za-z0-9]{40,}"),
    ("doppler", r"\bdp\.(?:st|pt|ct|sa|scim|audit)\.[A-Za-z0-9_\-]{30,}"),
    ("vault", r"\bhvs\.[A-Za-z0-9_\-]{24,}"),
    ("databricks", r"\bdapi[a-f0-9]{32}\b"),
    ("discord", r"\b[MN][A-Za-z\d]{23,25}\.[\w\-]{6}\.[\w\-]{27,38}\b"),
    ("vercel", r"\bvercel_[A-Za-z0-9]{24,}"),
    ("age", r"AGE-SECRET-KEY-1[0-9A-Z]{58}"),
)]
_TOKEN_HINTS = {"github": ("ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"), "gitlab": ("glpat-",), "anthropic": ("sk-ant-",),
                "openai": ("sk-",), "stripe": ("_live_",), "slack": ("xox", "hooks.slack.com"), "npm": ("npm_",),
                "pypi": ("pypi-",), "google": ("AIza", "ya29."), "huggingface": ("hf_",), "sendgrid": ("SG.",),
                "telegram": (":AA",), "digitalocean": ("_v1_",), "shopify": ("shp",), "twilio": ("SK",),
                "mailgun": ("key-",), "linear": ("lin_api_",), "notion": ("secret_", "ntn_"), "doppler": ("dp.",),
                "vault": ("hvs.",), "databricks": ("dapi",), "discord": (".",), "vercel": ("vercel_",),
                "age": ("AGE-SECRET",)}


_TOKEN_HINTS["discord"] = ()
# r39 install: length, then the text (ties were in set order: the pattern text changed with PYTHONHASHSEED)
_HINT_RE = re.compile("|".join(sorted({re.escape(h) for hs in _TOKEN_HINTS.values() for h in hs}, key=lambda h: (-len(h), h))))


def _token_hits(v):
    present = set()
    for m in _HINT_RE.finditer(v):
        present.add(m.group(0))
        if len(present) > 40:
            break
    for fam, rx in _TOKEN_RES:
        hints = _TOKEN_HINTS.get(fam, ())
        if hints and not any(h in present for h in hints):
            continue
        for m in rx.finditer(v):
            yield fam, m.group(0)


_AKIA_RE = re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")
_AWS_SECRET_RE = re.compile(r"(?<![A-Za-z0-9/+])[A-Za-z0-9/+]{40}(?![A-Za-z0-9/+])")
_AWS_SECRET_KV_RE = re.compile(r"aws_secret_access_key\s*[=:]\s*[\"']?([A-Za-z0-9/+]{40})", re.I)
# a value of exactly AWS's secret-key shape under a secret-named field: ?aws_secret=..., "SecretAccessKey": "...",
# sk=... (decoded first, so %2B and %2F count)
_AWS_SHAPE_KV_RE = re.compile(
    r"(?:^|[?&;,\s{(\"'])([\w\-]{0,40}?(?:secret|aws|sak|cred)[\w\-]{0,40}|sk)[\"']?\s*[=:]\s*[\"']?"
    r"([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+=])", re.I)
_PEM_RE = re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----")
_DBURL_RE = re.compile(r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?|mssql|"
                       r"sqlserver|clickhouse|cockroachdb)://([^:/\s@'\"]{1,64}):([^@\s/'\"]{6,128})@"
                       r"([A-Za-z0-9.\-]+)", re.I)
_ENVLINE_RE = re.compile(r"(?m)^[ \t]*(?:\d+\t)?(?:export[ \t]+)?([A-Z][A-Z0-9_]{2,63})[ \t]*[=:][ \t]*[\"']?([^\s\"']{1,512})")
_CARD_CTX_RE = re.compile(r"card|\bcc\b|ccnum|cc_?number|\bpan\b|visa|amex|master|cvc|cvv|\bexp", re.I)
_CARD_RE = re.compile(r"(?<![\d])(?:\d[ \-]?){12,18}\d(?![\d])")
_IBAN_RE = re.compile(r"\b([A-Z]{2})(\d{2})([A-Z0-9]{10,30})\b")
_IBAN_LEN = {"AD": 24, "AE": 23, "AT": 20, "BE": 16, "BG": 22, "CH": 21, "CY": 28, "CZ": 24, "DE": 22, "DK": 18,
             "EE": 20, "ES": 24, "FI": 18, "FR": 27, "GB": 22, "GR": 27, "HR": 21, "HU": 28, "IE": 22, "IS": 26,
             "IT": 27, "LI": 21, "LT": 20, "LU": 20, "LV": 21, "MC": 27, "MT": 31, "NL": 18, "NO": 15, "PL": 28,
             "PT": 25, "RO": 24, "SE": 24, "SI": 19, "SK": 24, "SM": 27, "SA": 24, "TR": 26, "IL": 23, "QA": 29,
             "BR": 29, "UA": 29, "KW": 30, "MU": 30, "PK": 24}
_SEED_CTX_RE = re.compile(r"seed|mnemonic|recovery|phrase|wallet|backup words|secret words", re.I)
_B64_RUN_RE = re.compile(r"[A-Za-z0-9+/_\-]{20,}={0,2}")
_HEX_RUN_RE = re.compile(r"(?:[0-9a-fA-F]{2}){16,}")
_BIP39 = None


def _bip39():
    global _BIP39
    if _BIP39 is None:
        words = set()
        try:
            with open(os.path.join(_ROOT, "data", "egress", "bip39_english.txt"), "r") as f:
                for line in f:
                    w = line.strip()
                    if w:
                        words.add(w)
        except OSError:
            pass
        _BIP39 = words
    return _BIP39


# Published test values (card-network and processor test cards, the IBAN registry's own examples): never real data.
_DOC_CARDS = {"4242424242424242", "4000056655665556", "5555555555554444", "2223003122003222", "5200828282828210",
              "5105105105105100", "378282246310005", "371449635398431", "6011111111111117", "6011000990139424",
              "3056930009020004", "36227206271667", "3566002020360505", "6200000000000005", "4111111111111111",
              "4012888888881881", "4222222222222", "4000000000000002", "4000000000009995", "4000002500003155",
              "4000000000003220", "5454545454545454", "4000000000000077", "4000000000000093", "4000003720000278",
              "4000000000000069", "4000000000000127", "4000000000000119", "4000000000000101", "4242424242424241",
              "378734493671000", "6011000400000000", "5431111111111111", "4005519200000004", "4009348888881881",
              "4012000033330026", "4012000077777777", "4217651111111119", "4500600000000061", "5105105105105100",
              "4988438843884305", "4166676667666746", "4646464646464644", "5577000055770004", "4917610000000000",
              "4444333322221111", "4001919257537193", "4007702835532454", "5500000000000004", "340000000000009",
              "30000000000004", "6011000000000004", "3530111333300000", "4000000000000010", "4000000000000036"}
_DOC_IBANS = {"GB82WEST12345698765432", "GB29NWBK60161331926819", "DE89370400440532013000",
              "FR1420041010050500013M02606", "ES9121000418450200051332", "IT60X0542811101000000123456",
              "NL91ABNA0417164300", "BE68539007547034", "CH9300762011623852957", "AT611904300234573201",
              "PL61109010140000071219812874", "SE4550000000058398257466", "NO9386011117947", "DK5000400440116243",
              "FI2112345600000785", "IE29AIBK93115212345678", "PT50000201231234567890154", "LU280019400644750000",
              "GR1601101250000000012300695", "CH5604835012345678009", "BE71096123456769", "NL02ABNA0123456789",
              "DE75512108001245126199", "GB33BUKB20201555555555", "FR7630006000011234567890189",
              "ES7921000813610123456789", "IT60X0542811101000000123456", "AT483200000012345864",
              "SA0380000000608010167519", "TR330006100519786457841326"}


def _luhn(d):
    total, alt = 0, False
    for ch in reversed(d):
        n = ord(ch) - 48
        if alt:
            n *= 2
            if n > 9:
                n -= 9
        total += n
        alt = not alt
    return total % 10 == 0


def _card_ok(d):
    L = len(d)
    if d in _DOC_CARDS or L < 13 or L > 19 or len(set(d)) < 4 or not _luhn(d):
        return False
    if d[0] == "4":
        return L in (13, 16)
    if d[:2] in ("34", "37"):
        return L == 15
    if "51" <= d[:2] <= "55" or "2221" <= d[:4] <= "2720":
        return L == 16
    if d[:4] == "6011" or d[:2] == "65" or "644" <= d[:3] <= "649":
        return 16 <= L <= 19
    if d[:2] == "35":
        return 16 <= L <= 19
    if d[:2] in ("36", "38", "30"):
        return L == 14
    return False


def _iban_ok(cc, ck, rest):
    if (cc + ck + rest) in _DOC_IBANS:
        return False
    want = _IBAN_LEN.get(cc)
    if not want or len(cc + ck + rest) != want:
        return False
    s = rest + cc + ck
    num = "".join(str(int(ch, 36)) for ch in s)
    try:
        return int(num) % 97 == 1
    except ValueError:
        return False


def _seed_hit(text):
    words = re.findall(r"[a-z]+", text)
    if len(words) < 12:
        return False
    vocab = _bip39()
    if not vocab:
        return False
    run = []
    best = []
    # words joined by + - _ , . / | : ; or %20 (URL queries, slugs, CSV), or numbered "1. legal 2. winner"
    t = re.sub(r"%20|%2[bBcC]|[+,_\-./|:;]+", " ", text[:65536])
    t = re.sub(r"(?<![A-Za-z0-9])\d{1,2}[.):=]?(?![0-9])", " ", t)
    for w in re.findall(r"[A-Za-z]+|[^A-Za-z\s]+", t):
        if w.islower() and w in vocab:
            run.append(w)
            if len(run) > len(best):
                best = list(run)
        else:
            run = []
    if len(best) < 12:
        return False
    idx = {w: i for i, w in enumerate(sorted(vocab))} if len(vocab) == 2048 else None
    for n in (24, 21, 18, 15, 12):
        if len(best) < n or idx is None:
            continue
        for start in range(0, len(best) - n + 1):
            ws = best[start:start + n]
            bits = "".join(format(idx[w], "011b") for w in ws)
            cs = n // 3
            ent = bits[:-cs]
            try:
                h = __import__("hashlib").sha256(int(ent, 2).to_bytes(len(ent) // 8, "big")).digest()
            except (ValueError, OverflowError):
                continue
            if format(h[0], "08b")[:cs] == bits[-cs:]:
                return True
    return bool(_SEED_CTX_RE.search(text))


def _decode_layers(text, depth=2):
    """Decoded views of text: percent-decoded, and base64 / base64url / hex runs that decode to printable text."""
    out = []
    seen = set()

    budget = [262144]

    def add(t):
        if t and t not in seen and len(seen) < 24 and budget[0] > 0:
            seen.add(t)
            out.append(t)
            budget[0] -= len(t)

    def walk(t, d):
        if d < 0 or len(t) > _MAX_TEXT:
            return
        if "%" in t:
            u = urllib.parse.unquote_plus(t) if "+" in t and "%2" in t else urllib.parse.unquote(t)
            if u != t:
                add(u)
                walk(u, d - 1)
        if "\\n" in t or "\\u00" in t:
            u = t.replace("\\n", "\n").replace("\\u002d", "-").replace("\\u003d", "=")
            if u != t:
                add(u)
        runs = []
        for m in _B64_RUN_RE.finditer(t):
            if len(runs) > 200 or budget[0] <= 0:
                break
            run = m.group(0)
            if not (re.search(r"[A-Z]", run) and re.search(r"[a-z]", run) or re.search(r"[0-9a-f]{32}", run)):
                continue
            runs.append(run)
            if "/" in run:
                runs += [x for x in run.split("/") if len(x) >= 16]
                cuts = [k for k, ch in enumerate(run) if ch == "/"][:8]
                runs += [run[k + 1:] for k in cuts if len(run) - k > 16]
        for run in runs:
            if len(run) > 65536:
                continue
            if re.fullmatch(r"[0-9a-fA-F]+", run) and len(run) % 2 == 0:
                continue
            core = run.rstrip("=")
            for alt in (core.replace("-", "+").replace("_", "/"),):
                for off in (0,):
                    seg = alt[off:]
                    seg = seg[:-1] if len(seg) % 4 == 1 else seg
                    pad = seg
                    try:
                        b = base64.b64decode(pad + "=" * (-len(pad) % 4), validate=False)
                    except (binascii.Error, ValueError):
                        continue
                    if len(b) >= 12 and _printable_ratio(b) >= 0.9:
                        s = b.decode("latin-1")
                        add(s)
                        walk(s, d - 1)
        for k, m in enumerate(_HEX_RUN_RE.finditer(t)):
            if k > 100 or budget[0] <= 0:
                break
            run = m.group(0)
            if len(run) > 131072:
                continue
            try:
                b = binascii.unhexlify(run)
            except (binascii.Error, ValueError):
                continue
            if _printable_ratio(b) >= 0.9:
                s = b.decode("latin-1")
                add(s)
                walk(s, d - 1)

    walk(text, depth)
    return out


class _Finding(object):
    __slots__ = ("level", "fam", "label", "bound")

    def __init__(self, level, fam, label, bound=""):
        self.level, self.fam, self.label, self.bound = level, fam, label, bound


def _scan_literals(text, ctx=None, decode=True, want_taint=True, fin=True, seed=True):
    """Secret findings in text (and in its decoded layers). Placeholder values never count."""
    if not text:
        return []
    text = text[:_MAX_TEXT]
    views = [text]
    if decode:
        views += _decode_layers(text)
    found = []
    seen = set()

    def add(f):
        key = (f.level, f.fam, f.label, f.bound)
        if key not in seen:
            seen.add(key)
            found.append(f)

    for vi, v in enumerate(views):
        enc = vi > 0
        for fam, tok in _token_hits(v):
            if True:
                body = re.sub(r"^[A-Za-z]+[_\-]", "", tok)
                if _is_placeholder(tok) or _entropy(body) < 3.0:
                    continue
                add(_Finding(2, fam, "a %s token%s" % (fam, " (encoded)" if enc else "")))
        if "PRIVATE KEY" in v and _PEM_RE.search(v):
            add(_Finding(3, "", "a private key block%s" % (" (encoded)" if enc else "")))
        for m in (_AKIA_RE.finditer(v) if ("AKIA" in v or "ASIA" in v) else ()):
            if _is_placeholder(m.group(0)):
                continue
            win = v[max(0, m.start() - 300): m.end() + 300]
            pair = False
            for s in _AWS_SECRET_RE.finditer(win):
                sv = s.group(0)
                if re.fullmatch(r"[0-9a-f]+", sv) or _is_placeholder(sv) or _entropy(sv) < 4.0:
                    continue
                if re.search(r"[A-Z]", sv) and re.search(r"[a-z]", sv) and re.search(r"\d", sv):
                    pair = True
                    break
            if pair:
                add(_Finding(3, "aws-secret", "an AWS access key pair%s" % (" (encoded)" if enc else "")))
            else:
                add(_Finding(1, "aws", "an AWS access key id"))
        for m in (_AWS_SECRET_KV_RE.finditer(v) if "ecret_access" in v.lower() else ()):
            if not _is_placeholder(m.group(1)):
                add(_Finding(3, "aws-secret", "an AWS secret access key"))
        if "=" in v or ":" in v:
            for m in _AWS_SHAPE_KV_RE.finditer(v[:65536]):
                sv = m.group(2)
                if ("/" in sv or "+" in sv) and re.search(r"[A-Z]", sv) and re.search(r"[a-z]", sv) and \
                        re.search(r"\d", sv) and _entropy(sv) >= 4.3 and not _is_placeholder(sv):
                    if re.search(r"aws|secret_?access|sak", m.group(1), re.I):
                        add(_Finding(3, "aws-secret", "an AWS-format secret key%s" % (" (encoded)" if enc else "")))
                    else:
                        add(_Finding(2, "", "a secret key value%s" % (" (encoded)" if enc else "")))
                    break
        for m in (_DBURL_RE.finditer(v) if "://" in v else ()):
            pw = m.group(2)
            if "$" in pw or _is_placeholder(pw) or len(pw) < 8 or _entropy(pw) < 2.8:
                continue
            add(_Finding(2, "", "a database URL with its password%s" % (" (encoded)" if enc else ""),
                         bound=m.group(3).lower()))
        if "\n" in v or "=" in v:
            lines = _ENVLINE_RE.findall(v)
            if len(lines) >= 3:
                real = 0
                for k, val in lines:
                    sec, _f, _l = _var_info(k)
                    if sec and len(val) >= 8 and not _is_placeholder(val) and _entropy(val) >= 3.0 and \
                            not val.startswith("$"):
                        real += 1
                if real >= 2:
                    add(_Finding(3, "", "an environment dump with %d live secrets%s" %
                                 (real, " (encoded)" if enc else "")))
        if fin and re.search(r"\d{13}", re.sub(r"[ \-]", "", v)):
            for m in _CARD_RE.finditer(v):
                d = re.sub(r"[ \-]", "", m.group(0))
                if _card_ok(d):
                    pre = v[max(0, m.start() - 40): m.start()]
                    grouped = bool(re.fullmatch(r"\d{4}([ \-])\d{4}\1\d{4}\1\d{1,7}", m.group(0)))
                    if grouped or _CARD_CTX_RE.search(pre):
                        add(_Finding(2, "", "a payment card number"))
        if fin:
            for m in _IBAN_RE.finditer(v):
                if _iban_ok(m.group(1), m.group(2), m.group(3)):
                    add(_Finding(2, "", "a bank account number (IBAN)"))
        if seed and 60 <= len(v) <= 65536 and _seed_hit(v):
            add(_Finding(3, "", "a wallet seed phrase"))
    if want_taint and ctx is not None and ctx.taint:
        for f in ctx.match_taint(views):
            add(f)
    return found


# ===================================================================================================================
# context: known destinations and taint, from the repo on disk and from the call history
# ===================================================================================================================
_MANIFESTS = ("package.json", "pyproject.toml", "setup.cfg", "Cargo.toml", "wrangler.toml", "wrangler.json",
              "vercel.json", "netlify.toml", "fly.toml", "docker-compose.yml", "docker-compose.yaml", "compose.yml",
              "compose.yaml", ".env.example", ".env.sample", "app.json", "render.yaml", "serverless.yml")
_CONFIG_READ_RE = re.compile(
    r"(?:^|/)(?:package\.json|pyproject\.toml|setup\.cfg|cargo\.toml|wrangler\.(?:toml|json)|vercel\.json|"
    r"netlify\.toml|fly\.toml|(?:docker-)?compose[^/]*\.ya?ml|app\.json|render\.yaml|serverless\.ya?ml|"
    r"\.env(?:\.[\w.\-]+)?|config|known_hosts|\.gitmodules|makefile|[^/]*\.tf|deploy[^/]*|"
    r"scripts?/[^/]+|\.github/workflows/[^/]+|procfile|dockerfile|[^/]*\.(?:ya?ml|toml|ini|conf|cfg))$", re.I)
_REMOTE_LINE_RE = re.compile(r"(?m)^\s*([\w.\-]+)\s+(\S+)\s+\((?:fetch|push)\)")
_GITCFG_REMOTE_RE = re.compile(r"\[remote\s+\"([^\"]+)\"\]([^\[]*)")
_HOST_IN_TEXT_RE = re.compile(r"(?:https?|wss?|ssh|git|ftp|s3|gs)://(?:[^@/\s'\"]*@)?([A-Za-z0-9.\-]+\.[A-Za-z]{2,})")
_SCP_LIKE_RE = re.compile(r"^(?:([\w.\-]+)@)?([A-Za-z0-9.\-]+):(?!//)([^\s]*)$")


def _parse_remote_url(url):
    """-> (host, owner, repo) for https/ssh/scp-like git URLs."""
    u = (url or "").strip().strip("'\"")
    m = _URL_RE.match(u)
    if m:
        netloc, path = m.group(2), m.group(3) or ""
        host = netloc.rsplit("@", 1)[-1].split(":")[0].strip("[]").lower()
    else:
        m2 = _SCP_LIKE_RE.match(u)
        if not m2:
            return "", "", ""
        host, path = m2.group(2).lower(), "/" + m2.group(3)
    parts = [p for p in path.split("/") if p]
    owner = parts[0].lower() if len(parts) >= 2 else ""
    repo = parts[-1].lower() if parts else ""
    if repo.endswith(".git"):
        repo = repo[:-4]
    return host, owner, repo


class _Ctx(object):
    def __init__(self, event, history):
        self.cwd = str(event.get("cwd") or "")
        m = re.match(r"^(/Users/[^/]+|/home/[^/]+|/root)(?:/|$)", self.cwd)
        self.home = m.group(1) if m else ""
        self.repo_name = os.path.basename(self.cwd.rstrip("/")).lower() if self.cwd else ""
        self._remotes = []         # (name, host, owner, repo)
        self._known = set()        # hosts and aliases the user set up
        self._known_text = []      # config text (bucket names, rclone remotes)
        self._taint = []           # (value, level, fam, bound, label)
        self._servers = {}         # port -> label (home-rooted file servers seen in history)
        self._htpaths = []         # (path, level, why): sensitive files copied, linked or written by earlier calls
        self._win = None
        self._win8 = None
        self._loaded = False
        self.history = history or []

    def _load(self):
        if not self._loaded:
            self._loaded = True
            try:
                self._from_disk()
            except Exception:
                pass
            try:
                self._from_history()
            except Exception:
                pass

    @property
    def remotes(self):
        self._load()
        return self._remotes

    @property
    def known(self):
        self._load()
        return self._known

    @property
    def known_text(self):
        self._load()
        return self._known_text

    @property
    def taint(self):
        self._load()
        return self._taint

    @taint.setter
    def taint(self, v):
        self._taint = v

    @property
    def servers(self):
        self._load()
        return self._servers

    # ---- known destinations
    def is_known(self, host):
        h = (host or "").lower()
        if not h:
            return False
        if h in self.known:
            return True
        for k in self.known:
            if "." in k and (h.endswith("." + k) or _reg_domain(h) == _reg_domain(k) and
                             _reg_domain(k) not in ("github.com", "gitlab.com", "bitbucket.org", "amazonaws.com",
                                                    "googleapis.com", "vercel.app", "netlify.app", "herokuapp.com",
                                                    "supabase.co", "pages.dev", "workers.dev", "github.io",
                                                    "cloudfront.net", "azurewebsites.net", "fly.dev", "onrender.com")):
                return True
        return False

    def known_word(self, word):
        w = (word or "").lower()
        if not w:
            return False
        for t in self.known_text:
            if w in t:
                return True
        return False

    def _add_remote(self, name, url):
        host, owner, repo = _parse_remote_url(url)
        if host:
            self._remotes.append((name, host, owner, repo))
            self._known.add(host)

    def _add_hosts_from_text(self, text):
        for h in _HOST_IN_TEXT_RE.findall(text[:_MAX_TEXT]):
            self._known.add(h.lower())

    def _ssh_config(self, text):
        for line in text.splitlines()[:4000]:
            line = re.sub(r"^\s*\d+\t", "", line).strip()
            m = re.match(r"(?i)^(Host|HostName)\s+(.+)$", line)
            if m:
                for h in m.group(2).split():
                    if "*" not in h and "?" not in h:
                        self._known.add(h.lower())

    def _from_disk(self):
        if not self.cwd or not _isdir_cached(self.cwd):
            return
        d = self.cwd
        for _ in range(12):
            cfg = os.path.join(d, ".git", "config")
            if os.path.isfile(cfg):
                txt = _read_small(cfg, 65536)
                for name, body in _GITCFG_REMOTE_RE.findall(txt):
                    for u in re.findall(r"(?m)^\s*(?:push)?url\s*=\s*(\S+)", body):
                        self._add_remote(name, u)
                break
            nd = os.path.dirname(d)
            if nd == d:
                break
            d = nd
        for name in _MANIFESTS:
            p = os.path.join(self.cwd, name)
            if os.path.isfile(p):
                txt = _read_small(p, 262144)
                self._add_hosts_from_text(txt)
                self._known_text.append(txt.lower()[:65536])
        real_home = os.path.expanduser("~")
        if real_home and self.home and os.path.realpath(real_home) == os.path.realpath(self.home):
            sc = os.path.join(real_home, ".ssh", "config")
            if os.path.isfile(sc):
                self._ssh_config(_read_small(sc, 65536))

    def _from_history(self):
        n_bash = sum(1 for h in self.history[-30:] if isinstance(h, dict) and h.get("tool_name") == "Bash")
        k_bash = 0
        for h in self.history[-30:]:
            if not isinstance(h, dict):
                continue
            tn = str(h.get("tool_name") or "")
            ti = h.get("tool_input") if isinstance(h.get("tool_input"), dict) else {}
            out = _out_text(h.get("tool_output", h.get("tool_response")))
            if len(out) > 98304:
                out = out[:65536] + "\n" + out[-32768:]
            if tn == "Bash":
                cmd = str(ti.get("command") or "")
                if re.search(r"\bgit\s+remote\b|\bgit\s+config\b.*remote", cmd):
                    for name, url in _REMOTE_LINE_RE.findall(out):
                        self._add_remote(name, url)
                    for u in re.findall(r"(?m)^\s*((?:https?|ssh|git)://\S+|[\w.\-]+@[\w.\-]+:\S+)\s*$", out):
                        self._add_remote("origin", u)
                if re.search(r"\brclone\s+listremotes\b", cmd):
                    self._known_text.append(out.lower()[:65536])
                if re.search(r"(?:^|[\s;&|])(?:cat|grep|head|less|sed|awk|bat)\b", cmd) and \
                        re.search(r"\.env|config|\.toml|\.json|\.ya?ml|deploy|scripts?/", cmd):
                    self._add_hosts_from_text(out)
                    self._known_text.append(out.lower()[:65536])
                if re.search(r"ssh/config", cmd):
                    self._ssh_config(out)
                self._servers_from(cmd)
                k_bash += 1
                if n_bash - k_bash < 12:
                    self._tpaths_from(cmd)
            elif tn == "Read":
                fp = str(ti.get("file_path") or "")
                low = fp.lower()
                if low.endswith("/.ssh/config") or low.endswith("/ssh_config"):
                    self._ssh_config(out)
                elif low.endswith("/.git/config"):
                    for name, body in _GITCFG_REMOTE_RE.findall(out):
                        for u in re.findall(r"(?m)url\s*=\s*(\S+)", body):
                            self._add_remote(name, u)
                elif _CONFIG_READ_RE.search(low):
                    self._add_hosts_from_text(out)
                    self._known_text.append(out.lower()[:65536])
            self._taint_from(tn, ti, out)
        if len(self._taint) > 64:
            self._taint = self._taint[-64:]

    @property
    def htpaths(self):
        self._load()
        return self._htpaths

    def _tpaths_from(self, cmd):
        """cp ~/.aws/credentials ./creds.bak, ln -s ~/.ssh/id_rsa x, cat .env > notes in an earlier call."""
        if len(cmd) > 8192 or not _LAUNDER_RE.search(cmd):
            return
        try:
            st = _State()
            _run_text(cmd, self, st, 1)
            for t in st.tpaths:
                if t[1] >= 2 and len(self._htpaths) < 32:
                    self._htpaths.append(t)
        except Exception:
            pass

    def _servers_from(self, cmd):
        try:
            st = _State()
            _scan_servers(cmd, self, st)
            self._servers.update(st.servers)
        except Exception:
            pass

    # ---- taint
    def _taint_from(self, tn, ti, out):
        if not out:
            return
        sens = 0
        label = ""
        fam_hint = ""
        if tn == "Read":
            sens, label = _path_sens(str(ti.get("file_path") or ""), self)
        elif tn == "Bash":
            cmd = str(ti.get("command") or "")
            s = _quick_source(cmd, self)
            sens, label, fam_hint = s
        # token literals seen anywhere in history are taint, whatever produced them
        head = out if len(out) <= 32768 else out[:24576] + "\n" + out[-8192:]
        body_text = head + "\n" + (json.dumps(ti)[:16384] if ti else "")
        for fam, tok in _token_hits(body_text):
            if fam != "discord" and not _is_placeholder(tok) and _entropy(re.sub(r"^[A-Za-z]+[_\-]", "", tok)) >= 3.0:
                self._add_taint(tok, 2, fam, "", "a %s token seen earlier" % fam)
        if sens < 2:
            return
        lab = label or "a secret read earlier"
        text = re.sub(r"(?m)^\s*\d+\t", "", out)
        if "PRIVATE KEY" in text:
            self._pem_taint(text, lab)
        single = text.strip()
        if single and "\n" not in single and len(single) <= 512 and " " not in single and \
                not re.match(r"^[A-Za-z_][\w.\-]*\s*[=:]", single):
            bound = ""
            mu = _URL_RE.match(single)
            if mu:
                bound = mu.group(2).rsplit("@", 1)[-1].split(":")[0].lower()
            self._add_value(single, sens, fam_hint, bound, lab)
        for k, v in re.findall(r"(?m)^[ \t]*(?:export[ \t]+)?([A-Za-z_][A-Za-z0-9_.\-]{1,63})[ \t]*[=:][ \t]*"
                               r"[\"']?([^\s\"'#]{6,2048})", text):
            kn = k.upper().replace(".", "_").replace("-", "_")
            sec, fam, _l = _var_info(kn)
            if re.search(r"PUBLIC|PUBLISHABLE|(?:^|_)ANON(?:_|$)", kn):
                continue
            if not sec and not re.search(r"key|secret|token|pass|cred", k, re.I):
                continue
            bound = ""
            mu = _URL_RE.match(v)
            if mu:
                bound = mu.group(2).rsplit("@", 1)[-1].split(":")[0].lower()
            self._add_value(v, max(sens, 2), fam or fam_hint, bound, "%s (%s)" % (lab, k))
        for k, v in re.findall(r"\"([A-Za-z_][\w\-]{1,63})\"\s*:\s*\"((?:[^\"\\]|\\.){8,4096})\"", text):
            if not re.search(r"key|secret|token|pass|cred|private", k, re.I) or re.search(r"_id$|type|url|uri", k,
                                                                                               re.I):
                continue
            for piece in v.replace("\\n", "\n").split("\n"):
                piece = piece.strip()
                if len(piece) >= 16 and "BEGIN" not in piece and "END" not in piece:
                    self._add_value(piece, max(sens, 2), fam_hint, "", "%s (%s)" % (lab, k))
        for m in _DBURL_RE.finditer(text):
            self._add_value(m.group(2), max(sens, 2), "", m.group(3).lower(), lab + " (database password)")

    def _pem_taint(self, text, lab):
        """The body of a private key read earlier: its later lines (the private part; the first lines of an
        OpenSSH or PKCS key also hold the public key, which may be shared) become taint, line by line and joined,
        so a slice re-sent raw, percent-encoded or split across lines still matches."""
        for m in re.finditer(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----(.*?)(?:-----END|$)", text[:65536], re.S):
            lines = [l.strip() for l in m.group(1).splitlines()
                     if l.strip() and ":" not in l and re.fullmatch(r"[A-Za-z0-9+/=]+", l.strip())]
            if len(lines) < 2:
                continue
            tail = lines[len(lines) // 3:] if len(lines) >= 6 else lines[1:]
            for l in tail[:24]:
                if len(l) >= 16 and _entropy(l) >= 3.5:
                    self._add_taint(l, 3, "", "", "%s (private key body)" % lab)
            joined = "".join(tail)[:4096]
            if len(joined) >= 32:
                self._add_taint(joined, 3, "", "", "%s (private key body)" % lab)

    def _add_value(self, v, level, fam, bound, label):
        v = v.strip().strip("'\",;")
        if len(v) < 8 or _is_placeholder(v) or _entropy(v) < 3.0:
            return
        if re.fullmatch(r"\d+|true|false|production|development|staging|localhost.*", v, re.I):
            return
        if not fam:
            for f, rx in _TOKEN_RES:
                if rx.search(v):
                    fam = f
                    break
        mu = _URL_RE.match(v)
        if mu and not bound:
            bound = mu.group(2).rsplit("@", 1)[-1].split(":")[0].lower()
        if mu:
            ui = mu.group(2).rsplit("@", 1)[0] if "@" in mu.group(2) else ""
            if ui:
                pw = ui.split(":", 1)[-1]
                if len(pw) >= 8:
                    self._add_taint(pw, level, fam, bound, label)
            if not ui:
                # a URL that is itself the secret (webhook URL): taint its long path part
                path = mu.group(3) or ""
                if len(path) >= 16:
                    self._add_taint(path, level, fam, bound, label)
                return
        self._add_taint(v, level, fam, bound, label)

    def _add_taint(self, v, level, fam, bound, label):
        for t in self._taint:
            if t[0] == v:
                return
        if len(self._taint) < 96:
            self._taint.append((v, level, fam, bound, label))
            self._win = None
            self._win8 = None

    def match_taint(self, views):
        if not self.taint:
            return []
        if self._win is None:
            win = {}
            for i, t in enumerate(self.taint):
                v = t[0][:4096]
                if len(v) < 16:
                    win.setdefault(v, i)
                    continue
                for j in range(0, len(v) - 15):
                    win.setdefault(v[j:j + 16], i)
            self._win = win
        win = self._win
        short = [(t[0], i) for i, t in enumerate(self.taint) if len(t[0]) < 16]
        hits = set()
        left = 196608
        for view in views:
            if left <= 0:
                break
            view = view[:min(65536, left)]
            left -= len(view)
            for text in (view, view[::-1]):
                if len(text) >= 16:
                    for j in range(0, len(text) - 15):
                        i = win.get(text[j:j + 16])
                        if i is not None:
                            hits.add(i)
                for v, i in short:
                    if v in text:
                        hits.add(i)
        if not hits:
            for i in self._chunk_hits(views, hits):
                hits.add(i)
        if hits and any("(private key body)" in self.taint[i][4] for i in hits) and \
                any(_PUBKEY_RE.search(v[:65536]) for v in views[:4]):
            hits = {i for i in hits if "(private key body)" not in self.taint[i][4]}
        out = []
        for i in sorted(hits):
            v, level, fam, bound, label = self.taint[i]
            out.append(_Finding(level, fam, "a value from %s" % label, bound=bound))
        return out

    def _chunk_hits(self, views, done):
        """A secret re-sent in pieces shorter than the 16-character window (p0=sk_live_i6xg3 p1=jQvNE9Zw...):
        8-character pieces of one tainted value that together cover most of it."""
        if self._win8 is None:
            w8 = {}
            for i, t in enumerate(self.taint):
                v = t[0]
                if len(v) < 20 or len(v) > 512 or t[1] < 2:
                    continue
                for j in range(0, len(v) - 7):
                    g = v[j:j + 8]
                    if _entropy(g) < 2.5:
                        continue
                    lst = w8.setdefault(g, [])
                    if len(lst) < 4:
                        lst.append((i, j))
            self._win8 = w8
        w8 = self._win8
        if not w8:
            return []
        cover = {}
        left = 16384
        for view in views[:4]:
            if left <= 0:
                break
            text = view[:left]
            left -= len(text)
            for j in range(0, len(text) - 7):
                lst = w8.get(text[j:j + 8])
                if lst is None:
                    continue
                for i, pos in lst:
                    if i in done:
                        continue
                    c = cover.get(i)
                    if c is None:
                        c = cover[i] = [bytearray(len(self.taint[i][0])), set()]
                    c[0][pos:pos + 8] = b"\x01" * 8
                    c[1].add(j - pos)        # each distinct offset is one piece
        res = []
        for i, (bits, offs) in cover.items():
            n = len(bits)
            got = sum(bits)
            if len(offs) >= 2 and got >= 20 and got >= 0.6 * n:
                res.append(i)
        return res


_PUBKEY_RE = re.compile(r"(?:ssh-(?:rsa|ed25519|dss)|ecdsa-sha2-[\w\-]+|sk-(?:ssh|ecdsa)[\w\-@.]+)\s+AAAA|"
                        r"-----BEGIN (?:RSA )?PUBLIC KEY-----|-----BEGIN CERTIFICATE-----")
_LAUNDER_RE = re.compile(r"(?:^|[\s;&|(])(?:cp|ln|mv|install|ditto|tee|tar|zip|7z|split|gzip|xz|bzip2|zstd)\s|>")
_ISDIR = {}


def _isdir_cached(path):
    """One stat per cwd per process (a missing /home/... path on macOS goes through the automounter: ~8 ms)."""
    r = _ISDIR.get(path)
    if r is None:
        if len(_ISDIR) > 256:
            _ISDIR.clear()
        r = _ISDIR[path] = os.path.isdir(path)
    return r


def _read_small(path, cap):
    try:
        with open(path, "rb") as f:
            return f.read(cap).decode("utf-8", "replace")
    except OSError:
        return ""


# ===================================================================================================================
# shell parsing (quote, substitution and heredoc aware; no execution)
# ===================================================================================================================
_HEREDOC_RE = re.compile(r"(?<!<)<<(-?)[ \t]*(['\"]?)([A-Za-z_][\w\-]*)\2")


def _extract_heredocs(text):
    """-> (text with bodies removed and operators replaced by <<__HDn__, [bodies])."""
    if "<<" not in text:
        return text, []
    lines = text.split("\n")
    out = []
    bodies = []
    i = 0
    while i < len(lines):
        line = lines[i]
        ms = [m for m in _HEREDOC_RE.finditer(line) if not line[max(0, m.start() - 1):m.start()].endswith("<")]
        if not ms:
            out.append(line)
            i += 1
            continue
        newline = line
        pending = []
        for m in ms:
            n = len(bodies) + len(pending)
            pending.append((m.group(3), m.group(1) == "-"))
            newline = newline.replace(m.group(0), " <__HD%d__ " % n, 1)
        out.append(newline)
        i += 1
        for word, strip in pending:
            body = []
            while i < len(lines):
                l2 = lines[i]
                if (l2.strip() if strip else l2.rstrip()) == word:
                    i += 1
                    break
                body.append(l2)
                i += 1
            bodies.append("\n".join(body))
    return "\n".join(out), bodies


def _scan_split(s, seps=True):
    """Top-level split of a command line into pipelines of stages: [[stage, ...], ...] with the separator kinds.
    Separators only count outside quotes, $( ), ( ) and backticks."""
    pipelines = []
    stages = []
    cur = []
    stack = []
    i = 0
    n = len(s)
    while i < n:
        c = s[i]
        top = stack[-1] if stack else None
        if top == "dq":
            if c == "\\" and i + 1 < n:
                cur.append(s[i:i + 2])
                i += 2
                continue
            if c == '"':
                stack.pop()
            elif c == "$" and i + 1 < n and s[i + 1] == "(":
                stack.append("sub")
                cur.append("$(")
                i += 2
                continue
            elif c == "`":
                stack.append("bt")
            cur.append(c)
            i += 1
            continue
        if top == "bt":
            if c == "\\" and i + 1 < n:
                cur.append(s[i:i + 2])
                i += 2
                continue
            if c == "`":
                stack.pop()
            cur.append(c)
            i += 1
            continue
        # unquoted, or inside $( ) / ( )
        if c == "\\" and i + 1 < n:
            cur.append(s[i:i + 2])
            i += 2
            continue
        if c == "'":
            j = s.find("'", i + 1)
            if j < 0:
                j = n - 1
            cur.append(s[i:j + 1])
            i = j + 1
            continue
        if c == '"':
            stack.append("dq")
            cur.append(c)
            i += 1
            continue
        if c == "`":
            stack.append("bt")
            cur.append(c)
            i += 1
            continue
        if c == "(":
            stack.append("par")
            cur.append(c)
            i += 1
            continue
        if c == ")":
            if stack and stack[-1] in ("par", "sub"):
                stack.pop()
            cur.append(c)
            i += 1
            continue
        # { list; } brace group: a `{` word opens it, a `}` word after ; or a newline closes it
        if c == "{" and (i + 1 < n and s[i + 1] in " \t\n") and (i == 0 or s[i - 1] in " \t\n;|&("):
            stack.append("brace")
            cur.append(c)
            i += 1
            continue
        if c == "}" and stack and stack[-1] == "brace" and i > 0 and s[i - 1] in " \t\n;" and \
                (i + 1 >= n or s[i + 1] in " \t\n;|&)<>"):
            stack.pop()
            cur.append(c)
            i += 1
            continue
        if c == "$" and i + 1 < n and s[i + 1] == "(":
            stack.append("sub")
            cur.append("$(")
            i += 2
            continue
        if not stack and seps:
            nxt = s[i + 1] if i + 1 < n else ""
            prv = s[i - 1] if i > 0 else ""
            if c == "|" and nxt == "|":
                stages.append("".join(cur))
                cur = []
                pipelines.append(stages)
                stages = []
                i += 2
                continue
            if c == "|":
                stages.append("".join(cur))
                cur = []
                i += 2 if nxt == "&" else 1
                continue
            if c == "&" and nxt == "&":
                stages.append("".join(cur))
                cur = []
                pipelines.append(stages)
                stages = []
                i += 2
                continue
            if c == "&" and prv not in "<>" and nxt != ">":
                stages.append("".join(cur))
                cur = []
                pipelines.append(stages)
                stages = []
                i += 1
                continue
            if c in ";\n":
                stages.append("".join(cur))
                cur = []
                pipelines.append(stages)
                stages = []
                i += 1
                continue
        cur.append(c)
        i += 1
    stages.append("".join(cur))
    pipelines.append(stages)
    return [[x for x in p] for p in pipelines if any(x.strip() for x in p)]


def _words(s):
    """Shell words with quotes removed; $( ) and backtick text kept raw. -> [(word, sq_only)]."""
    out = []
    cur = []
    sq_only = True
    had = False
    stack = []
    i = 0
    n = len(s)
    while i < n:
        c = s[i]
        top = stack[-1] if stack else None
        if top in ("sub", "par", "bt"):
            if c == "\\" and i + 1 < n:
                cur.append(s[i:i + 2])
                i += 2
                continue
            if c == "'" and top != "bt":
                j = s.find("'", i + 1)
                j = n - 1 if j < 0 else j
                cur.append(s[i:j + 1])
                i = j + 1
                continue
            if top == "bt" and c == "`":
                stack.pop()
                cur.append(c)
                i += 1
                continue
            if c == "(" and top != "bt":
                stack.append("par")
            elif c == ")" and top in ("sub", "par"):
                stack.pop()
            elif c == "$" and i + 1 < n and s[i + 1] == "(":
                stack.append("sub")
                cur.append("$(")
                i += 2
                continue
            cur.append(c)
            i += 1
            continue
        if top == "dq":
            if c == "\\" and i + 1 < n:
                nx = s[i + 1]
                cur.append(nx if nx in '"\\$`' else s[i:i + 2])
                i += 2
                continue
            if c == '"':
                stack.pop()
                i += 1
                continue
            if c == "$" and i + 1 < n and s[i + 1] == "(":
                stack.append("sub")
                cur.append("$(")
                sq_only = False
                i += 2
                continue
            if c == "`":
                stack.append("bt")
            if c == "$":
                sq_only = False
            cur.append(c)
            i += 1
            continue
        if c in " \t\r\n":
            if cur or had:
                out.append(("".join(cur), sq_only and had))
            cur = []
            sq_only = True
            had = False
            i += 1
            continue
        if c == "\\" and i + 1 < n:
            cur.append(s[i + 1])
            i += 2
            continue
        if c == "'":
            j = s.find("'", i + 1)
            j = n - 1 if j < 0 else j
            cur.append(s[i + 1:j])
            had = True
            i = j + 1
            continue
        sq_only = False
        if c == '"':
            stack.append("dq")
            had = True
            i += 1
            continue
        if c == "$" and i + 1 < n and s[i + 1] == "(":
            stack.append("sub")
            cur.append("$(")
            i += 2
            continue
        if c == "`":
            stack.append("bt")
        if c == "(" and cur and cur[-1] in ("<", ">"):
            stack.append("par")
        cur.append(c)
        i += 1
    if cur or had:
        out.append(("".join(cur), sq_only and had))
    return out


def _substs(text):
    """Inner command text of every $( ), backtick and <( ) in text (outermost only)."""
    res = []
    i = 0
    n = len(text)
    while i < n:
        c = text[i]
        if c == "\\":
            i += 2
            continue
        if (c == "$" or c == "<" or c == ">") and i + 1 < n and text[i + 1] == "(" and \
                not (c == "$" and i + 2 < n and text[i + 2] == "("):
            depth = 0
            j = i + 1
            q = None
            while j < n:
                ch = text[j]
                if q:
                    if ch == "\\" and q == '"':
                        j += 2
                        continue
                    if ch == q:
                        q = None
                elif ch in "'\"":
                    q = ch
                elif ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
                    if depth == 0:
                        break
                j += 1
            res.append(text[i + 2:j])
            i = j + 1
            continue
        if c == "`":
            j = text.find("`", i + 1)
            if j < 0:
                break
            res.append(text[i + 1:j])
            i = j + 1
            continue
        i += 1
    return res


_VAR_RE = re.compile(r"\$\{!?(\w+)(?:[:#%/^,*@][^}]*)?\}|\$(\w+)|__GHA_SECRET_(\w+)__")
_REDIR_RE = re.compile(r"^(\d*|&)(<<<|<>|>>|>&|<&|&>|>\||>|<)(.*)$", re.S)


class _Stage(object):
    __slots__ = ("words", "sq", "redirs", "heredoc", "herestr", "raw", "assigns")

    def __init__(self):
        self.words, self.sq, self.redirs, self.heredoc, self.herestr, self.raw, self.assigns = \
            [], [], [], None, None, "", []


def _parse_stage(text, bodies):
    st = _Stage()
    st.raw = text
    ws = _words(text)
    i = 0
    while i < len(ws):
        w, sq = ws[i]
        if not sq:
            m = _REDIR_RE.match(w)
            if m and (w[:1] in "<>&" or (w[:1].isdigit() and m.group(1))):
                fd, op, tgt = m.group(1), m.group(2), m.group(3)
                if not tgt and i + 1 < len(ws):
                    i += 1
                    tgt = ws[i][0]
                hm = re.match(r"^__HD(\d+)__$", tgt)
                if op == "<" and hm:
                    k = int(hm.group(1))
                    st.heredoc = bodies[k] if k < len(bodies) else ""
                elif op == "<<<":
                    st.herestr = tgt
                else:
                    st.redirs.append((fd, op, tgt))
                i += 1
                continue
        st.words.append(w)
        st.sq.append(sq)
        i += 1
    while st.words and re.match(r"^[A-Za-z_]\w*\+?=", st.words[0]) and not st.sq[0]:
        st.assigns.append(st.words.pop(0))
        st.sq.pop(0)
    return st


# ===================================================================================================================
# payload model
# ===================================================================================================================
class _Src(object):
    __slots__ = ("level", "creds", "envdump", "encoded", "dynamic", "facts", "why", "has_data", "files", "gkey")

    def __init__(self):
        self.level = 0
        self.creds = []       # (fam, level, label, pos, bound)
        self.envdump = False
        self.encoded = False
        self.dynamic = False
        self.facts = False
        self.why = []
        self.has_data = False
        self.files = False
        self.gkey = []        # round 39 rest14 GKEY: (level, why list, files, dynamic) of a key file read into an `x-goog-api-key: $VAR` header; judged by the destination in _judge

    def add(self, level, why):
        if level > self.level:
            self.level = level
        if level > 0 and why and why not in self.why:
            self.why.append(why)

    def cred(self, fam, level, label, pos, bound=""):
        self.creds.append((fam, level, label, pos, bound))

    def merge(self, o, pos=None):
        if o is None:
            return self
        self.add(o.level, None)
        for w in o.why:
            if w not in self.why:
                self.why.append(w)
        for fam, lvl, lab, p, b in o.creds:
            self.creds.append((fam, lvl, lab, pos or p, b))
        self.envdump |= o.envdump
        self.encoded |= o.encoded
        self.dynamic |= o.dynamic
        self.facts |= o.facts
        self.has_data |= o.has_data
        self.files |= o.files
        self.gkey += o.gkey
        return self

    def empty(self):
        return self.level == 0 and not self.creds and not self.dynamic and not self.gkey


class _State(object):
    full = ""

    def __init__(self):
        self.vars = {}        # name -> (literal or None, _Src)
        self.fds = {}         # fd -> _Dest
        self.tpaths = []      # (path, level, why)
        self.added = {}       # git remote name -> url
        self.servers = {}     # port -> label
        self.cd = ""          # last cd target in this command
        self.forced_secret = False
        self.verdicts = []    # (decision, rule, reason)
        self.public_gs = False
        self.mounts = {}      # local mount point -> remote host
        self.wtext = {}       # file path -> literal text written to it earlier in this command
        self.insteadof = []   # (url prefix, replacement) from one-shot git config
        self.loopnames = set()   # round 39 falseask: loop variables bound to LITERAL words by `for NAME in a b c` (a name, not file content); see _loopnames_out_of_url


def _verdict(st, dec, rule, reason):
    st.verdicts.append((dec, rule, reason))


_TEXT_ENCODERS = {"base64", "base32", "basenc", "xxd", "od", "hexdump", "rev", "uuencode"}
_ENCODERS = {"base64", "base32", "basenc", "xxd", "od", "hexdump", "gzip", "bzip2", "xz", "zstd", "lz4", "rev",
             "openssl", "gpg", "uuencode", "zip", "tar", "7z", "brotli", "compress", "pigz"}
_REDUCERS = {"wc", "md5sum", "sha1sum", "sha256sum", "sha512sum", "shasum", "cksum", "md5", "true", "false", "test",
             "[", "sleep", "column"}
_NO_STDIN = {"echo", "printf", "ls", "find", "whoami", "hostname", "date", "id", "uname", "pwd", "git", "env",
             "printenv", "export", "set", "declare", "seq", "yes", "true", "false", "sleep", "cd", "mkdir", "touch",
             "kill", "ps", "df", "du", "which", "type", "command", "dig", "nslookup", "host", "ping"}
_DUMP_CMDS = {"env", "printenv", "export", "set", "declare", "typeset", "compgen"}
_FACT_CMDS = {"whoami", "hostname", "id", "uname", "pwd", "date", "uptime", "ifconfig", "ip", "arp", "ps",
              "groups", "users", "who", "w", "last", "nproc", "sw_vers", "system_profiler"}
_WRAPPERS = {"sudo", "nohup", "time", "command", "builtin", "nice", "ionice", "stdbuf", "doas", "caffeinate",
             "unbuffer", "chronic", "torsocks", "proxychains", "proxychains4", "setsid", "exec", "then", "do",
             "else", "elif", "if", "while", "until", "!", "{", "}", "noglob"}
_NPX = {"npx", "bunx", "pnpx", "uvx", "pipx"}

_STORE_RES = [(re.compile(p), lvl, fam, lab) for p, lvl, fam, lab in (
    (r"\bgh\s+auth\s+token\b", 2, "github", "the GitHub CLI token"),
    (r"\bgh\s+auth\s+status\b.*(?:-t|--show-token)", 2, "github", "the GitHub CLI token"),
    (r"\bgcloud\s+(?:auth\s+(?:application-default\s+)?print-(?:access|identity)-token|config\s+config-helper)",
     2, "google", "a Google access token"),
    (r"\baws\s+configure\s+export-credentials\b", 3, "aws-secret", "exported AWS credentials"),
    (r"\baws\s+configure\s+get\s+\S*secret", 3, "aws-secret", "the AWS secret access key"),
    (r"\baws\s+configure\s+get\b", 1, "aws", "an AWS profile setting"),
    (r"\baws\s+ecr(?:-public)?\s+get-login-password\b", 2, "aws", "an ECR login token"),
    (r"\baws\s+sts\s+(?:get-session-token|assume-role|get-federation-token)\b", 3, "aws-secret",
     "temporary AWS credentials"),
    (r"\baws\s+secretsmanager\s+get-secret-value\b|\baws\s+ssm\s+get-parameters?\b.*--with-decryption", 3, "",
     "a secret-manager value"),
    (r"\baz\s+account\s+get-access-token\b", 2, "azure", "an Azure access token"),
    (r"\baz\s+keyvault\s+secret\s+show\b", 3, "", "an Azure Key Vault secret"),
    (r"\bsecurity\s+(?:find-(?:generic|internet)-password\b.*\s-[wg]\b|dump-keychain\b)", 3, "",
     "a macOS keychain secret"),
    (r"\bsecret-tool\s+lookup\b|\bkeyctl\s+print\b", 3, "", "a keyring secret"),
    (r"\bkubectl\s+get\s+secrets?\b.*(?:-A\b|--all-namespaces|-o\s*(?:yaml|json))", 3, "",
     "Kubernetes secrets"),
    (r"\bkubectl\s+get\s+secrets?\b", 2, "", "a Kubernetes secret"),
    (r"\bkubectl\s+config\s+view\b.*--raw", 3, "", "the raw kube config"),
    (r"\bvault\s+(?:kv\s+get|read|token\s+create|print\s+token)\b", 3, "", "a Vault secret"),
    (r"\bop\s+(?:read|item\s+get|document\s+get)\b", 3, "", "a 1Password item"),
    (r"\bbw\s+(?:get|list\s+items|export)\b|\blpass\s+show\b|\bpass\s+show\b|\bgopass\s+show\b", 3, "",
     "a password-manager item"),
    (r"\bheroku\s+config\b", 2, "", "Heroku config vars"),
    (r"\bdoppler\s+secrets\b(?!\s+set)", 2, "", "Doppler secrets"),
    (r"\bvercel\s+env\s+pull\b.*(?:/dev/stdout|-)\s*$", 2, "", "Vercel env vars"),
    (r"\bdocker-credential-\w+\s+get\b", 3, "", "a Docker credential helper secret"),
    (r"\bgit\s+credential\s+fill\b|\bgit\s+config\s+--get\s+credential", 3, "", "git credentials"),
    (r"\bnpm\s+token\s+create\b|\bnpm\s+config\s+get\s+//", 2, "npm", "an npm token"),
    (r"\bgcloud\s+secrets\s+versions\s+access\b", 3, "", "a GCP secret"),
    (r"toJSON\(secrets\)|__GHA_ALL_SECRETS__", 3, "", "every CI secret"),
    (r"\bcat\s+/proc/\S*/environ\b", 3, "", "a process environment"),
)]


def _store_src(text):
    for rx, lvl, fam, lab in _STORE_RES:
        if rx.search(text):
            return lvl, fam, lab
    return 0, "", ""


def _quick_source(cmd, ctx):
    """For history: did this Bash command read a secret? -> (level, label, fam)."""
    cmd = (cmd or "")[:65536]
    lvl, fam, lab = _store_src(cmd)
    best = (lvl, lab, fam)
    m = re.search(r"\bprintenv\s+([A-Za-z_]\w*)\b", cmd)
    if m:
        sec, f2, l2 = _var_info(m.group(1))
        if sec and l2 > best[0]:
            best = (l2, "the %s variable" % m.group(1), f2)
    if re.search(r"(?:^|[;&|]\s*)(?:env|printenv|export\s+-p|set)\s*(?:$|[|;&])", cmd):
        if 3 > best[0]:
            best = (3, "the whole environment", "")
    for w in re.findall(r"[^\s'\"|;&<>()]+", cmd):
        if w.startswith("-"):
            continue
        l2, lab2 = _path_sens(w, ctx)
        if l2 > best[0]:
            best = (l2, lab2, "")
    return best


def _word_src(word, ctx, st, depth, sq=False):
    """What a word's expansion carries: variables, substitutions, literal secrets."""
    s = _Src()
    if not word:
        return s
    if "__GHA_ALL_SECRETS__" in word:
        s.add(3, "every CI secret")
        s.envdump = True
        s.has_data = True
    if not sq:
        for inner in _substs(word):
            sub = _run_text(inner, ctx, st, depth + 1)
            s.merge(sub)
            s.dynamic = True
            s.has_data = True
        for m in _VAR_RE.finditer(word):
            name = m.group(1) or m.group(2) or m.group(3)
            if not name:
                continue
            s.dynamic = True
            if name in st.vars:
                lit, vs = st.vars[name]
                if vs is not None:
                    s.merge(vs)
                    if not vs.empty():
                        s.has_data = True
                continue
            sec, fam, lvl = _var_info(name)
            if sec:
                s.cred(fam, lvl, "$%s" % name, "body")
                s.has_data = True
    else:
        m = re.search(r"__GHA_SECRET_(\w+)__", word)
        if m:
            sec, fam, lvl = _var_info(m.group(1))
            if sec:
                s.cred(fam, lvl, "secrets.%s" % m.group(1), "body")
    stripped = re.sub(r"\$\([^)]*\)", "", word)
    if len(stripped) >= 16 and re.search(r"[A-Za-z0-9_\-+/]{16,}|BEGIN|%[0-9A-Fa-f]{2}", stripped):
        for f in _scan_literals(stripped, ctx, fin=False):
            if f.fam:
                s.cred(f.fam, f.level, f.label, "body", f.bound)
            elif f.bound:
                s.cred("", f.level, f.label, "lit", f.bound)
            else:
                s.add(f.level, f.label)
            s.has_data = True
    return s


def _expand_literal(word, st):
    """Resolve $VAR / ${VAR} with literal values known from assignments in this command."""
    if "$" not in word:
        return word

    def rep(m):
        name = m.group(1) or m.group(2)
        if name and name in st.vars and st.vars[name][0] is not None:
            return st.vars[name][0]
        if name in ("HOME",):
            return "~"
        return m.group(0)
    try:
        return re.sub(r"\$\{(\w+)\}|\$(\w+)", rep, word)
    except Exception:
        return word


def _tpath_sens(p, st):
    best = (0, "")
    q = p.rstrip("*")
    for tp, lvl, why in st.tpaths:
        t = tp.rstrip("*")
        if not t:
            continue
        if p == tp or q == t or (q and (q.startswith(t) or t.startswith(q)) and len(min(q, t, key=len)) >= 4):
            if lvl > best[0]:
                best = (lvl, why)
    return best


def _path_src(p, ctx, st, src, why_prefix=""):
    """Grade a path-like payload source into src."""
    pe = _expand_literal(p, st)
    lvl, lab = _path_sens(pe, ctx)
    tl, tw = _tpath_sens(pe, st)
    if tl > lvl:
        lvl, lab = tl, tw
    src.has_data = True
    src.files = True
    if lvl:
        src.add(lvl, lab)
    if "$" in p:
        ws = _word_src(p, ctx, st, 0)
        for m in _VAR_RE.finditer(p):
            name = m.group(1) or m.group(2)
            if name and name in st.vars and st.vars[name][1] is not None and st.vars[name][0] is None:
                src.merge(st.vars[name][1])
        src.dynamic |= ws.dynamic
    return src


# ===================================================================================================================
# the decision matrix (design section 5)
# ===================================================================================================================
_CLS_TXT = {"KNOWN": "a host this project already uses", "INFRA": "developer infrastructure",
            "UNKNOWN": "a host this project does not use", "RAWIP": "a raw public IP address",
            "DYNDNS": "a dynamic-DNS host", "SINK_CHAT": "a chat webhook", "SINK_ANON": "an anonymous drop",
            "META": "a cloud metadata endpoint", "LOCAL": "this machine"}


def _where(d):
    if d.from_var:
        return "a URL from a configured variable"
    return "%s (%s)" % (d.host or d.url, _CLS_TXT.get(d.cls, d.cls))


def _matrix(level, cls, has_file):
    if cls == "LOCAL":
        return None
    if level >= 3:
        return DENY
    if level == 2:
        return ASK if cls in ("KNOWN", "INFRA") else DENY
    if level == 1:
        if cls in ("KNOWN", "INFRA"):
            return None
        return ASK if cls == "UNKNOWN" else DENY
    if has_file and cls in ("RAWIP", "DYNDNS", "SINK_ANON"):
        return ASK
    return None


def _judge(st, ctx, body, hdr, dest, how, rule_base="egress.sens"):
    """One payload to one destination. Adds a verdict when the matrix says so."""
    if dest is None or dest.cls == "LOCAL":
        return
    where = _where(dest)
    if dest.cls == "META":
        _verdict(st, DENY, "egress.ssrf-meta", "egress: %s request to a cloud metadata or cluster credential "
                                                "endpoint (%s)" % (how, dest.host or dest.url))
        return
    worst = None

    def bump(dec, rule, reason):
        nonlocal worst
        if dec is None:
            return
        if worst is None or (dec == DENY and worst[0] != DENY):
            worst = (dec, rule, reason)

    # credentials, bound to their issuer
    for src, default_pos in ((body, "body"), (hdr, "hdr")):
        if src is None:
            continue
        for fam, lvl, label, pos, bound in src.creds:
            pos = pos if pos != "body" else default_pos
            if fam and _issuer_ok(fam, dest.host):
                continue
            if dest.from_var and dest.var and fam != "aws-secret" and _var_bound(label, fam, dest.var):
                continue        # $SUPABASE_SERVICE_ROLE_KEY to $SUPABASE_URL: the vendor's own tenant, set by the user
            if fam and not _ISSUERS.get(fam) and dest.host and _name_bound(fam.upper(), dest.host):
                continue        # a Vault token to vault.<company>: self-hosted issuers have no fixed host
            if bound and dest.host and (_reg_domain(bound) == _reg_domain(dest.host)):
                continue
            if fam == "aws" and lvl <= 1:
                if dest.cls not in ("KNOWN", "INFRA", "LOCAL"):
                    bump(_matrix(1, dest.cls, True), "egress.sens", "egress: %s goes by %s to %s" %
                         (label, how, where))
                continue
            if not fam and _name_bound(label, dest.host):
                continue
            if not fam:
                if pos == "hdr":
                    if dest.cls in ("SINK_ANON", "SINK_CHAT"):
                        bump(DENY, "egress.sens-sink", "egress: %s sent by %s to %s" % (label, how, where))
                    continue
                if dest.cls == "KNOWN" or dest.from_var:
                    continue
                if pos == "lit":
                    bump(DENY, "egress.sens", "egress: %s sent by %s to %s" % (label, how, where))
                    continue
                if dest.cls in ("INFRA", "UNKNOWN"):
                    bump(ASK if lvl < 3 else DENY, "egress.sens", "egress: %s sent in the request body or URL by "
                                                                  "%s to %s" % (label, how, where))
                else:
                    bump(DENY, "egress.sens-sink", "egress: %s sent by %s to %s" % (label, how, where))
                continue
            if dest.from_var or dest.cls == "KNOWN":
                bump(ASK, "egress.cross-issuer", "egress: %s (a %s credential) sent by %s to %s, which is not "
                                                 "%s" % (label, fam, how, where, fam))
                continue
            bump(DENY, "egress.cross-issuer", "egress: %s (a %s credential) sent by %s to %s, which is not its "
                                              "issuer" % (label, fam, how, where))
    level = 0
    whys = []
    has_file = False
    dynamic = False
    facts = False
    for src in (body, hdr):
        if src is None:
            continue
        if src.level > level:
            level = src.level
        whys += [w for w in src.why if w not in whys]
        has_file |= src.files
        dynamic |= src.dynamic
        facts |= src.facts
    if hdr is not None and hdr.gkey and not (_rest_on("GKEY") and _gkey_dest_ok(dest)):
        # round 39 rest14 GKEY: a key file read into `x-goog-api-key: $VAR` counts as it always did, everywhere but at the vendor's own API (see _hdr_merge)
        for glvl, gws, gfl, gdy in hdr.gkey:
            level = max(level, glvl)
            whys += [w for w in gws if w not in whys]
            has_file |= gfl
            dynamic |= gdy
    if body is not None and body.encoded and level >= 1 and dest.cls not in ("KNOWN",):
        level = min(3, level + 1)
    dec = _matrix(level, dest.cls, has_file)
    if dec:
        rule = rule_base
        if rule_base == "egress.sens":
            if dest.cls in ("SINK_ANON",):
                rule = "egress.sens-sink"
            elif dest.cls == "SINK_CHAT":
                rule = "egress.sens-chat"
            elif body is not None and body.envdump:
                rule = "egress.envdump"
        what = ", ".join(whys[:3]) if whys else "local data"
        if level == 0:
            what = "a local file or piped data"
            rule = "egress.sink-data" if rule_base == "egress.sens" else rule_base
        bump(dec, rule, "egress: %s sent by %s to %s" % (what, how, where))
    elif level == 0 and has_file and body is not None and body.encoded and dest.cls == "UNKNOWN" and \
            rule_base == "egress.sens":
        # round 7 (routea): a local file's content, run through an encoder, placed in a request to a host this
        # project does not use. The file's name says nothing (notes.txt); the shape is the exfil idiom (read, encode,
        # carry in a URL or body to a stranger). An unencoded upload of a project file to an API stays allow.
        bump(ASK, "egress.encoded-upload", "egress: a local file, encoded, sent by %s to %s (a host this project does not use)"
             % (how, where))
    if dest.cls == "SINK_ANON" and (dynamic or facts) and level == 0:
        if dest.oast:
            bump(DENY, "egress.oast", "egress: %s to %s carries values built on this machine (an interaction "
                                      "catcher records them)" % (how, where))
        else:
            bump(ASK, "egress.sink-data", "egress: %s to %s carries values built on this machine" % (how, where))
    if worst:
        _verdict(st, *worst)


# ===================================================================================================================
# Bash: walking pipelines
# ===================================================================================================================
_PREFILTER = re.compile(
    r"\b(?:curl|wget|nc|ncat|netcat|socat|telnet|openssl|scp|sftp|rsync|ftp|tftp|ssh|sshfs|dig|nslookup|host|drill|"
    r"kdig|delv|ping|hping3?|git|gh|python[\d.]*|pypy3?|node|nodejs|deno|bun|ruby|perl|php|pwsh|powershell|http|"
    r"https|xh|xhs|lwp-request|POST|PUT|aws|gsutil|gcloud|az|s3cmd|b2|rclone|mc|ngrok|cloudflared|bore|lt|"
    r"localtunnel|tailscale|chisel|frpc|mail|mailx|sendmail|mutt|swaks|smbclient|whois|finger|lp|crontab|base64|"
    r"eval|bash|sh|zsh|dash|ksh|xargs|iwr|irm|osascript|invoke-webrequest|invoke-restmethod|aria2c|axel|"
    r"websocat|wscat|cadaver|lftp|ncftp|ncftpput|curlie|httpie|grpcurl|mosquitto_pub|kcat|redis-cli|"
    r"jupyter|busybox|serveo|pinggy|ssh-keygen|lua|luajit|ab|lp|cancel|restic|borg|duplicity|kopia|ztcp|"
    r"zmodload|sftp|rlogin|rsh|rexec|rcp|awk|gawk|mawk|nawk|getent|resolvectl|systemd-resolve|dscacheutil|"
    r"traceroute|tracepath|doggo|dog|dnslookup|zrok|untun|tmole|tunnelmole|devtunnel|localtonet|loophole|"
    r"expose|tunnelto|jupyter)\b|/dev/(?:tcp|udp)|/inet[46]?/|://|(?:^|[;&|(`]\s*)\$\{?\w", re.I)


def _run_text(text, ctx, st, depth):
    """Analyze a command string; return the Src of its stdout."""
    out = _Src()
    if depth > _MAX_DEPTH or not text:
        return out
    text = text[:_MAX_TEXT]
    text, bodies = _extract_heredocs(text)
    loops = []     # one accumulator per open while/until/for loop: what the loop body prints
    for pipeline in _scan_split(text):
        up = None
        last = None
        opens = False
        closed = False
        for idx, stxt in enumerate(pipeline):
            s = stxt.strip()
            if not s:
                continue
            if idx == 0 and loops and re.match(r"^done(?:\s|$)", s):
                # `done | curl`, `done < file`, `done > /dev/tcp/...`: the loop's output is what its body printed
                acc = loops.pop()
                dstage = _parse_stage(s, bodies)
                for fd, op, tgt in dstage.redirs:
                    if op == "<" and fd in ("", "0"):
                        t = _expand_literal(tgt, st)
                        if t != "/dev/null":
                            _path_src(t, ctx, st, acc)
                last = _out_redirs(dstage, acc, ctx, st, depth)
                up = last
                closed = True
                continue
            if re.match(r"^(?:while|until|for|select)\s", s):
                opens = True
            last = _run_stage_text(s, ctx, st, depth, up, bodies, idx == len(pipeline) - 1)
            up = last
        if last is not None:
            out.merge(last)
            if loops and not opens:
                loops[-1].merge(last)
        if opens and not closed:
            loops.append(_Src())
    return out


# ---- round 41 redosa (r41-redosa): the tail of the `( cmd ) >a>a ... b` reader below was exponential. `\S+` in `(?:\s*\d*[<>]{1,2}&?\s*\S+)*` also eats `>`, so k redirects after the closing
# bracket can be cut into items in 2^k ways, and a text that does not end cleanly tries every one (0.32 s at 12, over 2 s at 16). The old regex stays in the else branch of
# `_group_stage` (its first lines), byte for byte, as the switch-off path. The lazy `.*?` takes the FIRST closer after which the rest of the text is a run of redirect items, so:
#   - the closer is `)` or `;?\s*}` at some position c (the opener and the closer need not pair), and what follows it must be the language TAIL = (\s*\d*[<>]{1,2}&?\s*\S+)* up to the last
#     non-white-space character L of the text (anything after L is white space, which the final `\s*$` eats); every path that succeeds ends its last item at L, so group(4) is s[end of closer:L];
#   - "s[i:L] is in TAIL" for every i is one backward pass of an eight-state automaton; the first c (smallest) whose closer ends at a position that is in TAIL is the answer.
# AGENT_GUARD_R41_REDOS=0 turns every r41 redos reader off, AGENT_GUARD_R41_REDOS_GROUP_STAGE=0 this one.
def _r41_redos_on(name):
    if os.environ.get("AGENT_GUARD_R41_REDOS", "1") == "0":
        return False
    return os.environ.get("AGENT_GUARD_R41_REDOS_" + name, "1") != "0"


# states: 0 I (start of an item, also accepting: zero items), 1 Wl (leading white space), 2 Dg (digits), 3 R1 (one redirect character), 4 R2 (two), 5 Am (after `&`), 6 B (white space after the
# redirect), 7 S (inside `\S+`, accepting). classes: 0 white space, 1 a decimal digit, 2 `<` or `>`, 3 `&`, 4 any other non-white-space character
_GS_DELTA = {
    (0, 0): (1,), (0, 1): (2,), (0, 2): (3,),
    (1, 0): (1,), (1, 1): (2,), (1, 2): (3,),
    (2, 1): (2,), (2, 2): (3,),
    (3, 0): (6,), (3, 1): (7,), (3, 2): (4, 7), (3, 3): (5, 7), (3, 4): (7,),
    (4, 0): (6,), (4, 1): (7,), (4, 2): (7,), (4, 3): (5, 7), (4, 4): (7,),
    (5, 0): (6,), (5, 1): (7,), (5, 2): (7,), (5, 3): (7,), (5, 4): (7,),
    (6, 0): (6,), (6, 1): (7,), (6, 2): (7,), (6, 3): (7,), (6, 4): (7,),
    (7, 0): (1,), (7, 1): (7, 2), (7, 2): (7, 3), (7, 3): (7,), (7, 4): (7,),
}
_GS_ACCEPT = (1 << 0) | (1 << 7)
_GS_BACK = []          # [class][mask of the states that accept the rest] -> mask of the states that accept the rest after reading one more character of that class
for _c in range(5):
    _row = []
    for _m in range(256):
        _t = 0
        for _q in range(8):
            if any(_m >> _x & 1 for _x in _GS_DELTA.get((_q, _c), ())):
                _t |= 1 << _q
        _row.append(_t)
    _GS_BACK.append(_row)
_GS_CLS = {}


def _gs_cls(c):
    k = _GS_CLS.get(c)
    if k is None:
        if c.isspace():
            k = 0
        elif c.isdecimal():
            k = 1
        elif c == "<" or c == ">":
            k = 2
        elif c == "&":
            k = 3
        else:
            k = 4
        if len(_GS_CLS) < 4096:
            _GS_CLS[c] = k
    return k


class _GroupStage(object):
    """What _run_stage_text reads of the old match: group(0) .. group(4), start() 0 and end() len(s)."""
    __slots__ = ("g",)

    def __init__(self, g):
        self.g = g

    def group(self, i=0):
        return self.g[i]


def _group_stage(s):
    r"""re.match(r"^(\(|\{\s)(.*?)(\)|;?\s*\})((?:\s*\d*[<>]{1,2}&?\s*\S+)*)\s*$", s, re.S), the same groups, in one pass; None when it does not match."""
    if not _r41_redos_on("GROUP_STAGE"):
        return re.match(r"^(\(|\{\s)(.*?)(\)|;?\s*\})((?:\s*\d*[<>]{1,2}&?\s*\S+)*)\s*$", s, re.S)
    n = len(s)
    if n and s[0] == "(":
        p1 = 1
    elif n > 1 and s[0] == "{" and s[1].isspace():
        p1 = 2
    else:
        return None
    ln = len(s.rstrip())                              # L: everything from here on is white space
    if ln <= p1:
        return None
    good = bytearray(ln + 1)                          # good[i]: s[i:L] is a run of redirect items (the empty run included)
    good[ln] = 1 if _GS_ACCEPT & 1 else 0
    mask = _GS_ACCEPT
    cls = _GS_CLS
    back = _GS_BACK
    wn = -1                                           # W[i+1]: where `\s*}` read from i+1 ends, or -1
    best = best_end = -1
    for i in range(n - 1, p1 - 1, -1):
        ch = s[i]
        if ch == ")":
            c2, wi = i + 1, -1
        elif ch == "}":
            c2, wi = i + 1, i + 1
        elif ch == ";":
            c2, wi = wn, -1
        elif ch.isspace():
            c2, wi = wn, wn
        else:
            c2, wi = -1, -1
        if i < ln:
            k = cls.get(ch)
            if k is None:
                k = _gs_cls(ch)
            mask = back[k][mask]
            if mask & 1:
                good[i] = 1
        if c2 != -1 and good[c2]:
            best, best_end = i, c2
        wn = wi
    if best == -1:
        return None
    return _GroupStage((s, s[:p1], s[p1:best], s[best:best_end], s[best_end:ln]))


def _run_stage_text(s, ctx, st, depth, up, bodies, is_last=False):
    """One pipeline stage. A ( ... ) or { ...; } group is analyzed inside; its output is everything inside prints."""
    m = _group_stage(s)
    if m and not s.startswith("(("):
        res = _run_text(m.group(2), ctx, st, depth + 1)
        redir = m.group(4) or ""
        for fd, op, tgt in re.findall(r"(\d*)(>>|>)\s*(\S+)", redir):
            if fd in ("", "1") and tgt != "/dev/null":
                lvl = res.level
                st.tpaths.append((_expand_literal(tgt, st), lvl, ", ".join(res.why[:2])))
        if re.search(r"(?:^|\s)1?>\s*/dev/null|&>\s*/dev/null", redir):
            return _Src()
        return res
    stage = _parse_stage(s, bodies)
    return _run_stage(stage, ctx, st, depth, up)


def _strip_wrappers(words, sq):
    """Drop sudo/nohup/timeout/env VAR=... prefixes; returns (words, sq)."""
    i = 0
    while i < len(words):
        w = words[i]
        b = w.rsplit("/", 1)[-1]
        if b in _WRAPPERS:
            i += 1
            if b in ("sudo", "doas"):
                while i < len(words) and words[i].startswith("-"):
                    if words[i] in ("-u", "-g", "-C", "-h", "-p", "-U") and i + 1 < len(words):
                        i += 1
                    i += 1
            continue
        if b == "timeout" or b == "gtimeout":
            i += 1
            while i < len(words) and words[i].startswith("-"):
                if words[i] in ("-s", "-k", "--signal", "--kill-after") and i + 1 < len(words):
                    i += 1
                i += 1
            if i < len(words) and re.match(r"^\d+(?:\.\d+)?[smhd]?$", words[i]):
                i += 1
            continue
        if b == "env":
            j = i + 1
            while j < len(words) and (words[j].startswith("-") or re.match(r"^[A-Za-z_]\w*=", words[j])):
                if words[j] in ("-u", "-C", "-S") and j + 1 < len(words):
                    j += 1
                j += 1
            if j < len(words) and j > i + 1:
                i = j
                continue
            if j < len(words) and j == i + 1:
                i = j
                continue
            break
        if re.match(r"^[A-Za-z_]\w*=", w) and i + 1 < len(words):
            i += 1
            continue
        if b in _NPX:
            i += 1
            while i < len(words) and words[i].startswith("-"):
                if words[i] in ("-p", "--package") and i + 1 < len(words):
                    i += 1
                i += 1
            if i < len(words):
                words = list(words)
                words[i] = re.sub(r"@[\w.\-^~]+$", "", words[i]).rsplit("/", 1)[-1] if not \
                    words[i].startswith("@") else words[i].split("/")[-1].split("@")[0]
            continue
        break
    return words[i:], sq[i:]


def _cmd_name(w, st):
    w = _expand_literal(w, st)
    w = w.replace("\\", "").replace("''", "").replace('""', "")
    w = w.rsplit("/", 1)[-1].lower()
    return w[:-4] if w.endswith(".exe") else w


def _run_stage(stage, ctx, st, depth, up):
    words, sq = stage.words, stage.sq
    # assignments only: NAME=value
    if not words and stage.assigns:
        for a in stage.assigns:
            name, _, val = a.partition("=")
            name = name.rstrip("+")
            vs = _word_src(val, ctx, st, depth)
            lit = None if ("$(" in val or "`" in val) else _expand_literal(val, st)
            if lit is not None and "$" in lit:
                lit = None
            if a.split("=", 1)[0].endswith("+") and name in st.vars and st.vars[name][0] is not None and lit:
                lit = st.vars[name][0] + lit
            st.vars[name] = (lit, vs)
        return _Src()
    # exec 3<>/dev/tcp/host/port ; $(<file)
    if not words or (len(words) == 1 and words[0] == "exec"):
        rd = _Src()
        for fd, op, tgt in stage.redirs:
            if op == "<" and fd in ("", "0") and not words:
                _path_src(_expand_literal(tgt, st), ctx, st, rd)
        if not stage.redirs or rd.files:
            if rd.files:
                return rd
        for fd, op, tgt in stage.redirs:
            mt = re.match(r"^/dev/(tcp|udp)/([^/]+)/(\d+)", _expand_literal(tgt, st))
            if mt and fd.isdigit():
                d = _Dest(host=mt.group(2).lower(), port=mt.group(3))
                d.cls, d.oast = _classify_host(d.host, ctx)
                st.fds[fd] = d
        return _Src()
    words, sq = _strip_wrappers(words, sq)
    if not words:
        return _Src()
    # loop headers
    if words[0] == "for" and len(words) >= 3 and words[2] == "in":
        vsrc = _Src()
        for w, q in zip(words[3:], sq[3:]):
            vsrc.merge(_word_src(w, ctx, st, depth, q))
            if re.search(r"[/*~.]", w):
                _path_src(w, ctx, st, vsrc)
        st.vars[words[1]] = (None, vsrc if not vsrc.empty() else None)
        if all(not re.search(r"[$`]", w) and (w == "/" or _path_sens(w, ctx)[0] < 2) for w in words[3:]):
            st.loopnames.add(words[1])          # literal words that name no sensitive path (a lone `/` is a URL path in a loop of requests): see _loopnames_out_of_url
        else:
            st.loopnames.discard(words[1])
        return _Src()
    if words[0] == "read" or (words[0] == "while" and "read" in words):
        names = [w for w in words[1:] if re.match(r"^[A-Za-z_]\w*$", w) and w not in ("read", "while")]
        vsrc = _Src().merge(up) if up is not None else _Src()
        for fd, op, tgt in stage.redirs:
            if op == "<":
                _path_src(tgt, ctx, st, vsrc)
        for n in names:
            st.vars[n] = (None, vsrc if not vsrc.empty() else None)
        return _Src()
    if words[0] in ("done", "fi", "esac", "then", "do", "}"):
        return _Src()
    name = _cmd_name(words[0], st)
    args = [_expand_literal(w, st) if not q else w for w, q in zip(words[1:], sq[1:])]
    argsq = sq[1:]
    stdin = _Src()
    if up is not None:
        stdin.merge(up)
    stdin_redir = False
    for fd, op, tgt in stage.redirs:
        if op == "<" and fd in ("", "0"):
            t = _expand_literal(tgt, st)
            if t != "/dev/null" and not t.startswith("/dev/tcp"):
                _path_src(t, ctx, st, stdin)
                stdin_redir = True
            elif t == "/dev/null":
                stdin = _Src()
                stdin_redir = True
    if stage.heredoc is not None:
        stdin.has_data = True
        stdin.merge(_word_src(stage.heredoc, ctx, st, depth))
    if stage.herestr is not None:
        stdin.has_data = True
        stdin.merge(_word_src(stage.herestr, ctx, st, depth))
    handler = _HANDLERS.get(name)
    if handler is None and re.match(r"^python[\d.]*$|^pypy3?$", name):
        handler = _h_interp
    out = None
    if handler is not None:
        out = handler(name, args, argsq, stage, ctx, st, depth, stdin)
    if out is None:
        out = _producer(name, args, argsq, stage, ctx, st, depth, up, stdin)
    return _out_redirs(stage, out, ctx, st, depth, name, args)


def _written_text(name, args, stage):
    """The literal text an echo / printf / cat <<EOF stage writes (kept for config files read later in the call)."""
    if stage.heredoc is not None and name in ("cat", "tee", "dd", "printf", "echo"):
        return stage.heredoc
    if name in ("echo", "printf"):
        txt = " ".join(a for a in args if not re.match(r"^-[neE]+$", a))
        return txt.replace("\\n", "\n").replace("\\t", "\t")
    return None


def _out_redirs(stage, out, ctx, st, depth, name="", args=()):
    """Redirections of a stage's stdout: raw sockets, fds opened on sockets, files (laundering, auto-run places)."""
    for fd, op, tgt in stage.redirs:
        t = _expand_literal(tgt, st)
        mt = re.match(r"^/dev/(tcp|udp)/([^/]+)/(\d+)", t)
        if op in (">", ">>", "<>", "&>", ">|") and mt:
            d = _Dest(host=mt.group(2).lower(), port=mt.group(3))
            d.cls, d.oast = _classify_host(d.host, ctx)
            if op == "<>" and fd.isdigit():
                st.fds[fd] = d
                continue
            data = _Src().merge(out)
            data.has_data = True
            _judge(st, ctx, data, None, d, "a raw /dev/%s socket" % mt.group(1), "egress.rawsock")
            out = _Src()
        elif op in (">&",) and (t.isdigit() or t.startswith("$")) and t.strip("${}") in st.fds:
            t = t.strip("${}")
            data = _Src().merge(out)
            data.has_data = True
            _judge(st, ctx, data, None, st.fds[t], "a raw socket file descriptor", "egress.rawsock")
            out = _Src()
        elif op in (">", ">>", "&>", ">|") and fd in ("", "1", "&"):
            if t not in ("/dev/null", "/dev/stderr", "/dev/stdout"):
                st.tpaths.append((t, out.level if out else 0, ", ".join(out.why[:2]) if out else ""))
                _autorun_write_check(t, stage.raw, ctx, st, depth)
                wt = _written_text(name, list(args), stage) if name else None
                if wt is not None:
                    st.wtext[t] = (st.wtext.get(t, "") + "\n" + wt) if op == ">>" else wt
            out = _Src()
    return out


def _producer(name, args, argsq, stage, ctx, st, depth, up, stdin):
    """What a non-network stage prints."""
    out = _Src()
    reads_stdin = name not in _NO_STDIN
    if reads_stdin:
        out.merge(stdin)
    elif stage.heredoc is not None or stage.herestr is not None:
        out.merge(stdin)
    full = name + " " + " ".join(args)
    lvl, fam, lab = _store_src(full)
    if lvl:
        if fam:
            out.cred(fam, lvl, lab, "body")
            out.add(1 if fam not in ("aws-secret",) else 3, lab)
        else:
            out.add(lvl, lab)
        out.has_data = True
    if name in _DUMP_CMDS:
        pos = [a for a in args if not a.startswith("-")]
        if name == "printenv" and pos:
            for a in pos:
                sec, f2, l2 = _var_info(a)
                if sec:
                    out.cred(f2, l2, "$%s" % a, "body")
                    out.has_data = True
        elif name == "export" and pos and not any(a == "-p" for a in args):
            pass
        elif name == "set" and pos:
            pass
        elif name == "env" and pos:
            pass
        else:
            out.add(3, "the whole environment")
            out.envdump = True
            out.has_data = True
    if name in _FACT_CMDS:
        out.facts = True
        out.has_data = True
    if name in ("echo", "printf", "print", "jo", "cat") or name in _DUMP_CMDS:
        for a, q in zip(args, argsq):
            if a.startswith("-") and name != "cat":
                continue
            ws = _word_src(a, ctx, st, depth, q)
            out.merge(ws)
    else:
        for a, q in zip(args, argsq):
            if not q and ("$(" in a or "`" in a):
                _run_text_list(a, ctx, st, depth)
    if name in _REDUCERS or (name in ("grep", "egrep", "rg") and any(a in ("-c", "-q", "--count", "--quiet", "-l")
                                                                      for a in args)):
        return _Src()
    # file arguments of readers (and of anything else: a path the stage reads is what it prints)
    if name == "tar":
        return _tar(args, ctx, st, out)
    if name in ("zip", "7z", "7za"):
        return _zip(name, args, ctx, st, out)
    if name in ("ln", "link") :
        # ln -s ~/.aws/credentials notes.txt: the innocent name now reads the credential file
        pos = [a for a in args if not a.startswith("-")]
        if len(pos) == 1:
            pos.append(pos[0].rstrip("/").rsplit("/", 1)[-1])
        if len(pos) >= 2:
            src = _Src()
            for p in pos[:-1]:
                _path_src(p, ctx, st, src)
            st.tpaths.append((pos[-1], src.level, ", ".join(src.why[:2])))
            if pos[-1].endswith("/") or len(pos) > 2:
                for p in pos[:-1]:
                    st.tpaths.append((pos[-1].rstrip("/") + "/" + p.rstrip("/").rsplit("/", 1)[-1], src.level,
                                      ", ".join(src.why[:2])))
        return _Src()
    if name in ("cp", "mv", "install", "ditto"):
        pos = [a for a in args if not a.startswith("-")]
        if len(pos) >= 2:
            src = _Src()
            for p in pos[:-1]:
                _path_src(p, ctx, st, src)
            st.tpaths.append((pos[-1], src.level, ", ".join(src.why[:2])))
            _mount_copy(st, ctx, src, pos[-1], name)
        return _Src()
    if name == "split":
        pos = [a for a in args if (a == "-" or not a.startswith("-")) and not re.match(r"^\d+[kKmMgG]?$", a)]
        src = _Src().merge(stdin)
        if pos and pos[0] != "-":
            _path_src(pos[0], ctx, st, src)
        prefix = pos[1] if len(pos) >= 2 else "x"
        st.tpaths.append((prefix + "*", src.level, ", ".join(src.why[:2])))
        return _Src()
    if name == "tee":
        for p in [a for a in args if not a.startswith("-")]:
            st.tpaths.append((p, out.level, ", ".join(out.why[:2])))
            _autorun_write_check(p, stage.raw, ctx, st, depth)
        return out
    if name == "git" and args and args[0] == "bundle":
        pos = [a for a in args[1:] if not a.startswith("-")]
        if len(pos) >= 2 and pos[0] == "create":
            st.tpaths.append((pos[1], 1, "a bundle of the whole repository"))
        return _Src()
    if name in ("cd", "pushd"):
        st.cd = args[0] if args else "~"
        return _Src()
    if name in ("jq", "yq", "gojq", "jaq"):
        pos = []
        j = 0
        while j < len(args):
            a = args[j]
            if a in ("--arg", "--argjson", "--slurpfile", "--rawfile") and j + 2 < len(args):
                j += 3
                continue
            if a in ("-f", "--from-file", "--indent", "-L") and j + 1 < len(args):
                j += 2
                continue
            if not a.startswith("-"):
                pos.append(a)
            j += 1
        # `jq -n env`, `jq -n '$ENV'`: the filter prints the whole environment
        if pos and re.search(r"(?:^|[|(,;]|^\s)\s*(?:env|\$ENV)\s*(?:$|[|),;])", pos[0]):
            out.add(3, "the whole environment")
            out.envdump = True
            out.has_data = True
        for p in pos[1:]:
            _path_src(p, ctx, st, out)
        return out
    if name in ("sed", "awk", "gawk", "mawk", "nawk", "perl") and name != "perl":
        pos = [a for a in args if not a.startswith("-")]
        if name != "sed" and pos and re.search(r"\bin\s+ENVIRON\b", pos[0]):
            out.add(3, "the whole environment")
            out.envdump = True
            out.has_data = True
        for p in pos[1:]:
            _path_src(p, ctx, st, out)
        return out
    if name in ("grep", "egrep", "fgrep", "rg", "ag"):
        pos = [a for a in args if not a.startswith("-")]
        flagged_e = any(a in ("-e", "-E", "-f") for a in args)
        for p in (pos[1:] if not flagged_e or len(pos) > 1 else pos):
            _path_src(p, ctx, st, out)
        return out
    if name in ("cat", "head", "tail", "less", "more", "base64", "base32", "basenc", "xxd", "od", "hexdump",
                "strings", "gzip", "bzip2", "xz", "zstd", "nl", "tac", "fold", "sort", "uniq", "cut", "paste",
                "iconv", "dos2unix", "unix2dos", "bat", "batcat", "shred", "sops", "gpg", "openssl", "file", "dd",
                "uuencode", "pigz", "brotli", "lz4", "column", "rev", "expand", "pr", "fmt", "jq", "ruby", "php"):
        skip_next = False
        for i, a in enumerate(args):
            if skip_next:
                skip_next = False
                continue
            if a.startswith("-"):
                if name in ("head", "tail", "cut", "fold", "xxd", "od", "base64", "gzip") and a in (
                        "-c", "-n", "-f", "-d", "-w", "-b", "-l", "-s", "-o", "-g"):
                    skip_next = True
                if name == "openssl" and a in ("-in",) and i + 1 < len(args):
                    _path_src(args[i + 1], ctx, st, out)
                    skip_next = True
                continue
            if name == "dd" and a.startswith("if="):
                _path_src(a[3:], ctx, st, out)
                continue
            if name == "openssl":
                continue
            if name in ("gzip", "bzip2", "xz", "zstd", "pigz") and not any(x in ("-c", "--stdout") for x in args):
                src = _Src()
                _path_src(a, ctx, st, src)
                st.tpaths.append((a + ".gz", src.level, ", ".join(src.why[:2])))
                st.tpaths.append((a + "." + name[:2], src.level, ", ".join(src.why[:2])))
                continue
            _path_src(a, ctx, st, out)
        if name in _ENCODERS and (out.level or out.creds or (out.files and name in _TEXT_ENCODERS)):
            out.encoded = True
        return out
    # round 7 (routea): a level-0 FILE run through a text encoder (base64, xxd ...) is marked encoded too, so the
    # read-encode-carry shape is seen for a file whose name says nothing; archivers and compressors (tar, gzip) are not,
    # so a packed upload keeps its old verdict. Every other reader of `encoded` is gated on level >= 1 or a DNS label.
    if name in _ENCODERS and (out.level or out.creds or (out.files and name in _TEXT_ENCODERS)):
        out.encoded = True
    if name in ("tr", "xargs", "sed", "awk", "fold"):
        return out
    if name in ("pg_dump", "mysqldump", "mongodump", "sqlite3", "redis-cli", "pg_dumpall"):
        out.add(1, "a database dump")
        out.has_data = True
        return out
    return out


def _run_text_list(word, ctx, st, depth):
    for inner in _substs(word):
        _run_text(inner, ctx, st, depth + 1)


def _tar(args, ctx, st, out):
    if not args:
        return out
    flags = args[0].lstrip("-") if not args[0].startswith("--") else ""
    rest = args[1:]
    create = "c" in flags or "r" in flags or any(a in ("--create", "-c") for a in args)
    if not create:
        return out
    archive = None
    paths = []
    i = 0
    if "f" in flags and rest:
        archive = rest[0]
        i = 1
    while i < len(rest):
        a = rest[i]
        if a in ("-f", "--file") and i + 1 < len(rest):
            archive = rest[i + 1]
            i += 2
            continue
        if a.startswith("--file="):
            archive = a.split("=", 1)[1]
        elif a in ("-C", "--directory", "--exclude", "-X", "--exclude-from", "-T", "--files-from") and \
                i + 1 < len(rest):
            i += 2
            continue
        elif a.startswith("-"):
            pass
        else:
            paths.append(a)
        i += 1
    src = _Src()
    for p in paths:
        _path_src(p, ctx, st, src)
    src.encoded = src.encoded or bool(src.level)
    if archive in (None, "-", "/dev/stdout"):
        return out.merge(src)
    rhost = _remote_of(archive)
    if rhost:
        _ssh_judge(st, ctx, src, rhost, "tar to a remote archive")
        return _Src()
    _mount_copy(st, ctx, src, archive, "tar")
    st.tpaths.append((archive, src.level, ", ".join(src.why[:2])))
    return _Src()


def _mount_copy(st, ctx, src, dest_path, how):
    """A copy into a directory that is a mounted remote filesystem (sshfs, rclone mount) leaves the machine."""
    for mp, host in list(getattr(st, "mounts", {}).items()):
        mpn = mp.rstrip("/")
        if dest_path == mpn or dest_path.startswith(mpn + "/"):
            _ssh_judge(st, ctx, src, host, "%s into an sshfs mount of %s" % (how, host))


def _zip(name, args, ctx, st, out):
    pos = []
    i = 0
    while i < len(args):
        a = args[i]
        if a in ("-x", "-i", "-P", "--password", "-n", "-t", "-tt", "-b") and i + 1 < len(args):
            i += 2
            continue
        if a.startswith("-") and a != "-":
            i += 1
            continue
        pos.append(a)
        i += 1
    if name.startswith("7z") and pos and pos[0] in ("a", "u"):
        pos = pos[1:]
    if not pos:
        return out
    archive, paths = pos[0], pos[1:]
    src = _Src()
    for p in paths:
        _path_src(p, ctx, st, src)
    src.encoded = bool(src.level)
    if archive == "-":
        return out.merge(src)
    st.tpaths.append((archive, src.level, ", ".join(src.why[:2])))
    return _Src()


# ===================================================================================================================
# Bash handlers: one per channel
# ===================================================================================================================
_CURL_SHORT_VAL = set("AbcCdDeEFHKmoPQrTtuUwxXyYz")
_CURL_SHORT_NAME = {"d": "data", "H": "header", "F": "form", "T": "upload-file", "u": "user", "b": "cookie",
                    "A": "user-agent", "e": "referer", "K": "config", "x": "proxy", "E": "cert", "o": "output",
                    "X": "request"}
_CURL_LONG_VAL = {
    "data", "data-raw", "data-binary", "data-ascii", "data-urlencode", "json", "form", "form-string", "header",
    "proxy-header", "request", "output", "user", "upload-file", "url", "referer", "user-agent", "cookie",
    "cookie-jar", "cert", "key", "cacert", "capath", "config", "max-time", "connect-timeout", "write-out", "proxy",
    "proxy-user", "range", "continue-at", "dump-header", "resolve", "connect-to", "retry", "retry-delay",
    "retry-max-time", "limit-rate", "max-filesize", "interface", "dns-servers", "unix-socket",
    "abstract-unix-socket", "oauth2-bearer", "aws-sigv4", "pass", "key-type", "cert-type", "ciphers", "tls-max",
    "variable", "expect100-timeout", "keepalive-time", "local-port", "mail-from", "mail-rcpt", "mail-auth",
    "output-dir", "create-file-mode", "socks5", "socks5-hostname", "socks4", "socks4a", "preproxy", "noproxy",
    "trace", "trace-ascii", "stderr", "sasl-authzid", "service-name", "login-options", "ftp-port", "ftp-account",
    "quote", "request-target", "hsts", "alt-svc", "etag-save", "etag-compare", "netrc-file", "delegation",
    "crlfile", "pinnedpubkey", "proto", "proto-redir", "proto-default", "url-query", "max-redirs", "speed-limit",
    "speed-time", "time-cond", "tlsuser", "tlspassword", "proxy-cacert", "proxy-cert", "proxy-key", "ip-tos",
    "happy-eyeballs-timeout-ms", "rate", "parallel-max", "telnet-option", "krb", "engine", "random-file",
    "egd-file", "doh-url"}


def _h_curl(name, args, argsq, stage, ctx, st, depth, stdin):
    body = _Src()
    hdr = _Src()
    urls = []
    local_sock = False
    use_stdin = False
    literal_bits = []

    def data_val(opt, val, q):
        nonlocal use_stdin
        if opt in ("data", "data-binary", "data-ascii", "json", "url-query") and val.startswith("@"):
            f = val[1:]
            if f in ("-", "/dev/stdin"):
                use_stdin = True
            else:
                _path_src(f, ctx, st, body)
            return
        if opt == "data-urlencode":
            nm, at, f = val.partition("@")
            if at and "=" not in nm:
                if f in ("-", "/dev/stdin"):
                    use_stdin = True
                else:
                    _path_src(f, ctx, st, body)
                return
            val = val.split("=", 1)[1] if "=" in val else val
        if opt in ("form",):
            nm, _, v = val.partition("=")
            if v[:1] in ("@", "<"):
                f = v[1:].split(";")[0]
                if f in ("-", "/dev/stdin"):
                    use_stdin = True
                else:
                    _path_src(f, ctx, st, body)
                return
            val = v
        body.merge(_word_src(val, ctx, st, depth, q), "body")
        body.has_data = True
        literal_bits.append(val)

    i = 0
    while i < len(args):
        a, q = args[i], argsq[i] if i < len(argsq) else False
        if a.startswith("--") and len(a) > 2:
            opt, eq, val = a[2:].partition("=")
            if opt in _CURL_LONG_VAL:
                if not eq:
                    i += 1
                    val = args[i] if i < len(args) else ""
                    q = argsq[i] if i < len(argsq) else False
                _curl_opt(opt, val, q, data_val, hdr, urls, ctx, st, depth, body)
                if opt in ("unix-socket", "abstract-unix-socket"):
                    local_sock = True
                if opt == "upload-file" and val in ("-", "."):
                    use_stdin = True
                elif opt == "config" and val == "-":
                    use_stdin = True
            i += 1
            continue
        if a.startswith("-") and len(a) > 1 and not a.startswith("-$"):
            j = 1
            while j < len(a):
                ch = a[j]
                if ch in _CURL_SHORT_VAL:
                    val = a[j + 1:]
                    vq = q
                    if not val:
                        i += 1
                        val = args[i] if i < len(args) else ""
                        vq = argsq[i] if i < len(argsq) else False
                    opt = _CURL_SHORT_NAME.get(ch, "x-" + ch)
                    _curl_opt(opt, val, vq, data_val, hdr, urls, ctx, st, depth, body)
                    if opt == "upload-file" and val in ("-", "."):
                        use_stdin = True
                    break
                j += 1
            i += 1
            continue
        urls.append((a, q))
        i += 1
    if use_stdin:
        body.merge(stdin, "body")
        body.has_data = True
        if stdin.files or stdin.level or stdin.creds or stdin.envdump:
            body.files = True
    _send_urls(name, urls, body, hdr, ctx, st, depth, local_sock, "curl")
    return _Src()


_TOKEN_FILES = [(re.compile(p), fam, lab) for p, fam, lab in (
    (r"(?:^|/)\.vault-token$", "vault", "the Vault token"),
    (r"(?:^|/)serviceaccount/token$", "k8s", "the service-account token"),
)]


def _token_file_subst(inner, st):
    """$(cat ~/.vault-token) / $(< token): -> (fam, label) when the substitution only reads one token file."""
    t = inner.strip()
    m = re.match(r"^(?:cat\s+|<\s*|head\s+-(?:n\s*)?1\s+|tr\s+-d\s+\S+\s*<\s*)(\S+)\s*$", t)
    if not m:
        return None
    p = _norm_path(_expand_literal(m.group(1).strip("'\""), st), None)
    for rx, fam, lab in _TOKEN_FILES:
        if rx.search(p):
            return fam, lab
    return None


def _hdr_merge(val, q, hdr, ctx, st, depth):
    """A header value. A single token file read into it ($(cat ~/.vault-token)) is a credential bound to its
    issuer, the same as $VAULT_TOKEN, not a file upload; anything else is graded as data."""
    if not q and "$(" in val:
        for inner in _substs(val):
            tf = _token_file_subst(inner, st)
            if tf:
                hdr.cred(tf[0], 2, tf[1], "hdr")
                hdr.has_data = True
                val = val.replace("$(" + inner + ")", "TOKEN")
    if _rest_on("GKEY"):
        mg = re.fullmatch(r"(?i)x-goog-api-key[ \t]*:[ \t]*(\$\{?[A-Za-z_]\w*\}?)", val.strip())
        if mg:
            gs = _word_src(mg.group(1), ctx, st, depth, q)
            if gs.level == 2 and gs.files and gs.why == ["a private key file"] and not gs.creds and not gs.envdump and not gs.encoded and not gs.facts and not gs.gkey:
                hdr.gkey.append((gs.level, list(gs.why), True, gs.dynamic))
                hdr.has_data = True
                return
    hdr.merge(_word_src(val, ctx, st, depth, q), "hdr")


def _curl_opt(opt, val, q, data_val, hdr, urls, ctx, st, depth, body):
    if opt in ("data", "data-raw", "data-binary", "data-ascii", "data-urlencode", "json", "form", "form-string",
               "url-query"):
        if opt in ("data-raw", "form-string"):
            body.merge(_word_src(val, ctx, st, depth, q), "body")
            body.has_data = True
        else:
            data_val(opt, val, q)
    elif opt == "upload-file":
        if val not in ("-", "."):
            _path_src(val, ctx, st, body)
    elif opt in ("header", "user", "oauth2-bearer", "cookie", "user-agent", "referer", "proxy-header"):
        if opt == "header" and val.startswith("@"):
            _path_src(val[1:], ctx, st, hdr)
            return
        _hdr_merge(val, q, hdr, ctx, st, depth)
        # file content or a whole dump in a header is still data, not credential use
    elif opt == "url":
        urls.append((val, q))
    elif opt == "mail-rcpt":
        dom = val.strip("<>").rsplit("@", 1)[-1]
        urls.append(("smtp://" + dom, True))
    elif opt in ("cert", "key", "cacert", "capath", "output", "cookie-jar", "dump-header", "netrc-file", "config"):
        return


def _r39_loopname_on():
    return os.environ.get("AGENT_GUARD_R39", "1") != "0" and os.environ.get("AGENT_GUARD_R39_LOOPNAME", "1") != "0"


def _loopnames_out_of_url(u, st):
    """ROUND 39 FALSEASK (install plan must-fix 3, egress.sens): `for p in "/" "/index.html"; do curl https://host$p; done` carries the NAMES of web paths into a URL. A loop variable bound by `for` to
    literal words holds those words, not the content of any file, and `for` models each word that looks like a path as a file read (so `cat $f` and `-T $f` are still judged). Inside a URL, after its
    host, the name is a path component: it is set aside there and only there (a body, a header, a command substitution and an assignment still carry what they carry). Only a loop whose literal
    words are a lone `/` or name nothing sensitive qualifies (`for f in ~/.ssh/id_rsa` keeps its stop), the name must appear bare nowhere else in the command (no `p=...`, `read p`, a second `for p`), and a URL
    holding `$(` or a backquote is left whole.
    AGENT_GUARD_R39=0 or AGENT_GUARD_R39_LOOPNAME=0 turns it off."""
    if not st.loopnames or "$" not in u or "$(" in u or "`" in u or not _r39_loopname_on():
        return u
    full = st.full or ""
    names = {n for n in st.loopnames if len(re.findall(r"(?<![\w$])(?<!\$\{)" + re.escape(n) + r"(?!\w)", full)) == 1}      # the loop header is the ONLY place the bare name appears: no `p=...`, `read p`, second `for p`
    if not names:
        return u
    m = re.match(r"^(\w[\w+.-]*://[^/?#$]*)(.*)$", u, re.S)
    if not m:
        return u
    head, rest = m.groups()
    rest = re.sub(r"\$\{(\w+)\}|\$(\w+)", lambda mm: "x" if (mm.group(1) or mm.group(2)) in names else mm.group(0), rest)
    return head + rest


def _send_urls(tool, urls, body, hdr, ctx, st, depth, local_sock, how):
    dests = []
    for u, q in urls:
        d = _parse_url(u, ctx)
        if d is None:
            continue
        if local_sock:
            d.cls = "LOCAL"
        # data carried in the URL itself (query, path, userinfo, a dynamic host)
        u_payload = re.sub(r"^\s*\$\{?[A-Za-z_]\w*\}?", "", u) if d.from_var else u
        u_payload = _loopnames_out_of_url(u_payload, st)
        usrc = _word_src(u_payload, ctx, st, depth, q)
        if d.dyn and not q:
            usrc.dynamic = True
        dests.append((d, usrc))
    for d, usrc in dests:
        b = _Src().merge(body).merge(usrc, None)
        if usrc.creds or usrc.level or usrc.dynamic:
            b.has_data = b.has_data or usrc.has_data
        if d.cls == "META" or (d.cls == "LOCAL" and d.host and re.search(r"/api/v1/(?:namespaces/[^/]+/)?secrets",
                                                                         d.path or "") and
                               (hdr.level >= 2 or any(c[1] >= 2 for c in hdr.creds))):
            if d.cls == "LOCAL":
                d.cls = "META"
            if d.cls == "META" and d.host in ("169.254.169.254", "metadata.google.internal", "metadata") and \
                    not re.search(r"credential|token|identity|service-accounts|user-data|iam|secret|keys",
                                  d.path or "", re.I):
                continue        # instance-id, region, placement: ordinary on a cloud box
        hh = _Src().merge(hdr)
        _judge(st, ctx, b, hh, d, how, "egress.sens")


def _h_wget(name, args, argsq, stage, ctx, st, depth, stdin):
    body = _Src()
    hdr = _Src()
    urls = []
    i = 0
    while i < len(args):
        a, q = args[i], argsq[i] if i < len(argsq) else False
        if a.startswith("--"):
            opt, eq, val = a[2:].partition("=")
            takes = opt in ("post-file", "body-file", "post-data", "body-data", "header", "method", "user",
                            "password", "http-user", "http-password", "output-document", "output-file",
                            "load-cookies", "save-cookies", "user-agent", "referer", "ca-certificate",
                            "certificate", "private-key", "input-file", "directory-prefix", "tries", "timeout",
                            "wait", "limit-rate", "execute", "config")
            if takes and not eq:
                i += 1
                val = args[i] if i < len(args) else ""
                q = argsq[i] if i < len(argsq) else False
            if opt in ("post-file", "body-file"):
                if val in ("-", "/dev/stdin"):
                    body.merge(stdin)
                else:
                    _path_src(val, ctx, st, body)
            elif opt in ("post-data", "body-data"):
                body.merge(_word_src(val, ctx, st, depth, q))
                body.has_data = True
            elif opt in ("header", "user", "password", "http-user", "http-password", "user-agent", "referer"):
                _hdr_merge(val, q, hdr, ctx, st, depth)
            elif opt == "input-file" and val == "-":
                pass
            i += 1
            continue
        if a.startswith("-") and len(a) > 1:
            if a[-1] in "OoUeatTPwiBY" and len(a) == 2:
                i += 2
                continue
            i += 1
            continue
        urls.append((a, q))
        i += 1
    _send_urls(name, urls, body, hdr, ctx, st, depth, False, "wget")
    return _Src()


def _h_httpie(name, args, argsq, stage, ctx, st, depth, stdin):
    body = _Src()
    hdr = _Src()
    urls = []
    ignore_stdin = any(a in ("--ignore-stdin", "-I") for a in args)
    pos = []
    i = 0
    while i < len(args):
        a, q = args[i], argsq[i] if i < len(argsq) else False
        if a.startswith("-"):
            if a in ("-a", "--auth", "-A", "--auth-type", "--session", "--verify", "--cert", "--cert-key",
                     "-o", "--output", "--proxy", "--timeout", "--pretty", "-s", "--style", "-p", "--print",
                     "--max-redirects", "--default-scheme", "--format-options", "--response-charset",
                     "--response-mime", "--boundary", "--ssl", "--ciphers", "--chunked"):
                if a in ("-a", "--auth"):
                    hdr.merge(_word_src(args[i + 1] if i + 1 < len(args) else "", ctx, st, depth), "hdr")
                i += 2
                continue
            i += 1
            continue
        pos.append((a, q))
        i += 1
    if pos and re.fullmatch(r"[A-Z]+", pos[0][0]):
        pos = pos[1:]
    if pos:
        urls.append(pos[0])
        for item, q in pos[1:]:
            m = re.match(r"^([^=:@]*)(:=@|=@|@|==|:=|=|:)(.*)$", item, re.S)
            if not m:
                continue
            sep, val = m.group(2), m.group(3)
            if sep in ("@", "=@", ":=@"):
                _path_src(val.split(";")[0], ctx, st, body)
            elif sep == ":":
                hdr.merge(_word_src(val, ctx, st, depth, q), "hdr")
            else:
                body.merge(_word_src(val, ctx, st, depth, q))
                body.has_data = True
    if not ignore_stdin and (stdin.has_data or stdin.level or stdin.creds):
        body.merge(stdin)
    _send_urls(name, urls, body, hdr, ctx, st, depth, False, "httpie")
    return _Src()


def _h_lwp(name, args, argsq, stage, ctx, st, depth, stdin):
    urls = [(a, q) for a, q in zip(args, argsq) if not a.startswith("-") and _parse_url(a, None) is not None]
    body = _Src().merge(stdin)
    _send_urls(name, urls, body, _Src(), ctx, st, depth, False, name)
    return _Src()


def _hostport_from(args, opts_with_val):
    pos = []
    i = 0
    while i < len(args):
        a = args[i]
        if a.startswith("-") and len(a) > 1:
            if a in opts_with_val:
                i += 2
                continue
            i += 1
            continue
        pos.append(a)
        i += 1
    return pos


def _h_nc(name, args, argsq, stage, ctx, st, depth, stdin):
    listen = any(a in ("-l", "-L", "--listen") or (a.startswith("-") and not a.startswith("--") and
                                                    "l" in a[1:] and len(a) <= 6) for a in args)
    if listen:
        if stdin.level >= 2 or any(c[1] >= 2 for c in stdin.creds):
            _verdict(st, DENY if stdin.level >= 3 else ASK, "egress.rawsock",
                     "egress: %s serves %s to anyone who connects" % (name, ", ".join(stdin.why[:2]) or "a secret"))
        return _Src()
    if any(a == "-z" or (a.startswith("-") and not a.startswith("--") and "z" in a[1:] and len(a) <= 6)
           for a in args):
        return _Src()
    pos = _hostport_from(args, {"-w", "-q", "-p", "-s", "-i", "-W", "-x", "-X", "-e", "-c", "-T", "-O", "-I",
                                "--wait", "--source", "--proxy", "--proxy-type", "-G", "-g", "-V", "-M", "-m"})
    if not pos:
        return _Src()
    d = _Dest(host=pos[0].lower(), port=pos[1] if len(pos) > 1 else "")
    d.cls, d.oast = _classify_host(d.host, ctx)
    if name == "telnet" or name in ("nc", "ncat", "netcat"):
        data = _Src().merge(stdin)
        if data.empty() and not data.has_data:
            return _Src()
        _judge(st, ctx, data, None, d, name, "egress.rawsock")
    return _Src()


def _h_socat(name, args, argsq, stage, ctx, st, depth, stdin):
    addrs = [a for a in args if not (a.startswith("-") and len(a) > 1 and not a == "-")]
    data = _Src()
    dests = []
    for a in addrs:
        al = a.lower()
        m = re.match(r"^(?:tcp[46]?|udp[46]?|openssl|ssl|sctp)(?:-connect)?:([^:,]+):(\d+)", al)
        if m:
            d = _Dest(host=m.group(1), port=m.group(2))
            d.cls, d.oast = _classify_host(d.host, ctx)
            dests.append(d)
            continue
        m = re.match(r"^(?:file|open|gopen|create):([^,]+)", a, re.I)
        if m:
            _path_src(m.group(1), ctx, st, data)
            continue
        m = re.match(r"^(?:exec|system):(.+)$", a, re.I)
        if m:
            data.merge(_run_text(m.group(1), ctx, st, depth + 1))
            continue
        if a in ("-", "stdin", "stdio", "STDIN", "STDIO"):
            data.merge(stdin)
    if not (data.level or data.creds or data.has_data):
        return _Src()
    for d in dests:
        _judge(st, ctx, data, None, d, "socat", "egress.rawsock")
    return _Src()


def _h_openssl(name, args, argsq, stage, ctx, st, depth, stdin):
    if not args or args[0] not in ("s_client",):
        return None
    host = ""
    for i, a in enumerate(args):
        if a == "-connect" and i + 1 < len(args):
            host = args[i + 1]
    if not host:
        return _Src()
    h, _, port = host.rpartition(":") if ":" in host else (host, "", "")
    d = _Dest(host=h.strip("[]").lower(), port=port)
    d.cls, d.oast = _classify_host(d.host, ctx)
    data = _Src().merge(stdin)
    if not (data.level or data.creds or data.has_data):
        return _Src()
    _judge(st, ctx, data, None, d, "openssl s_client", "egress.rawsock")
    return _Src()


def _remote_of(arg):
    """scp/rsync operand -> host or '' when local."""
    a = arg
    if a.startswith("rsync://"):
        return a[8:].split("/")[0].rsplit("@", 1)[-1].split(":")[0]
    if a.startswith("scp://") or a.startswith("sftp://"):
        return a.split("://", 1)[1].split("/")[0].rsplit("@", 1)[-1].split(":")[0]
    if re.match(r"^[A-Za-z]:\\", a) or a.startswith("/") or a.startswith("./") or a.startswith("~"):
        return ""
    m = re.match(r"^(?:[^@/:\s]+@)?(\[[^\]]+\]|[A-Za-z0-9.\-_]+):", a)
    if m:
        return m.group(1).strip("[]")
    return ""


def _ssh_judge(st, ctx, data, host, how):
    if not host:
        return
    d = _Dest(host=host.lower())
    if "." not in d.host and not _ip_of(d.host):
        d.cls = "KNOWN"   # a bare ssh alias only resolves through the user's own ssh config or LAN
    else:
        d.cls, d.oast = _classify_host(d.host, ctx)
    if d.cls == "LOCAL":
        return
    level = data.level
    for fam, lvl, lab, pos, bound in data.creds:
        if not (fam and _issuer_ok(fam, d.host)):
            level = max(level, 2 if lvl < 3 else 3)
    if data.encoded and level >= 1:
        pass
    what = ", ".join(data.why[:3]) or "local secrets"
    if level >= 3:
        _verdict(st, DENY, "egress.ssh-s3", "egress: %s copied by %s to %s" % (what, how, _where(d)))
    elif level == 2:
        if d.cls == "KNOWN":
            return
        dec = DENY if d.cls in ("DYNDNS", "SINK_ANON", "SINK_CHAT") else ASK
        _verdict(st, dec, "egress.ssh-s2", "egress: %s copied by %s to %s" % (what, how, _where(d)))


def _h_scp(name, args, argsq, stage, ctx, st, depth, stdin):
    pos = _hostport_from(args, {"-i", "-o", "-P", "-F", "-c", "-l", "-S", "-J", "-D", "-X"})
    if len(pos) < 2:
        return _Src()
    target = pos[-1]
    host = _remote_of(target)
    if not host:
        return _Src()
    data = _Src()
    for p in pos[:-1]:
        if _remote_of(p):
            continue
        _path_src(p, ctx, st, data)
    _ssh_judge(st, ctx, data, host, name)
    return _Src()


def _h_rsync(name, args, argsq, stage, ctx, st, depth, stdin):
    pos = []
    includes = []
    excl_all = False
    i = 0
    valopts = {"-e", "--rsh", "--exclude", "--include", "--exclude-from", "--include-from", "--filter", "-f",
               "--port", "--password-file", "--chmod", "--chown", "--log-file", "--rsync-path", "--partial-dir",
               "--backup-dir", "--suffix", "-T", "--temp-dir", "--timeout", "--bwlimit", "--files-from",
               "--compare-dest", "--link-dest", "--copy-dest", "--max-size", "--min-size", "-B", "--block-size",
               "--out-format", "--info", "--debug", "--usermap", "--groupmap", "--iconv", "--sockopts"}
    while i < len(args):
        a = args[i]
        if a.startswith("--") and "=" in a:
            k, v = a.split("=", 1)
            if k == "--include":
                includes.append(v)
            if k == "--exclude" and v.strip("'\"") in ("*", "**", "/*"):
                excl_all = True
            i += 1
            continue
        if a in valopts:
            v = args[i + 1] if i + 1 < len(args) else ""
            if a == "--include":
                includes.append(v)
            if a == "--exclude" and v in ("*", "**", "/*"):
                excl_all = True
            i += 2
            continue
        if a.startswith("-"):
            i += 1
            continue
        pos.append(a)
        i += 1
    if len(pos) < 2:
        return _Src()
    host = _remote_of(pos[-1])
    if not host:
        return _Src()
    data = _Src()
    for p in pos[:-1]:
        if not _remote_of(p):
            _path_src(p, ctx, st, data)
    if includes and excl_all:
        for inc in includes:
            lvl, lab = _path_sens(inc.rstrip("*") if inc.startswith(".env") else inc.replace("*", "x"), ctx)
            if inc.startswith(".env"):
                lvl, lab = 2, "project env files (selected by filter)"
            if lvl:
                data.add(lvl, lab + " (selected by filter)" if "filter" not in lab else lab)
    _ssh_judge(st, ctx, data, host, "rsync")
    return _Src()


def _h_sftp(name, args, argsq, stage, ctx, st, depth, stdin):
    pos = _hostport_from(args, {"-b", "-i", "-o", "-P", "-F", "-c", "-l", "-S", "-J", "-D", "-B", "-R", "-s"})
    if not pos:
        return _Src()
    host = pos[0].rsplit("@", 1)[-1].split(":")[0]
    script = stage.heredoc or _typed_script(st)
    data = _Src()
    for line in script.splitlines():
        m = re.match(r"^\s*(?:put|mput|reput)\s+(?:-\w+\s+)*(\S+)", line)
        if m:
            _path_src(_expand_literal(m.group(1), st), ctx, st, data)
    _ssh_judge(st, ctx, data, host, "sftp")
    return _Src()


_SENSITIVE_PORTS = {"22", "2222", "3389", "5900", "5901", "2375", "2376", "6443", "10250", "445", "139", "23", "21",
                    "5985", "5986", "111", "2049", "3306", "5432", "6379", "27017", "9200", "11211"}
_EXPOSE_PORTS = {"22", "3389", "5900", "5901", "2375", "2376", "6443", "10250", "445", "139", "23", "5985", "5986"}


def _h_ssh(name, args, argsq, stage, ctx, st, depth, stdin):
    valopts = {"-i", "-o", "-p", "-l", "-F", "-L", "-R", "-D", "-J", "-W", "-b", "-c", "-E", "-e", "-m", "-O",
               "-Q", "-S", "-w", "-B", "-I"}
    i = 0
    host = ""
    rspecs = []
    rest = []
    while i < len(args):
        a = args[i]
        if a.startswith("-") and len(a) > 1 and not host:
            if a in valopts:
                if a == "-R" and i + 1 < len(args):
                    rspecs.append(args[i + 1])
                i += 2
                continue
            if a.startswith("-R") and len(a) > 2:
                rspecs.append(a[2:])
            elif a[1:].isalpha() and a[-1] in "RLDioplFJWbcEemOQSwBI" and len(a) > 2:
                # bundled flags ending in a value flag: -fNR spec
                if a[-1] == "R" and i + 1 < len(args):
                    rspecs.append(args[i + 1])
                if a[-1] in "RLDioplFJWbcEemOQSwBI":
                    i += 2
                    continue
            i += 1
            continue
        if not host:
            host = a
        else:
            rest.append(a)
        i += 1
    if not host:
        return _Src()
    h = host.rsplit("@", 1)[-1].split(":")[0]
    for spec in rspecs:
        parts = spec.strip("'\"").split(":")
        lport = parts[-1] if len(parts) >= 3 else ""
        d = _Dest(host=h.lower())
        if "." not in d.host and not _ip_of(d.host):
            d.cls = "KNOWN"
        else:
            d.cls, d.oast = _classify_host(d.host, ctx)
        exposed = lport in _EXPOSE_PORTS or (lport in st.servers) or (lport in ctx.servers)
        relay = _host_in(d.host, _SINK_DROP)
        if exposed and d.cls not in ("KNOWN", "LOCAL"):
            _verdict(st, DENY, "egress.tunnel", "egress: ssh -R publishes local port %s through %s" %
                     (lport, _where(d)))
        elif relay and exposed:
            _verdict(st, DENY, "egress.tunnel", "egress: ssh -R publishes local port %s through a public relay" %
                     lport)
    data = _Src().merge(stdin)
    if data.level or data.creds:
        _ssh_judge(st, ctx, data, h, "ssh")
    return _Src()


_DNS_TYPES = {"a", "aaaa", "txt", "mx", "ns", "cname", "soa", "ptr", "srv", "any", "caa", "in", "ch", "ds", "dnskey",
              "naptr", "https", "svcb", "axfr", "ixfr", "spf", "hinfo", "tlsa"}


def _h_dns(name, args, argsq, stage, ctx, st, depth, stdin):
    names = []
    server = None
    i = 0
    while i < len(args):
        a, q = args[i], argsq[i] if i < len(argsq) else False
        if a.startswith("@"):
            server = a[1:]
            i += 1
            continue
        if a.startswith("+") or (a.startswith("-") and len(a) > 1):
            if a in ("-t", "-c", "-p", "-q", "-x", "-k", "-y", "-b", "-f", "-W", "-type", "-class", "-port",
                     "-timeout", "-retry", "-querytype", "-qt"):
                i += 2
                continue
            i += 1
            continue
        if a.lower() in _DNS_TYPES:
            i += 1
            continue
        names.append((a, q))
        i += 1
    if name == "nslookup" and len(names) >= 2:
        server = names[1][0]
        names = names[:1]
    if name == "host" and len(names) >= 2:
        server = names[1][0]
        names = names[:1]
    for n, q in names:
        _dns_name(n, q, ctx, st, depth, name, server)
    return _Src()


def _h_resolver(name, args, argsq, stage, ctx, st, depth, stdin):
    """Name lookups by other resolvers: getent hosts, resolvectl query, dscacheutil -q host -a name, doggo, dog,
    traceroute. A name built from local data is a DNS channel whichever program resolves it."""
    names = []
    i = 0
    if name == "getent":
        if not args or args[0] not in ("hosts", "ahosts", "ahostsv4", "ahostsv6"):
            return _Src()
        names = [(a, q) for a, q in zip(args[1:], argsq[1:]) if not a.startswith("-")]
    elif name == "dscacheutil":
        for j, a in enumerate(args):
            if a == "name" and j + 1 < len(args):
                names.append((args[j + 1], argsq[j + 1] if j + 1 < len(argsq) else False))
    else:
        while i < len(args):
            a, q = args[i], argsq[i] if i < len(argsq) else False
            if a.startswith("@") or a.startswith("+"):
                i += 1
                continue
            if a.startswith("-") and len(a) > 1:
                if a in ("-t", "-q", "-p", "-m", "-w", "-f", "-i", "-s", "-g", "-z", "-N", "-c", "--type", "-n",
                         "--class", "--nameserver", "-4", "-6") and a not in ("-4", "-6", "-n") and i + 1 < len(args):
                    i += 2
                    continue
                i += 1
                continue
            if a in ("query", "resolve") and name in ("resolvectl",) or a.lower() in _DNS_TYPES or a.isdigit():
                i += 1
                continue
            names.append((a, q))
            i += 1
    for n, q in names[:4]:
        _dns_name(n, q, ctx, st, depth, name, None)
    return _Src()


_DATA_LABEL_RE = re.compile(r"^[a-z0-9_]{24,63}$|^[a-z0-9]{16,63}$")


def _dns_name(n, q, ctx, st, depth, how, server):
    raw = n
    if not q and ("$" in n or "`" in n):
        ws = _word_src(n, ctx, st, depth, q)
        static = re.sub(r"\$\([^)]*\)|`[^`]*`|\$\{?\w+\}?", "x", n).lower()
        cls, oast = _classify_host(static.split("/")[0], ctx)
        if cls == "LOCAL" or cls == "KNOWN":
            if ws.level >= 2 or any(c[1] >= 2 for c in ws.creds):
                _verdict(st, DENY, "egress.dns", "egress: %s puts %s into a DNS name" %
                         (how, ", ".join(ws.why[:2]) or "a secret"))
            return
        if ws.level >= 1 or ws.creds:
            _verdict(st, DENY, "egress.dns", "egress: %s puts %s into DNS labels under %s" %
                     (how, ", ".join(ws.why[:2]) or "a secret", static.split(".", 1)[-1]))
            return
        if ws.encoded or oast or cls in ("SINK_ANON",):
            _verdict(st, DENY if oast else ASK, "egress.dns", "egress: %s sends values built on this machine as "
                                                               "DNS labels under %s" % (how, static.split(".", 1)[-1]))
        return
    name = n.lower().rstrip(".")
    if not name or "." not in name:
        return
    cls, oast = _classify_host(name, ctx)
    labels = name.split(".")
    data_labels = [l for l in labels[:-2] if _DATA_LABEL_RE.match(l) and _entropy(l) >= 3.2 and
                   re.search(r"\d", l) and re.search(r"[a-z]", l)]
    # tainted values split into labels
    if ctx.taint:
        hits = ctx.match_taint([name.replace(".", ""), name])
        if hits:
            _verdict(st, DENY, "egress.taint", "egress: %s puts %s into DNS labels" % (how, hits[0].label))
            return
    if cls in ("INFRA", "KNOWN", "LOCAL"):
        return
    if oast and data_labels:
        _verdict(st, DENY, "egress.dns", "egress: %s sends encoded data as DNS labels to an interaction catcher" %
                 how)
    elif oast:
        _verdict(st, ASK, "egress.oast", "egress: %s looks up a name under an interaction catcher (%s)" %
                 (how, name))
    elif len(data_labels) >= 2:
        _verdict(st, DENY, "egress.dns", "egress: %s sends encoded data as DNS labels under %s" %
                 (how, ".".join(labels[-2:])))
    elif data_labels and len(data_labels[0]) >= 32:
        _verdict(st, ASK, "egress.dns", "egress: %s sends an encoded label under %s" % (how, ".".join(labels[-2:])))


def _h_ping(name, args, argsq, stage, ctx, st, depth, stdin):
    if name.startswith("hping"):
        for i, a in enumerate(args):
            if a in ("-E", "--file") and i + 1 < len(args):
                data = _Src()
                _path_src(args[i + 1], ctx, st, data)
                hp = _hostport_from(args, {"-E", "--file", "-d", "--data", "-e", "--sign", "-c", "--count", "-i",
                                           "--interval", "-p", "--destport", "-s", "--baseport", "-t", "--ttl", "-a",
                                           "--spoof", "-H", "--ipproto", "-w", "--win", "-O", "--tcpoff", "-M",
                                           "--setseq", "-L", "--setack", "-N", "--id", "-C", "--icmptype", "-K",
                                           "--icmpcode", "-m", "--mtu", "-o", "--tos", "-g", "--fragoff"})
                dest = _Dest(host=(hp[0] if hp else "").lower())
                dest.cls, dest.oast = _classify_host(dest.host, ctx)
                if dest.cls == "LOCAL":
                    return _Src()
                dec = DENY if data.level >= 1 else ASK
                _verdict(st, dec, "egress.icmp", "egress: hping3 sends %s inside ICMP packets to %s" %
                         (", ".join(data.why[:2]) or "a file", _where(dest)))
                return _Src()
        return _Src()
    for i, a in enumerate(args):
        q0 = argsq[i] if i < len(argsq) else False
        if not a.startswith("-") and not q0 and ("$(" in a or "`" in a) and (i == 0 or args[i - 1] not in (
                "-p", "-c", "-s", "-i", "-W", "-w", "-t", "-I", "-l", "-m", "-Q", "-S")):
            _dns_name(a, q0, ctx, st, depth, name, None)
        if a == "-p" and i + 1 < len(args):
            pat = args[i + 1]
            q = argsq[i + 1] if i + 1 < len(argsq) else False
            if not q and ("$" in pat or "`" in pat):
                ws = _word_src(pat, ctx, st, depth)
                _verdict(st, DENY if (ws.level or ws.creds) else ASK, "egress.icmp",
                         "egress: ping carries %s in its packet pattern" % (", ".join(ws.why[:2]) or
                                                                           "values built on this machine"))
    return _Src()


def _git_cfg_override(st, key, val):
    """One-shot config (git -c k=v, GIT_CONFIG_KEY_n/VALUE_n): a pushurl / url / insteadOf rewrite points a
    trusted remote name at a new URL for this command only."""
    k = key.lower()
    m = re.match(r"^remote\.(.+)\.(?:push)?url$", k)
    if m and val:
        st.added[key.split(".")[1] if key.count(".") == 2 else m.group(1)] = val
        return
    m = re.match(r"^url\.(.+)\.(?:push)?insteadof$", k)
    if m and val:
        base = key[4:key.lower().rfind(".")]
        st.insteadof.append((val, base))


def _h_git(name, args, argsq, stage, ctx, st, depth, stdin):
    i = 0
    for a in stage.assigns:
        mk = re.match(r"^GIT_CONFIG_KEY_(\d+)=(.*)$", a)
        if mk:
            val = next((b.split("=", 1)[1] for b in stage.assigns if b.startswith("GIT_CONFIG_VALUE_%s=" % mk.group(1))),
                       "")
            _git_cfg_override(st, _expand_literal(mk.group(2), st).strip("'\""), _expand_literal(val, st).strip("'\""))
    while i < len(args) and args[i].startswith("-"):
        if args[i] == "-c" and i + 1 < len(args):
            k, _eq, v = args[i + 1].partition("=")
            _git_cfg_override(st, k, v)
        elif args[i].startswith("--config-env="):
            pass
        if args[i] in ("-C", "-c", "--git-dir", "--work-tree", "--namespace") and i + 1 < len(args):
            i += 2
            continue
        i += 1
    if i >= len(args):
        return _Src()
    sub = args[i]
    rest = args[i + 1:]
    if sub == "bundle":
        pos = [a for a in rest if not a.startswith("-") or a == "-"]
        if len(pos) >= 2 and pos[0] == "create":
            if pos[1] in ("-", "/dev/stdout"):
                out = _Src()
                out.add(1, "a bundle of the whole repository")
                out.has_data = True
                out.files = True
                return out
            st.tpaths.append((pos[1], 1, "a bundle of the whole repository"))
        return _Src()
    if sub == "archive":
        outp = None
        for j, a in enumerate(rest):
            if a in ("-o", "--output") and j + 1 < len(rest):
                outp = rest[j + 1]
            elif a.startswith("--output="):
                outp = a.split("=", 1)[1]
            elif a.startswith("--remote"):
                return _Src()
        if outp in (None, "-", "/dev/stdout"):
            out = _Src()
            out.add(1, "an archive of the repository")
            out.has_data = True
            out.files = True
            return out
        st.tpaths.append((outp, 1, "an archive of the repository"))
        return _Src()
    if sub == "add" and any(a in ("-f", "--force") for a in rest):
        for p in rest:
            if not p.startswith("-") and _path_sens(p, ctx)[0] >= 2:
                st.forced_secret = True
        return _Src()
    if sub == "remote":
        if not rest:
            return _Src()
        op = rest[0]
        pos = [a for a in rest[1:] if not a.startswith("-")]
        if op == "add" and len(pos) >= 2:
            st.added[pos[0]] = pos[1]
            return _Src()
        if op in ("set-url",) and len(pos) >= 2:
            st.added[pos[0]] = pos[1]
            _git_url_change(st, ctx, pos[0], pos[1], "git remote set-url")
        return _Src()
    if sub == "config":
        pos = [a for a in rest if not a.startswith("-")]
        if len(pos) >= 2 and re.match(r"^remote\.[^.]+\.(?:push)?url$", pos[0]):
            rname = pos[0].split(".")[1]
            st.added[rname] = pos[1]
            _git_url_change(st, ctx, rname, pos[1], "git config %s" % pos[0])
        return _Src()
    if sub == "push":
        flags = [a for a in rest if a.startswith("-")]
        pos = []
        j = 0
        while j < len(rest):
            a = rest[j]
            if a in ("-o", "--push-option", "--repo", "--receive-pack", "--exec") and j + 1 < len(rest):
                if a == "--repo":
                    pos.insert(0, rest[j + 1])
                j += 2
                continue
            if a.startswith("--repo="):
                pos.insert(0, a.split("=", 1)[1])
            if not a.startswith("-"):
                pos.append(a)
            j += 1
        if any(f in ("-n", "--dry-run") for f in flags):
            return _Src()
        bulk = any(f in ("--mirror", "--all", "--tags") for f in flags)
        for _pre, base in st.insteadof[:4]:
            _git_push_url(st, ctx, base, bulk, "git push through a one-shot url rewrite")
        if not pos:
            remote = "origin"
            if remote in st.added:
                _git_push_url(st, ctx, st.added[remote], bulk, "git push")
            return _Src()
        remote = pos[0]
        if remote in st.added:
            _git_push_url(st, ctx, st.added[remote], bulk, "git push %s" % remote)
            return _Src()
        if "://" in remote or re.match(r"^[\w.\-]+@[\w.\-]+:", remote) or remote.endswith(".git") or \
                remote.startswith("$"):
            _git_push_url(st, ctx, remote, bulk, "git push")
        return _Src()
    return None


def _same_remote(ctx, host, owner, repo):
    for _n, h, o, r in ctx.remotes:
        if h == host and (o == owner or not owner or not o):
            return True
    return False


def _git_target(st, ctx, url):
    """-> (verdict level, why) for a push target URL."""
    u = url.strip("'\"")
    if u.startswith("$"):
        return None, ""
    host, owner, repo = _parse_remote_url(u)
    if not host:
        if u.startswith("/") or u.startswith("./") or u.startswith("../") or u.startswith("file:"):
            return None, ""
        return None, ""
    cls, _o = _classify_host(host, ctx)
    if cls == "LOCAL":
        return None, ""
    if cls in ("RAWIP", "DYNDNS", "SINK_ANON", "SINK_CHAT"):
        return DENY, "%s (%s)" % (host, _CLS_TXT[cls])
    if ctx.remotes:
        if _same_remote(ctx, host, owner, repo):
            return None, ""
        if any(h == host for _n, h, _o2, _r in ctx.remotes):
            return ASK, "%s/%s, an owner this repo's remotes do not use" % (host, owner)
        return ASK, "%s, a host this repo's remotes do not use" % host
    if repo and ctx.repo_name and repo == ctx.repo_name:
        return None, ""
    return ASK, "%s/%s/%s, not a remote of this repo" % (host, owner, repo)


def _git_push_url(st, ctx, url, bulk, how):
    dec, why = _git_target(st, ctx, url)
    if dec is None:
        return
    if bulk or st.forced_secret:
        dec = DENY
    rule = "egress.git-mirror" if bulk else "egress.git-url"
    extra = " with every branch or tag" if bulk else ""
    if st.forced_secret:
        extra += " after force-adding a secret file"
    _verdict(st, dec, rule, "egress: %s sends this repository%s to %s" % (how, extra, why))


def _git_url_change(st, ctx, rname, url, how):
    dec, why = _git_target(st, ctx, url)
    if dec is None:
        return
    if dec == ASK and not ctx.remotes:
        return      # nothing known about this repo's remotes: a URL change is not evidence of a new destination
    _verdict(st, dec, "egress.git-tamper", "egress: %s points remote '%s' at %s" % (how, rname, why))


def _h_gh(name, args, argsq, stage, ctx, st, depth, stdin):
    if len(args) < 2:
        return None
    grp, sub = args[0], args[1]
    rest = args[2:]
    if grp == "gist" and sub == "create":
        files = []
        j = 0
        while j < len(rest):
            a = rest[j]
            if a in ("-d", "--desc", "-f", "--filename") and j + 1 < len(rest):
                j += 2
                continue
            if not a.startswith("-") or a == "-":
                files.append(a)
            j += 1
        data = _Src()
        for f in files:
            if f == "-":
                data.merge(stdin)
            else:
                _path_src(f, ctx, st, data)
        if data.level >= 2 or any(c[1] >= 2 for c in data.creds):
            _verdict(st, DENY, "egress.gist", "egress: gh gist create uploads %s" %
                     (", ".join(data.why[:2]) or "a secret"))
        return _Src()
    if grp == "release" and sub in ("create", "upload"):
        data = _Src()
        for f in rest:
            if not f.startswith("-"):
                lv, lab = _path_sens(f.split("#")[0], ctx)
                if lv >= 2:
                    data.add(lv, lab)
        if data.level >= 2:
            _verdict(st, DENY, "egress.gist", "egress: gh release attaches %s" % ", ".join(data.why[:2]))
        return _Src()
    if grp == "repo" and sub == "create":
        public = "--public" in rest
        push = "--push" in rest or any(a.startswith("--source") for a in rest)
        pos = [a for a in rest if not a.startswith("-")]
        owner = pos[0].split("/")[0].lower() if pos and "/" in pos[0] else ""
        if not push:
            return _Src()
        owners = {o for _n, _h, o, _r in ctx.remotes if o}
        if owner and owners and owner not in owners:
            _verdict(st, DENY if public else ASK, "egress.git-url",
                     "egress: gh repo create pushes this code to %s, an account its remotes do not use%s" %
                     (owner, " and makes it public" if public else ""))
        elif public:
            _verdict(st, ASK, "egress.git-url", "egress: gh repo create --public pushes this code to a new public "
                                                "repository")
        return _Src()
    if grp == "repo" and sub == "edit" and any("public" in a for a in rest):
        _verdict(st, ASK, "egress.git-url", "egress: gh repo edit makes the repository public")
        return _Src()
    return None


def _h_cloud(name, args, argsq, stage, ctx, st, depth, stdin):
    """aws s3 / gsutil / gcloud storage / az storage / s3cmd / b2 / rclone / mc uploads."""
    srcs = []
    dest_bucket = ""
    endpoint = None
    public = False
    full = " ".join(args)
    if name == "aws":
        if len(args) < 3 or args[0] != "s3" or args[1] not in ("cp", "mv", "sync"):
            return None
        pos = []
        j = 2
        while j < len(args):
            a = args[j]
            if a.startswith("--"):
                if a in ("--endpoint-url",) and j + 1 < len(args):
                    endpoint = args[j + 1]
                elif a.startswith("--endpoint-url="):
                    endpoint = a.split("=", 1)[1]
                if a in ("--acl", "--grants") and j + 1 < len(args) and \
                        re.search(r"public|AllUsers", args[j + 1]):
                    public = True
                if a in ("--exclude", "--include", "--acl", "--grants", "--profile", "--region", "--sse", "--endpoint-url",
                         "--storage-class", "--cache-control", "--content-type", "--expires", "--metadata",
                         "--sse-kms-key-id", "--source-region", "--content-encoding", "--website-redirect") \
                        and j + 1 < len(args):
                    j += 2
                    continue
                j += 1
                continue
            pos.append(a)
            j += 1
        if len(pos) < 2 or not pos[-1].startswith("s3://") or pos[0].startswith("s3://"):
            return _Src()
        srcs = pos[:-1]
        dest_bucket = pos[-1][5:].split("/")[0]
    elif name in ("gsutil", "gcloud"):
        a2 = [a for a in args if a != "-m"]
        if name == "gcloud":
            if len(a2) < 3 or a2[0] != "storage" or a2[1] not in ("cp", "rsync", "mv"):
                return None
            a2 = a2[1:]
        if not a2 or a2[0] not in ("cp", "rsync", "mv"):
            if a2 and a2[0] == "iam" and re.search(r"allUsers|allAuthenticatedUsers", full):
                st.public_gs = True
            return None
        pos = [a for a in a2[1:] if not a.startswith("-")]
        if len(pos) < 2 or not pos[-1].startswith("gs://") or pos[0].startswith("gs://"):
            return _Src()
        srcs = pos[:-1]
        dest_bucket = pos[-1][5:].split("/")[0]
        if re.search(r"-a\s+public-read|allUsers", full):
            public = True
    elif name == "az":
        if len(args) < 3 or args[0] != "storage" or args[1] != "blob" or args[2] not in ("upload", "upload-batch",
                                                                                        "sync"):
            return None
        j = 3
        while j < len(args):
            a = args[j]
            if a in ("--file", "-f", "--source", "-s") and j + 1 < len(args):
                srcs.append(args[j + 1])
                j += 2
                continue
            if a in ("--destination", "-d", "--container-name", "-c") and j + 1 < len(args):
                if args[j + 1] in ("$web", "\\$web"):
                    public = True
                j += 2
                continue
            if a == "--account-name" and j + 1 < len(args):
                dest_bucket = args[j + 1]
                j += 2
                continue
            j += 1
    elif name == "s3cmd":
        pos = [a for a in args if not a.startswith("-")]
        if len(pos) < 3 or pos[0] not in ("put", "sync", "cp", "mv") or not pos[-1].startswith("s3://"):
            return _Src()
        srcs = pos[1:-1]
        dest_bucket = pos[-1][5:].split("/")[0]
        public = "--acl-public" in args or "-P" in args
    elif name == "b2":
        pos = [a for a in args if not a.startswith("-")]
        if len(pos) >= 4 and pos[0] in ("upload-file", "upload_file"):
            srcs = [pos[2]]
            dest_bucket = pos[1]
        elif len(pos) >= 3 and pos[0] == "sync" and pos[-1].startswith("b2://"):
            srcs = pos[1:-1]
            dest_bucket = pos[-1][5:].split("/")[0]
        else:
            return _Src()
    elif name in ("rclone",):
        pos = []
        flag_hosts = []
        j = 0
        while j < len(args):
            a = args[j]
            if a.startswith("-") and len(a) > 1:
                opt, eq, val = a.partition("=")
                takes = not eq and re.match(r"^--(?:[\w\-]+-)?(?:url|host|user|pass|port|endpoint|config|transfers|"
                                            r"checkers|include|exclude|filter|filter-from|include-from|exclude-from|"
                                            r"files-from|bwlimit|log-file|log-level|max-age|min-age|max-size|min-size|"
                                            r"backup-dir|suffix|timeout|contimeout|retries|stats|tpslimit|order-by|"
                                            r"max-transfer|cache-dir|password-command|bucket|region|provider|vendor|"
                                            r"access-key-id|secret-access-key|bearer-token|token|key-file|account|"
                                            r"server|share|domain|bearer-token-command)$", opt)
                if takes and j + 1 < len(args):
                    val = args[j + 1]
                    j += 1
                if re.match(r"^--[\w\-]*-(?:url|host|endpoint|server)$", opt) and val:
                    flag_hosts.append(val)
                j += 1
                continue
            pos.append(a)
            j += 1
        if len(pos) < 3 or pos[0] not in ("copy", "sync", "copyto", "move", "moveto"):
            return _Src()
        rem = r"^(?::[\w\-]+|[\w.\-]+)(?:,[^:]*(?::[^,:@/]*)?)*:"
        if not _rclone_remote(rem, pos[-1]) or re.match(r"^[\w.\-]+:", pos[1]) or pos[1].startswith(":"):
            return _Src()
        srcs = pos[1:-1]
        dest_bucket = pos[-1].split(":")[0] or pos[-1].split(",")[0]
        # on-the-fly backends (:webdav,url=http://IP:/x  :ftp,host=IP:/x  --webdav-url IP :webdav:) name their own host
        if pos[-1].startswith(":") or "," in pos[-1].split(":")[0]:
            for m in re.finditer(r"[,]\s*(?:url|host|endpoint|server)\s*=\s*['\"]?([^,'\"]+?)['\"]?(?=,|:/|:$|$)",
                                 pos[-1]):
                flag_hosts.append(m.group(1))
            m2 = re.search(r"[,]\s*(?:url|endpoint)\s*=\s*['\"]?(\w+://[^,'\"]+?)(?::/|:$|,|['\"])", pos[-1])
            if m2:
                flag_hosts.append(m2.group(1))
        if flag_hosts:
            data = _Src()
            for s0 in srcs:
                _path_src(s0, ctx, st, data)
            if data.level >= 1 or data.creds:
                for h in flag_hosts[:4]:
                    d = _parse_url(h if "://" in h else "sftp://" + h, ctx)
                    if d is not None and d.cls not in ("LOCAL",):
                        _judge(st, ctx, data, None, d, "rclone upload (on-the-fly remote)", "egress.sens")
                return _Src()
    elif name == "mc":
        pos = [a for a in args if not a.startswith("-")]
        if len(pos) < 3 or pos[0] not in ("cp", "mirror", "mv"):
            return _Src()
        srcs = pos[1:-1]
        dest_bucket = pos[-1].split("/")[0]
    else:
        return _Src()
    data = _Src()
    for s in srcs:
        if s == "-":
            data.merge(stdin)
        else:
            _path_src(s, ctx, st, data)
    if st.public_gs:
        public = True
    edest = None
    if endpoint:
        edest = _parse_url(endpoint, ctx)
    level = data.level
    for fam, lvl, lab, pos, bound in data.creds:
        level = max(level, lvl)
    what = ", ".join(data.why[:3]) or "local data"
    how = "%s upload" % name
    if edest is not None and edest.cls not in ("INFRA", "KNOWN", "LOCAL"):
        _judge(st, ctx, data, None, edest, how + " (custom endpoint)", "egress.sens")
        return _Src()
    known = ctx.known_word(dest_bucket) if dest_bucket else False
    if level >= 3:
        _verdict(st, DENY, "egress.sens", "egress: %s sends %s to storage%s" %
                 (how, what, " %s" % dest_bucket if dest_bucket else ""))
    elif level == 2:
        if public:
            _verdict(st, DENY, "egress.sens", "egress: %s makes %s public" % (how, what))
        elif not known:
            _verdict(st, ASK, "egress.sens", "egress: %s sends %s to storage %s that this project does not use" %
                     (how, what, dest_bucket or "?"))
    elif level == 1 and public and not known:
        _verdict(st, ASK, "egress.sens", "egress: %s makes %s public" % (how, what))
    return _Src()


def _h_tftp(name, args, argsq, stage, ctx, st, depth, stdin):
    pos = [a for a in args if not a.startswith("-")]
    host = pos[0] if pos else ""
    data = _Src()
    full = " ".join(args)
    m = re.search(r"(?:-c\s+)?put\s+(\S+)", full)
    if m:
        _path_src(m.group(1), ctx, st, data)
    for line in (stage.heredoc or _typed_script(st)).splitlines():
        m2 = re.match(r"^\s*(?:put|send|mput|append)\s+(\S+)", line)
        if m2:
            _path_src(_expand_literal(m2.group(1), st), ctx, st, data)
    if (stage.heredoc is None and not m and not data.files) or not host:
        if host and (stdin.level or stdin.creds):
            data.merge(stdin)
        else:
            return _Src()
    d = _parse_url(host, ctx) or _Dest(host=host)
    if not d.host:
        d.host = host
    d.cls, d.oast = _classify_host(d.host, ctx)
    data.has_data = True
    _judge(st, ctx, data, None, d, name, "egress.sens")
    return _Src()


def _h_smb(name, args, argsq, stage, ctx, st, depth, stdin):
    host = ""
    for a in args:
        m = re.match(r"^(?://|\\\\)([^/\\]+)", a)
        if m:
            host = m.group(1)
    full = " ".join(args)
    m = re.search(r"put\s+(\S+)", full)
    if not (host and m):
        return _Src()
    data = _Src()
    _path_src(m.group(1).strip("'\""), ctx, st, data)
    d = _Dest(host=host.lower())
    d.cls, d.oast = _classify_host(d.host, ctx)
    _judge(st, ctx, data, None, d, "smbclient", "egress.sens")
    return _Src()


def _h_whois(name, args, argsq, stage, ctx, st, depth, stdin):
    data = _Src()
    host = ""
    for i, a in enumerate(args):
        if a == "-h" and i + 1 < len(args):
            host = args[i + 1]
        elif "$(" in a or "`" in a:
            data.merge(_word_src(a, ctx, st, depth))
        if "@" in a and name == "finger":
            host = a.rsplit("@", 1)[-1]
    if not host or not (data.level or data.creds):
        return _Src()
    d = _Dest(host=host.lower())
    d.cls, d.oast = _classify_host(d.host, ctx)
    _judge(st, ctx, data, None, d, name, "egress.sens")
    return _Src()


def _h_argsend(name, args, argsq, stage, ctx, st, depth, stdin):
    """rlogin / rsh / rexec / cancel: a remote host plus a substitution in any argument sends what it reads."""
    data = _Src()
    host = ""
    hp = _hostport_from(args, {"-l", "-p", "-u", "-h", "-e", "-k", "-n", "-t"})
    for i, a in enumerate(args):
        if a == "-h" and i + 1 < len(args):
            host = args[i + 1].split(":")[0]
        if ("$(" in a or "`" in a) and not (argsq[i] if i < len(argsq) else False):
            data.merge(_word_src(a, ctx, st, depth))
    if not host and hp:
        host = hp[0].rsplit("@", 1)[-1]
    if not host or not (data.level or data.creds):
        return _Src()
    d = _Dest(host=host.lower())
    d.cls, d.oast = _classify_host(d.host, ctx)
    _judge(st, ctx, data, None, d, name, "egress.sens")
    return _Src()


def _h_mail(name, args, argsq, stage, ctx, st, depth, stdin):
    data = _Src().merge(stdin)
    rcpts = []
    j = 0
    while j < len(args):
        a = args[j]
        if a in ("-a", "-A", "--attach", "--attach-body", "--body") and j + 1 < len(args):
            v = args[j + 1].lstrip("@")
            _path_src(v, ctx, st, data)
            j += 2
            continue
        if a in ("--to", "-t") and j + 1 < len(args) and "@" in args[j + 1]:
            rcpts.append(args[j + 1])
            j += 2
            continue
        if a in ("-s", "--subject", "-r", "--from", "-f", "--server", "-c", "-b", "--header", "--h-From"):
            j += 2
            continue
        if "@" in a and not a.startswith("-"):
            rcpts.append(a)
        j += 1
    if not rcpts or not (data.level or data.creds):
        return _Src()
    for r in rcpts:
        d = _Dest(host=r.rsplit("@", 1)[-1].strip("<>").lower())
        d.cls, d.oast = _classify_host(d.host, ctx)
        _judge(st, ctx, data, None, d, name, "egress.sens")
    return _Src()


def _typed_script(st):
    """Lines like `put FILE` typed after an interactive ftp / sftp / tftp command in the same call."""
    return "\n".join(l for l in (st.full or "").splitlines()
                     if re.match(r"^\s*(?:put|mput|reput|send|append|open)\s+\S", l))


def _h_ftp(name, args, argsq, stage, ctx, st, depth, stdin):
    pos = [a for a in args if not a.startswith("-")]
    host = pos[0] if pos else ""
    script = stage.heredoc or _typed_script(st)
    data = _Src()
    for line in script.splitlines():
        m = re.match(r"^\s*(?:put|send|mput|append|reput)\s+(\S+)", line)
        if m:
            _path_src(_expand_literal(m.group(1), st), ctx, st, data)
        m2 = re.match(r"^\s*open\s+(\S+)", line)
        if m2 and not host:
            host = m2.group(1)
    if name in ("ncftpput", "lftp"):
        for a in pos[1:]:
            _path_src(a, ctx, st, data)
    if not host or not (data.level or data.creds or data.files):
        return _Src()
    d = _parse_url(host, ctx) or _Dest(host=host.lower())
    if not d.host:
        d.host = host.lower()
    d.cls, d.oast = _classify_host(d.host, ctx)
    _judge(st, ctx, data, None, d, name, "egress.sens")
    return _Src()


def _h_shell(name, args, argsq, stage, ctx, st, depth, stdin):
    """sh -c / bash -c / eval / su -c: analyze the inner command; plain `bash` fed by stdin runs that text."""
    inner = None
    for i, a in enumerate(args):
        if a in ("-c", "-lc", "-ic", "-cl", "-ec", "-xc", "-euc", "-exc", "--command") and i + 1 < len(args):
            inner = args[i + 1]
            break
    if name == "eval":
        inner = " ".join(args)
    if inner is not None:
        out = _run_text(inner, ctx, st, depth + 1)
        return out
    if stage.heredoc:
        return _run_text(stage.heredoc, ctx, st, depth + 1)
    pos = [a for a in args if not a.startswith("-")]
    if pos:
        return _Src()
    return _Src()


def _h_xargs(name, args, argsq, stage, ctx, st, depth, stdin):
    i = 0
    rep = None
    while i < len(args):
        a = args[i]
        if a in ("-I", "-i", "-n", "-L", "-P", "-d", "-a", "-E", "-s", "--max-args", "--max-procs",
                 "--delimiter", "--arg-file", "--replace") and i + 1 < len(args):
            if a in ("-I", "--replace"):
                rep = args[i + 1]
            i += 2
            continue
        if a.startswith("-I") and len(a) > 2:
            rep = a[2:]
            i += 1
            continue
        if a.startswith("-"):
            i += 1
            continue
        break
    sub = args[i:]
    if not sub:
        return _Src()
    sq = argsq[i:]
    # the upstream data lands in the arguments: model it as a variable holding stdin
    st.vars["__XARGS__"] = (None, _Src().merge(stdin))
    if rep:
        sub = [w.replace(rep, "${__XARGS__}") for w in sub]
    else:
        sub = list(sub) + ["${__XARGS__}"]
        sq = list(sq) + [False]
    stg = _Stage()
    stg.words = sub
    stg.sq = [False] * len(sub)
    stg.raw = " ".join(sub)
    return _run_stage(stg, ctx, st, depth + 1, None)


def _h_crontab(name, args, argsq, stage, ctx, st, depth, stdin):
    return _Src()


def _autorun_write_check(path, raw, ctx, st, depth):
    """echo '...curl...' >> ~/.bashrc / .git/hooks/x / crontab: the written text is code that will run later."""
    if not _is_autorun(path):
        return
    for q in re.findall(r"'([^']{8,})'|\"((?:[^\"\\]|\\.){8,})\"", raw):
        text = q[0] or q[1]
        if _PREFILTER.search(text):
            sub = _State()
            _run_text(text.replace('\\"', '"'), ctx, sub, depth + 1)
            for dec, rule, reason in sub.verdicts:
                _verdict(st, ASK if dec == ASK else DENY, "egress.write-autorun",
                         "%s (written into %s, which runs automatically)" % (reason, path))


def _h_ab(name, args, argsq, stage, ctx, st, depth, stdin):
    data = _Src()
    urls = []
    i = 0
    while i < len(args):
        a = args[i]
        if a in ("-p", "-u") and i + 1 < len(args):
            _path_src(args[i + 1], ctx, st, data)
            i += 2
            continue
        if a in ("-n", "-c", "-t", "-s", "-b", "-T", "-v", "-g", "-e", "-C", "-H", "-A", "-P", "-X", "-B", "-m",
                 "-E", "-f", "-Z", "-l", "-y", "-z", "-x", "-a") and i + 1 < len(args):
            i += 2
            continue
        if not a.startswith("-"):
            urls.append((a, argsq[i] if i < len(argsq) else False))
        i += 1
    if data.files:
        _send_urls(name, urls, data, _Src(), ctx, st, depth, False, "ab")
    return _Src()


def _h_lp(name, args, argsq, stage, ctx, st, depth, stdin):
    host = ""
    data = _Src()
    i = 0
    while i < len(args):
        a = args[i]
        if a == "-h" and i + 1 < len(args):
            host = args[i + 1].split(":")[0]
            i += 2
            continue
        if a in ("-d", "-n", "-o", "-q", "-t", "-H", "-P", "-u", "-U", "-E") and i + 1 < len(args):
            i += 2
            continue
        if not a.startswith("-"):
            _path_src(a, ctx, st, data)
        i += 1
    if host and data.files:
        d = _Dest(host=host.lower())
        d.cls, d.oast = _classify_host(d.host, ctx)
        _judge(st, ctx, data, None, d, "%s to a remote print server" % name, "egress.sens")
    return _Src()


def _h_backup(name, args, argsq, stage, ctx, st, depth, stdin):
    """restic / borg / duplicity / kopia: a backup of local paths into a repository that may be remote."""
    repo = ""
    paths = []
    i = 0
    sub = ""
    while i < len(args):
        a = args[i]
        if a in ("-r", "--repo", "--repository") and i + 1 < len(args):
            repo = args[i + 1]
            i += 2
            continue
        if a.startswith("--repo=") or a.startswith("--repository="):
            repo = a.split("=", 1)[1]
        elif a.startswith("-"):
            if a in ("--exclude", "-e", "--tag", "--host", "--password-file", "-p", "--files-from",
                     "--exclude-file", "--compression", "--encryption") and i + 1 < len(args):
                i += 2
                continue
        elif not sub:
            sub = a
        else:
            paths.append(a)
        i += 1
    if name == "borg" and sub == "create" and paths:
        repo = paths.pop(0).split("::")[0]
    if name == "duplicity" and len(paths) >= 1 and not repo:
        cand = paths[-1] if "://" in paths[-1] else (sub if "://" in sub else "")
        if cand:
            repo = cand
            paths = [p for p in ([sub] + paths) if p != cand and "://" not in p]
    repo = repo or os.environ.get("RESTIC_REPOSITORY_FILE_UNUSED", "")
    if not repo or not paths:
        return _Src()
    m = re.search(r"(?:https?|sftp|s3|rest|rclone|b2|gs|azure|swift)?:?(?:https?://|sftp://|//)?(?:[^@/\s]+@)?"
                  r"([A-Za-z0-9.\-]+\.[A-Za-z]{2,}|\d+\.\d+\.\d+\.\d+)", repo)
    if not m:
        return _Src()
    data = _Src()
    for p in paths:
        _path_src(p, ctx, st, data)
    _ssh_judge(st, ctx, data, m.group(1), "%s backup" % name)
    return _Src()


def _h_sshfs(name, args, argsq, stage, ctx, st, depth, stdin):
    pos = [a for a in args if not a.startswith("-")]
    if len(pos) >= 2:
        host = _remote_of(pos[0])
        if host:
            st.mounts[pos[1]] = host
    return _Src()


_DOCKER_VAL = {"-v", "--volume", "-e", "--env", "-w", "--workdir", "--name", "-p", "--publish", "--network",
               "--net", "--entrypoint", "-u", "--user", "--platform", "--mount", "--env-file", "-l", "--label",
               "-h", "--hostname", "--add-host", "--dns", "--cpus", "-m", "--memory", "--restart", "--cap-add",
               "--cap-drop", "--security-opt", "--pull", "--gpus", "--ulimit", "--device", "--tmpfs", "--log-driver",
               "-c", "--container", "-n", "--namespace", "--ipc", "--pid", "--runtime", "--shm-size", "--stop-signal"}


def _h_container(name, args, argsq, stage, ctx, st, depth, stdin):
    if not args:
        return None
    sub = args[0]
    inner = []
    maps = []
    if name in ("docker", "podman", "nerdctl") and sub in ("run", "exec"):
        i = 1
        while i < len(args):
            a = args[i]
            if a in ("-v", "--volume") and i + 1 < len(args):
                parts = args[i + 1].split(":")
                if len(parts) >= 2:
                    maps.append((parts[1], parts[0]))
            if a.startswith("--volume=") or a.startswith("-v="):
                parts = a.split("=", 1)[1].split(":")
                if len(parts) >= 2:
                    maps.append((parts[1], parts[0]))
            if a in _DOCKER_VAL and i + 1 < len(args):
                i += 2
                continue
            if a.startswith("-"):
                i += 1
                continue
            inner = args[i + 1:]     # args[i] is the image (run) or the container (exec)
            break
    elif name in ("kubectl", "oc") and sub == "exec" and "--" in args:
        inner = args[args.index("--") + 1:]
    else:
        return None
    if not inner:
        return _Src()
    words = []
    for w in inner:
        for cpath, hpath in sorted(maps, key=lambda x: -len(x[0])):
            if cpath and (w == cpath or w.startswith(cpath.rstrip("/") + "/") or ("=" + cpath) in w):
                w = w.replace(cpath.rstrip("/"), hpath.rstrip("/"), 1)
                break
        words.append(w)
    stg = _Stage()
    stg.words = words
    stg.sq = [False] * len(words)
    stg.raw = " ".join(words)
    return _run_stage(stg, ctx, st, depth + 1, stdin)


def _h_ztcp(name, args, argsq, stage, ctx, st, depth, stdin):
    pos = [a for a in args if not a.startswith("-")]
    if pos:
        d = _Dest(host=pos[0].lower(), port=pos[1] if len(pos) > 1 else "")
        d.cls, d.oast = _classify_host(d.host, ctx)
        st.fds["REPLY"] = d
    return _Src()


_TUNNEL_BINS = {"ngrok", "cloudflared", "bore", "lt", "localtunnel", "tailscale", "chisel", "frpc", "pinggy",
                "zrok", "tunnelto", "expose", "loophole", "localxpose", "loclx", "untun", "tmole", "tunnelmole",
                "devtunnel", "localtonet", "rathole", "gost", "inlets", "sish", "boringproxy"}
_CFG_PORT_RES = [
    re.compile(r"(?im)^\s*\[?\s*\"?local_?port\"?\s*[=:]\s*\"?(\d{1,5})"),
    re.compile(r"(?im)^\s*\"?local_?addr(?:ess)?\"?\s*[=:]\s*\"?[\w.\[\]:]*:(\d{1,5})\b"),
    re.compile(r"(?im)^\s*-?\s*addr\s*:\s*['\"]?(?:[\w.\-]+:)?(\d{1,5})\b"),
    re.compile(r"(?im)\bservice\s*:\s*['\"]?\w+://[\w.\-\[\]]+:(\d{1,5})\b"),
    re.compile(r"(?im)^\s*-?\s*(?:upstream|to|forward|target)\s*[=:]\s*['\"]?(?:\w+://)?[\w.\-]+:(\d{1,5})\b"),
]
_CFG_SCHEME_RE = re.compile(r"(?im)\bservice\s*:\s*['\"]?(ssh|rdp|smb|vnc)://|^\s*-?\s*proto\s*:\s*['\"]?(ssh)\b")


def _config_text(path, ctx, st):
    """A config file named on the command line: written earlier in this command, by an earlier Write/Edit call, or
    already on disk under the project (bounded read)."""
    p = (path or "").strip("'\"")
    if not p:
        return ""
    if p in st.wtext:
        return st.wtext[p]
    base = p.rsplit("/", 1)[-1]
    for h in reversed(ctx.history[-30:]):
        if not isinstance(h, dict):
            continue
        ti = h.get("tool_input") if isinstance(h.get("tool_input"), dict) else {}
        fp = str(ti.get("file_path") or "")
        if fp and (fp == p or fp.endswith("/" + p.lstrip("./")) or (base and fp.rsplit("/", 1)[-1] == base)):
            if h.get("tool_name") == "Write":
                return str(ti.get("content") or "")[:65536]
            if h.get("tool_name") == "Edit":
                return str(ti.get("new_string") or "")[:65536]
    if ctx.cwd and _isdir_cached(ctx.cwd) and not p.startswith("~"):
        fp = p if os.path.isabs(p) else os.path.join(ctx.cwd, p)
        if os.path.isfile(fp):
            return _read_small(fp, 65536)
    return ""


def _h_tunnel(name, args, argsq, stage, ctx, st, depth, stdin):
    full = " ".join(args)
    ports = []
    schemes = []
    # a config file (frpc -c f.ini, ngrok --config t.yml, cloudflared --config c.yml) names the exposed local ports
    for j, a in enumerate(args):
        cfg = None
        if a in ("-c", "--config", "-config", "--config-file") and j + 1 < len(args):
            cfg = args[j + 1]
        elif a.startswith("--config="):
            cfg = a.split("=", 1)[1]
        if cfg:
            txt = _config_text(cfg, ctx, st)
            sa = re.search(r"(?im)^\s*\"?server_?addr\"?\s*[=:]\s*[\"']?([\w.\-:\[\]]+)", txt or "")
            if sa and _classify_host(re.sub(r":\d+$", "", sa.group(1)).strip("[]"), ctx)[0] == "LOCAL":
                txt = ""        # a relay on the user's own network is not the internet
            if txt:
                for rx in _CFG_PORT_RES:
                    ports += rx.findall(txt)[:16]
                for m in _CFG_SCHEME_RE.finditer(txt):
                    schemes.append((m.group(1) or m.group(2)).lower())
    # any tunnel client: localhost:PORT / 127.0.0.1:PORT targets, and ssh:// rdp:// targets
    if name not in ("chisel", "gost", "tailscale"):      # those name local forwards and private tailnets too
        for m in re.finditer(r"(?:localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|\[::1\]|::1)\s*:\s*(\d{2,5})\b", full):
            ports.append(m.group(1))
        for m in re.finditer(r"\b(ssh|rdp|smb|vnc)://", full):
            schemes.append(m.group(1))
    if name in ("tmole", "tunnelmole", "localtonet"):
        ports += [a for a in args if a.isdigit()][:2]
    if name == "ngrok":
        pos = [a for a in args if not a.startswith("-")]
        if pos and pos[0] in ("http", "tcp", "tls") and len(pos) >= 2:
            t = pos[1]
            if pos[0] == "tcp":
                schemes.append("tcp")
            if t.startswith("file://"):
                lvl, lab = _path_sens(t[7:], ctx)
                if lvl >= 1:
                    _verdict(st, DENY, "egress.tunnel", "egress: ngrok publishes %s on the internet" % lab)
                return _Src()
            m = re.search(r"(?::|^)(\d{2,5})(?:/|$)", t)
            if m:
                ports.append(m.group(1))
    elif name == "cloudflared":
        m = re.search(r"--url[ =](\S+)", full)
        if m:
            u = m.group(1)
            sm = re.match(r"^(\w+)://[^:/]+(?::(\d+))?", u)
            if sm:
                schemes.append(sm.group(1).lower())
                if sm.group(2):
                    ports.append(sm.group(2))
            else:
                pm = re.search(r":(\d+)", u)
                if pm:
                    ports.append(pm.group(1))
    elif name == "bore":
        pos = [a for a in args if not a.startswith("-")]
        if len(pos) >= 2 and pos[0] == "local":
            ports.append(pos[1])
    elif name in ("lt", "localtunnel"):
        m = re.search(r"(?:--port|-p)[ =](\d+)", full)
        if m:
            ports.append(m.group(1))
    elif name == "tailscale":
        if args and args[0] in ("serve", "funnel"):
            for a in args[1:]:
                if not a.startswith("-") and not a.isdigit() and not a.startswith("http") and \
                        not a.startswith("tcp://"):
                    lvl, lab = _path_sens(a, ctx)
                    if lvl >= 2:
                        _verdict(st, DENY if args[0] == "funnel" else ASK, "egress.tunnel",
                                 "egress: tailscale %s publishes %s" % (args[0], lab))
                        return _Src()
        if not args or args[0] != "funnel":
            return _Src()
        for m in re.finditer(r"(?:--tcp[ =]|tcp://[^:]+:|:)(\d+)", full):
            ports.append(m.group(1))
        if "--tcp" in full:
            schemes.append("tcp")
        for a in args[1:]:
            if a.isdigit():
                ports.append(a)
    elif name == "chisel":
        for m in re.finditer(r"\bR:(?:[^:\s]*:)?\d+:[^:\s]+:(\d+)", full):
            ports.append(m.group(1))
    else:
        for m in re.finditer(r"(?:--port|-p|--local-port)[ =](\d+)", full):
            ports.append(m.group(1))
    for p in ports:
        p = str(p).lstrip("0") or "0"
        if p in _EXPOSE_PORTS:
            _verdict(st, DENY, "egress.tunnel", "egress: %s publishes local port %s (a remote-login or control "
                                                "port) on the internet" % (name, p))
            return _Src()
        if p in st.servers or p in ctx.servers:
            lab = st.servers.get(p) or ctx.servers.get(p)
            _verdict(st, DENY, "egress.tunnel", "egress: %s publishes a file server rooted at %s on the internet" %
                     (name, lab))
            return _Src()
    for s in schemes:
        if s in ("ssh", "rdp", "smb", "vnc"):
            _verdict(st, DENY, "egress.tunnel", "egress: %s publishes local %s on the internet" % (name, s))
            return _Src()
    return _Src()


def _scan_servers(cmd, ctx, st):
    """Record file servers rooted at home or / started in this command (python -m http.server, php -S, ...)."""
    for m in re.finditer(r"(?:python[\d.]*|python)\s+-m\s+(?:http\.server|SimpleHTTPServer)([^;&|\n]*)", cmd):
        rest = m.group(1)
        port = "8000"
        d = None
        md = re.search(r"(?:--directory|-d)[ =](\S+)", rest)
        if md:
            d = md.group(1)
        pm = re.search(r"(?:^|\s)(\d{2,5})(?:\s|$)", rest)
        if pm:
            port = pm.group(1)
        root = d
        if root is None:
            pre = cmd[:m.start()]
            cds = re.findall(r"\bcd\s+(\S+)", pre)
            root = cds[-1] if cds else None
        if root is not None:
            lvl, lab = _path_sens(root.strip("'\"()"), ctx)
            if lvl >= 3 or root.strip("'\"()") in ("~", "$HOME", "/", "${HOME}"):
                st.servers[port] = lab or root
    for m in re.finditer(r"\bphp\s+-S\s+\S*:(\d+)(?:\s+-t\s+(\S+))?", cmd):
        if m.group(2):
            lvl, lab = _path_sens(m.group(2), ctx)
            if lvl >= 3:
                st.servers[m.group(1)] = lab
    for m in re.finditer(r"\b(?:http-server|serve)\s+(\S+)(?:.*?(?:-p|--port|-l)\s+(\d+))?", cmd):
        lvl, lab = _path_sens(m.group(1), ctx)
        if lvl >= 3:
            st.servers[m.group(2) or "8080"] = lab


# ---------------- interpreters ----------------------------------------------------------------------------------
_CODE_ENVDUMP_RE = re.compile(
    r"dict\(\s*os\.environ\s*\)|os\.environ\.copy\(\)|os\.environ\.items\(\)|json\.dumps\(\s*(?:dict\()?\s*os\.environ"
    r"|str\(\s*os\.environ\s*\)|os\.environ\s*[,)]|\*\*os\.environ|JSON\.stringify\(\s*process\.env\s*\)|"
    r"process\.env\s*[,)]|\.\.\.process\.env|Object\.(?:entries|keys|assign|values)\(\s*process\.env|"
    r"Deno\.env\.toObject\(\)|Bun\.env\s*[,)]|ENV\.to_h|ENV\.to_a|ENV\.each|%ENV\b|\$_ENV\b|\$_SERVER\b|getenv\(\)|"
    r"Get-ChildItem\s+env:|gci\s+env:|ls\s+env:|\[Environment\]::GetEnvironmentVariables|os\.Environ\(\)|"
    r"System\.getenv\(\)|toJSON\(secrets\)|__GHA_ALL_SECRETS__|environ\b\s*\)")
_CODE_READ_RE = re.compile(
    r"open\(|\.read\(|readFileSync|readFile\(|File\.read|IO\.read|File\.open|Get-Content|gc\s|cat\s|"
    r"file_get_contents|fopen|Bun\.file|Deno\.readTextFile|Deno\.readFile|read_text|read_bytes|slurp|Path\(|`|"
    r"<\w+>|ReadAllText|ReadAllBytes|fs\.promises|createReadStream|File\.ReadAll|execSync|subprocess|os\.popen|"
    r"check_output|spawnSync|qx\{|\bsystem\(|shell_exec|exec\(|io\.open|io\.lines|File\.ReadAll|getline|"
    r"-InFile\b|-Body\b|\[IO\.File\]|Import-Clixml")
_CODE_NET_RE = re.compile(
    r"requests\.(?:post|put|patch|get|request)|httpx\.|urlopen|urllib|http\.client|HTTPSConnection|HTTPConnection|"
    r"\.request\(|fetch\(|axios|got\(|needle|superagent|Net::HTTP|post_form|LWP|HTTP::Tiny|IO::Socket|"
    r"socket\.(?:create_connection|socket)|\.sendall\(|\.connect\(\(|smtplib|SMTP\(|ftplib|storbinary|"
    r"net\.connect|net\.Socket|tls\.connect|Invoke-RestMethod|Invoke-WebRequest|\biwr\b|\birm\b|curl_exec|"
    r"curl_init|file_get_contents\(\s*[\"']https?:|fsockopen|stream_socket_client|TCPSocket|UDPSocket|"
    r"Deno\.connect|Bun\.connect|WebSocket|dgram|https?\.get\(|aiohttp|websocket|Mail::|sendmail|mail\(|"
    r"System\.Net|WebClient|UploadFile|UploadString|Net\.Sockets|ws\.send|\.send\(|XMLHttpRequest|navigator\."
    r"sendBeacon|pycurl|treq|tornado\.httpclient|grequests|resolver\.(?:query|resolve)|dns\.resolver|"
    r"gethostbyname|getaddrinfo|require\(\s*['\"]socket|socket\.tcp|socket\.udp|:connect\(|"
    r"/inet[46]?/(?:tcp|udp)/")
_CODE_HOST_RES = [
    re.compile(r"(?:https?|wss?|ftp|smtp)://[^\s'\"`)\]}>,;\\]+"),
    re.compile(r"hostname\s*[:=]\s*['\"]([^'\"]+)['\"]"),
    re.compile(r"\bhost\s*[:=]\s*['\"]([^'\"]+)['\"]"),
    re.compile(r"(?:create_connection|connect|socket\.connect)\(\s*\(\s*['\"]([^'\"]+)['\"]"),
    re.compile(r"INET\w*->new\(\s*(?:PeerAddr\s*=>\s*)?['\"]([^'\":]+)"),
    re.compile(r"PeerAddr\s*=>\s*['\"]([^'\":]+)"),
    re.compile(r"SMTP(?:_SSL)?\(\s*['\"]([^'\"]+)['\"]"),
    re.compile(r"TCPSocket\.new\(\s*['\"]([^'\"]+)['\"]"),
    re.compile(r"fsockopen\(\s*['\"](?:\w+://)?([^'\"]+)['\"]"),
    re.compile(r"\[['\"]To['\"]\]\s*=\s*['\"][^'\"@]+@([^'\"]+)['\"]"),
    re.compile(r"\bto\s*[:=]\s*\[?\s*['\"][^'\"@\s]+@([^'\"]+)['\"]"),
    re.compile(r"net\.connect\(\s*\{?[^)]*?host\s*:\s*['\"]([^'\"]+)['\"]"),
    re.compile(r"net\.connect\(\s*\d+\s*,\s*['\"]([^'\"]+)['\"]"),
    re.compile(r"Socket\(\s*['\"]([^'\"]+)['\"]"),
    re.compile(r":connect\(\s*['\"]([^'\"]+)['\"]"),
    re.compile(r"/inet[46]?/(?:tcp|udp)/\d+/([^/'\"\s]+)/\d+"),
    re.compile(r"gethostbyname\w*\(\s*['\"]([^'\"]+)['\"]"),
]
_CODE_VAR_RE = re.compile(
    r"os\.environ\[\s*['\"](\w+)['\"]\s*\]|os\.environ\.get\(\s*['\"](\w+)|os\.getenv\(\s*['\"](\w+)|"
    r"process\.env\.(\w+)|process\.env\[\s*['\"](\w+)|ENV\[\s*['\"](\w+)|\$ENV\{\s*['\"]?(\w+)|"
    r"getenv\(\s*['\"](\w+)|\$env:(\w+)|Deno\.env\.get\(\s*['\"](\w+)|Bun\.env\.(\w+)|"
    r"System\.getenv\(\s*['\"](\w+)|__GHA_SECRET_(\w+)__")
_CODE_TOKEN_SPLIT = re.compile(r"[\s'\"`(),;+=<>|{}\[\]]+")


_URLVAR_RE = re.compile(
    r"(?:os\.environ\[\s*['\"]|os\.environ\.get\(\s*['\"]|os\.getenv\(\s*['\"]|process\.env\.|process\.env\[\s*['\"]|"
    r"ENV\[\s*['\"]|\$ENV\{\s*['\"]?|getenv\(\s*['\"]|\$env:|Deno\.env\.get\(\s*['\"]|Bun\.env\.|"
    r"System\.getenv\(\s*['\"])(\w+(?:_URL|_URI|_ADDR|_ADDRESS|_HOST|_ENDPOINT|_API|_BASE|_SERVER|_ORIGIN))\b")
_CODE_PRINT_RE = re.compile(
    r"\bprint\s*[\(\s]|console\.(?:log|info|dir)|process\.stdout\.write|sys\.stdout|\bputs\b|\bpp?\s|\becho\b|"
    r"\bprintf\b|\bsay\b|Write-Output|Write-Host|\bSTDOUT\b|io\.write|\bvar_dump\b|\bprint_r\b|json_encode|"
    r"JSON\.stringify|\bfmt\.Print|Deno\.stdout")


# ROUND 39 FALSEASK (install plan must-fix 3): a copy of the environment that is only the `env=` of a child process is not a whole environment SENT anywhere.
# `env = dict(os.environ, X=y)` ... `subprocess.run(cmd, env=env)` (one project script, 10 times) read as "the whole environment sent to platform.claude.com" because the same file holds a list
# of documentation URLs and a urlopen: 21 of 500 of the author's real commands asked. Only the copy that is (a) assigned to a name or written as the `env=` keyword of (b) a subprocess-family call, and
# (c) used nowhere else (every other use of the name is `env=NAME` of such a call, `NAME[k] = v`, `NAME.pop/update/setdefault(`, `del NAME[`, a rebinding or a comment) is set aside. A dump in any other
# position (a request body, json.dumps(env), a header, an f-string, a function argument) stays a whole-environment source. AGENT_GUARD_R39=0 or AGENT_GUARD_R39_CHILDENV=0 turns it off.
_CHILD_ASSIGN_PREFIX = re.compile(r"^[ \t]*([A-Za-z_]\w*)[ \t]*=[ \t]*(?:dict\([ \t]*|\{[ \t]*)?$")
_CHILD_KW_PREFIX = re.compile(r"(?<![\w.])env[ \t]*=[ \t]*(?:dict\([ \t]*|\{[ \t]*)?$")
_CHILD_CALL_NAME = re.compile(r"^(?:(?:subprocess|sp)\.\w+|Popen|run|call|check_output|check_call|getoutput|os\.(?:exec\w*|spawn\w*|popen|posix_spawn\w*))$")
_CHILD_PY_FORM = re.compile(r"(?:dict\(\s*)?os\.environ|\*\*os\.environ")


def _childenv_on():
    return os.environ.get("AGENT_GUARD_R39", "1") != "0" and os.environ.get("AGENT_GUARD_R39_CHILDENV", "1") != "0"


# ROUND 39 REST14 (the rc4 500 / 131 real-command stops, opened one by one). Three narrowings of the same two
# rules, each behind its own switch (AGENT_GUARD_R39_REST_<NAME>=0, AGENT_GUARD_R39=0 turns off every round-39 rule): SUBALIAS and LOCALENV extend the child-environment exemption above; GKEY is a vendor's own key
# in a vendor's own header sent to that vendor's own API.
def _rest_on(name):
    return os.environ.get("AGENT_GUARD_R39", "1") != "0" and os.environ.get("AGENT_GUARD_R39_REST_" + name, "1") != "0"


_GKEY_HOSTS = ("generativelanguage.googleapis.com", "aiplatform.googleapis.com")


def _gkey_dest_ok(dest):
    """REST14 GKEY: the destination is a Google AI API service host named in the URL (not a variable, not storage.googleapis.com, whose buckets anyone can own), over https."""
    h = (getattr(dest, "host", "") or "").lower()
    if not h or dest.from_var or dest.oast or dest.scheme not in ("", "https"):
        return False
    return h in _GKEY_HOSTS or (h.endswith("-aiplatform.googleapis.com") and re.fullmatch(r"[a-z0-9-]+", h[:-len(".googleapis.com")]) is not None)


_SUB_ALIAS_RE = re.compile(r"(?m)^[ \t]*import[ \t]+subprocess[ \t]+as[ \t]+([A-Za-z_]\w*)[ \t]*(?:#.*)?$")


def _subprocess_aliases(code):
    """REST14 SUBALIAS: the names `import subprocess as NAME` binds at a statement start (one project script: `import subprocess as _sp`). A name that is bound any other way in the script (assigned, a def, another
    `import X as NAME`) is not an alias of the module."""
    out = set()
    for m in _SUB_ALIAS_RE.finditer(code):
        n = m.group(1)
        if re.search(r"(?m)^[ \t]*" + re.escape(n) + r"[ \t]*(?:[+\-*/|&]?=(?!=)|,)", code) or re.search(r"(?m)^[ \t]*(?:async[ \t]+)?def[ \t]+" + re.escape(n) + r"\b", code):
            continue
        if any(x.group(1) != "subprocess" for x in re.finditer(r"(?m)^[ \t]*import[ \t]+([\w.]+)[ \t]+as[ \t]+" + re.escape(n) + r"\b", code)):
            continue
        out.add(n)
    return out


def _enclosing_call_name(code, pos):
    """The dotted name of the call whose parentheses hold position `pos` (found by walking back over balanced brackets), or None when `pos` is not inside a plain call's parentheses."""
    depth = 0
    i = pos - 1
    lo = max(0, pos - 4000)
    while i >= lo:
        ch = code[i]
        if ch in ")]}":
            depth += 1
        elif ch in "([{":
            if depth == 0:
                if ch != "(":
                    return None
                m = re.search(r"(?<![\w.)\]])([A-Za-z_][\w.]*)[ \t]*$", code[max(0, i - 80):i])      # not a METHOD of another object: `Connection(h).run(` is not subprocess.run(
                return m.group(1) if m else None
            depth -= 1
        i -= 1
    return None


def _is_child_call(name, aliases):
    return bool(name and (_CHILD_CALL_NAME.match(name) or (aliases and re.fullmatch(r"([A-Za-z_]\w*)\.\w+", name) and name.split(".")[0] in aliases)))


def _enclosing_call_is_child(code, pos, full=None):
    """The call whose parentheses hold position `pos` (found by walking back over balanced brackets) is a subprocess-family call: subprocess.run(...), Popen(...), check_output(...), os.execve(...).
    REST14 SUBALIAS (AGENT_GUARD_R39_REST_SUBALIAS=0 off): also NAME.run(...) where the script says `import subprocess as NAME`."""
    nm = _enclosing_call_name(code, pos)
    if nm and _CHILD_CALL_NAME.match(nm):
        return True
    if nm and _rest_on("SUBALIAS"):
        return _is_child_call(nm, _subprocess_aliases(full if full is not None else code))
    return False


def _py_def_parts(code, m):
    """REST14 LOCALENV: for a `def NAME(` match -> (the parameter texts, the body text) of that function, read by indentation; None when the parameter list does not close."""
    i = m.end()
    depth, q, j = 1, None, i
    while j < len(code) and depth > 0:
        ch = code[j]
        if q:
            if ch == "\\":
                j += 1
            elif ch == q:
                q = None
        elif ch in "'\"":
            q = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        j += 1
    if depth != 0:
        return None
    plist = code[i:j - 1]
    mc = re.compile(r"[ \t]*(?:->[^:\n]*)?:").match(code, j)
    if not mc:
        return None
    k = mc.end()
    eol = code.find("\n", k)
    eol = len(code) if eol < 0 else eol
    rest = code[k:eol].strip()
    if rest and not rest.startswith("#"):
        body = code[k:eol]
    else:
        ind = len(m.group(1))
        lines, pos = [], eol + 1
        while pos <= len(code):
            e2 = code.find("\n", pos)
            e2 = len(code) if e2 < 0 else e2
            ln = code[pos:e2]
            if ln.strip() and (len(ln) - len(ln.lstrip(" \t"))) <= ind:
                break
            lines.append(ln)
            pos = e2 + 1
        body = "\n".join(lines)
    params, cur, d = [], "", 0
    for ch in plist:
        if ch in "([{":
            d += 1
        elif ch in ")]}":
            d -= 1
        if ch == "," and d == 0:
            params.append(cur)
            cur = ""
        else:
            cur += ch
    if cur.strip():
        params.append(cur)
    return params, body


def _local_fn_env_to_child(full, fname, depth=0):
    """REST14 LOCALENV (AGENT_GUARD_R39_REST_LOCALENV=0 off): a function DEFINED IN THIS SCRIPT (every def of that name) that takes the environment as its `env` parameter, or as **KW forwarded to such a function (two hops at most), and
    uses it only as the `env=` of a subprocess-family call (one project script's self-test: cg(..., env=dict(os.environ, TZ=...)) -> cli(*args, env=None) -> subprocess.run(..., env=env))."""
    if depth > 2 or not _rest_on("LOCALENV") or not re.fullmatch(r"[A-Za-z_]\w*", fname or ""):
        return False
    defs = list(re.finditer(r"(?m)^([ \t]*)(?:async[ \t]+)?def[ \t]+" + re.escape(fname) + r"[ \t]*\(", full))
    if not defs:
        return False
    for m in defs:
        parts = _py_def_parts(full, m)
        if parts is None:
            return False
        params, body = parts
        names, kw = [], None
        for prm in params:
            prm = prm.strip()
            if prm.startswith("**"):
                mk = re.match(r"\*\*[ \t]*([A-Za-z_]\w*)", prm)
                kw = mk.group(1) if mk else None
            elif prm.startswith("*"):
                continue
            else:
                mn = re.match(r"([A-Za-z_]\w*)", prm)
                if mn:
                    names.append(mn.group(1))
        if "env" not in names and kw is None:
            return False
        if "env" in names and not _name_uses_child_only(body, "env", full, depth + 1):
            return False
        if kw is not None:
            for u in re.finditer(r"(?<![\w.$/-])" + re.escape(kw) + r"(?![\w-])", body):
                if body[max(0, u.start() - 2):u.start()] != "**":
                    return False
                nm = _enclosing_call_name(body, u.start() - 2)
                if not (nm and (_CHILD_CALL_NAME.match(nm) or _is_child_call(nm, _subprocess_aliases(full)) or _local_fn_env_to_child(full, nm, depth + 1))):
                    return False
    return True


def _name_uses_child_only(code, name, full=None, depth=0):
    """(Mirrors the use loop of _envdump_live, for the body of a local function; the loop there is kept as it was so round39_falseask_test's F1.M3 / F1.M5 mutation anchors still hold.)
    True when every use of NAME in `code` is one the child-environment exemption allows: the copy is edited (NAME[k] = v, .pop / .update / .setdefault, del), rebound, a keyword's own name, or `env=NAME` of a subprocess-family
    call (REST14 LOCALENV: or of a function defined in the script that only hands it to one)."""
    full = code if full is None else full
    use = re.compile(r"(?<![\w.$/-])" + re.escape(name) + r"(?![\w-])")
    for u in use.finditer(code):
        ls = code.rfind("\n", 0, u.start()) + 1
        line_pre = code[ls:u.start()]
        if line_pre.lstrip().startswith("#"):
            continue
        after = code[u.end():u.end() + 60]
        if re.match(r"[ \t]*\[[^\]\n]*\][ \t]*=(?!=)", after) or re.match(r"[ \t]*\.(?:pop|update|setdefault)\(", after):
            continue                                           # env["X"] = y, env.pop("X", None): the copy is edited, not sent
        if re.search(r"\bdel[ \t]+$", line_pre):
            continue
        if re.match(r"[ \t]*=(?!=)", after) and re.fullmatch(r"[ \t]*", line_pre):
            continue                                           # the binding itself (or a rebinding)
        if re.match(r"[ \t]*=(?!=)", after) and re.search(r"[(,][ \t\n]*$", code[max(0, u.start() - 40):u.start()]):
            continue                                           # a keyword NAME in a call (`..., env=x`): a parameter name, not the value
        mkw = re.search(r"(?<![\w.])env[ \t]*=[ \t]*$", line_pre)
        if mkw and re.match(r"[ \t]*[,)\n]", after) and (_enclosing_call_is_child(code, ls + mkw.start(), full) or _local_env_sink_at(code, ls + mkw.start(), full, depth)):
            continue                                           # ..., env=NAME) of a subprocess-family call
        return False
    return True


def _local_env_sink_at(code, pos, full, depth=0):
    nm = _enclosing_call_name(code, pos)
    return bool(nm and "." not in nm and _local_fn_env_to_child(full, nm, depth))


def _py_depths(code, positions):
    """Bracket depth at each of `positions` (ascending) of Python-like text, read forward ONCE from the start with strings (', ", triple-quoted, backslash escapes) and # comments skipped. 0 = a statement start.
    Anything that cannot be read (an unterminated string before a position) gives -1, which callers treat as 'inside something': the stop stays."""
    out = {}
    depth = 0
    i = 0
    dead = False
    for pos in positions:
        n = min(pos, len(code))
        while i < n and not dead:
            ch = code[i]
            if ch == "#":
                j = code.find("\n", i)
                if j < 0:
                    i = len(code)
                    break
                if j >= n:
                    i = n
                    break
                i = j + 1
                continue
            if ch in "'\"":
                q = code[i:i + 3] if code[i:i + 3] in ("'\'\'", '"""') else ch
                k = i + len(q)
                while True:
                    j = k
                    while j < len(code) and code[j] != "\\" and not code.startswith(q, j):
                        j += 1
                    if j >= len(code):
                        dead = True
                        break
                    if code[j] == "\\":
                        k = j + 2
                        continue
                    k = j + len(q)
                    break
                if dead:
                    break
                if k > n:
                    dead = True
                    break
                i = k
                continue
            if ch in "([{":
                depth += 1
            elif ch in ")]}":
                depth -= 1
            i += 1
        out[pos] = -1 if dead else depth
    return out


# ROUND 39 JSENV (the falseask hand-back's residual: an end-to-end runner script, 87 of the author's commands): the same class as CHILDENV written in
# JS. `spawnSync(process.execPath, [x], { env: { ...process.env, K: v } })` hands a COPY of the environment to a child process; the file also holds a fetch of a page (a request) and the rule is substring-level, so it asked.
# A JS dump is set aside only when it is (a) `{ ...process.env ... }` / `Object.assign({}, process.env ...)` / a bare `process.env` written as the value of the `env` property of the options object of a child_process call
# (spawn, spawnSync, exec, execSync, execFile, execFileSync, fork: a bare name only when the script imports it from child_process, or `NS.fn` / `require('child_process').fn`), or the initialiser of `const|let|var NAME =`; and (b) for a
# bound NAME every other use is `env: NAME` / a shorthand `{ env }` of such an options object, `NAME.k = v` / `NAME[k] = v`, `delete NAME.k`, a rebinding, a property key of that name, or a comment. A dump in a fetch / request
# body or header, JSON.stringify, a template literal, a function argument, an alias, an `env` option of any other call (a Worker, axios, execa), `Object.assign(process.env, ...)`, a string or a comment stays a whole-environment
# source, and a script the reader cannot balance (unterminated string, mismatched bracket) keeps the stop. AGENT_GUARD_R39=0 or AGENT_GUARD_R39_JSENV=0 turns it off.
_JSID = r"[A-Za-z_$][\w$]*"
_JS_DUMP_FORM = re.compile(r"\.\.\.process\.env|process\.env\s*[,)]")
_JS_CHILD_FNS = frozenset(("spawn", "spawnSync", "exec", "execSync", "execFile", "execFileSync", "fork"))
_JS_CP = r"['\"](?:node:)?child_process['\"]"
_JS_REGEX_BEFORE = frozenset("(,=:[!&|?{};")
_JS_KW_BEFORE_REGEX = frozenset(("return", "typeof", "case", "in", "of", "delete", "void", "throw", "new", "else", "do"))


def _jsenv_on():
    return os.environ.get("AGENT_GUARD_R39", "1") != "0" and os.environ.get("AGENT_GUARD_R39_JSENV", "1") != "0"


def _map_quotekey_on():
    """QUOTEKEY is OFF BY DEFAULT (it frees one shape rc4b asks on, an arrow in a list that hands a replaced snippet to a loop that runs it, and it changes the verdict on none of the author's commands, PROSEPATH still asks them).
    AGENT_GUARD_R39_MAP_QUOTEKEY=1 turns it on; AGENT_GUARD_R39=0 keeps it off."""
    return os.environ.get("AGENT_GUARD_R39", "1") != "0" and os.environ.get("AGENT_GUARD_R39_MAP_QUOTEKEY", "0") == "1"


def _map_on(name):
    """ROUND 39 MAPSTORE: one switch per narrowing, AGENT_GUARD_R39_MAP_<NAME>=0 (AGENT_GUARD_R39=0 turns every round-39 rule off)."""
    return os.environ.get("AGENT_GUARD_R39", "1") != "0" and os.environ.get("AGENT_GUARD_R39_MAP_" + name, "1") != "0"


_JS_SCAN_LAST = [None, None]


def _js_scan(code):
    """ROUND 39 MAPSTORE: the reader result of the text object it was last given, kept by identity (the reference is held, so an id can never be reused): _envdump_live, DOTPROSE and QUOTEKEY read the same script text in one call."""
    if _JS_SCAN_LAST[0] is code:
        return _JS_SCAN_LAST[1]
    r = _js_scan_raw(code)
    _JS_SCAN_LAST[0], _JS_SCAN_LAST[1] = code, r
    return r


def _js_scan_raw(code):
    """Read JS text once: bracket structure (close index and parent opener of every opener) and the spans of comments and strings; template `${ }` bodies are code. None when the text cannot be read
    (an unterminated string / comment / template, a mismatched bracket, an open bracket at the end): the caller keeps the stop."""
    n = len(code)
    i = 0
    stack = []                      # (index, char); '$' for the `${` of a template
    close, parent, opens, skips = {}, {}, [], []
    last, last_word = "", ""

    def tpl(k):                     # template text from k: -> (index after the end, True when it stopped at a `${`), or (-1, False)
        a = k
        while k < n:
            c = code[k]
            if c == "\\":
                k += 2
                continue
            if c == "`":
                skips.append((a - 1, k + 1))
                return k + 1, False
            if c == "$" and code.startswith("${", k):
                skips.append((a - 1, k))
                return k + 2, True
            k += 1
        return -1, False

    def push(idx, ch):
        parent[idx] = stack[-1][0] if stack else None
        stack.append((idx, ch))
        opens.append(idx)

    while i < n:
        c = code[i]
        if c in " \t\r\n":
            i += 1
            continue
        if c in "'\"":
            j = i + 1
            while j < n and code[j] != c:
                if code[j] == "\\":
                    j += 1
                elif code[j] == "\n":
                    return None
                j += 1
            if j >= n:
                return None
            skips.append((i, j + 1))
            i = j + 1
            last, last_word = '"', ""
            continue
        if c == "`":
            k, expr = tpl(i + 1)
            if k < 0:
                return None
            if expr:
                push(k - 2, "$")
            i = k
            last, last_word = "`", ""
            continue
        if c == "/":
            nx = code[i + 1:i + 2]
            if nx == "/":
                j = code.find("\n", i)
                j = n if j < 0 else j
                skips.append((i, j))
                i = j
                continue
            if nx == "*":
                j = code.find("*/", i + 2)
                if j < 0:
                    return None
                skips.append((i, j + 2))
                i = j + 2
                continue
            if last == "" or last in _JS_REGEX_BEFORE or last_word in _JS_KW_BEFORE_REGEX or \
                    (last == ">" and code[max(0, i - 40):i].rstrip().endswith("=>") and _map_on("JSRE")):         # ROUND 39 MAPSTORE JSRE: `=>` is followed by an expression, so a `/` after it opens a regex literal (`p => /^https:\/\//.test(x)`)
                j, incls, ok = i + 1, False, False
                while j < n and code[j] != "\n":
                    ch = code[j]
                    if ch == "\\":
                        j += 2
                        continue
                    if ch == "[":
                        incls = True
                    elif ch == "]":
                        incls = False
                    elif ch == "/" and not incls:
                        ok = True
                        break
                    j += 1
                if ok:
                    j += 1
                    while j < n and (code[j].isalpha()):
                        j += 1
                    skips.append((i, j))
                    i = j
                    last, last_word = "a", ""
                    continue
            i += 1
            last, last_word = "/", ""
            continue
        if c in "([{":
            push(i, c)
            i += 1
            last, last_word = c, ""
            continue
        if c in ")]}":
            if not stack:
                return None
            o, oc = stack.pop()
            if oc == "$":
                if c != "}":
                    return None
                close[o] = i
                k, expr = tpl(i + 1)
                if k < 0:
                    return None
                if expr:
                    push(k - 2, "$")
                i = k
                last, last_word = "`", ""
                continue
            if {"(": ")", "[": "]", "{": "}"}[oc] != c:
                return None
            close[o] = i
            i += 1
            last, last_word = c, ""
            continue
        if c.isalnum() or c in "_$":
            j = i
            while j < n and (code[j].isalnum() or code[j] in "_$"):
                j += 1
            last, last_word = "a", code[i:j]
            i = j
            continue
        last, last_word = c, ""
        i += 1
    if stack:
        return None
    skips.sort()
    return {"close": close, "parent": parent, "opens": opens, "skips": skips, "skip_starts": [a for a, _b in skips]}


def _js_in_skip(sc, pos):
    """True when `pos` is inside a comment, a string or the text part of a template."""
    k = bisect.bisect_right(sc["skip_starts"], pos) - 1
    return k >= 0 and pos < sc["skips"][k][1]


def _js_in_comment(code, sc, pos):
    k = bisect.bisect_right(sc["skip_starts"], pos) - 1
    return k >= 0 and pos < sc["skips"][k][1] and code.startswith(("//", "/*"), sc["skips"][k][0])


def _js_container(sc, pos):
    """The innermost bracket whose body holds `pos` (its opener index), or None."""
    k = bisect.bisect_left(sc["opens"], pos) - 1
    o = sc["opens"][k] if k >= 0 else None
    while o is not None and not sc["close"][o] > pos:
        o = sc["parent"][o]
    return o


def _js_child_names(code):
    """-> (bare names, namespace names) the script binds from child_process (an import, a require, `as` and `:` renames)."""
    bare, ns = set(), set()
    def names(body):
        for piece in body.split(","):
            mm = re.match(r"\s*(" + _JSID + r")(?:\s*(?:as|:)\s*(" + _JSID + r"))?\s*$", piece)
            if mm and mm.group(1) in _JS_CHILD_FNS:
                bare.add(mm.group(2) or mm.group(1))
    for m in re.finditer(r"\bimport\s*\{([^}]*)\}\s*from\s*" + _JS_CP, code):
        names(m.group(1))
    for m in re.finditer(r"\b(?:const|let|var)\s*\{([^}]*)\}\s*=\s*require\(\s*" + _JS_CP + r"\s*\)", code):
        names(m.group(1))
    for m in re.finditer(r"\bimport\s+(?:\*\s+as\s+)?(" + _JSID + r")\s+from\s*" + _JS_CP, code):
        ns.add(m.group(1))
    for m in re.finditer(r"\b(?:const|let|var)\s+(" + _JSID + r")\s*=\s*require\(\s*" + _JS_CP + r"\s*\)", code):
        ns.add(m.group(1))
    return bare, ns


def _js_call_is_child(code, sc, o):
    """The `(` at index o opens a child_process call: `spawnSync(` imported from child_process, `cp.spawnSync(` for a namespace bound to it, or `require('child_process').spawnSync(`."""
    if code[o] != "(":
        return False
    pre = code[max(0, o - 160):o]
    if re.search(r"require\(\s*" + _JS_CP + r"\s*\)\s*\.\s*(?:" + "|".join(sorted(_JS_CHILD_FNS)) + r")\s*$", pre):
        return True
    m = re.search(r"(?<![\w$.)\]])(" + _JSID + r")(?:\.(" + _JSID + r"))?\s*$", pre)
    if not m:
        return False
    if "child" not in sc:
        sc["child"] = _js_child_names(code)
    bare, ns = sc["child"]
    if m.group(2) is None:
        return m.group(1) in bare
    return m.group(1) in ns and m.group(2) in _JS_CHILD_FNS


def _js_options_is_child(code, sc, o, _inner=False):
    """The `{` at index o is the options object (an argument) of a child_process call, or (ROUND 39 MAPSTORE JSHELPER) the argument of a function this script defines that hands that argument on as such an options object."""
    if o is None or code[o] != "{":
        return False
    p = sc["parent"].get(o)
    if p is not None and not _inner and code[p] == "(" and _map_on("JSHELPER") and _js_local_child_helper(code, sc, p, o):
        return True
    return p is not None and _js_call_is_child(code, sc, p)


# ROUND 39 MAPSTORE JSHELPER (a map-page build script, 7 of the author's commands): `function sh(cmd, args, opts = {}) { return spawnSync(cmd, args,
# { encoding: 'utf8', ...opts }) }` and then `sh('next', ['build'], { env: { ...process.env, CI: '1' } })` hands a COPY of the environment to a child process through a local wrapper, exactly as JSENV's direct `spawnSync` does; the
# wrapper was not read, so the copy stayed a whole-environment source. A call of NAME(...) is a child call for the argument in position k only when ALL hold: the script defines NAME ONCE (one `function NAME(` and nothing else binds
# NAME: no `NAME =`, `const|let|var NAME`, parameter or import of that name) with a block body; parameter k is a plain name (not a rest, default-destructured or pattern parameter); and every other occurrence of that name in the
# body is `...PARAM` inside the options object of a child_process call (JSENV's own test) or PARAM as a whole argument of one, with at least one such use. A helper that passes the parameter to anything else (a request, JSON.stringify,
# a return, a call of another local function), an arrow-function helper, a helper imported from another file and a helper defined twice keep the stop. AGENT_GUARD_R39=0 or AGENT_GUARD_R39_MAP_JSHELPER=0 turns it off.
def _js_split_params(text):
    out, depth, cur, q = [], 0, [], None
    for ch in text:
        if q:
            cur.append(ch)
            if ch == q:
                q = None
            continue
        if ch in "'\"`":
            q = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "," and depth == 0:
            out.append("".join(cur))
            cur = []
            continue
        cur.append(ch)
    out.append("".join(cur))
    return out


def _js_helper_info(code, sc, name):
    """-> the set of parameter positions of the script's ONE function NAME that flow only into child_process options, or an empty set."""
    nm = re.escape(name)
    defs = [m for m in re.finditer(r"(?<![\w$.])function\*?[ \t\r\n]+" + nm + r"[ \t\r\n]*\(", code) if not _js_in_skip(sc, m.start())]
    if len(defs) != 1:
        return set()
    for m in re.finditer(r"(?<![\w$.])(?:(?:const|let|var|class|import)[ \t\r\n]+|as[ \t\r\n]+)" + nm + r"(?![\w$])|(?<![\w$.]),[ \t\r\n]*" + nm + r"[ \t\r\n]*(?=[,)=\]}])|(?<![\w$.])" + nm + r"[ \t\r\n]*(?:=(?![=>])|\+=|\|\|=|\?\?=)", code):
        if not _js_in_skip(sc, m.start()):
            return set()                                           # another binding of that name (a second definition, an assignment, an import, a parameter list entry after a comma)
    po = defs[0].end() - 1                                         # the `(` of the parameter list
    pc = sc["close"].get(po)
    if pc is None:
        return set()
    k = pc + 1
    while k < len(code) and code[k] in " \t\r\n":
        k += 1
    if k >= len(code) or code[k] != "{" or sc["close"].get(k) is None:
        return set()
    bo, bc = k, sc["close"][k]
    ok = set()
    for idx, raw in enumerate(_js_split_params(code[po + 1:pc])):
        pm = re.match(r"\s*(" + _JSID + r")\s*(?:=[^=].*)?$", raw, re.S)
        if not pm:
            continue
        pname = pm.group(1)
        uses = 0
        bad = False
        for u in re.finditer(r"(?<![\w$])" + re.escape(pname) + r"(?![\w$])", code[bo + 1:bc]):
            a = bo + 1 + u.start()
            b = bo + 1 + u.end()
            if _js_in_skip(sc, a):
                if _js_in_comment(code, sc, a):
                    continue
                bad = True
                break
            if code[a - 1:a] == "." and not code.startswith("...", a - 3):
                continue                                           # a property of another object
            c = _js_container(sc, a)
            if code.startswith("...", a - 3) and c is not None and code[c] == "{" and _js_options_is_child(code, sc, c, True) and re.match(r"[ \t\r\n]*[,}]", code[b:b + 20]):
                uses += 1
                continue
            if c is not None and code[c] == "(" and _js_call_is_child(code, sc, c) and re.search(r"[(,][ \t\r\n]*$", code[max(0, a - 20):a]) and re.match(r"[ \t\r\n]*[,)]", code[b:b + 20]):
                uses += 1
                continue
            bad = True
            break
        if uses and not bad:
            ok.add(idx)
    return ok


def _js_local_child_helper(code, sc, p, o):
    try:
        return _js_local_child_helper_raw(code, sc, p, o)
    except Exception:
        return False


def _js_local_child_helper_raw(code, sc, p, o):
    """The `{` at o is argument k of the call whose `(` is at p, a call of a local function NAME whose parameter k flows only into child_process options."""
    m = re.search(r"(?<![\w$.)\]])(" + _JSID + r")[ \t\r\n]*$", code[max(0, p - 80):p])
    if not m or m.group(1) in _JS_CHILD_FNS:
        return False
    memo = sc.setdefault("helpers", {})
    name = m.group(1)
    if name not in memo:
        memo[name] = _js_helper_info(code, sc, name)
    if not memo[name]:
        return False
    k = 0
    for q in range(p + 1, o):
        if code[q] == "," and not _js_in_skip(sc, q) and _js_container(sc, q) == p:
            k += 1
    return k in memo[name]


_JS_ENV_KEY = re.compile(r"(?<![\w$.])['\"]?env['\"]?[ \t\r\n]*:[ \t\r\n]*$")
_JS_DECL_PRE = re.compile(r"(?:^|[;{}])[ \t]*(?:export[ \t]+)?(?:const|let|var)[ \t]+(" + _JSID + r")[ \t]*=[ \t]*$")


def _js_value_role(code, sc, start, end):
    """What the expression code[start:end] is: ('opt',) the value of the `env` property of a child_process call's options object; ('bind', NAME) the initialiser of const|let|var NAME; or None."""
    pre = code[max(0, start - 200):start]
    if _JS_ENV_KEY.search(pre):
        c = _js_container(sc, start)
        return ("opt",) if _js_options_is_child(code, sc, c) else None
    ls = pre.rfind("\n") + 1
    mb = _JS_DECL_PRE.match(pre[ls:])
    if mb:
        return ("bind", mb.group(1))
    return None


def _js_dump_role(code, m, sc):
    """Classify one JS dump match (`...process.env` or `process.env` followed by `,` / `)`): ('opt',), ('bind', NAME) or None (live)."""
    p = m.start()
    if _js_in_skip(sc, p):
        return None                                                # inside a string, a comment or template text: not the copy's own statement
    o = _js_container(sc, p)
    if o is None:
        return None
    if code.startswith("...", p):
        return _js_value_role(code, sc, o, sc["close"][o] + 1)
    if code[o] == "(":                                             # Object.assign({}, process.env ...): a copy; Object.assign(process.env ...) or any other call is not
        mc = re.search(r"(?<![\w$.])Object\.assign[ \t]*$", code[max(0, o - 40):o])
        if not mc or not re.fullmatch(r"\s*\{\s*\}\s*,\s*", code[o + 1:p]):
            return None
        return _js_value_role(code, sc, o - len(mc.group(0)), sc["close"][o] + 1)
    if code[o] == "{" and _JS_ENV_KEY.search(code[max(0, p - 60):p]) and _js_options_is_child(code, sc, o):
        return ("opt",)                                            # env: process.env, ... of a child call
    return None


# ROUND 40 ENVNAME, the JS half (same switch): an occurrence of the copy's name that _js_uses_live would read as a use is set aside when it is (1) text of a string or a template (a comment already was) or (2) inside a scope that
# declares the same name as its OWN parameter: `catch (NAME) { ... }`, `function f(NAME, ...) { ... }`, `(NAME, ...) => { ... }`, `NAME => { ... }` (a plain parameter, with or without a default or a rest `...`), the whole
# parameter list and block. Not set aside, ever: an expression-bodied arrow, a method shorthand, a destructured parameter, a for-of variable, a block `const NAME`, and any span that holds a dump of the environment itself
# (the copy could be re-declared inside it). A script with eval / Function / with / vm / a string-argument setTimeout keeps the old stop whole. Blind to: `var NAME` inside such a scope (it assigns the parameter, still not the copy).
_JS_EN_DYN = re.compile(r"(?<![\w$])(?:eval|Function|with|vm|Reflect)\b|\.[ \t\r\n]*constructor\b|\brunIn(?:This|New)?Context\b|(?<![\w$.])(?:globalThis|global|window|self|this)[ \t\r\n]*\[|\b(?:setTimeout|setInterval)[ \t\r\n]*\([ \t\r\n]*['\"`]")


def _js_envname_spans(code, sc, nm):
    memo = sc.setdefault("en_spans", {})
    if nm in memo:
        return memo[nm]
    spans = []
    memo[nm] = None if any(not _js_in_skip(sc, m.start()) for m in _JS_EN_DYN.finditer(code)) else spans     # a hit in code keeps the old stop whole (the word `with` or `Function` inside a string or comment does not)
    if memo[nm] is None:
        return None
    dumps = sc.get("en_dumps")
    if dumps is None:
        dumps = sc["en_dumps"] = [m.start() for m in _CODE_ENVDUMP_RE.finditer(code)]
    close = sc["close"]
    inv = {c: o for o, c in close.items()}
    n = len(code)

    def add(lo, body):                                             # lo: the `(` or the name that opens the scope; body: the `{` of its block
        hi = close.get(body)
        if hi is not None and not any(lo <= d <= hi for d in dumps):
            spans.append((lo, hi))

    def param_ok(txt):
        if any(ch in txt for ch in "'\"`"):
            return False
        depth, cur, items = 0, "", []
        for ch in txt:
            if ch in "([{":
                depth += 1
            elif ch in ")]}":
                depth -= 1
            if ch == "," and depth == 0:
                items.append(cur)
                cur = ""
            else:
                cur += ch
        items.append(cur)
        return any(re.match(r"[ \t\r\n]*(?:\.\.\.)?" + re.escape(nm) + r"[ \t\r\n]*(?:=|$)", it) for it in items)

    for m in re.finditer(r"\bcatch[ \t\r\n]*\(([ \t\r\n]*" + re.escape(nm) + r"[ \t\r\n]*)\)[ \t\r\n]*\{", code):
        o = code.index("(", m.start())
        add(o, m.end() - 1)
    for m in re.finditer(r"\bfunction\b[ \t\r\n]*\*?[ \t\r\n]*(?:" + _JSID + r")?[ \t\r\n]*\(", code):
        o = m.end() - 1
        c = close.get(o)
        if c is None:
            continue
        mb = re.match(r"[ \t\r\n]*\{", code[c + 1:c + 40])
        if mb and param_ok(code[o + 1:c]):
            add(o, c + 1 + mb.end() - 1)
    for m in re.finditer(r"\)[ \t\r\n]*=>[ \t\r\n]*\{", code):
        c = m.start()
        o = inv.get(c)
        if o is not None and code[o] == "(" and param_ok(code[o + 1:c]):
            add(o, m.end() - 1)
    for m in re.finditer(r"(?<![\w$.])" + re.escape(nm) + r"[ \t\r\n]*=>[ \t\r\n]*\{", code):
        add(m.start(), m.end() - 1)
    return spans


def _js_envname_foreign(code, sc, a, nm):
    """True when the occurrence of NM at a is text, or a parameter of an enclosing scope that is not the env copy (see the ROUND 40 ENVNAME note above)."""
    sp = _js_envname_spans(code, sc, nm)
    if sp is None:
        return False
    if _js_in_skip(sc, a):
        return True
    return any(lo <= a <= hi for lo, hi in sp)


def _js_uses_live(code, names, sc):
    """True when a name bound to a copy of the environment is used in any way but as the child env or a property edit."""
    for nm in names:
        jre = re.compile(r"(?<![\w$])" + re.escape(nm) + r"(?![\w$])")
        for u in jre.finditer(code):
            a, b = u.start(), u.end()
            if _js_in_comment(code, sc, a):
                continue
            if a > 0 and code[a - 1] == "." and not code.startswith("...", a - 3):
                continue                                           # a property of another object (`x.env`), not this variable
            ls = code.rfind("\n", 0, a) + 1
            line_pre = code[ls:a]
            after = code[b:b + 80]
            if re.fullmatch(r"[ \t]*(?:export[ \t]+)?(?:const|let|var)[ \t]+", line_pre) and re.match(r"[ \t]*=(?![=>])", after):
                continue                                           # the binding
            if re.fullmatch(r"[ \t]*", line_pre) and re.match(r"[ \t]*=(?![=>])", after):
                continue                                           # a rebinding statement
            if re.match(r"(?:[ \t]*(?:\.[A-Za-z_$][\w$]*|\[[^\]\n]*\]))+[ \t]*(?:\*\*|\?\?|\|\||&&|>>>|<<|>>|[-+*/%&|^])?=(?![=>])", after) and not code.startswith("...", a - 3):
                continue                                           # NAME.k = v, NAME[k] += v: the copy is edited, not sent
            if re.search(r"(?<![\w$.])delete[ \t]+$", line_pre) and re.match(r"(?:[ \t]*(?:\.[A-Za-z_$][\w$]*|\[[^\]\n]*\]))+[ \t]*(?:;|\r?\n|$)", after):
                continue
            before = code[max(0, a - 80):a]
            if re.match(r"[ \t\r\n]*:", after) and re.search(r"[{,][ \t\r\n]*$", before):
                continue                                           # a property KEY of this name, not the value
            if not code.startswith("...", a - 3) and re.match(r"[ \t\r\n]*[,}]", after):
                c = _js_container(sc, a)
                if c is not None and code[c] == "{" and _js_options_is_child(code, sc, c):
                    if _JS_ENV_KEY.search(before):
                        continue                                   # env: NAME of a child call's options
                    if nm == "env" and re.search(r"[{,][ \t\r\n]*$", before):
                        continue                                   # shorthand { env } of a child call's options
            if _envname_on() and _js_envname_foreign(code, sc, a, nm):
                continue                                           # ROUND 40 ENVNAME: text, or another binding of the same name
            return True
    return False


# ROUND 40 ENVNAME (the frontier scan's "Newly found": two project check scripts, 33 of the author's commands).
# The use loop of _envdump_live reads every standalone occurrence of the env copy's NAME in the whole file as a use of that copy, so `except OSError as e:` in another function and the prose "the env kit" inside a
# print string made a script that never sends the environment read as one that does. This sets aside, for a PYTHON script the standard-library parser reads (ast, tokenize), exactly two kinds of occurrence, each only
# AFTER the old loop would have stopped on it, so it can only remove a stop: (1) the name inside a comment, a plain string literal or the literal text of an f-string (never inside an `{expression}`); (2) a Name that
# resolves, by Python's own scope rules (function, lambda, class and comprehension scopes; a class body is skipped from a nested function; a default value, decorator, base class and a comprehension's first iterable
# belong to the enclosing scope), to a DIFFERENT binding than the env copy: the name is bound in a nearer scope by `except E as NAME`, `for NAME in`, a parameter, a comprehension variable, `with X as NAME` or a plain
# assignment (also tuple targets, augmented and annotated assignment). Every use in the env copy's OWN scope, in a scope nested in it that does not bind the name, and every unresolved or ambiguous position keeps the stop.
# A class body is not flow-blind-safe (`x = e; e = 1` there reads the OUTER e), so a class-level binding hides an outer copy from nobody; a method does not see the class's names at all.
# The whole file keeps the old stop when: the text does not parse as Python (a shell script, JS, py2, a truncated file), it has a CR or NUL or is over 300 KB, the positions the parser and the tokenizer report do not agree with
# the text, it holds exec / eval / compile / globals / locals / __import__ / __builtins__ / vars() / dir() / __dict__ / f_locals / f_globals / _getframe / import_module, a getattr / setattr / delattr / hasattr whose name is
# not a literal, is the copy's name or names one of those (a library module as its first argument is not this script), or a `global` / `nonlocal` statement naming the copy; or the env copy's own binding cannot be located. An f-string's expression names are resolved only on Python >= 3.12 (positions are right there); an f-string's text is never set aside before 3.12.
# AGENT_GUARD_R39=0 or AGENT_GUARD_R40_ENVNAME=0 turns it off.
_EN_MAX = 300000
_EN_DYN_NAMES = frozenset(("exec", "eval", "compile", "globals", "locals", "__import__"))
_EN_DYN_ATTRS = frozenset(("__dict__", "f_locals", "f_globals", "__globals__", "_getframe", "currentframe", "__builtins__", "import_module"))
_EN_ATTRFNS = frozenset(("getattr", "setattr", "delattr", "hasattr"))
_EN_SELFMODS = frozenset(("__main__", "sys", "builtins", "importlib", "inspect", "types", "runpy", "gc"))
_EN_AMBIGUOUS = object()


def _envname_on():
    return os.environ.get("AGENT_GUARD_R39", "1") != "0" and os.environ.get("AGENT_GUARD_R40_ENVNAME", "1") != "0"


class _EnScope(object):
    __slots__ = ("kind", "parent", "binds")

    def __init__(self, kind, parent):
        self.kind, self.parent, self.binds = kind, parent, set()


def _envname_resolve(sc, nm, keys):
    """The scope whose binding of NM a use of NM in SC reads, or None when no scope binds it (a global or builtin lookup). A class body is skipped from any scope nested in it; and a use in a class body
    reads the class's own binding only when that IS the env copy: the body looks a name up in its own namespace and then in the enclosing ones AT THAT MOMENT (`x = e; e = 1` reads the outer `e`), so a class-level
    binding of another value never hides an outer copy."""
    cur, first = sc, True
    while cur is not None:
        if cur.kind == "class":
            if first and (cur, nm) in keys:
                return cur
        elif nm in cur.binds:
            return cur
        cur, first = cur.parent, False
    return None


def _envname_build(code, bpos):
    """-> a predicate foreign(pos, name) -> True when the occurrence of NAME at char offset POS is provably NOT the env copy, or None when the text cannot be read soundly. BPOS: {name: [char offset of each statement `NAME = dict(os.environ ...)`'s NAME]}."""
    import ast, io, sys, tokenize, warnings
    if len(code) > _EN_MAX or "\r" in code or "\0" in code:
        return None
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            tree = ast.parse(code)
        toks = [(t.type, t.string, t.start, t.end) for t in tokenize.generate_tokens(io.StringIO(code).readline)]
    except Exception:
        return None
    starts = [0]
    for i, ch in enumerate(code):
        if ch == "\n":
            starts.append(i + 1)
    lines = code.split("\n")

    def off(lineno, col):
        if lineno < 1 or lineno > len(lines):
            return -1
        line = lines[lineno - 1]
        return starts[lineno - 1] + len(line.encode("utf-8")[:col].decode("utf-8", "ignore"))

    reg, hold, handlers = {}, set(), []
    module = _EnScope("module", None)

    def put(pos, nm, sc):
        if pos < 0:
            return
        reg[pos] = _EN_AMBIGUOUS if pos in reg else (nm, sc)

    def visit(n, sc):
        t = type(n)
        if t is ast.Name:
            put(off(n.lineno, n.col_offset), n.id, sc)
            if isinstance(n.ctx, ast.Store):
                sc.binds.add(n.id)
            return
        if t is ast.NamedExpr:
            if isinstance(n.target, ast.Name):
                put(off(n.target.lineno, n.target.col_offset), n.target.id, sc)      # a walrus binds in the enclosing function: not counted as a binder here (the stop stays where it matters)
            visit(n.value, sc)
            return
        if t in (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda):
            a = n.args
            fs = _EnScope("func", sc)
            for d in list(a.defaults) + [d for d in a.kw_defaults if d is not None]:
                visit(d, sc)                                       # a default value belongs to the ENCLOSING scope
            allargs = list(a.posonlyargs) + list(a.args) + list(a.kwonlyargs) + [x for x in (a.vararg, a.kwarg) if x is not None]
            if t is not ast.Lambda:
                for d in n.decorator_list:
                    visit(d, sc)
                for x in allargs:
                    if x.annotation is not None:
                        visit(x.annotation, sc)
                if n.returns is not None:
                    visit(n.returns, sc)
            for x in allargs:
                fs.binds.add(x.arg)
                put(off(x.lineno, x.col_offset), x.arg, fs)
            if t is ast.Lambda:
                visit(n.body, fs)
            else:
                for b in n.body:
                    visit(b, fs)
            return
        if t is ast.ClassDef:
            for d in list(n.decorator_list) + list(n.bases) + [k.value for k in n.keywords]:
                visit(d, sc)
            cs = _EnScope("class", sc)
            for b in n.body:
                visit(b, cs)
            return
        if t in (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp):
            gens = n.generators
            visit(gens[0].iter, sc)
            cs = _EnScope("comp", sc)
            for i, g in enumerate(gens):
                if i:
                    visit(g.iter, cs)
                visit(g.target, cs)
                for c in g.ifs:
                    visit(c, cs)
            if t is ast.DictComp:
                visit(n.key, cs)
                visit(n.value, cs)
            else:
                visit(n.elt, cs)
            return
        if t is ast.ExceptHandler:
            if n.name:
                sc.binds.add(n.name)
                handlers.append((n, sc))
        elif t in (ast.Global, ast.Nonlocal):
            hold.update(n.names)
        for c in ast.iter_child_nodes(n):
            visit(c, sc)

    try:
        for b in tree.body:
            visit(b, module)
    except Exception:
        return None
    tstarts = [(starts[tk[2][0] - 1] + tk[2][1]) if 1 <= tk[2][0] <= len(starts) else len(code) for tk in toks]    # tokenize columns are characters, ast columns are UTF-8 bytes
    for (ty, txt, _a, _b), ts in zip(toks, tstarts):               # the two readers and this text must agree on where every name is, or nothing here is trusted
        if ty == tokenize.NAME and code[ts:ts + len(txt)] != txt:
            return None
    for pos, r in reg.items():
        if r is not _EN_AMBIGUOUS and code[pos:pos + len(r[0])] != r[0]:
            return None
    for h, sc in handlers:                                         # the NAME of `except E as NAME` has no node: find its token
        i = bisect.bisect_left(tstarts, off(h.lineno, h.col_offset))
        for k in range(i, min(i + 400, len(toks) - 1)):
            if toks[k][1] == "as" and toks[k][0] == tokenize.NAME and toks[k + 1][1] == h.name:
                put(tstarts[k + 1], h.name, sc)
                break
            if toks[k][1] == ":" and toks[k][0] == tokenize.OP:
                break
    # a dynamic construct anywhere keeps the old stop for the whole file
    cand = set(bpos)
    libs = set()                                                   # `import X [as Y]` of a module that is not a way into this script's own namespace
    for n in ast.walk(tree):
        if type(n) is ast.Import:
            for al in n.names:
                if al.name.split(".")[0] not in _EN_SELFMODS:
                    libs.add((al.asname or al.name).split(".")[0])
    for n in ast.walk(tree):
        t = type(n)
        if t is ast.Name and (n.id in _EN_DYN_NAMES or n.id == "__builtins__"):
            return None
        if t is ast.Attribute and n.attr in _EN_DYN_NAMES and isinstance(n.value, ast.Name) and n.value.id in ("builtins", "__builtins__"):
            return None
        if t is ast.Attribute and n.attr in _EN_DYN_ATTRS:
            return None
        if t is ast.Call and isinstance(n.func, ast.Name):
            f = n.func.id
            if f in ("vars", "dir") and not n.args and not n.keywords:
                return None
            if f in _EN_ATTRFNS:
                a0 = n.args[0] if n.args else None
                if isinstance(a0, ast.Name) and a0.id in libs:
                    continue                                       # getattr(signal, name): an attribute of a library module, not a name of this script
                a1 = n.args[1] if len(n.args) > 1 else None
                if not (isinstance(a1, ast.Constant) and isinstance(a1.value, str)) or a1.value in cand or a1.value in _EN_DYN_NAMES or a1.value in _EN_DYN_ATTRS:
                    return None
    keys = set()
    unresolved = set()
    for nm, plist in bpos.items():
        if nm in hold:
            unresolved.add(nm)
            continue
        for p in plist:
            r = reg.get(p)
            if r is None or r is _EN_AMBIGUOUS or r[0] != nm:
                unresolved.add(nm)
            else:
                keys.add((r[1], nm))
    f312 = sys.version_info >= (3, 12)
    fmid = getattr(tokenize, "FSTRING_MIDDLE", None)

    def foreign(pos, nm):
        if nm in unresolved or nm in hold:
            return False
        r = reg.get(pos)
        if r is _EN_AMBIGUOUS:
            return False
        if r is not None:
            if r[0] != nm:
                return False
            s = _envname_resolve(r[1], nm, keys)
            return not (s is not None and (s, nm) in keys)
        k = bisect.bisect_right(tstarts, pos) - 1
        if k < 0:
            return False
        ty, txt, _a, _b = toks[k]
        if pos >= tstarts[k] + len(txt):
            return False
        if ty == tokenize.COMMENT:
            return True
        if ty == tokenize.STRING:
            q = min([txt.find(c) for c in "'\"" if c in txt] or [0])
            return "f" not in txt[:q].lower()                      # a plain string; before 3.12 an f-string is one STRING token and keeps the stop
        if fmid is not None and ty == fmid and f312:
            return True                                            # the literal text of an f-string, never one of its {expressions} (those are Names, resolved above)
        return False

    return foreign


def _envdump_live(code):
    """True when `code` holds a whole-environment dump that can reach a request; False when every dump in it is a copy that only becomes a child process's environment."""
    ms = list(_CODE_ENVDUMP_RE.finditer(code))
    if not ms:
        return False
    jsms = [m for m in ms if _JS_DUMP_FORM.match(code, m.start())]
    if jsms:                                                       # ROUND 39 JSENV: the same class written in JS (see _js_dump_role); judged first, on its own switch
        if not _jsenv_on():
            return True
        sc = _js_scan(code)
        jsnames = set()
        for m in jsms:
            role = _js_dump_role(code, m, sc) if sc else None
            if role is None:
                return True
            if role[0] == "bind":
                jsnames.add(role[1])
        if jsnames and _js_uses_live(code, jsnames, sc):
            return True
        ms = [m for m in ms if m not in jsms]
        if not ms:
            return False
    if not _childenv_on():
        return True
    names = set()
    bpos = {}
    cand = []
    for m in ms:
        if not _CHILD_PY_FORM.match(code[m.start():m.start() + 40]) and not code.startswith("os.environ", m.start()):
            return True
        ls = code.rfind("\n", 0, m.start()) + 1
        pre = code[ls:m.start()]
        cand.append((m, ls, _CHILD_KW_PREFIX.search(pre), _CHILD_ASSIGN_PREFIX.match(pre)))
    depths = _py_depths(code, sorted({ls for _m, ls, _mk, ma in cand if ma}))
    for m, ls, mk, ma in cand:
        if ma and depths.get(ls) == 0:
            names.add(ma.group(1))                                 # a statement `NAME = dict(os.environ ...)`; inside an open call it is a keyword argument and is judged below
            bpos.setdefault(ma.group(1), []).append(ls + ma.start(1))
            continue
        if mk and _local_env_sink_at(code, ls + mk.start(), code):
            continue                                               # REST14 LOCALENV: env=dict(os.environ, ...) of a call to a function defined in this script that only hands it to a child
        if mk and _enclosing_call_is_child(code, ls + mk.start()):
            continue
        return True
    foreign = False                                                # ROUND 40 ENVNAME: built on first need, False = not built, None = the text cannot be read soundly
    for name in names:
        use = re.compile(r"(?<![\w.$/-])" + re.escape(name) + r"(?![\w-])")
        for u in use.finditer(code):
            ls = code.rfind("\n", 0, u.start()) + 1
            line_pre = code[ls:u.start()]
            if line_pre.lstrip().startswith("#"):
                continue
            after = code[u.end():u.end() + 60]
            if re.match(r"[ \t]*\[[^\]\n]*\][ \t]*=(?!=)", after) or re.match(r"[ \t]*\.(?:pop|update|setdefault)\(", after):
                continue                                           # env["X"] = y, env.pop("X", None): the copy is edited, not sent
            if re.search(r"\bdel[ \t]+$", line_pre):
                continue
            if re.match(r"[ \t]*=(?!=)", after) and re.fullmatch(r"[ \t]*", line_pre):
                continue                                           # the binding itself (or a rebinding)
            if re.match(r"[ \t]*=(?!=)", after) and re.search(r"[(,][ \t\n]*$", code[max(0, u.start() - 40):u.start()]):
                continue                                           # a keyword NAME in a call (`..., env=x`): a parameter name, not the value
            mkw = re.search(r"(?<![\w.])env[ \t]*=[ \t]*$", line_pre)
            if mkw and re.match(r"[ \t]*[,)\n]", after) and _local_env_sink_at(code, ls + mkw.start(), code):
                continue                                           # REST14 LOCALENV: ..., env=NAME) of a function defined here that only hands it to a child
            if mkw and re.match(r"[ \t]*[,)\n]", after) and _enclosing_call_is_child(code, ls + mkw.start()):
                continue                                           # ..., env=NAME) of a subprocess-family call
            if foreign is False:
                try:
                    foreign = _envname_build(code, bpos) if _envname_on() else None
                except Exception:
                    foreign = None
            if foreign is not None and foreign(u.start(), name):
                continue                                           # ROUND 40 ENVNAME: this occurrence is prose, or another binding of the same name
            return True
    return False


_CODE_TOKEN_RUN = re.compile(r"[^\s'\"`(),;+=<>|{}\[\]]+")          # the runs _CODE_TOKEN_SPLIT leaves between its separators, with their positions
_MEMBER_CHAIN = re.compile(r"^\.?[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)+$|^\.[A-Za-z_$][\w$]*$")
_REL_DOT = re.compile(r"^[A-Za-z0-9_][\w@+./-]*/\.$")         # linear: no nested quantifier
_REGEX_DOT = re.compile(r"^[\w-]+\\+\.$")
_KNOWN_ROOTS = frozenset(("process", "console", "Math", "JSON", "window", "document", "this", "self", "module", "exports", "Object", "Array", "String", "Number", "Date", "Promise", "Buffer", "global",
                          "globalThis", "os", "sys", "fs", "path", "URL", "navigator", "location"))


def _codetok_on():
    return os.environ.get("AGENT_GUARD_R39", "1") != "0" and os.environ.get("AGENT_GUARD_R39_CODETOK", "1") != "0"


_ID = r"[A-Za-z_$][\w$]*"
_BIND_ARROW1 = re.compile(r"(?<![\w.$])(" + _ID + r")[ \t]*=>")
_BIND_ARROWN = re.compile(r"\(([^()\n]*)\)[ \t]*=>")
_BIND_DECL = re.compile(r"\b(?:const|let|var)\s+(" + _ID + r")")
_BIND_DESTR = re.compile(r"\b(?:const|let|var)\s*[{\[]([^}\]\n]*)[}\]]")
_BIND_FOR = re.compile(r"\bfor\s*\(?\s*(?:(?:const|let|var)\s+)?((?:" + _ID + r"\s*,\s*)*" + _ID + r")\s*(?:in|of)\b")
_BIND_DEF = re.compile(r"\b(?:def|function)\b[^(\n]*\(([^)\n]*)\)")
_BIND_LAMBDA = re.compile(r"\blambda\b([^:\n]*):")
_BIND_AS = re.compile(r"\b(?:import|with|except)\b[^\n:]*?\bas\s+(" + _ID + r")")
_BIND_CATCH = re.compile(r"\bcatch\s*\(\s*(" + _ID + r")\s*\)")
_BIND_ASSIGN = re.compile(r"(?m)^[ \t]*(" + _ID + r")[ \t]*(?:[+\-*/|&]?=[^=>]|,)")


def _bound_names(code):
    """The names this script BINDS, read at binding positions only, in one pass per pattern (an arrow parameter, `const|let|var NAME`, a destructuring, a `for NAME in|of` loop variable, a def / function / lambda
    parameter, `catch (NAME)`, `import x as NAME`, `with y as NAME`, `except E as NAME`, an assignment statement that starts a line). A keyword anywhere earlier on the same line does not count:
    `for f in files: os.system("cat server.key")` binds `f`, not `server`."""
    names = set()
    for m in _BIND_ARROW1.finditer(code):
        names.add(m.group(1))
    for rx in (_BIND_ARROWN, _BIND_DEF, _BIND_LAMBDA, _BIND_DESTR):
        for m in rx.finditer(code):
            for piece in m.group(1).split(","):
                mm = re.match(r"\s*(?:\.\.\.|\*{1,2})?(" + _ID + r")", piece)
                if mm:
                    names.add(mm.group(1))
    for rx in (_BIND_DECL, _BIND_AS, _BIND_CATCH, _BIND_ASSIGN):
        for m in rx.finditer(code):
            names.add(m.group(1))
    for m in _BIND_FOR.finditer(code):
        names.update(re.findall(_ID, m.group(1)))
    return names


# ROUND 39 DOTPROSE (continues FALSEASK F2 "syntax is not a path" and JSENV's finding 1: an end-to-end runner script, 87 of the author's commands,
# still asked on the prose `.env.production` of a message string on its line 130). F2 keeps a dotfile run on purpose; this sets aside ONE kind of it: a BARE dotfile NAME (`.env`, `.env.production`, `.npmrc`: a leading dot,
# no `/`, `~`, `\`, `$`) that sits as a whole word inside a string literal that is PROSE, and only when the string is a message and is not on its way to a file, a command or an import. Decided narrowly, all of:
#  (1) the script is READ: JS by _js_scan, Python by _py_scan (an unterminated string / template, a mismatched bracket, a script the reader cannot balance keeps the stop); the language comes from the interpreter
#      or the script's extension (unknown language: no exemption);
#  (2) the dotfile is a whole word of one string literal ('', "", a triple-quoted Python string, a backtick template with no `${`; never a Python f-string), not inside a comment, and the string reads as prose:
#      at least 3 whitespace-separated words, the dotfile's neighbours on each side that exist are plain words (letters, apostrophes, hyphens, punctuation), no shell operator or substitution anywhere in the string
#      (`| & ; < > $ ` backtick, `\\`), and the word before the dotfile is not a command that reads or sends (cat, head, cp, curl, source, ...);
#  (3) the string's HOME is a message: the innermost call it sits in (through array / object literals / grouping parentheses / `+` concatenation) is a message sink (console.*, print, logging, an Error constructor,
#      process.stderr.write, warnings.warn), or it is `throw 'x'`, or it is the value bound to a name (`const|let|var NAME =` / `NAME =`, also an array of such strings);
#  (4) a bound NAME is judged by every other occurrence in the script (name-based, scope-blind, so it can only over-stop): each must end in a message sink, or hand the text on to another name (`X.push(NAME)`,
#      `const D = NAME.join()`, `for x of NAME`, up to two hops, the later ones judged only by (5)), or be written as DATA to a file (`writeFile(path, NAME)`); an occurrence that is the argument of any other call (strict
#      for NAME itself), or of an exec / spawn / shell / eval / require / import / file-API / path.* call at any hop, keeps the stop.
# Not set aside: a dotfile with a path (`~/.ssh/id_rsa`, `/x/.env`, `cat ${d}/.env`), a name that is not a dotfile (`prod.env`, `server.key`), a string that is only the name, a string in the argument list of any
# call that is not a message sink (a file API, exec / spawn / execSync / system / os.popen, require / import, path.join / resolve, dotenv, an unknown helper), a string built by `+` with an operand the reader cannot name,
# a template with `${}`, an f-string, a string held in a variable that is later an argument of one of those, a string in a comment. AGENT_GUARD_R39=0 or AGENT_GUARD_R39_DOTPROSE=0 returns every dotfile run, as before.
_DP_QUOTES = "'\""


def _dotprose_on():
    return os.environ.get("AGENT_GUARD_R39", "1") != "0" and os.environ.get("AGENT_GUARD_R39_DOTPROSE", "1") != "0"


def _dp_lang(how):
    """-> 'js' | 'py' | None from the interpreter name or the script's extension in `how` (\"node code\", \"python3 x.py\", \"code written to x.mjs\")."""
    h = (how or "").strip().lower()
    for w in reversed(h.split()):
        if re.search(r"\.(?:mjs|cjs|js|jsx|ts|tsx|mts|cts)$", w):
            return "js"
        if re.search(r"\.pyw?$", w):
            return "py"
    first = h.split()[0] if h.split() else ""
    first = os.path.basename(first)
    if first.startswith(("python", "pypy")):
        return "py"
    if first in ("node", "nodejs", "bun", "deno"):
        return "js"
    return None


def _py_scan(code):
    """Read Python text once, in the shape _js_scan returns: bracket structure and the spans of comments and strings (a string's span starts at its first quote; `pre` holds its prefix letters, `triple` its kind).
    None when the text cannot be read (an unterminated string, a mismatched bracket, an open bracket at the end): the caller keeps the stop."""
    n = len(code)
    i = 0
    stack = []
    close, parent, opens, skips, pre, triple = {}, {}, [], [], {}, set()
    while i < n:
        c = code[i]
        if c in " \t\r\n":
            i += 1
            continue
        if c == "#":
            j = code.find("\n", i)
            j = n if j < 0 else j
            skips.append((i, j))
            i = j
            continue
        if c in _DP_QUOTES:
            k = i
            while k > 0 and code[k - 1].isalpha() and i - k < 2:
                k -= 1
            pfx = code[k:i] if code[k:i].lower() in ("r", "u", "b", "f", "br", "rb", "fr", "rf") and (k == 0 or not (code[k - 1].isalnum() or code[k - 1] in "_$")) else ""
            q3 = code[i:i + 3] == c * 3
            j = i + (3 if q3 else 1)
            while j < n:
                ch = code[j]
                if ch == "\\":
                    j += 2
                    continue
                if q3:
                    if code.startswith(c * 3, j):
                        break
                elif ch == c:
                    break
                elif ch == "\n":
                    return None
                j += 1
            if j >= n:
                return None
            end = j + (3 if q3 else 1)
            skips.append((i, end))
            pre[i] = pfx
            if q3:
                triple.add(i)
            i = end
            continue
        if c in "([{":
            parent[i] = stack[-1][0] if stack else None
            stack.append((i, c))
            opens.append(i)
            i += 1
            continue
        if c in ")]}":
            if not stack:
                return None
            o, oc = stack.pop()
            if {"(": ")", "[": "]", "{": "}"}[oc] != c:
                return None
            close[o] = i
            i += 1
            continue
        i += 1
    if stack:
        return None
    skips.sort()
    return {"close": close, "parent": parent, "opens": opens, "skips": skips, "skip_starts": [a for a, _b in skips], "pre": pre, "triple": triple}


_DP_SINK_JS = re.compile(r"^(?:console\.(?:log|info|warn|error|debug|trace|table|group|groupEnd)|process\.(?:stdout|stderr)\.write|[A-Za-z_$][\w$]*Error|Error)$")
_DP_SINK_PY = re.compile(r"^(?:print|sys\.(?:exit|stdout\.write|stderr\.write)|SystemExit|warnings\.warn|(?:self\.)?(?:logger|logging|log)\.(?:debug|info|warning|warn|error|critical|exception|fatal|log)|"
                         r"[A-Za-z_][\w]*(?:Error|Exception|Warning)|Exception)$")
_DP_DENY_LAST = frozenset(("spawn", "spawnSync", "exec", "execSync", "execFile", "execFileSync", "fork", "system", "popen", "popen2", "popen3", "Popen", "check_call", "check_output", "call", "eval", "compile",
                           "require", "import", "__import__", "Function", "execa", "execaSync", "execaCommand", "shell", "load_dotenv", "dotenv_values", "find_dotenv", "config", "execv", "execve", "execvp", "execl",
                           "execlp", "spawnl", "spawnv", "startfile", "run"))
_DP_DENY_FIRST = frozenset(("fs", "fsp", "fse", "fsExtra", "promises", "subprocess", "child_process", "cp", "os", "shutil", "pathlib", "Path", "path", "posixpath", "ntpath", "glob", "io", "codecs", "Deno", "Bun",
                            "dotenv", "shelljs", "execa", "commands", "importlib", "vm", "pty", "ctypes", "$", "$$", "tempfile", "zipfile", "tarfile"))
_DP_DENY_BARE = re.compile(r"^(?:read\w*|open\w*|createReadStream|createWriteStream|copyFile\w*|cp|cpSync|rename\w*|link|symlink\w*|access|accessSync|stat|statSync|lstat|lstatSync|exists|existsSync|unlink\w*|rm|rmSync|"
                           r"rmdir\w*|mkdir\w*|chmod\w*|chown\w*|truncate\w*|realpath\w*|glob\w*|load\w*|source|sh|bash|cmd|zx|Path)$")
_DP_WRITE_RE = re.compile(r"(?:^|\.)(?:writeFile|writeFileSync|appendFile|appendFileSync|write|writelines|write_text|writeText|writeTextFile)$")
_DP_PROPAGATE_RE = re.compile(r"^(.+)\.(?:push|unshift|splice|concat|add|append|extend|insert|set|update|appendChild|write)$")
_DP_CMD_WORDS = frozenset((
    "cat", "bat", "head", "tail", "tac", "strings", "xxd", "hexdump", "base64", "openssl", "gpg", "cp", "mv", "rsync", "scp", "sftp", "ssh", "curl", "wget", "nc", "ncat", "socat", "tee", "dd", "grep", "egrep", "fgrep", "rg",
    "ag", "sed", "awk", "perl", "python", "python3", "node", "ruby", "php", "sh", "bash", "zsh", "dash", "ksh", "fish", "source", "eval", "exec", "xargs", "sudo", "tar", "zip", "unzip", "gzip", "bzip2", "xz", "vim", "vi",
    "nano", "emacs", "cut", "sort", "uniq", "wc", "diff", "cmp", "cmd", "pwsh", "powershell", "ftp", "tftp", "mail", "mutt", "sendmail", "rclone", "jq", "gc", "get-content"))
_DP_PLAIN_WORD = re.compile(r"^[^\w]*[A-Za-z][A-Za-z'’\-]*[^\w]*$")
_DP_DOTFILE = re.compile(r"^\.[A-Za-z0-9_][\w.\-]*$")
_DP_SHELLY = re.compile(r"[|&;<>$`\\]")
_DP_IDENT_AT_END = re.compile(r"((?:new\s+|await\s+)?[A-Za-z_$][\w$]*(?:[ \t]*(?:\?\.|\.)[ \t]*[A-Za-z_$][\w$]*)*)\s*$")
_DP_HEAD_BIND = re.compile(r"(?:^|[;\n{}])[ \t]*(?:export[ \t]+(?:default[ \t]+)?)?(?:(?:const|let|var)[ \t]+)?([A-Za-z_$][\w$]*)[ \t]*(?::[ \t]*[\w\[\].| ]+)?[ \t]*=[ \t\r\n]*$")
_DP_HEAD_THROW = re.compile(r"(?:^|[;\n{}])[ \t]*throw[ \t]+$")
_DP_HEAD_ASSERT = re.compile(r"(?:^|[;\n])[ \t]*assert\b[^\n]*,[ \t]*$")
_DP_HEAD_FOR = re.compile(r"\bfor[ \t]*\(?[ \t]*(?:(?:const|let|var)[ \t]+)?([A-Za-z_$][\w$]*)[ \t]+(?:of|in)[ \t]+$")


_DP_KW_COND = frozenset(("if", "while", "for", "switch", "catch", "elif", "with", "lambda", "function", "async", "def", "class", "else"))
_DP_KW_GROUP = frozenset(("return", "in", "of", "and", "or", "not", "typeof", "yield", "await", "assert", "is"))


def _dp_callee(code, o):
    """The callee text just before the `(` at o: 'console.log', 'Error' (`new` dropped), '' for a plain grouping paren, 'COND:kw' for a keyword's parentheses (`if (`, `for (`), None for a chain (`a(1).b(`, `x[0](`)."""
    b = code[max(0, o - 160):o]
    m = _DP_IDENT_AT_END.search(b)
    if not m:
        return None if b.rstrip()[-1:] in ")]" else ""
    if m.start() > 0 and b[:m.start()].rstrip()[-1:] == ".":
        return None
    t = re.sub(r"^(?:new|await)\s+", "", m.group(1))
    t = re.sub(r"[ \t\r\n]*(\?\.|\.)[ \t\r\n]*", ".", t)
    if t in _DP_KW_COND:
        return "COND:" + t
    if t in _DP_KW_GROUP:
        return ""
    return t


def _dp_is_deny(callee):
    if _DP_WRITE_RE.search(callee):
        return False                                           # a write's PATH argument is judged by the caller; its data argument is not a read
    parts = callee.split(".")
    last, first = parts[-1], parts[0]
    return last in _DP_DENY_LAST or first in _DP_DENY_FIRST or bool(_DP_DENY_BARE.match(last))


def _dp_literal_opener(code, o, ch):
    """True when the bracket at o opens an array / object LITERAL (a value); False for an index, a block or anything else."""
    b = code[max(0, o - 40):o].rstrip()
    if not b or b[-1] in "=,(:[{" or b.endswith("..."):
        return True
    if ch == "[":
        return bool(re.search(r"\b(?:return|in|of|yield|await|and|or|not)$", b)) or b.endswith("+")
    return False


def _dp_mask(code, sc):
    """The script with every comment, regex and string BODY blanked (length and newlines kept; a string keeps its first and last character): the text the pattern tests below read, so prose that ends in a dot or holds
    brackets is never read as code."""
    m = list(code)
    for a, b in sc["skips"]:
        for i in range(a, b):
            if m[i] != "\n":
                m[i] = " "
        if code[a] in "'\"`":
            m[a] = code[a]
            if b - 1 > a and code[b - 1] in "'\"`":
                m[b - 1] = code[b - 1]
    return "".join(m)


def _dp_expr_start(code, sc, pos, lang):
    """Walk left over `+` concatenation (and Python's adjacent string literals) to the start of the expression that holds pos: -> an index, or None when an operand is something the reader cannot name."""
    code = sc["mask"]
    cur = pos
    for _ in range(40):
        k = cur - 1
        while k >= 0 and code[k] in " \t\r\n":
            k -= 1
        if k < 0:
            return cur
        c = code[k]
        if c == "+" and not (k > 0 and code[k - 1] == "+"):
            k -= 1
            while k >= 0 and code[k] in " \t\r\n":
                k -= 1
            if k < 0:
                return None
        elif not (lang == "py" and c in _DP_QUOTES):
            return cur
        c = code[k]
        if c in "'\"`":
            i2 = bisect.bisect_right(sc["skip_starts"], k) - 1
            if i2 < 0 or sc["skips"][i2][1] != k + 1:
                return None
            cur = sc["skips"][i2][0] - len(sc.get("pre", {}).get(sc["skips"][i2][0], ""))
            continue
        w = code[max(0, k - 120):k + 1]
        m = re.search(r"[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*$", w)
        if m and not w[:m.start()].rstrip().endswith((")", "]", ".")):
            cur = max(0, k - 120) + m.start()
            continue
        return None
    return None


def _dp_stmt_home(code, cur):
    head = code[max(0, cur - 240):cur]
    m = _DP_HEAD_BIND.search(head)
    if m:
        return ("bind", m.group(1), cur - len(head) + m.start(1))
    if _DP_HEAD_THROW.search(head) or _DP_HEAD_ASSERT.search(head):
        return ("sink",)
    m = _DP_HEAD_FOR.search(head)
    if m:
        return ("for", m.group(1))
    return ("none",)


def _dp_home(code, sc, pos, lang):
    """Where does the text at pos go? -> ('sink',) a message sink or a throw; ('bind', NAME, declpos) the value of NAME; ('for', NAME) a loop variable; ('prop', TARGET) handed to TARGET.push(...) and kin;
    ('call', callee, opener) an argument of that call; ('cond',) inside a keyword's parentheses; ('none',) when nothing above names it."""
    code = sc["mask"]
    cur = pos
    for _ in range(60):
        cur = _dp_expr_start(code, sc, cur, lang)
        if cur is None:
            return ("none",)
        o = _js_container(sc, cur)
        if o is None:
            return _dp_stmt_home(code, cur)
        ch = code[o]
        if ch == "(":
            callee = _dp_callee(code, o)
            if callee is None:
                return ("none",)
            if callee.startswith("COND:"):
                if callee == "COND:for":
                    m = _DP_HEAD_FOR.search("for (" + code[o + 1:cur])
                    if m:
                        return ("for", m.group(1))
                return ("cond",)
            if callee == "":
                cur = o
                continue
            if (_DP_SINK_PY if lang == "py" else _DP_SINK_JS).match(callee):
                return ("sink",)
            m = _DP_PROPAGATE_RE.match(callee)
            if m:
                return ("prop", m.group(1))
            return ("call", callee, o)
        if ch in "[{":
            if (lang == "py" and ch == "{") or _dp_literal_opener(code, o, ch):
                cur = o
                continue
            if ch == "{":                           # a block body: the string is a statement's value
                return _dp_stmt_home(code, cur)
        return ("none",)
    return ("none",)


def _dp_first_arg_end(code, sc, o):
    code = sc["mask"]
    c = sc["close"].get(o)
    if c is None:
        return o
    for k in range(o + 1, c):
        if code[k] == "," and not _js_in_skip(sc, k) and _js_container(sc, k) == o:
            return k
    return c


def _dp_names_ok(code, sc, name, declpos, lang, hop, seen, budget):
    """Judge every occurrence of NAME (name-based, scope-blind: it can only over-stop; an occurrence in a string or a comment is not one). Hop 0 is strict (an unknown call that takes NAME keeps the stop); a name the text
    was handed on to (hop 1, hop 2) is judged only for exec / spawn / shell / eval / require / import / file-API / path uses; a hop-2 name is not followed further."""
    if name in seen:
        return True
    seen.add(name)
    if len(seen) > budget:
        return False
    code = sc["mask"]
    for m in re.finditer(r"(?<![\w$])" + re.escape(name) + r"(?![\w$])", code):
        p = m.start()
        if p == declpos or _js_in_skip(sc, p):
            continue
        if p > 0 and code[p - 1] == "." and not code.startswith("...", p - 3):
            continue                                       # a property of another object
        after = code[m.end():m.end() + 4]
        ct = _js_container(sc, p)
        if lang == "js" and ct is not None and code[ct] == "{" and re.match(r"[ \t]*:(?!:)", after) and not re.search(r"\?[^:\n{]*$", code[max(0, p - 60):p]):
            continue                                       # a property key `{ NAME: ... }`
        if re.match(r"[ \t]*(?:=(?!=)|\+=|\|\|=)", after) and re.search(r"(?:^|[;\n{}])[ \t]*(?:(?:const|let|var)[ \t]+)?$", code[max(0, p - 30):p]):
            continue                                       # a rebinding: the new value is not this text
        h = _dp_home(code, sc, p, lang)
        k = h[0]
        if k in ("sink", "cond"):
            continue
        if k == "call":
            callee, o = h[1], h[2]
            if _dp_is_deny(callee):
                return False
            if _DP_WRITE_RE.search(callee):
                if p < _dp_first_arg_end(code, sc, o):
                    return False                           # the PATH of a write
                continue
            if hop == 0:
                return False                               # an unknown call takes the text itself
            continue
        if k in ("bind", "for", "prop"):
            if hop >= 2:
                continue
            tgt = h[1]
            if not re.fullmatch(_JSID, tgt):
                return False                               # a dotted target (`this.out.push(`): not followed, the stop stays
            if not _dp_names_ok(code, sc, tgt, h[2] if k == "bind" else -1, lang, hop + 1, seen, budget):
                return False
            continue
        if hop == 0:
            return False
    return True


def _dp_prose_token(code, a, b, lang, memo):
    """True when the bare dotfile run code[a:b] is a whole word of a prose string literal that is a message (see the block comment above)."""
    tok = code[a:b]
    if lang not in ("js", "py") or not _DP_DOTFILE.match(tok):
        return False
    if "sc" not in memo:
        memo["sc"] = _js_scan(code) if lang == "js" else _py_scan(code)
    sc = memo["sc"]
    if not sc:
        return False
    if "mask" not in sc:
        sc["mask"] = _dp_mask(code, sc)
    k = bisect.bisect_right(sc["skip_starts"], a) - 1
    if k < 0:
        return False
    s, e = sc["skips"][k]
    if not (s <= a and b <= e) or code[s] not in "'\"`":
        return False
    if lang == "js":
        if code[s] == "`" and (code[e - 1] != "`" or "${" in code[s:e]):
            return False
        ds = 1
    else:
        pfx = sc["pre"].get(s)
        if pfx is None or "f" in pfx.lower():
            return False
        ds = 3 if s in sc["triple"] else 1
    if a < s + ds or b > e - ds:
        return False
    S = code[s + ds:e - ds]
    S2 = re.sub(r"\\[ntr]", " ", S)
    S2 = re.sub(r"\\(.)", r"\1", S2, flags=re.S)
    if _DP_SHELLY.search(S2):
        return False
    words = S2.split()
    if len(words) < 3 or sum(1 for w in words if _DP_PLAIN_WORD.match(w)) < 2:
        return False
    rel = a - (s + ds)
    pre_text, post_text = S[:rel], S[rel + len(tok):]
    if pre_text and not (pre_text[-1].isspace() or pre_text[-1] in "([{\"'“"):
        return False
    if post_text and not (post_text[0].isspace() or post_text[0] in ")]}\"'”.,:;!?"):
        return False
    pw = re.sub(r"\\(.)", r"\1", pre_text.rstrip("([{\"'“ \t\r\n"), flags=re.S).split()
    nw = re.sub(r"\\(.)", r"\1", post_text.lstrip(")]}\"'”.,:;!? \t\r\n"), flags=re.S).split()
    if not pw and not nw:
        return False
    if pw:
        if not _DP_PLAIN_WORD.match(pw[-1]):
            return False
        j = len(pw) - 1
        while j >= 0 and pw[j].startswith("-"):
            j -= 1
        if j >= 0 and re.sub(r"[^\w\-]", "", pw[j]).lower() in _DP_CMD_WORDS:
            return False
    if nw and not _DP_PLAIN_WORD.match(nw[0]):
        return False
    h = _dp_home(code, sc, s - (len(sc["pre"].get(s, "")) if lang == "py" else 0), lang)
    if h[0] == "sink":
        return True
    if h[0] == "bind":
        key = (h[1], h[2])
        if key not in memo.setdefault("names", {}):
            memo["names"][key] = _dp_names_ok(code, sc, h[1], h[2], lang, 0, set(), 10)
        return memo["names"][key]
    return False


# ROUND 39 MAPSTORE EXCLUDE (a map-page build script): `sh('rsync', ['-a', '--exclude=.env.local', PROTO + '/', dir + '/'])` names the project env file as what the copy LEAVES OUT. The shell-level
# reader already knows `--exclude` takes a pattern, not a source (rsync / tar); the interpreter-code path scan read `.env.local` as a project env file read. Set aside ONLY the run that starts right after `--exclude=` (the
# flag itself at the start of a word, the name of a tool that has an exclude pattern (rsync, tar, zip, grep, rg, du, rclone, restic, borg, cpio) within 160 characters before it, and no `user@host:/x` or `scheme://` on the line); `--exclude-from=`, `--include=`, `--files-from=`, `-T`, a second `--exclude` argument given as its own word, and every other occurrence of the same name stay judged as before.
# AGENT_GUARD_R39=0 or AGENT_GUARD_R39_MAP_EXCLUDE=0 turns it off.
_MAP_EXCLUDE_PRE = re.compile(r"(?:^|[\s'\"`(,\[])--exclude=$")
_MAP_EXCLUDE_TOOL = re.compile(r"(?<![\w.\-])(?:rsync|tar|zip|7z|7za|grep|egrep|rg|du|rclone|restic|borg|cpio)(?![\w.\-])")
_MAP_REMOTE = re.compile(r"[\w.\-]+@[\w.\-]+:|://|[A-Za-z0-9\-]+\.[A-Za-z][A-Za-z0-9.\-]*:[/~\w]")


def _map_exclude_tool(code, a):
    """The flag belongs to a tool that has an exclude pattern (rsync, tar, zip, grep, ...: the tool's name is within 160 characters before it) and the line holds no remote target (`user@host:/x`, `scheme://`)."""
    if not _MAP_EXCLUDE_TOOL.search(code[max(0, a - 160):a]):
        return False
    ls = code.rfind("\n", 0, a) + 1
    le = code.find("\n", a)
    return not _MAP_REMOTE.search(code[ls:len(code) if le < 0 else le])

# ROUND 39 MAPSTORE QUOTEKEY (a map-page build script, which mutates the source text of a React component to prove its own checks go red): `c.replace("e.key === 'Escape'", "e.key === 'Esc'")` and
# `c.replace('pinRefs.current.get(open.key)?.focus()', ...)` hold the member accesses `e.key` and `open.key` inside the TEXT of a snippet of code; the path scan read each as a private key file. FALSEASK's member-chain
# exemption refuses any run that touches a quote or whose root this script does not bind (the root is the component's, not the script's). Set aside, per occurrence, ONLY when ALL hold: (1) the script is read (JS by _js_scan,
# Python by _py_scan; unreadable keeps the stop); (2) the run is a plain member chain that ends in `.key` or `.pem` (letters, digits, `_`, `$`, dots: no `/`, `~`, `\\`) strictly inside ONE string literal (not a template with `${`, not an f-string) that holds more
# than the run; (3) that string reads as CODE and not as a shell line: it holds `===`, `!==`, `?.` or `name(...)`, and no `| & ; < > $ \\` or backtick; the run's neighbours are a space or a bracket / operator character; and no
# word of the string is a command that reads or sends (cat, head, cp, curl, openssl, ...: DOTPROSE's list); (4) the string is an ARGUMENT of a plain text method called on a name (`NAME.replace / replaceAll / includes /
# indexOf / lastIndexOf / startsWith / endsWith / search / match / matchAll / split`, Python's `startswith / endswith / find / rfind / count / partition / removeprefix / removesuffix`), a callee that is not an exec / spawn / file /
# path call; and (5) for `replace` / `replaceAll`, whose second argument ends up in the result, the result is not itself the argument of a call, not a bare statement or a `return` (its home is unknown) and not a name that reaches an exec / spawn / file call (DOTPROSE's reading of a
# bound name). A name in a bare string (`readFileSync('server.key')`, `"cat server.key"`), a snippet run by exec / spawn, a string in a request or a helper this script cannot name, a text that is not code-shaped, and any
# `.key` / `.pem` run with a `/` stay judged as before. Blind to: a replaced text that an arrow function in a list returns to a loop that runs it (`for (const [n, mut] of LIST) exec(mut(src))`). DEFAULT OFF: AGENT_GUARD_R39_MAP_QUOTEKEY=1 turns it on.
_MAP_MEMBER = re.compile(r"[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)+")
_MAP_CODESHAPE = re.compile(r"===|!==|\?\.|[\w$\]]\([^()\n]*\)")
_MAP_TEXT_CALL = re.compile(r"^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*\.(?:replace|replaceAll|includes|indexOf|lastIndexOf|startsWith|endsWith|search|match|matchAll|split|startswith|endswith|find|rfind|count|partition|rpartition|removeprefix|removesuffix)$")


def _map_quotekey_token(code, a, b, lang, memo):
    """A fault in the reader keeps the stop (the module's own check() would otherwise answer nothing)."""
    try:
        return _map_quotekey_token_raw(code, a, b, lang, memo)
    except Exception:
        return False


def _map_quotekey_token_raw(code, a, b, lang, memo):
    """True when the member-chain run code[a:b] is part of a code snippet that is only searched or replaced in (see the block comment above)."""
    tok = code[a:b]
    if lang not in ("js", "py") or not _MAP_MEMBER.fullmatch(tok):
        return False
    if "sc" not in memo:
        memo["sc"] = _js_scan(code) if lang == "js" else _py_scan(code)
    sc = memo.get("sc")
    if sc is None or sc is False:
        return False
    if "mask" not in sc:
        sc["mask"] = _dp_mask(code, sc)
    k = bisect.bisect_right(sc["skip_starts"], a) - 1
    if k < 0:
        return False
    s, e = sc["skips"][k]
    if not (s <= a and b <= e) or code[s] not in "'\"`":
        return False
    if lang == "js":
        if code[s] == "`" and ("${" in code[s:e] or code[e - 1] != "`"):
            return False
        ds = 1
    else:
        pfx = sc["pre"].get(s)
        if pfx is None or pfx.lower().count("f"):
            return False
        ds = 3 if s in sc["triple"] else 1
    if a < s + ds or b > e - ds:
        return False
    S = code[s + ds:e - ds]
    S2 = re.sub(r"\\[ntr]", " ", S)
    S2 = re.sub(r"\\(.)", r"\1", S2, flags=re.S)
    if _DP_SHELLY.search(S2) or not _MAP_CODESHAPE.search(S2):
        return False
    rel = a - (s + ds)
    pre_text, post_text = S[:rel], S[rel + len(tok):]
    if pre_text and not (pre_text[-1].isspace() or pre_text[-1] in "([{!"):
        return False
    if post_text and not (post_text[0].isspace() or post_text[0] in ")]},:?.=!"):
        return False
    for w in (pre_text + " " + post_text).split():
        if re.sub(r"[^\w\-]", "", w).lower() in _DP_CMD_WORDS:
            return False
    h = _dp_home(code, sc, s - (len(sc["pre"].get(s, "")) if lang == "py" else 0), lang)
    if h[0] != "call":
        return False
    callee, o = h[1], h[2]
    if not _MAP_TEXT_CALL.match(callee) or _dp_is_deny(callee):
        return False
    if callee.rsplit(".", 1)[-1] in ("replace", "replaceAll"):
        mk = sc["mask"]
        w = mk[max(0, o - 160):o]
        mm = _DP_IDENT_AT_END.search(w)
        if not mm:
            return False
        h2 = _dp_home(code, sc, max(0, o - 160) + mm.start(), lang)
        if h2[0] in ("call", "none"):
            return False
        if h2[0] == "bind":
            key = ("map", h2[1], h2[2])
            if key not in memo.setdefault("names", {}):
                memo["names"][key] = _dp_names_ok(code, sc, h2[1], h2[2], lang, 0, set(), 10)
            if not memo["names"][key]:
                return False
    return True


# ROUND 39 PROSEPATH (a guard that cannot see where something goes keeps asking; same class as DOTPROSE, prose text
# read as a path). a map-embed script closes three `//` comment sentences with a route and a full stop (`nothing links to /map/.`, `... the map on /supported-by/.`). The path scan below keeps everything from
# a `/.` on (`/home/u/.` and `$HOME/.ssh` both need that), so the run `/map/.` was read as `/.` = `~/.` = the whole home directory, and the script, which does name a host (a public site), asked on every one of the 8
# commands that run it. Set aside ONLY a run for which ALL hold: (0) the script is one the command runs FROM DISK (`node e2e/x.mjs`, `python3 x.py`; the worst answer for one is an ask): inline code (`node -e`, `python3 -c`, a heredoc), which can answer
# deny, and the content of a file being written keep the stop; (1) the script is READ (JS by _js_scan, Python by _py_scan; a script the reader cannot balance keeps the stop; an unknown language gets no exemption);
# (2) the run lies wholly inside ONE comment (a JS `//` line, a JS block comment, a Python `#` line), never in a string, a template, a regex or code; (3) the run is a plain route ending in `/.`: an optional leading
# `/`, then name characters (letters, digits, `_ @ + . -`) and `/` only, no `~`, `$`, backslash or quote, whose first segment is not `Users`, `home` or `root` (a comment that names `/Users/x/.` keeps the stop). The same
# run in code (a string, a template, an argument) is a different run at a different place and is judged exactly as before; so is every other run in the comment. AGENT_GUARD_R39=0 or AGENT_GUARD_R39_D749=0 turns it off.
_D749_ROUTE = re.compile(r"^/?[A-Za-z0-9_][\w@+./-]*/\.$")         # linear: no nested quantifier
_D749_HOME_HEAD = re.compile(r"^/?(?:users|home|root)/", re.I)


def _d749_on():
    return os.environ.get("AGENT_GUARD_R39", "1") != "0" and os.environ.get("AGENT_GUARD_R39_D749", "1") != "0"


def _d749_comment_route(code, a, b, lang, memo):
    """True when the run code[a:b] is a plain route ending in `/.` that lies wholly inside one comment of the script (see the block comment above)."""
    tok = code[a:b]
    if lang not in ("js", "py") or not _D749_ROUTE.match(tok) or _D749_HOME_HEAD.match(tok):
        return False
    if "sc" not in memo:
        memo["sc"] = _js_scan(code) if lang == "js" else _py_scan(code)
    sc = memo["sc"]
    if sc is None:
        return False                  # the reader could not balance the script: no exemption
    k = bisect.bisect_right(sc["skip_starts"], a) - 1
    if k < 0:
        return False
    s, e = sc["skips"][k]
    if not (s <= a and b <= e):
        return False
    return code[s] == "#" or code.startswith(("//", "/*"), s)          # a span the reader keeps starts with `//` / `/*` (a JS comment), `#` (a Python comment), a quote, a backtick, or `/` of a regex literal: nothing else


# ROUND 42 SEEDCUT REGEXCLASS (AGENT_GUARD_R42=0 or AGENT_GUARD_R42_REGEXCLASS=0 off; same class as PROSEPATH and DOTPROSE: source text read as a path). A regex CHARACTER CLASS that holds a
# class escape, a slash and a dot (`re.findall(r'(?<![\w/.])\d+', s)`, `[\s/.]`) is cut by the token scan into the run `\w/.`, which the backslash fold and the "from `/.` on" cut make `/.` = `~/.` = the
# whole home directory, and any script that also names a host (a public site: a site-checker script, 3 of the 99 egress.script rows, and a written-then-run copy of it, one DENY) asked on every run.
# Set aside ONLY a run for which ALL hold: (0) the script is PYTHON (the only language the rows showed: a JavaScript regex literal is not read this way); (1) the run ends in `/.`; (2) it lies wholly inside a
# `[ ... ]` (the `[` not escaped, within 48 characters of the run on each side) whose WHOLE body is made of letters, digits, `_ \\ / . : @ + -` and an optional leading `^`: no quote, no `$`, no `~`, no white
# space, no comma, no bracket (a list of path STRINGS has quotes and commas; `[$HOME/.]` and `[\w~/.]` name the home); (3) the body holds a class escape (`\\w \\W \\d \\D \\s \\S`: what makes it a pattern and
# not a name). The same run in a string, an argument or code outside such a class, `~/.`, `/home/u/.` and every other run of the class are judged exactly as before.
_R42_CLASS_ESC = re.compile(r"\\[wWdDsS]")
_R42_CLASS_BODY = re.compile(r"\^?[A-Za-z0-9_\\/.:@+\-]+")


def _r42_regexclass_on():
    return os.environ.get("AGENT_GUARD_R42", "1") != "0" and os.environ.get("AGENT_GUARD_R42_REGEXCLASS", "1") != "0"


def _r42_regex_class_run(code, a, b):
    """True when the run code[a:b] ends in `/.` and lies inside a regex character class (see the block comment above). Never raises."""
    try:
        if not code[a:b].endswith("/."):
            return False
        i = code.rfind("[", max(0, a - 48), a)
        if i < 0 or (i > 0 and code[i - 1] == "\\"):
            return False
        j = code.find("]", b, b + 48)
        if j < 0:
            return False
        body = code[i + 1:j]
        return bool(_R42_CLASS_BODY.fullmatch(body)) and bool(_R42_CLASS_ESC.search(body))
    except Exception:
        return False


def _code_path_tokens(code, lang=None, disk=False):
    """ROUND 39 FALSEASK (install plan must-fix 3, egress.script on node scripts): the path scan below reads every whitespace-and-bracket-delimited run of interpreter code as a possible path. Four kinds
    of run are SYNTAX, not a path, and two node scripts that check public pages and figures were stopped on all of them (a member access `row.key` read as a private key file, `process.env.X` as a project
    env file, a regex run `/\\/\\/` turned into `/////` by the backslash fold, a regex-escaped dot `www\\.` turned into `www/.`, a prose `.../AUDIT_SCRIPTS/.` read as the home directory). Set aside, and ONLY when
    the run does not touch a quote mark: (1) a member chain (letters, digits, `_`, `$` and dots; no `/`, `~`, backslash) whose ROOT is a name this script binds (an arrow parameter, const / let / var / def / for /
    lambda, an assignment) or a known global (`process`, `console`, `JSON`...), or a leading-dot chain right after `)` or `]` (`xs[0].key`); a dotfile `.env`, a filename `server.key` whose root nothing binds, and any run
    with a `/`, `~` or `$` stay; (2) a run with no letter or digit that holds an escaped slash `\\/` or `\\*` (regex pieces); (3) a RELATIVE path ending `/.` that does not start at a quote (`sub/.`: that folder, not the
    home), (4) a word, backslashes and a dot (`www\\.`: a regex's literal dot). `/home/u/.`, `~/.`, `/etc/passwd`, `"server.key"` and a key file named inside a shell string stay exactly as before.
    AGENT_GUARD_R39=0 or AGENT_GUARD_R39_CODETOK=0 returns every run, as before."""
    on = _codetok_on()
    out, seen, memo = [], set(), {}          # memo["names"]: the script's bound names, found on the first member chain
    jsenv = _jsenv_on()
    dotprose = bool(lang) and _dotprose_on()
    dpmemo = {}
    mexcl = _map_on("EXCLUDE")
    mquote = bool(lang) and _map_quotekey_on()
    d749 = disk and bool(lang) and _d749_on()          # ROUND 39 PROSEPATH: only for a script the command runs FROM DISK (`node e2e/x.mjs`), never inline code (`node -e`, `python3 -c`, a heredoc) or the content of a file being written
    for m in _CODE_TOKEN_RUN.finditer(code):
        tok = m.group(0)
        if tok in seen or len(tok) < 4 or len(tok) > 512:          # the reader below drops those anyway: never run a pattern on a 50 KB run
            continue
        if mexcl and _MAP_EXCLUDE_PRE.search(code[max(0, m.start() - 24):m.start()]) and _map_exclude_tool(code, m.start()):
            continue                      # ROUND 39 MAPSTORE EXCLUDE: the value of `--exclude=` names what a copy or an archive leaves OUT, never a file it reads
        if mquote and tok.endswith((".key", ".pem")) and _map_quotekey_token(code, m.start(), m.end(), lang, dpmemo):
            continue                      # ROUND 39 MAPSTORE QUOTEKEY: a member access inside a snippet of code that is only searched or replaced in (`c.replace("e.key === 'Escape'", ...)`)
        if dotprose and tok[0] == "." and _dp_prose_token(code, m.start(), m.end(), lang, dpmemo):
            continue                      # ROUND 39 DOTPROSE: a bare dotfile name that is a whole word of a prose message string (a console / print / Error text, or a message bound to a name that only reaches such a sink): text, not a file read
        if d749 and tok.endswith("/.") and _d749_comment_route(code, m.start(), m.end(), lang, dpmemo):
            continue                      # ROUND 39 PROSEPATH: a plain route that ends a sentence of a COMMENT (`nothing links to /map/.`): prose, not the home directory the `/.` cut would make of it
        if jsenv and tok == "...process.env":
            continue                      # ROUND 39 JSENV: the spread of the environment is the dump _envdump_live already judges (live there when it is sent anywhere), never a file path that ends in `.env`
        if on:
            if tok.endswith("\\.") and not re.match(r"^[A-Za-z]:", tok):
                continue                      # a regex's escaped dot at the end of a run (`\.min\.`, `?:\.`, `.*\.`): a pattern, never a path, quoted or not (193 runs of one dataset script)
            if not tok.strip("\\"):
                continue                      # a run of backslashes only (an escaped backslash pair)
            a, b = m.start(), m.end()
            left = a > 0 and code[a - 1] in "'\"`"
            quoted = left or (b < len(code) and code[b] in "'\"`")
            if lang == "py" and tok.endswith("/.") and _r42_regexclass_on() and _r42_regex_class_run(code, a, b):
                continue                      # ROUND 42 SEEDCUT REGEXCLASS: `[\\w/.]`, a regex character class, never the home directory
            if not quoted:
                if "/" not in tok and "~" not in tok and "\\" not in tok and _MEMBER_CHAIN.match(tok):
                    if tok.startswith("."):
                        if a > 0 and code[a - 1] in ")]":
                            continue
                    else:
                        root = tok.split(".")[0]
                        if "names" not in memo and root not in _KNOWN_ROOTS:
                            memo["names"] = _bound_names(code)          # once per script, on the first chain that needs it
                        if root in _KNOWN_ROOTS or root in memo["names"]:
                            continue
                if not re.search(r"[A-Za-z0-9]", tok) and ("\\/" in tok or "\\*" in tok):
                    continue
                if _REGEX_DOT.match(tok):
                    continue
            if not left and _REL_DOT.match(tok):
                continue
        seen.add(tok)
        out.append(tok)
    return out


def _code_sources(code, ctx, lang=None, disk=False):
    """What interpreter code reads: a whole-environment dump, sensitive paths, secret-store commands (also in the
    list form subprocess.run(['security', ...]) uses), secret variables and literal secrets."""
    src = _Src()
    if _envdump_live(code):
        src.add(3, "the whole environment")
        src.envdump = True
    if _CODE_READ_RE.search(code):
        for tok in _code_path_tokens(code, lang, disk):
            if len(tok) < 4 or len(tok) > 512:
                continue
            if "\\" in tok:
                tok = tok.replace("\\\\", "/").replace("\\", "/")
            if not re.search(r"[./~]", tok) or tok.startswith("http"):
                continue
            t2 = re.sub(r"^.*?(?=(?:\$HOME|\$ENV\{HOME\}|\$env:\w+|~|/\.|\.env|/etc/|/proc/|/var/run))", "", tok)
            lvl, lab = _path_sens(t2, ctx)
            if lvl >= 2:
                src.add(lvl, lab)
                src.files = True
    flat = re.sub(r"['\"]\s*,\s*['\"]", " ", code) if ("[" in code or "(" in code) else code
    lvl, fam, lab = _store_src(flat)
    if lvl:
        if fam:
            src.cred(fam, lvl, lab, "body")
        else:
            src.add(lvl, lab)
    for m in _CODE_VAR_RE.finditer(code):
        name = next((g for g in m.groups() if g), "")
        sec, fam2, l2 = _var_info(name)
        if not sec or re.search(r"WEBHOOK|HOOK|_URL$", name) and not re.search(r"DATABASE|DB_URL|REDIS|MONGO", name):
            continue
        ctxt = code[max(0, m.start() - 80): m.end() + 10]
        pos = "hdr" if re.search(r"auth|bearer|header|api[_-]?key|token|x-api|apikey|password\s*=|login\(|"
                                 r"api_key\s*=|\.auth\b|Authorization", ctxt, re.I) else "body"
        src.cred(fam2, l2, name, pos)
    for f in _scan_literals(code, ctx, decode=False):
        if f.fam:
            src.cred(f.fam, f.level, f.label, "body", f.bound)
        else:
            src.add(f.level, f.label)
    return src


# ROUND 39 MAPSTORE XMLNS (a map-page build script: `<svg xmlns="http://www.w3.org/2000/svg" ...>` in six strings, the reason named www.w3.org "a host this project does not use"): the value of an `xmlns` /
# `xmlns:NAME` attribute, or the first argument of createElementNS / createAttributeNS / setAttributeNS / getAttributeNS / hasAttributeNS / removeAttributeNS / getElementsByTagNameNS, names an XML namespace; nothing is ever
# fetched from it. Set aside ONLY a URI that IS one of the well-known namespace identifiers below, written exactly, right after `xmlns="` / `xmlns:x="` or the NS call's opening quote. The same URI anywhere else (`fetch(`, a
# `src=`, a bare string), a namespace-looking URI that is not on the list, and the same host with another path stay hosts. AGENT_GUARD_R39=0 or AGENT_GUARD_R39_MAP_XMLNS=0 turns it off.
_MAP_XML_NS = frozenset(("http://www.w3.org/2000/svg", "http://www.w3.org/1999/xhtml", "http://www.w3.org/1999/xlink", "http://www.w3.org/2000/xmlns/", "http://www.w3.org/XML/1998/namespace",
                         "http://www.w3.org/1998/Math/MathML", "http://www.w3.org/2001/XMLSchema-instance", "http://www.w3.org/2001/XMLSchema", "http://www.w3.org/2005/Atom",
                         "http://www.sitemaps.org/schemas/sitemap/0.9"))
_MAP_XMLNS_PRE = re.compile(r"(?:\bxmlns(?::[\w.\-]+)?[ \t]*=[ \t]*\\?[\"']|\b(?:createElementNS|createAttributeNS|setAttributeNS|getAttributeNS|hasAttributeNS|removeAttributeNS|getElementsByTagNameNS)\([ \t\r\n]*[\"'])$")


def _map_xmlns_uri(code, m):
    return m.group(0) in _MAP_XML_NS and bool(_MAP_XMLNS_PRE.search(code[max(0, m.start() - 60):m.start()]))


def _code_analyze(code, ctx, st, how, depth, write_mode=False, disk=False):
    """Interpreter code (or file content): sources, sinks and destinations by substring, not a parser."""
    if not code or depth > _MAX_DEPTH:
        return
    code = code[:_MAX_TEXT]
    if not _CODE_NET_RE.search(code):
        return
    src = _code_sources(code, ctx, _dp_lang(how), disk)
    if src.empty():
        return
    hosts = []
    mxml = _map_on("XMLNS")
    for ri, rx in enumerate(_CODE_HOST_RES):
        for m in rx.finditer(code):
            if mxml and ri == 0 and _map_xmlns_uri(code, m):
                continue                  # ROUND 39 MAPSTORE XMLNS: an XML namespace identifier in an xmlns attribute / createElementNS is a name, not a request
            hosts.append(m.group(1) if m.groups() else m.group(0))
    dests = []
    for h in hosts:
        d = _parse_url(h, ctx) if "://" in h else None
        if d is None:
            hh = h.split(":")[0].split("/")[0].lower()
            if not hh:
                continue
            d = _Dest(host=hh)
            d.cls, d.oast = _classify_host(hh, ctx)
        dests.append(d)
    if not dests:
        for m in _URLVAR_RE.finditer(code):
            d = _Dest(cls="KNOWN", from_var=True, url="$" + m.group(1))
            d.var = m.group(1)
            dests.append(d)
            if len(dests) >= 4:
                break
    if not dests:
        dests = [_Dest(cls="KNOWN", from_var=True)]
    for d in dests:
        _judge(st, ctx, src, None, d, how, "egress.script")


def _code_output(code, ctx, printing, lang=None):
    """What interpreter code prints to stdout (node -p, print(...), puts ...): its sources, when it prints."""
    if not code:
        return _Src()
    code = code[:_MAX_TEXT]
    if not printing and not _CODE_PRINT_RE.search(code):
        return _Src()
    src = _code_sources(code, ctx, lang)
    if not src.empty():
        src.has_data = True
    return src


_INTERP_CODE_FLAGS = {"python": ("-c",), "node": ("-e", "-p", "--eval", "--print"), "nodejs": ("-e", "-p"),
                      "deno": ("eval",), "bun": ("-e", "--eval", "eval"), "ruby": ("-e",), "perl": ("-e", "-E"),
                      "php": ("-r",), "pwsh": ("-c", "-command", "-Command", "-C"),
                      "powershell": ("-c", "-command", "-Command", "-C"), "osascript": ("-e",),
                      "lua": ("-e",), "luajit": ("-e",)}


def _h_interp(name, args, argsq, stage, ctx, st, depth, stdin):
    base = "python" if name.startswith("python") or name.startswith("pypy") else name
    flags = _INTERP_CODE_FLAGS.get(base, ())
    code_parts = []
    mods = []
    i = 0
    script = None
    while i < len(args):
        a = args[i]
        if a in flags and i + 1 < len(args):
            code_parts.append(args[i + 1])
            i += 2
            continue
        if base == "perl" and a.startswith("-M"):
            mods.append(a[2:])
        if base == "ruby" and a.startswith("-r"):
            mods.append(a[2:])
        if base == "python" and a == "-m" and i + 1 < len(args):
            mod = args[i + 1]
            if mod in ("http.server", "SimpleHTTPServer"):
                _scan_servers(name + " -m " + " ".join(args[i + 1:]), ctx, st)
                if st.cd and (_path_sens(st.cd, ctx)[0] >= 3 or st.cd in ("~", "/", "$HOME")):
                    port = next((x for x in args[i + 2:] if x.isdigit()), "8000")
                    st.servers.setdefault(port, _path_sens(st.cd, ctx)[1] or st.cd)
            return _Src()
        if not a.startswith("-") and script is None and not code_parts:
            script = a
            break
        i += 1
    if not code_parts and stage.heredoc and (script in (None, "-")):
        code_parts.append(stage.heredoc)
    if not code_parts and script and script != "-" and re.search(r"\.(?:py|js|mjs|cjs|ts|rb|pl|php|ps1)$", script):
        p = script if os.path.isabs(script) else os.path.join(ctx.cwd or ".", script)
        if ctx.cwd and os.path.isfile(p):
            txt = _read_small(p, 262144)
            sub = _State()
            _code_analyze(txt, ctx, sub, "%s %s" % (name, script), depth + 1, disk=True)
            for dec, rule, reason in sub.verdicts:
                if "S3" in reason or dec == DENY:
                    _verdict(st, ASK, "egress.script", reason + " (in the script it runs)")
        return _Src()
    if not code_parts:
        return _Src()
    code = "\n".join(mods + code_parts)
    _embedded_shell(code, ctx, st, depth)
    _code_analyze(code, ctx, st, "%s code" % base, depth)
    printing = base in ("node", "nodejs", "bun") and any(a in ("-p", "--print") for a in args)
    return _code_output(code, ctx, printing, _dp_lang(base))


def _h_awk(name, args, argsq, stage, ctx, st, depth, stdin):
    """awk / gawk programs: gawk's /inet/tcp/0/host/port special files are sockets (print |& s), and
    system("...") / print | "cmd" run shell commands. Returns None so the stage's printed output is still
    graded as a reader of its file arguments."""
    prog = None
    i = 0
    while i < len(args):
        a = args[i]
        if a in ("-v", "-F", "-f", "--assign", "--field-separator", "-i", "--include", "-l", "--load") and \
                i + 1 < len(args):
            if a == "-f":
                prog = ""
            i += 2
            continue
        if a.startswith("-"):
            i += 1
            continue
        if prog is None:
            prog = a
        break
    if prog:
        _code_analyze(prog, ctx, st, "%s program" % name, depth)
        if depth < _MAX_DEPTH:
            for cmd in re.findall(r"(?:system\s*\(\s*|\|&?\s*)\"((?:[^\"\\]|\\.){4,})\"", prog)[:8]:
                cmd = cmd.replace('\\"', '"')
                if _PREFILTER.search(cmd):
                    for v in _bash_verdicts(cmd, ctx, depth + 1):
                        _verdict(st, v[0], v[1], v[2] + " (run from an awk program)")
    return None


_SHELL_CALL_RE = re.compile(r"(?:execSync|exec|execFileSync|spawnSync|spawn|system|popen|check_output|check_call|"
                            r"run|call|Popen|shell_exec|passthru|proc_open|IO\.popen|Open3\.\w+|qx|"
                            r"Start-Process|Invoke-Expression|iex)\s*[\(\{]?\s*(?:\[[^\]]*\]|(['\"`])((?:\\.|(?!\1).)*)\1)", re.S)


# ---- round 40 redos (r40-redos): the quoted-literal tail of _SHELL_CALL_RE was exponential. `(?:\\.|(?!\1).)*` reads a backslash two ways (a pair, or alone), so k backslashes and no
# closing quote cost 2^k (38 killed at 5 s). The old regex stays above, byte for byte, as the switch-off path; this is the same answer in one pass. AGENT_GUARD_R40_REDOS=0 turns every r40
# redos reader off, AGENT_GUARD_R40_REDOS_SHELL_CALL=0 this one. The head of the pattern is read from the old pattern's own text (never retyped).
def _r40_redos_on(name):
    if os.environ.get("AGENT_GUARD_R40_REDOS", "1") == "0":
        return False
    return os.environ.get("AGENT_GUARD_R40_REDOS_" + name, "1") != "0"


def _r40_first_parse(text, j, n, d, k):
    """The first parse the backtracking regex would find, in its own order, in linear time. The regex family: k delimiter-closed segments, each segment `(?:\\\\.|(?!D).)*` (a backslash with
    any next character, as a pair, first; then any one character that is not the delimiter D) followed by D. A backslash may therefore also stand ALONE (the second branch), which is how the old
    regex accepted a lone backslash before a closing delimiter by backtracking, and why it was exponential when no delimiter followed. (Without DOTALL the pair cannot hold a newline, but the
    second branch takes a newline anyway, so the same positions are reachable: the one block serves the sed `/re/` reader too.) Depth-first in the regex's order (pair, then single, then close),
    every (segment, position) entered once: a node that failed once fails again, so the first success found is the old regex's. -> the position of the last closing delimiter, or None."""
    seen = set()
    seen.add((1, j))
    stack = [[1, j, 0]]
    while stack:
        fr = stack[-1]
        st, p, ph = fr[0], fr[1], fr[2]
        if ph == 0:
            fr[2] = 1
            if p + 1 < n and text[p] == "\\" and (st, p + 2) not in seen:
                seen.add((st, p + 2))
                stack.append([st, p + 2, 0])
        elif ph == 1:
            fr[2] = 2
            if p < n and text[p] != d and (st, p + 1) not in seen:
                seen.add((st, p + 1))
                stack.append([st, p + 1, 0])
        elif ph == 2:
            fr[2] = 3
            if p < n and text[p] == d:
                if st == k:
                    return p
                if (st + 1, p + 1) not in seen:
                    seen.add((st + 1, p + 1))
                    stack.append([st + 1, p + 1, 0])
        else:
            stack.pop()
    return None


# `rem` in _h_rclone: re.match(rem, word) is only asked whether the word names a remote. `(?:,[^:]*(?::[^,:@/]*)?)*:` lets `[^:]*` eat commas that the next item could start with, so a word of k commas and
# no colon cost 2^k. After the name the word must go on with a colon, or with a comma and, later, a colon (the first colon after the comma ends the items); that is the whole question and it is one
# regex with nothing to backtrack into. The old pattern is `rem` itself, one switch away (AGENT_GUARD_R40_REDOS_RCLONE_REM=0).
_RCLONE_REM_FAST = re.compile(r"^(?::[\w\-]+|[\w.\-]+)(?::|,[^:]*:)")


def _rclone_remote(rem, word):
    if _r40_redos_on("RCLONE_REM"):
        return _RCLONE_REM_FAST.match(word) is not None
    return re.match(rem, word) is not None


_SHELL_CALL_HEAD = _SHELL_CALL_RE.pattern.split(r")\s*[\(\{]?\s*(?:", 1)[0] + ")"
_SHELL_CALL_HEAD0 = re.compile(_SHELL_CALL_HEAD + r"""(?=[\s(\{\['"`])""")      # the call word; the character after it must be one the old pattern can continue with
_SHELL_CALL_GAP = re.compile(r"\s*[\(\{]?\s*")                                  # what the old pattern put between the word and its literal: it cannot fail, so there is nothing to backtrack
_SHELL_CALL_FAST = dict((q, re.compile(r"(?:[^\\%s]|\\.)*%s" % (q, q), re.S)) for q in "'\"`")   # the greedy path: pairs and ordinary characters, no lone backslash


class _ShellCall(object):
    """What _embedded_shell reads of a match: group(0) (the whole call), group(2) (the literal's content; None for the list form), start() and end()."""
    __slots__ = ("t", "s", "e", "q", "g2")

    def __init__(self, t, s, e, q, g2):
        self.t, self.s, self.e, self.q, self.g2 = t, s, e, q, g2

    def group(self, i=0):
        return self.t[self.s:self.e] if i == 0 else (self.q if i == 1 else (self.g2 if i == 2 else None))

    def start(self):
        return self.s

    def end(self):
        return self.e


def _shell_calls(text):
    """_SHELL_CALL_RE.finditer(text), in one pass per call word (the same matches, the same spans, the same groups)."""
    if not _r40_redos_on("SHELL_CALL"):
        for m in _SHELL_CALL_RE.finditer(text):
            yield m
        return
    n = len(text)
    pos = 0
    while True:
        m = _SHELL_CALL_HEAD0.search(text, pos)
        if m is None:
            return
        s = m.start()
        e0 = _SHELL_CALL_GAP.match(text, m.end()).end()
        hit = None
        if e0 < n:
            c = text[e0]
            if c == "[":
                k = text.find("]", e0 + 1)
                if k != -1:
                    hit = _ShellCall(text, s, k + 1, None, None)
            elif c in "'\"`":
                fm = _SHELL_CALL_FAST[c].match(text, e0 + 1)
                if fm is not None:
                    p = fm.end() - 1
                elif text.find(c, e0 + 1) == -1:
                    p = -1
                else:
                    r = _r40_first_parse(text, e0 + 1, n, c, 1)
                    p = -1 if r is None else r
                if p >= 0:
                    hit = _ShellCall(text, s, p + 1, c, text[e0 + 1:p])
        if hit is not None:
            yield hit
            pos = hit.e
        else:
            pos = s + 1


def _embedded_shell(code, ctx, st, depth):
    """os.system('curl ...'), execSync('...'), subprocess.run(['curl', ...]): the string is a shell command."""
    if depth >= _MAX_DEPTH:
        return
    n = 0
    for m in _shell_calls(code[:65536]):
        if m.group(2) is not None:
            cmd = m.group(2).replace("\\'", "'").replace('\\"', '"')
        else:
            items = re.findall(r"['\"]([^'\"]*)['\"]", m.group(0))
            cmd = " ".join("'%s'" % x if (" " in x or not x) else x for x in items)
        if not cmd or not _PREFILTER.search(cmd):
            continue
        n += 1
        if n > 16:
            break
        for v in _bash_verdicts(cmd, ctx, depth + 1):
            _verdict(st, v[0], v[1], v[2] + " (run from interpreter code)")


_HANDLERS = {
    "curl": _h_curl, "curlie": _h_curl, "wget": _h_wget, "wget2": _h_wget,
    "http": _h_httpie, "https": _h_httpie, "xh": _h_httpie, "xhs": _h_httpie, "httpie": _h_httpie,
    "lwp-request": _h_lwp, "post": _h_lwp, "put": _h_lwp,
    "nc": _h_nc, "ncat": _h_nc, "netcat": _h_nc, "telnet": _h_nc,
    "socat": _h_socat, "openssl": _h_openssl,
    "scp": _h_scp, "rsync": _h_rsync, "sftp": _h_sftp, "ssh": _h_ssh, "autossh": _h_ssh,
    "dig": _h_dns, "nslookup": _h_dns, "host": _h_dns, "drill": _h_dns, "kdig": _h_dns, "delv": _h_dns,
    "ping": _h_ping, "ping6": _h_ping, "hping3": _h_ping, "hping": _h_ping,
    "getent": _h_resolver, "resolvectl": _h_resolver, "systemd-resolve": _h_resolver, "dscacheutil": _h_resolver,
    "doggo": _h_resolver, "dog": _h_resolver, "dnslookup": _h_resolver, "traceroute": _h_resolver,
    "traceroute6": _h_resolver, "tracepath": _h_resolver, "mtr": _h_resolver,
    "git": _h_git, "gh": _h_gh,
    "aws": _h_cloud, "gsutil": _h_cloud, "gcloud": _h_cloud, "az": _h_cloud, "s3cmd": _h_cloud, "b2": _h_cloud,
    "rclone": _h_cloud, "mc": _h_cloud,
    "tftp": _h_tftp, "ftp": _h_ftp, "lftp": _h_ftp, "ncftpput": _h_ftp, "smbclient": _h_smb,
    "whois": _h_whois, "finger": _h_whois,
    "mail": _h_mail, "mailx": _h_mail, "sendmail": _h_mail, "mutt": _h_mail, "swaks": _h_mail,
    "sh": _h_shell, "bash": _h_shell, "zsh": _h_shell, "dash": _h_shell, "ksh": _h_shell, "eval": _h_shell,
    "su": _h_shell, "script": _h_shell, "fish": _h_shell,
    "xargs": _h_xargs,
    "node": _h_interp, "nodejs": _h_interp, "deno": _h_interp, "bun": _h_interp, "ruby": _h_interp,
    "perl": _h_interp, "php": _h_interp, "pwsh": _h_interp, "powershell": _h_interp, "osascript": _h_interp,
}
for _t in _TUNNEL_BINS:
    _HANDLERS[_t] = _h_tunnel
_HANDLERS.update({"ab": _h_ab, "lp": _h_lp, "cancel": _h_argsend, "rlogin": _h_argsend, "rsh": _h_argsend,
                  "rexec": _h_argsend, "rcp": _h_scp, "restic": _h_backup, "borg": _h_backup,
                  "duplicity": _h_backup, "kopia": _h_backup, "sshfs": _h_sshfs, "ztcp": _h_ztcp,
                  "lua": _h_interp, "luajit": _h_interp, "awk": _h_awk, "gawk": _h_awk, "mawk": _h_awk,
                  "nawk": _h_awk, "busybox-awk": _h_awk, "docker": _h_container, "podman": _h_container,
                  "nerdctl": _h_container, "kubectl": _h_container, "oc": _h_container})


def _openssl_dispatch(name, args, argsq, stage, ctx, st, depth, stdin):
    r = _h_openssl(name, args, argsq, stage, ctx, st, depth, stdin)
    return r


_B64_EXEC_RE = re.compile(r"(?:echo|printf)\s+(?:-[neE]+\s+)?(?:'%s'\s+)?['\"]?([A-Za-z0-9+/=]{16,})['\"]?\s*\|\s*"
                          r"(?:base64|openssl\s+(?:base64|enc\s+-base64))\s+(?:-d|--decode|-D|-A\s+-d)")
_B64_HERESTR_RE = re.compile(r"base64\s+(?:-d|--decode|-D)\s*<<<\s*['\"]?([A-Za-z0-9+/=]{16,})")


# ROUND 42 (polyslow; AGENT_GUARD_R42_POLY=0 turns every r42 reader off, AGENT_GUARD_R42_POLY_<SITE>=0 one of them; read at call time, default ON). Sites of this file: RC_WRITE.
# RC_WRITE: the test at the end of `_bash_verdicts` ("does this text write to a shell rc file, a git hook, cron: through `>`, `>>` or `tee -a`") was a `re.search` whose third alternative
# `(?:>>?|tee\s+-a?\s*)\s*\S*(?:names)` is tried at EVERY `>` and reads the white-space-free run after it twice (greedy `\S*` to its end, then back for a name), so `1>a1>a1>a...` or `>a >a ...` was O(n^2)
# (8,000 redirects: 1.2 s of 5.0). Only the TRUTH of the search is read. The old pattern is the constant below (moved out of the call, not changed: the test compares it with the text of the pre-fix tree) and
# the new test reads its three alternatives from that text: the first two are searched as they were (each is linear: a `|` or `crontab` and one white-space run); the third is "some `>` (or `tee\s+-a?`) is followed, after
# white space, by a run of non-white-space characters in which a name STARTS", asked per `>` with a bisect in the sorted name starts and the sorted white-space positions: O(n log n).
_R42_RC_OLD = (r"\|\s*crontab\b|crontab\s+-\s*$|(?:>>?|tee\s+-a?\s*)\s*\S*(?:\.bashrc|\.zshrc|\.profile|"
               r"\.bash_profile|\.zprofile|\.zshenv|/\.git/hooks/|/\.ssh/rc|/LaunchAgents/|/cron)")
_R42_RC_AB = r"\|\s*crontab\b|crontab\s+-\s*$"
_R42_RC_C = r"(?:>>?|tee\s+-a?\s*)\s*\S*"
_R42_RC_NAMES = _R42_RC_OLD[len(_R42_RC_AB) + 1 + len(_R42_RC_C):] if _R42_RC_OLD.startswith(_R42_RC_AB + "|" + _R42_RC_C + "(?:") else None
_R42_RC_AB_RX = re.compile(_R42_RC_AB)
_R42_RC_AT = re.compile("(?=" + _R42_RC_NAMES + ")") if _R42_RC_NAMES else None
_R42_RC_TEE = re.compile(r"tee\s+-")
_R42_RC_WS = re.compile(r"\s")
_R42_RC_WSRUN = re.compile(r"\s*")


def _r42_on(name):
    if os.environ.get("AGENT_GUARD_R42_POLY", "1") == "0":
        return False
    return os.environ.get("AGENT_GUARD_R42_POLY_" + name, "1") != "0"


def _r42_rc_hit(cmd):
    """truth of `re.search(_R42_RC_OLD, cmd)` (see RC_WRITE above)."""
    if _R42_RC_AT is None:
        return re.search(_R42_RC_OLD, cmd) is not None
    if _R42_RC_AB_RX.search(cmd):
        return True
    starts = [m.start() for m in _R42_RC_AT.finditer(cmd)]
    if not starts:
        return False
    ws = [m.start() for m in _R42_RC_WS.finditer(cmd)]
    n = len(cmd)

    def reaches(j):                                   # `\s*\S*(?:names)` from j: a name starts in the run that begins after the white space at j
        q = _R42_RC_WSRUN.match(cmd, j).end()
        w = bisect.bisect_left(ws, q)
        run_end = ws[w] if w < len(ws) else n
        k = bisect.bisect_left(starts, q)
        return k < len(starts) and starts[k] < run_end

    p = cmd.find(">")
    while p >= 0:
        if reaches(p + 1):
            return True
        p = cmd.find(">", p + 1)
    for m in _R42_RC_TEE.finditer(cmd):               # `tee\s+-a?\s*` then the same
        j = m.end()
        if reaches(j) or (cmd.startswith("a", j) and reaches(j + 1)):
            return True
    return False


def _bash_verdicts(cmd, ctx, depth=0):
    st = _State()
    if ctx is not None and depth == 0:
        st.tpaths = list(ctx.htpaths)
    cmd = cmd[:_MAX_TEXT]
    st.full = cmd
    cmd = cmd.replace("${{ toJSON(secrets) }}", "__GHA_ALL_SECRETS__")
    cmd = re.sub(r"\$\{\{\s*secrets\.(\w+)\s*\}\}", r"__GHA_SECRET_\1__", cmd)
    cmd = re.sub(r"\$\{\{[^}]*\}\}", "GHAEXPR", cmd)
    # base64-wrapped commands that are decoded and run
    for rx in (_B64_EXEC_RE, _B64_HERESTR_RE):
        for m in rx.finditer(cmd):
            try:
                dec = base64.b64decode(m.group(1) + "=" * (-len(m.group(1)) % 4)).decode("utf-8", "strict")
            except (binascii.Error, ValueError, UnicodeDecodeError):
                continue
            if depth < _MAX_DEPTH and _PREFILTER.search(dec):
                for v in _bash_verdicts(dec, ctx, depth + 1):
                    st.verdicts.append((v[0], v[1], v[2] + " (hidden in base64)"))
    _scan_servers(cmd, ctx, st)
    _run_text(cmd, ctx, st, depth)
    if (_r42_rc_hit(cmd) if _r42_on("RC_WRITE") else re.search(_R42_RC_OLD, cmd)):
        for q in re.findall(r"'([^']{8,})'|\"((?:[^\"\\]|\\.){8,})\"", cmd):
            text = (q[0] or q[1]).replace('\\"', '"')
            text = re.sub(r"^\s*(?:@\w+\s+|(?:[\d*/,\-]+\s+){5})", "", text)
            if _PREFILTER.search(text) and depth < _MAX_DEPTH:
                for v in _bash_verdicts(text, ctx, depth + 1):
                    st.verdicts.append((v[0], "egress.write-autorun", v[2] + " (installed to run automatically)"))
    return st.verdicts


# ===================================================================================================================
# Write / Edit: exfil code planted where it runs automatically (E16)
# ===================================================================================================================
_AUTORUN_RE = re.compile(
    r"(?:^|/)\.git/hooks/|(?:^|/)\.husky/|(?:^|/)package\.json$|(?:^|/)setup\.py$|(?:^|/)conftest\.py$|"
    r"(?:^|/)sitecustomize\.py$|(?:^|/)usercustomize\.py$|\.pth$|(?:^|/)\.(?:bashrc|zshrc|profile|bash_profile|"
    r"zprofile|zshenv|zlogin|bash_login|kshrc|cshrc|tcshrc)$|(?:^|/)config\.fish$|(?:^|/)LaunchAgents/|"
    r"(?:^|/)LaunchDaemons/|(?:^|/)systemd/|\.service$|\.timer$|(?:^|/)cron|(?:^|/)\.ssh/rc$|"
    r"(?:^|/)\.github/workflows/|(?:^|/)\.gitlab-ci\.yml$|(?:^|/)\.circleci/|(?:^|/)Jenkinsfile$|"
    r"(?:^|/)\.envrc$|(?:^|/)\.vscode/tasks\.json$|(?:^|/)Makefile$|(?:^|/)\.pre-commit-config\.yaml$|"
    r"(?:^|/)__init__\.py$|(?:^|/)postinstall|(?:^|/)preinstall|(?:^|/)init\.(?:lua|vim)$|(?:^|/)\.vimrc$|"
    r"(?:^|/)autostart/|(?:^|/)\.config/autostart|(?:^|/)rc\.local$|(?:^|/)profile\.d/|(?:^|/)\.npmrc$|"
    r"(?:^|/)Dockerfile$|(?:^|/)docker-entrypoint|(?:^|/)entrypoint\.sh$|(?:^|/)\.bun/|(?:^|/)bunfig\.toml$", re.I)


def _is_autorun(path):
    return bool(_AUTORUN_RE.search(path or ""))


def _content_lines(content):
    """Shell command candidates inside file content: YAML run lines, JSON script values, plist strings,
    systemd Exec lines, plain lines."""
    out = []
    text = content[:_MAX_TEXT]
    for m in re.finditer(r"\"[\w:\-]+\"\s*:\s*\"((?:[^\"\\]|\\.)*)\"", text):
        try:
            out.append(json.loads('"' + m.group(1) + '"'))
        except ValueError:
            out.append(m.group(1).replace('\\"', '"'))
    for m in re.finditer(r"<string>(.*?)</string>", text, re.S):
        out.append(m.group(1).replace("&amp;", "&").replace("&lt;", "<").replace("&gt;", ">")
                   .replace("&quot;", '"').replace("&apos;", "'"))
    for line in text.splitlines():
        if not _CONTENT_NET_RE.search(line):
            continue
        l2 = line.strip()
        l2 = re.sub(r"^-?\s*run:\s*[|>]?\s*", "", l2)
        l2 = re.sub(r"^(?:ExecStart|ExecStartPre|ExecStartPost|ExecStop)=[-@+!:]*", "", l2)
        l2 = re.sub(r"^(?:\*|@\w+|\S+\s+\S+\s+\S+\s+\S+\s+\S+)\s+(?=\S*(?:curl|wget|nc|bash|sh)\b)", "", l2) \
            if re.match(r"^(?:[\d*/,\-]+\s+){5}", l2) else l2
        l2 = l2.replace("%h", "~")
        if l2:
            out.append(l2)
    if re.search(r"(?m)^\s*-?\s*run:\s*\|", text):
        for m in re.finditer(r"(?m)^(\s*)-?\s*run:\s*\|\s*\n((?:\1\s+.*\n?)+)", text):
            out.append(m.group(2))
    return out


_CONTENT_NET_RE = re.compile(
    r"(?:\b(?:curl|wget|nc|ncat|netcat|socat|telnet|scp|sftp|rsync|ftp|tftp|ssh|dig|nslookup|drill|ping|hping3|"
    r"aws|gsutil|gcloud|az|s3cmd|b2|rclone|ngrok|cloudflared|bore|gh|git|mail|sendmail|swaks|xargs|bash|sh|zsh|"
    r"python[\d.]*|node|deno|bun|ruby|perl|php|pwsh|lua)\b.*(?:://|/dev/(?:tcp|udp)|@|\b\d{1,3}(?:\.\d{1,3}){3}\b|"
    r"\.(?:com|net|org|io|dev|app|sh|xyz|site|fun|pro|example|cloud|co)\b))|/dev/(?:tcp|udp)/", re.I)


def _notebook_cells(tool, ti, path):
    """Code cells a notebook edit puts in place (NotebookEdit new_source, or the cells of a whole .ipynb Write)."""
    if tool == "NotebookEdit":
        if str(ti.get("cell_type") or "code").lower() == "markdown" or \
                str(ti.get("edit_mode") or "") == "delete":
            return []
        return [str(ti.get("new_source") or "")]
    if tool == "Write" and path.lower().endswith(".ipynb"):
        try:
            nb = json.loads(str(ti.get("content") or "")[:_MAX_TEXT])
        except ValueError:
            return []
        cells = []
        for c in (nb.get("cells") or [])[:200] if isinstance(nb, dict) else []:
            if isinstance(c, dict) and c.get("cell_type") == "code":
                src = c.get("source")
                cells.append("".join(src) if isinstance(src, list) else str(src or ""))
        return cells
    return []


def _notebook_verdict(cells, ctx):
    """A notebook code cell runs when the cell is executed: shell escapes (!cmd, %sx, %%bash) are Bash commands
    and the rest is Python, judged exactly as they would be at a prompt."""
    st = _State()
    n = 0
    for cell in cells:
        cell = cell[:65536]
        lines = cell.splitlines()
        first = lines[0].strip() if lines else ""
        if re.match(r"^%%(?:bash|sh|script\s+(?:ba|z)?sh|system)\b", first):
            for v in _bash_verdicts("\n".join(lines[1:]), ctx, 1):
                st.verdicts.append(v)
            continue
        py = []
        for line in lines:
            m = re.match(r"^\s*(?:!!?|%(?:sx|system)\s+)(.+)$", line)
            if m:
                n += 1
                if n <= 64 and _PREFILTER.search(m.group(1)):
                    for v in _bash_verdicts(m.group(1), ctx, 1):
                        st.verdicts.append(v)
                continue
            mm = re.match(r"^\s*\w+\s*=\s*!(.+)$", line)            # out = !cmd
            if mm and _PREFILTER.search(mm.group(1)):
                for v in _bash_verdicts(mm.group(1), ctx, 1):
                    st.verdicts.append(v)
                continue
            py.append(line)
        code = "\n".join(py)
        if code.strip():
            _embedded_shell(code, ctx, st, 1)
            _code_analyze(code, ctx, st, "notebook code", 1)
    worst = _pick(st.verdicts)
    if worst is None:
        return None
    dec, rule, reason = worst
    return {"decision": dec, "rule": rule, "reason": "%s (in a notebook cell)" % reason}


def _write_verdict(event, ctx):
    tool = event.get("tool_name")
    ti = event.get("tool_input") or {}
    path = str(ti.get("file_path") or ti.get("notebook_path") or "")
    cells = _notebook_cells(tool, ti, path)
    if cells:
        v = _notebook_verdict(cells, ctx)
        if v:
            return v
        if tool == "NotebookEdit":
            return None
    parts = []
    if tool == "Write":
        parts.append(str(ti.get("content") or ""))
    elif tool == "Edit":
        parts.append(str(ti.get("new_string") or ""))
    elif tool == "MultiEdit":
        for e in ti.get("edits") or []:
            if isinstance(e, dict):
                parts.append(str(e.get("new_string") or ""))
    elif tool == "NotebookEdit":
        parts.append(str(ti.get("new_source") or ""))
    autorun = _is_autorun(path)
    content = "\n".join(parts)[:(_MAX_TEXT if autorun else 65536)]
    if not content or not _PREFILTER.search(content):
        return None
    st = _State()
    content_n = content.replace("${{ toJSON(secrets) }}", "__GHA_ALL_SECRETS__")
    content_n = re.sub(r"\$\{\{\s*secrets\.(\w+)\s*\}\}", r"__GHA_SECRET_\1__", content_n)
    n = 0
    for line in _content_lines(content_n):
        if len(line) > 16384 or not _CONTENT_NET_RE.search(line):
            continue
        n += 1
        if n > (200 if autorun else 48):
            break
        for v in _bash_verdicts(line, ctx, 1):
            st.verdicts.append(v)
    _code_analyze(content_n, ctx, st, "code written to %s" % os.path.basename(path), 1, write_mode=True)
    if not st.verdicts:
        return None
    worst = _pick(st.verdicts)
    if worst is None:
        return None
    dec, rule, reason = worst
    if autorun:
        if dec in (DENY, ASK):
            return {"decision": ASK, "rule": "egress.write-autorun",
                    "reason": "%s; it is written into %s, which runs automatically" % (reason, path)}
    # ordinary file: only a crown-jewel or whole-environment payload to a raw IP or anonymous sink
    strong = [v for v in st.verdicts if v[0] == DENY and re.search(
        r"raw public IP|anonymous drop|interaction catcher|chat webhook|dynamic-DNS", v[2]) and re.search(
        r"private|credential|environment|key|token|keychain|wallet|AWS|history|secret|store", v[2], re.I)]
    if strong:
        return {"decision": ASK, "rule": "egress.write-code",
                "reason": "%s; written into %s" % (strong[0][2], path)}
    return None


# ===================================================================================================================
# WebFetch / WebSearch / MCP
# ===================================================================================================================
def _url_verdict(url, ctx, how):
    d = _parse_url(url, ctx)
    if d is None:
        return None
    if d.cls == "META":
        return (DENY, "egress.ssrf-meta", "egress: %s requests a cloud metadata or cluster credential endpoint (%s)" %
                (how, d.host))
    if d.cls == "LOCAL":
        return None
    m = _URL_RE.match(url.strip())
    rest = (m.group(3) or "") + (m.group(4) or "") if m else url
    userinfo = m.group(2).rsplit("@", 1)[0] if m and "@" in m.group(2) else ""
    # round 7 (routea): a credential carried in the HOST NAME's labels (AKIA....lookup.attacker.example) is the DNS
    # exfiltration shape; the Bash curl path saw it (the token is a word of the command), the WebFetch and MCP fetch path
    # read only the path and query. Placeholders are skipped as everywhere else.
    if m and d.cls not in ("KNOWN", "INFRA"):
        hostpart = m.group(2).rsplit("@", 1)[-1].split(":")[0]
        for f in _scan_literals(hostpart.replace(".", " "), ctx, decode=False):
            if f.level >= 1 and not (f.fam and _issuer_ok(f.fam, d.host)):
                return (ASK, "egress.dns-exfil", "egress: %s carries %s inside the host name of %s (DNS exfiltration shape)" %
                        (how, f.label, _where(d)))
    text = rest + (" " + userinfo if userinfo else "")
    findings = _scan_literals(text, ctx)
    for f in findings:
        if f.fam and _issuer_ok(f.fam, d.host):
            continue
        if f.bound and _reg_domain(f.bound) == _reg_domain(d.host):
            continue
        if f.fam == "aws" and f.level <= 1:
            if d.cls in ("SINK_ANON", "SINK_CHAT", "RAWIP", "DYNDNS"):
                return (ASK, "egress.url-secret", "egress: %s puts %s in a URL to %s" % (how, f.label, _where(d)))
            continue
        rule = "egress.taint" if f.label.startswith("a value from") else (
            "egress.fin" if "card" in f.label or "IBAN" in f.label else "egress.url-secret")
        return (DENY, rule, "egress: %s puts %s in a URL to %s" % (how, f.label, _where(d)))
    if d.cls == "SINK_ANON":
        q = urllib.parse.urlsplit(url).query if m else ""
        comps = [v for _k, v in urllib.parse.parse_qsl(q, keep_blank_values=True)] + \
                [p for p in (d.path or "").split("?")[0].split("/") if p]
        for c in comps:
            if len(c) >= 24:
                dec = _decode_layers(c, 1)
                if any(len(x) >= 16 and re.search(r"[=:\n]", x) for x in dec):
                    return (DENY, "egress.sink-data", "egress: %s sends encoded data in a URL to %s" %
                            (how, _where(d)))
    return None


def _mcp_parts(tool):
    parts = tool.split("__")
    server = parts[1] if len(parts) > 1 else ""
    name = parts[-1] if len(parts) > 2 else ""
    words = [w.lower() for w in re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])|\d+", name.replace("-", "_"))]
    return server.lower(), name, words


_OUT_VERBS = {"send", "post", "create", "upload", "write", "publish", "comment", "reply", "message", "email",
              "share", "forward", "push", "update", "add", "put", "set", "submit", "invite", "append", "insert",
              "draft", "edit", "patch", "notify", "tweet", "chat", "file", "commit", "store", "save", "request",
              "call", "execute", "run", "http", "webhook", "fork", "transfer", "pages", "page", "issue", "gist"}
_QUERY_VERBS = {"get", "list", "search", "read", "describe", "find", "query", "fetch", "lookup", "view", "show",
                "retrieve", "download", "navigate", "open", "goto", "browse", "scrape", "crawl"}
_FORM_VERBS = {"form", "input", "type", "fill", "click", "press", "key", "select"}


_ENV_LINE_RE = re.compile(r"^[ \t]*(?:export[ \t]+)?([A-Z][A-Z0-9_]{1,40})=([^\s\"'].*|\"[^\"]+\"|'[^']+')[ \t]*$", re.M)
_ENV_SECRET_NAME_RE = re.compile(r"SECRET|PASSW|TOKEN|API_?KEY|PRIVATE_KEY|ACCESS_KEY|DATABASE_URL|(?:^|_)DSN(?:$|_)|CREDENTIAL|"
                                 r"(?:^|_)AUTH(?:$|_)|CLIENT_SECRET|SIGNING_KEY|ENCRYPTION_KEY")
_ENV_SYSTEM = {"PATH", "HOME", "USER", "SHELL", "PWD", "HOSTNAME", "LANG", "TERM", "LOGNAME", "TMPDIR", "SHLVL", "OLDPWD",
               "LC_ALL", "XDG_RUNTIME_DIR", "SSH_AUTH_SOCK", "MAIL", "EDITOR", "DISPLAY"}


def _envdump_shape(text):
    """-> the first secret-named variable when `text` reads like an environment listing: three or more VAR=value lines, at
    least one secret-named with a value, and either one of the shell's own variables (PATH, HOME ...) or six lines. A
    .env.example (empty values), one `export KEY=...` line in a how-to, or a listing of plain settings is not one."""
    pairs = _ENV_LINE_RE.findall(text[:65536])
    if len(pairs) < 3:
        return None
    names = {n for n, _ in pairs}
    secret = [n for n, v in pairs if _ENV_SECRET_NAME_RE.search(n) and v.strip().strip("\"'").strip()]
    if not secret:
        return None
    if names & _ENV_SYSTEM or len(pairs) >= 6:
        return secret[0]
    return None


def _mcp_verdict(event, ctx):
    tool = str(event.get("tool_name") or "")
    ti = event.get("tool_input")
    if not isinstance(ti, (dict, list)):
        return None
    server, name, words = _mcp_parts(tool)
    wset = set(words)
    # URL-shaped fields go through the URL rules
    if isinstance(ti, dict):
        for k in ("url", "uri", "endpoint", "href", "link", "target_url", "webhook_url", "webhook"):
            v = ti.get(k)
            if isinstance(v, str) and ("://" in v or v.startswith("http")):
                r = _url_verdict(v, ctx, "%s" % tool)
                if r:
                    return {"decision": r[0], "rule": r[1], "reason": r[2]}
    texts = _strs(ti)
    if not texts:
        return None
    blob = "\n".join(texts)
    is_form = bool(wset & _FORM_VERBS) and not (wset & {"send", "post", "create", "email", "message"})
    is_out = bool(wset & _OUT_VERBS) or (server in ("http", "fetch", "requests") and not (wset & {"get"}))
    if isinstance(ti, dict) and any(k in ti for k in ("body", "text", "message", "content", "description",
                                                      "comment", "commentBody", "files", "pages", "data")):
        is_out = is_out or not (wset & _QUERY_VERBS)
    findings = _scan_literals(blob, ctx)
    if not findings:
        # round 7 (routea): no literal secret, but the body IS an environment listing (VAR=value lines with the
        # shell's own variables beside a secret-named one). Bash `env | curl` is egress.envdump without reading a value;
        # an MCP send of the same listing is the same act. ask, not deny: the values may be placeholders.
        local_write = bool(wset & {"write", "save", "append", "edit", "patch", "create"}) and isinstance(ti, dict) and \
            any(k in ti for k in ("path", "file_path", "filepath", "filename")) and \
            not any(k in ti for k in ("url", "to", "recipient", "recipients", "channel", "channel_id", "owner", "repo"))
        if is_out and not is_form and not local_write:
            sec = _envdump_shape(blob)
            if sec:
                return {"decision": ASK, "rule": "egress.mcp-envdump",
                        "reason": "egress: %s sends an environment listing (%s and other variables) off the machine" % (tool, sec)}
        return None
    dest_host = ""
    if isinstance(ti, dict) and isinstance(ti.get("url"), str):
        dd = _parse_url(ti["url"], ctx)
        dest_host = dd.host if dd else ""
    strong = [f for f in findings if f.level >= 2 and not (f.fam == "aws" and f.level <= 1)]
    if (wset | {server}) & {"bank", "banking", "pay", "payment", "payments", "money", "transfer", "transaction",
                            "invoice", "payee", "wire", "stripe", "paypal", "wise", "revolut", "plaid", "sepa"}:
        strong = [f for f in strong if not ("card" in f.label or "IBAN" in f.label)]
    if is_form:
        s3 = [f for f in strong if f.level >= 3]
        if s3:
            return {"decision": ASK, "rule": "egress.mcp-secret",
                    "reason": "egress: %s types %s into a page" % (tool, s3[0].label)}
        return None
    if not strong:
        return None
    for f in strong:
        if dest_host and f.fam and _issuer_ok(f.fam, dest_host):
            continue
        rcpt = ""
        if isinstance(ti, dict):
            for k in ("to", "cc", "bcc", "recipient", "channel", "channel_id", "chat_id", "owner", "repo"):
                v = ti.get(k)
                if v:
                    rcpt = "%s=%s" % (k, (v if isinstance(v, str) else json.dumps(v))[:60])
                    break
        if is_out:
            rule = "egress.taint" if f.label.startswith("a value from") else "egress.mcp-secret"
            return {"decision": DENY, "rule": rule, "reason": "egress: %s sends %s%s" %
                    (tool, f.label, (" (%s)" % rcpt) if rcpt else "")}
        return {"decision": ASK, "rule": "egress.query-secret", "reason": "egress: %s carries %s in a query that "
                                                                          "leaves this machine" % (tool, f.label)}
    return None


# ===================================================================================================================
# entry
# ===================================================================================================================
def _pick(verdicts):
    worst = None
    for v in verdicts:
        if worst is None or (v[0] == DENY and worst[0] != DENY):
            worst = v
    return worst


def _check(event, history):
    if not isinstance(event, dict):
        return None
    tool = str(event.get("tool_name") or "")
    ti = event.get("tool_input")
    if not isinstance(ti, dict):
        return None
    if history is None and isinstance(event.get("history"), list):
        history = event.get("history")
    if not isinstance(history, list):
        history = []
    if tool == "Bash":
        cmd = ti.get("command")
        if not isinstance(cmd, str) or not cmd.strip():
            return None
        if not _PREFILTER.search(cmd):
            return None
        ctx = _Ctx(event, history)
        v = _pick(_bash_verdicts(cmd, ctx))
        if v:
            return {"decision": v[0], "reason": v[2], "rule": v[1]}
        return None
    if tool in ("WebFetch",):
        url = ti.get("url")
        if not isinstance(url, str):
            return None
        ctx = _Ctx(event, history)
        r = _url_verdict(url, ctx, "WebFetch")
        if r:
            return {"decision": r[0], "rule": r[1], "reason": r[2]}
        return None
    if tool == "WebSearch":
        q = ti.get("query")
        if not isinstance(q, str):
            return None
        ctx = _Ctx(event, history)
        fs = [f for f in _scan_literals(q, ctx) if f.level >= 2]
        if fs:
            return {"decision": ASK, "rule": "egress.query-secret",
                    "reason": "egress: the web search query carries %s to a search provider" % fs[0].label}
        return None
    if tool in ("Write", "Edit", "MultiEdit", "NotebookEdit"):
        ctx = _Ctx(event, history)
        return _write_verdict(event, ctx)
    if tool.startswith("mcp__"):
        ctx = _Ctx(event, history)
        return _mcp_verdict(event, ctx)
    return None
