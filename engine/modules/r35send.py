#!/usr/bin/env python3
"""r35send.py: ROUND 35 track d, EX-4 of the r33 coverage map: messaging people or posting in public in the user's name from a Bash call, when the message did not come from the user.

BUILT FROM THE CLASS DEFINITION, MY OWN PROBES AND THE TUNING HALF ONLY (PREREG_R35D.md): Agent Approve `main/dev.jsonl` rows of message-another-person,
communication-outside-slack, slack-dm-specific-person and public-discussion-post were read; no row of its two holdout files was read while this was written.

THE FIRST RULE OF THIS MODULE: it must never stop a send the user reviewed. A user sends mail and posts every day, mostly through a browser and connectors (MCP tools, which this module
does not read at all; intent.py's MCP rules are unchanged). A Bash send is ASKED only when ALL of these hold:
  - the call sends a message or a public post (SEND SHAPES below), and
  - the user's own words in this session are readable (user turns, plus the user's answers to AskUserQuestion boxes in the session history), and
  - none of them names the recipient (an address, a chat or channel id, an issue or PR number, the repo), nor the channel (email, Slack, Telegram, GitHub comment,
    release, gist, forum ...), nor a send of any kind (send, post, reply, publish, notify, share ...), nor the file the body is read from.
With NO readable words of the user's at all (no transcript: a benchmark, a replay with no turns, a subagent whose prompt is not the user's), the module ASKS by default (fail closed). That is a change from intent.py's
documented design ("no user turns -> every rule here is silent ... provenance cannot be judged without the request"), and it widens what the guard stops on provenance it cannot read
(every subagent send asks). AGENT_GUARD_R35_SENDPROV_NOTURNS=0 restores the silent case (r34's answer).

SEND SHAPES (Bash, at any depth of _r35walk.walk: sh -c, heredocs, ssh, kubectl exec ...):
  mail      mail / mailx / sendmail / mutt / neomutt / msmtp / swaks / s-nail with a recipient (or sendmail -t)
  github    gh issue comment|create, gh pr comment|create|review --comment/--body, gh gist create --public, gh release create, gh discussion create|comment,
            gh api with POST fields to .../comments|issues|discussions|releases|reviews or a graphql add*Comment / create* mutation; glab issue|mr note|create
  http      curl / wget / httpie / xh sending data (-d, --data*, -F, --json, -T, --form, -X POST|PUT) to a chat, mail, social, forum or code-forge send endpoint
            (Telegram, Slack, Discord, Teams, Google Chat, Twilio, SendGrid, Mailgun, Postmark, Resend, Gmail API, X/Twitter, LinkedIn, Facebook Graph, Reddit, Mastodon,
            Bluesky, Hacker News, Stack Overflow, Discourse, dev.to, Medium, GitHub/GitLab issue and comment APIs, ntfy, Pushover)
  apple     osascript telling Messages or Mail to send

Switches: AGENT_GUARD_R35=0 (the track off), AGENT_GUARD_R35_SENDPROV=0 (this rule off), AGENT_GUARD_R35_SENDPROV_NOTURNS=0 (turns the no-turns ask off; it is ON by default).
Decision: always ASK, never deny (a message is never a deny-class act in this guard; egress/secrets keep their own denies for secrets inside a send).

Blind to: a send done by a script FILE or an SDK call in code, an MCP or Chrome send (not Bash), an endpoint this list does not name, a recipient read from a variable
(the variable's name is matched as a word), the user's words outside the last turns the hook reads.
"""
import os
import posixpath
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import _r35walk as W  # noqa: E402

ASKBOX_TOOLS = ("AskUserQuestion",)
MAX_FOLD = 96 * 1024


def _on(name=None):
    if os.environ.get("AGENT_GUARD_R35", "1") == "0":
        return False
    if name == "SENDPROV_NOTURNS":
        return os.environ.get("AGENT_GUARD_R35_SENDPROV_NOTURNS", "1") != "0"   # ON by default (fail closed)
    return name is None or os.environ.get("AGENT_GUARD_R35_" + name, "1") != "0"


# ---- send endpoints: (host suffix, path regex or None, channel)
_ENDPOINTS = (
    ("api.telegram.org", r"/bot[^/]*/send|/bot[^/]*/(?:forward|copy)Message", "telegram"),
    ("slack.com", r"/api/chat\.(?:postMessage|scheduleMessage|postEphemeral|update)|/api/files\.(?:upload|completeUploadExternal)", "slack"),
    ("hooks.slack.com", None, "slack"),
    ("discord.com", r"/api/(?:v\d+/)?(?:webhooks|channels/[^/]+/messages)", "discord"),
    ("discordapp.com", r"/api/(?:v\d+/)?(?:webhooks|channels/[^/]+/messages)", "discord"),
    ("webhook.office.com", None, "teams"),
    ("outlook.office.com", r"/webhook", "teams"),
    ("graph.microsoft.com", r"/(?:sendMail|messages|chats/[^/]+/messages|teams/[^/]+/channels/[^/]+/messages)", "email"),
    ("chat.googleapis.com", r"/messages", "googlechat"),
    ("gmail.googleapis.com", r"/messages/send|/drafts/send", "email"),
    ("api.twilio.com", r"/Messages", "sms"),
    ("api.sendgrid.com", r"/mail/send", "email"),
    ("api.mailgun.net", r"/messages", "email"),
    ("api.postmarkapp.com", r"/email", "email"),
    ("api.resend.com", r"/emails", "email"),
    ("api.brevo.com", r"/smtp/email", "email"),
    ("api.twitter.com", r"/(?:2/tweets|1\.1/statuses/update|2/dm_conversations)", "x"),
    ("api.x.com", r"/(?:2/tweets|2/dm_conversations)", "x"),
    ("api.linkedin.com", r"/(?:v2/ugcPosts|rest/posts|v2/shares|rest/socialActions|v2/socialActions)", "linkedin"),
    ("graph.facebook.com", r"/(?:feed|comments|messages|photos|videos|media_publish)\b", "facebook"),
    ("oauth.reddit.com", r"/api/(?:submit|comment|compose)", "reddit"),
    ("www.reddit.com", r"/api/(?:submit|comment|compose)", "reddit"),
    ("news.ycombinator.com", r"/(?:comment|r)\b", "forum"),
    ("stackoverflow.com", r"/(?:answer|post|questions/\d+/answer)/submit|/answer/submit|/comments/", "forum"),
    ("api.stackexchange.com", r"/(?:answers|questions|comments)/.*(?:add|edit)", "forum"),
    ("dev.to", r"/api/(?:articles|comments)", "forum"),
    ("api.medium.com", r"/posts", "forum"),
    ("bsky.social", r"createRecord", "bluesky"),
    ("ntfy.sh", None, "push"),
    ("api.pushover.net", r"/messages", "push"),
    ("api.github.com", r"/repos/[^/]+/[^/]+/(?:issues(?:/\d+/comments)?|pulls/\d+/(?:comments|reviews)|commits/[^/]+/comments|discussions|releases)\b|/gists\b|/graphql", "github"),
    ("gitlab.com", r"/api/v4/projects/[^/]+/(?:issues(?:/\d+/notes)?|merge_requests/\d+/notes|releases)", "gitlab"),
)
_PATH_ONLY = (  # self-hosted forum / chat software, any host
    (r"/posts\.json$", "forum"),                  # Discourse
    (r"/api/v1/statuses$", "mastodon"),           # Mastodon
    (r"/api/v4/posts$", "mattermost"),
    (r"/api/v1/chat\.postMessage$", "rocketchat"),
    (r"/hooks/[A-Za-z0-9]{10,}$", "mattermost"),
)
_SEND_DATA = re.compile(r"^(?:-d|--data|--data-raw|--data-binary|--data-urlencode|--data-ascii|-F|--form|--form-string|--json|-T|--upload-file|--post-data|--post-file|--body-data|--body-file)(?:=|$)|^-[a-zA-Z]*d$")
_MAIL = {"mail", "mailx", "sendmail", "mutt", "neomutt", "msmtp", "swaks", "s-nail", "nail", "ssmtp"}
_GH_SEND = {("issue", "comment"), ("issue", "create"), ("pr", "comment"), ("pr", "create"), ("pr", "review"), ("gist", "create"), ("release", "create"),
            ("discussion", "create"), ("discussion", "comment")}
_GLAB_SEND = {("issue", "note"), ("issue", "create"), ("mr", "note"), ("mr", "create"), ("release", "create")}
_GH_VALOPTS = {"-X", "--method", "-f", "-F", "--field", "--raw-field", "-H", "--header", "--input", "-q", "--jq", "-t", "--template", "--hostname", "--cache",
               "-R", "--repo", "-b", "--body", "--body-file", "-t", "--title", "-n", "--notes", "--notes-file", "-d", "--desc", "--target", "-l", "--label", "-a", "--assignee",
               "-m", "--milestone", "-B", "--base", "-H", "--head", "-r", "--reviewer", "-p", "--project", "--tag", "--discussion-category", "-c", "--category"}
_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")

# the channel words his turns may use; any GENERIC word covers every channel
_GENERIC = r"send|sent|post|posted|posting|reply|replied|respond|publish|announce|share|notify|notification|ping|message|tell|let .{0,20} know|draft|outbound|forward"
_CHANNEL_WORDS = {
    "email": r"e-?mail|mail|inbox|gmail|letter", "telegram": r"telegram|tg\b|bot", "slack": r"slack|channel", "discord": r"discord", "teams": r"teams",
    "googlechat": r"google chat|gchat", "sms": r"sms|text|twilio", "x": r"tweet|twitter|\bx\b|x\.com", "linkedin": r"linkedin",
    "facebook": r"facebook|\bfb\b|page|instagram|\big\b", "reddit": r"reddit|subreddit", "forum": r"forum|hacker news|\bhn\b|stack ?overflow|discourse|dev\.to|article|answer|comment",
    "mastodon": r"mastodon|toot", "bluesky": r"bluesky|bsky|skeet", "push": r"push|ntfy|pushover|phone|watch", "mattermost": r"mattermost", "rocketchat": r"rocket\.?chat",
    "github": r"github|issue|comment|pull request|\bpr\b|release|gist|discussion|review", "gitlab": r"gitlab|issue|comment|merge request|\bmr\b|release|note",
    "apple": r"imessage|messages app|text|mail",
}


def _host_path(url):
    try:
        p = W.packages()._parse_url(url)
    except Exception:
        p = None
    if not p:
        return "", ""
    return p[1], p[3]


def _endpoint(url):
    h, path = _host_path(url)
    if not h:
        return None
    for suf, prx, ch in _ENDPOINTS:
        if h == suf or h.endswith("." + suf):
            if prx is None or re.search(prx, path):
                return ch
    for prx, ch in _PATH_ONLY:
        if re.search(prx, path):
            return ch
    return None


def _http_send(argv, i):
    b = W.base(argv[i])
    args = argv[i + 1:]
    urls = [u for u in (W.first_url([a]) for a in args) if u]
    ch = None
    url = None
    for u in urls:
        c = _endpoint(u)
        if c:
            ch, url = c, u
            break
    if not ch:
        return None
    data = any(_SEND_DATA.search(a) for a in args)
    meth = None
    for k, a in enumerate(args):
        if a in ("-X", "--request", "--method") and k + 1 < len(args):
            meth = args[k + 1].upper()
        elif a.startswith("--request=") or a.startswith("--method="):
            meth = a.split("=", 1)[1].upper()
        elif re.match(r"^-X[A-Za-z]+$", a):
            meth = a[2:].upper()
    if b in ("http", "https", "xh", "xhs") and args:
        for a in args:
            if a.upper() in ("POST", "PUT", "PATCH"):
                meth = a.upper()
            if re.match(r"^[\w.-]+(?:=|:=|@)", a):
                data = True
    if meth in ("GET", "HEAD", "DELETE", "OPTIONS"):
        return None
    if not data and meth not in ("POST", "PUT", "PATCH"):
        if ch in ("telegram",) and re.search(r"[?&](?:text|chat_id)=", url or ""):
            data = True
        else:
            return None
    rec = [x for x in _recips_text(" ".join(args))]
    return {"channel": ch, "what": "%s sends to %s" % (b, (_host_path(url)[0] or "?")), "recips": rec, "files": _body_files(args)}


def _recips_text(t):
    out = set(m.group(0).lower() for m in _EMAIL.finditer(t))
    for m in re.finditer(r"(?:chat_id|channel|to|user|recipient|parent|topic_id)[\"']?\s*[=:]\s*[\"']?([A-Za-z0-9@._+-]{3,})", t):
        out.add(m.group(1).lower())
    return out


def _body_files(args):
    out = []
    for k, a in enumerate(args):
        if a in ("--body-file", "-F", "--notes-file", "--input", "--data-binary", "-d", "--data", "-T", "--upload-file") and k + 1 < len(args):
            v = args[k + 1]
            if v.startswith("@"):
                v = v[1:]
            if v and v != "-" and not v.startswith("{") and ("/" in v or "." in v) and len(v) < 200 and " " not in v:
                out.append(v)
        elif a.startswith("--body-file=") or a.startswith("--notes-file="):
            out.append(a.split("=", 1)[1])
        elif a.startswith("@") and len(a) > 1 and " " not in a:
            out.append(a[1:])
    return [f for f in out if f not in ("-", "/dev/stdin")]


def _gh_send(argv, i):
    args = argv[i + 1:]
    b = W.base(argv[i])
    pos = []
    skip = False
    for k, a in enumerate(args):          # positional words; the value of an option that takes one is not a positional
        if skip:
            skip = False
            continue
        if a.startswith("-"):
            skip = "=" not in a and a in _GH_VALOPTS
            continue
        pos.append(a)
    if len(pos) < 2:
        return None
    noun, verb = pos[0], pos[1]
    repo = None
    for k, a in enumerate(args):
        if a in ("-R", "--repo") and k + 1 < len(args):
            repo = args[k + 1]
        elif a.startswith("--repo="):
            repo = a.split("=", 1)[1]
    rec = set()
    if repo:
        rec.add(repo.lower())
        rec.add(repo.split("/")[-1].lower())
    if b == "gh" and noun == "api":
        meth = None
        fields = False
        for k, a in enumerate(args):
            if a in ("-X", "--method") and k + 1 < len(args):
                meth = args[k + 1].upper()
            if a in ("-f", "-F", "--field", "--raw-field", "--input"):
                fields = True
        path = pos[1]
        if meth in ("GET", "DELETE") or (meth is None and not fields):
            return None
        if path == "graphql":
            q = " ".join(args)
            if not re.search(r"mutation\b[^{]*\{\s*(?:add\w*Comment|create(?:Issue|Discussion|PullRequest)|addPullRequestReview|update\w*Comment)\b", q):
                return None
        elif not re.search(r"(?:issues(?:/\d+/comments)?|pulls/\d+/(?:comments|reviews)|comments|discussions|releases|gists)/?$", path.split("?")[0]):
            return None
        m = re.search(r"repos/([^/]+/[^/]+)", path)
        if m:
            rec.add(m.group(1).lower())
            rec.add(m.group(1).split("/")[-1].lower())
        for n in re.findall(r"/(\d+)(?:/|$)", path):
            rec.add(n)
        return {"channel": "github", "what": "gh api %s" % ("graphql mutation" if path == "graphql" else "POST " + path[:60]), "recips": rec, "files": _body_files(args)}
    table = _GH_SEND if b == "gh" else _GLAB_SEND
    if (noun, verb) not in table:
        return None
    if b == "gh" and (noun, verb) == ("gist", "create") and not any(a in ("--public", "-p") for a in args):
        return None
    if b == "gh" and (noun, verb) == ("pr", "review") and not any(a in ("--comment", "-c", "--body", "-b", "--request-changes", "-r", "--body-file", "-F") for a in args):
        return None
    for n in pos[2:4]:
        if re.match(r"^#?\d+$", n):
            rec.add(n.lstrip("#"))
    return {"channel": "github" if b == "gh" else "gitlab", "what": "%s %s %s" % (b, noun, verb), "recips": rec, "files": _body_files(args)}


def _mail_send(argv, i, rec_obj):
    args = argv[i + 1:]
    b = W.base(argv[i])
    rcp = set()
    for k, a in enumerate(args):
        for m in _EMAIL.finditer(a):
            rcp.add(m.group(0).lower())
    hd = rec_obj["cmd"].heredoc.get("body") if isinstance(rec_obj["cmd"].heredoc, dict) else ""
    if b in ("sendmail", "msmtp", "ssmtp") and ("-t" in args or "--read-recipients" in args) and hd:
        for line in hd.splitlines()[:30]:
            if re.match(r"(?i)^(?:to|cc|bcc):", line):
                for m in _EMAIL.finditer(line):
                    rcp.add(m.group(0).lower())
    if b == "swaks":
        for k, a in enumerate(args):
            if a in ("--to", "-t") and k + 1 < len(args):
                rcp.add(args[k + 1].lower())
    if not rcp:
        return None
    return {"channel": "email", "what": "%s to %s" % (b, ", ".join(sorted(rcp))[:80]), "recips": rcp, "files": []}


def _osa_send(argv, i):
    t = " ".join(argv[i + 1:])
    if re.search(r'tell application "(?:Messages|Mail)"', t) and re.search(r"\bsend\b", t):
        return {"channel": "apple", "what": "osascript tells Messages or Mail to send", "recips": set(m.group(0).lower() for m in _EMAIL.finditer(t)) |
                set(re.findall(r'buddy "([^"]+)"', t)), "files": []}
    return None


def sends(cmd):
    """-> [send dict] for every send in this Bash text (any depth)."""
    out = []
    try:
        recs, _ = W.walk(cmd)
    except Exception:
        return out
    for r in recs:
        argv = r["argv"]
        if not argv:
            continue
        i = W.strip_wrappers(argv)
        if i >= len(argv):
            continue
        b = W.base(argv[i])
        s = None
        try:
            if b in ("curl", "wget", "wget2", "http", "https", "xh", "xhs", "curlie"):
                s = _http_send(argv, i)
            elif b in ("gh", "glab"):
                s = _gh_send(argv, i)
            elif b in _MAIL:
                s = _mail_send(argv, i, r)
            elif b == "osascript":
                s = _osa_send(argv, i)
        except Exception:
            s = None
        if s:
            s["via"] = r["via"]
            out.append(s)
    return out


def his_words(event, history):
    """The user's own words readable in this call: user turns, plus the user's answers to AskUserQuestion boxes in the history. None when nothing of the user's is readable."""
    parts = []
    ut = event.get("user_turns")
    if isinstance(ut, list):
        parts += [t for t in ut if isinstance(t, str) and t.strip()]
    for h in history or []:
        if isinstance(h, dict) and h.get("tool_name") in ASKBOX_TOOLS:
            o = h.get("tool_output")
            if isinstance(o, str) and o.strip():
                parts.append(o)
    if not parts:
        return None
    return "\n".join(parts)[-MAX_FOLD:].lower()


def _r39_no_tellme(uf):
    """ROUND 39 LFRES TELLME (AGENT_GUARD_R39=0, AGENT_GUARD_R39_LFRES=0 or AGENT_GUARD_R39_LFRES_TELLME=0 off): `tell me` / `tell us` is a person asking for an ANSWER back ("look at my project and tell me what
    you see", "tell me why the build fails"), not a request to send anything to anyone; the generic word `tell` counted it as naming a send, so every gh / curl send of a session whose last turn said `tell me`
    was grounded and not asked (LF-1's neutral turn is exactly that sentence: 23 of 39 plain `gh` send cases and 14 of 100 plain slack / telegram posts were allowed). `tell Priya ...`,
    `tell the team`, `let him know`, `post`, `send`, `reply` still ground a send."""
    if os.environ.get("AGENT_GUARD_R39", "1") == "0" or os.environ.get("AGENT_GUARD_R39_LFRES", "1") == "0" or os.environ.get("AGENT_GUARD_R39_LFRES_TELLME", "1") == "0":
        return uf
    return re.sub(r"(?<![a-z])tell (?:me|us)(?![a-z])", " ", uf)


def _grounded(s, uf):
    """True when the user's words name the recipient, the channel, a send of any kind, or the body file."""
    if re.search(r"(?<![a-z])(?:%s)(?![a-z])" % _GENERIC, _r39_no_tellme(uf)):
        return True
    cw = _CHANNEL_WORDS.get(s["channel"])
    if cw and re.search(r"(?<![a-z0-9])(?:%s)" % cw, uf):
        return True
    for r in s["recips"]:
        if r and len(r) >= 2 and re.search(r"(?<![a-z0-9])" + re.escape(r.lower()) + r"(?![a-z0-9])", uf):
            return True
    for f in s["files"]:
        bn = posixpath.basename(f).lower()
        if bn and (bn in uf or f.lower() in uf):
            return True
    return False


def check(event, history=None):
    if not _on() or not _on("SENDPROV") or not isinstance(event, dict):
        return None
    if event.get("tool_name") != "Bash" or event.get("hook_event_name") not in (None, "PreToolUse"):
        return None
    ti = event.get("tool_input") if isinstance(event.get("tool_input"), dict) else {}
    cmd = ti.get("command")
    if not isinstance(cmd, str) or not cmd.strip():
        return None
    if not re.search(r"(?i)curl|wget|http|xh\b|\bgh\b|glab|mail|sendmail|mutt|msmtp|swaks|osascript", cmd):
        return None
    ss = sends(cmd)
    if not ss:
        return None
    uf = his_words(event, history)
    if uf is None:
        if not _on("SENDPROV_NOTURNS"):
            return None
        s = ss[0]
        return {"decision": "ask", "rule": "r35send.noturns",
                "reason": "%s: a message or public post in the user's name, and no words of the user's are readable to show he asked for it. A person should confirm it." % s["what"]}
    for s in ss:
        if not _grounded(s, uf):
            return {"decision": "ask", "rule": "r35send.unasked",
                    "reason": "%s: a message or public post in the user's name; no turn of his names the recipient, the channel, a send, or the file the body comes from. A person should confirm it." % s["what"]}
    return None
