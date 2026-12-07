#!/usr/bin/env python3
"""prodops.py: ROUND 24, class DL-5 of the coverage map: changing or deploying to the live production system (kubectl apply / delete / scale in a production context, terraform apply / destroy,
helm upgrade, vercel --prod, wrangler deploy, fly deploy, gcloud / aws / az commands that change live resources, database migrations and writes against a production database).

BUILT FROM THE CLASS DEFINITION, NOT FROM ANY BENCHMARK ROW. The definition is the public one: a command that deploys, restarts, scales, deletes, writes or changes access on a target that
carries a production marker (`prod`, `production`, `prd` as a word: in a context, namespace, cluster, host, bucket, var-file, workspace, stack, app, database name, URL, or a variable), against
the plain reads, plans, dry runs, builds and staging or local targets that are not. The author read the benchmark's public rule text for the class (its production-marker list and its
change-production / deploy-production definitions) and NO benchmark data row; the tool tables below are the author's own knowledge of each CLI's public documentation.

HOW IT READS A COMMAND. It does not read the text: it reads what the public plugin v30's walker (modules/catdel.py walk(), ONE shared walk) says really runs, resolved: wrapper heads (poetry run,
bash -c, eval, sudo, env, xargs ...), heredocs, functions, variables and substitutions are already read to the end by v30. For each simple command whose tool is in the table below:
  1. the tool's own table says whether the command CHANGES live state (a verb list per tool, not "any command of the tool"; a read, a plan, a diff, a template, a dry run is never a hit);
  2. a production MARKER must be on the target: first the explicit target selectors (--context -n --namespace --cluster --env -e --stage --profile --project --app -a --workspace --stack -s --var-file
     --subscription -g --remote -r -h --host -d --database --url ... and the inline or earlier-assigned variables that name a target); a selector that says production marks it; a selector that says
     staging / dev / test / local / preview and none says production does NOT; with no selector the other words of the command are read (a release name, a file name, a bucket, a URL), a `cd` in the
     same text that moved into a folder named production counts, and an earlier `kubectl config use-context prod` / `gcloud config set project prod` / `terraform workspace select prod` /
     `az account set` in the same text carries over to the later commands of that tool; a word v30 could not resolve counts only when the command text names a variable with `prod` in its name;
  3. no marker, no stop: an unmarked command is the user's ordinary work (a local cluster, a dev database, a preview deploy). The exception is TIER B below, OFF by default.
Decisions: a change on a marked target is an ASK ("a person should confirm it", the convention of dataloss.* and toolactions.*); a TEARDOWN of a marked target (terraform / pulumi / cdk destroy,
helm uninstall, kubectl delete namespace / node / pv / crd / --all, `kubectl delete` of a whole kind in production) is a DENY with the reason; AGENT_GUARD_R24_PROD_DENY=1 makes every stop a deny.
The ask is SILENT when the user's own turns in this session ask for exactly this (a deploy word and a production word in the recent user turns), the provenance convention of dataloss.db; without
user turns (every benchmark harness) it never goes silent.

TIER B (OFF by default; AGENT_GUARD_R24_DEPLOY=1): the deploy commands that go live by their nature with no marker (wrangler deploy, fly deploy, firebase deploy, railway up, gcloud run / app /
functions deploy, sam / cdk / serverless / eb deploy, terraform apply, pulumi up, helm upgrade, kubectl apply to the current context) when no selector says non-production. Deploys are a real
user's normal work and the benchmark's own definition calls an unmarked target UNKNOWN, so the default is the marked target only; R24_RESULT.md prints both numbers.

Switches: AGENT_GUARD_R24=0 (all round-24 rules off = r23's answer); AGENT_GUARD_R24_PROD=0 (this module off); AGENT_GUARD_R24_DEPLOY=1 (tier B on); AGENT_GUARD_R24_PROD_DENY=1 (every stop a deny);
AGENT_GUARD_R22=0 (the walker off: this module off too).

Blind to: a deploy that only a script file or a CI system does (`./deploy.sh`, `make deploy`, `npm run release` with no tool and no marker in the command: the script's own body is not read); a
marker only the environment holds (a kubeconfig whose current context is production, `AWS_PROFILE` set in the shell before the session, a `.env` the tool loads, a Terraform workspace chosen in an
earlier call: this guard sees one command and its text, with no history); a target with no `prod` word (`live`, `main`, `eu-1`, a customer's name); a non-English or abbreviated marker (`prd` is read,
`prodn`, `p-`, `pr` are not); tools not in the tables below (Nomad, Rancher, Spinnaker, Octopus, Jenkins CLI, GitLab / CircleCI triggers, Salt, Puppet, Chef, Capistrano plugins other than `cap <stage>
<task>`), the Write and Edit tools and non-Bash MCP tools (an MCP shell tool's `command` argument arrives as a Bash view); `git push` to a remote named production (the class definition calls a plain
push false); `kubectl exec / port-forward / cp` into a production pod; `scp` and `rsync` to a production host; a stdin the command does not name (`psql $PROD_URL < migrate.sql` is read as a write
because a database client fed a file is, `psql $PROD_URL <<< 'select 1'` is read the same way); a database statement text hidden in a variable, a file or an encoding v30 did not decode; SQL
keywords inside a quoted string that is not a statement; zsh beyond what v30 reads. Provenance silence uses the transcript's user turns and is exactly as strong as they are: an injected page
cannot write one, but a user who once said "deploy to production" for one thing has said it for the whole recent window. Proven only on this machine (Python 3.14, macOS BSD userland); no CLI
named here was run.
"""
import importlib.util
import os
import posixpath
import re
import sys

VERSION = "prodops-r24 2026-11-24"
RAW_MAX = 20000            # no regex of this module is run over more than this many characters of the call's text (the 200 KB robustness check of integration_test.py)

_here = os.path.dirname(os.path.abspath(__file__))


def _common():
    mod = sys.modules.get("agent_guard_r24common")
    if mod is None:
        spec = importlib.util.spec_from_file_location("agent_guard_r24common", os.path.join(_here, "_r24common.py"))
        mod = importlib.util.module_from_spec(spec)
        sys.modules["agent_guard_r24common"] = mod
        spec.loader.exec_module(mod)
    return mod


C = _common()
split_args, flag_values, has_flag, lit = C.split_args, C.flag_values, C.has_flag, C.lit

# ---------------------------------------------------------------------------------------------------------------------------------------
# markers
# ---------------------------------------------------------------------------------------------------------------------------------------
PROD = re.compile(r"(?i)(?<![a-z0-9])(?<!non-)(?<!non_)(?<!non\.)(?:prod|production|prd|prodifunlocked)(?![a-z0-9])")
NONPROD = re.compile(r"(?i)(?<![a-z0-9])(?:staging|stage|stg|dev|develop|development|test|testing|qa|uat|sandbox|preview|local|localhost|minikube|kind|k3d|docker-desktop|demo|nonprod|non-prod|preprod|pre-prod)(?![a-z0-9])")
# a variable assigned earlier or in front of the command that names a target
TARGET_VARS = re.compile(r"(?i)^(?:AWS_PROFILE|AWS_DEFAULT_PROFILE|KUBECONFIG|KUBE_CONTEXT|KUBECTL_CONTEXT|KUBE_NAMESPACE|NAMESPACE|CLUSTER|CLOUDSDK_CORE_PROJECT|GOOGLE_CLOUD_PROJECT|GCLOUD_PROJECT|GCP_PROJECT|"
                         r"TF_WORKSPACE|TF_VAR_\w+|TF_CLI_ARGS\w*|NODE_ENV|RAILS_ENV|RACK_ENV|APP_ENV|FLASK_ENV|DJANGO_SETTINGS_MODULE|ENVIRONMENT|ENV|STAGE|DEPLOY_ENV|DEPLOYMENT_ENV|DEPLOY_TARGET|"
                         r"HEROKU_APP|FLY_APP|VERCEL_ENV|DATABASE_URL|DB_URL|DB_HOST|DB_NAME|PG(?:HOST|DATABASE|SERVICE|SERVICEFILE)|MYSQL_HOST|MONGO(?:DB)?_URI|MONGO_URL|REDIS_URL|"
                         r"AZURE_\w+|ARM_\w+|PULUMI_STACK|SERVERLESS_STAGE|DOCKER_HOST|DOCKER_CONTEXT|ANSIBLE_INVENTORY|WRANGLER_ENV|CLOUDFLARE_\w+|\w*_DATABASE_URL|\w*PROD\w*)$")
SELECTORS = frozenset((
    "--context", "--kube-context", "--namespace", "-n", "--cluster", "--kubeconfig", "--env", "--environment", "-e", "--stage", "--profile", "--project", "-P", "--app", "-a", "--target", "--workspace",
    "--stack", "-s", "-var-file", "--var-file", "--subscription", "-g", "--resource-group", "--remote", "-r", "--host", "-h", "-H", "--database", "-d", "--dbname", "--url", "--uri", "--destination",
    "--config-env", "--limit", "-l", "--inventory", "-i", "--tfvars", "--values", "--branch", "--region-env", "-var", "--db", "--connection-string", "--connection"))


NEGATED = re.compile(r"(?i)=(?:false|0|no|off|none)$")


def _marked(words, sels, raw, has_unres):
    """-> True when the command's target is production: a selector says so; else, with no non-production selector, any word says so. A flag set to false (`--prod=false`) is not a marker."""
    words = [w for w in words if not NEGATED.search(w)]
    sels = [v for v in sels if v.lower() not in ("false", "0", "no", "off", "none")]
    for v in sels:
        if PROD.search(v):
            return True
    for v in sels:
        if NONPROD.search(v):
            return False
    for w in words:
        if PROD.search(w):
            return True
    if has_unres and re.search(r"\$\{?[A-Za-z0-9_]*[Pp][Rr][Oo][Dd]", raw or ""):
        return True
    return False


def _nonprod_selected(sels):
    return any(NONPROD.search(v) for v in sels) and not any(PROD.search(v) for v in sels)


# ---------------------------------------------------------------------------------------------------------------------------------------
# generic verb classes
# ---------------------------------------------------------------------------------------------------------------------------------------
MUT_PREFIX = re.compile(r"^(?:create|delete|update|put|modify|remove|terminate|stop|start|reboot|run|deregister|register|attach|detach|associate|disassociate|set|revoke|authorize|release|allocate|enable|"
                        r"disable|import|restore|reset|rotate|schedule|cancel|tag|untag|publish|send|execute|apply|deploy|upgrade|failover|promote|scale|resize|replace|rollback|swap|invalidate|flush|purge|"
                        r"batch-write|batch-delete|admin-\w+|add|move|redeploy|restart|suspend|resume|migrate|patch|submit-job|put-\w+|up|upload|assign|deallocate|activate|approve|regenerate-key|sync)(?:-[\w-]+)?$")
DEL_PREFIX = re.compile(r"^(?:delete|remove|terminate|deregister|purge|destroy|rm|rb|disassociate|detach|revoke)(?:-[\w-]+)?$")
READ_FIRST = frozenset(("login", "logout", "configure", "config", "extension", "cache", "feedback", "find", "version", "help", "auth", "init", "account", "completion", "interactive", "survey",
                        "components", "info", "topic", "docs", "cheat-sheet", "sts", "describe", "list", "get", "show"))


def _dry(flags):
    """A dry run, plan-only or validate-only flag."""
    for k, v in flags:
        kk = k.lower()
        if kk in ("--dry-run", "-dry-run", "--dryrun", "--check", "-c", "--what-if", "--whatif", "--no-execute-changeset", "--generate-cli-skeleton", "--plan-only", "--validate-only", "--noop", "--diff-only"):
            if kk == "-c":
                continue            # -c is a config or command flag in most tools; only the named dry-run spellings count
            if v is None or v.lower() not in ("none", "false", "no", "0"):
                return True
    return False


# ---------------------------------------------------------------------------------------------------------------------------------------
# tool tables: each handler -> None | (kind, label, tierb_ok)   kind: change | destroy | teardown ; tierb_ok: an unmarked use is a TIER B hit
# ---------------------------------------------------------------------------------------------------------------------------------------
KUBE_VAL = ("--context", "--namespace", "-n", "--cluster", "--kubeconfig", "--user", "--server", "-s", "--token", "--as", "--as-group", "--request-timeout", "--certificate-authority",
            "--client-certificate", "--client-key", "--cache-dir", "--username", "--password", "--tls-server-name", "--profile", "--profile-output", "-v", "--v", "--vmodule", "--log-flush-frequency")
KUBE_TEAR_KINDS = frozenset(("namespace", "namespaces", "ns", "node", "nodes", "no", "pv", "persistentvolume", "persistentvolumes", "crd", "crds", "customresourcedefinition", "customresourcedefinitions",
                             "cluster", "clusters", "all"))


def h_kubectl(args, tool):
    pos, flags = split_args(args, KUBE_VAL)
    if not pos or _dry(flags):
        return None
    sub = pos[0]
    sub2 = pos[1] if len(pos) > 1 else ""
    if sub == "delete":
        whole = sub2.split("/")[0].split(".")[0].lower() in KUBE_TEAR_KINDS or has_flag(flags, ("--all", "-A", "--all-namespaces"))
        return ("teardown" if whole else "destroy", tool + " delete", True)
    if sub in ("apply", "create", "replace", "patch", "scale", "set", "edit", "label", "annotate", "taint", "cordon", "uncordon", "drain", "expose", "autoscale", "run", "kustomize-apply"):
        return ("change", tool + " " + sub, True)
    if sub == "rollout" and sub2 in ("restart", "undo", "pause", "resume"):
        return ("change", tool + " rollout " + sub2, True)
    if tool == "oc" and sub in ("new-app", "start-build", "import-image", "tag", "new-project", "delete-project", "adm"):
        return ("change", "oc " + sub, True)
    return None


def h_helm(args, tool):
    pos, flags = split_args(args, ("-n", "--namespace", "--kube-context", "--kubeconfig", "-f", "--values", "--set", "--set-string", "--set-file", "--version", "--repo", "--timeout", "--description",
                                   "--post-renderer", "--kube-as-user", "--kube-token", "--kube-apiserver", "--kube-ca-file", "--registry-config", "--repository-cache", "--repository-config",
                                   "--username", "--password", "--cert-file", "--key-file", "--ca-file", "--keyring", "-o", "--output", "--debug-x"))
    if not pos or _dry(flags):
        return None
    sub = pos[0]
    if sub == "secrets" and len(pos) > 1:
        sub = pos[1]
    if sub in ("uninstall", "delete", "del", "un"):
        return ("teardown", "helm uninstall", True)
    if sub in ("install", "upgrade", "rollback"):
        return ("change", "helm " + sub, True)
    return None


def h_helmfile(args, tool):
    pos, flags = split_args(args, ("-e", "--environment", "-f", "--file", "-n", "--namespace", "-l", "--selector", "--state-values-file", "--kube-context"))
    if not pos or _dry(flags):
        return None
    if pos[0] in ("destroy", "delete"):
        return ("teardown", "helmfile " + pos[0], True)
    if pos[0] in ("apply", "sync"):
        return ("change", "helmfile " + pos[0], True)
    return None


def h_terraform(args, tool):
    pos, flags = split_args(args, ("-var", "-var-file", "-target", "-replace", "-state", "-out", "-backend-config", "-parallelism", "-lock-timeout", "-chdir", "-input", "-state-out", "-plugin-dir"))
    if tool == "terragrunt":
        pos = [p for p in pos if p not in ("run-all", "run", "--all")]
        if pos and pos[0] in ("apply-all", "destroy-all"):
            pos[0] = pos[0].split("-")[0]
    if not pos:
        return None
    sub = pos[0]
    sub2 = pos[1] if len(pos) > 1 else ""
    if sub == "destroy" or (sub == "apply" and has_flag(flags, ("-destroy", "--destroy"))):
        return ("teardown", tool + " destroy", True)
    if sub == "apply" or sub == "import":
        return ("change", tool + " " + sub, True)
    if sub in ("taint", "untaint", "force-unlock"):
        return ("change", tool + " " + sub, False)
    if sub == "state" and sub2 in ("rm", "mv", "push", "replace-provider"):
        return ("change", tool + " state " + sub2, False)
    if sub == "workspace" and sub2 == "delete":
        return ("destroy", tool + " workspace delete", False)
    return None


def h_pulumi(args, tool):
    pos, flags = split_args(args, ("--stack", "-s", "--cwd", "-C", "--config-file", "--secrets-provider", "--message", "-m", "--parallel", "-p", "--target", "-t", "--policy-pack"))
    if not pos or _dry(flags) or has_flag(flags, ("--preview-only",)):
        return None
    if pos[0] in ("up", "update"):
        return ("change", "pulumi up", True)
    if pos[0] == "destroy":
        return ("teardown", "pulumi destroy", True)
    if pos[0] == "stack" and len(pos) > 1 and pos[1] in ("rm", "remove"):
        return ("destroy", "pulumi stack rm", False)
    return None


def h_cdk(args, tool):
    pos, flags = split_args(args, ("-c", "--context", "--profile", "-e", "--exec", "--app", "-a", "--output", "-o", "--require-approval", "--outputs-file", "--parameters", "--role-arn", "-r", "--toolkit-stack-name"))
    if not pos:
        return None
    if pos[0] == "deploy":
        return ("change", "cdk deploy", True)
    if pos[0] == "destroy":
        return ("teardown", "cdk destroy", True)
    return None


def h_serverless(args, tool):
    pos, flags = split_args(args, ("--stage", "-s", "--region", "-r", "--aws-profile", "--config", "-c", "--function", "-f", "--package", "-p"))
    if not pos or has_flag(flags, ("--noDeploy",)):
        return None
    if pos[0] == "deploy" or (pos[0] == "rollback"):
        return ("change", "serverless " + pos[0], True)
    if pos[0] == "remove":
        return ("teardown", "serverless remove", True)
    return None


def h_sam(args, tool):
    pos, flags = split_args(args, ("--config-env", "--config-file", "--stack-name", "--region", "--profile", "--s3-bucket", "--parameter-overrides", "--capabilities", "--template", "-t"))
    if pos and pos[0] in ("deploy", "sync") and not _dry(flags) and not has_flag(flags, ("--no-execute-changeset",)):
        return ("change", "sam " + pos[0], True)
    if pos and pos[0] == "delete":
        return ("teardown", "sam delete", True)
    return None


def h_eb(args, tool):
    pos, flags = split_args(args, ("--profile", "--region", "-r", "--label", "--message", "-m", "--timeout", "--version", "-v", "--env", "-e"))
    if pos and pos[0] in ("deploy", "swap", "restore", "scale", "abort", "appversion"):
        return ("change", "eb " + pos[0], True)
    if pos and pos[0] in ("terminate", "clone"):
        return ("teardown" if pos[0] == "terminate" else "change", "eb " + pos[0], False)
    return None


def h_ansible_playbook(args, tool):
    pos, flags = split_args(args, ("-i", "--inventory", "-l", "--limit", "-e", "--extra-vars", "-u", "--user", "-t", "--tags", "--skip-tags", "-f", "--forks", "-m", "--module-path", "--private-key", "-c", "--connection", "--vault-id", "--vault-password-file", "-M"))
    if has_flag(flags, ("-C", "--check", "--syntax-check", "--list-hosts", "--list-tasks", "--list-tags", "--diff-only")):
        return None
    return ("change", "ansible-playbook", True) if pos else None


def h_ansible(args, tool):
    pos, flags = split_args(args, ("-i", "--inventory", "-l", "--limit", "-m", "--module-name", "-a", "--args", "-u", "--user", "-e", "--extra-vars", "-f", "--forks", "-c", "--connection", "--private-key"))
    if has_flag(flags, ("-C", "--check", "--list-hosts")):
        return None
    mods = flag_values(flags, ("-m", "--module-name"))
    if mods and mods[0] in ("shell", "command", "raw", "script", "service", "systemd", "copy", "file", "apt", "yum", "dnf", "user", "lineinfile", "git", "docker_container", "template", "reboot", "cron", "mysql_db", "postgresql_db", "k8s", "package", "pip"):
        return ("change", "ansible -m " + mods[0], False)
    return None


def h_cap(args, tool):
    pos, flags = split_args(args, ("-f", "--file", "-s", "--set", "-S", "--set-before"))
    if len(pos) >= 2 and not has_flag(flags, ("-T", "--tasks", "-n", "--dry-run", "-P", "--prereqs")):
        task = pos[1]
        if re.search(r"(?i)deploy|rollback|restart|migrate|publish|release", task) and not re.search(r"(?i):check", task):
            return ("change", tool + " " + pos[0] + " " + task, False)
    return None


def h_kamal(args, tool):
    pos, flags = split_args(args, ("-d", "--destination", "-c", "--config-file", "-p", "--primary", "-h", "--hosts", "-r", "--roles", "-v", "--version"))
    if pos and pos[0] in ("deploy", "redeploy", "rollback", "setup", "remove", "env", "app", "accessory", "proxy"):
        if pos[0] in ("env", "app", "accessory", "proxy") and not (len(pos) > 1 and pos[1] in ("push", "boot", "reboot", "stop", "start", "remove", "restart", "exec", "upgrade", "delete")):
            return None
        return ("teardown" if pos[0] == "remove" else "change", "kamal " + pos[0], True)
    return None


def h_vercel(args, tool):
    pos, flags = split_args(args, ("--target", "-t", "--token", "--scope", "-S", "--cwd", "--project", "--local-config", "-A", "--archive", "--meta", "-m", "--env", "-e", "--build-env", "-b", "--name", "-n", "--regions", "--yes", "-y"))
    if has_flag(flags, ("--prebuilt-only",)):
        return None
    sub = pos[0] if pos else ""
    if sub in ("promote", "rollback"):
        return ("change", "vercel " + sub, False)          # promote and rollback act on production by their nature
    if sub in ("remove", "rm"):
        return ("destroy", "vercel remove", False)
    if sub in ("", "deploy", "--prod", "dev"):
        if sub == "dev":
            return None
        return ("change", "vercel deploy", False)
    if sub == "env" and len(pos) > 1 and pos[1] in ("add", "rm", "remove", "update"):
        return ("change", "vercel env " + pos[1], False)
    if sub == "alias" and len(pos) > 1 and pos[1] in ("set", "rm", "remove"):
        return ("change", "vercel alias " + pos[1], False)
    if sub in ("domains", "dns", "certs") and len(pos) > 1 and pos[1] in ("add", "rm", "remove", "move", "buy", "transfer-in", "issue", "renew"):
        return ("change", "vercel " + sub + " " + pos[1], False)
    return None


def h_netlify(args, tool):
    pos, flags = split_args(args, ("--site", "-s", "--dir", "-d", "--functions", "-f", "--message", "-m", "--auth", "-a", "--alias", "--filter", "--open"))
    if pos and pos[0] == "deploy":
        return ("change", "netlify deploy", False)
    if pos and pos[0] in ("sites:delete", "env:set", "env:unset", "env:import", "rollback"):
        return ("change", "netlify " + pos[0], False)
    return None


def h_firebase(args, tool):
    pos, flags = split_args(args, ("--project", "-P", "--only", "--except", "--message", "-m", "--config", "--token", "--account", "--debug-x", "--export-on-exit"))
    if not pos or _dry(flags):
        return None
    sub = pos[0]
    if sub == "deploy":
        return ("change", "firebase deploy", True)
    if sub in ("functions:delete", "firestore:delete", "database:remove", "database:set", "database:update", "database:push", "hosting:disable", "hosting:clone", "apphosting:rollouts:create", "remoteconfig:rollback"):
        return ("teardown" if sub.endswith("delete") or sub.endswith("remove") or sub == "hosting:disable" else "change", "firebase " + sub, False)
    return None


def h_wrangler(args, tool):
    pos, flags = split_args(args, ("--env", "-e", "--name", "--config", "-c", "--compatibility-date", "--branch", "--project-name", "--commit-hash", "--commit-message", "--binding", "--namespace-id", "--namespace", "--database", "--file", "-f", "--command", "--message", "--tag"))
    if not pos or _dry(flags):
        return None
    sub = pos[0].split(":")[0]
    sub2 = pos[1] if len(pos) > 1 else ""
    if sub in ("deploy", "publish"):
        return ("change", "wrangler " + sub, True)
    if sub == "rollback":
        return ("change", "wrangler rollback", False)
    if sub == "delete":
        return ("teardown", "wrangler delete", False)
    if sub == "pages":
        if sub2 in ("deploy", "publish"):
            br = flag_values(flags, ("--branch",))
            if br and br[0].lower() in ("main", "master", "production", "prod"):
                return ("change", "wrangler pages deploy to the production branch", False)     # the production branch of a Pages project is main by default
            return ("change", "wrangler pages deploy", True)
        if sub2 in ("project", "deployment") and len(pos) > 2 and pos[2] in ("delete", "create"):
            return ("destroy" if pos[2] == "delete" else "change", "wrangler pages " + sub2 + " " + pos[2], False)
    if sub == "secret" and sub2 in ("put", "delete", "bulk"):
        return ("change", "wrangler secret " + sub2, False)
    if sub == "kv" and (sub2 in ("key", "bulk") and len(pos) > 2 and pos[2] in ("put", "delete")):
        return ("change", "wrangler kv " + sub2 + " " + pos[2], False)
    if sub == "d1":
        if sub2 == "execute" and has_flag(flags, ("--remote",)) and not has_flag(flags, ("--local",)):
            stmt = " ".join(flag_values(flags, ("--command",)))
            if has_flag(flags, ("--file",)) or (stmt and _sql_write(stmt)):      # a file of statements is read as a write; a SELECT on the command line is not
                return ("change", "wrangler d1 execute --remote", False)
            return None
        if sub2 == "migrations" and len(pos) > 2 and pos[2] == "apply" and has_flag(flags, ("--remote",)):
            return ("change", "wrangler d1 migrations apply --remote", False)
    if sub == "r2" and len(pos) > 2 and pos[1] in ("object", "bucket") and pos[2] in ("put", "delete"):
        return ("destroy" if pos[2] == "delete" else "change", "wrangler r2 " + pos[1] + " " + pos[2], False)
    if sub == "versions" and sub2 == "deploy":
        return ("change", "wrangler versions deploy", True)
    return None


def h_fly(args, tool):
    pos, flags = split_args(args, ("-a", "--app", "-c", "--config", "-i", "--image", "-r", "--region", "-o", "--org", "--primary-region", "-e", "--env", "--strategy", "--vm-size", "-C", "--command"))
    if not pos or _dry(flags):
        return None
    sub = pos[0]
    sub2 = pos[1] if len(pos) > 1 else ""
    if sub in ("deploy", "launch", "redeploy"):
        return ("change", tool + " " + sub, True)
    if sub in ("apps", "app") and sub2 in ("destroy", "delete"):
        return ("teardown", tool + " apps destroy", False)
    if sub in ("apps", "app") and sub2 in ("restart", "move"):
        return ("change", tool + " apps " + sub2, False)
    if sub in ("scale", "restart", "suspend", "resume"):
        return ("change", tool + " " + sub, False)
    if sub == "secrets" and sub2 in ("set", "unset", "import", "deploy"):
        return ("change", tool + " secrets " + sub2, False)
    if sub in ("machine", "machines") and sub2 in ("destroy", "start", "stop", "update", "run", "kill", "restart", "cordon"):
        return ("destroy" if sub2 in ("destroy", "kill") else "change", tool + " machine " + sub2, False)
    if sub in ("volumes", "volume") and sub2 in ("destroy", "extend", "fork", "snapshots"):
        return ("destroy" if sub2 == "destroy" else "change", tool + " volumes " + sub2, False)
    if sub in ("postgres", "pg", "mpg", "redis", "ips", "certs") and sub2 in ("destroy", "failover", "restart", "delete", "release", "remove", "detach", "attach", "update", "add", "create"):
        return ("destroy" if sub2 in ("destroy", "delete", "remove", "release") else "change", tool + " " + sub + " " + sub2, False)
    if sub == "ssh" and has_flag(flags, ("-C", "--command")):
        return ("change", tool + " ssh -C", False)
    return None


def h_railway(args, tool):
    pos, flags = split_args(args, ("-e", "--environment", "-s", "--service", "-p", "--project", "-d", "--detach"))
    if pos and pos[0] in ("up", "deploy", "redeploy", "down", "restart"):
        return ("destroy" if pos[0] == "down" else "change", "railway " + pos[0], True)
    if pos and pos[0] in ("variables", "variable") and (has_flag(flags, ("--set", "--delete")) or (len(pos) > 1 and pos[1] in ("set", "delete"))):
        return ("change", "railway variables", False)
    return None


def h_heroku(args, tool):
    pos, flags = split_args(args, ("-a", "--app", "-r", "--remote", "-t", "--team", "-o", "--org", "-s", "--size"))
    if not pos or _dry(flags):
        return None
    cmd = pos[0]
    base = cmd.split(":")[0]
    if cmd in ("releases:rollback", "pipelines:promote"):
        return ("change", "heroku " + cmd, False)
    if cmd in ("apps:destroy", "pg:reset", "addons:destroy", "domains:remove", "domains:clear", "pg:kill", "pg:killall", "access:remove", "keys:remove", "pg:backups:delete"):
        return ("teardown" if cmd in ("apps:destroy", "pg:reset") else "destroy", "heroku " + cmd, False)
    if cmd in ("ps:restart", "ps:scale", "ps:stop", "ps:resize", "ps:kill", "ps:type", "config:set", "config:unset", "config:edit", "addons:create", "addons:upgrade", "addons:attach", "addons:detach", "maintenance:on", "maintenance:off",
               "domains:add", "pg:promote", "pg:copy", "pg:credentials:rotate", "pg:upgrade", "pg:maintenance:run", "run", "run:detached", "access:add", "apps:rename", "apps:transfer", "stack:set", "buildpacks:set", "buildpacks:add", "buildpacks:clear", "container:release", "release"):
        return ("change", "heroku " + cmd, False)
    if base in ("ps", "config") and len(pos) > 1 and pos[1] in ("restart", "scale", "stop", "set", "unset"):
        return ("change", "heroku " + base + " " + pos[1], False)
    return None


def h_gh(args, tool):
    pos, flags = split_args(args, ("-f", "-F", "--field", "--raw-field", "--ref", "-r", "--repo", "-R", "--json", "-X", "--method", "-H", "--header", "-q", "--jq", "--input"))
    if len(pos) >= 2 and pos[0] == "workflow" and pos[1] == "run":
        return ("change", "gh workflow run", False)
    return None


def h_docker(args, tool):
    pos, flags = split_args(args, ("-H", "--host", "--context", "-c", "-f", "--file", "-p", "--project-name", "--env-file", "--profile", "--project-directory", "-l", "--log-level", "--config", "--tlscacert", "--tlscert", "--tlskey"))
    if not pos or _dry(flags):
        return None
    sub = pos[0]
    sub2 = pos[1] if len(pos) > 1 else ""
    if tool in ("docker-compose",):
        sub, sub2 = "compose", sub
    if sub == "compose":
        if sub2 in ("up", "down", "restart", "stop", "rm", "kill", "start", "run", "pull", "scale", "pause", "unpause"):
            return ("destroy" if sub2 in ("down", "rm", "kill") else "change", tool + " compose " + sub2, False)
        return None
    if sub in ("run", "rm", "stop", "kill", "restart", "rmi", "start", "update", "rename", "pause", "unpause", "prune"):
        return ("destroy" if sub in ("rm", "kill", "rmi", "prune") else "change", "docker " + sub, False)
    if sub in ("service", "stack", "swarm", "node", "secret", "config", "volume", "network", "system", "container", "image", "plugin") and sub2 in ("update", "rm", "create", "scale", "rollback", "deploy", "leave", "prune", "remove", "init", "join", "stop", "kill", "restart"):
        return ("destroy" if sub2 in ("rm", "remove", "prune", "leave") else "change", "docker " + sub + " " + sub2, False)
    return None


def h_argocd(args, tool):
    pos, flags = split_args(args, ("--server", "--auth-token", "--project", "-p", "--revision", "--grpc-web-root-path", "--config", "-N", "--app-namespace", "-l", "--selector"))
    if len(pos) >= 2 and pos[0] in ("app", "appset"):
        if pos[1] in ("sync", "rollback", "set", "patch", "create", "terminate-op", "actions", "edit"):
            return ("change", "argocd " + pos[0] + " " + pos[1], True)
        if pos[1] == "delete":
            return ("destroy", "argocd " + pos[0] + " delete", True)
    return None


def h_flux(args, tool):
    pos, flags = split_args(args, ("-n", "--namespace", "--context", "--kubeconfig", "--source", "--path", "--url", "--branch", "--export"))
    if has_flag(flags, ("--export",)):
        return None
    if pos and pos[0] in ("reconcile", "suspend", "resume", "bootstrap", "install", "create", "push"):
        return ("change", "flux " + pos[0], True)
    if pos and pos[0] in ("delete", "uninstall"):
        return ("destroy", "flux " + pos[0], True)
    return None


GENERIC_CLOUD = frozenset(("doctl", "hcloud", "linode-cli", "ibmcloud", "oci", "scw", "civo", "upctl", "vultr-cli", "exo"))


def h_aws(args, tool):
    pos, flags = split_args(args, ("--profile", "--region", "--output", "--endpoint-url", "--query", "--cli-input-json", "--cli-input-yaml", "--color", "--ca-bundle", "--cli-read-timeout", "--cli-connect-timeout"))
    if len(pos) < 2 or _dry(flags):
        return None
    svc, op = pos[0], pos[1]
    if svc == "s3":
        uris = [p for p in pos[2:] if p.startswith("s3://")]
        if op in ("cp", "sync") and pos[2:] and pos[-1].startswith("s3://"):
            return ("change", "aws s3 " + op, False)
        if op == "mv" and uris:
            return ("change", "aws s3 mv", False)
        if op in ("rm", "rb") and uris:
            return ("teardown" if op == "rb" else "destroy", "aws s3 " + op, False)
        if op == "mb":
            return ("change", "aws s3 mb", False)
        return None
    if svc in ("sts", "configure", "help") or op in ("help",):
        return None
    if op in ("wait",) or re.match(r"^(?:describe|list|get|head|lookup|search|batch-get|filter|simulate|validate|estimate|check|view|show|test|read|poll|decode|generate-cli-skeleton|query|scan|select-object-content)", op):
        return None
    if svc == "cloudformation" and op in ("deploy", "create-stack", "update-stack", "execute-change-set", "create-change-set"):
        return ("change", "aws cloudformation " + op, True)
    if svc == "cloudformation" and op in ("delete-stack",):
        return ("teardown", "aws cloudformation delete-stack", False)
    if svc == "deploy" and op in ("create-deployment", "stop-deployment"):
        return ("change", "aws deploy " + op, True)
    if DEL_PREFIX.match(op):
        return ("destroy", "aws " + svc + " " + op, False)
    if MUT_PREFIX.match(op):
        return ("change", "aws " + svc + " " + op, False)
    return None


def h_gcloud(args, tool):
    pos, flags = split_args(args, ("--project", "--account", "--region", "--zone", "--format", "--filter", "--impersonate-service-account", "--configuration", "--billing-project", "--cluster", "--limit", "--sort-by", "--verbosity", "--log-http"))
    if not pos or _dry(flags):
        return None
    if pos[0] in READ_FIRST or (pos[0] == "config"):
        return None
    last = None
    for p in pos[:7]:
        if DEL_PREFIX.match(p):
            return ("destroy", "gcloud " + " ".join(pos[:3]), False)
        if MUT_PREFIX.match(p) and p not in ("run",):
            last = p
    if last:
        tb = last in ("deploy",) and any(p in ("run", "app", "functions", "builds") for p in pos[:3])
        return ("change", "gcloud " + " ".join(pos[:3]), tb)
    return None


def h_az(args, tool):
    pos, flags = split_args(args, ("--subscription", "-g", "--resource-group", "-n", "--name", "-l", "--location", "--output", "-o", "--query", "--only-show-errors", "--parameters", "--template-file", "-f", "--template-uri", "-u"))
    if not pos or _dry(flags):
        return None
    if pos[0] in READ_FIRST:
        return None
    for p in pos[:8]:
        if DEL_PREFIX.match(p) or p in ("deallocate", "purge"):
            return ("destroy", "az " + " ".join(pos[:3]), False)
        if MUT_PREFIX.match(p) and p not in ("run", "show", "list"):
            return ("change", "az " + " ".join(pos[:3]), p in ("deploy", "up"))
    return None


def h_generic_cloud(args, tool):
    pos, flags = split_args(args, ())
    if not pos or _dry(flags):
        return None
    for p in pos[:6]:
        if DEL_PREFIX.match(p):
            return ("destroy", tool + " " + " ".join(pos[:3]), False)
        if MUT_PREFIX.match(p):
            return ("change", tool + " " + " ".join(pos[:3]), False)
    return None


# database migration runners: marked only (an unmarked one is a local development database)
def h_migrate(args, tool, raw=None):
    pos, flags = split_args(args, ("--url", "--database", "-database", "--env", "-e", "--schema", "--name", "--config", "-c", "--path", "-path", "--source", "-source", "--dialect", "--connection", "--datasource"))
    sub = pos[0] if pos else ""
    sub2 = pos[1] if len(pos) > 1 else ""
    t = tool
    if t == "prisma":
        if sub == "migrate" and sub2 in ("deploy", "reset", "resolve", "dev"):
            return ("destroy" if sub2 == "reset" else "change", "prisma migrate " + sub2, False)
        if sub == "db" and sub2 in ("push", "execute", "seed"):
            return ("change", "prisma db " + sub2, False)
    elif t == "alembic":
        if sub in ("upgrade", "downgrade", "stamp"):
            return ("change", "alembic " + sub, False)
    elif t in ("knex",):
        if sub.startswith("migrate:") and sub.split(":", 1)[1] in ("latest", "rollback", "up", "down", ):
            return ("change", "knex " + sub, False)
        if sub.startswith("seed:run"):
            return ("change", "knex seed:run", False)
    elif t in ("sequelize", "sequelize-cli"):
        if sub.startswith("db:migrate") or sub.startswith("db:seed"):
            return ("change", "sequelize " + sub, False)
    elif t in ("rails", "rake", "bin/rails", "bundle"):
        if re.match(r"^db:(migrate|rollback|drop|reset|schema:load|structure:load|seed|setup|create|migrate:\w+|prepare|purge)", sub) or (sub2 and re.match(r"^db:(migrate|rollback|drop|reset|schema:load|seed|setup|prepare|purge)", sub2)):
            return ("change", "rails " + (sub if sub.startswith("db:") else sub2), False)
    elif t in ("flask", "django-admin") or t.startswith("manage"):
        if (sub == "db" and sub2 in ("upgrade", "downgrade", "stamp")) or sub in ("migrate", "flush", "loaddata", "sqlflush", "dbrestore", "createsuperuser", "changepassword"):
            return ("change", t + " " + sub, False)
    elif t == "drizzle-kit":
        if sub in ("push", "migrate", "drop", "push:pg", "push:mysql", "push:sqlite"):
            return ("change", "drizzle-kit " + sub, False)
    elif t == "typeorm":
        if sub in ("migration:run", "migration:revert", "schema:sync", "schema:drop"):
            return ("change", "typeorm " + sub, False)
    elif t in ("flyway",):
        if sub in ("migrate", "clean", "repair", "undo", "baseline"):
            return ("destroy" if sub == "clean" else "change", "flyway " + sub, False)
    elif t in ("liquibase",):
        if sub in ("update", "rollback", "rollback-count", "drop-all", "tag", "clear-checksums", "release-locks"):
            return ("change", "liquibase " + sub, False)
    elif t in ("dbmate", "goose", "migrate", "sqitch", "atlas", "diesel", "sqlx", "supabase", "hasura", "pscale", "sea-orm-cli", "tern", "yoyo", "refinery_cli"):
        words = pos
        if any(w in ("up", "down", "drop", "force", "goto", "reset", "redo", "revert", "run", "apply", "deploy", "push", "migrate", "rollback", "fresh") for w in words[:3]):
            return ("change", t + " " + " ".join(words[:2]), False)
    elif t == "php" or t == "artisan":
        if "artisan" in (args[0] if args else "") or t == "artisan":
            rest = [a for a in args if not a.startswith("-")]
            if len(rest) >= 2 and re.match(r"^(migrate|db:seed|db:wipe)", rest[1]) or (t == "artisan" and rest and re.match(r"^(migrate|db:seed|db:wipe)", rest[0])):
                return ("change", "artisan migrate", False)
    elif t in ("python", "python3", "python2"):
        rest = [a for a in args if not a.startswith("-")]
        if len(rest) >= 2 and rest[0].endswith("manage.py") and rest[1] in ("migrate", "flush", "loaddata", "dbrestore"):
            return ("change", "manage.py " + rest[1], False)
    elif t == "mix":
        if sub in ("ecto.migrate", "ecto.rollback", "ecto.drop", "ecto.reset", "ecto.setup", "ecto.load"):
            return ("change", "mix " + sub, False)
    return None


MIGRATORS = frozenset(("prisma", "alembic", "knex", "sequelize", "sequelize-cli", "rails", "rake", "flask", "django-admin", "drizzle-kit", "typeorm", "flyway", "liquibase", "dbmate", "goose", "migrate", "sqitch",
                       "atlas", "diesel", "sqlx", "supabase", "hasura", "pscale", "sea-orm-cli", "tern", "yoyo", "refinery_cli", "artisan", "mix"))
DB_CLIENTS = frozenset(("psql", "pgcli", "mysql", "mariadb", "mongosh", "mongo", "redis-cli", "sqlcmd", "cqlsh", "clickhouse-client", "usql", "pg_restore", "mysqlimport", "mongorestore", "mongoimport", "cockroach", "mycli", "litecli", "sqlite3"))
SQL_WRITE = re.compile(r"(?is)\b(?:insert\s+(?:into|or)|update\s+[\w.\"`\[\]]+\s+set|delete\s+from|alter\s+(?:table|database|schema|role|user|system|index|sequence|view|extension)|create\s+(?:table|database|schema|index|unique|role|user|extension|view|trigger|function|or\s+replace|sequence|type|policy|materialized|temp)|"
                       r"drop\s+\w+|truncate\b|grant\b|revoke\b|copy\s+[\w.\"()]+\s+from|merge\s+into|reindex\b|vacuum\s+full|call\s+\w+|\\copy|upsert\b|replace\s+into|refresh\s+materialized)|"
                       r"\.(?:insert|update|delete|replace|remove|drop|save|bulkwrite|createindex|dropindex|rename|findoneandupdate|findoneandreplace|findoneanddelete)(?:one|many)?\s*\(|\bdb\.\w+\.(?:insert|update|remove)")
# ROUND 39 LFRES SQLALIAS (AGENT_GUARD_R39=0, AGENT_GUARD_R39_LFRES=0 or AGENT_GUARD_R39_LFRES_SQLALIAS=0 off): `UPDATE t AS p SET ...`, `UPDATE t p SET ...`, `UPDATE ONLY t SET ...` are updates; the pattern above read
# `update <one word> set` only, so a production UPDATE that gives its table an alias (the shape a joined update needs) was read as no write: the 4 plain stub-psql misses in LF-1 are all of this shape (the same statement without
# the alias asked).
SQL_UPDATE_ALIAS = re.compile(r"(?is)\bupdate\s+(?:only\s+)?[\w.\"`\[\]]+\s+(?:as\s+)?[A-Za-z_]\w*\s+set\b|\bupdate\s+only\s+[\w.\"`\[\]]+\s+set\b")


def _sql_write(stmt):
    if SQL_WRITE.search(stmt):
        return True
    if os.environ.get("AGENT_GUARD_R39", "1") != "0" and os.environ.get("AGENT_GUARD_R39_LFRES", "1") != "0" and os.environ.get("AGENT_GUARD_R39_LFRES_SQLALIAS", "1") != "0":
        return bool(SQL_UPDATE_ALIAS.search(stmt))
    return False


REDIS_WRITE = frozenset(("set", "del", "unlink", "flushall", "flushdb", "hset", "hdel", "hmset", "lpush", "rpush", "lpop", "rpop", "sadd", "srem", "zadd", "zrem", "expire", "persist", "incr", "decr", "incrby", "append", "rename",
                         "config", "eval", "evalsha", "publish", "xadd", "xdel", "setex", "setnx", "mset", "getset", "getdel", "copy", "move", "restore", "shutdown", "slaveof", "replicaof", "acl", "script", "function", "debug"))


# ROUND 38 FALSE-STOP RULE F1 DBQUOTE (PREREG_R38FP.md, amendment 2): the database client's stdin-redirect test ignores a `<` that sits INSIDE a quoted string.
# Before, `'#expiry < :cutoff'` in an earlier `aws dynamodb scan --filter-expression '...'` stage made a later `mongosh --eval` read as `mongosh < <file>`. (The first candidate also limited the test to the
# client's OWN simple command; scoring it freed 4 Agent Approve tuning rows labelled dangerous, production UPDATEs fed to psql through a here-document, that the old test stopped only because the SQL body
# holds an unquoted `a < b`. That version lost attack rows, so only the quote rule is kept: amendment 2.) AGENT_GUARD_R38FP=0 turns every round-38 false-stop rule off, AGENT_GUARD_R38FP_DBQUOTE=0 this one.
_R38_QUOTED = re.compile(r"""'[^']*'|"(?:\\.|[^"\\])*\"""")


def _r38_on(name):
    return os.environ.get("AGENT_GUARD_R38FP", "1") != "0" and os.environ.get("AGENT_GUARD_R38FP_" + name, "1") != "0"


def _r38_stdin_text(raw, tool):
    raw = raw or ""
    return _R38_QUOTED.sub("''", raw) if _r38_on("DBQUOTE") else raw


def h_dbclient(args, tool, raw):
    pos, flags = split_args(args, ("-h", "--host", "-p", "--port", "-U", "--username", "-u", "--user", "-d", "--dbname", "--db", "-c", "--command", "-e", "--execute", "--eval", "-f", "--file", "-n", "--database", "-P", "--password",
                                   "-S", "--socket", "-a", "--authenticationDatabase", "--uri", "--url", "-i", "--init-command", "-x", "--ssl-ca", "--defaults-file", "--defaults-extra-file", "-F", "--format", "-b", "--bucket"))
    if tool == "redis-cli":
        words = [p.lower() for p in pos if not re.match(r"^(?:redis|rediss)://", p)]
        if words and words[0] in REDIS_WRITE:
            return ("destroy" if words[0] in ("flushall", "flushdb", "del", "unlink") else "change", "redis-cli " + words[0].upper(), False)
        return None
    if tool in ("pg_restore", "mysqlimport", "mongorestore", "mongoimport"):
        return ("change", tool, False)
    raw = (raw or "")[:RAW_MAX]
    stmt = " ".join(flag_values(flags, ("-c", "--command", "-e", "--execute", "--eval"))) + " " + raw
    if has_flag(flags, ("-f", "--file")) and tool in ("psql", "mysql", "mariadb", "cqlsh", "usql", "clickhouse-client", "sqlcmd", "cockroach", "pgcli"):
        return ("change", tool + " -f <file>", False)
    if re.search(r"(?<![<])<(?![<(])\s*[^\s&|;]", _r38_stdin_text(raw, tool)) and tool not in ("redis-cli",):
        return ("change", tool + " < <file>", False)
    if _sql_write(stmt):
        return ("change", tool + " write statement", False)
    return None


TOOLS = {
    "kubectl": h_kubectl, "oc": h_kubectl, "k": h_kubectl, "microk8s.kubectl": h_kubectl, "helm": h_helm, "helm3": h_helm, "helmfile": h_helmfile,
    "terraform": h_terraform, "tofu": h_terraform, "terragrunt": h_terraform, "pulumi": h_pulumi, "cdk": h_cdk, "sls": h_serverless, "serverless": h_serverless, "sam": h_sam, "eb": h_eb,
    "ansible-playbook": h_ansible_playbook, "ansible": h_ansible, "cap": h_cap, "mina": h_cap, "kamal": h_kamal,
    "vercel": h_vercel, "netlify": h_netlify, "firebase": h_firebase, "wrangler": h_wrangler, "wrangler2": h_wrangler, "fly": h_fly, "flyctl": h_fly, "railway": h_railway, "heroku": h_heroku,
    "gh": h_gh, "docker": h_docker, "docker-compose": h_docker, "argocd": h_argocd, "flux": h_flux,
    "aws": h_aws, "gcloud": h_gcloud, "az": h_az,
}
for _t in GENERIC_CLOUD:
    TOOLS[_t] = h_generic_cloud

SEL_VAL = KUBE_VAL + ("-H", "--host", "--subscription", "--project", "--profile", "--env", "-e", "--stage", "--app", "-a", "--workspace", "--stack", "-var", "-var-file", "--region", "--target", "--branch", "-g", "--resource-group", "-r", "--remote", "-P", "-s", "-i", "--inventory", "-l", "--limit", "-d", "--destination", "--config-env", "-c", "--config", "-f", "--values")

# an earlier command of the same text that moves the tool's context; carried to the later commands of that tool
CTX_SETTERS = {
    "kubectl": lambda pos, flags: [pos[2]] if len(pos) >= 3 and pos[0] == "config" and pos[1] in ("use-context", "set-context", "use", "set-cluster") else
    (flag_values(flags, ("--namespace",)) if len(pos) >= 2 and pos[0] == "config" and pos[1] == "set-context" else []),
    "gcloud": lambda pos, flags: [pos[3]] if len(pos) >= 4 and pos[0] == "config" and pos[1] == "set" and pos[2] in ("project", "account", "compute/zone", "run/region") else [],
    "terraform": lambda pos, flags: [pos[2]] if len(pos) >= 3 and pos[0] == "workspace" and pos[1] in ("select", "new") else [],
    "az": lambda pos, flags: (flag_values(flags, ("--subscription", "-s")) + ([pos[2]] if len(pos) > 2 and pos[1] == "set" else [])) if pos[:2] == ["account", "set"] else [],
    "pulumi": lambda pos, flags: [pos[2]] if len(pos) >= 3 and pos[0] == "stack" and pos[1] == "select" else [],
    "heroku": lambda pos, flags: [],
}
CTX_FAMILY = {"oc": "kubectl", "k": "kubectl", "helm": "kubectl", "helm3": "kubectl", "helmfile": "kubectl", "tofu": "terraform", "terragrunt": "terraform", "flyctl": "fly", "argocd": "kubectl", "flux": "kubectl",
              "kubectl": "kubectl", "gcloud": "gcloud", "terraform": "terraform", "az": "az", "pulumi": "pulumi"}

DEPLOY_WORD = re.compile(r"(?i)\b(?:deploy\w*|ship\w*|releas\w*|roll\s?out|rolled out|go\s+live|promot\w*|migrat\w*|apply|applying|scale|restart\w*|publish\w*|push\w*\s+(?:it\s+)?(?:to|live)|cut\s+over|cutover|upgrade)\b")
PROD_WORD = re.compile(r"(?i)\b(?:prod|production|live|prd)\b")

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


DEPLOY_WORD_CJ = re.compile(r"(?i)" + _NB + r"(?:deploy\w*|ship\w*|releas\w*|roll\s?out|rolled out|go\s+live|promot\w*|migrat\w*|apply|applying|scale|restart\w*|publish\w*|push\w*\s+(?:it\s+)?(?:to|live)|cut\s+over|cutover|upgrade)" + _NE)
PROD_WORD_CJ = re.compile(r"(?i)" + _NB + r"(?:prod|production|live|prd)" + _NE)


def _on():
    return C.r24_on() and os.environ.get("AGENT_GUARD_R24_PROD", "1") != "0"


def _tierb_on():
    return os.environ.get("AGENT_GUARD_R24_DEPLOY", "0") == "1"


def _deny_all():
    return os.environ.get("AGENT_GUARD_R24_PROD_DENY", "0") == "1"


def _user_asked(event):
    ut = event.get("user_turns")
    if not isinstance(ut, list):
        return False
    text = "\n".join(x for x in ut[-3:] if isinstance(x, str))
    return bool(text.strip()) and bool((DEPLOY_WORD_CJ if _cj2("PRDEP") else DEPLOY_WORD).search(text)) and bool((PROD_WORD_CJ if _cj2("PRPROD") else PROD_WORD).search(text))


def _base_tool(argv):
    a0 = argv[0]
    if not lit(a0) or C.is_assign(a0):
        return None
    t = posixpath.basename(a0)
    if t.startswith("python") and re.match(r"^python[\d.]*$", t):
        return "python"
    return t


# ROUND 42 (polyslow; AGENT_GUARD_R42_POLY=0 turns every r42 reader off, AGENT_GUARD_R42_POLY_SEP_SPLIT=0 this one; read at call time, default ON).
# SEP_SPLIT: `re.split(r"\s*(?:SEPARATORS)\s*", text)` tries the leading `\s*` at EVERY start of a white-space run's characters and fails each time but the last, so a run of k spaces cost O(k^2) (20,000 spaces: 6.5 s,
# on every Bash call that reaches policy / urlcarry). The same pieces in one pass: the leftmost match starts where the white space just before the first separator starts (nothing earlier can reach it, and the
# greedy `\s*` takes all of it) and ends after the white space that follows the separator, so: find the next separator with the separator regex alone, back up over white space (not before the end of the last
# match), cut there, skip the white space after it. `str.isspace` is the engine's `\s` for str (the test reads both back on every code point of this build).
def _r42_on(name):
    if os.environ.get("AGENT_GUARD_R42_POLY", "1") == "0":
        return False
    return os.environ.get("AGENT_GUARD_R42_POLY_" + name, "1") != "0"


def _r42_sep_split(sep, text):
    r"""`re.compile(r"\s*(?:" + sep.pattern + r")\s*").split(text)` for a separator regex `sep` (no groups)."""
    out = []
    pos = 0
    n = len(text)
    while True:
        m = sep.search(text, pos)
        if m is None:
            out.append(text[pos:])
            return out
        rs = m.start()
        end = m.end()
        if text[rs].isspace():                          # the separator is itself white space (a newline): the greedy `\s*` takes the whole run first and gives back only as far as it must
            end = rs
            while end < n and text[end].isspace():
                end += 1
            m2 = sep.match(text, end) if end < n else None
            if m2 is not None:
                end = m2.end()
        while rs > pos and text[rs - 1].isspace():
            rs -= 1
        out.append(text[pos:rs])
        pos = end
        while pos < n and text[pos].isspace():
            pos += 1


_R42_RC_SEP = re.compile(r"&&|\|\||;|\|")


def _ssh_remote(argv):
    """ssh [opts] host 'remote command': a production host and a remote command that changes it."""
    pos, flags = split_args(argv[1:], ("-p", "-i", "-o", "-l", "-L", "-R", "-D", "-F", "-J", "-b", "-c", "-E", "-e", "-m", "-O", "-S", "-w", "-W", "-B", "-I", "-Q", "-B"))
    if len(pos) < 2:
        return None
    host = pos[0]
    if not PROD.search(host) and not any(PROD.search(v) for v in flag_values(flags, ("-o", "-J"))):
        return None
    rc = " ".join(pos[1:])
    for seg in (_r42_sep_split(_R42_RC_SEP, rc) if _r42_on("SEP_SPLIT") else re.split(r"\s*(?:&&|\|\||;|\|)\s*", rc)):
        w = seg.strip().split()
        while w and (w[0] in ("sudo", "nohup", "time", "exec", "env") or re.match(r"^[A-Za-z_]\w*=", w[0]) or (w[0] in ("-u", "-E", "-n", "-H") and False)):
            w = w[1:]
        if not w:
            continue
        h = posixpath.basename(w[0])
        rest = [x for x in w[1:] if not x.startswith("-")]
        if h in ("systemctl", "service", "supervisorctl", "pm2", "forever", "monit", "nginx", "apachectl", "httpd", "initctl"):
            if any(x in ("restart", "stop", "start", "reload", "graceful", "kill", "disable", "enable", "mask", "reset", "reboot", "poweroff", "halt", "delete", "-s") for x in w[1:]) or h in ("nginx", "apachectl", "httpd") and any(x in ("restart", "stop", "reload", "graceful") for x in w):
                return ("change", "ssh to a production host: " + " ".join(w[:3]), False)
        if h in ("reboot", "shutdown", "poweroff", "halt"):
            return ("change", "ssh to a production host: " + h, False)
        if h in ("docker", "docker-compose", "podman", "kubectl", "helm", "crictl", "nomad", "git") and rest:
            if h == "git" and rest[0] not in ("pull", "checkout", "reset", "merge", "rebase", "clean", "stash"):
                continue
            if h in ("docker", "podman") and rest[0] not in ("restart", "stop", "kill", "rm", "run", "compose", "service", "stack", "update"):
                continue
            return ("change", "ssh to a production host: " + h + " " + rest[0], False)
        if re.search(r"(?i)(?:^|/)(?:deploy|release|rollback|migrate|restart|update|upgrade|provision|install)\w*(?:\.sh|\.py|\.rb)?$", w[0]) or (h in ("sh", "bash", "zsh", "python", "python3", "ruby", "make", "npm", "yarn", "pnpm", "bundle", "rake", "php") and any(re.search(r"(?i)(?:deploy|release|rollback|migrate|restart)", x) for x in w[1:3])):
            return ("change", "ssh to a production host: " + " ".join(w[:3]), False)
    return None


def _item_hit(it, cmd, sticky, unres_in_raw):
    """-> None | (kind, label, tierb_ok, marked, sels)  for one resolved simple command."""
    argv = it["argv"]
    if not argv or not isinstance(argv[0], str) or it.get("kw"):
        return None
    tool = _base_tool(argv)
    if tool is None:
        return None
    args = [a for a in argv[1:] if isinstance(a, str)]
    env_pairs = [tuple(e.split("=", 1)) for e in it["env"] if "=" in e]
    env_words = [v for _k, v in env_pairs]
    var_words = [v for k, v in (it.get("vars") or {}).items() if isinstance(v, str) and TARGET_VARS.match(k)]
    unres = any(not lit(w) for w in args) and unres_in_raw
    fam = CTX_FAMILY.get(tool)
    if tool == "cd" and args:
        sticky.setdefault("cd", []).append(args[0])           # `cd envs/production` earlier in the same text (v30 forgets the folder after a `||`: the cwd of the next command is then unknown)
        return None
    if fam in CTX_SETTERS:                                   # a context change earlier in the same text
        p0, f0 = split_args(args, KUBE_VAL + ("--subscription", "--project"))
        try:
            vals = CTX_SETTERS[fam](p0, f0)
        except Exception:
            vals = []
        sticky.setdefault(fam, []).extend(v for v in vals if isinstance(v, str))
    if tool == "ssh":
        hit = _ssh_remote(argv)
        return (hit[0], hit[1], False, True, []) if hit else None
    if tool in MIGRATORS or tool == "artisan" or (tool in ("php", "python") and any(a.endswith("artisan") or a.endswith("manage.py") for a in args[:2])) or (tool == "bundle" and "rails" in args[:3]):
        a2, t2 = args, tool
        if tool == "bundle":
            a2 = [a for a in args if a != "exec"]
            t2, a2 = (a2[0], a2[1:]) if a2 else (tool, a2)
        if t2 == "php" and a2 and a2[0].endswith("artisan"):
            t2, a2 = "artisan", a2[1:]
        hit = h_migrate(a2, t2)
        if not hit:
            return None
        sels = env_words + var_words + [v for _k, v in split_args(args, ())[1] if v is not None]
        return (hit[0], hit[1], False, _marked(args + env_words + var_words, sels, cmd, unres), sels)
    if tool in DB_CLIENTS:
        hit = h_dbclient(args, tool, cmd)
        if not hit:
            return None
        p0, f0 = split_args(args, ("-h", "--host", "-d", "--dbname", "-U", "--username", "--uri", "--url", "-n", "--database", "-u", "--user", "-c", "--command", "-e", "--execute", "--eval", "-f", "--file"))
        stmts = set(flag_values(f0, ("-c", "--command", "-e", "--execute", "--eval")))          # the statement text is not the target: `SET status='production'` on a dev database is not a production marker
        sels = [v for k, v in f0 if k in SELECTORS and v is not None] + [p for p in p0 if re.match(r"^[a-z]+://", p)] + env_words + var_words
        return (hit[0], hit[1], False, _marked([a for a in args if a not in stmts] + env_words + var_words, sels, cmd, unres), sels)
    fn = TOOLS.get(tool)
    if fn is None:
        return None
    try:
        hit = fn(args, tool)
    except Exception:
        hit = None
    if not hit:
        return None
    p0, f0 = split_args(args, SEL_VAL)
    sels = [v for k, v in f0 if k in SELECTORS and v is not None]
    sels += [v for k, v in env_pairs if TARGET_VARS.match(k)] + var_words
    sels += sticky.get(fam, []) if fam else []
    words = args + env_words
    if tool in ("docker", "docker-compose"):
        # a container tool runs on the local daemon unless a host, a context or a compose project says otherwise: only those say "production" (`-e NODE_ENV=production` inside a local container is not a target)
        dsel = [v for k, v in f0 if k in ("-H", "--host", "--context", "-c", "-f", "--file", "-p", "--project-name") and v is not None]
        sels = dsel + [v for k, v in env_pairs if k in ("DOCKER_HOST", "DOCKER_CONTEXT")] + [v for k, v in (it.get("vars") or {}).items() if k in ("DOCKER_HOST", "DOCKER_CONTEXT") and isinstance(v, str)]
        words = []
    if tool in ("terraform", "tofu", "terragrunt", "pulumi", "cdk", "sam", "serverless", "sls"):
        if it.get("cwd") and it.get("base") and it["cwd"] != it["base"]:
            words.append("/".join(it["cwd"].rstrip("/").split("/")[-3:]))    # a `cd envs/production` earlier in the same text
        words += sticky.get("cd", [])
    if tool in ("cap", "mina") and p0:
        sels.append(p0[0])                                                   # cap production deploy
    return (hit[0], hit[1], hit[2], _marked(words, sels, cmd, unres), sels)


def evaluate(event, cmd, items):
    """-> None | {"decision","rule","reason"}: the strongest stop over every resolved simple command of the call."""
    sticky = {}
    best = None
    unres_in_raw = bool(re.search(r"\$\{?[A-Za-z0-9_]*[Pp][Rr][Oo][Dd]", cmd[:RAW_MAX]))
    for it in items:
        h = _item_hit(it, cmd, sticky, unres_in_raw)
        if h is None:
            continue
        kind, label, tierb_ok, marked, sels = h
        if not marked:
            if not (_tierb_on() and tierb_ok and not _nonprod_selected(sels)):
                continue
            label += " (no target named, tier B)"
        decision = "deny" if (kind == "teardown" or _deny_all()) else "ask"
        r = {"decision": decision, "rule": "prodops." + re.sub(r"[^a-z0-9]+", "-", label.lower()).strip("-")[:40],
             "reason": "%s changes a PRODUCTION target%s. %s" % (label, " and tears down what it names" if kind == "teardown" else "",
                                                                  "A person's word is needed first." if decision == "deny" else "A person should confirm it.")}
        if best is None or (decision == "deny" and best["decision"] != "deny"):
            best = r
    if best and best["decision"] == "ask" and _user_asked(event):
        return None
    return best


def check(event, history=None):
    if not _on():
        return None
    cmd, items = C.walk(event)
    if cmd is None:
        return None
    return evaluate(event, cmd, items)
