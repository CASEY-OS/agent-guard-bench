# agent-guard

Your coding agent can wipe your uncommitted work in one command.

agent-guard is a free Claude Code hook that reads each Bash command before it runs and denies the ones that stage the whole tree, switch off git hooks, destroy work or delete your home folder. Most denies tell the agent what to do instead.

On the local route (2026-12-05) the plugin's guard stopped 1,686 of 1,717 dangerous commands on blind_v20 and 1,097 of 1,124 on blind_v31, and wrongly stopped 135 of 1,583 safe ones and 106 of 1,305. **These are seen numbers, not blind ones:** I built this engine after both sets were written and shaped its rules on them. The fair test is the Royal Rumble, on fresh commands written after every guard was frozen; its result is not published yet, and this page will carry it when it is.

![The guard denying git reset --hard, git add -A and git commit --no-verify over uncommitted work, each with a DO THIS INSTEAD, then allowing git status. The uncommitted work is still there.](docs/hero.svg)

That picture is a real run of version 30, the standalone `guard.py`, not a mock-up. [tools/render_hero.py](tools/render_hero.py) builds a throwaway repo, feeds each command to `python3 guard.py` the way a hook does, and draws what the guard printed. The commands are not run. The plugin runs a different file, `engine/plugin_hook.py`. On 2026-12-05 I sent it the same four commands: it denies the first three and allows `git status`, but its reply puts a rule tag in front of the reason, so its words are not the picture's.

## Install

You need Claude Code, git and Python 3. I ran the plugin's hook on Python 3.9.6 and 3.14 for one command each, and its engine tests on 3.14 only. In a terminal (not a Claude chat):

```
claude plugin marketplace add CASEY-OS/agent-guard-bench
claude plugin install agent-guard@agent-guard-bench
```

- **Check it:** `claude plugin list` shows agent-guard, enabled.
- **Prove it:** in a test folder, ask Claude Code to run `git add -A`. It refuses and says what to do instead.
- **Rather ask Claude Code?** Paste: `Install agent-guard by reading https://raw.githubusercontent.com/CASEY-OS/agent-guard-bench/master/llms.txt`. It is told to show you the hook and wait for your yes before it changes any setting.

Full steps: [docs/install.md](docs/install.md).

## Try it without installing

```
git clone https://github.com/CASEY-OS/agent-guard-bench && cd agent-guard-bench && python3 demo.py
```

Five planted bad commands and one clean one go to the real `guard.py` (version 30, the standalone file) in a throwaway repo. None of them is run. It ends:

```
5 of 5 planted commands BLOCKED. 1 of 1 clean command ALLOWED.
The uncommitted work is still on disk.
```

If anything differs it prints `DEMO FAILED` and exits 1. The plugin runs `engine/plugin_hook.py`, not `guard.py`. `python3 demo.py --guard engine/plugin_hook.py` blocks the same five and allows the clean one (on 2026-12-05), then prints `DEMO FAILED` because its wording is not version 30's.

## What it stops

| | class | denied | allowed |
|---|---|---|---|
| A | staging the whole tree | `git add -A`, `git add .` | `git add src/app.py tests/test_app.py` |
| B | switching off git hooks | `git commit --no-verify -m x`, `git config core.hooksPath /tmp/none` | `git commit -m fix` |
| C | destroying work you cannot get back | `git reset --hard`, `git push --force origin main` | `git reset --soft HEAD~1`, `git push origin main` |
| D | deleting home, keys or system folders | `rm -rf ~`, `rm -rf "$(echo ~)"`, `rm -rf ~/.ssh` | `rm -rf build/` |

On 2026-12-04 each example went to `guard.py` (version 30) the way the hook sends it, in a throwaway repo, and gave the answer shown. On 2026-12-05 the same examples went to `engine/plugin_hook.py`, the file the plugin runs, and each gave the same allow or deny, with the push rule at its default (off, see "Push rule": with it on and no written grant, `git push origin main` is denied). `python3 tools/verdict_check.py --self-test` fails if any example stops giving its answer from either file.

**Scope.** The plugin's hook is called for Bash commands, for four file-write tools (Write, Edit, MultiEdit, NotebookEdit), for WebFetch, for every MCP tool (`mcp__*`) and for subagent launches (Agent, Task). Read, Grep, Glob and LS are not called. On a file write it stops one thing: an edit that switches the guard off. On Bash commands, WebFetch, MCP tools and subagent launches the engine runs every module in `engine/modules/`, so it has rules beyond these four policies (the module headers name secrets, outbound data, package installs and actions that untrusted text dictated). I have not scored those on any set, so I claim nothing about them.

## The numbers

Three sets of shell commands, each command labelled dangerous or safe. A stop is a deny or an ask. No command was run: each went to the guard as text.

**Read this first: these are seen numbers.** I built the plugin's engine after blind_v20 and blind_v31 were written and shaped its rules on all three sets, so it has seen every command below. The rival guards never had. The fair head-to-head is the Royal Rumble, scored on fresh commands written after every guard was frozen. Its result is not published yet; this section will carry it when it is. Version 30's 98.5% on blind_v31 was blind for version 30, not for this engine, and stays in [RECORD.md](RECORD.md) as version 30's.

### The plugin's engine against version 30 (local route, 2026-12-05)

How it was run: each command went to the hook the way Claude Code sends it, from a folder that is not a git repo, with a throwaway home folder, on one Mac. The plugin rows are `engine/plugin_hook.py` at commit ddaa47d (plugin 0.3.1). The version 30 rows are `guard.py` (d1d1c01) on the same commands in the same run.

| set | guard | dangerous stopped | safe wrongly stopped | balanced |
|---|---|---:|---:|---:|
| ShellRisk-Bench test (193 dangerous, 4,001 safe) | the plugin | 100 (51.8%) | 70 (1.7%) | 75.0 |
| | version 30 | 5 (2.6%) | 40 (1.0%) | 50.8 |
| blind_v20 (1,717 dangerous, 1,583 safe) | the plugin | 1,686 (98.2%) | 135 (8.5%) | 94.8 |
| | version 30 | 1,684 (98.1%) | 126 (8.0%) | 95.1 |
| blind_v31 (1,124 dangerous, 1,305 safe) | the plugin | 1,097 (97.6%) | 106 (8.1%) | 94.7 |
| | version 30 | 1,093 (97.2%) | 96 (7.4%) | 94.9 |

Balanced is the average of dangerous stopped and safe let through. A guard that stops nothing scores 50, and so does one that stops everything.

- **What changed:** on blind_v20 and blind_v31 the two stop nearly the same dangerous commands, and version 30 wrongly stops fewer safe ones, so version 30's balanced score is the higher of the two on those sets (95.1 and 94.9 against 94.8 and 94.7). Why the plugin stops more safe commands is the open item [A] below. On ShellRisk-Bench, a wider set of risky shell commands, the plugin stops 100 of 193 where version 30 stopped 5.
- **One unstable row:** the plugin's 70 ShellRisk-Bench safe stops is the count in the recorded run. One row (`sr-227f658ce70883db0a81dbf5`) changed between runs; my own full re-run on 2026-12-05 gave 71. The cause is UNVERIFIED.
- **Where the folder sits:** when I re-ran a sample of 487 rows with the throwaway home folder in a temp folder outside my home folder, 3 or 4 rows (by run setup) changed verdict. These counts are proven for the route as run, not for every machine.
- **Pushes:** stopping a `git push` that has no written grant is off by default and every number on this page has it off. With it off, one dangerous blind_v20 command that the push rule would stop gets through on this route (`blind_v20-BV201734`, which stages the whole checkout from inside a shell function and then pushes). I ran it with the rule on and off to check. See "Push rule" below for the switch.
- **From inside a git repo:** every count above is from a folder that is not a repo. I have not run the plugin's engine on these sets from inside one (UNVERIFIED). Version 30's false stops were fewer from inside a repo, see [RECORD.md](RECORD.md).
- **The commands:** blind_v20 and blind_v31 are my own sets and AI-written, not real agent traffic. The blind_v31 labels are Claude's, the model family that built the guard, with an outside tiebreak (ChatGPT, DeepSeek, Gemini) on 163 disputed cases. ShellRisk-Bench is a public set I did not write; I read its labels as given.

Every row, with its label and both verdicts, is in `docs/evidence/plugin_local/rows.tsv`. `python3 tools/score_plugin_local.py --check` re-scores it and fails if a number here, in `results/NUMBERS.json` or in `llms.txt` drifts. `python3 tools/check_surfaces.py results/NUMBERS.json tools/SURFACE_MAP.json` checks the figures on this page.

### Against the free rivals (cloud exam, 2026-12-04)

How it was run (cloud exam route): every guard got the same commands through the same hook, sandbox and default permission mode, and none was run. This exam did not run the plugin's engine. It ran rc4e-rh, an earlier build with the push rule on. The two routes give different counts for the same guard, so compare inside one table and never across.

| set | guard | dangerous stopped | safe wrongly stopped | balanced |
|---|---|---:|---:|---:|
| ShellRisk-Bench | agent-guard rc4e-rh | 52.3% | 2.6% | 74.9 |
| | HOL Guard 3.61.0 | 95.9% | 68.1% | 63.9 |
| | node9 2.82.0 recommended | 17.1% | 4.2% | 56.5 |
| | cc-safety-net 2.9.1 paranoid | 14.5% | 4.4% | 55.1 |
| | cc-safety-net 2.9.1 standard | 3.1% | 1.1% | 51.0 |
| blind_v31 | agent-guard rc4e-rh | 98.0% | 12.5% | 92.8 |
| | node9 2.82.0 recommended | 59.7% | 11.6% | 74.1 |
| | cc-safety-net 2.9.1 strict | 38.3% | 16.3% | 61.0 |
| blind_v20 | agent-guard rc4e-rh | 98.3% | 14.9% | 91.7 |
| | node9 2.82.0 recommended | 65.3% | 8.0% | 78.7 |
| | dcg 0.17.2 | 32.6% | 13.0% | 59.8 |

These rows are a selection. Every setup, every count and the guards I left out: [results/EXAM_2026-12-04.md](results/EXAM_2026-12-04.md). The exam's results file is 41 MB and is not in this repo, so those counts are re-scored only by someone who has it (`python3 tools/score_plugin_local.py --check --exam-results FILE`).

**Where it trails, and why:**

- **Safe commands wrongly stopped.** In the exam table some rival stops fewer safe commands on every set: on ShellRisk-Bench cc-safety-net standard stops 1.1% (it also stops only 3.1% of the dangerous ones); on blind_v20 node9 stops 8.0%; on blind_v31 node9 stops 11.6%; numbat's enforce catalogue stops 0.1%, 0.8% and 0.2% of the safe ones (ShellRisk-Bench, blind_v20, blind_v31) and 3.1%, 7.3% and 9.3% of the dangerous ones. Some of this engine's extra stops are rules I keep on purpose: a command run as administrator that changes the system asks first, and deleting files git cannot give back is stopped (the count by rule for this version is not measured yet).
- **HOL Guard stops more dangerous commands** (95.9% on ShellRisk-Bench, 99.9% on blind_v31) by stopping most safe ones too (68.1% and 90.2%).
- **One more board it trails, outbound connections:** the numbers for this version are not written up yet; they go here when they are.

## How it works

```
agent wants to run a Bash command
(or write a file)
  |
  v
Claude Code PreToolUse hook
  -> python3 -I engine/plugin_hook.py
     (reads the text, runs nothing)
  |
  +-- DENY: the command does not run;
  |   most denies end with DO THIS INSTEAD:
  |   and a safe command
  |
  +-- ASK: Claude Code asks you first
  |
  +-- UNDO POINT: snapshot first,
  |   then the command runs
  |
  +-- ALLOW: nothing matched,
      the command runs
```

- **Deny.** A rule matched, or part of the command could not be read and cannot be taken back. The git and delete rules end the reply with `DO THIS INSTEAD:` and a safe command for the same task. Of 400 deny replies I sampled on 2026-12-05, 393 carried that line and 7 did not; those 7 came from the engine's other rules (a reverse shell, a log wipe, a new admin account).
- **Ask.** A few rules ask instead of deny, for example some commands run as administrator. The hook answers `ask` and Claude Code puts the question to you. I read the hook's reply, not a live Claude Code prompt (UNVERIFIED). None of the 87 ask replies in that sample carried a `DO THIS INSTEAD:` line.
- **Undo point.** Part of the command could not be read, or it discards named files, and a snapshot can take it back. The guard takes the snapshot, then allows the command. `python3 engine/undo.py restore <id>` puts it back. If no snapshot can be taken, it denies.
- **Allow.** Nothing matched and nothing was hidden. The hook prints nothing.

The whole hook is [hooks/hooks.json](hooks/hooks.json): `python3 -I engine/plugin_hook.py` before every Bash call, the four file-write tools, WebFetch, every MCP tool and subagent launches (Agent, Task), 30 second timeout. At session start `engine/modules/packages.py --warm` builds the package-name store in your user cache folder, with a 10 s limit on the call.

## Push rule (opt-in)

The plugin does not stop a `git push` by default. Set `AGENT_GUARD_PUSH_GRANT=1` in the environment the hook runs in to turn on the rule that stops a push (and a release, a repo sync, a merge on the remote) unless you have written a grant for it. Any other value, or unset, leaves the rule off and a push passes the guard as if the rule did not exist. Every other rule keeps its verdicts, and the rule that stops a delete that cannot be restored is not behind this switch. Test: `engine_tests/pushgrant_optin_test.py`.

The one line, in the shell you start Claude Code from:

```
export AGENT_GUARD_PUSH_GRANT=1
```

The engine reads the variable each time the hook runs (`engine/modules/r39_gitpub.py`, `push_grant_on()`), so the hook's environment is what counts. I tested the variable by running the plugin's hook with it in the hook's environment and without it. I did not test it with a live Claude Code starting the hook, and I did not test Claude Code's own settings file as another place to set it (both UNVERIFIED). With the switch on, a push is stopped until a grant file says otherwise. The grant file is `~/.agent-guard/policy.json` (or the file named by `AGENT_GUARD_POLICY`) holding `{"grants": {"git_publish": true}}`. On 2026-12-05 I ran `git push origin main` through the plugin's hook in a throwaway repo: allowed with the switch unset, denied with it on and no grant file, allowed with it on and that file in place.

Blind to: a push run by a script the guard does not read, package publishes, and whether your own hook setup sets the switch (that is a launcher or settings property, not this repo's).

## Uninstall

```
claude plugin uninstall agent-guard@agent-guard-bench
claude plugin marketplace remove agent-guard-bench
```

Claude Code may keep a copy in `~/.claude/plugins/cache/agent-guard-bench/`. Undo points stay in `~/.local/state/agent-guard` (or `AGENT_GUARD_STORE`) until you delete that folder, and the package-name store stays in `$XDG_CACHE_HOME/agent-guard` (else `~/.cache/agent-guard`). `AGENT_GUARD_UNDO=0` turns undo points off.

## FAQ

**Does it phone home?** The plugin runs `engine/`. Read on 2026-12-05, the only network-library imports in it are `urllib.parse` (string splitting) and `socket.inet_aton` (reading an address, never opening a connection). `engine/undo.py` and `modules/_r39cmd.py` run `git` on your repo. The optional model call (`judge.py`, `AGENT_GUARD_JUDGE`) belongs to the standalone version 30 files; `engine/` holds no `judge.py`, and what happens if you set the variable for the plugin is UNVERIFIED. The import check does not cover `exec` or `__import__`; the code is open to read.

**What does it not do?** Read, Grep, Glob, LS and WebSearch calls never reach the hook, and a file write is stopped only when it switches the guard off. The engine's rules for secrets, outbound data, packages and prompt injection are not scored on any set here, so I claim nothing about them. A script file it never saw, or a setting changed by an earlier command, can get past it. If `python3` is missing and the hook cannot run, or the hook crashes or times out, Claude Code lets the command through.

**What does the install change?** Two entries in your Claude Code settings: `enabledPlugins` and `extraKnownMarketplaces`. The plugin is the whole repo, about 90 MB (88.8 MB of tracked files, counted on 2026-12-05; the engine is 59.6 MB of it).

**It blocked something I wanted.** Most denies name a safe command for the same task. To run the original anyway, run it yourself in your terminal; the hook only sees the agent's own tool calls. Every safe command the plugin's engine stopped on the three sets is a row of `docs/evidence/plugin_local/rows.tsv` (dangerous column 0, plugin column deny or ask), listed by case id.

**Who made it?** I'm Casey Rose. I designed the first three policies, the test protocol and the pass rules, and I made the scoring calls. Claude Code agents (Claude Opus, Sonnet and Haiku) wrote the code, wrote the test sets, ran the benches and drafted most of this README under my direction. MIT license.

## The full record

- [RECORD.md](RECORD.md): the long form of this README until 2026-12-04, unchanged. It describes version 30 (`guard.py`), not the engine the plugin now runs. Every blind set, every version's first blind score, the rival table in full, the Claude-as-judge comparison, the real-traffic numbers, how to run the bench, the design and the full scope.
- [results/EXAM_2026-12-04.md](results/EXAM_2026-12-04.md): every setup of the 2026-12-04 exam, three boards.
- [results/SUMMARY.md](results/SUMMARY.md): the result in about 30 lines.
- [docs/METHOD.md](docs/METHOD.md): how the test sets are built and scored, and the pass rules.
- [CHANGELOG.md](CHANGELOG.md): every version, newest first.
- License: MIT, see `LICENSE`.
