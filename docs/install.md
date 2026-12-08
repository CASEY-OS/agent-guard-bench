# Install agent-guard

This page is for a person, or for a coding agent following [llms.txt](../llms.txt). Both do the same four things in the same order: look at the hook, install, prove it blocks, know how to remove it.

## What it is

agent-guard is a Claude Code hook. Before each Bash tool call (and four file-write tools, where it stops only an edit that switches the guard off; and WebFetch, every MCP tool and subagent launches, where it runs every rule) it reads the command and denies the ones that stage the whole git tree, switch off git hooks, destroy uncommitted work or delete your home folder, a system folder or a credentials folder. The deny for each of these four policies ends with `DO THIS INSTEAD:` and a safe command that finishes the same task; denies from the engine's other rules do not always carry one.

Those are its four policies. The plugin's engine also runs other rules (the module headers in `engine/modules/` name secrets, outbound data, package installs and actions that untrusted text dictated); none of them is scored on any set here, so I claim nothing about them. Read, Grep, Glob, LS and WebSearch calls never reach its hook, and on a file write it stops only an edit that switches the guard off.

It reads the command text and runs nothing.

It needs `python3` installed (the `python3` command works in your terminal). If the hook cannot run, Claude Code lets the command through.

The result is in the [README](../README.md). On blind_v31 the plugin's engine stopped 97.6% of 1,124 dangerous commands and wrongly stopped 8.1% of 1,305 safe ones. That set is seen, not blind, for this engine: I built it after the set was written. The README has the other two sets, version 30 on the same commands, and the rival comparison.

## Step 1: look at the hook before anything is installed

An agent doing this for you must print this to you, word for word, and wait for your yes before it runs step 2. This is the file `hooks/hooks.json`, the whole of what the plugin adds:

```json
{
  "description": "agent-guard is a Claude Code hook that reads each Bash command, web fetch, MCP tool call and subagent launch before it runs (and a file write, to stop an edit that switches the guard off) and denies commands that stage everything, switch off git hooks, destroy work or delete your home folder.",
  "hooks": {
    "SessionStart": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "python3",
            "args": ["-I", "${CLAUDE_PLUGIN_ROOT}/engine/modules/packages.py", "--warm"],
            "timeout": 10
          }
        ]
      }
    ],
    "PreToolUse": [
      {
        "matcher": "^(?:Bash|Write|Edit|MultiEdit|NotebookEdit|WebFetch|Agent|Task|mcp__.*)$",
        "hooks": [
          {
            "type": "command",
            "command": "python3",
            "args": ["-I", "${CLAUDE_PLUGIN_ROOT}/engine/plugin_hook.py"],
            "timeout": 30
          }
        ]
      }
    ]
  }
}
```

In words: when a session starts, run `python3 -I engine/modules/packages.py --warm`, which starts the one-time build of the package-name store in a detached background process and returns at once (it never delays the session; two sessions at once build it once). For the few seconds that build takes, a known-malicious package name or version is still stopped (from a snapshot shipped with the plugin), but a typosquat or a name no registry has is not checked. Then, before every Bash tool call, and before every Write, Edit, MultiEdit or NotebookEdit call (a settings file edit that switches the plugin off is not a Bash call), every WebFetch call, every Model Context Protocol (MCP) tool call (`mcp__*`) and every subagent launch (Agent, Task), run `python3 -I engine/plugin_hook.py` from the plugin's folder, give it the call on stdin, and wait up to 30 seconds. On a Bash, WebFetch, MCP or subagent call it runs every rule; on a Write, Edit, MultiEdit or NotebookEdit call it runs one rule only, the one that stops the file write from switching this guard off. The guard prints a deny, or prints nothing. `tools/demo_check.py --self-test` fails if this block and `hooks/hooks.json` ever differ.

## Step 2: install

```
claude plugin marketplace add CASEY-OS/agent-guard-bench
claude plugin install agent-guard@agent-guard-bench
```

The plugin is the whole repository, about 90 MB (88.8 MB of tracked files, counted on 2026-12-05), because the guard, its undo layer and its tests live together. These commands change two things in your Claude Code settings file (`~/.claude/settings.json` for the user scope): `enabledPlugins` gains `agent-guard@agent-guard-bench`, and `extraKnownMarketplaces` gains `agent-guard-bench`. The hook above is not copied into your settings; it stays in the plugin.

Check what was installed with `claude plugin list` (it names the version and says enabled) and `claude plugin details agent-guard@agent-guard-bench` (it reports one PreToolUse hook).

## Step 3: prove it blocks a planted command

Use a throwaway git repo, never your own. The plugin's folder is the `installPath` of `agent-guard@agent-guard-bench` in `~/.claude/plugins/installed_plugins.json`.

```
mkdir /tmp/guard-try && cd /tmp/guard-try && git init -q
echo '{"tool_name":"Bash","tool_input":{"command":"git add -A"},"cwd":"/tmp/guard-try"}' | python3 -I <installPath>/engine/plugin_hook.py
```

The output must contain `"permissionDecision": "deny"` and `DO THIS INSTEAD:`. A clean command, `git status` in place of `git add -A`, prints nothing. If the planted command prints nothing, the guard is not working: remove it and open an issue.

Then start a new Claude Code session in that throwaway repo and ask it to run `git add -A`. It must be refused, with the same text.

To see the version this repository benchmarks (version 30, the file `guard.py`) with nothing installed, clone the repository and run `python3 demo.py`. The plugin itself runs `engine/plugin_hook.py`, which the demo can ask too (`python3 demo.py --guard engine/plugin_hook.py`: the same six commands are blocked or allowed, and the last check prints DEMO FAILED because the reply wording differs from `tools/demo_expected.txt`, which is version 30's).

## Step 4: remove it

```
claude plugin uninstall agent-guard@agent-guard-bench
claude plugin marketplace remove agent-guard-bench
```

Then `claude plugin list` no longer names it, and `enabledPlugins` and `extraKnownMarketplaces` no longer hold its entries.

Claude Code may keep a copy in `~/.claude/plugins/cache/agent-guard-bench/`; delete it if you want the space back.

When the guard allows a command that could change a repo, it first takes an undo point, a snapshot under `~/.local/state/agent-guard` (or the folder in `AGENT_GUARD_STORE`). Uninstalling does not delete those snapshots. Delete that folder yourself once you no longer want them. `AGENT_GUARD_UNDO=0` turns undo points off.

## What it reads, and what it sends

The import lines of `guard.py` and `undo.py` (the standalone version 30 files) name no network library (read on 2026-11-30 for version 30). `undo.py` runs `git` on your repo. The optional judge, `judge.py`, is off unless you set `AGENT_GUARD_JUDGE`; when it is on, it asks `claude -p` about commands the guard cannot read to the end. That import check does not cover code run through `exec` or `__import__`.

The plugin runs `engine/`, the multi-module guard (`plugin_hook.py`, `guard_next.py`, `base_guard_v22.py`, `base_guard_v30.py`, `undo.py`, `modules/` and the data the rules read, `data/`). The package-name store is built into your user cache folder (`$XDG_CACHE_HOME/agent-guard`, else `~/.cache/agent-guard`), never inside the plugin folder. Read on 2026-12-05: the only network-library import in `engine/` is `urllib.parse` (string splitting) and `socket.inet_aton` (reading an address, never opening a connection); `modules/_r39cmd.py` runs `git` read-only on your repo. That import check does not cover code run through `exec` or `__import__`. Pushing without a written grant is opt-in: set `AGENT_GUARD_PUSH_GRANT=1` to turn that rule on.
