# Using envshare from an AI agent

envshare ships an [Agent Skill](../skills/envshare/SKILL.md) so coding agents
such as Claude Code, Codex, Cursor, Gemini CLI and GitHub Copilot can send and
pull secrets for you. You ask in plain words, for example *"send .env.staging
to kofi"*, and the agent runs the envshare CLI in its terminal.

The skill is built around one rule: **secret values never enter the agent's
context.** Everything an agent reads goes to a model provider, so the agent
works with key names, recipients and message ids, never with values.

- [How it works](#how-it-works)
- [Before you start](#before-you-start)
- [Install the skill](#install-the-skill)
- [Agent by agent](#agent-by-agent)
- [Using it day to day](#using-it-day-to-day)
- [What the agent cannot do](#what-the-agent-cannot-do)
- [Updating and removing](#updating-and-removing)
- [Troubleshooting](#troubleshooting)

## How it works

A skill is a folder with a `SKILL.md` file. The agent reads the short
description at startup and loads the full instructions only when a task needs
them. The envshare skill is:

```text
skills/envshare/
  SKILL.md                       # the rules and the send / receive steps
  references/commands.md         # every command and flag, loaded when needed
  references/troubleshooting.md  # exit codes, doctor checks, warnings
```

The skill has no code of its own. The agent runs the same `envshare` binary
you do, on your machine, with your identity. The safety rules that matter are
enforced by the CLI itself (see [What the agent cannot do](#what-the-agent-cannot-do)),
so they hold even if an agent ignores the skill.

The skill works in any agent that **runs commands on your machine**. It does
not help in chat apps or cloud agents that run in a remote sandbox: your
envshare identity is not there, and should not be. For CI, use the
[CI setup](USAGE.md#in-ci-and-scripts) instead.

## Before you start

Do these once, yourself, in a normal terminal:

1. **Install the CLI** (0.2.0 or newer). See [Install](../README.md#install).
2. **Create your identity** with `envshare init`. This is interactive and asks
   you to choose a passphrase; an agent cannot do it for you.
3. **Check the setup** with `envshare doctor`. Everything should say `ok`.

You also need Node.js for the `npx skills` installer, or you can
[copy the folder by hand](#copy-the-folder-by-hand).

## Install the skill

### With `npx skills` (recommended)

From the root of your project:

```bash
npx skills add qharny/envshare
```

It asks which of your agents to install for and puts the skill in each one's
folder. Useful options:

| Option | What it does |
|---|---|
| `-g`, `--global` | Install for your user account, so it works in every project |
| `-a <agent>`, `--agent <agent>` | Install for named agents only, for example `-a claude-code -a codex` |
| `-y`, `--yes` | Do not ask questions |

For example, for Claude Code in every project:

```bash
npx skills add qharny/envshare -g -a claude-code -y
```

A project install puts the skill in the repository, so you can commit it and
everyone on the team gets it. A global install is just for you.

### Copy the folder by hand

The skill is a plain folder, so copying it works too. Get it from the repository:

```bash
git clone --depth 1 https://github.com/Qharny/envshare envshare-src
```

Then copy `envshare-src/skills/envshare` into your agent's skills folder from
the table below. For Claude Code, for every project:

```bash
mkdir -p ~/.claude/skills && cp -R envshare-src/skills/envshare ~/.claude/skills/
```

The folder must keep its name, `envshare`, because it has to match the `name:`
in `SKILL.md`. To match a release exactly, add `--branch v0.2.0` (or the
version you installed) to the clone.

## Agent by agent

Where each agent looks for skills. "Project" folders are relative to the
repository root; "personal" folders work in every project.

| Agent | Project folder | Personal folder |
|---|---|---|
| Claude Code | `.claude/skills/` | `~/.claude/skills/` |
| OpenAI Codex | `.agents/skills/` | `~/.agents/skills/` |
| Cursor | `.cursor/skills/` (also reads `.claude/skills/`) | `~/.cursor/skills/` (also reads `~/.claude/skills/`) |
| Gemini CLI | `.gemini/skills/` | `~/.gemini/skills/` |
| GitHub Copilot (CLI, VS Code, cloud agent) | `.github/skills/` (also reads `.claude/skills/`) | `~/.copilot/skills/` (also reads `~/.claude/skills/`) |

Agents change these folders from time to time. If a skill is not picked up,
check your agent's own documentation on skills, or let `npx skills add`
choose the folder.

### Claude Code

- The skill loads on its own when you ask about sharing or pulling secrets.
  You can also call it directly with `/envshare`.
- Start Claude Code **after** installing the skill, or restart it, so it sees
  the new folder.
- Claude Code runs commands without a terminal on stdin, so envshare is in
  agent mode automatically.

### OpenAI Codex

- Codex reads `.agents/skills/` from the current folder up to the repository
  root, plus `~/.agents/skills/`.
- Start a new session after installing. A skill can be switched off in
  `~/.codex/config.toml` if you need to.

### Cursor

- Cursor loads skills at startup and the agent decides when to use one.
- If your team already has `.claude/skills/envshare`, Cursor uses it as is.

### Gemini CLI

- Agent Skills may need turning on in Gemini CLI's settings, depending on your
  version. See its skills documentation.
- Check that it found the skill with `/skills list` inside a session, or
  `gemini skills list` from the terminal. Gemini asks before it activates a
  skill.

### GitHub Copilot

- Works in Copilot CLI, agent mode in VS Code, and the Copilot cloud agent.
- The cloud agent runs on GitHub's machines, not yours, so it has no envshare
  identity. Use the skill from Copilot CLI or VS Code on your own machine.

### Other agents

Most agents with a terminal now read `SKILL.md` folders; `npx skills add`
knows the folders for many more than the ones above. For an agent that does
not support skills, point it at the file from its instructions file
(`AGENTS.md`, `GEMINI.md` or similar):

```markdown
Before running any `envshare` command, read and follow
skills/envshare/SKILL.md. Never print the contents of .env files.
```

This works, but it is weaker than a real skill: the agent has to choose to
read the file.

## Using it day to day

### 1. Unlock in your own terminal

Your keys are protected by your passphrase, and an agent is never shown a
passphrase prompt. Before a session, unlock for a while:

```bash
envshare unlock --ttl 1h
```

A small key agent holds the keys in memory until the time runs out or you run
`envshare lock`. `unlock` is not available on Windows yet; there, run the
envshare commands yourself when a passphrase is needed.

### 2. Ask in plain words

| You say | The agent runs |
|---|---|
| *"Send .env.staging to kofi and ama"* | `envshare send .env.staging --to kofi,ama --dry-run --json`, shows you who gets it, then sends when you agree |
| *"Send the env to the backend team"* | The same, with `--to team:backend` |
| *"Did anyone send me secrets?"* | `envshare inbox --json` |
| *"Pull what ama sent and merge it into .env"* | `envshare pull <id> --merge --json`, then reports which keys were added or changed |
| *"Which variables are in .env?"* | `envshare keys .env` (names only) |
| *"Start the dev server with the shared secrets"* | `envshare run -- npm run dev` |

### 3. Approve new recipients yourself

The first time you send to someone, or to a new device of theirs, the send
stops with exit code 6 and a message like:

```text
✗ Not sent: kofi has never received secrets from you. Only you can approve
  who an agent sends secrets to.
  Run in your own terminal: envshare approve 3F9A21C4
```

The agent passes this on. Check the name, run the command in your terminal,
and tell the agent to retry. Teams work the same way: you create and change
them with `envshare team add|remove|delete`; the agent can only use them.

## What the agent cannot do

These are enforced by the CLI whenever it runs without a terminal, or with
`ENVSHARE_AGENT=1` set. They do not rely on the agent following the skill.

| Protection | Effect |
|---|---|
| No values in output | `--stdout` and `--reveal` are refused; `--json` output has key names and metadata only |
| No passphrase prompts | The agent cannot ask for, or type, your passphrase |
| No trust changes | `unlock`, `trust`, `approve`, `device revoke` and `team add`, `remove`, `delete` need a person at a terminal (exit code 6) |
| New-recipient guard | A first send to a person or device waits for your `envshare approve` |
| Signed local files | Your pinned keys and `teams.json` are signed, so a recipient cannot be slipped in by editing them |
| `--yes` does not answer safety questions | The agent cannot click through warnings |

To try agent mode yourself, run any command with `ENVSHARE_AGENT=1` set.
`envshare doctor` shows `agent_mode` as `on` when it is active.

This is defence in depth, not a sandbox. An agent with a shell can still open
a `.env` file with `cat`. The skill tells it not to, and most agent tools let
you deny reads of `.env*` files as well; doing so is a good idea. See your
agent's permission settings.

## Updating and removing

The skill is versioned with the CLI. Its `compatibility` line says which CLI
version it needs (0.2.0 or newer for this one), and `envshare doctor` shows
the version you have under `cli_version`.

- **Update:** run the same `npx skills add` command again, or copy the folder
  again. Upgrade the CLI at the same time.
- **Remove:** delete the `envshare` folder from your agent's skills folder,
  or use `npx skills remove envshare`.

## Troubleshooting

| What happens | What to do |
|---|---|
| The agent does not use the skill | Restart the agent after installing. Check the folder is named `envshare` and contains `SKILL.md`. Mention envshare by name in your request |
| The agent says envshare is not installed | The CLI is missing from the `PATH` the agent sees. Run `envshare doctor` in the same environment the agent uses |
| *"The identity is locked"* | Run `envshare unlock --ttl 1h` in your own terminal, then ask the agent to retry |
| Exit code 6 on a send | A new recipient or device. Check it, then run the `envshare approve <id>` command it shows |
| Exit code 3, or *"key changed"* | Stop. A signature or key check failed, which can mean an attack. Check with the recipient directly before doing anything |
| *"teams.json was changed outside envshare"* | Someone edited your teams file. Check `envshare team list` yourself before sending to any team |
| The agent asks you for your passphrase in chat | Do not give it. Run `envshare unlock` in your terminal instead |

More on errors and `doctor` output is in
[skills/envshare/references/troubleshooting.md](../skills/envshare/references/troubleshooting.md),
and the full walkthrough is in [USAGE.md](USAGE.md).
