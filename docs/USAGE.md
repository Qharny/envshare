# Using envshare

envshare sends `.env` files to people by GitHub username, end-to-end
encrypted. This guide walks through everything from first setup to using it
with AI agents and CI. For how it works inside, see [DESIGN.md](DESIGN.md)
and [PROTOCOL.md](PROTOCOL.md).

- [Before you start](#before-you-start)
- [Set up once](#set-up-once)
- [Send a file](#send-a-file)
- [Teams](#teams)
- [Receive a file](#receive-a-file)
- [Run an app without writing secrets to disk](#run-an-app-without-writing-secrets-to-disk)
- [Who you are trusting](#who-you-are-trusting)
- [Several devices, lost devices](#several-devices-lost-devices)
- [Your passphrase, unlock and lock](#your-passphrase-unlock-and-lock)
- [With an AI agent](#with-an-ai-agent)
- [In CI and scripts](#in-ci-and-scripts)
- [Settings and files](#settings-and-files)
- [Troubleshooting](#troubleshooting)

## Before you start

You need:

1. **envshare.** See [Install](../README.md#install) for the install script,
   Homebrew, Scoop or a release binary.
2. **OpenSSH 8.1 or newer** (`ssh-keygen -Y`). macOS and current Linux
   distributions have it; on Windows, the built-in OpenSSH client.
3. **An SSH key on your GitHub account.** envshare uses it once, to prove that
   your envshare keys are yours. Check at `https://github.com/<you>.keys`. If
   that page is empty:

   ```bash
   ssh-keygen -t ed25519
   ```

   Then add `~/.ssh/id_ed25519.pub` at https://github.com/settings/keys.
   Without a key on GitHub envshare still works, but other people see you as
   *unverified* and have to confirm your fingerprint in person (see
   [Who you are trusting](#who-you-are-trusting)).
4. **A relay.** The relay is the mailbox in the middle. It only ever holds
   ciphertext. Use your team's, or run your own
   ([packages/envshare_relay](../packages/envshare_relay/README.md)):

   ```bash
   envshare config set relay https://relay.example.com
   ```

## Set up once

```bash
envshare init --github <your-username>
```

This:

1. creates this device's encryption and signing keys;
2. signs them with your SSH key (ssh-keygen may ask for that key's
   passphrase);
3. checks that the key it signed with really is on `github.com/<you>.keys`;
4. asks you to choose a **passphrase** for your envshare keys (8+ characters);
5. registers the device with the relay.

Useful options:

| Option | Use it when |
|---|---|
| `--device-name laptop` | You want a clearer name than the host name. Names show up for the people who send to you |
| `--ssh-key ~/.ssh/work_ed25519` | Your GitHub key is not `~/.ssh/id_ed25519`, `id_ecdsa` or `id_rsa` |
| `--no-passphrase` | CI machines only. The keys are then protected by file permissions alone |
| `--force` | You want to replace this machine's identity |

Running `init` again on a set-up machine just re-registers the device, for
example after switching relays.

Check everything:

```bash
envshare doctor
```

```bash
envshare whoami
```

`whoami` shows your **fingerprint**, e.g. `4F2A-91C3-7B0E-D215-88AF`. Read it
to someone who needs to confirm your device in person.

## Send a file

```bash
envshare send .env.staging --to kofi,ama --expires 4h
```

```text
✓ kofi     2 devices  verified via GitHub SSH key
✓ ama      1 device   verified via GitHub SSH key
Sent 12 variables · id 01JF3K8Q… · expires in 4h · burns after read
```

What happens:

- The file is checked first. Empty values, placeholders such as `changeme`,
  duplicate names and unreadable lines are reported, by name, never by value.
- Every recipient's devices are verified against their SSH keys on GitHub,
  directly, never through the relay.
- The variables are encrypted on your machine, once for every device of every
  recipient, and signed.
- Each device can read the message **once**. It is deleted from the relay when
  every device has read it, or when it expires, whichever comes first.

| Option | Meaning |
|---|---|
| `--to kofi,ama` | Recipients, by GitHub username, or `team:<name>` for a [team](#teams) |
| `--expires 30m` | Lifetime: `30m`, `4h`, `3d`, `1h30m`… Between 1 minute and 7 days. Default 24h (change it with `envshare config set expiry 8h`) |
| `--only DATABASE_URL,REDIS_URL` | Send only these variables |
| `--exclude STRIPE_SECRET` | Send everything except these. A name that is not in the file is an error, so a typo cannot leak the secret you meant to hold back |
| `--label staging` | What the recipient sees (default: the file name). The relay sees it too, so keep it vague if that matters |
| `--dry-run` | Show who would receive it, which devices and how they are verified, then stop |

Changed your mind before anyone read it?

```bash
envshare cancel 01JF3K8Q…
```

## Teams

If you send to the same people often, name them once:

```bash
envshare team add backend kofi,ama,esi
```

```bash
envshare send .env.staging --to team:backend
```

```text
team:backend → ama, esi, kofi
✓ ama      1 device   verified via GitHub SSH key
✓ esi      1 device   verified via GitHub SSH key
✓ kofi     2 devices  verified via GitHub SSH key
Sent 12 variables · id 01JF3K8Q… · expires in 24h · burns after read
```

- `--to` mixes teams and usernames: `--to team:backend,team:ops,yaw`. Anyone
  in two of them gets the message once.
- You can be in your own team; envshare leaves you out when it sends.
- Every member is still verified against GitHub at each send, exactly as if
  you had typed their name, and the send lists who the team expanded to.

| Command | What it does |
|---|---|
| `envshare team add <team> <user>…` | Add people, creating the team. Each must exist on GitHub. That catches names that do not exist, but not a typo that is someone else's username, so check the members (`envshare team list <team>`) after adding |
| `envshare team remove <team> <user>…` | Take people out. A team left empty is deleted |
| `envshare team delete <team>` | Delete a team (asks first) |
| `envshare team list [<team>]` | All teams, or one team's members |

Teams live only on your machine, in `teams.json`; the relay never sees them.
A team decides who receives secrets, so the file is signed by your device
like `known_keys.json`, and changing a team needs you at a terminal and your
passphrase. An agent can send to a team, but the new-recipient guard still
stops it at anyone you have not sent to before.

## Receive a file

```bash
envshare inbox
```

```bash
envshare pull
```

```text
From qharny (verified) · label .env.staging · 12 variables
  + STRIPE_KEY           (new)
  ~ DATABASE_URL         (changed)
  = APP_NAME             (same)
Write to .env? [merge / overwrite / cancel] merge
✓ Wrote ./.env (mode 600) · message deleted from relay
```

- With one message waiting, `pull` takes it. With several, it lists them; pass
  the id: `envshare pull 01JF3K8Q…`.
- The diff shows **names only**. Add `--reveal` to see values.
- **merge** updates changed variables in place, adds new ones at the end, and
  keeps everything else, comments included. **overwrite** replaces the file.
  Pass `--merge` or `--overwrite` to skip the question (needed in scripts).
- `--out config/.env.local` writes somewhere other than `./.env`.
- `--stdout` prints the variables instead of writing a file.
- Files are written with mode 600. Inside a git repository, envshare offers to
  add the file to `.gitignore` if it is not ignored yet.

The sender's signature is verified against their GitHub-verified keys before
anything is decrypted. A message that was tampered with, replayed or forged is
refused (exit code 3) and nothing is written.

## Run an app without writing secrets to disk

```bash
envshare run -- npm start
```

This decrypts the waiting message into memory and starts the command with its
variables set. Nothing is written to disk. Like `pull`, it uses up the
message: the next run needs a new send. Pass an id before `--` to pick one:
`envshare run 01JF3K8Q… -- ./server`.

The command's own output can still print secrets (debug logs, `env` dumps),
so mind what you run.

## Who you are trusting

envshare remembers ("pins") the device keys of everyone you exchange secrets
with. This is what turns a hijacked account or a lying relay into a visible
warning.

**A new device or a changed key.** When someone you have sent to before shows
up with a device you have not seen, you get a red warning and a question:

```text
✗ New device for kofi since your last exchange: "new-laptop" 0C6E-C10E-…
  A new laptop explains this, but so would a hijacked GitHub account.
  Check with kofi directly.
Send to kofi's new device(s) anyway? [y/N]
```

Ask them. If it is theirs, answer `y`; the new device is pinned from then on.
The same check happens when you receive from a new device of a sender.

To review and accept someone's current devices without sending anything:

```bash
envshare trust kofi
```

**People with no SSH key on GitHub.** envshare cannot verify their devices
automatically, so sending to them stops:

```text
✗ ama has no SSH key on GitHub, so their device keys cannot be verified.
  Run in your own terminal: envshare trust ama --fingerprint 4F2A-91C3-…
```

Call them, have them read the fingerprint from `envshare whoami`, and only if
it matches:

```bash
envshare trust ama --fingerprint 4F2A-91C3-7B0E-D215-88AF
```

If it does not match, do not trust any of their devices: something is wrong.

## Several devices, lost devices

Run `envshare init` on each machine you use (laptop, desktop, a CI runner).
Each one gets its own keys, and people sending to you encrypt to all of
them.

```bash
envshare device list
```

Lost a laptop, or retiring one? Revoke it from another of your devices:

```bash
envshare device revoke old-laptop
```

Senders stop encrypting to it at once, and the relay refuses it. If you have
no other device left, sign the revocation with your GitHub SSH key instead:

```bash
envshare device revoke old-laptop --ssh-key ~/.ssh/id_ed25519
```

Removing an SSH key from GitHub also invalidates every device it vouched for.
Secrets already written on the lost machine are exposed either way: rotate
them.

## Your passphrase, unlock and lock

Your envshare keys are encrypted with your passphrase (Argon2id). Commands
that need the keys ask for it.

To work for a while without typing it, for example while an AI agent does
the sending and pulling:

```bash
envshare unlock --ttl 2h
```

This starts a small **key agent** that holds your keys in memory until the
time is up (maximum 12h). It only signs messages and decrypts for your user
account, and the keys never leave it. It refuses to sign trust changes, team changes
or revocations, so `trust`, `approve`, `team add` and `device revoke` still
ask for the passphrase.

```bash
envshare lock
```

Stops it early. `envshare doctor` shows whether it is running. `unlock` is
not available on Windows yet.

## With an AI agent

Install the skill so Claude Code, Codex, Cursor, Gemini CLI and others know
how to use envshare safely:

```bash
npx skills add qharny/envshare
```

Then ask, for example, *"send .env.staging to kofi"* or *"pull the secrets
ama sent me and start the dev server"*.

Where each agent keeps its skills, installing by hand, and fixes for common
problems are in [AGENT_SKILL.md](AGENT_SKILL.md).

Commands an agent runs are in **agent mode**: no terminal on stdin, or
`ENVSHARE_AGENT=1`. In agent mode:

- `--stdout` and `--reveal` are refused, so values never reach the model.
- `--yes` cannot answer safety questions.
- A passphrase is never prompted for. Run `envshare unlock` yourself first.
- `envshare team add`, `remove` and `delete` are refused: only you decide
  who is in a team.
- **New-recipient guard:** a send to someone you have never sent to, or to a
  new device of theirs, stops with exit code 6 and a hint:

  ```text
  ✗ Not sent: kofi has never received secrets from you. Only you can approve
    who an agent sends secrets to.
    Run in your own terminal: envshare approve 3F9A21C4
  ```

  Run that yourself. `approve` shows exactly who and which devices it would
  go to, asks you to confirm, and needs your passphrase. The agent can then
  retry. `envshare approve` with no id lists what is waiting.

These are guardrails, not a sandbox. An agent with a shell can still read
a `.env` file directly. Keep a passphrase on your identity: then approving,
trusting and revoking always need something the agent does not have.

## In CI and scripts

Give the CI machine its own device, without a passphrase:

```bash
envshare init --github <ci-account-or-you> --device-name ci-runner --no-passphrase
```

Treat its config directory (`~/.config/envshare`) like any other secret.
Then, in jobs:

```bash
envshare pull --merge --json
```

```bash
envshare run -- ./deploy.sh
```

For scripts:

- **`--json`** prints one JSON document on stdout. Errors come as
  `{"error": {"exit_code", "message", "hint"}}`.
- **Exit codes:**

  | Code | Meaning |
  |---|---|
  | 0 | OK |
  | 2 | Bad usage, or bad input (fix the command or the file) |
  | 3 | Verification failed. Treat as an attack until explained |
  | 4 | Network problem (relay or github.com) |
  | 5 | Not found or expired (already read, cancelled, or past its expiry) |
  | 6 | Needs a person: a confirmation, approval or passphrase only you can give |

- Without a terminal, envshare is in agent mode, so `--stdout` is refused
  there. Use `pull --out <file>` or `run` instead.

## Settings and files

```bash
envshare config set relay https://relay.example.com
```

```bash
envshare config set expiry 8h
```

```bash
envshare config get
```

Environment variables:

| Variable | Effect |
|---|---|
| `ENVSHARE_RELAY` | Relay URL, overriding the config file. `--relay <url>` overrides both |
| `ENVSHARE_HOME` | Use this directory instead of the default config directory, e.g. for a second identity |
| `ENVSHARE_AGENT=1` | Force agent mode even at a terminal |
| `NO_COLOR` | No colours |

Files live in `~/.config/envshare/` (or `$XDG_CONFIG_HOME/envshare`) on macOS
and Linux, and `%APPDATA%\envshare\` on Windows:

| File | What it is |
|---|---|
| `identity.json` | Your device's keys, encrypted with your passphrase. Mode 600 |
| `known_keys.json` | Pinned keys of the people you exchange with. Signed by your device, so edits made outside envshare are detected |
| `config.json` | Relay URL and default expiry |
| `seen.json` | Ids of messages already opened here (replay protection) |
| `teams.json` | Your teams. Signed by your device, like `known_keys.json` |
| `approvals.json` | Sends waiting for `envshare approve` |
| `agent.sock` | The key agent's socket while unlocked |

Global flags for every command: `--relay <url>`, `--json`, `--yes`,
`--verbose`.

## Troubleshooting

Start with:

```bash
envshare doctor
```

| You see | What to do |
|---|---|
| `No relay is configured.` | `envshare config set relay <url>` |
| `… is not one of the SSH keys on github.com/<you>.keys` | Pass `--ssh-key` with a key that is on GitHub, or add yours at https://github.com/settings/keys |
| `ssh-keygen was not found` / OpenSSH too old | Install OpenSSH 8.1 or newer |
| `<user> has no envshare devices.` | They have not run `envshare init` yet, or every device of theirs was rejected or revoked |
| `New device for <user>…` or `key … CHANGED` | Ask them before you confirm. See [Who you are trusting](#who-you-are-trusting) |
| Exit code 3 on `pull` | The message failed verification: tampered, replayed, or from a device that is not theirs. Nothing was written. Tell the sender |
| Exit code 5 on `pull` | Already read on this device, cancelled, or expired. Ask for a new send |
| Exit code 6 with `envshare unlock` | Your identity is locked and the command ran without a terminal: run `envshare unlock` in your own terminal |
| `known_keys.json was changed outside envshare` | If you did not edit it, treat the machine as compromised. Otherwise delete the file and re-confirm your contacts |
| `teams.json was changed outside envshare` | Someone may have tried to add a recipient. Look at the file, then delete it and recreate your teams with `envshare team add` |
| `You have no team "…"` | `envshare team list` shows the teams on this machine. Teams are not shared between devices |
