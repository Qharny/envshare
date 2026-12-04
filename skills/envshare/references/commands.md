# envshare command reference

Load this only when SKILL.md does not cover the flag you need. The hard
rules in SKILL.md still apply to every command here.

## Global flags

| Flag | Meaning |
|---|---|
| `--json` | Machine-readable output. In agent mode it contains key names and metadata only, never values |
| `--relay <url>` | Use this relay instead of the configured one |
| `--yes` | Skip confirmation prompts. Do not use it to get past a prompt the user has not seen |
| `--verbose` | More detail on stderr |

## Agent mode

Agent mode is on when `ENVSHARE_AGENT=1` is set or there is no TTY, which is
normally the case for commands an agent runs. In agent mode:

- `--stdout` and `--reveal` are refused.
- Sending to someone this user has never sent to, or to a device that is new
  since the last exchange, stops with exit code 6 and a hint like
  `envshare approve 3F9A21C4`. Pass that command on; once the user has run
  it, run the same send again.
- `--yes` does not answer safety questions.
- A passphrase-protected identity works only while the user has run
  `envshare unlock`. Otherwise commands stop with exit code 6 and the hint
  `envshare unlock`.
- `trust`, `approve`, `unlock`, `team add|remove|delete` and `device revoke`
  are for the user, in their own terminal.

## Commands an agent may run

### `envshare doctor [--json]`
Checks the OpenSSH version (8.1 or newer), the user's GitHub keys, whether the
relay can be reached, file permissions, and the minimum CLI version this skill
needs. Run it first.

### `envshare whoami [--json]`
GitHub username, device name, fingerprint and verification status.

### `envshare keys <file>`
Lists the variable names in a `.env` file. Never prints values. Use it instead
of opening the file.

### `envshare send <file> --to <user|team:name>[,...] [options]`

| Option | Meaning |
|---|---|
| `--to <users>` | Comma-separated GitHub usernames, or `team:<name>` for one of the user's teams. Only users or teams the user named in the conversation. The dry run lists who a team expands to: show that to the user |
| `--dry-run` | Resolve recipients, devices and verification status without sending. Always run this first |
| `--expires <duration>` | e.g. `2h`, `30m`, `3d`. Default 24h, maximum 7 days |
| `--label <text>` | Optional label the recipient sees, such as `.env.staging`. The relay can see it too |
| `--only K1,K2` | Send only these variables |
| `--exclude K3` | Send everything except these. A name not in the file is an error |

Each message burns after it is read. Report the message id and the expiry
time to the user.

### `envshare inbox [--json]`
Waiting messages: id, sender, label, size and time left. The number of
variables is only known after `pull` decrypts the message.

### `envshare pull [id] [--out <file>] (--merge | --overwrite) [--json]`
Downloads, verifies, decrypts and writes. Shows a diff of key names first
(`+` new, `~` changed, `=` same, `-` only in the existing file). New files
are created with mode 0600.

- `--merge` keeps local-only variables and the file's comments, rewrites
  changed values in place and appends new ones. Prefer it.
- `--overwrite` replaces the file. Ask the user first.
- `--stdout` is refused in agent mode.

### `envshare run [id] -- <command>`
Decrypts into memory and starts `<command>` with the variables set. Nothing
is written to disk. The command's own output can still print secrets (debug
logs, crash dumps, `env` dumps), so do not run commands that echo the
environment.

### `envshare cancel <id>`
Withdraws a message nobody has read yet. Only the sender can cancel.

### `envshare approve` (no id)
Lists sends waiting for the user's approval. Listing is fine; approving is
not yours to do.

### `envshare team list [<team>] [--json]`
The user's teams, or one team's members. Use it to check who `team:<name>`
means before a send.

### `envshare lock`
Stops the key agent early. Fine to run when the user asks.

### `envshare device list`
The user's own devices and their fingerprints.

## Commands only the user runs

Ask the user to run these in their own terminal. Never run them yourself.

| Command | Purpose |
|---|---|
| `envshare init [--device-name <name>] [--ssh-key <path>]` | First-time setup: makes device keys and signs them with the user's GitHub SSH key |
| `envshare unlock [--ttl 1h]` | Starts a key agent (up to 12h) so commands work without a passphrase. The keys stay in that agent |
| `envshare approve <id>` | Shows who a stopped send would go to and, if the user agrees, allows it |
| `envshare trust <user> [--fingerprint …]` | Confirms an unverified key, or re-pins after a key change. Needs the fingerprint compared out of band |
| `envshare team add <team> <user>…` / `remove` / `delete` | Changes who is in a team, and so who `--to team:<name>` sends to |
| `envshare device revoke <name>` | Cuts off a lost or retired device |
| `envshare config set relay <url>` | Points at a self-hosted relay |
