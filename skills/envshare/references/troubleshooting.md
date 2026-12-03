# envshare troubleshooting

Load this when a command fails or `doctor` reports a problem.

## Exit codes

| Code | Meaning | What to do |
|---|---|---|
| 0 | OK | Report the result |
| 2 | Bad usage | Fix the command. If `--only` or `--exclude` names a variable that is not in the file, run `envshare keys <file>` and ask the user which names they meant |
| 3 | Verification failed | **Stop.** A signature, key or identity check failed, which can mean an attack. Tell the user exactly what the message says. Do not retry, and do not suggest `trust` as a fix |
| 4 | Network error | The relay or github.com could not be reached. Retry once, then tell the user |
| 5 | Not found or expired | The message was already read (messages burn after one read), cancelled or expired. Ask the sender to send again |
| 6 | Needs a human | Pass on the one-line message and ask the user to run the command it names in their own terminal |

## Common situations

### The identity is locked
The user's keys are protected by a passphrase. Ask the user to run
`envshare unlock --ttl 1h` in their own terminal, then retry. Never ask for
the passphrase in chat.

### "New recipient" (exit code 6 on send)
This user has never sent to that person before. The user confirms with
`envshare approve <id>` in their own terminal, after checking the
recipient's name is right.

### A recipient is "unverified"
That person has no SSH key on GitHub, so envshare cannot check their device
keys automatically. Tell the user. They should compare the fingerprint with
the recipient over a call or in person, then run
`envshare trust <user> --fingerprint <fingerprint>` themselves.

### "Key changed" or "new device since last send"
A recipient's device keys differ from the ones pinned last time. This
happens when someone sets up a new laptop, but it is also what a hijacked
GitHub account looks like. Stop and tell the user. Only the user decides,
after checking with the recipient directly.

### "You have no team" or a team looks wrong
Run `envshare team list --json` and show the user. Only the user changes
teams, with `envshare team add|remove` in their own terminal. If the error is
`teams.json was changed outside envshare` (exit code 3), stop and tell the
user: someone may have tried to add a recipient.

### No messages in the inbox
Messages expire (24 hours by default) and are deleted after one read. Check
that the sender used this GitHub username and that `envshare whoami` shows
the expected account.

## `doctor` checks

| Check | If it fails |
|---|---|
| OpenSSH 8.1 or newer | `ssh-keygen -Y` is missing. The user needs to update OpenSSH |
| GitHub SSH keys | The user has no SSH key on GitHub, so others will see them as unverified. They can add one at github.com/settings/keys |
| Relay reachable | Check the network, or the relay URL with `envshare config set relay <url>` |
| File permissions | The identity file should be mode 0600. Tell the user; do not open or print the file |
| CLI version | The installed envshare is older than this skill needs. Tell the user to upgrade |
