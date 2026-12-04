<div align="center">

<img src="docs/assets/logo.svg" width="112" height="112" alt="envshare logo">

# envshare

### Stop pasting your `.env` into Slack.

Send secrets to teammates **end-to-end encrypted**, addressed by **GitHub username**.<br>
They burn after reading. The server never sees a thing.

[![CI](https://github.com/Qharny/envshare/actions/workflows/ci.yml/badge.svg)](https://github.com/Qharny/envshare/actions/workflows/ci.yml)
![Dart 3.6+](https://img.shields.io/badge/Dart-3.6%2B-0175C2?logo=dart&logoColor=white)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
![Status: early development](https://img.shields.io/badge/status-early%20development-orange)
![Crypto: X25519 · XChaCha20 · Ed25519](https://img.shields.io/badge/crypto-X25519%20·%20XChaCha20%20·%20Ed25519-0f766e)

```text
$ envshare send .env.staging --to kofi,ama --expires 4h
✓ kofi  2 devices  verified via GitHub SSH key
✓ ama   1 device   verified via GitHub SSH key
Sent 12 variables · id 01JF3K8Q · expires in 4h · burns after read
```

</div>

> [!WARNING]
> **Early days.** The core, the `envshare` CLI and the relay are built and
> tested, and the release pipeline is ready, but no version has been released
> yet and there is no public relay: until then, build from source and run
> your own relay. See the roadmap below.

---

## <img src="docs/assets/icons/message-alert.svg" width="26" height="26" align="top" alt=""> The problem

Somewhere in your team chat right now there is a message like this:

```text
DATABASE_URL=postgres://admin:hunter2@prod-db.internal:5432/app
STRIPE_SECRET_KEY=sk_live_51H...
```

It's in the chat history forever. It's in cloud backups. It popped up in a
notification preview on someone's lock screen. It's synced to every laptop,
phone and tablet that person owns. Nobody knows who has it, and it never
expires.

## <img src="docs/assets/icons/sparkles.svg" width="26" height="26" align="top" alt=""> The fix

| | Chat apps | **envshare** |
|---|:---:|:---:|
| Only the recipient can decrypt it | <img src="docs/assets/icons/cross.svg" width="18" height="18" alt="no"> | <img src="docs/assets/icons/check.svg" width="18" height="18" alt="yes"> |
| The server can't read it | <img src="docs/assets/icons/cross.svg" width="18" height="18" alt="no"> | <img src="docs/assets/icons/check.svg" width="18" height="18" alt="yes"> |
| Deleted after it's read | <img src="docs/assets/icons/cross.svg" width="18" height="18" alt="no"> | <img src="docs/assets/icons/check.svg" width="18" height="18" alt="yes"> |
| Expires on its own (24h by default) | <img src="docs/assets/icons/cross.svg" width="18" height="18" alt="no"> | <img src="docs/assets/icons/check.svg" width="18" height="18" alt="yes"> |
| Signed, so nobody can swap your `DATABASE_URL` | <img src="docs/assets/icons/cross.svg" width="18" height="18" alt="no"> | <img src="docs/assets/icons/check.svg" width="18" height="18" alt="yes"> |
| No new account: you sign in with GitHub | <img src="docs/assets/icons/dash.svg" width="18" height="18" alt="n/a"> | <img src="docs/assets/icons/check.svg" width="18" height="18" alt="yes"> |
| Works while the recipient is offline | <img src="docs/assets/icons/check.svg" width="18" height="18" alt="yes"> | <img src="docs/assets/icons/check.svg" width="18" height="18" alt="yes"> |

<a id="install"></a>

## <img src="docs/assets/icons/download.svg" width="26" height="26" align="top" alt=""> Install

Once the first release is out, pick one. Each install checks the download
against the release's `SHA256SUMS`.

**macOS and Linux** (installs to `~/.local/bin`):

```bash
curl -fsSL https://raw.githubusercontent.com/Qharny/envshare/HEAD/install.sh | sh
```

**Homebrew** (macOS and Linux):

```bash
brew tap qharny/envshare https://github.com/Qharny/envshare
```

```bash
brew install qharny/envshare/envshare
```

**Scoop** (Windows):

```powershell
scoop bucket add envshare https://github.com/Qharny/envshare
```

```powershell
scoop install envshare/envshare
```

**Your AI agent** (Claude Code, Codex, Cursor, Gemini CLI and others):

```bash
npx skills add qharny/envshare
```

Binaries for Linux (x64, arm64), macOS (Intel, Apple Silicon) and Windows
are on the [releases page](https://github.com/Qharny/envshare/releases), with
signed build provenance:

```bash
gh attestation verify envshare-0.2.0-linux-x64.tar.gz --repo Qharny/envshare
```

Then check your setup with `envshare doctor`. It needs OpenSSH 8.1 or newer.
On Windows, `envshare unlock` is not available yet.

## <img src="docs/assets/icons/terminal.svg" width="26" height="26" align="top" alt=""> Three commands

```bash
envshare init                          # once: make keys, prove they're yours via GitHub
envshare send .env --to kofi           # encrypt and drop it in kofi's mailbox
envshare pull                          # kofi: verify, decrypt, merge into ./.env
```

Kofi sees exactly what's changing, by **name only** (values never hit the
terminal):

```text
$ envshare pull
From qharny (verified) · label .env.staging · 12 variables
  + STRIPE_KEY          (new)
  ~ DATABASE_URL        (changed)
  = APP_NAME            (same)
Write to ./.env? [merge / overwrite / cancel] merge
✓ Wrote ./.env (mode 600) · message deleted from relay
```

Same people every time? Name them once:

```bash
envshare team add backend kofi,ama    # local to your machine, signed by your device
envshare send .env --to team:backend
```

Rather not write secrets to disk at all?

```bash
envshare run -- npm start              # decrypt into memory, launch, done
```

The full walkthrough, from setup to trust, devices, agents and CI, is in
[**docs/USAGE.md**](docs/USAGE.md).

## <img src="docs/assets/icons/bot.svg" width="26" height="26" align="top" alt=""> Works with your AI agent, without leaking to it

Ask Claude Code, Codex, Cursor or Gemini CLI to *"send the staging env to
kofi"* and it can, through the bundled [Agent Skill](skills/envshare/SKILL.md).
The catch with agents: anything they read goes to a model provider. So the
skill is built around one rule: **secret values never enter the agent's
context.**

```bash
npx skills add qharny/envshare      # installs the skill for your agent
```

Setup for each agent (Claude Code, Codex, Cursor, Gemini CLI, Copilot and
others), day-to-day use and troubleshooting are in
[**docs/AGENT_SKILL.md**](docs/AGENT_SKILL.md).

The skill tells the agent what to do, and the CLI enforces the parts that
matter, in case the agent ignores the skill or a malicious README tries to
talk it out of it:

| Guardrail | What it does |
|---|---|
| **Agent mode** | Turns on automatically without a TTY. Refuses `--stdout` and `--reveal`; JSON output carries key names only |
| **`envshare keys`** | Lets the agent see *which* variables exist, never their values |
| **`envshare unlock --ttl 1h`** | You unlock in your own terminal. A key agent holds the keys in memory, signs messages and decrypts, and never signs trust changes, team changes or revocations |
| **New-recipient guard** | A first send to someone, or to a new device of theirs, stops with exit code 6 until *you* run `envshare approve <id>` |
| **`send --dry-run`** | Shows exactly who will receive what before anything leaves the machine, including who a `team:` expands to |
| **Teams are yours** | Only you can change a team, and the team file is signed, so an agent cannot slip a recipient into `team:backend` |
| **`envshare run`** | Starts the app with secrets in memory, so nothing lands in the shell or on disk |

<sub>This is defence in depth, not a sandbox. An agent with a shell can still
open a <code>.env</code> file directly, or fake a terminal. With a
passphrase on your identity, approving, trusting and revoking still need that
passphrase, which the agent never has; without one, these guardrails are
advice the CLI follows, not a lock.</sub>

## <img src="docs/assets/icons/workflow.svg" width="26" height="26" align="top" alt=""> How it works

```mermaid
sequenceDiagram
    autonumber
    participant S as qharny (sender)
    participant G as GitHub
    participant R as Relay (untrusted)
    participant K as kofi (recipient)

    S->>R: Who are kofi's devices?
    R-->>S: Device keys + SSH-signed attestations
    S->>G: GET github.com/kofi.keys
    G-->>S: kofi's real SSH public keys
    Note over S: ssh-keygen -Y verify<br/>The relay can't fake this
    S->>R: Encrypted + signed envelope
    Note over R: Stores ciphertext.<br/>Can't read it. Can't forge it.
    K->>R: Anything for me?
    R-->>K: Envelope
    K->>G: Check the sender's keys too
    Note over K: Verify signature, decrypt, merge
    K->>R: Got it
    Note over R: Deleted
```

**The trick:** your identity comes from the SSH keys you already have on
GitHub. At `envshare init`, your SSH key signs your new envshare device keys
once (via `ssh-keygen`, so envshare never touches your SSH private key).
Senders check that signature **against GitHub directly**, so a hacked relay
can't slip in its own keys.

### <img src="docs/assets/icons/cpu.svg" width="22" height="22" align="top" alt=""> Under the hood

No home-made crypto. Just well-studied primitives:

| Job | Primitive |
|---|---|
| Encrypt the payload | **XChaCha20-Poly1305** |
| Agree a key per recipient device | **X25519** (fresh ephemeral key every message) |
| Derive keys | **HKDF-SHA256** |
| Sign envelopes and requests | **Ed25519** |
| Protect your keys at rest | **Argon2id** |

Every envelope is padded to hide its size, bound to its header so nothing can
be edited, and signed so nothing can be forged. The full byte-level spec is in
[`docs/PROTOCOL.md`](docs/PROTOCOL.md).

## <img src="docs/assets/icons/shield.svg" width="26" height="26" align="top" alt=""> Who can do what

| If this goes wrong… | Secrets stay private | Messages stay authentic |
|---|:---:|:---:|
| Someone sniffs the café Wi-Fi | <img src="docs/assets/icons/check.svg" width="18" height="18" alt="yes"> | <img src="docs/assets/icons/check.svg" width="18" height="18" alt="yes"> |
| The relay gets hacked or its database leaks | <img src="docs/assets/icons/check.svg" width="18" height="18" alt="yes"> | <img src="docs/assets/icons/check.svg" width="18" height="18" alt="yes"> |
| The relay turns evil and serves fake keys (caught by the GitHub check) | <img src="docs/assets/icons/check.svg" width="18" height="18" alt="yes"> | <img src="docs/assets/icons/check.svg" width="18" height="18" alt="yes"> |
| A recipient's laptop is stolen (safe only with a strong passphrase) | <img src="docs/assets/icons/warn.svg" width="18" height="18" alt="partly"> | <img src="docs/assets/icons/dash.svg" width="18" height="18" alt="n/a"> |
| Your GitHub account is hijacked (future messages exposed) | <img src="docs/assets/icons/cross.svg" width="18" height="18" alt="no"> | <img src="docs/assets/icons/cross.svg" width="18" height="18" alt="no"> |
| Malware on your machine (nothing can save you there) | <img src="docs/assets/icons/cross.svg" width="18" height="18" alt="no"> | <img src="docs/assets/icons/cross.svg" width="18" height="18" alt="no"> |

Full threat model in [`docs/DESIGN.md`](docs/DESIGN.md#threat-model).

## <img src="docs/assets/icons/flask.svg" width="26" height="26" align="top" alt=""> Tested like it matters

The crypto core isn't "it decrypts, ship it":

<table>
<tr><td><img src="docs/assets/icons/check.svg" width="18" height="18" alt="done"></td><td><b>RFC test vectors</b> for every primitive: X25519, Ed25519, HKDF, XChaCha20-Poly1305, Argon2id, SHA-256.</td></tr>
<tr><td><img src="docs/assets/icons/check.svg" width="18" height="18" alt="done"></td><td><b>Cross-checked against libsodium.</b> An independent Python implementation (<a href="packages/envshare_core/tool/reference_envelope.py"><code>tool/reference_envelope.py</code></a>) generates a reference envelope, and the Dart code must reproduce it <b>byte for byte</b>.</td></tr>
<tr><td><img src="docs/assets/icons/check.svg" width="18" height="18" alt="done"></td><td><b>Tamper test.</b> Flip <i>any single byte</i> of an envelope and it must be rejected, every time.</td></tr>
<tr><td><img src="docs/assets/icons/check.svg" width="18" height="18" alt="done"></td><td>Round trips across multiple recipients and devices, expiry, wrapped keys moved between entries, swapped senders, low-order keys and more.</td></tr>
</table>

## <img src="docs/assets/icons/flag.svg" width="26" height="26" align="top" alt=""> Roadmap

- [x] **`envshare_core`**: keys, envelope format, attestations, `.env` parsing
- [x] **`envshare_cli`**: `init`, `send`, `pull`, `inbox`, `run`, `cancel`, `keys`, `trust`, `team`, `device`, `doctor`, `config`
- [x] **`envshare_relay`**: shelf + PostgreSQL mailbox, Docker image and Compose file for self-hosting
- [x] **Agent mode** basics: no `--stdout`/`--reveal`, `--yes` cannot confirm risky steps, exit code 6
- [x] **Agent mode** remainder: `unlock` (key agent), `approve`, new-recipient guard
- [x] **Agent Skill** published: `npx skills add qharny/envshare`
- [x] **Release pipeline**: binaries for macOS, Linux and Windows, `install.sh`, Homebrew tap and Scoop bucket
- [x] **Teams**: `envshare team`, `send --to team:<name>`
- [x] **First releases**: `v0.1.0`, then `v0.2.0` with teams
- [ ] **A public relay**

## <img src="docs/assets/icons/folder.svg" width="26" height="26" align="top" alt=""> Repository layout

```text
envshare/
├── packages/
│   ├── envshare_core/    # done:    pure-Dart crypto + formats (no dart:io)
│   ├── envshare_cli/     # done:    the `envshare` command
│   └── envshare_relay/   # done:    the mailbox server (+ Docker, Compose)
├── skills/envshare/      # done:    Agent Skill (SKILL.md + references)
├── install.sh            # curl | sh installer, checks SHA256SUMS
├── tool/packaging/       # Homebrew/Scoop manifest generator + its test
├── Formula/, bucket/     # written by the release workflow
└── docs/
    ├── USAGE.md          # how: using envshare day to day
    ├── DESIGN.md         # why: architecture, decisions, threat model
    └── PROTOCOL.md       # what: exact wire formats
```

## <img src="docs/assets/icons/workflow.svg" width="26" height="26" align="top" alt=""> Run your own relay

The relay stores only ciphertext, so running your own is mostly about
uptime, not trust. Relay, PostgreSQL and automatic HTTPS in one command:

```bash
cd packages/envshare_relay && RELAY_DOMAIN=relay.example.com POSTGRES_PASSWORD=$(openssl rand -hex 24) docker compose up -d
```

```bash
envshare config set relay https://relay.example.com
```

Details and settings: [`packages/envshare_relay/README.md`](packages/envshare_relay/README.md).

## <img src="docs/assets/icons/code.svg" width="26" height="26" align="top" alt=""> Hacking on it

You'll need Dart 3.6 or newer.

```bash
git clone https://github.com/Qharny/envshare.git && cd envshare
```

```bash
dart pub get
```

```bash
cd packages/envshare_core && dart analyze && dart test
```

```bash
cd packages/envshare_cli && dart analyze && dart test   # needs ssh-keygen (OpenSSH 8.1+)
```

```bash
cd packages/envshare_relay && dart analyze && dart test   # set RELAY_TEST_DATABASE_URL to include PostgreSQL
```

Build the binary:

```bash
cd packages/envshare_cli && dart compile exe bin/envshare.dart -o envshare
```

Changing the wire format? Regenerate the libsodium reference vector and
update [`docs/PROTOCOL.md`](docs/PROTOCOL.md) in the same change:

```bash
pip install pynacl && python3 tool/reference_envelope.py > test/vectors/envelope_v1.json
```

### CI and releases

Every push and pull request runs
[`ci.yml`](.github/workflows/ci.yml): formatting, analysis and tests on
Linux, macOS and Windows; the relay against PostgreSQL; the CLI end to end
against that relay; the Docker image; and the libsodium reference vector.

To release, bump `version:` in `packages/envshare_cli/pubspec.yaml` and
`cliVersion` in `packages/envshare_cli/lib/src/runner.dart`, then push a tag:

```bash
git tag v0.2.0 && git push origin v0.2.0
```

[`release.yml`](.github/workflows/release.yml) then builds the CLI for Linux
(x64, arm64), macOS (Intel, Apple Silicon) and Windows. It publishes them with
`SHA256SUMS` and signed build provenance, and pushes the relay image to
`ghcr.io/qharny/envshare-relay`. Run it by hand from the Actions tab for a
dry run that publishes nothing. Check a downloaded binary with:

```bash
gh attestation verify envshare-0.2.0-linux-x64.tar.gz --repo Qharny/envshare
```


## License

[MIT](LICENSE). Contributions are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md)
for the branch model (`main`, `dev`, `feat/<name>`) and how releases work.

---

<div align="center">
<sub><b>envshare</b> is a working name · built with Dart</sub>
</div>
