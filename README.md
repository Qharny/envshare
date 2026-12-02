<div align="center">

# 🔐 envshare

### Stop pasting your `.env` into Slack.

Send secrets to teammates **end-to-end encrypted**, addressed by **GitHub username**.<br>
They burn after reading. The server never sees a thing.

[![CI](https://github.com/Qharny/envshare/actions/workflows/ci.yml/badge.svg)](https://github.com/Qharny/envshare/actions/workflows/ci.yml)
![Dart](https://img.shields.io/badge/Dart-3.6%2B-0175C2?logo=dart&logoColor=white)
![Status](https://img.shields.io/badge/status-early%20development-orange)

```text
$ envshare send .env.staging --to kofi,ama --expires 4h
✓ kofi  2 devices  verified via GitHub SSH key
✓ ama   1 device   verified via GitHub SSH key
Sent 12 variables · id 01JF3K8Q · expires in 4h · burns after read
```

</div>

> [!WARNING]
> **Not usable yet.** The crypto core is built and tested; the `envshare`
> command and the relay server are next. The session above shows the planned
> UX. See the [roadmap](#-roadmap).

---

## 😬 The problem

Somewhere in your team chat right now there is a message like this:

```text
DATABASE_URL=postgres://admin:hunter2@prod-db.internal:5432/app
STRIPE_SECRET_KEY=sk_live_51H...
```

It's in the chat history forever. It's in cloud backups. It popped up in a
notification preview on someone's lock screen. It's synced to every laptop,
phone and tablet that person owns. Nobody knows who has it, and it never
expires.

## ✨ The fix

| | Chat apps | **envshare** |
|---|:---:|:---:|
| Encrypted so only the recipient can read it | ❌ | ✅ |
| Server can read your secrets | 🫠 yes | 🙈 never |
| Deleted after it's read | ❌ | ✅ |
| Expires on its own | ❌ | ✅ (24h default) |
| Tamper-proof (no swapped `DATABASE_URL`) | ❌ | ✅ signed |
| New account to sign up for | — | ❌ uses GitHub |
| Recipient has to be online | — | ❌ async mailbox |

## 🚀 Three commands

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

Rather not write secrets to disk at all?

```bash
envshare run -- npm start              # decrypt into memory, launch, done
```

## 🧠 How it works

```mermaid
sequenceDiagram
    autonumber
    participant S as 💻 qharny (sender)
    participant G as 🐙 GitHub
    participant R as 📮 Relay (untrusted)
    participant K as 💻 kofi (recipient)

    S->>R: Who are kofi's devices?
    R-->>S: Device keys + SSH-signed attestations
    S->>G: GET github.com/kofi.keys
    G-->>S: kofi's real SSH public keys
    Note over S: ssh-keygen -Y verify ✔<br/>Relay can't fake this
    S->>R: 🔒 Encrypted + signed envelope
    Note over R: Stores ciphertext.<br/>Can't read it. Can't forge it.
    K->>R: Anything for me?
    R-->>K: 🔒 Envelope
    K->>G: Check sender's keys too
    Note over K: Verify signature → decrypt → merge
    K->>R: ✔ Got it
    Note over R: 🔥 Deleted
```

**The trick:** your identity comes from the SSH keys you already have on
GitHub. At `envshare init`, your SSH key signs your new envshare device keys
once (via `ssh-keygen`, so envshare never touches your SSH private key).
Senders check that signature **against GitHub directly**, so a hacked relay
can't slip in its own keys.

### Under the hood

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

## 🛡️ Who can do what

| If this goes wrong… | Can they read your secrets? | Can they tamper? |
|---|:---:|:---:|
| Someone sniffs the café Wi-Fi | ❌ | ❌ |
| The relay gets hacked / DB leaks | ❌ | ❌ |
| The relay turns evil and serves fake keys | ❌ (caught by GitHub check) | ❌ |
| A recipient's laptop is stolen | Only with their passphrase | — |
| Your GitHub account is hijacked | Future messages, yes ⚠️ | Yes ⚠️ |
| Malware on your machine | Yes. Nothing can save you there | Yes |

Full threat model in [`docs/DESIGN.md`](docs/DESIGN.md#threat-model).

## 🧪 Tested like it matters

The crypto core isn't "it decrypts, ship it":

- ✅ **RFC test vectors** for every primitive (X25519, Ed25519, HKDF,
  XChaCha20-Poly1305, Argon2id, SHA-256).
- ✅ **Cross-checked against libsodium.** An independent Python
  implementation ([`tool/reference_envelope.py`](packages/envshare_core/tool/reference_envelope.py))
  generates a reference envelope, and the Dart code must reproduce it
  **byte for byte**.
- ✅ **Tamper test.** Flip *any single byte* of an envelope and it must be
  rejected, every time.
- ✅ Round trips across multiple recipients and devices, expiry, wrapped
  keys moved between entries, swapped senders, low-order keys and more.

## 🗺️ Roadmap

- [x] **`envshare_core`**: keys, envelope format, attestations, `.env` parsing
- [ ] **`envshare_cli`**: `init`, `send`, `pull`, `inbox`, `run`, `trust`, `doctor`
- [ ] **`envshare_relay`**: shelf + PostgreSQL mailbox, Docker image for self-hosting
- [ ] **Releases**: single binaries for macOS, Linux and Windows, plus Homebrew and Scoop

## 🏗️ Repository layout

```text
envshare/
├── packages/
│   ├── envshare_core/    # ✅ pure-Dart crypto + formats (no dart:io)
│   ├── envshare_cli/     # 🚧 the `envshare` command
│   └── envshare_relay/   # 🚧 the mailbox server
└── docs/
    ├── DESIGN.md         # why: architecture, decisions, threat model
    └── PROTOCOL.md       # what: exact wire formats
```

## 🛠️ Hacking on it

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

Changing the wire format? Regenerate the libsodium reference vector and
update [`docs/PROTOCOL.md`](docs/PROTOCOL.md) in the same change:

```bash
pip install pynacl && python3 tool/reference_envelope.py > test/vectors/envelope_v1.json
```

---

<div align="center">

**envshare** is a working name · built with 💙 and Dart

</div>
