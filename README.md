# envshare

Send `.env` files to teammates end-to-end encrypted, addressed by GitHub
username. The relay in the middle only ever sees ciphertext, and senders
check recipients' keys against GitHub directly, so a compromised relay can
neither read secrets nor swap keys. Messages burn after reading and expire
(24 hours by default).

```text
envshare send .env.staging --to kofi,ama --expires 4h
envshare pull
```

> **Status: early development.** `envshare_core` (crypto, envelope format,
> identity statements, `.env` handling) is implemented and tested. The CLI and
> relay are not written yet.

## Repository layout

| Path | What |
|---|---|
| [`packages/envshare_core`](packages/envshare_core) | Pure-Dart core shared by the CLI, relay and a future Flutter app. No `dart:io` |
| `packages/envshare_cli` | *Planned.* The `envshare` command |
| `packages/envshare_relay` | *Planned.* shelf + PostgreSQL mailbox server |
| [`docs/DESIGN.md`](docs/DESIGN.md) | Design, architecture and threat model |
| [`docs/PROTOCOL.md`](docs/PROTOCOL.md) | Byte-level wire formats |

## Development

Requires Dart 3.6 or newer.

```bash
dart pub get
```

```bash
cd packages/envshare_core && dart analyze && dart test
```

The envelope test vector in `packages/envshare_core/test/vectors/` comes from
an independent Python and libsodium implementation
(`packages/envshare_core/tool/reference_envelope.py`). The Dart code must
reproduce it byte for byte.
