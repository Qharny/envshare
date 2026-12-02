# envshare relay

The mailbox in the middle. It stores device attestations and encrypted
envelopes, hands each envelope to the devices it is addressed to, and deletes
it once every device has read it or it expires. It never sees plaintext, and
clients never trust it about identity: they check every key against GitHub
themselves.

The API is specified in [`docs/PROTOCOL.md`](../../docs/PROTOCOL.md) §9.

## Self-hosting with Docker Compose

Relay + PostgreSQL + Caddy for automatic HTTPS. You need a host with ports 80
and 443 open, and a DNS record pointing your relay domain at it.

```bash
cd packages/envshare_relay
```

```bash
RELAY_DOMAIN=relay.example.com POSTGRES_PASSWORD=$(openssl rand -hex 24) docker compose up -d
```

Keep that `POSTGRES_PASSWORD`: you need the same value on every later
`docker compose up`. Then, on each machine:

```bash
envshare config set relay https://relay.example.com
```

## Running the image yourself

Build from the repository root, since the relay uses `packages/envshare_core`:

```bash
docker build -f packages/envshare_relay/Dockerfile -t envshare-relay .
```

```bash
docker run -p 8080:8080 -e DATABASE_URL='postgresql://user:pass@db-host:5432/envshare?sslmode=require' envshare-relay
```

Put it behind a TLS-terminating proxy that passes the request path through
unchanged (request signatures cover the path).

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `DATABASE_URL` | unset | PostgreSQL URL. Tables are created on start. **Unset means in-memory storage**: fine for trying it out, everything is lost on restart |
| `PORT` | `8080` | Port to listen on |
| `HOST` | `0.0.0.0` | Address to bind |
| `TRUST_PROXY` | `false` | Take client IPs from `X-Forwarded-For` (for rate limits). Turn on only behind your own proxy |
| `GITHUB_CHECK` | `true` | Verify attestations against `github.com/<user>.keys` when a device registers |

The relay needs outbound HTTPS to `github.com`. It checks attestations at
registration (to keep junk out) and verifies revocations signed with an SSH
key. Without access to GitHub, those requests fail with 503 rather than being
accepted unchecked.

## What it enforces

- **Request signatures:** sending, the inbox, downloads, acks and cancels are
  signed by a registered, unrevoked device. Each signature works once, within
  ±5 minutes of its timestamp. Listing a user's devices is public, and a
  revocation is authenticated by its own signed statement.
- **Registration:** the device signs the request itself. When the user has
  SSH keys on GitHub, the attestation must be signed by one of them; users
  without keys are accepted and clients treat them as unverified.
- **Envelopes:**
  - At most 64 KB.
  - Signed by the uploading device.
  - Addressed only to registered, unrevoked devices.
  - Kept no longer than 7 days, whatever the envelope says.
- **Revocations:** signed by another of the user's devices, or by an SSH key on
  their GitHub account. A revoked device can no longer use the API and cannot
  be sent to.
- **Rate limits** (in memory, per instance):
  - 30 sends an hour per device.
  - 20 registrations an hour per IP.
  - 600 requests per 10 minutes per IP.
- **Expiry:** expired messages are hidden at once and deleted every minute.

Logs contain the method, path, status and duration of each request, never
bodies or headers.

## Development

```bash
dart run bin/server.dart          # in-memory storage on :8080
```

```bash
dart test                         # needs ssh-keygen
```

To run the PostgreSQL tests too, point them at a throwaway database (every
table in it is dropped):

```bash
RELAY_TEST_DATABASE_URL='postgresql://envshare:envshare@127.0.0.1:5432/envshare_test?sslmode=disable' dart test
```
