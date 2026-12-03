# envshare protocol, version 1

This is the byte-level specification that `packages/envshare_core` implements.
[DESIGN.md](DESIGN.md) explains why; this file says exactly what. Another
implementation that follows this file must reproduce
`packages/envshare_core/test/vectors/envelope_v1.json`. The file was generated
by `tool/reference_envelope.py`, an independent Python implementation built on
libsodium.

## 1. Conventions

| Item | Rule |
|---|---|
| Text | UTF-8 |
| base64 | RFC 4648 §4, standard alphabet, with padding. Decoders reject every other spelling, including the URL-safe alphabet, missing padding and non-zero trailing bits |
| hex | lowercase, except device ids |
| Timestamps | RFC 3339 in UTC with second precision, written exactly `YYYY-MM-DDTHH:MM:SSZ` |
| GitHub usernames | 1–39 characters of `a-z 0-9 -`, not starting or ending with `-`, no `--`, **always lowercase on the wire**. Input is lowercased before use |
| Canonical JSON | The RFC 8785 (JCS) subset: object keys sorted by UTF-16 code units, no whitespace, integers only (≤ 2^53−1), no floats. Strings escape only `"` `\` and U+0000–U+001F, using `\b \f \n \r \t` where they exist and `\u00xx` (lowercase hex) otherwise. Optional fields are omitted, never `null` |

## 2. Primitives

| Purpose | Algorithm |
|---|---|
| Payload and key wrapping | XChaCha20-Poly1305 (IETF), 24-byte nonce, output = ciphertext ‖ 16-byte tag |
| Key agreement | X25519 (RFC 7748). An all-zero shared secret is rejected |
| Key derivation | HKDF-SHA256 (RFC 5869) |
| Signatures | Ed25519 (RFC 8032), pure, deterministic |
| Passphrase KDF | Argon2id v1.3 (RFC 9106) |
| Hash | SHA-256 |

### Signing contexts

One device Ed25519 key signs envelopes, relay requests and revocations.
Every signature therefore covers `context ‖ 0x0A ‖ message`, so that a
signature made for one purpose cannot be reused for another:

| Context | Used for |
|---|---|
| `envshare-envelope-v1` | envelopes (§5) |
| `envshare-request-v1` | relay requests (§7) |
| `envshare-revoke-v1` | device-signed revocations (§4.2) |
| `envshare-known-keys-v1` | the CLI's local `known_keys.json` (never sent) |
| `envshare-teams-v1` | the CLI's local `teams.json` (never sent) |

## 3. Device identity

A device has a 32-byte Ed25519 seed and a 32-byte X25519 private key.

**Fingerprint** = first 10 bytes of `SHA-256(ed25519_public ‖ x25519_public)`.

* **Device id**: the 20 fingerprint hex digits in uppercase, e.g.
  `4F2A91C37B0ED21588AF`. Used in envelopes, URLs and `devices.id`.
* **Display form**: groups of 4, e.g. `4F2A-91C3-7B0E-D215-88AF`. Parsers
  accept either form in any case, with dashes or spaces.

**Device names**: 1–32 characters of `A-Z a-z 0-9 . _ -`, starting with a
letter or digit.

## 4. Statements

Statements are plain text: LF line endings, exactly one trailing LF, no other
whitespace. Parsers accept only the exact text the format defines, because
those bytes are what gets signed.

### 4.1 Attestation (`envshare-key-v1`)

```text
envshare-key-v1
github: qharny
device: laptop
ed25519: <base64 of 32 bytes>
x25519: <base64 of 32 bytes>
created: 2026-12-02T07:10:00Z
```

Signed with the user's GitHub SSH key:

```bash
ssh-keygen -Y sign -f ~/.ssh/id_ed25519 -n envshare-key-v1 statement.txt
```

The relay stores the statement text and the armored signature. To verify, a
client:

1. Fetches `https://github.com/<username>.keys` **directly from GitHub**.
2. Keeps only lines of the form `<type> <base64>`, where type is one of
   `ssh-ed25519`, `ssh-rsa`, `ecdsa-sha2-nistp256/384/521`,
   `sk-ssh-ed25519@openssh.com` or `sk-ecdsa-sha2-nistp256@openssh.com`, and
   the base64 matches `[A-Za-z0-9+/]+={0,2}`. Any other line is dropped.
3. Writes one allowed-signers line per key:
   `<username> namespaces="envshare-key-v1" <type> <base64>`.
4. Runs `ssh-keygen -Y verify -f <file> -I <username> -n envshare-key-v1 -s <sig> < statement`.
5. Checks that the statement's `github` equals the requested username and,
   where a device id is expected, that the statement's keys hash to it.

### 4.2 Revocation (`envshare-revoke-v1`)

```text
envshare-revoke-v1
github: qharny
device: <device id being revoked>
revoked-by: device:<device id> | ssh
created: 2026-12-02T07:10:00Z
```

* `revoked-by: device:<id>`: Ed25519 signature with context
  `envshare-revoke-v1` over the statement text, made by that device, which
  must be one of the user's verified devices. A device may revoke itself.
* `revoked-by: ssh`: `ssh-keygen -Y sign -n envshare-revoke-v1`, verified as
  in §4.1 with namespace `envshare-revoke-v1`.

## 5. Envelope

### 5.1 Fields

```json
{
  "v": 1,
  "id": "<ULID>",
  "from": {"github": "<sender>", "device": "<sender device id>"},
  "created": "<timestamp>",
  "expires": "<timestamp>",
  "label": "<optional, 1–200 chars, no control characters>",
  "epk": "<base64, 32-byte ephemeral X25519 public key>",
  "recipients": [
    {"github": "<user>", "device": "<device id>",
     "nonce": "<base64, 24 bytes>", "wrapped_key": "<base64, 48 bytes>"}
  ],
  "nonce": "<base64, 24-byte payload nonce>",
  "ciphertext": "<base64, padded payload + 16-byte tag>",
  "sig": "<base64, 64-byte Ed25519 signature>"
}
```

* `id`: ULID (26 Crockford base32 characters: 48-bit millisecond time from
  `created`, then 80 random bits).
* `expires − created`: between 1 minute and 7 days. Default 24 hours.
* `recipients`: at least one entry, with no device listed twice. The order is
  signed.
* Unknown fields anywhere make the envelope invalid.
* The envelope is transmitted as canonical JSON and must be at most
  65,536 bytes.

The **header** is the object without `ciphertext` and `sig`.

### 5.2 Payload

Before padding, the plaintext is the canonical JSON

```json
{"entries":[["NAME","value"],...],"kind":"dotenv"}
```

* `kind` must be `dotenv` (other kinds are reserved for later versions).
* Names match `[A-Za-z_][A-Za-z0-9_]*` and are unique. Values contain no
  U+0000. Order is preserved.

**Padding** (ISO/IEC 7816-4, as libsodium's `sodium_pad` does): append
`0x80`, then `0x00` bytes up to the next multiple of 256. At least one byte
is always added.

### 5.3 Sealing

1. `K` ← 32 random bytes. `e` ← random X25519 private key, `epk` = X25519 public key of `e`.
2. For each recipient device with X25519 public key `R` and id `D`:
   * `s` = X25519(`e`, `R`), rejected if all zero
   * `wk` = HKDF-SHA256(ikm = `s`, salt = `epk ‖ R`, info = `"envshare-v1-wrap"`, length 32)
   * `n_i` ← 24 random bytes
   * `wrapped_key` = XChaCha20-Poly1305(key `wk`, nonce `n_i`, plaintext `K`,
     aad = `"envshare-v1-wrap\n" ‖ id ‖ "\n" ‖ github ‖ "\n" ‖ D`)
3. `n` ← 24 random bytes. Build the header.
4. `ciphertext` = XChaCha20-Poly1305(key `K`, nonce `n`, plaintext `pad(payload)`,
   aad = SHA-256(canonical(header))).
5. `sig` = Ed25519(sender device key,
   `"envshare-envelope-v1\n" ‖ canonical(header + ciphertext)`), that is, over
   every field except `sig`.

### 5.4 Opening

A recipient must do these steps in order and stop at the first failure:

1. Parse strictly (§5.1).
2. Obtain the sender device's public keys and verify them for `from.github`
   (§4.1, or a pinned key). Check that their fingerprint equals `from.device`.
3. Verify `sig`.
4. Reject the message if `now > expires`, or if `created > now + 5 minutes`.
5. Find the entry whose `device` is this device's id, and check that its
   `github` is this user.
6. Recompute `wk`, unwrap `K`, decrypt the payload with the header hash as
   aad, unpad and parse it.
7. Reject message ids seen before (replay protection; this is the caller's
   job and needs persistent state).

## 6. Identity file

The device's private keys (`{"ed25519_seed": b64, "x25519_private": b64}`)
are stored as follows:

```json
{"ciphertext":"…","kdf":{"alg":"argon2id","m":65536,"p":1,"salt":"…","t":3},"nonce":"…","v":1}
```

* key = Argon2id(passphrase as UTF-8, salt (16 bytes), m KiB, t, p, 32-byte output)
* `ciphertext` = XChaCha20-Poly1305(key, nonce, secret, aad = canonical(`{"kdf":…,"v":1}`))
* Defaults: m = 65536 (64 MiB), t = 3, p = 1. This takes about 0.65 s in a
  compiled binary.
* Readers refuse parameters outside 8 ≤ m ≤ 1,048,576, 1 ≤ t ≤ 20 and
  1 ≤ p ≤ 16, so that a hostile file cannot exhaust memory or CPU.
* `--no-passphrase`: `{"kdf":{"alg":"none"},"plaintext":"<b64>","v":1}`.

## 7. Relay request authentication

```text
Authorization: envshare device=<id>, ts=<unix seconds>, nonce=<base64>, sig=<base64>
```

`sig` is Ed25519 with context `envshare-request-v1` over

```text
<METHOD>\n<path including query>\n<ts>\n<nonce, base64>\n<lowercase hex SHA-256 of body>
```

`nonce` is 16 random bytes, fresh for every request. The relay rejects
`|now − ts| > 300` seconds and any signature it has already accepted (it
remembers them for 11 minutes), so a captured request cannot be replayed.

## 8. `.env` syntax

The parser accepts:

* `NAME=value` lines, optionally prefixed with `export `, with spaces allowed
  around `=`. Names follow the rule in §5.2.
* Comments: lines starting with `#`, and `#` after whitespace following a
  value.
* Single quotes, which are literal and may span lines.
* Double quotes, which may span lines. The escapes `\n \r \t \" \\ \$` are
  recognised; any other backslash is kept as written.
* No `${VAR}` expansion: values are sent exactly as written.

The writer uses the plainest form that reads back exactly: unquoted if the
value uses only `A-Z a-z 0-9 _ . / : @ + , % ^ ~ = -`; single quotes if it has
no `'` and no line break; otherwise double quotes with escapes.

`--only` and `--exclude` fail if they name a variable that is not in the
file, so a typo in `--exclude` cannot leak a secret.

## 9. Relay HTTP API

All bodies are JSON (`content-type: application/json`). "Signed" means the
request carries the `Authorization` header from §7, made by a registered
device. Clients never trust what the relay says about identity: every device
row is checked against GitHub (§4.1) and every revocation against its
signature (§4.2).

| Method | Path | Auth | Request | Success response |
|---|---|---|---|---|
| POST | `/v1/devices` | Signed by the device being registered (keys taken from the statement) | `{"statement": "<§4.1 text>", "ssh_sig": "<armored>"}` | `201 {"id": "<device id>"}`. Registering again is not an error |
| GET | `/v1/users/{github}/devices` | None | — | `200 {"devices": [{"id", "statement", "ssh_sig"}…], "revocations": [{"statement", "signature"}…]}` |
| POST | `/v1/devices/{id}/revoke` | The signed statement in the body | `{"statement": "<§4.2 text>", "signature": "<b64 or armored>"}` | `200` |
| POST | `/v1/messages` | Signed by `from.device` | the envelope (§5), canonical JSON | `201 {"id"}` |
| GET | `/v1/inbox` | Signed | — | `200 {"messages": [{"id", "from": {"github", "device"}, "label"?, "size", "created", "expires"}…]}` |
| GET | `/v1/messages/{id}` | Signed by a recipient device that has not acked | — | `200` the envelope, byte for byte as uploaded |
| POST | `/v1/messages/{id}/ack` | Signed by a recipient device | — | `204`. The message is deleted once every recipient device has acked |
| DELETE | `/v1/messages/{id}` | Signed by the sender device | — | `204` |

The relay cannot know how many variables a message holds; `inbox` shows the
size only.

Errors: `{"error": {"code": "<slug>", "message": "<text>"}}` with status
`400`/`413`/`422` (bad request), `401`/`403` (authentication), `404`/`410`
(no such message, already read, or expired), `429` (rate limited) or `5xx`.
The CLI maps these to exit codes 2, 3, 5, 4 and 4.

## 10. Where this differs from or adds to the design doc

| Topic | Design doc | Here | Why |
|---|---|---|---|
| Device id in envelopes | Example shows 12 hex digits | The full 20-digit fingerprint | Same value as `devices.id`, and no shortened form to collide |
| Signatures | "Ed25519 over …" | Context prefix on every signature (§2) | One key signs three kinds of message |
| Request signing string | `method ‖ path ‖ ts ‖ SHA-256(body)` | Newline-separated, hex body hash | Plain concatenation is ambiguous (`/a1` + `23` = `/a` + `123`) |
| Request nonce | Not specified | 16 random bytes in every signed request | Ed25519 is deterministic: without it, two identical requests in the same second have the same signature, and replay protection would reject a legitimate retry |
| Send order | Encrypt payload, then wrap K | Wrap K first | Recipients are part of the header, and the header is the payload's aad |
| Wrap aad | Not specified | id, github and device (§5.3) | A wrapped key cannot be moved to another entry or message |
| Payload | `.env` contents | JSON name/value list with `kind` | Lets `--only`, diffs, merge and `run` work without re-parsing; room for other file types later |
| Clock check | Expiry only | Also rejects `created` more than 5 minutes ahead | Stops a sender from stretching a message's life past 7 days |
