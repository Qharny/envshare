/// Schema migrations, applied in order by `PostgresStore.migrate`. Never edit
/// a released migration; append a new one.
///
/// Kept as Dart strings so they are compiled into the relay binary.
const migrations = <List<String>>[
  // 1: initial schema (design doc, "Data model").
  [
    '''
    CREATE TABLE devices (
      id          text PRIMARY KEY,           -- fingerprint id
      github      text NOT NULL,
      ed25519_pub bytea NOT NULL,
      x25519_pub  bytea NOT NULL,
      statement   text NOT NULL,              -- envshare-key-v1 statement
      ssh_sig     text NOT NULL,              -- armored SSH signature
      created_at  timestamptz NOT NULL,
      revoked_at  timestamptz
    )''',
    'CREATE INDEX devices_github ON devices (github)',
    '''
    CREATE TABLE revocations (
      device_id  text PRIMARY KEY REFERENCES devices (id),
      github     text NOT NULL,
      signed_by  text NOT NULL,               -- device:<id> or ssh
      statement  text NOT NULL,
      signature  text NOT NULL,
      created_at timestamptz NOT NULL
    )''',
    'CREATE INDEX revocations_github ON revocations (github)',
    '''
    CREATE TABLE messages (
      id            text PRIMARY KEY,         -- ULID
      sender_device text NOT NULL REFERENCES devices (id),
      sender_github text NOT NULL,
      label         text,
      envelope      bytea NOT NULL,           -- ciphertext envelope, as uploaded
      size          integer NOT NULL,
      created_at    timestamptz NOT NULL,
      expires_at    timestamptz NOT NULL
    )''',
    'CREATE INDEX messages_expires_at ON messages (expires_at)',
    '''
    CREATE TABLE message_recipients (
      message_id       text NOT NULL REFERENCES messages (id) ON DELETE CASCADE,
      recipient_device text NOT NULL REFERENCES devices (id),
      acked_at         timestamptz,
      PRIMARY KEY (message_id, recipient_device)
    )''',
    'CREATE INDEX message_recipients_pending ON message_recipients '
        '(recipient_device) WHERE acked_at IS NULL',
    '''
    CREATE TABLE request_signatures (
      sig_hash   bytea PRIMARY KEY,           -- SHA-256 of a request signature
      expires_at timestamptz NOT NULL
    )''',
  ],
];
