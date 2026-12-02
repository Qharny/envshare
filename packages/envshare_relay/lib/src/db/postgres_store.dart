import 'dart:convert';

import 'package:postgres/postgres.dart';

import '../store.dart';
import 'migrations.dart';

/// PostgreSQL storage. Table names follow the design doc's data model.
class PostgresStore implements RelayStore {
  PostgresStore(this._pool);

  /// [url]: `postgresql://user:password@host:5432/db?sslmode=require`.
  factory PostgresStore.connect(String url) => PostgresStore(Pool.withUrl(url));

  final Pool<Object?> _pool;

  @override
  Future<void> migrate() => _pool.runTx((tx) async {
        // Serialise concurrent starts of several relay instances.
        await tx.execute('SELECT pg_advisory_xact_lock(7461893)');
        await tx.execute('''
          CREATE TABLE IF NOT EXISTS schema_migrations (
            version int PRIMARY KEY,
            applied_at timestamptz NOT NULL DEFAULT now()
          )''');
        final done = {
          for (final row
              in await tx.execute('SELECT version FROM schema_migrations'))
            row[0] as int,
        };
        for (final (i, statements) in migrations.indexed) {
          final version = i + 1;
          if (done.contains(version)) continue;
          for (final s in statements) {
            await tx.execute(s);
          }
          await tx.execute(
            Sql.named(
                'INSERT INTO schema_migrations (version) VALUES (@v:int4)'),
            parameters: {'v': version},
          );
        }
      });

  @override
  Future<void> ping() async {
    await _pool.execute('SELECT 1');
  }

  @override
  Future<void> close() => _pool.close();

  static DeviceRecord _device(ResultRow r) {
    final m = r.toColumnMap();
    return DeviceRecord(
      id: m['id'] as String,
      github: m['github'] as String,
      ed25519: m['ed25519_pub'] as List<int>,
      x25519: m['x25519_pub'] as List<int>,
      statement: m['statement'] as String,
      sshSig: m['ssh_sig'] as String,
      createdAt: (m['created_at'] as DateTime).toUtc(),
      revokedAt: (m['revoked_at'] as DateTime?)?.toUtc(),
    );
  }

  static MessageRecord _message(ResultRow r) {
    final m = r.toColumnMap();
    return MessageRecord(
      id: m['id'] as String,
      senderDevice: m['sender_device'] as String,
      senderGithub: m['sender_github'] as String,
      label: m['label'] as String?,
      envelope: utf8.decode(m['envelope'] as List<int>),
      createdAt: (m['created_at'] as DateTime).toUtc(),
      expiresAt: (m['expires_at'] as DateTime).toUtc(),
    );
  }

  static const _deviceColumns =
      'id, github, ed25519_pub, x25519_pub, statement, ssh_sig, created_at, revoked_at';
  static const _messageColumns =
      'm.id, m.sender_device, m.sender_github, m.label, m.envelope, m.created_at, m.expires_at';

  @override
  Future<DeviceRecord?> device(String id) async {
    final r = await _pool.execute(
      Sql.named('SELECT $_deviceColumns FROM devices WHERE id = @id:text'),
      parameters: {'id': id},
    );
    return r.isEmpty ? null : _device(r.first);
  }

  @override
  Future<List<DeviceRecord>> activeDevices(String github) async {
    final r = await _pool.execute(
      Sql.named('SELECT $_deviceColumns FROM devices '
          'WHERE github = @g:text AND revoked_at IS NULL ORDER BY created_at'),
      parameters: {'g': github},
    );
    return r.map(_device).toList();
  }

  @override
  Future<bool> addDevice(DeviceRecord d) async {
    final r = await _pool.execute(
      Sql.named('''
        INSERT INTO devices (id, github, ed25519_pub, x25519_pub, statement, ssh_sig, created_at)
        VALUES (@id:text, @g:text, @ed:bytea, @x:bytea, @st:text, @sig:text, @c:timestamptz)
        ON CONFLICT (id) DO NOTHING'''),
      parameters: {
        'id': d.id,
        'g': d.github,
        'ed': d.ed25519,
        'x': d.x25519,
        'st': d.statement,
        'sig': d.sshSig,
        'c': d.createdAt,
      },
    );
    return r.affectedRows == 1;
  }

  @override
  Future<List<RevocationRecord>> revocations(String github) async {
    final r = await _pool.execute(
      Sql.named(
          'SELECT device_id, github, signed_by, statement, signature, created_at '
          'FROM revocations WHERE github = @g:text ORDER BY created_at'),
      parameters: {'g': github},
    );
    return [
      for (final row in r)
        RevocationRecord(
          deviceId: row[0] as String,
          github: row[1] as String,
          signedBy: row[2] as String,
          statement: row[3] as String,
          signature: row[4] as String,
          createdAt: (row[5] as DateTime).toUtc(),
        ),
    ];
  }

  @override
  Future<void> revoke(RevocationRecord r, DateTime now) =>
      _pool.runTx((tx) async {
        await tx.execute(
          Sql.named('''
            INSERT INTO revocations (device_id, github, signed_by, statement, signature, created_at)
            VALUES (@d:text, @g:text, @by:text, @st:text, @sig:text, @c:timestamptz)
            ON CONFLICT (device_id) DO NOTHING'''),
          parameters: {
            'd': r.deviceId,
            'g': r.github,
            'by': r.signedBy,
            'st': r.statement,
            'sig': r.signature,
            'c': r.createdAt,
          },
        );
        await tx.execute(
          Sql.named('UPDATE devices SET revoked_at = @now:timestamptz '
              'WHERE id = @d:text AND revoked_at IS NULL'),
          parameters: {'d': r.deviceId, 'now': now},
        );
      });

  @override
  Future<bool> claimSignature(List<int> hash, DateTime expires) async {
    final r = await _pool.execute(
      Sql.named('INSERT INTO request_signatures (sig_hash, expires_at) '
          'VALUES (@h:bytea, @e:timestamptz) ON CONFLICT DO NOTHING'),
      parameters: {'h': hash, 'e': expires},
    );
    return r.affectedRows == 1;
  }

  @override
  Future<bool> addMessage(MessageRecord m, List<String> recipientDevices) =>
      _pool.runTx((tx) async {
        final r = await tx.execute(
          Sql.named('''
            INSERT INTO messages (id, sender_device, sender_github, label, envelope, size, created_at, expires_at)
            VALUES (@id:text, @sd:text, @sg:text, @l:text, @env:bytea, @size:int4, @c:timestamptz, @e:timestamptz)
            ON CONFLICT (id) DO NOTHING'''),
          parameters: {
            'id': m.id,
            'sd': m.senderDevice,
            'sg': m.senderGithub,
            'l': m.label,
            'env': utf8.encode(m.envelope),
            'size': m.size,
            'c': m.createdAt,
            'e': m.expiresAt,
          },
        );
        if (r.affectedRows != 1) return false;
        for (final d in recipientDevices) {
          await tx.execute(
            Sql.named(
                'INSERT INTO message_recipients (message_id, recipient_device) '
                'VALUES (@id:text, @d:text)'),
            parameters: {'id': m.id, 'd': d},
          );
        }
        return true;
      });

  @override
  Future<List<MessageRecord>> inbox(String device, DateTime now) async {
    final r = await _pool.execute(
      Sql.named('''
        SELECT $_messageColumns FROM messages m
        JOIN message_recipients r ON r.message_id = m.id
        WHERE r.recipient_device = @d:text AND r.acked_at IS NULL
          AND m.expires_at > @now:timestamptz
        ORDER BY m.created_at'''),
      parameters: {'d': device, 'now': now},
    );
    return r.map(_message).toList();
  }

  @override
  Future<MessageRecord?> messageFor(
      String id, String device, DateTime now) async {
    final r = await _pool.execute(
      Sql.named('''
        SELECT $_messageColumns FROM messages m
        JOIN message_recipients r ON r.message_id = m.id
        WHERE m.id = @id:text AND r.recipient_device = @d:text
          AND r.acked_at IS NULL AND m.expires_at > @now:timestamptz'''),
      parameters: {'id': id, 'd': device, 'now': now},
    );
    return r.isEmpty ? null : _message(r.first);
  }

  @override
  Future<bool> ack(String id, String device, DateTime now) =>
      _pool.runTx((tx) async {
        final r = await tx.execute(
          Sql.named('UPDATE message_recipients SET acked_at = @now:timestamptz '
              'WHERE message_id = @id:text AND recipient_device = @d:text AND acked_at IS NULL'),
          parameters: {'id': id, 'd': device, 'now': now},
        );
        if (r.affectedRows != 1) return false;
        await tx.execute(
          Sql.named('''
            DELETE FROM messages WHERE id = @id:text AND NOT EXISTS (
              SELECT 1 FROM message_recipients
              WHERE message_id = @id:text AND acked_at IS NULL)'''),
          parameters: {'id': id},
        );
        return true;
      });

  @override
  Future<CancelResult> cancel(String id, String senderDevice) async {
    final r = await _pool.execute(
      Sql.named('''
        WITH target AS (SELECT sender_device FROM messages WHERE id = @id:text),
             deleted AS (DELETE FROM messages WHERE id = @id:text AND sender_device = @s:text RETURNING id)
        SELECT (SELECT sender_device FROM target), (SELECT count(*) FROM deleted)'''),
      parameters: {'id': id, 's': senderDevice},
    );
    final row = r.first;
    if (row[0] == null) return CancelResult.notFound;
    return (row[1] as int) == 1
        ? CancelResult.cancelled
        : CancelResult.notSender;
  }

  @override
  Future<int> purgeExpired(DateTime now) async {
    final r = await _pool.execute(
      Sql.named('DELETE FROM messages WHERE expires_at <= @now:timestamptz'),
      parameters: {'now': now},
    );
    await _pool.execute(
      Sql.named(
          'DELETE FROM request_signatures WHERE expires_at <= @now:timestamptz'),
      parameters: {'now': now},
    );
    return r.affectedRows;
  }
}
