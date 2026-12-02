/// Storage for the relay. Two implementations: [MemoryStore] for development
/// and tests, `PostgresStore` for production. Both must pass
/// test/store_contract.dart.
library;

import 'dart:convert';

class DeviceRecord {
  DeviceRecord({
    required this.id,
    required this.github,
    required this.ed25519,
    required this.x25519,
    required this.statement,
    required this.sshSig,
    required this.createdAt,
    this.revokedAt,
  });

  final String id;
  final String github;
  final List<int> ed25519;
  final List<int> x25519;
  final String statement;
  final String sshSig;
  final DateTime createdAt;
  final DateTime? revokedAt;

  bool get revoked => revokedAt != null;
}

class RevocationRecord {
  RevocationRecord({
    required this.deviceId,
    required this.github,
    required this.signedBy,
    required this.statement,
    required this.signature,
    required this.createdAt,
  });

  final String deviceId;
  final String github;

  /// `device:<id>` or `ssh`.
  final String signedBy;
  final String statement;
  final String signature;
  final DateTime createdAt;
}

class MessageRecord {
  MessageRecord({
    required this.id,
    required this.senderDevice,
    required this.senderGithub,
    required this.label,
    required this.envelope,
    required this.createdAt,
    required this.expiresAt,
  });

  final String id;
  final String senderDevice;
  final String senderGithub;
  final String? label;

  /// The envelope's canonical JSON, exactly as uploaded.
  final String envelope;
  final DateTime createdAt;
  final DateTime expiresAt;

  /// Size in bytes.
  int get size => utf8.encode(envelope).length;
}

enum CancelResult { cancelled, notFound, notSender }

abstract class RelayStore {
  /// Creates or upgrades the schema. Safe to call on every start.
  Future<void> migrate();

  /// Throws if the store cannot be reached.
  Future<void> ping();

  Future<void> close();

  Future<DeviceRecord?> device(String id);

  /// Active (non-revoked) devices of [github].
  Future<List<DeviceRecord>> activeDevices(String github);

  /// Inserts [d] unless a device with that id exists. Returns whether it was
  /// inserted.
  Future<bool> addDevice(DeviceRecord d);

  Future<List<RevocationRecord>> revocations(String github);

  /// Stores [r] and marks its device revoked. Idempotent.
  Future<void> revoke(RevocationRecord r, DateTime now);

  /// Records a request signature (by hash) until [expires]. Returns false if
  /// it was already recorded: a replayed request.
  Future<bool> claimSignature(List<int> hash, DateTime expires);

  /// Returns false if a message with that id exists.
  Future<bool> addMessage(MessageRecord m, List<String> recipientDevices);

  /// Unexpired, unacknowledged messages for [device], oldest first.
  Future<List<MessageRecord>> inbox(String device, DateTime now);

  /// The message if [device] is a recipient that has not acked it and it
  /// has not expired.
  Future<MessageRecord?> messageFor(String id, String device, DateTime now);

  /// Marks the message read by [device]; deletes it when every recipient has
  /// acked. Returns false if [device] had nothing to ack.
  Future<bool> ack(String id, String device, DateTime now);

  Future<CancelResult> cancel(String id, String senderDevice);

  /// Deletes expired messages and request signatures. Returns how many
  /// messages were removed.
  Future<int> purgeExpired(DateTime now);
}
