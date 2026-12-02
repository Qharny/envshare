import 'dart:convert';

import '../store.dart';

/// In-memory storage for development and tests. Everything is lost on exit.
class MemoryStore implements RelayStore {
  final _devices = <String, DeviceRecord>{};
  final _revocations = <String, RevocationRecord>{};
  final _messages = <String, MessageRecord>{};
  final _recipients =
      <String, Map<String, DateTime?>>{}; // id -> device -> acked
  final _signatures = <String, DateTime>{};

  @override
  Future<void> migrate() async {}

  @override
  Future<void> ping() async {}

  @override
  Future<void> close() async {}

  @override
  Future<DeviceRecord?> device(String id) async => _devices[id];

  @override
  Future<List<DeviceRecord>> activeDevices(String github) async => [
        for (final d in _devices.values)
          if (d.github == github && !d.revoked) d,
      ]..sort((a, b) => a.createdAt.compareTo(b.createdAt));

  @override
  Future<bool> addDevice(DeviceRecord d) async {
    if (_devices.containsKey(d.id)) return false;
    _devices[d.id] = d;
    return true;
  }

  @override
  Future<List<RevocationRecord>> revocations(String github) async => [
        for (final r in _revocations.values)
          if (r.github == github) r,
      ];

  @override
  Future<void> revoke(RevocationRecord r, DateTime now) async {
    _revocations.putIfAbsent(r.deviceId, () => r);
    final d = _devices[r.deviceId];
    if (d != null && !d.revoked) {
      _devices[r.deviceId] = DeviceRecord(
        id: d.id,
        github: d.github,
        ed25519: d.ed25519,
        x25519: d.x25519,
        statement: d.statement,
        sshSig: d.sshSig,
        createdAt: d.createdAt,
        revokedAt: now,
      );
    }
  }

  @override
  Future<bool> claimSignature(List<int> hash, DateTime expires) async {
    final key = base64.encode(hash);
    if (_signatures.containsKey(key)) return false;
    _signatures[key] = expires;
    return true;
  }

  @override
  Future<bool> addMessage(
      MessageRecord m, List<String> recipientDevices) async {
    if (_messages.containsKey(m.id)) return false;
    _messages[m.id] = m;
    _recipients[m.id] = {for (final d in recipientDevices) d: null};
    return true;
  }

  @override
  Future<List<MessageRecord>> inbox(String device, DateTime now) async => [
        for (final m in _messages.values)
          if (m.expiresAt.isAfter(now) &&
              _recipients[m.id]!.containsKey(device) &&
              _recipients[m.id]![device] == null)
            m,
      ]..sort((a, b) => a.createdAt.compareTo(b.createdAt));

  @override
  Future<MessageRecord?> messageFor(
      String id, String device, DateTime now) async {
    final m = _messages[id];
    final r = _recipients[id];
    if (m == null || r == null || !m.expiresAt.isAfter(now)) return null;
    if (!r.containsKey(device) || r[device] != null) return null;
    return m;
  }

  @override
  Future<bool> ack(String id, String device, DateTime now) async {
    final r = _recipients[id];
    if (r == null || !r.containsKey(device) || r[device] != null) return false;
    r[device] = now;
    if (r.values.every((a) => a != null)) {
      _messages.remove(id);
      _recipients.remove(id);
    }
    return true;
  }

  @override
  Future<CancelResult> cancel(String id, String senderDevice) async {
    final m = _messages[id];
    if (m == null) return CancelResult.notFound;
    if (m.senderDevice != senderDevice) return CancelResult.notSender;
    _messages.remove(id);
    _recipients.remove(id);
    return CancelResult.cancelled;
  }

  @override
  Future<int> purgeExpired(DateTime now) async {
    final expired = [
      for (final m in _messages.values)
        if (!m.expiresAt.isAfter(now)) m.id,
    ];
    for (final id in expired) {
      _messages.remove(id);
      _recipients.remove(id);
    }
    _signatures.removeWhere((_, exp) => !exp.isAfter(now));
    return expired.length;
  }
}
