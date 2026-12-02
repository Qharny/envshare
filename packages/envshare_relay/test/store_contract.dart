import 'package:envshare_relay/envshare_relay.dart';
import 'package:test/test.dart';

/// Behaviour every [RelayStore] must have. Run for MemoryStore and
/// PostgresStore in store_test.dart.
void storeContract(Future<RelayStore> Function() create) {
  late RelayStore store;
  final t0 = DateTime.utc(2026, 12, 2, 8);

  setUp(() async => store = await create());
  tearDown(() async => store.close());

  DeviceRecord dev(String id, String github, {int minute = 0}) => DeviceRecord(
        id: id,
        github: github,
        ed25519: List.filled(32, 1),
        x25519: List.filled(32, 2),
        statement: 'statement $id',
        sshSig: 'sig $id',
        createdAt: t0.add(Duration(minutes: minute)),
      );

  MessageRecord msg(String id, String sender,
          {Duration ttl = const Duration(hours: 1), String? label = 'l'}) =>
      MessageRecord(
        id: id,
        senderDevice: sender,
        senderGithub: 'qharny',
        label: label,
        envelope: '{"id":"$id","x":"é"}',
        createdAt: t0,
        expiresAt: t0.add(ttl),
      );

  Future<void> seed() async {
    await store.addDevice(dev('Q1', 'qharny'));
    await store.addDevice(dev('K1', 'kofi'));
    await store.addDevice(dev('K2', 'kofi', minute: 1));
  }

  test('devices: add is insert-only, listing is per user and active', () async {
    await seed();
    expect(await store.addDevice(dev('K1', 'kofi')), isFalse);
    final d = await store.device('K1');
    expect(d!.github, 'kofi');
    expect(d.ed25519, List.filled(32, 1));
    expect(d.createdAt, t0);
    expect(d.revoked, isFalse);
    expect((await store.activeDevices('kofi')).map((d) => d.id), ['K1', 'K2']);
    expect(await store.device('nope'), isNull);
  });

  test('revocation marks the device and is listed; idempotent', () async {
    await seed();
    final r = RevocationRecord(
      deviceId: 'K2',
      github: 'kofi',
      signedBy: 'device:K1',
      statement: 'st',
      signature: 'sig',
      createdAt: t0,
    );
    await store.revoke(r, t0);
    await store.revoke(r, t0.add(const Duration(hours: 1)));
    expect((await store.activeDevices('kofi')).map((d) => d.id), ['K1']);
    expect((await store.device('K2'))!.revokedAt, t0);
    final revs = await store.revocations('kofi');
    expect(revs.single.signedBy, 'device:K1');
    expect(await store.revocations('qharny'), isEmpty);
  });

  test('request signatures are single-use until they expire', () async {
    final h = List.generate(32, (i) => i);
    expect(await store.claimSignature(h, t0.add(const Duration(minutes: 10))),
        isTrue);
    expect(await store.claimSignature(h, t0.add(const Duration(minutes: 10))),
        isFalse);
    await store.purgeExpired(t0.add(const Duration(minutes: 11)));
    expect(await store.claimSignature(h, t0.add(const Duration(minutes: 30))),
        isTrue);
  });

  test('messages: inbox, download, ack and delete after the last ack',
      () async {
    await seed();
    expect(await store.addMessage(msg('M1', 'Q1'), ['K1', 'K2']), isTrue);
    expect(await store.addMessage(msg('M1', 'Q1'), ['K1']), isFalse);
    final now = t0.add(const Duration(minutes: 5));

    final inbox = await store.inbox('K1', now);
    expect(inbox.single.id, 'M1');
    expect(inbox.single.size, '{"id":"M1","x":"é"}'.length + 1,
        reason: 'bytes');
    expect(await store.inbox('Q1', now), isEmpty);

    expect((await store.messageFor('M1', 'K1', now))!.envelope,
        '{"id":"M1","x":"é"}');
    expect(await store.messageFor('M1', 'Q1', now), isNull,
        reason: 'not a recipient');

    expect(await store.ack('M1', 'K1', now), isTrue);
    expect(await store.ack('M1', 'K1', now), isFalse);
    expect(await store.messageFor('M1', 'K1', now), isNull, reason: 'acked');
    expect(await store.inbox('K1', now), isEmpty);
    expect(await store.messageFor('M1', 'K2', now), isNotNull);

    expect(await store.ack('M1', 'K2', now), isTrue);
    expect(await store.messageFor('M1', 'K2', now), isNull);
    expect(await store.addMessage(msg('M1', 'Q1'), ['K1']), isTrue,
        reason: 'deleted after the last ack');
  });

  test('expired messages are hidden at once and purged', () async {
    await seed();
    await store
        .addMessage(msg('M1', 'Q1', ttl: const Duration(minutes: 30)), ['K1']);
    await store.addMessage(msg('M2', 'Q1', label: null), ['K1']);
    final later = t0.add(const Duration(minutes: 30));
    expect((await store.inbox('K1', later)).map((m) => m.id), ['M2']);
    expect((await store.inbox('K1', later)).single.label, isNull);
    expect(await store.messageFor('M1', 'K1', later), isNull);
    expect(await store.purgeExpired(later), 1);
    expect(await store.purgeExpired(later), 0);
  });

  test('cancel: only the sender, only once', () async {
    await seed();
    await store.addMessage(msg('M1', 'Q1'), ['K1']);
    expect(await store.cancel('M1', 'K1'), CancelResult.notSender);
    expect(await store.cancel('M1', 'Q1'), CancelResult.cancelled);
    expect(await store.cancel('M1', 'Q1'), CancelResult.notFound);
    expect(await store.inbox('K1', t0), isEmpty);
  });
}
