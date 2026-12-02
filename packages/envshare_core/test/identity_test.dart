import 'package:envshare_core/envshare_core.dart';
import 'package:test/test.dart';

import 'helpers.dart';

void main() {
  late DeviceKeyPair laptop, desktop;
  setUpAll(() async {
    laptop = await testDevice(0x10);
    desktop = await testDevice(0x20);
  });

  group('fingerprint', () {
    test('id and display forms, and parsing both', () async {
      final fp = await laptop.fingerprint();
      expect(fp.id, matches(RegExp(r'^[0-9A-F]{20}$')));
      expect(fp.display, matches(RegExp(r'^([0-9A-F]{4}-){4}[0-9A-F]{4}$')));
      expect(Fingerprint.parse(fp.display), fp);
      expect(Fingerprint.parse(fp.id.toLowerCase()), fp);
      expect(Fingerprint.parse(fp.display.replaceAll('-', ' ')), fp);
      expect(() => Fingerprint.parse('4F2A-91C3'),
          throwsA(isA<EnvshareFormatException>()));
    });

    test('changes when either key changes', () async {
      final a = await laptop.fingerprint();
      final mixed = PublicDeviceKeys(
        ed25519: laptop.publicKeys.ed25519,
        x25519: desktop.publicKeys.x25519,
      );
      expect(await mixed.fingerprint(), isNot(a));
    });
  });

  test('device keys survive JSON round trip', () async {
    final again = await DeviceKeyPair.fromJson(laptop.toJson());
    expect(again.publicKeys.sameAs(laptop.publicKeys), isTrue);
  });

  group('GitHub usernames', () {
    test('normalised to lowercase', () {
      expect(normalizeGithubUsername(' Qharny '), 'qharny');
      expect(normalizeGithubUsername('a-b-c'), 'a-b-c');
      expect(normalizeGithubUsername('a' * 39), 'a' * 39);
    });

    for (final bad in [
      '',
      '-abc',
      'abc-',
      'a--b',
      'a_b',
      'a.b',
      'a' * 40,
      'x/../y'
    ]) {
      test('rejects "$bad"', () {
        expect(() => normalizeGithubUsername(bad),
            throwsA(isA<EnvshareFormatException>()));
      });
    }

    test('keys URL', () {
      expect(githubKeysUrl('Kofi').toString(), 'https://github.com/kofi.keys');
    });
  });

  group('GitHub .keys parsing', () {
    test('keeps known key types and drops anything else', () {
      const body = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA\n'
          'ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ==\n'
          'cert-authority,namespaces="*" ssh-ed25519 AAAAEVIL\n'
          'ssh-ed25519 AAAA\nother * ssh-ed25519 AAAA\n'
          'ssh-ed25519 not*base64\n'
          '\n'
          'sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5\n';
      final keys = parseGithubKeys(body);
      expect(keys.map((k) => k.type), [
        'ssh-ed25519',
        'ssh-rsa',
        'ssh-ed25519',
        'sk-ssh-ed25519@openssh.com',
      ]);
    });

    test('allowed-signers file restricts principal and namespace', () {
      final file = allowedSignersFile(
        'Kofi',
        parseGithubKeys('ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA\n'),
      );
      expect(file,
          'kofi namespaces="envshare-key-v1" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA\n');
    });
  });

  group('attestation statement', () {
    late AttestationStatement statement;
    setUp(() {
      statement = AttestationStatement(
        github: 'qharny',
        device: 'laptop',
        keys: laptop.publicKeys,
        created: DateTime.utc(2026, 12, 2, 7, 10, 0, 999),
      );
    });

    test('text layout and round trip', () {
      final text = statement.toText();
      final lines = text.split('\n');
      expect(lines[0], 'envshare-key-v1');
      expect(lines[1], 'github: qharny');
      expect(lines[2], 'device: laptop');
      expect(lines[5], 'created: 2026-12-02T07:10:00Z');
      expect(text.endsWith('\n'), isTrue);
      final parsed = AttestationStatement.parse(text);
      expect(parsed.toText(), text);
      expect(parsed.keys.sameAs(laptop.publicKeys), isTrue);
    });

    test('parse rejects any other spelling', () {
      final text = statement.toText();
      for (final bad in [
        text.replaceFirst('qharny', 'QHARNY'),
        text.replaceAll('\n', '\r\n'),
        text.substring(0, text.length - 1),
        '$text\n',
        text.replaceFirst('github: ', 'github:'),
        text.replaceFirst('envshare-key-v1', 'envshare-key-v2'),
        text.replaceFirst('device: laptop', 'device: my laptop'),
        'x$text',
      ]) {
        expect(() => AttestationStatement.parse(bad),
            throwsA(isA<EnvshareFormatException>()),
            reason: bad);
      }
    });

    test('checkClaims compares username and device id', () async {
      final att = Attestation(
        statementText: statement.toText(),
        sshSignature: '-----BEGIN SSH SIGNATURE-----\nAA==\n'
            '-----END SSH SIGNATURE-----\n',
      );
      final id = (await laptop.fingerprint()).id;
      await att.checkClaims(expectedGithub: 'QHarny', expectedDeviceId: id);
      expect(() => att.checkClaims(expectedGithub: 'kofi'),
          throwsA(isA<VerificationException>()));
      expect(
        () async => att.checkClaims(
          expectedGithub: 'qharny',
          expectedDeviceId: (await desktop.fingerprint()).id,
        ),
        throwsA(isA<VerificationException>()),
      );
      final again = Attestation.fromJson(att.toJson());
      expect(again.statementText, att.statementText);
    });

    test('device names', () {
      expect(validateDeviceName('ci.runner-1'), 'ci.runner-1');
      for (final bad in ['', '-x', 'a b', 'x' * 33, 'é']) {
        expect(() => validateDeviceName(bad),
            throwsA(isA<EnvshareFormatException>()));
      }
    });
  });

  group('revocation', () {
    test('signed by another device, verified, round-tripped', () async {
      final laptopId = (await laptop.fingerprint()).id;
      final desktopId = (await desktop.fingerprint()).id;
      final r = RevocationStatement(
        github: 'qharny',
        deviceId: laptopId,
        revokedBy: DeviceRevocationSigner(desktopId),
        created: testNow,
      );
      final sig = await r.signWithDevice(desktop);
      final parsed = RevocationStatement.parse(r.toText());
      await parsed.verifyDeviceSignature(desktop.publicKeys, sig);

      expect(() => parsed.verifyDeviceSignature(laptop.publicKeys, sig),
          throwsA(isA<VerificationException>()));
      expect(() => r.signWithDevice(laptop), throwsArgumentError);

      final other = RevocationStatement(
        github: 'qharny',
        deviceId: desktopId,
        revokedBy: DeviceRevocationSigner(desktopId),
        created: testNow,
      );
      expect(() => other.verifyDeviceSignature(desktop.publicKeys, sig),
          throwsA(isA<VerificationException>()));
    });

    test('SSH-signed form parses', () async {
      final r = RevocationStatement(
        github: 'qharny',
        deviceId: (await laptop.fingerprint()).id,
        revokedBy: const SshRevocationSigner(),
        created: testNow,
      );
      expect(r.toText(), contains('revoked-by: ssh\n'));
      expect(RevocationStatement.parse(r.toText()).revokedBy,
          isA<SshRevocationSigner>());
    });

    test(
        'a device signature over a revocation is not a valid request or '
        'envelope signature (domain separation)', () async {
      final r = RevocationStatement(
        github: 'qharny',
        deviceId: (await laptop.fingerprint()).id,
        revokedBy: DeviceRevocationSigner((await laptop.fingerprint()).id),
        created: testNow,
      );
      final sig = await r.signWithDevice(laptop);
      final raw = await laptop.signRaw(r.toText().codeUnits);
      expect(sig, isNot(raw));
    });
  });
}
