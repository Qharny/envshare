import 'package:envshare_core/envshare_core.dart';

import '../exit_codes.dart';
import 'github_keys.dart';
import 'relay_client.dart';
import 'ssh_keygen.dart';
import 'stores.dart';

/// How far a device's keys are trusted.
enum DeviceTrust {
  /// The attestation's SSH signature verified against the user's keys on
  /// github.com.
  github,

  /// The user has no usable GitHub SSH key, but this device's fingerprint was
  /// confirmed in person with `envshare trust`.
  fingerprint,

  /// Neither: anyone (including the relay) could have registered it.
  unverified,
}

class ResolvedDevice {
  ResolvedDevice({
    required this.id,
    required this.name,
    required this.keys,
    required this.trust,
    required this.isNew,
    required this.replaces,
  });

  final String id;
  final String name;
  final PublicDeviceKeys keys;
  final DeviceTrust trust;

  /// Not pinned, although other devices of this user are: "new device for
  /// kofi since last send".
  final bool isNew;

  /// A pinned device with the same name that is gone: the key changed.
  final String? replaces;

  String get display => Fingerprint.parse(id).display;

  Map<String, Object?> toJson() => {
        'id': id,
        'name': name,
        'fingerprint': display,
        'trust': trust.name,
        'new': isNew,
        if (replaces != null) 'replaces': replaces,
      };
}

class ResolvedUser {
  ResolvedUser({
    required this.github,
    required this.devices,
    required this.revoked,
    required this.rejected,
    required this.hasGithubKeys,
    required this.firstContact,
  });

  final String github;

  /// Usable, non-revoked devices.
  final List<ResolvedDevice> devices;

  /// Ids of devices removed by a valid revocation.
  final Set<String> revoked;

  /// Devices dropped because their attestation failed, with the reason.
  final Map<String, String> rejected;
  final bool hasGithubKeys;

  /// Nothing pinned for this user yet.
  final bool firstContact;

  List<ResolvedDevice> get trusted =>
      devices.where((d) => d.trust != DeviceTrust.unverified).toList();
  List<ResolvedDevice> get unverified =>
      devices.where((d) => d.trust == DeviceTrust.unverified).toList();

  Map<String, Object?> toJson() => {
        'github': github,
        'verified_via_github': hasGithubKeys,
        'first_contact': firstContact,
        'devices': [for (final d in devices) d.toJson()],
        if (rejected.isNotEmpty) 'rejected': rejected,
        if (revoked.isNotEmpty) 'revoked': revoked.toList(),
      };
}

/// Turns a GitHub username into devices whose keys can be used, checking
/// every attestation against github.com directly (design doc, "Verification
/// by a sender").
class Resolver {
  Resolver({
    required this.relay,
    required this.github,
    required this.ssh,
    required this.known,
  });

  final RelayClient relay;
  final GithubKeySource github;
  final SshKeygen ssh;
  final KnownKeys known;

  Future<ResolvedUser> resolve(String username) async {
    final user = normalizeGithubUsername(username);
    final listing = await relay.userDevices(user);
    final sshKeys = await github.keysFor(user);
    final signers = allowedSignersFile(user, sshKeys);
    final revokeSigners = allowedSignersFile(user, sshKeys,
        namespace: RevocationStatement.namespace);
    final pins = known.devicesOf(user);

    final rejected = <String, String>{};
    final candidates = <String, (Attestation, DeviceTrust)>{};
    for (final row in listing.devices) {
      final att = row.attestation;
      try {
        await att.checkClaims(expectedGithub: user, expectedDeviceId: row.id);
      } on EnvshareException catch (e) {
        rejected[row.id] = e.message;
        continue;
      }
      final pin = pins[row.id];
      final pinnedByFingerprint = pin != null &&
          pin.source == PinSource.fingerprint &&
          pin.keys.sameAs(att.statement.keys);
      DeviceTrust trust;
      if (sshKeys.isNotEmpty &&
          await ssh.verify(
            allowedSigners: signers,
            principal: user,
            namespace: AttestationStatement.namespace,
            signature: att.sshSignature,
            message: att.statementText,
          )) {
        trust = DeviceTrust.github;
      } else if (pinnedByFingerprint) {
        trust = DeviceTrust.fingerprint;
      } else if (sshKeys.isNotEmpty) {
        // The user has GitHub keys, but none of them signed this device:
        // forged by the relay, or the SSH key was removed from GitHub.
        rejected[row.id] = 'not signed by any of $user\'s SSH keys on GitHub';
        continue;
      } else {
        trust = DeviceTrust.unverified;
      }
      candidates[row.id] = (att, trust);
    }

    // Revocations count only when signed by one of the user's trusted
    // devices, or by their GitHub SSH key.
    final revoked = <String>{};
    for (final r in listing.revocations) {
      final s = r.statement;
      if (s.github != user) continue;
      var valid = false;
      switch (s.revokedBy) {
        case DeviceRevocationSigner(:final deviceId):
          final signer = candidates[deviceId];
          if (signer != null && signer.$2 != DeviceTrust.unverified) {
            try {
              await s.verifyDeviceSignature(
                  signer.$1.statement.keys, r.signature);
              valid = true;
            } on EnvshareException {
              valid = false;
            }
          }
        case SshRevocationSigner():
          valid = sshKeys.isNotEmpty &&
              await ssh.verify(
                allowedSigners: revokeSigners,
                principal: user,
                namespace: RevocationStatement.namespace,
                signature: r.signature,
                message: s.toText(),
              );
      }
      if (valid) revoked.add(s.deviceId);
    }

    final devices = <ResolvedDevice>[];
    for (final e in candidates.entries) {
      if (revoked.contains(e.key)) continue;
      final (att, trust) = e.value;
      final isNew = pins.isNotEmpty && !pins.containsKey(e.key);
      String? replaces;
      if (isNew) {
        for (final pe in pins.entries) {
          if (pe.value.name == att.statement.device &&
              !candidates.containsKey(pe.key)) {
            replaces = pe.key;
          }
        }
      }
      devices.add(ResolvedDevice(
        id: e.key,
        name: att.statement.device,
        keys: att.statement.keys,
        trust: trust,
        isNew: isNew,
        replaces: replaces,
      ));
    }
    return ResolvedUser(
      github: user,
      devices: devices,
      revoked: revoked,
      rejected: rejected,
      hasGithubKeys: sshKeys.isNotEmpty,
      firstContact: pins.isEmpty,
    );
  }

  /// The pins to store after a successful exchange with [user].
  static Map<String, PinnedDevice> pinsFor(
    ResolvedUser user,
    DateTime now, {
    Map<String, PinnedDevice> existing = const {},
  }) =>
      {
        for (final d in user.trusted)
          d.id: existing[d.id] ??
              PinnedDevice(
                name: d.name,
                keys: d.keys,
                source: d.trust == DeviceTrust.fingerprint
                    ? PinSource.fingerprint
                    : PinSource.github,
                pinned: now,
              ),
      };
}

/// Throws unless [user] has at least one usable device.
void requireDevices(ResolvedUser user) {
  if (user.devices.isEmpty) {
    throw CliException.notFound(
      '${user.github} has no envshare devices.',
      hint: user.rejected.isEmpty
          ? 'Ask them to run `envshare init`.'
          : 'Devices were rejected: ${user.rejected.values.toSet().join('; ')}',
    );
  }
}
