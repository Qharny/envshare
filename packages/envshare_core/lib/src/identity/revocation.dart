import '../crypto/keys.dart';
import '../encoding.dart';
import '../errors.dart';
import 'github.dart';

/// Who signed a revocation: another of the user's devices (Ed25519), or their
/// GitHub SSH key (`ssh-keygen -Y sign -n envshare-revoke-v1`).
sealed class RevocationSigner {
  const RevocationSigner();

  String get label;

  static RevocationSigner parse(String value) {
    if (value == 'ssh') return const SshRevocationSigner();
    if (value.startsWith('device:')) {
      final id = value.substring('device:'.length);
      if (Fingerprint.isId(id)) return DeviceRevocationSigner(id);
    }
    throw EnvshareFormatException('unknown revoked-by value "$value"');
  }
}

final class DeviceRevocationSigner extends RevocationSigner {
  const DeviceRevocationSigner(this.deviceId);
  final String deviceId;
  @override
  String get label => 'device:$deviceId';
}

final class SshRevocationSigner extends RevocationSigner {
  const SshRevocationSigner();
  @override
  String get label => 'ssh';
}

/// Statement posted to `POST /v1/devices/{id}/revoke`:
///
/// ```text
/// envshare-revoke-v1
/// github: qharny
/// device: 7B0ED21588AF4F2A91C3
/// revoked-by: device:4F2A91C37B0ED21588AF
/// created: 2026-12-02T07:10:00Z
/// ```
///
/// Same layout rules as `AttestationStatement`. A device may revoke itself.
final class RevocationStatement {
  RevocationStatement({
    required String github,
    required this.deviceId,
    required this.revokedBy,
    required DateTime created,
  })  : github = normalizeGithubUsername(github),
        created = truncateToSeconds(created) {
    if (!Fingerprint.isId(deviceId)) {
      throw const EnvshareFormatException('device must be a fingerprint id');
    }
  }

  static const namespace = SigningContext.revocation;

  final String github;
  final String deviceId;
  final RevocationSigner revokedBy;
  final DateTime created;

  String toText() => '$namespace\n'
      'github: $github\n'
      'device: $deviceId\n'
      'revoked-by: ${revokedBy.label}\n'
      'created: ${formatTimestamp(created)}\n';

  static RevocationStatement parse(String text) {
    final lines = text.split('\n');
    if (lines.length != 6 || lines.last.isNotEmpty || lines[0] != namespace) {
      throw const EnvshareFormatException(
        'not an envshare-revoke-v1 statement',
      );
    }
    String value(int i, String label) {
      final prefix = '$label: ';
      if (!lines[i].startsWith(prefix)) {
        throw EnvshareFormatException('statement line ${i + 1} must be $label');
      }
      return lines[i].substring(prefix.length);
    }

    final s = RevocationStatement(
      github: value(1, 'github'),
      deviceId: value(2, 'device'),
      revokedBy: RevocationSigner.parse(value(3, 'revoked-by')),
      created: parseTimestamp(value(4, 'created'), field: 'created'),
    );
    if (s.toText() != text) {
      throw const EnvshareFormatException('statement is not canonical');
    }
    return s;
  }

  /// Signs as a device. The signing device must be the one named in
  /// `revoked-by`.
  Future<String> signWithDevice(DeviceKeyPair keys) async {
    final signer = revokedBy;
    if (signer is! DeviceRevocationSigner ||
        (await keys.fingerprint()).id != signer.deviceId) {
      throw ArgumentError('revoked-by must name the signing device');
    }
    return b64(await signWithContext(keys, namespace, utf8Bytes(toText())));
  }

  /// Verifies a device signature. [signerKeys] must already be verified as
  /// belonging to [github] (attestation checked against GitHub).
  Future<void> verifyDeviceSignature(
    PublicDeviceKeys signerKeys,
    String signatureB64,
  ) async {
    final signer = revokedBy;
    if (signer is! DeviceRevocationSigner) {
      throw const VerificationException(
        'revocation is SSH-signed; verify it with ssh-keygen',
      );
    }
    if ((await signerKeys.fingerprint()).id != signer.deviceId) {
      throw const VerificationException('wrong key for revoked-by device');
    }
    final sig = b64Decode(signatureB64, field: 'signature', length: 64);
    if (!await verifyWithContext(
      signerKeys.ed25519,
      namespace,
      utf8Bytes(toText()),
      sig,
    )) {
      throw const VerificationException('revocation signature is invalid');
    }
  }
}
