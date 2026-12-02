/// Base class for every error envshare_core throws on purpose.
///
/// The CLI maps these to exit codes (see the design doc): verification
/// problems exit 3, expired or missing messages exit 5, everything else that
/// is the user's input exits 2.
sealed class EnvshareException implements Exception {
  const EnvshareException(this.message);

  final String message;

  @override
  String toString() => '$runtimeType: $message';
}

/// Input that does not follow the protocol: bad JSON, a wrong field type,
/// non-canonical base64, an unknown version, a malformed statement.
final class EnvshareFormatException extends EnvshareException {
  const EnvshareFormatException(super.message);
}

/// A signature, fingerprint or identity check failed. Treat as an attack.
final class VerificationException extends EnvshareException {
  const VerificationException(super.message);
}

/// Authenticated decryption failed: wrong key, or the ciphertext or its
/// associated data were changed.
final class DecryptionException extends EnvshareException {
  const DecryptionException(super.message);
}

/// The message is past its expiry time.
final class ExpiredException extends EnvshareException {
  const ExpiredException(super.message);
}

/// The envelope has no entry for this device.
final class NotARecipientException extends EnvshareException {
  const NotARecipientException(super.message);
}

/// The sender tried to build something the protocol does not allow, such as
/// an envelope over the size limit or an expiry beyond the maximum.
final class LimitException extends EnvshareException {
  const LimitException(super.message);
}
