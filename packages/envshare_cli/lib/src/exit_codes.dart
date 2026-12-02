import 'package:envshare_core/envshare_core.dart';

/// Exit codes from the design doc. Scripts and the Agent Skill rely on them.
abstract final class ExitCode {
  static const ok = 0;
  static const usage = 2;
  static const verification = 3;
  static const network = 4;
  static const notFound = 5;

  /// "Needs a human": a confirmation or passphrase that only the user, in
  /// their own terminal, may give.
  static const needsHuman = 6;

  /// Anything unexpected.
  static const software = 70;
}

/// An error with a message for the user and an exit code.
class CliException implements Exception {
  const CliException(this.exitCode, this.message, {this.hint});

  factory CliException.usage(String message, {String? hint}) =>
      CliException(ExitCode.usage, message, hint: hint);
  factory CliException.verification(String message, {String? hint}) =>
      CliException(ExitCode.verification, message, hint: hint);
  factory CliException.network(String message, {String? hint}) =>
      CliException(ExitCode.network, message, hint: hint);
  factory CliException.notFound(String message, {String? hint}) =>
      CliException(ExitCode.notFound, message, hint: hint);

  /// [command] is what the user should run in their own terminal.
  factory CliException.needsHuman(String message, {String? command}) =>
      CliException(
        ExitCode.needsHuman,
        message,
        hint: command == null ? null : 'Run in your own terminal: $command',
      );

  final int exitCode;
  final String message;
  final String? hint;

  /// Maps envshare_core errors to exit codes.
  static CliException fromCore(EnvshareException e) => switch (e) {
        VerificationException() ||
        DecryptionException() =>
          CliException(ExitCode.verification, e.message),
        ExpiredException() ||
        NotARecipientException() =>
          CliException(ExitCode.notFound, e.message),
        EnvshareFormatException() ||
        LimitException() =>
          CliException(ExitCode.usage, e.message),
      };

  @override
  String toString() => message;
}
