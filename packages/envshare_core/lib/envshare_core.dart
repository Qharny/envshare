/// Pure-Dart core of envshare: device keys, attestation statements, envelope
/// sealing and opening, relay request signing, the identity file format and
/// .env parsing.
///
/// No `dart:io`: the CLI, the relay and a future Flutter app all depend on
/// this package. The wire formats are specified in docs/PROTOCOL.md.
library;

export 'src/auth/request_auth.dart';
export 'src/crypto/keyfile.dart' show Argon2Params, KeyFile;
export 'src/crypto/primitives.dart' show sha256;
export 'src/crypto/keys.dart'
    show
        DeviceKeyPair,
        DeviceKeys,
        Fingerprint,
        PublicDeviceKeys,
        SigningContext,
        fingerprintLength,
        signWithContext,
        verifyWithContext;
export 'src/dotenv/diff.dart';
export 'src/dotenv/parser.dart';
export 'src/encoding.dart' show canonicalJson, formatTimestamp, parseTimestamp;
export 'src/envelope/envelope.dart';
export 'src/envelope/payload.dart';
export 'src/envelope/seal.dart'
    show OpenedEnvelope, RecipientDevice, openEnvelope, sealEnvelope;
export 'src/errors.dart';
export 'src/identity/attestation.dart';
export 'src/identity/github.dart';
export 'src/identity/revocation.dart';
