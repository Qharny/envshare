import 'package:envshare_core/envshare_core.dart';

/// Deterministic test devices; never use fixed keys outside tests.
Future<DeviceKeyPair> testDevice(int n) => DeviceKeyPair.fromSecrets(
      ed25519Seed: List.filled(32, n),
      x25519Private: List.filled(32, n + 1),
    );

final testNow = DateTime.utc(2026, 12, 2, 7, 10);

Payload samplePayload() => Payload.dotenv([
      ('APP_NAME', 'pocket-spend'),
      ('DATABASE_URL', 'postgres://u:p@db.example.com:5432/app'),
      ('STRIPE_KEY', 'sk_test_abc123'),
    ]);
