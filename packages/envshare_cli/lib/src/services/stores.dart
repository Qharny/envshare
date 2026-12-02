import 'dart:convert';
import 'dart:io';

import 'package:envshare_core/envshare_core.dart';
import 'package:path/path.dart' as p;

import '../environment.dart';
import '../exit_codes.dart';
import '../util.dart';

// ---------------------------------------------------------------------------
// config.json
// ---------------------------------------------------------------------------

/// `config.json`: relay URL and default expiry. Not secret.
class ConfigStore {
  ConfigStore(this.env) : path = p.join(env.configDir, 'config.json');

  final CliEnvironment env;
  final String path;

  static const keys = {'relay', 'expiry'};

  Map<String, String> read() {
    final f = File(path);
    if (!f.existsSync()) return {};
    final j = jsonDecode(f.readAsStringSync());
    if (j is! Map) throw CliException.usage('$path is not a JSON object.');
    return {for (final e in j.entries) '${e.key}': '${e.value}'};
  }

  Future<void> set(String key, String value) async {
    if (!keys.contains(key)) {
      throw CliException.usage(
        'Unknown setting "$key".',
        hint: 'Settings: ${keys.join(', ')}.',
      );
    }
    if (key == 'relay') {
      final uri = Uri.tryParse(value);
      final local =
          uri != null && (uri.host == 'localhost' || uri.host == '127.0.0.1');
      if (uri == null ||
          !(uri.scheme == 'https' || (uri.scheme == 'http' && local))) {
        throw CliException.usage(
          'The relay URL must use https:// (http:// only for localhost).',
        );
      }
    }
    if (key == 'expiry') parseDuration(value);
    final c = read()..[key] = value;
    await Directory(env.configDir).create(recursive: true);
    await File(path)
        .writeAsString(const JsonEncoder.withIndent('  ').convert(c));
  }
}

// ---------------------------------------------------------------------------
// identity.json
// ---------------------------------------------------------------------------

/// `identity.json`: who this device is, its attestation, and its private
/// keys sealed with the user's passphrase (see `KeyFile`).
class StoredIdentity {
  StoredIdentity({
    required this.github,
    required this.deviceName,
    required this.attestation,
    required this.keyFileText,
  });

  final String github;
  final String deviceName;
  final Attestation attestation;
  final String keyFileText;

  PublicDeviceKeys get publicKeys => attestation.statement.keys;

  Future<String> deviceId() async => (await publicKeys.fingerprint()).id;

  bool get needsPassphrase => KeyFile.needsPassphrase(keyFileText);

  Map<String, Object?> toJson() => {
        'v': 1,
        'github': github,
        'device_name': deviceName,
        'attestation': attestation.toJson(),
        'keys': jsonDecode(keyFileText),
      };

  static StoredIdentity fromJson(Map<String, Object?> j) {
    final att = j['attestation'];
    if (j['v'] != 1 || att is! Map<String, Object?>) {
      throw CliException.usage('identity.json has an unknown format.');
    }
    return StoredIdentity(
      github: j['github'] as String,
      deviceName: j['device_name'] as String,
      attestation: Attestation.fromJson(att),
      keyFileText: jsonEncode(j['keys']),
    );
  }
}

class IdentityStore {
  IdentityStore(this.env) : path = p.join(env.configDir, 'identity.json');

  final CliEnvironment env;
  final String path;

  bool get exists => File(path).existsSync();

  StoredIdentity load() {
    final f = File(path);
    if (!f.existsSync()) {
      throw CliException.usage(
        'This device has no envshare identity yet.',
        hint: 'Run `envshare init` first.',
      );
    }
    try {
      return StoredIdentity.fromJson(
        jsonDecode(f.readAsStringSync()) as Map<String, Object?>,
      );
    } on EnvshareException catch (e) {
      throw CliException.usage('identity.json is damaged: ${e.message}');
    } on TypeError {
      throw CliException.usage('identity.json is damaged.');
    }
  }

  Future<void> save(StoredIdentity id) async {
    await Directory(env.configDir).create(recursive: true);
    await restrictPermissions(env.configDir, directory: true);
    await writePrivateFile(
      path,
      const JsonEncoder.withIndent('  ').convert(id.toJson()),
    );
  }

  /// Decrypts the private keys, asking for the passphrase if needed. In agent
  /// mode a locked identity is a "needs a human" stop: the agent must never
  /// handle the passphrase.
  Future<DeviceKeyPair> unlock(StoredIdentity id) async {
    String? passphrase;
    if (id.needsPassphrase) {
      if (env.agentMode) {
        throw CliException.needsHuman(
          'Your envshare identity is passphrase-protected, and passphrases '
          'are never typed through an agent or script.',
          command: 'the same envshare command',
        );
      }
      for (var attempt = 1;; attempt++) {
        passphrase = env.terminal.promptSecret('envshare passphrase: ');
        if (passphrase == null) {
          throw CliException.usage('No passphrase given.');
        }
        try {
          return await _open(id, passphrase);
        } on DecryptionException {
          if (attempt == 3) {
            throw CliException.usage('Wrong passphrase.');
          }
          env.err.writeln('Wrong passphrase, try again.');
        }
      }
    }
    return _open(id, null);
  }

  Future<DeviceKeyPair> _open(StoredIdentity id, String? passphrase) async {
    final secret = await KeyFile.open(id.keyFileText, passphrase: passphrase);
    final keys = await DeviceKeyPair.fromJson(
      jsonDecode(utf8.decode(secret)) as Map<String, Object?>,
    );
    if (!keys.publicKeys.sameAs(id.publicKeys)) {
      throw CliException.verification(
        'identity.json is inconsistent: the private keys do not match the '
        'attested public keys.',
      );
    }
    return keys;
  }
}

// ---------------------------------------------------------------------------
// known_keys.json
// ---------------------------------------------------------------------------

enum PinSource { github, fingerprint }

class PinnedDevice {
  PinnedDevice({
    required this.name,
    required this.keys,
    required this.source,
    required this.pinned,
  });

  final String name;
  final PublicDeviceKeys keys;
  final PinSource source;
  final DateTime pinned;

  Map<String, Object?> toJson() => {
        'name': name,
        'ed25519': base64.encode(keys.ed25519),
        'x25519': base64.encode(keys.x25519),
        'source': source.name,
        'pinned': formatTimestamp(pinned),
      };

  static PinnedDevice fromJson(Map<String, Object?> j) => PinnedDevice(
        name: j['name'] as String,
        keys: PublicDeviceKeys(
          ed25519: base64.decode(j['ed25519'] as String),
          x25519: base64.decode(j['x25519'] as String),
        ),
        source: PinSource.values.byName(j['source'] as String),
        pinned: parseTimestamp(j['pinned'] as String, field: 'pinned'),
      );
}

/// `known_keys.json`: the device keys of people you have exchanged secrets
/// with, so a later change is noticed. The file is signed by this device's
/// own Ed25519 key, so edits made outside envshare are detected.
class KnownKeys {
  KnownKeys._(this._path, this._users);

  final String _path;
  final Map<String, Map<String, PinnedDevice>> _users;

  static Future<KnownKeys> load(
    CliEnvironment env,
    StoredIdentity identity,
  ) async {
    final path = p.join(env.configDir, 'known_keys.json');
    final f = File(path);
    if (!f.existsSync()) return KnownKeys._(path, {});
    final Map<String, Object?> j;
    try {
      j = jsonDecode(await f.readAsString()) as Map<String, Object?>;
    } on Object {
      throw CliException.verification('known_keys.json is damaged.');
    }
    final sig = j['sig'];
    final body = {...j}..remove('sig');
    final ok = sig is String &&
        await verifyWithContext(
          identity.publicKeys.ed25519,
          SigningContext.knownKeys,
          utf8.encode(canonicalJson(body)),
          base64.decode(sig),
        );
    if (!ok) {
      throw CliException.verification(
        'known_keys.json was changed outside envshare, so pinned keys '
        'cannot be trusted.',
        hint: 'If you did not edit it, treat this machine as compromised. '
            'Otherwise delete the file and re-confirm your contacts.',
      );
    }
    final users = <String, Map<String, PinnedDevice>>{};
    for (final u in (j['users'] as Map<String, Object?>).entries) {
      users[u.key] = {
        for (final d in (u.value as Map<String, Object?>).entries)
          d.key: PinnedDevice.fromJson(d.value as Map<String, Object?>),
      };
    }
    return KnownKeys._(path, users);
  }

  Map<String, PinnedDevice> devicesOf(String github) =>
      Map.unmodifiable(_users[github] ?? {});

  /// Replaces everything pinned for [github] with [devices].
  void pinAll(String github, Map<String, PinnedDevice> devices) =>
      _users[github] = Map.of(devices);

  void pin(String github, String deviceId, PinnedDevice device) =>
      (_users[github] ??= {})[deviceId] = device;

  Future<void> save(DeviceKeyPair keys) async {
    final body = {
      'v': 1,
      'users': {
        for (final u in _users.entries)
          u.key: {for (final d in u.value.entries) d.key: d.value.toJson()},
      },
    };
    final sig = await signWithContext(
      keys,
      SigningContext.knownKeys,
      utf8.encode(canonicalJson(body)),
    );
    await writePrivateFile(
      _path,
      const JsonEncoder.withIndent('  ')
          .convert({...body, 'sig': base64.encode(sig)}),
    );
  }
}

// ---------------------------------------------------------------------------
// seen.json
// ---------------------------------------------------------------------------

/// Message ids already opened on this device, kept until they expire, so a
/// replayed envelope is rejected (design doc, "Receiving", step 5).
class SeenMessages {
  SeenMessages(this.env) : path = p.join(env.configDir, 'seen.json');

  final CliEnvironment env;
  final String path;

  Map<String, String> _read() {
    final f = File(path);
    if (!f.existsSync()) return {};
    final j = jsonDecode(f.readAsStringSync());
    return j is Map
        ? {for (final e in j.entries) '${e.key}': '${e.value}'}
        : {};
  }

  bool contains(String id) => _read().containsKey(id);

  Future<void> add(String id, DateTime expires) async {
    final now = env.now();
    final m = _read()
      ..removeWhere(
        (_, exp) => parseTimestamp(exp, field: 'expires').isBefore(now),
      )
      ..[id] = formatTimestamp(expires);
    await writePrivateFile(path, jsonEncode(m));
  }
}
