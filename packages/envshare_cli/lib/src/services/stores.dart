import 'dart:collection';
import 'dart:convert';
import 'dart:io';
import 'dart:math';

import 'package:envshare_core/envshare_core.dart';
import 'package:path/path.dart' as p;

import '../environment.dart';
import '../exit_codes.dart';
import '../util.dart';
import 'key_agent.dart';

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

  /// Keys for protocol operations: the private keys if there is no
  /// passphrase, else the key agent if `envshare unlock` is active, else the
  /// passphrase from the terminal. In agent mode a locked identity is a
  /// "needs a human" stop: an agent must never handle the passphrase.
  Future<DeviceKeys> unlock(StoredIdentity id) async {
    if (!id.needsPassphrase) return _open(id, null);
    final socket = env.keyAgentLocation.find();
    final agent = socket == null
        ? null
        : await KeyAgentClient(socket).keysFor(id.publicKeys);
    if (agent != null) return agent;
    if (env.agentMode) {
      throw CliException.needsHuman(
        'Your envshare identity is locked, and passphrases are never typed '
        'through an agent or script.',
        command: 'envshare unlock',
      );
    }
    return unlockFull(id);
  }

  /// The private keys themselves, asking for the passphrase if needed. For
  /// operations the key agent refuses on purpose: changing trust pins,
  /// revoking devices and starting the agent.
  Future<DeviceKeyPair> unlockFull(StoredIdentity id) async {
    if (!id.needsPassphrase) return _open(id, null);
    if (env.agentMode) {
      throw CliException.needsHuman(
        'This needs your passphrase, which is never typed through an agent '
        'or script.',
        command: 'the same envshare command',
      );
    }
    for (var attempt = 1;; attempt++) {
      final passphrase = env.terminal.promptSecret('envshare passphrase: ');
      if (passphrase == null) {
        throw CliException.usage('No passphrase given.');
      }
      try {
        return await _open(id, passphrase);
      } on DecryptionException {
        if (attempt == 3) throw CliException.usage('Wrong passphrase.');
        env.err.writeln('Wrong passphrase, try again.');
      }
    }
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
// Signed local files
// ---------------------------------------------------------------------------

/// Whether [file] (a decoded JSON object with a `sig` field) carries a valid
/// signature by [ed25519Public] over the rest of its content. A missing or
/// malformed `sig` is simply invalid.
Future<bool> _verifySigned(
  Map<String, Object?> file,
  List<int> ed25519Public,
  String context,
) async {
  final sig = file['sig'];
  if (sig is! String) return false;
  final List<int> signature;
  try {
    signature = base64.decode(sig);
  } on FormatException {
    return false;
  }
  final body = {...file}..remove('sig');
  return verifyWithContext(
    ed25519Public,
    context,
    utf8.encode(canonicalJson(body)),
    signature,
  );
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
    final ok = await _verifySigned(
      j,
      identity.publicKeys.ed25519,
      SigningContext.knownKeys,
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

  var _dirty = false;

  /// Whether anything changed since loading.
  bool get dirty => _dirty;

  /// Replaces everything pinned for [github] with [devices].
  void pinAll(String github, Map<String, PinnedDevice> devices) {
    final before = _users[github] ?? const {};
    final same = before.length == devices.length &&
        devices.entries.every((e) =>
            before[e.key] != null && before[e.key]!.keys.sameAs(e.value.keys));
    if (!same) _dirty = true;
    _users[github] = Map.of(devices);
  }

  void pin(String github, String deviceId, PinnedDevice device) {
    _dirty = true;
    (_users[github] ??= {})[deviceId] = device;
  }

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
// teams.json
// ---------------------------------------------------------------------------

/// `teams.json`: named groups of GitHub users, so `send --to team:backend`
/// reaches everyone in one go. Teams exist only on this device; the relay
/// never sees them. Like `known_keys.json`, the file is signed by this
/// device's own key, because a team decides who receives secrets: an edit
/// made outside envshare (by malware, or an agent writing files) is caught
/// at the next send.
class Teams {
  Teams._(this._path, this._teams, this._loaded);

  final String _path;
  final SplayTreeMap<String, SplayTreeSet<String>> _teams;

  /// The file as it was when loaded (null if there was none), so [save] can
  /// tell whether another `envshare team` command changed it meanwhile.
  final String? _loaded;

  /// Prefix that marks a team in `--to`.
  static const prefix = 'team:';

  static final _name = RegExp(r'^[a-z0-9][a-z0-9._-]{0,38}$');

  /// Lowercases [name] and checks it: letters, digits, `.`, `_` and `-`,
  /// starting with a letter or digit, at most 39 characters.
  static String normalizeName(String name) {
    final n = name.trim().toLowerCase();
    if (!_name.hasMatch(n)) {
      throw CliException.usage(
        '"$name" is not a valid team name.',
        hint: 'Use letters, digits, ".", "_" and "-", up to 39 characters.',
      );
    }
    return n;
  }

  static Future<Teams> load(CliEnvironment env, StoredIdentity identity) async {
    final path = p.join(env.configDir, 'teams.json');
    final teams = SplayTreeMap<String, SplayTreeSet<String>>();
    final f = File(path);
    if (!f.existsSync()) return Teams._(path, teams, null);
    final text = await f.readAsString();
    final Map<String, Object?> j;
    try {
      j = jsonDecode(text) as Map<String, Object?>;
    } on Object {
      throw CliException.verification('teams.json is damaged.');
    }
    final ok = await _verifySigned(
      j,
      identity.publicKeys.ed25519,
      SigningContext.teams,
    );
    if (!ok) {
      throw CliException.verification(
        'teams.json was changed outside envshare, so its teams cannot be '
        'trusted.',
        hint: 'If you did not edit it, someone may be trying to add a '
            'recipient. Check the file, then delete it and recreate your '
            'teams with `envshare team add`.',
      );
    }
    try {
      for (final t in (j['teams'] as Map<String, Object?>).entries) {
        teams[t.key] = SplayTreeSet.of((t.value as List).cast<String>());
      }
    } on TypeError {
      throw CliException.verification('teams.json is damaged.');
    }
    return Teams._(path, teams, text);
  }

  /// Every team, sorted, with its members sorted.
  Map<String, List<String>> get all => {
        for (final t in _teams.entries) t.key: t.value.toList(),
      };

  bool get isEmpty => _teams.isEmpty;

  /// Members of [name], or null if there is no such team.
  List<String>? members(String name) => _teams[name]?.toList();

  /// Adds [users] to [name], creating the team. Returns the users that
  /// were not members yet.
  List<String> add(String name, Iterable<String> users) {
    final team = _teams.putIfAbsent(name, SplayTreeSet.new);
    return [
      for (final u in users)
        if (team.add(u)) u
    ];
  }

  /// Removes [users] from [name]; a team left empty is deleted. Returns the
  /// users that were members.
  List<String> remove(String name, Iterable<String> users) {
    final team = _teams[name];
    if (team == null) return const [];
    final removed = [
      for (final u in users)
        if (team.remove(u)) u
    ];
    if (team.isEmpty) _teams.remove(name);
    return removed;
  }

  /// Deletes [name]. Returns false if there was no such team.
  bool delete(String name) => _teams.remove(name) != null;

  /// Signs and writes the teams. Refuses if `teams.json` changed since it
  /// was loaded: a command that waited for a passphrase or for GitHub must
  /// not write back a stale copy and undo another command's change (such as
  /// putting back someone who was just removed).
  Future<void> save(DeviceKeyPair keys) async {
    final body = {
      'v': 1,
      'teams': {for (final t in _teams.entries) t.key: t.value.toList()},
    };
    final sig = await signWithContext(
      keys,
      SigningContext.teams,
      utf8.encode(canonicalJson(body)),
    );
    // The check and the write happen under a lock on a separate file
    // (teams.json itself is replaced by a rename), so two commands cannot
    // both pass the check before either writes.
    await _withLock('$_path.lock', () async {
      final f = File(_path);
      final now = f.existsSync() ? await f.readAsString() : null;
      if (now != _loaded) {
        throw CliException.usage(
          'teams.json changed while this command ran, probably from another '
          '`envshare team` command. Nothing was saved.',
          hint: 'Check `envshare team list`, then run the command again.',
        );
      }
      await writePrivateFile(
        _path,
        const JsonEncoder.withIndent('  ')
            .convert({...body, 'sig': base64.encode(sig)}),
      );
    });
  }

  /// How long [save] waits for another envshare process to finish saving.
  static const lockTimeout = Duration(seconds: 10);

  static Future<T> _withLock<T>(
    String path,
    Future<T> Function() action,
  ) async {
    await File(path).parent.create(recursive: true);
    final raf = await File(path).open(mode: FileMode.append);
    try {
      final deadline = DateTime.now().add(lockTimeout);
      while (true) {
        try {
          await raf.lock(FileLock.exclusive);
          break;
        } on FileSystemException {
          if (DateTime.now().isAfter(deadline)) {
            throw CliException.usage(
              'Another envshare command is still saving teams.json. '
              'Nothing was saved.',
              hint: 'Try again in a moment.',
            );
          }
          await Future<void>.delayed(const Duration(milliseconds: 50));
        }
      }
      try {
        return await action();
      } finally {
        await raf.unlock();
      }
    } finally {
      await raf.close();
    }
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

// ---------------------------------------------------------------------------
// approvals.json
// ---------------------------------------------------------------------------

/// Sends that the new-recipient guard stopped in agent mode, waiting for the
/// user to run `envshare approve <id>` in their own terminal. A record is
/// only a request: `approve` resolves everyone again and shows the person
/// what they are approving. Records expire after an hour.
class PendingApprovals {
  PendingApprovals(this.env) : path = p.join(env.configDir, 'approvals.json');

  final CliEnvironment env;
  final String path;
  static const ttl = Duration(hours: 1);

  Map<String, Map<String, Object?>> _read() {
    final f = File(path);
    if (!f.existsSync()) return {};
    final Object? j;
    try {
      j = jsonDecode(f.readAsStringSync());
    } on FormatException {
      return {};
    }
    if (j is! Map<String, Object?>) return {};
    final now = env.now();
    return {
      for (final e in j.entries)
        if (e.value is Map<String, Object?> &&
            now.difference(DateTime.parse(
                    (e.value as Map<String, Object?>)['created'] as String)) <
                ttl)
          e.key: e.value as Map<String, Object?>,
    };
  }

  Future<void> _write(Map<String, Map<String, Object?>> all) async {
    await Directory(env.configDir).create(recursive: true);
    await writePrivateFile(
        path, const JsonEncoder.withIndent('  ').convert(all));
  }

  Map<String, Map<String, Object?>> list() => _read();

  Map<String, Object?>? get(String id) => _read()[id.toUpperCase()];

  Future<String> add({
    required String label,
    required List<String> users,
    required String reason,
  }) async {
    final id = Random.secure()
        .nextInt(1 << 32)
        .toRadixString(16)
        .padLeft(8, '0')
        .toUpperCase();
    final all = _read()
      ..[id] = {
        'created': env.now().toIso8601String(),
        'label': label,
        'users': users,
        'reason': reason,
      };
    await _write(all);
    return id;
  }

  Future<void> remove(String id) async {
    final all = _read()..remove(id.toUpperCase());
    await _write(all);
  }
}
