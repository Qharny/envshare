import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:envshare_core/envshare_core.dart';
import 'package:path/path.dart' as p;

import '../exit_codes.dart';
import '../util.dart';

/// The key agent behind `envshare unlock`, in the spirit of ssh-agent.
///
/// The user unlocks their identity in their own terminal; a background
/// process then holds the private keys in memory until the time limit and
/// answers requests on a Unix socket that only this user can open. Commands
/// an AI agent runs can then send and receive without a passphrase, but:
///
/// * the private keys never leave the agent process (no file, no export);
/// * it only signs envelopes and relay requests, never `known_keys.json` or
///   revocations, so trust pins cannot be forged and devices cannot be
///   revoked through it;
/// * it stops at the time limit, or at `envshare lock`.
///
/// Protocol: one JSON object per line in each direction, one request per
/// connection.
///
/// ```text
/// {"op":"info"}              -> {"ed25519":b64,"x25519":b64,"expires":ts}
/// {"op":"sign","msg":b64}    -> {"sig":b64}       (allowed contexts only)
/// {"op":"agree","pub":b64}   -> {"shared":b64}
/// {"op":"lock"}              -> {"ok":true}, then the agent exits
/// anything else              -> {"error":"…"}
/// ```
abstract final class KeyAgentProtocol {
  static const maxTtl = Duration(hours: 12);
  static const defaultTtl = Duration(hours: 1);

  /// Signing contexts the agent accepts (see `SigningContext`).
  static final allowedContexts = [
    SigningContext.envelope,
    SigningContext.request,
  ];

  static bool allowedToSign(List<int> message) {
    for (final c in allowedContexts) {
      final prefix = utf8.encode('$c\n');
      if (message.length >= prefix.length &&
          bytesEqualPrefix(message, prefix)) {
        return true;
      }
    }
    return false;
  }

  static bool bytesEqualPrefix(List<int> a, List<int> prefix) {
    for (var i = 0; i < prefix.length; i++) {
      if (a[i] != prefix[i]) return false;
    }
    return true;
  }

  /// Unix sockets are not available to Dart on Windows.
  static bool get supported => !Platform.isWindows;

  /// Unix socket paths are limited to about 104 bytes on macOS.
  static bool fits(String path) => utf8.encode(path).length <= 100;
}

/// Where the key agent for one config directory listens.
///
/// Normally `<config>/agent.sock`. When that path is too long for a Unix
/// socket (macOS temp directories alone use most of the limit), the agent
/// listens in a fresh owner-only directory under /tmp (created by mkdtemp,
/// so its name cannot be predicted or pre-created by another user), and
/// `<config>/agent.sock.path` records where.
class KeyAgentLocation {
  KeyAgentLocation(this.configDir);

  final String configDir;

  String get _default => p.join(configDir, 'agent.sock');
  String get _pointer => p.join(configDir, 'agent.sock.path');

  /// The socket of a running agent, if one may be running.
  String? find() {
    final pointer = File(_pointer);
    if (pointer.existsSync()) {
      final path = pointer.readAsStringSync().trim();
      if (path.isNotEmpty) return path;
    }
    return FileSystemEntity.typeSync(_default) == FileSystemEntityType.notFound
        ? null
        : _default;
  }

  /// A socket path for a new agent.
  Future<String> allocate() async {
    final pointer = File(_pointer);
    if (pointer.existsSync()) await pointer.delete();
    if (KeyAgentProtocol.fits(_default)) return _default;
    final dir = await Directory('/tmp').createTemp('envshare-');
    final path = p.join(dir.path, 'agent.sock');
    await Directory(configDir).create(recursive: true);
    await writePrivateFile(_pointer, path);
    return path;
  }
}

class KeyAgentServer {
  KeyAgentServer._(this._server, this.path, this.expires);

  final ServerSocket _server;
  final String path;
  final DateTime expires;
  final _done = Completer<void>();
  Timer? _timer;

  /// Completes when the agent has stopped.
  Future<void> get done => _done.future;

  static Future<KeyAgentServer> start(
    String path,
    DeviceKeyPair keys,
    Duration ttl,
  ) async {
    if (!KeyAgentProtocol.fits(path)) {
      throw CliException.usage('The key agent socket path is too long: $path');
    }
    final stale = File(path);
    if (stale.existsSync() || Link(path).existsSync()) await stale.delete();
    final server = await ServerSocket.bind(
      InternetAddress(path, type: InternetAddressType.unix),
      0,
    );
    await restrictPermissions(path);
    final agent =
        KeyAgentServer._(server, path, DateTime.now().toUtc().add(ttl));
    agent._timer = Timer(ttl, agent.stop);
    server.listen((socket) => agent._serve(socket, keys));
    return agent;
  }

  var _stopping = false;

  Future<void> stop() async {
    // Set before any await: a `lock` request and the time limit (or a
    // shutdown) can call this concurrently.
    if (_stopping) return done;
    _stopping = true;
    _timer?.cancel();
    await _server.close();
    final f = File(path);
    if (f.existsSync()) await f.delete();
    // A private directory made by KeyAgentLocation.allocate: remove it too.
    final dir = Directory(p.dirname(path));
    if (p.dirname(dir.path) == '/tmp' &&
        p.basename(dir.path).startsWith('envshare-')) {
      try {
        await dir.delete();
      } on FileSystemException {
        // not empty or already gone
      }
    }
    _done.complete();
  }

  Future<void> _serve(Socket socket, DeviceKeyPair keys) async {
    try {
      final line = await utf8.decoder
          .bind(socket)
          .transform(const LineSplitter())
          .first
          .timeout(const Duration(seconds: 5));
      final reply = await _handle(line, keys);
      socket.writeln(jsonEncode(reply));
      await socket.flush();
    } on Object {
      // Malformed or abandoned request: just drop the connection.
    } finally {
      await socket.close();
    }
  }

  Future<Map<String, Object?>> _handle(String line, DeviceKeyPair keys) async {
    final Object? req;
    try {
      req = jsonDecode(line);
    } on FormatException {
      return {'error': 'not JSON'};
    }
    if (req is! Map<String, Object?>) return {'error': 'not an object'};
    switch (req['op']) {
      case 'info':
        return {
          'ed25519': base64.encode(keys.publicKeys.ed25519),
          'x25519': base64.encode(keys.publicKeys.x25519),
          'expires': formatTimestamp(expires),
        };
      case 'sign':
        final msg = base64.decode('${req['msg']}');
        if (!KeyAgentProtocol.allowedToSign(msg)) {
          return {
            'error': 'the key agent only signs envelopes and relay requests'
          };
        }
        return {'sig': base64.encode(await keys.signRaw(msg))};
      case 'agree':
        final pub = base64.decode('${req['pub']}');
        if (pub.length != 32) return {'error': 'bad public key'};
        try {
          return {'shared': base64.encode(await keys.agree(pub))};
        } on EnvshareException catch (e) {
          return {'error': e.message};
        }
      case 'lock':
        scheduleMicrotask(stop);
        return {'ok': true};
      default:
        return {'error': 'unknown op'};
    }
  }
}

/// Talks to a running key agent.
class KeyAgentClient {
  KeyAgentClient(this.path);

  final String path;

  Future<Map<String, Object?>> request(Map<String, Object?> req) async {
    final Socket socket;
    try {
      socket = await Socket.connect(
        InternetAddress(path, type: InternetAddressType.unix),
        0,
        timeout: const Duration(seconds: 2),
      );
    } on SocketException {
      throw const KeyAgentUnavailable();
    }
    try {
      socket.writeln(jsonEncode(req));
      await socket.flush();
      final line = await utf8.decoder
          .bind(socket)
          .transform(const LineSplitter())
          .first
          .timeout(const Duration(seconds: 10));
      final reply = jsonDecode(line) as Map<String, Object?>;
      final error = reply['error'];
      if (error != null) {
        throw CliException.verification('Key agent: $error');
      }
      return reply;
    } on StateError {
      throw const KeyAgentUnavailable();
    } finally {
      socket.destroy();
    }
  }

  /// The agent's keys if it is running and holds [expected]; otherwise null.
  Future<AgentKeys?> keysFor(PublicDeviceKeys expected) async {
    if (!KeyAgentProtocol.supported ||
        FileSystemEntity.typeSync(path) == FileSystemEntityType.notFound) {
      return null;
    }
    try {
      final info = await request({'op': 'info'});
      final keys = PublicDeviceKeys(
        ed25519: base64.decode(info['ed25519'] as String),
        x25519: base64.decode(info['x25519'] as String),
      );
      if (!keys.sameAs(expected)) return null;
      return AgentKeys(this, keys,
          parseTimestamp(info['expires'] as String, field: 'expires'));
    } on KeyAgentUnavailable {
      return null;
    }
  }

  /// Stops the agent. Returns false if none was running.
  Future<bool> lock() async {
    if (FileSystemEntity.typeSync(path) == FileSystemEntityType.notFound) {
      return false;
    }
    try {
      await request({'op': 'lock'});
      await _awaitCleanup();
      return true;
    } on KeyAgentUnavailable {
      // A socket file with nobody listening: clean it up.
      try {
        File(path).deleteSync();
      } on FileSystemException {
        // ignore
      }
      return false;
    }
  }

  /// The agent answers `lock` before it shuts down, so wait (briefly) until
  /// its socket, and the private /tmp directory it may live in, are gone:
  /// when `envshare lock` says "Locked.", nothing of the agent is left.
  Future<void> _awaitCleanup({
    Duration timeout = const Duration(seconds: 3),
  }) async {
    final dir = p.dirname(path);
    final privateDir =
        p.dirname(dir) == '/tmp' && p.basename(dir).startsWith('envshare-');
    bool gone() =>
        FileSystemEntity.typeSync(path) == FileSystemEntityType.notFound &&
        (!privateDir || !Directory(dir).existsSync());
    final deadline = DateTime.now().add(timeout);
    while (!gone() && DateTime.now().isBefore(deadline)) {
      await Future<void>.delayed(const Duration(milliseconds: 20));
    }
  }
}

class KeyAgentUnavailable implements Exception {
  const KeyAgentUnavailable();
}

/// [DeviceKeys] backed by the key agent: the private keys stay there.
class AgentKeys implements DeviceKeys {
  AgentKeys(this._client, this.publicKeys, this.expires);

  final KeyAgentClient _client;
  @override
  final PublicDeviceKeys publicKeys;
  final DateTime expires;

  @override
  Future<Fingerprint> fingerprint() => publicKeys.fingerprint();

  @override
  Future<Uint8List> signRaw(List<int> message) async {
    final r = await _call({'op': 'sign', 'msg': base64.encode(message)});
    return base64.decode(r['sig'] as String);
  }

  @override
  Future<Uint8List> agree(List<int> remotePublic) async {
    final r = await _call({'op': 'agree', 'pub': base64.encode(remotePublic)});
    return base64.decode(r['shared'] as String);
  }

  Future<Map<String, Object?>> _call(Map<String, Object?> req) async {
    try {
      return await _client.request(req);
    } on KeyAgentUnavailable {
      throw CliException.needsHuman(
        'The key agent stopped (time limit reached or locked).',
        command: 'envshare unlock',
      );
    }
  }
}

/// Starts a key agent that outlives this command.
abstract class KeyAgentLauncher {
  Future<void> launch(String socketPath, DeviceKeyPair keys, Duration ttl);
}

/// Runs `envshare __key-agent <socket> <seconds>` as a detached process and
/// hands it the keys over stdin, never through arguments, the environment or
/// a file.
class ProcessKeyAgentLauncher implements KeyAgentLauncher {
  @override
  Future<void> launch(
      String socketPath, DeviceKeyPair keys, Duration ttl) async {
    final script = Platform.script.toFilePath();
    final self = [
      Platform.resolvedExecutable,
      if (script.endsWith('.dart')) script, // `dart run` during development
    ];
    final proc = await Process.start(
      self.first,
      [...self.skip(1), keyAgentCommand, socketPath, '${ttl.inSeconds}'],
      mode: ProcessStartMode.detachedWithStdio,
    );
    proc.stdin.writeln(jsonEncode(keys.toJson()));
    await proc.stdin.flush();
    await proc.stdin.close();
    unawaited(proc.stdout.drain<void>());
    unawaited(proc.stderr.drain<void>());

    // Wait until it answers.
    final client = KeyAgentClient(socketPath);
    for (var i = 0; i < 50; i++) {
      if (await client.keysFor(keys.publicKeys) != null) return;
      await Future<void>.delayed(const Duration(milliseconds: 100));
    }
    throw CliException(ExitCode.software, 'The key agent did not start.');
  }
}

/// Hidden subcommand that turns this process into the key agent.
const keyAgentCommand = '__key-agent';

/// Entry point for [keyAgentCommand]: reads the keys from stdin, serves until
/// the time limit or `lock`, then exits.
Future<int> runKeyAgentProcess(List<String> args) async {
  if (args.length != 2) return ExitCode.usage;
  final seconds = int.tryParse(args[1]);
  if (seconds == null ||
      seconds <= 0 ||
      seconds > KeyAgentProtocol.maxTtl.inSeconds) {
    return ExitCode.usage;
  }
  final line = await utf8.decoder
      .bind(stdin)
      .transform(const LineSplitter())
      .first
      .timeout(const Duration(seconds: 10));
  final keys = await DeviceKeyPair.fromJson(
    jsonDecode(line) as Map<String, Object?>,
  );
  final server =
      await KeyAgentServer.start(args[0], keys, Duration(seconds: seconds));
  await server.done;
  return ExitCode.ok;
}
