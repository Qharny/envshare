import 'dart:collection';
import 'dart:io';

import 'package:envshare_cli/envshare_cli.dart';
import 'package:envshare_core/envshare_core.dart';
import 'package:http/http.dart' as http;
import 'package:path/path.dart' as p;

import 'fake_relay.dart';

/// GitHub's `.keys` endpoint, served from memory.
class FakeGithub implements GithubKeySource {
  final keys = <String, String>{};

  @override
  Future<List<SshPublicKey>> keysFor(String username) async {
    final body = keys[normalizeGithubUsername(username)];
    if (body == null) {
      throw CliException.notFound('GitHub user "$username" does not exist.');
    }
    return parseGithubKeys(body);
  }
}

class FakeTerminal implements Terminal {
  FakeTerminal({required this.interactive, List<String> answers = const []})
      : answers = Queue.of(answers);

  @override
  final bool interactive;
  final Queue<String> answers;
  final prompts = <String>[];

  @override
  String? prompt(String question) {
    prompts.add(question);
    return answers.isEmpty ? null : answers.removeFirst();
  }

  @override
  String? promptSecret(String question) => prompt(question);
}

/// Runs key agents inside the test process instead of detaching one.
class InProcessKeyAgents implements KeyAgentLauncher {
  final servers = <KeyAgentServer>[];

  @override
  Future<void> launch(
          String socketPath, DeviceKeyPair keys, Duration ttl) async =>
      servers.add(await KeyAgentServer.start(socketPath, keys, ttl));

  Future<void> stopAll() async {
    for (final s in servers) {
      await s.stop();
    }
  }
}

class CliResult {
  CliResult(this.code, this.out, this.err, this.prompts);
  final int code;
  final String out;
  final String err;
  final List<String> prompts;

  @override
  String toString() => 'exit $code\n--- stdout\n$out--- stderr\n$err';
}

/// A relay, a fake GitHub and any number of people, each with their own
/// home directory, SSH key and envshare config.
class World {
  World._(this.root, this._fake, this.relayUrl, this._closeRelay, this.github);

  /// A world around the in-memory [FakeRelay], which can be told to misbehave.
  static Future<World> create() async {
    final root = await Directory.systemTemp.createTemp('envshare-cli-test-');
    final relay = FakeRelay(clock: DateTime.now);
    await relay.start();
    return World._(root, relay, relay.url, relay.close, FakeGithub());
  }

  /// A world around a relay served from [handler]. [start] gets the fake
  /// GitHub so the relay can check attestations against the same keys.
  static Future<World> withRelay(
    Future<(Uri, Future<void> Function())> Function(FakeGithub github) start,
  ) async {
    final root = await Directory.systemTemp.createTemp('envshare-cli-test-');
    final github = FakeGithub();
    final (url, close) = await start(github);
    return World._(root, null, url, close, github);
  }

  final Directory root;
  final FakeRelay? _fake;
  final Uri relayUrl;
  final Future<void> Function() _closeRelay;

  /// The fake relay; only for worlds made with [create].
  FakeRelay get relay => _fake ?? (throw StateError('not a fake relay'));
  final FakeGithub github;
  final keyAgents = InProcessKeyAgents();
  final _http = http.Client();
  var _n = 0;

  Future<void> dispose() async {
    await keyAgents.stopAll();
    _http.close();
    await _closeRelay();
    await root.delete(recursive: true);
  }

  /// A person with a fresh SSH key. With [onGithub], the public key is
  /// published at `github.com/<user>.keys`; without, they have no SSH keys
  /// there at all.
  Future<Person> person(String github, {bool onGithub = true}) async {
    final home = Directory(p.join(root.path, '${github}_${_n++}'));
    await Directory(p.join(home.path, '.ssh')).create(recursive: true);
    await Directory(p.join(home.path, 'project')).create();
    final key = p.join(home.path, '.ssh', 'id_ed25519');
    final r = await Process.run('ssh-keygen',
        ['-q', '-t', 'ed25519', '-N', '', '-C', github, '-f', key]);
    if (r.exitCode != 0) throw StateError('ssh-keygen failed: ${r.stderr}');
    final pub = File('$key.pub').readAsStringSync();
    if (onGithub) {
      this.github.keys[github] = '${this.github.keys[github] ?? ''}$pub';
    } else {
      this.github.keys.putIfAbsent(github, () => '');
    }
    return Person(this, github, home.path, key);
  }

  CliEnvironment environment(
    Person who, {
    required Terminal terminal,
    required StringBuffer out,
    required StringBuffer err,
    Map<String, String> vars = const {},
  }) =>
      CliEnvironment(
        vars: {
          'HOME': who.home,
          'ENVSHARE_RELAY': relayUrl.toString(),
          'PATH': Platform.environment['PATH'] ?? '/usr/bin:/bin',
          ...vars,
        },
        cwd: who.project,
        out: out,
        err: err,
        terminal: terminal,
        httpClient: _http,
        github: github,
        ssh: SshKeygen(),
        keyAgentLauncher: keyAgents,
      );
}

class Person {
  Person(this.world, this.github, this.home, this.sshKey);

  final World world;
  final String github;
  final String home;
  final String sshKey;

  String get project => p.join(home, 'project');
  String get configDir => p.join(home, '.config', 'envshare');

  /// Runs `envshare <args>`. Without [tty] this is agent mode, as for any
  /// command run without a terminal.
  Future<CliResult> run(
    List<String> args, {
    bool tty = false,
    List<String> answers = const [],
    Map<String, String> vars = const {},
  }) async {
    final out = StringBuffer();
    final err = StringBuffer();
    final terminal = FakeTerminal(interactive: tty, answers: answers);
    final code = await runCli(
      args,
      world.environment(this,
          terminal: terminal, out: out, err: err, vars: vars),
    );
    return CliResult(code, out.toString(), err.toString(), terminal.prompts);
  }

  /// `envshare send <args>` as a person at a terminal, who may send to
  /// someone for the first time. Agents (no terminal) hit the new-recipient
  /// guard; pass `tty: false` to test that.
  Future<CliResult> send(
    List<String> args, {
    bool tty = true,
    List<String> answers = const [],
    Map<String, String> vars = const {},
  }) =>
      run(['send', ...args], tty: tty, answers: answers, vars: vars);

  Future<Person> init({String? device}) async {
    final r = await run([
      'init',
      '--github',
      github,
      '--device-name',
      device ?? 'laptop',
      '--no-passphrase',
    ]);
    if (r.code != 0) throw StateError('init failed for $github:\n$r');
    return this;
  }

  void writeFile(String name, String contents) =>
      File(p.join(project, name)).writeAsStringSync(contents);

  String readFile(String name) =>
      File(p.join(project, name)).readAsStringSync();

  bool exists(String name) => File(p.join(project, name)).existsSync();
}

extension InitPerson on Future<Person> {
  Future<Person> init({String? device}) async =>
      (await this).init(device: device);
}
