import 'dart:convert';
import 'dart:io';

import 'package:http/http.dart' as http;
import 'package:path/path.dart' as p;

import 'services/github_keys.dart';
import 'services/ssh_keygen.dart';

/// Interactive input. Prompts go to stderr so that stdout stays clean for
/// `--json` and `--stdout`.
abstract class Terminal {
  /// True when both stdin and stdout are terminals, i.e. a person is typing.
  bool get interactive;

  /// Returns null at end of input.
  String? prompt(String question);

  /// Like [prompt] without echoing what is typed.
  String? promptSecret(String question);
}

class StdioTerminal implements Terminal {
  @override
  bool get interactive => stdin.hasTerminal && stdout.hasTerminal;

  @override
  String? prompt(String question) {
    stderr.write(question);
    return stdin.readLineSync(encoding: utf8);
  }

  @override
  String? promptSecret(String question) {
    stderr.write(question);
    final echo = stdin.echoMode;
    try {
      stdin.echoMode = false;
      return stdin.readLineSync(encoding: utf8);
    } finally {
      stdin.echoMode = echo;
      stderr.writeln();
    }
  }
}

/// Everything the commands touch outside the process, so tests can swap it.
class CliEnvironment {
  CliEnvironment({
    required this.vars,
    required this.cwd,
    required this.out,
    required this.err,
    required this.terminal,
    required this.httpClient,
    required this.github,
    required this.ssh,
    DateTime Function()? clock,
    this.colors = false,
    this.isWindows = false,
  }) : clock = clock ?? DateTime.now;

  factory CliEnvironment.system() {
    final client = http.Client();
    return CliEnvironment(
      vars: Platform.environment,
      cwd: Directory.current.path,
      out: stdout,
      err: stderr,
      terminal: StdioTerminal(),
      httpClient: client,
      github: HttpGithubKeys(client),
      ssh: SshKeygen(),
      colors: stdout.hasTerminal &&
          stdout.supportsAnsiEscapes &&
          !Platform.environment.containsKey('NO_COLOR'),
      isWindows: Platform.isWindows,
    );
  }

  final Map<String, String> vars;
  final String cwd;
  final StringSink out;
  final StringSink err;
  final Terminal terminal;
  final http.Client httpClient;
  final GithubKeySource github;
  final SshKeygen ssh;
  final DateTime Function() clock;
  final bool colors;
  final bool isWindows;

  DateTime now() => clock().toUtc();

  /// Agent mode (design doc, "Agent skill"): on when `ENVSHARE_AGENT=1` or
  /// when no person is at a terminal. Secret values are never printed, and
  /// confirmations cannot be given with `--yes`.
  bool get agentMode => vars['ENVSHARE_AGENT'] == '1' || !terminal.interactive;

  /// `ENVSHARE_HOME`, else `%APPDATA%\envshare` on Windows, else
  /// `$XDG_CONFIG_HOME/envshare` or `~/.config/envshare`.
  String get configDir {
    final override = vars['ENVSHARE_HOME'];
    if (override != null && override.isNotEmpty) return override;
    if (isWindows) {
      final appData = vars['APPDATA'] ??
          p.join(vars['USERPROFILE'] ?? '.', 'AppData', 'Roaming');
      return p.join(appData, 'envshare');
    }
    final xdg = vars['XDG_CONFIG_HOME'];
    if (xdg != null && xdg.isNotEmpty) return p.join(xdg, 'envshare');
    return p.join(vars['HOME'] ?? '.', '.config', 'envshare');
  }

  String get homeDir =>
      vars['HOME'] ?? vars['USERPROFILE'] ?? Directory.current.path;

  String resolve(String path) {
    if (path.startsWith('~/')) return p.join(homeDir, path.substring(2));
    return p.normalize(p.isAbsolute(path) ? path : p.join(cwd, path));
  }
}
