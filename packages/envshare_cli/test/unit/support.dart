import 'dart:io';

import 'package:envshare_cli/envshare_cli.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';

import '../support/world.dart' show FakeGithub, FakeTerminal;

export '../support/world.dart' show FakeGithub, FakeTerminal;

/// A CliEnvironment over a temporary config directory, for unit tests.
CliEnvironment unitEnv(
  String dir, {
  Map<String, String> vars = const {},
  bool interactive = false,
  http.Client? httpClient,
  DateTime Function()? clock,
}) =>
    CliEnvironment(
      vars: {'ENVSHARE_HOME': dir, 'HOME': dir, ...vars},
      cwd: dir,
      out: StringBuffer(),
      err: StringBuffer(),
      terminal: FakeTerminal(interactive: interactive),
      httpClient: httpClient ?? MockClient((_) async => http.Response('', 500)),
      github: FakeGithub(),
      ssh: SshKeygen(),
      clock: clock,
    );

Future<Directory> tempDir() =>
    Directory.systemTemp.createTemp('envshare-unit-');
