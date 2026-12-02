// Agent mode depends on knowing whether a person is at the keyboard. Dart's
// own stdin.hasTerminal says yes for /dev/null, which is how agents often
// run commands; this guards the replacement.
@TestOn('linux || mac-os')
library;

import 'dart:io';

import 'package:test/test.dart';

Future<String> runWithStdin(String redirect) async {
  final dart = Platform.resolvedExecutable;
  final r = await Process.run(
      'sh', ['-c', '$redirect "$dart" run test/fixtures/print_tty.dart']);
  return '${r.stdout}'.trim();
}

void main() {
  test('/dev/null is not a terminal', () async {
    expect(await runWithStdin('exec </dev/null;'), 'stdin_is_terminal=false');
  });

  test('a pipe is not a terminal', () async {
    expect(await runWithStdin('echo | '), 'stdin_is_terminal=false');
  });

  test('a pseudo-terminal is a terminal', () async {
    final dart = Platform.resolvedExecutable;
    final hasScript =
        (await Process.run('sh', ['-c', 'command -v script'])).exitCode == 0;
    if (!hasScript || !Platform.isLinux) {
      markTestSkipped('needs util-linux script');
      return;
    }
    final r = await Process.run('script',
        ['-qec', '"$dart" run test/fixtures/print_tty.dart', '/dev/null']);
    expect('${r.stdout}'.trim().replaceAll('\r', ''), 'stdin_is_terminal=true');
  });
}
