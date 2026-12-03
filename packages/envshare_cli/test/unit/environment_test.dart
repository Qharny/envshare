import 'package:envshare_cli/envshare_cli.dart';
import 'package:http/testing.dart';
import 'package:http/http.dart' as http;
import 'package:test/test.dart';

import 'support.dart';

CliEnvironment envWith(Map<String, String> vars,
        {bool windows = false, bool interactive = true}) =>
    CliEnvironment(
      vars: vars,
      cwd: '/work/project',
      out: StringBuffer(),
      err: StringBuffer(),
      terminal: FakeTerminal(interactive: interactive),
      httpClient: MockClient((_) async => http.Response('', 500)),
      github: FakeGithub(),
      ssh: SshKeygen(),
      isWindows: windows,
    );

void main() {
  group('config directory', () {
    test('ENVSHARE_HOME wins', () {
      expect(envWith({'ENVSHARE_HOME': '/x', 'HOME': '/h'}).configDir, '/x');
    });
    test('XDG_CONFIG_HOME, then ~/.config', () {
      expect(envWith({'XDG_CONFIG_HOME': '/xdg', 'HOME': '/h'}).configDir,
          '/xdg/envshare');
      expect(envWith({'HOME': '/h'}).configDir, '/h/.config/envshare');
    });
    test('an empty ENVSHARE_HOME or XDG_CONFIG_HOME is ignored', () {
      expect(
          envWith({'ENVSHARE_HOME': '', 'XDG_CONFIG_HOME': '', 'HOME': '/h'})
              .configDir,
          '/h/.config/envshare');
    });
    test('Windows uses APPDATA', () {
      final dir =
          envWith({'APPDATA': r'C:\Users\k\AppData\Roaming'}, windows: true)
              .configDir;
      expect(dir, endsWith('envshare'));
      expect(dir, contains('Roaming'));
    });
  });

  group('paths', () {
    final env = envWith({'HOME': '/home/kofi'});
    test('~/ expands to the home directory', () {
      expect(env.resolve('~/.ssh/id_ed25519'), '/home/kofi/.ssh/id_ed25519');
    });
    test('relative paths are against the working directory', () {
      expect(env.resolve('.env'), '/work/project/.env');
      expect(env.resolve('../other/.env'), '/work/other/.env');
    });
    test('absolute paths stay', () {
      expect(env.resolve('/etc/hosts'), '/etc/hosts');
    });
  });

  group('agent mode', () {
    test('off for a person at a terminal', () {
      expect(envWith({}).agentMode, isFalse);
    });
    test('on without a terminal', () {
      expect(envWith({}, interactive: false).agentMode, isTrue);
    });
    test('ENVSHARE_AGENT=1 forces it on', () {
      expect(envWith({'ENVSHARE_AGENT': '1'}).agentMode, isTrue);
      expect(envWith({'ENVSHARE_AGENT': '0'}).agentMode, isFalse);
    });
  });

  test('now() is UTC from the injected clock', () {
    final env = CliEnvironment(
      vars: const {},
      cwd: '/',
      out: StringBuffer(),
      err: StringBuffer(),
      terminal: FakeTerminal(interactive: false),
      httpClient: MockClient((_) async => http.Response('', 500)),
      github: FakeGithub(),
      ssh: SshKeygen(),
      clock: () => DateTime.parse('2026-12-03T10:00:00+02:00'),
    );
    expect(env.now().isUtc, isTrue);
    expect(env.now().hour, 8);
  });
}
