import 'package:envshare_relay/envshare_relay.dart';
import 'package:test/test.dart';

void main() {
  test('defaults', () {
    final c = RelayConfig.fromEnvironment(const {});
    expect(c.port, 8080);
    expect(c.host, '0.0.0.0');
    expect(c.databaseUrl, isNull, reason: 'in-memory storage');
    expect(c.trustProxy, isFalse);
    expect(c.githubCheck, isTrue);
  });

  test('reads every setting', () {
    final c = RelayConfig.fromEnvironment(const {
      'PORT': '9000',
      'HOST': '127.0.0.1',
      'DATABASE_URL': 'postgresql://u:p@db/envshare',
      'TRUST_PROXY': 'yes',
      'GITHUB_CHECK': 'off',
    });
    expect(c.port, 9000);
    expect(c.host, '127.0.0.1');
    expect(c.databaseUrl, 'postgresql://u:p@db/envshare');
    expect(c.trustProxy, isTrue);
    expect(c.githubCheck, isFalse);
  });

  test('an empty DATABASE_URL means memory', () {
    expect(RelayConfig.fromEnvironment(const {'DATABASE_URL': ''}).databaseUrl,
        isNull);
  });

  for (final v in ['1', 'true', 'TRUE', ' on ', 'yes']) {
    test('"$v" is true', () {
      expect(
          RelayConfig.fromEnvironment({'TRUST_PROXY': v}).trustProxy, isTrue);
    });
  }

  for (final (name, value) in [
    ('PORT', 'eighty'),
    ('PORT', '0'),
    ('PORT', '70000'),
    ('TRUST_PROXY', 'maybe'),
    ('GITHUB_CHECK', '2'),
  ]) {
    test('$name=$value is refused', () {
      expect(() => RelayConfig.fromEnvironment({name: value}),
          throwsA(isA<FormatException>()));
    });
  }
}
