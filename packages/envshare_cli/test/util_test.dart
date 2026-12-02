import 'package:envshare_cli/envshare_cli.dart';
import 'package:envshare_cli/src/util.dart';
import 'package:test/test.dart';

void main() {
  test('parseDuration', () {
    expect(parseDuration('30m'), const Duration(minutes: 30));
    expect(parseDuration('4h'), const Duration(hours: 4));
    expect(parseDuration('7d'), const Duration(days: 7));
    expect(parseDuration('1h30m'), const Duration(minutes: 90));
    expect(parseDuration(' 2H '), const Duration(hours: 2));
    for (final bad in ['', '4', 'h', '4x', '1h 30m', '-1h', '4hours']) {
      expect(
        () => parseDuration(bad),
        throwsA(isA<CliException>()
            .having((e) => e.exitCode, 'exitCode', ExitCode.usage)),
        reason: bad,
      );
    }
  });

  test('formatDuration', () {
    expect(formatDuration(const Duration(hours: 4)), '4h');
    expect(formatDuration(const Duration(hours: 3, minutes: 59)), '3h 59m');
    expect(formatDuration(const Duration(days: 2, hours: 3)), '2d 3h');
    expect(formatDuration(const Duration(seconds: 42)), '42s');
    expect(formatDuration(const Duration(seconds: -1)), 'expired');
  });
}
