import 'package:envshare_core/envshare_core.dart';
import 'package:envshare_core/src/crypto/padding.dart';
import 'package:envshare_core/src/encoding.dart';
import 'package:test/test.dart';

void main() {
  group('canonical JSON', () {
    test('sorted keys, no whitespace, minimal escapes', () {
      expect(
        canonicalJson({
          'b': [1, true, null],
          'a': {'z': 'x', 'y': '"\\\n\t\u0001/é\u{1F44B}'},
        }),
        r'{"a":{"y":"\"\\\n\t\u0001/é'
        '\u{1F44B}'
        r'","z":"x"},"b":[1,true,null]}',
      );
    });

    test('rejects floats and unsafe integers', () {
      expect(() => canonicalJson(1.5), throwsArgumentError);
      expect(() => canonicalJson(1 << 60), throwsArgumentError);
    });
  });

  group('base64', () {
    test('strict decoding', () {
      expect(b64Decode('AAEC', field: 'f'), [0, 1, 2]);
      for (final bad in ['AAE', 'AAF=', '-_8=', 'AA==AA==', '!!!!']) {
        expect(() => b64Decode(bad, field: 'f'),
            throwsA(isA<EnvshareFormatException>()),
            reason: bad);
      }
      expect(() => b64Decode('AAEC', field: 'f', length: 4),
          throwsA(isA<EnvshareFormatException>()));
    });
  });

  group('timestamps', () {
    test('format and strict parse', () {
      final t = DateTime.utc(2026, 12, 2, 7, 10);
      expect(formatTimestamp(t), '2026-12-02T07:10:00Z');
      expect(parseTimestamp('2026-12-02T07:10:00Z', field: 't'), t);
      for (final bad in [
        '2026-12-02T07:10:00',
        '2026-12-02T07:10:00.000Z',
        '2026-12-02T07:10:00+00:00',
        '2026-13-02T07:10:00Z',
        '2026-02-30T07:10:00Z',
      ]) {
        expect(() => parseTimestamp(bad, field: 't'),
            throwsA(isA<EnvshareFormatException>()),
            reason: bad);
      }
    });
  });

  group('ULID', () {
    test('format and time ordering', () {
      final a = newUlid(DateTime.utc(2026, 12, 2));
      final b = newUlid(DateTime.utc(2026, 12, 3));
      expect(isUlid(a), isTrue);
      expect(a.compareTo(b), lessThan(0));
    });

    test('known value', () {
      // Matches tool/reference_envelope.py.
      expect(
        newUlid(DateTime.utc(2026, 12, 2, 7, 10),
            randomness: List.filled(10, 0x91)),
        '01M8TSDEA0J68S34CHJ68S34CH',
      );
    });
  });

  group('padding', () {
    test('pads to the next block, always adding at least one byte', () {
      expect(pad([]).length, 256);
      expect(pad(List.filled(255, 1)).length, 256);
      expect(pad(List.filled(256, 1)).length, 512);
      for (final n in [0, 1, 255, 256, 1000]) {
        final data = List.filled(n, 0x80);
        expect(unpad(pad(data)), data);
      }
    });

    test('rejects malformed padding', () {
      expect(() => unpad(List.filled(256, 0)),
          throwsA(isA<EnvshareFormatException>()));
      expect(() => unpad([0x80]), throwsA(isA<EnvshareFormatException>()));
      expect(() => unpad(List.filled(512, 0)..[100] = 0x80),
          throwsA(isA<EnvshareFormatException>()));
    });
  });

  group('payload', () {
    test('rejects invalid names, duplicates and NUL', () {
      for (final entries in [
        [('1A', 'x')],
        [('A', 'x'), ('A', 'y')],
        [('A', 'x\u0000')],
      ]) {
        expect(() => Payload.dotenv(entries),
            throwsA(isA<EnvshareFormatException>()));
      }
    });

    test('decode rejects unknown kinds and fields', () {
      expect(() => Payload.decode('{"kind":"file","entries":[]}'.codeUnits),
          throwsA(isA<EnvshareFormatException>()));
      expect(
          () =>
              Payload.decode('{"kind":"dotenv","entries":[],"x":1}'.codeUnits),
          throwsA(isA<EnvshareFormatException>()));
      expect(
          () => Payload.decode('{"kind":"dotenv","entries":[["A"]]}'.codeUnits),
          throwsA(isA<EnvshareFormatException>()));
    });
  });
}
