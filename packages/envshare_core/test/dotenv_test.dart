import 'dart:math';

import 'package:envshare_core/envshare_core.dart';
import 'package:test/test.dart';

void main() {
  group('parse', () {
    test('common syntax', () {
      final doc = DotenvDocument.parse('''
# comment
APP_NAME=pocket-spend
export PORT=8080
SPACED = hello world   # trailing comment
HASH_IN_VALUE=abc#def
SINGLE='literal \\n \${NOT_EXPANDED} # not a comment'
DOUBLE="line1\\nline2 \\"q\\" \\\\ \\\$HOME"
EMPTY=
COMMENT_ONLY= # nothing here
URL=postgres://u:p@host:5432/db?sslmode=require

MULTI="-----BEGIN KEY-----
abc
-----END KEY-----"
AFTER=1
''');
      expect(doc.values, {
        'APP_NAME': 'pocket-spend',
        'PORT': '8080',
        'SPACED': 'hello world',
        'HASH_IN_VALUE': 'abc#def',
        'SINGLE': r'literal \n ${NOT_EXPANDED} # not a comment',
        'DOUBLE': 'line1\nline2 "q" \\ \$HOME',
        'EMPTY': '',
        'COMMENT_ONLY': '',
        'URL': 'postgres://u:p@host:5432/db?sslmode=require',
        'MULTI': '-----BEGIN KEY-----\nabc\n-----END KEY-----',
        'AFTER': '1',
      });
      expect(doc.hasErrors, isFalse);
      final multi = doc.lines.whereType<EntryLine>().singleWhere(
            (l) => l.key == 'MULTI',
          );
      expect(multi.lineNumber, 12);
      expect(multi.raw.split('\n'), hasLength(3));
    });

    test('CRLF files', () {
      expect(DotenvDocument.parse('A=1\r\nB="x"\r\n').values,
          {'A': '1', 'B': 'x'});
    });

    test('issues: errors and warnings, never values', () {
      final doc = DotenvDocument.parse('''
GOOD=supersecretvalue
not a line
1BAD=x
DUP=first
DUP=second
EMPTY=
TOKEN=changeme
KEY=<your key>
OPEN="never closed
NEXT=still parsed
''');
      final byLine = {for (final i in doc.issues) i.line: i};
      expect(byLine[2]!.severity, IssueSeverity.error);
      expect(byLine[3]!.message, contains('invalid variable name'));
      expect(byLine[5]!.message, contains('also set on line 4'));
      expect(byLine[6]!.message, contains('empty'));
      expect(byLine[7]!.message, contains('placeholder'));
      expect(byLine[8]!.message, contains('placeholder'));
      expect(byLine[9]!.message, contains('unterminated'));
      expect(doc.values['DUP'], 'second');
      expect(doc.values['NEXT'], 'still parsed');
      expect(doc.values.containsKey('OPEN'), isFalse);
      for (final i in doc.issues) {
        expect(i.message, isNot(contains('supersecretvalue')));
        expect(i.message, isNot(contains('second')));
      }
    });
  });

  group('serialize', () {
    test('chooses the plainest safe quoting', () {
      expect(serializeEntry('A', ''), 'A=');
      expect(serializeEntry('A', 'abc-123_x.y:z@h/p'), 'A=abc-123_x.y:z@h/p');
      expect(serializeEntry('A', r'has space $HOME'), r"A='has space $HOME'");
      expect(serializeEntry('A', "it's"), r'A="it' "'" r's"');
      expect(serializeEntry('A', 'a\nb'), r'A="a\nb"');
    });

    test('parse(serialize(v)) == v for random values', () {
      final rng = Random(42);
      const alphabet = 'aZ09 _-=#\$\'"\\\n\r\t{}()!*.,:;/@%^&~`|<>?é\u{1F44B}';
      final chars = alphabet.runes.toList();
      for (var n = 0; n < 2000; n++) {
        final v = String.fromCharCodes([
          for (var i = 0; i < rng.nextInt(24); i++)
            chars[rng.nextInt(chars.length)],
        ]);
        final parsed = DotenvDocument.parse(serializeEntry('K', v));
        expect(parsed.values['K'], v, reason: 'value ${v.codeUnits}');
        expect(parsed.hasErrors, isFalse);
      }
    });

    test('serializeDotenv writes one line per entry', () {
      expect(serializeDotenv([('A', '1'), ('B', 'two words')]),
          "A=1\nB='two words'\n");
    });
  });

  group('merge', () {
    const existing = '''
# Database
export DATABASE_URL=postgres://old
APP_NAME=pocket-spend   # keep this comment
LOCAL_ONLY=mine
''';

    test('rewrites changed, keeps unchanged and local, appends new', () {
      final merged = DotenvDocument.parse(existing).merge({
        'DATABASE_URL': 'postgres://new',
        'APP_NAME': 'pocket-spend',
        'STRIPE_KEY': 'sk_test_1',
      });
      expect(merged, '''
# Database
export DATABASE_URL=postgres://new
APP_NAME=pocket-spend   # keep this comment
LOCAL_ONLY=mine
STRIPE_KEY=sk_test_1
''');
    });

    test('merging into an empty file', () {
      expect(DotenvDocument.parse('').merge({'A': '1'}), 'A=1\n');
    });
  });

  group('diff and selection', () {
    test('key diff', () {
      final changes = diffKeys(
        {'DATABASE_URL': 'old', 'APP_NAME': 'x', 'LOCAL': 'y'},
        [('STRIPE_KEY', 'k'), ('DATABASE_URL', 'new'), ('APP_NAME', 'x')],
      );
      expect(changes.map((c) => c.toString()), [
        '+ STRIPE_KEY',
        '~ DATABASE_URL',
        '= APP_NAME',
        '- LOCAL',
      ]);
    });

    final entries = [('A', '1'), ('B', '2'), ('C', '3')];

    test('--only and --exclude', () {
      expect(
          selectEntries(entries, only: {'A', 'C'}), [('A', '1'), ('C', '3')]);
      expect(selectEntries(entries, exclude: {'B'}), [('A', '1'), ('C', '3')]);
      expect(selectEntries(entries, only: {'A', 'B'}, exclude: {'B'}),
          [('A', '1')]);
    });

    test('unknown names are an error, so typos cannot leak a secret', () {
      expect(() => selectEntries(entries, exclude: {'SECERT'}),
          throwsA(isA<EnvshareFormatException>()));
      expect(() => selectEntries(entries, only: {'X'}),
          throwsA(isA<EnvshareFormatException>()));
    });
  });
}
