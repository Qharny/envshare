import 'dart:convert';

import 'environment.dart';

/// Human and machine output.
///
/// In `--json` mode, stdout carries exactly one JSON document and every human
/// line goes to stderr. Secret values never pass through here unless a
/// command was asked for them with `--stdout` or `--reveal`.
class Ui {
  Ui(this.env, {required this.json, required this.verbose});

  final CliEnvironment env;
  final bool json;
  final bool verbose;

  StringSink get _human => json ? env.err : env.out;

  String _c(String code, String s) => env.colors ? '\x1B[${code}m$s\x1B[0m' : s;
  String bold(String s) => _c('1', s);
  String dim(String s) => _c('2', s);
  String green(String s) => _c('32', s);
  String yellow(String s) => _c('33', s);
  String red(String s) => _c('31', s);

  void line([String s = '']) => _human.writeln(s);
  void success(String s) => _human.writeln('${green('✓')} $s');
  void warn(String s) => env.err.writeln('${yellow('!')} $s');
  void danger(String s) => env.err.writeln(red('✗ $s'));
  void detail(String s) {
    if (verbose) env.err.writeln(dim(s));
  }

  void emitJson(Object? value) =>
      env.out.writeln(const JsonEncoder.withIndent('  ').convert(value));
}
