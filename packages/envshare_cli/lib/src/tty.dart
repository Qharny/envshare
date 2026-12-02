import 'dart:ffi';
import 'dart:io';

/// Whether file descriptor [fd] is a terminal.
///
/// Dart's `stdin.hasTerminal` cannot be used for this: on Linux it is true
/// for `/dev/null` (any character device), which is exactly how agents and
/// scripts often run commands, and false for some real pseudo-terminals.
/// On POSIX this asks libc's `isatty(3)`; on Windows Dart's check uses the
/// console API and is correct.
bool isTerminal(int fd) {
  if (Platform.isWindows) {
    return switch (fd) {
      0 => stdin.hasTerminal,
      1 => stdout.hasTerminal,
      _ => stderr.hasTerminal,
    };
  }
  try {
    return _isatty(fd) == 1;
  } on Object {
    return false; // unknown: assume no person is there
  }
}

final _isatty = DynamicLibrary.process()
    .lookupFunction<Int32 Function(Int32), int Function(int)>('isatty');
