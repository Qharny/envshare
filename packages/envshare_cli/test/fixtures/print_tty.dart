import 'package:envshare_cli/src/tty.dart';

void main() => print('stdin_is_terminal=${isTerminal(0)}');
