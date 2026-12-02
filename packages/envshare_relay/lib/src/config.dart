/// Relay settings, read from environment variables.
///
/// | Variable | Default | Meaning |
/// |---|---|---|
/// | `PORT` | `8080` | Port to listen on |
/// | `HOST` | `0.0.0.0` | Address to bind |
/// | `DATABASE_URL` | unset | `postgresql://user:pass@host:5432/db?sslmode=require`. Unset: in-memory storage (development only) |
/// | `TRUST_PROXY` | `false` | Take the client IP from `X-Forwarded-For`. Only behind your own reverse proxy |
/// | `GITHUB_CHECK` | `true` | Verify attestations against github.com at registration |
class RelayConfig {
  RelayConfig({
    required this.port,
    required this.host,
    required this.databaseUrl,
    required this.trustProxy,
    required this.githubCheck,
  });

  factory RelayConfig.fromEnvironment(Map<String, String> env) {
    bool flag(String name, bool fallback) {
      final v = env[name]?.trim().toLowerCase();
      if (v == null || v.isEmpty) return fallback;
      if (const {'1', 'true', 'yes', 'on'}.contains(v)) return true;
      if (const {'0', 'false', 'no', 'off'}.contains(v)) return false;
      throw FormatException('$name must be true or false, got "$v"');
    }

    final port = int.tryParse(env['PORT'] ?? '8080');
    if (port == null || port < 1 || port > 65535) {
      throw FormatException('PORT must be a port number, got "${env['PORT']}"');
    }
    final db = env['DATABASE_URL'];
    return RelayConfig(
      port: port,
      host: env['HOST'] ?? '0.0.0.0',
      databaseUrl: db == null || db.isEmpty ? null : db,
      trustProxy: flag('TRUST_PROXY', false),
      githubCheck: flag('GITHUB_CHECK', true),
    );
  }

  final int port;
  final String host;
  final String? databaseUrl;
  final bool trustProxy;
  final bool githubCheck;
}
