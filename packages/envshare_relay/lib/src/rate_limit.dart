/// A rate limit: at most [count] events per [window].
class Limit {
  const Limit(this.count, this.window);
  final int count;
  final Duration window;
}

class RateLimits {
  const RateLimits({
    this.sendsPerDevice = const Limit(30, Duration(hours: 1)),
    this.registrationsPerIp = const Limit(20, Duration(hours: 1)),
    this.requestsPerIp = const Limit(600, Duration(minutes: 10)),
  });

  /// Effectively off, for tests.
  static const unlimited = RateLimits(
    sendsPerDevice: Limit(1 << 30, Duration(hours: 1)),
    registrationsPerIp: Limit(1 << 30, Duration(hours: 1)),
    requestsPerIp: Limit(1 << 30, Duration(hours: 1)),
  );

  final Limit sendsPerDevice;
  final Limit registrationsPerIp;
  final Limit requestsPerIp;
}

/// Fixed-window counters, in memory. Each relay instance counts on its own,
/// so with N instances the effective limit is up to N times higher.
class RateLimiter {
  final _windows = <String, (DateTime, int)>{};

  /// Counts one event for [key]. Returns false if that exceeds [limit].
  bool allow(String key, Limit limit, DateTime now) {
    final w = _windows[key];
    if (w == null || now.difference(w.$1) >= limit.window) {
      _windows[key] = (now, 1);
      return true;
    }
    if (w.$2 >= limit.count) return false;
    _windows[key] = (w.$1, w.$2 + 1);
    return true;
  }

  /// Drops windows older than [maxAge], to bound memory.
  void prune(DateTime now, {Duration maxAge = const Duration(hours: 2)}) =>
      _windows.removeWhere((_, w) => now.difference(w.$1) > maxAge);
}
