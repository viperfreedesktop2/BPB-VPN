/// How traffic reaches the internet.
enum ConnectionMode {
  /// VLESS over WebSocket + TLS through the worker; see [ConnectionVariant].
  worker('VLESS'),

  /// WireGuard to Cloudflare WARP (no worker); see [ConnectionVariant].
  warp('WARP'),

  /// Cloudflare WARP over MASQUE (CONNECT-IP over HTTP/2 or 3), with its own account; see
  /// [MasqueVariant].
  masque('MASQUE'),

  /// No worker: everything exits through Psiphon, which connects to its servers directly.
  psiphon('Psiphon'),

  /// No worker: everything (TCP) exits through Tor, which connects through built-in bridges.
  tor('Tor'),

  /// Direct packet mode: TLS fragmentation for TCP and UDP noise.
  serverless('Serverless'),

  /// SSH tunnel exposed to Xray as a local SOCKS5 proxy.
  ssh('SSH'),

  /// SMTP tunnel (via a Cloudflare Worker bridge) exposed to Xray as a local SOCKS5 proxy.
  smtp('SMTP');

  final String label;
  const ConnectionMode(this.label);

  bool get isWarp => this == warp;

  /// Modes whose running connection is checked before it is reported as connected.
  bool get verifiesConnection =>
      this == worker || this == warp || this == masque || this == ssh || this == smtp;

  /// Modes that connect through the deployed worker.
  bool get needsWorker => this == worker;

  /// Worker and WARP come in [ConnectionVariant]s.
  bool get hasVariants => this == worker || this == warp;
}

/// Worker: Normal, Fragment or Browser Dialer. WARP: Normal or Obfuscated.
enum ConnectionVariant {
  normal,
  fragment,
  obfuscated,
  browserDialer;

  /// The variants [mode] offers.
  static List<ConnectionVariant> of(ConnectionMode mode) =>
      mode == ConnectionMode.worker
      ? const [normal, fragment, browserDialer]
      : const [normal, obfuscated];

  String label(ConnectionMode mode) {
    if (mode == ConnectionMode.worker) {
      return switch (this) {
        normal => 'Normal',
        fragment => 'Fragment',
        browserDialer => 'Browser Dialer',
        obfuscated => 'Obfuscated',
      };
    }
    return switch (this) {
      normal => 'Normal',
      obfuscated => 'Obfuscated',
      fragment => 'Fragment',
      browserDialer => 'Browser Dialer',
    };
  }
}

/// MASQUE's home-page mode. Transport is chosen in MASQUE settings.
enum MasqueVariant {
  normal,
  obfuscated;

  String label(bool h3) => switch (this) {
    normal => 'Normal',
    obfuscated => h3 ? 'Obfuscated' : 'Fragment',
  };
}

/// Serverless configs: packet obfuscation (TLS fragmentation for TCP and UDP noise), or
/// MITM domain fronting (browsers only: it decrypts their TLS with the app's own CA,
/// see MitmCa).
enum ServerlessMode {
  dns('DNS'),
  packet('Packet'),
  domainFronting('Domain Fronting');

  final String label;
  const ServerlessMode(this.label);
}

class XrayBuild {
  final Map<String, dynamic> config;

  /// `routing` leaves probe dials to Xray so balancers and route rules still apply.
  final String probeOutboundTag;
  const XrayBuild(this.config, {this.probeOutboundTag = 'routing'});
}

typedef HostResolver = Future<List<String>> Function(
  String host, {
  required bool ipv6,
});
