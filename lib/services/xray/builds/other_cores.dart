import '../context.dart';
import '../models.dart';
import '../outbounds.dart' as outbound;
import 'assemble.dart';
import 'chain.dart';
import 'constants.dart';

/// Psiphon / Tor type: the proxy is a socks outbound to the exit process, which connects to its
/// servers (Tor: its bridges) by itself, outside the VPN like the rest of the app.
Future<XrayBuild> buildPsiphonTor(XrayContext ctx) => assemble(
  ctx,
  outbounds: [
    outbound.Socks(tag: 'proxy', address: '127.0.0.1', port: exitPort),
  ],
  isBalancer: false,
  outboundAddrs: const [],
);

/// SSH connection: route traffic through its local SOCKS, using the selected exit (if any).
Future<XrayBuild> buildSsh(XrayContext ctx) {
  if (!ctx.profile.ssh.isConfigured) {
    throw StateError('Configure an SSH server first in Settings → SSH.');
  }
  return assemble(
    ctx,
    outbounds: [
      ...chainOutbounds(ctx),
      outbound.Socks(tag: 'proxy', address: '127.0.0.1', port: sshPort),
    ],
    isBalancer: false,
    outboundAddrs: const [],
  );
}

/// SMTP connection: like SSH, route traffic through the SMTP tunnel's local SOCKS
/// (the tunnel itself runs in the Kotlin sidecar, see SmtpEngine.kt), using the
/// selected exit (if any).
Future<XrayBuild> buildSmtp(XrayContext ctx) {
  if (!ctx.profile.smtp.isConfigured) {
    throw StateError('Configure the SMTP tunnel first in Settings → SMTP.');
  }
  return assemble(
    ctx,
    outbounds: [
      ...chainOutbounds(ctx),
      outbound.Socks(tag: 'proxy', address: '127.0.0.1', port: smtpPort),
    ],
    isBalancer: false,
    outboundAddrs: const [],
  );
}
