import '../context.dart';
import '../models.dart';
import '../selection.dart';
import 'chain.dart';
import 'other_cores.dart';
import 'masque.dart';
import 'serverless.dart';
import 'warp.dart';
import 'vless.dart';

/// Serverless, SSH SOCKS, an exit process, or a Best Ping balancer over every worker
/// address / port (or WARP / MASQUE endpoint). [variant] picks Worker's and WARP's config.
Future<XrayBuild> buildConnection(
  XrayContext ctx,
  ConnectionVariant variant,
) async {
  final mode = ctx.mode;
  if (mode == ConnectionMode.serverless) {
    return switch (serverlessModeOf(ctx.device)) {
      ServerlessMode.domainFronting => buildDomainFronting(ctx),
      ServerlessMode.dns => buildServerlessDns(ctx),
      ServerlessMode.packet => buildServerlessPacket(ctx),
    };
  }
  if (ctx.exitType) {
    if (mode == ConnectionMode.tor &&
        ctx.device.torBridge == 'custom' &&
        ctx.profile.tor.bridges.isEmpty) {
      throw StateError('Add your bridges in Settings → Tor first.');
    }
    return buildPsiphonTor(ctx);
  }
  if (mode == ConnectionMode.masque) {
    return buildMasque(ctx, masqueVariantOf(ctx.device));
  }
  if (mode.isWarp) {
    return buildWarp(ctx, variant == ConnectionVariant.obfuscated);
  }
  if (mode == ConnectionMode.ssh) return buildSsh(ctx);
  if (mode == ConnectionMode.smtp) return buildSmtp(ctx);

  final worker = ctx.worker;
  if (worker == null || ctx.uuid == null) {
    throw StateError('Deploy or select a worker first');
  }
  final chain = chainOutbounds(ctx);

  if (variant == ConnectionVariant.browserDialer) {
    return buildVlessBrowserDialer(ctx, worker, chain);
  }
  return buildVlessBestPing(
    ctx,
    worker,
    variant == ConnectionVariant.fragment,
    chain,
  );
}
