/// Cloudflare TLS ports. Plain-HTTP ports aren't offered: Xray refuses VLESS without TLS.
const httpsPorts = [443, 8443, 2053, 2083, 2087, 2096];
const probeUrl = 'https://www.gstatic.com/generate_204';

/// Direct internet check for the burst observatory (Cloudflare's captive-portal check).
const connectivityUrl = 'http://cp.cloudflare.com/generate_204';

/// Fake SNI DoH servers
typedef FakeSniServer = ({String address, List<String> bootstraps, String sni});
const fakeSniServers = <String, FakeSniServer>{
  'cloudflare': (
    address: '1.1.1.1',
    bootstraps: [
      '1.1.1.1',
      '1.0.0.1',
      '2606:4700:4700::1111',
      '2606:4700:4700::1001',
    ],
    sni: 'one.one.one.one',
  ),
  'google': (
    address: '8.8.8.8',
    bootstraps: [
      '8.8.8.8',
      '8.8.4.4',
      '2001:4860:4860::8888',
      '2001:4860:4860::8844',
    ],
    sni: 'dns.google',
  ),
  'quad9': (
    address: '9.9.9.10',
    bootstraps: [
      '9.9.9.10',
      '149.112.112.10',
      '2620:fe::10',
      '2620:fe::fe:10',
    ],
    sni: 'dns10.quad9.net',
  ),
};

/// Recent pings averaged per outbound by the burst observatory.
const probeSamples = 3;
const localProxyPort = 10808;

/// Psiphon / Tor exit (see ExitProcess.kt): it dials its servers through the psiphon-in /
/// tor-in inbound, and serves SOCKS5 for the exit outbound (Psiphon: TCP and UDP; Tor: TCP).
const exitUpstreamPort = 10828;
const exitPort = 10829;

/// SSH's local SOCKS connection outbound, separate from the exit-process SOCKS port.
const sshPort = 1080;

/// SMTP tunnel's local SOCKS connection outbound (see SmtpEngine.kt).
const smtpPort = 1081;

/// The exit process's DNS server, the remote DNS of the Psiphon / Tor types: Tor's DNSPort,
/// or Psiphon's own resolver (psiphon/dns.go).
const exitDnsPort = 10830;
