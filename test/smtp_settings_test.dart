import 'package:bpb/models/settings.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  const configured = Profile(
    smtp: SmtpSettings(
      serverHost: 'mail.example.com',
      serverPort: 25514,
      username: 'viper',
      secret: 's3cret',
      caCertPem: '-----BEGIN CERTIFICATE-----\nabc\n-----END CERTIFICATE-----',
      workerUrl: 'https://smtp-tunnel-bridge.example.workers.dev',
      workerKey: 'key123',
      cfToken: 'token',
      cfAccountId: 'account',
    ),
  );

  test('SMTP settings round-trip through the profile', () {
    final restored = Profile.fromJson(configured.toJson()).smtp;
    expect(restored.serverHost, 'mail.example.com');
    expect(restored.serverPort, 25514);
    expect(restored.username, 'viper');
    expect(restored.secret, 's3cret');
    expect(restored.workerUrl, 'https://smtp-tunnel-bridge.example.workers.dev');
    expect(restored.workerKey, 'key123');
  });

  test('a fully filled SMTP profile counts as configured', () {
    expect(configured.smtp.isConfigured, isTrue);
    expect(const SmtpSettings().isConfigured, isFalse);
    expect(
      const SmtpSettings(serverHost: 'h', username: 'u', secret: 's')
          .isConfigured,
      isFalse,
    );
  });

  test('exported files carry no SMTP settings (secret, CA, token)', () {
    expect(configured.toExportJson().containsKey('smtp'), isFalse);
  });

  test('an import keeps this device\'s SMTP settings', () {
    final kept = configured.keepingPrivate(const Profile());
    expect(kept.smtp.secret, 's3cret');
    expect(kept.smtp.cfToken, 'token');
  });

  test('a stored profile from before SMTP existed still loads', () {
    final json = configured.toJson()..remove('smtp');
    expect(Profile.fromJson(json).smtp.serverHost, '');
    expect(Profile.fromJson(json).smtp.serverPort, 587);
  });
}
