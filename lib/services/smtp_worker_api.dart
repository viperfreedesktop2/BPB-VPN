import 'dart:convert';
import 'dart:math';

import 'package:flutter/services.dart' show rootBundle;
import 'package:http/http.dart' as http;
import 'package:http_parser/http_parser.dart' show MediaType;

import 'cloudflare_api.dart';
import 'cloudflare_client.dart';

/// Deploys the SMTP bridge Worker (worker/smtp_bridge.js): a WebSocket-to-TCP
/// relay the SMTP tunnel connects through. A second script next to the VLESS
/// worker, deployed with the same Cloudflare account and API patterns.
class SmtpWorkerApi {
  static const scriptName = 'smtp-tunnel-bridge';
  static const asset = 'worker/smtp_bridge.js';
  static const _base = 'https://api.cloudflare.com/client/v4';

  final String token;
  final http.Client _client;

  SmtpWorkerApi(String token, {http.Client? client})
    : token = CloudflareApi.normalizeToken(token),
      _client = client ?? CloudflareClient();

  void close() => _client.close();

  /// A random bridge key (embedded in the script, sent as ?key= on connect).
  static String newKey() {
    const chars =
        'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
    final random = Random.secure();
    return List.generate(24, (_) => chars[random.nextInt(chars.length)]).join();
  }

  /// Uploads the bridge script with a fresh key, turns on its workers.dev
  /// route, and returns its https URL and the key.
  Future<({String url, String key})> deploy(String accountId) async {
    if (accountId.trim().isEmpty) {
      throw const CloudflareException('Enter your Cloudflare Account ID');
    }
    final api = CloudflareApi(token, client: _client);
    final key = newKey();
    final script = (await rootBundle.loadString(asset)).replaceAll(
      '__KEY__',
      key,
    );
    final metadata = {
      'main_module': 'worker.js',
      'compatibility_date': _compatibilityDate(),
      'bindings': <Object>[],
    };
    final request = http.MultipartRequest(
      'PUT',
      Uri.parse('$_base/accounts/$accountId/workers/scripts/$scriptName'),
    )..headers['Authorization'] = 'Bearer $token';
    request.files
      ..add(
        http.MultipartFile.fromString(
          'metadata',
          jsonEncode(metadata),
          contentType: MediaType('application', 'json'),
        ),
      )
      ..add(
        http.MultipartFile.fromString(
          'worker.js',
          script,
          filename: 'worker.js',
          contentType: MediaType('application', 'javascript+module'),
        ),
      );
    final response = await http.Response.fromStream(
      await _client.send(request).timeout(const Duration(seconds: 90)),
    );
    _check(response);
    final subdomain = await api.ensureSubdomain(accountId);
    await api.enableWorkersDev(accountId, scriptName);
    return (url: 'https://$scriptName.$subdomain.workers.dev', key: key);
  }

  /// Throws a [CloudflareException] with the API's message when [response] failed.
  void _check(http.Response response) {
    Map<String, dynamic>? data;
    try {
      data = jsonDecode(response.body) as Map<String, dynamic>;
    } catch (_) {
      // Not JSON; handled below.
    }
    if (data != null && data['success'] == true) return;
    final errors = (data?['errors'] as List? ?? const [])
        .whereType<Map>()
        .map((e) => '${e['message']}${e['code'] != null ? ' (${e['code']})' : ''}')
        .join('; ');
    throw CloudflareException(
      errors.isNotEmpty
          ? errors
          : 'Cloudflare API error ${response.statusCode}',
    );
  }

  static String _compatibilityDate() {
    final now = DateTime.now().toUtc();
    String two(int v) => v.toString().padLeft(2, '0');
    return '${now.year}-${two(now.month)}-${two(now.day)}';
  }
}
