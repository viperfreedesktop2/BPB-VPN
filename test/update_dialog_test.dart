import 'package:bpb/services/updates.dart';
import 'package:bpb/state/app_state.dart';
import 'package:bpb/ui/settings_page.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_markdown_plus/flutter_markdown_plus.dart';
import 'package:flutter_test/flutter_test.dart';

class _UpdateState extends AppState {
  _UpdateState(this.update);

  final AppUpdate update;

  @override
  Future<AppUpdate?> checkForUpdate() async => update;
}

void main() {
  Future<void> openUpdate(WidgetTester tester, AppUpdate update) async {
    final state = _UpdateState(update);
    addTearDown(state.dispose);
    await tester.pumpWidget(
      AppScope(
        state: state,
        child: const MaterialApp(home: SettingsPage()),
      ),
    );
    await tester.scrollUntilVisible(
      find.text('Check for updates'),
      500,
      scrollable: find.byType(Scrollable).first,
    );
    await tester.ensureVisible(find.text('Check for updates'));
    await tester.pump();
    await tester.tap(find.text('Check for updates'));
    await tester.pump();
    await tester.pump(const Duration(seconds: 1));
  }

  testWidgets('renders notes while omitting HTML tables and disabling links', (
    tester,
  ) async {
    tester.view.physicalSize = const Size(320, 700);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    await openUpdate(
      tester,
      const AppUpdate(
        version: '1.3.3',
        pageUrl: 'https://example.com/release',
        apkUrl: 'https://example.com/arm64.apk',
        notes: '''
# Improvements

- **A fix**

[Changelog](https://example.com/changelog)

<table>
<tr><td rowspan="4">Android</td></tr>
</table>

After the table.

```html
<table>Example code</table>
```
''',
      ),
    );

    expect(find.text('Improvements', findRichText: true), findsOneWidget);
    expect(find.text('A fix', findRichText: true), findsOneWidget);
    expect(find.text('After the table.', findRichText: true), findsOneWidget);
    expect(find.textContaining('Android', findRichText: true), findsNothing);
    expect(
      find.textContaining('Example code', findRichText: true),
      findsOneWidget,
    );
    expect(
      tester.widget<MarkdownBody>(find.byType(MarkdownBody)).onTapLink,
      isNull,
    );
    expect(tester.takeException(), isNull);
  });

  testWidgets(
    'loads Shields badges as raster images and shows failed image text',
    (tester) async {
      await openUpdate(
        tester,
        const AppUpdate(
          version: '1.3.3',
          pageUrl: 'https://example.com/release',
          notes: '![Downloads](https://img.shields.io/github/downloads/a/b/v1/total)',
        ),
      );
      expect(find.text('Downloads (image unavailable)'), findsOneWidget);
      final markdown = tester.widget<MarkdownBody>(find.byType(MarkdownBody));
      final image = markdown.imageBuilder!(
        Uri.parse('https://img.shields.io/github/downloads/a/b/v1/total'),
        null,
        'Downloads',
      ) as Image;
      expect(
        (image.image as NetworkImage).url,
        'https://raster.shields.io/github/downloads/a/b/v1/total',
      );
    },
  );

  for (final apkUrl in [null, 'https://example.com/arm64.apk']) {
    testWidgets(
      'download opens ${apkUrl == null ? 'release page' : 'matching APK'}',
      (tester) async {
        String? openedUrl;
        const channel = MethodChannel('bpb/core');
        tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
          channel,
          (call) async {
            if (call.method == 'openUrl') {
              openedUrl = (call.arguments as Map)['url'] as String;
              return true;
            }
            return null;
          },
        );
        addTearDown(
          () => tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
            channel,
            null,
          ),
        );
        await openUpdate(
          tester,
          AppUpdate(
            version: '1.3.3',
            pageUrl: 'https://example.com/release',
            apkUrl: apkUrl,
            notes: '',
          ),
        );
        expect(find.text('No release notes.'), findsOneWidget);
        await tester.tap(find.text('Download'));
        await tester.pumpAndSettle();
        expect(openedUrl, apkUrl ?? 'https://example.com/release');
      },
    );
  }
}
