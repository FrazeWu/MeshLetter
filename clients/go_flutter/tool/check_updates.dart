// Optional live diagnostic; sends no account information.
import 'dart:io';

import 'package:pub_semver/pub_semver.dart';
import 'package:p2pchat_go_client/release_catalog.dart';
import 'package:p2pchat_go_client/release_version.dart';

Future<void> main() async {
  final current = Version.parse(meshLetterVersion);
  final release = newestPublishedVersion(
    await fetchPublicReleases(allowPreviewFeed: current.isPreRelease),
    current,
  );
  stdout.writeln('Installed: v$current');
  stdout.writeln('Newest applicable release: ${release?.tag ?? "none"}');
  stdout.writeln(
    'Update available: ${release != null && release.version.compareTo(current) > 0}',
  );
}
