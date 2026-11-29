import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:pub_semver/pub_semver.dart';
import 'package:xml/xml.dart';

/// Only a fixed public repository is queried. Never use a URL, executable,
/// archive or command supplied by release metadata.
const _releaseEndpoint =
    'https://api.github.com/repos/FrazeWu/MeshLetter/releases?per_page=50';
const _maximumResponseBytes = 2 * 1024 * 1024;
const _requestTimeout = Duration(seconds: 12);

class PublishedVersion {
  PublishedVersion(this.version, this.tag);
  final Version version;
  final String tag;
  Uri get page =>
      Uri.https('github.com', '/FrazeWu/MeshLetter/releases/tag/$tag');
}

final _versionTag = RegExp(
  r'^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$',
);

PublishedVersion? _parseRelease(Object? entry, Version current) {
  if (entry is! Map ||
      entry['draft'] != false ||
      entry['prerelease'] is! bool) {
    return null;
  }
  final tag = entry['tag_name'];
  if (tag is! String || tag.length > 100 || !_versionTag.hasMatch(tag)) {
    return null;
  }
  try {
    final version = Version.parse(tag.substring(1));
    final preview = version.isPreRelease || entry['prerelease'] == true;
    if (preview && !current.isPreRelease) return null;
    return PublishedVersion(version, tag);
  } on FormatException {
    return null;
  } on ArgumentError {
    return null;
  }
}

/// Order by SemVer, not publication time; skip drafts and incompatible
/// channels. GitHub's /releases/latest excludes all prereleases.
PublishedVersion? newestPublishedVersion(Object? json, Version current) {
  if (json is! List || json.length > 50) {
    throw const FormatException('Unexpected GitHub release list');
  }
  PublishedVersion? latest;
  for (final entry in json) {
    final release = _parseRelease(entry, current);
    if (release != null &&
        (latest == null || release.version.compareTo(latest.version) > 0)) {
      latest = release;
    }
  }
  return latest;
}

/// The Atom feed does not expose GitHub's explicit prerelease flag.
/// It is therefore only used for preview clients, which accept either
/// channel. Require canonical links to the exact trusted repository.
Object parsePreviewReleaseFeed(String source) {
  final doc = XmlDocument.parse(source);
  final feed = doc.rootElement;
  if (feed.name.local != 'feed' ||
      feed.name.namespaceUri != 'http://www.w3.org/2005/Atom') {
    throw const FormatException('Unexpected GitHub Atom feed');
  }
  final result = <Map<String, Object?>>[];
  const prefix = 'https://github.com/FrazeWu/MeshLetter/releases/tag/';
  for (final entry in feed.findElements('entry')) {
    for (final link in entry.findElements('link')) {
      if (link.getAttribute('rel') != 'alternate') continue;
      final href = link.getAttribute('href');
      if (href == null || !href.startsWith(prefix)) continue;
      final tag = href.substring(prefix.length);
      if (tag.length > 100 || !_versionTag.hasMatch(tag)) continue;
      result.add({'tag_name': tag, 'draft': false, 'prerelease': true});
      break;
    }
    if (result.length > 50) {
      throw const FormatException('Unexpected feed size');
    }
  }
  return result;
}

const _previewFeed = 'https://github.com/FrazeWu/MeshLetter/releases.atom';

Future<String> _fetchReleaseSource(String endpoint, String accept) async {
  final client = HttpClient()..connectionTimeout = const Duration(seconds: 5);
  try {
    return await (() async {
      final request = await client.getUrl(Uri.parse(endpoint));
      request.followRedirects = false;
      request.headers.set(HttpHeaders.acceptHeader, accept);
      request.headers.set(
        HttpHeaders.userAgentHeader,
        'MeshLetter/update-check',
      );
      final response = await request.close();
      if (response.statusCode != HttpStatus.ok) {
        throw HttpException('GitHub HTTP ${response.statusCode}');
      }
      if (response.contentLength > _maximumResponseBytes) {
        throw const FormatException('Release list exceeds size limit');
      }
      final bytes = <int>[];
      await for (final chunk in response) {
        if (bytes.length + chunk.length > _maximumResponseBytes) {
          throw const FormatException('Release list exceeds size limit');
        }
        bytes.addAll(chunk);
      }
      return utf8.decode(bytes);
    })().timeout(_requestTimeout);
  } finally {
    client.close(force: true);
  }
}

Future<Object?> fetchPublicReleases({bool allowPreviewFeed = false}) async {
  try {
    return jsonDecode(
      await _fetchReleaseSource(
        _releaseEndpoint,
        'application/vnd.github+json',
      ),
    );
  } on HttpException {
    if (!allowPreviewFeed) rethrow;
  } on SocketException {
    if (!allowPreviewFeed) rethrow;
  } on TimeoutException {
    if (!allowPreviewFeed) rethrow;
  }
  return parsePreviewReleaseFeed(
    await _fetchReleaseSource(_previewFeed, 'application/atom+xml'),
  );
}
