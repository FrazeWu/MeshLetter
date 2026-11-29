import 'package:flutter_test/flutter_test.dart';
import 'package:p2pchat_client/main.dart';

void main() {
  test('PeerID display and multiline network input', () {
    expect(shortPeer('abcdefghijklmnopqrstuvwx'), 'abcdefghi…stuvwx');
    expect(lines('first\n second,third'), ['first', 'second', 'third']);
  });
}
