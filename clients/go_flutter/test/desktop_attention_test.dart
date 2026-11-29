import 'package:flutter_test/flutter_test.dart';
import 'package:p2pchat_go_client/desktop_attention.dart';

void main() {
  test(
    'persisted inbound watermarks deduplicate alerts, suppress backlog, mute and DND',
    () {
      final ledger = AttentionLedger();
      var policy = const NotificationPolicy(enabled: true, background: true);
      const allowed = {'alice', 'bob'};
      final rows = <String, AttentionJson>{};
      void row(String p, int number, int count) =>
          rows[p] = {'LastRow': number, 'Unread': count};
      AttentionBatch observe({String? visible, bool permitted = true}) =>
          ledger.observe(
            index: rows,
            eligible: allowed,
            policy: policy,
            permitted: permitted,
            visiblePeer: visible,
          );
      row('alice', 1, 1);
      expect(observe().post, isEmpty);
      expect(observe().badge, 1);
      row('alice', 2, 2);
      final first = observe();
      expect(first.post.length, 1);
      expect(first.badge, 2);
      final token = first.post.single;
      expect(token, hasLength(32));
      expect(observe().post, isEmpty);
      expect(ledger.take(token), 'alice');
      expect(ledger.take(token), isNull);
      row('alice', 3, 3);
      expect(observe(visible: 'alice').post, isEmpty);
      row('alice', 4, 4);
      final alert = observe();
      expect(alert.post.length, 1);
      policy = policy.copyWith(muted: {'alice'});
      expect(observe().remove, alert.post);
      row('alice', 5, 5);
      expect(observe().post, isEmpty);
      expect(observe().badge, 0);
      policy = policy.copyWith(muted: {}, dnd: true);
      row('bob', 6, 1);
      expect(observe().post, isEmpty);
      expect(observe().badge, 6);
      policy = policy.copyWith(dnd: false);
      expect(observe().post, isEmpty);
      row('bob', 7, 2);
      expect(observe(permitted: false).post, isEmpty);
      expect(observe().post, isEmpty);
      row('bob', 8, 3);
      row('stranger', 9, 99);
      final last = observe();
      expect(last.post.length, 1);
      expect(last.badge, 8);
      ledger.reset();
      expect(ledger.take(last.post.single), isNull);
      expect(observe().post, isEmpty);
    },
  );

  test(
    'read and revoked contacts remove outstanding alerts and badge is capped',
    () {
      final ledger = AttentionLedger();
      const policy = NotificationPolicy(enabled: true);
      var eligible = {'a', 'b', 'c', 'd', 'e'};
      var index = <String, AttentionJson>{};
      AttentionBatch observe() => ledger.observe(
        index: index,
        eligible: eligible,
        policy: policy,
        permitted: true,
      );
      observe();
      index = {
        for (final id in eligible) id: {'LastRow': 1, 'Unread': 30},
      };
      final batch = observe();
      expect(batch.post.length, 3);
      expect(batch.badge, 100);
      eligible = {'b', 'c'};
      index['b'] = {'LastRow': 1, 'Unread': 0};
      final cleared = observe();
      expect(cleared.post, isEmpty);
      expect(cleared.remove.length, 2);
      expect(cleared.badge, 30);
    },
  );
}
