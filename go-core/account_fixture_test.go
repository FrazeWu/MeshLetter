package main

import (
	"context"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
)

func testAccountRoot(t *testing.T, c *chatProfile) peer.ID {
	t.Helper()
	root, e := c.accountRoot()
	if e != nil || root == "" {
		t.Fatal("account root", e)
	}
	return root
}
func testLinkAccounts(t *testing.T, a, b *chatProfile, pw []byte) {
	t.Helper()
	sa, sb := rpcSession{ctx: context.Background(), profile: a}, rpcSession{ctx: context.Background(), profile: b}
	now := time.Now()
	apply := func(s *rpcSession, code, password string) inviteResult {
		t.Helper()
		v, e := s.inviteRPC(rpcRequest{Op: "invite_preview", Contact: code}, now)
		if e != nil {
			t.Fatal(e)
		}
		p := v.(invitePreview)
		v, e = s.inviteRPC(rpcRequest{Op: "invite_apply", Contact: code, Peer: p.Peer, Text: p.Digest, Password: password}, now)
		if e != nil {
			t.Fatal(e)
		}
		return v.(inviteResult)
	}
	v, e := sa.inviteRPC(rpcRequest{Op: "invite_create", Text: "friend", Peer: testAccountRoot(t, b).String(), Password: string(pw)}, now)
	if e != nil {
		t.Fatal(e)
	}
	reply := apply(&sb, v.(string), string(pw))
	apply(&sa, reply.Code, "")
}
func testDeliveredCount(c *chatProfile, root peer.ID, want int) bool {
	rows, e := c.accountHistory(root, 100, 0)
	if e != nil {
		return false
	}
	n := 0
	for _, m := range rows {
		if m.Status == "delivered_all" {
			n++
		}
	}
	return n == want
}
