package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestConversationPresentationPrivatePersistent(t *testing.T) {
	dir := t.TempDir()
	pw := []byte("fixture-only-presentation-password")
	open := func(name string, create bool) *chatProfile {
		t.Helper()
		path := filepath.Join(dir, name)
		if create {
			if _, e := registerProfile(path, name, name, pw); e != nil {
				t.Fatal(e)
			}
		}
		c, e := openChatProfile(path, pw)
		if e != nil {
			t.Fatal(e)
		}
		return c
	}
	a := open("alice", true)
	b := open("bob", true)
	defer b.close()
	id := b.store.owner
	fixture := "private-local-remark-2112"
	r := rpcSession{ctx: context.Background(), profile: a}
	saved, e := r.dispatch(rpcRequest{Op: "conversation_present", Peer: id.String(), Presentation: &conversationPresentation{Alias: fixture, Pinned: true}})
	if e != nil || saved.(map[string]conversationPresentation)[id.String()].Alias != fixture {
		t.Fatal(saved, e)
	}
	if a.canConnect(id) {
		t.Fatal("local nickname granted authorization")
	}
	if _, e = r.dispatch(rpcRequest{Op: "conversation_present", Peer: id.String(), Presentation: &conversationPresentation{Alias: "bad\u202ename"}}); e == nil {
		t.Fatal("bidi spoof accepted")
	}
	if _, e = r.dispatch(rpcRequest{Op: "conversation_present", Peer: a.account.Peer, Presentation: &conversationPresentation{Pinned: true}}); e == nil {
		t.Fatal("self target accepted")
	}
	a.close()
	raw, e := os.ReadFile(filepath.Join(dir, "alice", "go-inbox-v1.db"))
	if e != nil || bytes.Contains(raw, []byte(fixture)) {
		t.Fatal("local alias not sealed", e)
	}
	a = open("alice", false)
	defer a.close()
	values, e := a.conversationPresentation("", nil)
	if e != nil || !values[id.String()].Pinned || values[id.String()].Alias != fixture {
		t.Fatal(values, e)
	}
	other, e := b.conversationPresentation("", nil)
	if e != nil || len(other) != 0 {
		t.Fatal("cross-profile preference leak", e)
	}
	values, e = a.conversationPresentation(id, &conversationPresentation{})
	if e != nil || len(values) != 0 {
		t.Fatal("preference removal failed", values, e)
	}
}
