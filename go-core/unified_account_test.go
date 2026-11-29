package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestUnifiedRegistrationAndPairing(t *testing.T) {
	base := t.TempDir()
	pw := "abcdefgh"
	register := func(op, name, pass, root string) *rpcSession {
		t.Helper()
		s := &rpcSession{ctx: context.Background()}
		_, e := s.dispatch(rpcRequest{Op: op, Dir: filepath.Join(base, name), Name: name, Display: name, Password: pass, Root: root})
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(s.lock)
		return s
	}
	call := func(s *rpcSession, r rpcRequest) any {
		t.Helper()
		v, e := s.dispatch(r)
		if e != nil {
			t.Fatal(r.Op, e)
		}
		return v
	}
	mode := func(s *rpcSession) map[string]any { return call(s, rpcRequest{Op: "account_mode"}).(map[string]any) }
	create := func(s *rpcSession, kind, target, password string) string {
		return call(s, rpcRequest{Op: "invite_create", Text: kind, Peer: target, Name: "Second device", Password: password}).(string)
	}
	apply := func(s *rpcSession, code, password string) inviteResult {
		t.Helper()
		p := call(s, rpcRequest{Op: "invite_preview", Contact: code}).(invitePreview)
		return call(s, rpcRequest{Op: "invite_apply", Contact: code, Peer: p.Peer, Text: p.Digest, Password: password}).(inviteResult)
	}
	for _, short := range []string{"1234567", "短密码六个字"} {
		s := rpcSession{ctx: context.Background()}
		if _, e := s.dispatch(rpcRequest{Op: "register_account", Dir: filepath.Join(base, "rejected"), Name: "alice", Display: "Alice", Password: short}); e == nil {
			t.Fatal("short password accepted")
		}
		if _, e := os.Stat(filepath.Join(base, "rejected")); !os.IsNotExist(e) {
			t.Fatal("invalid registration touched directory")
		}
	}
	a := register("register_account", "alice", pw, "")
	am := mode(a)
	root := am["Account"].(string)
	if am["ManagedAuthority"] != true || am["DeviceCount"] != 1 || am["Active"] != true || am["AuthorityWarning"] != "" || root == a.profile.account.Peer {
		t.Fatal(am)
	}
	if a.runtime != nil {
		t.Fatal("registration started network")
	}
	// Root key belongs to separate vault, and cannot start a network host.
	auth, e := openChatProfile(filepath.Join(a.profile.root, managedAuthorityDir), []byte(pw))
	if e != nil {
		t.Fatal(e)
	}
	if !auth.authorityOnly() || auth.account.Peer != root {
		t.Fatal("root mismatch")
	}
	if _, e = auth.startRuntime(context.Background(), networkConfig{}, nil, nil); e == nil {
		t.Fatal("root network allowed")
	}
	auth.close()
	// Login password is preserved exactly; a wrong password cannot unlock.
	a.lock()
	if _, e = a.dispatch(rpcRequest{Op: "unlock", Dir: filepath.Join(base, "alice"), Password: "wrong123"}); e == nil {
		t.Fatal("wrong password accepted")
	}
	call(a, rpcRequest{Op: "unlock", Dir: filepath.Join(base, "alice"), Password: pw})
	if mode(a)["Account"] != root {
		t.Fatal("identity changed on login")
	}
	b := register("register_account", "bob", "密码安全测试通过", "")
	br := mode(b)["Account"].(string)
	if _, e = a.dispatch(rpcRequest{Op: "invite_create", Text: "friend", Peer: br, Password: "wrong123"}); e == nil {
		t.Fatal("wrong signing password accepted")
	}
	friend := create(a, "friend", br, pw)
	reply := apply(b, friend, "密码安全测试通过")
	apply(a, reply.Code, "")
	if contacts := call(b, rpcRequest{Op: "contacts"}).([]contactSummary); len(contacts) != 1 || contacts[0].Peer != root {
		t.Fatal(contacts)
	}
	// New device cannot network as a temporary standalone identity.
	second := register("register_join", "second", pw, root)
	if mode(second)["JoinRoot"] != root {
		t.Fatal(mode(second))
	}
	if _, e = second.dispatch(rpcRequest{Op: "start"}); e == nil {
		t.Fatal("unapproved network allowed")
	}
	if _, e = second.dispatch(rpcRequest{Op: "invite_create", Text: "pair", Peer: br, Name: "Other account"}); e == nil {
		t.Fatal("wrong pair target accepted")
	}
	// Explicit approval on original device, followed by binding on new device.
	pair := create(second, "pair", root, "")
	preview := call(a, rpcRequest{Op: "invite_preview", Contact: pair}).(invitePreview)
	if _, e = a.dispatch(rpcRequest{Op: "invite_apply", Contact: pair, Peer: preview.Peer, Text: preview.Digest, Password: "wrong123"}); e == nil {
		t.Fatal("wrong pairing password accepted")
	}
	approved := apply(a, pair, pw)
	apply(second, approved.Code, "")
	if mode(a)["DeviceCount"] != 2 || mode(second)["DeviceCount"] != 2 || mode(second)["Account"] != root || mode(second)["ManagedAuthority"] != false {
		t.Fatal(mode(a), mode(second))
	}
	if a.profile.account.Peer == second.profile.account.Peer {
		t.Fatal("shared device key")
	}
	// Friend identity and existing contacts do not change after device link.
	contacts := call(a, rpcRequest{Op: "contacts"}).([]contactSummary)
	if len(contacts) != 1 || contacts[0].Peer != br {
		t.Fatal(contacts)
	}
	// Real direct account-mode transport with the original root identity.
	bs := call(b, rpcRequest{Op: "start", Network: networkConfig{Listen: "/ip4/127.0.0.1/udp/0/quic-v1"}}).(runtimeState)
	call(a, rpcRequest{Op: "start", Network: networkConfig{Connect: []string{bs.Addresses[0]}}})
	call(a, rpcRequest{Op: "queue", Peer: br, Text: "unified-account-fixture"})
	end := time.Now().Add(15 * time.Second)
	for {
		ar, e := a.profile.accountRoot()
		if e != nil {
			t.Fatal(e)
		}
		rows, e := b.profile.accountHistory(ar, 20, 0)
		if e != nil {
			t.Fatal(e)
		}
		if len(rows) == 1 && rows[0].Text == "unified-account-fixture" {
			break
		}
		if time.Now().After(end) {
			t.Fatal("message not delivered")
		}
		time.Sleep(100 * time.Millisecond)
	}
	// Revocation removes only that device; no implicit self revocation.
	if _, e = a.dispatch(rpcRequest{Op: "managed_revoke", Peer: a.profile.account.Peer, Password: pw}); e == nil {
		t.Fatal("self revocation permitted")
	}
	revoke := call(a, rpcRequest{Op: "managed_revoke", Peer: second.profile.account.Peer, Password: pw}).(string)
	apply(second, revoke, "")
	if mode(a)["DeviceCount"] != 1 || mode(second)["Active"] != false {
		t.Fatal(mode(a), mode(second))
	}
	if _, e = a.dispatch(rpcRequest{Op: "register_account", Dir: filepath.Join(base, "alice"), Name: "alice", Display: "Alice", Password: pw}); e == nil {
		t.Fatal("overwrote active account")
	}
}

func TestManagedAccountRenewsExpiredRegistryOnLogin(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old")
	pw := []byte("test1234")
	if _, e := registerUnifiedProfile(path, "alice", "Alice", pw, time.Now().Add(-25*time.Hour)); e != nil {
		t.Fatal(e)
	}
	s := rpcSession{ctx: context.Background()}
	defer s.lock()
	if _, e := s.dispatch(rpcRequest{Op: "unlock", Dir: path, Password: string(pw)}); e != nil {
		t.Fatal(e)
	}
	v, e := s.dispatch(rpcRequest{Op: "account_mode"})
	if e != nil {
		t.Fatal(e)
	}
	state := v.(map[string]any)
	if state["Active"] != true || state["Sequence"] != uint64(2) || state["AuthorityWarning"] != "" {
		t.Fatal(state)
	}
}

func TestSupersededStandaloneAccountCannotUnlock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "obsolete")
	pw := []byte("fixture-standalone-password")
	// Internal creation helper supplies a disposable unbound identity only.
	if _, e := registerProfile(path, "obsolete", "Obsolete", pw); e != nil {
		t.Fatal(e)
	}
	s := rpcSession{ctx: context.Background()}
	defer s.lock()
	if _, e := s.dispatch(rpcRequest{Op: "unlock", Dir: path, Password: string(pw)}); e == nil {
		t.Fatal("unbound identity unlocked as a chat account")
	}
	if s.profile != nil {
		t.Fatal("unsupported identity retained in RPC session")
	}
}
