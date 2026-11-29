package main

import (
	"bytes"
	"github.com/google/uuid"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLocalPreferencesAndReadWatermark(t *testing.T) {
	base := t.TempDir()
	pw := []byte("fixture-desktop-password")
	open := func(name string, register bool) *chatProfile {
		t.Helper()
		dir := filepath.Join(base, name)
		if register {
			if _, e := registerUnifiedProfile(dir, name, name, pw, time.Now()); e != nil {
				t.Fatal(e)
			}
		}
		c, e := openChatProfile(dir, pw)
		if e != nil {
			t.Fatal(e)
		}
		return c
	}
	a := open("alice", true)
	b := open("bob", true)
	defer b.close()
	cfg := networkConfig{Listen: "/ip4/127.0.0.1/udp/34567/quic-v1", Relays: []string{"/ip4/192.0.2.1/tcp/9876/p2p/" + b.account.Peer}}
	if _, e := a.saveNetwork(cfg); e != nil {
		t.Fatal(e)
	}
	a.close()
	a = open("alice", false)
	defer a.close()
	saved, e := a.loadNetwork()
	if e != nil || saved.Listen != cfg.Listen || len(saved.Relays) != 1 {
		t.Fatal(saved, e)
	}
	other, e := b.loadNetwork()
	if e != nil || len(other.Relays) != 0 || other.Listen == cfg.Listen {
		t.Fatal("cross-profile settings leak", other, e)
	}
	dbBytes, e := os.ReadFile(filepath.Join(a.root, "go-inbox-v1.db"))
	if e != nil {
		t.Fatal(e)
	}
	if bytes.Contains(dbBytes, []byte(cfg.Listen)) || bytes.Contains(dbBytes, []byte(cfg.Relays[0])) {
		t.Fatal("plaintext network config")
	}
	testLinkAccounts(t, a, b, pw)
	send := func(text string) {
		t.Helper()
		now := time.Now()
		body := accountMessageBody{1, uuid.NewString(), testAccountRoot(t, a).String(), testAccountRoot(t, b).String(), a.account.Peer, now.UnixMilli(), text}
		m, e := signEvent(a.keys.Identity, accountMessageDomain, body)
		if e != nil {
			t.Fatal(e)
		}
		tx, e := b.store.db.Begin()
		if e != nil {
			t.Fatal(e)
		}
		defer tx.Rollback()
		if _, e = b.putAccountMessage(tx, m); e != nil {
			t.Fatal(e)
		}
		if e = tx.Commit(); e != nil {
			t.Fatal(e)
		}
	}
	send("first")
	idx, e := b.conversationIndex()
	if e != nil || len(idx) != 1 || idx[0].Unread != 1 {
		t.Fatal(idx, e)
	}
	first := idx[0].LastRow
	send("second")
	if e = b.markConversationRead(testAccountRoot(t, a), first); e != nil {
		t.Fatal(e)
	}
	idx, e = b.conversationIndex()
	if e != nil || idx[0].Unread != 1 || idx[0].LastRow <= first {
		t.Fatal("unobserved message marked read", idx, e)
	}
	if e = b.markConversationRead(testAccountRoot(t, a), idx[0].LastRow+1); e == nil {
		t.Fatal("future watermark accepted")
	}
	if e = b.markConversationRead(testAccountRoot(t, a), idx[0].LastRow); e != nil {
		t.Fatal(e)
	}
	idx, e = b.conversationIndex()
	if e != nil || idx[0].Unread != 0 {
		t.Fatal(idx, e)
	}
	limits := localFileLimits{1024, 2048, 2}
	if _, e = a.fileSettings(&limits); e != nil {
		t.Fatal(e)
	}
	f := filepath.Join(base, "file.bin")
	if e = os.WriteFile(f, make([]byte, 1025), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = a.queueAccountFile(testAccountRoot(t, b), f, time.Now()); e == nil {
		t.Fatal("local maximum ignored")
	}
	if e = os.WriteFile(f, make([]byte, 1024), 0600); e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 2; i++ {
		if _, e = a.queueAccountFile(testAccountRoot(t, b), f, time.Now()); e != nil {
			t.Fatal(e)
		}
	}
	if _, e = a.queueAccountFile(testAccountRoot(t, b), f, time.Now()); e == nil {
		t.Fatal("total/count quota ignored")
	}
	if _, e = a.fileSettings(&localFileLimits{2048, 1024, 1}); e == nil {
		t.Fatal("invalid total accepted")
	}
	// Purge confirmed incoming payload only, preserving the transfer tombstone.
	id := uuid.NewString()
	if _, e = b.store.db.Exec("INSERT INTO account_files(id,author,friend,direction,state,issued,expires) VALUES(?,?,?,?,?,?,?)", id, a.account.Peer, testAccountRoot(t, a).String(), "incoming", "confirmed", time.Now().UnixMilli(), time.Now().Add(time.Hour).UnixMilli()); e != nil {
		t.Fatal(e)
	}
	if _, e = b.store.db.Exec("INSERT INTO account_file_chunks VALUES(?,?,?)", id, 0, []byte("ciphertext fixture")); e != nil {
		t.Fatal(e)
	}
	if e = b.purgeCompletedFile(testAccountRoot(t, a), id); e != nil {
		t.Fatal(e)
	}
	var state string
	var n int
	if e = b.store.db.QueryRow("SELECT state,(SELECT count(*) FROM account_file_chunks WHERE id=?) FROM account_files WHERE id=?", id, id).Scan(&state, &n); e != nil || state != "purged" || n != 0 {
		t.Fatal(state, n, e)
	}
	if e = b.purgeCompletedFile(testAccountRoot(t, a), id); e == nil {
		t.Fatal("purged transfer reactivated")
	}

}
