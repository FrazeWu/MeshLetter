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
			if _, e := registerProfile(dir, name, name, pw); e != nil {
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
	for _, pair := range [][2]*chatProfile{{a, b}, {b, a}} {
		raw, e := pair[0].exportContact(pair[1].store.owner, time.Now())
		if e != nil {
			t.Fatal(e)
		}
		if e = pair[1].importContact(pair[0].store.owner, raw, time.Now()); e != nil {
			t.Fatal(e)
		}
	}
	// Store an authenticated real packet through the same receiver path.
	send := func(text string) {
		t.Helper()
		card, e := a.readContact(b.store.owner)
		if e != nil {
			t.Fatal(e)
		}
		p, e := createPacket(a.keys.Identity, card, b.store.owner, text, time.Now(), time.Hour, mailboxScope)
		if e != nil {
			t.Fatal(e)
		}
		raw, e := eventBytes("", p)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = b.store.put(a.store.owner, uuid.MustParse(p.Body.Header.ID), raw, time.Now()); e != nil {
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
	if e = b.markConversationRead(a.store.owner, first); e != nil {
		t.Fatal(e)
	}
	idx, e = b.conversationIndex()
	if e != nil || idx[0].Unread != 1 || idx[0].LastRow <= first {
		t.Fatal("unobserved message marked read", idx, e)
	}
	if e = b.markConversationRead(a.store.owner, idx[0].LastRow+1); e == nil {
		t.Fatal("future watermark accepted")
	}
	if e = b.markConversationRead(a.store.owner, idx[0].LastRow); e != nil {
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
	if _, e = a.queueFile(b.store.owner, f, time.Now()); e == nil {
		t.Fatal("local maximum ignored")
	}
	if e = os.WriteFile(f, make([]byte, 1024), 0600); e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 2; i++ {
		if _, e = a.queueFile(b.store.owner, f, time.Now()); e != nil {
			t.Fatal(e)
		}
	}
	if _, e = a.queueFile(b.store.owner, f, time.Now()); e == nil {
		t.Fatal("total/count quota ignored")
	}
	if _, e = a.fileSettings(&localFileLimits{2048, 1024, 1}); e == nil {
		t.Fatal("invalid total accepted")
	}
	// Purge confirmed incoming payload only. The receipt metadata remains.
	if e = b.initFiles(); e != nil {
		t.Fatal(e)
	}
	id := uuid.NewString()
	if _, e = b.store.db.Exec("INSERT INTO files(id,peer,direction,name,size,hash,expires,issued,state,receipt) VALUES(?,?,?,?,?,?,?,?,?,?)", id, a.account.Peer, "incoming", "fixture.bin", 1024, "hash", time.Now().Add(time.Hour).UnixMilli(), time.Now().UnixMilli(), "confirmed", []byte("receipt fixture")); e != nil {
		t.Fatal(e)
	}
	if _, e = b.store.db.Exec("INSERT INTO file_chunks VALUES(?,?,?)", id, 0, []byte("ciphertext fixture")); e != nil {
		t.Fatal(e)
	}
	if e = b.purgeCompletedFile(a.store.owner, id); e != nil {
		t.Fatal(e)
	}
	var state string
	var receipt []byte
	var n int
	if e = b.store.db.QueryRow("SELECT state,receipt,(SELECT count(*) FROM file_chunks WHERE id=?) FROM files WHERE id=?", id, id).Scan(&state, &receipt, &n); e != nil || state != "purged" || n != 0 || string(receipt) != "receipt fixture" {
		t.Fatal(state, n, e)
	}
	if e = b.purgeCompletedFile(a.store.owner, id); e == nil {
		t.Fatal("purged transfer reactivated")
	}
}
