package main

import (
	"crypto/ecdh"
	"crypto/rand"
	"github.com/libp2p/go-libp2p/core/peer"
	ma "github.com/multiformats/go-multiaddr"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestOfflineReceive(t *testing.T) {
	root := t.TempDir()
	if e := os.Chmod(root, 0700); e != nil {
		t.Fatal(e)
	}
	a, e := loadIdentity(filepath.Join(root, "a"))
	if e != nil {
		t.Fatal(e)
	}
	b, e := loadIdentity(filepath.Join(root, "b"))
	if e != nil {
		t.Fatal(e)
	}
	aid, _ := peer.IDFromPrivateKey(a)
	bid, _ := peer.IDFromPrivateKey(b)
	k, e := ecdh.X25519().GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	scope := func(ma.Multiaddr) bool { return true }
	c, e := createContact(a, k.PublicKey().Bytes(), []string{"/ip4/127.0.0.1/tcp/1234/p2p/" + bid.String()}, []string{bid.String()}, now, time.Hour, scope)
	if e != nil {
		t.Fatal(e)
	}
	p, e := createPacket(b, c, aid, "secret message", now, time.Minute, scope)
	if e != nil {
		t.Fatal(e)
	}
	raw, e := eventBytes("", p)
	if e != nil {
		t.Fatal(e)
	}
	s, e := openMessageStore(root, aid)
	if e != nil {
		t.Fatal(e)
	}
	defer s.db.Close()
	if _, e = receiveOffline(s, raw, make([]byte, 32), now, scope); e == nil {
		t.Fatal("wrong key accepted")
	}
	if fresh, e := receiveOffline(s, raw, k.Bytes(), now, scope); e != nil || !fresh {
		t.Fatal(fresh, e)
	}
	if fresh, e := receiveOffline(s, raw, k.Bytes(), now, scope); e != nil || fresh {
		t.Fatal(fresh, e)
	}
	if _, e = receiveOffline(s, append(raw, byte('x')), k.Bytes(), now, scope); e == nil {
		t.Fatal("trailing data accepted")
	}
	var n int
	if e = s.db.QueryRow("SELECT count(*) FROM inbox").Scan(&n); e != nil || n != 1 {
		t.Fatal(n, e)
	}
}
