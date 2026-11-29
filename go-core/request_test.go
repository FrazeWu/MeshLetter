package main

import (
	"github.com/libp2p/go-libp2p/core/peer"
	"path/filepath"
	"testing"
	"time"
)

func TestRequest(t *testing.T) {
	a, e := loadIdentity(filepath.Join(t.TempDir(), "a"))
	if e != nil {
		t.Fatal(e)
	}
	b, e := loadIdentity(filepath.Join(t.TempDir(), "b"))
	if e != nil {
		t.Fatal(e)
	}
	id, e := peer.IDFromPrivateKey(b)
	if e != nil {
		t.Fatal(e)
	}
	aid, e := peer.IDFromPrivateKey(a)
	if e != nil {
		t.Fatal(e)
	}
	card, e := createFriendCard(a, "alice", nil, "contact")
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	raw, e := createRequest(a, id, string(card), now)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = verifyRequest(raw, id, now); e != nil {
		t.Fatal(e)
	}
	if _, e = verifyRequest(raw, aid, now); e == nil {
		t.Fatal("wrong target accepted")
	}
	if _, e = verifyRequest(raw, id, now.Add(8*24*time.Hour)); e == nil {
		t.Fatal("expired request accepted")
	}
}
