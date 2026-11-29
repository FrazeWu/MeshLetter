package main

import (
	"github.com/libp2p/go-libp2p/core/peer"
	"path/filepath"
	"testing"
	"time"
)

func TestDecision(t *testing.T) {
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
	ac, e := createFriendCard(a, "alice", nil, "contact")
	if e != nil {
		t.Fatal(e)
	}
	bc, e := createFriendCard(b, "bobby", nil, "contact")
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	r, e := createRequest(a, id, string(ac), now)
	if e != nil {
		t.Fatal(e)
	}
	other, e := createRequest(a, id, string(ac), now)
	if e != nil {
		t.Fatal(e)
	}
	card := string(bc)
	for _, c := range []*string{nil, &card} {
		d, e := createDecision(b, r, c, now)
		if e != nil {
			t.Fatal(e)
		}
		if e = verifyDecision(d, r, id, now); e != nil {
			t.Fatal(e)
		}
		if e = verifyDecision(d, other, id, now); e == nil {
			t.Fatal("decision replay accepted")
		}
	}
	if _, e = createDecision(a, r, nil, now); e == nil {
		t.Fatal("wrong signer accepted")
	}
}
