package main

import (
	"bytes"
	"github.com/libp2p/go-libp2p/core/peer"
	"path/filepath"
	"testing"
)

func TestFriendCard(t *testing.T) {
	k, e := loadIdentity(filepath.Join(t.TempDir(), "key"))
	if e != nil {
		t.Fatal(e)
	}
	id, e := peer.IDFromPrivateKey(k)
	if e != nil {
		t.Fatal(e)
	}
	n := "Alice & Bob"
	for _, display := range []*string{nil, &n} {
		b, e := createFriendCard(k, "alice", display, "contact")
		if e != nil {
			t.Fatal(e)
		}
		if _, e = verifyFriendCard(b, id, "alice"); e != nil {
			t.Fatal(e)
		}
		if _, e = verifyFriendCard(bytes.Replace(b, []byte("contact\"}"), []byte("changed\"}"), 1), id, "alice"); e == nil {
			t.Fatal("tamper accepted")
		}
		if _, e = verifyFriendCard(b, id, "bob"); e == nil {
			t.Fatal("wrong name accepted")
		}
	}
}
