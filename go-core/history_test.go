package main

import (
	"github.com/google/uuid"
	"github.com/libp2p/go-libp2p/core/peer"
	"os"
	"path/filepath"
	"testing"

	"time"
)

func TestHistory(t *testing.T) {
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
	s, e := openMessageStore(root, aid)
	if e != nil {
		t.Fatal(e)
	}
	defer s.db.Close()
	now := time.Now()
	id := uuid.New()
	if e = s.queuePending(id, bid, []byte("outgoing"), now); e != nil {
		t.Fatal(e)
	}
	if _, e = s.put(bid, uuid.New(), []byte("incoming"), now.Add(time.Second)); e != nil {
		t.Fatal(e)
	}
	h, e := s.history(bid, 10, 0)
	if e != nil || len(h) != 2 || h[0].Status != "received" || h[1].Status != "pending" {
		t.Fatal(h, e)
	}
	if e = s.markPending(id, bid, true, now.Add(time.Second)); e != nil {
		t.Fatal(e)
	}
	h, e = s.history(bid, 1, 1)
	if e != nil || len(h) != 1 || h[0].Status != "delivered" {
		t.Fatal(h, e)
	}
}
