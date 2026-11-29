package main

import (
	"github.com/google/uuid"
	"github.com/libp2p/go-libp2p/core/peer"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPendingQueue(t *testing.T) {
	root := t.TempDir()
	os.Chmod(root, 0700)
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
	id := uuid.New()
	now := time.Now()
	if e = s.queuePending(id, bid, []byte("test ciphertext"), now); e != nil {
		t.Fatal(e)
	}
	s.db.Close()
	s, e = openMessageStore(root, aid)
	if e != nil {
		t.Fatal(e)
	}
	defer s.db.Close()
	if p, e := s.duePending(bid, now); e != nil || len(p) != 1 {
		t.Fatal(p, e)
	}
	if e = s.markPending(id, bid, false, now); e != nil {
		t.Fatal(e)
	}
	if p, e := s.duePending(bid, now); e != nil || len(p) != 0 {
		t.Fatal(p, e)
	}
	if p, e := s.duePending(bid, now.Add(time.Second)); e != nil || len(p) != 1 {
		t.Fatal(p, e)
	}
	if e = s.markPending(id, aid, true, now); e == nil {
		t.Fatal("wrong recipient")
	}
	if e = s.markPending(id, bid, true, now); e != nil {
		t.Fatal(e)
	}
	if p, e := s.duePending(bid, now.Add(time.Hour)); e != nil || len(p) != 0 {
		t.Fatal(p, e)
	}
}
