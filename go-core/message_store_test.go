package main

import (
	"github.com/google/uuid"
	"github.com/libp2p/go-libp2p/core/peer"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestMessageStore(t *testing.T) {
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
	p := []byte("opaque-test-packet")
	now := time.Now()
	if fresh, e := s.put(bid, id, p, now); e != nil || !fresh {
		t.Fatal(fresh, e)
	}
	s.db.Close()
	s, e = openMessageStore(root, aid)
	if e != nil {
		t.Fatal(e)
	}
	defer s.db.Close()
	if fresh, e := s.put(bid, id, p, now); e != nil || fresh {
		t.Fatal(fresh, e)
	}
	if _, e = s.put(bid, id, []byte("different"), now); e == nil {
		t.Fatal("conflict accepted")
	}
	if other, e := openMessageStore(root, bid); e == nil {
		other.db.Close()
		t.Fatal("wrong owner accepted")
	}
}
