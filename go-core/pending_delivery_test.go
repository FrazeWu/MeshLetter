package main

import (
	"context"
	"fmt"
	"github.com/google/uuid"
	"github.com/libp2p/go-libp2p/core/peer"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPendingDelivery(t *testing.T) {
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
	if e = s.queuePending(id, bid, []byte("ciphertext"), now); e != nil {
		t.Fatal(e)
	}
	fail := func(context.Context, peer.ID, uuid.UUID, []byte) error { return fmt.Errorf("offline") }
	if n, e := s.flushPending(context.Background(), bid, now, fail); e == nil || n != 0 {
		t.Fatal(n, e)
	}
	success := func(_ context.Context, p peer.ID, i uuid.UUID, b []byte) error {
		if p != bid || i != id || string(b) != "ciphertext" {
			t.Fatal("wrong payload")
		}
		return nil
	}
	if n, e := s.flushPending(context.Background(), bid, time.Now().Add(time.Minute), success); e != nil || n != 1 {
		t.Fatal(n, e)
	}
	if n, e := s.flushPending(context.Background(), bid, time.Now().Add(time.Hour), success); e != nil || n != 0 {
		t.Fatal(n, e)
	}
}
