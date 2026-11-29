package main

import (
	"crypto/ecdh"
	"crypto/rand"
	"github.com/google/uuid"
	"github.com/libp2p/go-libp2p/core/peer"
	ma "github.com/multiformats/go-multiaddr"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestQueueStatus(t *testing.T) {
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
	k, e := ecdh.X25519().GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	scope := func(ma.Multiaddr) bool { return true }
	c, e := createContact(b, k.PublicKey().Bytes(), nil, []string{aid.String()}, now, time.Hour, scope)
	if e != nil {
		t.Fatal(e)
	}
	for i, ttl := range []time.Duration{time.Second, time.Minute, time.Minute} {
		p, e := createPacket(a, c, bid, "hello", now, ttl, scope)
		if e != nil {
			t.Fatal(e)
		}
		raw, e := eventBytes("", p)
		if e != nil {
			t.Fatal(e)
		}
		id := uuid.MustParse(p.Body.Header.ID)
		if e = s.queuePending(id, bid, raw, now); e != nil {
			t.Fatal(e)
		}
		if i == 2 {
			if e = s.markPending(id, bid, true, now); e != nil {
				t.Fatal(e)
			}
		}
	}
	got, e := s.queueStatus(bid, now.Add(2*time.Second))
	if e != nil || got != (queueStatus{Pending: 1, Delivered: 1, Expired: 1}) {
		t.Fatalf("status=%+v err=%v", got, e)
	}
}
