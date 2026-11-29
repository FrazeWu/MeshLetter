package main

import (
	"crypto/ecdh"
	"crypto/rand"
	"github.com/libp2p/go-libp2p/core/peer"
	ma "github.com/multiformats/go-multiaddr"
	"path/filepath"
	"testing"
	"time"
)

func TestOfflineContact(t *testing.T) {
	a, e := loadIdentity(filepath.Join(t.TempDir(), "a"))
	if e != nil {
		t.Fatal(e)
	}
	b, e := loadIdentity(filepath.Join(t.TempDir(), "b"))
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
	if e = verifyContact(c, aid, now.Add(2*time.Hour), scope); e == nil {
		t.Fatal("expired accepted")
	}
	if e = verifyContact(c, aid, now, func(ma.Multiaddr) bool { return false }); e == nil {
		t.Fatal("scope bypass")
	}
	c.Body.Senders = []string{}
	if e = verifyContact(c, aid, now, scope); e == nil {
		t.Fatal("tampering accepted")
	}
}
