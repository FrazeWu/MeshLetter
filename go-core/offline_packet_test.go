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

func TestOfflinePacket(t *testing.T) {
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
	p, e := createPacket(b, c, aid, "hello", now, time.Minute, scope)
	if e != nil {
		t.Fatal(e)
	}
	if s, e := decryptPacket(p, aid, k.Bytes(), now, scope); e != nil || s != "hello" {
		t.Fatal(s, e)
	}
	if e = verifyPacket(p, bid, now, scope); e == nil {
		t.Fatal("wrong recipient")
	}
	if e = verifyPacket(p, aid, now.Add(2*time.Minute), scope); e == nil {
		t.Fatal("expired")
	}
	p.Body.Header.Expires--
	if e = verifyPacket(p, aid, now, scope); e == nil {
		t.Fatal("tampered header")
	}
}
