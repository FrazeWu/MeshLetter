package main

import (
	"github.com/libp2p/go-libp2p/core/peer"
	"path/filepath"
	"testing"
	"time"
)

func TestDeviceRegistry(t *testing.T) {
	a, e := loadIdentity(filepath.Join(t.TempDir(), "a"))
	if e != nil {
		t.Fatal(e)
	}
	d, e := loadIdentity(filepath.Join(t.TempDir(), "d"))
	if e != nil {
		t.Fatal(e)
	}
	aid, _ := peer.IDFromPrivateKey(a)
	did, _ := peer.IDFromPrivateKey(d)
	now := time.Now()
	p, e := pairRequest(d, aid, "Laptop", now)
	if e != nil {
		t.Fatal(e)
	}
	g := deviceGrant{p, now.UnixMilli(), nil}
	s, e := signRegistry(a, 1, []deviceGrant{g}, now)
	if e != nil {
		t.Fatal(e)
	}
	if e = activeDevice(s, aid, did, now); e != nil {
		t.Fatal(e)
	}
	if e = activeDevice(s, aid, did, now.Add(25*time.Hour)); e == nil {
		t.Fatal("expired registry accepted")
	}
	if _, e = signRegistry(a, 2, []deviceGrant{g, g}, now); e == nil {
		t.Fatal("duplicate accepted")
	}
	ts := now.UnixMilli()
	g.Revoked = &ts
	s, e = signRegistry(a, 2, []deviceGrant{g}, now)
	if e != nil {
		t.Fatal(e)
	}
	if e = activeDevice(s, aid, did, now); e == nil {
		t.Fatal("revoked device accepted")
	}
}
