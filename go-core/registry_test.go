package main

import (
	"github.com/libp2p/go-libp2p/core/peer"
	"path/filepath"
	"testing"
	"time"
)

func TestRegistryFloor(t *testing.T) {
	a, e := loadIdentity(filepath.Join(t.TempDir(), "a"))
	if e != nil {
		t.Fatal(e)
	}
	d, e := loadIdentity(filepath.Join(t.TempDir(), "d"))
	if e != nil {
		t.Fatal(e)
	}
	aid, _ := peer.IDFromPrivateKey(a)
	now := time.Now()
	p, e := pairRequest(d, aid, "Laptop", now)
	if e != nil {
		t.Fatal(e)
	}
	g := deviceGrant{p, now.UnixMilli(), nil}
	first, e := signRegistry(a, 1, []deviceGrant{g}, now)
	if e != nil {
		t.Fatal(e)
	}
	revoked := now.UnixMilli()
	g.Revoked = &revoked
	second, e := signRegistry(a, 2, []deviceGrant{g}, now)
	if e != nil {
		t.Fatal(e)
	}
	if e = advanceRegistry(aid, &first, second, now); e != nil {
		t.Fatal(e)
	}
	if e = advanceRegistry(aid, &second, first, now); e == nil {
		t.Fatal("rollback accepted")
	}
	if e = advanceRegistry(aid, &second, second, now); e != nil {
		t.Fatal(e)
	}
	g.Revoked = nil
	third, e := signRegistry(a, 3, []deviceGrant{g}, now)
	if e != nil {
		t.Fatal(e)
	}
	if e = advanceRegistry(aid, &second, third, now); e == nil {
		t.Fatal("revocation erased")
	}
	empty, e := signRegistry(a, 3, nil, now)
	if e != nil {
		t.Fatal(e)
	}
	if e = advanceRegistry(aid, &second, empty, now); e == nil {
		t.Fatal("grant erased")
	}
}
