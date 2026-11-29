package main

import (
	"github.com/libp2p/go-libp2p/core/peer"
	"path/filepath"
	"testing"
	"time"
)

func TestDeviceWorkflow(t *testing.T) {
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
	s, e := changeDevice(a, nil, &p, "", now)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = changeDevice(a, &s, &p, "", now); e == nil {
		t.Fatal("duplicate accepted")
	}
	r, e := changeDevice(a, &s, nil, did, now.Add(time.Second))
	if e != nil {
		t.Fatal(e)
	}
	if r.Body.Sequence != 2 || s.Body.Devices[0].Revoked != nil {
		t.Fatal("bad transition")
	}
	if e = activeDevice(r, aid, did, now.Add(time.Second)); e == nil {
		t.Fatal("revoked accepted")
	}
	if _, e = changeDevice(a, &r, &p, "", now.Add(time.Second)); e == nil {
		t.Fatal("regrant accepted")
	}
}
