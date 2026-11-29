package main

import (
	"github.com/libp2p/go-libp2p/core/peer"
	"os"
	"path/filepath"
	"testing"
)

func TestIdentityRestart(t *testing.T) {
	p := filepath.Join(t.TempDir(), "identity.key")
	a, e := loadIdentity(p)
	if e != nil {
		t.Fatal(e)
	}
	b, e := loadIdentity(p)
	if e != nil {
		t.Fatal(e)
	}
	x, e := peer.IDFromPrivateKey(a)
	if e != nil {
		t.Fatal(e)
	}
	y, e := peer.IDFromPrivateKey(b)
	if e != nil || x != y {
		t.Fatal("identity changed", e)
	}
}
func TestVaultFailsClosed(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "identity.key")
	if e := os.WriteFile(filepath.Join(d, "vault.json"), []byte("{}"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := loadIdentity(p); e == nil {
		t.Fatal("vault ignored")
	}
	if _, e := os.Stat(p); !os.IsNotExist(e) {
		t.Fatal("unexpected key creation")
	}
}
