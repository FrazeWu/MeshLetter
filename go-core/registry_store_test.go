package main

import (
	"github.com/libp2p/go-libp2p/core/peer"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRegistryPersistence(t *testing.T) {
	root := t.TempDir()
	if e := os.Chmod(root, 0700); e != nil {
		t.Fatal(e)
	}
	a, e := loadIdentity(filepath.Join(root, "key"))
	if e != nil {
		t.Fatal(e)
	}
	id, _ := peer.IDFromPrivateKey(a)
	now := time.Now()
	first, e := signRegistry(a, 1, nil, now)
	if e != nil {
		t.Fatal(e)
	}
	second, e := signRegistry(a, 2, nil, now)
	if e != nil {
		t.Fatal(e)
	}
	if e = storeRegistry(root, id, "root", first, now); e != nil {
		t.Fatal(e)
	}
	if e = storeRegistry(root, id, "root", second, now); e != nil {
		t.Fatal(e)
	}
	if e = storeRegistry(root, id, "root", first, now); e == nil {
		t.Fatal("persisted rollback accepted")
	}
	if e = storeRegistry(root, id, "device", second, now); e == nil {
		t.Fatal("role mismatch accepted")
	}
	if e = storeRegistry(root, id, "root", second, now); e != nil {
		t.Fatal(e)
	}
}
