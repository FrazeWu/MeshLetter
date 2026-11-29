package main

import (
	"github.com/libp2p/go-libp2p/core/peer"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPolicy(t *testing.T) {
	root := t.TempDir()
	if e := os.Chmod(root, 0700); e != nil {
		t.Fatal(e)
	}
	k, e := loadIdentity(filepath.Join(root, "key"))
	if e != nil {
		t.Fatal(e)
	}
	id, e := peer.IDFromPrivateKey(k)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	if _, e = setRule(root, id, "blocked", now); e != nil {
		t.Fatal(e)
	}
	if denied, e := policyDenies(root, id, nil); e != nil || !denied {
		t.Fatal(denied, e)
	}
	if _, e = setRule(root, id, "reopened", now.Add(time.Second)); e != nil {
		t.Fatal(e)
	}
	old := now.UnixMilli()
	fresh := old + 1
	if denied, e := policyDenies(root, id, &old); e != nil || !denied {
		t.Fatal(denied, e)
	}
	if denied, e := policyDenies(root, id, &fresh); e != nil || denied {
		t.Fatal(denied, e)
	}
}
