package main

import (
	"encoding/json"
	"github.com/libp2p/go-libp2p/core/peer"
	"os"
	"path/filepath"
	"testing"
)

func TestAccountRead(t *testing.T) {
	d := t.TempDir()
	if e := os.Chmod(d, 0700); e != nil {
		t.Fatal(e)
	}
	k, e := loadIdentity(filepath.Join(d, "identity.key"))
	if e != nil {
		t.Fatal(e)
	}
	id, e := peer.IDFromPrivateKey(k)
	if e != nil {
		t.Fatal(e)
	}
	b, _ := json.Marshal(map[string]any{"version": 2, "peer": id.String()})
	for n, v := range map[string][]byte{"username": []byte("alice"), "display-name": []byte("Alice"), "registration-v1.json": b} {
		if e = os.WriteFile(filepath.Join(d, n), v, 0600); e != nil {
			t.Fatal(e)
		}
	}
	if p, e := readAccount(d, id); e != nil || p.Username != "alice" {
		t.Fatal(p, e)
	}
	if e = os.WriteFile(filepath.Join(d, "display-name"), []byte("bad\u202e"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = readAccount(d, id); e == nil {
		t.Fatal("accepted bidi override")
	}
}
