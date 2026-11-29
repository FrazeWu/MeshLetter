package main

import (
	"context"
	"github.com/libp2p/go-libp2p/core/peer"
	"path/filepath"
	"testing"
	"time"
)

func TestDirect(t *testing.T) {
	a, e := loadIdentity(filepath.Join(t.TempDir(), "a"))
	if e != nil {
		t.Fatal(e)
	}
	b, e := loadIdentity(filepath.Join(t.TempDir(), "b"))
	if e != nil {
		t.Fatal(e)
	}
	h, e := newHost(a, "/ip4/127.0.0.1/tcp/0")
	if e != nil {
		t.Fatal(e)
	}
	defer h.Close()
	j, e := newHost(b, "/ip4/127.0.0.1/tcp/0")
	if e != nil {
		t.Fatal(e)
	}
	defer j.Close()
	received := make(chan string, 1)
	serveDirect(j, map[peer.ID]bool{h.ID(): true}, func(_ peer.ID, m message) { received <- m.Text })
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	addr := j.Addrs()[0].String() + "/p2p/" + j.ID().String()
	if e = sendDirect(ctx, h, addr, "hello"); e != nil {
		t.Fatal(e)
	}
	select {
	case s := <-received:
		if s != "hello" {
			t.Fatal(s)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	serveDirect(j, map[peer.ID]bool{}, func(_ peer.ID, _ message) { t.Error("unauthorized delivery") })
	if e = sendDirect(ctx, h, addr, "denied"); e == nil {
		t.Fatal("accepted unauthorized peer")
	}
}
