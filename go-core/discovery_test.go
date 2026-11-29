package main

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	libp2p "github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/peer"
	ma "github.com/multiformats/go-multiaddr"
)

func TestScopedDHTDiscovery(t *testing.T) {
	root := t.TempDir()
	pass := []byte("temporary-test-password")
	ar := filepath.Join(root, "alice")
	br := filepath.Join(root, "bob")
	if _, e := registerProfile(ar, "alice", "Alice", pass); e != nil {
		t.Fatal(e)
	}
	if _, e := registerProfile(br, "bob", "Bob", pass); e != nil {
		t.Fatal(e)
	}
	a, e := openChatProfile(ar, pass)
	if e != nil {
		t.Fatal(e)
	}
	defer a.close()
	b, e := openChatProfile(br, pass)
	if e != nil {
		t.Fatal(e)
	}
	defer b.close()
	now := time.Now()
	raw, e := a.exportContact(b.store.owner, now)
	if e != nil {
		t.Fatal(e)
	}
	if e = b.importContact(a.store.owner, raw, now); e != nil {
		t.Fatal(e)
	}
	raw, e = b.exportContact(a.store.owner, now)
	if e != nil {
		t.Fatal(e)
	}
	if e = a.importContact(b.store.owner, raw, now); e != nil {
		t.Fatal(e)
	}
	scope, e := newDiscoveryScope(nil, map[peer.ID]bool{a.store.owner: true, b.store.owner: true})
	if e != nil {
		t.Fatal(e)
	}
	if scope.allowedAddr(ma.StringCast("/ip4/192.0.2.1/tcp/80")) {
		t.Fatal("out-of-scope address accepted")
	}
	k, e := loadIdentity(filepath.Join(root, "dht.key"))
	if e != nil {
		t.Fatal(e)
	}
	h, e := newNetworkHost(k, "/ip4/127.0.0.1/tcp/0", false, false, libp2p.ConnectionGater(scope))
	if e != nil {
		t.Fatal(e)
	}
	defer h.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	d, e := newDiscovery(ctx, h, scope, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer d.Close()
	addr := h.Addrs()[0].String() + "/p2p/" + h.ID().String()
	cfg := networkConfig{Bootstrap: []string{addr}}
	brt, e := b.startRuntime(ctx, cfg, nil, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer brt.close()
	// Sender gets no direct route, only bootstrap. Queue before discovery.
	if _, e = a.queue(b.store.owner, "DHT-discovered delivery", time.Now()); e != nil {
		t.Fatal(e)
	}
	art, e := a.startRuntime(ctx, cfg, nil, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer art.close()
	for ctx.Err() == nil {
		hist, e := b.history(a.store.owner, 10, 0)
		if e != nil {
			t.Fatal(e)
		}
		if len(hist) == 1 && hist[0].Text == "DHT-discovered delivery" {
			st, e := a.store.queueStatus(b.store.owner, time.Now())
			if e != nil {
				t.Fatal(e)
			}
			if st.Delivered == 1 {
				return
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("DHT discovery not delivered; bootstrap routing table=%d, sender routing table=%d", d.RoutingTable().Size(), art.discovery.RoutingTable().Size())
}
