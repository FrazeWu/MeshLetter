package main

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	relayclient "github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/client"
	relayservice "github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/relay"
	ma "github.com/multiformats/go-multiaddr"
)

func TestRelayTransport(t *testing.T) {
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
	rk, e := loadIdentity(filepath.Join(root, "relay.key"))
	if e != nil {
		t.Fatal(e)
	}
	rh, e := newNetworkHost(rk, "/ip4/127.0.0.1/tcp/0", true, false)
	if e != nil {
		t.Fatal(e)
	}
	defer rh.Close()
	acl := relayACL{a.store.owner: true, b.store.owner: true}
	rc := relayservice.DefaultResources()
	rc.Limit = &relayservice.RelayLimit{Duration: time.Minute, Data: 4 * 1024 * 1024}
	service, e := relayservice.New(rh, relayservice.WithACL(acl), relayservice.WithResources(rc))
	if e != nil {
		t.Fatal(e)
	}
	defer service.Close()
	ah, e := a.startNetwork("/ip4/127.0.0.1/tcp/0", true, false)
	if e != nil {
		t.Fatal(e)
	}
	defer ah.Close()
	bh, e := b.startNetwork("/ip4/127.0.0.1/tcp/0", true, false)
	if e != nil {
		t.Fatal(e)
	}
	defer bh.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	info := peer.AddrInfo{ID: rh.ID(), Addrs: rh.Addrs()}
	if _, e = relayclient.Reserve(ctx, bh, info); e != nil {
		t.Fatal(e)
	}
	// Unauthorized reserve is rejected by the service.
	uk, e := loadIdentity(filepath.Join(root, "outsider.key"))
	if e != nil {
		t.Fatal(e)
	}
	uh, e := newNetworkHost(uk, "/ip4/127.0.0.1/tcp/0", true, false)
	if e != nil {
		t.Fatal(e)
	}
	defer uh.Close()
	if _, e = relayclient.Reserve(ctx, uh, info); e == nil {
		t.Fatal("unauthorized relay reservation")
	}
	addr := rh.Addrs()[0].String() + "/p2p/" + rh.ID().String() + "/p2p-circuit/p2p/" + bh.ID().String()
	if _, e = ma.NewMultiaddr(addr); e != nil {
		t.Fatal(e)
	}
	if e = a.connect(ctx, ah, addr); e != nil {
		t.Fatal(e)
	}
	relayed := false
	for _, conn := range ah.Network().ConnsToPeer(bh.ID()) {
		if strings.Contains(conn.RemoteMultiaddr().String(), "/p2p-circuit") {
			relayed = true
		}
	}
	if !relayed {
		t.Fatal("no circuit connection")
	}
	if _, e = a.queue(bh.ID(), "relay-only message", time.Now()); e != nil {
		t.Fatal(e)
	}
	n, e := a.store.flushPending(ctx, bh.ID(), time.Now(), pendingNetwork(ah))
	if e != nil || n != 1 {
		t.Fatalf("flush %d %v", n, e)
	}
	h, e := b.history(ah.ID(), 10, 0)
	if e != nil || len(h) != 1 || h[0].Text != "relay-only message" {
		t.Fatalf("history %+v %v", h, e)
	}
}
