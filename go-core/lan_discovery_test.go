package main

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/zeroconf/v2"
	ma "github.com/multiformats/go-multiaddr"
)

func TestLANDiscoveryBounds(t *testing.T) {
	_, subnet, _ := net.ParseCIDR("192.168.10.0/24")
	p := &lanPlan{scope: &discoveryScope{nets: []*net.IPNet{subnet}}}
	for _, item := range []struct {
		address string
		allowed bool
	}{
		{"/ip4/192.168.10.2/udp/1234/quic-v1", true},
		{"/ip4/192.168.10.2/tcp/1234", true},
		{"/ip4/192.168.11.2/tcp/1234", false},
		{"/ip4/8.8.8.8/tcp/1234", false},
		{"/ip4/127.0.0.1/tcp/1234", false},
		{"/dns4/example.test/tcp/1234", false},
		{"/ip4/192.168.10.2/tcp/1234/p2p-circuit", false},
	} {
		a, e := ma.NewMultiaddr(item.address)
		if e != nil {
			t.Fatal(e)
		}
		if p.allowed(a) != item.allowed {
			t.Fatal("scope", item)
		}
	}
	for _, cfg := range []networkConfig{
		{LANDiscovery: true, Listen: "/ip4/0.0.0.0/tcp/0"},
		{LANDiscovery: true, NAT: true},
		{LANDiscovery: true, AutoSync: true},
		{LANDiscovery: true, Relays: []string{"bad"}},
	} {
		if validateLAN(cfg) == nil {
			t.Fatal("unsafe LAN config", cfg)
		}
	}
	if e := validateLAN(networkConfig{LANDiscovery: true, Listen: lanListen, AutoStart: true}); e != nil {
		t.Fatal(e)
	}
	if retryDelay(1) != 2*time.Second || retryDelay(7) != 60*time.Second {
		t.Fatal("retry bounds")
	}
}
func TestSavedNetworkOptIn(t *testing.T) {
	pw := []byte("test1234")
	root := filepath.Join(t.TempDir(), "alice")
	if _, e := registerUnifiedProfile(root, "alice", "Alice", pw, time.Now()); e != nil {
		t.Fatal(e)
	}
	s := rpcSession{ctx: context.Background()}
	defer s.lock()
	unlock := func() {
		t.Helper()
		if _, e := s.dispatch(rpcRequest{Op: "unlock", Dir: root, Password: string(pw)}); e != nil {
			t.Fatal(e)
		}
	}
	call := func(r rpcRequest) any {
		t.Helper()
		v, e := s.dispatch(r)
		if e != nil {
			t.Fatal(r.Op, e)
		}
		return v
	}
	unlock()
	if call(rpcRequest{Op: "start_saved"}).(runtimeState).Running {
		t.Fatal("default started networking")
	}
	call(rpcRequest{Op: "network_save", Network: networkConfig{AutoStart: true}})
	if s.runtime != nil {
		t.Fatal("save started networking")
	}
	s.lock()
	unlock()
	if s.runtime != nil {
		t.Fatal("unlock unexpectedly starts network")
	}
	if !call(rpcRequest{Op: "start_saved"}).(runtimeState).Running {
		t.Fatal("opt-in not started")
	}
	rt := s.runtime
	call(rpcRequest{Op: "start_saved"})
	if rt != s.runtime {
		t.Fatal("duplicate node")
	}
	call(rpcRequest{Op: "stop"})
	call(rpcRequest{Op: "network_save", Network: networkConfig{AutoStart: false}})
	s.lock()
	unlock()
	if call(rpcRequest{Op: "start_saved"}).(runtimeState).Running {
		t.Fatal("disabled policy ignored")
	}
}

// Explicitly opt-in for the real multicast/socket environment. Uses only
// freshly generated fixture identities, not personal profiles or services.
func TestLANDiscoveryLive(t *testing.T) {
	if os.Getenv("MESHLETTER_TEST_LAN") != "1" {
		t.Skip("set MESHLETTER_TEST_LAN=1 for native multicast integration")
	}
	if _, e := planLAN(); e != nil {
		t.Fatal(e)
	}
	pw := []byte("fixture-lan-password")
	base := t.TempDir()
	mk := func(name string) *chatProfile {
		t.Helper()
		dir := filepath.Join(base, name)
		if _, e := registerUnifiedProfile(dir, name, name, pw, time.Now()); e != nil {
			t.Fatal(e)
		}
		c, e := openChatProfile(dir, pw)
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(c.close)
		return c
	}
	a, b, stranger := mk("alice"), mk("bob"), mk("stranger")
	testLinkAccounts(t, a, b, pw)
	if a.lanPeerAllowed(stranger.store.owner) || stranger.lanPeerAllowed(a.store.owner) {
		t.Fatal("unknown device allowed")
	}
	plan, e := planLAN()
	if e != nil {
		t.Fatal(e)
	}
	infos := parseLANEntry(&zeroconf.ServiceEntry{Text: []string{
		"dnsaddr=/ip4/8.8.8.8/tcp/5555/p2p/" + b.account.Peer,
		"dnsaddr=/ip4/" + plan.ips[0] + "/udp/5555/quic-v1/p2p/" + b.account.Peer,
		"dnsaddr=/ip4/" + plan.ips[0] + "/udp/5555/quic-v1/p2p/" + b.account.Peer,
		"dnsaddr=/ip4/" + plan.ips[0] + "/udp/5555/quic-v1/p2p/" + a.account.Peer,
	}}, plan, a.store.owner)
	if len(infos) != 1 || infos[0].ID != b.store.owner || len(infos[0].Addrs) != 1 {
		t.Fatal("unsafe discovery records")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	start := func(c *chatProfile) *nodeRuntime {
		t.Helper()
		r, e := c.startRuntime(ctx, networkConfig{LANDiscovery: true}, nil, nil)
		if e != nil {
			t.Fatal(e)
		}
		return r
	}
	ar, br, sr := start(a), start(b), start(stranger)
	defer ar.close()
	defer sr.close()
	defer func() { br.close() }()
	wait := func(f func() bool) {
		t.Helper()
		for ctx.Err() == nil {
			if f() {
				return
			}
			time.Sleep(150 * time.Millisecond)
		}
		t.Fatal("LAN delivery timeout", ar.state().LANStatus, ar.state().LANCandidates)
	}
	wait(func() bool { return ar.h.Network().Connectedness(b.store.owner) == network.Connected })
	if _, e := a.queueAccount(testAccountRoot(t, b), "LAN discovery fixture", time.Now()); e != nil {
		t.Fatal(e)
	}
	wait(func() bool {
		h, e := b.accountHistory(testAccountRoot(t, a), 10, 0)
		return e == nil && len(h) == 1 && h[0].Text == "LAN discovery fixture" && testDeliveredCount(a, testAccountRoot(t, b), 1)
	})
	if ar.h.Network().Connectedness(stranger.store.owner) == network.Connected || len(sr.h.Network().Peers()) != 0 {
		t.Fatal("stranger connection")
	}
	br.close()
	wait(func() bool { return ar.h.Network().Connectedness(b.store.owner) != network.Connected })
	br = start(b)
	wait(func() bool { return ar.h.Network().Connectedness(b.store.owner) == network.Connected })
	t.Log("actual private IPv4 mDNS discovery, signed chat/receipt, stranger refusal and restart reconnect passed")
}
