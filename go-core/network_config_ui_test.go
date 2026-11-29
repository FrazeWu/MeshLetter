package main

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
)

func TestDesktopNetworkPreflightReadOnly(t *testing.T) {
	dir := t.TempDir()
	pw := []byte("fixture-network-password")
	mk := func(name string, root bool) *chatProfile {
		t.Helper()
		p := filepath.Join(dir, name)
		if _, e := registerProfileRole(p, name, name, pw, root); e != nil {
			t.Fatal(e)
		}
		c, e := openChatProfile(p, pw)
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { c.close() })
		return c
	}
	a, b, r := mk("alice", false), mk("bob", false), mk("root", true)
	route := "/ip4/127.0.0.1/udp/40000/quic-v1/p2p/" + b.account.Peer
	good := networkConfig{Listen: "/ip4/0.0.0.0/udp/0/quic-v1", Connect: []string{route}, Relays: []string{route}, NAT: true}
	p, e := a.validateNetworkConfig(good)
	if e != nil || len(p.Warnings) < 3 || p.Config.Listen != good.Listen {
		t.Fatal(p, e)
	}
	if !strings.Contains(strings.Join(p.Warnings, " "), "尚未获得有效授权") {
		t.Fatal("missing trust warning")
	}
	if a.canConnect(b.store.owner) {
		t.Fatal("preflight changed trust")
	}
	for _, cfg := range []networkConfig{
		{Listen: "not-an-address"}, {Listen: "/ip4/127.0.0.1/udp/1"}, {Connect: []string{"/p2p/" + b.account.Peer}},
		{Connect: []string{"/ip4/127.0.0.1/tcp/10000/p2p/" + a.account.Peer}},
		{Relays: []string{route, route}}, {Mailboxes: []string{"/dns4/example.test/tcp/80/p2p/" + b.account.Peer}},
		{AutoSync: true, Mailboxes: []string{route}}, {FileRelay: true}, {DiscoverCIDRs: []string{"127.0.0.0/8"}},
		{Bootstrap: []string{route}, DiscoverCIDRs: []string{"192.0.2.0/24"}},
	} {
		if _, e = a.validateNetworkConfig(cfg); e == nil {
			t.Fatalf("invalid config accepted: %+v", cfg)
		}
	}
	if _, e = r.validateNetworkConfig(networkConfig{}); e == nil {
		t.Fatal("offline root accepted network settings")
	}
	s := rpcSession{ctx: context.Background(), profile: a}
	if _, e = s.dispatch(rpcRequest{Op: "network_validate", Network: good}); e != nil || s.runtime != nil {
		t.Fatal("preflight started runtime", e)
	}
	rt, e := a.startRuntime(context.Background(), networkConfig{}, nil, nil)
	if e != nil {
		t.Fatal(e)
	}
	s.runtime = rt
	defer rt.close()
	if _, e = s.dispatch(rpcRequest{Op: "network_validate", Network: networkConfig{Listen: "broken"}}); e == nil {
		t.Fatal("invalid live preflight accepted")
	}
	if s.runtime != rt || !rt.state().Running {
		t.Fatal("preflight disturbed running node")
	}
}

func TestExplicitDialStatus(t *testing.T) {
	base := t.TempDir()
	pw := []byte("fixture-network-password")
	mk := func(name string) *chatProfile {
		t.Helper()
		dir := filepath.Join(base, name)
		if _, e := registerProfile(dir, name, name, pw); e != nil {
			t.Fatal(e)
		}
		c, e := openChatProfile(dir, pw)
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { c.close() })
		return c
	}
	a, b := mk("alice"), mk("bob")
	for _, pair := range [][2]*chatProfile{{a, b}, {b, a}} {
		raw, e := pair[0].exportContact(pair[1].store.owner, time.Now())
		if e != nil {
			t.Fatal(e)
		}
		if e = pair[1].importContact(pair[0].store.owner, raw, time.Now()); e != nil {
			t.Fatal(e)
		}
	}
	k, e := loadIdentity(filepath.Join(base, "other.key"))
	if e != nil {
		t.Fatal(e)
	}
	stranger, e := peer.IDFromPrivateKey(k)
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	br, e := b.startRuntime(ctx, networkConfig{Listen: "/ip4/127.0.0.1/udp/0/quic-v1"}, nil, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer br.close()
	route := br.state().Addresses[0]
	bad := "/ip4/127.0.0.1/tcp/12345/p2p/" + stranger.String()
	ar, e := a.startRuntime(ctx, networkConfig{Listen: "/ip4/127.0.0.1/udp/0/quic-v1", Connect: []string{route, bad}}, nil, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer ar.close()
	for ctx.Err() == nil {
		st := ar.state()
		states := map[string]string{}
		for _, v := range st.DialStatus {
			states[v.Route] = v.State
		}
		if states[route] == "connected" && states[bad] == "untrusted" {
			if st.NAT || st.HolePunchEnabled || len(st.HolePunchEvents) != 0 {
				t.Fatal("unexpected NAT claim", st)
			}
			for _, v := range st.Connections {
				if v.Peer == b.account.Peer && v.Path == "direct" && strings.Contains(v.RemoteAddress, "/quic-v1") {
					return
				}
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("unexpected dial status: %+v", ar.state())
}
