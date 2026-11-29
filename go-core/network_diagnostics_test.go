package main

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/peer"
	relayservice "github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/relay"
	"github.com/libp2p/go-libp2p/p2p/protocol/holepunch"
	ma "github.com/multiformats/go-multiaddr"
)

func TestLiteralServiceRoutesTCPAndQUIC(t *testing.T) {
	k, e := loadIdentity(filepath.Join(t.TempDir(), "identity"))
	if e != nil {
		t.Fatal(e)
	}
	id, e := peer.IDFromPrivateKey(k)
	if e != nil {
		t.Fatal(e)
	}
	suffix := "/p2p/" + id.String()
	for _, a := range []string{"/ip4/127.0.0.1/tcp/1234", "/ip6/::1/tcp/1234", "/ip4/192.0.2.1/udp/1234/quic-v1", "/ip6/2001:db8::1/udp/1234/quic-v1"} {
		r, e := mailboxRoutes([]string{a + suffix})
		if e != nil || len(r) != 1 || r[0].id != id {
			t.Fatal(a, e)
		}
	}
	for _, a := range []string{"/ip4/0.0.0.0/udp/1234/quic-v1", "/ip4/255.255.255.255/udp/1234/quic-v1", "/ip4/224.0.0.1/udp/1234/quic-v1", "/ip4/169.254.0.1/udp/1234/quic-v1", "/ip6/::/tcp/1234", "/ip6/fe80::1/udp/1234/quic-v1", "/ip4/127.0.0.1/udp/0/quic-v1", "/ip4/127.0.0.1/udp/1234", "/ip4/127.0.0.1/udp/1234/quic", "/dns4/example.test/tcp/1234", "/ip4/127.0.0.1/tcp/1234/ws"} {
		if v, e := ma.NewMultiaddr(a + suffix); e == nil && mailboxScope(v) {
			t.Fatal("unsafe route accepted", a)
		}
	}
	a := "/ip4/127.0.0.1/udp/1234/quic-v1" + suffix
	if _, e = mailboxRoutes([]string{a, a}); e == nil {
		t.Fatal("duplicate operator identity accepted")
	}
	if v, e := ma.NewMultiaddr(a + "/p2p-circuit" + suffix); e == nil && mailboxScope(v) {
		t.Fatal("nested circuit accepted")
	}
}

func TestNetworkDiagnosticsBounded(t *testing.T) {
	d := &networkDiagnostics{}
	for i := 0; i < 100; i++ {
		d.Trace(&holepunch.Event{Timestamp: int64(i) * 1000000, Type: "test"})
	}
	out := d.snapshot()
	if len(out) != 64 || out[0].At != 36 || out[63].At != 99 {
		t.Fatal("unexpected diagnostics ring", len(out))
	}
	out[0].At = -1
	if d.snapshot()[0].At != 36 {
		t.Fatal("snapshot changed internal state")
	}
}

func TestQUICRelayFallbackAndReservationRestart(t *testing.T) {
	root := t.TempDir()
	pass := []byte("temporary-network-fixture")
	makeProfile := func(name string) *chatProfile {
		t.Helper()
		dir := filepath.Join(root, name)
		if _, e := registerProfile(dir, name, name, pass); e != nil {
			t.Fatal(e)
		}
		c, e := openChatProfile(dir, pass)
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { c.close() })
		return c
	}
	a, b := makeProfile("alice"), makeProfile("bob")
	for _, pair := range [][2]*chatProfile{{a, b}, {b, a}} {
		raw, e := pair[0].exportContact(pair[1].store.owner, time.Now())
		if e != nil {
			t.Fatal(e)
		}
		if e = pair[1].importContact(pair[0].store.owner, raw, time.Now()); e != nil {
			t.Fatal(e)
		}
	}
	k, e := loadIdentity(filepath.Join(root, "relay.key"))
	if e != nil {
		t.Fatal(e)
	}
	var rh host.Host
	var svc *relayservice.Relay
	openRelay := func(addr string) {
		t.Helper()
		rh, e = newNetworkHost(k, addr, true, false)
		if e != nil {
			t.Fatal(e)
		}
		rc := relayservice.DefaultResources()
		rc.ReservationTTL = 10 * time.Minute
		svc, e = relayservice.New(rh, relayservice.WithACL(relayACL{a.store.owner: true, b.store.owner: true}), relayservice.WithResources(rc))
		if e != nil {
			rh.Close()
			t.Fatal(e)
		}
	}
	closeRelay := func() {
		if svc != nil {
			svc.Close()
			svc = nil
		}
		if rh != nil {
			rh.Close()
			rh = nil
		}
	}
	defer closeRelay()
	openRelay("/ip4/127.0.0.1/udp/0/quic-v1")
	listen := rh.Addrs()[0].String()
	route := listen + "/p2p/" + rh.ID().String()
	ctx, cancel := context.WithTimeout(context.Background(), 70*time.Second)
	defer cancel()
	cfg := networkConfig{Listen: "/ip4/127.0.0.1/udp/0/quic-v1", Relays: []string{route}}
	ar, e := a.startRuntime(ctx, cfg, nil, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer ar.close()
	br, e := b.startRuntime(ctx, cfg, nil, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer br.close()
	wait := func(name string, f func() bool) {
		t.Helper()
		end := time.Now().Add(30 * time.Second)
		for time.Now().Before(end) && ctx.Err() == nil {
			if f() {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatalf("timeout %s: Alice=%+v Bob=%+v", name, ar.state(), br.state())
	}
	wait("both reservations", func() bool { return len(ar.state().Relays) == 1 && len(br.state().Relays) == 1 })
	old := ar.state().RelayStatus[0]
	if !relayReservationUsable(ar.h, old, time.Now()) {
		t.Fatal("fresh reservation unavailable")
	}
	if relayReservationUsable(ar.h, old, time.UnixMilli(old.VerifiedAt).Add(relayHealthMaxAge+time.Millisecond)) {
		t.Fatal("stale health check accepted")
	}

	if _, e = a.queue(b.store.owner, "first automatic circuit", time.Now()); e != nil {
		t.Fatal(e)
	}
	wait("automatic circuit delivery", func() bool {
		st, e := a.store.queueStatus(b.store.owner, time.Now())
		return e == nil && st.Delivered == 1
	})
	hasCircuit := false
	for _, c := range ar.state().Connections {
		if c.Peer == b.store.owner.String() && c.Path == "relay" && strings.Contains(c.RemoteAddress, "/p2p-circuit") {
			hasCircuit = true
		}
	}
	if !hasCircuit {
		t.Fatal("delivery did not use configured circuit")
	}
	closeRelay()
	wait("stale address removed", func() bool { return len(ar.state().Relays) == 0 && len(br.state().Relays) == 0 })
	if _, e = a.queue(b.store.owner, "second after relay restart", time.Now()); e != nil {
		t.Fatal(e)
	}
	openRelay(listen)
	wait("renewed reservation", func() bool {
		as, bs := ar.state(), br.state()
		return len(as.Relays) == 1 && len(bs.Relays) == 1 && as.RelayStatus[0].LastAttempt > old.LastAttempt
	})
	wait("delivery after relay restart", func() bool {
		st, e := a.store.queueStatus(b.store.owner, time.Now())
		return e == nil && st.Delivered == 2
	})
	hist, e := b.history(a.store.owner, 10, 0)
	if e != nil || len(hist) != 2 {
		t.Fatal("deduplication after relay restart", hist, e)
	}
}
