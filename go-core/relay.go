package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	libp2p "github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/peer"
	relayclient "github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/client"
	relayservice "github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/relay"
	"github.com/libp2p/go-libp2p/p2p/protocol/holepunch"
	ma "github.com/multiformats/go-multiaddr"
)

type relayACL map[peer.ID]bool

func (a relayACL) AllowReserve(p peer.ID, _ ma.Multiaddr) bool { return a[p] }
func (a relayACL) AllowConnect(src peer.ID, _ ma.Multiaddr, dest peer.ID) bool {
	return src != dest && a[src] && a[dest]
}
func newNetworkHost(k crypto.PrivKey, listen string, enableRelay, nat bool, extra ...libp2p.Option) (host.Host, error) {
	return newNetworkHostWithDiagnostics(k, listen, enableRelay, nat, nil, extra...)
}
func newNetworkHostWithDiagnostics(k crypto.PrivKey, listen string, enableRelay, nat bool, diag *networkDiagnostics, extra ...libp2p.Option) (host.Host, error) {
	if !enableRelay && !nat && len(extra) == 0 {
		return newHost(k, listen)
	}
	opts := []libp2p.Option{libp2p.Identity(k), libp2p.ListenAddrStrings(listen)}
	if enableRelay {
		opts = append(opts, libp2p.EnableRelay())
	} else {
		opts = append(opts, libp2p.DisableRelay())
	}
	if nat {
		opts = append(opts, libp2p.NATPortMap())
		if enableRelay {
			if diag != nil {
				opts = append(opts, libp2p.EnableHolePunching(holepunch.WithTracer(diag)))
			} else {
				opts = append(opts, libp2p.EnableHolePunching())
			}
		}
	}
	return libp2p.New(append(opts, extra...)...)
}
func runRelay(args []string) error {
	f := flag.NewFlagSet("relay", flag.ContinueOnError)
	root := f.String("dir", ".p2pchat-go-relay", "private relay directory")
	listen := f.String("listen", "/ip4/127.0.0.1/tcp/0", "listen address")
	var permits stringsFlag
	f.Var(&permits, "allow", "allowed relay client PeerID (repeatable)")
	if e := f.Parse(args); e != nil {
		return e
	}
	if f.NArg() != 0 || len(permits) < 1 || len(permits) > 256 {
		return fmt.Errorf("relay requires explicit 1..256 --allow peers")
	}
	allow := relayACL{}
	for _, p := range permits {
		id, e := peer.Decode(p)
		if e != nil {
			return e
		}
		allow[id] = true
	}
	dir, e := filepath.Abs(*root)
	if e != nil {
		return e
	}
	if e = os.Mkdir(dir, 0700); e != nil && !os.IsExist(e) {
		return e
	}
	st, e := os.Lstat(dir)
	if e != nil {
		return e
	}
	if !st.IsDir() || st.Mode().Perm()&0077 != 0 {
		return fmt.Errorf("unsafe relay root")
	}
	unlock, e := lockRuntime(dir)
	if e != nil {
		return e
	}
	defer unlock()
	key, e := loadIdentity(filepath.Join(dir, "identity.key"))
	if e != nil {
		return e
	}
	h, e := newNetworkHost(key, *listen, true, false)
	if e != nil {
		return e
	}
	defer h.Close()
	rc := relayservice.DefaultResources()
	rc.ReservationTTL = 10 * time.Minute
	rc.MaxReservations = 64
	rc.MaxCircuits = 4
	rc.Limit = &relayservice.RelayLimit{Duration: 2 * time.Minute, Data: 4 * 1024 * 1024}
	service, e := relayservice.New(h, relayservice.WithACL(allow), relayservice.WithResources(rc))
	if e != nil {
		return e
	}
	defer service.Close()
	for _, a := range h.Addrs() {
		fmt.Printf("LISTEN %s/p2p/%s\n", a, h.ID())
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	<-ctx.Done()
	return nil
}
func maintainRelays(ctx context.Context, h host.Host, routes []mailboxRoute, update func(relayDiagnostic)) {
	if len(routes) == 0 {
		return
	}
	reservations := map[peer.ID]relayDiagnostic{}
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	for {
		for _, r := range routes {
			if ctx.Err() != nil {
				return
			}
			now := time.Now()
			prior := reservations[r.id]
			valid := relayReservationUsable(h, prior, now)
			if valid && now.Add(time.Minute).UnixMilli() < prior.Expires && now.UnixMilli()-prior.VerifiedAt < relayRefreshInterval.Milliseconds() {
				continue
			}
			status := relayDiagnostic{Peer: r.id.String(), Route: r.address, State: "connecting", LastAttempt: now.UnixMilli()}
			if valid {
				status.State = "renewing"
				status.Expires = prior.Expires
				status.VerifiedAt = prior.VerifiedAt
				status.connectionEpoch = prior.connectionEpoch
			}
			update(status)
			a, e := ma.NewMultiaddr(r.address)
			if e != nil {
				continue
			}
			info, e := peer.AddrInfoFromP2pAddr(a)
			if e != nil {
				continue
			}
			attempt, cancel := context.WithTimeout(ctx, 5*time.Second)
			reservation, e := relayclient.Reserve(attempt, h, *info)
			cancel()
			if e == nil {
				epoch := relayConnectionEpoch(h, r.id)
				if epoch != "" {
					status.State = "reserved"
					status.Expires = reservation.Expiration.UnixMilli()
					status.VerifiedAt = time.Now().UnixMilli()
					status.connectionEpoch = epoch
					reservations[r.id] = status
				} else {
					e = fmt.Errorf("relay disconnected during reservation")
				}
			}
			if e != nil {
				delete(reservations, r.id)
				status.State = "unavailable"
				status.Expires = 0
				status.VerifiedAt = 0
				status.connectionEpoch = ""
			}
			update(status)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
