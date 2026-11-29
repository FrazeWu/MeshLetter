package main

import (
	"context"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	libp2p "github.com/libp2p/go-libp2p"
	dht "github.com/libp2p/go-libp2p-kad-dht"
	"github.com/libp2p/go-libp2p/core/control"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	ma "github.com/multiformats/go-multiaddr"
)

const discoveryPrefix = "/p2pchat-lab"

type discoveryScope struct {
	nets  []*net.IPNet
	allow map[peer.ID]bool
}

func newDiscoveryScope(cidrs []string, allow map[peer.ID]bool) (*discoveryScope, error) {
	if len(cidrs) == 0 {
		cidrs = []string{"127.0.0.0/8", "::1/128"}
	}
	if len(cidrs) > 16 {
		return nil, fmt.Errorf("at most 16 discovery CIDRs")
	}
	s := &discoveryScope{allow: allow}
	for _, v := range cidrs {
		_, n, e := net.ParseCIDR(v)
		if e != nil {
			return nil, e
		}
		ones, _ := n.Mask.Size()
		if ones == 0 {
			return nil, fmt.Errorf("unrestricted discovery CIDR is not supported")
		}
		s.nets = append(s.nets, n)
	}
	return s, nil
}
func (s *discoveryScope) allowedPeer(id peer.ID) bool { return s.allow == nil || s.allow[id] }
func (s *discoveryScope) allowedAddr(a ma.Multiaddr) bool {
	p := a.Protocols()
	if len(p) < 2 || (p[0].Code != ma.P_IP4 && p[0].Code != ma.P_IP6) {
		return false
	}
	if p[1].Code != ma.P_TCP && p[1].Code != ma.P_UDP {
		return false
	}
	v, e := a.ValueForProtocol(p[0].Code)
	if e != nil {
		return false
	}
	ip := net.ParseIP(v)
	if ip == nil || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() {
		return false
	}
	for _, n := range s.nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}
func (s *discoveryScope) directAddresses(addrs []ma.Multiaddr) []ma.Multiaddr {
	out := make([]ma.Multiaddr, 0, min(len(addrs), 8))
	for _, a := range addrs {
		if !s.allowedAddr(a) {
			continue
		}
		p := a.Protocols()
		if len(p) == 2 && p[1].Code == ma.P_TCP || len(p) == 3 && p[1].Code == ma.P_UDP && p[2].Code == ma.P_QUIC_V1 {
			out = append(out, a)
			if len(out) == 8 {
				break
			}
		}
	}
	return out
}
func (s *discoveryScope) InterceptPeerDial(id peer.ID) bool { return s.allowedPeer(id) }
func (s *discoveryScope) InterceptAddrDial(id peer.ID, a ma.Multiaddr) bool {
	return s.allowedPeer(id) && s.allowedAddr(a)
}
func (s *discoveryScope) InterceptAccept(c network.ConnMultiaddrs) bool {
	return s.allowedAddr(c.RemoteMultiaddr())
}
func (s *discoveryScope) InterceptSecured(_ network.Direction, id peer.ID, c network.ConnMultiaddrs) bool {
	return s.allowedPeer(id) && s.allowedAddr(c.RemoteMultiaddr())
}
func (s *discoveryScope) InterceptUpgraded(c network.Conn) (bool, control.DisconnectReason) {
	return s.allowedPeer(c.RemotePeer()) && s.allowedAddr(c.RemoteMultiaddr()), 0
}

func discoveryBootstrap(routes []string, s *discoveryScope) ([]peer.AddrInfo, error) {
	if len(routes) > 8 {
		return nil, fmt.Errorf("at most 8 explicit discovery bootstrap nodes")
	}
	out := make([]peer.AddrInfo, 0, len(routes))
	seen := map[peer.ID]bool{}
	for _, v := range routes {
		a, e := ma.NewMultiaddr(v)
		if e != nil {
			return nil, e
		}
		p, e := peer.AddrInfoFromP2pAddr(a)
		if e != nil || !s.allowedPeer(p.ID) || seen[p.ID] {
			return nil, fmt.Errorf("invalid or duplicate bootstrap")
		}
		p.Addrs = s.directAddresses(p.Addrs)
		if len(p.Addrs) == 0 {
			return nil, fmt.Errorf("bootstrap address outside discovery CIDRs")
		}
		seen[p.ID] = true
		out = append(out, *p)
	}
	return out, nil
}
func newDiscovery(ctx context.Context, h host.Host, s *discoveryScope, boot []peer.AddrInfo) (*dht.IpfsDHT, error) {
	// Peer routing only: no public IPFS protocol, message values, provider records,
	// or public username directory. Bootstrap is always explicitly configured.
	return dht.New(h, dht.Mode(dht.ModeServer), dht.ProtocolPrefix(discoveryPrefix), dht.DisableValues(), dht.DisableProviders(), dht.BootstrapPeers(boot...), dht.AddressFilter(s.directAddresses),
		dht.QueryFilter(func(_ any, p peer.AddrInfo) bool { return s.allowedPeer(p.ID) && len(s.directAddresses(p.Addrs)) > 0 }),
		dht.RoutingTableFilter(func(_ any, id peer.ID) bool { return s.allowedPeer(id) }))
}
func dialDiscovery(ctx context.Context, h host.Host, d *dht.IpfsDHT, s *discoveryScope, id peer.ID) error {
	if !s.allowedPeer(id) {
		return fmt.Errorf("peer outside discovery policy")
	}
	info, e := d.FindPeer(ctx, id)
	if e != nil {
		return e
	}
	if info.ID != id {
		return fmt.Errorf("discovery peer mismatch")
	}
	info.Addrs = s.directAddresses(info.Addrs)
	if len(info.Addrs) == 0 {
		return fmt.Errorf("no scoped peer address")
	}
	return h.Connect(ctx, info)
}
func (c *chatProfile) discoveryTargets() ([]peer.ID, error) {
	if root, e := c.accountRoot(); e != nil {
		return nil, e
	} else if root != "" {
		return c.accountTargets()
	}
	if e := initPending(c.store.db); e != nil {
		return nil, e
	}
	if e := c.initFiles(); e != nil {
		return nil, e
	}
	// Query only contacts with an outstanding operation; avoid broadcasting
	// or routinely querying the full friend graph.
	rows, e := c.store.db.Query("SELECT DISTINCT recipient FROM pending WHERE delivered IS NULL UNION SELECT DISTINCT peer FROM files WHERE direction='incoming' AND state IN ('accepted','received') AND expires>?", time.Now().UnixMilli())
	if e != nil {
		return nil, e
	}
	var all []peer.ID
	for rows.Next() {
		var raw string
		if e = rows.Scan(&raw); e != nil {
			rows.Close()
			return nil, e
		}
		id, e := peer.Decode(raw)
		if e != nil {
			rows.Close()
			return nil, e
		}
		all = append(all, id)
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return nil, e
	}
	return all, nil
}
func runDiscoveryWorker(ctx context.Context, h host.Host, d *dht.IpfsDHT, s *discoveryScope, boot []peer.AddrInfo, c *chatProfile) {
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	bootstrapped := false
	for {
		for _, b := range boot {
			if ctx.Err() != nil {
				return
			}
			if h.Network().Connectedness(b.ID) == network.Connected {
				continue
			}
			attempt, cancel := context.WithTimeout(ctx, 3*time.Second)
			_ = h.Connect(attempt, b)
			cancel()
		}
		if !bootstrapped && d.RoutingTable().Size() > 0 {
			_ = d.Bootstrap(ctx)
			bootstrapped = true
		}
		if c != nil {
			targets, e := c.discoveryTargets()
			if e == nil {
				count := 0
				for _, id := range targets {
					if ctx.Err() != nil {
						return
					}
					if !c.canConnect(id) || h.Network().Connectedness(id) == network.Connected || h.Network().Connectedness(id) == network.Limited {
						continue
					}
					attempt, cancel := context.WithTimeout(ctx, 4*time.Second)
					_ = dialDiscovery(attempt, h, d, s, id)
					cancel()
					count++
					if count >= 8 {
						break
					}
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
func runDiscovery(args []string) error {
	f := flag.NewFlagSet("discovery", flag.ContinueOnError)
	root := f.String("dir", ".p2pchat-go-discovery", "private discovery directory")
	listen := f.String("listen", "/ip4/127.0.0.1/tcp/0", "listen address")
	var permits, cidrs, boots stringsFlag
	f.Var(&permits, "allow", "allowed discovery peer (repeatable)")
	f.Var(&cidrs, "discover-cidr", "permitted network CIDR")
	f.Var(&boots, "bootstrap", "explicit bootstrap address")
	if e := f.Parse(args); e != nil {
		return e
	}
	if f.NArg() != 0 || len(permits) == 0 || len(permits) > 256 {
		return fmt.Errorf("discovery requires 1..256 explicit --allow peers")
	}
	allow := map[peer.ID]bool{}
	for _, v := range permits {
		id, e := peer.Decode(v)
		if e != nil {
			return e
		}
		allow[id] = true
	}
	s, e := newDiscoveryScope(cidrs, allow)
	if e != nil {
		return e
	}
	boot, e := discoveryBootstrap(boots, s)
	if e != nil {
		return e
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
		return fmt.Errorf("unsafe discovery directory")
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
	h, e := newNetworkHost(key, *listen, false, false, libp2p.ConnectionGater(s))
	if e != nil {
		return e
	}
	defer h.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	d, e := newDiscovery(ctx, h, s, boot)
	if e != nil {
		return e
	}
	defer d.Close()
	for _, a := range h.Addrs() {
		fmt.Printf("LISTEN %s/p2p/%s\n", a, h.ID())
	}
	runDiscoveryWorker(ctx, h, d, s, boot, nil)
	return nil
}
