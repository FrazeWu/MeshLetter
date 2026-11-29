package main

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/libp2p/go-libp2p/core/control"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/zeroconf/v2"
	ma "github.com/multiformats/go-multiaddr"
)

const lanService = "_meshletter._udp"
const lanListen = "/ip4/127.0.0.1/udp/0/quic-v1"
const lanCacheLimit = 128
const lanAddressLimit = 4

type lanPlan struct {
	scope      *discoveryScope
	interfaces []net.Interface
	ips        []string
}

func privateIPv4(ip net.IP) bool {
	return ip != nil && ip.To4() != nil && ip.IsPrivate()
}

// A LAN profile has no public listener, NAT, relay, mailbox or DHT route.
// Never silently replace existing operator settings with a LAN preset.
func validateLAN(cfg networkConfig) error {
	if !cfg.LANDiscovery {
		return nil
	}
	if cfg.Listen != "" && cfg.Listen != lanListen {
		return fmt.Errorf("LAN discovery requires the private LAN listen preset")
	}
	if cfg.NAT || cfg.AutoSync || len(cfg.Connect)+len(cfg.Mailboxes)+len(cfg.Relays)+len(cfg.Bootstrap)+len(cfg.DiscoverCIDRs) != 0 {
		return fmt.Errorf("LAN discovery cannot be combined with explicit routes, NAT or remote services")
	}
	return nil
}

func planLAN() (*lanPlan, error) {
	ifaces, e := net.Interfaces()
	if e != nil {
		return nil, e
	}
	p := &lanPlan{scope: &discoveryScope{}}
	seen := map[string]bool{}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagMulticast == 0 || iface.Flags&(net.FlagLoopback|net.FlagPointToPoint) != 0 {
			continue
		}
		addrs, e := iface.Addrs()
		if e != nil {
			continue
		}
		used := false
		for _, a := range addrs {
			ipnet, ok := a.(*net.IPNet)
			if !ok || !privateIPv4(ipnet.IP) {
				continue
			}
			ip := ipnet.IP.To4()
			ones, bits := ipnet.Mask.Size()
			if bits != 32 || ones < 8 || seen[ip.String()] {
				continue
			}
			p.scope.nets = append(p.scope.nets, &net.IPNet{IP: ip.Mask(ipnet.Mask), Mask: ipnet.Mask})
			p.ips = append(p.ips, ip.String())
			seen[ip.String()] = true
			used = true
			if len(p.ips) >= lanAddressLimit {
				break
			}
		}
		if used {
			p.interfaces = append(p.interfaces, iface)
		}
		if len(p.ips) >= lanAddressLimit {
			break
		}
	}
	if len(p.ips) == 0 {
		return nil, fmt.Errorf("no private IPv4 multicast interface; use a trusted node or retry after connecting to LAN")
	}
	return p, nil
}
func (p *lanPlan) allowed(a ma.Multiaddr) bool {
	if a == nil || !p.scope.allowedAddr(a) {
		return false
	}
	ps := a.Protocols()
	if len(ps) != 2 && len(ps) != 3 {
		return false
	}
	if ps[0].Code != ma.P_IP4 {
		return false
	}
	v, e := a.ValueForProtocol(ma.P_IP4)
	if e != nil || !privateIPv4(net.ParseIP(v)) {
		return false
	}
	if len(ps) == 2 {
		return ps[1].Code == ma.P_TCP
	}
	return ps[1].Code == ma.P_UDP && ps[2].Code == ma.P_QUIC_V1
}

func (c *chatProfile) lanPeerAllowed(id peer.ID) bool {
	if id == c.store.owner {
		return false
	}
	tx, e := c.store.db.Begin()
	if e != nil {
		return false
	}
	defer tx.Rollback()
	local, e := accountRootTx(tx)
	if e != nil || local == "" {
		return false
	}
	own, e := accountRegistryTx(tx, local)
	if e != nil {
		return false
	}
	approved := false
	for _, g := range own.Body.Devices {
		if g.Request.Body.Device == c.account.Peer && g.Revoked == nil {
			approved = true
			break
		}
	}
	if !approved {
		return false
	}
	remote, e := c.accountPeerRootTx(tx, id)
	if e != nil {
		return false
	}
	if remote != local && c.accountFriendAllowed(tx, local, remote, nil, time.Now()) != nil {
		return false
	}
	reg, e := accountRegistryTx(tx, remote)
	if e != nil {
		return false
	}
	for _, g := range reg.Body.Devices {
		if g.Request.Body.Device == id.String() {
			return g.Revoked == nil
		}
	}
	return false
}

type lanGate struct {
	p *lanPlan
	c *chatProfile
}

func (g lanGate) InterceptPeerDial(id peer.ID) bool { return g.c.lanPeerAllowed(id) }
func (g lanGate) InterceptAddrDial(id peer.ID, a ma.Multiaddr) bool {
	return g.p.allowed(a) && g.c.lanPeerAllowed(id)
}
func (g lanGate) InterceptAccept(c network.ConnMultiaddrs) bool {
	return g.p.allowed(c.RemoteMultiaddr())
}
func (g lanGate) InterceptSecured(_ network.Direction, id peer.ID, c network.ConnMultiaddrs) bool {
	return g.p.allowed(c.RemoteMultiaddr()) && g.c.lanPeerAllowed(id)
}
func (g lanGate) InterceptUpgraded(c network.Conn) (bool, control.DisconnectReason) {
	return g.p.allowed(c.RemoteMultiaddr()) && g.c.lanPeerAllowed(c.RemotePeer()), 0
}

func startLANAdvertiser(h host.Host, p *lanPlan) (*zeroconf.Server, error) {
	var txt, ips []string
	seen := map[string]bool{}
	port := 0
	for _, a := range h.Addrs() {
		if !p.allowed(a) {
			continue
		}
		ip, _ := a.ValueForProtocol(ma.P_IP4)
		local := false
		for _, x := range p.ips {
			if x == ip {
				local = true
				break
			}
		}
		if !local {
			continue
		}
		if !seen[ip] {
			ips = append(ips, ip)
			seen[ip] = true
		}
		txt = append(txt, "dnsaddr="+a.String()+"/p2p/"+h.ID().String())
		// SRV port is informational; clients use the complete TXT multiaddr.
		if port == 0 {
			if value, err := a.ValueForProtocol(ma.P_UDP); err == nil {
				port, _ = strconv.Atoi(value)
			}
		}
		if len(txt) >= lanAddressLimit {
			break
		}
	}
	if len(txt) == 0 {
		return nil, fmt.Errorf("LAN listener has no private address")
	}
	instance := uuid.NewString()
	return zeroconf.RegisterProxy(instance, lanService, "local", port, instance, ips, txt, p.interfaces, zeroconf.TTL(60))
}

// TXT records are unauthenticated location hints, never grants. Filter before
// any peerstore insertion/dial and restrict retained entries, addresses and age.
func parseLANEntry(entry *zeroconf.ServiceEntry, p *lanPlan, self peer.ID) []peer.AddrInfo {
	if entry == nil || len(entry.Text) > 16 || (!entry.Expiry.IsZero() && time.Now().After(entry.Expiry)) {
		return nil
	}
	var out []peer.AddrInfo
	for _, v := range entry.Text {
		if len(v) > 512 || !strings.HasPrefix(v, "dnsaddr=") {
			continue
		}
		addr, e := ma.NewMultiaddr(strings.TrimPrefix(v, "dnsaddr="))
		if e != nil {
			continue
		}
		info, e := peer.AddrInfoFromP2pAddr(addr)
		if e != nil || info.ID == self || len(info.Addrs) != 1 || !p.allowed(info.Addrs[0]) {
			continue
		}
		found := false
		for i := range out {
			if out[i].ID != info.ID {
				continue
			}
			found = true
			duplicate := false
			for _, a := range out[i].Addrs {
				if a.Equal(info.Addrs[0]) {
					duplicate = true
				}
			}
			if !duplicate && len(out[i].Addrs) < lanAddressLimit {
				out[i].Addrs = append(out[i].Addrs, info.Addrs[0])
			}
		}
		if !found && len(out) < lanAddressLimit {
			out = append(out, *info)
		}
	}
	return out
}

type lanCandidate struct {
	info       peer.AddrInfo
	seen, next time.Time
	failures   int
}

func retryDelay(failures int) time.Duration {
	if failures < 1 {
		return 2 * time.Second
	}
	if failures > 6 {
		return 60 * time.Second
	}
	return min(time.Duration(1<<failures)*time.Second, 60*time.Second)
}
func (c *chatProfile) lanDialStep(ctx context.Context, r *nodeRuntime, cache map[peer.ID]*lanCandidate) {
	now := time.Now()
	ids := make([]peer.ID, 0, len(cache))
	for id, v := range cache {
		if !c.lanPeerAllowed(id) {
			_ = r.h.Network().ClosePeer(id)
			delete(cache, id)
			continue
		}
		if now.Sub(v.seen) > 3*time.Minute {
			delete(cache, id)
			continue
		}
		if r.h.Network().Connectedness(id) == network.Connected {
			v.failures = 0
			v.next = now.Add(2 * time.Second)
			continue
		}
		if !now.Before(v.next) {
			ids = append(ids, id)
		}
	}
	sort.Slice(ids, func(i, j int) bool {
		a, b := cache[ids[i]], cache[ids[j]]
		if a.next.Equal(b.next) {
			return ids[i].String() < ids[j].String()
		}
		return a.next.Before(b.next)
	})
	for _, id := range ids[:min(2, len(ids))] {
		if ctx.Err() != nil || !c.lanPeerAllowed(id) {
			continue
		}
		v := cache[id]
		attempt, cancel := context.WithTimeout(ctx, 2*time.Second)
		e := r.h.Connect(attempt, v.info)
		cancel()
		if e != nil {
			v.failures = min(v.failures+1, 7)
		} else {
			v.failures = 0
		}
		v.next = time.Now().Add(retryDelay(v.failures))
	}
}
func (c *chatProfile) runLAN(ctx context.Context, r *nodeRuntime, p *lanPlan, server *zeroconf.Server) {
	defer server.Shutdown()
	cache := map[peer.ID]*lanCandidate{}
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	for ctx.Err() == nil {
		// Bound resolver lifetime and periodically rediscover changed addresses
		// or a newly approved friend. No permanent cache of unknown devices.
		browse, cancel := context.WithTimeout(ctx, 45*time.Second)
		entries := make(chan *zeroconf.ServiceEntry, 32)
		done := make(chan error, 1)
		go func() {
			done <- zeroconf.Browse(browse, lanService, "local", entries, zeroconf.SelectIfaces(p.interfaces), zeroconf.SelectIPTraffic(zeroconf.IPv4))
		}()
		ended := false
		var browseErr error
		for !ended {
			select {
			case e := <-done:
				browseErr = e
				ended = true
			case <-browse.Done():
				ended = true
				// The resolver may be blocked publishing a full channel.
				// Drain until Browse returns after cancellation.
			drain:
				for {
					select {
					case browseErr = <-done:
						break drain
					case _, ok := <-entries:
						if !ok {
							entries = nil
						}
					}
				}
			case entry, ok := <-entries:
				if !ok {
					entries = nil
					continue
				}
				for _, info := range parseLANEntry(entry, p, r.h.ID()) {
					if !c.lanPeerAllowed(info.ID) {
						continue
					}
					v := cache[info.ID]
					if v == nil {
						if len(cache) >= lanCacheLimit {
							continue
						}
						v = &lanCandidate{}
						cache[info.ID] = v
					}
					// Do not reset retry backoff on repeated untrusted advertisements.
					v.info = info
					v.seen = time.Now()
				}
			case <-tick.C:
				c.lanDialStep(browse, r, cache)
				r.mu.Lock()
				r.lanCandidates = len(cache)
				r.mu.Unlock()
			}
		}
		cancel()
		if ctx.Err() != nil {
			return
		}
		r.mu.Lock()
		r.lanStatus = "discovering"
		if browseErr != nil {
			r.lanStatus = "retrying"
		}
		r.mu.Unlock()
		if browseErr != nil {
			select {
			case <-ctx.Done():
				return
			case <-time.After(5 * time.Second):
			}
		}
	}
}

// Retry explicit trusted routes with bounded exponential backoff. A
// disconnected route is retried promptly; a persistent failure cannot
// monopolize the worker or repeatedly hit the same endpoint every tick.
func (c *chatProfile) runExplicitDials(ctx context.Context, r *nodeRuntime, routes []string) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	cursor := 0
	for ctx.Err() == nil {
		budget := 4
		for scanned := 0; scanned < len(routes) && budget > 0; scanned++ {
			if ctx.Err() != nil {
				return
			}
			route := routes[cursor]
			cursor = (cursor + 1) % len(routes)
			r.mu.Lock()
			v := r.dials[route]
			r.mu.Unlock()
			id, e := peer.Decode(v.Peer)
			now := time.Now()
			if e != nil {
				v.State = "invalid"
				v.NextAttempt = 0
			} else if !c.canConnect(id) {
				v.State = "untrusted"
				v.NextAttempt = 0
				v.Failures = 0
			} else if connected := r.h.Network().Connectedness(id); connected == network.Connected || connected == network.Limited {
				v.State = "connected"
				v.NextAttempt = 0
				v.Failures = 0
			} else {
				if now.UnixMilli() < v.NextAttempt {
					continue
				}
				budget--
				v.State = "connecting"
				v.LastAttempt = now.UnixMilli()
				r.mu.Lock()
				r.dials[route] = v
				r.mu.Unlock()
				attempt, cancel := context.WithTimeout(ctx, 3*time.Second)
				e = c.connect(attempt, r.h, route)
				cancel()
				if e != nil {
					v.State = "failed"
					v.Failures = min(v.Failures+1, 7)
					v.NextAttempt = time.Now().Add(retryDelay(v.Failures)).UnixMilli()
				} else {
					v.State = "connected"
					v.Failures = 0
					v.NextAttempt = 0
				}
			}
			r.mu.Lock()
			r.dials[route] = v
			r.mu.Unlock()
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
