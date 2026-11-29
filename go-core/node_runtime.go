package main

import (
	"context"
	"fmt"
	libp2p "github.com/libp2p/go-libp2p"
	dht "github.com/libp2p/go-libp2p-kad-dht"
	"sort"
	"sync"
	"time"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	relayclient "github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/client"
	ma "github.com/multiformats/go-multiaddr"
)

type networkConfig struct {
	AutoStart     bool     `json:"autoStart"`
	LANDiscovery  bool     `json:"lanDiscovery"`
	Listen        string   `json:"listen"`
	Connect       []string `json:"connect"`
	Mailboxes     []string `json:"mailboxes"`
	Relays        []string `json:"relays"`
	NAT           bool     `json:"nat"`
	AutoSync      bool     `json:"autoSync"`
	FileRelay     bool     `json:"fileRelay"`
	Bootstrap     []string `json:"bootstrap"`
	DiscoverCIDRs []string `json:"discoverCidrs"`
}
type nodeRuntime struct {
	lanStatus     string
	lanCandidates int
	h             host.Host
	discovery     *dht.IpfsDHT
	cancel        context.CancelFunc
	unlock        func()
	workers       sync.WaitGroup
	closeOnce     sync.Once
	mu            sync.Mutex
	relays        map[string]relayDiagnostic
	diag          *networkDiagnostics
	nat           bool
	holePunch     bool
	dials         map[string]dialDiagnostic
}

func init() { relayclient.ReserveTimeout = 5 * time.Second }
func (c *chatProfile) startRuntime(parent context.Context, cfg networkConfig, announce func(string, string), logError func(peer.ID, error)) (*nodeRuntime, error) {
	if c.pendingJoin() {
		return nil, fmt.Errorf("device awaiting account authorization")
	}
	if c.authorityOnly() {
		return nil, fmt.Errorf("root authority is offline-only")
	}
	if e := validateLAN(cfg); e != nil {
		return nil, e
	}
	if cfg.LANDiscovery {
		cfg.Listen = lanListen
	}
	if cfg.Listen == "" {
		cfg.Listen = "/ip4/127.0.0.1/tcp/0"
	}
	relays, e := mailboxRoutes(cfg.Relays)
	if e != nil {
		return nil, e
	}
	if len(relays) > 4 {
		return nil, fmt.Errorf("at most 4 explicit relays")
	}
	mailboxes, e := mailboxRoutes(cfg.Mailboxes)
	if e != nil {
		return nil, e
	}
	if len(cfg.Connect) > 64 {
		return nil, fmt.Errorf("too many explicit routes")
	}
	mode, e := c.accountRoot()
	if e != nil {
		return nil, e
	}
	if mode == "" {
		return nil, fmt.Errorf("approved account device required")
	}
	if cfg.AutoSync && (mode == "" || len(mailboxes) < 1 || len(mailboxes) > 2) {
		return nil, fmt.Errorf("automatic account sync requires account mode and one or two explicit mailbox nodes")
	}

	unlock, e := lockRuntime(c.root)
	if e != nil {
		return nil, e
	}
	// A concurrent device bind takes the same runtime lock. Recheck
	// the mode after acquiring it before constructing any network host.
	if current, err := c.accountRoot(); err != nil || current != mode {
		unlock()
		if err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("profile mode changed; reload and retry")
	}
	var extra []libp2p.Option
	var lan *lanPlan
	if cfg.LANDiscovery {
		lan, e = planLAN()
		if e != nil {
			unlock()
			return nil, e
		}
		for _, ip := range lan.ips {
			extra = append(extra, libp2p.ListenAddrStrings("/ip4/"+ip+"/udp/0/quic-v1"))
		}
		extra = append(extra, libp2p.ConnectionGater(lanGate{lan, c}))
	}

	var scope *discoveryScope
	var boot []peer.AddrInfo
	if len(cfg.Bootstrap) > 0 {
		scope, e = newDiscoveryScope(cfg.DiscoverCIDRs, nil)
		if e != nil {
			unlock()
			return nil, e
		}
		boot, e = discoveryBootstrap(cfg.Bootstrap, scope)
		if e != nil {
			unlock()
			return nil, e
		}
		extra = append(extra, libp2p.ConnectionGater(scope))
	} else if len(cfg.DiscoverCIDRs) > 0 {
		unlock()
		return nil, fmt.Errorf("discovery CIDRs require explicit bootstrap")
	}
	diag := &networkDiagnostics{}
	h, e := c.startNetworkWithDiagnostics(cfg.Listen, len(relays) > 0, cfg.NAT, diag, extra...)
	if e != nil {
		unlock()
		return nil, e
	}
	ctx, cancel := context.WithCancel(parent)
	r := &nodeRuntime{h: h, cancel: cancel, unlock: unlock, relays: map[string]relayDiagnostic{}, diag: diag, nat: cfg.NAT, holePunch: cfg.NAT && len(relays) > 0, dials: map[string]dialDiagnostic{}}
	for _, a := range cfg.Connect {
		v := dialDiagnostic{Route: a, State: "waiting"}
		if addr, e := ma.NewMultiaddr(a); e == nil {
			if info, e := peer.AddrInfoFromP2pAddr(addr); e == nil {
				v.Peer = info.ID.String()
			}
		}
		r.dials[a] = v
	}
	if scope != nil {
		r.discovery, e = newDiscovery(ctx, h, scope, boot)
		if e != nil {
			cancel()
			h.Close()
			unlock()
			return nil, e
		}
		r.workers.Go(func() { runDiscoveryWorker(ctx, h, r.discovery, scope, boot, c) })
	}
	if lan != nil {
		server, err := startLANAdvertiser(h, lan)
		if err != nil {
			cancel()
			h.Close()
			unlock()
			return nil, fmt.Errorf("LAN discovery unavailable: %w", err)
		}
		r.lanStatus = "discovering"
		r.workers.Go(func() { c.runLAN(ctx, r, lan, server) })
	}
	if announce != nil {
		for _, a := range h.Addrs() {
			announce("LISTEN", a.String()+"/p2p/"+h.ID().String())
		}
	}
	c.serveAccountFileDirect(h, cfg.FileRelay)
	r.workers.Go(func() { c.accountDirectFileWorker(ctx, h, cfg.FileRelay, logError) })
	r.workers.Go(func() { c.accountDelivery(ctx, h, logError) })
	if len(mailboxes) > 0 {
		r.workers.Go(func() { c.accountMailboxWorker(ctx, h, mailboxes, cfg.AutoSync, cfg.FileRelay, logError) })
	}
	r.workers.Go(func() {
		maintainRelays(ctx, h, relays, func(status relayDiagnostic) {
			r.mu.Lock()
			r.relays[status.Peer] = status
			r.mu.Unlock()
			if announce != nil && status.State == "reserved" {
				announce("RELAY", status.Route+"/p2p-circuit/p2p/"+h.ID().String())
			}
		})
	})
	if len(relays) > 0 {
		r.workers.Go(func() { c.runRelayFallback(ctx, h, relays) })
	}
	if len(cfg.Connect) > 0 {
		r.workers.Go(func() { c.runExplicitDials(ctx, r, cfg.Connect) })
	}
	return r, nil
}

type runtimeState struct {
	LANStatus                string
	LANCandidates            int
	Running                  bool
	Addresses, Relays, Peers []string
	Connections              []connectionDiagnostic
	RelayStatus              []relayDiagnostic
	HolePunchEvents          []holePunchDiagnostic
	DialStatus               []dialDiagnostic
	HolePunchEnabled         bool
	NAT                      bool
}

func (r *nodeRuntime) state() runtimeState {
	if r == nil {
		return runtimeState{Addresses: []string{}, Relays: []string{}, Peers: []string{}, Connections: []connectionDiagnostic{}, RelayStatus: []relayDiagnostic{}, HolePunchEvents: []holePunchDiagnostic{}, DialStatus: []dialDiagnostic{}}
	}
	out := runtimeState{Running: true, Addresses: []string{}, Relays: []string{}, Peers: []string{}, Connections: connectionDiagnostics(r.h), RelayStatus: []relayDiagnostic{}, HolePunchEvents: r.diag.snapshot(), NAT: r.nat, HolePunchEnabled: r.holePunch, DialStatus: []dialDiagnostic{}}
	for _, a := range r.h.Addrs() {
		out.Addresses = append(out.Addresses, a.String()+"/p2p/"+r.h.ID().String())
	}
	r.mu.Lock()
	out.LANStatus = r.lanStatus
	out.LANCandidates = r.lanCandidates
	for _, v := range r.dials {
		if v.State != "invalid" && v.State != "untrusted" {
			if id, e := peer.Decode(v.Peer); e == nil {
				connected := r.h.Network().Connectedness(id)
				if connected == network.Connected || connected == network.Limited {
					v.State = "connected"
				} else if v.State == "connected" {
					v.State = "disconnected"
				}
			}
		}
		out.DialStatus = append(out.DialStatus, v)
	}
	for _, v := range r.relays {
		if !relayReservationUsable(r.h, v, time.Now()) {
			if v.State == "reserved" || v.State == "renewing" {
				v.State = "unavailable"
				v.Expires = 0
			}
		} else if v.State == "reserved" || v.State == "renewing" {
			out.Relays = append(out.Relays, v.Route+"/p2p-circuit/p2p/"+r.h.ID().String())
		}
		out.RelayStatus = append(out.RelayStatus, v)
	}
	r.mu.Unlock()
	for _, p := range r.h.Network().Peers() {
		out.Peers = append(out.Peers, p.String())
	}
	sort.Slice(out.DialStatus, func(i, j int) bool { return out.DialStatus[i].Route < out.DialStatus[j].Route })
	sort.Strings(out.Relays)
	sort.Strings(out.Addresses)
	sort.Strings(out.Peers)
	sort.Slice(out.RelayStatus, func(i, j int) bool { return out.RelayStatus[i].Peer < out.RelayStatus[j].Peer })
	return out
}
func (r *nodeRuntime) close() {
	if r == nil {
		return
	}
	r.closeOnce.Do(func() {
		r.cancel()
		if r.discovery != nil {
			r.discovery.Close()
		}
		r.h.Close()
		r.workers.Wait()
		r.unlock()
	})
}
