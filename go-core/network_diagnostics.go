package main

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/p2p/protocol/holepunch"
	ma "github.com/multiformats/go-multiaddr"
)

// Runtime-only diagnostics. No message contents, keys or remote logging.
type connectionDiagnostic struct {
	Peer          string
	Path          string
	RemoteAddress string
	Direction     string
	Limited       bool
}
type holePunchDiagnostic struct {
	Peer    string
	Event   string
	Success *bool `json:",omitempty"`
	At      int64
}
type networkDiagnostics struct {
	mu     sync.Mutex
	events []holePunchDiagnostic
}

func (d *networkDiagnostics) Trace(e *holepunch.Event) {
	if d == nil || e == nil {
		return
	}
	v := holePunchDiagnostic{Peer: e.Remote.String(), Event: e.Type, At: e.Timestamp / 1e6}
	switch p := e.Evt.(type) {
	case *holepunch.EndHolePunchEvt:
		s := p.Success
		v.Success = &s
	case *holepunch.DirectDialEvt:
		s := p.Success
		v.Success = &s
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.events) >= 64 {
		copy(d.events, d.events[1:])
		d.events = d.events[:63]
	}
	d.events = append(d.events, v)
}
func (d *networkDiagnostics) snapshot() []holePunchDiagnostic {
	if d == nil {
		return []holePunchDiagnostic{}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]holePunchDiagnostic{}, d.events...)
}
func connectionDiagnostics(h host.Host) []connectionDiagnostic {
	out := []connectionDiagnostic{}
	for _, c := range h.Network().Conns() {
		if c.IsClosed() {
			continue
		}
		path := "direct"
		if _, e := c.RemoteMultiaddr().ValueForProtocol(ma.P_CIRCUIT); e == nil {
			path = "relay"
		}
		out = append(out, connectionDiagnostic{c.RemotePeer().String(), path, c.RemoteMultiaddr().String(), c.Stat().Direction.String(), c.Stat().Limited})
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Peer != b.Peer {
			return a.Peer < b.Peer
		}
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		return a.RemoteAddress < b.RemoteAddress
	})
	return out
}

// Configured direct route attempts are not delivery receipts. A target can
// be connected by a different path; state() derives current connectivity.
type dialDiagnostic struct {
	Route       string
	Peer        string
	State       string
	LastAttempt int64
	NextAttempt int64
	Failures    int
}

const relayRefreshInterval = 30 * time.Second
const relayHealthMaxAge = 45 * time.Second

type relayDiagnostic struct {
	Peer            string
	Route           string
	State           string
	Expires         int64
	LastAttempt     int64
	VerifiedAt      int64
	connectionEpoch string
}

// A relay restart may reconnect before the next poll. Connection IDs
// distinguish old reservations from newly established direct connections.
func relayConnectionEpoch(h host.Host, id peer.ID) string {
	ids := []string{}
	for _, c := range h.Network().ConnsToPeer(id) {
		if c.IsClosed() || c.Stat().Limited {
			continue
		}
		if _, e := c.RemoteMultiaddr().ValueForProtocol(ma.P_CIRCUIT); e == nil {
			continue
		}
		ids = append(ids, c.ID())
	}
	sort.Strings(ids)
	return strings.Join(ids, "|")
}
func relayReservationUsable(h host.Host, v relayDiagnostic, now time.Time) bool {
	if v.Expires <= now.UnixMilli() || v.connectionEpoch == "" || v.VerifiedAt <= 0 || now.UnixMilli()-v.VerifiedAt > relayHealthMaxAge.Milliseconds() {
		return false
	}
	id, e := peer.Decode(v.Peer)
	if e != nil {
		return false
	}
	return relayConnectionEpoch(h, id) == v.connectionEpoch
}

func relayCircuitAddress(r mailboxRoute, target peer.ID) string {
	return fmt.Sprintf("%s/p2p-circuit/p2p/%s", r.address, target.String())
}

// Opt-in to the already configured, trusted relay nodes only. Do not
// broadcast a public friend directory or bypass the account allowlist.
// Account mode uses known signed devices; standalone mode uses pending
// delivery targets. Keep a rotating bounded retry budget.
func (c *chatProfile) runRelayFallback(ctx context.Context, h host.Host, routes []mailboxRoute) {
	if len(routes) == 0 {
		return
	}
	tick := time.NewTicker(3 * time.Second)
	defer tick.Stop()
	cursor := 0
	for {
		targets, e := c.discoveryTargets()
		if e == nil && len(targets) > 0 {
			for k := 0; k < min(len(targets), 4); k++ {
				if ctx.Err() != nil {
					return
				}
				target := targets[cursor%len(targets)]
				cursor = (cursor + 1) % len(targets)
				if !c.canConnect(target) {
					continue
				}
				conn := h.Network().Connectedness(target)
				if conn == network.Connected || conn == network.Limited {
					continue
				}
				for _, r := range routes {
					if ctx.Err() != nil {
						return
					}
					if r.id == target || r.id == h.ID() {
						continue
					}
					attempt, cancel := context.WithTimeout(ctx, 3*time.Second)
					e = c.connect(attempt, h, relayCircuitAddress(r, target))
					cancel()
					if e == nil {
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
