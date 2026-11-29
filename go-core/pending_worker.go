package main

import (
	"context"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"time"
)

// Run one worker per account. Periodic scans also recover missed connection events.
func runPendingWorker(ctx context.Context, h host.Host, s *messageStore, allow func(peer.ID) bool, onError func(peer.ID, error)) {
	wake := make(chan struct{}, 1)
	notify := &network.NotifyBundle{ConnectedF: func(network.Network, network.Conn) {
		select {
		case wake <- struct{}{}:
		default:
		}
	}}
	h.Network().Notify(notify)
	defer h.Network().StopNotify(notify)
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	scan := func() {
		for _, p := range h.Network().Peers() {
			if ctx.Err() != nil {
				return
			}
			if allow == nil || !allow(p) {
				continue
			}
			_, e := s.flushPending(ctx, p, time.Now(), pendingNetwork(h))
			if e != nil && onError != nil {
				onError(p, e)
			}
		}
	}
	scan()
	for {
		select {
		case <-ctx.Done():
			return
		case <-wake:
			scan()
		case <-tick.C:
			scan()
		}
	}
}
