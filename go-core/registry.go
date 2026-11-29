package main

import (
	"bytes"
	"fmt"
	"github.com/libp2p/go-libp2p/core/peer"
	"time"
)

func sameEvent[T any](a, b T) bool {
	x, e := eventBytes("", a)
	if e != nil {
		return false
	}
	y, e := eventBytes("", b)
	return e == nil && bytes.Equal(x, y)
}
func advanceRegistry(account peer.ID, old *signedEvent[registryBody], next signedEvent[registryBody], now time.Time) error {
	t := now.UnixMilli()
	if e := verifyRegistry(next, account, &t); e != nil {
		return e
	}
	raw, e := eventBytes("", next)
	if e != nil {
		return e
	}
	if len(raw) > 32768 {
		return fmt.Errorf("registry too large")
	}
	if old == nil {
		return nil
	}
	if e = verifyRegistry(*old, account, nil); e != nil {
		return e
	}
	a, b := old.Body, next.Body
	if b.Sequence < a.Sequence || b.Issued < a.Issued {
		return fmt.Errorf("registry rollback")
	}
	if b.Sequence == a.Sequence {
		if !sameEvent(*old, next) {
			return fmt.Errorf("conflicting registry sequence")
		}
		return nil
	}
	grants := map[string]deviceGrant{}
	for _, g := range b.Devices {
		grants[g.Request.Body.Device] = g
	}
	for _, g := range a.Devices {
		n, ok := grants[g.Request.Body.Device]
		if !ok || !sameEvent(g.Request, n.Request) || g.Approved != n.Approved || g.Revoked != nil && (n.Revoked == nil || *g.Revoked != *n.Revoked) {
			return fmt.Errorf("rewritten device grant")
		}
	}
	return nil
}
