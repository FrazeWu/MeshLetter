package main

import (
	"fmt"

	"github.com/libp2p/go-libp2p/core/peer"
	ma "github.com/multiformats/go-multiaddr"
)

type mailboxRoute struct {
	address string
	id      peer.ID
}

func mailboxRoutes(routes []string) ([]mailboxRoute, error) {
	if len(routes) > 8 {
		return nil, fmt.Errorf("at most 8 explicit mailbox routes")
	}
	out := make([]mailboxRoute, 0, len(routes))
	seen := map[peer.ID]bool{}
	for _, address := range routes {
		a, e := ma.NewMultiaddr(address)
		if e != nil || !mailboxScope(a) {
			return nil, fmt.Errorf("invalid mailbox route")
		}
		p, e := peer.AddrInfoFromP2pAddr(a)
		if e != nil || seen[p.ID] {
			return nil, fmt.Errorf("duplicate or invalid mailbox route")
		}
		seen[p.ID] = true
		out = append(out, mailboxRoute{address, p.ID})
	}
	return out, nil
}
