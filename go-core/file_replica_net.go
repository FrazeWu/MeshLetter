package main

import (
	"context"
	"fmt"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	ma "github.com/multiformats/go-multiaddr"
	"time"
)

const fileReplicaProtocol protocol.ID = "/p2pchat/file-spool/1.0.0"

func serveFileReplicas(h host.Host, store *mailboxStore, allow map[peer.ID]bool) error {
	if h.ID() != store.owner {
		return fmt.Errorf("spool identity mismatch")
	}
	if e := store.initFileReplicas(); e != nil {
		return e
	}
	slots := make(chan struct{}, 8)
	h.SetStreamHandler(fileReplicaProtocol, func(s network.Stream) {
		defer s.Close()
		id := s.Conn().RemotePeer()
		if !allow[id] {
			s.Reset()
			return
		}
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			s.Reset()
			return
		}
		s.SetDeadline(time.Now().Add(10 * time.Second))
		var req replicaRequest
		if e := readJSONBounded(s, maxReplicaFrame, &req); e != nil {
			s.Reset()
			return
		}
		out, e := store.replicaRequest(id, allow, req, time.Now())
		if e != nil {
			out = replicaResponse{}
		}
		if e = writeJSONFrame(s, out); e != nil {
			s.Reset()
		}
	})
	return nil
}
func replicaCall(ctx context.Context, h host.Host, route mailboxRoute, req replicaRequest) (replicaResponse, error) {
	var out replicaResponse
	a, e := ma.NewMultiaddr(route.address)
	if e != nil || !mailboxScope(a) {
		return out, fmt.Errorf("invalid explicit file spool route")
	}
	to, e := peer.AddrInfoFromP2pAddr(a)
	if e != nil || to.ID != route.id || to.ID == h.ID() {
		return out, fmt.Errorf("invalid file spool identity")
	}
	if e = h.Connect(ctx, *to); e != nil {
		return out, e
	}
	s, e := h.NewStream(ctx, to.ID, fileReplicaProtocol)
	if e != nil {
		return out, e
	}
	defer s.Close()
	deadline := time.Now().Add(10 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	s.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { s.Reset() })
	defer stop()
	if e = writeJSONFrame(s, req); e != nil {
		return out, e
	}
	if e = readJSONBounded(s, maxReplicaFrame, &out); e != nil {
		return out, e
	}
	if !out.OK {
		return out, fmt.Errorf("file spool rejected request")
	}
	return out, nil
}
