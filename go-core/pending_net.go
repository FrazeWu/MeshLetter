package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"github.com/google/uuid"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	ma "github.com/multiformats/go-multiaddr"
	"io"
	"time"
)

const pendingProtocol protocol.ID = "/p2pchat/message/0.1.0"

func servePending(h host.Host, store *messageStore, secret []byte, scope func(ma.Multiaddr) bool, allow func(peer.ID) bool) error {
	return servePendingWithPolicy(h, store, secret, scope, allow, func(id peer.ID, _ *int64) bool { return allow(id) })
}

func servePendingWithPolicy(h host.Host, store *messageStore, secret []byte, scope func(ma.Multiaddr) bool, allow func(peer.ID) bool, allowIssued func(peer.ID, *int64) bool, guards ...*handlerGroup) error {
	if h.ID() != store.owner || allow == nil || scope == nil || allowIssued == nil {
		return fmt.Errorf("invalid receiver")
	}
	h.SetStreamHandler(pendingProtocol, func(s network.Stream) {
		defer s.Close()
		if len(guards) > 0 {
			if !guards[0].enter() {
				s.Reset()
				return
			}
			defer guards[0].leave()
		}
		s.SetDeadline(time.Now().Add(10 * time.Second))
		remote := s.Conn().RemotePeer()
		if !allow(remote) {
			s.Reset()
			return
		}
		raw, e := io.ReadAll(io.LimitReader(s, 16385))
		if e != nil || len(raw) > 16384 {
			s.Reset()
			return
		}
		p, e := parseOfflinePacket(raw)
		if e != nil || p.Body.Header.Sender != remote.String() || !allowIssued(remote, &p.Body.Header.Issued) {
			s.Reset()
			return
		}
		if _, e = receiveOffline(store, raw, secret, time.Now(), scope); e != nil {
			s.Reset()
			return
		}
		digest := sha256.Sum256(raw)
		if _, e = s.Write(digest[:]); e != nil {
			s.Reset()
			return
		}
		s.CloseWrite()
	})
	return nil
}
func pendingNetwork(h host.Host) pendingTransport {
	return func(ctx context.Context, to peer.ID, id uuid.UUID, raw []byte) error {
		p, e := parseOfflinePacket(raw)
		if e != nil {
			return e
		}
		if p.Body.Header.ID != id.String() || p.Body.Header.Recipient != to.String() || p.Body.Header.Sender != h.ID().String() {
			return fmt.Errorf("packet binding mismatch")
		}
		s, e := h.NewStream(network.WithAllowLimitedConn(ctx, "p2pchat-message"), to, pendingProtocol)
		if e != nil {
			return e
		}
		defer s.Close()
		deadline := time.Now().Add(10 * time.Second)
		if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
			deadline = d
		}
		s.SetDeadline(deadline)
		stop := context.AfterFunc(ctx, func() { s.Reset() })
		defer stop()
		if n, e := s.Write(raw); e != nil || n != len(raw) {
			s.Reset()
			return fmt.Errorf("packet write failed")
		}
		if e = s.CloseWrite(); e != nil {
			return e
		}
		proof, e := io.ReadAll(io.LimitReader(s, 33))
		digest := sha256.Sum256(raw)
		if e != nil || !bytes.Equal(proof, digest[:]) {
			return fmt.Errorf("receipt mismatch")
		}
		return nil
	}
}
