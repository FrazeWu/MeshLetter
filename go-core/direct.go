package main

import (
	"context"
	"fmt"
	"io"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/fxamacker/cbor/v2"
	"github.com/google/uuid"
	libp2p "github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	ma "github.com/multiformats/go-multiaddr"
)

const directProtocol protocol.ID = "/p2pchat/direct/0.1.0"
const maxFrame = 16384

type message struct {
	ID   []byte `cbor:"id"`
	Text string `cbor:"text"`
}
type ack struct {
	ID       []byte `cbor:"id"`
	Accepted bool   `cbor:"accepted"`
}

func (m message) valid() bool {
	return len(m.ID) == 16 && len(m.Text) > 0 && len(m.Text) <= 4096 && utf8.ValidString(m.Text)
}
func readFrame(r io.Reader, v any) error {
	b, e := io.ReadAll(io.LimitReader(r, maxFrame+1))
	if e != nil {
		return e
	}
	if len(b) > maxFrame {
		return fmt.Errorf("frame too large")
	}
	mode, e := (cbor.DecOptions{DupMapKey: cbor.DupMapKeyEnforcedAPF, MaxNestedLevels: 8, MaxArrayElements: 16, MaxMapPairs: 16}).DecMode()
	if e != nil {
		return e
	}
	return mode.Unmarshal(b, v)
}
func writeFrame(s network.Stream, v any) error {
	b, e := cbor.Marshal(v)
	if e != nil {
		return e
	}
	if _, e = s.Write(b); e != nil {
		return e
	}
	return s.CloseWrite()
}
func newHost(k crypto.PrivKey, listen string) (host.Host, error) {
	return libp2p.New(libp2p.Identity(k), libp2p.ListenAddrStrings(listen), libp2p.DisableRelay())
}
func serveDirect(h host.Host, allowed map[peer.ID]bool, receive func(peer.ID, message)) {
	var mu sync.Mutex
	seen := make(map[string]bool)
	h.SetStreamHandler(directProtocol, func(s network.Stream) {
		defer s.Close()
		_ = s.SetDeadline(time.Now().Add(10 * time.Second))
		var m message
		if e := readFrame(s, &m); e != nil {
			_ = s.Reset()
			return
		}
		p := s.Conn().RemotePeer()
		accepted := allowed[p] && m.valid()
		if accepted {
			key := p.String() + string(m.ID)
			mu.Lock()
			if len(seen) >= 10000 {
				clear(seen)
			}
			fresh := !seen[key]
			seen[key] = true
			mu.Unlock()
			if fresh {
				receive(p, m)
			}
		}
		if e := writeFrame(s, ack{m.ID, accepted}); e != nil {
			_ = s.Reset()
		}
	})
}
func sendDirect(ctx context.Context, h host.Host, address string, text string) error {
	a, e := ma.NewMultiaddr(address)
	if e != nil {
		return e
	}
	target, e := peer.AddrInfoFromP2pAddr(a)
	if e != nil {
		return e
	}
	id := uuid.New()
	m := message{id[:], text}
	if !m.valid() {
		return fmt.Errorf("invalid message")
	}
	if e = h.Connect(ctx, *target); e != nil {
		return e
	}
	s, e := h.NewStream(ctx, target.ID, directProtocol)
	if e != nil {
		return e
	}
	defer s.Close()
	_ = s.SetDeadline(time.Now().Add(10 * time.Second))
	if e = writeFrame(s, m); e != nil {
		_ = s.Reset()
		return e
	}
	var response ack
	if e = readFrame(s, &response); e != nil {
		return e
	}
	if !response.Accepted || string(response.ID) != string(m.ID) {
		return fmt.Errorf("rejected or mismatched ACK")
	}
	fmt.Printf("ACK peer=%s id=%s\n", target.ID, id)
	return nil
}
