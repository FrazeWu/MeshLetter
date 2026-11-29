package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	ma "github.com/multiformats/go-multiaddr"
	"io"
	"time"
)

const mailboxProtocol protocol.ID = "/p2pchat/mailbox/0.1.0"

type mailboxRequest struct {
	Op      string          `json:"op"`
	Packet  []byte          `json:"packet,omitempty"`
	After   int64           `json:"after,omitempty"`
	Receipt *mailboxReceipt `json:"receipt,omitempty"`
}
type mailboxResponse struct {
	OK      bool          `json:"ok"`
	Items   []mailboxItem `json:"items,omitempty"`
	Receipt []byte        `json:"receipt,omitempty"`
}

func readJSONBounded(r io.Reader, limit int, v any) error {
	raw, e := io.ReadAll(io.LimitReader(r, int64(limit+1)))
	if e != nil {
		return e
	}
	if len(raw) > limit {
		return fmt.Errorf("frame too large")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if e = d.Decode(v); e != nil {
		return e
	}
	if d.Decode(new(any)) != io.EOF {
		return fmt.Errorf("trailing frame")
	}
	return nil
}
func writeJSONFrame(s network.Stream, v any) error {
	b, e := json.Marshal(v)
	if e != nil {
		return e
	}
	n, e := s.Write(b)
	if e != nil {
		return e
	}
	if n != len(b) {
		return io.ErrShortWrite
	}
	return s.CloseWrite()
}
func serveMailbox(h host.Host, store *mailboxStore, allow map[peer.ID]bool) error {
	if h.ID() != store.owner || len(allow) == 0 {
		return fmt.Errorf("mailbox identity or ACL invalid")
	}
	slots := make(chan struct{}, 16)
	h.SetStreamHandler(mailboxProtocol, func(s network.Stream) {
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
		var req mailboxRequest
		if e := readJSONBounded(s, 24576, &req); e != nil {
			s.Reset()
			return
		}
		var out mailboxResponse
		var e error
		now := time.Now()
		switch req.Op {
		case "put":
			if req.After != 0 || req.Receipt != nil {
				s.Reset()
				return
			}
			p, err := parseOfflinePacket(req.Packet)
			if err != nil {
				s.Reset()
				return
			}
			to, err := peer.Decode(p.Body.Header.Recipient)
			if err != nil || !allow[to] {
				s.Reset()
				return
			}
			out.Receipt, e = store.put(id, req.Packet, now)
		case "fetch":
			if len(req.Packet) != 0 || req.Receipt != nil {
				s.Reset()
				return
			}
			out.Items, e = store.fetch(id, req.After, now)
		case "ack":
			if len(req.Packet) != 0 || req.After != 0 || req.Receipt == nil {
				s.Reset()
				return
			}
			e = store.ack(id, *req.Receipt, now)
		default:
			s.Reset()
			return
		}
		out.OK = e == nil
		if e = writeJSONFrame(s, out); e != nil {
			s.Reset()
		}
	})
	return nil
}
func mailboxCall(ctx context.Context, h host.Host, address string, req mailboxRequest) (mailboxResponse, error) {
	var out mailboxResponse
	a, e := ma.NewMultiaddr(address)
	if e != nil || !mailboxScope(a) {
		return out, fmt.Errorf("invalid explicit mailbox route")
	}
	to, e := peer.AddrInfoFromP2pAddr(a)
	if e != nil {
		return out, e
	}
	if to.ID == h.ID() {
		return out, fmt.Errorf("self mailbox")
	}
	if e = h.Connect(ctx, *to); e != nil {
		return out, e
	}
	s, e := h.NewStream(ctx, to.ID, mailboxProtocol)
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
		s.Reset()
		return out, e
	}
	if e = readJSONBounded(s, 196608, &out); e != nil {
		return out, e
	}
	if !out.OK {
		return out, fmt.Errorf("mailbox rejected request")
	}
	return out, nil
}
