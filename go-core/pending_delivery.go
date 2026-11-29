package main

import (
	"context"
	"fmt"
	"github.com/google/uuid"
	"github.com/libp2p/go-libp2p/core/peer"
	"time"
)

type pendingTransport func(context.Context, peer.ID, uuid.UUID, []byte) error

// Transport must return nil only after authenticated recipient confirms durable receipt.
func (s *messageStore) flushPending(ctx context.Context, to peer.ID, now time.Time, send pendingTransport) (int, error) {
	if send == nil {
		return 0, fmt.Errorf("missing transport")
	}
	rows, e := s.duePending(to, now)
	if e != nil {
		return 0, e
	}
	delivered := 0
	for _, p := range rows {
		if e = ctx.Err(); e != nil {
			return delivered, e
		}
		id, e := uuid.Parse(p.ID)
		if e != nil {
			return delivered, e
		}
		if packet, err := parseOfflinePacket(p.Packet); err == nil && packet.Body.Header.Expires <= now.UnixMilli() {
			if _, e = s.db.Exec("UPDATE pending SET next_attempt=? WHERE id=? AND recipient=? AND delivered IS NULL", int64(1<<63-1), p.ID, to.String()); e != nil {
				return delivered, e
			}
			continue
		}
		attempt, cancel := context.WithTimeout(ctx, 10*time.Second)
		e = send(attempt, to, id, p.Packet)
		cancel()
		if ctx.Err() != nil {
			return delivered, ctx.Err()
		}
		if markErr := s.markPending(id, to, e == nil, time.Now()); markErr != nil {
			return delivered, markErr
		}
		if e != nil {
			return delivered, e
		}
		delivered++
	}
	return delivered, nil
}
