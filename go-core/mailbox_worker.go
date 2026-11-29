package main

import (
	"bytes"
	"context"
	"fmt"
	"github.com/google/uuid"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/peer"
	ma "github.com/multiformats/go-multiaddr"
	"time"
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
func (c *chatProfile) mailboxReceive(ctx context.Context, h host.Host, route mailboxRoute) error {
	var cursor int64
	// The server caps each recipient at 100 rows. Page past blocked entries.
	for page := 0; page < 13; page++ {
		attempt, cancel := context.WithTimeout(ctx, 3*time.Second)
		resp, e := mailboxCall(attempt, h, route.address, mailboxRequest{Op: "fetch", After: cursor})
		cancel()
		if e != nil {
			return e
		}
		if len(resp.Items) > 8 {
			return fmt.Errorf("oversized mailbox page")
		}
		if len(resp.Items) == 0 {
			return nil
		}
		for _, item := range resp.Items {
			if item.Seq <= cursor {
				return fmt.Errorf("invalid mailbox cursor")
			}
			cursor = item.Seq
			p, e := parseOfflinePacket(item.Packet)
			if e != nil || !mailboxAuthorized(p, route.id) {
				continue
			}
			canonical, e := eventBytes("", p)
			if e != nil || !bytes.Equal(canonical, item.Packet) {
				continue
			}
			sender, e := peer.Decode(p.Body.Header.Sender)
			if e != nil || !c.allowedAt(sender, &p.Body.Header.Issued) {
				continue
			}
			now := time.Now()
			if _, e = receiveOffline(c.store, item.Packet, c.keys.Encryption, now, mailboxScope); e != nil {
				continue
			}
			receipt, e := makeReceipt(c.keys.Identity, p, item.Packet, now)
			if e != nil {
				return e
			}
			attempt, cancel := context.WithTimeout(ctx, 3*time.Second)
			_, e = mailboxCall(attempt, h, route.address, mailboxRequest{Op: "ack", Receipt: &receipt})
			cancel()
			if e != nil {
				return e
			}
		}
		if len(resp.Items) < 8 {
			return nil
		}
	}
	return nil
}
func initReplica(db *messageStore) error {
	if e := initPending(db.db); e != nil {
		return e
	}
	_, e := db.db.Exec("CREATE TABLE IF NOT EXISTS mailbox_replica(id TEXT NOT NULL,mailbox TEXT NOT NULL,attempted INTEGER NOT NULL,stored INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(id,mailbox));")
	return e
}

type mailboxOutgoing struct {
	id  string
	to  peer.ID
	raw []byte
}

func (c *chatProfile) mailboxSend(ctx context.Context, h host.Host, route mailboxRoute) error {
	if e := initReplica(c.store); e != nil {
		return e
	}
	now := time.Now()
	// Order least recently attempted first; skip rows not authorized for this mailbox.
	rows, e := c.store.db.Query("SELECT p.id,p.recipient,p.packet FROM pending p LEFT JOIN mailbox_replica r ON p.id=r.id AND r.mailbox=? WHERE p.delivered IS NULL AND coalesce(r.attempted,0)<=? ORDER BY coalesce(r.attempted,0),p.created,p.id", route.id.String(), now.Add(-3*time.Second).UnixMilli())
	if e != nil {
		return e
	}
	work := make([]mailboxOutgoing, 0, 8)
	for rows.Next() {
		var id, to string
		var raw []byte
		if e = rows.Scan(&id, &to, &raw); e != nil {
			rows.Close()
			return e
		}
		p, e := parseOfflinePacket(raw)
		if e != nil || p.Body.Header.Expires <= now.UnixMilli() || !mailboxAuthorized(p, route.id) {
			continue
		}
		recipient, e := peer.Decode(to)
		if e != nil {
			continue
		}
		work = append(work, mailboxOutgoing{id, recipient, raw})
		if len(work) == 1024 {
			break
		}
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return e
	}
	sent := 0
	for _, w := range work {
		if sent >= 8 {
			break
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		p, e := parseOfflinePacket(w.raw)
		if e != nil || !c.allowedAt(w.to, &p.Body.Header.Issued) {
			continue
		}
		if _, e = c.store.db.Exec("INSERT INTO mailbox_replica(id,mailbox,attempted) VALUES(?,?,?) ON CONFLICT(id,mailbox) DO UPDATE SET attempted=excluded.attempted", w.id, route.id.String(), time.Now().UnixMilli()); e != nil {
			return e
		}
		sent++
		attempt, cancel := context.WithTimeout(ctx, 3*time.Second)
		resp, e := mailboxCall(attempt, h, route.address, mailboxRequest{Op: "put", Packet: w.raw})
		cancel()
		if e != nil {
			return e
		}
		if len(resp.Receipt) == 0 {
			if _, e = c.store.db.Exec("UPDATE mailbox_replica SET stored=1 WHERE id=? AND mailbox=?", w.id, route.id.String()); e != nil {
				return e
			}
			continue
		}
		var r mailboxReceipt
		if e = readJSONBounded(bytes.NewReader(resp.Receipt), 2048, &r); e != nil {
			return e
		}
		if e = verifyReceipt(r, p, w.raw, time.Now()); e != nil {
			return e
		}
		if e = c.store.markPending(uuid.MustParse(w.id), w.to, true, time.Now()); e != nil {
			return e
		}
	}
	return nil
}
func (c *chatProfile) runDelivery(ctx context.Context, h host.Host, routes []mailboxRoute, onError func(peer.ID, error)) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	transport := pendingNetwork(h)
	for {
		for _, p := range h.Network().Peers() {
			if ctx.Err() != nil {
				return
			}
			if !c.allowed(p) {
				continue
			}
			_, e := c.store.flushPending(ctx, p, time.Now(), func(ctx context.Context, to peer.ID, id uuid.UUID, raw []byte) error {
				packet, e := parseOfflinePacket(raw)
				if e != nil || !c.allowedAt(to, &packet.Body.Header.Issued) {
					return fmt.Errorf("message no longer authorized")
				}
				return transport(ctx, to, id, raw)
			})
			if e != nil && onError != nil {
				onError(p, e)
			}
		}
		for _, route := range routes {
			if ctx.Err() != nil {
				return
			}
			if e := c.mailboxReceive(ctx, h, route); e != nil {
				if onError != nil {
					onError(route.id, e)
				}
				continue
			}
			if e := c.mailboxSend(ctx, h, route); e != nil && onError != nil {
				onError(route.id, e)
			}
		}
		for _, route := range routes {
			if ctx.Err() != nil {
				return
			}
			if e := c.replicaUpload(ctx, h, route); e != nil && onError != nil {
				onError(route.id, e)
			}
			if e := c.replicaDownload(ctx, h, route); e != nil && onError != nil {
				onError(route.id, e)
			}
		}
		if e := c.fileTick(ctx, h); e != nil && onError != nil {
			onError(h.ID(), e)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
