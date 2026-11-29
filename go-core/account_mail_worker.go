package main

import (
	"bytes"
	"context"
	"fmt"
	"time"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/peer"
)

func (c *chatProfile) accountMailSend(ctx context.Context, h host.Host, route mailboxRoute) error {
	work, e := c.prepareAccountMail(route, time.Now())
	if e != nil {
		return e
	}
	for _, w := range work {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if !c.accountMailStillAllowed(w, route, time.Now()) {
			continue
		}
		attempt, cancel := context.WithTimeout(ctx, 3*time.Second)
		resp, e := accountMailboxCall(attempt, h, route, accountMailboxRequest{Op: "put", Packet: w.raw})
		cancel()
		if e != nil {
			return e
		}
		if len(resp.Items) != 0 {
			return fmt.Errorf("unexpected account mailbox response")
		}
		if len(resp.Receipt) == 0 {
			_, e = c.store.db.Exec("UPDATE account_mail_replicas SET stored=1 WHERE author=? AND id=? AND device=? AND mailbox=? AND packet_id=?", w.message.Body.Author, w.message.Body.ID, w.target.String(), route.id.String(), w.packet.Body.Header.ID)
			if e != nil {
				return e
			}
			continue
		}
		var receipt accountMailReceipt
		if e = readJSONBounded(bytes.NewReader(resp.Receipt), 4096, &receipt); e != nil {
			return e
		}
		if e = verifyAccountMailReceipt(receipt, w.packet, w.raw, time.Now()); e != nil {
			return e
		}
		if e = c.recordAccountAcks(w.friend, w.target, []accountItem{{Message: w.message}}, []accountAck{receipt.Body.Proof}, time.Now()); e != nil {
			return e
		}
	}
	return nil
}
func (c *chatProfile) accountMailReceive(ctx context.Context, h host.Host, route mailboxRoute, auto bool) error {
	mode, e := c.accountModeState()
	if e != nil {
		return e
	}
	state, ok := mode.(map[string]any)
	if !ok || state["Active"] != true {
		return nil
	}
	var cursor int64
	for page := 0; page < 25; page++ {
		attempt, cancel := context.WithTimeout(ctx, 3*time.Second)
		resp, e := accountMailboxCall(attempt, h, route, accountMailboxRequest{Op: "fetch", After: cursor})
		cancel()
		if e != nil {
			return e
		}
		if len(resp.Items) > 4 || len(resp.Receipt) != 0 {
			return fmt.Errorf("invalid account mailbox page")
		}
		for _, item := range resp.Items {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if item.Seq <= cursor {
				return fmt.Errorf("invalid account mailbox cursor")
			}
			cursor = item.Seq
			packet, e := parseAccountMail(item.Packet)
			if e != nil {
				continue
			}
			var receipt accountMailReceipt
			if packet.Card.Body.Version == 2 {
				if !auto {
					continue
				}
				receipt, e = c.receiveSiblingMail(packet, item.Packet, route, time.Now())
			} else {
				receipt, e = c.receiveAccountMail(packet, item.Packet, route, time.Now())
			}
			if e != nil {
				continue
			}
			attempt, cancel := context.WithTimeout(ctx, 3*time.Second)
			_, e = accountMailboxCall(attempt, h, route, accountMailboxRequest{Op: "ack", Receipt: &receipt})
			cancel()
			if e != nil {
				return e
			}
		}
		if len(resp.Items) < 4 {
			return nil
		}
	}
	return nil
}
func (c *chatProfile) accountMailboxWorker(ctx context.Context, h host.Host, routes []mailboxRoute, auto, relay bool, onError func(peer.ID, error)) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	addresses := make([]string, 0, len(routes))
	cursors := make(map[peer.ID]*int, len(routes))
	for _, route := range routes {
		addresses = append(addresses, route.address)
		cursor := 0
		cursors[route.id] = &cursor
	}
	for {
		ready := map[peer.ID]bool{}
		// Learn the freshest available own registry from every configured
		// node before processing any payloads. Failed directory routes are
		// skipped in opt-in auto mode, rather than silently using stale cards.
		for _, route := range routes {
			if ctx.Err() != nil {
				return
			}
			if auto {
				if e := c.directoryTick(ctx, h, route, addresses, cursors[route.id], relay); e != nil {
					if onError != nil {
						onError(route.id, e)
					}
					continue
				}
			}
			ready[route.id] = true
		}
		for _, route := range routes {
			if !ready[route.id] {
				continue
			}
			if ctx.Err() != nil {
				return
			}
			if e := c.accountMailReceive(ctx, h, route, auto); e != nil {
				if onError != nil {
					onError(route.id, e)
				}
				continue
			}
			if e := c.accountMailSend(ctx, h, route); e != nil && onError != nil {
				onError(route.id, e)
			}
			if auto {
				if e := c.siblingMailTick(ctx, h, route); e != nil && onError != nil {
					onError(route.id, e)
				}
			}

		}
		for _, route := range routes {
			if !ready[route.id] {
				continue
			}
			if ctx.Err() != nil {
				return
			}
			if e := c.accountFileUpload(ctx, h, route, relay, auto); e != nil && onError != nil {
				onError(route.id, e)
			}
			if e := c.accountFileDownload(ctx, h, route, auto && relay); e != nil && onError != nil {
				onError(route.id, e)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
