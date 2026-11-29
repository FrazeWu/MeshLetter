package main

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/peer"
)

func (c *chatProfile) replicaState(id string, route mailboxRoute, state string, proof *replicaReceipt) error {
	var raw []byte
	var e error
	if proof != nil {
		raw, e = eventBytes("", *proof)
		if e != nil {
			return e
		}
	}
	_, e = c.store.db.Exec("INSERT INTO file_replicas VALUES(?,?,?,?) ON CONFLICT(id,mailbox) DO UPDATE SET state=excluded.state,receipt=excluded.receipt", id, route.id.String(), state, raw)
	return e
}
func (c *chatProfile) finishReplicaDelivery(t replicaTicket, route mailboxRoute, r replicaReceipt, now time.Time) error {
	if e := verifyReplicaReceipt(t, r, now); e != nil {
		return e
	}
	raw, e := eventBytes("", r)
	if e != nil {
		return e
	}
	tx, e := c.store.db.Begin()
	if e != nil {
		return e
	}
	defer tx.Rollback()
	if _, e = tx.Exec("INSERT INTO file_replicas VALUES(?,?,?,?) ON CONFLICT(id,mailbox) DO UPDATE SET state=excluded.state,receipt=excluded.receipt", t.Body.ID, route.id.String(), "delivered", raw); e != nil {
		return e
	}
	// A cancelled local transfer is not silently resurrected by a late receipt.
	if _, e = tx.Exec("UPDATE files SET state='delivered' WHERE id=? AND peer=? AND direction='outgoing' AND state='offered'", t.Body.ID, t.Body.Recipient); e != nil {
		return e
	}
	return tx.Commit()
}
func (c *chatProfile) replicaUpload(ctx context.Context, h host.Host, route mailboxRoute) error {
	rows, e := c.store.db.Query("SELECT t.record,f.state FROM file_tickets t JOIN files f ON f.id=t.id LEFT JOIN file_replicas r ON r.id=t.id AND r.mailbox=? WHERE f.direction='outgoing' AND f.expires>? AND coalesce(r.state,'') NOT IN ('delivered','cancelled') ORDER BY f.issued,f.id LIMIT 16", route.id.String(), time.Now().UnixMilli())
	if e != nil {
		return e
	}
	type job struct {
		ticket replicaTicket
		state  string
	}
	var work []job
	for rows.Next() {
		var raw []byte
		var j job
		if e = rows.Scan(&raw, &j.state); e != nil {
			rows.Close()
			return e
		}
		if e = readJSONBounded(bytes.NewReader(raw), 8192, &j.ticket); e != nil {
			rows.Close()
			return e
		}
		work = append(work, j)
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return e
	}
	call := func(r replicaRequest) (replicaResponse, error) {
		attempt, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		return replicaCall(attempt, h, route, r)
	}
	budget := 4
	for _, j := range work {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		t := j.ticket
		b := t.Body
		if !ticketRoute(t, route.id) || verifyReplicaTicket(t, time.Now()) != nil || b.Sender != c.account.Peer {
			continue
		}
		recipient, e := peer.Decode(b.Recipient)
		if e != nil {
			return e
		}
		// Cancellation/revocation removes queued remote payloads where possible.
		cancelTransfer := j.state == "cancelled" || !c.allowedAt(recipient, &b.Issued)
		if cancelTransfer {
			resp, e := call(replicaRequest{Op: "cancel", Ticket: &t})
			if e != nil {
				return e
			}
			if resp.Receipt != nil {
				if e = c.finishReplicaDelivery(t, route, *resp.Receipt, time.Now()); e != nil {
					return e
				}
			} else if resp.State == "cancelled" {
				if e = c.replicaState(b.ID, route, "cancelled", nil); e != nil {
					return e
				}
			} else {
				return fmt.Errorf("bad cancellation response")
			}
			continue
		}
		resp, e := call(replicaRequest{Op: "status", Ticket: &t})
		if e != nil {
			return e
		}
		if resp.Receipt != nil {
			if e = c.finishReplicaDelivery(t, route, *resp.Receipt, time.Now()); e != nil {
				return e
			}
			continue
		}
		if resp.State == "cancelled" {
			if e = c.replicaState(b.ID, route, "cancelled", nil); e != nil {
				return e
			}
			continue
		}
		if resp.State != "stored" && resp.State != "missing" {
			return fmt.Errorf("bad spool status")
		}
		// If another route already produced a receipt, never upload new payloads
		// to an unused replica. Existing copies expire or are acknowledged.
		if j.state == "delivered" {
			continue
		}
		present := map[int]bool{}
		for _, i := range resp.Present {
			if i < 0 || i >= b.count() || present[i] {
				return fmt.Errorf("bad spool bitmap")
			}
			present[i] = true
		}
		for i := 0; i < b.count() && budget > 0; i++ {
			if present[i] {
				continue
			}
			// Recheck local state immediately before sending each encrypted chunk.
			var state string
			var chunk []byte
			e = c.store.db.QueryRow("SELECT f.state,k.data FROM files f JOIN file_chunks k ON f.id=k.id WHERE f.id=? AND k.idx=?", b.ID, i).Scan(&state, &chunk)
			if e == sql.ErrNoRows || state != "offered" {
				break
			}
			if e != nil {
				return e
			}
			if !c.allowedAt(recipient, &b.Issued) {
				break
			}
			if e = verifyReplicaChunk(t, i, chunk); e != nil {
				return e
			}
			resp, e = call(replicaRequest{Op: "put", Ticket: &t, Index: i, Chunk: chunk})
			if e != nil {
				return e
			}
			budget--
			if resp.Receipt != nil {
				if e = c.finishReplicaDelivery(t, route, *resp.Receipt, time.Now()); e != nil {
					return e
				}
				break
			}
			if resp.State != "stored" {
				return fmt.Errorf("bad spool upload response")
			}
			present = map[int]bool{}
			for _, v := range resp.Present {
				if v < 0 || v >= b.count() || present[v] {
					return fmt.Errorf("bad spool bitmap")
				}
				present[v] = true
			}
		}
		if len(present) == b.count() {
			if e = c.replicaState(b.ID, route, "stored", nil); e != nil {
				return e
			}
		}
	}
	return nil
}
func (c *chatProfile) persistReplicaTicket(m fileManifest, t replicaTicket, route mailboxRoute, now time.Time) error {
	if !ticketRoute(t, route.id) {
		return fmt.Errorf("unauthorized spool route")
	}
	if e := matchReplicaManifest(t, m, now); e != nil {
		return e
	}
	raw, e := eventBytes("", t)
	if e != nil {
		return e
	}
	tx, e := c.store.db.Begin()
	if e != nil {
		return e
	}
	defer tx.Rollback()
	var old []byte
	e = tx.QueryRow("SELECT record FROM file_tickets WHERE id=?", m.ID).Scan(&old)
	if e == nil && !bytes.Equal(old, raw) {
		return fmt.Errorf("conflicting replica ticket")
	}
	if e != nil && e != sql.ErrNoRows {
		return e
	}
	if _, e = tx.Exec("INSERT OR IGNORE INTO file_tickets VALUES(?,?)", m.ID, raw); e != nil {
		return e
	}
	return tx.Commit()
}
func (c *chatProfile) storeReplicaChunk(m fileManifest, i int, chunk []byte) error {
	plain, e := decryptChunk(m, i, chunk)
	if e != nil {
		return e
	}
	clear(plain)
	tx, e := c.store.db.Begin()
	if e != nil {
		return e
	}
	defer tx.Rollback()
	var state string
	if e = tx.QueryRow("SELECT state FROM files WHERE id=? AND direction='incoming'", m.ID).Scan(&state); e != nil {
		return e
	}
	if state != "accepted" {
		return fmt.Errorf("file no longer accepted")
	}
	if _, e = tx.Exec("INSERT OR IGNORE INTO file_chunks VALUES(?,?,?)", m.ID, i, chunk); e != nil {
		return e
	}
	return tx.Commit()
}
func (c *chatProfile) finalizeReplicaFile(m fileManifest, now time.Time) error {
	var n int
	if e := c.store.db.QueryRow("SELECT count(*) FROM file_chunks WHERE id=?", m.ID).Scan(&n); e != nil {
		return e
	}
	if n != m.count() {
		return nil
	}
	if e := c.verifyFile(m, nil); e != nil {
		return e
	}
	if now.UnixMilli() >= m.Expires {
		return fmt.Errorf("expired file")
	}
	receipt, e := signEvent(c.keys.Identity, fileReceiptDomain, fileReceiptBody{1, m.ID, m.Sender, m.Recipient, m.Hash, m.Size, now.UnixMilli()})
	if e != nil {
		return e
	}
	raw, e := eventBytes("", receipt)
	if e != nil {
		return e
	}
	_, e = c.store.db.Exec("UPDATE files SET state='received',receipt=? WHERE id=? AND state='accepted'", raw, m.ID)
	return e
}
func (c *chatProfile) replicaDownload(ctx context.Context, h host.Host, route mailboxRoute) error {
	rows, e := c.store.db.Query("SELECT f.id,f.peer,f.message,f.state FROM files f LEFT JOIN file_replicas r ON r.id=f.id AND r.mailbox=? WHERE f.direction='incoming' AND f.state IN ('accepted','received','confirmed') AND f.expires>? AND coalesce(r.state,'')<>'delivered' ORDER BY f.issued,f.id LIMIT 16", route.id.String(), time.Now().UnixMilli())
	if e != nil {
		return e
	}
	var work []fileWork
	for rows.Next() {
		var w fileWork
		if e = rows.Scan(&w.id, &w.from, &w.message, &w.state); e != nil {
			rows.Close()
			return e
		}
		work = append(work, w)
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return e
	}
	call := func(r replicaRequest) (replicaResponse, error) {
		attempt, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		return replicaCall(attempt, h, route, r)
	}
	budget := 4
	for _, w := range work {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		from, e := peer.Decode(w.from)
		if e != nil {
			return e
		}
		m, e := c.incomingOffer(from, w.message, time.Now())
		if e != nil || m.ID != w.id {
			continue
		}
		// Only query explicit routes named by the recipient's signed contact in
		// the actual offer envelope. Never disclose transfer IDs to unrelated nodes.
		var envelope []byte
		if e = c.store.db.QueryRow("SELECT packet FROM inbox WHERE sender=? AND id=?", w.from, w.message).Scan(&envelope); e != nil {
			return e
		}
		packet, e := parseOfflinePacket(envelope)
		if e != nil {
			return e
		}
		if !mailboxAuthorized(packet, route.id) {
			continue
		}
		var t replicaTicket
		var ticketRaw []byte
		e = c.store.db.QueryRow("SELECT record FROM file_tickets WHERE id=?", m.ID).Scan(&ticketRaw)
		if e == nil {
			if e = readJSONBounded(bytes.NewReader(ticketRaw), 8192, &t); e != nil {
				return e
			}
			if e = matchReplicaManifest(t, m, time.Now()); e != nil {
				return e
			}
		} else if e != sql.ErrNoRows {
			return e
		}
		if w.state == "accepted" {
			for i := 0; i < m.count() && budget > 0; i++ {
				var have bool
				if e = c.store.db.QueryRow("SELECT EXISTS(SELECT 1 FROM file_chunks WHERE id=? AND idx=?)", m.ID, i).Scan(&have); e != nil {
					return e
				}
				if have {
					continue
				}
				resp, e := call(replicaRequest{Op: "fetch", ID: m.ID, Sender: m.Sender, Index: i})
				if e != nil {
					break
				}
				budget--
				if resp.Ticket == nil || resp.State != "stored" || len(resp.Chunk) == 0 {
					break
				}
				t = *resp.Ticket
				if e = c.persistReplicaTicket(m, t, route, time.Now()); e != nil {
					return e
				}
				if e = verifyReplicaChunk(t, i, resp.Chunk); e != nil {
					return e
				}
				if e = c.storeReplicaChunk(m, i, resp.Chunk); e != nil {
					return e
				}
			}
			if e = c.finalizeReplicaFile(m, time.Now()); e != nil {
				return e
			}
		}
		var state string
		if e = c.store.db.QueryRow("SELECT state FROM files WHERE id=?", m.ID).Scan(&state); e != nil {
			return e
		}
		if state != "received" && state != "confirmed" {
			continue
		}
		// A direct transfer may have finished before the receiver saw a ticket.
		if t.Body.ID == "" {
			resp, e := call(replicaRequest{Op: "fetch", ID: m.ID, Sender: m.Sender, Index: 0})
			if e != nil || resp.Ticket == nil {
				continue
			}
			t = *resp.Ticket
			if e = c.persistReplicaTicket(m, t, route, time.Now()); e != nil {
				return e
			}
		}
		if !ticketRoute(t, route.id) {
			continue
		}
		// Re-verify stored content before claiming the signed durable receipt.
		if e = c.verifyFile(m, nil); e != nil {
			return e
		}
		raw, e := eventBytes("", t)
		if e != nil {
			return e
		}
		receipt, e := signEvent(c.keys.Identity, fileReplicaReceiptDomain, replicaReceiptBody{1, m.ID, m.Sender, m.Recipient, digest64(raw), time.Now().UnixMilli(), nil})
		if e != nil {
			return e
		}
		resp, e := call(replicaRequest{Op: "complete", ID: m.ID, Sender: m.Sender, Receipt: &receipt})
		if e != nil {
			continue
		}
		if resp.Receipt == nil || verifyReplicaReceipt(t, *resp.Receipt, time.Now()) != nil {
			return fmt.Errorf("invalid spool completion receipt")
		}
		tx, e := c.store.db.Begin()
		if e != nil {
			return e
		}
		proof, e := eventBytes("", *resp.Receipt)
		if e != nil {
			tx.Rollback()
			return e
		}
		if _, e = tx.Exec("INSERT INTO file_replicas VALUES(?,?,?,?) ON CONFLICT(id,mailbox) DO UPDATE SET state=excluded.state,receipt=excluded.receipt", m.ID, route.id.String(), "delivered", proof); e != nil {
			tx.Rollback()
			return e
		}
		if _, e = tx.Exec("UPDATE files SET state='confirmed' WHERE id=? AND state='received'", m.ID); e != nil {
			tx.Rollback()
			return e
		}
		if e = tx.Commit(); e != nil {
			return e
		}
	}
	return nil
}
