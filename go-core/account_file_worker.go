package main

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"slices"
	"sort"
	"time"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/peer"
)

type accountFileJob struct {
	r         accountFileRecord
	m         accountMessage
	f         fileManifest
	t         replicaTicket
	device    peer.ID
	cancel    bool
	attempted int64
}

func matchAccountFileTicket(t replicaTicket, m accountMessage, f fileManifest, device peer.ID, now time.Time) error {
	if e := verifyReplicaTicket(t, now); e != nil {
		return e
	}
	b := t.Body
	digest, e := fileManifestDigest(f)
	if e != nil {
		return e
	}
	author := b.Sender
	if b.Version == 3 || b.Version == 4 {
		author = b.Author
	}
	if (b.Version != 2 && b.Version != 3 && b.Version != 4) || b.AccountCard == nil || b.ID != f.ID || author != m.Body.Author || b.Recipient != device.String() || b.Size != f.Size || b.Expires > f.Expires || b.Manifest != digest || b.Issued < m.Body.Issued-5000 {
		return fmt.Errorf("account file ticket/offer mismatch")
	}
	card := b.AccountCard.Body
	if b.Version == 4 {
		if b.Sender != m.Body.Author || card.Version != 2 || !card.FileRelay || card.Account != f.Sender || card.Friend != f.Sender {
			return fmt.Errorf("sibling cache ticket/offer mismatch")
		}
	} else if card.Version != 1 || card.Account != f.Recipient || card.Friend != f.Sender {
		return fmt.Errorf("friend file ticket/offer mismatch")
	}
	return nil
}
func (c *chatProfile) currentSiblingRelayCard(tx *sql.Tx, root peer.ID, t replicaTicket, route mailboxRoute, now time.Time) bool {
	if t.Body.Version != 4 || t.Body.AccountCard == nil {
		return false
	}
	d, e := peer.Decode(t.Body.Recipient)
	if e != nil {
		return false
	}
	var raw []byte
	if e = tx.QueryRow("SELECT record FROM account_sibling_cards WHERE device=?", d.String()).Scan(&raw); e != nil {
		return false
	}
	var card accountMailCard
	if e = readJSONBounded(bytes.NewReader(raw), 8192, &card); e != nil {
		return false
	}
	if _, _, e = c.siblingCardAllowed(tx, root, card, now); e != nil {
		return false
	}
	return card.Body.Device == d.String() && card.Body.FileRelay && card.Body.Issued >= t.Body.AccountCard.Body.Issued && compatibleMailCards(*t.Body.AccountCard, card, route.id, c.account.Peer)
}
func (c *chatProfile) accountFileTicket(tx *sql.Tx, m accountMessage, f fileManifest, card accountMailCard, expiry int64, now time.Time) (replicaTicket, error) {
	var t replicaTicket
	raw, e := eventBytes("", f)
	if e != nil {
		return t, e
	}
	defer clear(raw)
	hashes := make([]string, 0, f.count())
	for i := 0; i < f.count(); i++ {
		var chunk []byte
		if e = tx.QueryRow("SELECT data FROM account_file_chunks WHERE id=? AND idx=?", f.ID, i).Scan(&chunk); e != nil {
			return t, e
		}
		plain, e := decryptChunk(f, i, chunk)
		if e != nil {
			return t, e
		}
		clear(plain)
		hashes = append(hashes, digest64(chunk))
	}
	body := replicaTicketBody{Version: 2, ID: f.ID, Sender: c.account.Peer, Recipient: card.Body.Device, Size: f.Size, Issued: now.UnixMilli(), Expires: min(f.Expires, card.Body.Expires, expiry, now.Add(24*time.Hour).UnixMilli()), Manifest: digest64(raw), Hashes: hashes, AccountCard: &card}
	domain := accountFileTicketDomain
	if c.account.Peer != m.Body.Author {
		body.Version = 3
		body.Author = m.Body.Author
		domain = accountRelayFileTicketDomain
	}
	if card.Body.Version == 2 {
		if c.account.Peer != m.Body.Author || !card.Body.FileRelay {
			return t, fmt.Errorf("offline cache must be seeded by the original author to an opted-in sibling")
		}
		body.Version = 4
		body.Author = m.Body.Author
		domain = accountSiblingFileTicketDomain
	}
	t, e = signEvent(c.keys.Identity, domain, body)
	if e != nil {
		return t, e
	}
	device, e := peer.Decode(card.Body.Device)
	if e != nil {
		return t, e
	}
	if e = matchAccountFileTicket(t, m, f, device, now); e != nil {
		return t, e
	}
	record, e := eventBytes("", t)
	if e != nil {
		return t, e
	}
	if _, e = tx.Exec("DELETE FROM account_file_replicas WHERE id=? AND device=?", f.ID, device.String()); e != nil {
		return t, e
	}
	_, e = tx.Exec("INSERT INTO account_file_tickets VALUES(?,?,?,?) ON CONFLICT(id,device) DO UPDATE SET record=excluded.record,expires=excluded.expires", f.ID, device.String(), record, t.Body.Expires)
	return t, e
}
func (c *chatProfile) accountFileUploads(route mailboxRoute, now time.Time, relay, auto bool) ([]accountFileJob, error) {
	tx, e := c.store.db.Begin()
	if e != nil {
		return nil, e
	}
	defer tx.Rollback()
	root, e := accountRootTx(tx)
	if e != nil {
		return nil, e
	}
	records, e := c.readAccountFiles(tx)
	if e != nil {
		return nil, e
	}
	cards, e := readAccountMailCards(tx, true, now)
	if e != nil {
		return nil, e
	}
	own, e := accountRegistryTx(tx, root)
	if e != nil {
		return nil, e
	}
	if auto {
		siblings, e := c.siblingCardsTx(tx, route, now)
		if e != nil {
			return nil, e
		}
		for _, card := range siblings {
			if card.Body.FileRelay {
				cards = append(cards, card)
			}
		}
	}
	var work []accountFileJob
	for _, r := range records {
		if r.direction != "outgoing" || r.author != c.account.Peer && !relay || r.expires <= now.UnixMilli() || r.state == "caching" {
			continue
		}
		m, f, e := c.accountFileMessage(tx, r.id, r.author)
		if e != nil {
			return nil, e
		}
		friend, e := peer.Decode(r.friend)
		if e != nil {
			return nil, e
		}
		cancelled, e := accountFileCancelled(tx, m)
		if e != nil {
			return nil, e
		}
		allowed := !cancelled && r.state == "offered" && c.accountFileOfferAllowed(tx, m, f, root, friend, now) == nil
		reg, e := accountRegistryTx(tx, friend)
		if e != nil {
			return nil, e
		}
		// Read existing immutable tickets before making new ones. Cancellation must
		// also reach replicas of an older card even if the target is now revoked.
		rows, e := tx.Query("SELECT device,record,expires FROM account_file_tickets WHERE id=?", r.id)
		if e != nil {
			return nil, e
		}
		type prior struct {
			device  string
			raw     []byte
			expires int64
		}
		var olds []prior
		for rows.Next() {
			var v prior
			if e = rows.Scan(&v.device, &v.raw, &v.expires); e != nil {
				rows.Close()
				return nil, e
			}
			olds = append(olds, v)
		}
		e = rows.Err()
		rows.Close()
		if e != nil {
			return nil, e
		}
		valid := map[string]bool{}
		delivered := map[string]bool{}
		enqueue := func(t replicaTicket, dev peer.ID, cancel bool) error {
			if !ticketRoute(t, route.id) {
				return nil
			}
			raw, e := eventBytes("", t)
			if e != nil {
				return e
			}
			digest := digest64(raw)
			var state, oldDigest string
			var last int64
			e = tx.QueryRow("SELECT state,ticket_digest,attempted FROM account_file_replicas WHERE id=? AND device=? AND mailbox=?", r.id, dev.String(), route.id.String()).Scan(&state, &oldDigest, &last)
			if e != nil && e != sql.ErrNoRows {
				return e
			}
			if e == nil && oldDigest != digest {
				return fmt.Errorf("account file replica binding mismatch")
			}
			if state == "delivered" || state == "cancelled" || state == "skipped" || last > now.Add(-time.Second).UnixMilli() {
				return nil
			}
			work = append(work, accountFileJob{r, m, f, t, dev, cancel, last})
			return nil
		}
		for _, v := range olds {
			dev, e := peer.Decode(v.device)
			if e != nil {
				return nil, e
			}
			var done bool
			if e = tx.QueryRow("SELECT EXISTS(SELECT 1 FROM account_file_replicas WHERE id=? AND device=? AND state='delivered')", r.id, v.device).Scan(&done); e != nil {
				return nil, e
			}
			direct, e := c.hasAccountFileDirectProof(tx, m, f, dev, now)
			if e != nil {
				return nil, e
			}
			delivered[v.device] = done || direct
			if v.expires <= now.UnixMilli() {
				continue
			}
			var t replicaTicket
			if e = readJSONBounded(bytes.NewReader(v.raw), maxReplicaTicket, &t); e != nil {
				return nil, e
			}
			if t.Body.Expires != v.expires {
				return nil, fmt.Errorf("account file ticket expiration index mismatch")
			}
			if e = matchAccountFileTicket(t, m, f, dev, now); e != nil {
				return nil, e
			}
			valid[v.device] = true
			cancel := !allowed || activeDevice(reg, friend, dev, now) != nil
			if t.Body.Version == 4 {
				cancel = !allowed || !auto || !c.currentSiblingRelayCard(tx, root, t, route, now)
			}
			// An imported newer card can narrow the explicitly allowed routes.
			// Existing tickets remain immutable; do not use removed routes.
			for _, card := range cards {
				if card.Body.Device == v.device && card.Body.Account == friend.String() && !accountMailRoute(card, route.id) {
					cancel = true
				}
			}
			if e = enqueue(t, dev, cancel); e != nil {
				return nil, e
			}
		}
		if !allowed {
			continue
		}
		for _, card := range cards {
			if valid[card.Body.Device] || delivered[card.Body.Device] || !accountMailRoute(card, route.id) {
				continue
			}
			var dev peer.ID
			expiry := min(own.Body.Expires, reg.Body.Expires)
			if card.Body.Version == 2 {
				if !auto || !card.Body.FileRelay || r.author != c.account.Peer || card.Body.Account != root.String() {
					continue
				}
				dev, _, e = c.siblingCardAllowed(tx, root, card, now)
				if e != nil {
					continue
				}
			} else {
				if card.Body.Account != friend.String() {
					continue
				}
				_, dev, e = c.accountMailCardAllowed(tx, root, card, now)
				if e != nil {
					continue
				}
				if yes, e := c.hasAccountFileDirectProof(tx, m, f, dev, now); e != nil {
					return nil, e
				} else if yes {
					continue
				}
			}
			t, e := c.accountFileTicket(tx, m, f, card, expiry, now)
			if e != nil {
				return nil, e
			}
			if e = enqueue(t, dev, false); e != nil {
				return nil, e
			}
		}
	}
	sort.SliceStable(work, func(i, j int) bool { return work[i].attempted < work[j].attempted })
	if len(work) > 8 {
		work = work[:8]
	}
	return work, tx.Commit()
}
func (c *chatProfile) accountFileReplicaState(j accountFileJob, route mailboxRoute, state string, proof *replicaReceipt) error {
	raw, e := eventBytes("", j.t)
	if e != nil {
		return e
	}
	var p []byte
	if proof != nil {
		p, e = eventBytes("", *proof)
		if e != nil {
			return e
		}
	}
	_, e = c.store.db.Exec("INSERT INTO account_file_replicas(id,device,mailbox,ticket_digest,state,receipt,attempted) VALUES(?,?,?,?,?,?,?) ON CONFLICT(id,device,mailbox) DO UPDATE SET state=excluded.state,receipt=excluded.receipt,attempted=excluded.attempted WHERE account_file_replicas.ticket_digest=excluded.ticket_digest AND account_file_replicas.state NOT IN ('delivered','cancelled')", j.r.id, j.device.String(), route.id.String(), digest64(raw), state, p, time.Now().UnixMilli())
	return e
}
func (c *chatProfile) accountFileUploadAllowed(j accountFileJob, route mailboxRoute, now time.Time) (bool, error) {
	tx, e := c.store.db.Begin()
	if e != nil {
		return false, e
	}
	defer tx.Rollback()
	root, e := accountRootTx(tx)
	if e != nil {
		return false, e
	}
	friend, e := peer.Decode(j.r.friend)
	if e != nil {
		return false, e
	}
	var state string
	if e = tx.QueryRow("SELECT state FROM account_files WHERE id=? AND direction='outgoing' AND author=?", j.r.id, j.r.author).Scan(&state); e != nil {
		return false, e
	}
	if yes, e := accountFileCancelled(tx, j.m); e != nil {
		return false, e
	} else if yes {
		return false, nil
	}
	if state != "offered" || j.t.Body.Sender != c.account.Peer || c.accountFileOfferAllowed(tx, j.m, j.f, root, friend, now) != nil {
		return false, nil
	}
	if j.t.Body.Version == 4 {
		return c.currentSiblingRelayCard(tx, root, j.t, route, now) && matchAccountFileTicket(j.t, j.m, j.f, j.device, now) == nil, nil
	}
	reg, e := accountRegistryTx(tx, friend)
	if e != nil {
		return false, e
	}
	if activeDevice(reg, friend, j.device, now) != nil || !ticketRoute(j.t, route.id) || matchAccountFileTicket(j.t, j.m, j.f, j.device, now) != nil {
		return false, nil
	}
	return true, nil
}
func (c *chatProfile) accountFileUpload(ctx context.Context, h host.Host, route mailboxRoute, relay, auto bool) error {
	work, e := c.accountFileUploads(route, time.Now(), relay, auto)
	if e != nil {
		return e
	}
	call := func(req replicaRequest) (replicaResponse, error) {
		attempt, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		return replicaCall(attempt, h, route, req)
	}
	budget := 4
	for _, j := range work {
		if j.f.Size > 8*1048576 {
			budget = 32
			break
		}
	}
	for _, j := range work {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		var done bool
		if e = c.store.db.QueryRow("SELECT EXISTS(SELECT 1 FROM account_file_replicas WHERE id=? AND device=? AND state='delivered')", j.r.id, j.device.String()).Scan(&done); e != nil {
			return e
		}
		if !done {
			tx, e := c.store.db.Begin()
			if e != nil {
				return e
			}
			done, e = c.hasAccountFileDirectProof(tx, j.m, j.f, j.device, time.Now())
			tx.Rollback()
			if e != nil {
				return e
			}
		}
		// Do not downgrade a prior stored report to an attempted state.
		raw, e := eventBytes("", j.t)
		if e != nil {
			return e
		}
		if _, e = c.store.db.Exec("INSERT INTO account_file_replicas(id,device,mailbox,ticket_digest,state,attempted) VALUES(?,?,?,?,?,?) ON CONFLICT(id,device,mailbox) DO UPDATE SET attempted=excluded.attempted WHERE account_file_replicas.ticket_digest=excluded.ticket_digest", j.r.id, j.device.String(), route.id.String(), digest64(raw), "pending", time.Now().UnixMilli()); e != nil {
			return e
		}
		permitted, e := c.accountFileUploadAllowed(j, route, time.Now())
		if e != nil {
			return e
		}
		cancelled := j.cancel || !permitted
		op := "status"
		if cancelled {
			op = "cancel"
		}
		resp, e := call(replicaRequest{Op: op, Ticket: &j.t})
		if e != nil {
			if j.t.Body.Version == 4 {
				continue
			}
			return e
		}
		finish := func(r *replicaReceipt) error {
			if e := verifyReplicaReceipt(j.t, *r, time.Now()); e != nil {
				return e
			}
			if r.Body.Payload != nil {
				tx, e := c.store.db.Begin()
				if e != nil {
					return e
				}
				e = c.putAccountFileDirectProof(tx, j.m, j.f, *r.Body.Payload, time.Now())
				if e != nil {
					tx.Rollback()
					return e
				}
				if e = tx.Commit(); e != nil {
					return e
				}
			}
			return c.accountFileReplicaState(j, route, "delivered", r)
		}
		if resp.Receipt != nil {
			if e = finish(resp.Receipt); e != nil {
				return e
			}
			continue
		}
		if resp.State == "cancelled" {
			if e = c.accountFileReplicaState(j, route, "cancelled", nil); e != nil {
				return e
			}
			continue
		}
		if cancelled {
			return fmt.Errorf("account file replica cancellation not confirmed")
		}
		if resp.State != "stored" && resp.State != "missing" {
			return fmt.Errorf("invalid account file replica state")
		}
		present := map[int]bool{}
		for _, i := range resp.Present {
			if i < 0 || i >= j.f.count() || present[i] {
				return fmt.Errorf("invalid account file replica bitmap")
			}
			present[i] = true
		}
		if done && len(present) != j.f.count() {
			if resp.State == "missing" {
				if e = c.accountFileReplicaState(j, route, "skipped", nil); e != nil {
					return e
				}
				continue
			}
			resp, e = call(replicaRequest{Op: "cancel", Ticket: &j.t})
			if e != nil {
				return e
			}
			if resp.Receipt != nil {
				if e = finish(resp.Receipt); e != nil {
					return e
				}
			} else if resp.State == "cancelled" {
				if e = c.accountFileReplicaState(j, route, "cancelled", nil); e != nil {
					return e
				}
			}
			continue
		}
		for i := 0; i < j.f.count() && budget > 0; i++ {
			if present[i] {
				continue
			}
			permitted, e = c.accountFileUploadAllowed(j, route, time.Now())
			if e != nil {
				return e
			}
			if !permitted {
				break
			}
			var chunk []byte
			e = c.store.db.QueryRow("SELECT k.data FROM account_file_chunks k JOIN account_files f ON f.id=k.id WHERE k.id=? AND k.idx=? AND f.state='offered'", j.r.id, i).Scan(&chunk)
			if e == sql.ErrNoRows {
				break
			}
			if e != nil {
				return e
			}
			if e = verifyReplicaChunk(j.t, i, chunk); e != nil {
				return e
			}
			resp, e = call(replicaRequest{Op: "put", Ticket: &j.t, Index: i, Chunk: chunk})
			if e != nil {
				return e
			}
			budget--
			if resp.Receipt != nil {
				if e = finish(resp.Receipt); e != nil {
					return e
				}
				break
			}
			if resp.State == "cancelled" {
				if e = c.accountFileReplicaState(j, route, "cancelled", nil); e != nil {
					return e
				}
				break
			}
			if resp.State != "stored" {
				return fmt.Errorf("account file replica rejected chunk")
			}
			present = map[int]bool{}
			for _, idx := range resp.Present {
				if idx < 0 || idx >= j.f.count() || present[idx] {
					return fmt.Errorf("invalid account file replica bitmap")
				}
				present[idx] = true
			}
		}
		if len(present) == j.f.count() {
			if e = c.accountFileReplicaState(j, route, "stored", nil); e != nil {
				return e
			}
		}
	}
	return nil
}

type accountFileDownloadJob struct {
	r accountFileRecord
	m accountMessage
	f fileManifest
}

func (c *chatProfile) accountFileDownloads(route mailboxRoute, now time.Time, cache bool) ([]accountFileDownloadJob, error) {
	tx, e := c.store.db.Begin()
	if e != nil {
		return nil, e
	}
	defer tx.Rollback()
	root, e := accountRootTx(tx)
	if e != nil {
		return nil, e
	}
	records, e := c.readAccountFiles(tx)
	if e != nil {
		return nil, e
	}
	var out []accountFileDownloadJob
	for _, r := range records {
		incoming := r.direction == "incoming" && (r.state == "accepted" || r.state == "received" || r.state == "confirmed")
		sibling := cache && r.direction == "outgoing" && r.author != c.account.Peer && (r.state == "caching" || r.state == "offered")
		if r.expires <= now.UnixMilli() || !incoming && !sibling {
			continue
		}
		m, f, e := c.accountFileMessage(tx, r.id, r.author)
		if e != nil {
			return nil, e
		}
		friend, e := peer.Decode(r.friend)
		if e != nil {
			return nil, e
		}
		if c.accountFileOfferAllowed(tx, m, f, root, friend, now) != nil {
			continue
		}
		out = append(out, accountFileDownloadJob{r, m, f})
	}
	return out, tx.Commit()
}
func (c *chatProfile) accountFileDownloadAllowed(tx *sql.Tx, j accountFileDownloadJob, now time.Time) (string, error) {
	root, e := accountRootTx(tx)
	if e != nil {
		return "", e
	}
	friend, e := peer.Decode(j.r.friend)
	if e != nil {
		return "", e
	}
	if e = c.accountFileOfferAllowed(tx, j.m, j.f, root, friend, now); e != nil {
		return "", e
	}
	if yes, e := accountFileCancelled(tx, j.m); e != nil {
		return "", e
	} else if yes {
		return "", fmt.Errorf("file cancelled")
	}
	var state string
	if e = tx.QueryRow("SELECT state FROM account_files WHERE id=? AND author=? AND direction=? AND friend=?", j.r.id, j.r.author, j.r.direction, j.r.friend).Scan(&state); e != nil {
		return "", e
	}
	if j.r.direction == "outgoing" {
		if j.r.author == c.account.Peer || j.f.Sender != root.String() || state != "caching" && state != "offered" {
			return "", fmt.Errorf("sibling cache no longer available")
		}
	} else if j.r.direction != "incoming" || state != "accepted" && state != "received" && state != "confirmed" {
		return "", fmt.Errorf("account file no longer accepted")
	}
	return state, nil
}
func (c *chatProfile) storeAccountFileChunk(j accountFileDownloadJob, i int, chunk []byte, now time.Time) error {
	tx, e := c.store.db.Begin()
	if e != nil {
		return e
	}
	defer tx.Rollback()
	state, e := c.accountFileDownloadAllowed(tx, j, now)
	if e != nil {
		return e
	}
	if state != "accepted" && state != "caching" {
		return fmt.Errorf("account file no longer transferring")
	}
	plain, e := decryptChunk(j.f, i, chunk)
	if e != nil {
		return e
	}
	clear(plain)
	var old []byte
	e = tx.QueryRow("SELECT data FROM account_file_chunks WHERE id=? AND idx=?", j.r.id, i).Scan(&old)
	if e == nil && !bytes.Equal(old, chunk) {
		return fmt.Errorf("account file chunk conflict")
	}
	if e != nil && e != sql.ErrNoRows {
		return e
	}
	if e == sql.ErrNoRows {
		if _, e = tx.Exec("INSERT INTO account_file_chunks VALUES(?,?,?)", j.r.id, i, chunk); e != nil {
			return e
		}
	}
	return tx.Commit()
}
func (c *chatProfile) finalizeAccountFile(j accountFileDownloadJob, now time.Time) (bool, error) {
	tx, e := c.store.db.Begin()
	if e != nil {
		return false, e
	}
	defer tx.Rollback()
	state, e := c.accountFileDownloadAllowed(tx, j, now)
	if e != nil {
		return false, e
	}
	var n int
	if e = tx.QueryRow("SELECT count(*) FROM account_file_chunks WHERE id=?", j.r.id).Scan(&n); e != nil {
		return false, e
	}
	if n != j.f.count() {
		return false, nil
	}
	if e = c.verifyAccountFile(tx, j.f, nil); e != nil {
		return false, e
	}
	if j.r.direction == "outgoing" {
		if state == "caching" {
			if _, e = tx.Exec("UPDATE account_files SET state='offered' WHERE id=? AND author=? AND state='caching'", j.r.id, j.r.author); e != nil {
				return false, e
			}
		}
		return true, tx.Commit()
	}
	if e = c.ensureOwnFileProof(tx, j.m, j.f, now); e != nil {
		return false, e
	}
	if state == "accepted" {
		if _, e = tx.Exec("UPDATE account_files SET state='received' WHERE id=? AND state='accepted'", j.r.id); e != nil {
			return false, e
		}
	}
	return true, tx.Commit()
}
func (c *chatProfile) accountReplicaProviders(j accountFileDownloadJob, route mailboxRoute, now time.Time) ([]peer.ID, error) {
	tx, e := c.store.db.Begin()
	if e != nil {
		return nil, e
	}
	defer tx.Rollback()
	if _, e = c.accountFileDownloadAllowed(tx, j, now); e != nil {
		return nil, e
	}
	if j.r.direction == "outgoing" {
		d, e := peer.Decode(j.r.author)
		if e != nil {
			return nil, e
		}
		root, e := accountRootTx(tx)
		if e != nil {
			return nil, e
		}
		reg, e := accountRegistryTx(tx, root)
		if e != nil {
			return nil, e
		}
		if activeDevice(reg, root, d, now) != nil || !c.ownRelayCardAllows(tx, root, d, route, now) {
			return nil, nil
		}
		var done bool
		if e = tx.QueryRow("SELECT EXISTS(SELECT 1 FROM account_file_download_done WHERE id=? AND author=? AND source=? AND mailbox=?)", j.r.id, j.r.author, d.String(), route.id.String()).Scan(&done); e != nil {
			return nil, e
		}
		if done {
			return nil, tx.Commit()
		}
		return []peer.ID{d}, tx.Commit()
	}
	friend, e := peer.Decode(j.r.friend)
	if e != nil {
		return nil, e
	}
	reg, e := accountRegistryTx(tx, friend)
	if e != nil {
		return nil, e
	}
	var out []peer.ID
	for _, g := range reg.Body.Devices {
		d, e := peer.Decode(g.Request.Body.Device)
		if e != nil {
			return nil, e
		}
		if activeDevice(reg, friend, d, now) != nil {
			continue
		}
		var done bool
		if e = tx.QueryRow("SELECT EXISTS(SELECT 1 FROM account_file_download_done WHERE id=? AND author=? AND source=? AND mailbox=?)", j.r.id, j.r.author, d.String(), route.id.String()).Scan(&done); e != nil {
			return nil, e
		}
		if done {
			continue
		}
		if d.String() == j.r.author {
			out = append([]peer.ID{d}, out...)
		} else {
			out = append(out, d)
		}
	}
	return out, tx.Commit()
}
func (c *chatProfile) ownRelayCardAllows(tx *sql.Tx, root, source peer.ID, route mailboxRoute, now time.Time) bool {
	var raw []byte
	if e := tx.QueryRow("SELECT record FROM account_own_cards WHERE friend=?", root.String()).Scan(&raw); e != nil {
		return false
	}
	var card accountMailCard
	if e := readJSONBounded(bytes.NewReader(raw), 8192, &card); e != nil {
		return false
	}
	return card.Body.Version == 2 && card.Body.FileRelay && card.Body.Account == root.String() && card.Body.Friend == root.String() && slices.Contains(card.Body.Senders, source.String()) && accountMailRoute(card, route.id) && verifyAccountMailCard(card, c.store.owner, now) == nil
}
func (c *chatProfile) verifySiblingReplicaOffer(tx *sql.Tx, j accountFileDownloadJob, t replicaTicket, source peer.ID, route mailboxRoute, now time.Time) error {
	root, e := accountRootTx(tx)
	if e != nil {
		return e
	}
	friend, e := peer.Decode(j.r.friend)
	if e != nil {
		return e
	}
	if j.r.direction != "outgoing" || j.r.author == c.account.Peer || j.f.Sender != root.String() || source.String() != j.r.author || t.Body.Version != 4 {
		return fmt.Errorf("not a sibling cache offer")
	}
	if e = c.accountFileOfferAllowed(tx, j.m, j.f, root, friend, now); e != nil {
		return e
	}
	if yes, e := accountFileCancelled(tx, j.m); e != nil {
		return e
	} else if yes {
		return fmt.Errorf("cancelled sibling file")
	}
	if e = matchAccountFileTicket(t, j.m, j.f, c.store.owner, now); e != nil {
		return e
	}
	if !ticketRoute(t, route.id) || !c.ownRelayCardAllows(tx, root, source, route, now) {
		return fmt.Errorf("sibling file cache consent or route unavailable")
	}
	var raw []byte
	if e = tx.QueryRow("SELECT record FROM account_own_cards WHERE friend=?", root.String()).Scan(&raw); e != nil {
		return e
	}
	var current accountMailCard
	if e = readJSONBounded(bytes.NewReader(raw), 8192, &current); e != nil {
		return e
	}
	if current.Body.Issued < t.Body.AccountCard.Body.Issued || !compatibleMailCards(*t.Body.AccountCard, current, route.id, source.String()) {
		return fmt.Errorf("sibling ticket no longer compatible with own card")
	}
	reg, e := accountRegistryTx(tx, root)
	if e != nil {
		return e
	}
	return activeDevice(reg, root, source, now)
}
func (c *chatProfile) verifyAccountReplicaProvider(j accountFileDownloadJob, t replicaTicket, source peer.ID, route mailboxRoute, now time.Time) error {
	if t.Body.Sender != source.String() || !ticketRoute(t, route.id) {
		return fmt.Errorf("account file replica source or route mismatch")
	}
	tx, e := c.store.db.Begin()
	if e != nil {
		return e
	}
	defer tx.Rollback()
	if _, e = c.accountFileDownloadAllowed(tx, j, now); e != nil {
		return e
	}
	if j.r.direction == "outgoing" {
		return c.verifySiblingReplicaOffer(tx, j, t, source, route, now)
	}
	if t.Body.Version != 2 && t.Body.Version != 3 {
		return fmt.Errorf("recipient payload requires friend ticket")
	}
	if e = matchAccountFileTicket(t, j.m, j.f, c.store.owner, now); e != nil {
		return e
	}
	root, e := peer.Decode(j.r.friend)
	if e != nil {
		return e
	}
	reg, e := accountRegistryTx(tx, root)
	if e != nil {
		return e
	}
	return activeDevice(reg, root, source, now)
}
func (c *chatProfile) prepareOfflineCache(ctx context.Context, h host.Host, route mailboxRoute) error {
	candidates, e := c.directCacheCandidates(time.Now())
	if e != nil {
		return e
	}
	for _, v := range candidates {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		source, e := peer.Decode(v.r.author)
		if e != nil {
			return e
		}
		j := accountFileDownloadJob{v.r, v.m, v.f}
		tx, e := c.store.db.Begin()
		if e != nil {
			return e
		}
		root, e := accountRootTx(tx)
		allowed := e == nil && c.ownRelayCardAllows(tx, root, source, route, time.Now())
		tx.Rollback()
		if !allowed {
			continue
		}
		attempt, cancel := context.WithTimeout(ctx, 3*time.Second)
		resp, e := replicaCall(attempt, h, route, replicaRequest{Op: "fetch", Sender: source.String(), ID: j.r.id, Index: 0})
		cancel()
		if e != nil || resp.Ticket == nil || resp.State != "stored" || len(resp.Chunk) == 0 {
			continue
		}
		t := *resp.Ticket
		if t.Body.Sender != source.String() {
			continue
		}
		tx, e = c.store.db.Begin()
		if e != nil {
			return e
		}
		e = c.verifySiblingReplicaOffer(tx, j, t, source, route, time.Now())
		tx.Rollback()
		if e != nil {
			continue
		}
		if e = verifyReplicaChunk(t, 0, resp.Chunk); e != nil {
			continue
		}
		if e = c.beginDirectCache(v, time.Now()); e != nil {
			continue
		}
		if e = c.storeAccountFileChunk(j, 0, resp.Chunk, time.Now()); e != nil {
			continue
		}
	}
	return nil
}
func (c *chatProfile) accountFileDownload(ctx context.Context, h host.Host, route mailboxRoute, cache bool) error {
	if cache {
		if e := c.prepareOfflineCache(ctx, h, route); e != nil {
			return e
		}
	}
	work, e := c.accountFileDownloads(route, time.Now(), cache)
	if e != nil {
		return e
	}
	call := func(req replicaRequest) (replicaResponse, error) {
		attempt, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		return replicaCall(attempt, h, route, req)
	}
	budget := 4
	for _, j := range work {
		if j.f.Size > 8*1048576 {
			budget = 32
			break
		}
	}
	for _, j := range work {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		providers, e := c.accountReplicaProviders(j, route, time.Now())
		if e != nil {
			continue
		}
		for _, source := range providers {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			var ticket *replicaTicket
			for i := 0; i < j.f.count() && budget > 0; i++ {
				var have bool
				if e = c.store.db.QueryRow("SELECT EXISTS(SELECT 1 FROM account_file_chunks WHERE id=? AND idx=?)", j.r.id, i).Scan(&have); e != nil {
					return e
				}
				if have {
					continue
				}
				tx, e := c.store.db.Begin()
				if e != nil {
					return e
				}
				_, e = c.accountFileDownloadAllowed(tx, j, time.Now())
				tx.Rollback()
				if e != nil {
					break
				}
				resp, e := call(replicaRequest{Op: "fetch", Sender: source.String(), ID: j.r.id, Index: i})
				if e != nil || resp.Ticket == nil || resp.State != "stored" || len(resp.Chunk) == 0 {
					break
				}
				budget--
				t := *resp.Ticket
				if e = c.verifyAccountReplicaProvider(j, t, source, route, time.Now()); e != nil {
					break
				}
				if e = verifyReplicaChunk(t, i, resp.Chunk); e != nil {
					break
				}
				if e = c.storeAccountFileChunk(j, i, resp.Chunk, time.Now()); e != nil {
					break
				}
				ticket = &t
			}
			if ticket == nil && j.r.state != "accepted" && j.r.state != "caching" {
				resp, e := call(replicaRequest{Op: "fetch", Sender: source.String(), ID: j.r.id, Index: 0})
				if e != nil || resp.Ticket == nil {
					continue
				}
				if e = c.verifyAccountReplicaProvider(j, *resp.Ticket, source, route, time.Now()); e != nil {
					continue
				}
				ticket = resp.Ticket
			}
			complete, e := c.finalizeAccountFile(j, time.Now())
			if e != nil {
				continue
			}
			if !complete {
				if budget == 0 {
					break
				}
				continue
			}
			if ticket == nil {
				resp, e := call(replicaRequest{Op: "fetch", Sender: source.String(), ID: j.r.id, Index: 0})
				if e != nil || resp.Ticket == nil {
					continue
				}
				ticket = resp.Ticket
			}
			now := time.Now()
			if e = c.verifyAccountReplicaProvider(j, *ticket, source, route, now); e != nil {
				continue
			}
			raw, e := eventBytes("", *ticket)
			if e != nil {
				return e
			}
			var payload *accountFileStatementProof
			if j.r.direction == "incoming" {
				var ownRaw []byte
				if e = c.store.db.QueryRow("SELECT record FROM account_file_payload_proofs WHERE author=? AND id=? AND device=?", j.r.author, j.r.id, c.account.Peer).Scan(&ownRaw); e != nil {
					return e
				}
				var ownProof accountFileStatementProof
				if e = readJSONBounded(bytes.NewReader(ownRaw), 2048, &ownProof); e != nil {
					return e
				}
				if e = verifyAccountFileStatement(ownProof, j.m, j.f, accountFileDirectReceiptDomain, now); e != nil {
					return e
				}
				payload = &ownProof
			}
			proof, e := signEvent(c.keys.Identity, fileReplicaReceiptDomain, replicaReceiptBody{1, j.r.id, source.String(), c.account.Peer, digest64(raw), now.UnixMilli(), payload})
			if e != nil {
				return e
			}
			resp, e := call(replicaRequest{Op: "complete", Sender: source.String(), ID: j.r.id, Receipt: &proof})
			if e != nil {
				continue
			}
			if resp.Receipt == nil || verifyReplicaReceipt(*ticket, *resp.Receipt, time.Now()) != nil {
				return fmt.Errorf("invalid account file completion proof")
			}
			tx, e := c.store.db.Begin()
			if e != nil {
				return e
			}
			if _, e = tx.Exec("INSERT OR IGNORE INTO account_file_download_done VALUES(?,?,?,?)", j.r.id, j.r.author, source.String(), route.id.String()); e != nil {
				tx.Rollback()
				return e
			}
			if j.r.direction == "incoming" {
				if _, e = tx.Exec("UPDATE account_files SET state='confirmed' WHERE id=? AND state='received'", j.r.id); e != nil {
					tx.Rollback()
					return e
				}
			}
			if e = tx.Commit(); e != nil {
				return e
			}
		}
	}
	return nil
}
