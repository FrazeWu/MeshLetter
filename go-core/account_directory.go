package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"fmt"
	"slices"
	"sort"
	"time"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/peer"
)

type accountDirectoryRequest struct {
	Own    signedEvent[registryBody] `json:"own"`
	Target signedEvent[registryBody] `json:"target"`
	Link   *accountLink              `json:"link,omitempty"`
	Card   *accountMailCard          `json:"card,omitempty"`
}
type accountDirectoryResponse struct {
	Own    signedEvent[registryBody] `json:"own"`
	Target signedEvent[registryBody] `json:"target"`
	Cards  []accountMailCard         `json:"cards,omitempty"`
	Active bool                      `json:"active"`
}

func (s *mailboxStore) initAccountDirectory() error {
	_, e := s.db.Exec("CREATE TABLE IF NOT EXISTS account_directory_registry(root TEXT PRIMARY KEY,record BLOB NOT NULL); CREATE TABLE IF NOT EXISTS account_directory_cards(device TEXT NOT NULL,friend TEXT NOT NULL,account TEXT NOT NULL,issued INTEGER NOT NULL,expires INTEGER NOT NULL,record BLOB NOT NULL,PRIMARY KEY(device,friend)); CREATE INDEX IF NOT EXISTS account_directory_lookup ON account_directory_cards(account,friend);")
	return e
}
func directoryRegistry(tx *sql.Tx, root peer.ID, in signedEvent[registryBody], now time.Time) (signedEvent[registryBody], error) {
	var old signedEvent[registryBody]
	var raw []byte
	if e := verifyRegistry(in, root, nil); e != nil {
		return old, e
	}
	e := tx.QueryRow("SELECT record FROM account_directory_registry WHERE root=?", root.String()).Scan(&raw)
	if e == nil {
		if e = readJSONBounded(bytes.NewReader(raw), 32768, &old); e != nil {
			return old, e
		}
		if e = verifyRegistry(old, root, nil); e != nil {
			return old, e
		}
		if in.Body.Sequence < old.Body.Sequence {
			return old, nil
		}
		if in.Body.Sequence == old.Body.Sequence {
			if !sameEvent(old, in) {
				return old, fmt.Errorf("directory registry conflict")
			}
			return old, nil
		}
		if e = advanceRegistry(root, &old, in, now); e != nil {
			return old, e
		}
	} else if e == sql.ErrNoRows {
		if e = advanceRegistry(root, nil, in, now); e != nil {
			return old, e
		}
		var count int
		if e = tx.QueryRow("SELECT count(*) FROM account_directory_registry").Scan(&count); e != nil {
			return old, e
		}
		if count >= 1024 {
			return old, fmt.Errorf("directory registry quota")
		}
	} else {
		return old, e
	}
	raw, e = eventBytes("", in)
	if e != nil {
		return old, e
	}
	_, e = tx.Exec("INSERT INTO account_directory_registry VALUES(?,?) ON CONFLICT(root) DO UPDATE SET record=excluded.record", root.String(), raw)
	return in, e
}
func (s *mailboxStore) directoryRequest(device peer.ID, allow map[peer.ID]bool, r accountDirectoryRequest, now time.Time) (accountDirectoryResponse, error) {
	var out accountDirectoryResponse
	if !allow[device] {
		return out, fmt.Errorf("directory peer not admitted")
	}
	local, e := peer.Decode(r.Own.Body.Account)
	if e != nil {
		return out, e
	}
	target, e := peer.Decode(r.Target.Body.Account)
	if e != nil {
		return out, e
	}
	// Only a device named in an authentic root registry may ask for its account
	// state. A stale member may learn a revocation, but receives no cards.
	if e = verifyRegistry(r.Own, local, nil); e != nil || !registryMember(r.Own, device) {
		return out, fmt.Errorf("invalid directory requester")
	}
	if local == target {
		if r.Link != nil {
			return out, fmt.Errorf("unexpected sibling grant")
		}
	} else {
		if r.Link == nil {
			return out, fmt.Errorf("mutual friendship required")
		}
		if e = verifyAccountGrant(r.Link.Own, local, target, now, true); e != nil {
			return out, e
		}
		if e = verifyAccountGrant(r.Link.Remote, target, local, now, true); e != nil {
			return out, e
		}
	}
	tx, e := s.db.Begin()
	if e != nil {
		return out, e
	}
	defer tx.Rollback()
	out.Own, e = directoryRegistry(tx, local, r.Own, now)
	if e != nil {
		return out, e
	}
	if local == target {
		out.Target = out.Own
	} else {
		out.Target, e = directoryRegistry(tx, target, r.Target, now)
		if e != nil {
			return out, e
		}
	}
	if activeDevice(out.Own, local, device, now) != nil {
		// Return only the requester's own signed registry when authorization fails.
		out.Target = out.Own
		return out, tx.Commit()
	}
	out.Active = true
	if _, e = tx.Exec("DELETE FROM account_directory_cards WHERE expires<=?", now.UnixMilli()); e != nil {
		return out, e
	}
	if r.Card != nil {
		card := *r.Card
		b := card.Body
		if b.Account != local.String() || b.Friend != target.String() || !accountMailRoute(card, s.owner) {
			return out, fmt.Errorf("directory card binding mismatch")
		}
		if e = verifyAccountMailCard(card, device, now); e != nil {
			return out, e
		}
		// No card can authorize a sender absent from the latest observed registry.
		// If a newer registry removed a listed sender, return the new registry
		// without accepting the stale card; the client will regenerate it.
		valid := true
		for _, v := range b.Senders {
			d, err := peer.Decode(v)
			if err != nil || activeDevice(out.Target, target, d, now) != nil {
				valid = false
				break
			}
		}
		if valid {
			var old []byte
			var issued int64
			var root string
			e = tx.QueryRow("SELECT record,issued,account FROM account_directory_cards WHERE device=? AND friend=?", device.String(), target.String()).Scan(&old, &issued, &root)
			raw, err := eventBytes("", card)
			if err != nil {
				return out, err
			}
			update := true
			if e == nil {
				if root != local.String() {
					return out, fmt.Errorf("directory device account conflict")
				}
				if b.Issued < issued {
					update = false
				}
				if b.Issued == issued && !bytes.Equal(raw, old) {
					return out, fmt.Errorf("directory card equivocation")
				}
			} else if e == sql.ErrNoRows {
				var n int
				if e = tx.QueryRow("SELECT count(*) FROM account_directory_cards").Scan(&n); e != nil {
					return out, e
				}
				if n >= 4096 {
					return out, fmt.Errorf("directory card quota")
				}
				if e = tx.QueryRow("SELECT count(*) FROM account_directory_cards WHERE device=?", device.String()).Scan(&n); e != nil {
					return out, e
				}
				if n >= 129 {
					return out, fmt.Errorf("device directory quota")
				}
			} else {
				return out, e
			}
			if update {
				if _, e = tx.Exec("INSERT INTO account_directory_cards VALUES(?,?,?,?,?,?) ON CONFLICT(device,friend) DO UPDATE SET issued=excluded.issued,expires=excluded.expires,record=excluded.record", device.String(), target.String(), local.String(), b.Issued, b.Expires, raw); e != nil {
					return out, e
				}
			}
		}
	}
	rows, e := tx.Query("SELECT device,record FROM account_directory_cards WHERE account=? AND friend=? AND expires>? ORDER BY device LIMIT 33", target.String(), local.String(), now.UnixMilli())
	if e != nil {
		return out, e
	}
	for rows.Next() {
		var raw []byte
		var v string
		if e = rows.Scan(&v, &raw); e != nil {
			rows.Close()
			return out, e
		}
		d, err := peer.Decode(v)
		if err != nil || d == device || !allow[d] || activeDevice(out.Target, target, d, now) != nil {
			continue
		}
		var card accountMailCard
		if e = readJSONBounded(bytes.NewReader(raw), 8192, &card); e != nil {
			rows.Close()
			return out, e
		}
		if card.Body.Account != target.String() || card.Body.Friend != local.String() || !slices.Contains(card.Body.Senders, device.String()) || !accountMailRoute(card, s.owner) || verifyAccountMailCard(card, d, now) != nil {
			continue
		}
		out.Cards = append(out.Cards, card)
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return out, e
	}
	if len(out.Cards) > 32 {
		return out, fmt.Errorf("directory response quota")
	}
	return out, tx.Commit()
}
func (c *chatProfile) initAccountDirectoryClient() error {
	_, e := c.store.db.Exec("CREATE TABLE IF NOT EXISTS account_own_cards(friend TEXT PRIMARY KEY,record BLOB NOT NULL); CREATE TABLE IF NOT EXISTS account_sibling_cards(device TEXT PRIMARY KEY,issued INTEGER NOT NULL,expires INTEGER NOT NULL,record BLOB NOT NULL);")
	return e
}
func (c *chatProfile) directoryCard(tx *sql.Tx, local, target peer.ID, own, remote signedEvent[registryBody], routes []string, now time.Time, relay bool) (*accountMailCard, error) {
	if activeDevice(own, local, c.store.owner, now) != nil {
		return nil, nil
	}
	var senders []string
	for _, g := range remote.Body.Devices {
		d, e := peer.Decode(g.Request.Body.Device)
		if e != nil {
			return nil, e
		}
		if d != c.store.owner && activeDevice(remote, target, d, now) == nil {
			senders = append(senders, d.String())
		}
	}
	if len(senders) == 0 {
		return nil, nil
	}
	sort.Strings(senders)
	pk, e := offlinePublic(c.keys.Encryption)
	if e != nil {
		return nil, e
	}
	b := accountMailCardBody{1, local.String(), c.account.Peer, target.String(), digest64(pk), base64.RawStdEncoding.EncodeToString(pk), now.UnixMilli(), now.Add(30 * 24 * time.Hour).UnixMilli(), routes, senders, false}
	if local == target {
		b.Version = 2
		b.FileRelay = relay
		if relay {
			b.Expires = now.Add(24 * time.Hour).UnixMilli()
		}
	}
	renewBefore := 24 * time.Hour
	if b.FileRelay {
		renewBefore = time.Hour
	}
	var prior []byte
	e = tx.QueryRow("SELECT record FROM account_own_cards WHERE friend=?", target.String()).Scan(&prior)
	if e == nil {
		var card accountMailCard
		if e = readJSONBounded(bytes.NewReader(prior), 8192, &card); e != nil {
			return nil, e
		}
		old := card.Body
		if old.FileRelay == b.FileRelay && old.Version == b.Version && old.Account == b.Account && old.Device == b.Device && old.Friend == b.Friend && old.KeyID == b.KeyID && slices.Equal(old.Mailboxes, b.Mailboxes) && slices.Equal(old.Senders, b.Senders) && old.Expires > now.Add(renewBefore).UnixMilli() && verifyAccountMailCard(card, c.store.owner, now) == nil {
			return &card, nil
		}
		if old.Issued >= b.Issued {
			return nil, fmt.Errorf("directory card clock regression")
		}
	} else if e != sql.ErrNoRows {
		return nil, e
	}
	card, e := signEvent(c.keys.Identity, accountMailCardDomain, b)
	if e != nil {
		return nil, e
	}
	if e = verifyAccountMailCard(card, c.store.owner, now); e != nil {
		return nil, e
	}
	raw, e := eventBytes("", card)
	if e != nil {
		return nil, e
	}
	if _, e = tx.Exec("INSERT INTO account_own_cards VALUES(?,?) ON CONFLICT(friend) DO UPDATE SET record=excluded.record", target.String(), raw); e != nil {
		return nil, e
	}
	return &card, nil
}
func (c *chatProfile) directoryTargets() ([]peer.ID, error) {
	tx, e := c.store.db.Begin()
	if e != nil {
		return nil, e
	}
	defer tx.Rollback()
	root, e := accountRootTx(tx)
	if e != nil {
		return nil, e
	}
	out := []peer.ID{root}
	rows, e := tx.Query("SELECT friend FROM account_links ORDER BY friend")
	if e != nil {
		return nil, e
	}
	var ids []string
	for rows.Next() {
		var v string
		if e = rows.Scan(&v); e != nil {
			rows.Close()
			return nil, e
		}
		ids = append(ids, v)
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return nil, e
	}
	for _, v := range ids {
		p, e := peer.Decode(v)
		if e != nil {
			return nil, e
		}
		if c.accountFriendAllowed(tx, root, p, nil, time.Now()) == nil {
			out = append(out, p)
		}
	}
	return out, tx.Commit()
}
func (c *chatProfile) makeDirectoryRequest(target peer.ID, routes []string, now time.Time, relay bool) (accountDirectoryRequest, error) {
	var r accountDirectoryRequest
	tx, e := c.store.db.Begin()
	if e != nil {
		return r, e
	}
	defer tx.Rollback()
	root, e := accountRootTx(tx)
	if e != nil {
		return r, e
	}
	r.Own, e = accountRegistryTx(tx, root)
	if e != nil {
		return r, e
	}
	r.Target, e = accountRegistryTx(tx, target)
	if e != nil {
		return r, e
	}
	if target != root {
		if e = c.accountFriendAllowed(tx, root, target, nil, now); e != nil {
			return r, e
		}
		l, e := accountLinkTx(tx, root, target, now, true)
		if e != nil {
			return r, e
		}
		r.Link = &l
	}
	r.Card, e = c.directoryCard(tx, root, target, r.Own, r.Target, routes, now, relay)
	if e != nil {
		return r, e
	}
	return r, tx.Commit()
}
func (c *chatProfile) storeSiblingCard(tx *sql.Tx, root peer.ID, card accountMailCard, now time.Time) error {
	d, e := peer.Decode(card.Body.Device)
	if e != nil {
		return e
	}
	if card.Body.Version != 2 || card.Body.Account != root.String() || card.Body.Friend != root.String() || d == c.store.owner || !slices.Contains(card.Body.Senders, c.account.Peer) {
		return fmt.Errorf("invalid sibling card")
	}
	if e = verifyAccountMailCard(card, d, now); e != nil {
		return e
	}
	r, e := accountRegistryTx(tx, root)
	if e != nil {
		return e
	}
	if e = activeDevice(r, root, c.store.owner, now); e != nil {
		return e
	}
	if e = activeDevice(r, root, d, now); e != nil {
		return e
	}
	raw, e := eventBytes("", card)
	if e != nil {
		return e
	}
	var old []byte
	var issued int64
	e = tx.QueryRow("SELECT record,issued FROM account_sibling_cards WHERE device=?", d.String()).Scan(&old, &issued)
	if e == nil {
		if card.Body.Issued < issued {
			return nil
		}
		if card.Body.Issued == issued && !bytes.Equal(old, raw) {
			return fmt.Errorf("sibling card conflict")
		}
	} else if e != sql.ErrNoRows {
		return e
	}
	_, e = tx.Exec("INSERT INTO account_sibling_cards VALUES(?,?,?,?) ON CONFLICT(device) DO UPDATE SET issued=excluded.issued,expires=excluded.expires,record=excluded.record", d.String(), card.Body.Issued, card.Body.Expires, raw)
	return e
}
func (c *chatProfile) applyDirectory(target peer.ID, res accountDirectoryResponse, route mailboxRoute, now time.Time) error {
	tx, e := c.store.db.Begin()
	if e != nil {
		return e
	}
	defer tx.Rollback()
	root, e := accountRootTx(tx)
	if e != nil {
		return e
	}
	if e = acceptAccountRegistry(tx, root, res.Own, now, true); e != nil {
		return e
	}
	own, e := accountRegistryTx(tx, root)
	if e != nil {
		return e
	}
	if !res.Active || activeDevice(own, root, c.store.owner, now) != nil {
		return tx.Commit()
	}
	if target != root {
		if e = c.accountFriendAllowed(tx, root, target, nil, now); e != nil {
			return e
		}
		if e = acceptAccountRegistry(tx, target, res.Target, now, true); e != nil {
			return e
		}
	}
	if len(res.Cards) > 32 {
		return fmt.Errorf("directory response quota")
	}
	for _, card := range res.Cards {
		d, e := peer.Decode(card.Body.Device)
		if e != nil {
			return e
		}
		if card.Body.Account != target.String() || card.Body.Friend != root.String() || !accountMailRoute(card, route.id) {
			return fmt.Errorf("unexpected directory card")
		}
		if target == root {
			if e = c.storeSiblingCard(tx, root, card, now); e != nil {
				return e
			}
			continue
		}
		if _, _, e = c.accountMailCardAllowed(tx, root, card, now); e != nil {
			continue
		}
		if e = c.importAccountMailCardTx(tx, root, d, card, now, true); e != nil {
			return e
		}
	}
	return tx.Commit()
}
func (c *chatProfile) directoryTick(ctx context.Context, h host.Host, route mailboxRoute, routes []string, cursor *int, relay bool) error {
	targets, e := c.directoryTargets()
	if e != nil {
		return e
	}
	// Always refresh the own root, and rotate through at most eight friends
	// per cycle to bound latency with large contact lists.
	chosen := []peer.ID{targets[0]}
	friends := targets[1:]
	if len(friends) > 0 {
		*cursor %= len(friends)
		for i := 0; i < min(8, len(friends)); i++ {
			chosen = append(chosen, friends[(*cursor+i)%len(friends)])
		}
		*cursor = (*cursor + min(8, len(friends))) % len(friends)
	}
	for _, target := range chosen {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		req, e := c.makeDirectoryRequest(target, routes, time.Now(), relay)
		if e != nil {
			continue
		}
		attempt, cancel := context.WithTimeout(ctx, 3*time.Second)
		resp, e := accountMailboxCall(attempt, h, route, accountMailboxRequest{Op: "directory", Directory: &req})
		cancel()
		if e != nil {
			if target == targets[0] {
				return e
			}
			continue
		}
		if resp.Directory == nil {
			if target == targets[0] {
				return fmt.Errorf("missing directory response")
			}
			continue
		}
		if e = c.applyDirectory(target, *resp.Directory, route, time.Now()); e != nil {
			if target == targets[0] {
				return e
			}
			continue
		}
		if target == targets[0] && !resp.Directory.Active {
			return nil
		}
	}
	return nil
}
