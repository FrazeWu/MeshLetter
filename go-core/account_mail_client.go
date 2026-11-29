package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
)

func (c *chatProfile) initAccountMailClient() error {
	_, e := c.store.db.Exec("CREATE TABLE IF NOT EXISTS account_mail_cards(device TEXT PRIMARY KEY,friend TEXT NOT NULL,issued INTEGER NOT NULL,expires INTEGER NOT NULL,record BLOB NOT NULL); CREATE TABLE IF NOT EXISTS account_mail_outbox(author TEXT NOT NULL,id TEXT NOT NULL,device TEXT NOT NULL,packet_id TEXT NOT NULL,card_digest TEXT NOT NULL,expires INTEGER NOT NULL,packet BLOB NOT NULL,binding TEXT NOT NULL,PRIMARY KEY(author,id,device)); CREATE TABLE IF NOT EXISTS account_mail_replicas(author TEXT NOT NULL,id TEXT NOT NULL,device TEXT NOT NULL,mailbox TEXT NOT NULL,packet_id TEXT NOT NULL,attempted INTEGER NOT NULL,stored INTEGER NOT NULL,PRIMARY KEY(author,id,device,mailbox));")
	return e
}
func (c *chatProfile) accountMailCard(friend peer.ID, routes []string, now time.Time) (accountMailCard, error) {
	var card accountMailCard
	if len(routes) < 1 || len(routes) > 2 {
		return card, fmt.Errorf("choose one or two explicit mailbox routes")
	}
	tx, e := c.store.db.Begin()
	if e != nil {
		return card, e
	}
	defer tx.Rollback()
	local, e := accountRootTx(tx)
	if e != nil {
		return card, e
	}
	if e = c.accountFriendAllowed(tx, local, friend, nil, now); e != nil {
		return card, e
	}
	own, e := accountRegistryTx(tx, local)
	if e != nil {
		return card, e
	}
	if e = activeDevice(own, local, c.store.owner, now); e != nil {
		return card, e
	}
	remote, e := accountRegistryTx(tx, friend)
	if e != nil {
		return card, e
	}
	ts := now.UnixMilli()
	if e = verifyRegistry(remote, friend, &ts); e != nil {
		return card, e
	}
	senders := make([]string, 0, len(remote.Body.Devices))
	for _, g := range remote.Body.Devices {
		if g.Revoked == nil {
			senders = append(senders, g.Request.Body.Device)
		}
	}
	sort.Strings(senders)
	pk, e := offlinePublic(c.keys.Encryption)
	if e != nil {
		return card, e
	}
	b := accountMailCardBody{1, local.String(), c.account.Peer, friend.String(), digest64(pk), base64.RawStdEncoding.EncodeToString(pk), ts, now.Add(30 * 24 * time.Hour).UnixMilli(), routes, senders, false}
	card, e = signEvent(c.keys.Identity, accountMailCardDomain, b)
	if e != nil {
		return card, e
	}
	if e = verifyAccountMailCard(card, c.store.owner, now); e != nil {
		return card, e
	}
	return card, tx.Commit()
}
func (c *chatProfile) accountMailCardAllowed(tx *sql.Tx, local peer.ID, card accountMailCard, now time.Time) (peer.ID, peer.ID, error) {
	device, e := peer.Decode(card.Body.Device)
	if e != nil {
		return "", "", e
	}
	friend, e := peer.Decode(card.Body.Account)
	if e != nil {
		return "", "", e
	}
	if card.Body.Version != 1 || card.Body.Friend != local.String() || !slices.Contains(card.Body.Senders, c.account.Peer) {
		return "", "", fmt.Errorf("mailbox card not issued to this device")
	}
	if e = verifyAccountMailCard(card, device, now); e != nil {
		return "", "", e
	}
	if e = c.accountFriendAllowed(tx, local, friend, nil, now); e != nil {
		return "", "", e
	}
	own, e := accountRegistryTx(tx, local)
	if e != nil {
		return "", "", e
	}
	if e = activeDevice(own, local, c.store.owner, now); e != nil {
		return "", "", e
	}
	remote, e := accountRegistryTx(tx, friend)
	if e != nil {
		return "", "", e
	}
	if e = activeDevice(remote, friend, device, now); e != nil {
		return "", "", e
	}
	return friend, device, nil
}
func (c *chatProfile) importAccountMailCard(expected peer.ID, card accountMailCard, now time.Time) error {
	tx, e := c.store.db.Begin()
	if e != nil {
		return e
	}
	defer tx.Rollback()
	local, e := accountRootTx(tx)
	if e != nil {
		return e
	}
	if e = c.importAccountMailCardTx(tx, local, expected, card, now, false); e != nil {
		return e
	}
	return tx.Commit()
}
func (c *chatProfile) importAccountMailCardTx(tx *sql.Tx, local, expected peer.ID, card accountMailCard, now time.Time, ignoreOlder bool) error {
	friend, device, e := c.accountMailCardAllowed(tx, local, card, now)
	if e != nil {
		return e
	}
	if device != expected {
		return fmt.Errorf("mailbox card device fingerprint mismatch")
	}
	var prior []byte
	var issued int64
	var oldFriend string
	e = tx.QueryRow("SELECT friend,issued,record FROM account_mail_cards WHERE device=?", device.String()).Scan(&oldFriend, &issued, &prior)
	raw, e2 := eventBytes("", card)
	if e2 != nil {
		return e2
	}
	if e == nil {
		if oldFriend == friend.String() && card.Body.Issued < issued && ignoreOlder {
			return nil
		}
		if oldFriend != friend.String() || card.Body.Issued < issued {
			return fmt.Errorf("mailbox card rollback or owner conflict")
		}
		if card.Body.Issued == issued && !bytes.Equal(raw, prior) {
			return fmt.Errorf("conflicting mailbox card issue time")
		}
	} else if e == sql.ErrNoRows {
		var n int
		if e = tx.QueryRow("SELECT count(*) FROM account_mail_cards").Scan(&n); e != nil {
			return e
		}
		if n >= 512 {
			return fmt.Errorf("account mailbox card quota")
		}
	} else {
		return e
	}
	_, e = tx.Exec("INSERT INTO account_mail_cards VALUES(?,?,?,?,?) ON CONFLICT(device) DO UPDATE SET friend=excluded.friend,issued=excluded.issued,expires=excluded.expires,record=excluded.record", device.String(), friend.String(), card.Body.Issued, card.Body.Expires, raw)
	if e != nil {
		return e
	}
	return nil
}

type accountMailCardSummary struct {
	Device    string
	Account   string
	Expires   int64
	Active    bool
	Mailboxes []string
}

func (c *chatProfile) listAccountMailCards() ([]accountMailCardSummary, error) {
	tx, e := c.store.db.Begin()
	if e != nil {
		return nil, e
	}
	defer tx.Rollback()
	root, e := accountRootTx(tx)
	if e != nil {
		return nil, e
	}
	cards, e := readAccountMailCards(tx, false, time.Now())
	if e != nil {
		return nil, e
	}
	out := make([]accountMailCardSummary, 0, len(cards))
	now := time.Now()
	for _, card := range cards {
		_, _, e := c.accountMailCardAllowed(tx, root, card, now)
		out = append(out, accountMailCardSummary{card.Body.Device, card.Body.Account, card.Body.Expires, e == nil, card.Body.Mailboxes})
	}
	return out, tx.Commit()
}
func readAccountMailCards(tx *sql.Tx, current bool, now time.Time) ([]accountMailCard, error) {
	q := "SELECT device,friend,issued,expires,record FROM account_mail_cards"
	var args []any
	if current {
		q += " WHERE expires>?"
		args = append(args, now.UnixMilli())
	}
	rows, e := tx.Query(q+" ORDER BY device LIMIT 513", args...)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	var cards []accountMailCard
	for rows.Next() {
		var device, friend string
		var issued, expires int64
		var raw []byte
		if e = rows.Scan(&device, &friend, &issued, &expires, &raw); e != nil {
			return nil, e
		}
		var card accountMailCard
		if e = readJSONBounded(bytes.NewReader(raw), 8192, &card); e != nil {
			return nil, e
		}
		if card.Body.Device != device || card.Body.Account != friend || card.Body.Issued != issued || card.Body.Expires != expires {
			return nil, fmt.Errorf("mailbox card index mismatch")
		}
		cards = append(cards, card)
	}
	if len(cards) > 512 {
		return nil, fmt.Errorf("mailbox card quota exceeded")
	}
	return cards, rows.Err()
}
func (c *chatProfile) mailPolicyFloor(tx *sql.Tx, friend peer.ID) (int64, error) {
	floor := int64(-1)
	var raw []byte
	e := tx.QueryRow("SELECT record FROM account_policy WHERE friend=?", friend.String()).Scan(&raw)
	if e == nil {
		var r friendRule
		if e = readJSONBounded(bytes.NewReader(raw), 512, &r); e != nil {
			return floor, e
		}
		if r.State != "reopened" || r.SinceMS < 0 {
			return floor, fmt.Errorf("account mailbox friend blocked")
		}
		floor = max(floor, r.SinceMS)
	} else if e != sql.ErrNoRows {
		return floor, e
	}
	legacy, e := readRule(c.root, friend)
	if e != nil {
		return floor, e
	}
	if legacy != nil {
		if legacy.State != "reopened" {
			return floor, fmt.Errorf("legacy policy blocked")
		}
		floor = max(floor, legacy.SinceMS)
	}
	return floor, nil
}
func (c *chatProfile) mailLocalBinding(author, id, device, digest string, raw []byte) string {
	key := c.accountSecret()
	defer clear(key)
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("p2pchat/account-mail-local/v1\x00" + author + "\x00" + id + "\x00" + device + "\x00" + digest + "\x00"))
	mac.Write(raw)
	return base64.RawStdEncoding.EncodeToString(mac.Sum(nil))
}

type accountMailWork struct {
	card           accountMailCard
	target, friend peer.ID
	message        accountMessage
	packet         accountMailPacket
	raw            []byte
}
type accountMailCandidate struct {
	card           accountMailCard
	target, friend peer.ID
	author, id     string
	attempted      int64
	registryExpiry int64
}

func (c *chatProfile) prepareAccountMail(route mailboxRoute, now time.Time) ([]accountMailWork, error) {
	tx, e := c.store.db.Begin()
	if e != nil {
		return nil, e
	}
	defer tx.Rollback()
	ts := now.UnixMilli()
	if _, e = tx.Exec("DELETE FROM account_mail_outbox WHERE expires<=? OR EXISTS(SELECT 1 FROM account_receipts a WHERE a.author=account_mail_outbox.author AND a.id=account_mail_outbox.id AND a.device=account_mail_outbox.device); DELETE FROM account_mail_replicas WHERE NOT EXISTS(SELECT 1 FROM account_mail_outbox o WHERE o.author=account_mail_replicas.author AND o.id=account_mail_replicas.id AND o.device=account_mail_replicas.device AND o.packet_id=account_mail_replicas.packet_id)", ts); e != nil {
		return nil, e
	}
	root, e := accountRootTx(tx)
	if e != nil {
		return nil, e
	}
	local, e := accountRegistryTx(tx, root)
	if e != nil {
		return nil, e
	}
	if e = activeDevice(local, root, c.store.owner, now); e != nil {
		return nil, tx.Commit()
	}
	authors := make([]any, 0, len(local.Body.Devices))
	for _, g := range local.Body.Devices {
		if g.Revoked == nil {
			authors = append(authors, g.Request.Body.Device)
		}
	}
	if len(authors) == 0 {
		return nil, tx.Commit()
	}
	placeholders := strings.TrimSuffix(strings.Repeat("?,", len(authors)), ",")
	cards, e := readAccountMailCards(tx, true, now)
	if e != nil {
		return nil, e
	}
	candidates := make([]accountMailCandidate, 0, len(cards))
	for _, card := range cards {
		if !accountMailRoute(card, route.id) {
			continue
		}
		friend, target, e := c.accountMailCardAllowed(tx, root, card, now)
		if e != nil {
			continue
		}
		reg, e := accountRegistryTx(tx, friend)
		if e != nil {
			return nil, e
		}
		floor, e := c.mailPolicyFloor(tx, friend)
		if e != nil {
			continue
		}
		query := "SELECT m.author,m.id,coalesce(r.attempted,0) FROM account_messages m LEFT JOIN account_mail_outbox o ON o.author=m.author AND o.id=m.id AND o.device=? AND o.expires>? LEFT JOIN account_mail_replicas r ON r.author=o.author AND r.id=o.id AND r.device=o.device AND r.packet_id=o.packet_id AND r.mailbox=? WHERE m.sender=? AND m.recipient=? AND m.issued>? AND coalesce(r.attempted,0)<=? AND NOT EXISTS(SELECT 1 FROM account_receipts a WHERE a.author=m.author AND a.id=m.id AND a.device=?) AND m.author IN (" + placeholders + ") ORDER BY coalesce(r.attempted,0),m.issued,m.author,m.id LIMIT 1"
		args := []any{target.String(), ts, route.id.String(), root.String(), friend.String(), floor, ts - 2500, target.String()}
		args = append(args, authors...)
		item := accountMailCandidate{card: card, target: target, friend: friend, registryExpiry: min(local.Body.Expires, reg.Body.Expires)}
		e = tx.QueryRow(query, args...).Scan(&item.author, &item.id, &item.attempted)
		if e == sql.ErrNoRows {
			continue
		}
		if e != nil {
			return nil, e
		}
		candidates = append(candidates, item)
	}
	sort.SliceStable(candidates, func(i, j int) bool { return candidates[i].attempted < candidates[j].attempted })
	out := make([]accountMailWork, 0, 4)
	for _, v := range candidates {
		if len(out) >= 4 {
			break
		}
		var sealed []byte
		var digest string
		if e = tx.QueryRow("SELECT sealed,digest FROM account_messages WHERE author=? AND id=? AND sender=? AND recipient=?", v.author, v.id, root.String(), v.friend.String()).Scan(&sealed, &digest); e != nil {
			return nil, e
		}
		m, e := c.openAccountMessage(sealed, v.author, v.id, digest)
		if e != nil {
			return nil, e
		}
		if m.Body.Author != v.author || m.Body.ID != v.id || m.Body.Sender != root.String() || m.Body.Recipient != v.friend.String() {
			return nil, fmt.Errorf("account mailbox message index mismatch")
		}
		if e = validateAccountMessage(tx, m, now); e != nil {
			continue
		}
		if e = c.accountFriendAllowed(tx, root, v.friend, &m.Body.Issued, now); e != nil {
			continue
		}
		cardRaw, e := eventBytes("", v.card)
		if e != nil {
			return nil, e
		}
		cardDigest := digest64(cardRaw)
		var raw []byte
		var binding, packetID, storedCardDigest string
		var expiry int64
		e = tx.QueryRow("SELECT packet,packet_id,expires,binding,card_digest FROM account_mail_outbox WHERE author=? AND id=? AND device=? AND expires>?", v.author, v.id, v.target.String(), ts).Scan(&raw, &packetID, &expiry, &binding, &storedCardDigest)
		var packet accountMailPacket
		if e == nil {
			if !hmac.Equal([]byte(binding), []byte(c.mailLocalBinding(v.author, v.id, v.target.String(), digest, raw))) {
				return nil, fmt.Errorf("account mailbox local envelope binding mismatch")
			}
			packet, e = parseAccountMail(raw)
			if e != nil {
				return nil, e
			}
			if e = verifyAccountMailPacket(packet, now); e != nil {
				return nil, e
			}
			h := packet.Body.Header
			if h.ID != packetID || h.Expires != expiry || h.CardDigest != storedCardDigest || h.Sender != c.account.Peer || h.Recipient != v.target.String() {
				return nil, fmt.Errorf("account mailbox local envelope index mismatch")
			}
			if !compatibleMailCards(packet.Card, v.card, route.id, c.account.Peer) {
				e = sql.ErrNoRows
			}
		}
		if e == sql.ErrNoRows {
			var n, used int64
			if e = tx.QueryRow("SELECT count(*),coalesce(sum(length(packet)),0) FROM account_mail_outbox").Scan(&n, &used); e != nil {
				return nil, e
			}
			if n >= 4096 || used+maxAccountMailPacket > 64*1024*1024 {
				break
			}
			packet, e = createAccountMail(c.keys.Identity, v.card, m, now, v.registryExpiry)
			if e != nil {
				return nil, e
			}
			raw, e = eventBytes("", packet)
			if e != nil {
				return nil, e
			}
			h := packet.Body.Header
			packetID = h.ID
			expiry = h.Expires
			binding = c.mailLocalBinding(v.author, v.id, v.target.String(), digest, raw)
			if _, e = tx.Exec("DELETE FROM account_mail_replicas WHERE author=? AND id=? AND device=?", v.author, v.id, v.target.String()); e != nil {
				return nil, e
			}
			if _, e = tx.Exec("INSERT INTO account_mail_outbox VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(author,id,device) DO UPDATE SET packet_id=excluded.packet_id,card_digest=excluded.card_digest,expires=excluded.expires,packet=excluded.packet,binding=excluded.binding", v.author, v.id, v.target.String(), packetID, cardDigest, expiry, raw, binding); e != nil {
				return nil, e
			}
		} else if e != nil {
			return nil, e
		}
		if _, e = tx.Exec("INSERT INTO account_mail_replicas VALUES(?,?,?,?,?,?,0) ON CONFLICT(author,id,device,mailbox) DO UPDATE SET attempted=excluded.attempted", v.author, v.id, v.target.String(), route.id.String(), packetID, ts); e != nil {
			return nil, e
		}
		out = append(out, accountMailWork{v.card, v.target, v.friend, m, packet, raw})
	}
	return out, tx.Commit()
}
func (c *chatProfile) accountMailStillAllowed(w accountMailWork, route mailboxRoute, now time.Time) bool {
	tx, e := c.store.db.Begin()
	if e != nil {
		return false
	}
	defer tx.Rollback()
	root, e := accountRootTx(tx)
	if e != nil {
		return false
	}
	if _, _, e = c.accountMailCardAllowed(tx, root, w.card, now); e != nil {
		return false
	}
	if !accountMailRoute(w.card, route.id) || validateAccountMessage(tx, w.message, now) != nil || c.accountFriendAllowed(tx, root, w.friend, &w.message.Body.Issued, now) != nil {
		return false
	}
	var raw []byte
	if e = tx.QueryRow("SELECT record FROM account_mail_cards WHERE device=?", w.target.String()).Scan(&raw); e != nil {
		return false
	}
	var current accountMailCard
	if e = readJSONBounded(bytes.NewReader(raw), 8192, &current); e != nil {
		return false
	}
	if _, _, e = c.accountMailCardAllowed(tx, root, current, now); e != nil {
		return false
	}
	return compatibleMailCards(w.packet.Card, current, route.id, c.account.Peer) && verifyAccountMailPacket(w.packet, now) == nil
}
func (c *chatProfile) receiveAccountMail(p accountMailPacket, raw []byte, route mailboxRoute, now time.Time) (accountMailReceipt, error) {
	var receipt accountMailReceipt
	if !accountMailRoute(p.Card, route.id) {
		return receipt, fmt.Errorf("unauthorized account mailbox route")
	}
	m, e := openAccountMail(p, c.store.owner, c.keys.Encryption, now)
	if e != nil {
		return receipt, e
	}
	tx, e := c.store.db.Begin()
	if e != nil {
		return receipt, e
	}
	defer tx.Rollback()
	local, e := accountRootTx(tx)
	if e != nil {
		return receipt, e
	}
	if p.Card.Body.Account != local.String() {
		return receipt, fmt.Errorf("wrong account mailbox account")
	}
	remote, e := peer.Decode(p.Card.Body.Friend)
	if e != nil {
		return receipt, e
	}
	sender, e := peer.Decode(p.Body.Header.Sender)
	if e != nil {
		return receipt, e
	}
	own, e := accountRegistryTx(tx, local)
	if e != nil {
		return receipt, e
	}
	if e = activeDevice(own, local, c.store.owner, now); e != nil {
		return receipt, e
	}
	reg, e := accountRegistryTx(tx, remote)
	if e != nil {
		return receipt, e
	}
	if e = activeDevice(reg, remote, sender, now); e != nil {
		return receipt, e
	}
	if e = c.accountFriendAllowed(tx, local, remote, &m.Body.Issued, now); e != nil {
		return receipt, e
	}
	proofs, e := c.receiveAccountItems(tx, local, remote, []accountItem{{Message: m}}, now)
	if e != nil {
		return receipt, e
	}
	if len(proofs) != 1 {
		return receipt, fmt.Errorf("missing durable account proof")
	}
	if e = tx.Commit(); e != nil {
		return receipt, e
	}
	h := p.Body.Header
	receipt, e = signEvent(c.keys.Identity, accountMailReceiptDomain, accountMailReceiptBody{1, h.ID, h.Sender, h.Recipient, digest64(raw), now.UnixMilli(), proofs[0]})
	if e != nil {
		return receipt, e
	}
	return receipt, verifyAccountMailReceipt(receipt, p, raw, now)
}
