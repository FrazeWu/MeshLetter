package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"fmt"
	"slices"
	"time"

	"github.com/cloudflare/circl/hpke"
	"github.com/google/uuid"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/peer"
)

const siblingMailHPKE = "p2pchat/account-sibling/hpke/v1"
const maxSiblingMailPlain = 40960

type siblingMailPayload struct {
	Version    int                  `json:"version"`
	Config     *accountFriendConfig `json:"config,omitempty"`
	Item       *accountItem         `json:"item,omitempty"`
	FileNotice *accountFileNotice   `json:"file_notice,omitempty"`
}

func (p siblingMailPayload) object() (string, error) {
	count := 0
	if p.Config != nil {
		count++
	}
	if p.Item != nil {
		count++
	}
	if p.FileNotice != nil {
		count++
	}
	if p.Version != 1 || count != 1 {
		return "", fmt.Errorf("invalid sibling sync payload")
	}
	if p.Config != nil {
		return "c:" + p.Config.Link.Own.Body.Friend, nil
	}
	if p.FileNotice != nil {
		if _, e := p.FileNotice.domain(); e != nil {
			return "", e
		}
		return p.FileNotice.object(), nil
	}
	if len(p.Item.Proofs) > 4 {
		return "", fmt.Errorf("oversized sibling proof batch")
	}
	return "m:" + p.Item.Message.Body.Author + ":" + p.Item.Message.Body.ID, nil
}
func (c *chatProfile) initSiblingMail() error {
	_, e := c.store.db.Exec("CREATE TABLE IF NOT EXISTS account_sibling_outbox(device TEXT NOT NULL,object TEXT NOT NULL,digest TEXT NOT NULL,card_digest TEXT NOT NULL,expires INTEGER NOT NULL,packet BLOB NOT NULL,binding TEXT NOT NULL,PRIMARY KEY(device,object)); CREATE TABLE IF NOT EXISTS account_sibling_attempts(device TEXT NOT NULL,object TEXT NOT NULL,mailbox TEXT NOT NULL,attempted INTEGER NOT NULL,PRIMARY KEY(device,object,mailbox)); CREATE TABLE IF NOT EXISTS account_sibling_inbox(sender TEXT NOT NULL,id TEXT NOT NULL,digest TEXT NOT NULL,expires INTEGER NOT NULL,proof BLOB NOT NULL,PRIMARY KEY(sender,id));")
	return e
}
func (c *chatProfile) sealSiblingMail(card accountMailCard, plain []byte, expiry int64, now time.Time) (accountMailPacket, error) {
	var out accountMailPacket
	device, e := peer.Decode(card.Body.Device)
	if e != nil {
		return out, e
	}
	if card.Body.Version != 2 || verifyAccountMailCard(card, device, now) != nil || !slices.Contains(card.Body.Senders, c.account.Peer) || len(plain) > maxSiblingMailPlain {
		return out, fmt.Errorf("invalid sibling mail card or payload")
	}
	raw, e := eventBytes("", card)
	if e != nil {
		return out, e
	}
	h := accountMailHeader{1, uuid.NewString(), c.account.Peer, device.String(), digest64(raw), card.Body.KeyID, now.UnixMilli(), min(expiry, card.Body.Expires, now.Add(accountMailTTL).UnixMilli())}
	aad, e := eventBytes(accountMailHeaderDomain, h)
	if e != nil {
		return out, e
	}
	key, e := base64.RawStdEncoding.Strict().DecodeString(card.Body.EncryptionKey)
	if e != nil {
		return out, e
	}
	pk, e := hpke.KEM_X25519_HKDF_SHA256.Scheme().UnmarshalBinaryPublicKey(key)
	if e != nil {
		return out, e
	}
	sender, e := offlineSuite.NewSender(pk, []byte(siblingMailHPKE))
	if e != nil {
		return out, e
	}
	enc, sealer, e := sender.Setup(rand.Reader)
	if e != nil {
		return out, e
	}
	ct, e := sealer.Seal(plain, aad)
	if e != nil {
		return out, e
	}
	v, e := signEvent(c.keys.Identity, accountMailPacketDomain, accountMailBody{h, base64.RawStdEncoding.EncodeToString(enc), base64.RawStdEncoding.EncodeToString(ct)})
	if e != nil {
		return out, e
	}
	out = accountMailPacket{card, v.Body, v.Public, v.Signature}
	return out, verifyAccountMailPacket(out, now)
}
func (c *chatProfile) openSiblingMail(p accountMailPacket, now time.Time) (siblingMailPayload, string, error) {
	var v siblingMailPayload
	if p.Card.Body.Version != 2 {
		return v, "", fmt.Errorf("sibling card required")
	}
	if e := verifyAccountMailPacket(p, now); e != nil {
		return v, "", e
	}
	h := p.Body.Header
	pk, e := offlinePublic(c.keys.Encryption)
	if e != nil || h.Recipient != c.account.Peer || digest64(pk) != h.KeyID {
		return v, "", fmt.Errorf("wrong sibling recipient key")
	}
	aad, e := eventBytes(accountMailHeaderDomain, h)
	if e != nil {
		return v, "", e
	}
	sk, e := hpke.KEM_X25519_HKDF_SHA256.Scheme().UnmarshalBinaryPrivateKey(c.keys.Encryption)
	if e != nil {
		return v, "", e
	}
	hp, e := offlineSuite.NewReceiver(sk, []byte(siblingMailHPKE))
	if e != nil {
		return v, "", e
	}
	enc, _ := base64.RawStdEncoding.Strict().DecodeString(p.Body.Encapped)
	ct, _ := base64.RawStdEncoding.Strict().DecodeString(p.Body.Ciphertext)
	opener, e := hp.Setup(enc)
	if e != nil {
		return v, "", e
	}
	plain, e := opener.Open(ct, aad)
	if e != nil {
		return v, "", e
	}
	defer clear(plain)
	if e = readJSONBounded(bytes.NewReader(plain), maxSiblingMailPlain, &v); e != nil {
		return v, "", e
	}
	canonical, e := eventBytes("", v)
	if e != nil {
		return v, "", e
	}
	defer clear(canonical)
	if !bytes.Equal(canonical, plain) {
		return v, "", fmt.Errorf("noncanonical sibling payload")
	}
	if _, e = v.object(); e != nil {
		return v, "", e
	}
	return v, digest64(plain), nil
}
func (c *chatProfile) siblingCardAllowed(tx *sql.Tx, root peer.ID, card accountMailCard, now time.Time) (peer.ID, signedEvent[registryBody], error) {
	var empty signedEvent[registryBody]
	d, e := peer.Decode(card.Body.Device)
	if e != nil {
		return "", empty, e
	}
	if card.Body.Version != 2 || card.Body.Account != root.String() || card.Body.Friend != root.String() || d == c.store.owner || !slices.Contains(card.Body.Senders, c.account.Peer) {
		return "", empty, fmt.Errorf("unrelated sibling card")
	}
	if e = verifyAccountMailCard(card, d, now); e != nil {
		return "", empty, e
	}
	r, e := accountRegistryTx(tx, root)
	if e != nil {
		return "", empty, e
	}
	if e = activeDevice(r, root, c.store.owner, now); e != nil {
		return "", empty, e
	}
	if e = activeDevice(r, root, d, now); e != nil {
		return "", empty, e
	}
	return d, r, nil
}
func (c *chatProfile) siblingCards(route mailboxRoute, now time.Time) ([]accountMailCard, error) {
	tx, e := c.store.db.Begin()
	if e != nil {
		return nil, e
	}
	defer tx.Rollback()
	out, e := c.siblingCardsTx(tx, route, now)
	if e != nil {
		return nil, e
	}
	return out, tx.Commit()
}
func (c *chatProfile) siblingCardsTx(tx *sql.Tx, route mailboxRoute, now time.Time) ([]accountMailCard, error) {
	root, e := accountRootTx(tx)
	if e != nil {
		return nil, e
	}
	rows, e := tx.Query("SELECT device,record,issued,expires FROM account_sibling_cards WHERE expires>? ORDER BY device LIMIT 33", now.UnixMilli())
	if e != nil {
		return nil, e
	}
	var out []accountMailCard
	for rows.Next() {
		var d string
		var raw []byte
		var issued, expires int64
		if e = rows.Scan(&d, &raw, &issued, &expires); e != nil {
			rows.Close()
			return nil, e
		}
		var card accountMailCard
		if e = readJSONBounded(bytes.NewReader(raw), 8192, &card); e != nil {
			rows.Close()
			return nil, e
		}
		if d != card.Body.Device || issued != card.Body.Issued || expires != card.Body.Expires {
			rows.Close()
			return nil, fmt.Errorf("sibling card index mismatch")
		}
		if accountMailRoute(card, route.id) {
			out = append(out, card)
		}
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return nil, e
	}
	if len(out) > 32 {
		return nil, fmt.Errorf("sibling card quota")
	}
	valid := out[:0]
	for _, card := range out {
		if _, _, e = c.siblingCardAllowed(tx, root, card, now); e == nil {
			valid = append(valid, card)
		}
	}
	return valid, nil
}
func (c *chatProfile) siblingPayloadAllowed(tx *sql.Tx, root peer.ID, v siblingMailPayload, now time.Time) error {
	if _, e := v.object(); e != nil {
		return e
	}
	if v.Config != nil {
		f, e := peer.Decode(v.Config.Link.Own.Body.Friend)
		if e != nil {
			return e
		}
		if e = c.accountFriendAllowed(tx, root, f, nil, now); e != nil {
			return e
		}
		l, e := accountLinkTx(tx, root, f, now, true)
		if e != nil {
			return e
		}
		r, e := accountRegistryTx(tx, f)
		if e != nil {
			return e
		}
		if !sameEvent(l, v.Config.Link) || !sameEvent(r, v.Config.Registry) {
			return fmt.Errorf("superseded sibling config")
		}
		ts := now.UnixMilli()
		return verifyRegistry(r, f, &ts)
	}
	if v.FileNotice != nil {
		_, _, e := c.validateFileNotice(tx, root, *v.FileNotice, now)
		return e
	}
	m := v.Item.Message
	if e := validateAccountMessage(tx, m, now); e != nil {
		return e
	}
	f := m.Body.Recipient
	if f == root.String() {
		f = m.Body.Sender
	} else if m.Body.Sender != root.String() {
		return fmt.Errorf("unrelated sibling history")
	}
	friend, e := peer.Decode(f)
	if e != nil {
		return e
	}
	if e = c.accountFriendAllowed(tx, root, friend, &m.Body.Issued, now); e != nil {
		return e
	}
	raw, e := eventBytes("", m)
	if e != nil {
		return e
	}
	defer clear(raw)
	digest := digest64(raw)
	for _, a := range v.Item.Proofs {
		if a.Body.Account != m.Body.Recipient {
			return fmt.Errorf("unrelated sibling proof")
		}
		account, e := peer.Decode(a.Body.Account)
		if e != nil {
			return e
		}
		d, e := peer.Decode(a.Body.Device)
		if e != nil {
			return e
		}
		r, e := accountRegistryTx(tx, account)
		if e != nil {
			return e
		}
		if e = activeDevice(r, account, d, now); e != nil {
			return e
		}
		if e = verifyAccountAck(a, m, digest, account, d, now); e != nil {
			return e
		}
	}
	return nil
}
func (c *chatProfile) prepareSiblingPacket(card accountMailCard, v siblingMailPayload, route mailboxRoute, now time.Time) (accountMailPacket, []byte, error) {
	var p accountMailPacket
	tx, e := c.store.db.Begin()
	if e != nil {
		return p, nil, e
	}
	defer tx.Rollback()
	root, e := accountRootTx(tx)
	if e != nil {
		return p, nil, e
	}
	device, reg, e := c.siblingCardAllowed(tx, root, card, now)
	if e != nil {
		return p, nil, e
	}
	if !accountMailRoute(card, route.id) {
		return p, nil, fmt.Errorf("untrusted sibling route")
	}
	if e = c.siblingPayloadAllowed(tx, root, v, now); e != nil {
		return p, nil, e
	}
	var savedCard []byte
	if e = tx.QueryRow("SELECT record FROM account_sibling_cards WHERE device=?", device.String()).Scan(&savedCard); e != nil {
		return p, nil, e
	}
	cardRaw, e := eventBytes("", card)
	if e != nil {
		return p, nil, e
	}
	if !bytes.Equal(savedCard, cardRaw) {
		return p, nil, fmt.Errorf("superseded sibling card")
	}
	object, e := v.object()
	if e != nil {
		return p, nil, e
	}
	plain, e := eventBytes("", v)
	if e != nil {
		return p, nil, e
	}
	defer clear(plain)
	digest := digest64(plain)
	cardDigest := digest64(cardRaw)
	ts := now.UnixMilli()
	if _, e = tx.Exec("DELETE FROM account_sibling_outbox WHERE expires<=?; DELETE FROM account_sibling_attempts WHERE NOT EXISTS(SELECT 1 FROM account_sibling_outbox o WHERE o.device=account_sibling_attempts.device AND o.object=account_sibling_attempts.object)", ts); e != nil {
		return p, nil, e
	}
	var raw []byte
	var binding, storedCardDigest string
	e = tx.QueryRow("SELECT packet,binding,card_digest FROM account_sibling_outbox WHERE device=? AND object=? AND digest=? AND expires>?", device.String(), object, digest, ts).Scan(&raw, &binding, &storedCardDigest)
	if e == nil {
		if !hmac.Equal([]byte(binding), []byte(c.mailLocalBinding("sibling", object, device.String(), digest, raw))) {
			return p, nil, fmt.Errorf("sibling envelope local binding mismatch")
		}
		p, e = parseAccountMail(raw)
		if e != nil {
			return p, nil, e
		}
		if e = verifyAccountMailPacket(p, now); e != nil {
			return p, nil, e
		}
		if p.Body.Header.Sender != c.account.Peer || p.Body.Header.Recipient != device.String() || p.Body.Header.CardDigest != storedCardDigest || p.Card.Body.Version != 2 {
			return p, nil, fmt.Errorf("sibling envelope index mismatch")
		}
		if !compatibleMailCards(p.Card, card, route.id, c.account.Peer) {
			e = sql.ErrNoRows
		}
	}
	if e == sql.ErrNoRows {
		var n, used int64
		if e = tx.QueryRow("SELECT count(*),coalesce(sum(length(packet)),0) FROM account_sibling_outbox").Scan(&n, &used); e != nil {
			return p, nil, e
		}
		if n >= 4096 || used+maxAccountMailPacket > 64*1024*1024 {
			return p, nil, fmt.Errorf("sibling outbox quota")
		}
		p, e = c.sealSiblingMail(card, plain, reg.Body.Expires, now)
		if e != nil {
			return p, nil, e
		}
		raw, e = eventBytes("", p)
		if e != nil {
			return p, nil, e
		}
		binding = c.mailLocalBinding("sibling", object, device.String(), digest, raw)
		if _, e = tx.Exec("INSERT INTO account_sibling_outbox VALUES(?,?,?,?,?,?,?) ON CONFLICT(device,object) DO UPDATE SET digest=excluded.digest,card_digest=excluded.card_digest,expires=excluded.expires,packet=excluded.packet,binding=excluded.binding", device.String(), object, digest, cardDigest, p.Body.Header.Expires, raw, binding); e != nil {
			return p, nil, e
		}
	} else if e != nil {
		return p, nil, e
	}
	if _, e = tx.Exec("INSERT INTO account_sibling_attempts VALUES(?,?,?,?) ON CONFLICT(device,object,mailbox) DO UPDATE SET attempted=excluded.attempted", device.String(), object, route.id.String(), ts); e != nil {
		return p, nil, e
	}
	return p, raw, tx.Commit()
}
func (c *chatProfile) receiveSiblingMail(p accountMailPacket, raw []byte, route mailboxRoute, now time.Time) (accountMailReceipt, error) {
	var receipt accountMailReceipt
	if !accountMailRoute(p.Card, route.id) {
		return receipt, fmt.Errorf("untrusted sibling mailbox")
	}
	tx, e := c.store.db.Begin()
	if e != nil {
		return receipt, e
	}
	defer tx.Rollback()
	root, e := accountRootTx(tx)
	if e != nil {
		return receipt, e
	}
	if p.Card.Body.Version != 2 || p.Card.Body.Account != root.String() || p.Card.Body.Friend != root.String() {
		return receipt, fmt.Errorf("wrong sibling account")
	}
	sender, e := peer.Decode(p.Body.Header.Sender)
	if e != nil || sender == c.store.owner {
		return receipt, fmt.Errorf("invalid sibling sender")
	}
	r, e := accountRegistryTx(tx, root)
	if e != nil {
		return receipt, e
	}
	if e = activeDevice(r, root, c.store.owner, now); e != nil {
		return receipt, e
	}
	if e = activeDevice(r, root, sender, now); e != nil {
		return receipt, e
	}
	v, digest, e := c.openSiblingMail(p, now)
	if e != nil {
		return receipt, e
	}
	h := p.Body.Header
	var ack accountAck
	if v.Config != nil || v.FileNotice != nil {
		// Apply each authenticated object on replay, before durable ack.
		if v.Config != nil {
			if e = c.acceptFriendConfig(tx, root, *v.Config, now); e != nil {
				return receipt, e
			}
		} else {
			if e = c.applyFileNotice(tx, root, *v.FileNotice, now); e != nil {
				return receipt, e
			}
		}
		if _, e = tx.Exec("DELETE FROM account_sibling_inbox WHERE expires<=?", now.UnixMilli()); e != nil {
			return receipt, e
		}
		var old []byte
		var prior string
		e = tx.QueryRow("SELECT digest,proof FROM account_sibling_inbox WHERE sender=? AND id=?", sender.String(), h.ID).Scan(&prior, &old)
		if e == nil {
			if prior != digest {
				return receipt, fmt.Errorf("sibling config envelope conflict")
			}
			if e = readJSONBounded(bytes.NewReader(old), 2048, &ack); e != nil {
				return receipt, e
			}
			if ack.Body.ID != h.ID || ack.Body.Digest != digest || ack.Body.Device != c.account.Peer || ack.Body.Account != root.String() || verifyEvent(ack, accountAckDomain, c.store.owner) != nil {
				return receipt, fmt.Errorf("invalid cached config proof")
			}
		} else if e == sql.ErrNoRows {
			var n int
			if e = tx.QueryRow("SELECT count(*) FROM account_sibling_inbox").Scan(&n); e != nil {
				return receipt, e
			}
			if n >= 4096 {
				return receipt, fmt.Errorf("sibling config receipt quota")
			}
			ack, e = signEvent(c.keys.Identity, accountAckDomain, accountAckBody{1, h.ID, digest, c.account.Peer, root.String(), now.UnixMilli()})
			if e != nil {
				return receipt, e
			}
			proof, e := eventBytes("", ack)
			if e != nil {
				return receipt, e
			}
			if _, e = tx.Exec("INSERT INTO account_sibling_inbox VALUES(?,?,?,?,?)", sender.String(), h.ID, digest, h.Expires, proof); e != nil {
				return receipt, e
			}
		} else {
			return receipt, e
		}
	} else {
		acks, e := c.receiveAccountItems(tx, root, root, []accountItem{*v.Item}, now)
		if e != nil {
			return receipt, e
		}
		if len(acks) != 1 {
			return receipt, fmt.Errorf("missing sibling history receipt")
		}
		ack = acks[0]
	}
	if e = tx.Commit(); e != nil {
		return receipt, e
	}
	receipt, e = signEvent(c.keys.Identity, accountMailReceiptDomain, accountMailReceiptBody{1, h.ID, h.Sender, h.Recipient, digest64(raw), now.UnixMilli(), ack})
	if e != nil {
		return receipt, e
	}
	return receipt, verifyAccountMailReceipt(receipt, p, raw, now)
}
func (c *chatProfile) sendSiblingPayload(ctx context.Context, h host.Host, route mailboxRoute, card accountMailCard, v siblingMailPayload) error {
	p, raw, e := c.prepareSiblingPacket(card, v, route, time.Now())
	if e != nil {
		return e
	}
	attempt, cancel := context.WithTimeout(ctx, 3*time.Second)
	response, e := accountMailboxCall(attempt, h, route, accountMailboxRequest{Op: "put", Packet: raw})
	cancel()
	if e != nil {
		return e
	}
	if len(response.Items) != 0 || response.Directory != nil {
		return fmt.Errorf("unexpected sibling mail response")
	}
	if len(response.Receipt) == 0 {
		return nil
	}
	var receipt accountMailReceipt
	if e = readJSONBounded(bytes.NewReader(response.Receipt), 4096, &receipt); e != nil {
		return e
	}
	now := time.Now()
	if e = verifyAccountMailReceipt(receipt, p, raw, now); e != nil {
		return e
	}
	target, e := peer.Decode(card.Body.Device)
	if e != nil {
		return e
	}
	root, e := peer.Decode(card.Body.Account)
	if e != nil {
		return e
	}
	if v.Config != nil || v.FileNotice != nil {
		plain, e := eventBytes("", v)
		if e != nil {
			return e
		}
		defer clear(plain)
		if receipt.Body.Proof.Body.ID != p.Body.Header.ID || receipt.Body.Proof.Body.Digest != digest64(plain) {
			return fmt.Errorf("wrong sibling configuration receipt")
		}
		if v.Config != nil {
			if e = c.markAccountConfigs(target, []accountFriendConfig{*v.Config}); e != nil {
				return e
			}
		} else {
			if e = c.markFileNotice(target, *v.FileNotice); e != nil {
				return e
			}
		}
	} else {
		if e = c.recordAccountAcks(root, target, []accountItem{*v.Item}, []accountAck{receipt.Body.Proof}, now); e != nil {
			return e
		}
	}
	object, e := v.object()
	if e != nil {
		return e
	}
	tx, e := c.store.db.Begin()
	if e != nil {
		return e
	}
	defer tx.Rollback()
	if _, e = tx.Exec("DELETE FROM account_sibling_outbox WHERE device=? AND object=? AND packet=?", target.String(), object, raw); e != nil {
		return e
	}
	if _, e = tx.Exec("DELETE FROM account_sibling_attempts WHERE device=? AND object=?", target.String(), object); e != nil {
		return e
	}
	return tx.Commit()
}
func (c *chatProfile) siblingMailTick(ctx context.Context, h host.Host, route mailboxRoute) error {
	cards, e := c.siblingCards(route, time.Now())
	if e != nil {
		return e
	}
	for _, card := range cards {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		id, e := peer.Decode(card.Body.Device)
		if e != nil {
			return e
		}
		root, e := peer.Decode(card.Body.Account)
		if e != nil {
			return e
		}
		_, cfgs, e := c.accountConfigsForRoute(id, &route)
		if e != nil {
			continue
		}
		for i := range cfgs {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if e = c.sendSiblingPayload(ctx, h, route, card, siblingMailPayload{Version: 1, Config: &cfgs[i]}); e != nil {
				return e
			}
		}
		_, items, e := c.accountBatchFor(id, root, &route)
		if e != nil {
			continue
		}
		for i := range items {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if e = c.sendSiblingPayload(ctx, h, route, card, siblingMailPayload{Version: 1, Item: &items[i]}); e != nil {
				return e
			}
		}
		notices, e := c.pendingFileNotices(id, root, &route, time.Now())
		if e != nil {
			return e
		}
		for i := range notices {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if e = c.sendSiblingPayload(ctx, h, route, card, siblingMailPayload{Version: 1, FileNotice: &notices[i]}); e != nil {
				return e
			}
		}
	}
	return nil
}
