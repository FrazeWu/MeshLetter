package main

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"slices"
	"time"

	"github.com/cloudflare/circl/hpke"
	"github.com/google/uuid"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
)

const accountMailCardDomain = "p2pchat/account-mail-card/v1\x00"
const accountMailPacketDomain = "p2pchat/account-mail-packet/v1\x00"
const accountMailHeaderDomain = "p2pchat/account-mail-header/v1\x00"
const accountMailReceiptDomain = "p2pchat/account-mail-receipt/v1\x00"
const accountMailHPKE = "p2pchat/account-mail/hpke/v1"
const maxAccountMailPlain = 32768
const maxAccountMailPacket = 65536
const accountMailTTL = 24 * time.Hour

type accountMailCardBody struct {
	Version       int      `json:"version"`
	Account       string   `json:"account"`
	Device        string   `json:"device"`
	Friend        string   `json:"friend"`
	KeyID         string   `json:"key_id"`
	EncryptionKey string   `json:"encryption_key"`
	Issued        int64    `json:"issued"`
	Expires       int64    `json:"expires"`
	Mailboxes     []string `json:"mailboxes"`
	Senders       []string `json:"senders"`
	FileRelay     bool     `json:"file_relay,omitempty"`
}
type accountMailCard = signedEvent[accountMailCardBody]
type accountMailHeader struct {
	Version    int    `json:"version"`
	ID         string `json:"id"`
	Sender     string `json:"sender"`
	Recipient  string `json:"recipient"`
	CardDigest string `json:"card_digest"`
	KeyID      string `json:"key_id"`
	Issued     int64  `json:"issued"`
	Expires    int64  `json:"expires"`
}
type accountMailBody struct {
	Header     accountMailHeader `json:"header"`
	Encapped   string            `json:"encapped"`
	Ciphertext string            `json:"ciphertext"`
}
type accountMailPacket struct {
	Card      accountMailCard `json:"card"`
	Body      accountMailBody `json:"body"`
	Public    string          `json:"public"`
	Signature string          `json:"signature"`
}
type accountMailReceiptBody struct {
	Version   int        `json:"version"`
	ID        string     `json:"id"`
	Sender    string     `json:"sender"`
	Recipient string     `json:"recipient"`
	Digest    string     `json:"digest"`
	Received  int64      `json:"received"`
	Proof     accountAck `json:"proof"`
}
type accountMailReceipt = signedEvent[accountMailReceiptBody]

func canonicalUUID(s string) bool {
	id, e := uuid.Parse(s)
	return e == nil && id.Version() == 4 && id.String() == s
}
func verifyAccountMailCard(card accountMailCard, device peer.ID, now time.Time) error {
	b := card.Body
	account, e := peer.Decode(b.Account)
	if e != nil {
		return e
	}
	friend, e := peer.Decode(b.Friend)
	if e != nil {
		return e
	}
	if (b.Version != 1 && b.Version != 2) || b.Version == 1 && b.FileRelay || b.Device != device.String() || (b.Version == 1) == (account == friend) || device == account || device == friend || !validOfflineLifetime(b.Issued, b.Expires, now.UnixMilli()) || len(b.Mailboxes) < 1 || len(b.Mailboxes) > 2 || len(b.Senders) < 1 || len(b.Senders) > 32 {
		return fmt.Errorf("invalid account mailbox card")
	}
	raw, e := eventBytes("", card)
	if e != nil {
		return e
	}
	if len(raw) > 8192 {
		return fmt.Errorf("oversized account mailbox card")
	}
	if e = verifyEvent(card, accountMailCardDomain, device); e != nil {
		return e
	}
	key, e := base64.RawStdEncoding.Strict().DecodeString(b.EncryptionKey)
	if e != nil || len(key) != 32 || digest64(key) != b.KeyID {
		return fmt.Errorf("invalid card encryption key")
	}
	routes, e := mailboxRoutes(b.Mailboxes)
	if e != nil {
		return e
	}
	for _, route := range routes {
		if route.id == device || route.id == account || route.id == friend {
			return fmt.Errorf("invalid account mailbox identity")
		}
	}
	seen := map[peer.ID]bool{}
	for _, s := range b.Senders {
		id, e := peer.Decode(s)
		if e != nil || id == device || id == friend || id == account || seen[id] {
			return fmt.Errorf("invalid authorized sender device")
		}
		seen[id] = true
	}
	return nil
}
func accountMailRoute(card accountMailCard, id peer.ID) bool {
	routes, e := mailboxRoutes(card.Body.Mailboxes)
	if e != nil {
		return false
	}
	for _, route := range routes {
		if route.id == id {
			return true
		}
	}
	return false
}
func verifyAccountMailPacket(p accountMailPacket, now time.Time) error {
	h := p.Body.Header
	recipient, e := peer.Decode(h.Recipient)
	if e != nil {
		return e
	}
	sender, e := peer.Decode(h.Sender)
	if e != nil {
		return e
	}
	if e = verifyAccountMailCard(p.Card, recipient, now); e != nil {
		return e
	}
	raw, e := eventBytes("", p.Card)
	if e != nil {
		return e
	}
	b := p.Card.Body
	if h.Version != 1 || !canonicalUUID(h.ID) || sender == recipient || !slices.Contains(b.Senders, h.Sender) || h.CardDigest != digest64(raw) || h.KeyID != b.KeyID || h.Issued < b.Issued || h.Expires > b.Expires || h.Expires-h.Issued > int64(accountMailTTL/time.Millisecond) || !validOfflineLifetime(h.Issued, h.Expires, now.UnixMilli()) {
		return fmt.Errorf("invalid account mailbox envelope")
	}
	if e = verifyEvent(signedEvent[accountMailBody]{Body: p.Body, Public: p.Public, Signature: p.Signature}, accountMailPacketDomain, sender); e != nil {
		return e
	}
	enc, e := base64.RawStdEncoding.Strict().DecodeString(p.Body.Encapped)
	if e != nil || len(enc) != 32 {
		return fmt.Errorf("invalid account mailbox encapsulation")
	}
	ct, e := base64.RawStdEncoding.Strict().DecodeString(p.Body.Ciphertext)
	limit := maxAccountMailPlain
	if p.Card.Body.Version == 2 {
		limit = maxSiblingMailPlain
	}
	if e != nil || len(ct) < 17 || len(ct) > limit+16 {
		return fmt.Errorf("invalid account mailbox ciphertext")
	}
	raw, e = eventBytes("", p)
	if e != nil {
		return e
	}
	if len(raw) > maxAccountMailPacket {
		return fmt.Errorf("account mailbox envelope too large")
	}
	return nil
}
func parseAccountMail(raw []byte) (accountMailPacket, error) {
	var p accountMailPacket
	if e := readJSONBounded(bytes.NewReader(raw), maxAccountMailPacket, &p); e != nil {
		return p, e
	}
	canonical, e := eventBytes("", p)
	if e != nil || !bytes.Equal(canonical, raw) {
		return p, fmt.Errorf("noncanonical account mailbox envelope")
	}
	return p, nil
}
func createAccountMail(k crypto.PrivKey, card accountMailCard, m accountMessage, now time.Time, registryExpiry int64) (accountMailPacket, error) {
	var out accountMailPacket
	if card.Body.Version != 1 {
		return out, fmt.Errorf("normal account mail requires friend card")
	}
	recipient, e := peer.Decode(card.Body.Device)
	if e != nil {
		return out, e
	}
	if e = verifyAccountMailCard(card, recipient, now); e != nil {
		return out, e
	}
	sender, e := peer.IDFromPrivateKey(k)
	if e != nil {
		return out, e
	}
	if !slices.Contains(card.Body.Senders, sender.String()) || m.Body.Sender != card.Body.Friend || m.Body.Recipient != card.Body.Account {
		return out, fmt.Errorf("card does not authorize this message")
	}
	raw, e := eventBytes("", card)
	if e != nil {
		return out, e
	}
	h := accountMailHeader{1, uuid.NewString(), sender.String(), recipient.String(), digest64(raw), card.Body.KeyID, now.UnixMilli(), min(now.Add(accountMailTTL).UnixMilli(), card.Body.Expires, registryExpiry)}
	aad, e := eventBytes(accountMailHeaderDomain, h)
	if e != nil {
		return out, e
	}
	plain, e := eventBytes("", m)
	if e != nil {
		return out, e
	}
	defer clear(plain)
	if len(plain) > maxAccountMailPlain {
		return out, fmt.Errorf("account message too large")
	}
	key, e := base64.RawStdEncoding.Strict().DecodeString(card.Body.EncryptionKey)
	if e != nil {
		return out, e
	}
	pk, e := hpke.KEM_X25519_HKDF_SHA256.Scheme().UnmarshalBinaryPublicKey(key)
	if e != nil {
		return out, e
	}
	hp, e := offlineSuite.NewSender(pk, []byte(accountMailHPKE))
	if e != nil {
		return out, e
	}
	enc, sealer, e := hp.Setup(rand.Reader)
	if e != nil {
		return out, e
	}
	ct, e := sealer.Seal(plain, aad)
	if e != nil {
		return out, e
	}
	signed, e := signEvent(k, accountMailPacketDomain, accountMailBody{h, base64.RawStdEncoding.EncodeToString(enc), base64.RawStdEncoding.EncodeToString(ct)})
	if e != nil {
		return out, e
	}
	out = accountMailPacket{card, signed.Body, signed.Public, signed.Signature}
	return out, verifyAccountMailPacket(out, now)
}
func openAccountMail(p accountMailPacket, recipient peer.ID, secret []byte, now time.Time) (accountMessage, error) {
	var m accountMessage
	if p.Card.Body.Version != 1 {
		return m, fmt.Errorf("normal account mail requires friend card")
	}
	if e := verifyAccountMailPacket(p, now); e != nil {
		return m, e
	}
	h := p.Body.Header
	pk, e := offlinePublic(secret)
	if e != nil || h.Recipient != recipient.String() || digest64(pk) != h.KeyID {
		return m, fmt.Errorf("wrong account mailbox recipient key")
	}
	aad, e := eventBytes(accountMailHeaderDomain, h)
	if e != nil {
		return m, e
	}
	sk, e := hpke.KEM_X25519_HKDF_SHA256.Scheme().UnmarshalBinaryPrivateKey(secret)
	if e != nil {
		return m, e
	}
	hp, e := offlineSuite.NewReceiver(sk, []byte(accountMailHPKE))
	if e != nil {
		return m, e
	}
	enc, _ := base64.RawStdEncoding.Strict().DecodeString(p.Body.Encapped)
	ct, _ := base64.RawStdEncoding.Strict().DecodeString(p.Body.Ciphertext)
	opener, e := hp.Setup(enc)
	if e != nil {
		return m, e
	}
	plain, e := opener.Open(ct, aad)
	if e != nil {
		return m, e
	}
	defer clear(plain)
	if e = readJSONBounded(bytes.NewReader(plain), maxAccountMailPlain, &m); e != nil {
		return m, e
	}
	canonical, e := eventBytes("", m)
	if e != nil {
		return m, e
	}
	defer clear(canonical)
	if !bytes.Equal(canonical, plain) || m.Body.Sender != p.Card.Body.Friend || m.Body.Recipient != p.Card.Body.Account || m.Body.Issued > h.Issued+5000 {
		return m, fmt.Errorf("account mailbox plaintext binding mismatch")
	}
	return m, nil
}
func verifyAccountMailReceiptMeta(r accountMailReceipt, id, sender, recipient, account, digest string, issued, expires int64, now time.Time) error {
	b := r.Body
	device, e := peer.Decode(recipient)
	if e != nil {
		return e
	}
	if b.Version != 1 || b.ID != id || b.Sender != sender || b.Recipient != recipient || b.Digest != digest || b.Received < issued-5000 || b.Received >= expires || b.Received > now.UnixMilli()+5000 {
		return fmt.Errorf("account mailbox receipt binding mismatch")
	}
	if e = verifyEvent(r, accountMailReceiptDomain, device); e != nil {
		return e
	}
	a := b.Proof.Body
	d, e := base64.RawStdEncoding.Strict().DecodeString(a.Digest)
	if e != nil || len(d) != 32 || a.Version != 1 || !canonicalUUID(a.ID) || a.Device != recipient || a.Account != account || a.Received < 0 || a.Received > b.Received+5000 {
		return fmt.Errorf("invalid embedded account proof")
	}
	return verifyEvent(b.Proof, accountAckDomain, device)
}
func verifyAccountMailReceipt(r accountMailReceipt, p accountMailPacket, raw []byte, now time.Time) error {
	h := p.Body.Header
	return verifyAccountMailReceiptMeta(r, h.ID, h.Sender, h.Recipient, p.Card.Body.Account, digest64(raw), h.Issued, h.Expires, now)
}

// A refreshed signature or a narrower route set does not invalidate an
// outstanding envelope on a route that both cards still authorize.
func compatibleMailCards(old, current accountMailCard, route peer.ID, sender string) bool {
	a, b := old.Body, current.Body
	return a.Version == b.Version && a.Account == b.Account && a.Device == b.Device && a.Friend == b.Friend && a.KeyID == b.KeyID && a.EncryptionKey == b.EncryptionKey && slices.Contains(a.Senders, sender) && slices.Contains(b.Senders, sender) && accountMailRoute(old, route) && accountMailRoute(current, route)
}
