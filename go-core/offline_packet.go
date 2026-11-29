package main

import (
	"encoding/base64"
	"fmt"
	"github.com/google/uuid"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	ma "github.com/multiformats/go-multiaddr"
	"slices"
	"time"
)

type offlineHeader struct {
	Version       int    `json:"version"`
	ID            string `json:"id"`
	Sender        string `json:"sender"`
	Recipient     string `json:"recipient"`
	ContactDigest string `json:"contact_digest"`
	KeyID         string `json:"key_id"`
	Issued        int64  `json:"issued"`
	Expires       int64  `json:"expires"`
}
type envelopeBody struct {
	Header     offlineHeader `json:"header"`
	Encapped   string        `json:"encapped"`
	Ciphertext string        `json:"ciphertext"`
}
type offlinePacket struct {
	Contact   signedEvent[contactBody] `json:"contact"`
	Body      envelopeBody             `json:"body"`
	Public    string                   `json:"public"`
	Signature string                   `json:"signature"`
}

const envelopeDomain = "p2pchat/envelope/v1\x00"
const headerDomain = "p2pchat/envelope-header/v1\x00"

func verifyPacket(p offlinePacket, recipient peer.ID, now time.Time, scope func(ma.Multiaddr) bool) error {
	raw, e := eventBytes("", p)
	if e != nil {
		return e
	}
	if len(raw) > 16384 {
		return fmt.Errorf("packet too large")
	}
	if e = verifyContact(p.Contact, recipient, now, scope); e != nil {
		return e
	}
	h := p.Body.Header
	c := p.Contact.Body
	id, e := uuid.Parse(h.ID)
	if e != nil || id.Version() != 4 || id.String() != h.ID {
		return fmt.Errorf("invalid id")
	}
	sender, e := peer.Decode(h.Sender)
	if e != nil {
		return e
	}
	cr, e := eventBytes("", p.Contact)
	if e != nil {
		return e
	}
	if h.Version != 1 || h.Recipient != recipient.String() || !slices.Contains(c.Senders, h.Sender) || h.ContactDigest != digest64(cr) || h.KeyID != c.KeyID || h.Issued < c.Issued || h.Expires > c.Expires || !validOfflineLifetime(h.Issued, h.Expires, now.UnixMilli()) {
		return fmt.Errorf("invalid header")
	}
	if e = verifyEvent(signedEvent[envelopeBody]{Body: p.Body, Public: p.Public, Signature: p.Signature}, envelopeDomain, sender); e != nil {
		return e
	}
	enc, e := base64.RawStdEncoding.Strict().DecodeString(p.Body.Encapped)
	if e != nil || len(enc) != 32 {
		return fmt.Errorf("invalid encapsulation")
	}
	ct, e := base64.RawStdEncoding.Strict().DecodeString(p.Body.Ciphertext)
	if e != nil || len(ct) < 17 || len(ct) > 4112 {
		return fmt.Errorf("invalid ciphertext")
	}
	return nil
}
func createPacket(k crypto.PrivKey, c signedEvent[contactBody], recipient peer.ID, text string, now time.Time, ttl time.Duration, scope func(ma.Multiaddr) bool) (offlinePacket, error) {
	var p offlinePacket
	if e := verifyContact(c, recipient, now, scope); e != nil {
		return p, e
	}
	sender, e := peer.IDFromPrivateKey(k)
	if e != nil {
		return p, e
	}
	if !slices.Contains(c.Body.Senders, sender.String()) || ttl <= 0 || ttl > 30*24*time.Hour {
		return p, fmt.Errorf("unauthorized sender or ttl")
	}
	cr, e := eventBytes("", c)
	if e != nil {
		return p, e
	}
	h := offlineHeader{1, uuid.NewString(), sender.String(), recipient.String(), digest64(cr), c.Body.KeyID, now.UnixMilli(), min(now.Add(ttl).UnixMilli(), c.Body.Expires)}
	aad, e := eventBytes(headerDomain, h)
	if e != nil {
		return p, e
	}
	pk, e := base64.RawStdEncoding.DecodeString(c.Body.EncryptionKey)
	if e != nil {
		return p, e
	}
	enc, ct, e := sealOffline(pk, aad, text)
	if e != nil {
		return p, e
	}
	s, e := signEvent(k, envelopeDomain, envelopeBody{h, base64.RawStdEncoding.EncodeToString(enc), base64.RawStdEncoding.EncodeToString(ct)})
	if e != nil {
		return p, e
	}
	p = offlinePacket{c, s.Body, s.Public, s.Signature}
	return p, verifyPacket(p, recipient, now, scope)
}
func decryptPacket(p offlinePacket, recipient peer.ID, secret []byte, now time.Time, scope func(ma.Multiaddr) bool) (string, error) {
	if e := verifyPacket(p, recipient, now, scope); e != nil {
		return "", e
	}
	pub, e := offlinePublic(secret)
	if e != nil || digest64(pub) != p.Body.Header.KeyID {
		return "", fmt.Errorf("wrong recipient key")
	}
	aad, e := eventBytes(headerDomain, p.Body.Header)
	if e != nil {
		return "", e
	}
	enc, _ := base64.RawStdEncoding.DecodeString(p.Body.Encapped)
	ct, _ := base64.RawStdEncoding.DecodeString(p.Body.Ciphertext)
	return openOffline(secret, enc, ct, aad)
}
