package main

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	ma "github.com/multiformats/go-multiaddr"
	"time"
)

const contactSuite = "HPKE-v1-X25519-HKDF-SHA256-ChaCha20Poly1305"
const contactDomain = "p2pchat/contact/v1\x00"

type contactBody struct {
	Version       int      `json:"version"`
	Owner         string   `json:"owner"`
	Suite         string   `json:"suite"`
	KeyID         string   `json:"key_id"`
	EncryptionKey string   `json:"encryption_key"`
	Issued        int64    `json:"issued"`
	Expires       int64    `json:"expires"`
	Mailboxes     []string `json:"mailboxes"`
	Senders       []string `json:"senders"`
}

func digest64(b []byte) string {
	h := sha256.Sum256(b)
	return base64.RawStdEncoding.EncodeToString(h[:])
}
func validOfflineLifetime(issued, expires, now int64) bool {
	return issued >= 0 && issued <= now+5000 && expires > now && expires > issued && expires-issued <= 30*86400000
}
func verifyContact(c signedEvent[contactBody], owner peer.ID, now time.Time, permits func(ma.Multiaddr) bool) error {
	b := c.Body
	raw, e := eventBytes("", c)
	if e != nil {
		return e
	}
	if len(raw) > 4096 || b.Version != 1 || b.Owner != owner.String() || b.Suite != contactSuite || !validOfflineLifetime(b.Issued, b.Expires, now.UnixMilli()) {
		return fmt.Errorf("invalid contact")
	}
	if e = verifyEvent(c, contactDomain, owner); e != nil {
		return e
	}
	pk, e := base64.RawStdEncoding.DecodeString(b.EncryptionKey)
	if e != nil || len(pk) != 32 || digest64(pk) != b.KeyID {
		return fmt.Errorf("invalid encryption key")
	}
	if b.Mailboxes == nil || len(b.Mailboxes) > 2 || b.Senders == nil || len(b.Senders) > 16 || permits == nil {
		return fmt.Errorf("invalid contact scope")
	}
	seen := map[peer.ID]bool{}
	for _, s := range b.Mailboxes {
		a, e := ma.NewMultiaddr(s)
		if e != nil {
			return e
		}
		p, e := peer.AddrInfoFromP2pAddr(a)
		if e != nil {
			return e
		}
		if p.ID == owner || seen[p.ID] || !permits(a) {
			return fmt.Errorf("invalid mailbox")
		}
		seen[p.ID] = true
	}
	clear(seen)
	for _, s := range b.Senders {
		p, e := peer.Decode(s)
		if e != nil {
			return e
		}
		if p == owner || seen[p] {
			return fmt.Errorf("invalid sender")
		}
		seen[p] = true
	}
	return nil
}
func createContact(k crypto.PrivKey, public []byte, mailboxes, senders []string, now time.Time, ttl time.Duration, permits func(ma.Multiaddr) bool) (signedEvent[contactBody], error) {
	var zero signedEvent[contactBody]
	id, e := peer.IDFromPrivateKey(k)
	if e != nil {
		return zero, e
	}
	if ttl <= 0 || ttl > 30*24*time.Hour {
		return zero, fmt.Errorf("invalid ttl")
	}
	if mailboxes == nil {
		mailboxes = []string{}
	}
	b := contactBody{1, id.String(), contactSuite, digest64(public), base64.RawStdEncoding.EncodeToString(public), now.UnixMilli(), now.Add(ttl).UnixMilli(), mailboxes, senders}
	c, e := signEvent(k, contactDomain, b)
	if e != nil {
		return zero, e
	}
	return c, verifyContact(c, id, now, permits)
}
