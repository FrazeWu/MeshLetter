package main

import (
	"crypto/sha256"
	"encoding/base64"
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
