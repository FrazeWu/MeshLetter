package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
)

type signedEvent[T any] struct {
	Body      T      `json:"body"`
	Public    string `json:"public"`
	Signature string `json:"signature"`
}

func eventBytes[T any](domain string, b T) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if e := enc.Encode(b); e != nil {
		return nil, e
	}
	return append([]byte(domain), bytes.TrimSuffix(buf.Bytes(), []byte("\n"))...), nil
}
func signEvent[T any](k crypto.PrivKey, domain string, b T) (signedEvent[T], error) {
	s := signedEvent[T]{Body: b}
	raw, e := eventBytes(domain, b)
	if e != nil {
		return s, e
	}
	sig, e := k.Sign(raw)
	if e != nil {
		return s, e
	}
	pub, e := crypto.MarshalPublicKey(k.GetPublic())
	if e != nil {
		return s, e
	}
	s.Public = base64.RawStdEncoding.EncodeToString(pub)
	s.Signature = base64.RawStdEncoding.EncodeToString(sig)
	return s, nil
}
func verifyEvent[T any](s signedEvent[T], domain string, owner peer.ID) error {
	if len(s.Public) > 192 || len(s.Signature) > 192 {
		return fmt.Errorf("invalid signature size")
	}
	p, e := base64.RawStdEncoding.Strict().DecodeString(s.Public)
	if e != nil {
		return e
	}
	k, e := crypto.UnmarshalPublicKey(p)
	if e != nil {
		return e
	}
	id, e := peer.IDFromPublicKey(k)
	if e != nil || id != owner {
		return fmt.Errorf("identity mismatch")
	}
	sig, e := base64.RawStdEncoding.Strict().DecodeString(s.Signature)
	if e != nil {
		return e
	}
	raw, e := eventBytes(domain, s.Body)
	if e != nil {
		return e
	}
	ok, e := k.Verify(raw, sig)
	if e != nil || !ok {
		return fmt.Errorf("invalid event signature")
	}
	return nil
}
