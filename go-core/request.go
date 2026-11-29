package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"github.com/google/uuid"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	"io"
	"time"
)

const requestTTL int64 = 7 * 24 * 3600 * 1000

type requestBody struct {
	Version int    `json:"version"`
	ID      string `json:"id"`
	Sender  string `json:"sender"`
	Target  string `json:"target"`
	Issued  int64  `json:"issued"`
	Expires int64  `json:"expires"`
	Card    string `json:"card"`
}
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

const requestDomain = "p2pchat/friend-request/v1\x00"

func createRequest(k crypto.PrivKey, target peer.ID, card string, now time.Time) ([]byte, error) {
	sender, e := peer.IDFromPrivateKey(k)
	if e != nil {
		return nil, e
	}
	t := now.UnixMilli()
	b := requestBody{1, uuid.NewString(), sender.String(), target.String(), t, t + requestTTL, card}
	s, e := signEvent(k, requestDomain, b)
	if e != nil {
		return nil, e
	}
	raw, e := json.Marshal(s)
	if e != nil {
		return nil, e
	}
	if _, e = verifyRequest(raw, target, now); e != nil {
		return nil, e
	}
	return raw, nil
}
func verifyRequest(raw []byte, target peer.ID, now time.Time) (signedEvent[requestBody], error) {
	var s signedEvent[requestBody]
	if len(raw) > 16384 {
		return s, fmt.Errorf("request too large")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if e := d.Decode(&s); e != nil {
		return s, e
	}
	if d.Decode(new(any)) != io.EOF {
		return s, fmt.Errorf("trailing data")
	}
	b := s.Body
	id, e := uuid.Parse(b.ID)
	if e != nil || id.Version() != 4 || id.String() != b.ID || b.Version != 1 {
		return s, fmt.Errorf("invalid request ID")
	}
	t := now.UnixMilli()
	if b.Issued < 0 || b.Issued > t+5000 || b.Expires <= t || b.Expires <= b.Issued || b.Expires-b.Issued > requestTTL {
		return s, fmt.Errorf("invalid request lifetime")
	}
	sender, e := peer.Decode(b.Sender)
	if e != nil {
		return s, e
	}
	if b.Target != target.String() || sender == target {
		return s, fmt.Errorf("wrong recipient")
	}
	if e = verifyEvent(s, requestDomain, sender); e != nil {
		return s, e
	}
	if _, e = verifyFriendCard([]byte(b.Card), sender, ""); e != nil {
		return s, e
	}
	return s, nil
}
