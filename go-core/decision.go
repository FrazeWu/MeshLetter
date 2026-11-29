package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	"io"
	"time"
)

const decisionDomain = "p2pchat/friend-decision/v1\x00"

type decisionBody struct {
	Version     int     `json:"version"`
	ID          string  `json:"id"`
	RequestHash string  `json:"request_hash"`
	Sender      string  `json:"sender"`
	Target      string  `json:"target"`
	Issued      int64   `json:"issued"`
	Accepted    bool    `json:"accepted"`
	Card        *string `json:"card"`
}

func requestHash(s signedEvent[requestBody]) (string, error) {
	b, e := eventBytes("", s)
	if e != nil {
		return "", e
	}
	h := sha256.Sum256(b)
	return base64.RawStdEncoding.EncodeToString(h[:]), nil
}
func createDecision(k crypto.PrivKey, request []byte, card *string, now time.Time) ([]byte, error) {
	id, e := peer.IDFromPrivateKey(k)
	if e != nil {
		return nil, e
	}
	r, e := verifyRequest(request, id, now)
	if e != nil {
		return nil, e
	}
	hash, e := requestHash(r)
	if e != nil {
		return nil, e
	}
	b := decisionBody{1, r.Body.ID, hash, r.Body.Target, r.Body.Sender, now.UnixMilli(), card != nil, card}
	s, e := signEvent(k, decisionDomain, b)
	if e != nil {
		return nil, e
	}
	raw, e := json.Marshal(s)
	if e != nil {
		return nil, e
	}
	if e = verifyDecision(raw, request, id, now); e != nil {
		return nil, e
	}
	return raw, nil
}
func verifyDecision(raw, request []byte, target peer.ID, now time.Time) error {
	r, e := verifyRequest(request, target, now)
	if e != nil {
		return e
	}
	if len(raw) > 16384 {
		return fmt.Errorf("decision too large")
	}
	var s signedEvent[decisionBody]
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if e = d.Decode(&s); e != nil {
		return e
	}
	if d.Decode(new(any)) != io.EOF {
		return fmt.Errorf("trailing data")
	}
	b := s.Body
	h, e := requestHash(r)
	if e != nil {
		return e
	}
	if b.Version != 1 || b.ID != r.Body.ID || b.RequestHash != h || b.Sender != r.Body.Target || b.Target != r.Body.Sender {
		return fmt.Errorf("decision not bound to request")
	}
	if b.Issued < 0 || b.Issued < r.Body.Issued-5000 || b.Issued > now.UnixMilli()+5000 || b.Issued >= r.Body.Expires || b.Accepted != (b.Card != nil) {
		return fmt.Errorf("invalid decision")
	}
	if e = verifyEvent(s, decisionDomain, target); e != nil {
		return e
	}
	if b.Card != nil {
		_, e = verifyFriendCard([]byte(*b.Card), target, "")
		return e
	}
	return nil
}
