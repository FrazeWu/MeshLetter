package main

import (
	"encoding/base64"
	"fmt"
	"github.com/google/uuid"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	"time"
)

const pairTTL int64 = 600000
const registryTTL int64 = 86400000
const deviceSkew int64 = 120000

type pairBody struct {
	Version int    `json:"version"`
	Account string `json:"account"`
	Device  string `json:"device"`
	Label   string `json:"label"`
	Nonce   string `json:"nonce"`
	Issued  int64  `json:"issued"`
	Expires int64  `json:"expires"`
}
type deviceGrant struct {
	Request  signedEvent[pairBody] `json:"request"`
	Approved int64                 `json:"approved"`
	Revoked  *int64                `json:"revoked"`
}
type registryBody struct {
	Version  int           `json:"version"`
	Account  string        `json:"account"`
	Sequence uint64        `json:"sequence"`
	Issued   int64         `json:"issued"`
	Expires  int64         `json:"expires"`
	Devices  []deviceGrant `json:"devices"`
}

func signDevice[T any](k crypto.PrivKey, domain string, b T) (signedEvent[T], error) {
	s, e := signEvent(k, domain, b)
	if e != nil {
		return s, e
	}
	p, e := base64.RawStdEncoding.DecodeString(s.Public)
	if e != nil {
		return s, e
	}
	sig, e := base64.RawStdEncoding.DecodeString(s.Signature)
	if e != nil {
		return s, e
	}
	s.Public = base64.RawURLEncoding.EncodeToString(p)
	s.Signature = base64.RawURLEncoding.EncodeToString(sig)
	return s, nil
}
func verifyDevice[T any](s signedEvent[T], domain string, id peer.ID) error {
	p, e := base64.RawURLEncoding.Strict().DecodeString(s.Public)
	if e != nil {
		return e
	}
	sig, e := base64.RawURLEncoding.Strict().DecodeString(s.Signature)
	if e != nil {
		return e
	}
	s.Public = base64.RawStdEncoding.EncodeToString(p)
	s.Signature = base64.RawStdEncoding.EncodeToString(sig)
	return verifyEvent(s, domain, id)
}
func pairRequest(k crypto.PrivKey, account peer.ID, label string, now time.Time) (signedEvent[pairBody], error) {
	id, e := peer.IDFromPrivateKey(k)
	if e != nil {
		return signedEvent[pairBody]{}, e
	}
	t := now.UnixMilli()
	s, e := signDevice(k, "p2pchat/device-request/v1\x00", pairBody{1, account.String(), id.String(), label, uuid.NewString(), t, t + pairTTL})
	if e != nil {
		return s, e
	}
	return s, verifyPair(s, account, &t)
}
func verifyPair(s signedEvent[pairBody], account peer.ID, now *int64) error {
	b := s.Body
	n, e := uuid.Parse(b.Nonce)
	if e != nil || n.Version() != 4 || n.String() != b.Nonce || b.Version != 1 || b.Account != account.String() || !validDisplay(b.Label) {
		return fmt.Errorf("invalid pairing")
	}
	id, e := peer.Decode(b.Device)
	if e != nil || id == account {
		return fmt.Errorf("invalid device")
	}
	if b.Issued < 0 || b.Expires <= b.Issued || b.Expires-b.Issued != pairTTL {
		return fmt.Errorf("invalid lifetime")
	}
	if now != nil && (b.Issued > *now+deviceSkew || b.Expires <= *now) {
		return fmt.Errorf("expired pairing")
	}
	return verifyDevice(s, "p2pchat/device-request/v1\x00", id)
}
func signRegistry(k crypto.PrivKey, seq uint64, grants []deviceGrant, now time.Time) (signedEvent[registryBody], error) {
	id, e := peer.IDFromPrivateKey(k)
	if e != nil {
		return signedEvent[registryBody]{}, e
	}
	if grants == nil {
		grants = []deviceGrant{}
	}
	t := now.UnixMilli()
	s, e := signDevice(k, "p2pchat/device-registry/v1\x00", registryBody{1, id.String(), seq, t, t + registryTTL, grants})
	if e != nil {
		return s, e
	}
	return s, verifyRegistry(s, id, &t)
}
func verifyRegistry(s signedEvent[registryBody], account peer.ID, now *int64) error {
	b := s.Body
	if b.Version != 1 || b.Account != account.String() || b.Sequence == 0 || len(b.Devices) > 32 || b.Devices == nil || b.Issued < 0 || b.Expires <= b.Issued || b.Expires-b.Issued != registryTTL {
		return fmt.Errorf("invalid registry")
	}
	if now != nil && (b.Issued > *now+deviceSkew || b.Expires <= *now) {
		return fmt.Errorf("expired registry")
	}
	if e := verifyDevice(s, "p2pchat/device-registry/v1\x00", account); e != nil {
		return e
	}
	ids := map[string]bool{}
	nonces := map[string]bool{}
	for _, g := range b.Devices {
		if e := verifyPair(g.Request, account, nil); e != nil {
			return e
		}
		p := g.Request.Body
		if ids[p.Device] || nonces[p.Nonce] || g.Approved < 0 || g.Approved < p.Issued-deviceSkew || g.Approved >= p.Expires || g.Approved > b.Issued || g.Revoked != nil && (*g.Revoked < g.Approved || *g.Revoked > b.Issued) {
			return fmt.Errorf("invalid grant")
		}
		ids[p.Device] = true
		nonces[p.Nonce] = true
	}
	return nil
}
func activeDevice(s signedEvent[registryBody], account, device peer.ID, now time.Time) error {
	t := now.UnixMilli()
	if e := verifyRegistry(s, account, &t); e != nil {
		return e
	}
	for _, g := range s.Body.Devices {
		if g.Request.Body.Device == device.String() && g.Revoked == nil {
			return nil
		}
	}
	return fmt.Errorf("device not authorized")
}
