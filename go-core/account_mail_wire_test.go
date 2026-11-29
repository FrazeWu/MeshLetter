package main

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
)

func TestAccountMailSpoolBindings(t *testing.T) {
	fixture := func(label string) (crypto.PrivKey, peer.ID) {
		t.Helper()
		k, e := loadIdentity(filepath.Join(t.TempDir(), label))
		if e != nil {
			t.Fatal(e)
		}
		id, e := peer.IDFromPrivateKey(k)
		if e != nil {
			t.Fatal(e)
		}
		return k, id
	}
	ak, a := fixture("sender")
	bk, b := fixture("recipient")
	_, ar := fixture("sender-root")
	_, br := fixture("recipient-root")
	_, mb := fixture("mailbox")
	otherKey, other := fixture("other")
	x, e := ecdh.X25519().GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	y, e := ecdh.X25519().GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	pk := x.PublicKey().Bytes()
	card, e := signEvent(bk, accountMailCardDomain, accountMailCardBody{1, br.String(), b.String(), ar.String(), digest64(pk), base64.RawStdEncoding.EncodeToString(pk), now.UnixMilli(), now.Add(time.Hour).UnixMilli(), []string{"/ip4/127.0.0.1/tcp/1234/p2p/" + mb.String()}, []string{a.String()}, false})
	if e != nil {
		t.Fatal(e)
	}
	text := strings.Repeat("\x01", 4096)
	m, e := signEvent(ak, accountMessageDomain, accountMessageBody{1, uuid.NewString(), ar.String(), br.String(), a.String(), now.UnixMilli(), text})
	if e != nil {
		t.Fatal(e)
	}
	p, e := createAccountMail(ak, card, m, now, now.Add(time.Minute).UnixMilli())
	if e != nil {
		t.Fatal(e)
	}
	if got, e := openAccountMail(p, b, x.Bytes(), now); e != nil || !sameEvent(got, m) {
		t.Fatal("maximum-sized escaped event did not roundtrip", e)
	}
	if _, e = openAccountMail(p, b, y.Bytes(), now); e == nil {
		t.Fatal("wrong encryption key accepted")
	}
	if _, e = openAccountMail(p, other, x.Bytes(), now); e == nil {
		t.Fatal("wrong recipient accepted")
	}
	if e = verifyAccountMailPacket(p, now.Add(time.Minute)); e == nil {
		t.Fatal("registry-limited envelope lifetime not enforced")
	}
	bad := p
	bad.Body.Header.Expires--
	if e = verifyAccountMailPacket(bad, now); e == nil {
		t.Fatal("tampered header accepted")
	}
	if _, e = createAccountMail(otherKey, card, m, now, now.Add(time.Minute).UnixMilli()); e == nil {
		t.Fatal("unlisted sender accepted")
	}
	raw, e := eventBytes("", p)
	if e != nil {
		t.Fatal(e)
	}
	dir := t.TempDir()
	if e = os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	s, e := openMailbox(dir, mb)
	if e != nil {
		t.Fatal(e)
	}
	defer s.db.Close()
	if e = s.initAccountMail(); e != nil {
		t.Fatal(e)
	}
	allow := map[peer.ID]bool{a: true, b: true, other: true}
	if _, e = s.putAccountMail(other, raw, allow, now); e == nil {
		t.Fatal("transport sender impersonation accepted")
	}
	if _, e = s.putAccountMail(a, raw, map[peer.ID]bool{a: true}, now); e == nil {
		t.Fatal("unlisted recipient accepted")
	}
	if _, e = s.putAccountMail(a, raw, allow, now); e != nil {
		t.Fatal(e)
	}
	if items, e := s.fetchAccountMail(other, 0, now); e != nil || len(items) != 0 {
		t.Fatal("wrong device retrieved mailbox contents", e)
	}
	if items, e := s.fetchAccountMail(b, 0, now); e != nil || len(items) != 1 {
		t.Fatal("missing ciphertext", e)
	}
	mr, e := eventBytes("", m)
	if e != nil {
		t.Fatal(e)
	}
	proof, e := signEvent(bk, accountAckDomain, accountAckBody{1, m.Body.ID, digest64(mr), b.String(), br.String(), now.UnixMilli()})
	if e != nil {
		t.Fatal(e)
	}
	h := p.Body.Header
	claim := accountMailReceiptBody{1, h.ID, h.Sender, h.Recipient, digest64(raw), now.UnixMilli(), proof}
	fake, e := signEvent(otherKey, accountMailReceiptDomain, claim)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.ackAccountMail(b, fake, now); e == nil {
		t.Fatal("forged receipt accepted")
	}
	good, e := signEvent(bk, accountMailReceiptDomain, claim)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.ackAccountMail(other, good, now); e == nil {
		t.Fatal("wrong transport recipient receipt accepted")
	}
	if e = s.ackAccountMail(b, good, now); e != nil {
		t.Fatal(e)
	}
	if items, e := s.fetchAccountMail(b, 0, now); e != nil || len(items) != 0 {
		t.Fatal("acknowledged ciphertext remained retrievable", e)
	}
	prior, e := s.putAccountMail(a, raw, allow, now)
	if e != nil || len(prior) == 0 {
		t.Fatal("missing signed tombstone", e)
	}
	var receipt accountMailReceipt
	if e = readJSONBounded(strings.NewReader(string(prior)), 4096, &receipt); e != nil {
		t.Fatal(e)
	}
	if e = verifyAccountMailReceipt(receipt, p, raw, now); e != nil {
		t.Fatal(e)
	}
}
