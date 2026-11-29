package main

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
)

func TestDirectoryAuthorizationAndRegistryFloor(t *testing.T) {
	fixture := func(name string) (crypto.PrivKey, peer.ID) {
		t.Helper()
		k, e := loadIdentity(filepath.Join(t.TempDir(), name))
		if e != nil {
			t.Fatal(e)
		}
		id, e := peer.IDFromPrivateKey(k)
		if e != nil {
			t.Fatal(e)
		}
		return k, id
	}
	ak, a := fixture("alice-root")
	bk, b := fixture("bob-root")
	a1k, a1 := fixture("alice")
	b1k, b1 := fixture("bob")
	b2k, b2 := fixture("bob-sibling")
	_, rogue := fixture("rogue")
	_, mb := fixture("mailbox")
	now := time.Now()
	enroll := func(rootKey crypto.PrivKey, root peer.ID, keys ...crypto.PrivKey) signedEvent[registryBody] {
		t.Helper()
		var r *signedEvent[registryBody]
		for _, k := range keys {
			p, e := pairRequest(k, root, "Laptop", now)
			if e != nil {
				t.Fatal(e)
			}
			v, e := changeDevice(rootKey, r, &p, "", now)
			if e != nil {
				t.Fatal(e)
			}
			r = &v
		}
		return *r
	}
	ar := enroll(ak, a, a1k)
	br := enroll(bk, b, b1k, b2k)
	makeGrant := func(k crypto.PrivKey, root, friend peer.ID) accountGrant {
		t.Helper()
		g, e := signEvent(k, accountGrantDomain, accountGrantBody{1, root.String(), friend.String(), now.UnixMilli(), now.Add(30 * 24 * time.Hour).UnixMilli()})
		if e != nil {
			t.Fatal(e)
		}
		return g
	}
	ag, bg := makeGrant(ak, a, b), makeGrant(bk, b, a)
	x, e := ecdh.X25519().GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	pk := x.PublicKey().Bytes()
	cardBody := accountMailCardBody{1, b.String(), b1.String(), a.String(), digest64(pk), base64.RawStdEncoding.EncodeToString(pk), now.UnixMilli(), now.Add(time.Hour).UnixMilli(), []string{"/ip4/127.0.0.1/tcp/12345/p2p/" + mb.String()}, []string{a1.String()}, false}
	card, e := signEvent(b1k, accountMailCardDomain, cardBody)
	if e != nil {
		t.Fatal(e)
	}
	dir := t.TempDir()
	if e = os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	store, e := openMailbox(dir, mb)
	if e != nil {
		t.Fatal(e)
	}
	defer store.db.Close()
	if e = store.initAccountMail(); e != nil {
		t.Fatal(e)
	}
	allow := map[peer.ID]bool{a1: true, b1: true, b2: true, rogue: true}
	publish := accountDirectoryRequest{br, ar, &accountLink{bg, ag}, &card}
	if _, e = store.directoryRequest(rogue, allow, publish, now); e == nil {
		t.Fatal("unregistered ACL peer impersonated device")
	}
	if _, e = store.directoryRequest(b1, allow, accountDirectoryRequest{br, ar, nil, &card}, now); e == nil {
		t.Fatal("directory accepted missing reciprocal friendship")
	}
	if _, e = store.directoryRequest(b1, allow, publish, now); e != nil {
		t.Fatal(e)
	}
	query := accountDirectoryRequest{ar, br, &accountLink{ag, bg}, nil}
	result, e := store.directoryRequest(a1, allow, query, now)
	if e != nil || !result.Active || len(result.Cards) != 1 || !sameEvent(result.Cards[0], card) {
		t.Fatal("valid authorized lookup failed", e, result.Active, len(result.Cards))
	}
	// The card is signed by Bob1, not by Bob2 even though they are siblings.
	if _, e = store.directoryRequest(b2, allow, publish, now); e == nil {
		t.Fatal("device published sibling's card")
	}
	wrong := publish
	wrong.Link = &accountLink{bg, bg}
	if _, e = store.directoryRequest(b1, allow, wrong, now); e == nil {
		t.Fatal("wrong friendship grant accepted")
	}
	// Sibling file caching is independently opted in. A directory-only
	// sibling card, or an old card after consent withdrawal, is insufficient.
	if e = store.initFileReplicas(); e != nil {
		t.Fatal(e)
	}
	cacheBody := cardBody
	cacheBody.Version = 2
	cacheBody.Friend = b.String()
	cacheBody.Senders = []string{b2.String()}
	cacheBody.FileRelay = true
	cacheCard, e := signEvent(b1k, accountMailCardDomain, cacheBody)
	if e != nil {
		t.Fatal(e)
	}
	chunk := make([]byte, 45)
	ticketBody := replicaTicketBody{Version: 4, ID: uuid.NewString(), Sender: b2.String(), Author: b2.String(), Recipient: b1.String(), Size: 5, Issued: now.UnixMilli(), Expires: now.Add(10 * time.Minute).UnixMilli(), Manifest: digest64([]byte("test manifest")), Hashes: []string{digest64(chunk)}, AccountCard: &cacheCard}
	ticket, e := signEvent(b2k, accountSiblingFileTicketDomain, ticketBody)
	if e != nil {
		t.Fatal(e)
	}
	if e = verifyReplicaTicket(ticket, now); e != nil {
		t.Fatal(e)
	}
	wrongTicket := ticketBody
	wrongTicket.Author = a1.String()
	forged, e := signEvent(b2k, accountSiblingFileTicketDomain, wrongTicket)
	if e != nil {
		t.Fatal(e)
	}
	if e = verifyReplicaTicket(forged, now); e == nil {
		t.Fatal("sibling seed substituted original author")
	}
	forged, e = signEvent(b2k, accountFileTicketDomain, ticketBody)
	if e != nil {
		t.Fatal(e)
	}
	if e = verifyReplicaTicket(forged, now); e == nil {
		t.Fatal("sibling seed reused friend signature domain")
	}
	put := replicaRequest{Op: "put", Ticket: &ticket, Index: 0, Chunk: chunk}
	if _, e = store.replicaRequest(b2, allow, put, now); e == nil {
		t.Fatal("sibling deposit without published consent")
	}
	cachePublish := accountDirectoryRequest{Own: br, Target: br, Card: &cacheCard}
	if _, e = store.directoryRequest(b1, allow, cachePublish, now); e != nil {
		t.Fatal(e)
	}
	if res, e := store.replicaRequest(b2, allow, put, now); e != nil || res.State != "stored" || len(res.Present) != 1 {
		t.Fatal("opted-in cache deposit failed", e, res.State)
	}
	fetch := replicaRequest{Op: "fetch", Sender: b2.String(), ID: ticketBody.ID}
	if _, e = store.replicaRequest(rogue, allow, fetch, now); e == nil {
		t.Fatal("unrelated ACL peer retrieved sibling cache")
	}
	if res, e := store.replicaRequest(b1, allow, fetch, now); e != nil || len(res.Chunk) != 45 {
		t.Fatal("authorized cache fetch failed", e)
	}
	raw, e := eventBytes("", ticket)
	if e != nil {
		t.Fatal(e)
	}
	payload, e := signEvent(b1k, accountFileDirectReceiptDomain, accountFileStatement{1, ticketBody.ID, b2.String(), b.String(), a.String(), ticketBody.Manifest, b1.String(), now.UnixMilli()})
	if e != nil {
		t.Fatal(e)
	}
	cacheReceipt, e := signEvent(b1k, fileReplicaReceiptDomain, replicaReceiptBody{1, ticketBody.ID, b2.String(), b1.String(), digest64(raw), now.UnixMilli(), &payload})
	if e != nil {
		t.Fatal(e)
	}
	if e = verifyReplicaReceipt(ticket, cacheReceipt, now); e == nil {
		t.Fatal("cache proof accepted as recipient payload receipt")
	}
	disabledAt := now.Add(time.Second)
	cacheBody.FileRelay = false
	cacheBody.Issued = disabledAt.UnixMilli()
	disabledCard, e := signEvent(b1k, accountMailCardDomain, cacheBody)
	if e != nil {
		t.Fatal(e)
	}
	cachePublish.Card = &disabledCard
	if _, e = store.directoryRequest(b1, allow, cachePublish, disabledAt); e != nil {
		t.Fatal(e)
	}
	wrongTicket = ticketBody
	wrongTicket.AccountCard = &disabledCard
	wrongTicket.Issued = disabledAt.UnixMilli()
	forged, e = signEvent(b2k, accountSiblingFileTicketDomain, wrongTicket)
	if e != nil {
		t.Fatal(e)
	}
	if e = verifyReplicaTicket(forged, disabledAt); e == nil {
		t.Fatal("ordinary sibling card authorized file cache")
	}
	if _, e = store.replicaRequest(b1, allow, fetch, disabledAt); e == nil {
		t.Fatal("cache retrieved after consent withdrawal")
	}
	if _, e = store.replicaRequest(b2, allow, put, disabledAt); e == nil {
		t.Fatal("cache deposited after consent withdrawal")
	}
	enabledAt := now.Add(2 * time.Second)
	cacheBody.FileRelay = true
	cacheBody.Issued = enabledAt.UnixMilli()
	enabledCard, e := signEvent(b1k, accountMailCardDomain, cacheBody)
	if e != nil {
		t.Fatal(e)
	}
	cachePublish.Card = &enabledCard
	if _, e = store.directoryRequest(b1, allow, cachePublish, enabledAt); e != nil {
		t.Fatal(e)
	}
	if _, e = store.replicaRequest(b1, allow, fetch, enabledAt); e != nil {
		t.Fatal("compatible reauthorized cache could not resume", e)
	}
	future := now.Add(3 * time.Second)
	newer, e := changeDevice(bk, &br, nil, b1, future)
	if e != nil {
		t.Fatal(e)
	}
	query.Target = newer
	result, e = store.directoryRequest(a1, allow, query, future)
	if e != nil || len(result.Cards) != 0 || result.Target.Body.Sequence != newer.Body.Sequence {
		t.Fatal("revoked card not excluded", e)
	}
	if _, e = store.replicaRequest(b1, allow, fetch, future); e == nil {
		t.Fatal("revoked recipient retrieved cache")
	}
	if _, e = store.replicaRequest(b2, allow, put, future); e == nil {
		t.Fatal("deposit to revoked sibling accepted")
	}
	if res, e := store.replicaRequest(b2, allow, replicaRequest{Op: "cancel", Ticket: &ticket}, future); e != nil || res.State != "cancelled" {
		t.Fatal("source cannot clear revoked sibling cache", e, res.State)
	}
	result, e = store.directoryRequest(b1, allow, publish, future)
	if e != nil || result.Active || len(result.Cards) != 0 || result.Own.Body.Sequence != newer.Body.Sequence {
		t.Fatal("revoked member did not receive only current own registry", e)
	}
	query.Target = br
	result, e = store.directoryRequest(a1, allow, query, future)
	if e != nil || len(result.Cards) != 0 || result.Target.Body.Sequence != newer.Body.Sequence {
		t.Fatal("directory registry rollback", e)
	}
	// A same-account card cannot authorize ordinary friend-account mail.
	sibling := cardBody
	sibling.Version = 2
	sibling.Friend = b.String()
	sibling.Senders = []string{b2.String()}
	siblingCard, e := signEvent(b1k, accountMailCardDomain, sibling)
	if e != nil {
		t.Fatal(e)
	}
	if e = verifyAccountMailCard(siblingCard, b1, now); e != nil {
		t.Fatal(e)
	}
	if _, e = createAccountMail(b2k, siblingCard, accountMessage{}, now, now.Add(time.Minute).UnixMilli()); e == nil {
		t.Fatal("sibling card accepted for friend mail")
	}
}
