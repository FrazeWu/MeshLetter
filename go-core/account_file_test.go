package main

import (
	"crypto/ecdh"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
)

func TestAccountFileTicketBindings(t *testing.T) {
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
	ak, a := fixture("sender")
	bk, b := fixture("recipient")
	_, ar := fixture("sender-root")
	_, br := fixture("recipient-root")
	_, mb := fixture("mailbox")
	ck, c := fixture("other")
	x, e := ecdh.X25519().GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	ts := now.UnixMilli()
	pk := x.PublicKey().Bytes()
	card, e := signEvent(bk, accountMailCardDomain, accountMailCardBody{1, br.String(), b.String(), ar.String(), digest64(pk), base64.RawStdEncoding.EncodeToString(pk), ts, now.Add(time.Hour).UnixMilli(), []string{"/ip4/127.0.0.1/tcp/1234/p2p/" + mb.String()}, []string{a.String()}, false})
	if e != nil {
		t.Fatal(e)
	}
	data := []byte("private account file")
	key, e := randomBytes(32)
	if e != nil {
		t.Fatal(e)
	}
	token, e := randomBytes(32)
	if e != nil {
		t.Fatal(e)
	}
	f := fileManifest{1, uuid.NewString(), ar.String(), br.String(), "private.bin", int64(len(data)), digest64(data), base64.RawStdEncoding.EncodeToString(key), base64.RawStdEncoding.EncodeToString(token), now.Add(time.Hour).UnixMilli()}
	raw, e := eventBytes("", f)
	if e != nil {
		t.Fatal(e)
	}
	body := accountMessageBody{2, f.ID, ar.String(), br.String(), a.String(), ts, accountFilePrefix + string(raw)}
	m, e := signEvent(ak, accountMessageDomain, body)
	if e != nil {
		t.Fatal(e)
	}
	if got, e := parseAccountFile(m); e != nil || got != f {
		t.Fatal("manifest roundtrip", e)
	}
	bad := m
	bad.Body.Version = 1
	if _, e = parseAccountFile(bad); e == nil {
		t.Fatal("legacy text interpreted as account file")
	}
	chunk, e := encryptChunk(f, 0, data)
	if e != nil {
		t.Fatal(e)
	}
	tb := replicaTicketBody{Version: 2, ID: f.ID, Sender: a.String(), Recipient: b.String(), Size: f.Size, Issued: ts, Expires: now.Add(time.Minute).UnixMilli(), Manifest: digest64(raw), Hashes: []string{digest64(chunk)}, AccountCard: &card}
	ticket, e := signEvent(ak, accountFileTicketDomain, tb)
	if e != nil {
		t.Fatal(e)
	}
	if e = matchAccountFileTicket(ticket, m, f, b, now); e != nil {
		t.Fatal(e)
	}
	if !ticketRoute(ticket, mb) || ticketRoute(ticket, c) {
		t.Fatal("mailbox route mismatch")
	}
	if e = verifyReplicaChunk(ticket, 0, chunk); e != nil {
		t.Fatal(e)
	}
	tampered := append([]byte{}, chunk...)
	tampered[0] ^= 1
	if e = verifyReplicaChunk(ticket, 0, tampered); e == nil {
		t.Fatal("modified ciphertext accepted")
	}
	if e = matchAccountFileTicket(ticket, m, f, c, now); e == nil {
		t.Fatal("wrong recipient accepted")
	}
	other := f
	other.Name = "changed.bin"
	if e = matchAccountFileTicket(ticket, m, other, b, now); e == nil {
		t.Fatal("wrong manifest accepted")
	}
	old := ticket
	old.Body.Version = 1
	if e = verifyReplicaTicket(old, now); e == nil {
		t.Fatal("obsolete standalone ticket accepted")
	}
	if e = verifyReplicaTicket(ticket, now.Add(time.Minute)); e == nil {
		t.Fatal("expired ticket accepted")
	}
	fake, e := signEvent(ck, accountFileTicketDomain, tb)
	if e != nil {
		t.Fatal(e)
	}
	if e = verifyReplicaTicket(fake, now); e == nil {
		t.Fatal("forged sender accepted")
	}
	fake, e = signEvent(ak, fileTicketDomain, tb)
	if e != nil {
		t.Fatal(e)
	}
	if e = verifyReplicaTicket(fake, now); e == nil {
		t.Fatal("wrong signature domain accepted")
	}
	ticketRaw, e := eventBytes("", ticket)
	if e != nil {
		t.Fatal(e)
	}
	proofBody := replicaReceiptBody{1, f.ID, a.String(), b.String(), digest64(ticketRaw), ts, nil}
	proof, e := signEvent(bk, fileReplicaReceiptDomain, proofBody)
	if e != nil {
		t.Fatal(e)
	}
	if e = verifyReplicaReceipt(ticket, proof, now); e != nil {
		t.Fatal(e)
	}
	forged, e := signEvent(ck, fileReplicaReceiptDomain, proofBody)
	if e != nil {
		t.Fatal(e)
	}
	if e = verifyReplicaReceipt(ticket, forged, now); e == nil {
		t.Fatal("forged payload receipt accepted")
	}

	// A relay's ticket must be separately signed and bound to the original
	// author's immutable offer, not just the relay's device identity.
	card.Body.Senders = append(card.Body.Senders, c.String())
	card, e = signEvent(bk, accountMailCardDomain, card.Body)
	if e != nil {
		t.Fatal(e)
	}
	tb.Version = 3
	tb.Sender = c.String()
	tb.Author = a.String()
	tb.AccountCard = &card
	relay, e := signEvent(ck, accountRelayFileTicketDomain, tb)
	if e != nil {
		t.Fatal(e)
	}
	if e = matchAccountFileTicket(relay, m, f, b, now); e != nil {
		t.Fatal(e)
	}
	wrong := tb
	wrong.Author = ar.String()
	forgedTicket, e := signEvent(ck, accountRelayFileTicketDomain, wrong)
	if e != nil {
		t.Fatal(e)
	}
	if e = matchAccountFileTicket(forgedTicket, m, f, b, now); e == nil {
		t.Fatal("relay substituted author")
	}
	forgedTicket, e = signEvent(ck, accountFileTicketDomain, tb)
	if e != nil {
		t.Fatal(e)
	}
	if e = verifyReplicaTicket(forgedTicket, now); e == nil {
		t.Fatal("relay reused origin signature domain")
	}
	statement := accountFileStatement{1, f.ID, a.String(), f.Sender, f.Recipient, digest64(raw), b.String(), ts}
	payload, e := signEvent(bk, accountFileDirectReceiptDomain, statement)
	if e != nil {
		t.Fatal(e)
	}
	if e = verifyAccountFileStatement(payload, m, f, accountFileDirectReceiptDomain, now); e != nil {
		t.Fatal(e)
	}
	if e = verifyAccountFileStatement(payload, m, f, accountFileCancelDomain, now); e == nil {
		t.Fatal("receipt accepted as cancellation")
	}
	if e = verifyAccountFileStatement(payload, m, other, accountFileDirectReceiptDomain, now); e == nil {
		t.Fatal("receipt for changed manifest accepted")
	}
	rr, e := eventBytes("", relay)
	if e != nil {
		t.Fatal(e)
	}
	proofBody = replicaReceiptBody{1, f.ID, c.String(), b.String(), digest64(rr), ts, &payload}
	proof, e = signEvent(bk, fileReplicaReceiptDomain, proofBody)
	if e != nil {
		t.Fatal(e)
	}
	if e = verifyReplicaReceipt(relay, proof, now); e != nil {
		t.Fatal(e)
	}
	statement.Author = c.String()
	payload, e = signEvent(bk, accountFileDirectReceiptDomain, statement)
	if e != nil {
		t.Fatal(e)
	}
	proofBody.Payload = &payload
	proof, e = signEvent(bk, fileReplicaReceiptDomain, proofBody)
	if e != nil {
		t.Fatal(e)
	}
	if e = verifyReplicaReceipt(relay, proof, now); e == nil {
		t.Fatal("wrong original author in relay proof")
	}
}

func TestAccountFileExpiryAndQuota(t *testing.T) {
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	k, e := loadIdentity(filepath.Join(dir, "identity"))
	if e != nil {
		t.Fatal(e)
	}
	id, e := peer.IDFromPrivateKey(k)
	if e != nil {
		t.Fatal(e)
	}
	store, e := openMessageStore(dir, id)
	if e != nil {
		t.Fatal(e)
	}
	defer store.db.Close()
	c := chatProfile{store: store}
	if e = c.initAccountFiles(); e != nil {
		t.Fatal(e)
	}
	tx, e := store.db.Begin()
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback()
	now := time.Now()
	insert := func(id, direction, state string, expiry int64) {
		t.Helper()
		if _, e = tx.Exec("INSERT INTO account_files VALUES(?,?,?,?,?,?,?)", id, "author", "friend", direction, state, expiry-100, expiry); e != nil {
			t.Fatal(e)
		}
		if _, e = tx.Exec("INSERT INTO account_file_chunks VALUES(?,?,?)", id, 0, []byte{1}); e != nil {
			t.Fatal(e)
		}
	}
	insert("expired-out", "outgoing", "offered", now.UnixMilli()-1)
	insert("expired-cache", "outgoing", "caching", now.UnixMilli()-1)
	insert("expired-partial", "incoming", "accepted", now.UnixMilli()-1)
	insert("finished-in", "incoming", "confirmed", now.UnixMilli()-1)
	insert("live-out", "outgoing", "offered", now.Add(time.Hour).UnixMilli())
	if e = pruneAccountFiles(tx, now); e != nil {
		t.Fatal(e)
	}
	for _, key := range []string{"expired-out", "expired-cache", "expired-partial"} {
		var state string
		if e = tx.QueryRow("SELECT state FROM account_files WHERE id=?", key).Scan(&state); e != nil || state != "expired" {
			t.Fatal(key, state, e)
		}
		var b []byte
		if e = tx.QueryRow("SELECT data FROM account_file_chunks WHERE id=?", key).Scan(&b); e != sql.ErrNoRows {
			t.Fatal("expired payload retained", key, e)
		}
	}
	for _, key := range []string{"finished-in", "live-out"} {
		var b []byte
		if e = tx.QueryRow("SELECT data FROM account_file_chunks WHERE id=?", key).Scan(&b); e != nil || len(b) != 1 {
			t.Fatal("live or completed content lost", key, e)
		}
	}
	if e = accountFileCap(tx); e != nil {
		t.Fatal(e)
	}
	for i := 0; i < fileQuota-2; i++ {
		insert(uuid.NewString(), "outgoing", "offered", now.Add(time.Hour).UnixMilli())
	}
	if e = accountFileCap(tx); e == nil {
		t.Fatal("active quota exceeded")
	}
}
