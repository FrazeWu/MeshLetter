package main

import (
	"bytes"
	"database/sql"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	ma "github.com/multiformats/go-multiaddr"
)

const receiptDomain = "p2pchat/mailbox-receipt/v1\x00"

type receiptBody struct {
	Version   int    `json:"version"`
	Sender    string `json:"sender"`
	Recipient string `json:"recipient"`
	ID        string `json:"id"`
	Digest    string `json:"digest"`
	Received  int64  `json:"received"`
}
type mailboxReceipt = signedEvent[receiptBody]

// Literal IPv4/IPv6 TCP or QUIC-v1 operator routes only. No DNS,
// nested circuits, unspecified addresses or peer-provided auto-dial routes.
func mailboxScope(a ma.Multiaddr) bool {
	p := a.Protocols()
	if len(p) < 3 || (p[0].Code != ma.P_IP4 && p[0].Code != ma.P_IP6) {
		return false
	}
	tcp := len(p) == 3 && p[1].Code == ma.P_TCP && p[2].Code == ma.P_P2P
	quic := len(p) == 4 && p[1].Code == ma.P_UDP && p[2].Code == ma.P_QUIC_V1 && p[3].Code == ma.P_P2P
	if !tcp && !quic {
		return false
	}
	addr, e := peer.AddrInfoFromP2pAddr(a)
	if e != nil || len(addr.Addrs) != 1 {
		return false
	}
	ipstr, e := a.ValueForProtocol(p[0].Code)
	if e != nil {
		return false
	}
	ip := net.ParseIP(ipstr)
	port, e := a.ValueForProtocol(p[1].Code)
	return ip != nil && !ip.IsUnspecified() && !ip.IsMulticast() && !ip.IsLinkLocalUnicast() && !ip.Equal(net.IPv4bcast) && e == nil && port != "0"
}
func mailboxAuthorized(p offlinePacket, id peer.ID) bool {
	for _, s := range p.Contact.Body.Mailboxes {
		a, e := ma.NewMultiaddr(s)
		if e != nil {
			continue
		}
		v, e := peer.AddrInfoFromP2pAddr(a)
		if e == nil && v.ID == id {
			return true
		}
	}
	return false
}
func makeReceipt(k crypto.PrivKey, p offlinePacket, raw []byte, now time.Time) (mailboxReceipt, error) {
	h := p.Body.Header
	return signEvent(k, receiptDomain, receiptBody{1, h.Sender, h.Recipient, h.ID, digest64(raw), now.UnixMilli()})
}
func verifyReceipt(r mailboxReceipt, p offlinePacket, raw []byte, now time.Time) error {
	h := p.Body.Header
	b := r.Body
	id, e := peer.Decode(h.Recipient)
	if e != nil {
		return e
	}
	if b.Version != 1 || b.ID != h.ID || b.Sender != h.Sender || b.Recipient != h.Recipient || b.Digest != digest64(raw) || b.Received < h.Issued-5000 || b.Received >= h.Expires || b.Received > now.UnixMilli()+5000 {
		return fmt.Errorf("receipt binding or time mismatch")
	}
	return verifyEvent(r, receiptDomain, id)
}

type mailboxStore struct {
	db                                  *sql.DB
	owner                               peer.ID
	fileGlobalBytes, fileRecipientBytes int64
}

func openMailbox(root string, owner peer.ID) (*mailboxStore, error) {
	if owner.Validate() != nil {
		return nil, fmt.Errorf("invalid mailbox ID")
	}
	st, e := os.Lstat(root)
	if e != nil {
		return nil, e
	}
	if !st.IsDir() || st.Mode().Perm()&0077 != 0 {
		return nil, fmt.Errorf("unsafe mailbox root")
	}
	path := filepath.Join(root, "mailbox-v1.db")
	st, e = os.Lstat(path)
	if e == nil && (!st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0) {
		return nil, fmt.Errorf("unsafe mailbox DB")
	}
	if e != nil && !os.IsNotExist(e) {
		return nil, e
	}
	f, e := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		return nil, e
	}
	if e = f.Close(); e != nil {
		return nil, e
	}
	u := url.URL{Scheme: "file", Path: path, RawQuery: "_pragma=busy_timeout(3000)&_pragma=journal_mode(DELETE)&_pragma=synchronous(FULL)&_txlock=immediate"}
	db, e := sql.Open("sqlite", u.String())
	if e != nil {
		return nil, e
	}
	ok := false
	defer func() {
		if !ok {
			db.Close()
		}
	}()
	tx, e := db.Begin()
	if e != nil {
		return nil, e
	}
	defer tx.Rollback()
	if _, e = tx.Exec("CREATE TABLE IF NOT EXISTS mailbox_meta(singleton INTEGER PRIMARY KEY CHECK(singleton=1),owner TEXT NOT NULL); CREATE TABLE IF NOT EXISTS mail(seq INTEGER PRIMARY KEY AUTOINCREMENT,recipient TEXT NOT NULL,sender TEXT NOT NULL,id TEXT NOT NULL,digest TEXT NOT NULL,packet BLOB NOT NULL,expires INTEGER NOT NULL,receipt BLOB,UNIQUE(recipient,sender,id)); CREATE INDEX IF NOT EXISTS mail_fetch ON mail(recipient,seq);"); e != nil {
		return nil, e
	}
	if _, e = tx.Exec("INSERT OR IGNORE INTO mailbox_meta VALUES(1,?)", owner.String()); e != nil {
		return nil, e
	}
	var bound string
	if e = tx.QueryRow("SELECT owner FROM mailbox_meta WHERE singleton=1").Scan(&bound); e != nil {
		return nil, e
	}
	if bound != owner.String() {
		return nil, fmt.Errorf("mailbox identity mismatch")
	}
	if e = tx.Commit(); e != nil {
		return nil, e
	}
	ok = true
	return &mailboxStore{db: db, owner: owner, fileGlobalBytes: 256 * 1048576, fileRecipientBytes: 64 * 1048576}, nil
}
func (s *mailboxStore) prune(now time.Time) error {
	if e := s.initAccountMail(); e != nil {
		return e
	}
	if e := s.initFileReplicas(); e != nil {
		return e
	}
	tx, e := s.db.Begin()
	if e != nil {
		return e
	}
	defer tx.Rollback()
	if _, e = tx.Exec("DELETE FROM mail WHERE expires<=?", now.UnixMilli()); e != nil {
		return e
	}
	if _, e = tx.Exec("DELETE FROM account_mail WHERE expires<=?", now.UnixMilli()); e != nil {
		return e
	}
	if _, e = tx.Exec("DELETE FROM account_directory_cards WHERE expires<=?", now.UnixMilli()); e != nil {
		return e
	}
	if e = pruneFileSpool(tx, now); e != nil {
		return e
	}
	return tx.Commit()
}
func (s *mailboxStore) put(sender peer.ID, raw []byte, now time.Time) ([]byte, error) {
	p, e := parseOfflinePacket(raw)
	if e != nil {
		return nil, e
	}
	h := p.Body.Header
	to, e := peer.Decode(h.Recipient)
	if e != nil {
		return nil, e
	}
	if h.Sender != sender.String() || to == sender || !mailboxAuthorized(p, s.owner) {
		return nil, fmt.Errorf("unauthorized deposit")
	}
	if e = verifyPacket(p, to, now, mailboxScope); e != nil {
		return nil, e
	}
	canonical, e := eventBytes("", p)
	if e != nil {
		return nil, e
	}
	if !bytes.Equal(raw, canonical) {
		return nil, fmt.Errorf("noncanonical packet")
	}
	tx, e := s.db.Begin()
	if e != nil {
		return nil, e
	}
	defer tx.Rollback()
	if _, e = tx.Exec("DELETE FROM mail WHERE expires<=?", now.UnixMilli()); e != nil {
		return nil, e
	}
	var prior string
	var receipt []byte
	e = tx.QueryRow("SELECT digest,receipt FROM mail WHERE recipient=? AND sender=? AND id=?", h.Recipient, h.Sender, h.ID).Scan(&prior, &receipt)
	if e == nil {
		if prior != digest64(raw) {
			return nil, fmt.Errorf("mailbox ID conflict")
		}
		return receipt, tx.Commit()
	}
	if e != sql.ErrNoRows {
		return nil, e
	}
	var count, used int64
	if e = tx.QueryRow("SELECT count(*),coalesce(sum(length(packet)+coalesce(length(receipt),0)),0) FROM mail").Scan(&count, &used); e != nil {
		return nil, e
	}
	if count >= 4096 || used+int64(len(raw)) > 32*1024*1024 {
		return nil, fmt.Errorf("mailbox full")
	}
	if e = tx.QueryRow("SELECT count(*),coalesce(sum(length(packet)+coalesce(length(receipt),0)),0) FROM mail WHERE recipient=?", h.Recipient).Scan(&count, &used); e != nil {
		return nil, e
	}
	if count >= 100 || used+int64(len(raw)) > 1024*1024 {
		return nil, fmt.Errorf("recipient quota")
	}
	if e = tx.QueryRow("SELECT count(*) FROM mail WHERE recipient=? AND sender=?", h.Recipient, h.Sender).Scan(&count); e != nil {
		return nil, e
	}
	if count >= 50 {
		return nil, fmt.Errorf("sender quota")
	}
	_, e = tx.Exec("INSERT INTO mail(recipient,sender,id,digest,packet,expires) VALUES(?,?,?,?,?,?)", h.Recipient, h.Sender, h.ID, digest64(raw), raw, h.Expires)
	if e != nil {
		return nil, e
	}
	return nil, tx.Commit()
}

type mailboxItem struct {
	Seq    int64  `json:"seq"`
	Packet []byte `json:"packet"`
}

func (s *mailboxStore) fetch(recipient peer.ID, after int64, now time.Time) ([]mailboxItem, error) {
	if after < 0 {
		return nil, fmt.Errorf("bad cursor")
	}
	rows, e := s.db.Query("SELECT seq,packet FROM mail WHERE recipient=? AND seq>? AND receipt IS NULL AND expires>? ORDER BY seq LIMIT 8", recipient.String(), after, now.UnixMilli())
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := make([]mailboxItem, 0)
	for rows.Next() {
		var x mailboxItem
		if e = rows.Scan(&x.Seq, &x.Packet); e != nil {
			return nil, e
		}
		out = append(out, x)
	}
	return out, rows.Err()
}
func (s *mailboxStore) ack(recipient peer.ID, r mailboxReceipt, now time.Time) error {
	b := r.Body
	if b.Recipient != recipient.String() {
		return fmt.Errorf("wrong receipt recipient")
	}
	tx, e := s.db.Begin()
	if e != nil {
		return e
	}
	defer tx.Rollback()
	var raw, prior []byte
	var expiry int64
	var digest string
	if e = tx.QueryRow("SELECT packet,receipt,expires,digest FROM mail WHERE recipient=? AND sender=? AND id=?", b.Recipient, b.Sender, b.ID).Scan(&raw, &prior, &expiry, &digest); e != nil {
		return e
	}
	if expiry <= now.UnixMilli() || digest != b.Digest {
		return fmt.Errorf("expired or mismatched receipt")
	}
	if len(prior) > 0 {
		canonical, e := eventBytes("", r)
		if e != nil {
			return e
		}
		if !bytes.Equal(canonical, prior) {
			return fmt.Errorf("receipt already committed")
		}
		return tx.Commit()
	}
	p, e := parseOfflinePacket(raw)
	if e != nil {
		return e
	}
	if e = verifyReceipt(r, p, raw, now); e != nil {
		return e
	}
	canonical, e := eventBytes("", r)
	if e != nil {
		return e
	}
	// Keep a bounded tombstone and signed receipt until envelope expiration.
	if _, e = tx.Exec("UPDATE mail SET packet=?,receipt=? WHERE recipient=? AND sender=? AND id=?", []byte{}, canonical, b.Recipient, b.Sender, b.ID); e != nil {
		return e
	}
	return tx.Commit()
}
