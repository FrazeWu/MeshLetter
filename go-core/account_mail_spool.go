package main

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	ma "github.com/multiformats/go-multiaddr"
)

const accountMailboxProtocol protocol.ID = "/p2pchat/account-mailbox/1.0.0"

type accountMailboxRequest struct {
	Op        string                   `json:"op"`
	Packet    []byte                   `json:"packet,omitempty"`
	After     int64                    `json:"after,omitempty"`
	Receipt   *accountMailReceipt      `json:"receipt,omitempty"`
	Directory *accountDirectoryRequest `json:"directory,omitempty"`
}
type accountMailboxResponse struct {
	OK        bool                      `json:"ok"`
	Items     []mailboxItem             `json:"items,omitempty"`
	Receipt   []byte                    `json:"receipt,omitempty"`
	Directory *accountDirectoryResponse `json:"directory,omitempty"`
}

func (s *mailboxStore) initAccountMail() error {
	_, e := s.db.Exec("CREATE TABLE IF NOT EXISTS account_mail(seq INTEGER PRIMARY KEY AUTOINCREMENT,recipient TEXT NOT NULL,sender TEXT NOT NULL,id TEXT NOT NULL,account TEXT NOT NULL,digest TEXT NOT NULL,packet BLOB NOT NULL,issued INTEGER NOT NULL,expires INTEGER NOT NULL,receipt BLOB,UNIQUE(recipient,sender,id)); CREATE INDEX IF NOT EXISTS account_mail_fetch ON account_mail(recipient,seq);")
	if e != nil {
		return e
	}
	return s.initAccountDirectory()
}
func (s *mailboxStore) putAccountMail(sender peer.ID, raw []byte, allow map[peer.ID]bool, now time.Time) ([]byte, error) {
	p, e := parseAccountMail(raw)
	if e != nil {
		return nil, e
	}
	h := p.Body.Header
	recipient, e := peer.Decode(h.Recipient)
	if e != nil || !allow[sender] || !allow[recipient] || h.Sender != sender.String() || !accountMailRoute(p.Card, s.owner) {
		return nil, fmt.Errorf("unauthorized account mailbox deposit")
	}
	if e = verifyAccountMailPacket(p, now); e != nil {
		return nil, e
	}
	digest := digest64(raw)
	tx, e := s.db.Begin()
	if e != nil {
		return nil, e
	}
	defer tx.Rollback()
	if _, e = tx.Exec("DELETE FROM account_mail WHERE expires<=?", now.UnixMilli()); e != nil {
		return nil, e
	}
	var prior string
	var receipt []byte
	e = tx.QueryRow("SELECT digest,receipt FROM account_mail WHERE recipient=? AND sender=? AND id=?", h.Recipient, h.Sender, h.ID).Scan(&prior, &receipt)
	if e == nil {
		if prior != digest {
			return nil, fmt.Errorf("account mailbox envelope conflict")
		}
		return receipt, tx.Commit()
	}
	if e != sql.ErrNoRows {
		return nil, e
	}
	var n, used int64
	if e = tx.QueryRow("SELECT count(*),coalesce(sum(length(packet)+coalesce(length(receipt),0)),0) FROM account_mail").Scan(&n, &used); e != nil {
		return nil, e
	}
	if n >= 4096 || used+int64(len(raw)) > 64*1024*1024 {
		return nil, fmt.Errorf("account mailbox full")
	}
	if e = tx.QueryRow("SELECT count(*),coalesce(sum(length(packet)+coalesce(length(receipt),0)),0) FROM account_mail WHERE recipient=?", h.Recipient).Scan(&n, &used); e != nil {
		return nil, e
	}
	if n >= 100 || used+int64(len(raw)) > 2*1024*1024 {
		return nil, fmt.Errorf("account mailbox recipient quota")
	}
	if e = tx.QueryRow("SELECT count(*) FROM account_mail WHERE recipient=? AND sender=?", h.Recipient, h.Sender).Scan(&n); e != nil {
		return nil, e
	}
	if n >= 50 {
		return nil, fmt.Errorf("account mailbox sender quota")
	}
	_, e = tx.Exec("INSERT INTO account_mail(recipient,sender,id,account,digest,packet,issued,expires) VALUES(?,?,?,?,?,?,?,?)", h.Recipient, h.Sender, h.ID, p.Card.Body.Account, digest, raw, h.Issued, h.Expires)
	if e != nil {
		return nil, e
	}
	return nil, tx.Commit()
}
func (s *mailboxStore) fetchAccountMail(recipient peer.ID, after int64, now time.Time) ([]mailboxItem, error) {
	if after < 0 {
		return nil, fmt.Errorf("invalid account mailbox cursor")
	}
	rows, e := s.db.Query("SELECT seq,packet FROM account_mail WHERE recipient=? AND seq>? AND receipt IS NULL AND expires>? ORDER BY seq LIMIT 4", recipient.String(), after, now.UnixMilli())
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := make([]mailboxItem, 0, 4)
	for rows.Next() {
		var v mailboxItem
		if e = rows.Scan(&v.Seq, &v.Packet); e != nil {
			return nil, e
		}
		out = append(out, v)
	}
	return out, rows.Err()
}
func (s *mailboxStore) ackAccountMail(recipient peer.ID, r accountMailReceipt, now time.Time) error {
	b := r.Body
	if b.Recipient != recipient.String() {
		return fmt.Errorf("wrong account mailbox recipient")
	}
	tx, e := s.db.Begin()
	if e != nil {
		return e
	}
	defer tx.Rollback()
	var account, digest string
	var issued, expiry int64
	var prior []byte
	e = tx.QueryRow("SELECT account,digest,issued,expires,receipt FROM account_mail WHERE recipient=? AND sender=? AND id=?", b.Recipient, b.Sender, b.ID).Scan(&account, &digest, &issued, &expiry, &prior)
	if e != nil {
		return e
	}
	if expiry <= now.UnixMilli() {
		return fmt.Errorf("account mailbox envelope expired")
	}
	if e = verifyAccountMailReceiptMeta(r, b.ID, b.Sender, b.Recipient, account, digest, issued, expiry, now); e != nil {
		return e
	}
	if len(prior) > 0 {
		var old accountMailReceipt
		if e = readJSONBounded(bytes.NewReader(prior), 4096, &old); e != nil {
			return e
		}
		if !sameEvent(old.Body.Proof, b.Proof) {
			return fmt.Errorf("conflicting account mailbox receipt")
		}
		return tx.Commit()
	}
	raw, e := eventBytes("", r)
	if e != nil {
		return e
	}
	_, e = tx.Exec("UPDATE account_mail SET packet=?,receipt=? WHERE recipient=? AND sender=? AND id=?", []byte{}, raw, b.Recipient, b.Sender, b.ID)
	if e != nil {
		return e
	}
	return tx.Commit()
}
func serveAccountMailbox(h host.Host, s *mailboxStore, allow map[peer.ID]bool) error {
	if h.ID() != s.owner || len(allow) == 0 {
		return fmt.Errorf("account mailbox ACL invalid")
	}
	if e := s.initAccountMail(); e != nil {
		return e
	}
	slots := make(chan struct{}, 8)
	h.SetStreamHandler(accountMailboxProtocol, func(st network.Stream) {
		defer st.Close()
		id := st.Conn().RemotePeer()
		if !allow[id] {
			st.Reset()
			return
		}
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			st.Reset()
			return
		}
		st.SetDeadline(time.Now().Add(10 * time.Second))
		var req accountMailboxRequest
		if e := readJSONBounded(st, 98304, &req); e != nil {
			st.Reset()
			return
		}
		var out accountMailboxResponse
		var e error
		now := time.Now()
		if req.Op != "directory" && req.Directory != nil {
			st.Reset()
			return
		}
		switch req.Op {
		case "directory":
			if req.Directory == nil || len(req.Packet) != 0 || req.After != 0 || req.Receipt != nil {
				st.Reset()
				return
			}
			var v accountDirectoryResponse
			v, e = s.directoryRequest(id, allow, *req.Directory, now)
			if e == nil {
				out.Directory = &v
			}
		case "put":
			if req.After != 0 || req.Receipt != nil {
				st.Reset()
				return
			}
			out.Receipt, e = s.putAccountMail(id, req.Packet, allow, now)
		case "fetch":
			if len(req.Packet) != 0 || req.Receipt != nil {
				st.Reset()
				return
			}
			out.Items, e = s.fetchAccountMail(id, req.After, now)
		case "ack":
			if len(req.Packet) != 0 || req.After != 0 || req.Receipt == nil {
				st.Reset()
				return
			}
			e = s.ackAccountMail(id, *req.Receipt, now)
		default:
			st.Reset()
			return
		}
		out.OK = e == nil
		if e = writeJSONFrame(st, out); e != nil {
			st.Reset()
		}
	})
	return nil
}
func accountMailboxCall(ctx context.Context, h host.Host, route mailboxRoute, req accountMailboxRequest) (accountMailboxResponse, error) {
	var out accountMailboxResponse
	a, e := ma.NewMultiaddr(route.address)
	if e != nil || !mailboxScope(a) {
		return out, fmt.Errorf("invalid explicit account mailbox route")
	}
	to, e := peer.AddrInfoFromP2pAddr(a)
	if e != nil || to.ID != route.id || to.ID == h.ID() {
		return out, fmt.Errorf("account mailbox identity mismatch")
	}
	if e = h.Connect(ctx, *to); e != nil {
		return out, e
	}
	st, e := h.NewStream(ctx, to.ID, accountMailboxProtocol)
	if e != nil {
		return out, e
	}
	defer st.Close()
	deadline := time.Now().Add(10 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	st.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { st.Reset() })
	defer stop()
	if e = writeJSONFrame(st, req); e != nil {
		return out, e
	}
	if e = readJSONBounded(st, 393216, &out); e != nil {
		return out, e
	}
	if !out.OK {
		return out, fmt.Errorf("account mailbox rejected request")
	}
	return out, nil
}
