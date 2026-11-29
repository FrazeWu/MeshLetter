package main

import (
	"bytes"
	"context"
	"crypto/subtle"
	"database/sql"
	"fmt"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"time"
)

const fileProtocol protocol.ID = "/p2pchat/file/1.0.0"

type fileReceiptBody struct {
	Version   int    `json:"version"`
	ID        string `json:"id"`
	Sender    string `json:"sender"`
	Recipient string `json:"recipient"`
	Hash      string `json:"hash"`
	Size      int64  `json:"size"`
	Received  int64  `json:"received"`
}
type fileReceipt = signedEvent[fileReceiptBody]
type fileRequest struct {
	Op      string       `json:"op"`
	ID      string       `json:"id"`
	Token   string       `json:"token"`
	Index   int          `json:"index,omitempty"`
	Receipt *fileReceipt `json:"receipt,omitempty"`
}
type fileResponse struct {
	OK   bool   `json:"ok"`
	Data []byte `json:"data,omitempty"`
}

func (c *chatProfile) serveFiles(h host.Host) error {
	if e := c.initFiles(); e != nil {
		return e
	}
	slots := make(chan struct{}, 4)
	h.SetStreamHandler(fileProtocol, func(s network.Stream) {
		defer s.Close()
		if !c.handlers.enter() {
			s.Reset()
			return
		}
		defer c.handlers.leave()
		from := s.Conn().RemotePeer()
		if !c.allowed(from) {
			s.Reset()
			return
		}
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			s.Reset()
			return
		}
		s.SetDeadline(time.Now().Add(10 * time.Second))
		var r fileRequest
		var out fileResponse
		if e := readJSONBounded(s, 4096, &r); e != nil {
			s.Reset()
			return
		}
		if data, e := c.handleFileRequest(from, r, time.Now()); e == nil {
			out.OK = true
			out.Data = data
		}
		if e := writeJSONFrame(s, out); e != nil {
			s.Reset()
		}
	})
	return nil
}
func (c *chatProfile) handleFileRequest(from peer.ID, r fileRequest, now time.Time) ([]byte, error) {
	token, e := decode32(r.Token)
	if e != nil {
		return nil, e
	}
	defer clear(token)
	var state, hash, tokenHash string
	var issued, expires, size int64
	tx, e := c.store.db.Begin()
	if e != nil {
		return nil, e
	}
	defer tx.Rollback()
	if e = tx.QueryRow("SELECT state,hash,token_hash,issued,expires,size FROM files WHERE id=? AND peer=? AND direction='outgoing'", r.ID, from.String()).Scan(&state, &hash, &tokenHash, &issued, &expires, &size); e != nil {
		return nil, e
	}
	if state == "cancelled" || now.UnixMilli() >= expires || subtle.ConstantTimeCompare([]byte(tokenHash), []byte(digest64(token))) != 1 {
		return nil, fmt.Errorf("file not authorized")
	}
	// Recheck revocation without acquiring another DB write lock.
	denied, e := policyDenies(c.root, from, &issued)
	if e != nil || denied {
		return nil, fmt.Errorf("file blocked")
	}
	switch r.Op {
	case "chunk":
		if r.Receipt != nil || r.Index < 0 || r.Index >= int((size+fileChunkSize-1)/fileChunkSize) {
			return nil, fmt.Errorf("invalid chunk")
		}
		var data []byte
		if e = tx.QueryRow("SELECT data FROM file_chunks WHERE id=? AND idx=?", r.ID, r.Index).Scan(&data); e != nil {
			return nil, e
		}
		return data, tx.Commit()
	case "complete":
		if r.Receipt == nil || r.Index != 0 {
			return nil, fmt.Errorf("missing receipt")
		}
		b := r.Receipt.Body
		if b.Version != 1 || b.ID != r.ID || b.Sender != c.account.Peer || b.Recipient != from.String() || b.Hash != hash || b.Size != size || b.Received < issued-5000 || b.Received >= expires || b.Received > now.UnixMilli()+5000 {
			return nil, fmt.Errorf("file receipt mismatch")
		}
		if e = verifyEvent(*r.Receipt, fileReceiptDomain, from); e != nil {
			return nil, e
		}
		raw, e := eventBytes("", *r.Receipt)
		if e != nil {
			return nil, e
		}
		if state == "delivered" {
			var old []byte
			if e = tx.QueryRow("SELECT receipt FROM files WHERE id=?", r.ID).Scan(&old); e != nil {
				return nil, e
			}
			if len(old) == 0 {
				if _, e = tx.Exec("UPDATE files SET receipt=? WHERE id=?", raw, r.ID); e != nil {
					return nil, e
				}
				return nil, tx.Commit()
			}
			if !bytes.Equal(old, raw) {
				return nil, fmt.Errorf("conflicting completion receipt")
			}
			return nil, tx.Commit()
		}
		if _, e = tx.Exec("UPDATE files SET state='delivered',receipt=? WHERE id=?", raw, r.ID); e != nil {
			return nil, e
		}
		return nil, tx.Commit()
	}
	return nil, fmt.Errorf("unknown file operation")
}
func fileCall(ctx context.Context, h host.Host, to peer.ID, r fileRequest) (fileResponse, error) {
	var out fileResponse
	s, e := h.NewStream(network.WithAllowLimitedConn(ctx, "p2pchat-file"), to, fileProtocol)
	if e != nil {
		return out, e
	}
	defer s.Close()
	deadline := time.Now().Add(10 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	s.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { s.Reset() })
	defer stop()
	if e = writeJSONFrame(s, r); e != nil {
		return out, e
	}
	if e = readJSONBounded(s, 100000, &out); e != nil {
		return out, e
	}
	if !out.OK {
		return out, fmt.Errorf("file request rejected")
	}
	return out, nil
}

type fileWork struct{ id, from, message, state string }

func (c *chatProfile) fileTick(ctx context.Context, h host.Host) error {
	rows, e := c.store.db.Query("SELECT id,peer,message,state FROM files WHERE direction='incoming' AND state IN ('accepted','received') AND expires>? ORDER BY id LIMIT 16", time.Now().UnixMilli())
	if e != nil {
		return e
	}
	var work []fileWork
	for rows.Next() {
		var w fileWork
		if e = rows.Scan(&w.id, &w.from, &w.message, &w.state); e != nil {
			rows.Close()
			return e
		}
		work = append(work, w)
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return e
	}
	for _, w := range work {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		from, e := peer.Decode(w.from)
		if e != nil || (h.Network().Connectedness(from) != network.Connected && h.Network().Connectedness(from) != network.Limited) {
			continue
		}
		m, e := c.incomingOffer(from, w.message, time.Now())
		if e != nil || m.ID != w.id {
			continue
		}
		if w.state == "accepted" {
			fetched := 0
			for i := 0; i < m.count(); i++ {
				if fetched >= 4 {
					break
				}
				var have int
				if e = c.store.db.QueryRow("SELECT EXISTS(SELECT 1 FROM file_chunks WHERE id=? AND idx=?)", m.ID, i).Scan(&have); e != nil {
					return e
				}
				if have != 0 {
					continue
				}
				attempt, cancel := context.WithTimeout(ctx, 3*time.Second)
				resp, e := fileCall(attempt, h, from, fileRequest{Op: "chunk", ID: m.ID, Token: m.Token, Index: i})
				cancel()
				if e != nil {
					break
				}
				plain, e := decryptChunk(m, i, resp.Data)
				if e != nil {
					break
				}
				clear(plain)
				tx, e := c.store.db.Begin()
				if e != nil {
					return e
				}
				var state string
				e = tx.QueryRow("SELECT state FROM files WHERE id=?", m.ID).Scan(&state)
				if e != nil || state != "accepted" {
					tx.Rollback()
					break
				}
				_, e = tx.Exec("INSERT OR IGNORE INTO file_chunks VALUES(?,?,?)", m.ID, i, resp.Data)
				if e != nil {
					tx.Rollback()
					return e
				}
				if e = tx.Commit(); e != nil {
					return e
				}
				fetched++
			}
			var n int
			if e = c.store.db.QueryRow("SELECT count(*) FROM file_chunks WHERE id=?", m.ID).Scan(&n); e != nil {
				return e
			}
			if n != m.count() {
				continue
			}
			if e = c.verifyFile(m, nil); e != nil {
				return e
			}
			now := time.Now()
			if now.UnixMilli() >= m.Expires {
				continue
			}
			receipt, e := signEvent(c.keys.Identity, fileReceiptDomain, fileReceiptBody{1, m.ID, m.Sender, m.Recipient, m.Hash, m.Size, now.UnixMilli()})
			if e != nil {
				return e
			}
			raw, e := eventBytes("", receipt)
			if e != nil {
				return e
			}
			result, e := c.store.db.Exec("UPDATE files SET state='received',receipt=? WHERE id=? AND state='accepted'", raw, m.ID)
			if e != nil {
				return e
			}
			updated, e := result.RowsAffected()
			if e != nil {
				return e
			}
			if updated != 1 {
				continue
			}
		}
		var raw []byte
		if e = c.store.db.QueryRow("SELECT receipt FROM files WHERE id=? AND state='received'", m.ID).Scan(&raw); e == sql.ErrNoRows {
			continue
		} else if e != nil {
			return e
		}
		var r fileReceipt
		if e = readJSONBounded(bytes.NewReader(raw), 2048, &r); e != nil {
			return e
		}
		attempt, cancel := context.WithTimeout(ctx, 3*time.Second)
		_, e = fileCall(attempt, h, from, fileRequest{Op: "complete", ID: m.ID, Token: m.Token, Receipt: &r})
		cancel()
		if e == nil {
			if _, e = c.store.db.Exec("UPDATE files SET state='confirmed' WHERE id=? AND state='received'", m.ID); e != nil {
				return e
			}
		}
	}
	return nil
}
func (c *chatProfile) cancelFile(from peer.ID, id string) error {
	if e := c.initFiles(); e != nil {
		return e
	}
	tx, e := c.store.db.Begin()
	if e != nil {
		return e
	}
	defer tx.Rollback()
	result, e := tx.Exec("UPDATE files SET state='cancelled' WHERE id=? AND peer=? AND state IN ('offered','accepted')", id, from.String())
	if e != nil {
		return e
	}
	n, e := result.RowsAffected()
	if e != nil {
		return e
	}
	if n != 1 {
		return fmt.Errorf("file cannot be cancelled")
	}
	if _, e = tx.Exec("DELETE FROM file_chunks WHERE id=?", id); e != nil {
		return e
	}
	return tx.Commit()
}
