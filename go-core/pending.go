package main

import (
	"bytes"
	"database/sql"
	"fmt"
	"github.com/google/uuid"
	"github.com/libp2p/go-libp2p/core/peer"
	"time"
)

func initPending(db *sql.DB) error {
	_, e := db.Exec("CREATE TABLE IF NOT EXISTS pending(id TEXT PRIMARY KEY,recipient TEXT NOT NULL,packet BLOB NOT NULL,created INTEGER NOT NULL,delivered INTEGER,attempts INTEGER NOT NULL DEFAULT 0,next_attempt INTEGER NOT NULL); CREATE TABLE IF NOT EXISTS outgoing_preview(id TEXT PRIMARY KEY, sealed BLOB NOT NULL)")
	return e
}

// packet must already be encrypted by the caller.
func (s *messageStore) queuePending(id uuid.UUID, to peer.ID, packet []byte, now time.Time) error {
	return s.queueWithPreview(id, to, packet, nil, now)
}

func (s *messageStore) queueWithPreview(id uuid.UUID, to peer.ID, packet, preview []byte, now time.Time, extra ...func(*sql.Tx) error) error {
	if len(preview) > 8192 {
		return fmt.Errorf("preview too large")
	}
	if to.Validate() != nil || to == s.owner || id.Version() != 4 || len(packet) == 0 || len(packet) > 16384 {
		return fmt.Errorf("invalid pending message")
	}
	if e := initPending(s.db); e != nil {
		return e
	}
	tx, e := s.db.Begin()
	if e != nil {
		return e
	}
	defer tx.Rollback()
	var recipient string
	var old []byte
	e = tx.QueryRow("SELECT recipient,packet FROM pending WHERE id=?", id.String()).Scan(&recipient, &old)
	if e == nil {
		if recipient != to.String() || !bytes.Equal(old, packet) {
			return fmt.Errorf("message conflict")
		}
		return tx.Commit()
	}
	if e != sql.ErrNoRows {
		return e
	}
	var n, used int64
	if e = tx.QueryRow("SELECT count(*),coalesce(sum(length(packet)),0) FROM pending").Scan(&n, &used); e != nil {
		return e
	}
	if n >= 1024 || used+int64(len(packet)) > 12*1024*1024 {
		return fmt.Errorf("queue full")
	}
	_, e = tx.Exec("INSERT INTO pending(id,recipient,packet,created,next_attempt) VALUES(?,?,?,?,?)", id.String(), to.String(), packet, now.UnixMilli(), now.UnixMilli())
	if e != nil {
		return e
	}
	if preview != nil {
		if _, e = tx.Exec("INSERT INTO outgoing_preview(id,sealed) VALUES(?,?)", id.String(), preview); e != nil {
			return e
		}
	}
	for _, fn := range extra {
		if e = fn(tx); e != nil {
			return e
		}
	}
	return tx.Commit()
}

type pendingMessage struct {
	ID       string
	Packet   []byte
	Attempts int
}

func (s *messageStore) duePending(to peer.ID, now time.Time) ([]pendingMessage, error) {
	if e := initPending(s.db); e != nil {
		return nil, e
	}
	rows, e := s.db.Query("SELECT id,packet,attempts FROM pending WHERE recipient=? AND delivered IS NULL AND next_attempt<=? ORDER BY created,id LIMIT 32", to.String(), now.UnixMilli())
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	var out []pendingMessage
	for rows.Next() {
		var p pendingMessage
		if e = rows.Scan(&p.ID, &p.Packet, &p.Attempts); e != nil {
			return nil, e
		}
		out = append(out, p)
	}
	return out, rows.Err()
}
func (s *messageStore) markPending(id uuid.UUID, to peer.ID, delivered bool, now time.Time) error {
	if e := initPending(s.db); e != nil {
		return e
	}
	var r sql.Result
	var e error
	if delivered {
		r, e = s.db.Exec("UPDATE pending SET delivered=? WHERE id=? AND recipient=? AND delivered IS NULL", now.UnixMilli(), id.String(), to.String())
	} else {
		r, e = s.db.Exec("UPDATE pending SET attempts=attempts+1,next_attempt=?+1000*(1 << min(attempts,8)) WHERE id=? AND recipient=? AND delivered IS NULL", now.UnixMilli(), id.String(), to.String())
	}
	if e != nil {
		return e
	}
	n, e := r.RowsAffected()
	if e != nil {
		return e
	}
	if n != 1 {
		return fmt.Errorf("pending message not found")
	}
	return nil
}
