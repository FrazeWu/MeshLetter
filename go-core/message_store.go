package main

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"fmt"
	"github.com/google/uuid"
	"github.com/libp2p/go-libp2p/core/peer"
	"net/url"
	"os"
	"path/filepath"
	"time"
)

type messageStore struct {
	db    *sql.DB
	owner peer.ID
}

func openMessageStore(root string, owner peer.ID) (*messageStore, error) {
	if e := owner.Validate(); e != nil {
		return nil, e
	}
	st, e := os.Lstat(root)
	if e != nil {
		return nil, e
	}
	if !st.IsDir() || st.Mode().Perm()&0077 != 0 {
		return nil, fmt.Errorf("unsafe root")
	}
	path := filepath.Join(root, "go-inbox-v1.db")
	st, e = os.Lstat(path)
	if e == nil && (!st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0) {
		return nil, fmt.Errorf("unsafe database")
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
	if _, e = tx.Exec("CREATE TABLE IF NOT EXISTS meta(singleton INTEGER PRIMARY KEY CHECK(singleton=1),owner TEXT NOT NULL); CREATE TABLE IF NOT EXISTS inbox(sender TEXT NOT NULL,id TEXT NOT NULL,hash BLOB NOT NULL,packet BLOB NOT NULL,received INTEGER NOT NULL,PRIMARY KEY(sender,id)); CREATE TABLE IF NOT EXISTS legacy_archive(peer TEXT NOT NULL,id TEXT NOT NULL,direction TEXT NOT NULL,ts INTEGER NOT NULL,status TEXT NOT NULL,sealed BLOB NOT NULL,hash BLOB NOT NULL,PRIMARY KEY(peer,id,direction));"); e != nil {
		return nil, e
	}
	if _, e = tx.Exec("INSERT OR IGNORE INTO meta VALUES(1,?)", owner.String()); e != nil {
		return nil, e
	}
	var bound string
	if e = tx.QueryRow("SELECT owner FROM meta WHERE singleton=1").Scan(&bound); e != nil {
		return nil, e
	}
	if bound != owner.String() {
		return nil, fmt.Errorf("owner mismatch")
	}
	if e = tx.Commit(); e != nil {
		return nil, e
	}
	ok = true
	return &messageStore{db, owner}, nil
}

// Only authenticated, verified encrypted packets may be passed here.
func (s *messageStore) put(sender peer.ID, id uuid.UUID, packet []byte, now time.Time) (bool, error) {
	if e := sender.Validate(); e != nil {
		return false, e
	}
	if id.Version() != 4 || sender == s.owner || len(packet) == 0 || len(packet) > 65536 || now.UnixMilli() < 0 {
		return false, fmt.Errorf("invalid packet")
	}
	h := sha256.Sum256(packet)
	tx, e := s.db.Begin()
	if e != nil {
		return false, e
	}
	defer tx.Rollback()
	var previous []byte
	e = tx.QueryRow("SELECT hash FROM inbox WHERE sender=? AND id=? UNION ALL SELECT hash FROM legacy_archive WHERE peer=? AND id=? AND direction='incoming' LIMIT 1", sender.String(), id.String(), sender.String(), id.String()).Scan(&previous)
	if e == nil {
		if !bytes.Equal(previous, h[:]) {
			return false, fmt.Errorf("message ID conflict")
		}
		return false, tx.Commit()
	}
	if e != sql.ErrNoRows {
		return false, e
	}
	var n, used int64
	if e = tx.QueryRow("SELECT count(*),coalesce(sum(length(packet)),0) FROM inbox").Scan(&n, &used); e != nil {
		return false, e
	}
	if n >= 1024 || used+int64(len(packet)) > 12*1024*1024 {
		return false, fmt.Errorf("inbox quota")
	}
	if _, e = tx.Exec("INSERT INTO inbox VALUES(?,?,?,?,?)", sender.String(), id.String(), h[:], packet, now.UnixMilli()); e != nil {
		return false, e
	}
	return true, tx.Commit()
}
