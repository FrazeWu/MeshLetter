package main

import (
	"database/sql"
	"fmt"

	"github.com/libp2p/go-libp2p/core/peer"
	"net/url"
	"os"
	"path/filepath"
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
	if _, e = tx.Exec("CREATE TABLE IF NOT EXISTS meta(singleton INTEGER PRIMARY KEY CHECK(singleton=1),owner TEXT NOT NULL);"); e != nil {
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
