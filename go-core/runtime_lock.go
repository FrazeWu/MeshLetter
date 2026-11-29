package main

import (
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
)

// A dedicated database transaction reserves the network identity across processes.
// SQLite releases the lock even when the node crashes; normal CLI access uses a separate database.
func lockRuntime(root string) (func(), error) {
	path := filepath.Join(root, "go-runtime-lock.db")
	st, e := os.Lstat(path)
	if e == nil && (!st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0) {
		return nil, fmt.Errorf("unsafe runtime lock")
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
	u := url.URL{Scheme: "file", Path: path, RawQuery: "_pragma=busy_timeout(100)&_txlock=immediate"}
	db, e := sql.Open("sqlite", u.String())
	if e != nil {
		return nil, e
	}
	tx, e := db.Begin()
	if e != nil {
		db.Close()
		return nil, fmt.Errorf("cannot reserve profile network runtime: %w", e)
	}
	return func() { tx.Rollback(); db.Close() }, nil
}
