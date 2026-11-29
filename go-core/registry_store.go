package main

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"fmt"
	"github.com/libp2p/go-libp2p/core/peer"
	"io"
	_ "modernc.org/sqlite"
	"net/url"
	"os"
	"path/filepath"
	"time"
)

func storeRegistry(root string, account peer.ID, role string, next signedEvent[registryBody], now time.Time) error {
	if role != "root" && role != "device" {
		return fmt.Errorf("invalid role")
	}
	st, e := os.Lstat(root)
	if e != nil {
		return e
	}
	if !st.IsDir() || st.Mode().Perm()&0077 != 0 {
		return fmt.Errorf("unsafe root")
	}
	path := filepath.Join(root, "device-registry-v1.db")
	st, e = os.Lstat(path)
	if e == nil && (!st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0) {
		return fmt.Errorf("unsafe registry file")
	}
	if e != nil && !os.IsNotExist(e) {
		return e
	}
	f, e := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	u := url.URL{Scheme: "file", Path: path, RawQuery: "_pragma=busy_timeout(3000)&_pragma=journal_mode(DELETE)&_pragma=synchronous(FULL)&_txlock=immediate"}
	db, e := sql.Open("sqlite", u.String())
	if e != nil {
		return e
	}
	defer db.Close()
	tx, e := db.Begin()
	if e != nil {
		return e
	}
	defer tx.Rollback()
	if _, e = tx.Exec("CREATE TABLE IF NOT EXISTS registry(singleton INTEGER PRIMARY KEY CHECK(singleton=1),account TEXT NOT NULL,role TEXT NOT NULL,record TEXT)"); e != nil {
		return e
	}
	if _, e = tx.Exec("INSERT OR IGNORE INTO registry(singleton,account,role) VALUES(1,?,?)", account.String(), role); e != nil {
		return e
	}
	var bound, storedRole string
	var raw sql.NullString
	if e = tx.QueryRow("SELECT account,role,record FROM registry WHERE singleton=1").Scan(&bound, &storedRole, &raw); e != nil {
		return e
	}
	if bound != account.String() || storedRole != role {
		return fmt.Errorf("registry binding mismatch")
	}
	var old *signedEvent[registryBody]
	if raw.Valid {
		if len(raw.String) > 32768 {
			return fmt.Errorf("registry too large")
		}
		var v signedEvent[registryBody]
		d := json.NewDecoder(bytes.NewBufferString(raw.String))
		d.DisallowUnknownFields()
		if e = d.Decode(&v); e != nil {
			return e
		}
		if d.Decode(new(any)) != io.EOF {
			return fmt.Errorf("trailing data")
		}
		old = &v
	}
	if e = advanceRegistry(account, old, next, now); e != nil {
		return e
	}
	b, e := eventBytes("", next)
	if e != nil {
		return e
	}
	if _, e = tx.Exec("UPDATE registry SET record=? WHERE singleton=1", string(b)); e != nil {
		return e
	}
	return tx.Commit()
}
