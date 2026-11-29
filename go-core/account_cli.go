package main

import (
	"bytes"
	"database/sql"
	"fmt"
	"os"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
)

func readAccountBundle(path string) (accountBundle, error) {
	var b accountBundle
	f, e := os.Open(path)
	if e != nil {
		return b, e
	}
	defer f.Close()
	e = readJSONBounded(f, 40960, &b)
	return b, e
}
func (c *chatProfile) accountContacts() ([]contactSummary, error) {
	tx, e := c.store.db.Begin()
	if e != nil {
		return nil, e
	}
	defer tx.Rollback()
	root, e := accountRootTx(tx)
	if e != nil {
		return nil, e
	}
	rows, e := tx.Query("SELECT friend FROM account_links UNION SELECT DISTINCT friend FROM account_archive ORDER BY friend")
	if e != nil {
		return nil, e
	}
	var ids []string
	for rows.Next() {
		var id string
		if e = rows.Scan(&id); e != nil {
			rows.Close()
			return nil, e
		}
		ids = append(ids, id)
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return nil, e
	}
	out := make([]contactSummary, 0, len(ids))
	now := time.Now()
	local, e := accountRegistryTx(tx, root)
	if e != nil {
		return nil, e
	}
	active := activeDevice(local, root, c.store.owner, now) == nil
	for _, s := range ids {
		id, e := peer.Decode(s)
		if e != nil {
			return nil, e
		}
		l, e := accountLinkTx(tx, root, id, now, false)
		if e == sql.ErrNoRows {
			out = append(out, contactSummary{s, "archived_only", 0})
			continue
		}
		if e != nil {
			return nil, e
		}
		status := "active"
		if !active || c.accountFriendAllowed(tx, root, id, nil, now) != nil {
			status = "blocked_or_invalid"
		}
		r, e := accountRegistryTx(tx, id)
		if e != nil {
			return nil, e
		}
		t := now.UnixMilli()
		if verifyRegistry(r, id, &t) != nil {
			status = "expired"
		}
		out = append(out, contactSummary{s, status, min(l.Own.Body.Expires, l.Remote.Body.Expires)})
	}
	return out, tx.Commit()
}
func (c *chatProfile) accountModeState() (any, error) {
	root, e := c.accountRoot()
	if e != nil {
		return nil, e
	}
	if root == "" {
		target, e := c.pendingJoinRoot()
		if e != nil {
			return nil, e
		}
		return map[string]any{"Enabled": false, "AuthorityOnly": c.authorityOnly(), "JoinRoot": target.String()}, nil
	}
	tx, e := c.store.db.Begin()
	if e != nil {
		return nil, e
	}
	defer tx.Rollback()
	r, e := accountRegistryTx(tx, root)
	if e != nil {
		return nil, e
	}
	count := 0
	for _, g := range r.Body.Devices {
		if g.Revoked == nil {
			count++
		}
	}
	return map[string]any{"Enabled": true, "Account": root.String(), "Device": c.account.Peer, "Sequence": r.Body.Sequence, "Active": activeDevice(r, root, c.store.owner, time.Now()) == nil, "Expires": r.Body.Expires, "ManagedAuthority": c.hasManagedAuthority(), "DeviceCount": count, "AuthorityWarning": c.managedAuthorityError}, tx.Commit()
}
func (c *chatProfile) accountCommand(cmd, account, friend, file, ownFile string) (any, error) {
	now := time.Now()
	switch cmd {
	case "account-resync":
		if root, e := c.accountRoot(); e != nil || root == "" {
			return nil, fmt.Errorf("account mode required")
		}
		return true, c.resetAccountConfigSync()
	case "account-mode":
		return c.accountModeState()
	case "account-enable":
		a, e := peer.Decode(account)
		if e != nil {
			return nil, e
		}
		if e = c.enableAccountChat(a, now); e != nil {
			return nil, e
		}
		return c.accountModeState()
	case "account-grant":
		f, e := peer.Decode(friend)
		if e != nil {
			return nil, e
		}
		return c.makeAccountBundle(f, now)
	case "account-import":
		f, e := peer.Decode(friend)
		if e != nil {
			return nil, e
		}
		own, e := readAccountBundle(ownFile)
		if e != nil {
			return nil, e
		}
		remote, e := readAccountBundle(file)
		if e != nil {
			return nil, e
		}
		if e = c.importAccountLink(f, own, remote, now); e != nil {
			return nil, e
		}
		return true, nil
	case "account-registry":
		a, e := peer.Decode(account)
		if e != nil {
			return nil, e
		}
		local, e := c.accountRoot()
		if e != nil {
			return nil, e
		}
		if local == "" {
			return nil, fmt.Errorf("account mode not enabled")
		}
		f, e := os.Open(file)
		if e != nil {
			return nil, e
		}
		defer f.Close()
		var r signedEvent[registryBody]
		if e = readJSONBounded(f, 32768, &r); e != nil {
			return nil, e
		}
		if e = c.updateAccountRegistry(a, r, now); e != nil {
			return nil, e
		}
		return c.accountModeState()
	case "account-registry-export":
		a, e := peer.Decode(account)
		if e != nil {
			return nil, e
		}
		tx, e := c.store.db.Begin()
		if e != nil {
			return nil, e
		}
		defer tx.Rollback()
		if _, e = accountRootTx(tx); e != nil {
			return nil, e
		}
		r, e := accountRegistryTx(tx, a)
		if e != nil {
			return nil, e
		}
		return r, tx.Commit()
	}
	return nil, fmt.Errorf("unknown account command")
}
func (c *chatProfile) accountCurrentRegistry(root peer.ID) (*signedEvent[registryBody], error) {
	local, e := c.accountRoot()
	if e != nil {
		return nil, e
	}
	if local == "" || local != root {
		return readRegistry(c.root, root, "device")
	}
	tx, e := c.store.db.Begin()
	if e != nil {
		return nil, e
	}
	defer tx.Rollback()
	r, e := accountRegistryTx(tx, root)
	if e != nil {
		return nil, e
	}
	return &r, tx.Commit()
}
func (c *chatProfile) legacyEmpty(tx *sql.Tx) error {
	for _, table := range []string{"inbox", "pending", "contacts", "legacy_archive", "legacy_files", "files"} {
		var n int
		if e := tx.QueryRow("SELECT count(*) FROM sqlite_master WHERE type='table' AND name=?", table).Scan(&n); e != nil {
			return e
		}
		if n == 0 {
			continue
		}
		if e := tx.QueryRow("SELECT count(*) FROM " + table).Scan(&n); e != nil {
			return e
		}
		if n > 0 {
			return fmt.Errorf("account mode requires a fresh independent device; existing legacy chat data retained")
		}
	}
	return nil
}
func (c *chatProfile) accountLocalPolicy(id peer.ID, state string, now time.Time) (friendRule, error) {
	var out friendRule
	tx, e := c.store.db.Begin()
	if e != nil {
		return out, e
	}
	defer tx.Rollback()
	root, e := accountRootTx(tx)
	if e != nil {
		return out, e
	}
	if _, e = accountLinkTx(tx, root, id, now, false); e != nil {
		return out, e
	}
	var old friendRule
	var raw []byte
	e = tx.QueryRow("SELECT record FROM account_policy WHERE friend=?", id.String()).Scan(&raw)
	if e == nil {
		if e = readJSONBounded(bytes.NewReader(raw), 512, &old); e != nil {
			return out, e
		}
		if !validRule(old.State) || old.SinceMS < 0 {
			return out, fmt.Errorf("invalid account policy")
		}
	} else if e != sql.ErrNoRows {
		return out, e
	}
	out = friendRule{State: state, SinceMS: now.UnixMilli()}
	if state == "reopened" {
		if old.State == "" || old.State == "reopened" {
			return out, fmt.Errorf("no previous block")
		}
		out.SinceMS = old.SinceMS
	} else if old.SinceMS > out.SinceMS {
		out.SinceMS = old.SinceMS
	}
	b, e := eventBytes("", out)
	if e != nil {
		return out, e
	}
	if _, e = tx.Exec("INSERT INTO account_policy VALUES(?,?) ON CONFLICT(friend) DO UPDATE SET record=excluded.record", id.String(), b); e != nil {
		return out, e
	}
	return out, tx.Commit()
}
