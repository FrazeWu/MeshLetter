package main

import (
	"database/sql"
	"fmt"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
)

type accountFriendConfig struct {
	Link     accountLink               `json:"link"`
	Registry signedEvent[registryBody] `json:"registry"`
}

func (c *chatProfile) acceptFriendConfig(tx *sql.Tx, local peer.ID, v accountFriendConfig, now time.Time) error {
	friend, e := peer.Decode(v.Link.Own.Body.Friend)
	if e != nil || friend == local {
		return fmt.Errorf("invalid synced friend")
	}
	if e = verifyAccountGrant(v.Link.Own, local, friend, now, true); e != nil {
		return e
	}
	if e = verifyAccountGrant(v.Link.Remote, friend, local, now, true); e != nil {
		return e
	}
	if e = acceptAccountRegistry(tx, friend, v.Registry, now, true); e != nil {
		return e
	}
	// Local block rules are never changed by sibling synchronization.
	old, e := accountLinkTx(tx, local, friend, now, false)
	choose := func(old, next accountGrant) (accountGrant, error) {
		if next.Body.Issued < old.Body.Issued {
			return old, nil
		}
		if next.Body.Issued == old.Body.Issued && !sameEvent(old, next) {
			return old, fmt.Errorf("conflicting friend grant")
		}
		return next, nil
	}
	link := v.Link
	if e == nil {
		if link.Own, e = choose(old.Own, link.Own); e != nil {
			return e
		}
		if link.Remote, e = choose(old.Remote, link.Remote); e != nil {
			return e
		}
	} else if e == sql.ErrNoRows {
		var n int
		if e = tx.QueryRow("SELECT count(*) FROM account_links").Scan(&n); e != nil {
			return e
		}
		if n >= 128 {
			return fmt.Errorf("account friend quota")
		}
	} else {
		return e
	}
	raw, e := eventBytes("", link)
	if e != nil {
		return e
	}
	_, e = tx.Exec("INSERT INTO account_links VALUES(?,?) ON CONFLICT(friend) DO UPDATE SET record=excluded.record", friend.String(), raw)
	return e
}

func (c *chatProfile) accountConfigsFor(id peer.ID) (accountExchange, []accountFriendConfig, error) {
	return c.accountConfigsForRoute(id, nil)
}
func (c *chatProfile) accountConfigsForRoute(id peer.ID, route *mailboxRoute) (accountExchange, []accountFriendConfig, error) {
	tx, e := c.store.db.Begin()
	if e != nil {
		return accountExchange{}, nil, e
	}
	defer tx.Rollback()
	local, e := accountRootTx(tx)
	if e != nil {
		return accountExchange{}, nil, e
	}
	x, e := c.makeExchange(tx, local)
	if e != nil {
		return x, nil, e
	}
	now := time.Now()
	if e = activeDevice(x.Registry, local, c.store.owner, now); e != nil {
		return x, nil, e
	}
	if id == c.store.owner {
		return x, nil, fmt.Errorf("self sync")
	}
	if e = activeDevice(x.Registry, local, id, now); e != nil {
		return x, nil, e
	}
	query := "SELECT friend FROM account_links ORDER BY friend"
	var args []any
	if route != nil {
		query = "SELECT l.friend FROM account_links l LEFT JOIN account_sibling_attempts a ON a.object='c:'||l.friend AND a.device=? AND a.mailbox=? WHERE coalesce(a.attempted,0)<=? ORDER BY coalesce(a.attempted,0),l.friend"
		args = []any{id.String(), route.id.String(), now.Add(-2 * time.Second).UnixMilli()}
	}
	rows, e := tx.Query(query, args...)
	if e != nil {
		return x, nil, e
	}
	var ids []string
	for rows.Next() {
		var v string
		if e = rows.Scan(&v); e != nil {
			rows.Close()
			return x, nil, e
		}
		ids = append(ids, v)
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return x, nil, e
	}
	out := make([]accountFriendConfig, 0, 4)
	for _, v := range ids {
		friend, e := peer.Decode(v)
		if e != nil {
			return x, nil, e
		}
		if c.accountFriendAllowed(tx, local, friend, nil, now) != nil {
			continue
		}
		l, e := accountLinkTx(tx, local, friend, now, true)
		if e != nil {
			return x, nil, e
		}
		r, e := accountRegistryTx(tx, friend)
		if e != nil {
			return x, nil, e
		}
		ts := now.UnixMilli()
		if verifyRegistry(r, friend, &ts) != nil {
			continue
		}
		cfg := accountFriendConfig{l, r}
		raw, e := eventBytes("", cfg)
		if e != nil {
			return x, nil, e
		}
		var prev string
		e = tx.QueryRow("SELECT digest FROM account_config_sync WHERE device=? AND friend=?", id.String(), v).Scan(&prev)
		if e != nil && e != sql.ErrNoRows {
			return x, nil, e
		}
		if prev == digest64(raw) {
			continue
		}
		out = append(out, cfg)
		if len(out) == 4 {
			break
		}
	}
	return x, out, tx.Commit()
}

func (c *chatProfile) markAccountConfigs(id peer.ID, configs []accountFriendConfig) error {
	tx, e := c.store.db.Begin()
	if e != nil {
		return e
	}
	defer tx.Rollback()
	local, e := accountRootTx(tx)
	if e != nil {
		return e
	}
	r, e := accountRegistryTx(tx, local)
	if e != nil {
		return e
	}
	if e = activeDevice(r, local, id, time.Now()); e != nil {
		return e
	}
	for _, cfg := range configs {
		raw, e := eventBytes("", cfg)
		if e != nil {
			return e
		}
		if _, e = tx.Exec("INSERT INTO account_config_sync VALUES(?,?,?) ON CONFLICT(device,friend) DO UPDATE SET digest=excluded.digest", id.String(), cfg.Link.Own.Body.Friend, digest64(raw)); e != nil {
			return e
		}
	}
	return tx.Commit()
}

// When a device has been restored from an earlier local backup, its siblings
// may already have recorded successful delivery of old configurations. A
// reset is explicit and never changes local block rules or signed grants.
func (c *chatProfile) resetAccountConfigSync() error {
	_, e := c.store.db.Exec("DELETE FROM account_config_sync")
	return e
}
