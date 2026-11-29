package main

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"fmt"

	"github.com/libp2p/go-libp2p/core/peer"
)

// Local presentation policy; never grants network or message permissions.
type notificationPreferences struct {
	Enabled    bool            `json:"enabled"`
	DND        bool            `json:"dnd"`
	Background bool            `json:"background"`
	Muted      map[string]bool `json:"muted"`
}

func (c *chatProfile) notificationSettings(next *notificationPreferences) (notificationPreferences, error) {
	out := notificationPreferences{Muted: map[string]bool{}}
	root, e := c.accountRoot()
	if e != nil {
		return out, e
	}
	if root == "" || c.authorityOnly() {
		return out, fmt.Errorf("approved account device required")
	}
	name := "notifications:" + root.String()
	tx, e := c.store.db.Begin()
	if e != nil {
		return out, e
	}
	defer tx.Rollback()
	key := c.desktopKey()
	defer clear(key)
	var raw []byte
	e = tx.QueryRow("SELECT sealed FROM desktop_preferences WHERE name=?", name).Scan(&raw)
	if e != nil && e != sql.ErrNoRows {
		return out, e
	}
	if e == nil {
		var slot sealedSlot
		if e = readJSONBounded(bytes.NewReader(raw), 100000, &slot); e != nil {
			return out, e
		}
		data, e := openSlot(key, slot, c.desktopAAD(name))
		if e != nil {
			return out, e
		}
		defer clear(data)
		if e = readJSONBounded(bytes.NewReader(data), 70000, &out); e != nil {
			return out, e
		}
	}
	if next != nil {
		out = *next
	}
	if out.Muted == nil {
		out.Muted = map[string]bool{}
	}
	if len(out.Muted) > 256 {
		return out, fmt.Errorf("muted conversations quota")
	}
	for v, muted := range out.Muted {
		id, e := peer.Decode(v)
		if e != nil || id == root || id == c.store.owner {
			return out, fmt.Errorf("invalid muted account")
		}
		if !muted {
			delete(out.Muted, v)
		}
	}
	if next != nil {
		data, e := json.Marshal(out)
		if e != nil {
			return out, e
		}
		defer clear(data)
		slot, e := sealSlot(key, data, c.desktopAAD(name))
		if e != nil {
			return out, e
		}
		raw, e = json.Marshal(slot)
		if e != nil {
			return out, e
		}
		if _, e = tx.Exec("INSERT INTO desktop_preferences VALUES(?,?) ON CONFLICT(name) DO UPDATE SET sealed=excluded.sealed", name, raw); e != nil {
			return out, e
		}
	}
	return out, tx.Commit()
}
