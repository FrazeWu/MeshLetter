package main

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/libp2p/go-libp2p/core/peer"
)

// Local presentation only. A nickname is never a verified identity and
// pinning has no effect on authorization, routing, or remote devices.
type conversationPresentation struct {
	Alias  string `json:"alias"`
	Pinned bool   `json:"pinned"`
}

func (c *chatProfile) conversationPresentationKey() (string, error) {
	if c.authorityOnly() {
		return "", fmt.Errorf("offline root")
	}
	mode, e := c.accountRoot()
	if e != nil {
		return "", e
	}
	return "conversation-ui:" + mode.String(), nil
}
func (c *chatProfile) readConversationPresentation(tx *sql.Tx, name string) (map[string]conversationPresentation, error) {
	out := map[string]conversationPresentation{}
	var raw []byte
	e := tx.QueryRow("SELECT sealed FROM desktop_preferences WHERE name=?", name).Scan(&raw)
	if e == sql.ErrNoRows {
		return out, nil
	}
	if e != nil {
		return nil, e
	}
	var slot sealedSlot
	if e = readJSONBounded(bytes.NewReader(raw), 100000, &slot); e != nil {
		return nil, e
	}
	key := c.desktopKey()
	defer clear(key)
	data, e := openSlot(key, slot, c.desktopAAD(name))
	if e != nil {
		return nil, e
	}
	defer clear(data)
	if e = readJSONBounded(bytes.NewReader(data), 70000, &out); e != nil {
		return nil, e
	}
	if out == nil || len(out) > 256 {
		return nil, fmt.Errorf("invalid conversation preferences")
	}
	for id, v := range out {
		if _, e = peer.Decode(id); e != nil || v.Alias != "" && !validDisplay(v.Alias) {
			return nil, fmt.Errorf("invalid conversation preference")
		}
	}
	return out, nil
}
func (c *chatProfile) conversationPresentation(other peer.ID, next *conversationPresentation) (map[string]conversationPresentation, error) {
	name, e := c.conversationPresentationKey()
	if e != nil {
		return nil, e
	}
	tx, e := c.store.db.Begin()
	if e != nil {
		return nil, e
	}
	defer tx.Rollback()
	out, e := c.readConversationPresentation(tx, name)
	if e != nil {
		return nil, e
	}
	if next != nil {
		if other.Validate() != nil || other == c.store.owner {
			return nil, fmt.Errorf("invalid conversation peer")
		}
		next.Alias = strings.TrimSpace(next.Alias)
		if next.Alias != "" && !validDisplay(next.Alias) {
			return nil, fmt.Errorf("nickname must be 1–32 characters, without control or bidi override characters")
		}
		// A local preference is not a trust record. Only the actual contacts
		// and account-link tables determine who can exchange messages.
		if next.Alias == "" && !next.Pinned {
			delete(out, other.String())
		} else {
			out[other.String()] = *next
		}
		if len(out) > 256 {
			return nil, fmt.Errorf("conversation preferences quota")
		}
		data, e := json.Marshal(out)
		if e != nil {
			return nil, e
		}
		defer clear(data)
		key := c.desktopKey()
		defer clear(key)
		slot, e := sealSlot(key, data, c.desktopAAD(name))
		if e != nil {
			return nil, e
		}
		raw, e := json.Marshal(slot)
		if e != nil {
			return nil, e
		}
		if _, e = tx.Exec("INSERT INTO desktop_preferences VALUES(?,?) ON CONFLICT(name) DO UPDATE SET sealed=excluded.sealed", name, raw); e != nil {
			return nil, e
		}
	}
	return out, tx.Commit()
}
