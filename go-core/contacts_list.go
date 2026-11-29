package main

import (
	"github.com/libp2p/go-libp2p/core/peer"
	"time"
)

type contactSummary struct {
	Peer, Status string
	Expires      int64
}

func (c *chatProfile) contactsList() ([]contactSummary, error) {
	if e := c.initContacts(); e != nil {
		return nil, e
	}
	rows, e := c.store.db.Query("SELECT peer,record FROM contacts UNION ALL SELECT DISTINCT peer,NULL FROM legacy_archive WHERE peer NOT IN (SELECT peer FROM contacts) ORDER BY peer")
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := make([]contactSummary, 0)
	now := time.Now()
	for rows.Next() {
		var p string
		var raw []byte
		if e = rows.Scan(&p, &raw); e != nil {
			return nil, e
		}
		id, e := peer.Decode(p)
		if e != nil {
			return nil, e
		}
		if raw == nil {
			out = append(out, contactSummary{p, "archived_only", 0})
			continue
		}
		s, e := decodeContact(raw)
		if e != nil {
			return nil, e
		}
		status := "active"
		if s.Body.Expires <= now.UnixMilli() {
			status = "expired"
		} else if denied, e := policyDenies(c.root, id, nil); e != nil || denied || !c.authorized(s) || verifyContact(s, id, now, mailboxScope) != nil {
			status = "blocked_or_invalid"
		}
		out = append(out, contactSummary{p, status, s.Body.Expires})
	}
	if e = rows.Err(); e != nil {
		return nil, e
	}
	return out, nil
}

func printContacts(c *chatProfile) error {
	v, e := c.contactsList()
	if e != nil {
		return e
	}
	return printJSON(v)
}
