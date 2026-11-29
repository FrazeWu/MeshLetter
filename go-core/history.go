package main

import (
	"fmt"
	"github.com/libp2p/go-libp2p/core/peer"
)

type historyEntry struct {
	ID, Direction, Status string
	Timestamp             int64
	Packet                []byte
	Archived              bool
}

func (s *messageStore) history(other peer.ID, limit, offset int) ([]historyEntry, error) {
	if other.Validate() != nil || other == s.owner || limit < 1 || limit > 100 || offset < 0 {
		return nil, fmt.Errorf("invalid history query")
	}
	if e := initPending(s.db); e != nil {
		return nil, e
	}
	rows, e := s.db.Query("SELECT id,'incoming','received',received,packet,0 FROM inbox WHERE sender=? UNION ALL SELECT id,'outgoing',CASE WHEN delivered IS NULL THEN 'pending' ELSE 'delivered' END,created,packet,0 FROM pending WHERE recipient=? UNION ALL SELECT id,direction,status,ts,sealed,1 FROM legacy_archive WHERE peer=? ORDER BY 4 DESC,1 DESC,2 DESC LIMIT ? OFFSET ?", other.String(), other.String(), other.String(), limit, offset)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := make([]historyEntry, 0)
	for rows.Next() {
		var h historyEntry
		if e = rows.Scan(&h.ID, &h.Direction, &h.Status, &h.Timestamp, &h.Packet, &h.Archived); e != nil {
			return nil, e
		}
		out = append(out, h)
	}
	return out, rows.Err()
}
