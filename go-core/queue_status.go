package main

import (
	"fmt"
	"github.com/libp2p/go-libp2p/core/peer"
	"time"
)

// Queue status distinguishes durable delivery from expiry; neither means human read.
type queueStatus struct {
	Pending, Delivered, Expired int
	Stored                      int `json:",omitempty"`
}

func (s *messageStore) queueStatus(to peer.ID, now time.Time) (queueStatus, error) {
	var out queueStatus
	if to.Validate() != nil || to == s.owner {
		return out, fmt.Errorf("invalid recipient")
	}
	if e := initReplica(s); e != nil {
		return out, e
	}
	rows, e := s.db.Query("SELECT p.packet,p.delivered IS NOT NULL,EXISTS(SELECT 1 FROM mailbox_replica r WHERE r.id=p.id AND r.stored=1) FROM pending p WHERE recipient=?", to.String())
	if e != nil {
		return out, e
	}
	defer rows.Close()
	for rows.Next() {
		var raw []byte
		var delivered, stored bool
		if e = rows.Scan(&raw, &delivered, &stored); e != nil {
			return out, e
		}
		p, e := parseOfflinePacket(raw)
		if e != nil {
			return out, e
		}
		if delivered {
			out.Delivered++
		} else if p.Body.Header.Expires <= now.UnixMilli() {
			out.Expired++
		} else if stored {
			out.Stored++
		} else {
			out.Pending++
		}
	}
	return out, rows.Err()
}
