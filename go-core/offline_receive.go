package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"github.com/google/uuid"
	"github.com/libp2p/go-libp2p/core/peer"
	ma "github.com/multiformats/go-multiaddr"
	"io"
	"time"
)

func parseOfflinePacket(raw []byte) (offlinePacket, error) {
	var p offlinePacket
	if len(raw) == 0 || len(raw) > 16384 {
		return p, fmt.Errorf("invalid packet size")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if e := d.Decode(&p); e != nil {
		return p, e
	}
	if d.Decode(new(any)) != io.EOF {
		return p, fmt.Errorf("trailing packet data")
	}
	return p, nil
}
func receiveOffline(s *messageStore, raw, secret []byte, now time.Time, scope func(ma.Multiaddr) bool) (bool, error) {
	p, e := parseOfflinePacket(raw)
	if e != nil {
		return false, e
	}
	if _, e = decryptPacket(p, s.owner, secret, now, scope); e != nil {
		return false, e
	}
	sender, e := peer.Decode(p.Body.Header.Sender)
	if e != nil {
		return false, e
	}
	id, e := uuid.Parse(p.Body.Header.ID)
	if e != nil {
		return false, e
	}
	canonical, e := eventBytes("", p)
	if e != nil {
		return false, e
	}
	return s.put(sender, id, canonical, now)
}
