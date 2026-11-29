package main

import (
	"fmt"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	"math"
	"time"
)

func changeDevice(k crypto.PrivKey, old *signedEvent[registryBody], request *signedEvent[pairBody], revoke peer.ID, now time.Time) (signedEvent[registryBody], error) {
	var zero signedEvent[registryBody]
	id, e := peer.IDFromPrivateKey(k)
	if e != nil {
		return zero, e
	}
	if (request == nil) == (revoke == "") {
		return zero, fmt.Errorf("select exactly one operation")
	}
	t := now.UnixMilli()
	seq := uint64(1)
	grants := []deviceGrant{}
	if old != nil {
		if e = verifyRegistry(*old, id, nil); e != nil {
			return zero, e
		}
		if old.Body.Sequence == math.MaxUint64 || t < old.Body.Issued {
			return zero, fmt.Errorf("sequence or clock overflow")
		}
		seq = old.Body.Sequence + 1
		grants = append(grants, old.Body.Devices...)
	}
	if request != nil {
		if e = verifyPair(*request, id, &t); e != nil {
			return zero, e
		}
		for _, g := range grants {
			if g.Request.Body.Device == request.Body.Device || g.Request.Body.Nonce == request.Body.Nonce {
				return zero, fmt.Errorf("device already registered")
			}
		}
		grants = append(grants, deviceGrant{*request, t, nil})
	} else {
		found := false
		for i := range grants {
			if grants[i].Request.Body.Device == revoke.String() {
				if grants[i].Revoked != nil {
					return zero, fmt.Errorf("already revoked")
				}
				grants[i].Revoked = &t
				found = true
			}
		}
		if !found {
			return zero, fmt.Errorf("unknown device")
		}
	}
	next, e := signRegistry(k, seq, grants, now)
	if e != nil {
		return zero, e
	}
	return next, advanceRegistry(id, old, next, now)
}
