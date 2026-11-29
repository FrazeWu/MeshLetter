package main

import (
	"bytes"
	"fmt"
	"math"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
)

func (c *chatProfile) accountRPC(r rpcRequest) (any, error) {
	now := time.Now()
	self := c.store.owner
	switch r.Op {
	case "account_resync":
		if root, e := c.accountRoot(); e != nil || root == "" {
			return nil, fmt.Errorf("account mode required")
		}
		return true, c.resetAccountConfigSync()
	case "account_mail_card":
		p, e := peer.Decode(r.Peer)
		if e != nil {
			return nil, e
		}
		return c.accountMailCard(p, r.Network.Mailboxes, now)
	case "account_mail_import":
		p, e := peer.Decode(r.Peer)
		if e != nil {
			return nil, e
		}
		var card accountMailCard
		if e = readJSONBounded(bytes.NewBufferString(r.Contact), 8192, &card); e != nil {
			return nil, e
		}
		if e = c.importAccountMailCard(p, card, now); e != nil {
			return nil, e
		}
		return true, nil
	case "account_mail_list":
		return c.listAccountMailCards()
	case "account_mode":
		return c.accountModeState()
	case "device_request":
		a, e := peer.Decode(r.Root)
		if e != nil {
			return nil, e
		}
		return pairRequest(c.keys.Identity, a, r.Name, now)
	case "device_import":
		a, e := peer.Decode(r.Root)
		if e != nil || a == self {
			return nil, fmt.Errorf("invalid root")
		}
		var v signedEvent[registryBody]
		if e = readJSONBounded(bytes.NewBufferString(r.Contact), 32768, &v); e != nil {
			return nil, e
		}
		if !registryMember(v, self) {
			return nil, fmt.Errorf("registry does not include this device")
		}
		local, e := c.accountRoot()
		if e != nil {
			return nil, e
		}
		if local != "" {
			if local != a {
				return nil, fmt.Errorf("device bound to another account")
			}
			if e = c.updateAccountRegistry(a, v, now); e != nil {
				return nil, e
			}
		}
		if e = storeRegistry(c.root, a, "device", v, now); e != nil {
			return nil, e
		}
		return map[string]any{"Active": activeDevice(v, a, self, now) == nil, "Sequence": v.Body.Sequence}, nil
	case "account_enable":
		a, e := peer.Decode(r.Root)
		if e != nil {
			return nil, e
		}
		if e = c.enableAccountChat(a, now); e != nil {
			return nil, e
		}
		return c.accountModeState()
	case "account_grant":
		f, e := peer.Decode(r.Peer)
		if e != nil {
			return nil, e
		}
		return c.makeAccountBundle(f, now)
	case "account_import":
		f, e := peer.Decode(r.Peer)
		if e != nil {
			return nil, e
		}
		var own, other accountBundle
		if e = readJSONBounded(bytes.NewBufferString(r.OwnContact), 40960, &own); e != nil {
			return nil, e
		}
		if e = readJSONBounded(bytes.NewBufferString(r.Contact), 40960, &other); e != nil {
			return nil, e
		}
		if e = c.importAccountLink(f, own, other, now); e != nil {
			return nil, e
		}
		return true, nil
	case "account_registry":
		a, e := peer.Decode(r.Root)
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
		var v signedEvent[registryBody]
		if e = readJSONBounded(bytes.NewBufferString(r.Contact), 32768, &v); e != nil {
			return nil, e
		}
		if e = c.updateAccountRegistry(a, v, now); e != nil {
			return nil, e
		}
		return c.accountModeState()
	case "account_registry_export":
		a, e := peer.Decode(r.Root)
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
		v, e := accountRegistryTx(tx, a)
		if e != nil {
			return nil, e
		}
		return v, tx.Commit()
	case "device_approve", "device_revoke", "device_refresh", "device_list":
		// Root commands use only the local independent root key.
		old, e := readRegistry(c.root, self, "root")
		if e != nil {
			return nil, e
		}
		var next signedEvent[registryBody]
		switch r.Op {
		case "device_list":
			if old == nil {
				return nil, fmt.Errorf("no registry yet")
			}
			return *old, nil
		case "device_refresh":
			seq := uint64(1)
			var grants []deviceGrant
			if old != nil {
				if old.Body.Sequence == math.MaxUint64 || now.UnixMilli() < old.Body.Issued {
					return nil, fmt.Errorf("registry overflow or clock regression")
				}
				seq = old.Body.Sequence + 1
				grants = old.Body.Devices
			}
			next, e = signRegistry(c.keys.Identity, seq, grants, now)
		case "device_approve":
			expected, err := peer.Decode(r.Peer)
			if err != nil {
				return nil, err
			}
			var req signedEvent[pairBody]
			if err = readJSONBounded(bytes.NewBufferString(r.Contact), 8192, &req); err != nil {
				return nil, err
			}
			if req.Body.Device != expected.String() {
				return nil, fmt.Errorf("device fingerprint mismatch")
			}
			next, e = changeDevice(c.keys.Identity, old, &req, "", now)
		case "device_revoke":
			d, err := peer.Decode(r.Peer)
			if err != nil {
				return nil, err
			}
			next, e = changeDevice(c.keys.Identity, old, nil, d, now)
		}
		if e != nil {
			return nil, e
		}
		if e = storeRegistry(c.root, self, "root", next, now); e != nil {
			return nil, e
		}
		return next, nil
	}
	return nil, fmt.Errorf("unsupported account RPC")
}
