package main

import (
	"bytes"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
)

func readRegistry(root string, account peer.ID, role string) (*signedEvent[registryBody], error) {
	path := filepath.Join(root, "device-registry-v1.db")
	st, e := os.Lstat(path)
	if errors.Is(e, os.ErrNotExist) {
		return nil, nil
	}
	if e != nil {
		return nil, e
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
		return nil, fmt.Errorf("unsafe registry database")
	}
	u := url.URL{Scheme: "file", Path: path, RawQuery: "mode=ro&_pragma=busy_timeout(3000)"}
	db, e := sql.Open("sqlite", u.String())
	if e != nil {
		return nil, e
	}
	defer db.Close()
	var bound, storedRole string
	var raw sql.NullString
	e = db.QueryRow("SELECT account,role,record FROM registry WHERE singleton=1").Scan(&bound, &storedRole, &raw)
	if e != nil {
		return nil, e
	}
	if bound != account.String() || storedRole != role || !raw.Valid {
		return nil, fmt.Errorf("registry binding mismatch")
	}
	var s signedEvent[registryBody]
	if e = readJSONBounded(bytes.NewBufferString(raw.String), 32768, &s); e != nil {
		return nil, e
	}
	if e = verifyRegistry(s, account, nil); e != nil {
		return nil, e
	}
	return &s, nil
}
func (c *chatProfile) deviceCommand(cmd, accountStr, peerStr, label, path string) error {
	now := time.Now()
	self := c.store.owner
	switch cmd {
	case "device-request":
		account, e := peer.Decode(accountStr)
		if e != nil {
			return e
		}
		s, e := pairRequest(c.keys.Identity, account, label, now)
		if e != nil {
			return e
		}
		return printJSON(s)
	case "device-import", "device-check":
		account, e := peer.Decode(accountStr)
		if e != nil {
			return e
		}
		if account == self {
			return fmt.Errorf("device and root must be distinct")
		}
		if cmd == "device-import" {
			f, e := os.Open(path)
			if e != nil {
				return e
			}
			defer f.Close()
			var s signedEvent[registryBody]
			if e = readJSONBounded(f, 32768, &s); e != nil {
				return e
			}
			// Persist revoked grants too, so a previously authorized device cannot roll back.
			found := false
			for _, g := range s.Body.Devices {
				if g.Request.Body.Device == self.String() {
					found = true
				}
			}
			if !found {
				return fmt.Errorf("registry does not include this device")
			}
			if local, e := c.accountRoot(); e != nil {
				return e
			} else if local != "" {
				if local != account {
					return fmt.Errorf("device bound to another account")
				}
				if e = c.updateAccountRegistry(account, s, now); e != nil {
					return e
				}
			}
			if e = storeRegistry(c.root, account, "device", s, now); e != nil {
				return e
			}
		}
		s, e := c.accountCurrentRegistry(account)
		if e != nil {
			return e
		}
		if s == nil {
			return fmt.Errorf("no registry")
		}
		if e = activeDevice(*s, account, self, now); e != nil {
			return e
		}
		return printJSON(map[string]any{"account": account.String(), "device": self.String(), "sequence": s.Body.Sequence, "active": true, "expires": s.Body.Expires})
	}
	old, e := readRegistry(c.root, self, "root")
	if e != nil {
		return e
	}
	var next signedEvent[registryBody]
	switch cmd {
	case "device-list":
		if old == nil {
			return fmt.Errorf("no registry; use device-refresh")
		}
		return printJSON(*old)
	case "device-refresh":
		seq := uint64(1)
		var grants []deviceGrant
		if old != nil {
			if old.Body.Sequence == math.MaxUint64 || now.UnixMilli() < old.Body.Issued {
				return fmt.Errorf("registry overflow or clock regression")
			}
			seq = old.Body.Sequence + 1
			grants = old.Body.Devices
		}
		next, e = signRegistry(c.keys.Identity, seq, grants, now)
	case "device-approve":
		expected, e := peer.Decode(peerStr)
		if e != nil {
			return fmt.Errorf("explicit verified --peer required")
		}
		f, e := os.Open(path)
		if e != nil {
			return e
		}
		defer f.Close()
		var req signedEvent[pairBody]
		if e = readJSONBounded(f, 8192, &req); e != nil {
			return e
		}
		if req.Body.Device != expected.String() {
			return fmt.Errorf("device fingerprint mismatch")
		}
		next, e = changeDevice(c.keys.Identity, old, &req, "", now)
		if e != nil {
			return e
		}
	case "device-revoke":
		id, e := peer.Decode(peerStr)
		if e != nil {
			return e
		}
		next, e = changeDevice(c.keys.Identity, old, nil, id, now)
		if e != nil {
			return e
		}
	default:
		return fmt.Errorf("unknown device command")
	}
	if e != nil {
		return e
	}
	if e = storeRegistry(c.root, self, "root", next, now); e != nil {
		return e
	}
	return printJSON(next)
}
