package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"github.com/google/uuid"
	libp2p "github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	ma "github.com/multiformats/go-multiaddr"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type chatProfile struct {
	root                  string
	keys                  *profileKeys
	account               accountProfile
	store                 *messageStore
	handlers              handlerGroup
	managedAuthorityError string
}

func openChatProfile(root string, password []byte) (*chatProfile, error) {
	keys, e := unlockVaultKeys(root, password)
	if e != nil {
		return nil, e
	}
	ok := false
	defer func() {
		if !ok {
			keys.clear()
		}
	}()
	id, e := peer.IDFromPrivateKey(keys.Identity)
	if e != nil {
		return nil, e
	}
	p, e := readAccount(root, id)
	if e != nil {
		return nil, e
	}
	marker, e := readProfileFile(root, "go-profile-v1", 128)
	if e != nil || string(marker) != id.String() {
		return nil, fmt.Errorf("not a new Go profile; legacy migration required")
	}
	s, e := openMessageStore(root, id)
	if e != nil {
		return nil, e
	}
	c := &chatProfile{root: root, keys: keys, account: p, store: s}
	if e = c.initAccountChat(); e != nil {
		s.db.Close()
		return nil, e
	}
	if e = c.initDesktopPreferences(); e != nil {
		s.db.Close()
		return nil, e
	}
	ok = true
	return c, nil
}
func (c *chatProfile) authorityOnly() bool {
	_, e := os.Lstat(filepath.Join(c.root, "go-authority-only"))
	return !os.IsNotExist(e)
}
func (c *chatProfile) close() { c.handlers.close(); c.store.db.Close(); c.keys.clear() }

// Manual-contact direct-only mode: no mailbox routes are accepted yet.
func directOnly(ma.Multiaddr) bool { return false }
func decodeContact(raw []byte) (signedEvent[contactBody], error) {
	var c signedEvent[contactBody]
	if len(raw) > 4096 {
		return c, fmt.Errorf("contact too large")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if e := d.Decode(&c); e != nil {
		return c, e
	}
	if d.Decode(new(any)) != io.EOF {
		return c, fmt.Errorf("trailing contact data")
	}
	return c, nil
}
func (c *chatProfile) exportContact(to peer.ID, now time.Time, routes ...string) ([]byte, error) {
	if c.pendingJoin() {
		return nil, fmt.Errorf("device awaiting account authorization")
	}
	if c.authorityOnly() {
		return nil, fmt.Errorf("root authority is offline-only")
	}
	if to == c.store.owner {
		return nil, fmt.Errorf("self contact")
	}
	pub, e := offlinePublic(c.keys.Encryption)
	if e != nil {
		return nil, e
	}
	s, e := createContact(c.keys.Identity, pub, routes, []string{to.String()}, now, 30*24*time.Hour, mailboxScope)
	if e != nil {
		return nil, e
	}
	return eventBytes("", s)
}
func (c *chatProfile) initContacts() error {
	_, e := c.store.db.Exec("CREATE TABLE IF NOT EXISTS contacts(peer TEXT PRIMARY KEY,issued INTEGER NOT NULL,record BLOB NOT NULL)")
	return e
}
func (c *chatProfile) importContact(id peer.ID, raw []byte, now time.Time) error {
	if c.pendingJoin() {
		return fmt.Errorf("device awaiting account authorization")
	}
	if c.authorityOnly() {
		return fmt.Errorf("root authority is offline-only")
	}
	if id.Validate() != nil || id == c.store.owner {
		return fmt.Errorf("invalid contact owner")
	}
	s, e := decodeContact(raw)
	if e != nil {
		return e
	}
	if e = verifyContact(s, id, now, mailboxScope); e != nil {
		return e
	}
	if !c.authorized(s) {
		return fmt.Errorf("contact does not authorize this account")
	}
	canonical, e := eventBytes("", s)
	if e != nil {
		return e
	}
	if e = c.initContacts(); e != nil {
		return e
	}
	tx, e := c.store.db.Begin()
	if e != nil {
		return e
	}
	defer tx.Rollback()
	var old []byte
	var issued int64
	e = tx.QueryRow("SELECT issued,record FROM contacts WHERE peer=?", id.String()).Scan(&issued, &old)
	if e == nil {
		if issued > s.Body.Issued {
			return fmt.Errorf("contact rollback")
		}
		if issued == s.Body.Issued {
			if !bytes.Equal(old, canonical) {
				return fmt.Errorf("contact conflict")
			}
			return tx.Commit()
		}
	} else if e == sql.ErrNoRows {
		var n int
		if e = tx.QueryRow("SELECT count(*) FROM contacts").Scan(&n); e != nil {
			return e
		}
		if n >= 256 {
			return fmt.Errorf("contact quota")
		}
	} else {
		return e
	}
	if _, e = tx.Exec("INSERT INTO contacts(peer,issued,record) VALUES(?,?,?) ON CONFLICT(peer) DO UPDATE SET issued=excluded.issued,record=excluded.record", id.String(), s.Body.Issued, canonical); e != nil {
		return e
	}
	return tx.Commit()
}
func (c *chatProfile) authorized(s signedEvent[contactBody]) bool {
	for _, p := range s.Body.Senders {
		if p == c.store.owner.String() {
			return true
		}
	}
	return false
}
func (c *chatProfile) readContact(id peer.ID) (signedEvent[contactBody], error) {
	var zero signedEvent[contactBody]
	if id.Validate() != nil {
		return zero, fmt.Errorf("invalid peer")
	}
	if e := c.initContacts(); e != nil {
		return zero, e
	}
	var raw []byte
	if e := c.store.db.QueryRow("SELECT record FROM contacts WHERE peer=?", id.String()).Scan(&raw); e != nil {
		return zero, e
	}
	return decodeContact(raw)
}
func (c *chatProfile) allowedAt(id peer.ID, issued *int64) bool {
	denied, e := policyDenies(c.root, id, issued)
	if e != nil || denied {
		return false
	}
	s, e := c.readContact(id)
	if e != nil {
		return false
	}
	return c.authorized(s) && verifyContact(s, id, time.Now(), mailboxScope) == nil
}
func (c *chatProfile) allowed(id peer.ID) bool { return c.allowedAt(id, nil) }
func (c *chatProfile) previewAAD(id, to string) []byte {
	return []byte("p2pchat/go-preview/v1\x00" + c.account.Peer + "\x00" + to + "\x00" + id)
}
func (c *chatProfile) queue(to peer.ID, text string, now time.Time) (string, error) {
	if strings.HasPrefix(text, fileOfferPrefix) {
		return "", fmt.Errorf("reserved file offer prefix")
	}
	return c.queueText(to, text, now, nil)
}
func (c *chatProfile) queueText(to peer.ID, text string, now time.Time, extra func(*sql.Tx) error) (string, error) {
	if c.pendingJoin() {
		return "", fmt.Errorf("device awaiting account authorization")
	}
	if c.authorityOnly() {
		return "", fmt.Errorf("root authority is offline-only")
	}
	if mode, e := c.accountRoot(); e != nil {
		return "", e
	} else if mode != "" {
		return "", fmt.Errorf("legacy message operation disabled in account mode")
	}
	if !c.allowed(to) {
		return "", fmt.Errorf("untrusted, expired or blocked contact")
	}
	s, e := c.readContact(to)
	if e != nil {
		return "", e
	}
	p, e := createPacket(c.keys.Identity, s, to, text, now, 30*24*time.Hour, mailboxScope)
	if e != nil {
		return "", e
	}
	raw, e := eventBytes("", p)
	if e != nil {
		return "", e
	}
	id := uuid.MustParse(p.Body.Header.ID)
	slot, e := sealSlot(c.keys.Preview, []byte(text), c.previewAAD(id.String(), to.String()))
	if e != nil {
		return "", e
	}
	preview, e := json.Marshal(slot)
	if e != nil {
		return "", e
	}
	callbacks := []func(*sql.Tx) error{func(tx *sql.Tx) error {
		mode, e := accountRootTx(tx)
		if e != nil && e != sql.ErrNoRows {
			return e
		}
		if mode != "" {
			return fmt.Errorf("account binding changed before queue commit")
		}
		return nil
	}}
	if extra != nil {
		callbacks = append(callbacks, extra)
	}
	if e = c.store.queueWithPreview(id, to, raw, preview, now, callbacks...); e != nil {
		return "", e
	}
	return id.String(), nil
}

type chatLine struct {
	ID, Direction, Status, Text string
	Timestamp                   int64
	Author                      string            `json:",omitempty"`
	StoredDevices               int               `json:",omitempty"`
	DeliveredDevices            int               `json:",omitempty"`
	ExpectedDevices             int               `json:",omitempty"`
	File                        *fileOfferSummary `json:",omitempty"`
}

func (c *chatProfile) history(to peer.ID, limit, offset int) ([]chatLine, error) {
	rows, e := c.store.history(to, limit, offset)
	if e != nil {
		return nil, e
	}
	out := make([]chatLine, 0, len(rows))
	for _, r := range rows {
		if r.Archived {
			text, e := c.openLegacyLine(to, r)
			if e != nil {
				return nil, e
			}
			out = append(out, chatLine{ID: r.ID, Direction: r.Direction, Status: r.Status, Timestamp: r.Timestamp, Text: text})
			continue
		}
		p, e := parseOfflinePacket(r.Packet)
		if e != nil {
			return nil, e
		}
		line := chatLine{ID: r.ID, Direction: r.Direction, Status: r.Status, Timestamp: r.Timestamp}
		if r.Direction == "incoming" {
			line.Text, e = decryptPacket(p, c.store.owner, c.keys.Encryption, time.UnixMilli(r.Timestamp), mailboxScope)
			if e != nil {
				return nil, e
			}
		} else {
			if line.Status == "pending" {
				if p.Body.Header.Expires <= time.Now().UnixMilli() {
					line.Status = "expired"
				} else {
					if e = initReplica(c.store); e != nil {
						return nil, e
					}
					var stored bool
					if e = c.store.db.QueryRow("SELECT EXISTS(SELECT 1 FROM mailbox_replica WHERE id=? AND stored=1)", r.ID).Scan(&stored); e != nil {
						return nil, e
					}
					if stored {
						line.Status = "stored"
					}
				}
			}
			var raw []byte
			if e = c.store.db.QueryRow("SELECT sealed FROM outgoing_preview WHERE id=?", r.ID).Scan(&raw); e != nil {
				return nil, e
			}
			var s sealedSlot
			if e = json.Unmarshal(raw, &s); e != nil {
				return nil, e
			}
			plain, e := openSlot(c.keys.Preview, s, c.previewAAD(r.ID, to.String()))
			if e != nil {
				return nil, e
			}
			line.Text = string(plain)
			clear(plain)
		}
		if m, e := parseFileOffer(line.Text); e == nil {
			line.File = &fileOfferSummary{m.ID, m.Name, m.Size, m.Expires}
			line.Text = "[file] " + m.Name
		}
		out = append(out, line)
	}
	return out, nil
}
func (c *chatProfile) start(listen string) (host.Host, error) {
	return c.startNetwork(listen, false, false)
}
func (c *chatProfile) startNetwork(listen string, relay, nat bool, extra ...libp2p.Option) (host.Host, error) {
	return c.startNetworkWithDiagnostics(listen, relay, nat, nil, extra...)
}
func (c *chatProfile) startNetworkWithDiagnostics(listen string, relay, nat bool, diag *networkDiagnostics, extra ...libp2p.Option) (host.Host, error) {
	h, e := newNetworkHostWithDiagnostics(c.keys.Identity, listen, relay, nat, diag, extra...)
	if e != nil {
		return nil, e
	}
	mode, e := c.accountRoot()
	if e != nil {
		h.Close()
		return nil, e
	}
	if mode != "" {
		if e = c.serveAccount(h); e != nil {
			h.Close()
			return nil, e
		}
		return h, nil
	}
	if e = servePendingWithPolicy(h, c.store, c.keys.Encryption, mailboxScope, c.allowed, c.allowedAt, &c.handlers); e != nil {
		h.Close()
		return nil, e
	}
	if e = c.serveFiles(h); e != nil {
		h.Close()
		return nil, e
	}
	return h, nil
}
func (c *chatProfile) connect(ctx context.Context, h host.Host, address string) error {
	a, e := ma.NewMultiaddr(address)
	if e != nil {
		return e
	}
	p, e := peer.AddrInfoFromP2pAddr(a)
	if e != nil {
		return e
	}
	if !c.canConnect(p.ID) {
		return fmt.Errorf("untrusted target")
	}
	return h.Connect(network.WithAllowLimitedConn(ctx, "p2pchat"), *p)
}

func (c *chatProfile) canConnect(id peer.ID) bool {
	mode, e := c.accountRoot()
	if e != nil {
		return false
	}
	if mode != "" {
		return c.accountCanConnect(id)
	}
	return c.allowed(id)
}
