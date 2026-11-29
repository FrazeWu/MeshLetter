package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/libp2p/go-libp2p/core/peer"
)

const accountGrantDomain = "p2pchat/account-friend-grant/v1\x00"
const accountMessageDomain = "p2pchat/account-message/v1\x00"
const accountAckDomain = "p2pchat/account-receipt/v1\x00"

type accountGrantBody struct {
	Version int    `json:"version"`
	Account string `json:"account"`
	Friend  string `json:"friend"`
	Issued  int64  `json:"issued"`
	Expires int64  `json:"expires"`
}
type accountGrant = signedEvent[accountGrantBody]
type accountBundle struct {
	Grant    accountGrant              `json:"grant"`
	Registry signedEvent[registryBody] `json:"registry"`
}
type accountLink struct {
	Own    accountGrant `json:"own"`
	Remote accountGrant `json:"remote"`
}
type accountMessageBody struct {
	Version   int    `json:"version"`
	ID        string `json:"id"`
	Sender    string `json:"sender"`
	Recipient string `json:"recipient"`
	Author    string `json:"author"`
	Issued    int64  `json:"issued"`
	Text      string `json:"text"`
}
type accountMessage = signedEvent[accountMessageBody]
type accountAckBody struct {
	Version  int    `json:"version"`
	ID       string `json:"id"`
	Digest   string `json:"digest"`
	Device   string `json:"device"`
	Account  string `json:"account"`
	Received int64  `json:"received"`
}
type accountAck = signedEvent[accountAckBody]

func (c *chatProfile) initAccountChat() error {
	_, e := c.store.db.Exec("CREATE TABLE IF NOT EXISTS account_chat(singleton INTEGER PRIMARY KEY CHECK(singleton=1),root TEXT NOT NULL); CREATE TABLE IF NOT EXISTS account_registries(root TEXT PRIMARY KEY,record BLOB NOT NULL); CREATE TABLE IF NOT EXISTS account_links(friend TEXT PRIMARY KEY,record BLOB NOT NULL); CREATE TABLE IF NOT EXISTS account_messages(author TEXT NOT NULL,id TEXT NOT NULL,sender TEXT NOT NULL,recipient TEXT NOT NULL,issued INTEGER NOT NULL,digest TEXT NOT NULL,sealed BLOB NOT NULL,PRIMARY KEY(author,id)); CREATE TABLE IF NOT EXISTS account_receipts(author TEXT NOT NULL,id TEXT NOT NULL,device TEXT NOT NULL,account TEXT NOT NULL,proof BLOB NOT NULL,PRIMARY KEY(author,id,device)); CREATE TABLE IF NOT EXISTS account_proof_sync(author TEXT NOT NULL,id TEXT NOT NULL,peer TEXT NOT NULL,device TEXT NOT NULL,PRIMARY KEY(author,id,peer,device)); CREATE TABLE IF NOT EXISTS account_config_sync(device TEXT NOT NULL,friend TEXT NOT NULL,digest TEXT NOT NULL,PRIMARY KEY(device,friend)); CREATE TABLE IF NOT EXISTS account_policy(friend TEXT PRIMARY KEY,record BLOB NOT NULL); CREATE TABLE IF NOT EXISTS account_archive(author TEXT NOT NULL,id TEXT NOT NULL,friend TEXT NOT NULL,direction TEXT NOT NULL,ts INTEGER NOT NULL,status TEXT NOT NULL,sealed BLOB NOT NULL,PRIMARY KEY(author,id,friend,direction));")
	if e != nil {
		return e
	}
	if e = c.initAccountMailClient(); e != nil {
		return e
	}
	if e = c.initAccountFiles(); e != nil {
		return e
	}
	if e = c.initAccountDirectoryClient(); e != nil {
		return e
	}
	return c.initSiblingMail()
}
func (c *chatProfile) accountRoot() (peer.ID, error) {
	if e := c.initAccountChat(); e != nil {
		return "", e
	}
	var root string
	e := c.store.db.QueryRow("SELECT root FROM account_chat WHERE singleton=1").Scan(&root)
	if e == sql.ErrNoRows {
		return "", nil
	}
	if e != nil {
		return "", e
	}
	return peer.Decode(root)
}
func accountRootTx(tx *sql.Tx) (peer.ID, error) {
	var root string
	if e := tx.QueryRow("SELECT root FROM account_chat WHERE singleton=1").Scan(&root); e != nil {
		return "", e
	}
	return peer.Decode(root)
}
func accountRegistryTx(tx *sql.Tx, id peer.ID) (signedEvent[registryBody], error) {
	var r signedEvent[registryBody]
	var raw []byte
	if e := tx.QueryRow("SELECT record FROM account_registries WHERE root=?", id.String()).Scan(&raw); e != nil {
		return r, e
	}
	if e := readJSONBounded(bytes.NewReader(raw), 32768, &r); e != nil {
		return r, e
	}
	return r, verifyRegistry(r, id, nil)
}

// Only accept a signed, monotonic current snapshot. Older snapshots received
// during a handshake cannot replace a locally held newer revocation.
func acceptAccountRegistry(tx *sql.Tx, id peer.ID, next signedEvent[registryBody], now time.Time, ignoreOlder bool) error {
	old, e := accountRegistryTx(tx, id)
	var prev *signedEvent[registryBody]
	if e == nil {
		prev = &old
		if ignoreOlder && next.Body.Sequence <= old.Body.Sequence {
			if e = verifyRegistry(next, id, nil); e != nil {
				return e
			}
			if next.Body.Sequence == old.Body.Sequence && !sameEvent(old, next) {
				return fmt.Errorf("conflicting registry sequence")
			}
			return nil
		}
	} else if e != sql.ErrNoRows {
		return e
	}
	if e = advanceRegistry(id, prev, next, now); e != nil {
		return e
	}
	raw, e := eventBytes("", next)
	if e != nil {
		return e
	}
	_, e = tx.Exec("INSERT INTO account_registries VALUES(?,?) ON CONFLICT(root) DO UPDATE SET record=excluded.record", id.String(), raw)
	return e
}
func (c *chatProfile) enableAccountChat(root peer.ID, now time.Time) error {
	if c.authorityOnly() {
		return fmt.Errorf("root authority is offline-only")
	}
	unlock, e := lockRuntime(c.root)
	if e != nil {
		return fmt.Errorf("stop network runtime before enabling account mode: %w", e)
	}
	defer unlock()
	if root == c.store.owner {
		return fmt.Errorf("use an independent approved device")
	}
	if target, e := c.pendingJoinRoot(); e != nil {
		return e
	} else if target != "" && target != root {
		return fmt.Errorf("approval belongs to a different account")
	}

	r, e := readRegistry(c.root, root, "device")
	if e != nil {
		return e
	}
	if r == nil {
		return fmt.Errorf("import root registry first")
	}
	if e = activeDevice(*r, root, c.store.owner, now); e != nil {
		return e
	}
	if e = c.initAccountChat(); e != nil {
		return e
	}
	tx, e := c.store.db.Begin()
	if e != nil {
		return e
	}
	defer tx.Rollback()
	prior, e := accountRootTx(tx)
	if e == nil && prior != root {
		return fmt.Errorf("account already bound")
	}
	if e != nil && e != sql.ErrNoRows {
		return e
	}
	if prior == "" {
		if _, e = tx.Exec("CREATE TABLE IF NOT EXISTS desktop_preferences(name TEXT PRIMARY KEY,sealed BLOB NOT NULL); CREATE TABLE IF NOT EXISTS file_limits(singleton INTEGER PRIMARY KEY CHECK(singleton=1),max_bytes INTEGER NOT NULL,total_bytes INTEGER NOT NULL,max_files INTEGER NOT NULL); DELETE FROM desktop_preferences WHERE name='network'; DELETE FROM file_limits"); e != nil {
			return e
		}
		if e = c.legacyEmpty(tx); e != nil {
			return e
		}
	}
	if e = acceptAccountRegistry(tx, root, *r, now, true); e != nil {
		return e
	}
	current, e := accountRegistryTx(tx, root)
	if e != nil {
		return e
	}
	if e = activeDevice(current, root, c.store.owner, now); e != nil {
		return e
	}
	if _, e = tx.Exec("INSERT OR IGNORE INTO account_chat VALUES(1,?)", root.String()); e != nil {
		return e
	}
	return tx.Commit()
}
func (c *chatProfile) updateAccountRegistry(root peer.ID, r signedEvent[registryBody], now time.Time) error {
	local, e := c.accountRoot()
	if e != nil || local == "" {
		return e
	}
	tx, e := c.store.db.Begin()
	if e != nil {
		return e
	}
	defer tx.Rollback()
	if root != local {
		if _, e = accountLinkTx(tx, local, root, now, false); e != nil {
			return e
		}
	}
	if e = acceptAccountRegistry(tx, root, r, now, false); e != nil {
		return e
	}
	return tx.Commit()
}
func verifyAccountGrant(g accountGrant, root, friend peer.ID, now time.Time, current bool) error {
	b := g.Body
	if b.Version != 1 || b.Account != root.String() || b.Friend != friend.String() || root == friend || b.Issued < 0 || b.Expires-b.Issued != 30*86400000 {
		return fmt.Errorf("invalid account friendship grant")
	}
	if current && !validOfflineLifetime(b.Issued, b.Expires, now.UnixMilli()) {
		return fmt.Errorf("expired account friendship grant")
	}
	return verifyEvent(g, accountGrantDomain, root)
}
func (c *chatProfile) makeAccountBundle(friend peer.ID, now time.Time) (accountBundle, error) {
	var b accountBundle
	if friend == c.store.owner {
		return b, fmt.Errorf("self account")
	}
	r, e := readRegistry(c.root, c.store.owner, "root")
	if e != nil {
		return b, e
	}
	if r == nil {
		return b, fmt.Errorf("root registry required")
	}
	t := now.UnixMilli()
	if e = verifyRegistry(*r, c.store.owner, &t); e != nil {
		return b, e
	}
	g, e := signEvent(c.keys.Identity, accountGrantDomain, accountGrantBody{1, c.account.Peer, friend.String(), t, t + 30*86400000})
	return accountBundle{g, *r}, e
}
func accountLinkTx(tx *sql.Tx, local, friend peer.ID, now time.Time, current bool) (accountLink, error) {
	var l accountLink
	var raw []byte
	if e := tx.QueryRow("SELECT record FROM account_links WHERE friend=?", friend.String()).Scan(&raw); e != nil {
		return l, e
	}
	if e := readJSONBounded(bytes.NewReader(raw), 4096, &l); e != nil {
		return l, e
	}
	if e := verifyAccountGrant(l.Own, local, friend, now, current); e != nil {
		return l, e
	}
	return l, verifyAccountGrant(l.Remote, friend, local, now, current)
}
func (c *chatProfile) importAccountLink(friend peer.ID, own, remote accountBundle, now time.Time) error {
	local, e := c.accountRoot()
	if e != nil {
		return e
	}
	if local == "" || local == friend {
		return fmt.Errorf("enable device account first")
	}
	if e = verifyAccountGrant(own.Grant, local, friend, now, true); e != nil {
		return e
	}
	if e = verifyAccountGrant(remote.Grant, friend, local, now, true); e != nil {
		return e
	}
	tx, e := c.store.db.Begin()
	if e != nil {
		return e
	}
	defer tx.Rollback()
	if e = acceptAccountRegistry(tx, local, own.Registry, now, true); e != nil {
		return e
	}
	if e = acceptAccountRegistry(tx, friend, remote.Registry, now, true); e != nil {
		return e
	}
	reg, e := accountRegistryTx(tx, local)
	if e != nil {
		return e
	}
	if e = activeDevice(reg, local, c.store.owner, now); e != nil {
		return e
	}
	old, e := accountLinkTx(tx, local, friend, now, false)
	if e == nil {
		if own.Grant.Body.Issued < old.Own.Body.Issued || remote.Grant.Body.Issued < old.Remote.Body.Issued {
			return fmt.Errorf("friend grant rollback")
		}
		if own.Grant.Body.Issued == old.Own.Body.Issued && !sameEvent(old.Own, own.Grant) || remote.Grant.Body.Issued == old.Remote.Body.Issued && !sameEvent(old.Remote, remote.Grant) {
			return fmt.Errorf("friend grant conflict")
		}
	} else if e == sql.ErrNoRows {
		var n int
		if e = tx.QueryRow("SELECT count(*) FROM account_links").Scan(&n); e != nil {
			return e
		}
		if n >= 128 {
			return fmt.Errorf("account friend quota")
		}
	} else {
		return e
	}
	raw, e := eventBytes("", accountLink{own.Grant, remote.Grant})
	if e != nil {
		return e
	}
	if _, e = tx.Exec("INSERT INTO account_links VALUES(?,?) ON CONFLICT(friend) DO UPDATE SET record=excluded.record", friend.String(), raw); e != nil {
		return e
	}
	return tx.Commit()
}
func (c *chatProfile) accountFriendAllowed(tx *sql.Tx, local, friend peer.ID, issued *int64, now time.Time) error {
	if _, e := accountLinkTx(tx, local, friend, now, true); e != nil {
		return e
	}
	var raw []byte
	e := tx.QueryRow("SELECT record FROM account_policy WHERE friend=?", friend.String()).Scan(&raw)
	if e == nil {
		var r friendRule
		if e = readJSONBounded(bytes.NewReader(raw), 512, &r); e != nil {
			return e
		}
		if !validRule(r.State) || r.SinceMS < 0 || r.State != "reopened" || issued != nil && *issued <= r.SinceMS {
			return fmt.Errorf("blocked account friend")
		}
	} else if e != sql.ErrNoRows {
		return e
	}
	denied, e := policyDenies(c.root, friend, issued)
	if e != nil || denied {
		return fmt.Errorf("blocked account friend")
	}
	return nil
}
func (c *chatProfile) accountSecret() []byte {
	m := hmac.New(sha256.New, c.keys.Preview)
	m.Write([]byte("p2pchat/account-local/v1"))
	return m.Sum(nil)
}
func accountMessageAAD(owner, author, id, digest string) []byte {
	return []byte("p2pchat/account-local-event/v1\x00" + owner + "\x00" + author + "\x00" + id + "\x00" + digest)
}
func (c *chatProfile) openAccountMessage(raw []byte, author, id, digest string) (accountMessage, error) {
	var m accountMessage
	var slot sealedSlot
	if e := readJSONBounded(bytes.NewReader(raw), 65536, &slot); e != nil {
		return m, e
	}
	key := c.accountSecret()
	defer clear(key)
	plain, e := openSlot(key, slot, accountMessageAAD(c.account.Peer, author, id, digest))
	if e != nil {
		return m, e
	}
	defer clear(plain)
	if digest64(plain) != digest {
		return m, fmt.Errorf("event digest mismatch")
	}
	e = readJSONBounded(bytes.NewReader(plain), maxAccountMailPlain, &m)
	return m, e
}
func validateAccountMessage(tx *sql.Tx, m accountMessage, now time.Time) error {
	b := m.Body
	mid, e := uuid.Parse(b.ID)
	if e != nil || mid.Version() != 4 || mid.String() != b.ID || (b.Version != 1 && b.Version != 2) || b.Issued < 0 || b.Issued > now.UnixMilli()+5000 || len(b.Text) == 0 || len(b.Text) > 4096 || !utf8.ValidString(b.Text) || strings.HasPrefix(b.Text, fileOfferPrefix) {
		return fmt.Errorf("invalid account event")
	}
	from, e := peer.Decode(b.Sender)
	if e != nil {
		return e
	}
	to, e := peer.Decode(b.Recipient)
	if e != nil || to == from {
		return fmt.Errorf("invalid account parties")
	}
	author, e := peer.Decode(b.Author)
	if e != nil || author == from {
		return fmt.Errorf("invalid device author")
	}
	r, e := accountRegistryTx(tx, from)
	if e != nil {
		return e
	}
	if b.Version == 2 {
		if _, e = parseAccountFile(m); e != nil {
			return e
		}
	}
	if e = activeDevice(r, from, author, now); e != nil {
		return e
	}
	for _, g := range r.Body.Devices {
		if g.Request.Body.Device == b.Author && b.Issued < g.Approved-5000 {
			return fmt.Errorf("event before authorization")
		}
	}
	return verifyEvent(m, accountMessageDomain, author)
}
func (c *chatProfile) putAccountMessage(tx *sql.Tx, m accountMessage) (string, error) {
	raw, e := eventBytes("", m)
	if e != nil {
		return "", e
	}
	defer clear(raw)
	if len(raw) > maxAccountMailPlain {
		return "", fmt.Errorf("account event exceeds serialized limit")
	}
	digest := digest64(raw)
	b := m.Body
	var old string
	e = tx.QueryRow("SELECT digest FROM account_messages WHERE author=? AND id=?", b.Author, b.ID).Scan(&old)
	if e == nil {
		if old != digest {
			return "", fmt.Errorf("account message ID conflict")
		}
		return digest, nil
	}
	if e != sql.ErrNoRows {
		return "", e
	}
	var n, used int64
	if e = tx.QueryRow("SELECT count(*),coalesce(sum(length(sealed)),0) FROM account_messages").Scan(&n, &used); e != nil {
		return "", e
	}
	if n >= 4096 || used+int64(len(raw))*2 > 48*1024*1024 {
		return "", fmt.Errorf("account message quota")
	}
	key := c.accountSecret()
	defer clear(key)
	slot, e := sealSlot(key, raw, accountMessageAAD(c.account.Peer, b.Author, b.ID, digest))
	if e != nil {
		return "", e
	}
	sealed, e := json.Marshal(slot)
	if e != nil {
		return "", e
	}
	_, e = tx.Exec("INSERT INTO account_messages VALUES(?,?,?,?,?,?,?)", b.Author, b.ID, b.Sender, b.Recipient, b.Issued, digest, sealed)
	return digest, e
}
func (c *chatProfile) queueAccount(friend peer.ID, text string, now time.Time) (string, error) {
	if strings.HasPrefix(text, accountFilePrefix) {
		return "", fmt.Errorf("reserved account file prefix")
	}
	if e := c.initAccountChat(); e != nil {
		return "", e
	}
	tx, e := c.store.db.Begin()
	if e != nil {
		return "", e
	}
	defer tx.Rollback()
	root, e := accountRootTx(tx)
	if e != nil {
		return "", e
	}
	if e = c.accountFriendAllowed(tx, root, friend, nil, now); e != nil {
		return "", e
	}
	b := accountMessageBody{1, uuid.NewString(), root.String(), friend.String(), c.account.Peer, now.UnixMilli(), text}
	m, e := signEvent(c.keys.Identity, accountMessageDomain, b)
	if e != nil {
		return "", e
	}
	if e = validateAccountMessage(tx, m, now); e != nil {
		return "", e
	}
	if _, e = c.putAccountMessage(tx, m); e != nil {
		return "", e
	}
	return b.ID, tx.Commit()
}
func (c *chatProfile) accountHistory(friend peer.ID, limit, offset int) ([]chatLine, error) {
	if limit < 1 || limit > 100 || offset < 0 {
		return nil, fmt.Errorf("invalid history paging")
	}
	tx, e := c.store.db.Begin()
	if e != nil {
		return nil, e
	}
	defer tx.Rollback()
	root, e := accountRootTx(tx)
	if e != nil {
		return nil, e
	}
	rows, e := tx.Query("SELECT author,id,sender,recipient,issued,digest,sealed,0,'' FROM account_messages WHERE (sender=? AND recipient=?) OR (sender=? AND recipient=?) UNION ALL SELECT author,id,CASE direction WHEN 'outgoing' THEN ? ELSE friend END,CASE direction WHEN 'outgoing' THEN friend ELSE ? END,ts,'',sealed,1,status FROM account_archive WHERE friend=? ORDER BY 5 DESC,1,2 LIMIT ? OFFSET ?", root.String(), friend.String(), friend.String(), root.String(), root.String(), root.String(), friend.String(), limit, offset)
	if e != nil {
		return nil, e
	}
	type record struct {
		author, id, from, to, digest string
		ts                           int64
		sealed                       []byte
		Archived                     bool
		Status                       string
	}
	var records []record
	for rows.Next() {
		var r record
		if e = rows.Scan(&r.author, &r.id, &r.from, &r.to, &r.ts, &r.digest, &r.sealed, &r.Archived, &r.Status); e != nil {
			rows.Close()
			return nil, e
		}
		records = append(records, r)
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return nil, e
	}
	out := make([]chatLine, 0, len(records))
	now := time.Now()
	reg, e := accountRegistryTx(tx, friend)
	if e != nil && e != sql.ErrNoRows {
		return nil, e
	}
	total := 0
	for _, g := range reg.Body.Devices {
		dev, err := peer.Decode(g.Request.Body.Device)
		if err == nil && activeDevice(reg, friend, dev, now) == nil {
			total++
		}
	}
	for _, r := range records {
		if r.Archived {
			dir := "incoming"
			if r.from == root.String() {
				dir = "outgoing"
			}
			line := archiveDeviceLine{author: r.author, id: r.id, friend: friend.String(), direction: dir, status: r.Status, ts: r.ts}
			text, e := c.openDeviceArchive(line, r.sealed)
			if e != nil {
				return nil, e
			}
			out = append(out, chatLine{ID: r.id, Author: r.author, Direction: dir, Status: r.Status, Timestamp: r.ts, Text: text})
			continue
		}
		m, e := c.openAccountMessage(r.sealed, r.author, r.id, r.digest)
		if e != nil {
			return nil, e
		}
		if m.Body.Sender != r.from || m.Body.Recipient != r.to || m.Body.Issued != r.ts || m.Body.Author != r.author || m.Body.ID != r.id {
			return nil, fmt.Errorf("account history binding mismatch")
		}
		line := chatLine{ID: r.id, Direction: "incoming", Status: "received", Timestamp: r.ts, Text: m.Body.Text, Author: r.author}
		if m.Body.Version == 2 {
			f, e := parseAccountFile(m)
			if e != nil {
				return nil, e
			}
			line.Text = "文件邀请：" + f.Name
			line.File = &fileOfferSummary{f.ID, f.Name, f.Size, f.Expires}
		}
		if r.from == root.String() {
			line.Direction = "outgoing"
			line.Status = "pending"
			line.ExpectedDevices = total
			for _, g := range reg.Body.Devices {
				dev, err := peer.Decode(g.Request.Body.Device)
				if err != nil || activeDevice(reg, friend, dev, now) != nil {
					continue
				}
				var proof []byte
				err = tx.QueryRow("SELECT proof FROM account_receipts WHERE author=? AND id=? AND device=?", r.author, r.id, dev.String()).Scan(&proof)
				if err == sql.ErrNoRows {
					var stored bool
					if e = tx.QueryRow("SELECT EXISTS(SELECT 1 FROM account_mail_outbox o JOIN account_mail_replicas r ON r.author=o.author AND r.id=o.id AND r.device=o.device AND r.packet_id=o.packet_id WHERE o.author=? AND o.id=? AND o.device=? AND o.expires>? AND r.stored=1)", r.author, r.id, dev.String(), now.UnixMilli()).Scan(&stored); e != nil {
						return nil, e
					}
					if stored {
						line.StoredDevices++
					}
					continue
				}
				if err != nil {
					return nil, err
				}
				var ack accountAck
				if e = readJSONBounded(bytes.NewReader(proof), 2048, &ack); e != nil {
					return nil, e
				}
				if e = verifyAccountAck(ack, m, r.digest, friend, dev, now); e != nil {
					return nil, e
				}
				line.DeliveredDevices++
			}
			if line.DeliveredDevices == 0 && line.StoredDevices > 0 {
				line.Status = "stored_awaiting_receipt"
			}
			if line.DeliveredDevices > 0 {
				line.Status = "delivered_some"
				if line.DeliveredDevices == total {
					line.Status = "delivered_all"
				}
			}
		}
		out = append(out, line)
	}
	return out, tx.Commit()
}
func verifyAccountAck(a accountAck, m accountMessage, digest string, account, device peer.ID, now time.Time) error {
	b := a.Body
	if b.Version != 1 || b.ID != m.Body.ID || b.Digest != digest || b.Device != device.String() || b.Account != account.String() || b.Received < m.Body.Issued-5000 || b.Received > now.UnixMilli()+5000 {
		return fmt.Errorf("account receipt mismatch")
	}
	return verifyEvent(a, accountAckDomain, device)
}
