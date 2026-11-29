package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
)

func (c *chatProfile) initDesktopPreferences() error {
	_, e := c.store.db.Exec("CREATE TABLE IF NOT EXISTS desktop_preferences(name TEXT PRIMARY KEY,sealed BLOB NOT NULL); CREATE TABLE IF NOT EXISTS file_limits(singleton INTEGER PRIMARY KEY CHECK(singleton=1),max_bytes INTEGER NOT NULL,total_bytes INTEGER NOT NULL,max_files INTEGER NOT NULL); CREATE TABLE IF NOT EXISTS conversation_read(scope TEXT NOT NULL,peer TEXT NOT NULL,last_row INTEGER NOT NULL,PRIMARY KEY(scope,peer));")
	return e
}
func (c *chatProfile) desktopKey() []byte {
	mac := hmac.New(sha256.New, c.keys.Preview)
	mac.Write([]byte("p2pchat/desktop-preferences/v1"))
	return mac.Sum(nil)
}
func (c *chatProfile) desktopAAD(name string) []byte {
	return []byte("p2pchat/desktop-pref/v1\x00" + c.account.Peer + "\x00" + name)
}
func (c *chatProfile) loadNetwork() (networkConfig, error) {
	var cfg networkConfig
	var raw []byte
	e := c.store.db.QueryRow("SELECT sealed FROM desktop_preferences WHERE name='network'").Scan(&raw)
	if e == sql.ErrNoRows {
		return networkConfig{Listen: "/ip4/127.0.0.1/tcp/0", Connect: []string{}, Mailboxes: []string{}, Relays: []string{}, Bootstrap: []string{}, DiscoverCIDRs: []string{}}, nil
	}
	if e != nil {
		return cfg, e
	}
	var slot sealedSlot
	if e = readJSONBounded(bytes.NewReader(raw), 140000, &slot); e != nil {
		return cfg, e
	}
	key := c.desktopKey()
	defer clear(key)
	data, e := openSlot(key, slot, c.desktopAAD("network"))
	if e != nil {
		return cfg, e
	}
	defer clear(data)
	e = readJSONBounded(bytes.NewReader(data), 100000, &cfg)
	return cfg, e
}
func (c *chatProfile) saveNetwork(cfg networkConfig) (networkConfig, error) {
	p, e := c.validateNetworkConfig(cfg)
	if e != nil {
		return cfg, e
	}
	data, e := json.Marshal(p.Config)
	if e != nil {
		return cfg, e
	}
	defer clear(data)
	if len(data) > 100000 {
		return cfg, fmt.Errorf("configuration too large")
	}
	key := c.desktopKey()
	defer clear(key)
	slot, e := sealSlot(key, data, c.desktopAAD("network"))
	if e != nil {
		return cfg, e
	}
	raw, e := json.Marshal(slot)
	if e != nil {
		return cfg, e
	}
	_, e = c.store.db.Exec("INSERT INTO desktop_preferences VALUES('network',?) ON CONFLICT(name) DO UPDATE SET sealed=excluded.sealed", raw)
	return p.Config, e
}

type localFileLimits struct {
	MaxBytes   int64 `json:"maxBytes"`
	TotalBytes int64 `json:"totalBytes"`
	MaxFiles   int   `json:"maxFiles"`
}

func defaultFileLimits(account bool) localFileLimits {
	return localFileLimits{maxAccountFileSize, maxAccountFileSize * fileQuota, fileQuota}
}
func fileLimitsTx(tx *sql.Tx, account bool) (localFileLimits, error) {
	d := defaultFileLimits(account)
	var l localFileLimits
	e := tx.QueryRow("SELECT max_bytes,total_bytes,max_files FROM file_limits WHERE singleton=1").Scan(&l.MaxBytes, &l.TotalBytes, &l.MaxFiles)
	if e == sql.ErrNoRows {
		return d, nil
	}
	if e != nil {
		return l, e
	}
	if l.MaxBytes < 1 || l.MaxBytes > d.MaxBytes || l.TotalBytes < l.MaxBytes || l.TotalBytes > d.TotalBytes || l.MaxFiles < 1 || l.MaxFiles > d.MaxFiles {
		return l, fmt.Errorf("invalid local file limits")
	}
	return l, nil
}
func (c *chatProfile) fileUsage(tx *sql.Tx, account bool) (int, int64, error) {
	rs, e := c.readAccountFiles(tx)
	if e != nil {
		return 0, 0, e
	}
	n := 0
	var size int64
	for _, r := range rs {
		if r.state == "cancelled" || r.state == "expired" || r.state == "purged" {
			continue
		}
		_, f, e := c.accountFileMessage(tx, r.id, r.author)
		if e != nil {
			return 0, 0, e
		}
		n++
		size += f.Size
	}
	return n, size, nil
}

// Prune only expired outgoing/unfinished payloads, never completed
// incoming files or metadata/receipt tombstones.
func (c *chatProfile) checkLocalFileCapacity(tx *sql.Tx, account bool, size int64) error {
	l, e := fileLimitsTx(tx, account)
	if e != nil {
		return e
	}
	n, used, e := c.fileUsage(tx, account)
	if e != nil {
		return e
	}
	if size < 1 || size > l.MaxBytes || n >= l.MaxFiles || size > l.TotalBytes-used {
		return fmt.Errorf("local file storage quota exceeded")
	}
	return nil
}
func (c *chatProfile) fileSettings(l *localFileLimits) (any, error) {
	if c.authorityOnly() {
		return nil, fmt.Errorf("offline root has no live file transfers")
	}
	tx, e := c.store.db.Begin()
	if e != nil {
		return nil, e
	}
	defer tx.Rollback()
	root, e := accountRootTx(tx)
	if e != nil && e != sql.ErrNoRows {
		return nil, e
	}
	if root == "" {
		return nil, fmt.Errorf("approved account device required")
	}
	account := true
	if e = pruneAccountFiles(tx, time.Now()); e != nil {
		return nil, e
	}
	d := defaultFileLimits(account)
	if l != nil {
		if l.MaxBytes < 1 || l.MaxBytes > d.MaxBytes || l.TotalBytes < l.MaxBytes || l.TotalBytes > d.TotalBytes || l.MaxFiles < 1 || l.MaxFiles > d.MaxFiles {
			return nil, fmt.Errorf("limits outside protocol hard caps")
		}
		if _, e = tx.Exec("INSERT INTO file_limits VALUES(1,?,?,?) ON CONFLICT(singleton) DO UPDATE SET max_bytes=excluded.max_bytes,total_bytes=excluded.total_bytes,max_files=excluded.max_files", l.MaxBytes, l.TotalBytes, l.MaxFiles); e != nil {
			return nil, e
		}
	}
	current, e := fileLimitsTx(tx, account)
	if e != nil {
		return nil, e
	}
	n, used, e := c.fileUsage(tx, account)
	if e != nil {
		return nil, e
	}
	return map[string]any{"Limits": current, "HardLimits": d, "ReservedBytes": used, "ActiveFiles": n}, tx.Commit()
}

// Keep metadata and authenticated receipt evidence; never purge live
// transfers or reactivate an accepted offer after local deletion.
func (c *chatProfile) purgeCompletedFile(other peer.ID, id string) error {
	tx, e := c.store.db.Begin()
	if e != nil {
		return e
	}
	defer tx.Rollback()
	root, e := accountRootTx(tx)
	if e != nil && e != sql.ErrNoRows {
		return e
	}
	if root == "" {
		return fmt.Errorf("approved account device required")
	}
	table, chunks, key := "account_files", "account_file_chunks", "friend"
	// Incoming confirmed means a durable signed receipt has already been
	// accepted; outgoing payloads must expire first to preserve late delivery.
	res, e := tx.Exec("UPDATE "+table+" SET state='purged' WHERE id=? AND "+key+"=? AND direction='incoming' AND state='confirmed'", id, other.String())
	if e != nil {
		return e
	}
	n, e := res.RowsAffected()
	if e != nil {
		return e
	}
	if n != 1 {
		return fmt.Errorf("only confirmed incoming files can be locally purged")
	}
	if _, e = tx.Exec("DELETE FROM "+chunks+" WHERE id=?", id); e != nil {
		return e
	}
	return tx.Commit()
}

type conversationIndexRow struct {
	Peer          string
	LastTimestamp int64
	Unread        int
	LastRow       int64
}

func (c *chatProfile) conversationIndex() ([]conversationIndexRow, error) {
	tx, e := c.store.db.Begin()
	if e != nil {
		return nil, e
	}
	defer tx.Rollback()
	root, e := accountRootTx(tx)
	if e != nil && e != sql.ErrNoRows {
		return nil, e
	}
	scope := root.String()
	if root == "" {
		return []conversationIndexRow{}, nil
	}
	q := "SELECT friend,MAX(ts),SUM(unread),MAX(lastrow) FROM (SELECT sender AS friend,issued AS ts,CASE WHEN rowid>COALESCE((SELECT last_row FROM conversation_read WHERE scope=? AND peer=account_messages.sender),0) THEN 1 ELSE 0 END AS unread,rowid AS lastrow FROM account_messages WHERE recipient=? UNION ALL SELECT recipient,issued,0,0 FROM account_messages WHERE sender=?) GROUP BY friend ORDER BY 2 DESC"
	args := []any{scope, scope, scope}
	rows, e := tx.Query(q, args...)
	if e != nil {
		return nil, e
	}
	out := []conversationIndexRow{}
	for rows.Next() {
		var v conversationIndexRow
		if e = rows.Scan(&v.Peer, &v.LastTimestamp, &v.Unread, &v.LastRow); e != nil {
			rows.Close()
			return nil, e
		}
		out = append(out, v)
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return nil, e
	}
	return out, tx.Commit()
}
func (c *chatProfile) markConversationRead(other peer.ID, watermark int64) error {
	if watermark < 0 {
		return fmt.Errorf("invalid read marker")
	}
	tx, e := c.store.db.Begin()
	if e != nil {
		return e
	}
	defer tx.Rollback()
	root, e := accountRootTx(tx)
	if e != nil && e != sql.ErrNoRows {
		return e
	}
	var maxRow int64
	if root == "" {
		return fmt.Errorf("approved account device required")
	}
	e = tx.QueryRow("SELECT COALESCE(MAX(rowid),0) FROM account_messages WHERE sender=? AND recipient=?", other.String(), root.String()).Scan(&maxRow)
	if e != nil {
		return e
	}
	if watermark > maxRow {
		return fmt.Errorf("read marker not observed")
	}
	_, e = tx.Exec("INSERT INTO conversation_read VALUES(?,?,?) ON CONFLICT(scope,peer) DO UPDATE SET last_row=MAX(last_row,excluded.last_row)", root.String(), other.String(), watermark)
	if e != nil {
		return e
	}
	return tx.Commit()
}
