package main

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/libp2p/go-libp2p/core/peer"
)

const accountFilePrefix = "p2pchat-account-file-v1:"

type accountFileRecord struct {
	id, author, friend, direction, state string
	issued, expires                      int64
}

func (c *chatProfile) initAccountFiles() error {
	_, e := c.store.db.Exec("CREATE TABLE IF NOT EXISTS account_files(id TEXT PRIMARY KEY,author TEXT NOT NULL,friend TEXT NOT NULL,direction TEXT NOT NULL,state TEXT NOT NULL,issued INTEGER NOT NULL,expires INTEGER NOT NULL); CREATE TABLE IF NOT EXISTS account_file_chunks(id TEXT NOT NULL,idx INTEGER NOT NULL,data BLOB NOT NULL,PRIMARY KEY(id,idx)); CREATE TABLE IF NOT EXISTS account_file_tickets(id TEXT NOT NULL,device TEXT NOT NULL,record BLOB NOT NULL,expires INTEGER NOT NULL,PRIMARY KEY(id,device)); CREATE TABLE IF NOT EXISTS account_file_replicas(id TEXT NOT NULL,device TEXT NOT NULL,mailbox TEXT NOT NULL,ticket_digest TEXT NOT NULL,state TEXT NOT NULL,receipt BLOB,attempted INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(id,device,mailbox));")
	if e != nil {
		return e
	}
	return c.initAccountFileDirect()
}
func parseAccountFile(m accountMessage) (fileManifest, error) {
	var f fileManifest
	b := m.Body
	if b.Version != 2 || !strings.HasPrefix(b.Text, accountFilePrefix) {
		return f, fmt.Errorf("not an account file offer")
	}
	if e := readJSONBounded(strings.NewReader(strings.TrimPrefix(b.Text, accountFilePrefix)), 4096, &f); e != nil {
		return f, e
	}
	from, e := peer.Decode(b.Sender)
	if e != nil {
		return f, e
	}
	to, e := peer.Decode(b.Recipient)
	if e != nil {
		return f, e
	}
	if f.ID != b.ID || f.Expires-b.Issued > 7*86400000 {
		return f, fmt.Errorf("account file offer binding mismatch")
	}
	if e = f.validateAccount(from, to, time.UnixMilli(b.Issued)); e != nil {
		return f, e
	}
	canonical, e := eventBytes("", f)
	if e != nil {
		return f, e
	}
	if b.Text != accountFilePrefix+string(canonical) {
		return f, fmt.Errorf("noncanonical account file manifest")
	}
	return f, nil
}
func pruneAccountFiles(tx *sql.Tx, now time.Time) error {
	if _, e := tx.Exec("DELETE FROM account_file_chunks WHERE id IN (SELECT id FROM account_files WHERE expires<=? AND (direction='outgoing' OR state='accepted' OR state='caching'))", now.UnixMilli()); e != nil {
		return e
	}
	_, e := tx.Exec("UPDATE account_files SET state='expired' WHERE expires<=? AND state IN ('offered','accepted','caching')", now.UnixMilli())
	return e
}
func accountFileCap(tx *sql.Tx) error {
	if e := pruneAccountFiles(tx, time.Now()); e != nil {
		return e
	}
	var n int
	if e := tx.QueryRow("SELECT count(*) FROM account_files WHERE state NOT IN ('cancelled','expired','purged')").Scan(&n); e != nil {
		return e
	}
	if n >= fileQuota {
		return fmt.Errorf("account file active quota reached")
	}
	if e := tx.QueryRow("SELECT count(*) FROM account_files").Scan(&n); e != nil {
		return e
	}
	if n >= 256 {
		return fmt.Errorf("account file metadata quota reached")
	}
	return nil
}
func (c *chatProfile) queueAccountFile(friend peer.ID, path string, now time.Time) (string, error) {
	st, e := os.Lstat(path)
	if e != nil {
		return "", e
	}
	if !st.Mode().IsRegular() || st.Size() < 1 || st.Size() > maxAccountFileSize || !validFileName(filepath.Base(path)) {
		return "", fmt.Errorf("file must be regular, 1 byte..32 MiB and have a valid name")
	}
	f, e := os.Open(path)
	if e != nil {
		return "", e
	}
	defer f.Close()
	actual, e := f.Stat()
	if e != nil || !os.SameFile(st, actual) {
		return "", fmt.Errorf("source changed")
	}
	// Two bounded streaming passes: hash the source, then encrypt chunks
	// in a single durable transaction. Re-hash the second pass to detect
	// mutation (including same-size writes) before committing the offer.
	hash := sha256.New()
	n, e := io.Copy(hash, io.LimitReader(f, maxAccountFileSize+1))
	if e != nil || n != st.Size() {
		return "", fmt.Errorf("source size changed")
	}
	want := base64.RawStdEncoding.EncodeToString(hash.Sum(nil))
	if _, e = f.Seek(0, io.SeekStart); e != nil {
		return "", e
	}
	key, e := randomBytes(32)
	if e != nil {
		return "", e
	}
	defer clear(key)
	token, e := randomBytes(32)
	if e != nil {
		return "", e
	}
	defer clear(token)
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
	if e = accountFileCap(tx); e != nil {
		return "", e
	}
	if e = c.checkLocalFileCapacity(tx, true, n); e != nil {
		return "", e
	}
	// Direct payload delivery requires no mailbox card. Queue while offline;
	// the optional mailbox transport still requires an authenticated card.
	reg, e := accountRegistryTx(tx, root)
	if e != nil {
		return "", e
	}
	if e = activeDevice(reg, root, c.store.owner, now); e != nil {
		return "", e
	}
	manifest := fileManifest{1, uuid.NewString(), root.String(), friend.String(), filepath.Base(path), n, want, base64.RawStdEncoding.EncodeToString(key), base64.RawStdEncoding.EncodeToString(token), now.Add(7 * 24 * time.Hour).UnixMilli()}
	raw, e := eventBytes("", manifest)
	if e != nil {
		return "", e
	}
	defer clear(raw)
	m, e := signEvent(c.keys.Identity, accountMessageDomain, accountMessageBody{2, manifest.ID, root.String(), friend.String(), c.account.Peer, now.UnixMilli(), accountFilePrefix + string(raw)})
	if e != nil {
		return "", e
	}
	if e = validateAccountMessage(tx, m, now); e != nil {
		return "", e
	}
	if _, e = c.putAccountMessage(tx, m); e != nil {
		return "", e
	}
	if _, e = tx.Exec("INSERT INTO account_files VALUES(?,?,?,?,?,?,?)", manifest.ID, c.account.Peer, friend.String(), "outgoing", "offered", now.UnixMilli(), manifest.Expires); e != nil {
		return "", e
	}
	hash.Reset()
	buf := make([]byte, fileChunkSize)
	defer clear(buf)
	for i := 0; i < manifest.count(); i++ {
		plain := buf[:manifest.chunkLen(i)]
		if _, e = io.ReadFull(f, plain); e != nil {
			return "", fmt.Errorf("source changed during encryption: %w", e)
		}
		if _, e = hash.Write(plain); e != nil {
			return "", e
		}
		chunk, e := encryptChunk(manifest, i, plain)
		clear(plain)
		if e != nil {
			return "", e
		}
		if _, e = tx.Exec("INSERT INTO account_file_chunks VALUES(?,?,?)", manifest.ID, i, chunk); e != nil {
			return "", e
		}
	}
	if n, e := f.Read(buf[:1]); n != 0 || e != io.EOF {
		return "", fmt.Errorf("source grew during encryption")
	}
	if base64.RawStdEncoding.EncodeToString(hash.Sum(nil)) != want {
		return "", fmt.Errorf("source content changed during encryption")
	}
	return manifest.ID, tx.Commit()
}
func (c *chatProfile) accountFileMessage(tx *sql.Tx, id, author string) (accountMessage, fileManifest, error) {
	var m accountMessage
	var f fileManifest
	var sealed []byte
	var digest string
	if e := tx.QueryRow("SELECT sealed,digest FROM account_messages WHERE author=? AND id=?", author, id).Scan(&sealed, &digest); e != nil {
		return m, f, e
	}
	m, e := c.openAccountMessage(sealed, author, id, digest)
	if e != nil {
		return m, f, e
	}
	if m.Body.Author != author || m.Body.ID != id {
		return m, f, fmt.Errorf("account file message index mismatch")
	}
	a, e := peer.Decode(author)
	if e != nil {
		return m, f, e
	}
	if e = verifyEvent(m, accountMessageDomain, a); e != nil {
		return m, f, e
	}
	f, e = parseAccountFile(m)
	return m, f, e
}
func (c *chatProfile) accountFileOfferAllowed(tx *sql.Tx, m accountMessage, f fileManifest, root, friend peer.ID, now time.Time) error {
	if !(f.Sender == root.String() && f.Recipient == friend.String() || f.Recipient == root.String() && f.Sender == friend.String()) {
		return fmt.Errorf("unrelated account file")
	}
	if f.Expires <= now.UnixMilli() {
		return fmt.Errorf("account file expired")
	}
	own, e := accountRegistryTx(tx, root)
	if e != nil {
		return e
	}
	if e = activeDevice(own, root, c.store.owner, now); e != nil {
		return e
	}
	if e = c.accountFriendAllowed(tx, root, friend, &m.Body.Issued, now); e != nil {
		return e
	}
	return validateAccountMessage(tx, m, now)
}
func (c *chatProfile) acceptAccountFile(friend peer.ID, id string, now time.Time) (string, error) {
	tx, e := c.store.db.Begin()
	if e != nil {
		return "", e
	}
	defer tx.Rollback()
	root, e := accountRootTx(tx)
	if e != nil {
		return "", e
	}
	rows, e := tx.Query("SELECT author FROM account_messages WHERE id=? AND sender=? AND recipient=? LIMIT 2", id, friend.String(), root.String())
	if e != nil {
		return "", e
	}
	var authors []string
	for rows.Next() {
		var a string
		if e = rows.Scan(&a); e != nil {
			rows.Close()
			return "", e
		}
		authors = append(authors, a)
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return "", e
	}
	if len(authors) != 1 {
		return "", fmt.Errorf("missing or ambiguous account file offer")
	}
	m, f, e := c.accountFileMessage(tx, id, authors[0])
	if e != nil {
		return "", e
	}
	if e = c.accountFileOfferAllowed(tx, m, f, root, friend, now); e != nil {
		return "", e
	}
	if cancelled, e := accountFileCancelled(tx, m); e != nil {
		return "", e
	} else if cancelled {
		return "", fmt.Errorf("account file cancelled")
	}
	var author, other, direction string
	e = tx.QueryRow("SELECT author,friend,direction FROM account_files WHERE id=?", id).Scan(&author, &other, &direction)
	if e == nil {
		if author != authors[0] || other != friend.String() || direction != "incoming" {
			return "", fmt.Errorf("account file transfer conflict")
		}
		return id, tx.Commit()
	}
	if e != sql.ErrNoRows {
		return "", e
	}
	if e = accountFileCap(tx); e != nil {
		return "", e
	}
	if e = c.checkLocalFileCapacity(tx, true, f.Size); e != nil {
		return "", e
	}
	if _, e = tx.Exec("INSERT INTO account_files VALUES(?,?,?,?,?,?,?)", id, authors[0], friend.String(), "incoming", "accepted", m.Body.Issued, f.Expires); e != nil {
		return "", e
	}
	return id, tx.Commit()
}
func (c *chatProfile) readAccountFiles(tx *sql.Tx) ([]accountFileRecord, error) {
	rows, e := tx.Query("SELECT id,author,friend,direction,state,issued,expires FROM account_files ORDER BY issued,id")
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := make([]accountFileRecord, 0, fileQuota)
	for rows.Next() {
		var r accountFileRecord
		if e = rows.Scan(&r.id, &r.author, &r.friend, &r.direction, &r.state, &r.issued, &r.expires); e != nil {
			return nil, e
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
func (c *chatProfile) verifyAccountFile(tx *sql.Tx, f fileManifest, w io.Writer) error {
	hash := sha256.New()
	for i := 0; i < f.count(); i++ {
		var raw []byte
		if e := tx.QueryRow("SELECT data FROM account_file_chunks WHERE id=? AND idx=?", f.ID, i).Scan(&raw); e != nil {
			return e
		}
		plain, e := decryptChunk(f, i, raw)
		if e != nil {
			return e
		}
		_, e = hash.Write(plain)
		if e == nil && w != nil {
			n, err := w.Write(plain)
			e = err
			if e == nil && n != len(plain) {
				e = io.ErrShortWrite
			}
		}
		clear(plain)
		if e != nil {
			return e
		}
	}
	if base64.RawStdEncoding.EncodeToString(hash.Sum(nil)) != f.Hash {
		return fmt.Errorf("account file SHA-256 mismatch")
	}
	return nil
}
func (c *chatProfile) saveAccountFile(friend peer.ID, id, path string) error {
	if strings.HasPrefix(id, "legacy:") {
		return c.saveLegacyFile(friend, id, path)
	}
	tx, e := c.store.db.Begin()
	if e != nil {
		return e
	}
	defer tx.Rollback()
	var author, state string
	if e = tx.QueryRow("SELECT author,state FROM account_files WHERE id=? AND friend=? AND direction='incoming'", id, friend.String()).Scan(&author, &state); e != nil {
		return e
	}
	if state != "received" && state != "confirmed" {
		return fmt.Errorf("account file not complete")
	}
	m, f, e := c.accountFileMessage(tx, id, author)
	if e != nil {
		return e
	}
	root, e := accountRootTx(tx)
	if e != nil {
		return e
	}
	if m.Body.Sender != friend.String() || m.Body.Recipient != root.String() {
		return fmt.Errorf("account file identity mismatch")
	}
	tmp, e := os.CreateTemp(filepath.Dir(path), ".p2pchat-account-file-")
	if e != nil {
		return e
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	if e = c.verifyAccountFile(tx, f, tmp); e != nil {
		return e
	}
	if e = tmp.Sync(); e != nil {
		return e
	}
	if e = tmp.Close(); e != nil {
		return e
	}
	if e = tx.Commit(); e != nil {
		return e
	}
	if e = os.Link(tmp.Name(), path); e != nil {
		return e
	}
	return syncDir(filepath.Dir(path))
}
func (c *chatProfile) cancelAccountFile(friend peer.ID, id string) error {
	tx, e := c.store.db.Begin()
	if e != nil {
		return e
	}
	defer tx.Rollback()
	var author, direction, state string
	if e = tx.QueryRow("SELECT author,direction,state FROM account_files WHERE id=? AND friend=?", id, friend.String()).Scan(&author, &direction, &state); e != nil {
		return e
	}
	if direction == "outgoing" && (state == "offered" || state == "caching") {
		m, f, e := c.accountFileMessage(tx, id, author)
		if e != nil {
			return e
		}
		root, e := accountRootTx(tx)
		if e != nil {
			return e
		}
		if e = c.accountFileOfferAllowed(tx, m, f, root, friend, time.Now()); e != nil {
			return e
		}
		proof, e := c.makeAccountFileCancel(m, f, time.Now())
		if e != nil {
			return e
		}
		if e = c.applyAccountFileCancel(tx, m, f, proof, time.Now()); e != nil {
			return e
		}
		return tx.Commit()
	}
	result, e := tx.Exec("UPDATE account_files SET state='cancelled' WHERE id=? AND friend=? AND state='accepted' AND direction='incoming'", id, friend.String())
	if e != nil {
		return e
	}
	n, e := result.RowsAffected()
	if e != nil {
		return e
	}
	if n != 1 {
		return fmt.Errorf("account file is not cancellable")
	}
	if _, e = tx.Exec("DELETE FROM account_file_chunks WHERE id=?", id); e != nil {
		return e
	}
	return tx.Commit()
}
func (c *chatProfile) accountFilesList() ([]fileSummary, error) {
	tx, e := c.store.db.Begin()
	if e != nil {
		return nil, e
	}
	defer tx.Rollback()
	records, e := c.readAccountFiles(tx)
	if e != nil {
		return nil, e
	}
	out := make([]fileSummary, 0, len(records))
	now := time.Now()
	for _, r := range records {
		m, f, e := c.accountFileMessage(tx, r.id, r.author)
		if e != nil {
			return nil, e
		}
		v := fileSummary{ID: r.id, Peer: r.friend, Direction: r.direction, Name: f.Name, State: r.state, Size: f.Size, TotalChunks: f.count(), RelayCache: r.direction == "outgoing" && r.author != c.account.Peer}
		if e = tx.QueryRow("SELECT count(*) FROM account_file_chunks WHERE id=?", r.id).Scan(&v.Chunks); e != nil {
			return nil, e
		}
		if e = tx.QueryRow("SELECT count(*) FROM account_file_replicas r JOIN account_file_tickets t ON t.id=r.id AND t.device=r.device WHERE r.id=? AND r.state='stored' AND t.expires>? AND json_extract(CAST(t.record AS TEXT),'$.body.version') IN (2,3)", r.id, now.UnixMilli()).Scan(&v.StoredReplicas); e != nil {
			return nil, e
		}
		if r.direction == "outgoing" {
			v.SiblingStoredReplicas, v.CachedDevices, e = c.accountSiblingCacheSummary(tx, m, f, now)
			if e != nil {
				return nil, e
			}
		}
		if r.direction == "outgoing" && (r.state == "offered" || r.state == "expired") {
			friend, e := peer.Decode(r.friend)
			if e != nil {
				return nil, e
			}
			reg, e := accountRegistryTx(tx, friend)
			if e != nil {
				return nil, e
			}
			for _, g := range reg.Body.Devices {
				dev, e := peer.Decode(g.Request.Body.Device)
				if e != nil {
					return nil, e
				}
				if activeDevice(reg, friend, dev, now) != nil {
					continue
				}
				v.ExpectedDevices++
				if ok, e := c.hasAccountFileDirectProof(tx, m, f, dev, now); e != nil {
					return nil, e
				} else if ok {
					v.DeliveredDevices++
					continue
				}
				var raw, ticketRaw []byte
				var ticketDigest string
				e = tx.QueryRow("SELECT r.receipt,t.record,r.ticket_digest FROM account_file_replicas r JOIN account_file_tickets t ON r.id=t.id AND r.device=t.device WHERE r.id=? AND r.device=? AND r.state='delivered' AND r.receipt IS NOT NULL AND json_extract(CAST(t.record AS TEXT),'$.body.version') IN (2,3) LIMIT 1", r.id, dev.String()).Scan(&raw, &ticketRaw, &ticketDigest)
				if e == sql.ErrNoRows {
					continue
				}
				if e != nil {
					return nil, e
				}
				// Receipt proof is independently verified on insertion and again for UI.
				var proof replicaReceipt
				if e = readJSONBounded(bytes.NewReader(raw), 2048, &proof); e != nil {
					return nil, e
				}
				var ticket replicaTicket
				if e = readJSONBounded(bytes.NewReader(ticketRaw), maxReplicaTicket, &ticket); e != nil {
					return nil, e
				}
				if digest64(ticketRaw) != ticketDigest || matchAccountFileTicket(ticket, m, f, dev, time.UnixMilli(proof.Body.Received)) != nil || verifyReplicaReceipt(ticket, proof, now) != nil {
					return nil, fmt.Errorf("invalid account file receipt")
				}
				v.DeliveredDevices++
			}
			if v.DeliveredDevices > 0 && v.DeliveredDevices == v.ExpectedDevices {
				v.State = "delivered_all"
			} else if v.DeliveredDevices > 0 {
				v.State = "delivered_some"
			}
		}
		if r.expires <= now.UnixMilli() && (v.State == "offered" || v.State == "accepted" || v.State == "delivered_some") {
			v.State = "expired"
		}
		out = append(out, v)
	}
	return out, tx.Commit()
}

func (c *chatProfile) accountSiblingCacheSummary(tx *sql.Tx, m accountMessage, f fileManifest, now time.Time) (int, int, error) {
	root, e := peer.Decode(f.Sender)
	if e != nil {
		return 0, 0, e
	}
	reg, e := accountRegistryTx(tx, root)
	if e != nil {
		return 0, 0, e
	}
	rows, e := tx.Query("SELECT r.device,r.state,r.ticket_digest,r.receipt,t.record,t.expires FROM account_file_replicas r JOIN account_file_tickets t ON t.id=r.id AND t.device=r.device WHERE r.id=? AND r.state IN ('stored','delivered') AND json_extract(CAST(t.record AS TEXT),'$.body.version')=4", f.ID)
	if e != nil {
		return 0, 0, e
	}
	defer rows.Close()
	stored := 0
	cached := map[string]bool{}
	for rows.Next() {
		var device, state, digest string
		var proofRaw, ticketRaw []byte
		var expiry int64
		if e = rows.Scan(&device, &state, &digest, &proofRaw, &ticketRaw, &expiry); e != nil {
			return 0, 0, e
		}
		d, e := peer.Decode(device)
		if e != nil {
			return 0, 0, e
		}
		if activeDevice(reg, root, d, now) != nil {
			continue
		}
		var ticket replicaTicket
		if e = readJSONBounded(bytes.NewReader(ticketRaw), maxReplicaTicket, &ticket); e != nil {
			return 0, 0, e
		}
		if ticket.Body.Version != 4 || ticket.Body.Expires != expiry || digest64(ticketRaw) != digest {
			return 0, 0, fmt.Errorf("invalid sibling cache index")
		}
		if state == "stored" {
			if expiry > now.UnixMilli() && matchAccountFileTicket(ticket, m, f, d, now) == nil {
				stored++
			}
			continue
		}
		var proof replicaReceipt
		if e = readJSONBounded(bytes.NewReader(proofRaw), 2048, &proof); e != nil {
			return 0, 0, e
		}
		if proof.Body.Payload != nil || matchAccountFileTicket(ticket, m, f, d, time.UnixMilli(proof.Body.Received)) != nil || verifyReplicaReceipt(ticket, proof, now) != nil {
			return 0, 0, fmt.Errorf("invalid sibling cache receipt")
		}
		cached[device] = true
	}
	return stored, len(cached), rows.Err()
}
