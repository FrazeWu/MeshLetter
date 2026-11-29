package main

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/libp2p/go-libp2p/core/peer"
	"golang.org/x/crypto/chacha20poly1305"
)

const fileOfferPrefix = "p2pchat-file-v1:"
const fileChunkSize = 65536
const maxFileSize = 1048576
const maxAccountFileSize = 32 * 1048576
const fileQuota = 16
const fileReceiptDomain = "p2pchat/file-receipt/v1\x00"

type fileManifest struct {
	Version   int    `json:"version"`
	ID        string `json:"id"`
	Sender    string `json:"sender"`
	Recipient string `json:"recipient"`
	Name      string `json:"name"`
	Size      int64  `json:"size"`
	Hash      string `json:"sha256"`
	Key       string `json:"key"`
	Token     string `json:"token"`
	Expires   int64  `json:"expires"`
}

func (m fileManifest) count() int { return int((m.Size + fileChunkSize - 1) / fileChunkSize) }
func (m fileManifest) chunkLen(index int) int {
	if index < 0 || index >= m.count() {
		return 0
	}
	return int(min(int64(fileChunkSize), m.Size-int64(index)*fileChunkSize))
}
func validFileName(s string) bool {
	if s == "" || s == "." || s == ".." || len(s) > 240 || !utf8.ValidString(s) || strings.ContainsAny(s, "/\\:") || strings.TrimSpace(s) != s || strings.HasSuffix(s, ".") {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) || r >= 0x202a && r <= 0x202e || r >= 0x2066 && r <= 0x2069 {
			return false
		}
	}
	return true
}
func decode32(s string) ([]byte, error) {
	b, e := base64.RawStdEncoding.Strict().DecodeString(s)
	if e != nil || len(b) != 32 {
		return nil, fmt.Errorf("invalid key/hash length")
	}
	return b, nil
}
func (m fileManifest) validate(from, to peer.ID, now time.Time) error {
	return m.validateLimit(from, to, now, maxFileSize)
}
func (m fileManifest) validateAccount(from, to peer.ID, now time.Time) error {
	return m.validateLimit(from, to, now, maxAccountFileSize)
}
func (m fileManifest) validateLimit(from, to peer.ID, now time.Time, limit int64) error {
	id, e := uuid.Parse(m.ID)
	if e != nil || id.Version() != 4 || id.String() != m.ID || m.Version != 1 || m.Sender != from.String() || m.Recipient != to.String() || from == to || !validFileName(m.Name) || m.Size < 1 || m.Size > limit || m.Expires <= now.UnixMilli() || m.Expires > now.Add(30*24*time.Hour).UnixMilli() {
		return fmt.Errorf("invalid file offer")
	}
	for _, s := range []string{m.Hash, m.Key, m.Token} {
		b, e := decode32(s)
		if e != nil {
			return e
		}
		clear(b)
	}
	return nil
}
func parseFileOffer(text string) (fileManifest, error) {
	var m fileManifest
	if !strings.HasPrefix(text, fileOfferPrefix) {
		return m, fmt.Errorf("not a file offer")
	}
	e := readJSONBounded(strings.NewReader(strings.TrimPrefix(text, fileOfferPrefix)), 4096, &m)
	return m, e
}
func fileAAD(m fileManifest, index int) []byte {
	// Bind the entire immutable manifest and the chunk position.
	raw, _ := eventBytes("p2pchat/file-manifest/v1\x00", m)
	return []byte(fmt.Sprintf("p2pchat/file-chunk/v1\x00%s\x00%d", digest64(raw), index))
}
func encryptChunk(m fileManifest, index int, plain []byte) ([]byte, error) {
	if m.chunkLen(index) != len(plain) || len(plain) == 0 {
		return nil, fmt.Errorf("wrong chunk size")
	}
	key, e := decode32(m.Key)
	if e != nil {
		return nil, e
	}
	defer clear(key)
	a, e := chacha20poly1305.NewX(key)
	if e != nil {
		return nil, e
	}
	nonce, e := randomBytes(a.NonceSize())
	if e != nil {
		return nil, e
	}
	return a.Seal(nonce, nonce, plain, fileAAD(m, index)), nil
}
func decryptChunk(m fileManifest, index int, raw []byte) ([]byte, error) {
	if m.chunkLen(index) == 0 || len(raw) != m.chunkLen(index)+chacha20poly1305.NonceSizeX+chacha20poly1305.Overhead {
		return nil, fmt.Errorf("wrong ciphertext size")
	}
	key, e := decode32(m.Key)
	if e != nil {
		return nil, e
	}
	defer clear(key)
	a, e := chacha20poly1305.NewX(key)
	if e != nil {
		return nil, e
	}
	return a.Open(nil, raw[:a.NonceSize()], raw[a.NonceSize():], fileAAD(m, index))
}
func (c *chatProfile) initFiles() error {
	_, e := c.store.db.Exec("CREATE TABLE IF NOT EXISTS files(id TEXT PRIMARY KEY,peer TEXT NOT NULL,direction TEXT NOT NULL,name TEXT NOT NULL,size INTEGER NOT NULL,hash TEXT NOT NULL,token_hash TEXT,expires INTEGER NOT NULL,issued INTEGER NOT NULL,message TEXT,state TEXT NOT NULL,receipt BLOB); CREATE TABLE IF NOT EXISTS file_chunks(id TEXT NOT NULL,idx INTEGER NOT NULL,data BLOB NOT NULL,PRIMARY KEY(id,idx)); CREATE TABLE IF NOT EXISTS file_tickets(id TEXT PRIMARY KEY,record BLOB NOT NULL); CREATE TABLE IF NOT EXISTS file_replicas(id TEXT NOT NULL,mailbox TEXT NOT NULL,state TEXT NOT NULL,receipt BLOB,PRIMARY KEY(id,mailbox));")
	return e
}
func fileCapacity(tx *sql.Tx) error {
	var n int
	if e := tx.QueryRow("SELECT count(*) FROM files WHERE state NOT IN ('cancelled','purged','expired') AND NOT(direction='outgoing' AND state='delivered' AND expires<=?)", time.Now().UnixMilli()).Scan(&n); e != nil {
		return e
	}
	if n >= fileQuota {
		return fmt.Errorf("file quota reached")
	}
	if e := tx.QueryRow("SELECT count(*) FROM files").Scan(&n); e != nil {
		return e
	}
	if n >= 256 {
		return fmt.Errorf("file metadata quota reached")
	}
	return nil
}
func (c *chatProfile) queueFile(to peer.ID, path string, now time.Time) (string, error) {
	if !c.allowed(to) {
		return "", fmt.Errorf("untrusted contact")
	}
	st, e := os.Lstat(path)
	if e != nil {
		return "", e
	}
	if !st.Mode().IsRegular() || st.Size() < 1 || st.Size() > maxFileSize || !validFileName(filepath.Base(path)) {
		return "", fmt.Errorf("file must be regular, 1 byte..1 MiB and have a valid name")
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
	hash := sha256.New()
	n, e := io.Copy(hash, io.LimitReader(f, maxFileSize+1))
	if e != nil || n != st.Size() {
		return "", fmt.Errorf("source size changed")
	}
	if _, e = f.Seek(0, io.SeekStart); e != nil {
		return "", e
	}
	contact, e := c.readContact(to)
	if e != nil {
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
	m := fileManifest{1, uuid.NewString(), c.account.Peer, to.String(), filepath.Base(path), n, base64.RawStdEncoding.EncodeToString(hash.Sum(nil)), base64.RawStdEncoding.EncodeToString(key), base64.RawStdEncoding.EncodeToString(token), min(now.Add(7*24*time.Hour).UnixMilli(), contact.Body.Expires)}
	if e = m.validate(c.store.owner, to, now); e != nil {
		return "", e
	}
	b, e := json.Marshal(m)
	if e != nil {
		return "", e
	}
	if e = c.initFiles(); e != nil {
		return "", e
	}
	_, e = c.queueText(to, fileOfferPrefix+string(b), now, func(tx *sql.Tx) error {
		if e := c.checkLocalFileCapacity(tx, false, m.Size); e != nil {
			return e
		}
		if e := fileCapacity(tx); e != nil {
			return e
		}
		if _, e := tx.Exec("INSERT INTO files(id,peer,direction,name,size,hash,token_hash,expires,issued,state) VALUES(?,?,?,?,?,?,?,?,?,?)", m.ID, to.String(), "outgoing", m.Name, m.Size, m.Hash, digest64(token), m.Expires, now.UnixMilli(), "offered"); e != nil {
			return e
		}
		hash2 := sha256.New()
		buf := make([]byte, fileChunkSize)
		defer clear(buf)
		hashes := make([]string, 0, m.count())
		for i := 0; i < m.count(); i++ {
			chunk := buf[:m.chunkLen(i)]
			if _, e := io.ReadFull(f, chunk); e != nil {
				return e
			}
			hash2.Write(chunk)
			raw, e := encryptChunk(m, i, chunk)
			if e != nil {
				return e
			}
			hashes = append(hashes, digest64(raw))
			if _, e = tx.Exec("INSERT INTO file_chunks VALUES(?,?,?)", m.ID, i, raw); e != nil {
				return e
			}
		}
		var end [1]byte
		if n, e := f.Read(end[:]); n != 0 || e != io.EOF {
			return fmt.Errorf("source grew while reading")
		}
		if !bytes.Equal(hash.Sum(nil), hash2.Sum(nil)) {
			return fmt.Errorf("source changed while reading")
		}
		if len(contact.Body.Mailboxes) > 0 {
			manifest, e := eventBytes("", m)
			if e != nil {
				return e
			}
			t, e := signEvent(c.keys.Identity, fileTicketDomain, replicaTicketBody{1, m.ID, m.Sender, m.Recipient, m.Size, now.UnixMilli(), m.Expires, digest64(manifest), hashes, contact, nil, ""})
			if e != nil {
				return e
			}
			if e = verifyReplicaTicket(t, now); e != nil {
				return e
			}
			raw, e := eventBytes("", t)
			if e != nil {
				return e
			}
			if _, e = tx.Exec("INSERT INTO file_tickets VALUES(?,?)", m.ID, raw); e != nil {
				return e
			}
		}
		return nil
	})
	if e != nil {
		return "", e
	}
	return m.ID, nil
}
func (c *chatProfile) incomingOffer(from peer.ID, message string, now time.Time) (fileManifest, error) {
	var m fileManifest
	var raw []byte
	var received int64
	if e := c.store.db.QueryRow("SELECT packet,received FROM inbox WHERE sender=? AND id=?", from.String(), message).Scan(&raw, &received); e != nil {
		return m, e
	}
	p, e := parseOfflinePacket(raw)
	if e != nil {
		return m, e
	}
	if !c.allowedAt(from, &p.Body.Header.Issued) {
		return m, fmt.Errorf("offer no longer authorized")
	}
	text, e := decryptPacket(p, c.store.owner, c.keys.Encryption, time.UnixMilli(received), mailboxScope)
	if e != nil {
		return m, e
	}
	m, e = parseFileOffer(text)
	if e != nil {
		return m, e
	}
	return m, m.validate(from, c.store.owner, now)
}
func (c *chatProfile) acceptFile(from peer.ID, message string, now time.Time) (string, error) {
	m, e := c.incomingOffer(from, message, now)
	if e != nil {
		return "", e
	}
	if e = c.initFiles(); e != nil {
		return "", e
	}
	tx, e := c.store.db.Begin()
	if e != nil {
		return "", e
	}
	defer tx.Rollback()
	var oldPeer, oldMessage string
	e = tx.QueryRow("SELECT peer,message FROM files WHERE id=? AND direction='incoming'", m.ID).Scan(&oldPeer, &oldMessage)
	if e == nil {
		if oldPeer != from.String() || oldMessage != message {
			return "", fmt.Errorf("transfer ID conflict")
		}
		return m.ID, tx.Commit()
	}
	if e != sql.ErrNoRows {
		return "", e
	}
	if e = c.checkLocalFileCapacity(tx, false, m.Size); e != nil {
		return "", e
	}
	if e = fileCapacity(tx); e != nil {
		return "", e
	}
	if _, e = tx.Exec("INSERT INTO files(id,peer,direction,name,size,hash,expires,issued,message,state) VALUES(?,?,?,?,?,?,?,?,?,?)", m.ID, from.String(), "incoming", m.Name, m.Size, m.Hash, m.Expires, now.UnixMilli(), message, "accepted"); e != nil {
		return "", e
	}
	return m.ID, tx.Commit()
}
func (c *chatProfile) verifyFile(m fileManifest, w io.Writer) error {
	hash := sha256.New()
	for i := 0; i < m.count(); i++ {
		var raw []byte
		if e := c.store.db.QueryRow("SELECT data FROM file_chunks WHERE id=? AND idx=?", m.ID, i).Scan(&raw); e != nil {
			return e
		}
		plain, e := decryptChunk(m, i, raw)
		if e != nil {
			return e
		}
		_, e = hash.Write(plain)
		if e == nil && w != nil {
			var n int
			n, e = w.Write(plain)
			if e == nil && n != len(plain) {
				e = io.ErrShortWrite
			}
		}
		clear(plain)
		if e != nil {
			return e
		}
	}
	if base64.RawStdEncoding.EncodeToString(hash.Sum(nil)) != m.Hash {
		return fmt.Errorf("whole-file hash mismatch")
	}
	return nil
}
func (c *chatProfile) saveFile(from peer.ID, id, path string) error {
	if strings.HasPrefix(id, "legacy:") {
		return c.saveLegacyFile(from, id, path)
	}
	if e := c.initFiles(); e != nil {
		return e
	}
	var message, state string
	if e := c.store.db.QueryRow("SELECT message,state FROM files WHERE id=? AND peer=? AND direction='incoming'", id, from.String()).Scan(&message, &state); e != nil {
		return e
	}
	if state != "received" && state != "confirmed" {
		return fmt.Errorf("file not complete")
	}
	// A completed file may be saved after its transport expiry. Verify against the
	// originally accepted envelope time, then verify every stored ciphertext chunk.
	var accepted int64
	if e := c.store.db.QueryRow("SELECT received FROM inbox WHERE sender=? AND id=?", from.String(), message).Scan(&accepted); e != nil {
		return e
	}
	m, e := c.incomingOffer(from, message, time.UnixMilli(accepted))
	if e != nil {
		return e
	}
	if m.ID != id {
		return fmt.Errorf("transfer binding mismatch")
	}
	f, e := os.CreateTemp(filepath.Dir(path), ".p2pchat-file-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if e = c.verifyFile(m, f); e != nil {
		return e
	}
	if e = f.Sync(); e != nil {
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	// Atomic no-overwrite publication, no automatic opening or execution.
	if e = os.Link(f.Name(), path); e != nil {
		return e
	}
	return syncDir(filepath.Dir(path))
}

type fileOfferSummary struct {
	ID, Name      string
	Size, Expires int64
}
type fileSummary struct {
	ID, Peer, Direction, Name, State string
	Size                             int64
	Chunks                           int
	TotalChunks                      int  `json:",omitempty"`
	RelayCache                       bool `json:",omitempty"`
	StoredReplicas                   int  `json:",omitempty"`
	SiblingStoredReplicas            int  `json:",omitempty"`
	CachedDevices                    int  `json:",omitempty"`
	DeliveredDevices                 int  `json:",omitempty"`
	ExpectedDevices                  int  `json:",omitempty"`
}

func (c *chatProfile) filesList() ([]fileSummary, error) {
	if e := c.initFiles(); e != nil {
		return nil, e
	}
	rows, e := c.store.db.Query("SELECT id,peer,direction,name,state,size,(SELECT count(*) FROM file_chunks WHERE id=files.id),(SELECT count(*) FROM file_replicas WHERE id=files.id AND state='stored') FROM files ORDER BY id")
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := make([]fileSummary, 0)
	for rows.Next() {
		var f fileSummary
		if e = rows.Scan(&f.ID, &f.Peer, &f.Direction, &f.Name, &f.State, &f.Size, &f.Chunks, &f.StoredReplicas); e != nil {
			return nil, e
		}
		out = append(out, f)
	}
	if e = rows.Err(); e != nil {
		return nil, e
	}
	rows.Close()
	arch, e := c.legacyFileList()
	if e != nil {
		return nil, e
	}
	return append(out, arch...), nil
}
