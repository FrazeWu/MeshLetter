package main

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/libp2p/go-libp2p/core/peer"
	"golang.org/x/crypto/chacha20poly1305"
)

const legacyArchiveFileQuota = 32 * 1048576
const legacyInlinePrefix = "\x1ep2pchat-attachment-v1:"
const legacyPartPrefix = "\x1ep2pchat-file-part-v1:"
const legacySpoolPrefix = "\x1ep2pchat-file-offer-v1:"

type legacyFileMeta struct {
	Name      string
	Hash      string
	Available bool
}
type legacyPartMeta struct {
	Transfer string `json:"transfer"`
	Name     string `json:"name"`
	Size     int    `json:"size"`
	Hash     string `json:"sha256"`
}
type legacyParts struct {
	meta            legacyPartMeta
	peer, direction string
	data            map[int][]byte
}
type legacyRustFileHeader struct {
	Version   int    `json:"version"`
	ID        string `json:"id"`
	Sender    string `json:"sender"`
	Recipient string `json:"recipient"`
	Size      int    `json:"size"`
	Issued    int64  `json:"issued"`
	Expires   int64  `json:"expires"`
}
type legacyRustTicketBody struct {
	Header legacyRustFileHeader `json:"header"`
	Hashes []string             `json:"hashes"`
}
type legacyRustOffer struct {
	Ticket    signedEvent[legacyRustTicketBody] `json:"ticket"`
	Name      string                            `json:"name"`
	Key       string                            `json:"key"`
	Nonce     string                            `json:"nonce"`
	PlainHash string                            `json:"plain_hash"`
	Nodes     []string                          `json:"nodes"`
}
type legacyCompletion struct {
	Digest    string `json:"digest"`
	Public    string `json:"public"`
	Signature string `json:"signature"`
}
type legacyRustLocal struct {
	Ticket      signedEvent[legacyRustTicketBody] `json:"ticket"`
	Message     string                            `json:"message"`
	Outgoing    bool                              `json:"outgoing"`
	Cancelled   bool                              `json:"cancelled"`
	CancelProof json.RawMessage                   `json:"cancel_proof"`
	Replicas    map[string][]int                  `json:"replicas"`
	Notified    []string                          `json:"notified"`
	Proof       *legacyCompletion                 `json:"proof"`
}

func initLegacyFiles(db *sql.DB) error {
	_, e := db.Exec("CREATE TABLE IF NOT EXISTS legacy_files(id TEXT PRIMARY KEY,peer TEXT NOT NULL,direction TEXT NOT NULL,size INTEGER NOT NULL,meta BLOB NOT NULL,data BLOB)")
	return e
}
func legacyAttachmentName(s string) bool {
	if len(s) == 0 || len(s) > 128 || s == "." || s == ".." || !utf8.ValidString(s) || strings.ContainsAny(s, "/\\") {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}
func legacyUUID(s string) bool {
	u, e := uuid.Parse(s)
	return e == nil && u.Version() == 4 && u.String() == s
}
func legacyFileAAD(owner, id, other, direction string, size int, field string) []byte {
	return []byte(fmt.Sprintf("p2pchat/legacy-file/v1\x00%s\x00%s\x00%s\x00%s\x00%d\x00%s", owner, id, other, direction, size, field))
}
func legacyFileID(owner, other, direction, kind, source string) string {
	return "legacy:" + uuid.NewSHA1(uuid.NameSpaceOID, []byte(owner+"\x00"+other+"\x00"+direction+"\x00"+kind+"\x00"+source)).String()
}

type legacyAttachmentCollector struct {
	src, owner         string
	tx                 *sql.Tx
	key                []byte
	parts              map[string]*legacyParts
	used               int
	recovered, missing int
}

func (c *legacyAttachmentCollector) close() {
	for _, g := range c.parts {
		for _, v := range g.data {
			clear(v)
		}
	}
}
func (c *legacyAttachmentCollector) store(other, direction, kind, source, name string, size int, data []byte) error {
	if !legacyAttachmentName(name) || size < 1 || size > maxFileSize {
		return fmt.Errorf("invalid legacy attachment metadata")
	}
	if data != nil && len(data) != size {
		return fmt.Errorf("legacy attachment size mismatch")
	}
	if c.recovered+c.missing >= 4096 {
		return fmt.Errorf("legacy attachment metadata quota exceeded")
	}
	id := legacyFileID(c.owner, other, direction, kind, source)
	meta := legacyFileMeta{Name: name, Available: data != nil}
	var payload []byte
	if data != nil {
		if c.used+len(data) > legacyArchiveFileQuota {
			return fmt.Errorf("legacy attachment archive exceeds 32 MiB")
		}
		meta.Hash = digest64(data)
		slot, e := sealSlot(c.key, data, legacyFileAAD(c.owner, id, other, direction, size, "data"))
		if e != nil {
			return e
		}
		payload, e = json.Marshal(slot)
		if e != nil {
			return e
		}
	}
	raw, e := json.Marshal(meta)
	if e != nil {
		return e
	}
	defer clear(raw)
	slot, e := sealSlot(c.key, raw, legacyFileAAD(c.owner, id, other, direction, size, "meta"))
	if e != nil {
		return e
	}
	raw, e = json.Marshal(slot)
	if e != nil {
		return e
	}
	if _, e = c.tx.Exec("INSERT INTO legacy_files VALUES(?,?,?,?,?,?)", id, other, direction, size, raw, payload); e != nil {
		return e
	}
	if data == nil {
		c.missing++
	} else {
		c.used += len(data)
		c.recovered++
	}
	return nil
}
func (c *legacyAttachmentCollector) consume(other, mid, direction, text string) (string, error) {
	switch {
	case strings.HasPrefix(text, legacyInlinePrefix):
		var w struct {
			Name string `json:"name"`
			Data string `json:"data"`
		}
		if e := readJSONBounded(strings.NewReader(strings.TrimPrefix(text, legacyInlinePrefix)), 4096, &w); e != nil {
			return "", e
		}
		b, e := base64.RawStdEncoding.Strict().DecodeString(w.Data)
		if e != nil || len(b) == 0 || len(b) > 2048 {
			return "", fmt.Errorf("invalid inline legacy attachment")
		}
		defer clear(b)
		if e = c.store(other, direction, "inline", mid, w.Name, len(b), b); e != nil {
			return "", e
		}
		return "[历史附件：" + w.Name + "；可在文件页导出]", nil
	case strings.HasPrefix(text, legacyPartPrefix):
		var w struct {
			Meta  legacyPartMeta `json:"meta"`
			Index int            `json:"index"`
			Data  string         `json:"data"`
		}
		if e := readJSONBounded(strings.NewReader(strings.TrimPrefix(text, legacyPartPrefix)), 4096, &w); e != nil {
			return "", e
		}
		m := w.Meta
		count := (m.Size + 2047) / 2048
		if !legacyUUID(m.Transfer) || !legacyAttachmentName(m.Name) || m.Size <= 2048 || m.Size > 65536 || w.Index < 0 || w.Index >= count {
			return "", fmt.Errorf("invalid legacy file part")
		}
		if _, e := decode32(m.Hash); e != nil {
			return "", e
		}
		b, e := base64.RawStdEncoding.Strict().DecodeString(w.Data)
		if e != nil || len(b) != min(2048, m.Size-w.Index*2048) {
			return "", fmt.Errorf("invalid legacy part length")
		}
		key := legacyFileID(c.owner, other, direction, "parts", m.Transfer)
		g := c.parts[key]
		if g == nil {
			g = &legacyParts{m, other, direction, map[int][]byte{}}
			c.parts[key] = g
		}
		if g.meta != m {
			clear(b)
			return "", fmt.Errorf("conflicting legacy file manifests")
		}
		if old, ok := g.data[w.Index]; ok {
			defer clear(b)
			if !bytes.Equal(old, b) {
				return "", fmt.Errorf("conflicting legacy file part")
			}
		} else {
			g.data[w.Index] = b
		}
		return "[历史附件分片：" + m.Name + "；请在文件页查看完整性]", nil
	case strings.HasPrefix(text, legacySpoolPrefix):
		var o legacyRustOffer
		if e := readJSONBounded(strings.NewReader(strings.TrimPrefix(text, legacySpoolPrefix)), 4096, &o); e != nil {
			return "", e
		}
		b, e := c.readSpool(o, other, mid, direction)
		if e != nil {
			return "", e
		}
		defer clear(b)
		if e = c.store(other, direction, "spool", mid, o.Name, o.Ticket.Body.Header.Size, b); e != nil {
			return "", e
		}
		if b == nil {
			return "[历史附件：" + o.Name + "；原缓存不完整或已清除]", nil
		}
		return "[历史附件：" + o.Name + "；可在文件页导出]", nil
	default:
		c.missing++
		return "[未支持的历史附件记录；原始数据仍保留]", nil
	}
}
func (c *legacyAttachmentCollector) finish() error {
	for _, g := range c.parts {
		count := (g.meta.Size + 2047) / 2048
		var data []byte
		if len(g.data) == count {
			data = make([]byte, 0, g.meta.Size)
			for i := 0; i < count; i++ {
				data = append(data, g.data[i]...)
			}
			if len(data) != g.meta.Size || digest64(data) != g.meta.Hash {
				clear(data)
				return fmt.Errorf("legacy multipart hash mismatch")
			}
		}
		e := c.store(g.peer, g.direction, "parts", g.meta.Transfer, g.meta.Name, g.meta.Size, data)
		clear(data)
		if e != nil {
			return e
		}
	}
	return nil
}
func (c *legacyAttachmentCollector) readSpool(o legacyRustOffer, other, mid, direction string) ([]byte, error) {
	h := o.Ticket.Body.Header
	from, to := other, c.owner
	if direction == "outgoing" {
		from, to = c.owner, other
	}
	sender, e := peer.Decode(from)
	if e != nil {
		return nil, e
	}
	recipient, e := peer.Decode(to)
	if e != nil {
		return nil, e
	}
	count := (h.Size + 65535) / 65536
	if h.Version != 1 || !legacyUUID(h.ID) || h.Sender != from || h.Recipient != to || h.Size < 1 || h.Size > maxFileSize || h.Issued < 0 || h.Expires <= h.Issued || h.Expires-h.Issued > 7*86400000 || len(o.Ticket.Body.Hashes) != count || !legacyAttachmentName(o.Name) {
		return nil, fmt.Errorf("invalid legacy spool offer")
	}
	if e = verifyEvent(o.Ticket, "p2pchat/file-ticket/v1\x00", sender); e != nil {
		return nil, e
	}
	key, e := decode32(o.Key)
	if e != nil {
		return nil, e
	}
	defer clear(key)
	prefix, e := base64.RawStdEncoding.Strict().DecodeString(o.Nonce)
	if e != nil || len(prefix) != 16 {
		return nil, fmt.Errorf("invalid legacy spool nonce")
	}
	if _, e = decode32(o.PlainHash); e != nil {
		return nil, e
	}
	for _, h := range o.Ticket.Body.Hashes {
		if _, e = decode32(h); e != nil {
			return nil, e
		}
	}
	for _, dir := range []string{filepath.Join(c.src, "files"), filepath.Join(c.src, "files", from+"-"+h.ID)} {
		st, e := os.Lstat(dir)
		if os.IsNotExist(e) {
			return nil, nil
		}
		if e != nil || !st.IsDir() {
			return nil, fmt.Errorf("unsafe legacy file directory")
		}
	}
	dir := filepath.Join(c.src, "files", from+"-"+h.ID)
	raw, e := readProfileFile(dir, "meta.json", 16384)
	if os.IsNotExist(e) {
		return nil, nil
	}
	if e != nil {
		return nil, e
	}
	var local legacyRustLocal
	if e = readJSONBounded(bytes.NewReader(raw), 16384, &local); e != nil {
		return nil, e
	}
	ticket, e := eventBytes("", o.Ticket)
	if e != nil {
		return nil, e
	}
	stored, e := eventBytes("", local.Ticket)
	if e != nil {
		return nil, e
	}
	if !bytes.Equal(ticket, stored) || local.Message != mid || local.Outgoing != (direction == "outgoing") {
		return nil, fmt.Errorf("legacy spool binding mismatch")
	}
	if local.Cancelled {
		return nil, nil
	}
	if local.Proof != nil {
		p := local.Proof
		if p.Digest != digest64(ticket) {
			return nil, fmt.Errorf("legacy spool completion mismatch")
		}
		proof := signedEvent[string]{Body: p.Digest, Public: p.Public, Signature: p.Signature}
		if e = verifyEvent(proof, "p2pchat/file-complete/v1\x00", recipient); e != nil {
			return nil, e
		}
	} else if direction == "incoming" {
		return nil, nil
	}
	a, e := chacha20poly1305.NewX(key)
	if e != nil {
		return nil, e
	}
	head, e := eventBytes("p2pchat/file-chunk/v1\x00", h)
	if e != nil {
		return nil, e
	}
	out := make([]byte, 0, h.Size)
	success := false
	defer func() {
		if !success {
			clear(out)
		}
	}()
	for i := 0; i < count; i++ {
		chunk, e := readProfileFile(dir, fmt.Sprintf("%d.bin", i), 65536+16)
		if os.IsNotExist(e) {
			return nil, nil
		}
		if e != nil {
			return nil, e
		}
		if len(chunk) != min(65536, h.Size-i*65536)+16 || digest64(chunk) != o.Ticket.Body.Hashes[i] {
			return nil, fmt.Errorf("legacy spool chunk hash mismatch")
		}
		var seq [8]byte
		binary.BigEndian.PutUint64(seq[:], uint64(i))
		nonce := append(append([]byte{}, prefix...), seq[:]...)
		aad := append(append([]byte{}, head...), seq[:]...)
		b, e := a.Open(nil, nonce, chunk, aad)
		if e != nil {
			return nil, e
		}
		out = append(out, b...)
		clear(b)
	}
	if len(out) != h.Size || digest64(out) != o.PlainHash {
		return nil, fmt.Errorf("legacy spool whole-file hash mismatch")
	}
	success = true
	return out, nil
}

func (c *chatProfile) legacyFileMeta(id, other, direction string, size int, raw []byte) (legacyFileMeta, error) {
	var m legacyFileMeta
	var slot sealedSlot
	if e := readJSONBounded(bytes.NewReader(raw), 8192, &slot); e != nil {
		return m, e
	}
	key := legacyKey(c.keys.Preview)
	defer clear(key)
	plain, e := openSlot(key, slot, legacyFileAAD(c.account.Peer, id, other, direction, size, "meta"))
	if e != nil {
		return m, e
	}
	defer clear(plain)
	e = readJSONBounded(bytes.NewReader(plain), 4096, &m)
	return m, e
}
func (c *chatProfile) legacyFileList() ([]fileSummary, error) {
	if e := initLegacyFiles(c.store.db); e != nil {
		return nil, e
	}
	rows, e := c.store.db.Query("SELECT id,peer,direction,size,meta FROM legacy_files ORDER BY id")
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []fileSummary{}
	for rows.Next() {
		var v fileSummary
		var raw []byte
		if e = rows.Scan(&v.ID, &v.Peer, &v.Direction, &v.Size, &raw); e != nil {
			return nil, e
		}
		m, e := c.legacyFileMeta(v.ID, v.Peer, v.Direction, int(v.Size), raw)
		if e != nil {
			return nil, e
		}
		v.Name = m.Name
		v.State = "archived_missing"
		if m.Available {
			v.State = "archived_file"
		}
		out = append(out, v)
	}
	return out, rows.Err()
}
func (c *chatProfile) saveLegacyFile(other peer.ID, id, path string) error {
	if e := initLegacyFiles(c.store.db); e != nil {
		return e
	}
	var size int
	var direction string
	var meta, data []byte
	if e := c.store.db.QueryRow("SELECT direction,size,meta,data FROM legacy_files WHERE id=? AND peer=?", id, other.String()).Scan(&direction, &size, &meta, &data); e != nil {
		return e
	}
	m, e := c.legacyFileMeta(id, other.String(), direction, size, meta)
	if e != nil {
		return e
	}
	if !m.Available || size < 1 || size > maxFileSize {
		return fmt.Errorf("legacy attachment incomplete")
	}
	var slot sealedSlot
	if e = readJSONBounded(bytes.NewReader(data), 2*maxFileSize, &slot); e != nil {
		return e
	}
	key := legacyKey(c.keys.Preview)
	defer clear(key)
	plain, e := openSlot(key, slot, legacyFileAAD(c.account.Peer, id, other.String(), direction, size, "data"))
	if e != nil {
		return e
	}
	defer clear(plain)
	h := sha256.Sum256(plain)
	if len(plain) != size || base64.RawStdEncoding.EncodeToString(h[:]) != m.Hash {
		return fmt.Errorf("legacy attachment hash mismatch")
	}
	tmp, e := os.CreateTemp(filepath.Dir(path), ".p2pchat-legacy-export-")
	if e != nil {
		return e
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	if _, e = tmp.Write(plain); e != nil {
		return e
	}
	if e = tmp.Sync(); e != nil {
		return e
	}
	if e = tmp.Close(); e != nil {
		return e
	}
	if e = os.Link(tmp.Name(), path); e != nil {
		return e
	}
	return syncDir(filepath.Dir(path))
}
