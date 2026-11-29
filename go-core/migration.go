package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	ma "github.com/multiformats/go-multiaddr"
)

type migrationReport struct {
	Account                                                                               accountProfile
	AuthorityOnly                                                                         bool
	RegistrySequence                                                                      uint64
	Contacts, Incoming, Outgoing, Delivered, MissingPreviews, AttachmentRecords, Policies int
	RecoveredFiles, MissingFiles                                                          int
}

func legacyScope(ma.Multiaddr) bool { return true } // archival verification only, never dial
func legacyKey(k []byte) []byte {
	mac := hmac.New(sha256.New, k)
	mac.Write([]byte("p2pchat/go-legacy-archive/v1"))
	return mac.Sum(nil)
}
func legacyAAD(owner, other, id, direction, status string, ts int64) []byte {
	return []byte(fmt.Sprintf("p2pchat/legacy-line/v1\x00%s\x00%s\x00%s\x00%s\x00%s\x00%d", owner, other, id, direction, status, ts))
}
func (c *chatProfile) openLegacyLine(other peer.ID, r historyEntry) (string, error) {
	var slot sealedSlot
	if e := json.Unmarshal(r.Packet, &slot); e != nil {
		return "", e
	}
	key := legacyKey(c.keys.Preview)
	defer clear(key)
	plain, e := openSlot(key, slot, legacyAAD(c.account.Peer, other.String(), r.ID, r.Direction, r.Status, r.Timestamp))
	if e != nil {
		return "", e
	}
	defer clear(plain)
	return string(plain), nil
}
func legacyReceipt(raw []byte, h offlineHeader, digest []byte) error {
	var r struct {
		Claim struct {
			Version   int    `json:"version"`
			Recipient string `json:"recipient"`
			Sender    string `json:"sender"`
			ID        string `json:"id"`
			Digest    []int  `json:"digest"`
		} `json:"claim"`
		Public    []int `json:"public"`
		Signature []int `json:"signature"`
	}
	if len(raw) > 2048 || json.Unmarshal(raw, &r) != nil {
		return fmt.Errorf("invalid legacy receipt")
	}
	c := r.Claim
	toBytes := func(a []int) ([]byte, error) {
		if len(a) > 128 {
			return nil, fmt.Errorf("invalid receipt bytes")
		}
		b := make([]byte, len(a))
		for i, v := range a {
			if v < 0 || v > 255 {
				return nil, fmt.Errorf("invalid receipt byte")
			}
			b[i] = byte(v)
		}
		return b, nil
	}
	d, e := toBytes(c.Digest)
	if e != nil || c.Version != 1 || c.Sender != h.Sender || c.Recipient != h.Recipient || c.ID != h.ID || !bytes.Equal(d, digest) {
		return fmt.Errorf("legacy receipt binding mismatch")
	}
	p, e := toBytes(r.Public)
	if e != nil {
		return e
	}
	sig, e := toBytes(r.Signature)
	if e != nil {
		return e
	}
	pub, e := crypto.UnmarshalPublicKey(p)
	if e != nil {
		return e
	}
	id, e := peer.IDFromPublicKey(pub)
	if e != nil || id.String() != h.Recipient {
		return fmt.Errorf("invalid receipt signer")
	}
	msg, e := eventBytes("p2pchat/durable-delivery/v1\x00", c)
	if e != nil {
		return e
	}
	ok, e := pub.Verify(msg, sig)
	if e != nil || !ok {
		return fmt.Errorf("invalid receipt signature")
	}
	return nil
}
func legacyDB(root, name, role, owner string) (*sql.DB, error) {
	p := filepath.Join(root, name)
	st, e := os.Lstat(p)
	if os.IsNotExist(e) {
		return nil, nil
	}
	if e != nil {
		return nil, e
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || st.Size() > 128*1024*1024 {
		return nil, fmt.Errorf("unsafe legacy database")
	}
	for _, suffix := range []string{"-journal", "-wal", "-shm"} {
		if _, e = os.Lstat(p + suffix); !os.IsNotExist(e) {
			return nil, fmt.Errorf("legacy database is not quiescent")
		}
	}
	u := url.URL{Scheme: "file", Path: p, RawQuery: "mode=ro&_pragma=query_only(ON)&_pragma=busy_timeout(1000)"}
	db, e := sql.Open("sqlite", u.String())
	if e != nil {
		return nil, e
	}
	var gotOwner, gotRole string
	if e = db.QueryRow("SELECT owner,role FROM meta WHERE singleton=1").Scan(&gotOwner, &gotRole); e != nil || gotOwner != owner || gotRole != role {
		db.Close()
		return nil, fmt.Errorf("legacy database owner/role mismatch")
	}
	return db, nil
}
func migrateLegacy(src, dst string, password []byte) (migrationReport, error) {
	return migrateLegacyAuthority(src, dst, "", "", "", password)
}
func migrateLegacyAuthority(src, dst, latestPath, name, display string, password []byte) (migrationReport, error) {
	var report migrationReport
	src, dst, e := migrationPaths(src, dst)
	if e != nil {
		return report, e
	}
	authority := latestPath != ""
	src, e = filepath.Abs(src)
	if e != nil {
		return report, e
	}
	src, e = filepath.EvalSymlinks(src)
	if e != nil {
		return report, e
	}
	parent, e := filepath.EvalSymlinks(filepath.Dir(dst))
	if e != nil {
		return report, e
	}
	dst = filepath.Join(parent, filepath.Base(dst))
	rel, e := filepath.Rel(src, dst)
	if e != nil {
		return report, e
	}
	if rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator))) {
		return report, fmt.Errorf("destination must be outside legacy profile")
	}
	if _, e = os.Lstat(dst); !os.IsNotExist(e) {
		return report, fmt.Errorf("destination must not exist")
	}
	// Registry/authority profiles must be handled by a separate device-aware migration.
	for _, name := range []string{"identity.key", "encryption.key", "preview.key", "social.key", "go-profile-v1", "device-request-v1.json", "device-registry-v1.db", "root-authority-only", "registry-recovery-required", "direct-device-v1.sealed", "direct-device-v1.db", "direct-device.db", "outbox_device_ops"} {
		if authority && (name == "device-registry-v1.db" || name == "root-authority-only" || name == "registry-recovery-required") {
			continue
		}
		if _, e = os.Lstat(filepath.Join(src, name)); !os.IsNotExist(e) {
			return report, fmt.Errorf("unsupported legacy profile marker: %s", name)
		}
	}
	keys, e := unlockVaultKeys(src, password)
	if e != nil {
		return report, e
	}
	defer keys.clear()
	id, e := peer.IDFromPrivateKey(keys.Identity)
	if e != nil {
		return report, e
	}
	acct, e := readAccount(src, id)
	if e != nil {
		if !authority || !os.IsNotExist(e) {
			return report, e
		}
		if _, me := os.Lstat(filepath.Join(src, "registration-v1.json")); !os.IsNotExist(me) {
			return report, e
		}
		if name == "" {
			name = "root"
		}
		if display == "" {
			display = "Root authority"
		}
		if !usernamePattern.MatchString(name) || !validDisplay(display) {
			return report, fmt.Errorf("invalid migrated account names")
		}
		acct = accountProfile{name, display, id.String()}
	}
	var latest signedEvent[registryBody]
	now := time.Now()
	if authority {
		old, re := readRegistry(src, id, "root")
		if re != nil {
			return report, re
		}
		if old == nil {
			return report, fmt.Errorf("source root registry required")
		}
		latest, re = readLatestRegistry(latestPath, id, old, now)
		if re != nil {
			return report, re
		}
		report.AuthorityOnly = true
		report.RegistrySequence = latest.Body.Sequence
	}
	report.Account = acct
	inbox, e := legacyDB(src, "inbox.db", "inbox", acct.Peer)
	if e != nil {
		return report, e
	}
	if inbox != nil {
		defer inbox.Close()
	}
	outbox, e := legacyDB(src, "outbox.db", "outbox", acct.Peer)
	if e != nil {
		return report, e
	}
	if outbox != nil {
		defer outbox.Close()
	}
	if e = os.Mkdir(dst, 0700); e != nil {
		return report, e
	}
	// Do not publish the Go marker until all validation and writes succeed.
	if e = writeMigratedIdentity(src, dst, acct); e != nil {
		return report, e
	}
	if authority {
		if e = storeRegistry(dst, id, "root", latest, now); e != nil {
			return report, e
		}
		if e = writeNewPrivate(filepath.Join(dst, "go-authority-only"), []byte(id.String())); e != nil {
			return report, e
		}
	}
	store, e := openMessageStore(dst, id)
	if e != nil {
		return report, e
	}
	defer store.db.Close()
	c := &chatProfile{root: dst, keys: keys, account: acct, store: store}
	if e = c.initContacts(); e != nil {
		return report, e
	}
	for _, sub := range []string{"friend-policy", "contacts"} {
		dir := filepath.Join(src, sub)
		st, e := os.Lstat(dir)
		if os.IsNotExist(e) {
			continue
		}
		if e != nil || !st.IsDir() {
			return report, fmt.Errorf("invalid legacy %s directory", sub)
		}
		entries, e := os.ReadDir(dir)
		if e != nil {
			return report, e
		}
		if len(entries) > 256 {
			return report, fmt.Errorf("legacy %s exceeds migration quota", sub)
		}
		if sub == "friend-policy" {
			if e = os.Mkdir(filepath.Join(dst, sub), 0700); e != nil {
				return report, e
			}
		}
		for _, f := range entries {
			if f.IsDir() || !strings.HasSuffix(f.Name(), ".json") {
				return report, fmt.Errorf("unexpected legacy contact/policy file")
			}
			other, e := peer.Decode(strings.TrimSuffix(f.Name(), ".json"))
			if e != nil || other == id {
				return report, fmt.Errorf("invalid legacy contact/policy peer")
			}
			if sub == "friend-policy" {
				rule, e := readRule(src, other)
				if e != nil || rule == nil {
					return report, fmt.Errorf("invalid legacy policy")
				}
				raw, e := json.Marshal(rule)
				if e != nil {
					return report, e
				}
				if e = writeNewPrivate(filepath.Join(dst, sub, f.Name()), raw); e != nil {
					return report, e
				}
				report.Policies++
			} else {
				raw, e := readProfileFile(dir, f.Name(), 4096)
				if e != nil {
					return report, e
				}
				record, e := decodeContact(raw)
				if e != nil {
					return report, e
				}
				if e = verifyContact(record, other, time.UnixMilli(record.Body.Issued), legacyScope); e != nil {
					return report, e
				}
				if !c.authorized(record) {
					return report, fmt.Errorf("legacy contact does not authorize account")
				}
				canonical, e := eventBytes("", record)
				if e != nil {
					return report, e
				}
				if _, e = store.db.Exec("INSERT INTO contacts(peer,issued,record) VALUES(?,?,?)", other.String(), record.Body.Issued, canonical); e != nil {
					return report, e
				}
				report.Contacts++
			}
		}
	}
	if e = initLegacyFiles(store.db); e != nil {
		return report, e
	}
	tx, e := store.db.Begin()
	if e != nil {
		return report, e
	}
	defer tx.Rollback()
	key := legacyKey(keys.Preview)
	defer clear(key)
	collector := &legacyAttachmentCollector{src: src, owner: acct.Peer, tx: tx, key: key, parts: map[string]*legacyParts{}}
	defer collector.close()
	archive := func(other, mid, direction, status, text string, ts int64, hash []byte) error {
		if strings.HasPrefix(text, "\x1ep2pchat-") {
			var e error
			text, e = collector.consume(other, mid, direction, text)
			if e != nil {
				return e
			}
			report.AttachmentRecords++
		}
		slot, e := sealSlot(key, []byte(text), legacyAAD(acct.Peer, other, mid, direction, status, ts))
		if e != nil {
			return e
		}
		b, e := json.Marshal(slot)
		if e != nil {
			return e
		}
		_, e = tx.Exec("INSERT INTO legacy_archive(peer,id,direction,ts,status,sealed,hash) VALUES(?,?,?,?,?,?,?)", other, mid, direction, ts, status, b, hash)
		return e
	}
	if inbox != nil {
		rows, e := inbox.Query("SELECT recipient,sender,id,packet,received FROM inbox LIMIT 4097")
		if e != nil {
			return report, e
		}
		defer rows.Close()
		for rows.Next() {
			var recipient, sender, mid string
			var packet []byte
			var ts int64
			if e = rows.Scan(&recipient, &sender, &mid, &packet, &ts); e != nil {
				return report, e
			}
			report.Incoming++
			if report.Incoming > 4096 {
				return report, fmt.Errorf("legacy inbox exceeds quota")
			}
			p, e := parseOfflinePacket(packet)
			if e != nil {
				return report, e
			}
			h := p.Body.Header
			if recipient != acct.Peer || h.Recipient != recipient || h.Sender != sender || h.ID != mid || sender == recipient {
				return report, fmt.Errorf("legacy inbox binding mismatch")
			}
			text, e := decryptPacket(p, id, keys.Encryption, time.UnixMilli(h.Issued), legacyScope)
			if e != nil {
				return report, e
			}
			canonical, e := eventBytes("", p)
			if e != nil {
				return report, e
			}
			hash := sha256.Sum256(canonical)
			if e = archive(sender, mid, "incoming", "archived_received", text, ts, hash[:]); e != nil {
				return report, e
			}
		}
		if e = rows.Err(); e != nil {
			return report, e
		}
	}
	if outbox != nil {
		rows, e := outbox.Query("SELECT o.id,o.packet,p.sealed,d.proof FROM outbox o LEFT JOIN outbox_previews p ON p.id=o.id LEFT JOIN delivery_receipts d ON d.id=o.id LIMIT 4097")
		if e != nil {
			return report, e
		}
		defer rows.Close()
		for rows.Next() {
			var mid string
			var packet, preview, proof []byte
			if e = rows.Scan(&mid, &packet, &preview, &proof); e != nil {
				return report, e
			}
			report.Outgoing++
			if report.Outgoing > 4096 {
				return report, fmt.Errorf("legacy outbox exceeds quota")
			}
			p, e := parseOfflinePacket(packet)
			if e != nil {
				return report, e
			}
			h := p.Body.Header
			other, e := peer.Decode(h.Recipient)
			if e != nil || other == id || h.Sender != acct.Peer || h.ID != mid {
				return report, fmt.Errorf("legacy outbox binding mismatch")
			}
			if e = verifyPacket(p, other, time.UnixMilli(h.Issued), legacyScope); e != nil {
				return report, e
			}
			canonical, e := eventBytes("", p)
			if e != nil {
				return report, e
			}
			hash := sha256.Sum256(canonical)
			status := "archived"
			if len(proof) > 0 {
				if e = legacyReceipt(proof, h, hash[:]); e != nil {
					return report, e
				}
				status = "archived_delivered"
				report.Delivered++
			}
			text := "[legacy message: preview unavailable]"
			if len(preview) > 0 {
				if len(preview) < 49 || len(preview) > 4144 {
					return report, fmt.Errorf("invalid legacy preview")
				}
				text, e = openOfflineInfo(keys.Preview, preview[:32], preview[32:], hash[:], "p2pchat/local-outbox-preview/v1")
				if e != nil {
					return report, e
				}
			} else {
				report.MissingPreviews++
			}
			if e = archive(other.String(), mid, "outgoing", status, text, h.Issued, hash[:]); e != nil {
				return report, e
			}
		}
		if e = rows.Err(); e != nil {
			return report, e
		}
	}
	if e = collector.finish(); e != nil {
		return report, e
	}
	report.RecoveredFiles = collector.recovered
	report.MissingFiles = collector.missing
	if e = tx.Commit(); e != nil {
		return report, e
	}
	if e = store.db.Close(); e != nil {
		return report, e
	}
	if e = writeNewPrivate(filepath.Join(dst, "go-profile-v1"), []byte(acct.Peer)); e != nil {
		return report, e
	}
	if e = syncDir(dst); e != nil {
		return report, e
	}
	if e = syncDir(filepath.Dir(dst)); e != nil {
		return report, e
	}
	return report, nil
}
