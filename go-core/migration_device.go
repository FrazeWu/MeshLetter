package main

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/libp2p/go-libp2p/core/peer"
	"golang.org/x/crypto/chacha20poly1305"
)

type legacyDeviceMessageBody struct {
	Version     int    `json:"version"`
	ID          string `json:"id"`
	FromAccount string `json:"from_account"`
	FromDevice  string `json:"from_device"`
	ToAccount   string `json:"to_account"`
	ToDevice    string `json:"to_device"`
	Issued      int64  `json:"issued"`
	Expires     int64  `json:"expires"`
	Text        string `json:"text"`
}
type legacyDeviceMessage = signedEvent[legacyDeviceMessageBody]
type legacyDeviceReceiptBody struct {
	Version          int    `json:"version"`
	ID               string `json:"id"`
	MessageDigest    string `json:"message_digest"`
	RecipientAccount string `json:"recipient_account"`
	RecipientDevice  string `json:"recipient_device"`
}
type legacyDeviceReceipt = signedEvent[legacyDeviceReceiptBody]
type legacyDeviceRow struct {
	Message          legacyDeviceMessage  `json:"message"`
	Receipt          *legacyDeviceReceipt `json:"receipt"`
	Outgoing         bool                 `json:"outgoing"`
	ReportedDelivery bool                 `json:"reported_delivery"`
	Offline          *struct {
		Packet offlinePacket   `json:"packet"`
		Stored []string        `json:"stored"`
		Proof  json.RawMessage `json:"proof"`
	} `json:"offline"`
}
type legacyRootArchiveBody struct {
	Version  int    `json:"version"`
	Account  string `json:"account"`
	Created  int64  `json:"created"`
	Contacts []struct {
		Peer        string  `json:"peer"`
		Username    *string `json:"username"`
		DisplayName *string `json:"display_name"`
	} `json:"contacts"`
	Messages []struct {
		Peer     string `json:"peer"`
		ID       string `json:"id"`
		Outgoing bool   `json:"outgoing"`
		Text     string `json:"text"`
		Issued   int64  `json:"issued"`
	} `json:"messages"`
}
type legacyDeviceData struct {
	Registries map[string]string                   `json:"registries"`
	Entries    map[string]legacyDeviceRow          `json:"entries"`
	Synced     map[string]legacyDeviceRow          `json:"synced"`
	SyncDenied []string                            `json:"sync_denied"`
	Legacy     *signedEvent[legacyRootArchiveBody] `json:"legacy"`
}
type deviceMigrationReport struct {
	Account                                                                               accountProfile
	Root                                                                                  string
	RegistrySequence                                                                      uint64
	Active                                                                                bool
	Archived, Incoming, Outgoing, VerifiedDelivery, RootArchive, Policies, RegistryFloors int
	RequiresNewFriendGrants                                                               bool
}

func migrationPaths(src, dst string) (string, string, error) {
	src, e := filepath.Abs(src)
	if e != nil {
		return "", "", e
	}
	src, e = filepath.EvalSymlinks(src)
	if e != nil {
		return "", "", e
	}
	dst, e = filepath.Abs(dst)
	if e != nil {
		return "", "", e
	}
	parent, e := filepath.EvalSymlinks(filepath.Dir(dst))
	if e != nil {
		return "", "", e
	}
	dst = filepath.Join(parent, filepath.Base(dst))
	rel, e := filepath.Rel(src, dst)
	if e != nil {
		return "", "", e
	}
	if rel == "." || rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return "", "", fmt.Errorf("destination must be outside legacy profile")
	}
	if _, e = os.Lstat(dst); !os.IsNotExist(e) {
		return "", "", fmt.Errorf("destination must not exist")
	}
	for _, n := range []string{"identity.key", "encryption.key", "preview.key", "social.key", "go-profile-v1"} {
		if _, e = os.Lstat(filepath.Join(src, n)); !os.IsNotExist(e) {
			return "", "", fmt.Errorf("unsupported source marker: %s", n)
		}
	}
	for _, suffix := range []string{"-journal", "-wal", "-shm"} {
		if _, e = os.Lstat(filepath.Join(src, "device-registry-v1.db"+suffix)); !os.IsNotExist(e) {
			return "", "", fmt.Errorf("registry database is not quiescent")
		}
	}
	return src, dst, nil
}
func readLatestRegistry(path string, id peer.ID, old *signedEvent[registryBody], now time.Time) (signedEvent[registryBody], error) {
	var r signedEvent[registryBody]
	f, e := os.Open(path)
	if e != nil {
		return r, e
	}
	defer f.Close()
	if e = readJSONBounded(f, 32768, &r); e != nil {
		return r, e
	}
	return r, advanceRegistry(id, old, r, now)
}
func writeMigratedIdentity(src, dst string, acct accountProfile) error {
	raw, e := readProfileFile(src, "vault.json", 8192)
	if e != nil {
		return e
	}
	var v vaultFile
	if e = json.Unmarshal(raw, &v); e != nil {
		return e
	}
	v.Native = nil
	raw, e = json.Marshal(v)
	if e != nil {
		return e
	}
	marker, e := json.Marshal(struct {
		Version int    `json:"version"`
		Peer    string `json:"peer"`
	}{2, acct.Peer})
	if e != nil {
		return e
	}
	for _, v := range []struct {
		name string
		data []byte
	}{{"vault.json", raw}, {"username", []byte(acct.Username)}, {"display-name", []byte(acct.DisplayName)}, {"registration-v1.json", marker}} {
		if e = writeNewPrivate(filepath.Join(dst, v.name), v.data); e != nil {
			return e
		}
	}
	return nil
}
func publishMigrated(dst string, id peer.ID) error {
	if e := writeNewPrivate(filepath.Join(dst, "go-profile-v1"), []byte(id.String())); e != nil {
		return e
	}
	if e := syncDir(dst); e != nil {
		return e
	}
	return syncDir(filepath.Dir(dst))
}
func historicalMember(r signedEvent[registryBody], root peer.ID, dev string, ts int64) error {
	if e := verifyRegistry(r, root, nil); e != nil {
		return e
	}
	for _, g := range r.Body.Devices {
		if g.Request.Body.Device == dev && ts >= g.Approved-deviceSkew && (g.Revoked == nil || ts < *g.Revoked) {
			return nil
		}
	}
	return fmt.Errorf("message device was not authorized at historical issue time")
}
func openLegacyDeviceData(src string, keys *profileKeys, root, id peer.ID) (legacyDeviceData, error) {
	var data legacyDeviceData
	p := filepath.Join(src, "direct-device-v1.sealed")
	st, e := os.Lstat(p)
	if os.IsNotExist(e) {
		return data, nil
	}
	if e != nil {
		return data, e
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
		return data, fmt.Errorf("unsafe legacy workspace")
	}
	raw, e := readProfileFile(src, "direct-device-v1.sealed", 12*1024*1024+41)
	if e != nil {
		return data, e
	}
	if len(raw) < 41 || raw[0] != 1 {
		return data, fmt.Errorf("invalid workspace format")
	}
	h := sha256.New()
	h.Write([]byte("p2pchat/direct-device-store-key/v1\x00"))
	h.Write(keys.Preview)
	key := h.Sum(nil)
	defer clear(key)
	a, e := chacha20poly1305.NewX(key)
	if e != nil {
		return data, e
	}
	aad := []byte("p2pchat/direct-device-store/v1\x00" + root.String() + "\x00" + id.String())
	plain, e := a.Open(nil, raw[1:25], raw[25:], aad)
	if e != nil {
		return data, fmt.Errorf("legacy workspace authentication failed")
	}
	defer clear(plain)
	// The authenticated source has other configuration fields. They are retained
	// only in the original; this migration never executes or imports old routes.
	if e = json.Unmarshal(plain, &data); e != nil {
		return data, e
	}
	if len(data.Entries) > 512 || len(data.Synced) > 1024 || len(data.Registries) > 32 || len(data.SyncDenied) > 32 {
		return data, fmt.Errorf("legacy workspace quota")
	}
	return data, nil
}

type archiveDeviceLine struct {
	author, id, friend, direction, text, status string
	ts                                          int64
}

func archiveDeviceAAD(owner string, r archiveDeviceLine) []byte {
	return legacyAAD(owner, r.friend, r.author+"#"+r.id, r.direction, r.status, r.ts)
}
func (c *chatProfile) openDeviceArchive(r archiveDeviceLine, raw []byte) (string, error) {
	var s sealedSlot
	if e := readJSONBounded(bytes.NewReader(raw), 32768, &s); e != nil {
		return "", e
	}
	key := legacyKey(c.keys.Preview)
	defer clear(key)
	plain, e := openSlot(key, s, archiveDeviceAAD(c.account.Peer, r))
	if e != nil {
		return "", e
	}
	defer clear(plain)
	return string(plain), nil
}
func archiveDeviceLineTx(tx *sql.Tx, owner string, key []byte, r archiveDeviceLine) error {
	slot, e := sealSlot(key, []byte(r.text), archiveDeviceAAD(owner, r))
	if e != nil {
		return e
	}
	raw, e := json.Marshal(slot)
	if e != nil {
		return e
	}
	_, e = tx.Exec("INSERT INTO account_archive VALUES(?,?,?,?,?,?,?)", r.author, r.id, r.friend, r.direction, r.ts, r.status, raw)
	return e
}
func migrateLegacyDevice(src, dst, latestPath, name, display string, password []byte) (deviceMigrationReport, error) {
	var report deviceMigrationReport
	report.RequiresNewFriendGrants = true
	src, dst, e := migrationPaths(src, dst)
	if e != nil {
		return report, e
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
	raw, e := readProfileFile(src, "device-request-v1.json", 8192)
	if e != nil {
		return report, e
	}
	var request signedEvent[pairBody]
	if e = readJSONBounded(bytes.NewReader(raw), 8192, &request); e != nil {
		return report, e
	}
	root, e := peer.Decode(request.Body.Account)
	if e != nil {
		return report, e
	}
	if request.Body.Device != id.String() {
		return report, fmt.Errorf("legacy device identity mismatch")
	}
	if e = verifyPair(request, root, nil); e != nil {
		return report, e
	}
	old, e := readRegistry(src, root, "device")
	if e != nil {
		return report, e
	}
	if old == nil {
		return report, fmt.Errorf("legacy device was not authorized")
	}
	now := time.Now()
	latest, e := readLatestRegistry(latestPath, root, old, now)
	if e != nil {
		return report, e
	}
	found := false
	for _, g := range latest.Body.Devices {
		if g.Request.Body.Device == id.String() && sameEvent(g.Request, request) {
			found = true
		}
	}
	if !found {
		return report, fmt.Errorf("latest registry does not contain original device grant")
	}
	data, e := openLegacyDeviceData(src, keys, root, id)
	if e != nil {
		return report, e
	}
	regs := map[string]signedEvent[registryBody]{root.String(): latest}
	for name, record := range data.Registries {
		account, e := peer.Decode(name)
		if e != nil {
			return report, e
		}
		var r signedEvent[registryBody]
		if e = readJSONBounded(strings.NewReader(record), 32768, &r); e != nil {
			return report, e
		}
		if e = verifyRegistry(r, account, nil); e != nil {
			return report, e
		}
		if r.Body.Issued > now.UnixMilli()+deviceSkew {
			return report, fmt.Errorf("future legacy registry")
		}
		if account == root {
			if e = advanceRegistry(root, &r, latest, now); e != nil {
				return report, e
			}
		} else {
			regs[name] = r
		}
	}
	if name == "" {
		name = "device"
	}
	if display == "" {
		display = request.Body.Label
	}
	if !usernamePattern.MatchString(name) || !validDisplay(display) {
		return report, fmt.Errorf("invalid migrated account names")
	}
	acct := accountProfile{name, display, id.String()}
	report.Account = acct
	report.Root = root.String()
	report.RegistrySequence = latest.Body.Sequence
	report.Active = activeDevice(latest, root, id, now) == nil
	report.RegistryFloors = len(regs)
	group := map[string]archiveDeviceLine{}
	for source, rows := range map[string]map[string]legacyDeviceRow{"local": data.Entries, "sync": data.Synced} {
		for _, r := range rows {
			m := r.Message
			b := m.Body
			mid, e := uuid.Parse(b.ID)
			if e != nil || mid.Version() != 4 || mid.String() != b.ID || b.Version != 1 || b.Issued < 0 || b.Issued > now.UnixMilli()+deviceSkew || b.Expires-b.Issued != 86400000 || len(b.Text) == 0 || len(b.Text) > 4096 || !utf8.ValidString(b.Text) || strings.HasPrefix(b.Text, "\x1ep2pchat-") {
				return report, fmt.Errorf("invalid legacy signed message")
			}
			from, e := peer.Decode(b.FromAccount)
			if e != nil {
				return report, e
			}
			to, e := peer.Decode(b.ToAccount)
			if e != nil || from == to {
				return report, fmt.Errorf("invalid legacy message accounts")
			}
			author, e := peer.Decode(b.FromDevice)
			if e != nil {
				return report, e
			}
			dest, e := peer.Decode(b.ToDevice)
			if e != nil || author == dest {
				return report, fmt.Errorf("invalid legacy message devices")
			}
			if e = verifyDevice(m, "p2pchat/direct-message/v1\x00", author); e != nil {
				return report, e
			}
			if e = historicalMember(regs[from.String()], from, b.FromDevice, b.Issued); e != nil {
				return report, e
			}
			if e = historicalMember(regs[to.String()], to, b.ToDevice, b.Issued); e != nil {
				return report, e
			}
			line := archiveDeviceLine{author: b.FromDevice, id: b.ID, text: b.Text, ts: b.Issued, status: "archived"}
			var localDevice peer.ID
			if r.Outgoing && from == root {
				line.friend = to.String()
				line.direction = "outgoing"
				localDevice = author
			} else if !r.Outgoing && to == root {
				line.friend = from.String()
				line.direction = "incoming"
				line.status = "archived_received"
				localDevice = dest
			} else {
				return report, fmt.Errorf("legacy history does not belong to account")
			}
			if source == "local" && localDevice != id {
				return report, fmt.Errorf("legacy local record belongs to another device")
			}
			if r.Receipt != nil {
				raw, e := eventBytes("", m)
				if e != nil {
					return report, e
				}
				h := sha256.Sum256(raw)
				p := r.Receipt.Body
				if p.Version != 1 || p.ID != b.ID || p.MessageDigest != hex.EncodeToString(h[:]) || p.RecipientAccount != b.ToAccount || p.RecipientDevice != b.ToDevice {
					return report, fmt.Errorf("legacy device receipt binding mismatch")
				}
				if e = verifyDevice(*r.Receipt, "p2pchat/direct-receipt/v1\x00", dest); e != nil {
					return report, e
				}
				if r.Outgoing {
					line.status = "archived_delivered"
				}
			}
			if !r.Outgoing && r.Receipt == nil {
				return report, fmt.Errorf("legacy incoming history lacks signed receipt")
			}
			// Old offline proof/report-only states are not upgraded to independently
			// verified new account delivery; the original sealed workspace is retained.
			k := line.author + "#" + line.id + "#" + line.friend + "#" + line.direction
			if old, ok := group[k]; ok {
				if old.text != line.text || old.ts != line.ts {
					return report, fmt.Errorf("conflicting legacy logical message")
				}
				if old.status == "archived_delivered" {
					line.status = old.status
				}
			}
			group[k] = line
		}
	}
	if data.Legacy != nil {
		a := data.Legacy
		b := a.Body
		if b.Version != 1 || b.Account != root.String() || b.Created < 0 || b.Created > now.UnixMilli()+deviceSkew || len(b.Contacts) > 128 || len(b.Messages) > 512 {
			return report, fmt.Errorf("invalid root legacy archive")
		}
		if e = verifyDevice(*a, "p2pchat/root-legacy-history/v1\x00", root); e != nil {
			return report, e
		}
		seen := map[string]bool{}
		for _, v := range b.Contacts {
			p, e := peer.Decode(v.Peer)
			if e != nil || p == root || seen[v.Peer] {
				return report, fmt.Errorf("invalid root legacy contact")
			}
			seen[v.Peer] = true
		}
		for _, r := range b.Messages {
			mid, e := uuid.Parse(r.ID)
			if e != nil || mid.Version() != 4 || mid.String() != r.ID || !seen[r.Peer] || r.Issued < 0 || len(r.Text) > 8192 || !utf8.ValidString(r.Text) {
				return report, fmt.Errorf("invalid root archive row")
			}
			dir := "incoming"
			if r.Outgoing {
				dir = "outgoing"
			}
			line := archiveDeviceLine{root.String(), r.ID, r.Peer, dir, r.Text, "archived", r.Issued}
			k := line.author + "#" + line.id + "#" + line.friend + "#" + line.direction
			if old, ok := group[k]; ok && old != line {
				return report, fmt.Errorf("conflicting root archive record")
			}
			group[k] = line
			report.RootArchive++
		}
	}
	if e = os.Mkdir(dst, 0700); e != nil {
		return report, e
	}
	if e = writeMigratedIdentity(src, dst, acct); e != nil {
		return report, e
	}
	if e = storeRegistry(dst, root, "device", latest, now); e != nil {
		return report, e
	}
	store, e := openMessageStore(dst, id)
	if e != nil {
		return report, e
	}
	defer store.db.Close()
	c := &chatProfile{root: dst, keys: keys, account: acct, store: store}
	if e = c.initAccountChat(); e != nil {
		return report, e
	}
	tx, e := store.db.Begin()
	if e != nil {
		return report, e
	}
	defer tx.Rollback()
	if _, e = tx.Exec("INSERT INTO account_chat VALUES(1,?)", root.String()); e != nil {
		return report, e
	}
	for account, r := range regs {
		raw, e := eventBytes("", r)
		if e != nil {
			return report, e
		}
		if _, e = tx.Exec("INSERT INTO account_registries VALUES(?,?)", account, raw); e != nil {
			return report, e
		}
	}
	key := legacyKey(keys.Preview)
	defer clear(key)
	for _, r := range group {
		if e = archiveDeviceLineTx(tx, acct.Peer, key, r); e != nil {
			return report, e
		}
		report.Archived++
		if r.direction == "incoming" {
			report.Incoming++
		} else {
			report.Outgoing++
		}
		if r.status == "archived_delivered" {
			report.VerifiedDelivery++
		}
	}
	for _, v := range data.SyncDenied {
		p, e := peer.Decode(v)
		if e != nil || p == root {
			return report, fmt.Errorf("invalid legacy blocked account")
		}
		raw, e := eventBytes("", friendRule{State: "blocked", SinceMS: now.UnixMilli()})
		if e != nil {
			return report, e
		}
		if _, e = tx.Exec("INSERT OR IGNORE INTO account_policy VALUES(?,?)", v, raw); e != nil {
			return report, e
		}
		report.Policies++
	}
	if e = tx.Commit(); e != nil {
		return report, e
	}
	if e = store.db.Close(); e != nil {
		return report, e
	}
	if e = publishMigrated(dst, id); e != nil {
		return report, e
	}
	return report, nil
}
