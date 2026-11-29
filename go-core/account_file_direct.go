package main

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"sort"
	"time"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
)

const accountFileDirectProtocol protocol.ID = "/p2pchat/account-file/1.0.0"
const accountFileDirectReceiptDomain = "p2pchat/account-file-payload-receipt/v1\x00"
const accountFileCancelDomain = "p2pchat/account-file-cancel/v1\x00"

type accountFileStatement struct {
	Version   int    `json:"version"`
	ID        string `json:"id"`
	Author    string `json:"author"`
	Sender    string `json:"sender"`
	Recipient string `json:"recipient"`
	Manifest  string `json:"manifest"`
	Device    string `json:"device"`
	Time      int64  `json:"time"`
}
type accountFileStatementProof = signedEvent[accountFileStatement]
type accountFileDirectRequest struct {
	Op       string                     `json:"op"`
	Exchange accountExchange            `json:"exchange"`
	ID       string                     `json:"id"`
	Author   string                     `json:"author"`
	Manifest string                     `json:"manifest"`
	Index    int                        `json:"index,omitempty"`
	Proof    *accountFileStatementProof `json:"proof,omitempty"`
}
type accountFileDirectResponse struct {
	OK       bool             `json:"ok"`
	Exchange *accountExchange `json:"exchange,omitempty"`
	Chunk    []byte           `json:"chunk,omitempty"`
}

func (c *chatProfile) initAccountFileDirect() error {
	_, e := c.store.db.Exec("CREATE TABLE IF NOT EXISTS account_file_download_done(id TEXT NOT NULL,author TEXT NOT NULL,source TEXT NOT NULL,mailbox TEXT NOT NULL,PRIMARY KEY(id,author,source,mailbox)); CREATE TABLE IF NOT EXISTS account_file_payload_proofs(author TEXT NOT NULL,id TEXT NOT NULL,device TEXT NOT NULL,record BLOB NOT NULL,PRIMARY KEY(author,id,device)); CREATE TABLE IF NOT EXISTS account_file_cancellations(author TEXT NOT NULL,id TEXT NOT NULL,record BLOB NOT NULL,PRIMARY KEY(author,id)); CREATE TABLE IF NOT EXISTS account_file_notice_sent(peer TEXT NOT NULL,kind TEXT NOT NULL,author TEXT NOT NULL,id TEXT NOT NULL,device TEXT NOT NULL,digest TEXT NOT NULL,PRIMARY KEY(peer,kind,author,id,device));")
	return e
}
func fileManifestDigest(f fileManifest) (string, error) {
	raw, e := eventBytes("", f)
	if e != nil {
		return "", e
	}
	defer clear(raw)
	return digest64(raw), nil
}
func (c *chatProfile) makeAccountFileStatement(m accountMessage, f fileManifest, domain string, now time.Time) (accountFileStatementProof, error) {
	digest, e := fileManifestDigest(f)
	if e != nil {
		return accountFileStatementProof{}, e
	}
	return signEvent(c.keys.Identity, domain, accountFileStatement{1, f.ID, m.Body.Author, f.Sender, f.Recipient, digest, c.account.Peer, now.UnixMilli()})
}
func (c *chatProfile) makeAccountFileCancel(m accountMessage, f fileManifest, now time.Time) (accountFileStatementProof, error) {
	return c.makeAccountFileStatement(m, f, accountFileCancelDomain, now)
}
func verifyAccountFileStatement(p accountFileStatementProof, m accountMessage, f fileManifest, domain string, now time.Time) error {
	b := p.Body
	digest, e := fileManifestDigest(f)
	if e != nil {
		return e
	}
	if b.Version != 1 || b.ID != m.Body.ID || b.Author != m.Body.Author || b.Sender != f.Sender || b.Recipient != f.Recipient || b.Manifest != digest || b.Time < m.Body.Issued-5000 || b.Time >= f.Expires || b.Time > now.UnixMilli()+5000 {
		return fmt.Errorf("invalid account file statement binding")
	}
	d, e := peer.Decode(b.Device)
	if e != nil {
		return e
	}
	return verifyEvent(p, domain, d)
}
func verifyCurrentFileStatement(tx *sql.Tx, p accountFileStatementProof, m accountMessage, f fileManifest, domain string, now time.Time) error {
	if e := verifyAccountFileStatement(p, m, f, domain, now); e != nil {
		return e
	}
	a := f.Recipient
	if domain == accountFileCancelDomain {
		a = f.Sender
	} else if domain != accountFileDirectReceiptDomain {
		return fmt.Errorf("unknown file statement")
	}
	root, e := peer.Decode(a)
	if e != nil {
		return e
	}
	d, e := peer.Decode(p.Body.Device)
	if e != nil {
		return e
	}
	r, e := accountRegistryTx(tx, root)
	if e != nil {
		return e
	}
	return activeDevice(r, root, d, now)
}
func accountFileCancelled(tx *sql.Tx, m accountMessage) (bool, error) {
	var yes bool
	e := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM account_file_cancellations WHERE author=? AND id=?)", m.Body.Author, m.Body.ID).Scan(&yes)
	return yes, e
}
func (c *chatProfile) applyAccountFileCancel(tx *sql.Tx, m accountMessage, f fileManifest, p accountFileStatementProof, now time.Time) error {
	if e := verifyCurrentFileStatement(tx, p, m, f, accountFileCancelDomain, now); e != nil {
		return e
	}
	raw, e := eventBytes("", p)
	if e != nil {
		return e
	}
	if _, e = tx.Exec("INSERT OR IGNORE INTO account_file_cancellations VALUES(?,?,?)", m.Body.Author, m.Body.ID, raw); e != nil {
		return e
	}
	// Preserve completed incoming content; cancellation cannot recall it.
	if _, e = tx.Exec("DELETE FROM account_file_chunks WHERE id IN (SELECT id FROM account_files WHERE id=? AND author=? AND state IN ('offered','caching','accepted'))", f.ID, m.Body.Author); e != nil {
		return e
	}
	_, e = tx.Exec("UPDATE account_files SET state='cancelled' WHERE id=? AND author=? AND state IN ('offered','caching','accepted')", f.ID, m.Body.Author)
	return e
}
func (c *chatProfile) putAccountFileDirectProof(tx *sql.Tx, m accountMessage, f fileManifest, p accountFileStatementProof, now time.Time) error {
	if e := verifyCurrentFileStatement(tx, p, m, f, accountFileDirectReceiptDomain, now); e != nil {
		return e
	}
	raw, e := eventBytes("", p)
	if e != nil {
		return e
	}
	_, e = tx.Exec("INSERT OR IGNORE INTO account_file_payload_proofs VALUES(?,?,?,?)", m.Body.Author, m.Body.ID, p.Body.Device, raw)
	return e
}
func (c *chatProfile) hasAccountFileDirectProof(tx *sql.Tx, m accountMessage, f fileManifest, d peer.ID, now time.Time) (bool, error) {
	var raw []byte
	e := tx.QueryRow("SELECT record FROM account_file_payload_proofs WHERE author=? AND id=? AND device=?", m.Body.Author, m.Body.ID, d.String()).Scan(&raw)
	if e == sql.ErrNoRows {
		return false, nil
	}
	if e != nil {
		return false, e
	}
	var proof accountFileStatementProof
	if e = readJSONBounded(bytes.NewReader(raw), 2048, &proof); e != nil {
		return false, e
	}
	if proof.Body.Device != d.String() || verifyAccountFileStatement(proof, m, f, accountFileDirectReceiptDomain, now) != nil {
		return false, fmt.Errorf("invalid local payload proof")
	}
	return true, nil
}
func (c *chatProfile) ensureOwnFileProof(tx *sql.Tx, m accountMessage, f fileManifest, now time.Time) error {
	ok, e := c.hasAccountFileDirectProof(tx, m, f, c.store.owner, now)
	if e != nil || ok {
		return e
	}
	p, e := c.makeAccountFileStatement(m, f, accountFileDirectReceiptDomain, now)
	if e != nil {
		return e
	}
	return c.putAccountFileDirectProof(tx, m, f, p, now)
}
func (c *chatProfile) handleAccountFileDirect(id peer.ID, req accountFileDirectRequest, relay bool, now time.Time) (accountFileDirectResponse, error) {
	var out accountFileDirectResponse
	if !canonicalUUID(req.ID) || req.Author == "" {
		return out, fmt.Errorf("invalid direct file identity")
	}
	if req.Op != "probe" && req.Op != "fetch" && req.Op != "receipt" && req.Op != "cancel" {
		return out, fmt.Errorf("unknown direct file op")
	}
	if (req.Op == "receipt" || req.Op == "cancel") != (req.Proof != nil) || req.Op != "fetch" && req.Index != 0 {
		return out, fmt.Errorf("invalid direct file request")
	}
	tx, e := c.store.db.Begin()
	if e != nil {
		return out, e
	}
	defer tx.Rollback()
	root, e := accountRootTx(tx)
	if e != nil {
		return out, e
	}
	remote, x, active, e := c.acceptExchange(tx, id, req.Exchange, now)
	if e != nil {
		return out, e
	}
	out.Exchange = &x
	if !active {
		return out, tx.Commit()
	}
	m, f, e := c.accountFileMessage(tx, req.ID, req.Author)
	if e != nil {
		return out, e
	}
	digest, e := fileManifestDigest(f)
	if e != nil || digest != req.Manifest {
		return out, fmt.Errorf("direct manifest mismatch")
	}
	friendStr := f.Sender
	if root.String() == f.Sender {
		friendStr = f.Recipient
	} else if root.String() != f.Recipient {
		return out, fmt.Errorf("unrelated file")
	}
	friend, e := peer.Decode(friendStr)
	if e != nil {
		return out, e
	}
	if remote != root && remote != friend {
		return out, fmt.Errorf("unrelated file peer")
	}
	if e = c.accountFileOfferAllowed(tx, m, f, root, friend, now); e != nil {
		return out, e
	}
	switch req.Op {
	case "receipt":
		if e = c.putAccountFileDirectProof(tx, m, f, *req.Proof, now); e != nil {
			return out, e
		}
	case "cancel":
		if e = c.applyAccountFileCancel(tx, m, f, *req.Proof, now); e != nil {
			return out, e
		}
	case "probe", "fetch":
		if root.String() != f.Sender || remote != root && remote.String() != f.Recipient {
			return out, fmt.Errorf("not a sending account")
		}
		if m.Body.Author != c.account.Peer && !relay {
			return out, fmt.Errorf("file relay disabled")
		}
		cancelled, e := accountFileCancelled(tx, m)
		if e != nil {
			return out, e
		}
		if cancelled {
			return out, fmt.Errorf("file cancelled")
		}
		var state string
		if e = tx.QueryRow("SELECT state FROM account_files WHERE id=? AND author=? AND direction='outgoing' AND friend=?", f.ID, m.Body.Author, f.Recipient).Scan(&state); e != nil {
			return out, e
		}
		if state != "offered" {
			return out, fmt.Errorf("file payload unavailable")
		}
		if req.Op == "probe" {
			var n int
			if e = tx.QueryRow("SELECT count(*) FROM account_file_chunks WHERE id=?", f.ID).Scan(&n); e != nil {
				return out, e
			}
			if n != f.count() {
				return out, fmt.Errorf("file cache incomplete")
			}
		} else {
			if f.chunkLen(req.Index) == 0 {
				return out, fmt.Errorf("invalid direct chunk index")
			}
			if e = tx.QueryRow("SELECT data FROM account_file_chunks WHERE id=? AND idx=?", f.ID, req.Index).Scan(&out.Chunk); e != nil {
				return out, e
			}
			plain, e := decryptChunk(f, req.Index, out.Chunk)
			if e != nil {
				return out, e
			}
			clear(plain)
		}
	}
	out.OK = true
	return out, tx.Commit()
}
func (c *chatProfile) serveAccountFileDirect(h host.Host, relay bool) {
	slots := make(chan struct{}, 8)
	h.SetStreamHandler(accountFileDirectProtocol, func(s network.Stream) {
		defer s.Close()
		if !c.handlers.enter() {
			s.Reset()
			return
		}
		defer c.handlers.leave()
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			s.Reset()
			return
		}
		s.SetDeadline(time.Now().Add(10 * time.Second))
		var req accountFileDirectRequest
		if e := readJSONBounded(s, 131072, &req); e != nil {
			s.Reset()
			return
		}
		out, e := c.handleAccountFileDirect(s.Conn().RemotePeer(), req, relay, time.Now())
		if e != nil {
			out = accountFileDirectResponse{}
		}
		if e = writeJSONFrame(s, out); e != nil {
			s.Reset()
		}
	})
}
func (c *chatProfile) accountFileDirectCall(ctx context.Context, h host.Host, id peer.ID, remote peer.ID, req accountFileDirectRequest) (accountFileDirectResponse, error) {
	var out accountFileDirectResponse
	current, x, e := c.accountExchangeFor(id)
	if e != nil {
		return out, e
	}
	if current != remote {
		return out, fmt.Errorf("direct peer account changed")
	}
	local, e := peer.Decode(x.Account)
	if e != nil {
		return out, e
	}
	now := time.Now()
	if e = activeDevice(x.Registry, local, c.store.owner, now); e != nil {
		return out, e
	}
	if e = activeDevice(x.TargetRegistry, remote, id, now); e != nil {
		return out, e
	}
	req.Exchange = x
	attempt, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	s, e := h.NewStream(network.WithAllowLimitedConn(attempt, "p2pchat-account-file"), id, accountFileDirectProtocol)
	if e != nil {
		return out, e
	}
	defer s.Close()
	deadline, _ := attempt.Deadline()
	s.SetDeadline(deadline)
	stop := context.AfterFunc(attempt, func() { s.Reset() })
	defer stop()
	if e = writeJSONFrame(s, req); e != nil {
		return out, e
	}
	if e = readJSONBounded(s, 196608, &out); e != nil {
		return out, e
	}
	if out.Exchange == nil {
		return out, fmt.Errorf("direct file request rejected")
	}
	ok, e := c.mergeExchange(id, out.Exchange, remote, time.Now())
	if e != nil {
		return out, e
	}
	if !ok || !out.OK {
		return out, fmt.Errorf("direct file authorization rejected")
	}
	if req.Op != "fetch" && len(out.Chunk) != 0 {
		return out, fmt.Errorf("unexpected direct file payload")
	}
	return out, nil
}

type accountFileDirectJob struct {
	m accountMessage
	f fileManifest
	r accountFileRecord
}

func (c *chatProfile) directFileJobs(remote peer.ID, relay bool, now time.Time) ([]accountFileDirectJob, error) {
	tx, e := c.store.db.Begin()
	if e != nil {
		return nil, e
	}
	defer tx.Rollback()
	root, e := accountRootTx(tx)
	if e != nil {
		return nil, e
	}
	records, e := c.readAccountFiles(tx)
	if e != nil {
		return nil, e
	}
	var out []accountFileDirectJob
	for _, r := range records {
		if r.expires <= now.UnixMilli() {
			continue
		}
		if !(r.direction == "incoming" && r.friend == remote.String() && r.state == "accepted" || relay && remote == root && r.direction == "outgoing" && r.state == "caching") {
			continue
		}
		m, f, e := c.accountFileMessage(tx, r.id, r.author)
		if e != nil {
			return nil, e
		}
		friend, e := peer.Decode(r.friend)
		if e != nil {
			return nil, e
		}
		if c.accountFileOfferAllowed(tx, m, f, root, friend, now) != nil {
			continue
		}
		if cancelled, e := accountFileCancelled(tx, m); e != nil {
			return nil, e
		} else if cancelled {
			continue
		}
		out = append(out, accountFileDirectJob{m, f, r})
	}
	return out, tx.Commit()
}
func (c *chatProfile) directCacheCandidates(now time.Time) ([]accountFileDirectJob, error) {
	tx, e := c.store.db.Begin()
	if e != nil {
		return nil, e
	}
	defer tx.Rollback()
	root, e := accountRootTx(tx)
	if e != nil {
		return nil, e
	}
	rows, e := tx.Query("SELECT m.author,m.id,m.sealed,m.digest FROM account_messages m WHERE m.sender=? AND m.author<>? AND NOT EXISTS(SELECT 1 FROM account_files f WHERE f.id=m.id) AND NOT EXISTS(SELECT 1 FROM account_file_cancellations k WHERE k.author=m.author AND k.id=m.id) ORDER BY m.issued DESC LIMIT 256", root.String(), c.account.Peer)
	if e != nil {
		return nil, e
	}
	type row struct {
		author, id, digest string
		sealed             []byte
	}
	var entries []row
	for rows.Next() {
		var r row
		if e = rows.Scan(&r.author, &r.id, &r.sealed, &r.digest); e != nil {
			rows.Close()
			return nil, e
		}
		entries = append(entries, r)
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return nil, e
	}
	var out []accountFileDirectJob
	for _, r := range entries {
		m, e := c.openAccountMessage(r.sealed, r.author, r.id, r.digest)
		if e != nil {
			return nil, e
		}
		if m.Body.Version != 2 || m.Body.Author != r.author || m.Body.ID != r.id {
			continue
		}
		f, e := parseAccountFile(m)
		if e != nil {
			return nil, e
		}
		friend, e := peer.Decode(f.Recipient)
		if e != nil {
			return nil, e
		}
		if f.Sender != root.String() || c.accountFileOfferAllowed(tx, m, f, root, friend, now) != nil {
			continue
		}
		out = append(out, accountFileDirectJob{m, f, accountFileRecord{f.ID, m.Body.Author, friend.String(), "outgoing", "caching", m.Body.Issued, f.Expires}})
		if len(out) >= 4 {
			break
		}
	}
	return out, tx.Commit()
}
func (c *chatProfile) beginDirectCache(j accountFileDirectJob, now time.Time) error {
	tx, e := c.store.db.Begin()
	if e != nil {
		return e
	}
	defer tx.Rollback()
	root, e := accountRootTx(tx)
	if e != nil {
		return e
	}
	friend, e := peer.Decode(j.r.friend)
	if e != nil {
		return e
	}
	if j.f.Sender != root.String() {
		return fmt.Errorf("cannot cache unrelated outbound file")
	}
	if e = c.accountFileOfferAllowed(tx, j.m, j.f, root, friend, now); e != nil {
		return e
	}
	if yes, e := accountFileCancelled(tx, j.m); e != nil || yes {
		if e != nil {
			return e
		}
		return fmt.Errorf("file cancelled")
	}
	if e = accountFileCap(tx); e != nil {
		return e
	}
	if e = c.checkLocalFileCapacity(tx, true, j.f.Size); e != nil {
		return e
	}
	_, e = tx.Exec("INSERT OR IGNORE INTO account_files VALUES(?,?,?,?,?,?,?)", j.r.id, j.r.author, j.r.friend, j.r.direction, "caching", j.r.issued, j.r.expires)
	if e != nil {
		return e
	}
	return tx.Commit()
}
func (c *chatProfile) directJobState(tx *sql.Tx, j accountFileDirectJob, now time.Time) (string, error) {
	root, e := accountRootTx(tx)
	if e != nil {
		return "", e
	}
	friend, e := peer.Decode(j.r.friend)
	if e != nil {
		return "", e
	}
	if e = c.accountFileOfferAllowed(tx, j.m, j.f, root, friend, now); e != nil {
		return "", e
	}
	if yes, e := accountFileCancelled(tx, j.m); e != nil || yes {
		if e != nil {
			return "", e
		}
		return "", fmt.Errorf("file cancelled")
	}
	var state string
	if e = tx.QueryRow("SELECT state FROM account_files WHERE id=? AND author=? AND friend=? AND direction=?", j.r.id, j.r.author, j.r.friend, j.r.direction).Scan(&state); e != nil {
		return "", e
	}
	return state, nil
}
func (c *chatProfile) storeDirectChunk(j accountFileDirectJob, index int, chunk []byte, now time.Time) error {
	tx, e := c.store.db.Begin()
	if e != nil {
		return e
	}
	defer tx.Rollback()
	state, e := c.directJobState(tx, j, now)
	if e != nil {
		return e
	}
	if state != "accepted" && state != "caching" {
		return fmt.Errorf("direct transfer not pending")
	}
	plain, e := decryptChunk(j.f, index, chunk)
	if e != nil {
		return e
	}
	clear(plain)
	var old []byte
	e = tx.QueryRow("SELECT data FROM account_file_chunks WHERE id=? AND idx=?", j.r.id, index).Scan(&old)
	if e == nil && !bytes.Equal(old, chunk) {
		return fmt.Errorf("direct chunk conflict")
	}
	if e != nil && e != sql.ErrNoRows {
		return e
	}
	if e == sql.ErrNoRows {
		if _, e = tx.Exec("INSERT INTO account_file_chunks VALUES(?,?,?)", j.r.id, index, chunk); e != nil {
			return e
		}
	}
	return tx.Commit()
}
func (c *chatProfile) finalizeDirectFile(j accountFileDirectJob, now time.Time) (bool, error) {
	tx, e := c.store.db.Begin()
	if e != nil {
		return false, e
	}
	defer tx.Rollback()
	state, e := c.directJobState(tx, j, now)
	if e != nil {
		return false, e
	}
	if state != "accepted" && state != "caching" {
		return false, nil
	}
	var n int
	if e = tx.QueryRow("SELECT count(*) FROM account_file_chunks WHERE id=?", j.r.id).Scan(&n); e != nil {
		return false, e
	}
	if n != j.f.count() {
		return false, nil
	}
	if e = c.verifyAccountFile(tx, j.f, nil); e != nil {
		return false, e
	}
	next := "offered"
	if j.r.direction == "incoming" {
		next = "received"
		if e = c.ensureOwnFileProof(tx, j.m, j.f, now); e != nil {
			return false, e
		}
	}
	if _, e = tx.Exec("UPDATE account_files SET state=? WHERE id=? AND author=? AND state=?", next, j.r.id, j.r.author, state); e != nil {
		return false, e
	}
	return true, tx.Commit()
}

type accountFileNotice struct {
	Kind  string                    `json:"kind"`
	Proof accountFileStatementProof `json:"proof"`
}

func (n accountFileNotice) object() string {
	b := n.Proof.Body
	return "f:" + n.Kind + ":" + b.Author + ":" + b.ID + ":" + b.Device
}
func (n accountFileNotice) domain() (string, error) {
	switch n.Kind {
	case "cancel":
		return accountFileCancelDomain, nil
	case "receipt":
		return accountFileDirectReceiptDomain, nil
	}
	return "", fmt.Errorf("unknown file notice")
}
func (c *chatProfile) validateFileNotice(tx *sql.Tx, root peer.ID, n accountFileNotice, now time.Time) (accountMessage, fileManifest, error) {
	b := n.Proof.Body
	m, f, e := c.accountFileMessage(tx, b.ID, b.Author)
	if e != nil {
		return m, f, e
	}
	other := f.Sender
	if f.Sender == root.String() {
		other = f.Recipient
	} else if f.Recipient != root.String() {
		return m, f, fmt.Errorf("unrelated file notice")
	}
	friend, e := peer.Decode(other)
	if e != nil {
		return m, f, e
	}
	if e = c.accountFileOfferAllowed(tx, m, f, root, friend, now); e != nil {
		return m, f, e
	}
	domain, e := n.domain()
	if e != nil {
		return m, f, e
	}
	return m, f, verifyCurrentFileStatement(tx, n.Proof, m, f, domain, now)
}
func (c *chatProfile) applyFileNotice(tx *sql.Tx, root peer.ID, n accountFileNotice, now time.Time) error {
	m, f, e := c.validateFileNotice(tx, root, n, now)
	if e != nil {
		return e
	}
	if n.Kind == "cancel" {
		return c.applyAccountFileCancel(tx, m, f, n.Proof, now)
	}
	return c.putAccountFileDirectProof(tx, m, f, n.Proof, now)
}
func (c *chatProfile) pendingFileNotices(id, remote peer.ID, route *mailboxRoute, now time.Time) ([]accountFileNotice, error) {
	tx, e := c.store.db.Begin()
	if e != nil {
		return nil, e
	}
	defer tx.Rollback()
	root, e := accountRootTx(tx)
	if e != nil {
		return nil, e
	}
	type candidate struct {
		notice    accountFileNotice
		attempted int64
	}
	var work []candidate
	for _, kind := range []string{"cancel", "receipt"} {
		q := "SELECT author,id,record FROM account_file_cancellations ORDER BY id"
		if kind == "receipt" {
			q = "SELECT author,id,record FROM account_file_payload_proofs ORDER BY id,device"
		}
		rows, e := tx.Query(q)
		if e != nil {
			return nil, e
		}
		var entries []accountFileNotice
		for rows.Next() {
			var author, id string
			var raw []byte
			if e = rows.Scan(&author, &id, &raw); e != nil {
				rows.Close()
				return nil, e
			}
			n := accountFileNotice{Kind: kind}
			if e = readJSONBounded(bytes.NewReader(raw), 2048, &n.Proof); e != nil {
				rows.Close()
				return nil, e
			}
			if n.Proof.Body.Author != author || n.Proof.Body.ID != id {
				rows.Close()
				return nil, fmt.Errorf("file notice index mismatch")
			}
			entries = append(entries, n)
		}
		e = rows.Err()
		rows.Close()
		if e != nil {
			return nil, e
		}
		for _, n := range entries {
			b := n.Proof.Body
			if b.Sender != root.String() && b.Recipient != root.String() {
				continue
			}
			if remote != root {
				if kind == "receipt" && (root.String() != b.Recipient || remote.String() != b.Sender) {
					continue
				}
				if kind == "cancel" && remote.String() != b.Sender && remote.String() != b.Recipient {
					continue
				}
			}
			raw, e := eventBytes("", n.Proof)
			if e != nil {
				return nil, e
			}
			var sent bool
			if e = tx.QueryRow("SELECT EXISTS(SELECT 1 FROM account_file_notice_sent WHERE peer=? AND kind=? AND author=? AND id=? AND device=? AND digest=?)", id.String(), kind, b.Author, b.ID, b.Device, digest64(raw)).Scan(&sent); e != nil {
				return nil, e
			}
			if sent {
				continue
			}
			var attempted int64
			if route != nil {
				e = tx.QueryRow("SELECT attempted FROM account_sibling_attempts WHERE device=? AND object=? AND mailbox=?", id.String(), n.object(), route.id.String()).Scan(&attempted)
				if e != nil && e != sql.ErrNoRows {
					return nil, e
				}
				if attempted > now.Add(-2*time.Second).UnixMilli() {
					continue
				}
			}
			if _, _, e = c.validateFileNotice(tx, root, n, now); e != nil {
				continue
			}
			work = append(work, candidate{n, attempted})
		}
	}
	sort.SliceStable(work, func(i, j int) bool { return work[i].attempted < work[j].attempted })
	if len(work) > 8 {
		work = work[:8]
	}
	out := make([]accountFileNotice, 0, len(work))
	for _, v := range work {
		out = append(out, v.notice)
	}
	return out, tx.Commit()
}
func (c *chatProfile) markFileNotice(id peer.ID, n accountFileNotice) error {
	b := n.Proof.Body
	raw, e := eventBytes("", n.Proof)
	if e != nil {
		return e
	}
	_, e = c.store.db.Exec("INSERT INTO account_file_notice_sent VALUES(?,?,?,?,?,?) ON CONFLICT(peer,kind,author,id,device) DO UPDATE SET digest=excluded.digest", id.String(), n.Kind, b.Author, b.ID, b.Device, digest64(raw))
	return e
}
func (c *chatProfile) directFileNotices(ctx context.Context, h host.Host, id, remote peer.ID) error {
	work, e := c.pendingFileNotices(id, remote, nil, time.Now())
	if e != nil {
		return e
	}
	for _, n := range work {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		b := n.Proof.Body
		_, e = c.accountFileDirectCall(ctx, h, id, remote, accountFileDirectRequest{Op: n.Kind, ID: b.ID, Author: b.Author, Manifest: b.Manifest, Proof: &n.Proof})
		if e != nil {
			continue
		}
		if e = c.markFileNotice(id, n); e != nil {
			return e
		}
		if n.Kind == "receipt" && b.Device == c.account.Peer && remote.String() == b.Sender {
			if _, e = c.store.db.Exec("UPDATE account_files SET state='confirmed' WHERE id=? AND author=? AND direction='incoming' AND state='received'", b.ID, b.Author); e != nil {
				return e
			}
		}
	}
	return nil
}
func (c *chatProfile) syncDirectFiles(ctx context.Context, h host.Host, id peer.ID, relay bool) error {
	remote, x, e := c.accountExchangeFor(id)
	if e != nil {
		return e
	}
	if e = c.directFileNotices(ctx, h, id, remote); e != nil {
		return e
	}
	if relay && remote.String() == x.Account {
		candidates, e := c.directCacheCandidates(time.Now())
		if e != nil {
			return e
		}
		for _, j := range candidates {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			digest, e := fileManifestDigest(j.f)
			if e != nil {
				return e
			}
			if _, e = c.accountFileDirectCall(ctx, h, id, remote, accountFileDirectRequest{Op: "probe", ID: j.r.id, Author: j.r.author, Manifest: digest}); e != nil {
				continue
			}
			if e = c.beginDirectCache(j, time.Now()); e != nil {
				break
			}
		}
	}
	jobs, e := c.directFileJobs(remote, relay, time.Now())
	if e != nil {
		return e
	}
	budget := 8
	for _, j := range jobs {
		if j.f.Size > 8*1048576 {
			budget = 32
			break
		}
	}
	for _, j := range jobs {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		digest, e := fileManifestDigest(j.f)
		if e != nil {
			return e
		}
		for i := 0; i < j.f.count() && budget > 0; i++ {
			var have bool
			if e = c.store.db.QueryRow("SELECT EXISTS(SELECT 1 FROM account_file_chunks WHERE id=? AND idx=?)", j.r.id, i).Scan(&have); e != nil {
				return e
			}
			if have {
				continue
			}
			tx, e := c.store.db.Begin()
			if e != nil {
				return e
			}
			state, e := c.directJobState(tx, j, time.Now())
			tx.Rollback()
			if e != nil || state != "accepted" && state != "caching" {
				break
			}
			resp, e := c.accountFileDirectCall(ctx, h, id, remote, accountFileDirectRequest{Op: "fetch", ID: j.r.id, Author: j.r.author, Manifest: digest, Index: i})
			if e != nil {
				break
			}
			budget--
			if e = c.storeDirectChunk(j, i, resp.Chunk, time.Now()); e != nil {
				break
			}
		}
		if _, e = c.finalizeDirectFile(j, time.Now()); e != nil {
			continue
		}
	}
	return c.directFileNotices(ctx, h, id, remote)
}
func (c *chatProfile) accountDirectFileWorker(ctx context.Context, h host.Host, relay bool, onError func(peer.ID, error)) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		if ctx.Err() != nil {
			return
		}
		tx, e := c.store.db.Begin()
		if e == nil {
			if pruneAccountFiles(tx, time.Now()) == nil {
				_ = tx.Commit()
			} else {
				_ = tx.Rollback()
			}
		}
		for _, id := range h.Network().Peers() {
			if ctx.Err() != nil {
				return
			}
			if !c.accountCanConnect(id) {
				continue
			}
			if e = c.syncDirectFiles(ctx, h, id, relay); e != nil && onError != nil {
				onError(id, e)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
