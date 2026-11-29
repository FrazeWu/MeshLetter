package main

import (
	"bytes"
	"database/sql"
	"fmt"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/libp2p/go-libp2p/core/peer"
	ma "github.com/multiformats/go-multiaddr"
)

const maxReplicaTicket = 49152
const maxReplicaFrame = 196608
const accountSiblingFileTicketDomain = "p2pchat/account-sibling-file-ticket/v1\x00"
const accountRelayFileTicketDomain = "p2pchat/account-file-relay-ticket/v1\x00"
const accountFileTicketDomain = "p2pchat/account-file-ticket/v1\x00"
const fileTicketDomain = "p2pchat/go-file-ticket/v1\x00"
const fileReplicaReceiptDomain = "p2pchat/go-file-replica-receipt/v1\x00"

type replicaTicketBody struct {
	Version     int                      `json:"version"`
	ID          string                   `json:"id"`
	Sender      string                   `json:"sender"`
	Recipient   string                   `json:"recipient"`
	Size        int64                    `json:"size"`
	Issued      int64                    `json:"issued"`
	Expires     int64                    `json:"expires"`
	Manifest    string                   `json:"manifest"`
	Hashes      []string                 `json:"hashes"`
	Contact     signedEvent[contactBody] `json:"contact"`
	AccountCard *accountMailCard         `json:"account_card,omitempty"`
	Author      string                   `json:"author,omitempty"`
}
type replicaTicket = signedEvent[replicaTicketBody]
type replicaReceiptBody struct {
	Version   int                        `json:"version"`
	ID        string                     `json:"id"`
	Sender    string                     `json:"sender"`
	Recipient string                     `json:"recipient"`
	Ticket    string                     `json:"ticket"`
	Received  int64                      `json:"received"`
	Payload   *accountFileStatementProof `json:"payload,omitempty"`
}
type replicaReceipt = signedEvent[replicaReceiptBody]

func (t replicaTicketBody) count() int { return int((t.Size + fileChunkSize - 1) / fileChunkSize) }
func (t replicaTicketBody) chunkLen(i int) int {
	if i < 0 || i >= t.count() {
		return 0
	}
	return int(min(int64(fileChunkSize), t.Size-int64(i)*fileChunkSize)) + 40
}
func ticketRoute(t replicaTicket, id peer.ID) bool {
	if t.Body.AccountCard != nil {
		return accountMailRoute(*t.Body.AccountCard, id)
	}
	for _, r := range t.Body.Contact.Body.Mailboxes {
		a, e := ma.NewMultiaddr(r)
		if e != nil {
			continue
		}
		p, e := peer.AddrInfoFromP2pAddr(a)
		if e == nil && p.ID == id {
			return true
		}
	}
	return false
}
func verifyReplicaTicket(t replicaTicket, now time.Time) error {
	b := t.Body
	id, e := uuid.Parse(b.ID)
	if e != nil || id.Version() != 4 || id.String() != b.ID || (b.Version != 1 && b.Version != 2 && b.Version != 3 && b.Version != 4) || b.Size < 1 || b.Size > maxAccountFileSize || b.Version == 1 && b.Size > maxFileSize || len(b.Hashes) != b.count() || !validOfflineLifetime(b.Issued, b.Expires, now.UnixMilli()) || b.Expires-b.Issued > 7*86400000 {
		return fmt.Errorf("invalid file ticket")
	}
	from, e := peer.Decode(b.Sender)
	if e != nil {
		return e
	}
	to, e := peer.Decode(b.Recipient)
	if e != nil || from == to {
		return fmt.Errorf("invalid ticket parties")
	}
	domain := fileTicketDomain
	if b.Version == 3 || b.Version == 4 {
		author, e := peer.Decode(b.Author)
		if e != nil || b.Version == 3 && author == from || b.Version == 4 && author != from || author == to {
			return fmt.Errorf("invalid account relay author")
		}
	} else if b.Author != "" {
		return fmt.Errorf("unexpected relay author")
	}
	if b.Version == 2 || b.Version == 3 || b.Version == 4 {
		if b.AccountCard == nil || !sameEvent(b.Contact, signedEvent[contactBody]{}) {
			return fmt.Errorf("invalid account file ticket variant")
		}
		card := *b.AccountCard
		if b.Version == 4 {
			if card.Body.Version != 2 || !card.Body.FileRelay {
				return fmt.Errorf("sibling file ticket requires explicit relay consent")
			}
		} else if card.Body.Version != 1 {
			return fmt.Errorf("file ticket requires friend card")
		}
		if e = verifyAccountMailCard(card, to, now); e != nil {
			return e
		}
		if !slices.Contains(card.Body.Senders, b.Sender) || b.Issued < card.Body.Issued || b.Expires > card.Body.Expires || b.Expires-b.Issued > 86400000 {
			return fmt.Errorf("account file ticket not authorized")
		}
		domain = accountFileTicketDomain
		if b.Version == 3 {
			domain = accountRelayFileTicketDomain
		}
		if b.Version == 4 {
			domain = accountSiblingFileTicketDomain
		}
	} else {
		if b.AccountCard != nil {
			return fmt.Errorf("legacy ticket cannot include account card")
		}
		if e = verifyContact(b.Contact, to, now, mailboxScope); e != nil {
			return e
		}
		if !slices.Contains(b.Contact.Body.Senders, b.Sender) || b.Issued < b.Contact.Body.Issued || b.Expires > b.Contact.Body.Expires || len(b.Contact.Body.Mailboxes) == 0 {
			return fmt.Errorf("ticket contact not authorized")
		}
	}
	for _, s := range append([]string{b.Manifest}, b.Hashes...) {
		if _, e = decode32(s); e != nil {
			return e
		}
	}
	raw, e := eventBytes("", t)
	if e != nil {
		return e
	}
	if len(raw) > maxReplicaTicket {
		return fmt.Errorf("ticket too large")
	}
	return verifyEvent(t, domain, from)
}
func matchReplicaManifest(t replicaTicket, m fileManifest, now time.Time) error {
	if e := verifyReplicaTicket(t, now); e != nil {
		return e
	}
	raw, e := eventBytes("", m)
	if e != nil {
		return e
	}
	b := t.Body
	if b.Version != 1 || b.ID != m.ID || b.Sender != m.Sender || b.Recipient != m.Recipient || b.Size != m.Size || b.Expires != m.Expires || b.Manifest != digest64(raw) {
		return fmt.Errorf("file ticket/manifest mismatch")
	}
	return nil
}
func verifyReplicaChunk(t replicaTicket, i int, data []byte) error {
	if t.Body.chunkLen(i) == 0 || len(data) != t.Body.chunkLen(i) || digest64(data) != t.Body.Hashes[i] {
		return fmt.Errorf("invalid replicated chunk")
	}
	return nil
}
func verifyReplicaReceipt(t replicaTicket, r replicaReceipt, now time.Time) error {
	raw, e := eventBytes("", t)
	if e != nil {
		return e
	}
	b := r.Body
	v := t.Body
	if b.Version != 1 || b.ID != v.ID || b.Sender != v.Sender || b.Recipient != v.Recipient || b.Ticket != digest64(raw) || b.Received < v.Issued-5000 || b.Received >= v.Expires || b.Received > now.UnixMilli()+5000 {
		return fmt.Errorf("invalid replica receipt")
	}
	to, e := peer.Decode(v.Recipient)
	if e != nil {
		return e
	}
	if b.Payload != nil {
		if v.Version == 1 || v.Version == 4 || v.AccountCard == nil {
			return fmt.Errorf("legacy receipt cannot include account proof")
		}
		p := b.Payload.Body
		author := v.Sender
		if v.Version == 3 {
			author = v.Author
		}
		if p.Version != 1 || p.ID != v.ID || p.Author != author || p.Sender != v.AccountCard.Body.Friend || p.Recipient != v.AccountCard.Body.Account || p.Manifest != v.Manifest || p.Device != v.Recipient || p.Time < 0 || p.Time > b.Received+5000 {
			return fmt.Errorf("invalid embedded file proof")
		}
		if e = verifyEvent(*b.Payload, accountFileDirectReceiptDomain, to); e != nil {
			return e
		}
	}
	return verifyEvent(r, fileReplicaReceiptDomain, to)
}
func (s *mailboxStore) initFileReplicas() error {
	_, e := s.db.Exec("CREATE TABLE IF NOT EXISTS file_spool(sender TEXT NOT NULL,recipient TEXT NOT NULL,id TEXT NOT NULL,digest TEXT NOT NULL,ticket BLOB NOT NULL,size INTEGER NOT NULL,expires INTEGER NOT NULL,state TEXT NOT NULL,receipt BLOB,PRIMARY KEY(sender,recipient,id)); CREATE TABLE IF NOT EXISTS file_spool_chunks(sender TEXT NOT NULL,recipient TEXT NOT NULL,id TEXT NOT NULL,idx INTEGER NOT NULL,data BLOB NOT NULL,PRIMARY KEY(sender,recipient,id,idx));")
	return e
}
func pruneFileSpool(tx *sql.Tx, now time.Time) error {
	if _, e := tx.Exec("DELETE FROM file_spool_chunks WHERE EXISTS(SELECT 1 FROM file_spool f WHERE f.sender=file_spool_chunks.sender AND f.recipient=file_spool_chunks.recipient AND f.id=file_spool_chunks.id AND f.expires<=?)", now.UnixMilli()); e != nil {
		return e
	}
	_, e := tx.Exec("DELETE FROM file_spool WHERE expires<=?", now.UnixMilli())
	return e
}

type replicaRequest struct {
	Op      string          `json:"op"`
	Ticket  *replicaTicket  `json:"ticket,omitempty"`
	Sender  string          `json:"sender,omitempty"`
	ID      string          `json:"id,omitempty"`
	Index   int             `json:"index,omitempty"`
	Chunk   []byte          `json:"chunk,omitempty"`
	Receipt *replicaReceipt `json:"receipt,omitempty"`
}
type replicaResponse struct {
	OK      bool            `json:"ok"`
	Present []int           `json:"present,omitempty"`
	State   string          `json:"state,omitempty"`
	Ticket  *replicaTicket  `json:"ticket,omitempty"`
	Chunk   []byte          `json:"chunk,omitempty"`
	Receipt *replicaReceipt `json:"receipt,omitempty"`
}

func spoolPresent(tx *sql.Tx, b replicaTicketBody) ([]int, error) {
	rows, e := tx.Query("SELECT idx FROM file_spool_chunks WHERE sender=? AND recipient=? AND id=? ORDER BY idx", b.Sender, b.Recipient, b.ID)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	var out []int
	for rows.Next() {
		var i int
		if e = rows.Scan(&i); e != nil {
			return nil, e
		}
		if i < 0 || i >= b.count() {
			return nil, fmt.Errorf("invalid spool index")
		}
		out = append(out, i)
	}
	return out, rows.Err()
}
func (s *mailboxStore) replicaRequest(id peer.ID, allow map[peer.ID]bool, r replicaRequest, now time.Time) (replicaResponse, error) {
	var out replicaResponse
	if !allow[id] {
		return out, fmt.Errorf("unapproved mailbox peer")
	}
	tx, e := s.db.Begin()
	if e != nil {
		return out, e
	}
	defer tx.Rollback()
	if e = pruneFileSpool(tx, now); e != nil {
		return out, e
	}
	switch r.Op {
	case "status", "put", "cancel":
		if r.Ticket == nil || r.Sender != "" || r.ID != "" || r.Receipt != nil || r.Op != "put" && (r.Index != 0 || len(r.Chunk) != 0) {
			return out, fmt.Errorf("invalid deposit request")
		}
		t := *r.Ticket
		b := t.Body
		to, e := peer.Decode(b.Recipient)
		if e != nil || !allow[to] || b.Sender != id.String() || !ticketRoute(t, s.owner) {
			return out, fmt.Errorf("unauthorized file deposit")
		}
		if e = verifyReplicaTicket(t, now); e != nil {
			return out, e
		}
		if b.Version == 4 && r.Op == "put" {
			if e = s.checkSiblingFileSpool(tx, t, now); e != nil {
				return out, e
			}
		}
		raw, e := eventBytes("", t)
		if e != nil {
			return out, e
		}
		digest := digest64(raw)
		var old, st string
		var proof []byte
		e = tx.QueryRow("SELECT digest,state,receipt FROM file_spool WHERE sender=? AND recipient=? AND id=?", b.Sender, b.Recipient, b.ID).Scan(&old, &st, &proof)
		if e == sql.ErrNoRows {
			if r.Op == "status" {
				out.OK = true
				out.State = "missing"
				return out, tx.Commit()
			}
			// Reserve bounded whole-file quota at the first chunk (or cancellation tombstone).
			var count, used int64
			if e = tx.QueryRow("SELECT count(*),coalesce(sum(CASE WHEN state='stored' THEN size ELSE 0 END),0) FROM file_spool").Scan(&count, &used); e != nil {
				return out, e
			}
			reserve := b.Size
			if r.Op == "cancel" {
				reserve = 0
			}
			if count >= 512 || reserve > 0 && used+reserve > s.fileGlobalBytes {
				return out, fmt.Errorf("global file spool quota")
			}
			if e = tx.QueryRow("SELECT count(*),coalesce(sum(CASE WHEN state='stored' THEN size ELSE 0 END),0) FROM file_spool WHERE recipient=?", b.Recipient).Scan(&count, &used); e != nil {
				return out, e
			}
			if count >= 32 || reserve > 0 && used+reserve > s.fileRecipientBytes {
				return out, fmt.Errorf("recipient file spool quota")
			}
			if e = tx.QueryRow("SELECT count(*) FROM file_spool WHERE sender=? AND recipient=?", b.Sender, b.Recipient).Scan(&count); e != nil {
				return out, e
			}
			if count >= 16 {
				return out, fmt.Errorf("sender file spool quota")
			}
			st = "stored"
			if r.Op == "cancel" {
				st = "cancelled"
			}
			if _, e = tx.Exec("INSERT INTO file_spool(sender,recipient,id,digest,ticket,size,expires,state) VALUES(?,?,?,?,?,?,?,?)", b.Sender, b.Recipient, b.ID, digest, raw, b.Size, b.Expires, st); e != nil {
				return out, e
			}
		} else if e != nil {
			return out, e
		} else if old != digest {
			return out, fmt.Errorf("conflicting file ticket")
		}
		if st == "delivered" {
			var receipt replicaReceipt
			if e = readJSONBounded(bytes.NewReader(proof), 2048, &receipt); e != nil {
				return out, e
			}
			if e = verifyReplicaReceipt(t, receipt, now); e != nil {
				return out, e
			}
			out.OK = true
			out.State = st
			out.Receipt = &receipt
			return out, tx.Commit()
		}
		if r.Op == "cancel" {
			if _, e = tx.Exec("DELETE FROM file_spool_chunks WHERE sender=? AND recipient=? AND id=?", b.Sender, b.Recipient, b.ID); e != nil {
				return out, e
			}
			if _, e = tx.Exec("UPDATE file_spool SET state='cancelled' WHERE sender=? AND recipient=? AND id=?", b.Sender, b.Recipient, b.ID); e != nil {
				return out, e
			}
			st = "cancelled"
		} else if r.Op == "put" && st == "stored" {
			if e = verifyReplicaChunk(t, r.Index, r.Chunk); e != nil {
				return out, e
			}
			var existing []byte
			e = tx.QueryRow("SELECT data FROM file_spool_chunks WHERE sender=? AND recipient=? AND id=? AND idx=?", b.Sender, b.Recipient, b.ID, r.Index).Scan(&existing)
			if e == nil && !bytes.Equal(existing, r.Chunk) {
				return out, fmt.Errorf("conflicting chunk")
			}
			if e != nil && e != sql.ErrNoRows {
				return out, e
			}
			if e == sql.ErrNoRows {
				if _, e = tx.Exec("INSERT INTO file_spool_chunks VALUES(?,?,?,?,?)", b.Sender, b.Recipient, b.ID, r.Index, r.Chunk); e != nil {
					return out, e
				}
			}
		}
		if st == "stored" {
			out.Present, e = spoolPresent(tx, b)
			if e != nil {
				return out, e
			}
		}
		out.OK = true
		out.State = st
		return out, tx.Commit()
	case "fetch", "complete":
		if r.Ticket != nil || r.Sender == "" || r.ID == "" || len(r.Chunk) != 0 || r.Op == "fetch" && r.Receipt != nil || r.Op == "complete" && (r.Receipt == nil || r.Index != 0) {
			return out, fmt.Errorf("invalid fetch request")
		}
		from, e := peer.Decode(r.Sender)
		if e != nil || !allow[from] {
			return out, fmt.Errorf("unapproved sender")
		}
		var raw, proof []byte
		var st string
		if e = tx.QueryRow("SELECT ticket,state,receipt FROM file_spool WHERE sender=? AND recipient=? AND id=?", r.Sender, id.String(), r.ID).Scan(&raw, &st, &proof); e != nil {
			return out, e
		}
		var t replicaTicket
		if e = readJSONBounded(bytes.NewReader(raw), maxReplicaTicket, &t); e != nil {
			return out, e
		}
		b := t.Body
		if b.Sender != r.Sender || b.Recipient != id.String() || b.ID != r.ID || !ticketRoute(t, s.owner) {
			return out, fmt.Errorf("spool binding mismatch")
		}
		if e = verifyReplicaTicket(t, now); e != nil {
			return out, e
		}
		if b.Version == 4 {
			if e = s.checkSiblingFileSpool(tx, t, now); e != nil {
				return out, e
			}
		}
		if st == "cancelled" {
			return out, fmt.Errorf("file cancelled")
		}
		if st == "delivered" {
			var receipt replicaReceipt
			if e = readJSONBounded(bytes.NewReader(proof), 2048, &receipt); e != nil {
				return out, e
			}
			if e = verifyReplicaReceipt(t, receipt, now); e != nil {
				return out, e
			}
			if r.Op == "complete" && verifyReplicaReceipt(t, *r.Receipt, now) != nil {
				return out, fmt.Errorf("invalid completion")
			}
			out.OK = true
			out.State = st
			out.Ticket = &t
			out.Receipt = &receipt
			return out, tx.Commit()
		}
		present, e := spoolPresent(tx, b)
		if e != nil {
			return out, e
		}
		if len(present) != b.count() {
			return out, fmt.Errorf("file replica incomplete")
		}
		if r.Op == "fetch" {
			if r.Index < 0 || r.Index >= b.count() {
				return out, fmt.Errorf("invalid fetch index")
			}
			if e = tx.QueryRow("SELECT data FROM file_spool_chunks WHERE sender=? AND recipient=? AND id=? AND idx=?", b.Sender, b.Recipient, b.ID, r.Index).Scan(&out.Chunk); e != nil {
				return out, e
			}
			if e = verifyReplicaChunk(t, r.Index, out.Chunk); e != nil {
				return out, e
			}
		} else {
			if e = verifyReplicaReceipt(t, *r.Receipt, now); e != nil {
				return out, e
			}
			raw, e = eventBytes("", *r.Receipt)
			if e != nil {
				return out, e
			}
			if _, e = tx.Exec("UPDATE file_spool SET state='delivered',receipt=? WHERE sender=? AND recipient=? AND id=?", raw, b.Sender, b.Recipient, b.ID); e != nil {
				return out, e
			}
			if _, e = tx.Exec("DELETE FROM file_spool_chunks WHERE sender=? AND recipient=? AND id=?", b.Sender, b.Recipient, b.ID); e != nil {
				return out, e
			}
			st = "delivered"
			out.Receipt = r.Receipt
		}
		out.OK = true
		out.State = st
		out.Ticket = &t
		return out, tx.Commit()
	}
	return out, fmt.Errorf("unknown file spool operation")
}

func (s *mailboxStore) checkSiblingFileSpool(tx *sql.Tx, t replicaTicket, now time.Time) error {
	b := t.Body
	if b.Version != 4 || b.AccountCard == nil {
		return fmt.Errorf("not a sibling cache ticket")
	}
	root, e := peer.Decode(b.AccountCard.Body.Account)
	if e != nil {
		return e
	}
	var regRaw, cardRaw []byte
	if e = tx.QueryRow("SELECT record FROM account_directory_registry WHERE root=?", root.String()).Scan(&regRaw); e != nil {
		return e
	}
	var reg signedEvent[registryBody]
	if e = readJSONBounded(bytes.NewReader(regRaw), 32768, &reg); e != nil {
		return e
	}
	if e = verifyRegistry(reg, root, nil); e != nil {
		return e
	}
	for _, v := range []string{b.Sender, b.Recipient, b.Author} {
		d, e := peer.Decode(v)
		if e != nil {
			return e
		}
		if e = activeDevice(reg, root, d, now); e != nil {
			return e
		}
	}
	if e = tx.QueryRow("SELECT record FROM account_directory_cards WHERE device=? AND friend=? AND account=?", b.Recipient, root.String(), root.String()).Scan(&cardRaw); e != nil {
		return e
	}
	var card accountMailCard
	if e = readJSONBounded(bytes.NewReader(cardRaw), 8192, &card); e != nil {
		return e
	}
	d, e := peer.Decode(b.Recipient)
	if e != nil {
		return e
	}
	if e = verifyAccountMailCard(card, d, now); e != nil {
		return e
	}
	if !card.Body.FileRelay || card.Body.Issued < b.AccountCard.Body.Issued || !compatibleMailCards(*b.AccountCard, card, s.owner, b.Sender) {
		return fmt.Errorf("sibling file relay consent removed or route changed")
	}
	return nil
}
