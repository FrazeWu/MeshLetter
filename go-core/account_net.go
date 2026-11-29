package main

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
)

const accountProtocol protocol.ID = "/p2pchat/account-chat/1.0.0"

type accountExchange struct {
	Account        string                    `json:"account"`
	Target         string                    `json:"target"`
	Registry       signedEvent[registryBody] `json:"registry"`
	TargetRegistry signedEvent[registryBody] `json:"target_registry"`
}
type accountItem struct {
	Message accountMessage `json:"message"`
	Proofs  []accountAck   `json:"proofs,omitempty"`
}
type accountRequest struct {
	Op       string                `json:"op"`
	Exchange accountExchange       `json:"exchange"`
	Items    []accountItem         `json:"items,omitempty"`
	Configs  []accountFriendConfig `json:"configs,omitempty"`
}
type accountResponse struct {
	OK       bool             `json:"ok"`
	Exchange *accountExchange `json:"exchange,omitempty"`
	Receipts []accountAck     `json:"receipts,omitempty"`
}

func registryMember(r signedEvent[registryBody], id peer.ID) bool {
	for _, g := range r.Body.Devices {
		if g.Request.Body.Device == id.String() {
			return true
		}
	}
	return false
}
func (c *chatProfile) accountPeerRootTx(tx *sql.Tx, id peer.ID) (peer.ID, error) {
	rows, e := tx.Query("SELECT root,record FROM account_registries ORDER BY root")
	if e != nil {
		return "", e
	}
	defer rows.Close()
	var found peer.ID
	for rows.Next() {
		var s string
		var raw []byte
		if e = rows.Scan(&s, &raw); e != nil {
			return "", e
		}
		root, e := peer.Decode(s)
		if e != nil {
			return "", e
		}
		var r signedEvent[registryBody]
		if e = readJSONBounded(bytes.NewReader(raw), 32768, &r); e != nil {
			return "", e
		}
		if e = verifyRegistry(r, root, nil); e != nil {
			return "", e
		}
		if registryMember(r, id) {
			if found != "" && found != root {
				return "", fmt.Errorf("ambiguous device membership")
			}
			found = root
		}
	}
	if e = rows.Err(); e != nil {
		return "", e
	}
	if found == "" {
		return "", fmt.Errorf("unknown account device")
	}
	return found, nil
}
func (c *chatProfile) accountCanConnect(id peer.ID) bool {
	tx, e := c.store.db.Begin()
	if e != nil {
		return false
	}
	defer tx.Rollback()
	root, e := accountRootTx(tx)
	if e != nil {
		return false
	}
	remote, e := c.accountPeerRootTx(tx, id)
	if e != nil {
		return false
	}
	if remote == root {
		return id != c.store.owner
	}
	return c.accountFriendAllowed(tx, root, remote, nil, time.Now()) == nil
}
func (c *chatProfile) makeExchange(tx *sql.Tx, remote peer.ID) (accountExchange, error) {
	var x accountExchange
	local, e := accountRootTx(tx)
	if e != nil {
		return x, e
	}
	if remote != local {
		if e = c.accountFriendAllowed(tx, local, remote, nil, time.Now()); e != nil {
			return x, e
		}
	}
	a, e := accountRegistryTx(tx, local)
	if e != nil {
		return x, e
	}
	b, e := accountRegistryTx(tx, remote)
	if e != nil {
		return x, e
	}
	return accountExchange{local.String(), remote.String(), a, b}, nil
}

// Authentication is based on libp2p's remote device identity and signed root
// registries. A known revoked member may receive newer signed public registry
// metadata, but never an account message or an account history page.
func (c *chatProfile) acceptExchange(tx *sql.Tx, id peer.ID, x accountExchange, now time.Time) (peer.ID, accountExchange, bool, error) {
	var out accountExchange
	local, e := accountRootTx(tx)
	if e != nil {
		return "", out, false, e
	}
	remote, e := peer.Decode(x.Account)
	if e != nil || x.Target != local.String() {
		return "", out, false, fmt.Errorf("wrong account target")
	}
	if remote != local {
		if e = c.accountFriendAllowed(tx, local, remote, nil, now); e != nil {
			return "", out, false, e
		}
	}
	old, e := accountRegistryTx(tx, remote)
	if e != nil {
		return "", out, false, e
	}
	if e = verifyRegistry(x.Registry, remote, nil); e != nil {
		return "", out, false, e
	}
	if !registryMember(x.Registry, id) && !registryMember(old, id) {
		return "", out, false, fmt.Errorf("unregistered transport device")
	}
	if e = acceptAccountRegistry(tx, remote, x.Registry, now, true); e != nil {
		return "", out, false, e
	}
	if e = acceptAccountRegistry(tx, local, x.TargetRegistry, now, true); e != nil {
		return "", out, false, e
	}
	out, e = c.makeExchange(tx, remote)
	if e != nil {
		return "", out, false, e
	}
	ok := activeDevice(out.Registry, local, c.store.owner, now) == nil && activeDevice(out.TargetRegistry, remote, id, now) == nil
	return remote, out, ok, nil
}
func putAccountProof(tx *sql.Tx, m accountMessage, digest string, ack accountAck, now time.Time) error {
	account, e := peer.Decode(ack.Body.Account)
	if e != nil {
		return e
	}
	device, e := peer.Decode(ack.Body.Device)
	if e != nil {
		return e
	}
	if account.String() != m.Body.Sender && account.String() != m.Body.Recipient {
		return fmt.Errorf("unrelated receipt account")
	}
	r, e := accountRegistryTx(tx, account)
	if e != nil {
		return e
	}
	// Keep proof only from a presently authorized device. A stored historical
	// proof is not erased on revocation, but is not counted as current delivery.
	if e = activeDevice(r, account, device, now); e != nil {
		return e
	}
	if e = verifyAccountAck(ack, m, digest, account, device, now); e != nil {
		return e
	}
	raw, e := eventBytes("", ack)
	if e != nil {
		return e
	}
	_, e = tx.Exec("INSERT OR IGNORE INTO account_receipts VALUES(?,?,?,?,?)", m.Body.Author, m.Body.ID, device.String(), account.String(), raw)
	return e
}
func (c *chatProfile) receiveAccountItems(tx *sql.Tx, local, remote peer.ID, items []accountItem, now time.Time) ([]accountAck, error) {
	if len(items) == 0 || len(items) > 4 {
		return nil, fmt.Errorf("invalid account batch")
	}
	out := make([]accountAck, 0, len(items))
	for _, item := range items {
		m := item.Message
		b := m.Body
		if e := validateAccountMessage(tx, m, now); e != nil {
			return nil, e
		}
		var friend peer.ID
		var e error
		if b.Sender == local.String() {
			friend, e = peer.Decode(b.Recipient)
		} else if b.Recipient == local.String() {
			friend, e = peer.Decode(b.Sender)
		} else {
			return nil, fmt.Errorf("unrelated history")
		}
		if e != nil {
			return nil, e
		}
		if remote != local && (b.Sender != remote.String() || b.Recipient != local.String()) {
			return nil, fmt.Errorf("invalid cross-account direction")
		}
		if e = c.accountFriendAllowed(tx, local, friend, &b.Issued, now); e != nil {
			return nil, e
		}
		if len(item.Proofs) > 32 || remote != local && len(item.Proofs) > 0 {
			return nil, fmt.Errorf("invalid proof sharing")
		}
		digest, e := c.putAccountMessage(tx, m)
		if e != nil {
			return nil, e
		}
		for _, proof := range item.Proofs {
			// Sync only recipient delivery proofs across sibling devices; never
			// treat a sibling's synchronization receipt as remote delivery.
			if proof.Body.Account != b.Recipient {
				return nil, fmt.Errorf("invalid synchronized proof")
			}
			if e = putAccountProof(tx, m, digest, proof, now); e != nil {
				return nil, e
			}
		}
		var ack accountAck
		var raw []byte
		e = tx.QueryRow("SELECT proof FROM account_receipts WHERE author=? AND id=? AND device=?", b.Author, b.ID, c.account.Peer).Scan(&raw)
		if e == nil {
			if e = readJSONBounded(bytes.NewReader(raw), 2048, &ack); e != nil {
				return nil, e
			}
			if e = verifyAccountAck(ack, m, digest, local, c.store.owner, now); e != nil {
				return nil, e
			}
		} else if e == sql.ErrNoRows {
			ack, e = signEvent(c.keys.Identity, accountAckDomain, accountAckBody{1, b.ID, digest, c.account.Peer, local.String(), now.UnixMilli()})
			if e != nil {
				return nil, e
			}
			if e = putAccountProof(tx, m, digest, ack, now); e != nil {
				return nil, e
			}
		} else {
			return nil, e
		}
		out = append(out, ack)
	}
	return out, nil
}
func (c *chatProfile) handleAccountRequest(id peer.ID, req accountRequest, now time.Time) (accountResponse, error) {
	var out accountResponse
	if req.Op != "hello" && req.Op != "push" && req.Op != "config" {
		return out, fmt.Errorf("unknown account request")
	}
	if req.Op != "push" && len(req.Items) > 0 || req.Op != "config" && len(req.Configs) > 0 || req.Op == "config" && (len(req.Configs) == 0 || len(req.Configs) > 4) {
		return out, fmt.Errorf("unexpected hello payload")
	}
	tx, e := c.store.db.Begin()
	if e != nil {
		return out, e
	}
	defer tx.Rollback()
	local, e := accountRootTx(tx)
	if e != nil {
		return out, e
	}
	remote, exchange, active, e := c.acceptExchange(tx, id, req.Exchange, now)
	if e != nil {
		return out, e
	}
	out.Exchange = &exchange
	out.OK = active
	if !active || req.Op == "hello" {
		return out, tx.Commit()
	}
	if req.Op == "config" {
		if remote != local {
			return accountResponse{}, fmt.Errorf("configuration sync requires authorized sibling")
		}
		for _, cfg := range req.Configs {
			if e = c.acceptFriendConfig(tx, local, cfg, now); e != nil {
				return accountResponse{}, e
			}
		}
		return out, tx.Commit()
	}
	out.Receipts, e = c.receiveAccountItems(tx, local, remote, req.Items, now)
	if e != nil {
		return accountResponse{}, e
	}
	return out, tx.Commit()
}
func (c *chatProfile) serveAccount(h host.Host) error {
	if e := c.initAccountChat(); e != nil {
		return e
	}
	slots := make(chan struct{}, 8)
	h.SetStreamHandler(accountProtocol, func(s network.Stream) {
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
		var req accountRequest
		if e := readJSONBounded(s, 262144, &req); e != nil {
			s.Reset()
			return
		}
		out, e := c.handleAccountRequest(s.Conn().RemotePeer(), req, time.Now())
		if e != nil {
			out = accountResponse{}
		}
		if e = writeJSONFrame(s, out); e != nil {
			s.Reset()
		}
	})
	return nil
}
func accountCall(ctx context.Context, h host.Host, id peer.ID, req accountRequest) (accountResponse, error) {
	var out accountResponse
	s, e := h.NewStream(network.WithAllowLimitedConn(ctx, "p2pchat-account"), id, accountProtocol)
	if e != nil {
		return out, e
	}
	defer s.Close()
	deadline := time.Now().Add(10 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	s.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { s.Reset() })
	defer stop()
	if e = writeJSONFrame(s, req); e != nil {
		return out, e
	}
	e = readJSONBounded(s, 131072, &out)
	return out, e
}
func (c *chatProfile) accountExchangeFor(id peer.ID) (peer.ID, accountExchange, error) {
	tx, e := c.store.db.Begin()
	if e != nil {
		return "", accountExchange{}, e
	}
	defer tx.Rollback()
	r, e := c.accountPeerRootTx(tx, id)
	if e != nil {
		return "", accountExchange{}, e
	}
	x, e := c.makeExchange(tx, r)
	if e != nil {
		return "", x, e
	}
	return r, x, tx.Commit()
}
func (c *chatProfile) mergeExchange(id peer.ID, x *accountExchange, expected peer.ID, now time.Time) (bool, error) {
	if x == nil || x.Account != expected.String() {
		return false, fmt.Errorf("missing or unexpected account registry")
	}
	tx, e := c.store.db.Begin()
	if e != nil {
		return false, e
	}
	defer tx.Rollback()
	_, _, ok, e := c.acceptExchange(tx, id, *x, now)
	if e != nil {
		return false, e
	}
	return ok, tx.Commit()
}

type accountStored struct {
	author, id, from, to, digest string
	sealed                       []byte
}

func (c *chatProfile) accountBatch(id, remote peer.ID) (accountExchange, []accountItem, error) {
	return c.accountBatchFor(id, remote, nil)
}
func (c *chatProfile) accountBatchFor(id, remote peer.ID, route *mailboxRoute) (accountExchange, []accountItem, error) {
	tx, e := c.store.db.Begin()
	if e != nil {
		return accountExchange{}, nil, e
	}
	defer tx.Rollback()
	now := time.Now()
	local, e := accountRootTx(tx)
	if e != nil {
		return accountExchange{}, nil, e
	}
	x, e := c.makeExchange(tx, remote)
	if e != nil {
		return x, nil, e
	}
	if e = activeDevice(x.Registry, local, c.store.owner, now); e != nil {
		return x, nil, e
	}
	if e = activeDevice(x.TargetRegistry, remote, id, now); e != nil {
		return x, nil, e
	}
	query := "SELECT m.author,m.id,m.sender,m.recipient,m.digest,m.sealed FROM account_messages m WHERE m.sender=? AND m.recipient=? AND NOT EXISTS(SELECT 1 FROM account_receipts a WHERE a.author=m.author AND a.id=m.id AND a.device=?) ORDER BY m.issued,m.author,m.id LIMIT 4096"
	args := []any{local.String(), remote.String(), id.String()}
	if local == remote {
		query = "SELECT m.author,m.id,m.sender,m.recipient,m.digest,m.sealed FROM account_messages m WHERE NOT EXISTS(SELECT 1 FROM account_receipts a WHERE a.author=m.author AND a.id=m.id AND a.device=?) OR EXISTS(SELECT 1 FROM account_receipts a WHERE a.author=m.author AND a.id=m.id AND a.account=m.recipient AND a.device<>? AND NOT EXISTS(SELECT 1 FROM account_proof_sync p WHERE p.author=m.author AND p.id=m.id AND p.peer=? AND p.device=a.device)) ORDER BY m.issued,m.author,m.id LIMIT 4096"
		args = []any{id.String(), id.String(), id.String()}
	}
	if local == remote && route != nil {
		query = "SELECT m.author,m.id,m.sender,m.recipient,m.digest,m.sealed FROM account_messages m LEFT JOIN account_sibling_attempts s ON s.object='m:'||m.author||':'||m.id AND s.device=? AND s.mailbox=? WHERE coalesce(s.attempted,0)<=? AND (NOT EXISTS(SELECT 1 FROM account_receipts a WHERE a.author=m.author AND a.id=m.id AND a.device=?) OR EXISTS(SELECT 1 FROM account_receipts a WHERE a.author=m.author AND a.id=m.id AND a.account=m.recipient AND a.device<>? AND NOT EXISTS(SELECT 1 FROM account_proof_sync p WHERE p.author=m.author AND p.id=m.id AND p.peer=? AND p.device=a.device))) ORDER BY coalesce(s.attempted,0),m.issued,m.author,m.id LIMIT 4096"
		args = []any{id.String(), route.id.String(), now.Add(-2 * time.Second).UnixMilli(), id.String(), id.String(), id.String()}
	}
	rows, e := tx.Query(query, args...)
	if e != nil {
		return x, nil, e
	}
	var work []accountStored
	for rows.Next() {
		var r accountStored
		if e = rows.Scan(&r.author, &r.id, &r.from, &r.to, &r.digest, &r.sealed); e != nil {
			rows.Close()
			return x, nil, e
		}
		work = append(work, r)
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return x, nil, e
	}
	out := make([]accountItem, 0, 4)
	for _, r := range work {
		if len(out) >= 4 {
			break
		}
		m, e := c.openAccountMessage(r.sealed, r.author, r.id, r.digest)
		if e != nil {
			return x, nil, e
		}
		if m.Body.Author != r.author || m.Body.ID != r.id || m.Body.Sender != r.from || m.Body.Recipient != r.to {
			return x, nil, fmt.Errorf("stored event binding mismatch")
		}
		if e = validateAccountMessage(tx, m, now); e != nil {
			continue
		}
		friend := r.to
		if r.to == local.String() {
			friend = r.from
		}
		f, e := peer.Decode(friend)
		if e != nil || c.accountFriendAllowed(tx, local, f, &m.Body.Issued, now) != nil {
			continue
		}
		item := accountItem{Message: m}
		var acked bool
		if e = tx.QueryRow("SELECT EXISTS(SELECT 1 FROM account_receipts WHERE author=? AND id=? AND device=?)", r.author, r.id, id.String()).Scan(&acked); e != nil {
			return x, nil, e
		}
		if local == remote {
			rows, e := tx.Query("SELECT a.proof FROM account_receipts a WHERE a.author=? AND a.id=? AND a.account=? AND a.device<>? AND NOT EXISTS(SELECT 1 FROM account_proof_sync p WHERE p.author=a.author AND p.id=a.id AND p.peer=? AND p.device=a.device) ORDER BY a.device LIMIT 32", r.author, r.id, r.to, id.String(), id.String())
			if e != nil {
				return x, nil, e
			}
			var rawProofs [][]byte
			for rows.Next() {
				var raw []byte
				if e = rows.Scan(&raw); e != nil {
					rows.Close()
					return x, nil, e
				}
				rawProofs = append(rawProofs, raw)
			}
			e = rows.Err()
			rows.Close()
			if e != nil {
				return x, nil, e
			}
			for _, raw := range rawProofs {
				var proof accountAck
				if e = readJSONBounded(bytes.NewReader(raw), 2048, &proof); e != nil {
					return x, nil, e
				}
				a, e := peer.Decode(proof.Body.Account)
				if e != nil {
					return x, nil, e
				}
				d, e := peer.Decode(proof.Body.Device)
				if e != nil {
					return x, nil, e
				}
				reg, e := accountRegistryTx(tx, a)
				if e != nil {
					return x, nil, e
				}
				if activeDevice(reg, a, d, now) != nil {
					continue
				}
				if e = verifyAccountAck(proof, m, r.digest, a, d, now); e != nil {
					return x, nil, e
				}
				item.Proofs = append(item.Proofs, proof)
				if route != nil && len(item.Proofs) >= 4 {
					break
				}
			}
		}
		if !acked || len(item.Proofs) > 0 {
			out = append(out, item)
		}
	}
	return x, out, tx.Commit()
}
func (c *chatProfile) recordAccountAcks(remote, id peer.ID, items []accountItem, acks []accountAck, now time.Time) error {
	if len(items) != len(acks) {
		return fmt.Errorf("receipt count mismatch")
	}
	tx, e := c.store.db.Begin()
	if e != nil {
		return e
	}
	defer tx.Rollback()
	local, e := accountRootTx(tx)
	if e != nil {
		return e
	}
	x, e := c.makeExchange(tx, remote)
	if e != nil {
		return e
	}
	if e = activeDevice(x.Registry, local, c.store.owner, now); e != nil {
		return e
	}
	if e = activeDevice(x.TargetRegistry, remote, id, now); e != nil {
		return e
	}
	for i, item := range items {
		m := item.Message
		raw, e := eventBytes("", m)
		if e != nil {
			return e
		}
		digest := digest64(raw)
		if e = verifyAccountAck(acks[i], m, digest, remote, id, now); e != nil {
			return e
		}
		if e = putAccountProof(tx, m, digest, acks[i], now); e != nil {
			return e
		}
		if local == remote {
			for _, p := range item.Proofs {
				if _, e = tx.Exec("INSERT OR IGNORE INTO account_proof_sync VALUES(?,?,?,?)", m.Body.Author, m.Body.ID, id.String(), p.Body.Device); e != nil {
					return e
				}
			}
		}
	}
	return tx.Commit()
}
func (c *chatProfile) syncAccountPeer(ctx context.Context, h host.Host, id peer.ID) error {
	remote, x, e := c.accountExchangeFor(id)
	if e != nil {
		return e
	}
	attempt, cancel := context.WithTimeout(ctx, 4*time.Second)
	res, e := accountCall(attempt, h, id, accountRequest{Op: "hello", Exchange: x})
	cancel()
	if e != nil {
		return e
	}
	ok, e := c.mergeExchange(id, res.Exchange, remote, time.Now())
	if e != nil {
		return e
	}
	if !ok || !res.OK {
		return fmt.Errorf("account device inactive")
	}
	if remote.String() == x.Account {
		cfgx, configs, e := c.accountConfigsFor(id)
		if e != nil {
			return e
		}
		if len(configs) > 0 {
			attempt, cancel := context.WithTimeout(ctx, 5*time.Second)
			result, e := accountCall(attempt, h, id, accountRequest{Op: "config", Exchange: cfgx, Configs: configs})
			cancel()
			if e != nil {
				return e
			}
			ok, e := c.mergeExchange(id, result.Exchange, remote, time.Now())
			if e != nil {
				return e
			}
			if !ok || !result.OK {
				return fmt.Errorf("account configuration rejected")
			}
			if e = c.markAccountConfigs(id, configs); e != nil {
				return e
			}
		}
	}
	x, items, e := c.accountBatch(id, remote)
	if e != nil || len(items) == 0 {
		return e
	}
	attempt, cancel = context.WithTimeout(ctx, 5*time.Second)
	res, e = accountCall(attempt, h, id, accountRequest{Op: "push", Exchange: x, Items: items})
	cancel()
	if e != nil {
		return e
	}
	ok, e = c.mergeExchange(id, res.Exchange, remote, time.Now())
	if e != nil {
		return e
	}
	if !ok || !res.OK {
		return fmt.Errorf("account push rejected")
	}
	return c.recordAccountAcks(remote, id, items, res.Receipts, time.Now())
}
func (c *chatProfile) accountDelivery(ctx context.Context, h host.Host, onError func(peer.ID, error)) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		for _, id := range h.Network().Peers() {
			if ctx.Err() != nil {
				return
			}
			if !c.accountCanConnect(id) {
				continue
			}
			if e := c.syncAccountPeer(ctx, h, id); e != nil && onError != nil {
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
func (c *chatProfile) accountTargets() ([]peer.ID, error) {
	tx, e := c.store.db.Begin()
	if e != nil {
		return nil, e
	}
	defer tx.Rollback()
	root, e := accountRootTx(tx)
	if e != nil {
		return nil, e
	}
	rows, e := tx.Query("SELECT root,record FROM account_registries ORDER BY root")
	if e != nil {
		return nil, e
	}
	type entry struct {
		id  string
		raw []byte
	}
	var entries []entry
	for rows.Next() {
		var v entry
		if e = rows.Scan(&v.id, &v.raw); e != nil {
			rows.Close()
			return nil, e
		}
		entries = append(entries, v)
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return nil, e
	}
	var out []peer.ID
	now := time.Now()
	for _, v := range entries {
		a, e := peer.Decode(v.id)
		if e != nil {
			return nil, e
		}
		if a != root && c.accountFriendAllowed(tx, root, a, nil, now) != nil {
			continue
		}
		var r signedEvent[registryBody]
		if e = readJSONBounded(bytes.NewReader(v.raw), 32768, &r); e != nil {
			return nil, e
		}
		if e = verifyRegistry(r, a, nil); e != nil {
			return nil, e
		}
		for _, g := range r.Body.Devices {
			d, e := peer.Decode(g.Request.Body.Device)
			if e != nil {
				return nil, e
			}
			if d != c.store.owner && g.Revoked == nil {
				out = append(out, d)
			}
		}
	}
	return out, tx.Commit()
}
