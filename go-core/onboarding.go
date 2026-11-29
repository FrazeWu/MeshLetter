package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
)

// The invitation is only a transport envelope, not a new authorization
// mechanism. Every inner record is verified by its original protocol.
const invitePrefix = "p2pchat:v1:"
const maxInviteRaw = 86016

type inviteEnvelope struct {
	Version int             `json:"version"`
	Kind    string          `json:"kind"`
	Record  json.RawMessage `json:"record"`
}
type mutualInvite struct {
	First  accountBundle `json:"first"`
	Second accountBundle `json:"second"`
}
type invitePreview struct {
	Kind     string
	Peer     string
	Local    string
	Label    string `json:",omitempty"`
	Expires  int64
	Digest   string
	Existing bool `json:",omitempty"`
	Active   bool
}
type inviteResult struct {
	Kind string
	Peer string
	Code string `json:",omitempty"`
	Mode any    `json:",omitempty"`
}

func encodeInvite(kind string, record any) (string, error) {
	raw, e := eventBytes("", record)
	if e != nil {
		return "", e
	}
	b, e := eventBytes("", inviteEnvelope{1, kind, raw})
	if e != nil {
		return "", e
	}
	if len(b) > maxInviteRaw {
		return "", fmt.Errorf("invitation too large")
	}
	return invitePrefix + base64.RawURLEncoding.EncodeToString(b), nil
}
func decodeInvite(code string) (inviteEnvelope, error) {
	var v inviteEnvelope
	code = strings.TrimSpace(code)
	if !strings.HasPrefix(code, invitePrefix) || len(code) > len(invitePrefix)+base64.RawURLEncoding.EncodedLen(maxInviteRaw) {
		return v, fmt.Errorf("invalid invitation code or size")
	}
	raw, e := base64.RawURLEncoding.Strict().DecodeString(strings.TrimPrefix(code, invitePrefix))
	if e != nil {
		return v, fmt.Errorf("invalid invitation encoding")
	}
	if e = readJSONBounded(bytes.NewReader(raw), maxInviteRaw, &v); e != nil {
		return v, e
	}
	if v.Version != 1 || len(v.Record) == 0 {
		return v, fmt.Errorf("unsupported invitation")
	}
	switch v.Kind {
	case "pair", "registry", "friend", "mutual", "contact":
	default:
		return v, fmt.Errorf("unknown invitation type")
	}
	return v, nil
}
func decodeInviteRecord[T any](v inviteEnvelope, limit int) (T, error) {
	var r T
	e := readJSONBounded(bytes.NewReader(v.Record), limit, &r)
	return r, e
}
func verifyInviteBundle(b accountBundle, now time.Time) (peer.ID, peer.ID, error) {
	a, e := peer.Decode(b.Grant.Body.Account)
	if e != nil {
		return "", "", e
	}
	f, e := peer.Decode(b.Grant.Body.Friend)
	if e != nil {
		return "", "", e
	}
	if e = verifyAccountGrant(b.Grant, a, f, now, true); e != nil {
		return "", "", e
	}
	ts := now.UnixMilli()
	if e = verifyRegistry(b.Registry, a, &ts); e != nil {
		return "", "", e
	}
	return a, f, nil
}

// Only an explicitly created offline root, or an existing independent
// legacy root with a signed registry, may use guided authority workflows.
func (c *chatProfile) inviteAuthority() error {
	root, e := c.accountRoot()
	if e != nil {
		return e
	}
	if root != "" {
		return fmt.Errorf("use the independent root account, not a paired device")
	}
	if c.authorityOnly() {
		return nil
	}
	r, e := readRegistry(c.root, c.store.owner, "root")
	if e != nil {
		return e
	}
	if r == nil {
		return fmt.Errorf("use an offline root account or existing root registry")
	}
	return nil
}
func (c *chatProfile) inviteDeviceCandidate() error {
	if c.authorityOnly() {
		return fmt.Errorf("root account cannot become a chat device")
	}
	r, e := readRegistry(c.root, c.store.owner, "root")
	if e != nil {
		return e
	}
	if r != nil {
		return fmt.Errorf("existing root account cannot become a chat device")
	}
	tx, e := c.store.db.Begin()
	if e != nil {
		return e
	}
	defer tx.Rollback()
	return c.legacyEmpty(tx)
}
func (c *chatProfile) createInvite(r rpcRequest, now time.Time) (string, error) {
	root, e := c.accountRoot()
	if e != nil {
		return "", e
	}
	switch r.Text {
	case "pair":
		if root != "" {
			return "", fmt.Errorf("device already paired")
		}
		if e = c.inviteDeviceCandidate(); e != nil {
			return "", e
		}
		a, e := peer.Decode(r.Peer)
		if e != nil {
			return "", e
		}
		if target, e := c.pendingJoinRoot(); e != nil {
			return "", e
		} else if target != "" && target != a {
			return "", fmt.Errorf("wrong pending account")
		}
		request, e := pairRequest(c.keys.Identity, a, r.Name, now)
		if e != nil {
			return "", e
		}
		return encodeInvite("pair", request)
	case "registry":
		if e = c.inviteAuthority(); e != nil {
			return "", e
		}
		v, e := readRegistry(c.root, c.store.owner, "root")
		if e != nil {
			return "", e
		}
		if v == nil {
			return "", fmt.Errorf("no device registry; approve a device first")
		}
		ts := now.UnixMilli()
		if e = verifyRegistry(*v, c.store.owner, &ts); e != nil {
			return "", e
		}
		return encodeInvite("registry", *v)
	case "friend":
		if e = c.inviteAuthority(); e != nil {
			return "", e
		}
		f, e := peer.Decode(r.Peer)
		if e != nil {
			return "", e
		}
		bundle, e := c.makeAccountBundle(f, now)
		if e != nil {
			return "", e
		}
		return encodeInvite("friend", bundle)
	case "contact":
		if root != "" || c.authorityOnly() || c.pendingJoin() {
			return "", fmt.Errorf("standalone profile required")
		}
		p, e := peer.Decode(r.Peer)
		if e != nil {
			return "", e
		}
		raw, e := c.exportContact(p, now, r.Network.Mailboxes...)
		if e != nil {
			return "", e
		}
		return encodeInvite("contact", json.RawMessage(raw))
	}
	return "", fmt.Errorf("unknown invitation type")
}

// Preview verifies signatures and intended participants but performs no
// authorization mutation. Apply independently repeats all checks, and
// requires the peer and exact envelope digest confirmed by the UI.
func (c *chatProfile) previewInvite(v inviteEnvelope, now time.Time) (invitePreview, error) {
	p := invitePreview{Kind: v.Kind, Local: c.account.Peer}
	raw, e := eventBytes("", v)
	if e != nil {
		return p, e
	}
	p.Digest = digest64(raw)
	root, e := c.accountRoot()
	if e != nil {
		return p, e
	}
	ts := now.UnixMilli()
	authority := c.store.owner
	managed := root != "" && c.hasManagedAuthority()
	if managed {
		authority = root
	}
	switch v.Kind {
	case "pair":
		if !managed {
			if e = c.inviteAuthority(); e != nil {
				return p, e
			}
		}
		p.Local = authority.String()
		req, e := decodeInviteRecord[signedEvent[pairBody]](v, 8192)
		if e != nil {
			return p, e
		}
		if e = verifyPair(req, authority, &ts); e != nil {
			return p, e
		}
		p.Peer = req.Body.Device
		p.Label = req.Body.Label
		p.Expires = req.Body.Expires
	case "registry":
		if c.authorityOnly() {
			return p, fmt.Errorf("root account cannot be paired as a device")
		}
		if root == "" {
			if e = c.inviteDeviceCandidate(); e != nil {
				return p, e
			}
		}
		reg, e := decodeInviteRecord[signedEvent[registryBody]](v, 32768)
		if e != nil {
			return p, e
		}
		a, e := peer.Decode(reg.Body.Account)
		if e != nil || a == c.store.owner || root != "" && root != a {
			return p, fmt.Errorf("wrong registry account")
		}
		if target, e := c.pendingJoinRoot(); e != nil {
			return p, e
		} else if target != "" && target != a {
			return p, fmt.Errorf("wrong pending account")
		}
		if e = verifyRegistry(reg, a, &ts); e != nil {
			return p, e
		}
		if !registryMember(reg, c.store.owner) {
			return p, fmt.Errorf("registry does not include this device")
		}
		p.Existing = root != ""
		p.Active = activeDevice(reg, a, c.store.owner, now) == nil
		if p.Existing {
			tx, e := c.store.db.Begin()
			if e != nil {
				return p, e
			}
			defer tx.Rollback()
			current, e := accountRegistryTx(tx, root)
			if e != nil {
				return p, e
			}
			if e = advanceRegistry(a, &current, reg, now); e != nil {
				return p, e
			}
			if e = tx.Commit(); e != nil {
				return p, e
			}
		} else {
			if !p.Active {
				return p, fmt.Errorf("device not authorized")
			}
			prior, e := readRegistry(c.root, a, "device")
			if e != nil {
				return p, e
			}
			if e = advanceRegistry(a, prior, reg, now); e != nil {
				return p, e
			}
		}
		p.Peer = a.String()
		p.Expires = reg.Body.Expires
	case "friend":
		if !managed {
			if e = c.inviteAuthority(); e != nil {
				return p, e
			}
		}
		p.Local = authority.String()
		other, e := decodeInviteRecord[accountBundle](v, 40960)
		if e != nil {
			return p, e
		}
		a, f, e := verifyInviteBundle(other, now)
		if e != nil {
			return p, e
		}
		if f != authority {
			return p, fmt.Errorf("friend invitation addressed to another account")
		}
		p.Peer = a.String()
		p.Expires = min(other.Grant.Body.Expires, other.Registry.Body.Expires)
	case "mutual":
		if root == "" || c.authorityOnly() {
			return p, fmt.Errorf("import mutual invitation on an approved chat device")
		}
		both, e := decodeInviteRecord[mutualInvite](v, 81920+256)
		if e != nil {
			return p, e
		}
		a, f, e := verifyInviteBundle(both.First, now)
		if e != nil {
			return p, e
		}
		b, g, e := verifyInviteBundle(both.Second, now)
		if e != nil {
			return p, e
		}
		if f != b || g != a || root != a && root != b {
			return p, fmt.Errorf("mutual invitation not addressed to this account")
		}
		own := both.First
		if root == a {
			p.Peer = b.String()
		} else {
			p.Peer = a.String()
			own = both.Second
		}
		tx, e := c.store.db.Begin()
		if e != nil {
			return p, e
		}
		defer tx.Rollback()
		current, e := accountRegistryTx(tx, root)
		if e != nil {
			return p, e
		}
		if own.Registry.Body.Sequence >= current.Body.Sequence {
			if e = advanceRegistry(root, &current, own.Registry, now); e != nil {
				return p, e
			}
			current = own.Registry
		}
		if e = activeDevice(current, root, c.store.owner, now); e != nil {
			return p, e
		}
		if e = tx.Commit(); e != nil {
			return p, e
		}
		p.Local = root.String()
		p.Expires = min(both.First.Grant.Body.Expires, both.First.Registry.Body.Expires, both.Second.Grant.Body.Expires, both.Second.Registry.Body.Expires)
	case "contact":
		if root != "" || c.authorityOnly() || c.pendingJoin() {
			return p, fmt.Errorf("standalone profile required")
		}
		card, e := decodeInviteRecord[signedEvent[contactBody]](v, 4096)
		if e != nil {
			return p, e
		}
		a, e := peer.Decode(card.Body.Owner)
		if e != nil || a == c.store.owner {
			return p, fmt.Errorf("invalid contact owner")
		}
		if e = verifyContact(card, a, now, mailboxScope); e != nil {
			return p, e
		}
		if !c.authorized(card) {
			return p, fmt.Errorf("contact not addressed to this device")
		}
		p.Peer = a.String()
		p.Expires = card.Body.Expires
	default:
		return p, fmt.Errorf("unknown invitation")
	}
	return p, nil
}
func (s *rpcSession) inviteRPC(r rpcRequest, now time.Time) (any, error) {
	c := s.profile
	managed := c.hasManagedAuthority()
	if r.Op == "invite_create" {
		if managed && (r.Text == "friend" || r.Text == "registry") {
			pw := []byte(r.Password)
			defer clear(pw)
			return c.withManagedAuthority(pw, now, func(a *chatProfile) (any, error) { return a.createInvite(r, now) })
		}
		if (r.Text == "friend" || r.Text == "registry") && s.runtime != nil {
			return nil, fmt.Errorf("stop network before authority operations")
		}
		return c.createInvite(r, now)
	}
	v, e := decodeInvite(r.Contact)
	if e != nil {
		return nil, e
	}
	p, e := c.previewInvite(v, now)
	if e != nil {
		return nil, e
	}
	if r.Op == "invite_preview" {
		return p, nil
	}
	if r.Peer != p.Peer || r.Text != p.Digest {
		return nil, fmt.Errorf("confirm the verified peer and exact invitation first")
	}
	if managed && (v.Kind == "pair" || v.Kind == "friend") {
		pw := []byte(r.Password)
		defer clear(pw)
		result, e := c.withManagedAuthority(pw, now, func(a *chatProfile) (any, error) {
			local := rpcSession{ctx: s.ctx, profile: a}
			return local.inviteRPC(r, now)
		})
		if e != nil {
			return nil, e
		}
		out, ok := result.(inviteResult)
		if !ok {
			return nil, fmt.Errorf("invalid managed invitation reply")
		}
		if v.Kind == "friend" {
			mutual, e := decodeInvite(out.Code)
			if e != nil {
				return nil, e
			}
			preview, e := c.previewInvite(mutual, now)
			if e != nil {
				return nil, e
			}
			if _, e = s.inviteRPC(rpcRequest{Op: "invite_apply", Peer: preview.Peer, Text: preview.Digest, Contact: out.Code}, now); e != nil {
				return nil, e
			}
		}
		return out, nil
	}
	out := inviteResult{Kind: v.Kind, Peer: p.Peer}
	raw := string(v.Record)
	switch v.Kind {
	case "pair":
		if s.runtime != nil {
			return nil, fmt.Errorf("stop network before root approval")
		}
		registry, e := c.accountRPC(rpcRequest{Op: "device_approve", Peer: p.Peer, Contact: raw})
		if e != nil {
			return nil, e
		}
		out.Code, e = encodeInvite("registry", registry)
		return out, e
	case "registry":
		if s.runtime != nil {
			return nil, fmt.Errorf("stop network before device binding")
		}
		if p.Existing {
			out.Mode, e = c.accountRPC(rpcRequest{Op: "account_registry", Root: p.Peer, Contact: raw})
			return out, e
		}
		imported, e := c.accountRPC(rpcRequest{Op: "device_import", Root: p.Peer, Contact: raw})
		if e != nil {
			return nil, e
		}
		if result, ok := imported.(map[string]any); !ok || result["Active"] != true {
			return nil, fmt.Errorf("device not authorized")
		}
		out.Mode, e = c.accountRPC(rpcRequest{Op: "account_enable", Root: p.Peer})
		return out, e
	case "friend":
		if s.runtime != nil {
			return nil, fmt.Errorf("stop network before root approval")
		}
		other, e := decodeInviteRecord[accountBundle](v, 40960)
		if e != nil {
			return nil, e
		}
		f, e := peer.Decode(p.Peer)
		if e != nil {
			return nil, e
		}
		own, e := c.makeAccountBundle(f, now)
		if e != nil {
			return nil, e
		}
		out.Code, e = encodeInvite("mutual", mutualInvite{other, own})
		return out, e
	case "mutual":
		both, e := decodeInviteRecord[mutualInvite](v, 81920+256)
		if e != nil {
			return nil, e
		}
		own, other := both.First, both.Second
		if own.Grant.Body.Account != p.Local {
			own, other = other, own
		}
		f, e := peer.Decode(p.Peer)
		if e != nil {
			return nil, e
		}
		if e = c.importAccountLink(f, own, other, now); e != nil {
			return nil, e
		}
		return out, nil
	case "contact":
		f, e := peer.Decode(p.Peer)
		if e != nil {
			return nil, e
		}
		if e = c.importContact(f, v.Record, now); e != nil {
			return nil, e
		}
		return out, nil
	}
	return nil, fmt.Errorf("unknown invitation")
}

type inviteDeviceInfo struct {
	Peer     string
	Label    string
	Approved int64
	Revoked  bool
	Active   bool
}

func (c *chatProfile) deviceOverview(now time.Time) (any, error) {
	if e := c.inviteAuthority(); e != nil {
		return nil, e
	}
	r, e := readRegistry(c.root, c.store.owner, "root")
	if e != nil {
		return nil, e
	}
	devices := []inviteDeviceInfo{}
	if r == nil {
		return map[string]any{"Sequence": 0, "Expires": 0, "Devices": devices}, nil
	}
	if e = verifyRegistry(*r, c.store.owner, nil); e != nil {
		return nil, e
	}
	for _, g := range r.Body.Devices {
		b := g.Request.Body
		d, e := peer.Decode(b.Device)
		if e != nil {
			return nil, e
		}
		devices = append(devices, inviteDeviceInfo{b.Device, b.Label, g.Approved, g.Revoked != nil, activeDevice(*r, c.store.owner, d, now) == nil})
	}
	return map[string]any{"Sequence": r.Body.Sequence, "Expires": r.Body.Expires, "Devices": devices}, nil
}
