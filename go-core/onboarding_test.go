package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
)

func TestInviteEnvelopeStrictBounds(t *testing.T) {
	code, e := encodeInvite("pair", map[string]any{"fixture": "x"})
	if e != nil {
		t.Fatal(e)
	}
	v, e := decodeInvite(code)
	if e != nil || v.Kind != "pair" {
		t.Fatal("roundtrip", e)
	}
	for _, bad := range []string{"p2pchat:v2:abc", "p2pchat:v1:!", "p2pchat:v1:", "p2pchat:v1:" + strings.Repeat("A", maxInviteRaw*2), code + "="} {
		if _, e = decodeInvite(bad); e == nil {
			t.Fatal("invalid envelope accepted")
		}
	}
	for _, raw := range []string{
		`{"version":2,"kind":"pair","record":{}}`,
		`{"version":1,"kind":"unknown","record":{}}`,
		`{"version":1,"kind":"pair","record":{},"extra":1}`,
		`{"version":1,"kind":"pair","record":{}} {}`,
	} {
		if _, e = decodeInvite(invitePrefix + base64.RawURLEncoding.EncodeToString([]byte(raw))); e == nil {
			t.Fatal("invalid structure accepted", raw)
		}
	}
	if _, e = encodeInvite("pair", json.RawMessage(`{"x":"`+strings.Repeat("x", maxInviteRaw)+`"}`)); e == nil {
		t.Fatal("oversized envelope encoded")
	}
}
func TestGuidedPairExpiryAndNoPreviewMutation(t *testing.T) {
	base := t.TempDir()
	password := []byte("fixture-password-only")
	rootDir := filepath.Join(base, "root")
	devDir := filepath.Join(base, "device")
	if _, e := registerProfileRole(rootDir, "root", "Root", password, true); e != nil {
		t.Fatal(e)
	}
	if _, e := registerProfileRole(rootDir, "root", "Root", password, true); e == nil {
		t.Fatal("overwrote existing root")
	}
	if _, e := registerProfile(devDir, "device", "Device", password); e != nil {
		t.Fatal(e)
	}
	root, e := openChatProfile(rootDir, password)
	if e != nil {
		t.Fatal(e)
	}
	defer root.close()
	dev, e := openChatProfile(devDir, password)
	if e != nil {
		t.Fatal(e)
	}
	defer dev.close()
	if !root.authorityOnly() {
		t.Fatal("root marker did not persist through unlock")
	}
	id, e := peer.Decode(root.account.Peer)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	request, e := pairRequest(dev.keys.Identity, id, "Laptop", now)
	if e != nil {
		t.Fatal(e)
	}
	code, e := encodeInvite("pair", request)
	if e != nil {
		t.Fatal(e)
	}
	s := rpcSession{ctx: context.Background(), profile: root}
	pAny, e := s.inviteRPC(rpcRequest{Op: "invite_preview", Contact: code}, now)
	if e != nil {
		t.Fatal(e)
	}
	p := pAny.(invitePreview)
	if p.Peer != dev.account.Peer || p.Label != "Laptop" {
		t.Fatal("wrong preview")
	}
	old, e := readRegistry(root.root, id, "root")
	if e != nil || old != nil {
		t.Fatal("preview mutated registry", e)
	}
	if _, e = s.inviteRPC(rpcRequest{Op: "invite_apply", Contact: code, Peer: p.Peer, Text: p.Digest}, now.Add(11*time.Minute)); e == nil {
		t.Fatal("expired request approved")
	}
	old, e = readRegistry(root.root, id, "root")
	if e != nil || old != nil {
		t.Fatal("failed confirmation mutated registry", e)
	}
}
