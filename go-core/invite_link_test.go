package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func compressedFixture(b []byte) string {
	var out bytes.Buffer
	z := gzip.NewWriter(&out)
	_, _ = z.Write(b)
	_ = z.Close()
	return inviteLinkPrefix + base64.RawURLEncoding.EncodeToString(out.Bytes())
}
func TestInviteLinkStrict(t *testing.T) {
	code, e := encodeInvite("pair", map[string]any{"fixture": "data"})
	if e != nil {
		t.Fatal(e)
	}
	link, e := encodeInviteLink(code)
	if e != nil {
		t.Fatal(e)
	}
	a, e := inviteRaw(code)
	if e != nil {
		t.Fatal(e)
	}
	b, e := inviteRaw(link)
	if e != nil || !bytes.Equal(a, b) {
		t.Fatal("representation changed signed bytes", e)
	}
	zipped, _ := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(link, inviteLinkPrefix))
	for _, bad := range []string{
		link + "?extra=1", link + "#fragment", link + "=", link[:30] + "\n" + link[30:],
		inviteLinkPrefix + base64.RawURLEncoding.EncodeToString(append(append([]byte{}, zipped...), 0)),
		inviteLinkPrefix + base64.RawURLEncoding.EncodeToString(append(append([]byte{}, zipped...), zipped...)),
		compressedFixture(bytes.Repeat([]byte("x"), maxInviteRaw+1)),
		inviteLinkPrefix + strings.Repeat("A", maxShareLink),
		"https://example.test/?invite=" + link,
	} {
		if _, e := decodeInvite(bad); e == nil {
			t.Fatal("invalid link accepted")
		}
	}
}
func TestContactCardSignedLinkRoundTrip(t *testing.T) {
	base := t.TempDir()
	pw := "fixture-link-password"
	ctx := context.Background()
	makeAccount := func(name string) *rpcSession {
		t.Helper()
		s := &rpcSession{ctx: ctx}
		t.Cleanup(s.lock)
		if _, e := s.dispatch(rpcRequest{Op: "register_account", Dir: filepath.Join(base, name), Name: name, Display: name, Password: pw}); e != nil {
			t.Fatal(e)
		}
		return s
	}
	a, b, c := makeAccount("alice"), makeAccount("bob"), makeAccount("charlie")
	call := func(s *rpcSession, r rpcRequest) any {
		t.Helper()
		v, e := s.dispatch(r)
		if e != nil {
			t.Fatal(r.Op, e)
		}
		return v
	}
	card := call(b, rpcRequest{Op: "contact_link"}).(string)
	root := testAccountRoot(t, b.profile)
	if got := call(a, rpcRequest{Op: "contact_preview", Contact: card}); got != root.String() {
		t.Fatal("wrong target")
	}
	if _, e := b.dispatch(rpcRequest{Op: "contact_preview", Contact: card}); e == nil {
		t.Fatal("self card")
	}
	if _, e := a.dispatch(rpcRequest{Op: "invite_preview", Contact: card}); e == nil {
		t.Fatal("card treated as authorization")
	}
	if _, e := a.dispatch(rpcRequest{Op: "contact_preview", Contact: card + "/tcp/443"}); e == nil {
		t.Fatal("route injection")
	}
	code := call(a, rpcRequest{Op: "invite_create", Text: "friend", Peer: card, Password: pw}).(string)
	link := call(a, rpcRequest{Op: "invite_link", Contact: code}).(string)
	p := call(b, rpcRequest{Op: "invite_preview", Contact: link}).(invitePreview)
	old := call(b, rpcRequest{Op: "invite_preview", Contact: code}).(invitePreview)
	if p.Digest != old.Digest || p.Peer != old.Peer {
		t.Fatal("digest changed")
	}
	if _, e := c.dispatch(rpcRequest{Op: "invite_preview", Contact: link}); e == nil {
		t.Fatal("wrong recipient")
	}
	if _, e := b.dispatch(rpcRequest{Op: "invite_apply", Contact: link, Peer: p.Peer, Text: "wrong", Password: pw}); e == nil {
		t.Fatal("unconfirmed link applied")
	}
	if n := len(call(b, rpcRequest{Op: "contacts"}).([]contactSummary)); n != 0 {
		t.Fatal("preview mutated contacts")
	}
	env, e := decodeInvite(link)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = b.profile.previewInvite(env, time.Now().Add(25*time.Hour)); e == nil {
		t.Fatal("expired link")
	}
	reply := call(b, rpcRequest{Op: "invite_apply", Contact: link, Peer: p.Peer, Text: p.Digest, Password: pw}).(inviteResult)
	mutual := call(b, rpcRequest{Op: "invite_link", Contact: reply.Code}).(string)
	preview := call(a, rpcRequest{Op: "invite_preview", Contact: mutual}).(invitePreview)
	req := rpcRequest{Op: "invite_apply", Contact: mutual, Peer: preview.Peer, Text: preview.Digest}
	call(a, req)
	call(a, req)
	if n := len(call(a, rpcRequest{Op: "contacts"}).([]contactSummary)); n != 1 {
		t.Fatal("duplicate or absent friend")
	}
	t.Logf("contact card %d bytes; friend link %d bytes; mutual link %d bytes", len(card), len(link), len(mutual))
}
