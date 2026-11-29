package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestNotificationPreferencesSealed(t *testing.T) {
	base := t.TempDir()
	pw := []byte("fixture-notification-password")
	mk := func(n string) *chatProfile {
		t.Helper()
		p := filepath.Join(base, n)
		if _, e := registerUnifiedProfile(p, n, n, pw, time.Now()); e != nil {
			t.Fatal(e)
		}
		c, e := openChatProfile(p, pw)
		if e != nil {
			t.Fatal(e)
		}
		return c
	}
	a, b := mk("alice"), mk("bob")
	defer b.close()
	id := testAccountRoot(t, b).String()
	s := rpcSession{ctx: context.Background(), profile: a}
	read := func() notificationPreferences {
		t.Helper()
		v, e := s.dispatch(rpcRequest{Op: "notification_settings"})
		if e != nil {
			t.Fatal(e)
		}
		return v.(notificationPreferences)
	}
	if p := read(); p.Enabled || p.DND || p.Background || len(p.Muted) != 0 {
		t.Fatal("unsafe defaults")
	}
	p := notificationPreferences{Enabled: true, DND: true, Background: true, Muted: map[string]bool{id: true}}
	if _, e := s.dispatch(rpcRequest{Op: "notification_settings", Notifications: &p}); e != nil {
		t.Fatal(e)
	}
	if a.canConnect(b.store.owner) {
		t.Fatal("muting granted authorization")
	}
	s.lock()
	raw, e := os.ReadFile(filepath.Join(base, "alice", "go-inbox-v1.db"))
	if e != nil || bytes.Contains(raw, []byte(id)) {
		t.Fatal("notification policy exposed", e)
	}
	s.profile, e = openChatProfile(filepath.Join(base, "alice"), pw)
	if e != nil {
		t.Fatal(e)
	}
	defer s.lock()
	if p := read(); !p.Enabled || !p.DND || !p.Background || !p.Muted[id] {
		t.Fatal("not persistent")
	}
	other, e := b.notificationSettings(nil)
	if e != nil || other.Enabled || len(other.Muted) > 0 {
		t.Fatal("account leakage", other, e)
	}
	bad := notificationPreferences{Muted: map[string]bool{"not-a-peer": true}}
	if _, e = s.profile.notificationSettings(&bad); e == nil {
		t.Fatal("bad ID accepted")
	}
	if !read().Muted[id] {
		t.Fatal("failed write altered policy")
	}
}
