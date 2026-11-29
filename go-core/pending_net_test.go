package main

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"github.com/google/uuid"
	"github.com/libp2p/go-libp2p/core/peer"
	ma "github.com/multiformats/go-multiaddr"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPendingNetwork(t *testing.T) {
	root := t.TempDir()
	os.Chmod(root, 0700)
	a, e := loadIdentity(filepath.Join(root, "a"))
	if e != nil {
		t.Fatal(e)
	}
	b, e := loadIdentity(filepath.Join(root, "b"))
	if e != nil {
		t.Fatal(e)
	}
	ah, e := newHost(a, "/ip4/127.0.0.1/tcp/0")
	if e != nil {
		t.Fatal(e)
	}
	defer ah.Close()
	bh, e := newHost(b, "/ip4/127.0.0.1/tcp/0")
	if e != nil {
		t.Fatal(e)
	}
	defer bh.Close()
	for _, d := range []string{"sender", "receiver"} {
		if e = os.Mkdir(filepath.Join(root, d), 0700); e != nil {
			t.Fatal(e)
		}
	}
	sender, e := openMessageStore(filepath.Join(root, "sender"), ah.ID())
	if e != nil {
		t.Fatal(e)
	}
	defer sender.db.Close()
	receiver, e := openMessageStore(filepath.Join(root, "receiver"), bh.ID())
	if e != nil {
		t.Fatal(e)
	}
	defer receiver.db.Close()
	k, e := ecdh.X25519().GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	scope := func(ma.Multiaddr) bool { return true }
	c, e := createContact(b, k.PublicKey().Bytes(), nil, []string{ah.ID().String()}, now, time.Hour, scope)
	if e != nil {
		t.Fatal(e)
	}
	p, e := createPacket(a, c, bh.ID(), "hello", now, time.Minute, scope)
	if e != nil {
		t.Fatal(e)
	}
	raw, e := eventBytes("", p)
	if e != nil {
		t.Fatal(e)
	}
	id := uuid.MustParse(p.Body.Header.ID)
	if e = sender.queuePending(id, bh.ID(), raw, now); e != nil {
		t.Fatal(e)
	}
	if e = servePending(bh, receiver, k.Bytes(), scope, func(id peer.ID) bool { return id == ah.ID() }); e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if e = ah.Connect(ctx, peer.AddrInfo{ID: bh.ID(), Addrs: bh.Addrs()}); e != nil {
		t.Fatal(e)
	}
	workerCtx, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		runPendingWorker(workerCtx, ah, sender, func(p peer.ID) bool { return p == bh.ID() }, nil)
	}()
	defer func() { stop(); <-done }()
	for {
		var delivered int
		if e = sender.db.QueryRow("SELECT count(*) FROM pending WHERE delivered IS NOT NULL").Scan(&delivered); e != nil {
			t.Fatal(e)
		}
		if delivered == 1 {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("automatic delivery timed out")
		case <-time.After(20 * time.Millisecond):
		}
	}
	if e = pendingNetwork(ah)(ctx, bh.ID(), id, raw); e != nil {
		t.Fatal(e)
	}
	var n int
	if e = receiver.db.QueryRow("SELECT count(*) FROM inbox").Scan(&n); e != nil || n != 1 {
		t.Fatal(n, e)
	}
}
