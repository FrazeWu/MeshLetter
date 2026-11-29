package main

import (
	"context"
	"flag"
	"fmt"
	"github.com/libp2p/go-libp2p/core/peer"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"
)

func runMailbox(args []string) error {
	f := flag.NewFlagSet("mailbox", flag.ContinueOnError)
	root := f.String("dir", ".p2pchat-go-mailbox", "private mailbox directory")
	listen := f.String("listen", "/ip4/127.0.0.1/tcp/0", "listen address")
	globalMiB := f.Int64("file-global-mib", 256, "file replica global reserved MiB (1..256)")
	recipientMiB := f.Int64("file-recipient-mib", 64, "file replica per-recipient reserved MiB (1..64)")
	var permits stringsFlag
	f.Var(&permits, "allow", "allowed sender or recipient PeerID (repeatable)")
	if e := f.Parse(args); e != nil {
		return e
	}
	if f.NArg() != 0 || len(permits) < 1 || len(permits) > 256 {
		return fmt.Errorf("mailbox requires explicit 1..256 --allow peers")
	}
	if *globalMiB < 1 || *globalMiB > 256 || *recipientMiB < 1 || *recipientMiB > 64 || *recipientMiB > *globalMiB {
		return fmt.Errorf("invalid file replica quota")
	}
	allow := map[peer.ID]bool{}
	for _, p := range permits {
		id, e := peer.Decode(p)
		if e != nil {
			return e
		}
		allow[id] = true
	}
	dir, e := filepath.Abs(*root)
	if e != nil {
		return e
	}
	if e = os.Mkdir(dir, 0700); e != nil && !os.IsExist(e) {
		return e
	}
	st, e := os.Lstat(dir)
	if e != nil {
		return e
	}
	if !st.IsDir() || st.Mode().Perm()&0077 != 0 {
		return fmt.Errorf("unsafe mailbox root")
	}
	unlock, e := lockRuntime(dir)
	if e != nil {
		return e
	}
	defer unlock()
	key, e := loadIdentity(filepath.Join(dir, "identity.key"))
	if e != nil {
		return e
	}
	h, e := newHost(key, *listen)
	if e != nil {
		return e
	}
	defer h.Close()
	store, e := openMailbox(dir, h.ID())
	if e != nil {
		return e
	}
	defer store.db.Close()
	store.fileGlobalBytes = *globalMiB * 1048576
	store.fileRecipientBytes = *recipientMiB * 1048576
	if e = serveMailbox(h, store, allow); e != nil {
		return e
	}
	if e = serveAccountMailbox(h, store, allow); e != nil {
		return e
	}
	if e = serveFileReplicas(h, store, allow); e != nil {
		return e
	}
	for _, a := range h.Addrs() {
		fmt.Printf("LISTEN %s/p2p/%s\n", a, h.ID())
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			h.Close()
			return nil
		case <-tick.C:
			if e = store.prune(time.Now()); e != nil {
				fmt.Fprintln(os.Stderr, "mailbox prune:", e)
			}
		}
	}
}
