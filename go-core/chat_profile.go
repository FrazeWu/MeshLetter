package main

import (
	"context"

	"fmt"

	libp2p "github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	ma "github.com/multiformats/go-multiaddr"

	"os"
	"path/filepath"
)

type chatProfile struct {
	root                  string
	keys                  *profileKeys
	account               accountProfile
	store                 *messageStore
	handlers              handlerGroup
	managedAuthorityError string
}

func openChatProfile(root string, password []byte) (*chatProfile, error) {
	keys, e := unlockVaultKeys(root, password)
	if e != nil {
		return nil, e
	}
	ok := false
	defer func() {
		if !ok {
			keys.clear()
		}
	}()
	id, e := peer.IDFromPrivateKey(keys.Identity)
	if e != nil {
		return nil, e
	}
	p, e := readAccount(root, id)
	if e != nil {
		return nil, e
	}
	marker, e := readProfileFile(root, "go-profile-v1", 128)
	if e != nil || string(marker) != id.String() {
		return nil, fmt.Errorf("unsupported profile; register a new MeshLetter account")
	}
	s, e := openMessageStore(root, id)
	if e != nil {
		return nil, e
	}
	c := &chatProfile{root: root, keys: keys, account: p, store: s}
	if e = c.initAccountChat(); e != nil {
		s.db.Close()
		return nil, e
	}
	if e = c.initDesktopPreferences(); e != nil {
		s.db.Close()
		return nil, e
	}
	ok = true
	return c, nil
}
func openSupportedProfile(root string, password []byte) (*chatProfile, error) {
	c, e := openChatProfile(root, password)
	if e != nil {
		return nil, e
	}
	mode, e := c.accountRoot()
	if e != nil {
		c.close()
		return nil, e
	}
	pending, e := c.pendingJoinRoot()
	if e != nil {
		c.close()
		return nil, e
	}
	if mode == "" && pending == "" && !c.authorityOnly() {
		c.close()
		return nil, fmt.Errorf("unsupported old standalone account; register a new MeshLetter account")
	}
	return c, nil
}
func (c *chatProfile) authorityOnly() bool {
	_, e := os.Lstat(filepath.Join(c.root, "go-authority-only"))
	return !os.IsNotExist(e)
}
func (c *chatProfile) close() { c.handlers.close(); c.store.db.Close(); c.keys.clear() }

type chatLine struct {
	ID, Direction, Status, Text string
	Timestamp                   int64
	Author                      string            `json:",omitempty"`
	StoredDevices               int               `json:",omitempty"`
	DeliveredDevices            int               `json:",omitempty"`
	ExpectedDevices             int               `json:",omitempty"`
	File                        *fileOfferSummary `json:",omitempty"`
}

func (c *chatProfile) start(listen string) (host.Host, error) {
	return c.startNetwork(listen, false, false)
}
func (c *chatProfile) startNetwork(listen string, relay, nat bool, extra ...libp2p.Option) (host.Host, error) {
	return c.startNetworkWithDiagnostics(listen, relay, nat, nil, extra...)
}
func (c *chatProfile) startNetworkWithDiagnostics(listen string, relay, nat bool, diag *networkDiagnostics, extra ...libp2p.Option) (host.Host, error) {
	h, e := newNetworkHostWithDiagnostics(c.keys.Identity, listen, relay, nat, diag, extra...)
	if e != nil {
		return nil, e
	}
	mode, e := c.accountRoot()
	if e != nil {
		h.Close()
		return nil, e
	}
	if mode == "" {
		h.Close()
		return nil, fmt.Errorf("approved account device required")
	}
	if e = c.serveAccount(h); e != nil {
		h.Close()
		return nil, e
	}
	return h, nil
}
func (c *chatProfile) connect(ctx context.Context, h host.Host, address string) error {
	a, e := ma.NewMultiaddr(address)
	if e != nil {
		return e
	}
	p, e := peer.AddrInfoFromP2pAddr(a)
	if e != nil {
		return e
	}
	if !c.canConnect(p.ID) {
		return fmt.Errorf("untrusted target")
	}
	return h.Connect(network.WithAllowLimitedConn(ctx, "p2pchat"), *p)
}

func (c *chatProfile) canConnect(id peer.ID) bool {
	mode, e := c.accountRoot()
	return e == nil && mode != "" && c.accountCanConnect(id)
}
