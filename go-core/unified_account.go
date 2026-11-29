package main

import (
	"fmt"
	"os"
	"path/filepath"
	"time"
	"unicode/utf8"

	"github.com/libp2p/go-libp2p/core/peer"
)

const managedAuthorityDir = ".account-authority"

func validNewPassword(p []byte) bool {
	return len(p) <= 512 && utf8.Valid(p) && utf8.RuneCount(p) >= 8
}

// A unified account starts with an independent offline signing profile and
// one approved chat device. Publish the ordinary profile marker last, so
// an interrupted registration cannot silently become a standalone identity.
func registerUnifiedProfile(root, name, display string, pw []byte, now time.Time) (accountProfile, error) {
	var zero accountProfile
	if !usernamePattern.MatchString(name) || !validDisplay(display) || !validNewPassword(pw) {
		return zero, fmt.Errorf("invalid account names or password (at least 8 characters, at most 512 bytes)")
	}
	if e := os.Mkdir(root, 0700); e != nil {
		return zero, fmt.Errorf("create new account: %w", e)
	}
	stage := filepath.Join(root, ".new-device")
	device, e := registerProfile(stage, name, display, pw)
	if e != nil {
		return zero, e
	}
	authorityPath := filepath.Join(stage, managedAuthorityDir)
	authority, e := registerProfileRole(authorityPath, name, display, pw, true)
	if e != nil {
		return zero, e
	}
	a, e := openChatProfile(authorityPath, pw)
	if e != nil {
		return zero, e
	}
	c, e := openChatProfile(stage, pw)
	if e != nil {
		a.close()
		return zero, e
	}
	err := func() error {
		defer a.close()
		defer c.close()
		req, e := pairRequest(c.keys.Identity, a.store.owner, "First device", now)
		if e != nil {
			return e
		}
		reg, e := changeDevice(a.keys.Identity, nil, &req, "", now)
		if e != nil {
			return e
		}
		if e = storeRegistry(a.root, a.store.owner, "root", reg, now); e != nil {
			return e
		}
		if e = storeRegistry(c.root, a.store.owner, "device", reg, now); e != nil {
			return e
		}
		return c.enableAccountChat(a.store.owner, now)
	}()
	if err != nil {
		return zero, fmt.Errorf("incomplete new account preserved: %w", err)
	}
	if e = publishRegisteredDevice(root, stage); e != nil {
		return zero, e
	}
	if authority.Peer == device.Peer {
		return zero, fmt.Errorf("account and device identity must be distinct")
	}
	return device, nil
}
func publishRegisteredDevice(root, stage string) error {
	entries, e := os.ReadDir(stage)
	if e != nil {
		return e
	}
	for _, f := range entries {
		if f.Name() == "go-profile-v1" {
			continue
		}
		if e = os.Rename(filepath.Join(stage, f.Name()), filepath.Join(root, f.Name())); e != nil {
			return e
		}
	}
	if e = syncDir(root); e != nil {
		return e
	}
	if e = os.Rename(filepath.Join(stage, "go-profile-v1"), filepath.Join(root, "go-profile-v1")); e != nil {
		return e
	}
	if e = os.Remove(stage); e != nil {
		return e
	}
	if e = syncDir(root); e != nil {
		return e
	}
	if e = syncDir(filepath.Dir(root)); e != nil {
		return e
	}
	return nil
}

const pendingJoinMarker = "go-pending-account"

func registerJoiningDevice(root, name, display, target string, pw []byte) (accountProfile, error) {
	var zero accountProfile
	id, e := peer.Decode(target)
	if e != nil {
		return zero, fmt.Errorf("invalid target account ID")
	}
	if !usernamePattern.MatchString(name) || !validDisplay(display) || !validNewPassword(pw) {
		return zero, fmt.Errorf("invalid account names or password (at least 8 characters)")
	}
	if e = os.Mkdir(root, 0700); e != nil {
		return zero, e
	}
	stage := filepath.Join(root, ".new-device")
	device, e := registerProfile(stage, name, display, pw)
	if e != nil {
		return zero, e
	}
	if e = writeNewPrivate(filepath.Join(stage, pendingJoinMarker), []byte(id.String())); e != nil {
		return zero, e
	}
	if e = publishRegisteredDevice(root, stage); e != nil {
		return zero, e
	}
	return device, nil
}
func (c *chatProfile) pendingJoinRoot() (peer.ID, error) {
	raw, e := readProfileFile(c.root, pendingJoinMarker, 128)
	if os.IsNotExist(e) {
		return "", nil
	}
	if e != nil {
		return "", e
	}
	return peer.Decode(string(raw))
}
func (c *chatProfile) pendingJoin() bool {
	target, e := c.pendingJoinRoot()
	if e != nil {
		return true
	}
	if target == "" {
		return false
	}
	root, e := c.accountRoot()
	return e != nil || root != target
}
func (c *chatProfile) hasManagedAuthority() bool {
	st, e := os.Lstat(filepath.Join(c.root, managedAuthorityDir))
	return e == nil && st.IsDir() && st.Mode().Perm()&0077 == 0
}

// Open the independent signing vault only for a password-confirmed local
// action. Do not expose it to the network host or retain it in rpcSession.
// The local observed registry may never be rolled back by a restored vault.
func (c *chatProfile) withManagedAuthority(pw []byte, now time.Time, action func(*chatProfile) (any, error)) (any, error) {
	root, e := c.accountRoot()
	if e != nil {
		return nil, e
	}
	if root == "" || !c.hasManagedAuthority() {
		return nil, fmt.Errorf("this device does not hold the account signing vault")
	}
	path := filepath.Join(c.root, managedAuthorityDir)
	unlock, e := lockRuntime(path)
	if e != nil {
		return nil, e
	}
	defer unlock()
	a, e := openChatProfile(path, pw)
	if e != nil {
		return nil, fmt.Errorf("account password verification failed: %w", e)
	}
	defer a.close()
	if !a.authorityOnly() || a.store.owner != root {
		return nil, fmt.Errorf("account signing vault binding mismatch")
	}
	current, e := c.accountCurrentRegistry(root)
	if e != nil {
		return nil, e
	}
	old, e := readRegistry(a.root, root, "root")
	if e != nil {
		return nil, e
	}
	if current == nil || old == nil {
		return nil, fmt.Errorf("missing account registry")
	}
	// Compare historical signed registries even if their validity expired.
	// A newer root record can be recovered after interruption; a stale
	// authority snapshot is rejected, never allowed to erase revocations.
	if e = advanceRegistry(root, current, *old, time.UnixMilli(old.Body.Issued)); e != nil {
		return nil, fmt.Errorf("signing vault registry is stale or inconsistent: %w", e)
	}
	active := false
	for _, g := range old.Body.Devices {
		if g.Request.Body.Device == c.account.Peer && g.Revoked == nil {
			active = true
		}
	}
	if !active {
		return nil, fmt.Errorf("current device authorization revoked")
	}
	if old.Body.Expires-now.UnixMilli() < 6*3600000 {
		if _, e = a.accountRPC(rpcRequest{Op: "device_refresh"}); e != nil {
			return nil, e
		}
		old, e = readRegistry(a.root, root, "root")
		if e != nil || old == nil {
			return nil, fmt.Errorf("missing renewed registry")
		}
	}
	if e = c.updateAccountRegistry(root, *old, now); e != nil {
		return nil, e
	}
	result, e := action(a)
	if e != nil {
		return nil, e
	}
	next, e := readRegistry(a.root, root, "root")
	if e != nil || next == nil {
		return nil, fmt.Errorf("missing signing registry")
	}
	if e = c.updateAccountRegistry(root, *next, now); e != nil {
		return nil, e
	}
	c.managedAuthorityError = ""
	return result, nil
}
func (c *chatProfile) managedDeviceOverview(now time.Time) (any, error) {
	root, e := c.accountRoot()
	if e != nil {
		return nil, e
	}
	if root == "" {
		return c.deviceOverview(now)
	}
	r, e := c.accountCurrentRegistry(root)
	if e != nil {
		return nil, e
	}
	if r == nil {
		return nil, fmt.Errorf("no registry")
	}
	devices := []inviteDeviceInfo{}
	for _, g := range r.Body.Devices {
		b := g.Request.Body
		id, e := peer.Decode(b.Device)
		if e != nil {
			return nil, e
		}
		devices = append(devices, inviteDeviceInfo{b.Device, b.Label, g.Approved, g.Revoked != nil, activeDevice(*r, root, id, now) == nil})
	}
	return map[string]any{"Sequence": r.Body.Sequence, "Expires": r.Body.Expires, "Devices": devices, "ManagedAuthority": c.hasManagedAuthority()}, nil
}
