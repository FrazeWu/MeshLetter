package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"github.com/google/uuid"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
	"os"
	"path/filepath"
)

type profileKeys struct {
	Identity            crypto.PrivKey
	Encryption, Preview []byte
}

func (k *profileKeys) clear()           { clear(k.Encryption); clear(k.Preview) }
func randomBytes(n int) ([]byte, error) { b := make([]byte, n); _, e := rand.Read(b); return b, e }
func sealSlot(key, plain, aad []byte) (sealedSlot, error) {
	var s sealedSlot
	a, e := chacha20poly1305.NewX(key)
	if e != nil {
		return s, e
	}
	n, e := randomBytes(a.NonceSize())
	if e != nil {
		return s, e
	}
	s.Nonce = base64.RawURLEncoding.EncodeToString(n)
	s.Ciphertext = base64.RawURLEncoding.EncodeToString(a.Seal(nil, n, plain, aad))
	return s, nil
}
func writeNewPrivate(path string, b []byte) error {
	f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	defer f.Close()
	if _, e = f.Write(b); e != nil {
		return e
	}
	if e = f.Sync(); e != nil {
		return e
	}
	return f.Close()
}
func syncDir(path string) error {
	d, e := os.Open(path)
	if e != nil {
		return e
	}
	defer d.Close()
	return d.Sync()
}

// Creates only a new profile. Existing profiles are never overwritten or migrated.
func registerProfile(root, name, display string, password []byte) (accountProfile, error) {
	return registerProfileRole(root, name, display, password, false)
}
func registerProfileRole(root, name, display string, password []byte, authority bool) (accountProfile, error) {
	var zero accountProfile
	if !usernamePattern.MatchString(name) || !validDisplay(display) || !validNewPassword(password) {
		return zero, fmt.Errorf("invalid account names or password (at least 8 characters, at most 512 bytes)")
	}
	k, _, e := crypto.GenerateEd25519Key(rand.Reader)
	if e != nil {
		return zero, e
	}
	id, e := peer.IDFromPrivateKey(k)
	if e != nil {
		return zero, e
	}
	raw, e := crypto.MarshalPrivateKey(k)
	if e != nil {
		return zero, e
	}
	defer clear(raw)
	extras, e := randomBytes(96)
	if e != nil {
		return zero, e
	}
	defer clear(extras)
	bundle := make([]byte, 2+len(raw)+96)
	defer clear(bundle)
	binary.BigEndian.PutUint16(bundle, uint16(len(raw)))
	copy(bundle[2:], raw)
	copy(bundle[2+len(raw):], extras)
	salt, e := randomBytes(16)
	if e != nil {
		return zero, e
	}
	master, e := randomBytes(32)
	if e != nil {
		return zero, e
	}
	defer clear(master)
	wrap := argon2.IDKey(password, salt, 3, 65536, 1, 32)
	defer clear(wrap)
	v := vaultFile{Version: 1, ID: uuid.NewString(), Peer: id.String(), Salt: base64.RawURLEncoding.EncodeToString(salt)}
	v.Password, e = sealSlot(wrap, master, v.aad("password"))
	if e != nil {
		return zero, e
	}
	v.Keys, e = sealSlot(master, bundle, v.aad("keys"))
	if e != nil {
		return zero, e
	}
	vault, e := json.Marshal(v)
	if e != nil {
		return zero, e
	}
	marker, e := json.Marshal(struct {
		Version int    `json:"version"`
		Peer    string `json:"peer"`
	}{2, id.String()})
	if e != nil {
		return zero, e
	}
	if e = os.Mkdir(root, 0700); e != nil {
		return zero, fmt.Errorf("create new profile: %w", e)
	}
	files := []struct {
		name string
		data []byte
	}{{"vault.json", vault}, {"username", []byte(name)}, {"display-name", []byte(display)}, {"registration-v1.json", marker}}
	// Write the authority marker before publishing the valid Go profile
	// marker, so an interrupted root creation cannot unlock as a chat key.
	if authority {
		files = append(files, struct {
			name string
			data []byte
		}{"go-authority-only", []byte(id.String())})
	}
	files = append(files, struct {
		name string
		data []byte
	}{"go-profile-v1", []byte(id.String())})
	for _, f := range files {
		if e = writeNewPrivate(filepath.Join(root, f.name), f.data); e != nil {
			return zero, fmt.Errorf("incomplete new profile (preserved): %w", e)
		}
	}
	if e = syncDir(root); e != nil {
		return zero, e
	}
	if e = syncDir(filepath.Dir(root)); e != nil {
		return zero, e
	}
	check, e := unlockVaultKeys(root, password)
	if e != nil {
		return zero, e
	}
	defer check.clear()
	return readAccount(root, id)
}
