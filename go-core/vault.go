package main

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/google/uuid"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

type sealedSlot struct {
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
}
type vaultFile struct {
	Version  int         `json:"version"`
	ID       string      `json:"id"`
	Peer     string      `json:"peer"`
	Salt     string      `json:"salt"`
	Password sealedSlot  `json:"password"`
	Native   *sealedSlot `json:"native"`
	Keys     sealedSlot  `json:"keys"`
}

func (v vaultFile) aad(domain string) []byte {
	return []byte("p2pchat/local-vault/v1\x00" + domain + "\x00" + v.ID + "\x00" + v.Peer)
}
func openSlot(key []byte, s sealedSlot, aad []byte) ([]byte, error) {
	a, e := chacha20poly1305.NewX(key)
	if e != nil {
		return nil, e
	}
	n, e := base64.RawURLEncoding.Strict().DecodeString(s.Nonce)
	if e != nil || len(n) != a.NonceSize() {
		return nil, fmt.Errorf("invalid nonce")
	}
	c, e := base64.RawURLEncoding.Strict().DecodeString(s.Ciphertext)
	if e != nil {
		return nil, e
	}
	return a.Open(nil, n, c, aad)
}

// Read-only password unlock. Does not migrate or rewrite existing profiles.
func unlockVaultKeys(root string, password []byte) (*profileKeys, error) {
	d, e := os.Lstat(root)
	if e != nil {
		return nil, e
	}
	if !d.IsDir() || d.Mode().Perm()&0077 != 0 {
		return nil, fmt.Errorf("unsafe profile directory")
	}
	p := filepath.Join(root, "vault.json")
	st, e := os.Lstat(p)
	if e != nil {
		return nil, e
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
		return nil, fmt.Errorf("unsafe vault file")
	}
	f, e := os.Open(p)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, 8193))
	if e != nil {
		return nil, e
	}
	if len(b) > 8192 {
		return nil, fmt.Errorf("vault too large")
	}
	var v vaultFile
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if e = dec.Decode(&v); e != nil {
		return nil, e
	}
	if dec.Decode(new(any)) != io.EOF {
		return nil, fmt.Errorf("trailing vault data")
	}
	id, e := uuid.Parse(v.ID)
	if e != nil || id.Version() != 4 || id.String() != v.ID || v.Version != 1 {
		return nil, fmt.Errorf("invalid vault version or ID")
	}
	if _, e = peer.Decode(v.Peer); e != nil {
		return nil, e
	}
	salt, e := base64.RawURLEncoding.Strict().DecodeString(v.Salt)
	if e != nil || len(salt) != 16 {
		return nil, fmt.Errorf("invalid salt")
	}
	if len(password) == 0 || len(password) > 512 {
		return nil, fmt.Errorf("invalid password length")
	}
	k := argon2.IDKey(password, salt, 3, 65536, 1, 32)
	defer clear(k)
	master, e := openSlot(k, v.Password, v.aad("password"))
	if e != nil {
		return nil, e
	}
	defer clear(master)
	if len(master) != 32 {
		return nil, fmt.Errorf("invalid master key")
	}
	bundle, e := openSlot(master, v.Keys, v.aad("keys"))
	if e != nil {
		return nil, e
	}
	defer clear(bundle)
	if len(bundle) < 2 {
		return nil, fmt.Errorf("invalid bundle")
	}
	n := int(binary.BigEndian.Uint16(bundle))
	if n > 256 || len(bundle) != 2+n+96 {
		return nil, fmt.Errorf("invalid bundle length")
	}
	key, e := crypto.UnmarshalPrivateKey(bundle[2 : 2+n])
	if e != nil {
		return nil, e
	}
	actual, e := peer.IDFromPrivateKey(key)
	if e != nil || actual.String() != v.Peer {
		return nil, fmt.Errorf("vault identity mismatch")
	}
	return &profileKeys{Identity: key, Encryption: bytes.Clone(bundle[2+n : 34+n]), Preview: bytes.Clone(bundle[34+n : 66+n])}, nil
}

func unlockVault(root string, password []byte) (crypto.PrivKey, error) {
	keys, e := unlockVaultKeys(root, password)
	if e != nil {
		return nil, e
	}
	defer keys.clear()
	return keys.Identity, nil
}
