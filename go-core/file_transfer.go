package main

import (
	"encoding/base64"

	"fmt"

	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/libp2p/go-libp2p/core/peer"
	"golang.org/x/crypto/chacha20poly1305"
)

const fileOfferPrefix = "p2pchat-file-v1:"
const fileChunkSize = 65536
const maxFileSize = 1048576
const maxAccountFileSize = 32 * 1048576
const fileQuota = 16
const fileReceiptDomain = "p2pchat/file-receipt/v1\x00"

type fileManifest struct {
	Version   int    `json:"version"`
	ID        string `json:"id"`
	Sender    string `json:"sender"`
	Recipient string `json:"recipient"`
	Name      string `json:"name"`
	Size      int64  `json:"size"`
	Hash      string `json:"sha256"`
	Key       string `json:"key"`
	Token     string `json:"token"`
	Expires   int64  `json:"expires"`
}

func (m fileManifest) count() int { return int((m.Size + fileChunkSize - 1) / fileChunkSize) }
func (m fileManifest) chunkLen(index int) int {
	if index < 0 || index >= m.count() {
		return 0
	}
	return int(min(int64(fileChunkSize), m.Size-int64(index)*fileChunkSize))
}
func validFileName(s string) bool {
	if s == "" || s == "." || s == ".." || len(s) > 240 || !utf8.ValidString(s) || strings.ContainsAny(s, "/\\:") || strings.TrimSpace(s) != s || strings.HasSuffix(s, ".") {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) || r >= 0x202a && r <= 0x202e || r >= 0x2066 && r <= 0x2069 {
			return false
		}
	}
	return true
}
func decode32(s string) ([]byte, error) {
	b, e := base64.RawStdEncoding.Strict().DecodeString(s)
	if e != nil || len(b) != 32 {
		return nil, fmt.Errorf("invalid key/hash length")
	}
	return b, nil
}
func (m fileManifest) validateAccount(from, to peer.ID, now time.Time) error {
	return m.validateLimit(from, to, now, maxAccountFileSize)
}
func (m fileManifest) validateLimit(from, to peer.ID, now time.Time, limit int64) error {
	id, e := uuid.Parse(m.ID)
	if e != nil || id.Version() != 4 || id.String() != m.ID || m.Version != 1 || m.Sender != from.String() || m.Recipient != to.String() || from == to || !validFileName(m.Name) || m.Size < 1 || m.Size > limit || m.Expires <= now.UnixMilli() || m.Expires > now.Add(30*24*time.Hour).UnixMilli() {
		return fmt.Errorf("invalid file offer")
	}
	for _, s := range []string{m.Hash, m.Key, m.Token} {
		b, e := decode32(s)
		if e != nil {
			return e
		}
		clear(b)
	}
	return nil
}
func fileAAD(m fileManifest, index int) []byte {
	// Bind the entire immutable manifest and the chunk position.
	raw, _ := eventBytes("p2pchat/file-manifest/v1\x00", m)
	return []byte(fmt.Sprintf("p2pchat/file-chunk/v1\x00%s\x00%d", digest64(raw), index))
}
func encryptChunk(m fileManifest, index int, plain []byte) ([]byte, error) {
	if m.chunkLen(index) != len(plain) || len(plain) == 0 {
		return nil, fmt.Errorf("wrong chunk size")
	}
	key, e := decode32(m.Key)
	if e != nil {
		return nil, e
	}
	defer clear(key)
	a, e := chacha20poly1305.NewX(key)
	if e != nil {
		return nil, e
	}
	nonce, e := randomBytes(a.NonceSize())
	if e != nil {
		return nil, e
	}
	return a.Seal(nonce, nonce, plain, fileAAD(m, index)), nil
}
func decryptChunk(m fileManifest, index int, raw []byte) ([]byte, error) {
	if m.chunkLen(index) == 0 || len(raw) != m.chunkLen(index)+chacha20poly1305.NonceSizeX+chacha20poly1305.Overhead {
		return nil, fmt.Errorf("wrong ciphertext size")
	}
	key, e := decode32(m.Key)
	if e != nil {
		return nil, e
	}
	defer clear(key)
	a, e := chacha20poly1305.NewX(key)
	if e != nil {
		return nil, e
	}
	return a.Open(nil, raw[:a.NonceSize()], raw[a.NonceSize():], fileAAD(m, index))
}

type fileOfferSummary struct {
	ID, Name      string
	Size, Expires int64
}
type fileSummary struct {
	ID, Peer, Direction, Name, State string
	Size                             int64
	Chunks                           int
	TotalChunks                      int  `json:",omitempty"`
	RelayCache                       bool `json:",omitempty"`
	StoredReplicas                   int  `json:",omitempty"`
	SiblingStoredReplicas            int  `json:",omitempty"`
	CachedDevices                    int  `json:",omitempty"`
	DeliveredDevices                 int  `json:",omitempty"`
	ExpectedDevices                  int  `json:",omitempty"`
}
