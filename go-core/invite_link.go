package main

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"fmt"
	"io"
	"strings"

	"github.com/libp2p/go-libp2p/core/peer"
)

// Application-local transport only: these are never fetched as network URLs.
// A contact card is an identity hint, not a signed friend grant.
// A compressed invite carries exactly the existing signed envelope.
const contactLinkPrefix = "meshletter:contact:v1:"
const inviteLinkPrefix = "meshletter:invite:v1:"
const maxShareLink = 120000

func contactTarget(raw string) (peer.ID, error) {
	raw = strings.TrimSpace(raw)
	raw = strings.TrimPrefix(raw, contactLinkPrefix)
	if len(raw) == 0 || len(raw) > 128 || strings.ContainsAny(raw, " \t\r\n/?#%:") {
		return "", fmt.Errorf("invalid account ID or MeshLetter contact card")
	}
	id, e := peer.Decode(raw)
	if e != nil {
		return "", fmt.Errorf("invalid account ID or MeshLetter contact card")
	}
	return id, nil
}

func (c *chatProfile) contactLink() (string, error) {
	root, e := c.accountRoot()
	if e != nil {
		return "", e
	}
	if root == "" {
		if !c.authorityOnly() {
			return "", fmt.Errorf("approved account required")
		}
		root = c.store.owner
	}
	return contactLinkPrefix + root.String(), nil
}
func (c *chatProfile) previewContactTarget(raw string) (string, error) {
	id, e := contactTarget(raw)
	if e != nil {
		return "", e
	}
	root, e := c.accountRoot()
	if e != nil {
		return "", e
	}
	if id == c.store.owner || id == root {
		return "", fmt.Errorf("cannot add your own account")
	}
	return id.String(), nil
}

func encodeInviteLink(code string) (string, error) {
	// Reject unknown envelope formats before compression.
	if _, e := decodeInvite(code); e != nil {
		return "", e
	}
	raw, e := inviteRaw(code)
	if e != nil {
		return "", e
	}
	var buf bytes.Buffer
	zw, e := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if e != nil {
		return "", e
	}
	if _, e = zw.Write(raw); e != nil {
		zw.Close()
		return "", e
	}
	if e = zw.Close(); e != nil {
		return "", e
	}
	link := inviteLinkPrefix + base64.RawURLEncoding.EncodeToString(buf.Bytes())
	if len(link) > maxShareLink {
		return "", fmt.Errorf("invitation too large for link")
	}
	return link, nil
}

// Strict alphabet, bounded compressed input and decompressed output. A
// concatenated gzip member or trailing bytes cannot be smuggled past checks.
func inviteRaw(code string) ([]byte, error) {
	code = strings.TrimSpace(code)
	compressed := strings.HasPrefix(code, inviteLinkPrefix)
	prefix := invitePrefix
	limit := len(invitePrefix) + base64.RawURLEncoding.EncodedLen(maxInviteRaw)
	if compressed {
		prefix = inviteLinkPrefix
		limit = maxShareLink
	}
	if !strings.HasPrefix(code, prefix) || len(code) > limit {
		return nil, fmt.Errorf("invalid invitation code or size")
	}
	payload := strings.TrimPrefix(code, prefix)
	if payload == "" {
		return nil, fmt.Errorf("empty invitation")
	}
	for _, ch := range payload {
		if !(ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || ch == '-' || ch == '_') {
			return nil, fmt.Errorf("invalid invitation encoding")
		}
	}
	raw, e := base64.RawURLEncoding.Strict().DecodeString(payload)
	if e != nil {
		return nil, fmt.Errorf("invalid invitation encoding")
	}
	if !compressed {
		return raw, nil
	}
	input := bytes.NewReader(raw)
	zr, e := gzip.NewReader(input)
	if e != nil {
		return nil, fmt.Errorf("invalid compressed invitation")
	}
	zr.Multistream(false)
	data, e := io.ReadAll(io.LimitReader(zr, maxInviteRaw+1))
	closeErr := zr.Close()
	if e != nil || closeErr != nil || len(data) > maxInviteRaw || input.Len() != 0 {
		return nil, fmt.Errorf("invalid or oversized compressed invitation")
	}
	return data, nil
}
