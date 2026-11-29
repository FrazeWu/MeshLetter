package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	"io"
	"strings"
)

type friendBody struct {
	Version     int     `json:"version"`
	Owner       string  `json:"owner"`
	Username    string  `json:"username"`
	DisplayName *string `json:"display_name,omitempty"`
	Contact     string  `json:"contact"`
}
type friendCard struct {
	Body      friendBody `json:"body"`
	Public    string     `json:"public"`
	Signature string     `json:"signature"`
}

func friendBytes(b friendBody) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if e := enc.Encode(b); e != nil {
		return nil, e
	}
	// serde_json does not escape U+2028/U+2029. Reject these in contact
	// until a general canonical serializer is available.
	if strings.ContainsAny(b.Contact, "\u2028\u2029") {
		return nil, fmt.Errorf("unsupported contact characters")
	}
	return append([]byte("p2pchat/friend-card/v1\x00"), bytes.TrimSuffix(buf.Bytes(), []byte("\n"))...), nil
}
func (b friendBody) validate() error {
	if !usernamePattern.MatchString(b.Username) || !(b.Version == 1 && b.DisplayName == nil || b.Version == 2 && b.DisplayName != nil) {
		return fmt.Errorf("invalid friend card")
	}
	if b.DisplayName != nil && !validDisplay(*b.DisplayName) {
		return fmt.Errorf("invalid display name")
	}
	return nil
}
func createFriendCard(k crypto.PrivKey, name string, display *string, contact string) ([]byte, error) {
	id, e := peer.IDFromPrivateKey(k)
	if e != nil {
		return nil, e
	}
	b := friendBody{1, id.String(), name, display, contact}
	if display != nil {
		b.Version = 2
	}
	if e = b.validate(); e != nil {
		return nil, e
	}
	data, e := friendBytes(b)
	if e != nil {
		return nil, e
	}
	sig, e := k.Sign(data)
	if e != nil {
		return nil, e
	}
	pub, e := crypto.MarshalPublicKey(k.GetPublic())
	if e != nil {
		return nil, e
	}
	c := friendCard{b, base64.RawStdEncoding.EncodeToString(pub), base64.RawStdEncoding.EncodeToString(sig)}
	raw, e := json.Marshal(c)
	if len(raw) > 8192 {
		return nil, fmt.Errorf("friend card too large")
	}
	return raw, e
}
func verifyFriendCard(raw []byte, expected peer.ID, name string) (friendCard, error) {
	var c friendCard
	if len(raw) > 8192 {
		return c, fmt.Errorf("friend card too large")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if e := d.Decode(&c); e != nil {
		return c, e
	}
	if d.Decode(new(any)) != io.EOF {
		return c, fmt.Errorf("trailing data")
	}
	if e := c.Body.validate(); e != nil {
		return c, e
	}
	if c.Body.Owner != expected.String() || name != "" && name != c.Body.Username {
		return c, fmt.Errorf("friend identity mismatch")
	}
	pub, e := base64.RawStdEncoding.Strict().DecodeString(c.Public)
	if e != nil {
		return c, e
	}
	k, e := crypto.UnmarshalPublicKey(pub)
	if e != nil {
		return c, e
	}
	id, e := peer.IDFromPublicKey(k)
	if e != nil || id != expected {
		return c, fmt.Errorf("public key mismatch")
	}
	sig, e := base64.RawStdEncoding.Strict().DecodeString(c.Signature)
	if e != nil {
		return c, e
	}
	data, e := friendBytes(c.Body)
	if e != nil {
		return c, e
	}
	ok, e := k.Verify(data, sig)
	if e != nil || !ok {
		return c, fmt.Errorf("invalid signature")
	}
	return c, nil
}
