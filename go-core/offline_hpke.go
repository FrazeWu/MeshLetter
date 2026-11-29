package main

import (
	"crypto/ecdh"
	"crypto/rand"
	"fmt"
	"github.com/cloudflare/circl/hpke"
	"unicode/utf8"
)

var offlineSuite = hpke.NewSuite(hpke.KEM_X25519_HKDF_SHA256, hpke.KDF_HKDF_SHA256, hpke.AEAD_ChaCha20Poly1305)

const offlineInfo = "p2pchat/offline/hpke/v1"

func offlinePublic(secret []byte) ([]byte, error) {
	k, e := ecdh.X25519().NewPrivateKey(secret)
	if e != nil {
		return nil, e
	}
	return k.PublicKey().Bytes(), nil
}
func sealOffline(public, aad []byte, text string) ([]byte, []byte, error) {
	if len(public) != 32 || len(text) == 0 || len(text) > 4096 || !utf8.ValidString(text) {
		return nil, nil, fmt.Errorf("invalid input")
	}
	pk, e := hpke.KEM_X25519_HKDF_SHA256.Scheme().UnmarshalBinaryPublicKey(public)
	if e != nil {
		return nil, nil, e
	}
	sender, e := offlineSuite.NewSender(pk, []byte(offlineInfo))
	if e != nil {
		return nil, nil, e
	}
	enc, sealer, e := sender.Setup(rand.Reader)
	if e != nil {
		return nil, nil, e
	}
	ct, e := sealer.Seal([]byte(text), aad)
	return enc, ct, e
}
func openOffline(secret, enc, ct, aad []byte) (string, error) {
	return openOfflineInfo(secret, enc, ct, aad, offlineInfo)
}
func openOfflineInfo(secret, enc, ct, aad []byte, info string) (string, error) {
	if len(secret) != 32 || len(enc) != 32 || len(ct) < 17 || len(ct) > 4112 {
		return "", fmt.Errorf("invalid envelope")
	}
	sk, e := hpke.KEM_X25519_HKDF_SHA256.Scheme().UnmarshalBinaryPrivateKey(secret)
	if e != nil {
		return "", e
	}
	receiver, e := offlineSuite.NewReceiver(sk, []byte(info))
	if e != nil {
		return "", e
	}
	opener, e := receiver.Setup(enc)
	if e != nil {
		return "", e
	}
	pt, e := opener.Open(ct, aad)
	if e != nil {
		return "", e
	}
	defer clear(pt)
	if len(pt) == 0 || len(pt) > 4096 || !utf8.Valid(pt) {
		return "", fmt.Errorf("invalid plaintext")
	}
	return string(pt), nil
}
