package main

import (
	"crypto/ecdh"
	"crypto/rand"
	"testing"
)

func TestOfflineHPKE(t *testing.T) {
	k, e := ecdh.X25519().GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	pub, e := offlinePublic(k.Bytes())
	if e != nil {
		t.Fatal(e)
	}
	aad := []byte("header")
	enc, ct, e := sealOffline(pub, aad, "hello")
	if e != nil {
		t.Fatal(e)
	}
	if s, e := openOffline(k.Bytes(), enc, ct, aad); e != nil || s != "hello" {
		t.Fatal(s, e)
	}
	if _, e = openOffline(k.Bytes(), enc, ct, []byte("other")); e == nil {
		t.Fatal("wrong AAD accepted")
	}
	other, e := ecdh.X25519().GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = openOffline(other.Bytes(), enc, ct, aad); e == nil {
		t.Fatal("wrong key accepted")
	}
	ct[0] ^= 1
	if _, e = openOffline(k.Bytes(), enc, ct, aad); e == nil {
		t.Fatal("tampering accepted")
	}
}
