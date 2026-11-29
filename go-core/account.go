package main

import (
	"encoding/json"
	"fmt"
	"github.com/libp2p/go-libp2p/core/peer"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

var usernamePattern = regexp.MustCompile("^[a-z][a-z0-9_-]{2,23}$")

func validDisplay(s string) bool {
	if !utf8.ValidString(s) || len(s) == 0 || len(s) > 96 || utf8.RuneCountInString(s) > 32 || strings.TrimSpace(s) != s {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) || r >= 0x202a && r <= 0x202e || r >= 0x2066 && r <= 0x2069 || r == 0x200e || r == 0x200f || r == 0x061c || r == 0x2028 || r == 0x2029 {
			return false
		}
	}
	return true
}
func readProfileFile(root, name string, max int) ([]byte, error) {
	p := filepath.Join(root, name)
	st, e := os.Lstat(p)
	if e != nil {
		return nil, e
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("invalid profile file")
	}
	f, e := os.Open(p)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, int64(max+1)))
	if e != nil {
		return nil, e
	}
	if len(b) > max {
		return nil, fmt.Errorf("profile file too large")
	}
	return b, nil
}

type accountProfile struct {
	Username    string
	DisplayName string
	Peer        string
}

func readAccount(root string, id peer.ID) (accountProfile, error) {
	var p accountProfile
	d, e := os.Lstat(root)
	if e != nil {
		return p, e
	}
	if !d.IsDir() || d.Mode().Perm()&0077 != 0 {
		return p, fmt.Errorf("unsafe profile directory")
	}
	u, e := readProfileFile(root, "username", 24)
	if e != nil {
		return p, e
	}
	n, e := readProfileFile(root, "display-name", 96)
	if e != nil {
		return p, e
	}
	if !usernamePattern.Match(u) || !validDisplay(string(n)) {
		return p, fmt.Errorf("invalid account names")
	}
	b, e := readProfileFile(root, "registration-v1.json", 1024)
	if e != nil {
		return p, e
	}
	var marker struct {
		Version int    `json:"version"`
		Peer    string `json:"peer"`
	}
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if e = dec.Decode(&marker); e != nil {
		return p, e
	}
	if dec.Decode(new(any)) != io.EOF || marker.Version != 2 || marker.Peer != id.String() {
		return p, fmt.Errorf("invalid registration marker")
	}
	return accountProfile{string(u), string(n), id.String()}, nil
}
