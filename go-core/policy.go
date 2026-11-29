package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"github.com/libp2p/go-libp2p/core/peer"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type friendRule struct {
	State   string `json:"state"`
	SinceMS int64  `json:"since_ms"`
}

var policyMu sync.Mutex

func validRule(s string) bool { return s == "blocked" || s == "removed" || s == "reopened" }
func readRule(root string, id peer.ID) (*friendRule, error) {
	if e := id.Validate(); e != nil {
		return nil, e
	}
	b, e := readProfileFile(filepath.Join(root, "friend-policy"), id.String()+".json", 512)
	if os.IsNotExist(e) {
		return nil, nil
	}
	if e != nil {
		return nil, e
	}
	var r friendRule
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if e = d.Decode(&r); e != nil {
		return nil, e
	}
	if d.Decode(new(any)) != io.EOF || !validRule(r.State) || r.SinceMS < 0 {
		return nil, fmt.Errorf("invalid policy")
	}
	return &r, nil
}
func setRule(root string, id peer.ID, state string, now time.Time) (friendRule, error) {
	policyMu.Lock()
	defer policyMu.Unlock()
	var r friendRule
	if !validRule(state) || now.UnixMilli() < 0 {
		return r, fmt.Errorf("invalid policy")
	}
	if e := id.Validate(); e != nil {
		return r, e
	}
	st, e := os.Lstat(root)
	if e != nil {
		return r, e
	}
	if !st.IsDir() || st.Mode().Perm()&0077 != 0 {
		return r, fmt.Errorf("unsafe profile")
	}
	dir := filepath.Join(root, "friend-policy")
	if e = os.Mkdir(dir, 0700); e != nil && !os.IsExist(e) {
		return r, e
	}
	st, e = os.Lstat(dir)
	if e != nil {
		return r, e
	}
	if !st.IsDir() || st.Mode().Perm()&0077 != 0 {
		return r, fmt.Errorf("unsafe policy directory")
	}
	old, e := readRule(root, id)
	if e != nil {
		return r, e
	}
	if old == nil {
		entries, e := os.ReadDir(dir)
		if e != nil {
			return r, e
		}
		if len(entries) >= 256 {
			return r, fmt.Errorf("policy quota")
		}
	}
	r = friendRule{state, now.UnixMilli()}
	if state == "reopened" {
		if old == nil || old.State == "reopened" {
			return r, fmt.Errorf("no prior revocation")
		}
		r.SinceMS = old.SinceMS
	} else if old != nil && old.SinceMS > r.SinceMS {
		r.SinceMS = old.SinceMS
	}
	b, e := json.Marshal(r)
	if e != nil {
		return r, e
	}
	f, e := os.CreateTemp(dir, ".policy-")
	if e != nil {
		return r, e
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if _, e = f.Write(b); e != nil {
		return r, e
	}
	if e = f.Sync(); e != nil {
		return r, e
	}
	if e = f.Close(); e != nil {
		return r, e
	}
	e = os.Rename(f.Name(), filepath.Join(dir, id.String()+".json"))
	return r, e
}
func policyDenies(root string, id peer.ID, issued *int64) (bool, error) {
	policyMu.Lock()
	defer policyMu.Unlock()
	r, e := readRule(root, id)
	if e != nil {
		return true, e
	}
	return r != nil && (r.State != "reopened" || issued != nil && *issued <= r.SinceMS), nil
}
