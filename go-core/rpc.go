package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"github.com/libp2p/go-libp2p/core/peer"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"
)

// Local child-process API: JSON lines only over inherited stdin/stdout.
// No listening socket, no HTTP port, no shell, no credentials in argv.
type rpcRequest struct {
	ID            uint64                    `json:"id"`
	Op            string                    `json:"op"`
	Dir           string                    `json:"dir,omitempty"`
	Password      string                    `json:"password,omitempty"`
	Name          string                    `json:"name,omitempty"`
	Display       string                    `json:"display,omitempty"`
	Peer          string                    `json:"peer,omitempty"`
	Root          string                    `json:"root,omitempty"`
	OwnContact    string                    `json:"own_contact,omitempty"`
	Text          string                    `json:"text,omitempty"`
	Contact       string                    `json:"contact,omitempty"`
	Path          string                    `json:"path,omitempty"`
	Message       string                    `json:"message,omitempty"`
	Transfer      string                    `json:"transfer,omitempty"`
	Limit         int                       `json:"limit,omitempty"`
	Offset        int                       `json:"offset,omitempty"`
	Watermark     int64                     `json:"watermark,omitempty"`
	Limits        *localFileLimits          `json:"limits,omitempty"`
	Notifications *notificationPreferences  `json:"notifications,omitempty"`
	Presentation  *conversationPresentation `json:"presentation,omitempty"`
	Network       networkConfig             `json:"network,omitempty"`
}
type rpcResponse struct {
	ID     uint64 `json:"id"`
	Result any    `json:"result,omitempty"`
	Error  string `json:"error,omitempty"`
}
type rpcSession struct {
	ctx     context.Context
	profile *chatProfile
	runtime *nodeRuntime
}

func (s *rpcSession) lock() {
	if s.runtime != nil {
		s.runtime.close()
		s.runtime = nil
	}
	if s.profile != nil {
		s.profile.close()
		s.profile = nil
	}
}
func (s *rpcSession) dispatch(r rpcRequest) (any, error) {
	now := time.Now()
	switch r.Op {
	case "hello":
		return map[string]any{"version": 1, "engine": "go", "local": true}, nil
	case "lock":
		s.lock()
		return true, nil
	case "register_root", "register_account", "register_join", "unlock":
		if s.profile != nil {
			return nil, fmt.Errorf("lock current profile first")
		}
		if r.Dir == "" || len(r.Password) == 0 || len(r.Password) > 512 {
			return nil, fmt.Errorf("invalid profile directory or password")
		}
		dir, e := filepath.Abs(r.Dir)
		if e != nil {
			return nil, e
		}
		pw := []byte(r.Password)
		defer clear(pw)
		if r.Op == "register_join" {
			if _, e = registerJoiningDevice(dir, r.Name, r.Display, r.Root, pw); e != nil {
				return nil, e
			}
		}
		if r.Op == "register_account" {
			if _, e = registerUnifiedProfile(dir, r.Name, r.Display, pw, now); e != nil {
				return nil, e
			}
		}
		if r.Op == "register_root" {
			if _, e = registerProfileRole(dir, r.Name, r.Display, pw, true); e != nil {
				return nil, e
			}
		}
		c, e := openSupportedProfile(dir, pw)
		if e != nil {
			return nil, e
		}
		// Renew a managed account's signed registry on login using the
		// supplied password. The signing vault is closed immediately.
		// Keep local login available for expired/revoked/broken authority
		// state, but never relax the normal network authorization checks.
		if c.hasManagedAuthority() {
			if _, err := c.withManagedAuthority(pw, time.Now(), func(a *chatProfile) (any, error) { return true, nil }); err != nil {
				c.managedAuthorityError = err.Error()
			}
		}
		s.profile = c
		return c.account, nil
	}
	c := s.profile
	if c == nil {
		return nil, fmt.Errorf("profile locked")
	}
	switch r.Op {
	case "device_overview":
		return c.managedDeviceOverview(now)
	case "contact_link":
		return c.contactLink()
	case "contact_preview":
		return c.previewContactTarget(r.Contact)
	case "invite_link":
		return encodeInviteLink(r.Contact)
	case "invite_create", "invite_preview", "invite_apply":
		return s.inviteRPC(r, now)
	case "account":
		return c.account, nil
	case "account_enable":
		if s.runtime != nil {
			return nil, fmt.Errorf("stop runtime before enabling account mode")
		}
		return c.accountRPC(r)
	case "managed_refresh", "managed_revoke":
		if r.Op == "managed_revoke" && r.Peer == c.account.Peer {
			return nil, fmt.Errorf("cannot revoke the signing device from itself")
		}
		pw := []byte(r.Password)
		defer clear(pw)
		return c.withManagedAuthority(pw, now, func(a *chatProfile) (any, error) {
			op := "device_refresh"
			if r.Op == "managed_revoke" {
				op = "device_revoke"
			}
			v, e := a.accountRPC(rpcRequest{Op: op, Peer: r.Peer})
			if e != nil {
				return nil, e
			}
			return encodeInvite("registry", v)
		})
	case "account_mode", "account_resync", "account_mail_card", "account_mail_import", "account_mail_list", "device_request", "device_import", "device_approve", "device_revoke", "device_refresh", "device_list", "account_grant", "account_import", "account_registry", "account_registry_export":
		return c.accountRPC(r)
	case "network_load":
		if c.authorityOnly() {
			return nil, fmt.Errorf("offline root")
		}
		return c.loadNetwork()
	case "network_save":
		return c.saveNetwork(r.Network)
	case "file_settings":
		return c.fileSettings(r.Limits)
	case "notification_settings":
		return c.notificationSettings(r.Notifications)
	case "conversation_presentation":
		return c.conversationPresentation("", nil)
	case "conversation_index":
		return c.conversationIndex()
	case "network_validate":
		return c.validateNetworkConfig(r.Network)
	case "runtime":
		return s.runtime.state(), nil
	case "start_saved":
		if s.runtime != nil {
			return s.runtime.state(), nil
		}
		if c.authorityOnly() || c.pendingJoin() {
			return s.runtime.state(), nil
		}
		cfg, e := c.loadNetwork()
		if e != nil {
			return nil, e
		}
		if !cfg.AutoStart {
			return s.runtime.state(), nil
		}
		mode, e := c.accountModeState()
		if e != nil {
			return nil, e
		}
		if mode.(map[string]any)["Active"] != true {
			return nil, fmt.Errorf("device authorization expired or revoked; automatic networking paused")
		}
		checked, e := c.validateNetworkConfig(cfg)
		if e != nil {
			return nil, e
		}
		rt, e := c.startRuntime(s.ctx, checked.Config, nil, func(peer.ID, error) {})
		if e != nil {
			return nil, e
		}
		s.runtime = rt
		return rt.state(), nil
	case "start":
		if s.runtime != nil {
			return nil, fmt.Errorf("runtime already running")
		}
		rt, e := c.startRuntime(s.ctx, r.Network, nil, func(peer.ID, error) {})
		if e != nil {
			return nil, e
		}
		s.runtime = rt
		return rt.state(), nil
	case "stop":
		if s.runtime != nil {
			s.runtime.close()
			s.runtime = nil
		}
		return s.runtime.state(), nil
	case "contacts":
		mode, e := c.accountRoot()
		if e != nil {
			return nil, e
		}
		if mode != "" {
			return c.accountContacts()
		}
		return []contactSummary{}, nil
	case "files":
		if mode, e := c.accountRoot(); e != nil {
			return nil, e
		} else if mode != "" {
			return c.accountFilesList()
		}
		return []fileSummary{}, nil
	}
	p, e := peer.Decode(r.Peer)
	if e != nil || p == c.store.owner {
		return nil, fmt.Errorf("valid verified peer ID required")
	}
	if r.Op == "conversation_present" {
		if r.Presentation == nil {
			return nil, fmt.Errorf("missing conversation presentation")
		}
		return c.conversationPresentation(p, r.Presentation)
	}
	if r.Op == "conversation_read" {
		return true, c.markConversationRead(p, r.Watermark)
	}
	if r.Op == "file_purge" {
		return true, c.purgeCompletedFile(p, r.Transfer)
	}

	mode, e := c.accountRoot()
	if e != nil {
		return nil, e
	}
	if mode != "" {
		switch r.Op {
		case "file_send":
			return c.queueAccountFile(p, r.Path, now)
		case "file_accept":
			return c.acceptAccountFile(p, r.Message, now)
		case "file_save":
			if e = c.saveAccountFile(p, r.Transfer, r.Path); e != nil {
				return nil, e
			}
			return true, nil
		case "file_cancel":
			if e = c.cancelAccountFile(p, r.Transfer); e != nil {
				return nil, e
			}
			return true, nil
		case "queue":
			return c.queueAccount(p, r.Text, now)
		case "history":
			if r.Limit == 0 {
				r.Limit = 50
			}
			return c.accountHistory(p, r.Limit, r.Offset)
		case "block", "reopen":
			state := "blocked"
			if r.Op == "reopen" {
				state = "reopened"
			}
			return c.accountLocalPolicy(p, state, now)
		default:
			return nil, fmt.Errorf("operation unavailable in account mode")
		}
	}
	return nil, fmt.Errorf("approved account device required")
}
func serveRPC(ctx context.Context, in io.Reader, out io.Writer) error {
	s := &rpcSession{ctx: ctx}
	defer s.lock()
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 4096), 131072)
	enc := json.NewEncoder(out)
	for scanner.Scan() {
		var r rpcRequest
		var response rpcResponse
		if e := readJSONBounded(bytes.NewReader(scanner.Bytes()), 131072, &r); e != nil {
			response.Error = "invalid request"
		}
		if response.Error == "" {
			response.ID = r.ID
			if r.ID == 0 || r.Op == "" {
				response.Error = "missing request ID or operation"
			} else {
				v, e := s.dispatch(r)
				if e != nil {
					response.Error = e.Error()
				} else {
					response.Result = v
				}
			}
		}
		r.Password = ""
		clear(scanner.Bytes())
		if e := enc.Encode(response); e != nil {
			return e
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
	return scanner.Err()
}
func runRPC() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// Unblock input on process termination even if the GUI is still holding stdin.
	go func() { <-ctx.Done(); os.Stdin.Close() }()
	return serveRPC(ctx, os.Stdin, os.Stdout)
}
