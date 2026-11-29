package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"github.com/libp2p/go-libp2p/core/peer"
	"golang.org/x/term"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

func readLine(r *bufio.Reader, max int) ([]byte, error) {
	b, e := r.ReadSlice('\n')
	if e != nil && e != io.EOF {
		return nil, e
	}
	if len(b) > max+2 {
		return nil, fmt.Errorf("input too long")
	}
	return bytes.TrimSuffix(bytes.TrimSuffix(bytes.Clone(b), []byte("\n")), []byte("\r")), nil
}
func readPassword(r *bufio.Reader, prompt string) ([]byte, error) {
	if term.IsTerminal(int(os.Stdin.Fd())) {
		fmt.Fprint(os.Stderr, prompt)
		b, e := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		return b, e
	}
	return readLine(r, 512)
}
func printJSON(v any) error { return json.NewEncoder(os.Stdout).Encode(v) }

const profileCommandHelp = "profile commands: migrate, migrate-root, migrate-device, account-mode, account-enable, account-grant, account-import, account-registry, account-registry-export, account-mail-card, account-mail-import, account-mail-list, account-resync, register-account, register-join, register-root, register (legacy), login, chat, id, contact, add, queue, history, contacts, status, run, block, reopen, file-send, file-accept, file-save, file-cancel, files, device-request, device-approve, device-revoke, device-refresh, device-list, device-import, device-check"

func runProfile(args []string) error {
	f := flag.NewFlagSet("profile", flag.ContinueOnError)
	root := f.String("dir", ".p2pchat-go-profile", "profile directory")
	f.Usage = func() { fmt.Fprintln(f.Output(), profileCommandHelp); f.PrintDefaults() }
	if e := f.Parse(args); e != nil {
		return e
	}
	args = f.Args()
	if len(args) > 0 && (args[0] == "chat" || args[0] == "login") {
		opts := []string{"--dir", *root}
		if args[0] == "login" {
			opts = append(opts, "--login")
		}
		return runTerminal(append(opts, args[1:]...))
	}
	if len(args) == 0 {
		return fmt.Errorf("%s", profileCommandHelp)
	}
	cmd := args[0]
	f = flag.NewFlagSet(cmd, flag.ContinueOnError)
	latest := f.String("latest-registry", "", "independently obtained current signed root registry")
	ownFile := f.String("own-file", "", "own root-signed account grant bundle")
	source := f.String("source", "", "legacy Rust profile directory")
	stopped := f.Bool("source-stopped", false, "confirm all legacy clients are stopped")
	name := f.String("name", "", "username")
	display := f.String("display", "", "display name")
	other := f.String("peer", "", "verified peer ID")
	file := f.String("file", "", "contact file or file path")
	message := f.String("message", "", "message ID")
	account := f.String("account", "", "root account PeerID")
	label := f.String("label", "", "device label")
	transfer := f.String("transfer", "", "file transfer ID")
	listen := f.String("listen", "/ip4/127.0.0.1/tcp/0", "listen address")
	limit := f.Int("limit", 30, "history limit")
	offset := f.Int("offset", 0, "history offset")
	var routes, mailboxes, relays, boots, cidrs stringsFlag
	fileRelay := f.Bool("file-relay", false, "opt-in caching and forwarding account file payloads on sibling devices")
	auto := f.Bool("auto-sync", false, "opt-in account directory and offline sibling sync via explicit mailbox nodes")
	nat := f.Bool("nat", false, "opt-in NAT port mapping and hole punching when relays configured")
	report := f.Bool("network-report", false, "print local connection and relay diagnostics when they change")
	f.Var(&routes, "connect", "trusted peer multiaddr")
	f.Var(&mailboxes, "mailbox", "explicit mailbox multiaddr (repeatable)")
	f.Var(&relays, "relay", "explicit relay multiaddr (repeatable)")
	f.Var(&boots, "bootstrap", "opt-in discovery bootstrap address (repeatable)")
	f.Var(&cidrs, "discover-cidr", "permitted discovery network CIDR (default loopback)")
	if e := f.Parse(args[1:]); e != nil {
		return e
	}
	if f.NArg() != 0 {
		return fmt.Errorf("unexpected arguments")
	}
	switch cmd {
	case "migrate-root", "migrate-device", "account-mail-card", "account-mail-import", "account-mail-list", "account-resync", "account-mode", "account-enable", "account-grant", "account-import", "account-registry", "account-registry-export", "migrate", "register", "register-account", "register-join", "register-root", "id", "contact", "add", "queue", "history", "contacts", "status", "run", "block", "reopen", "file-send", "file-accept", "file-save", "file-cancel", "files", "device-request", "device-approve", "device-revoke", "device-refresh", "device-list", "device-import", "device-check":
	default:
		return fmt.Errorf("unknown profile command")
	}
	dir, e := filepath.Abs(*root)
	if e != nil {
		return e
	}
	r := bufio.NewReaderSize(os.Stdin, 8192)
	pw, e := readPassword(r, "Password: ")
	if e != nil {
		return e
	}
	defer clear(pw)
	if cmd == "migrate-device" {
		if !*stopped || *source == "" || *latest == "" {
			return fmt.Errorf("migration requires --source --source-stopped --latest-registry")
		}
		report, e := migrateLegacyDevice(*source, dir, *latest, *name, *display, pw)
		if e != nil {
			return e
		}
		return printJSON(report)
	}
	if cmd == "migrate-root" {
		if !*stopped || *source == "" || *latest == "" {
			return fmt.Errorf("migration requires --source --source-stopped --latest-registry")
		}
		report, e := migrateLegacyAuthority(*source, dir, *latest, *name, *display, pw)
		if e != nil {
			return e
		}
		return printJSON(report)
	}
	if cmd == "migrate" {
		if !*stopped || *source == "" {
			return fmt.Errorf("migration requires --source and --source-stopped")
		}
		report, e := migrateLegacy(*source, dir, pw)
		if e != nil {
			return e
		}
		return printJSON(report)
	}
	if cmd == "register" || cmd == "register-account" || cmd == "register-join" || cmd == "register-root" {
		if term.IsTerminal(int(os.Stdin.Fd())) {
			confirm, e := readPassword(r, "Confirm password: ")
			if e != nil {
				return e
			}
			defer clear(confirm)
			if !bytes.Equal(pw, confirm) {
				return fmt.Errorf("password mismatch")
			}
		}
		var p accountProfile
		switch cmd {
		case "register-account":
			p, e = registerUnifiedProfile(dir, *name, *display, pw, time.Now())
		case "register-join":
			p, e = registerJoiningDevice(dir, *name, *display, *account, pw)
		case "register-root":
			p, e = registerProfileRole(dir, *name, *display, pw, true)
		default:
			p, e = registerProfile(dir, *name, *display, pw)
		}
		if e != nil {
			return e
		}
		return printJSON(p)
	}
	c, e := openChatProfile(dir, pw)
	clear(pw)
	if e != nil {
		return e
	}
	defer c.close()
	if strings.HasPrefix(cmd, "account-mail-") {
		switch cmd {
		case "account-mail-list":
			v, e := c.listAccountMailCards()
			if e != nil {
				return e
			}
			return printJSON(v)
		case "account-mail-card":
			p, e := peer.Decode(*other)
			if e != nil {
				return e
			}
			v, e := c.accountMailCard(p, mailboxes, time.Now())
			if e != nil {
				return e
			}
			return printJSON(v)
		case "account-mail-import":
			p, e := peer.Decode(*other)
			if e != nil {
				return e
			}
			f, e := os.Open(*file)
			if e != nil {
				return e
			}
			defer f.Close()
			var card accountMailCard
			if e = readJSONBounded(f, 8192, &card); e != nil {
				return e
			}
			if e = c.importAccountMailCard(p, card, time.Now()); e != nil {
				return e
			}
			return printJSON(true)
		}
	}
	if strings.HasPrefix(cmd, "account-") {
		v, e := c.accountCommand(cmd, *account, *other, *file, *ownFile)
		if e != nil {
			return e
		}
		return printJSON(v)
	}
	if strings.HasPrefix(cmd, "device-") {
		return c.deviceCommand(cmd, *account, *other, *label, *file)
	}
	if cmd == "id" {
		return printJSON(c.account)
	}
	if cmd == "files" {
		if mode, e := c.accountRoot(); e != nil {
			return e
		} else if mode != "" {
			v, e := c.accountFilesList()
			if e != nil {
				return e
			}
			return printJSON(v)
		}
		v, e := c.filesList()
		if e != nil {
			return e
		}
		return printJSON(v)
	}
	mode, e := c.accountRoot()
	if e != nil {
		return e
	}
	if cmd == "contacts" {
		if mode != "" {
			v, e := c.accountContacts()
			if e != nil {
				return e
			}
			return printJSON(v)
		}
		return printContacts(c)
	}
	if cmd == "run" {
		return runProfileNode(c, *listen, routes, mailboxes, relays, boots, cidrs, *nat, *auto, *fileRelay, *report)
	}
	id, e := peer.Decode(*other)
	if e != nil {
		return fmt.Errorf("valid --peer required")
	}
	if id == c.store.owner {
		return fmt.Errorf("self peer")
	}
	now := time.Now()
	if mode != "" {
		switch cmd {
		case "file-send":
			mid, e := c.queueAccountFile(id, *file, now)
			if e != nil {
				return e
			}
			fmt.Println("FILE_OFFERED", mid)
			return nil
		case "file-accept":
			mid, e := c.acceptAccountFile(id, *message, now)
			if e != nil {
				return e
			}
			fmt.Println("FILE_ACCEPTED", mid)
			return nil
		case "file-save":
			return c.saveAccountFile(id, *transfer, *file)
		case "file-cancel":
			return c.cancelAccountFile(id, *transfer)
		case "queue":
			b, e := readLine(r, 4096)
			if e != nil {
				return e
			}
			defer clear(b)
			mid, e := c.queueAccount(id, string(b), now)
			if e != nil {
				return e
			}
			fmt.Println("QUEUED", mid)
			return nil
		case "history":
			v, e := c.accountHistory(id, *limit, *offset)
			if e != nil {
				return e
			}
			return printJSON(v)
		case "block", "reopen":
			state := "blocked"
			if cmd == "reopen" {
				state = "reopened"
			}
			v, e := c.accountLocalPolicy(id, state, now)
			if e != nil {
				return e
			}
			return printJSON(v)
		default:
			return fmt.Errorf("operation unavailable in account mode")
		}
	}
	switch cmd {
	case "file-send":
		id, e := c.queueFile(id, *file, now)
		if e != nil {
			return e
		}
		fmt.Println("FILE_OFFERED", id)
		return nil
	case "file-accept":
		id, e := c.acceptFile(id, *message, now)
		if e != nil {
			return e
		}
		fmt.Println("FILE_ACCEPTED", id)
		return nil
	case "file-save":
		return c.saveFile(id, *transfer, *file)
	case "file-cancel":
		return c.cancelFile(id, *transfer)
	case "contact":
		raw, e := c.exportContact(id, now, mailboxes...)
		if e != nil {
			return e
		}
		_, e = fmt.Println(string(raw))
		return e
	case "add":
		if *file == "" {
			return fmt.Errorf("--file required")
		}
		fp, e := os.Open(*file)
		if e != nil {
			return e
		}
		defer fp.Close()
		raw, e := io.ReadAll(io.LimitReader(fp, 4097))
		if e != nil {
			return e
		}
		if e = c.importContact(id, raw, now); e != nil {
			return e
		}
		fmt.Println("CONTACT_ADDED", id)
		return nil
	case "queue":
		if term.IsTerminal(int(os.Stdin.Fd())) {
			fmt.Fprint(os.Stderr, "Message: ")
		}
		b, e := readLine(r, 4096)
		if e != nil {
			return e
		}
		defer clear(b)
		mid, e := c.queue(id, string(b), now)
		if e != nil {
			return e
		}
		fmt.Println("QUEUED", mid)
		return nil
	case "history":
		lines, e := c.history(id, *limit, *offset)
		if e != nil {
			return e
		}
		return printJSON(lines)
	case "status":
		status, e := c.store.queueStatus(id, now)
		if e != nil {
			return e
		}
		return printJSON(status)
	case "block", "reopen":
		state := "blocked"
		if cmd == "reopen" {
			state = "reopened"
		}
		rule, e := setRule(c.root, id, state, now)
		if e != nil {
			return e
		}
		return printJSON(rule)
	}
	return nil
}
func runProfileNode(c *chatProfile, listen string, routes, mailboxes, relays, boots, cidrs []string, nat, auto, fileRelay, report bool) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	r, e := c.startRuntime(ctx, networkConfig{Listen: listen, Connect: routes, Mailboxes: mailboxes, Relays: relays, NAT: nat, AutoSync: auto, FileRelay: fileRelay, Bootstrap: boots, DiscoverCIDRs: cidrs}, func(kind, address string) { fmt.Println(kind, address) }, func(p peer.ID, e error) { fmt.Fprintf(os.Stderr, "delivery retry peer=%s: %v\n", p, e) })
	if e != nil {
		return e
	}
	defer r.close()
	if !report {
		<-ctx.Done()
		return nil
	}
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	previous := ""
	for {
		raw, e := json.Marshal(r.state())
		if e != nil {
			return e
		}
		if string(raw) != previous {
			fmt.Println("NETWORK", string(raw))
			previous = string(raw)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
	}
}
