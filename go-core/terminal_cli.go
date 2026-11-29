package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const terminalHelp = `MeshLetter terminal commands (/h = /help)
ACCOUNT
  /register USERNAME DISPLAY NAME    Create account and first approved device
  /register-root USERNAME DISPLAY    Advanced: independent offline signing root
  /login                            Open existing local account
  /join ACCOUNT_ID USERNAME DEVICE   Create pending device for existing account
  /logout                           Close local session and network
  /id                               Account ID, device ID and authorization
  /devices                          Signed device roster
  /pair ACCOUNT_ID DEVICE NAME      Create device pairing request
  /my-card                          Share your account identity link
  /invite ACCOUNT_ID_OR_CARD        Create signed friend invitation and compact link
  /import CODE_OR_LINK              Verify and confirm signed invitation
  /import CARD                      Verify contact identity, then create targeted invitation
  /registry                         Export current signed device authorization
  /refresh                          Renew authorization, password confirmation
  /revoke DEVICE_ID                 Revoke another device, password confirmation
  /resync                           Reset account config synchronization
  /mail-card ACCOUNT_ID              Export signed mailbox card using saved routes
  /mail-import DEVICE_ID PATH        Import signed mailbox card from JSON file
CONVERSATIONS
  /contacts                         Contacts and authorization
  /conversations                    Recent activity and unread counts
  /use ACCOUNT_ID                   Select recipient; plain text sends to it
  /send TEXT                        Send a message (including slash-prefixed text)
  /history [LIMIT [OFFSET]]          Show selected conversation (newest first)
  /watch [SECONDS]                   Show history changes for 1..120 seconds
  /read                             Mark conversation read through last history snapshot
  /alias NAME                       Set local nickname (empty clears it)
  /pin | /unpin                     Change local conversation pin
  /mute | /unmute                   Silence selected contact desktop notifications
  /dnd [on|off]                     Local desktop do-not-disturb policy
  /notifications                    Show saved desktop notification preferences
  /block | /reopen                  Confirm selected contact policy change
FILES
  /files                            File transfers
  /file PATH                        Send file invitation (spaces allowed)
  /accept MESSAGE_ID                Accept received file invitation
  /save TRANSFER_ID PATH             Save verified file without overwrite
  /cancel TRANSFER_ID               Confirm cancellation
  /purge TRANSFER_ID                Confirm local completed-payload cleanup
  /quota [MAX_BYTES TOTAL_BYTES COUNT]   Show or set local admission limits
NETWORK (auto-start only if explicitly enabled)
  /network                          Show saved config
  /network-lan                      Confirm, save and start private IPv4 LAN discovery
  /autostart [on|off]                Show or save login auto-connect policy
  /network-config JSON              Validate and save complete config
  /start                            Start node with saved config
  /stop                             Stop node
  /status                           Runtime diagnostics
UPDATES AND HELP
  /version                          Installed release version
  /update [on|off|status]            Check releases or change automatic checks
  /h | /help                        Show this help
  /q | /quit | /exit                 Logout and exit

Use full verified account/peer IDs, not a display name, for authorization.
The selected peer is cleared on logout. /import requires explicit fingerprint
confirmation; signing actions request your local password again. No passwords
in command arguments. Stored means encrypted staging, not delivered or read.
Commands operate on the chosen account. Pending devices cannot chat until
signed approval is imported.`

func terminalDefaultDir() (string, error) {
	home, e := os.UserHomeDir()
	if e != nil {
		return "", e
	}
	return filepath.Join(home, ".meshletter", "profiles", "default"), nil
}

func runTerminal(args []string) error {
	f := flag.NewFlagSet("meshletter chat", flag.ContinueOnError)
	def, e := terminalDefaultDir()
	if e != nil {
		return e
	}
	dir := f.String("dir", def, "local account directory (use --dir for another account)")
	noUpdate := f.Bool("no-update", false, "disable automatic release checks for this session")
	login := f.Bool("login", false, "prompt for the existing profile password immediately")
	f.Usage = func() { fmt.Fprintln(f.Output(), "Usage: meshletter chat [--dir PATH] [--no-update]\n\n"+terminalHelp) }
	if e = f.Parse(args); e != nil {
		return e
	}
	if f.NArg() != 0 {
		return fmt.Errorf("unexpected arguments; use chat --help")
	}
	root, e := filepath.Abs(*dir)
	if e != nil {
		return e
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() { <-ctx.Done(); _ = os.Stdin.Close() }()
	t := &terminalSession{rpc: rpcSession{ctx: ctx}, dir: root, defaultDir: root == def, in: bufio.NewReaderSize(os.Stdin, 131072), out: os.Stdout, noUpdate: *noUpdate}
	defer t.rpc.lock()
	if *login {
		if e = t.auth("unlock", "", "", ""); e != nil {
			return e
		}
	}
	return t.loop(ctx)
}

type terminalSession struct {
	rpc          rpcSession
	dir          string
	defaultDir   bool
	in           *bufio.Reader
	out          io.Writer
	selected     string
	observed     int64
	noUpdate     bool
	updateCancel context.CancelFunc
	updateNotice <-chan string
}

func (t *terminalSession) print(v any) error {
	enc := json.NewEncoder(t.out)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
func (t *terminalSession) line(max int) (string, error) {
	b, e := t.in.ReadSlice('\n')
	if e != nil && e != io.EOF {
		if e == bufio.ErrBufferFull {
			for e == bufio.ErrBufferFull {
				_, e = t.in.ReadSlice('\n')
			}
		}
		return "", fmt.Errorf("input too long or unreadable")
	}
	if len(b) == 0 && e == io.EOF {
		return "", io.EOF
	}
	b = bytes.TrimSuffix(bytes.TrimSuffix(b, []byte("\n")), []byte("\r"))
	if len(b) > max {
		return "", fmt.Errorf("input too long")
	}
	return string(b), nil
}
func (t *terminalSession) prompt(s string, max int) (string, error) {
	fmt.Fprint(t.out, s)
	return t.line(max)
}
func (t *terminalSession) confirm(s string) (bool, error) {
	v, e := t.prompt(s+" [type YES]: ", 32)
	return v == "YES", e
}
func (t *terminalSession) password(confirm bool) ([]byte, error) {
	// readPassword hides terminal input. Piped input is supported for tests
	// and automation; never expose passwords as command-line arguments.
	p, e := readPassword(t.in, "Password: ")
	if e != nil {
		return nil, e
	}
	if len(p) == 0 || len(p) > 512 {
		clear(p)
		return nil, fmt.Errorf("invalid password length")
	}
	if confirm {
		q, e := readPassword(t.in, "Confirm password: ")
		defer clear(q)
		if e != nil || !bytes.Equal(p, q) {
			clear(p)
			return nil, fmt.Errorf("password mismatch")
		}
	}
	return p, nil
}
func splitFirst(s string) (string, string) {
	s = strings.TrimSpace(s)
	if i := strings.IndexAny(s, " \t"); i >= 0 {
		return s[:i], strings.TrimSpace(s[i:])
	}
	return s, ""
}
func (t *terminalSession) call(r rpcRequest) error {
	v, e := t.rpc.dispatch(r)
	if e != nil {
		return e
	}
	return t.print(v)
}
func (t *terminalSession) auth(op, root, name, display string) error {
	if t.rpc.profile != nil {
		return fmt.Errorf("logout current account first")
	}
	if op != "unlock" && (name == "" || display == "") {
		return fmt.Errorf("username and display name required")
	}
	if op != "unlock" && t.defaultDir {
		if e := os.MkdirAll(filepath.Dir(t.dir), 0700); e != nil {
			return e
		}
	}
	if op == "unlock" {
		if _, e := os.Stat(filepath.Join(t.dir, "go-profile-v1")); os.IsNotExist(e) {
			return fmt.Errorf("no account in %q; use /register or choose --dir", t.dir)
		}
	}
	p, e := t.password(op != "unlock")
	if e != nil {
		return e
	}
	defer clear(p)
	v, e := t.rpc.dispatch(rpcRequest{Op: op, Dir: t.dir, Root: root, Name: name, Display: display, Password: string(p)})
	if e != nil {
		return e
	}
	t.selected = ""
	t.observed = 0
	if e = t.print(v); e != nil {
		return e
	}
	if e = t.call(rpcRequest{Op: "account_mode"}); e != nil {
		return e
	}
	// Failed automatic networking must not turn successful local login into
	// a failed login or destroy access to offline history.
	state, e := t.rpc.dispatch(rpcRequest{Op: "start_saved"})
	if e != nil {
		fmt.Fprintln(t.out, "Automatic connection paused:", strconv.Quote(e.Error()))
	} else if st, ok := state.(runtimeState); ok && st.Running {
		fmt.Fprintln(t.out, "Saved network started automatically.")
		return t.print(st)
	}
	return nil
}
func (t *terminalSession) signed(r rpcRequest, need bool) error {
	if need {
		p, e := t.password(false)
		if e != nil {
			return e
		}
		defer clear(p)
		r.Password = string(p)
	}
	v, e := t.rpc.dispatch(r)
	if e != nil {
		return e
	}
	if code, ok := v.(string); ok {
		fmt.Fprintln(t.out, code)
		if strings.HasPrefix(code, invitePrefix) {
			if link, e := encodeInviteLink(code); e == nil {
				fmt.Fprintln(t.out, link)
			}
		}
		return nil
	}
	if e = t.print(v); e != nil {
		return e
	}
	if result, ok := v.(inviteResult); ok && result.Code != "" {
		if link, e := encodeInviteLink(result.Code); e == nil {
			fmt.Fprintln(t.out, link)
		}
	}
	return nil
}
func (t *terminalSession) requirePeer() (string, error) {
	if t.selected == "" {
		return "", fmt.Errorf("select a verified contact with /use ACCOUNT_ID first")
	}
	return t.selected, nil
}
func (t *terminalSession) history(limit, offset int) ([]chatLine, error) {
	p, e := t.requirePeer()
	if e != nil {
		return nil, e
	}
	// Record the watermark before reading messages. Only an explicit /read
	// marks the selected conversation, never an unobserved future row.
	var boundary int64
	if offset == 0 {
		v, e := t.rpc.dispatch(rpcRequest{Op: "conversation_index"})
		if e != nil {
			return nil, e
		}
		for _, r := range v.([]conversationIndexRow) {
			if r.Peer == p {
				boundary = r.LastRow
			}
		}
	}
	v, e := t.rpc.dispatch(rpcRequest{Op: "history", Peer: p, Limit: limit, Offset: offset})
	if e != nil {
		return nil, e
	}
	if offset == 0 {
		t.observed = boundary
	}
	return v.([]chatLine), nil
}
func (t *terminalSession) watch(ctx context.Context, seconds int) error {
	if seconds < 1 || seconds > 120 {
		return fmt.Errorf("watch duration must be 1..120 seconds")
	}
	var prev string
	deadline := time.NewTimer(time.Duration(seconds) * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		rows, e := t.history(100, 0)
		if e != nil {
			return e
		}
		raw, e := json.Marshal(rows)
		if e != nil {
			return e
		}
		if string(raw) != prev {
			if e = t.print(rows); e != nil {
				return e
			}
			prev = string(raw)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-deadline.C:
			return nil
		case <-tick.C:
		}
	}
}
func (t *terminalSession) execute(ctx context.Context, line string) (bool, error) {
	if strings.TrimSpace(line) == "" {
		return false, nil
	}
	if !strings.HasPrefix(line, "/") {
		if t.rpc.profile == nil {
			return false, fmt.Errorf("use /login or /register first")
		}
		p, e := t.requirePeer()
		if e != nil {
			return false, e
		}
		return false, t.call(rpcRequest{Op: "queue", Peer: p, Text: line})
	}
	cmd, arg := splitFirst(line)
	switch cmd {
	case "/h", "/help":
		fmt.Fprintln(t.out, terminalHelp)
		return false, nil
	case "/q", "/quit", "/exit":
		return true, nil
	case "/version":
		fmt.Fprintln(t.out, meshLetterCLIVersion)
		return false, nil
	case "/update":
		return false, t.updateCommand(ctx, arg)
	case "/register", "/register-root":
		n, d := splitFirst(arg)
		op := "register_account"
		if cmd == "/register-root" {
			op = "register_root"
		}
		return false, t.auth(op, "", n, d)
	case "/join":
		root, rest := splitFirst(arg)
		n, d := splitFirst(rest)
		if root == "" {
			return false, fmt.Errorf("account ID required")
		}
		id, e := contactTarget(root)
		if e != nil {
			return false, e
		}
		return false, t.auth("register_join", id.String(), n, d)
	case "/login":
		return false, t.auth("unlock", "", "", "")
	case "/logout":
		t.rpc.lock()
		t.selected = ""
		t.observed = 0
		fmt.Fprintln(t.out, "Logged out.")
		return false, nil
	}
	c := t.rpc.profile
	if c == nil {
		return false, fmt.Errorf("use /login or /register first; /help lists commands")
	}
	switch cmd {
	case "/id":
		if e := t.call(rpcRequest{Op: "account"}); e != nil {
			return false, e
		}
		return false, t.call(rpcRequest{Op: "account_mode"})
	case "/my-card":
		card, e := c.contactLink()
		if e != nil {
			return false, e
		}
		fmt.Fprintln(t.out, card)
		return false, nil
	case "/notifications":
		return false, t.call(rpcRequest{Op: "notification_settings"})
	case "/dnd":
		prefs, e := c.notificationSettings(nil)
		if e != nil {
			return false, e
		}
		if arg == "" {
			fmt.Fprintln(t.out, "Desktop do not disturb:", prefs.DND)
			return false, nil
		}
		if arg != "on" && arg != "off" {
			return false, fmt.Errorf("usage: /dnd [on|off]")
		}
		prefs.DND = arg == "on"
		return false, t.call(rpcRequest{Op: "notification_settings", Notifications: &prefs})
	case "/devices":
		return false, t.call(rpcRequest{Op: "device_overview"})
	case "/pair":
		root, label := splitFirst(arg)
		return false, t.signed(rpcRequest{Op: "invite_create", Text: "pair", Peer: root, Name: label}, false)
	case "/invite":
		root, e := c.accountRoot()
		if e != nil {
			return false, e
		}
		if root == "" && !c.authorityOnly() {
			return false, fmt.Errorf("approved account or signing root required")
		}
		target, e := c.previewContactTarget(arg)
		if e != nil {
			return false, e
		}
		if strings.HasPrefix(strings.TrimSpace(arg), contactLinkPrefix) {
			ok, e := t.confirm("Verify the full account ID via a trusted channel: " + target)
			if e != nil || !ok {
				return false, e
			}
		}
		kind := "friend"
		cfg, e := c.loadNetwork()
		if e != nil {
			return false, e
		}
		return false, t.signed(rpcRequest{Op: "invite_create", Text: kind, Peer: target, Network: cfg}, c.hasManagedAuthority() && kind == "friend")
	case "/registry":
		return false, t.signed(rpcRequest{Op: "invite_create", Text: "registry"}, c.hasManagedAuthority())
	case "/import":
		code := arg
		var e error
		if code == "" {
			code, e = t.prompt("Paste invitation link, code or contact card: ", 120000)
			if e != nil {
				return false, e
			}
		}
		if strings.HasPrefix(strings.TrimSpace(code), contactLinkPrefix) {
			return t.execute(ctx, "/invite "+strings.TrimSpace(code))
		}
		v, e := t.rpc.dispatch(rpcRequest{Op: "invite_preview", Contact: code})
		if e != nil {
			return false, e
		}
		p := v.(invitePreview)
		if e = t.print(p); e != nil {
			return false, e
		}
		ok, e := t.confirm("Verify the full Peer ID with your trusted contact and approve")
		if e != nil || !ok {
			return false, e
		}
		return false, t.signed(rpcRequest{Op: "invite_apply", Contact: code, Peer: p.Peer, Text: p.Digest}, c.hasManagedAuthority() && (p.Kind == "friend" || p.Kind == "pair"))
	case "/refresh":
		if c.hasManagedAuthority() {
			return false, t.signed(rpcRequest{Op: "managed_refresh"}, true)
		}
		if e := t.call(rpcRequest{Op: "device_refresh"}); e != nil {
			return false, e
		}
		return false, t.signed(rpcRequest{Op: "invite_create", Text: "registry"}, false)
	case "/revoke":
		ok, e := t.confirm("Revoke device " + strconv.Quote(arg))
		if e != nil || !ok {
			return false, e
		}
		if c.hasManagedAuthority() {
			return false, t.signed(rpcRequest{Op: "managed_revoke", Peer: arg}, true)
		}
		if e := t.call(rpcRequest{Op: "device_revoke", Peer: arg}); e != nil {
			return false, e
		}
		return false, t.signed(rpcRequest{Op: "invite_create", Text: "registry"}, false)
	case "/resync":
		return false, t.call(rpcRequest{Op: "account_resync"})
	case "/mail-card":
		cfg, e := c.loadNetwork()
		if e != nil {
			return false, e
		}
		return false, t.call(rpcRequest{Op: "account_mail_card", Peer: arg, Network: cfg})
	case "/mail-import":
		device, path := splitFirst(arg)
		f, e := os.Open(path)
		if e != nil {
			return false, e
		}
		defer f.Close()
		raw, e := io.ReadAll(io.LimitReader(f, 8193))
		if e != nil {
			return false, e
		}
		if len(raw) > 8192 {
			return false, fmt.Errorf("mail card too large")
		}
		return false, t.call(rpcRequest{Op: "account_mail_import", Peer: device, Contact: string(raw)})
	case "/contacts":
		return false, t.call(rpcRequest{Op: "contacts"})
	case "/conversations":
		return false, t.call(rpcRequest{Op: "conversation_index"})
	case "/use":
		v, e := t.rpc.dispatch(rpcRequest{Op: "contacts"})
		if e != nil {
			return false, e
		}
		for _, p := range v.([]contactSummary) {
			if p.Peer == arg {
				t.selected = arg
				t.observed = 0
				fmt.Fprintln(t.out, "Selected", arg)
				return false, nil
			}
		}
		return false, fmt.Errorf("contact not found; import a verified invitation first")
	case "/network":
		return false, t.call(rpcRequest{Op: "network_load"})
	case "/autostart":
		cfg, e := c.loadNetwork()
		if e != nil {
			return false, e
		}
		if arg == "" {
			fmt.Fprintln(t.out, "Login auto-start:", cfg.AutoStart)
			return false, nil
		}
		if arg != "on" && arg != "off" {
			return false, fmt.Errorf("usage: /autostart [on|off]")
		}
		if arg == "on" {
			ok, e := t.confirm("Automatically start the saved network on login (including its configured listeners and trusted services)")
			if e != nil || !ok {
				return false, e
			}
		}
		cfg.AutoStart = arg == "on"
		return false, t.call(rpcRequest{Op: "network_save", Network: cfg})
	case "/network-lan":
		if t.rpc.runtime != nil {
			return false, fmt.Errorf("stop networking first")
		}
		ok, e := t.confirm("Replace saved routes with LAN-only discovery; broadcast device ID and private addresses on selected LANs, auto-start after login")
		if e != nil || !ok {
			return false, e
		}
		prior, e := c.loadNetwork()
		if e != nil {
			return false, e
		}
		cfg := networkConfig{Listen: lanListen, LANDiscovery: true, AutoStart: true, FileRelay: prior.FileRelay}
		if _, e = t.rpc.dispatch(rpcRequest{Op: "network_save", Network: cfg}); e != nil {
			return false, e
		}
		return false, t.call(rpcRequest{Op: "start", Network: cfg})
	case "/network-config":
		if t.rpc.runtime != nil {
			return false, fmt.Errorf("stop networking before changing configuration")
		}
		var cfg networkConfig
		if e := readJSONBounded(strings.NewReader(arg), 100000, &cfg); e != nil {
			return false, e
		}
		return false, t.call(rpcRequest{Op: "network_save", Network: cfg})
	case "/start":
		v, e := t.rpc.dispatch(rpcRequest{Op: "network_load"})
		if e != nil {
			return false, e
		}
		return false, t.call(rpcRequest{Op: "start", Network: v.(networkConfig)})
	case "/stop":
		return false, t.call(rpcRequest{Op: "stop"})
	case "/status":
		return false, t.call(rpcRequest{Op: "runtime"})
	case "/files":
		return false, t.call(rpcRequest{Op: "files"})
	case "/quota":
		var limits *localFileLimits
		if arg != "" {
			f := strings.Fields(arg)
			if len(f) != 3 {
				return false, fmt.Errorf("usage: /quota MAX_BYTES TOTAL_BYTES COUNT")
			}
			a, e := strconv.ParseInt(f[0], 10, 64)
			if e != nil {
				return false, e
			}
			b, e := strconv.ParseInt(f[1], 10, 64)
			if e != nil {
				return false, e
			}
			n, e := strconv.Atoi(f[2])
			if e != nil {
				return false, e
			}
			limits = &localFileLimits{a, b, n}
		}
		return false, t.call(rpcRequest{Op: "file_settings", Limits: limits})
	}
	p, e := t.requirePeer()
	if e != nil {
		return false, e
	}
	switch cmd {
	case "/send":
		return false, t.call(rpcRequest{Op: "queue", Peer: p, Text: arg})
	case "/history":
		n, offset := 30, 0
		f := strings.Fields(arg)
		if len(f) > 2 {
			return false, fmt.Errorf("usage: /history [LIMIT [OFFSET]]")
		}
		if len(f) > 0 {
			n, e = strconv.Atoi(f[0])
			if e != nil {
				return false, e
			}
		}
		if len(f) > 1 {
			offset, e = strconv.Atoi(f[1])
			if e != nil {
				return false, e
			}
		}
		rows, e := t.history(n, offset)
		if e != nil {
			return false, e
		}
		return false, t.print(rows)
	case "/watch":
		n := 30
		if arg != "" {
			n, e = strconv.Atoi(arg)
			if e != nil {
				return false, e
			}
		}
		return false, t.watch(ctx, n)
	case "/read":
		if t.observed <= 0 {
			return false, fmt.Errorf("show history first with /history")
		}
		return false, t.call(rpcRequest{Op: "conversation_read", Peer: p, Watermark: t.observed})
	case "/mute", "/unmute":
		prefs, e := c.notificationSettings(nil)
		if e != nil {
			return false, e
		}
		if cmd == "/mute" {
			prefs.Muted[p] = true
		} else {
			delete(prefs.Muted, p)
		}
		return false, t.call(rpcRequest{Op: "notification_settings", Notifications: &prefs})
	case "/alias", "/pin", "/unpin":
		v, e := t.rpc.dispatch(rpcRequest{Op: "conversation_presentation"})
		if e != nil {
			return false, e
		}
		next := v.(map[string]conversationPresentation)[p]
		if cmd == "/alias" {
			next.Alias = arg
		} else {
			next.Pinned = cmd == "/pin"
		}
		return false, t.call(rpcRequest{Op: "conversation_present", Peer: p, Presentation: &next})
	case "/block", "/reopen", "/cancel", "/purge":
		ok, e := t.confirm(cmd + " " + strconv.Quote(p) + " " + strconv.Quote(arg))
		if e != nil || !ok {
			return false, e
		}
		op := strings.TrimPrefix(cmd, "/")
		if op == "cancel" {
			op = "file_cancel"
		} else if op == "purge" {
			op = "file_purge"
		}
		return false, t.call(rpcRequest{Op: op, Peer: p, Transfer: arg})
	case "/file":
		return false, t.call(rpcRequest{Op: "file_send", Peer: p, Path: arg})
	case "/accept":
		return false, t.call(rpcRequest{Op: "file_accept", Peer: p, Message: arg})
	case "/save":
		id, path := splitFirst(arg)
		return false, t.call(rpcRequest{Op: "file_save", Peer: p, Transfer: id, Path: path})
	default:
		return false, fmt.Errorf("unknown command %q; /h or /help", cmd)
	}
}

// Read the main command prompt while allowing a confirmed release notice
// to appear even when the user has not entered a command. Sub-prompts,
// particularly password entry, remain exclusively synchronous.
func (t *terminalSession) commandLine(ctx context.Context) (string, error) {
	type result struct {
		line string
		err  error
	}
	done := make(chan result, 1)
	go func() { line, e := t.line(120000); done <- result{line, e} }()
	for {
		select {
		case r := <-done:
			return r.line, r.err
		case <-ctx.Done():
			return "", ctx.Err()
		case notice := <-t.updateNotice:
			fmt.Fprintln(t.out, "\n"+notice)
			fmt.Fprint(t.out, "> ")
		}
	}
}
func (t *terminalSession) loop(ctx context.Context) error {
	fmt.Fprintf(t.out, "MeshLetter %s | profile: %q\nType /h or /help. Use /register USERNAME DISPLAY NAME or /login.\n", meshLetterCLIVersion, t.dir)
	t.startUpdateChecks(ctx)
	defer t.stopUpdateChecks()
	for {
		if ctx.Err() != nil {
			return nil
		}
		select {
		case notice := <-t.updateNotice:
			fmt.Fprintln(t.out, notice)
		default:
		}
		fmt.Fprint(t.out, "> ")
		line, e := t.commandLine(ctx)
		if e == io.EOF || ctx.Err() != nil {
			return nil
		}
		if e != nil {
			fmt.Fprintf(t.out, "Error: %q\n", e.Error())
			continue
		}
		quit, e := t.execute(ctx, line)
		if e != nil {
			fmt.Fprintf(t.out, "Error: %q\n", e.Error())
		}
		if quit {
			return nil
		}
	}
}
