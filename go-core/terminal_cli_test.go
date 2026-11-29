package main

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"strings"
	"testing"
	"time"
)

func TestTerminalHelpAndExit(t *testing.T) {
	var out bytes.Buffer
	s := terminalSession{rpc: rpcSession{ctx: context.Background()}, dir: t.TempDir(), in: bufio.NewReader(strings.NewReader("/h\n/help\n/version\n/q\n")), out: &out, noUpdate: true}
	if err := s.loop(context.Background()); err != nil {
		t.Fatal(err)
	}
	if strings.Count(out.String(), terminalHelp) != 2 || !strings.Contains(out.String(), meshLetterCLIVersion) {
		t.Fatal(out.String())
	}
	s.in = bufio.NewReader(strings.NewReader(""))
	if err := s.loop(context.Background()); err != nil {
		t.Fatal(err)
	}
}
func TestTerminalReleaseCatalog(t *testing.T) {
	no, yes := false, true
	entries := []cliRelease{
		{"v0.1.0-alpha.10", &no, &yes},
		{"v0.1.0-alpha.2", &no, &yes},
		{"v9.0.0", &yes, &no},
		{"v9.0.0/invalid", &no, &no},
		{"v0.1.0", &no, &no},
	}
	v, err := newestCLIRelease(entries, "v0.1.0-alpha.3")
	if err != nil || v != "v0.1.0" {
		t.Fatal(v, err)
	}
	v, err = newestCLIRelease(entries[:2], "v0.1.0-alpha.3")
	if err != nil || v != "v0.1.0-alpha.10" {
		t.Fatal(v, err)
	}
	v, err = newestCLIRelease(entries[:2], "v0.1.0")
	if err != nil || v != "" {
		t.Fatal(v, err)
	}
}
func TestTerminalInputBounds(t *testing.T) {
	s := terminalSession{in: bufio.NewReaderSize(strings.NewReader(strings.Repeat("a", 200000)+"\n/help\n"), 131072)}
	if _, err := s.line(120000); err == nil {
		t.Fatal("long input accepted")
	}
	if v, err := s.line(120000); err != nil || v != "/help" {
		t.Fatal(v, err)
	}
}

type idleNoticeWriter struct{ seen chan struct{} }

func (w idleNoticeWriter) Write(b []byte) (int, error) {
	if bytes.Contains(b, []byte("fixture-update-notice")) {
		select {
		case w.seen <- struct{}{}:
		default:
		}
	}
	return len(b), nil
}
func TestTerminalIdleUpdateNotice(t *testing.T) {
	r, w := io.Pipe()
	defer r.Close()
	defer w.Close()
	notice := make(chan string, 1)
	seen := make(chan struct{}, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	s := terminalSession{in: bufio.NewReader(r), out: idleNoticeWriter{seen}, updateNotice: notice}
	done := make(chan string, 1)
	go func() {
		line, e := s.commandLine(ctx)
		if e != nil {
			done <- e.Error()
		} else {
			done <- line
		}
	}()
	notice <- "fixture-update-notice"
	select {
	case <-seen:
	case <-ctx.Done():
		t.Fatal("notice did not appear at idle prompt")
	}
	if _, e := io.WriteString(w, "/help\n"); e != nil {
		t.Fatal(e)
	}
	select {
	case line := <-done:
		if line != "/help" {
			t.Fatal(line)
		}
	case <-ctx.Done():
		t.Fatal("command not read")
	}
}
