package main

import (
	"bufio"
	"bytes"
	"context"
	"strings"
	"testing"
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
