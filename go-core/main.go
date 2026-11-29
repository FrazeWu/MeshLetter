package main

import (
	"context"
	"flag"
	"fmt"
	"os"
)

type stringsFlag []string

func (s *stringsFlag) String() string     { return fmt.Sprint([]string(*s)) }
func (s *stringsFlag) Set(v string) error { *s = append(*s, v); return nil }
func run() error {
	if len(os.Args) == 1 {
		return runTerminal(nil)
	}
	switch os.Args[1] {
	case "chat":
		return runTerminal(os.Args[2:])
	case "version", "--version", "-v":
		fmt.Println(meshLetterCLIVersion)
		return nil
	case "help", "--help", "-h", "/h", "/help":
		fmt.Println("MeshLetter " + meshLetterCLIVersion + "\nUsage: meshletter chat [--dir PATH] [--no-update]\n       meshletter account --help (account automation)\n       meshletter update | --version\n       meshletter relay | mailbox | discovery (explicit operator services)")
		fmt.Println(terminalHelp)
		return nil
	case "update":
		if len(os.Args) != 2 {
			return fmt.Errorf("usage: meshletter update")
		}
		tag, e := checkCLIRelease(context.Background(), meshLetterCLIVersion)
		fmt.Println(cliUpdateMessage(tag, e))
		return e
	case "rpc":
		if len(os.Args) == 2 {
			return runRPC()
		}
	case "account":
		return runProfile(os.Args[2:])
	case "relay":
		return runRelay(os.Args[2:])
	case "mailbox":
		return runMailbox(os.Args[2:])
	case "discovery":
		return runDiscovery(os.Args[2:])
	}
	return fmt.Errorf("unknown command %q; use meshletter --help", os.Args[1])
}
func main() {
	if e := run(); e != nil && e != flag.ErrHelp {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
