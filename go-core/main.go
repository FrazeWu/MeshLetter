package main

import (
	"context"
	"flag"
	"fmt"
	"github.com/libp2p/go-libp2p/core/peer"
	"os"
	"os/signal"
	"time"
)

type stringsFlag []string

func (s *stringsFlag) String() string     { return fmt.Sprint([]string(*s)) }
func (s *stringsFlag) Set(v string) error { *s = append(*s, v); return nil }
func run() error {
	if len(os.Args) == 1 {
		return runTerminal(nil)
	}
	switch os.Args[1] {
	case "chat", "terminal":
		return runTerminal(os.Args[2:])
	case "version", "--version", "-v":
		fmt.Println(meshLetterCLIVersion)
		return nil
	case "help", "--help", "-h", "/h", "/help":
		fmt.Println("MeshLetter " + meshLetterCLIVersion + "\nUsage: meshletter chat [--dir PATH] [--no-update]\n       meshletter profile --help (advanced/legacy CLI)\n       meshletter update | --version\n       meshletter relay | mailbox | discovery (explicit operator services)")
		fmt.Println(terminalHelp)
		return nil
	case "update":
		if len(os.Args) != 2 {
			return fmt.Errorf("usage: meshletter update")
		}
		tag, e := checkCLIRelease(context.Background(), meshLetterCLIVersion)
		fmt.Println(cliUpdateMessage(tag, e))
		return e
	}

	if len(os.Args) > 1 && os.Args[1] == "discovery" {
		return runDiscovery(os.Args[2:])
	}
	if len(os.Args) == 2 && os.Args[1] == "rpc" {
		return runRPC()
	}
	if len(os.Args) > 1 && os.Args[1] == "relay" {
		return runRelay(os.Args[2:])
	}
	if len(os.Args) > 1 && os.Args[1] == "mailbox" {
		return runMailbox(os.Args[2:])
	}
	if len(os.Args) > 1 && os.Args[1] == "profile" {
		return runProfile(os.Args[2:])
	}
	fs := flag.NewFlagSet("p2pchat-go", flag.ContinueOnError)
	path := fs.String("identity", ".p2pchat-go/identity.key", "identity file")
	if e := fs.Parse(os.Args[1:]); e != nil {
		return e
	}
	args := fs.Args()
	if len(args) == 0 {
		return fmt.Errorf("commands: id, serve, send")
	}
	k, e := loadIdentity(*path)
	if e != nil {
		return e
	}
	id, e := peer.IDFromPrivateKey(k)
	if e != nil {
		return e
	}
	switch args[0] {
	case "id":
		if len(args) != 1 {
			return fmt.Errorf("unexpected arguments")
		}
		fmt.Println(id)
		return nil
	case "serve":
		f := flag.NewFlagSet("serve", flag.ContinueOnError)
		listen := f.String("listen", "/ip4/127.0.0.1/tcp/0", "listen address")
		var allow stringsFlag
		f.Var(&allow, "allow", "trusted peer")
		if e = f.Parse(args[1:]); e != nil {
			return e
		}
		if len(allow) == 0 || f.NArg() != 0 {
			return fmt.Errorf("trusted --allow required")
		}
		allowed := map[peer.ID]bool{}
		for _, s := range allow {
			p, e := peer.Decode(s)
			if e != nil {
				return e
			}
			allowed[p] = true
		}
		h, e := newHost(k, *listen)
		if e != nil {
			return e
		}
		defer h.Close()
		serveDirect(h, allowed, func(p peer.ID, m message) { fmt.Printf("RECEIVED peer=%s text=%q\n", p, m.Text) })
		for _, a := range h.Addrs() {
			fmt.Printf("LISTEN %s/p2p/%s\n", a, id)
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
		defer stop()
		<-ctx.Done()
		return nil
	case "send":
		f := flag.NewFlagSet("send", flag.ContinueOnError)
		addr := f.String("to", "", "target multiaddr")
		var texts stringsFlag
		f.Var(&texts, "text", "message")
		if e = f.Parse(args[1:]); e != nil {
			return e
		}
		if *addr == "" || len(texts) == 0 || len(texts) > 100 || f.NArg() != 0 {
			return fmt.Errorf("--to and 1..100 --text required")
		}
		h, e := newHost(k, "/ip4/127.0.0.1/tcp/0")
		if e != nil {
			return e
		}
		defer h.Close()
		for _, t := range texts {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			e = sendDirect(ctx, h, *addr, t)
			cancel()
			if e != nil {
				return e
			}
		}
		return nil
	default:
		return fmt.Errorf("unknown command %q", args[0])
	}
}
func main() {
	if e := run(); e != nil && e != flag.ErrHelp {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
