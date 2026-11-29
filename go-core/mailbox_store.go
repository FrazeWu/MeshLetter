package main

import (
	"database/sql"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	ma "github.com/multiformats/go-multiaddr"
)

// Literal IPv4/IPv6 TCP or QUIC-v1 operator routes only. No DNS,
// nested circuits, unspecified addresses or peer-provided auto-dial routes.
func mailboxScope(a ma.Multiaddr) bool {
	p := a.Protocols()
	if len(p) < 3 || (p[0].Code != ma.P_IP4 && p[0].Code != ma.P_IP6) {
		return false
	}
	tcp := len(p) == 3 && p[1].Code == ma.P_TCP && p[2].Code == ma.P_P2P
	quic := len(p) == 4 && p[1].Code == ma.P_UDP && p[2].Code == ma.P_QUIC_V1 && p[3].Code == ma.P_P2P
	if !tcp && !quic {
		return false
	}
	addr, e := peer.AddrInfoFromP2pAddr(a)
	if e != nil || len(addr.Addrs) != 1 {
		return false
	}
	ipstr, e := a.ValueForProtocol(p[0].Code)
	if e != nil {
		return false
	}
	ip := net.ParseIP(ipstr)
	port, e := a.ValueForProtocol(p[1].Code)
	return ip != nil && !ip.IsUnspecified() && !ip.IsMulticast() && !ip.IsLinkLocalUnicast() && !ip.Equal(net.IPv4bcast) && e == nil && port != "0"
}

type mailboxStore struct {
	db                                  *sql.DB
	owner                               peer.ID
	fileGlobalBytes, fileRecipientBytes int64
}

func openMailbox(root string, owner peer.ID) (*mailboxStore, error) {
	if owner.Validate() != nil {
		return nil, fmt.Errorf("invalid mailbox ID")
	}
	st, e := os.Lstat(root)
	if e != nil {
		return nil, e
	}
	if !st.IsDir() || st.Mode().Perm()&0077 != 0 {
		return nil, fmt.Errorf("unsafe mailbox root")
	}
	path := filepath.Join(root, "mailbox-v1.db")
	st, e = os.Lstat(path)
	if e == nil && (!st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0) {
		return nil, fmt.Errorf("unsafe mailbox DB")
	}
	if e != nil && !os.IsNotExist(e) {
		return nil, e
	}
	f, e := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		return nil, e
	}
	if e = f.Close(); e != nil {
		return nil, e
	}
	u := url.URL{Scheme: "file", Path: path, RawQuery: "_pragma=busy_timeout(3000)&_pragma=journal_mode(DELETE)&_pragma=synchronous(FULL)&_txlock=immediate"}
	db, e := sql.Open("sqlite", u.String())
	if e != nil {
		return nil, e
	}
	ok := false
	defer func() {
		if !ok {
			db.Close()
		}
	}()
	tx, e := db.Begin()
	if e != nil {
		return nil, e
	}
	defer tx.Rollback()
	if _, e = tx.Exec("CREATE TABLE IF NOT EXISTS mailbox_meta(singleton INTEGER PRIMARY KEY CHECK(singleton=1),owner TEXT NOT NULL);"); e != nil {
		return nil, e
	}
	if _, e = tx.Exec("INSERT OR IGNORE INTO mailbox_meta VALUES(1,?)", owner.String()); e != nil {
		return nil, e
	}
	var bound string
	if e = tx.QueryRow("SELECT owner FROM mailbox_meta WHERE singleton=1").Scan(&bound); e != nil {
		return nil, e
	}
	if bound != owner.String() {
		return nil, fmt.Errorf("mailbox identity mismatch")
	}
	if e = tx.Commit(); e != nil {
		return nil, e
	}
	ok = true
	return &mailboxStore{db: db, owner: owner, fileGlobalBytes: 256 * 1048576, fileRecipientBytes: 64 * 1048576}, nil
}
func (s *mailboxStore) prune(now time.Time) error {
	if e := s.initAccountMail(); e != nil {
		return e
	}
	if e := s.initFileReplicas(); e != nil {
		return e
	}
	tx, e := s.db.Begin()
	if e != nil {
		return e
	}
	defer tx.Rollback()
	if _, e = tx.Exec("DELETE FROM account_mail WHERE expires<=?", now.UnixMilli()); e != nil {
		return e
	}
	if _, e = tx.Exec("DELETE FROM account_directory_cards WHERE expires<=?", now.UnixMilli()); e != nil {
		return e
	}
	if e = pruneFileSpool(tx, now); e != nil {
		return e
	}
	return tx.Commit()
}

type mailboxItem struct {
	Seq    int64  `json:"seq"`
	Packet []byte `json:"packet"`
}
