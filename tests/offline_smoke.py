"""Offline recipient, two independent persisted replicas, recovery and dedup."""
import pathlib
import re
import sqlite3
import subprocess
import tempfile
from dht_smoke import BIN, run, wait_for, stop, read_log

def main():
    with tempfile.TemporaryDirectory(prefix="p2pchat-offline-") as tmp:
        root=pathlib.Path(tmp)
        keys={n:root/f"{n}.key" for n in ("alice","bob","mail1","mail2","stranger")}
        ids={n:run(k,"id").stdout.strip() for n,k in keys.items()}
        dbs={n:root/f"{n}.db" for n in ("mail1","mail2","outbox","inbox","lost_receipt")}
        contact=root/"bob.contact"
        secret=root/"bob-encryption.key"
        procs=[]
        def cli(name,*args,check=True,text=None):
            r=subprocess.run([BIN,"--identity",str(keys[name]),*map(str,args)],input=text,text=True,
                             capture_output=True,timeout=40,check=check)
            return r
        def start(name,listen="/ip4/127.0.0.1/tcp/0"):
            log=root/f"{name}-{len(procs)}.log"
            with log.open("w") as f:
                proc=subprocess.Popen([BIN,"--identity",str(keys[name]),"mailbox-serve","--listen",listen,
                    "--db",str(dbs[name]),"--recipient",ids["bob"],"--allow",ids["alice"]],
                    stdout=f,stderr=subprocess.STDOUT)
            procs.append(proc)
            c=wait_for(proc,log,lambda s:"MAILBOX_LISTEN " in s)
            addr=next(l.split(" ",1)[1] for l in c.splitlines() if l.startswith("MAILBOX_LISTEN "))
            return proc,log,addr
        def prepare(message,ttl=3600):
            r=cli("alice","offline-prepare","--peer",ids["bob"],"--contact",contact,
                  "--db",dbs["outbox"],"--ttl-seconds",ttl,text=message)
            return re.search(r"OUTBOX_PREPARED id=([\w-]+)",r.stdout).group(1)
        def push(id,check=True,db=None):
            return cli("alice","offline-push","--db",db or dbs["outbox"],"--id",id,check=check)
        def fetch(check=True,secret_path=secret):
            return cli("bob","offline-fetch","--contact",contact,"--secret",secret_path,"--db",dbs["inbox"],check=check)
        def count(name,sql):
            with sqlite3.connect(dbs[name]) as db: return db.execute(sql).fetchone()[0]
        def pending(name): return count(name,"select count(*) from mailbox where packet is not null")
        try:
            m1,l1,a1=start("mail1")
            m2,l2,a2=start("mail2")
            cli("bob","contact-create","--secret",secret,"--output",contact,"--mailbox",a1,"--mailbox",a2,"--allow",ids["alice"],"--ttl-seconds",3600)
            assert secret.stat().st_mode&0o077==0 and contact.stat().st_mode&0o077==0
            # No Bob daemon exists after contact creation.
            stop(m2)
            marker="offline-plaintext-test-unique-82d5"
            first=prepare(marker)
            # Simulate loss of local storage receipts using a copy BEFORE first push.
            with sqlite3.connect(dbs["outbox"]) as source, sqlite3.connect(dbs["lost_receipt"]) as dest:
                source.backup(dest)
            dbs["lost_receipt"].chmod(0o600)
            r=push(first,check=False)
            assert r.returncode!=0 and "STORAGE_RECEIPTS 1/2" in r.stdout,r
            assert pending("mail1")==1 and pending("mail2")==0
            assert marker.encode() not in dbs["mail1"].read_bytes()
            assert marker.encode() not in dbs["outbox"].read_bytes()
            print("PASS recipient offline; partial storage recorded, plaintext absent",flush=True)
            stop(m1)
            # Abruptly stopped servers, same identities, same SQLite paths.
            m1,l1,restart1=start("mail1",a1.rsplit("/p2p/",1)[0])
            m2,l2,restart2=start("mail2",a2.rsplit("/p2p/",1)[0])
            assert restart1==a1 and restart2==a2
            assert pending("mail1")==1
            r=push(first)
            assert "REPLICA_ALREADY_RECORDED" in r.stdout and "STORAGE_RECEIPTS 2/2" in r.stdout,r
            assert pending("mail2")==1
            with sqlite3.connect(dbs["mail1"]) as x,sqlite3.connect(dbs["mail2"]) as y:
                assert x.execute("select packet from mailbox").fetchone()==y.execute("select packet from mailbox").fetchone()
            print("PASS mailbox restart, retry same ID, identical ciphertext on both replicas",flush=True)
            # Fill > one page, while Bob remains offline.
            messages=[(first,marker)]
            for i in range(9):
                msg=f"offline-page-message-{i}"
                id=prepare(msg)
                assert "STORAGE_RECEIPTS 2/2" in push(id).stdout
                messages.append((id,msg))
            assert pending("mail1")==10 and pending("mail2")==10
            # Wrong key must not acknowledge, even with the correct peer identity.
            wrong=root/"wrong-encryption.key"
            cli("bob","contact-create","--secret",wrong,"--output",root/"wrong.contact",
                "--mailbox",a1,"--mailbox",a2,"--allow",ids["alice"])
            bad=fetch(check=False,secret_path=wrong)
            assert bad.returncode!=0 and pending("mail1")==10 and pending("mail2")==10
            print("PASS wrong decryption key leaves all messages unacknowledged",flush=True)
            # First sync with primary down. All messages recover from second.
            stop(m1)
            r=fetch(check=False)
            assert r.returncode!=0 and "replicas=1/2 new=10 duplicates=0" in r.stdout,r
            assert count("inbox","select count(*) from inbox")==10 and pending("mail2")==0
            assert marker.encode() not in dbs["inbox"].read_bytes()
            for id,msg in messages:
                read=cli("bob","offline-read","--secret",secret,"--db",dbs["inbox"],"--sender",ids["alice"],"--id",id)
                assert read.stdout.rstrip("\n")==msg
            print("PASS offline recipient returns, 10/10 messages recovered via surviving replica (paged)",flush=True)
            m1,l1,restart1=start("mail1",a1.rsplit("/p2p/",1)[0])
            r=fetch()
            assert "replicas=2/2 new=0 duplicates=10" in r.stdout,r
            assert pending("mail1")==0 and pending("mail2")==0 and count("inbox","select count(*) from inbox")==10
            print("PASS reappearing replica deduplicated across independent receiver invocations",flush=True)
            r=push(first,db=dbs["lost_receipt"])
            assert r.stdout.count("state=already-acked")==2 and pending("mail1")==0 and pending("mail2")==0,r
            print("PASS lost sender receipts cannot recreate acknowledged message (tombstones)",flush=True)
            assert "replicas=2/2 new=0 duplicates=0" in fetch().stdout
            # Unauthorized sender and recipient identity mismatch.
            bad=cli("stranger","offline-prepare","--peer",ids["bob"],"--contact",contact,"--db",root/"bad.db",text="rejected",check=False)
            assert bad.returncode!=0
            bad=cli("alice","offline-fetch","--contact",contact,"--secret",secret,"--db",root/"wrong-inbox.db",check=False)
            assert bad.returncode!=0
            # Encrypted history remains readable after expiry; expired outbox cannot send.
            exp=prepare("expires-quickly",ttl=1)
            import time
            time.sleep(1.2)
            bad=push(exp,check=False)
            assert bad.returncode!=0 and "Expired" in bad.stderr,bad
            print("PASS unauthorized identity and expired envelopes rejected",flush=True)
            assert all(marker not in read_log(p) for p in root.glob("*.log"))
        finally:
            for proc in reversed(procs):stop(proc)
if __name__=="__main__":main()
