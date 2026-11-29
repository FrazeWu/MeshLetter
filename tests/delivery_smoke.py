"""Unified sealed delivery: direct, relay, offline fallback, receipt and stable ID."""
import json
import pathlib
import re
import sqlite3
import subprocess
import tempfile
import time
from dht_smoke import BIN, run, wait_for, stop, read_log

def main():
    with tempfile.TemporaryDirectory(prefix="p2pchat-delivery-") as tmp:
        root=pathlib.Path(tmp)
        names=("alice","bob","boot","relay","mail1","mail2")
        keys={n:root/f"{n}.key" for n in names}
        ids={n:run(k,"id").stdout.strip() for n,k in keys.items()}
        procs=[]
        contact=root/"bob.contact"
        secret=root/"bob-encryption.key"
        outbox=root/"outbox.db"
        lost=root/"lost.db"
        inbox=root/"inbox.db"
        def cli(name,*args,check=True,text=None,timeout=90):
            return subprocess.run([BIN,"--identity",str(keys[name]),*map(str,args)],input=text,
                                  text=True,capture_output=True,check=check,timeout=timeout)
        def start(name,cmd,*args,ready):
            log=root/f"{name}-{len(procs)}.log"
            with log.open("w") as f:
                proc=subprocess.Popen([BIN,"--identity",str(keys[name]),cmd,*map(str,args)],
                                       stdout=f,stderr=subprocess.STDOUT)
            procs.append(proc)
            return proc,log,wait_for(proc,log,ready,timeout=20)
        def addr(c,label):return next(l.split(" ",1)[1] for l in c.splitlines() if l.startswith(label+" "))
        def prepare(text):
            r=cli("alice","offline-prepare","--peer",ids["bob"],"--contact",contact,"--db",outbox,text=text)
            return re.search(r"OUTBOX_PREPARED id=([\w-]+)",r.stdout).group(1)
        def state(r,expected):
            status=json.loads(next(l.removeprefix("DELIVERY_STATUS ") for l in r.stdout.splitlines() if l.startswith("DELIVERY_STATUS ")))
            assert status["state"]==expected,(r.stdout,r.stderr)
            return status
        def dispatch(id,db=outbox,check=True,attempts=1):
            return cli("alice","deliver","--bootstrap",bootaddr,"--db",db,"--id",id,"--attempts",attempts,check=check)
        def rows(path,table):
            with sqlite3.connect(path) as db:return db.execute(f"select count(*) from {table}").fetchone()[0]
        def pending(name):
            with sqlite3.connect(root/f"{name}.db") as db:return db.execute("select count(*) from mailbox where packet is not null").fetchone()[0]
        def latest(c,relay_count,direct):
            found=[l for l in c.splitlines() if l.startswith(f"ROUTE_STORED peer={ids['bob']} ")]
            return bool(found) and found[-1].endswith(f"relays={relay_count} direct={str(direct).lower()}")
        def receiver(direct):
            args=["--relay",relayaddr,"--bootstrap",bootaddr,"--allow",ids["alice"],
                  "--contact",contact,"--secret",secret,"--db",inbox]
            if direct:args+=["--listen","/ip4/127.0.0.1/tcp/0"]
            proc,log,c=start("bob","delivery-receive",*args,ready=lambda s:"RELAY_READY " in s and (not direct or "DIRECT_READY " in s))
            wait_for(boot,bootlog,lambda s:latest(s,1,direct),timeout=20)
            return proc,log
        try:
            boot,bootlog,c=start("boot","dht-serve",ready=lambda s:"LISTEN " in s)
            bootaddr=addr(c,"LISTEN")
            relay,relaylog,c=start("relay","relay-serve","--allow",ids["alice"],"--allow",ids["bob"],
                                   ready=lambda s:"RELAY_LISTEN " in s)
            relayaddr=addr(c,"RELAY_LISTEN")
            mail={}
            for name in ("mail1","mail2"):
                proc,log,c=start(name,"mailbox-serve","--recipient",ids["bob"],"--allow",ids["alice"],"--db",root/f"{name}.db",
                                 ready=lambda s:"MAILBOX_LISTEN " in s)
                mail[name]=(proc,log,addr(c,"MAILBOX_LISTEN"))
            cli("bob","contact-create","--secret",secret,"--output",contact,"--mailbox",mail["mail1"][2],
                "--mailbox",mail["mail2"][2],"--allow",ids["alice"])
            bob,boblog=receiver(True)
            direct=prepare("unified-direct-secret")
            # Copy before first dispatch models loss of sender-side proof.
            with sqlite3.connect(outbox) as src,sqlite3.connect(lost) as dst:src.backup(dst)
            lost.chmod(0o600)
            r=dispatch(direct)
            assert "path=direct" in r.stdout and state(r,"delivered")["storage_receipts"]==0,r
            assert rows(inbox,"inbox")==1 and rows(outbox,"delivery_receipts")==1
            assert pending("mail1")==0 and pending("mail2")==0
            print("PASS direct encrypted packet committed, signed receipt persisted",flush=True)
            stop(bob)
            bob,boblog=receiver(False)
            relayed=prepare("unified-relay-secret")
            r=dispatch(relayed)
            assert "path=relay" in r.stdout and state(r,"delivered")["storage_receipts"]==0,r
            assert rows(inbox,"inbox")==2
            print("PASS same encrypted protocol via discovered relay",flush=True)
            stop(bob)
            # Stale signed route may still exist; fallback must preserve ID.
            r=dispatch(direct,db=lost)
            assert state(r,"stored_awaiting_receipt")["storage_receipts"]==2,r
            assert "ONLINE_UNAVAILABLE" in r.stderr
            offline=prepare("unified-offline-secret")
            r=dispatch(offline)
            assert state(r,"stored_awaiting_receipt")["storage_receipts"]==2
            assert pending("mail1")==2 and pending("mail2")==2
            # A storage receipt is NOT a delivery receipt.
            before=cli("alice","delivery-status","--db",outbox,"--id",offline,"--refresh")
            state(before,"stored_awaiting_receipt")
            print("PASS stale routes and offline recipient fall back to replicated ciphertext, no false delivery",flush=True)
            bob,boblog=receiver(False)
            wait_for(bob,boblog,lambda s:"FETCH_COMPLETE replicas=2/2" in s and "duplicates=" in s,timeout=25)
            deadline=time.monotonic()+25
            while time.monotonic()<deadline and (pending("mail1") or pending("mail2")):time.sleep(.1)
            assert pending("mail1")==0 and pending("mail2")==0
            assert rows(inbox,"inbox")==3
            r=cli("alice","delivery-status","--db",outbox,"--id",offline,"--refresh")
            state(r,"delivered")
            state(cli("alice","delivery-status","--db",lost,"--id",direct,"--refresh"),"delivered")
            print("PASS automatic mailbox sync; same UUID across online/offline dedup; recipient proof recovered",flush=True)
            for mid,msg in [(direct,"unified-direct-secret"),(relayed,"unified-relay-secret"),(offline,"unified-offline-secret")]:
                assert cli("bob","offline-read","--secret",secret,"--db",inbox,"--sender",ids["alice"],"--id",mid).stdout.rstrip("\n")==msg
                for file in root.glob("*.db"):assert msg.encode() not in file.read_bytes()
                for file in root.glob("*.log"):assert msg not in read_log(file)
            print("PASS three unique decrypted inbox messages; no fixture plaintext in logs or DB files",flush=True)
            stop(bob)
            stop(mail["mail1"][0]);stop(mail["mail2"][0])
            failed=prepare("unified-pending-secret")
            r=dispatch(failed,check=False,attempts=2)
            assert r.returncode!=0 and state(r,"pending")["storage_receipts"]==0,r
            assert "RETRY " in r.stdout
            pending_list=cli("alice","delivery-pending","--db",outbox)
            items=json.loads(next(l.removeprefix("DELIVERY_PENDING ") for l in pending_list.stdout.splitlines() if l.startswith("DELIVERY_PENDING ")))
            assert len(items)==1 and items[0]["id"]==failed and items[0]["state"]=="pending",items
            print("PASS unavailable online and mailbox paths leave a retryable durable message, recovered by a new process",flush=True)
        finally:
            for proc in reversed(procs):stop(proc)
if __name__=="__main__":main()
