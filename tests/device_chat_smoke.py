"""Actual process-level paired-device sending, recipient receipt and delta cache.
Disposable profiles and a loopback mailbox; no real account data."""
import hashlib
import json
import os
import pathlib
import re
import sqlite3
import subprocess
import tempfile
import time
from vault_terminal_smoke import Tty, invoke, PASSWORD, BIN
from dht_smoke import wait_for, stop

PREFIX=["terminal","devices"]
def call(args,steps,marker=None,expected=0,timeout=30):
    t=Tty(args)
    try:
        for prompt,value in steps:t.wait(prompt);t.send(value)
        if marker:t.wait(marker,timeout=timeout)
        t.finish(expected=expected,timeout=timeout)
        return t.output.decode("utf-8",errors="replace")
    finally:t.close()

def root_server(root,route):
    t=Tty(PREFIX+["serve-link","--root",root,"--route-output",route,"--share-history","--allow-send","--seconds","180"])
    try:
        t.wait("Unlock P2PChat");t.send(PASSWORD)
        t.wait("Allow currently authorized devices to read");t.send("YES")
        t.wait("Allow currently authorized devices to send");t.send("YES")
        t.wait("DEVICE_LINK_READY")
        return t
    except BaseException:
        t.close();raise

def stop_root(t):
    # Drain the PTY while the foreground runtime exits. Darwin can block
    # process exit on a full terminal output queue if waitpid runs first.
    os.write(t.fd,b"\x03")
    try:
        t.finish(timeout=20)
    finally:
        t.close()

def main():
    with tempfile.TemporaryDirectory(prefix="p2pchat-device-chat-") as tmp:
        base=pathlib.Path(tmp);root=base/"account";dev=base/"device";friend=base/"friend"
        account=invoke("terminal","id","--data-dir",root)
        recipient=invoke("terminal","id","--data-dir",friend)
        key=base/"mail.key";mail_id=invoke("--identity",key,"id")
        log=base/"mail.log";maildb=base/"mail.db"
        with log.open("w") as f:
            mailbox=subprocess.Popen([BIN,"--identity",str(key),"mailbox-serve","--recipient",account,"--recipient",recipient,"--allow",account,"--allow",recipient,"--db",str(maildb)],stdout=f,stderr=subprocess.STDOUT)
        server=None;receiver=None
        try:
            ready=wait_for(mailbox,log,lambda s:"MAILBOX_LISTEN " in s,timeout=20)
            addr=next(l.split(" ",1)[1] for l in ready.splitlines() if l.startswith("MAILBOX_LISTEN "))
            assert addr.endswith("/p2p/"+mail_id)
            root_contact=invoke("terminal","share","--data-dir",root,"--mailbox",addr,"--allow",recipient)
            friend_contact=invoke("terminal","share","--data-dir",friend,"--mailbox",addr,"--allow",account)
            invoke("terminal","add","--data-dir",root,"--peer",recipient,input=friend_contact)
            invoke("terminal","add","--data-dir",friend,"--peer",account,input=root_contact)
            call(["terminal","protect","--data-dir",root],[("Type YES","YES"),("Set local password",PASSWORD),("Repeat local password",PASSWORD)],"ACCOUNT_PROTECTED")
            vault=(root/"vault.json").read_bytes()
            request=base/"request.json";grant=base/"grant.json"
            call(PREFIX+["request","--dir",dev,"--account",account,"--label","Device chat test","--output",request],[("Set independent device password",PASSWORD),("Repeat device password",PASSWORD)],"PAIR_REQUEST_CREATED")
            fp=hashlib.sha256(request.read_bytes()).hexdigest()
            call(PREFIX+["authorize","--root",root,"--request",request,"--output",grant],[("enter its full fingerprint",fp),("Unlock P2PChat",PASSWORD)],"DEVICE_AUTHORIZED")
            # Simulate failure before transmission: durable operation survives process exit.
            missing=base/"missing.json";text="paired-device-fixture-text-一次"
            output=call(PREFIX+["send","--dir",dev,"--route",missing,"--peer",recipient],[("Unlock P2PChat",PASSWORD),("Message (single line",text)],"DEVICE_OPERATION ",expected=1)
            op=re.search(r"DEVICE_OPERATION ([0-9a-f-]{36})",output).group(1)
            assert text.encode() not in (dev/"device-cache-v1.sealed").read_bytes()
            route=base/"route.json";server=root_server(root,route)
            cfg=base/"friend.json";cfg.write_text(json.dumps({"peer":account,"listen":"/ip4/127.0.0.1/tcp/0"}))
            receiver=Tty(["terminal","chat","--lab-unregistered","--data-dir",friend,"--config",cfg,"--debug"])
            receiver.wait("CHAT_READY")
            retry=PREFIX+["retry","--dir",dev,"--route",route,"--operation",op]
            out=call(retry,[("Unlock P2PChat",PASSWORD)],"DEVICE_QUEUED ")
            mid=re.search(r"DEVICE_QUEUED ([0-9a-f-]{36})",out).group(1)
            assert '"replayed":false' in out
            receiver.wait("PEER "+mid,timeout=45)
            receiver.wait(text,timeout=45)
            # Retry after root restart uses the same root outbox transaction record.
            stop_root(server);server=None
            route2=base/"route2.json";server=root_server(root,route2)
            retry=PREFIX+["retry","--dir",dev,"--route",route2,"--operation",op]
            out=call(retry,[("Unlock P2PChat",PASSWORD)],"DEVICE_QUEUED "+mid)
            assert '"replayed":true' in out
            sync=PREFIX+["sync","--dir",dev,"--route",route2,"--peer",recipient]
            out=call(sync,[("Unlock P2PChat",PASSWORD)],"DEVICE_SYNC changed=1 complete=true")
            cached=PREFIX+["cached-history","--dir",dev,"--peer",recipient]
            out=call(cached,[("Unlock P2PChat",PASSWORD)],mid)
            assert text in out
            # Friend sends reply, root's normal mailbox receiver commits it.
            reply="friend-to-root-fixture-reply"
            receiver.send(reply)
            deadline=time.monotonic()+45
            while time.monotonic()<deadline:
                with sqlite3.connect(root/"inbox.db") as db:
                    if db.execute("SELECT count(*) FROM inbox WHERE sender=?",(recipient,)).fetchone()[0]:break
                time.sleep(.25)
            else:raise AssertionError("Root did not receive reply")
            deadline=time.monotonic()+30
            while time.monotonic()<deadline:
                out=call(sync,[("Unlock P2PChat",PASSWORD)],"DEVICE_SYNC")
                hist=call(cached,[("Unlock P2PChat",PASSWORD)],reply)
                if '"state":"delivered"' in hist:break
            else:raise AssertionError("Recipient receipt not reflected in delta cache")
            call(sync,[("Unlock P2PChat",PASSWORD)],"DEVICE_SYNC changed=0 complete=true")
            with sqlite3.connect(root/"outbox.db") as db:
                assert db.execute("SELECT count(*) FROM outbox_device_ops WHERE operation=?",(op,)).fetchone()[0]==1
                assert db.execute("SELECT count(*) FROM outbox WHERE id=?",(mid,)).fetchone()[0]==1
            with sqlite3.connect(friend/"inbox.db") as db:
                assert db.execute("SELECT count(*) FROM inbox WHERE sender=? AND id=?",(account,mid)).fetchone()[0]==1
            for path in (root/"outbox.db",root/"inbox.db",dev/"device-cache-v1.sealed",friend/"inbox.db",maildb):
                assert text.encode() not in path.read_bytes() and reply.encode() not in path.read_bytes(),path.name
            assert (root/"vault.json").read_bytes()==vault
            print("PASS actual paired-device message delivery, root restart deduplication, friend reply, delivery-state delta, zero-change sync, encrypted cache and independent vault",flush=True)
        finally:
            if server:
                try:stop_root(server)
                except Exception:pass
            if receiver:
                try:
                    receiver.send("/quit");receiver.finish(timeout=20)
                finally:receiver.close()
            stop(mailbox)
if __name__=="__main__":main()
