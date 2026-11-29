"""Read actual legacy Rust profile; no changes to source and no requeue."""
import hashlib
import json
import os
import pathlib
import sqlite3
import subprocess
import sys
import tempfile
import time

GO = str(pathlib.Path(sys.argv[1]).resolve())
RUST = str(pathlib.Path(sys.argv[2]).resolve())
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]/"tests"))
import vault_terminal_smoke as v
v.BIN = RUST

def snapshot(root):
    return {str(p.relative_to(root)):hashlib.sha256(p.read_bytes()).hexdigest()
            for p in root.rglob("*") if p.is_file()}

def call(root,*args,pw=v.PASSWORD,ok=True):
    p=subprocess.run([GO,"profile","--dir",str(root),*map(str,args)],
                     input=pw+"\n",text=True,capture_output=True,timeout=20)
    if ok and p.returncode:raise AssertionError(p.stderr)
    if not ok:assert p.returncode
    return p.stdout

with tempfile.TemporaryDirectory(prefix="p2pchat-go-migrate-") as tmp:
    base=pathlib.Path(tmp)
    a,b,d=base/"alice",base/"bob",base/"migrated"
    aid=v.invoke("terminal","id","--data-dir",a)
    bid=v.invoke("terminal","id","--data-dir",b)
    mb=v.invoke("--identity",base/"mail.key","id")
    addr=f"/ip4/127.0.0.1/tcp/9/p2p/{mb}"
    v.invoke("terminal","share","--data-dir",a,"--mailbox",addr,"--allow",bid)
    card=v.invoke("terminal","share","--data-dir",b,"--mailbox",addr,"--allow",aid)
    v.invoke("terminal","add","--data-dir",a,"--peer",bid,input=card)
    cfg=base/"chat.json"
    cfg.write_text(json.dumps({"listen":"/ip4/127.0.0.1/tcp/0","peer":bid}))
    t=v.Tty(["terminal","chat","--data-dir",a,"--config",cfg])
    try:
        for prompt,value in [("Username (3-24","legacy-alice"),("Display name (Unicode","旧账号"),
            ("Type YES","YES"),("Set local password",v.PASSWORD),("Repeat local password",v.PASSWORD)]:
            t.wait(prompt);t.send(value)
        t.wait("CHAT_READY");t.wait("\x1b[K> ")
        for ch in "legacy encrypted preview fixture\r":
            os.write(t.fd,ch.encode());time.sleep(.025)
        t.wait("YOU ",timeout=20)
        time.sleep(1.2)
        for ch in "/lock\r":
            os.write(t.fd,ch.encode());time.sleep(.08)
        t.wait("CHAT_STOPPED",timeout=25);t.finish()
    finally:t.close()
    before=snapshot(a)
    call(d,"migrate","--source",a,"--source-stopped",pw=v.WRONG,ok=False)
    assert not d.exists()
    r=json.loads(call(d,"migrate","--source",a,"--source-stopped"))
    assert r["Account"]["Peer"]==aid and r["Contacts"]==1 and r["Outgoing"]==1,r
    h=json.loads(call(d,"history","--peer",bid))
    assert len(h)==1 and h[0]["Text"]=="legacy encrypted preview fixture" and h[0]["Status"]=="archived",h
    assert b"legacy encrypted preview fixture" not in (d/"go-inbox-v1.db").read_bytes()
    assert json.loads(call(d,"id"))["Peer"]==aid
    with sqlite3.connect(d/"go-inbox-v1.db") as db:assert db.execute("select count(*) from pending").fetchone()[0]==0
    call(d,"migrate","--source",a,"--source-stopped",ok=False)
    assert snapshot(a)==before
    print("PASS actual Rust vault and encrypted outbox migration; identity/contact/text retained, no source writes or retransmission; wrong password and overwrite rejected")
