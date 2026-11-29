"""Migrate real Rust inline, multipart and encrypted spool attachments."""
import hashlib,json,os,pathlib,select,sqlite3,subprocess,sys,tempfile,time
GO=str(pathlib.Path(sys.argv[1]).resolve())
RUST=str(pathlib.Path(sys.argv[2]).resolve())
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[2]/"tests"))
import vault_terminal_smoke as v
v.BIN=RUST
def snapshot(root):
    return {str(p.relative_to(root)):hashlib.sha256(p.read_bytes()).hexdigest() for p in root.rglob("*") if p.is_file()}
def go(root,*args,ok=True):
    p=subprocess.run([GO,"profile","--dir",str(root),*map(str,args)],input=v.PASSWORD+"\n",text=True,capture_output=True,timeout=30)
    assert (p.returncode==0)==ok,p.stderr
    return p.stdout
with tempfile.TemporaryDirectory(prefix="p2pchat-attachment-migrate-") as tmp:
    base=pathlib.Path(tmp);a,b,d=base/"alice",base/"bob",base/"migrated"
    aid=v.invoke("terminal","id","--data-dir",a);bid=v.invoke("terminal","id","--data-dir",b)
    mb=v.invoke("--identity",base/"mail.key","id")
    addr=f"/ip4/127.0.0.1/tcp/9/p2p/{mb}"
    v.invoke("terminal","share","--data-dir",a,"--mailbox",addr,"--allow",bid)
    card=v.invoke("terminal","share","--data-dir",b,"--mailbox",addr,"--allow",aid)
    v.invoke("terminal","add","--data-dir",a,"--peer",bid,input=card)
    cfg=base/"chat.json";cfg.write_text(json.dumps({"listen":"/ip4/127.0.0.1/tcp/0","peer":bid,"files":[addr]}))
    originals={}
    for name,size in [("inline.bin",41),("multipart.bin",8321),("spool.bin",143119)]:
        p=base/name;p.write_bytes((b"LEGACY_PRIVATE_FIXTURE_"+bytes(range(251)))*((size//273)+2));p.write_bytes(p.read_bytes()[:size]);originals[name]=p.read_bytes()
    t=v.Tty(["terminal","chat","--data-dir",a,"--config",cfg])
    def drain(seconds):
        until=time.monotonic()+seconds
        while time.monotonic()<until:
            if select.select([t.fd],[],[],.03)[0]:
                try:t.output.extend(os.read(t.fd,8192))
                except OSError:return
    def send(s):
        for ch in s+"\r":
            os.write(t.fd,ch.encode());drain(.025)
        drain(.4)
    try:
        for prompt,value in [("Username (3-24","legacy-alice"),("Display name (Unicode","Legacy Alice"),("Type YES","YES"),("Set local password",v.PASSWORD),("Repeat local password",v.PASSWORD)]:
            t.wait(prompt);t.send(value)
        t.wait("CHAT_READY");t.wait("\x1b[K> ")
        for name in originals:
            send("@"+str(base/name));t.wait("Selected "+str(base/name))
            send("/confirm");drain(1.5)
        t.wait("FILE_QUEUED",timeout=20)
        send("/lock");t.wait("CHAT_STOPPED",timeout=25);t.finish()
    finally:t.close()
    before=snapshot(a)
    r=json.loads(go(d,"migrate","--source",a,"--source-stopped"))
    assert r["RecoveredFiles"]==3 and r["MissingFiles"]==0,r
    files=json.loads(go(d,"files"))
    assert len(files)==3,files
    for f in files:
        assert f["State"]=="archived_file",f
        dest=base/("recovered-"+f["Name"])
        go(d,"file-save","--peer",bid,"--transfer",f["ID"],"--file",dest)
        assert dest.read_bytes()==originals[f["Name"]]
        go(d,"file-save","--peer",bid,"--transfer",f["ID"],"--file",dest,ok=False)
    assert b"LEGACY_PRIVATE_FIXTURE_" not in (d/"go-inbox-v1.db").read_bytes()
    assert b"spool.bin" not in (d/"go-inbox-v1.db").read_bytes()
    with sqlite3.connect(d/"go-inbox-v1.db") as db:
        if db.execute("select count(*) from sqlite_master where type='table' and name='pending'").fetchone()[0]:
            assert db.execute("select count(*) from pending").fetchone()[0]==0
    assert snapshot(a)==before
    print("PASS actual Rust inline, multipart and encrypted spool attachments restored byte-for-byte; archive encrypted; no overwrite, no source changes or requeue")
    # Test missing ciphertext on a separate disposable source copy, never
    # delete anything in the original fixture.
    import shutil
    missing=base/"missing-source";shutil.copytree(a,missing)
    chunks=list((missing/"files").glob("*/*.bin"));assert chunks
    chunks[0].unlink()
    r=json.loads(go(base/"missing-migrated","migrate","--source",missing,"--source-stopped"))
    assert r["RecoveredFiles"]==2 and r["MissingFiles"]==1,r
    assert any(f["State"]=="archived_missing" for f in json.loads(go(base/"missing-migrated","files")))
    print("PASS incomplete encrypted cache is explicitly archived as missing, not fabricated or requeued")
