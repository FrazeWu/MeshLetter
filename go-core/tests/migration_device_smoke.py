"""Actual Rust fixtures; migrate root and both devices without writing sources."""
import hashlib,json,pathlib,sqlite3,subprocess,sys,tempfile
GO=str(pathlib.Path(sys.argv[1]).resolve()); RUST=str(pathlib.Path(sys.argv[2]).resolve())
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[2]/"tests"))
import vault_terminal_smoke as v
v.BIN=RUST
from direct_device_smoke import protect,pair,grant,serve,send_args,UNLOCK,P
from device_chat_smoke import call as rust_call,stop_root
def snapshot(root):
    return {str(p.relative_to(root)):hashlib.sha256(p.read_bytes()).hexdigest() for p in root.rglob("*") if p.is_file()}
def call(root,*args,ok=True,pw=v.PASSWORD):
    p=subprocess.run([GO,"profile","--dir",str(root),*map(str,args)],input=pw+"\n",capture_output=True,text=True,timeout=30)
    if ok and p.returncode: raise AssertionError(p.stderr)
    if not ok: assert p.returncode,p.stdout
    return p.stdout
with tempfile.TemporaryDirectory(prefix="p2pchat-device-migration-") as tmp:
    base=pathlib.Path(tmp); ar,br=base/"alice",base/"bob"
    a=v.invoke("terminal","id","--data-dir",ar); b=v.invoke("terminal","id","--data-dir",br)
    mb=v.invoke("--identity",base/"mail.key","id"); addr=f"/ip4/127.0.0.1/tcp/9/p2p/{mb}"
    ac=v.invoke("terminal","share","--data-dir",ar,"--mailbox",addr,"--allow",b)
    bc=v.invoke("terminal","share","--data-dir",br,"--mailbox",addr,"--allow",a)
    v.invoke("terminal","add","--data-dir",ar,"--peer",b,input=bc)
    v.invoke("terminal","add","--data-dir",br,"--peer",a,input=ac)
    protect(ar); protect(br)
    ad,ap,areg=pair(base,ar,a,"alice")
    bd,bp,breg=pair(base,br,b,"bob")
    ag,bg=base/"ag.json",base/"bg.json"
    grant(ar,ap,b,ag); grant(br,bp,a,bg)
    text="legacy signed device text - 中文"
    route=base/"bob-route.json"; server=serve(bd,bg,ag,route)
    try:
        rust_call(send_args(ad,ag,bg,route),[*UNLOCK,("Direct message (single line",text)],"DIRECT_DELIVERED ")
    finally:stop_root(server)
    before={str(x):snapshot(x) for x in [ar,br,ad,bd]}
    gd=base/"go-alice-device"; gb=base/"go-bob-device"; gr=base/"go-alice-root"
    call(gd,"migrate-device","--source",ad,"--source-stopped","--latest-registry",areg,pw=v.WRONG,ok=False)
    assert not gd.exists()
    ra=json.loads(call(gd,"migrate-device","--source",ad,"--source-stopped","--latest-registry",areg))
    rb=json.loads(call(gb,"migrate-device","--source",bd,"--source-stopped","--latest-registry",breg))
    assert ra["Account"]["Peer"]==ap and ra["Root"]==a and ra["Archived"]==1 and ra["VerifiedDelivery"]==1,ra
    assert rb["Account"]["Peer"]==bp and rb["Root"]==b and rb["Incoming"]==1,rb
    ah=json.loads(call(gd,"history","--peer",b)); bh=json.loads(call(gb,"history","--peer",a))
    assert ah[0]["Text"]==bh[0]["Text"]==text, (ah,bh)
    assert ah[0]["Status"]=="archived_delivered" and bh[0]["Status"]=="archived_received",(ah,bh)
    for d in [gd,gb]:
        assert text.encode() not in (d/"go-inbox-v1.db").read_bytes()
        with sqlite3.connect(d/"go-inbox-v1.db") as db:
            assert db.execute("select count(*) from account_messages").fetchone()[0]==0
    call(gd,"queue","--peer",b,ok=False)
    call(gd,"migrate-device","--source",ad,"--source-stopped","--latest-registry",areg,ok=False)
    print("PASS actual Rust signed independent-device histories migrated, receipts verified, encrypted archive only",flush=True)
    rr=json.loads(call(gr,"migrate-root","--source",ar,"--source-stopped","--latest-registry",areg))
    assert rr["Account"]["Peer"]==a and rr["AuthorityOnly"] and rr["RegistrySequence"]>0,rr
    assert json.loads(call(gr,"account-mode"))["AuthorityOnly"]
    call(gr,"run",ok=False);call(gr,"contact","--peer",b,ok=False)
    bundle=json.loads(call(gr,"account-grant","--peer",b))
    assert bundle
    assert {str(x):snapshot(x) for x in [ar,br,ad,bd]}==before
    print("PASS root identity and registry migrated, authority-only runtime enforced, friend grant signing retained, sources unchanged",flush=True)
    # Actual Rust revocation; old signed registry must be rejected on migration.
    revoked=base/"revoked.json"
    rust_call(P+["revoke","--root",ar,"--device",ap,"--output",revoked],[("Type YES","YES"),*UNLOCK],"DEVICE_REVOKED")
    rust_call(P+["import","--dir",ad,"--registry",revoked],UNLOCK,'"state":"revoked"')
    old=base/"rollback"
    call(old,"migrate-device","--source",ad,"--source-stopped","--latest-registry",areg,ok=False)
    assert not old.exists()
    dr=base/"go-revoked"
    r=json.loads(call(dr,"migrate-device","--source",ad,"--source-stopped","--latest-registry",revoked))
    assert not r["Active"] and r["Archived"]==1,r
    assert not json.loads(call(dr,"account-mode"))["Active"]
    print("PASS newer revocation preserved; old registry rollback refused",flush=True)
