"""Independent device transport: both roots offline, no helper node.
All identities, grants and history are disposable fixtures."""
import hashlib
import json
import os
import pathlib
import re
import tempfile
from vault_terminal_smoke import Tty, invoke, PASSWORD
from device_chat_smoke import call, stop_root

P=["terminal","devices"]
UNLOCK=[("Unlock P2PChat",PASSWORD)]
def protect(root):
    call(["terminal","protect","--data-dir",root],
        [("Type YES","YES"),("Set local password",PASSWORD),("Repeat local password",PASSWORD)],"ACCOUNT_PROTECTED")
def pair(base,root,account,tag):
    dev=base/(tag+"-device")
    req=base/(tag+"-request.json")
    reg=base/(tag+"-registry.json")
    call(P+["request","--dir",dev,"--account",account,"--label",tag,"--output",req],
        [("Set independent device password",PASSWORD),("Repeat device password",PASSWORD)],"PAIR_REQUEST_CREATED")
    peer=json.loads(req.read_text())["body"]["device"]
    fp=hashlib.sha256(req.read_bytes()).hexdigest()
    call(P+["authorize","--root",root,"--request",req,"--output",reg],
        [("enter its full fingerprint",fp),*UNLOCK],"DEVICE_AUTHORIZED")
    return dev,peer,reg
def grant(root,dev,friend,out):
    call(P+["direct-grant","--root",root,"--device",dev,"--friend",friend,"--output",out],
        [*UNLOCK,("Type YES","YES")],"DIRECT_GRANT_CREATED")
def serve(dev,own,remote,route):
    t=Tty(P+["direct-serve","--dir",dev,"--grant",own,"--remote-grant",remote,"--route-output",route,"--seconds","180"])
    try:
        t.wait("Unlock P2PChat");t.send(PASSWORD)
        t.wait("DIRECT_READY")
        return t
    except BaseException:
        t.close();raise
def rows(dev,friend):
    return call(P+["direct-history","--dir",dev,"--friend",friend],UNLOCK,None)
def send_args(dev,own,remote,route):
    return P+["direct-send","--dir",dev,"--grant",own,"--remote-grant",remote,"--route",route]
def main():
    with tempfile.TemporaryDirectory(prefix="p2pchat-direct-device-") as tmp:
        base=pathlib.Path(tmp);ar=base/"alice";br=base/"bob"
        a=invoke("terminal","id","--data-dir",ar);b=invoke("terminal","id","--data-dir",br)
        mb=invoke("--identity",base/"unused-mailbox.key","id")
        addr=f"/ip4/127.0.0.1/tcp/9/p2p/{mb}"
        ac=invoke("terminal","share","--data-dir",ar,"--mailbox",addr,"--allow",b)
        bc=invoke("terminal","share","--data-dir",br,"--mailbox",addr,"--allow",a)
        invoke("terminal","add","--data-dir",ar,"--peer",b,input=bc)
        invoke("terminal","add","--data-dir",br,"--peer",a,input=ac)
        protect(ar);protect(br)
        av=(ar/"vault.json").read_bytes();bv=(br/"vault.json").read_bytes()
        ad,ap,areg=pair(base,ar,a,"alice")
        bd,bp,breg=pair(base,br,b,"bob")
        assert ap!=a and bp!=b and ap!=bp
        ag=base/"alice-grant.json";bg=base/"bob-grant.json"
        grant(ar,ap,b,ag);grant(br,bp,a,bg)
        # A root cannot grant access to a nonfriend account.
        unknown=invoke("--identity",base/"unknown.key","id")
        call(P+["direct-grant","--root",ar,"--device",ap,"--friend",unknown,"--output",base/"invalid-grant.json"],
            [*UNLOCK,("Type YES","YES")],None,expected=1)
        # All root processes have exited. Only secondary profiles will run.
        # Tampered root grant must fail before any network listener.
        modified=base/"modified.json";bad=json.loads(ag.read_text());bad["body"]["friend"]=unknown
        modified.write_text(json.dumps(bad))
        call(P+["direct-serve","--dir",ad,"--grant",modified,"--remote-grant",bg,"--route-output",base/"no-route.json"],UNLOCK,None,expected=1)
        text="direct root offline - 中文"
        reply="independent reply - 中文"
        missing=base/"missing-route.json"
        out=call(send_args(ad,ag,bg,missing),[*UNLOCK,("Direct message (single line",text)],"DIRECT_OPERATION ",expected=1)
        op=re.search(r"DIRECT_OPERATION ([0-9a-f-]{36})",out).group(1)
        assert text.encode() not in (ad/"direct-device-v1.sealed").read_bytes()
        route=base/"bob-route.json";server=serve(bd,bg,ag,route)
        try:
            call(send_args(ad,ag,bg,route)+["--retry",op],UNLOCK,"DIRECT_DELIVERED "+op)
            server.wait("DIRECT_COMMITTED "+op)
        finally:stop_root(server)
        # Recipient restarts with the same independent encrypted store.
        route2=base/"bob-route2.json";server=serve(bd,bg,ag,route2)
        try:
            call(send_args(ad,ag,bg,route2)+["--retry",op],UNLOCK,"DIRECT_DELIVERED "+op)
        finally:stop_root(server)
        hist=rows(bd,a);assert hist.count('"id":"'+op+'"')==1 and text in hist and '"state":"received"' in hist
        hist=rows(ad,b);assert hist.count('"id":"'+op+'"')==1 and text in hist and '"state":"delivered"' in hist
        # Swap listener/dialer roles, still without root/helper processes.
        route3=base/"alice-route.json";server=serve(ad,ag,bg,route3)
        try:
            out=call(send_args(bd,bg,ag,route3),[*UNLOCK,("Direct message (single line",reply)],"DIRECT_DELIVERED ")
            rid=re.search(r"DIRECT_DELIVERED ([0-9a-f-]{36})",out).group(1)
        finally:stop_root(server)
        assert reply in rows(ad,b) and '"id":"'+rid+'"' in rows(bd,a)
        for path in (ad/"direct-device-v1.sealed",bd/"direct-device-v1.sealed"):
            assert text.encode() not in path.read_bytes() and reply.encode() not in path.read_bytes()
        assert not (ad/"identity.key").exists() and not (bd/"identity.key").exists()
        assert (ar/"vault.json").read_bytes()==av and (br/"vault.json").read_bytes()==bv
        print("PASS two independent secondary devices exchange authenticated text in both directions with roots and helpers offline; durable receipt, restart dedup and encrypted history",flush=True)
        # Distribute Alice's root-signed revocation to Bob out of band.
        revoked=base/"revoked.json"
        call(P+["revoke","--root",ar,"--device",ap,"--output",revoked],[("Type YES","YES"),*UNLOCK],"DEVICE_REVOKED")
        call(P+["direct-update","--dir",bd,"--account",a,"--registry",revoked],UNLOCK,"DIRECT_REGISTRY_UPDATED")
        call(P+["direct-update","--dir",bd,"--account",a,"--registry",areg],UNLOCK,None,expected=1)
        call(P+["direct-serve","--dir",bd,"--grant",bg,"--remote-grant",ag,"--route-output",base/"revoked-route.json"],UNLOCK,None,expected=1)
        call(P+["import","--dir",ad,"--registry",revoked],UNLOCK,'"state":"revoked"')
        call(P+["direct-history","--dir",ad,"--friend",b],UNLOCK,None,expected=1)
        call(send_args(ad,ag,bg,route2)+["--retry",op],UNLOCK,None,expected=1)
        print("PASS explicit remote registry floor blocks old authorization after revocation; local revoked device rejects access; nonfriend and tampered grant rejected",flush=True)
if __name__=="__main__":main()
