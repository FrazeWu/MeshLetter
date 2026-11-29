"""Migrate two legacy accounts to independent devices, auto exchange offers,
and restore encrypted profiles without rolling back known revocations."""
import json,pathlib,subprocess,tempfile,time
from vault_terminal_smoke import Tty,invoke,PASSWORD,BIN,WRONG
from device_chat_smoke import call
from direct_device_smoke import protect,P,UNLOCK
from direct_workspace_smoke import queued,stop,command
from account_fanout_smoke import publish,history
from account_sync_smoke import start,drain_for
from dht_smoke import wait_for,stop as stop_process
def migrate(root,dev,tag):
    out=call(P+["migrate-root","--root",root,"--dir",dev,"--label",tag,"--archive-history"],[*UNLOCK,("Type YES","YES"),("Set independent device password",PASSWORD),("Repeat device password",PASSWORD)],"LOCAL_DEVICE_MIGRATED")
    return json.loads(next(l for l in out.splitlines() if l.startswith('{"account"')))
def backup(dev,path):
    call(["terminal","backup-profile","--data-dir",dev,"--output",path],[("Type YES","YES"),("Profile password or recovery code",PASSWORD)],"PROFILE_BACKUP_CREATED")
def restore(dev,path,reg=None,expected=0,password=PASSWORD):
    args=["terminal","restore-profile","--data-dir",dev,"--backup",path]
    if reg:args+=["--latest-registry",reg]
    return call(args,[("Type YES","YES"),("Profile backup password or recovery code",password)],"PROFILE_RESTORED" if expected==0 else None,expected=expected)
def main():
    with tempfile.TemporaryDirectory(prefix="p2pchat-account-recovery-") as tmp:
        base=pathlib.Path(tmp);ar=base/"alice";br=base/"bob"
        a=invoke("terminal","id","--data-dir",ar);b=invoke("terminal","id","--data-dir",br)
        mb=invoke("--identity",base/"unused-mail.key","id");addr=f"/ip4/127.0.0.1/tcp/9/p2p/{mb}"
        ac=invoke("terminal","share","--data-dir",ar,"--mailbox",addr,"--allow",b)
        bc=invoke("terminal","share","--data-dir",br,"--mailbox",addr,"--allow",a)
        invoke("terminal","add","--data-dir",ar,"--peer",b,input=bc);invoke("terminal","add","--data-dir",br,"--peer",a,input=ac)
        # Create actual legacy message with no online destination; it must
        # remain archived, never silently enter the independent outbox.
        cfg=base/"legacy.json";cfg.write_text(json.dumps({"listen":"/ip4/127.0.0.1/tcp/0","peer":b}))
        t=Tty(["terminal","chat","--lab-unregistered","--data-dir",ar,"--config",cfg])
        try:
            t.wait("CHAT_READY");t.wait("\x1b[K> ")
            command(t,"legacy archive fixture")
            t.wait("ME ",timeout=30)
            drain_for(t,1)
            command(t,"/quit");t.wait("CHAT_STOPPED");t.finish()
        finally:t.close()
        protect(ar);protect(br)
        before_a=(ar/"vault.json").read_bytes()
        a1=base/"alice-device";b1=base/"bob-device"
        ma=migrate(ar,a1,"Alice daily");mb=migrate(br,b1,"Bob daily")
        assert ma["account"]==a and mb["account"]==b and ma["device"]!=a and mb["device"]!=b
        assert ma["archived_messages"]>=1 and ma["offers"]==1 and mb["offers"]==1
        assert (ar/"vault.json").read_bytes()==before_a
        assert any(x["state"]=="legacy_archive" and x["text"]=="legacy archive fixture" for x in history(a1,b))
        print("PASS root/local-device separation, legacy text archive, root identity and original storage preserved",flush=True)
        node=None;at=bt=None
        try:
            logpath=base/"dht.log"
            with logpath.open("w") as log:node=subprocess.Popen([BIN,"--identity",str(base/"dht.key"),"dht-serve"],stdout=log,stderr=subprocess.STDOUT)
            out=wait_for(node,logpath,lambda s:"LISTEN " in s,timeout=15)
            seeds=[next(l.split(" ",1)[1] for l in out.splitlines() if l.startswith("LISTEN "))]
            publish(ar,seeds,1);publish(br,seeds,1)
            at=start(a1,seeds,b,True);bt=start(b1,seeds,a,True)
            # Both devices only have their own signed root offer, not the
            # remote bundle. Discover and exchange privately.
            for t,friend in [(at,b),(bt,a)]:
                end=time.monotonic()+90
                while time.monotonic()<end:
                    command(t,"/status");drain_for(t,2)
                    if ("ACCOUNT "+friend+" devices=1").encode() in t.output:break
                else:raise AssertionError("Automatic private friend configuration did not converge")
            mid=queued(at,"new daily device message")
            at.wait("ACCOUNT_MSG ME "+mid+" delivered_all 1/1",timeout=70)
            bt.wait("ACCOUNT_MSG PEER "+mid+" received",timeout=70)
            drain_for(bt,1);stop(bt);bt=None;drain_for(at,1);stop(at);at=None
            print("PASS reciprocal root-signed offers exchanged automatically; daily devices send with roots offline",flush=True)
        finally:
            for t in [at,bt]:
                if t:
                    try:drain_for(t,1);stop(t)
                    except Exception:pass
            if node:stop_process(node)
        call(P+["root-mode","--root",ar,"--mode","authority"],[*UNLOCK,("Type YES","YES")],"ROOT_MODE authority")
        assert (ar/"root-authority-only").is_file()
        rootbackup=base/"alice-root.p2pbackup";devicebackup=base/"alice-device.p2pbackup"
        backup(ar,rootbackup);backup(a1,devicebackup)
        assert b"legacy archive fixture" not in rootbackup.read_bytes() and b"new daily device message" not in devicebackup.read_bytes()
        registry=base/"alice-registry.json"
        call(P+["export","--root",ar,"--output",registry],UNLOCK,None)
        restore(base/"wrong",devicebackup,registry,expected=1,password=WRONG)
        assert not (base/"wrong").exists()
        restore(base/"no-reg",devicebackup,expected=1)
        assert not (base/"no-reg").exists()
        recovered=base/"alice-recovered"
        restore(recovered,devicebackup,registry)
        assert history(recovered,b)==history(a1,b)
        restore(recovered,devicebackup,registry,expected=1)
        assert (recovered/"vault.json").is_file()
        # An older root archive requires a fresh independently held registry
        # before authorizing devices. Import a newer revocation and prove the
        # recovered root cannot reintroduce the revoked device.
        revoked=base/"revoked.json"
        call(P+["revoke","--root",ar,"--device",ma["device"],"--output",revoked],[("Type YES","YES"),*UNLOCK],"DEVICE_REVOKED")
        recovered_root=base/"alice-root-restored"
        restore(recovered_root,rootbackup)
        assert (recovered_root/"registry-recovery-required").is_file()
        assert (recovered_root/"root-authority-only").is_file()
        call(P+["refresh","--root",recovered_root,"--output",base/"blocked.json"],UNLOCK,None,expected=1)
        call(["terminal","recover-registry","--data-dir",recovered_root,"--registry",revoked],[("Type YES","YES"),*UNLOCK],"ROOT_REGISTRY_RECOVERED")
        out=call(P+["list","--root",recovered_root],UNLOCK,None)
        assert '"state":"revoked"' in out
        revoked_dev=base/"revoked-restore"
        restore(revoked_dev,devicebackup,revoked)
        call(P+["account-history","--dir",revoked_dev,"--friend",b],UNLOCK,None,expected=1)
        print("PASS full encrypted backup, wrong-password/no-overwrite checks, same-device history recovery, root recovery fence and revocation preservation",flush=True)
if __name__=="__main__":main()
