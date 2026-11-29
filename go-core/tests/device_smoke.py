#!/usr/bin/env python3
"""Independent key registration, explicit fingerprint approval, revocation and rollback."""
import json,pathlib,subprocess,sys,tempfile
binary=str(pathlib.Path(sys.argv[1]).resolve());pw='test-only-long-password'
def run(root,*args,ok=True):
    p=subprocess.run([binary,'profile','--dir',str(root),*args],input=pw+'\n',text=True,capture_output=True,timeout=15)
    assert (p.returncode==0)==ok,(args,p.stderr,p.stdout)
    return p.stdout.strip()
with tempfile.TemporaryDirectory() as d:
    root=pathlib.Path(d);a=root/'authority';b=root/'device'
    aid=json.loads(run(a,'register','--name','alice','--display','Alice'))['Peer']
    bid=json.loads(run(b,'register','--name','device','--display','Device'))['Peer'];assert aid!=bid
    req=root/'request.json';req.write_text(run(b,'device-request','--account',aid,'--label','Laptop'))
    run(a,'device-approve','--peer',aid,'--file',str(req),ok=False)
    grant=root/'grant.json';grant.write_text(run(a,'device-approve','--peer',bid,'--file',str(req)))
    assert json.loads(run(b,'device-import','--account',aid,'--file',str(grant)))['active']
    run(a,'device-approve','--peer',bid,'--file',str(req),ok=False)
    assert json.loads(run(b,'device-check','--account',aid))['sequence']==1
    revoke=root/'revoke.json';revoke.write_text(run(a,'device-revoke','--peer',bid))
    run(b,'device-import','--account',aid,'--file',str(revoke),ok=False)
    run(b,'device-check','--account',aid,ok=False)
    run(b,'device-import','--account',aid,'--file',str(grant),ok=False)
    refreshed=root/'refresh.json';refreshed.write_text(run(a,'device-refresh'))
    run(b,'device-import','--account',aid,'--file',str(refreshed),ok=False)
    assert json.loads(refreshed.read_text())['body']['sequence']==3
    run(b,'device-check','--account',aid,ok=False)
    print('PASS independent keys, fingerprint approval, replay rejection, persisted revocation, rollback refusal and refresh')
