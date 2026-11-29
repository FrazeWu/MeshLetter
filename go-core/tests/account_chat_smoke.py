#!/usr/bin/env python3
"""Root-offline account fanout, sibling sync, signed registry convergence."""
import json,pathlib,subprocess,sys,tempfile,time,select,sqlite3
binary=str(pathlib.Path(sys.argv[1]).resolve());pw='test-only-long-password'
def args(root,*cmd):return [binary,'account','--dir',str(root),*map(str,cmd)]
def run(root,*cmd,body=None,ok=True):
    p=subprocess.run(args(root,*cmd),input=pw+'\n'+(body+'\n' if body is not None else ''),text=True,capture_output=True,timeout=15)
    assert (p.returncode==0)==ok,(cmd,p.stderr,p.stdout)
    return p.stdout.strip()
def start(root,*routes):
    opts=[v for r in routes for v in ('--connect',r)]
    p=subprocess.Popen(args(root,'run',*opts),stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True)
    p.stdin.write(pw+'\n');p.stdin.flush();p.stdin.close()
    try:
        assert select.select([p.stdout],[],[],15)[0],'listen timeout'
        line=p.stdout.readline().strip();assert line.startswith('LISTEN '),line
        return p,line.split()[1]
    except BaseException:stop(p);raise
def stop(p):
    if p and p.poll() is None:
        p.terminate()
        try:p.wait(8)
        except subprocess.TimeoutExpired:p.kill();p.wait()
def until(f,secs=35):
    end=time.monotonic()+secs
    while time.monotonic()<end:
        result=f()
        if result:return result
        time.sleep(.25)
    raise AssertionError('deadline')
def history(d,friend):return json.loads(run(d,'history','--peer',friend))
def state(d):return json.loads(run(d,'account-mode'))
def has(d,friend,text,status=None):
    return any(m['Text']==text and (status is None or m['Status']==status) for m in history(d,friend))
with tempfile.TemporaryDirectory(prefix='p2pchat-account-') as d:
    base=pathlib.Path(d);ar,br,a1,a2,b1,b2=[base/x for x in ('alice','bob','alice-one','alice-two','bob-one','bob-two')]
    ids={}
    for root in (ar,br):ids[root]=json.loads(run(root,'root','--name',root.name,'--display',root.name))['Peer']
    for root,parent in ((a1,ar),(a2,ar),(b1,br),(b2,br)):ids[root]=json.loads(run(root,'join','--account',ids[parent],'--name',root.name,'--display',root.name))['Peer']
    def authorize(root,devices):
        registry=base/(root.name+'.registry')
        for device in devices:
            req=base/(device.name+'.request')
            req.write_text(run(device,'device-request','--account',ids[root],'--label',device.name))
            registry.write_text(run(root,'device-approve','--peer',ids[device],'--file',req))
        for device in devices:
            run(device,'device-import','--account',ids[root],'--file',registry)
            run(device,'account-enable','--account',ids[root])
        return registry
    areg=authorize(ar,(a1,a2));breg=authorize(br,(b1,b2))
    agr=base/'a.grant';bgr=base/'b.grant'
    agr.write_text(run(ar,'account-grant','--peer',ids[br]))
    bgr.write_text(run(br,'account-grant','--peer',ids[ar]))
    for root in (a1,):run(root,'account-import','--peer',ids[br],'--own-file',agr,'--file',bgr)
    for root in (b1,b2):run(root,'account-import','--peer',ids[ar],'--own-file',bgr,'--file',agr)
    procs=[]
    try:
        first='root-offline account fanout fixture'
        run(a1,'queue','--peer',ids[br],body=first)
        p1,r1=start(a1);procs.append(p1)
        p3,r3=start(b1,r1);procs.append(p3)
        until(lambda:has(b1,ids[ar],first,'received'))
        until(lambda:has(a1,ids[br],first,'delivered_some'))
        print('PASS roots offline, one recipient device durably receives; partial signed receipt',flush=True)
        p2,r2=start(a2,r1);procs.append(p2)
        until(lambda:any(c['Peer']==ids[br] and c['Status']=='active' for c in json.loads(run(a2,'contacts'))))
        print('PASS fresh sibling automatically receives both root-signed friend grants and registry',flush=True)
        p4,r4=start(b2,r1,r2,r3);procs.append(p4)
        until(lambda:has(b2,ids[ar],first,'received'))
        until(lambda:has(a1,ids[br],first,'delivered_all'))
        until(lambda:has(a2,ids[br],first,'delivered_all'))
        assert len(history(a1,ids[br]))==len(history(a2,ids[br]))==len(history(b1,ids[ar]))==len(history(b2,ids[ar]))==1
        second='reply from independent sibling'
        run(b2,'queue','--peer',ids[ar],body=second)
        until(lambda:has(a1,ids[br],second,'received') and has(a2,ids[br],second,'received'))
        until(lambda:has(b1,ids[ar],second,'delivered_all'))
        for root in (a1,a2,b1,b2):
            db=(root/'go-inbox-v1.db').read_bytes()
            assert first.encode() not in db and second.encode() not in db
        print('PASS late devices synchronize both directions and recipient proofs; encrypted local history, deduplication',flush=True)
        stop(p4);procs.remove(p4)
        revoked=base/'revoked.registry';revoked.write_text(run(br,'device-revoke','--peer',ids[b2]))
        run(b1,'account-registry','--account',ids[br],'--file',revoked)
        def seq(root,account):
            return json.loads(run(root,'account-registry-export','--account',ids[account]))['body']['sequence']
        until(lambda:seq(a1,br)==3 and seq(a2,br)==3)
        # Revoked device starts with its old registry. Known peers may deliver a
        # public signed revocation snapshot, but no message content.
        p4,r4=start(b2,r1,r2,r3);procs.append(p4)
        until(lambda:state(b2)['Sequence']==3 and not state(b2)['Active'])
        run(b2,'queue','--peer',ids[ar],body='revoked-device message',ok=False)
        run(a1,'account-registry','--account',ids[br],'--file',breg,ok=False)
        third='post-revocation message'
        run(a1,'queue','--peer',ids[br],body=third)
        until(lambda:has(b1,ids[ar],third,'received') and has(a2,ids[br],third,'delivered_all'))
        assert not has(b2,ids[ar],third)
        assert not has(a1,ids[br],'revoked-device message')
        print('PASS registry revocation converges between connected devices; stale rollback and revoked send denied; no post-revocation delivery',flush=True)
        stop(p2);procs.remove(p2)
        p2,r2=start(a2,r1,r3);procs.append(p2)
        until(lambda:has(a2,ids[br],third,'delivered_all'))
        assert len(history(a2,ids[br]))==3
        print('PASS restart preserves signed history and receipts',flush=True)
    finally:
        for p in reversed(procs):stop(p)
