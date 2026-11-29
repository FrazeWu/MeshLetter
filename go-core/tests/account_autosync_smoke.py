#!/usr/bin/env python3
"""Opt-in directory and encrypted sibling sync with disjoint online periods."""
import json,pathlib,subprocess,sys,tempfile,time,select,sqlite3,socket,os
binary=str(pathlib.Path(sys.argv[1]).resolve());pw='test-only-long-password'
def args(root,*cmd):return [binary,'account','--dir',str(root),*map(str,cmd)]
def run(root,*cmd,body=None,ok=True):
    p=subprocess.run(args(root,*cmd),input=pw+'\n'+(body+'\n' if body is not None else ''),text=True,capture_output=True,timeout=20)
    assert (p.returncode==0)==ok,(cmd,p.stderr,p.stdout)
    return p.stdout.strip()
def start(cmd,password=None):
    p=subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True)
    if password:p.stdin.write(password+'\n');p.stdin.flush()
    p.stdin.close()
    try:
        assert select.select([p.stdout],[],[],15)[0],'listen timeout'
        line=p.stdout.readline().strip();assert line.startswith('LISTEN '),line
        return p,line.split()[1]
    except BaseException:stop(p);raise
def stop(p):
    if p and p.poll() is None:
        p.terminate()
        try:p.wait(10)
        except subprocess.TimeoutExpired:p.kill();p.wait()
def until(f,secs=55):
    end=time.monotonic()+secs
    while time.monotonic()<end:
        result=f()
        if result:return result
        time.sleep(.25)
    raise AssertionError('deadline')
def port():
    with socket.socket() as s:s.bind(('127.0.0.1',0));return s.getsockname()[1]
def history(d,friend):return json.loads(run(d,'history','--peer',friend,'--limit',100))
def line(d,friend,text):
    return next((r for r in history(d,friend) if r['Text']==text),{})
def rows(box):
    with sqlite3.connect(box/'mailbox-v1.db',timeout=3) as db:
        return db.execute("SELECT recipient,sender,id,length(packet),length(receipt) FROM account_mail ORDER BY recipient,id").fetchall()
with tempfile.TemporaryDirectory(prefix='p2pchat-auto-sync-') as d:
    base=pathlib.Path(d);ar,br,a1,a2,b1,b2,m1,m2=[base/x for x in ('alice','bob','alice-one','alice-two','bob-one','bob-two','mail1','mail2')]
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
    ports={m1:port(),m2:port()};procs=[]
    def box(root):
        p,r=start([binary,'mailbox','--dir',str(root),'--listen',f'/ip4/127.0.0.1/tcp/{ports[root]}',*[v for dev in (a1,a2,b1,b2) for v in ('--allow',ids[dev])]])
        procs.append(p);return p,r
    def device(root,*routes):
        p,r=start(args(root,'run','--auto-sync',*[v for route in routes for v in ('--mailbox',route)]),pw)
        procs.append(p);return p,r
    def close(p):stop(p);procs.remove(p)
    try:
        pm1,r1=box(m1);pm2,r2=box(m2)
        def cards(node):
            with sqlite3.connect(node/'mailbox-v1.db',timeout=3) as db:
                return db.execute("SELECT device,friend,record FROM account_directory_cards").fetchall()
        def published(node,dev,friend):
            return any(x[0]==ids[dev] and x[1]==ids[friend] for x in cards(node))
        def envelopes(node,source,target):
            with sqlite3.connect(node/'mailbox-v1.db',timeout=3) as db:
                return db.execute("SELECT id,packet,receipt FROM account_mail WHERE sender=? AND recipient=?",(ids[source],ids[target])).fetchall()
        def siblings(source,target):
            with sqlite3.connect(source/'go-inbox-v1.db',timeout=3) as db:
                return {obj:(digest,json.loads(packet)['body']['header']['id']) for obj,digest,packet in db.execute("SELECT object,digest,packet FROM account_sibling_outbox WHERE device=?",(ids[target],))}
        def allcards(dev):
            return {r['Device'] for r in json.loads(run(dev,'account-mail-list')) if r['Active']}
        assert json.loads(run(a2,'contacts'))==[]
        p,_=device(a2,r1,r2)
        until(lambda:all(published(n,a2,ar) for n in (m1,m2)))
        close(p)
        for target in (b1,b2):
            p,_=device(target,r1,r2)
            until(lambda:all(published(n,target,ar) for n in (m1,m2)))
            close(p)
        messages=[f'offline sibling private fixture {i} 中文' for i in range(7)]
        for msg in messages:run(a1,'queue','--peer',ids[br],body=msg)
        pa,_=device(a1,r1,r2)
        until(lambda:allcards(a1)=={ids[b1],ids[b2]})
        until(lambda:all(len(envelopes(n,a1,t))>=len(messages) for n in (m1,m2) for t in (b1,b2)),90)
        def initial_sync():
            out=siblings(a1,a2)
            if len(out)!=len(messages)+1:return None
            if not all(set(v[1] for v in out.values())<=set(x[0] for x in envelopes(n,a1,a2)) for n in (m1,m2)):return None
            return out
        initial=until(initial_sync,90)
        assert sum(k.startswith('m:') for k in initial)==7
        for n in (m1,m2):
            raw=(n/'mailbox-v1.db').read_bytes()
            assert all(msg.encode() not in raw for msg in messages)
            assert all(json.loads(packet)['card']['body']['version']==2 for _,packet,_ in envelopes(n,a1,a2))
        close(pa)
        print('PASS no manual mailbox cards: directory discovers both offline friend devices; encrypted sibling config and seven messages independently replicated',flush=True)
        close(pm1);close(pm2)
        pm2,rr2=box(m2);assert rr2==r2
        for target in (b1,b2):
            p,_=device(target,r2)
            until(lambda:all(line(target,ids[ar],msg).get('Status')=='received' for msg in messages),90)
            close(p)
        pa,_=device(a1,r2)
        until(lambda:all(line(a1,ids[br],msg).get('Status')=='delivered_all' for msg in messages),90)
        def updated_sync():
            out=siblings(a1,a2)
            keys=[k for k in initial if k.startswith('m:')]
            if any(k not in out or out[k][0]==initial[k][0] for k in keys):return None
            if not set(out[k][1] for k in keys)<=set(x[0] for x in envelopes(m2,a1,a2)):return None
            return out
        until(updated_sync,90)
        close(pa)
        p,_=device(a2,r2)
        until(lambda:len(json.loads(run(a2,'contacts')))==1,90)
        until(lambda:all(line(a2,ids[br],msg).get('Status')=='delivered_all' for msg in messages),90)
        assert len(history(a2,ids[br]))==len(messages)
        until(lambda:allcards(a2)=={ids[b1],ids[b2]})
        close(p)
        print('PASS new sibling obtains signed mutual grants, seven deduplicated history entries and both recipient proofs while source and roots are offline; one restarted replica sufficient',flush=True)
        # Publish a newer root-signed revocation via a friend device. The
        # revoked device has never received that snapshot directly.
        revoked=base/'revoked.json';revoked.write_text(run(br,'device-revoke','--peer',ids[b2]))
        run(a1,'account-registry','--account',ids[br],'--file',revoked)
        pa,_=device(a1,r2)
        def seq(node):
            with sqlite3.connect(node/'mailbox-v1.db',timeout=3) as db:
                row=db.execute("SELECT record FROM account_directory_registry WHERE root=?",(ids[br],)).fetchone()
                return json.loads(row[0])['body']['sequence'] if row else 0
        until(lambda:seq(m2)==3)
        close(pa)
        p,_=device(b2,r2)
        until(lambda:json.loads(run(b2,'account-mode'))['Sequence']==3)
        assert not json.loads(run(b2,'account-mode'))['Active']
        run(b2,'queue','--peer',ids[ar],body='revoked',ok=False)
        close(p)
        p,_=device(a2,r2)
        until(lambda:json.loads(run(a2,'account-registry-export','--account',ids[br]))['body']['sequence']==3)
        assert ids[b2] not in allcards(a2)
        close(p)
        print('PASS newer registry converges through directory without simultaneous devices; revoked device learns own revocation, no active card and rollback denied',flush=True)
        run(a2,'account-registry','--account',ids[br],'--file',breg,ok=False)
    finally:
        for p in reversed(procs):stop(p)
