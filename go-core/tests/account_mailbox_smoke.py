#!/usr/bin/env python3
"""Account mailbox fanout through two replicas with disjoint endpoint sessions."""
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
with tempfile.TemporaryDirectory(prefix='p2pchat-account-mail-') as d:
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
    for root in (a1,a2):run(root,'account-import','--peer',ids[br],'--own-file',agr,'--file',bgr)
    for root in (b1,b2):run(root,'account-import','--peer',ids[ar],'--own-file',bgr,'--file',agr)
    ports={m1:port(),m2:port()};procs=[]
    def box(root):
        p,r=start([binary,'mailbox','--dir',str(root),'--listen',f'/ip4/127.0.0.1/tcp/{ports[root]}',*[v for dev in (a1,a2,b1,b2) for v in ('--allow',ids[dev])]])
        procs.append(p);return p,r
    def device(root,*routes):
        p,r=start(args(root,'run',*[v for route in routes for v in ('--mailbox',route)]),pw)
        procs.append(p);return p,r
    def close(p):stop(p);procs.remove(p)
    try:
        pm1,r1=box(m1);pm2,r2=box(m2)
        for target in (b1,b2):
            card=base/(target.name+'.mail-card')
            card.write_text(run(target,'account-mail-card','--peer',ids[ar],'--mailbox',r1,'--mailbox',r2))
            run(a1,'account-mail-import','--peer',ids[a2],'--file',card,ok=False)
            bad=json.loads(card.read_text());bad['body']['encryption_key']='A'*43
            forged=base/'forged.json';forged.write_text(json.dumps(bad))
            run(a1,'account-mail-import','--peer',ids[target],'--file',forged,ok=False)
            run(a1,'account-mail-import','--peer',ids[target],'--file',card)
        assert len(json.loads(run(a1,'account-mail-list')))==2
        payloads=['account offline confidential fixture 中文','second account message '*170]
        for text in payloads:run(a1,'queue','--peer',ids[br],body=text)
        pa,_=device(a1,r1,r2)
        until(lambda:len(rows(m1))==len(rows(m2))==4)
        for text in payloads:
            until(lambda:line(a1,ids[br],text).get('StoredDevices')==2)
            assert line(a1,ids[br],text)['Status']=='stored_awaiting_receipt'
        assert all(row[3]>0 and row[4] is None for node in (m1,m2) for row in rows(node))
        for node in (m1,m2):
            raw=(node/'mailbox-v1.db').read_bytes()
            assert all(text.encode() not in raw for text in payloads)
        print('PASS both independent replicas store device-addressed ciphertext while every recipient and root is offline; storage is not delivery',flush=True)
        close(pa);close(pm1);close(pm2)
        pm2,rr2=box(m2);assert rr2==r2
        for target in (b1,b2):
            pb,_=device(target,r2)
            until(lambda:all(line(target,ids[ar],text).get('Status')=='received' for text in payloads))
            until(lambda:all(row[3]==0 and row[4]>0 for row in rows(m2) if row[0]==ids[target]))
            assert len(history(target,ids[ar]))==2
            close(pb)
        print('PASS sender remains offline, recipients independently decrypt and commit deduplicated messages; node replaces payload with signed receipts after restart',flush=True)
        pa,_=device(a1,r2)
        until(lambda:all(line(a1,ids[br],text).get('Status')=='delivered_all' for text in payloads))
        assert all(line(a1,ids[br],text)['DeliveredDevices']==2 for text in payloads)
        close(pa)
        print('PASS sender obtains both device-signed delivery proofs while both recipient devices are offline',flush=True)
        pm1,rr1=box(m1);assert rr1==r1
        for target in (b1,b2):
            pb,_=device(target,r1)
            until(lambda:all(row[3]==0 and row[4]>0 for row in rows(m1) if row[0]==ids[target]))
            assert len(history(target,ids[ar]))==2
            close(pb)
        print('PASS recovered second replica is acknowledged without duplicate logical messages',flush=True)
        revoked=base/'revoked.json';revoked.write_text(run(br,'device-revoke','--peer',ids[b2]))
        run(a1,'account-registry','--account',ids[br],'--file',revoked)
        for target in (b1,b2):run(target,'account-registry','--account',ids[br],'--file',revoked)
        text='only current device receives after revoke'
        run(a1,'queue','--peer',ids[br],body=text)
        pa,_=device(a1,r1,r2)
        until(lambda:len(rows(m1))==len(rows(m2))==5)
        assert all(sum(row[0]==ids[b2] for row in rows(node))==2 for node in (m1,m2))
        close(pa)
        pb,_=device(b1,r2)
        until(lambda:line(b1,ids[ar],text).get('Status')=='received')
        close(pb)
        pb,_=device(b2,r2)
        time.sleep(1)
        assert not line(b2,ids[ar],text)
        close(pb)
        print('PASS newer signed revocation prevents new deposits to revoked device and its receiving runtime cannot accept new content',flush=True)
    finally:
        for p in reversed(procs):stop(p)
