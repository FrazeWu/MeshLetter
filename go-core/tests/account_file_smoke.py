#!/usr/bin/env python3
"""Account file fanout, independent consent and resumable replicated ciphertext."""
import json,pathlib,subprocess,sys,tempfile,time,select,sqlite3,socket,os,hashlib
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
with tempfile.TemporaryDirectory(prefix='p2pchat-account-file-') as d:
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
        source=base/'private-account-fixture.bin'
        payload=(b'ACCOUNT_FILE_PRIVATE_FIXTURE'+bytes(range(256))*4096)[:1048576]
        source.write_bytes(payload)
        transfer=run(a1,'file-send','--peer',ids[br],'--file',source).split()[1]
        def file_status(dev,tid):
            return next((r for r in json.loads(run(dev,'files')) if r['ID']==tid),{})
        def spool(node,tid):
            with sqlite3.connect(node/'mailbox-v1.db',timeout=3) as db:
                return db.execute("SELECT recipient,state,(SELECT count(*) FROM file_spool_chunks k WHERE k.sender=f.sender AND k.recipient=f.recipient AND k.id=f.id) FROM file_spool f WHERE id=? ORDER BY recipient",(tid,)).fetchall()
        def offered(dev):
            return next((r for r in history(dev,ids[ar]) if r.get('File',{}).get('ID')==transfer),None)
        pa,_=device(a1,r1,r2)
        until(lambda:all(len(spool(n,transfer))==2 and all(r[1:] == ('stored',16) for r in spool(n,transfer)) for n in (m1,m2)),90)
        until(lambda:file_status(a1,transfer).get('StoredReplicas')==4)
        assert file_status(a1,transfer)['State']=='offered'
        for node in (m1,m2):
            assert payload[:128] not in (node/'mailbox-v1.db').read_bytes()
            assert source.name.encode() not in (node/'mailbox-v1.db').read_bytes()
            with sqlite3.connect(node/'mailbox-v1.db') as db:
                for (raw,) in db.execute("SELECT ticket FROM file_spool WHERE id=?",(transfer,)):
                    b=json.loads(raw)['body']
                    assert b['version']==2 and 'key' not in b and 'name' not in b and 'sha256' not in b
        assert source.name.encode() not in (a1/'go-inbox-v1.db').read_bytes()
        close(pa);close(pm1);close(pm2)
        pm2,rr2=box(m2);assert rr2==r2
        print('PASS four device-addressed replica payloads encrypted; sender and roots offline; one spool restarted, other unavailable',flush=True)
        for i,target in enumerate((b1,b2)):
            pb,_=device(target,r2)
            invite=until(lambda:offered(target))
            assert invite['Text']=='文件邀请：'+source.name
            assert 'account-file-v1' not in invite['Text']
            assert not file_status(target,transfer)
            time.sleep(.3)
            assert not file_status(target,transfer)
            run(target,'file-accept','--peer',ids[ar],'--message',invite['ID'])
            if i==0:
                until(lambda:0<file_status(target,transfer).get('Chunks',0)<16)
                close(pb)
                partial=file_status(target,transfer)['Chunks'];assert 0<partial<16
                pb,_=device(target,r2)
            until(lambda:file_status(target,transfer).get('State')=='confirmed',80)
            out=base/(target.name+'.bin')
            run(target,'file-save','--peer',ids[ar],'--transfer',transfer,'--file',out)
            assert hashlib.sha256(out.read_bytes()).digest()==hashlib.sha256(payload).digest()
            run(target,'file-save','--peer',ids[ar],'--transfer',transfer,'--file',out,ok=False)
            close(pb)
            pa,_=device(a1,r2)
            until(lambda:file_status(a1,transfer).get('DeliveredDevices')==i+1)
            assert file_status(a1,transfer)['State']==('delivered_some' if i==0 else 'delivered_all')
            close(pa)
        assert all(r[1:]==('delivered',0) for r in spool(m2,transfer))
        print('PASS independent consent, resume after restart, exact SHA-256 and no overwrite; partial then all device-signed file receipts with disjoint online sessions',flush=True)
        pm1,rr1=box(m1);assert rr1==r1
        for target in (b1,b2):
            pb,_=device(target,r1)
            until(lambda:all(r[1:]==('delivered',0) for r in spool(m1,transfer) if r[0]==ids[target]))
            close(pb)
        print('PASS recovered redundant replica removed after verified durable completion',flush=True)
        revoked=base/'revoked.json';revoked.write_text(run(br,'device-revoke','--peer',ids[b2]))
        run(a1,'account-registry','--account',ids[br],'--file',revoked)
        run(b1,'account-registry','--account',ids[br],'--file',revoked)
        run(b2,'account-registry','--account',ids[br],'--file',revoked)
        tid=run(a1,'file-send','--peer',ids[br],'--file',source).split()[1]
        pa,_=device(a1,r1,r2)
        until(lambda:all(spool(n,tid)==[(ids[b1],'stored',16)] for n in (m1,m2)),90)
        run(a1,'file-cancel','--peer',ids[br],'--transfer',tid)
        until(lambda:all(spool(n,tid)==[(ids[b1],'cancelled',0)] for n in (m1,m2)))
        assert file_status(a1,tid)['State']=='cancelled'
        close(pa)
        print('PASS known revoked device excluded, cancellation removes all reachable ciphertext copies',flush=True)
    finally:
        for p in reversed(procs):stop(p)
