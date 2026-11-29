#!/usr/bin/env python3
"""32 MiB streaming transfer, fully asynchronous opt-in sibling cache and relay."""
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
with tempfile.TemporaryDirectory(prefix='p2pchat-offline-cache-') as d:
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
    def device(root,*options):
        p,r=start(args(root,'run',*options),pw)
        procs.append(p);return p,r
    def close(p):stop(p);procs.remove(p)
    try:
        def file_status(dev,tid):
            return next((r for r in json.loads(run(dev,'files')) if r['ID']==tid),{})
        def offer(dev,tid):
            return next((r for r in history(dev,ids[ar]) if r.get('File',{}).get('ID')==tid),None)
        def cards(node,device,friend):
            with sqlite3.connect(node/'mailbox-v1.db',timeout=3) as db:
                row=db.execute("SELECT record FROM account_directory_cards WHERE device=? AND friend=?",(ids[device],ids[friend])).fetchone()
                return json.loads(row[0])['body'] if row else {}
        def spool(node,tid,source,target):
            with sqlite3.connect(node/'mailbox-v1.db',timeout=3) as db:
                row=db.execute("SELECT state,(SELECT count(*) FROM file_spool_chunks k WHERE k.sender=f.sender AND k.recipient=f.recipient AND k.id=f.id),ticket,receipt FROM file_spool f WHERE f.id=? AND f.sender=? AND f.recipient=?",(tid,ids[source],ids[target])).fetchone()
                return row or ('',0,None,None)
        def mail_has(node,source,target):
            with sqlite3.connect(node/'mailbox-v1.db',timeout=3) as db:
                return db.execute("SELECT count(*) FROM account_mail WHERE sender=? AND recipient=?",(ids[source],ids[target])).fetchone()[0]
        pm1,r1=box(m1)
        # No sender/receiver/sibling process is online together at any point.
        pc,rc=device(a2,'--auto-sync','--file-relay','--mailbox',r1)
        until(lambda:cards(m1,a2,ar).get('file_relay') is True)
        close(pc)
        source=base/'stream-private-32m.bin'
        block=b'STREAM_PRIVATE_FIXTURE'+bytes(range(256))*255
        with source.open('wb') as f:
            for i in range(512):
                f.write((block+i.to_bytes(4,'big')).ljust(65536,b'Z'))
        assert source.stat().st_size==33554432
        def sha(p):
            h=hashlib.sha256()
            with p.open('rb') as f:
                for block in iter(lambda:f.read(65536),b''):h.update(block)
            return h.hexdigest()
        want=sha(source)
        too_big=base/'too-large.bin'
        with too_big.open('wb') as f:f.truncate(33554433)
        run(a1,'file-send','--peer',ids[br],'--file',too_big,ok=False)
        tid=run(a1,'file-send','--peer',ids[br],'--file',source).split()[1]
        pa,ra=device(a1,'--auto-sync','--mailbox',r1)
        until(lambda:spool(m1,tid,a1,a2)[:2]==('stored',512),240)
        until(lambda:mail_has(m1,a1,a2)>=1)
        until(lambda:file_status(a1,tid).get('SiblingStoredReplicas')==1)
        assert file_status(a1,tid).get('StoredReplicas',0)==0
        assert file_status(a1,tid).get('DeliveredDevices',0)==0
        ticket=json.loads(spool(m1,tid,a1,a2)[2])['body']
        assert ticket['version']==4 and ticket['author']==ids[a1] and ticket['sender']==ids[a1]
        assert ticket['account_card']['body']['file_relay'] is True
        assert 'key' not in ticket and 'name' not in ticket
        assert len(ticket['hashes'])==512
        close(pa)
        print('PASS streaming 32 MiB source, +1 byte refused, 512 encrypted chunks in explicitly opted-in sibling mailbox; original sender offline',flush=True)
        # Publish disabled consent while the origin is offline. A disabled
        # device can sync invitation history, but must not cache the payload.
        pc,rc=device(a2,'--auto-sync','--mailbox',r1)
        until(lambda:cards(m1,a2,ar) and not cards(m1,a2,ar).get('file_relay',False))
        until(lambda:offer(a2,tid) or any(r.get('File',{}).get('ID')==tid for r in history(a2,ids[br])))
        time.sleep(1)
        assert not file_status(a2,tid)
        close(pc)
        pc,rc=device(a2,'--auto-sync','--file-relay','--mailbox',r1)
        until(lambda:cards(m1,a2,ar).get('file_relay') is True)
        until(lambda:0<file_status(a2,tid).get('Chunks',0)<512,120)
        close(pc)
        partial=file_status(a2,tid)['Chunks'];assert 0<partial<512
        pc,rc=device(a2,'--auto-sync','--file-relay','--mailbox',r1)
        until(lambda:file_status(a2,tid).get('State')=='offered' and file_status(a2,tid).get('Chunks')==512,240)
        until(lambda:spool(m1,tid,a1,a2)[:2]==('delivered',0),90)
        receipt=json.loads(spool(m1,tid,a1,a2)[3])['body']
        assert 'payload' not in receipt
        assert file_status(a2,tid).get('DeliveredDevices',0)==0
        close(pc)
        print('PASS disabling cache consent prevents local caching; re-enabled sibling independently resumes 32 MiB after restart, verifies whole file and emits cache-only receipt',flush=True)
        # Register only one friend recipient with the directory, while the
        # original and cache device stay offline.
        pb,rb=device(b1,'--auto-sync','--mailbox',r1)
        until(lambda:cards(m1,b1,ar).get('device')==ids[b1])
        close(pb)
        pc,rc=device(a2,'--auto-sync','--file-relay','--mailbox',r1)
        until(lambda:spool(m1,tid,a2,b1)[:2]==('stored',512),240)
        ticket=json.loads(spool(m1,tid,a2,b1)[2])['body']
        assert ticket['version']==3 and ticket['author']==ids[a1] and ticket['sender']==ids[a2]
        close(pc)
        pb,rb=device(b1,'--auto-sync','--mailbox',r1)
        until(lambda:offer(b1,tid),90)
        assert not file_status(b1,tid)
        run(b1,'file-accept','--peer',ids[ar],'--message',tid)
        until(lambda:file_status(b1,tid).get('State')=='confirmed',240)
        out=base/'32m-recipient-output.bin';run(b1,'file-save','--peer',ids[ar],'--transfer',tid,'--file',out)
        assert sha(out)==want
        close(pb)
        print('PASS complete 32 MiB file forwarded by offline-initialized sibling through mailbox, explicit friend consent, final SHA-256 matches; no endpoint sessions overlap',flush=True)
        pc,rc=device(a2,'--auto-sync','--file-relay','--mailbox',r1)
        until(lambda:file_status(a2,tid).get('DeliveredDevices')==1)
        def notice():
            with sqlite3.connect(a2/'go-inbox-v1.db',timeout=3) as db:
                row=db.execute("SELECT packet FROM account_sibling_outbox WHERE object LIKE ? AND device=?",("f:receipt:%:"+tid+":%",ids[a1])).fetchone()
                if not row:return False
                mid=json.loads(row[0])['body']['header']['id']
            with sqlite3.connect(m1/'mailbox-v1.db',timeout=3) as db:
                return db.execute("SELECT count(*) FROM account_mail WHERE id=? AND recipient=?",(mid,ids[a1])).fetchone()[0]
        until(notice,90)
        close(pc)
        pa,ra=device(a1,'--auto-sync','--mailbox',r1)
        until(lambda:file_status(a1,tid).get('DeliveredDevices')==1 and file_status(a1,tid).get('CachedDevices')==1,90)
        assert file_status(a1,tid)['State']=='delivered_some'
        close(pa)
        print('PASS recipient proof converges back to original sender asynchronously; sibling cache proof never counted as friend delivery',flush=True)
    finally:
        for p in reversed(procs):stop(p)
