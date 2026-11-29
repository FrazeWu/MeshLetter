#!/usr/bin/env python3
"""Direct account files and sender-device relay with no original sender online."""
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
with tempfile.TemporaryDirectory(prefix='p2pchat-direct-file-') as d:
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
        source=base/'large-private.bin'
        payload=(b'DIRECT_PRIVATE_FIXTURE'+bytes(range(256))*32768)[:8388608]
        source.write_bytes(payload)
        # No mailbox cards, routes or public servers.
        transfer=run(a1,'file-send','--peer',ids[br],'--file',source).split()[1]
        too_big=base/'too-large.bin'
        with too_big.open('wb') as f:f.truncate(33554433)
        run(a1,'file-send','--peer',ids[br],'--file',too_big,ok=False)
        pa,ra=device(a1)
        pb,rb=device(b1,'--connect',ra)
        until(lambda:offer(b1,transfer))
        assert not file_status(b1,transfer)
        run(b1,'file-accept','--peer',ids[ar],'--message',transfer)
        until(lambda:0<file_status(b1,transfer).get('Chunks',0)<128)
        close(pb)
        assert 0<file_status(b1,transfer)['Chunks']<128
        pb,rb=device(b1,'--connect',ra)
        until(lambda:file_status(b1,transfer).get('State')=='confirmed',100)
        out=base/'direct-output.bin'
        run(b1,'file-save','--peer',ids[ar],'--transfer',transfer,'--file',out)
        assert hashlib.sha256(out.read_bytes()).digest()==hashlib.sha256(payload).digest()
        until(lambda:file_status(a1,transfer).get('DeliveredDevices')==1)
        assert file_status(a1,transfer)['State']=='delivered_some'
        close(pb)
        print('PASS 8 MiB direct, no mailbox cards, explicit consent, interrupted resume, hash and signed partial delivery; 32 MiB + 1 rejected',flush=True)
        # Relay must cache the signed original encrypted file, then the origin
        # can go offline. Use a separate file to test both network paths.
        source=base/'relay-private.bin'
        payload=(b'RELAY_PRIVATE_FIXTURE'+bytes(range(256))*10240)[:2621440]
        source.write_bytes(payload)
        relay_id=run(a1,'file-send','--peer',ids[br],'--file',source).split()[1]
        pc,rc=device(a2,'--file-relay','--connect',ra)
        until(lambda:file_status(a2,relay_id).get('State')=='offered' and file_status(a2,relay_id).get('Chunks')==40,100)
        # Cache bytes must be identical ciphertext, not re-encrypted.
        def chunks(dev,tid):
            with sqlite3.connect(dev/'go-inbox-v1.db',timeout=3) as db:
                return db.execute("SELECT idx,data FROM account_file_chunks WHERE id=? ORDER BY idx",(tid,)).fetchall()
        assert chunks(a1,relay_id)==chunks(a2,relay_id)
        close(pa)
        pb,rb=device(b1,'--connect',rc)
        until(lambda:offer(b1,relay_id))
        assert not file_status(b1,relay_id)
        run(b1,'file-accept','--peer',ids[ar],'--message',relay_id)
        until(lambda:file_status(b1,relay_id).get('State')=='confirmed',90)
        out=base/'relay-direct-output.bin';run(b1,'file-save','--peer',ids[ar],'--transfer',relay_id,'--file',out)
        assert out.read_bytes()==payload
        until(lambda:file_status(a2,relay_id).get('DeliveredDevices')==1)
        close(pb);close(pc)
        print('PASS verified sender sibling cache serves direct while original device and roots are offline',flush=True)
        # No sender sibling and receiver are online together for this transfer.
        pm1,r1=box(m1)
        def sibling_published(dev):
            with sqlite3.connect(m1/'mailbox-v1.db',timeout=3) as db:
                return db.execute("SELECT count(*) FROM account_directory_cards WHERE device=? AND friend=?",(ids[dev],ids[ar])).fetchone()[0]
        pa,ra=device(a1,'--auto-sync','--mailbox',r1)
        until(lambda:sibling_published(a1))
        close(pa)
        card=base/'bob-two.card'
        card.write_text(run(b2,'account-mail-card','--peer',ids[ar],'--mailbox',r1))
        run(a2,'account-mail-import','--peer',ids[b2],'--file',card)
        pc,rc=device(a2,'--file-relay','--auto-sync','--mailbox',r1)
        def spooled():
            with sqlite3.connect(m1/'mailbox-v1.db',timeout=3) as db:
                return db.execute("SELECT sender,recipient,state,(SELECT count(*) FROM file_spool_chunks k WHERE k.sender=f.sender AND k.recipient=f.recipient AND k.id=f.id),ticket FROM file_spool f WHERE f.id=?",(relay_id,)).fetchall()
        def stored():
            rows=spooled()
            return len(rows)==1 and rows[0][:4]==(ids[a2],ids[b2],'stored',40)
        until(stored,120)
        ticket=json.loads(spooled()[0][4])['body']
        assert ticket['version']==3 and ticket['author']==ids[a1] and ticket['sender']==ids[a2]
        close(pc)
        pb,rb=device(b2,'--mailbox',r1)
        until(lambda:offer(b2,relay_id))
        run(b2,'file-accept','--peer',ids[ar],'--message',relay_id)
        until(lambda:file_status(b2,relay_id).get('State')=='confirmed',90)
        out=base/'relay-mail-output.bin';run(b2,'file-save','--peer',ids[ar],'--transfer',relay_id,'--file',out)
        assert out.read_bytes()==payload
        close(pb)
        pc,rc=device(a2,'--file-relay','--auto-sync','--mailbox',r1)
        until(lambda:file_status(a2,relay_id).get('State')=='delivered_all',90)
        # Signed file notices arrive through encrypted sibling sync, not a
        # simultaneous direct connection to the relay.
        def notices(dev,tid,kind):
            with sqlite3.connect(dev/'go-inbox-v1.db',timeout=3) as db:
                return [json.loads(r[0])['body']['header']['id'] for r in db.execute("SELECT packet FROM account_sibling_outbox WHERE object LIKE ? AND device=?",("f:"+kind+":%:"+tid+":%",ids[a1] if dev==a2 else ids[a2]))]
        def mail_has(ids_to_find,target):
            if not ids_to_find:return False
            with sqlite3.connect(m1/'mailbox-v1.db',timeout=3) as db:
                return all(db.execute("SELECT count(*) FROM account_mail WHERE id=? AND recipient=?",(mid,ids[target])).fetchone()[0] for mid in ids_to_find)
        until(lambda:len(notices(a2,relay_id,'receipt'))==2 and mail_has(notices(a2,relay_id,'receipt'),a1),90)
        close(pc)
        pa,ra=device(a1,'--auto-sync','--mailbox',r1)
        until(lambda:file_status(a1,relay_id).get('State')=='delivered_all',90)
        print('PASS sibling re-uploads 2.5 MiB via independent mailbox; receiver and relay never overlap online; original learns both signed payload receipts via encrypted offline sibling sync',flush=True)
        # Signed cancellation propagates to reachable sibling and rejects later
        # accept on a recipient that observed the cancellation.
        pc,rc=device(a2,'--file-relay','--auto-sync','--mailbox',r1,'--connect',ra)
        cancelled=run(a1,'file-send','--peer',ids[br],'--file',source).split()[1]
        until(lambda:file_status(a2,cancelled).get('State')=='offered',100)
        close(pc)
        run(a1,'file-cancel','--peer',ids[br],'--transfer',cancelled)
        until(lambda:mail_has(notices(a1,cancelled,'cancel'),a2),90)
        close(pa)
        pc,rc=device(a2,'--file-relay','--auto-sync','--mailbox',r1)
        until(lambda:file_status(a2,cancelled).get('State')=='cancelled')
        assert file_status(a2,cancelled)['Chunks']==0
        close(pc)
        pa,ra=device(a1)
        pb,rb=device(b1,'--connect',ra)
        until(lambda:offer(b1,cancelled))
        def observed_cancel():
            with sqlite3.connect(b1/'go-inbox-v1.db',timeout=3) as db:
                return db.execute("SELECT count(*) FROM account_file_cancellations WHERE id=?",(cancelled,)).fetchone()[0]
        until(observed_cancel)
        run(b1,'file-accept','--peer',ids[ar],'--message',cancelled,ok=False)
        close(pb)
        print('PASS signed cancellation reaches offline sibling and connected friend, drops cached ciphertext, and rejects late acceptance',flush=True)
        # Revoked sibling cannot serve or obtain new data under known registry.
        revoked=base/'revoked.json';revoked.write_text(run(ar,'device-revoke','--peer',ids[a2]))
        run(a1,'account-registry','--account',ids[ar],'--file',revoked)
        run(b1,'account-registry','--account',ids[ar],'--file',revoked)
        run(a2,'account-registry','--account',ids[ar],'--file',revoked)
        assert not json.loads(run(a2,'account-mode'))['Active']
        run(a2,'file-send','--peer',ids[br],'--file',source,ok=False)
        print('PASS known revoked sender device denied new file queue',flush=True)
    finally:
        for p in reversed(procs):stop(p)
