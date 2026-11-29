#!/usr/bin/env python3
"""Two independent encrypted file replicas, completely disjoint online periods."""
import hashlib,json,pathlib,select,socket,sqlite3,subprocess,sys,tempfile,time
binary=str(pathlib.Path(sys.argv[1]).resolve());pw='test-only-long-password'
def args(root,*cmd):return [binary,'profile','--dir',str(root),*map(str,cmd)]
def run(root,*cmd,ok=True):
    p=subprocess.run(args(root,*cmd),input=pw+'\n',text=True,capture_output=True,timeout=15)
    assert (p.returncode==0)==ok,(cmd,p.stderr,p.stdout)
    return p.stdout.strip()
def start(cmd,password=None):
    p=subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True)
    if password:p.stdin.write(password+'\n');p.stdin.flush()
    p.stdin.close()
    try:
        assert select.select([p.stdout],[],[],15)[0]
        line=p.stdout.readline().strip();assert line.startswith('LISTEN '),line
        return p,line.split()[1]
    except BaseException:stop(p);raise
def stop(p):
    if p and p.poll() is None:
        p.terminate()
        try:p.wait(8)
        except subprocess.TimeoutExpired:p.kill();p.wait()
def port():
    with socket.socket() as s:s.bind(('127.0.0.1',0));return s.getsockname()[1]
def until(f,seconds=50,interval=.2):
    end=time.monotonic()+seconds
    while time.monotonic()<end:
        v=f()
        if v:return v
        time.sleep(interval)
    raise AssertionError('deadline')
def spool(root,tid):
    with sqlite3.connect(root/'mailbox-v1.db',timeout=3) as db:
        return db.execute("SELECT state,(SELECT count(*) FROM file_spool_chunks WHERE id=file_spool.id) FROM file_spool WHERE id=?",(tid,)).fetchone()
def file_state(root,tid):
    with sqlite3.connect(root/'go-inbox-v1.db',timeout=3) as db:
        return db.execute("SELECT state,(SELECT count(*) FROM file_chunks WHERE id=files.id) FROM files WHERE id=?",(tid,)).fetchone()
with tempfile.TemporaryDirectory(prefix='p2pchat-file-replica-') as d:
    root=pathlib.Path(d);a=root/'alice';b=root/'bob';m1=root/'mail1';m2=root/'mail2'
    aid=json.loads(run(a,'register','--name','alice','--display','Alice'))['Peer']
    bid=json.loads(run(b,'register','--name','bob','--display','Bob'))['Peer']
    p1=p2=ap=bp=None;p1port,p2port=port(),port()
    def box(root,port):
        return start([binary,'mailbox','--dir',str(root),'--listen',f'/ip4/127.0.0.1/tcp/{port}','--allow',aid,'--allow',bid])
    try:
        p1,r1=box(m1,p1port);p2,r2=box(m2,p2port)
        flags=['--mailbox',r1,'--mailbox',r2]
        ca=root/'alice.json';cb=root/'bob.json'
        ca.write_text(run(a,'contact','--peer',bid,*flags));cb.write_text(run(b,'contact','--peer',aid,*flags))
        run(a,'add','--peer',bid,'--file',cb);run(b,'add','--peer',aid,'--file',ca)
        src=root/'private-fixture-name.bin';payload=(b'PRIVATE_PAYLOAD_FIXTURE_'+bytes(range(256))*4096)[:1048576];src.write_bytes(payload)
        tid=run(a,'file-send','--peer',bid,'--file',src).split()[1]
        ap,_=start(args(a,'run',*flags),pw)
        until(lambda:spool(m1,tid)==('stored',16) and spool(m2,tid)==('stored',16))
        for boxdir in (m1,m2):
            raw=(boxdir/'mailbox-v1.db').read_bytes()
            assert payload[:128] not in raw and src.name.encode() not in raw
            with sqlite3.connect(boxdir/'mailbox-v1.db') as db:
                record=json.loads(db.execute('SELECT ticket FROM file_spool WHERE id=?',(tid,)).fetchone()[0])
                assert 'key' not in record['body'] and 'token' not in record['body'] and 'name' not in record['body']
        assert file_state(a,tid)==('offered',16)
        stop(ap);ap=None;stop(p1);p1=None;stop(p2);p2=None
        p2,r2new=box(m2,p2port);assert r2==r2new
        bp,_=start(args(b,'run','--mailbox',r2),pw)
        def offer():
            h=json.loads(run(b,'history','--peer',aid))
            return next((x for x in h if x.get('File',{}).get('ID')==tid),None)
        line=until(offer)
        assert json.loads(run(b,'files'))==[]
        print('PASS full ciphertext replicated, sender offline, one node unavailable and surviving spool restarted; no receive before consent',flush=True)
        run(b,'file-accept','--peer',aid,'--message',line['ID'])
        until(lambda:0<file_state(b,tid)[1]<16,interval=.02)
        stop(bp);bp=None
        partial=file_state(b,tid);assert 0<partial[1]<16,partial
        bp,_=start(args(b,'run','--mailbox',r2),pw)
        until(lambda:file_state(b,tid)==('confirmed',16) and spool(m2,tid)==('delivered',0))
        out=root/'received.bin';run(b,'file-save','--peer',aid,'--transfer',tid,'--file',out)
        assert hashlib.sha256(out.read_bytes()).digest()==hashlib.sha256(payload).digest()
        stop(bp);bp=None
        print('PASS sender remains offline; receiver explicitly accepts, resumes after restart and verifies SHA-256; replica deletes payload after signed receipt',flush=True)
        p1,r1new=box(m1,p1port);assert r1==r1new
        bp,_=start(args(b,'run',*flags),pw)
        until(lambda:spool(m1,tid)==('delivered',0))
        stop(bp);bp=None
        ap,_=start(args(a,'run',*flags),pw)
        until(lambda:file_state(a,tid)==('delivered',16))
        assert spool(m1,tid)==('delivered',0) and spool(m2,tid)==('delivered',0)
        print('PASS signed receipt reaches sender while recipient offline; both replicas retain tombstones only',flush=True)
        tid2=run(a,'file-send','--peer',bid,'--file',src).split()[1]
        until(lambda:spool(m1,tid2)==('stored',16) and spool(m2,tid2)==('stored',16))
        run(a,'file-cancel','--peer',bid,'--transfer',tid2)
        until(lambda:spool(m1,tid2)==('cancelled',0) and spool(m2,tid2)==('cancelled',0))
        print('PASS cancellation propagates to both reachable replicas; ciphertext removed',flush=True)
    finally:
        for p in (ap,bp,p1,p2):stop(p)
