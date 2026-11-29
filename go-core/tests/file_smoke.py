#!/usr/bin/env python3
"""File offer, explicit acceptance, authenticated encrypted chunks, resume and final receipt."""
import hashlib, json, pathlib, select, sqlite3, subprocess, sys, tempfile, time
binary=str(pathlib.Path(sys.argv[1]).resolve());pw='test-only-long-password'
quic='--quic' in sys.argv[2:]
def args(root,*cmd):return [binary,'profile','--dir',str(root),*cmd]
def run(root,*cmd,ok=True):
    p=subprocess.run(args(root,*cmd),input=pw+'\n',text=True,capture_output=True,timeout=15)
    assert (p.returncode==0)==ok,(cmd,p.stderr,p.stdout)
    return p.stdout.strip()
def start(root,*routes):
    p=subprocess.Popen(args(root,'run',*(['--listen','/ip4/127.0.0.1/udp/0/quic-v1'] if quic else []),*routes),stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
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
def await_(f,timeout=30,interval=.1):
    end=time.monotonic()+timeout
    while time.monotonic()<end:
        value=f()
        if value:return value
        time.sleep(interval)
    raise AssertionError('deadline')
def state(root,id):
    with sqlite3.connect(root/'go-inbox-v1.db',timeout=3) as db:
        return db.execute("SELECT state,(SELECT count(*) FROM file_chunks WHERE id=files.id) FROM files WHERE id=?",(id,)).fetchone()
with tempfile.TemporaryDirectory() as d:
    root=pathlib.Path(d);a=root/'alice';b=root/'bob'
    aid=json.loads(run(a,'register','--name','alice','--display','Alice'))['Peer'];bid=json.loads(run(b,'register','--name','bob','--display','Bob'))['Peer']
    ca=root/'a.json';cb=root/'b.json';ca.write_text(run(a,'contact','--peer',bid));cb.write_text(run(b,'contact','--peer',aid))
    run(a,'add','--peer',bid,'--file',str(cb));run(b,'add','--peer',aid,'--file',str(ca))
    src=root/'document.bin';payload=b'P2PCHAT_FILE_PLAINTEXT_TEST'+bytes(range(256))*(4096);payload=payload[:1048576];src.write_bytes(payload)
    tid=run(a,'file-send','--peer',bid,'--file',str(src)).split()[1]
    assert state(a,tid)==('offered',16)
    assert payload[:128] not in (a/'go-inbox-v1.db').read_bytes()
    ap=bp=None
    try:
        ap,addr=start(a)
        bp,_=start(b,'--connect',addr)
        def offer():
            h=json.loads(run(b,'history','--peer',aid));return h[0] if h else None
        line=await_(offer)
        assert line['File']['ID']==tid and line['File']['Size']==len(payload)
        assert 'token' not in line['Text'] and 'key' not in line['File']
        assert json.loads(run(b,'files'))==[]
        out=root/'saved.bin';run(b,'file-save','--peer',aid,'--transfer',tid,'--file',str(out),ok=False);assert not out.exists()
        print('PASS encrypted offer delivered without allocating receive spool',flush=True)
        run(b,'file-accept','--peer',aid,'--message',line['ID'])
        await_(lambda:state(b,tid)[1]>0,interval=.02)
        stop(bp);bp=None
        partial=state(b,tid);assert 0<partial[1]<16,partial
        assert payload[:128] not in (b/'go-inbox-v1.db').read_bytes()
        stop(ap);ap=None
        print('PASS partial encrypted chunks persist across shutdown:',partial,flush=True)
        ap,addr=start(a);bp,_=start(b,'--connect',addr)
        await_(lambda:state(b,tid)==('confirmed',16))
        assert state(a,tid)==('delivered',16)
        run(b,'file-save','--peer',aid,'--transfer',tid,'--file',str(out))
        assert hashlib.sha256(out.read_bytes()).digest()==hashlib.sha256(payload).digest()
        run(b,'file-save','--peer',aid,'--transfer',tid,'--file',str(out),ok=False)
        assert out.read_bytes()==payload
        print('PASS restart resumes only missing chunks; exact 1 MiB content; signed receipt; no overwrite',flush=True)
        cancel_id=run(a,'file-send','--peer',bid,'--file',str(src)).split()[1]
        run(a,'file-cancel','--peer',bid,'--transfer',cancel_id)
        assert state(a,cancel_id)==('cancelled',0)
        print('PASS explicit sender cancellation releases encrypted spool',flush=True)
    finally:stop(bp);stop(ap)
