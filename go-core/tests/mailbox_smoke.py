#!/usr/bin/env python3
"""Independent replicated mailboxes, non-overlapping sender/receiver runtimes."""
import json, pathlib, select, socket, sqlite3, subprocess, sys, tempfile, time
binary=str(pathlib.Path(sys.argv[1]).resolve())
pw='test-only-long-password'
quic='--quic' in sys.argv[2:]
text='offline through two independent mailboxes 中文'
def args(root,*cmd):return [binary,'profile','--dir',str(root),*cmd]
def run(root,*cmd,body=None,ok=True):
    p=subprocess.run(args(root,*cmd),input=pw+'\n'+(body+'\n' if body else ''),text=True,capture_output=True,timeout=15)
    assert (p.returncode==0)==ok,(cmd,p.returncode,p.stderr)
    return p.stdout.strip()
def start(cmd,password=None):
    p=subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
    if password:p.stdin.write(password+'\n');p.stdin.flush()
    p.stdin.close()
    try:
        assert select.select([p.stdout],[],[],15)[0],'listen timeout'
        line=p.stdout.readline().strip();assert line.startswith('LISTEN '),(line,p.poll())
        return p,line.split()[1]
    except BaseException:stop(p);raise
def stop(p):
    if p and p.poll() is None:
        p.terminate()
        try:p.wait(8)
        except subprocess.TimeoutExpired:p.kill();p.wait()
def port():
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM if quic else socket.SOCK_STREAM) as s:s.bind(('127.0.0.1',0));return s.getsockname()[1]
def await_(f):
    end=time.monotonic()+30
    while time.monotonic()<end:
        if f():return
        time.sleep(.25)
    raise AssertionError('deadline')
def count(root,condition):
    with sqlite3.connect(root/'mailbox-v1.db',timeout=3) as db:
        return db.execute('SELECT count(*) FROM mail WHERE '+condition).fetchone()[0]
with tempfile.TemporaryDirectory() as d:
    root=pathlib.Path(d);a=root/'alice';b=root/'bob';m1=root/'mail1';m2=root/'mail2'
    aid=json.loads(run(a,'register','--name','alice','--display','Alice'))['Peer']
    bid=json.loads(run(b,'register','--name','bob','--display','Bob'))['Peer']
    m1port,m2port=port(),port()
    def box(root,port):
        return start([binary,'mailbox','--dir',str(root),'--listen',f'/ip4/127.0.0.1/udp/{port}/quic-v1' if quic else f'/ip4/127.0.0.1/tcp/{port}','--allow',aid,'--allow',bid])
    p1=p2=ap=bp=None
    try:
        p1,r1=box(m1,m1port);p2,r2=box(m2,m2port)
        flags=['--mailbox',r1,'--mailbox',r2]
        ca=root/'alice.json';cb=root/'bob.json'
        ca.write_text(run(a,'contact','--peer',bid,*flags));cb.write_text(run(b,'contact','--peer',aid,*flags))
        run(a,'add','--peer',bid,'--file',str(cb));run(b,'add','--peer',aid,'--file',str(ca))
        run(a,'queue','--peer',bid,body=text)
        ap,_=start(args(a,'run',*flags),pw)
        await_(lambda:count(m1,'receipt IS NULL')==1 and count(m2,'receipt IS NULL')==1)
        assert json.loads(run(a,'status','--peer',bid)).get('Stored')==1
        assert json.loads(run(a,'status','--peer',bid))['Delivered']==0
        for m in (m1,m2):assert text.encode() not in (m/'mailbox-v1.db').read_bytes()
        stop(ap);ap=None
        print('PASS two ciphertext replicas stored while recipient offline; not delivered',flush=True)
        stop(p1);p1=None
        stop(p2);p2=None
        p2,r2new=box(m2,m2port);assert r2==r2new
        bp,_=start(args(b,'run',*flags),pw)
        await_(lambda:count(m2,'receipt IS NOT NULL')==1)
        hist=json.loads(run(b,'history','--peer',aid));assert len(hist)==1 and hist[0]['Text']==text
        stop(bp);bp=None
        print('PASS one mailbox unavailable; other restarted; recipient retrieves while sender offline',flush=True)
        p1,r1new=box(m1,m1port);assert r1==r1new
        bp,_=start(args(b,'run',*flags),pw)
        await_(lambda:count(m1,'receipt IS NOT NULL')==1)
        assert len(json.loads(run(b,'history','--peer',aid)))==1
        stop(bp);bp=None
        print('PASS duplicate replica deduplicated and signed tombstones persisted',flush=True)
        ap,_=start(args(a,'run',*flags),pw)
        await_(lambda:json.loads(run(a,'status','--peer',bid))['Delivered']==1)
        assert json.loads(run(a,'history','--peer',bid))[0]['Status']=='delivered'
        assert count(m1,'receipt IS NULL')==0 and count(m2,'receipt IS NULL')==0
        print('PASS recipient-signed receipt verified while recipient offline; no resurrection',flush=True)
    finally:
        for p in (ap,bp,p1,p2):stop(p)
