#!/usr/bin/env python3
"""Pure-Go two-process offline/restart acceptance; only temporary test profiles."""
import json, pathlib, select, subprocess, sys, tempfile, time
binary = str(pathlib.Path(sys.argv[1]).resolve())
password = 'test-only-long-password'
message = 'hello offline / Unicode 中文'
def args(root,*cmd): return [binary,'profile','--dir',str(root),*cmd]
def run(root,*cmd,body=None,pw=password,ok=True):
    p=subprocess.run(args(root,*cmd),input=pw+'\n'+(body+'\n' if body else ''),text=True,capture_output=True,timeout=15)
    assert (p.returncode==0)==ok,(cmd,p.returncode,p.stderr)
    return p.stdout.strip()
def start(root,*routes):
    p=subprocess.Popen(args(root,'run',*routes),stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
    p.stdin.write(password+'\n');p.stdin.flush();p.stdin.close()
    try:
        assert select.select([p.stdout],[],[],15)[0],'listen timeout'
        line=p.stdout.readline().strip();assert line.startswith('LISTEN '),line
        return p,line.split()[1]
    except BaseException:
        stop(p);raise
def stop(p):
    if p.poll() is None:
        p.terminate()
        try:p.wait(8)
        except subprocess.TimeoutExpired:p.kill();p.wait()
def await_delivered(a,bid):
    deadline=time.monotonic()+20
    while time.monotonic()<deadline:
        s=json.loads(run(a,'status','--peer',bid))
        if s['Delivered']==1:return
        time.sleep(.25)
    raise AssertionError(s)
with tempfile.TemporaryDirectory() as tmp:
    root=pathlib.Path(tmp);a=root/'alice';b=root/'bob'
    aid=json.loads(run(a,'register','--name','alice','--display','Alice'))['Peer'];bid=json.loads(run(b,'register','--name','bob','--display','Bob'))['Peer']
    run(a,'id',pw='incorrect-password',ok=False)
    run(a,'register','--name','other','--display','Other',ok=False)
    assert json.loads(run(a,'id'))['Peer']==aid
    assert not (a/'identity.key').exists() and not (a/'encryption.key').exists()
    ca=root/'alice-contact.json';cb=root/'bob-contact.json'
    ca.write_text(run(a,'contact','--peer',bid));cb.write_text(run(b,'contact','--peer',aid))
    run(a,'add','--peer',bid,'--file',str(ca),ok=False)
    run(a,'add','--peer',bid,'--file',str(cb));run(b,'add','--peer',aid,'--file',str(ca))
    assert json.loads(run(a,'contacts'))[0]['Status']=='active'
    run(a,'queue','--peer',bid,body=message)
    assert json.loads(run(a,'status','--peer',bid))=={'Pending':1,'Delivered':0,'Expired':0}
    assert json.loads(run(a,'history','--peer',bid))[0]['Text']==message
    assert message.encode() not in (a/'go-inbox-v1.db').read_bytes()
    print('PASS registration, wrong-password rejection, signed contacts, offline queue, encrypted local preview',flush=True)
    bp,addr=start(b);ap=None
    try:
        ap,_=start(a,'--connect',addr)
        run(a,'run',ok=False) # same identity cannot start twice
        await_delivered(a,bid)
        incoming=json.loads(run(b,'history','--peer',aid));assert len(incoming)==1 and incoming[0]['Text']==message and incoming[0]['Status']=='received',incoming
        assert message.encode() not in (b/'go-inbox-v1.db').read_bytes()
        print('PASS real two-process durable delivery',flush=True)
    finally:
        if ap:stop(ap)
        stop(bp)
    bp,addr=start(b);ap=None
    try:
        ap,_=start(a,'--connect',addr);time.sleep(2.2)
        assert len(json.loads(run(b,'history','--peer',aid)))==1
        assert json.loads(run(a,'status','--peer',bid))['Delivered']==1
        print('PASS restart, persisted receipt, no duplicate',flush=True)
    finally:
        if ap:stop(ap)
        stop(bp)
    run(a,'block','--peer',bid);run(a,'queue','--peer',bid,body='must not send',ok=False)
    print('PASS blocked contact rejected',flush=True)
