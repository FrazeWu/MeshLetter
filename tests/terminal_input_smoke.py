"""Actual Unix PTY test of quiet background sync and Chinese draft redraw."""
import json
import os
import pathlib
import pty
import re
import select
import signal
import subprocess
import tempfile
import time
from dht_smoke import BIN, wait_for, stop

def main():
    binary=str(pathlib.Path(BIN).resolve())
    with tempfile.TemporaryDirectory(prefix="p2pchat-tty-") as tmp:
        root=pathlib.Path(tmp)
        def cli(*args,text=None):
            return subprocess.run([binary,*map(str,args)],input=text,text=True,capture_output=True,check=True,timeout=15).stdout.strip()
        alice,bob=root/"alice",root/"bob"
        a,b=[cli("terminal","id","--data-dir",d) for d in (alice,bob)]
        mb=root/"mailbox.key"
        log=root/"mailbox.log"
        with log.open("w") as f:
            mailbox=subprocess.Popen([binary,"--identity",str(mb),"mailbox-serve","--db",str(root/"mailbox.db"),"--recipient",a,"--recipient",b,"--allow",a,"--allow",b],stdout=f,stderr=subprocess.STDOUT)
        bob_proc=None
        pid=None
        fd=None
        try:
            s=wait_for(mailbox,log,lambda s:"MAILBOX_LISTEN " in s)
            addr=next(x.split(" ",1)[1] for x in s.splitlines() if x.startswith("MAILBOX_LISTEN "))
            for own,other,peer,recipient in [(alice,bob,b,a),(bob,alice,a,b)]:
                descriptor=cli("terminal","share","--data-dir",own,"--mailbox",addr,"--allow",peer)
                cli("terminal","add","--data-dir",other,"--peer",recipient,text=descriptor)
            for name,peer in [("alice",b),("bob",a)]:
                (root/f"{name}.json").write_text(json.dumps({"listen":"/ip4/127.0.0.1/tcp/0","peer":peer}))
            bob_log=root/"bob.log"
            with bob_log.open("w") as f:
                bob_proc=subprocess.Popen([binary,"terminal","chat","--lab-unregistered","--data-dir",str(bob),"--config",str(root/"bob.json")],stdin=subprocess.PIPE,stdout=f,stderr=subprocess.STDOUT,text=True)
            wait_for(bob_proc,bob_log,lambda s:"CHAT_READY" in s)
            pid,fd=pty.fork()
            if pid==0:
                os.environ["TERM"]="xterm-256color"
                os.execv(binary,[binary,"terminal","chat","--lab-unregistered","--data-dir",str(alice),"--config",str(root/"alice.json")])
            output=bytearray()
            def read_until(predicate,timeout):
                end=time.monotonic()+timeout
                while time.monotonic()<end:
                    if select.select([fd],[],[],.2)[0]:
                        try: data=os.read(fd,8192)
                        except OSError: break
                        if not data:break
                        output.extend(data)
                    if predicate(output.decode("utf-8",errors="replace")):return
                raise AssertionError(output.decode("utf-8",errors="replace")[-2500:])
            read_until(lambda s:"CHAT_READY" in s and "> " in s,15)
            # Two sync cycles must not print diagnostic logs.
            end=time.monotonic()+7
            while time.monotonic()<end:
                if select.select([fd],[],[],.2)[0]:
                    output.extend(os.read(fd,8192))
            assert not any(x in output for x in (b"FETCH_COMPLETE",b"ROUTE_PUT_ACK",b"DIRECT_READY")),output
            draft="你好，中文输入测试"
            os.write(fd,draft.encode())
            # Incoming message arrives while Alice's input has not been submitted.
            bob_proc.stdin.write("peer-message-during-draft\n");bob_proc.stdin.flush()
            read_until(lambda s:bool(re.search(r"PEER .*\[received\] peer-message-during-draft",s)),30)
            os.write(fd,b"\r")
            read_until(lambda s:bool(re.search(r"YOU .*\[pending\] "+draft,s)),15)
            wait_for(bob_proc,bob_log,lambda s:bool(re.search(r"PEER .*\[received\] "+draft,s)),timeout=30)
            read_until(lambda s:bool(re.search(r"STATUS [0-9a-f-]+ delivered",s)),30)
            assert b"FETCH_COMPLETE" not in output and b"ROUTE_PUT_ACK" not in output
            for char in "/quit\r":
                os.write(fd,char.encode())
                time.sleep(.1)
            read_until(lambda s:"CHAT_STOPPED" in s,10)
            _,status=os.waitpid(pid,0);pid=None
            assert os.waitstatus_to_exitcode(status)==0
            bob_proc.stdin.write("/quit\n");bob_proc.stdin.flush()
            assert bob_proc.wait(timeout=10)==0
            print("PASS quiet idle, asynchronous incoming message, preserved Chinese draft, delivery, clean quit")
        finally:
            if fd is not None:os.close(fd)
            if pid:
                try:os.kill(pid,signal.SIGTERM)
                except ProcessLookupError:pass
                os.waitpid(pid,0)
            if bob_proc is not None:stop(bob_proc)
            stop(mailbox)
if __name__=="__main__":main()
