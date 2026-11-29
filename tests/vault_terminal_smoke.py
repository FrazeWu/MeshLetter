"""PTY-only password setup/unlock test with disposable accounts.
No password argv, environment variable, plaintext key display or real profile."""
import json
import os
import pathlib
import pty
import select
import signal
import subprocess
import tempfile
import time

BIN = str(pathlib.Path("target/debug/p2pchat").resolve())
PASSWORD = "test-only-p2pchat-vault-fixture"
WRONG = "wrong-only-p2pchat-vault-fixture"

class Tty:
    def __init__(self, args):
        self.pid, self.fd = pty.fork()
        if self.pid == 0:
            os.environ["TERM"] = "xterm-256color"
            os.execv(BIN, [BIN, *map(str, args)])
        self.output = bytearray()

    def wait(self, marker, timeout=20):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if marker.encode() in self.output:
                return
            if select.select([self.fd], [], [], .15)[0]:
                try:
                    data = os.read(self.fd, 8192)
                except OSError:
                    break
                if not data:
                    break
                self.output.extend(data)
        raise AssertionError("Missing terminal milestone: " + marker + " / " + self.output.decode("utf-8",errors="replace")[-1800:].replace(PASSWORD,"[fixture]").replace(WRONG,"[fixture]"))

    def send(self, value):
        time.sleep(.15)
        os.write(self.fd, value.encode() + b"\n")

    def finish(self, expected=0, timeout=25):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if select.select([self.fd], [], [], .1)[0]:
                try:
                    self.output.extend(os.read(self.fd, 8192))
                except OSError:
                    pass
            pid, status = os.waitpid(self.pid, os.WNOHANG)
            if pid:
                self.pid = None
                assert os.waitstatus_to_exitcode(status) == expected, "Unexpected client exit code"
                assert PASSWORD.encode() not in self.output and WRONG.encode() not in self.output, "Password echoed"
                return
        raise AssertionError("Terminal did not exit")

    def close(self):
        if self.pid:
            try:
                os.kill(self.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            os.waitpid(self.pid, 0)
        os.close(self.fd)

def invoke(*args, input=None):
    return subprocess.run([BIN, *map(str,args)],input=input,text=True,
        stdout=subprocess.PIPE,stderr=subprocess.PIPE,check=True,timeout=15).stdout.strip()

def main():
    with tempfile.TemporaryDirectory(prefix="p2pchat-vault-pty-") as tmp:
        base=pathlib.Path(tmp)
        root=base/"alice"
        other=base/"bob"
        owner=invoke("terminal","id","--data-dir",root)
        peer=invoke("terminal","id","--data-dir",other)
        mb=invoke("--identity",base/"mail.key","id")
        address=f"/ip4/127.0.0.1/tcp/9/p2p/{mb}"
        invoke("terminal","share","--data-dir",root,"--mailbox",address,"--allow",peer)
        descriptor=invoke("terminal","share","--data-dir",other,"--mailbox",address,"--allow",owner)
        invoke("terminal","add","--data-dir",root,"--peer",peer,input=descriptor)
        config=base/"chat.json"
        config.write_text(json.dumps({"listen":"/ip4/127.0.0.1/tcp/0","peer":peer}))
        t=Tty(["terminal","protect","--data-dir",root])
        try:
            t.wait("Type YES");t.send("YES")
            t.wait("Set local password");t.send(PASSWORD)
            t.wait("Repeat local password");t.send(PASSWORD)
            t.wait("ACCOUNT_PROTECTED")
            t.finish()
        finally:
            t.close()
        assert (root/"vault.json").is_file()
        assert not any((root/key).exists() for key in ["identity.key","encryption.key","preview.key","social.key"])
        assert "LOCAL_ACCOUNT locked" in invoke("terminal","vault-info","--data-dir",root)
        assert owner in invoke("terminal","vault-info","--data-dir",root)
        t=Tty(["terminal","chat","--data-dir",root,"--config",config])
        try:
            t.wait("Unlock P2PChat")
            assert b"CHAT_READY" not in t.output
            t.send(WRONG)
            t.finish(expected=1)
            assert b"CHAT_READY" not in t.output
        finally:
            t.close()
        t=Tty(["terminal","chat","--data-dir",root,"--config",config])
        try:
            t.wait("Unlock P2PChat");t.send(PASSWORD)
            t.wait("Username (3-24");t.send("alice-fixture")
            t.wait("Display name (Unicode");t.send("Alice fixture")
            t.wait("CHAT_READY")
            assert owner.encode() in t.output
            t.wait("\x1b[K> ")
            for char in "/lock\r":
                os.write(t.fd,char.encode())
                time.sleep(.1)
            t.wait("CHAT_STOPPED")
            t.finish()
        finally:
            t.close()
        backup=base/"vault-backup.json"
        invoke("terminal","backup-vault","--data-dir",root,"--output",backup)
        assert backup.read_bytes()==(root/"vault.json").read_bytes()
        print("PASS real PTY enrollment, no password echo, same identity, wrong password rejected, protected login, lock exits, encrypted backup")
if __name__=="__main__":
    main()
