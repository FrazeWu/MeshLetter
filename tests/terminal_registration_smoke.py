"""PTY acceptance of default terminal registration/login. Disposable profiles."""
import json
import os
import pathlib
import subprocess
import tempfile
import time
from vault_terminal_smoke import Tty, invoke, PASSWORD, WRONG, BIN

def command(t, prompt, text):
    t.wait(prompt)
    t.send(text)

def run_tty(args, steps, marker, expected=0):
    t=Tty(args)
    try:
        for prompt,value in steps:command(t,prompt,value)
        if marker:t.wait(marker)
        t.finish(expected=expected)
        return bytes(t.output)
    finally:t.close()

def main():
    with tempfile.TemporaryDirectory(prefix="p2pchat-registration-") as tmp:
        base=pathlib.Path(tmp)
        fresh=base/"fresh"
        missing=base/"missing-config.json"
        args=["terminal","chat","--data-dir",fresh,"--config",missing]
        t=Tty(args)
        try:
            t.wait("Create account")
            command(t,"Username (3-24","BAD name")
            t.wait("Invalid username")
            t.send("fresh-account")
            t.wait("Display name (Unicode")
            t.send(" ")
            t.wait("Invalid display name")
            assert not (fresh/"vault.json").exists()
            t.send("中文显示名")
            command(t,"Type YES","YES")
            command(t,"Set local password",PASSWORD)
            command(t,"Repeat local password",WRONG)
            t.finish(expected=1)
            assert not (fresh/"vault.json").exists()
            assert not (fresh/"identity.key").exists()
        finally:t.close()
        out=run_tty(args,[("Username (3-24","fresh-account"),("Display name (Unicode","中文显示名"),
            ("Type YES","YES"),("Set local password",PASSWORD),("Repeat local password",PASSWORD)],"NETWORK_SETUP_REQUIRED")
        assert b"ACCOUNT_REGISTERED" in out and b"CHAT_READY" not in out
        state=invoke("terminal","vault-info","--data-dir",fresh)
        assert "REGISTRATION_COMPLETE true" in state
        peer=json.loads((fresh/"registration-v1.json").read_text())["peer"]
        assert (fresh/"display-name").read_text()=="中文显示名"
        assert (fresh/"username").read_text()=="fresh-account"
        assert not any((fresh/key).exists() for key in ("identity.key","encryption.key","preview.key","social.key"))
        initial=(fresh/"vault.json").read_bytes()
        out=run_tty(args,[("Unlock P2PChat",WRONG)],None,expected=1)
        assert b"LOGIN_SUCCESS" not in out
        out=run_tty(args,[("Unlock P2PChat",PASSWORD)],"NETWORK_SETUP_REQUIRED")
        assert b"LOGIN_SUCCESS" in out and b"Username (3-24" not in out
        assert peer.encode() in out
        assert (fresh/"vault.json").read_bytes()==initial
        print("PASS fresh registration validates both names before key creation; mismatch aborts; next start requires login; no network setup faked",flush=True)

        # Legacy accounts keep keys, contacts and original PeerID.
        root=base/"existing";other=base/"other"
        owner=invoke("terminal","id","--data-dir",root)
        friend=invoke("terminal","id","--data-dir",other)
        mailbox=invoke("--identity",base/"mail.key","id")
        addr=f"/ip4/127.0.0.1/tcp/9/p2p/{mailbox}"
        invoke("terminal","share","--data-dir",root,"--mailbox",addr,"--allow",friend)
        contact=invoke("terminal","share","--data-dir",other,"--mailbox",addr,"--allow",owner)
        invoke("terminal","add","--data-dir",root,"--peer",friend,input=contact)
        prior=(root/"self.contact").read_bytes()
        contacts={p.name:p.read_bytes() for p in (root/"contacts").iterdir() if p.is_file()}
        cfg=base/"chat.json";cfg.write_text(json.dumps({"listen":"/ip4/127.0.0.1/tcp/0","peer":friend}))
        args=["terminal","chat","--data-dir",root,"--config",cfg]
        # Default path rejects unregistered noninteractive use.
        p=subprocess.run([BIN,*map(str,args)],input="",text=True,capture_output=True,timeout=10)
        assert p.returncode!=0 and "CHAT_READY" not in p.stdout
        t=Tty(args)
        try:
            command(t,"Username (3-24","legacy-account")
            command(t,"Display name (Unicode","旧账号")
            command(t,"Type YES","YES")
            command(t,"Set local password",PASSWORD)
            command(t,"Repeat local password",PASSWORD)
            t.wait("CHAT_READY")
            assert owner.encode() in t.output
            assert (root/"self.contact").read_bytes()==prior
            assert {p.name:p.read_bytes() for p in (root/"contacts").iterdir() if p.is_file()}==contacts
            p=subprocess.run([BIN,*map(str,args)],input="",text=True,capture_output=True,timeout=10)
            assert p.returncode!=0 and "Profile already in use" in p.stderr
            t.wait("\x1b[K> ")
            for char in "/logout\r":
                os.write(t.fd,char.encode());time.sleep(.08)
            t.wait("CHAT_STOPPED")
            t.finish()
        finally:t.close()
        assert "REGISTRATION_COMPLETE true" in invoke("terminal","vault-info","--data-dir",root)
        p=subprocess.run([BIN,*map(str,args),"--lab-unregistered"],input="",text=True,capture_output=True,timeout=10)
        assert p.returncode!=0 and "CHAT_READY" not in p.stdout
        t=Tty(args)
        try:
            command(t,"Unlock P2PChat",PASSWORD)
            t.wait("CHAT_READY")
            assert b"Username (3-24" not in t.output
            assert owner.encode() in t.output
            t.wait("\x1b[K> ")
            for char in "/lock\r":
                os.write(t.fd,char.encode());time.sleep(.08)
            t.wait("CHAT_STOPPED");t.finish()
        finally:t.close()
        print("PASS legacy migration preserves identity/contact, mandatory login, profile lock, logout and protected-profile bypass rejection",flush=True)

if __name__=="__main__":main()
