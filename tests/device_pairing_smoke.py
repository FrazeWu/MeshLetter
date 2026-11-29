"""Interactive device pairing acceptance; disposable keys, no real accounts."""
import hashlib
import json
import pathlib
import tempfile
from vault_terminal_smoke import Tty, invoke, PASSWORD

def interactive(args, steps, expected=0, milestone=None):
    tty=Tty(args)
    try:
        for prompt,value in steps:
            tty.wait(prompt)
            tty.send(value)
        if milestone:tty.wait(milestone)
        tty.finish(expected=expected)
    finally:tty.close()

def main():
    with tempfile.TemporaryDirectory(prefix="p2pchat-device-pty-") as tmp:
        base=pathlib.Path(tmp);root=base/"account";dev=base/"device"
        owner=invoke("terminal","id","--data-dir",root)
        interactive(["terminal","protect","--data-dir",root],
                    [("Type YES","YES"),("Set local password",PASSWORD),("Repeat local password",PASSWORD)],
                    milestone="ACCOUNT_PROTECTED")
        vault_before=(root/"vault.json").read_bytes()
        req=base/"request.json"
        prefix=["terminal","devices"]
        interactive(prefix+["request","--dir",dev,"--account",owner,"--label","Linux test","--output",req],
                    [("Set independent device password",PASSWORD),("Repeat device password",PASSWORD)],
                    milestone="PAIR_REQUEST_CREATED")
        data=json.loads(req.read_text())
        device=data["body"]["device"]
        assert device!=owner and data["body"]["account"]==owner
        fingerprint=hashlib.sha256(req.read_bytes()).hexdigest()
        grant=base/"grant.json"
        interactive(prefix+["authorize","--root",root,"--request",req,"--output",grant],
                    [("enter its full fingerprint","wrong")],expected=1)
        assert not grant.exists()
        interactive(prefix+["authorize","--root",root,"--request",req,"--output",grant],
                    [("enter its full fingerprint",fingerprint),("Unlock P2PChat",PASSWORD)],
                    milestone="DEVICE_AUTHORIZED")
        interactive(prefix+["import","--dir",dev,"--registry",grant],
                    [("Unlock P2PChat",PASSWORD)],milestone='"state":"authorized"')
        assert (root/"vault.json").read_bytes()==vault_before
        assert (dev/"vault.json").read_bytes()!=vault_before
        assert not (dev/"identity.key").exists()
        interactive(prefix+["status","--dir",dev],[("Unlock P2PChat",PASSWORD)],milestone='"state":"authorized"')
        interactive(["terminal","id","--data-dir",dev],[("Unlock P2PChat",PASSWORD)],expected=1)
        revoked=base/"revoked.json"
        interactive(prefix+["revoke","--root",root,"--device",device,"--output",revoked],
                    [("Type YES","YES"),("Unlock P2PChat",PASSWORD)],milestone="DEVICE_REVOKED")
        interactive(prefix+["import","--dir",dev,"--registry",revoked],
                    [("Unlock P2PChat",PASSWORD)],milestone='"state":"revoked"')
        interactive(prefix+["import","--dir",dev,"--registry",grant],
                    [("Unlock P2PChat",PASSWORD)],expected=1)
        interactive(prefix+["status","--dir",dev],
                    [("Unlock P2PChat",PASSWORD)],milestone='"state":"revoked"')
        interactive(prefix+["list","--root",root],
                    [("Unlock P2PChat",PASSWORD)],milestone='"state":"revoked"')
        assert (root/"vault.json").read_bytes()==vault_before
        print("PASS actual PTY: independent encrypted device, fingerprint confirmation, root authorization, imported grant, locked legacy chat, revoked state, rollback rejection, root vault unchanged")
if __name__=="__main__":main()
