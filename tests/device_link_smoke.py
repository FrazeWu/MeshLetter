"""PTY acceptance of online authorization refresh and scoped device link.
Disposable profiles only; no private key export or real user profile."""
import hashlib
import json
import pathlib
import tempfile
from vault_terminal_smoke import Tty, invoke, PASSWORD
from device_pairing_smoke import interactive

def main():
    with tempfile.TemporaryDirectory(prefix="p2pchat-device-link-pty-") as tmp:
        base=pathlib.Path(tmp)
        root=base/"root"
        dev=base/"device"
        account=invoke("terminal","id","--data-dir",root)
        interactive(["terminal","protect","--data-dir",root],
            [("Type YES","YES"),("Set local password",PASSWORD),("Repeat local password",PASSWORD)],
            milestone="ACCOUNT_PROTECTED")
        original=(root/"vault.json").read_bytes()
        prefix=["terminal","devices"]
        request=base/"request.json"
        grant=base/"grant.json"
        interactive(prefix+["request","--dir",dev,"--account",account,
            "--label","Device link test","--output",request],
            [("Set independent device password",PASSWORD),("Repeat device password",PASSWORD)],
            milestone="PAIR_REQUEST_CREATED")
        peer=json.loads(request.read_text())["body"]["device"]
        fp=hashlib.sha256(request.read_bytes()).hexdigest()
        interactive(prefix+["authorize","--root",root,"--request",request,"--output",grant],
            [("enter its full fingerprint",fp),("Unlock P2PChat",PASSWORD)],milestone="DEVICE_AUTHORIZED")
        route=base/"route.json"
        server=Tty(prefix+["serve-link","--root",root,"--route-output",route,"--seconds","90"])
        try:
            server.wait("Unlock P2PChat");server.send(PASSWORD)
            server.wait("DEVICE_LINK_READY")
            body=json.loads(route.read_text())["body"]
            assert body["account"]==account
            assert body["address"].startswith("/ip4/127.0.0.1/tcp/")
            # No manual grant import: authenticated connection obtains it.
            args=prefix+["connect","--dir",dev,"--route",route]
            interactive(args,[("Unlock P2PChat",PASSWORD)],milestone="DEVICE_CONNECTED "+account)
            interactive(prefix+["status","--dir",dev],[("Unlock P2PChat",PASSWORD)],milestone='"state":"authorized"')
            interactive(args+["--contacts"],[("Unlock P2PChat",PASSWORD)],expected=1)
            tampered=base/"tampered.json"
            record=json.loads(route.read_text());record["body"]["expires"]+=1
            tampered.write_text(json.dumps(record))
            interactive(prefix+["connect","--dir",dev,"--route",tampered],
                [("Unlock P2PChat",PASSWORD)],expected=1)
            revoked=base/"revoked.json"
            interactive(prefix+["revoke","--root",root,"--device",peer,"--output",revoked],
                [("Type YES","YES"),("Unlock P2PChat",PASSWORD)],milestone="DEVICE_REVOKED")
            interactive(args,[("Unlock P2PChat",PASSWORD)],expected=1)
            interactive(prefix+["status","--dir",dev],[("Unlock P2PChat",PASSWORD)],milestone='"state":"revoked"')
            assert (root/"vault.json").read_bytes()==original
            assert not (dev/"identity.key").exists()
            print("PASS actual PTY Noise link: signed route, online grant refresh, default-deny contacts, tampered route rejected, immediate revocation, independent encrypted identity")
        finally:
            server.close()
if __name__=="__main__":main()
