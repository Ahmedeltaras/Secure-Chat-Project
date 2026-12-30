"""Run once: creates RSA key pairs for User A and User B."""
import getpass
import os

from Crypto.PublicKey import RSA

os.makedirs("keys", exist_ok=True)
for user in ("A", "B"):
    secret = os.environ.get("CHAT_PASS") or getpass.getpass(
        f"New passphrase for User {user}'s private key: ")
    if not secret:
        raise SystemExit("The passphrase cannot be empty.")
    key = RSA.generate(2048)
    with open(f"keys/{user}_private.pem", "wb") as f:
        f.write(key.export_key(passphrase=secret, pkcs=8,
                               protection="scryptAndAES128-CBC"))
    with open(f"keys/{user}_public.pem", "wb") as f:
        f.write(key.public_key().export_key())
    print(f"Keys for User {user} saved in keys/")
