"""Usage: python view_log.py A   (decrypts User A's chat history)"""
import sys

import crypto_utils as cu
from chat import passphrase
from secure_log import read_log

if len(sys.argv) != 2 or sys.argv[1] not in ("A", "B"):
    raise SystemExit(__doc__)
user = sys.argv[1]
private = cu.load_key(f"keys/{user}_private.pem", passphrase(user))
print("\n".join(read_log(f"logs/{user}_chat.log", private)))
