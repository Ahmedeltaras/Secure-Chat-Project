"""Encrypted chat history. RSA wraps a fresh key (key encapsulation)."""
import json
import os
import time

import crypto_utils as cu


class SecureLog:
    def __init__(self, path, owner_public):
        self.des_key = cu.get_random_bytes(8)
        self.mac_key = cu.get_random_bytes(32)
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        self.path = path
        wrapped = cu.rsa_encrypt(owner_public, self.des_key + self.mac_key)
        self._write({"wrapped_key": wrapped.hex()})

    def _write(self, record):
        with open(self.path, "a") as f:
            f.write(json.dumps(record) + "\n")

    def add(self, sender, text):
        line = f"{time.strftime('%Y-%m-%d %H:%M:%S')} {sender}: {text}"
        iv, ct = cu.des_encrypt(self.des_key, line.encode())
        self._write({"iv": iv.hex(), "ct": ct.hex(),
                     "mac": cu.mac(self.mac_key, iv + ct).hex()})


def read_log(path, owner_private):
    lines = []
    with open(path) as f:
        for raw in f:
            record = json.loads(raw)
            if "wrapped_key" in record:  # a new session starts here
                keys = cu.rsa_decrypt(owner_private,
                                      bytes.fromhex(record["wrapped_key"]))
                des_key, mac_key = keys[:8], keys[8:]
                continue
            iv, ct = bytes.fromhex(record["iv"]), bytes.fromhex(record["ct"])
            if not cu.mac_ok(mac_key, iv + ct, bytes.fromhex(record["mac"])):
                raise ValueError("log file was modified")
            lines.append(cu.des_decrypt(des_key, iv, ct).decode())
    return lines
