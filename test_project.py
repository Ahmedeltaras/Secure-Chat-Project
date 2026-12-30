"""Automatic checks: python test_project.py"""
import copy
import os
import socket
import tempfile
import threading
import unittest

from Crypto.PublicKey import RSA

import protocol
from secure_log import SecureLog, read_log

A, B, EVE = (RSA.generate(2048) for _ in range(3))


def handshake(a_key=A):
    left, right = socket.socketpair()
    left.settimeout(5)
    right.settimeout(5)
    result = {}

    def bob():
        try:
            na, nb = protocol.nsl_responder(right, B, A.public_key())
            result["B"] = protocol.dh_exchange(right, "B", "A", B, A.public_key(), na, nb)
        except Exception as error:
            result["error"] = error
            right.close()

    thread = threading.Thread(target=bob)
    thread.start()
    try:
        na, nb = protocol.nsl_initiator(left, a_key, B.public_key())
        result["A"] = protocol.dh_exchange(left, "A", "B", a_key, B.public_key(), na, nb)
    finally:
        thread.join()
        left.close()
        right.close()
    return result


class Tests(unittest.TestCase):
    def sessions(self, sign=True):
        keys = handshake()
        self.assertEqual(keys["A"], keys["B"])
        return (protocol.Session("A", keys["A"], A, B.public_key(), sign),
                protocol.Session("B", keys["B"], B, A.public_key(), sign))

    def test_messages_both_ways(self):
        for sign in (True, False):
            a, b = self.sessions(sign)
            self.assertEqual(b.open(a.seal("hello مرحبا")), "hello مرحبا")
            self.assertEqual(a.open(b.seal("hi")), "hi")

    def test_replay_rejected(self):
        a, b = self.sessions()
        message = a.seal("once")
        b.open(message)
        with self.assertRaisesRegex(ValueError, "replayed"):
            b.open(message)

    def test_tampering_rejected(self):
        a, b = self.sessions()
        for field in ("iv", "ct", "mac", "sig"):
            message = copy.deepcopy(a.seal("pay 10"))
            raw = bytearray.fromhex(message[field])
            raw[0] ^= 1
            message[field] = raw.hex()
            with self.assertRaises(ValueError):
                b.open(message)

    def test_reflection_rejected(self):
        a, _ = self.sessions()
        with self.assertRaises(ValueError):
            a.open(a.seal("mine"))

    def test_new_keys_every_session(self):
        self.assertNotEqual(handshake()["A"], handshake()["A"])

    def test_impostor_rejected(self):
        with self.assertRaises(Exception):
            handshake(a_key=EVE)

    def test_encrypted_log(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "x.log")
            SecureLog(path, A.public_key()).add("A", "top secret")
            with open(path) as f:
                self.assertNotIn("top secret", f.read())
            self.assertIn("top secret", read_log(path, A)[0])
            with self.assertRaises(ValueError):
                read_log(path, EVE)


if __name__ == "__main__":
    unittest.main()
