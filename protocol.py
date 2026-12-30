"""Network framing, the handshake, and the secure message format."""
import json
import struct
import time

import crypto_utils as cu

MAX_FRAME = 64 * 1024
MAX_AGE = 60  # seconds a message stays acceptable


# ---------- framing: 4-byte length, then JSON ----------
def send_frame(sock, obj):
    data = json.dumps(obj).encode()
    if len(data) > MAX_FRAME:
        raise ValueError("message too long")
    sock.sendall(struct.pack(">I", len(data)) + data)


def _recv_exact(sock, n):
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise ConnectionError("connection closed")
        data += chunk
    return data


def recv_frame(sock):
    length = struct.unpack(">I", _recv_exact(sock, 4))[0]
    if length > MAX_FRAME:
        raise ValueError("frame too large")
    return json.loads(_recv_exact(sock, length))


# ---------- Needham-Schroeder-Lowe (mutual authentication) ----------
def nsl_initiator(sock, my_private, peer_public):
    """User A. Returns both nonces."""
    na = cu.get_random_bytes(16)
    send_frame(sock, {"msg1": cu.rsa_encrypt(peer_public, na + b"A").hex()})

    reply = cu.rsa_decrypt(my_private, bytes.fromhex(recv_frame(sock)["msg2"]))
    got_na, nb, name = reply[:16], reply[16:32], reply[32:]
    if got_na != na or name != b"B":  # the name check is Lowe's fix
        raise ValueError("authentication of User B failed")

    send_frame(sock, {"msg3": cu.rsa_encrypt(peer_public, nb).hex()})
    return na, nb


def nsl_responder(sock, my_private, peer_public):
    """User B. Returns both nonces."""
    first = cu.rsa_decrypt(my_private, bytes.fromhex(recv_frame(sock)["msg1"]))
    na, name = first[:16], first[16:]
    if len(na) != 16 or name != b"A":
        raise ValueError("unknown initiator")

    nb = cu.get_random_bytes(16)
    send_frame(sock, {"msg2": cu.rsa_encrypt(peer_public, na + nb + b"B").hex()})

    got_nb = cu.rsa_decrypt(my_private, bytes.fromhex(recv_frame(sock)["msg3"]))
    if got_nb != nb:
        raise ValueError("authentication of User A failed")
    return na, nb


# ---------- signed ephemeral Diffie-Hellman ----------
def dh_exchange(sock, me, peer, my_private_rsa, peer_public_rsa, na, nb):
    x, my_public = cu.dh_keypair()

    def signed_data(sender, value):
        return b"DH" + sender.encode() + na + nb + value.to_bytes(256, "big")

    send_frame(sock, {
        "dh": my_public,
        "sig": cu.rsa_sign(my_private_rsa, signed_data(me, my_public)).hex(),
    })
    reply = recv_frame(sock)
    their_public = int(reply["dh"])
    if not 2 <= their_public <= cu.DH_P - 2:
        raise ValueError("invalid Diffie-Hellman public value")
    cu.rsa_verify(peer_public_rsa, signed_data(peer, their_public),
                  bytes.fromhex(reply["sig"]))

    shared = cu.dh_shared(x, their_public)
    return cu.derive_keys(shared, na + nb)


# ---------- secure messages ----------
class Session:
    def __init__(self, me, keys, my_private_rsa, peer_public_rsa, sign=True):
        self.me = me
        self.peer = "B" if me == "A" else "A"
        self.keys = keys
        self.my_private = my_private_rsa
        self.peer_public = peer_public_rsa
        self.sign = sign
        self.send_seq = 0
        self.last_recv_seq = 0

    @staticmethod
    def _protected_bytes(header, iv, ct):
        return json.dumps(header, sort_keys=True).encode() + iv + ct

    def seal(self, text):
        des_key, mac_key = self.keys[self.me]
        self.send_seq += 1
        header = {"sender": self.me, "seq": self.send_seq,
                  "time": time.time(), "signed": self.sign}
        iv, ct = cu.des_encrypt(des_key, text.encode())
        data = self._protected_bytes(header, iv, ct)
        message = {"header": header, "iv": iv.hex(), "ct": ct.hex(),
                   "mac": cu.mac(mac_key, data).hex()}
        if self.sign:
            message["sig"] = cu.rsa_sign(self.my_private, data).hex()
        return message

    def open(self, message):
        """Check everything first, decrypt last. Raises ValueError."""
        des_key, mac_key = self.keys[self.peer]
        header = message["header"]
        iv, ct = bytes.fromhex(message["iv"]), bytes.fromhex(message["ct"])
        data = self._protected_bytes(header, iv, ct)

        if not cu.mac_ok(mac_key, data, bytes.fromhex(message["mac"])):
            raise ValueError("bad MAC: message was modified or forged")
        if header["signed"]:
            try:
                cu.rsa_verify(self.peer_public, data, bytes.fromhex(message["sig"]))
            except ValueError:
                raise ValueError("bad RSA signature")
        if header["sender"] != self.peer:
            raise ValueError("wrong sender")
        if header["seq"] <= self.last_recv_seq:
            raise ValueError("replayed message (old sequence number)")
        if abs(time.time() - header["time"]) > MAX_AGE:
            raise ValueError("message too old (check both clocks)")

        text = cu.des_decrypt(des_key, iv, ct).decode()
        self.last_recv_seq = header["seq"]
        return text
