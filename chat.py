"""Shared client logic used by user_a.py and user_b.py."""
import argparse
import copy
import getpass
import os
import socket
import threading

import crypto_utils as cu
import protocol
from secure_log import SecureLog


def passphrase(user):
    return os.environ.get("CHAT_PASS") or getpass.getpass(
        f"Passphrase for User {user}'s private key: ")


def receive_loop(sock, session, log):
    while True:
        try:
            message = protocol.recv_frame(sock)
        except (OSError, ValueError):
            print("\n[connection closed, press Enter to exit]")
            return
        try:
            text = session.open(message)
        except (ValueError, KeyError, TypeError) as error:
            print(f"[REJECTED] {error}")
            continue
        flag = "signed" if message["header"]["signed"] else "unsigned"
        print(f"User {session.peer} ({flag}): {text}")
        log.add(session.peer, text)


def run(me):
    parser = argparse.ArgumentParser(description=f"Secure chat, User {me}")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5000)
    parser.add_argument("--no-sign", action="store_true", help="skip RSA signatures")
    parser.add_argument("--show-cipher", action="store_true", help="print ciphertext")
    args = parser.parse_args()
    peer = "B" if me == "A" else "A"

    my_private = cu.load_key(f"keys/{me}_private.pem", passphrase(me))
    peer_public = cu.load_key(f"keys/{peer}_public.pem")

    if me == "B":  # User B waits for a connection
        with socket.create_server((args.host, args.port)) as server:
            print(f"Waiting for User A on port {args.port}...")
            sock, _ = server.accept()
    else:
        sock = socket.create_connection((args.host, args.port))

    with sock:
        sock.settimeout(30)
        try:
            nsl = protocol.nsl_initiator if me == "A" else protocol.nsl_responder
            na, nb = nsl(sock, my_private, peer_public)
            print(f"[1] Needham-Schroeder-Lowe: User {peer} authenticated")
            keys = protocol.dh_exchange(sock, me, peer, my_private,
                                        peer_public, na, nb)
            print("[2] Diffie-Hellman: session keys established")
        except (OSError, ValueError, KeyError, TypeError) as error:
            print(f"Handshake FAILED: {error}")
            return
        sock.settimeout(None)

        session = protocol.Session(me, keys, my_private, peer_public,
                                   sign=not args.no_sign)
        log = SecureLog(f"logs/{me}_chat.log", my_private.public_key())
        threading.Thread(target=receive_loop, args=(sock, session, log),
                         daemon=True).start()
        print("Type a message. Commands: /replay  /tamper  /quit")

        last = None
        while True:
            try:
                text = input()
                if text == "/quit":
                    break
                if not text:
                    continue
                if text in ("/replay", "/tamper"):  # attack demonstrations
                    if not last:
                        print("Send a normal message first.")
                        continue
                    fake = copy.deepcopy(last)
                    if text == "/tamper":
                        first = bytes.fromhex(fake["ct"])
                        fake["ct"] = (bytes([first[0] ^ 1]) + first[1:]).hex()
                    protocol.send_frame(sock, fake)
                    continue
                last = session.seal(text)
                protocol.send_frame(sock, last)
                log.add(me, text)
                if args.show_cipher:
                    print(f"    iv={last['iv']} ct={last['ct']}")
            except (EOFError, KeyboardInterrupt):
                break
            except ValueError as error:
                print(f"[not sent] {error}")
            except OSError:
                break
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
