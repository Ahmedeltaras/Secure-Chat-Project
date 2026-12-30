# Secure Chat with Forward Secrecy and Message Authentication (CCY3002)

## 1. How to run
Needs Python 3.8+.

    pip install -r requirements.txt
    python gen_keys.py          # once; choose a passphrase for each user
    python user_b.py            # terminal 1 (start B first)
    python user_a.py            # terminal 2

On Linux use `python3` if `python` is not found.

Options: `--show-cipher` prints the ciphertext, `--no-sign` turns off RSA signatures, `--port` changes the port.

**Two computers:** generate keys once. Each computer gets the code, both public keys and only its own private key. B runs `python user_b.py --host 0.0.0.0`; A runs `python user_a.py --host <B's IP>`. The clocks must agree within 60 seconds.

## 2. Testing a full session
1. Send messages both ways.
2. Type `/replay` after a message: the other side rejects it (old sequence number).
3. Type `/tamper`: the other side rejects it (bad MAC).
4. `/quit`, then `python view_log.py A` to decrypt A's history. Open `logs/A_chat.log` to see it is unreadable.
5. `python test_project.py` runs the automatic checks (impostor, tampering, replay, reflection, new keys, log).

## 3. System architecture

        User A (client)                                User B (listener)
    +---------------------+                        +---------------------+
    | user_a.py / chat.py |                        | user_b.py / chat.py |
    | protocol.py         |<===== TCP socket =====>| protocol.py         |
    | crypto_utils.py     |                        | crypto_utils.py     |
    +----------+----------+                        +----------+----------+
     A private, B public                            B private, A public
               |                                              |
     logs/A_chat.log (encrypted)                    logs/B_chat.log (encrypted)

    Phase 1  Needham-Schroeder-Lowe : who are you?
    Phase 2  Signed Diffie-Hellman  : agree on fresh keys
    Phase 3  DES-CBC + HMAC + RSA signature : chat

| File | Job |
|---|---|
| crypto_utils.py | RSA, Diffie-Hellman, key derivation, DES-CBC, HMAC |
| protocol.py | framing, handshake, message format and checks |
| chat.py | command line, socket, sending and receiving threads |
| secure_log.py | encrypted history |
| gen_keys.py / view_log.py | create keys / read history |

**Assumption:** public keys are exchanged safely beforehand. This replaces the trusted key server of the original Needham-Schroeder protocol.

## 4. Pseudocode

    HANDSHAKE
      A: Na = random;                 send RSA_enc(PubB, Na || "A")
      B: decrypt; Nb = random;        send RSA_enc(PubA, Na || Nb || "B")
      A: check Na and name "B";       send RSA_enc(PubB, Nb)
      B: check Nb
      A: x = random; X = g^x mod p;   send X, Sign_A("DH" || "A" || Na || Nb || X)
      B: y = random; Y = g^y mod p;   send Y, Sign_B("DH" || "B" || Na || Nb || Y)
      both: verify signature; S = g^(xy) mod p
      both: keys = HKDF(S, salt = Na || Nb) -> DES key and MAC key per direction

    SEND(text)
      seq = seq + 1
      header = {sender, seq, time, signed}
      iv = random 8 bytes
      ct = DES_CBC_enc(my DES key, iv, pad(text))
      tag = HMAC(my MAC key, header || iv || ct)
      if signed: sig = RSA_sign(my private key, header || iv || ct)
      send header, iv, ct, tag, sig

    RECEIVE(message)
      reject if HMAC is wrong
      reject if signed and RSA signature is wrong
      reject if sender is not the peer
      reject if seq <= last accepted seq
      reject if time is more than 60 s away
      plaintext = unpad(DES_CBC_dec(peer DES key, iv, ct))
      last accepted seq = seq; display; write to encrypted log

## 5. The algorithms
**Needham-Schroeder (public key).** Only B can read message 1, and only A can read message 2, so returning the right nonce proves who you are. The original protocol is open to Lowe's attack: if A starts a session with a dishonest user M, M can re-encrypt A's messages for B and pretend to be A. Lowe's fix, used here, puts B's name inside message 2, so A notices the reply is not from M.

**Diffie-Hellman.** Each side sends g^x mod p and keeps x secret. Both reach g^(xy), which is never sent. Plain DH can be attacked by a man in the middle, so each public value is RSA-signed together with both nonces. We use the 2048-bit group 14 from RFC 3526.

**Forward secrecy.** x and y are new for every session and never saved. Stealing an RSA private key later does not reveal old session keys, so recorded traffic stays closed. It does not cover the saved logs: those open with the owner's private key.

**DES in CBC mode.** 64-bit blocks, 56-bit effective key. In CBC each plaintext block is XORed with the previous ciphertext block (the first with a random IV) before encryption, so equal blocks look different. PKCS#7 padding fills the last block.

**RSA.** Used three ways: OAEP encryption in authentication, PSS signatures on DH values and messages, and key encapsulation for the logs.

**Why HMAC too?** CBC alone does not detect changes. HMAC does, even when signatures are off. Separate keys per direction stop a message being bounced back to its sender.

## 6. Bonus features
- **Replay protection:** fresh nonces in authentication; sequence numbers and timestamps in messaging.
- **Encrypted logs:** each session uses a new DES key and MAC key.
- **RSA key encapsulation:** that log key is encrypted with the owner's RSA public key and stored at the top of the session.

## 7. Limitations
- DES is too weak for real use (the key can be brute-forced). It is used because the project requires it; AES would replace it.
- Two users only, as in the project description.
- The log detects edited lines, but not deleted ones.
