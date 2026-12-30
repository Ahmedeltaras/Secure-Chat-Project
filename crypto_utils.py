"""All cryptographic building blocks: RSA, Diffie-Hellman, DES-CBC, HMAC."""
import hmac

from Crypto.Cipher import DES, PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.Protocol.KDF import HKDF
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes, random
from Crypto.Signature import pss
from Crypto.Util.Padding import pad, unpad

# Public Diffie-Hellman parameters: 2048-bit MODP group 14 (RFC 3526)
DH_G = 2
DH_P = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74"
    "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437"
    "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05"
    "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB"
    "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718"
    "3995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF"
    , 16)


# RSA operations
def load_key(path, passphrase=None):
    with open(path, "rb") as f:
        return RSA.import_key(f.read(), passphrase=passphrase)


def rsa_encrypt(public_key, data):
    """Only the owner of the matching private key can read this."""
    return PKCS1_OAEP.new(public_key, hashAlgo=SHA256).encrypt(data)


def rsa_decrypt(private_key, data):
    return PKCS1_OAEP.new(private_key, hashAlgo=SHA256).decrypt(data)


def rsa_sign(private_key, data):
    return pss.new(private_key).sign(SHA256.new(data))


def rsa_verify(public_key, data, signature):
    """Raises ValueError if the signature is wrong."""
    pss.new(public_key).verify(SHA256.new(data), signature)


# Diffie hellman operations
def dh_keypair():
    private = random.randint(2, DH_P - 2)
    public = pow(DH_G, private, DH_P)
    return private, public


def dh_shared(my_private, their_public):
    if not 2 <= their_public <= DH_P - 2:
        raise ValueError("invalid Diffie-Hellman public value")
    return pow(their_public, my_private, DH_P).to_bytes(256, "big")


def derive_keys(shared_secret, salt):
    """Turn the DH secret into a DES key and a MAC key for each direction."""
    block = HKDF(shared_secret, 80, salt, SHA256, context=b"secure-chat-v1")
    return {
        "A": (block[0:8], block[8:40]),    # used for messages sent by A
        "B": (block[40:48], block[48:80]),  # used for messages sent by B
    }


# ---------- DES-CBC and HMAC ----------
def des_encrypt(key, plaintext):
    iv = get_random_bytes(8)  # a brand new IV for every message
    cipher = DES.new(key, DES.MODE_CBC, iv) # mixes each block before it with the current iv to enusre new value generation. 
    return iv, cipher.encrypt(pad(plaintext, 8))


def des_decrypt(key, iv, ciphertext):
    cipher = DES.new(key, DES.MODE_CBC, iv)
    return unpad(cipher.decrypt(ciphertext), 8)


def mac(key, data): #creates 
    return hmac.new(key, data, "sha256").digest()


def mac_ok(key, data, tag):
    return hmac.compare_digest(mac(key, data), tag)
