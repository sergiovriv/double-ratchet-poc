import base64
import os
from pathlib import Path
from typing import Tuple

from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives import hashes, hmac, serialization
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")

def b64d(s: str) -> bytes:
    return base64.b64decode(s.encode("ascii"))

def pub_raw(pub: x25519.X25519PublicKey) -> bytes:
    return pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw
    )

def ensure_x25519_keypair(private_path: str, public_path: str) -> Tuple[x25519.X25519PrivateKey, x25519.X25519PublicKey, bool]:
    priv_p = Path(private_path)
    pub_p = Path(public_path)
    priv_p.parent.mkdir(parents=True, exist_ok=True)
    pub_p.parent.mkdir(parents=True, exist_ok=True)

    if priv_p.exists() and pub_p.exists():
        priv = serialization.load_pem_private_key(priv_p.read_bytes(), password=None)
        pub = serialization.load_pem_public_key(pub_p.read_bytes())
        if not isinstance(priv, x25519.X25519PrivateKey) or not isinstance(pub, x25519.X25519PublicKey):
            raise ValueError("Las claves existentes no son X25519 (PEM).")
        return priv, pub, False

    priv = x25519.X25519PrivateKey.generate()
    pub = priv.public_key()

    priv_p.write_bytes(priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    ))
    pub_p.write_bytes(pub.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    ))
    return priv, pub, True

def dh(priv: x25519.X25519PrivateKey, peer_pub: x25519.X25519PublicKey) -> bytes:
    return priv.exchange(peer_pub)

def kdf_rk(root_key_16: bytes, dh_out: bytes) -> Tuple[bytes, bytes]:
    out = HKDF(
        algorithm=hashes.SHA256(),
        length=48,
        salt=root_key_16,
        info=b"dr-rk-v1",
    ).derive(dh_out)
    return out[:16], out[16:]

def kdf_rk_init(root_key_16: bytes, dh_out: bytes) -> Tuple[bytes, bytes, bytes]:
    out = HKDF(
        algorithm=hashes.SHA256(),
        length=80,
        salt=root_key_16,
        info=b"dr-init-v1",
    ).derive(dh_out)
    rk = out[:16]
    ck_a = out[16:48]
    ck_b = out[48:80]
    return rk, ck_a, ck_b

def kdf_ck(chain_key_32: bytes) -> Tuple[bytes, bytes]:
    h1 = hmac.HMAC(chain_key_32, hashes.SHA256())
    h1.update(b"\x01")
    mk_full = h1.finalize()

    h2 = hmac.HMAC(chain_key_32, hashes.SHA256())
    h2.update(b"\x02")
    new_ck = h2.finalize()

    return new_ck, mk_full[:16]  # AES-128

def aead_encrypt(mk_16: bytes, plaintext: bytes, aad: bytes) -> Tuple[bytes, bytes]:
    nonce = os.urandom(12)
    ct = AESGCM(mk_16).encrypt(nonce, plaintext, aad)
    return nonce, ct

def aead_decrypt(mk_16: bytes, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes:
    return AESGCM(mk_16).decrypt(nonce, ciphertext, aad)
