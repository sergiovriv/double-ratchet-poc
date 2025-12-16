import json
from dataclasses import dataclass, field
from typing import Optional, Tuple, Deque, Set
from collections import deque

from cryptography.hazmat.primitives.asymmetric import x25519

from common.crypto import (
    b64d, b64e, pub_raw,
    dh, kdf_rk, kdf_rk_init, kdf_ck,
    aead_encrypt, aead_decrypt
)


class IgnoreMessage(Exception):
    pass


def _canon_json(obj) -> bytes:
    return json.dumps(obj, separators=(",", ":"), sort_keys=True).encode("utf-8")


@dataclass
class DoubleRatchetState:
    role: str 
    rk: bytes
    dhs_priv: x25519.X25519PrivateKey
    dhs_pub: x25519.X25519PublicKey
    dhr: Optional[x25519.X25519PublicKey] = None
    cks: Optional[bytes] = None
    ckr: Optional[bytes] = None
    ns: int = 0
    nr: int = 0
    pn: int = 0

    _seen_q: Deque[Tuple[bytes, int]] = field(default_factory=deque, repr=False)
    _seen_s: Set[Tuple[bytes, int]] = field(default_factory=set, repr=False)
    seen_max: int = 256


def _seen_add(st: DoubleRatchetState, msg_id: Tuple[bytes, int]) -> None:
    if msg_id in st._seen_s:
        return
    while len(st._seen_q) >= st.seen_max:
        old = st._seen_q.popleft()
        st._seen_s.discard(old)
    st._seen_q.append(msg_id)
    st._seen_s.add(msg_id)


def init_client_state(root_key_16: bytes,
                      self_priv: x25519.X25519PrivateKey,
                      self_pub: x25519.X25519PublicKey,
                      peer_pub: x25519.X25519PublicKey) -> DoubleRatchetState:
    st = DoubleRatchetState("initiator", root_key_16, self_priv, self_pub, peer_pub)
    _bootstrap(st, peer_pub)
    return st


def init_server_state(root_key_16: bytes,
                      self_priv: x25519.X25519PrivateKey,
                      self_pub: x25519.X25519PublicKey) -> DoubleRatchetState:
    return DoubleRatchetState("responder", root_key_16, self_priv, self_pub)


def _bootstrap(st: DoubleRatchetState, peer_pub: x25519.X25519PublicKey) -> None:
    st.dhr = peer_pub
    st.rk, ck_a, ck_b = kdf_rk_init(st.rk, dh(st.dhs_priv, st.dhr))
    if st.role == "initiator":
        st.cks, st.ckr = ck_a, ck_b
    else:
        st.cks, st.ckr = ck_b, ck_a
    st.ns = st.nr = st.pn = 0


def ingest_hello(st: DoubleRatchetState, peer_pub: x25519.X25519PublicKey) -> None:
    if st.dhr is None:
        _bootstrap(st, peer_pub)


def prime_dh_pingpong(st: DoubleRatchetState) -> None:
    if st.role != "initiator":
        return
    if st.dhr is None or st.cks is None:
        raise RuntimeError("Handshake pendiente: no se puede activar ping-pong.")

    st.pn = st.ns
    st.ns = 0

    st.dhs_priv = x25519.X25519PrivateKey.generate()
    st.dhs_pub = st.dhs_priv.public_key()

    st.rk, st.cks = kdf_rk(st.rk, dh(st.dhs_priv, st.dhr))


def _dh_ratchet(st: DoubleRatchetState, new_dhr: x25519.X25519PublicKey) -> None:
    st.pn = st.ns
    st.ns = 0
    st.nr = 0
    st.dhr = new_dhr

    # Recv chain
    st.rk, st.ckr = kdf_rk(st.rk, dh(st.dhs_priv, st.dhr))

    # New local DH + Send chain
    st.dhs_priv = x25519.X25519PrivateKey.generate()
    st.dhs_pub = st.dhs_priv.public_key()
    st.rk, st.cks = kdf_rk(st.rk, dh(st.dhs_priv, st.dhr))


def encrypt_packet(st: DoubleRatchetState, sender_uid: str, plaintext: str, aad_context: bytes) -> bytes:
    if st.cks is None:
        raise RuntimeError("Handshake pendiente.")

    st.cks, mk = kdf_ck(st.cks)

    header = {"from": sender_uid, "dh": b64e(pub_raw(st.dhs_pub)), "pn": st.pn, "n": st.ns}
    header_bytes = _canon_json(header)
    aad = aad_context + b"|" + header_bytes

    nonce, ct = aead_encrypt(mk, plaintext.encode("utf-8"), aad)
    pkt = {"v": 1, "header": header, "nonce": b64e(nonce), "ct": b64e(ct)}

    st.ns += 1
    return _canon_json(pkt)


def decrypt_packet(st: DoubleRatchetState, payload: bytes, aad_context: bytes) -> Tuple[str, str]:
    pkt = json.loads(payload.decode("utf-8"))
    header = pkt["header"]
    sender = header.get("from", "?")

    n = int(header["n"])
    dhr_bytes = b64d(header["dh"])
    msg_id = (dhr_bytes, n)

    if msg_id in st._seen_s:
        raise IgnoreMessage("duplicate")

    if st.dhr is None or st.ckr is None:
        raise IgnoreMessage("handshake not ready")

    snap = (st.rk, st.dhr, st.cks, st.ckr, st.ns, st.nr, st.pn, st.dhs_priv, st.dhs_pub)

    if pub_raw(st.dhr) != dhr_bytes:
        try:
            new_dhr = x25519.X25519PublicKey.from_public_bytes(dhr_bytes)
            _dh_ratchet(st, new_dhr)
        except Exception:
            (st.rk, st.dhr, st.cks, st.ckr, st.ns, st.nr, st.pn, st.dhs_priv, st.dhs_pub) = snap
            raise IgnoreMessage("bad dh")

    if n < st.nr:
        (st.rk, st.dhr, st.cks, st.ckr, st.ns, st.nr, st.pn, st.dhs_priv, st.dhs_pub) = snap
        raise IgnoreMessage("old")

    tmp_ckr = st.ckr
    tmp_nr = st.nr

    while tmp_nr < n:
        tmp_ckr, _ = kdf_ck(tmp_ckr)
        tmp_nr += 1

    tmp_ckr, mk = kdf_ck(tmp_ckr)
    tmp_nr += 1

    header_bytes = _canon_json(header)
    aad = aad_context + b"|" + header_bytes

    try:
        pt = aead_decrypt(mk, b64d(pkt["nonce"]), b64d(pkt["ct"]), aad)
    except Exception:
        (st.rk, st.dhr, st.cks, st.ckr, st.ns, st.nr, st.pn, st.dhs_priv, st.dhs_pub) = snap
        raise IgnoreMessage("cannot decrypt")

    st.ckr = tmp_ckr
    st.nr = tmp_nr
    _seen_add(st, msg_id)

    return sender, pt.decode("utf-8")
