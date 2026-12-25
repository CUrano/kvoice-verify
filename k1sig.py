"""Firma K1 de Antelope, solo para comprobar (no para firmar).

El verificador no importa la API. La recuperación usa `ecdsa`, la misma
curva que cleos. `base58` decodifica `SIG_K1_` y `EOS`.
"""

from __future__ import annotations

import hashlib

import base58
from ecdsa import SECP256k1, VerifyingKey
from ecdsa.util import sigdecode_string


def _ripemd160(data: bytes) -> bytes:
    try:
        digest = hashlib.new("ripemd160")
    except ValueError:
        return _ripemd160_pure(data)
    digest.update(data)
    return digest.digest()


def _ripemd160_pure(data: bytes) -> bytes:
    """Mismo RIPEMD-160 que `anchor/antelope.py`, sin depender de OpenSSL."""
    import struct

    r1 = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
          7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
          3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12,
          1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
          4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13]
    r2 = [5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12,
          6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
          15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13,
          8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
          12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11]
    s1 = [11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8,
          7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
          11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5,
          11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
          9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6]
    s2 = [8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6,
          9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
          9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5,
          15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
          8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11]
    k1 = [0x00000000, 0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xA953FD4E]
    k2 = [0x50A28BE6, 0x5C4DD124, 0x6D703EF3, 0x7A6D76E9, 0x00000000]

    def rol(x: int, n: int) -> int:
        return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF

    def f(j: int, x: int, y: int, z: int) -> int:
        if j < 16:
            return x ^ y ^ z
        if j < 32:
            return (x & y) | (~x & z)
        if j < 48:
            return (x | ~y) ^ z
        if j < 64:
            return (x & z) | (y & ~z)
        return x ^ (y | ~z)

    h = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0]
    padded = data + b"\x80"
    padded += b"\x00" * ((56 - len(padded) % 64) % 64)
    padded += struct.pack("<Q", len(data) * 8)
    for block_ofs in range(0, len(padded), 64):
        x = list(struct.unpack("<16I", padded[block_ofs : block_ofs + 64]))
        al, bl, cl, dl, el = h
        ar, br, cr, dr, er = h
        for j in range(80):
            t = (
                rol((al + f(j, bl, cl, dl) + x[r1[j]] + k1[j // 16]) & 0xFFFFFFFF, s1[j])
                + el
            ) & 0xFFFFFFFF
            al, el, dl, cl, bl = el, dl, rol(cl, 10), bl, t
            t = (
                rol(
                    (ar + f(79 - j, br, cr, dr) + x[r2[j]] + k2[j // 16]) & 0xFFFFFFFF,
                    s2[j],
                )
                + er
            ) & 0xFFFFFFFF
            ar, er, dr, cr, br = er, dr, rol(cr, 10), br, t
        t = (h[1] + cl + dr) & 0xFFFFFFFF
        h[1] = (h[2] + dl + er) & 0xFFFFFFFF
        h[2] = (h[3] + el + ar) & 0xFFFFFFFF
        h[3] = (h[4] + al + br) & 0xFFFFFFFF
        h[4] = (h[0] + bl + cr) & 0xFFFFFFFF
        h[0] = t
    return struct.pack("<5I", *h)


def decode_sig_k1(signature: str) -> bytes:
    if not isinstance(signature, str) or not signature.startswith("SIG_K1_"):
        raise ValueError("se esperaba SIG_K1")
    raw = base58.b58decode(signature[len("SIG_K1_") :])
    compact, checksum = raw[:-4], raw[-4:]
    if _ripemd160(compact + b"K1")[:4] != checksum or len(compact) != 65:
        raise ValueError("firma SIG_K1 inválida")
    return compact


def recover_sig_k1(signature: str, digest: bytes) -> bytes:
    compact = decode_sig_k1(signature)
    header = compact[0]
    if header < 31 or header > 34:
        raise ValueError("cabecera K1 no canónica")
    recid = header - 31
    candidates = VerifyingKey.from_public_key_recovery_with_digest(
        compact[1:], digest, curve=SECP256k1, sigdecode=sigdecode_string
    )
    if recid >= len(candidates):
        raise ValueError("recovery id fuera de rango")
    return candidates[recid].to_string("compressed")


def eos_public(compressed: bytes) -> str:
    checksum = _ripemd160(compressed)[:4]
    return "EOS" + base58.b58encode(compressed + checksum).decode("ascii")
