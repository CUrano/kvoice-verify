"""Binding cffi mínimo a ristretto255 de libsodium (CR-04, verificador).

NO importa kvoice_api. Copia independiente del pegamento de producción
(`api/kvoice_api/privacy/ristretto255.py`): misma ABI, misma semántica
RFC 9496, fail-closed. La criptografía la pone libsodium.

Carga libsodium del sistema. Se puede forzar la ruta con LIBSODIUM_PATH.
Si libsodium no está, el import falla con OSError: fail-closed.
"""

from __future__ import annotations

import os

from cffi import FFI

ffi = FFI()
ffi.cdef(
    """
    int sodium_init(void);
    const char *sodium_version_string(void);

    int  crypto_core_ristretto255_is_valid_point(const unsigned char *p);
    int  crypto_core_ristretto255_add(unsigned char *r, const unsigned char *p, const unsigned char *q);
    int  crypto_core_ristretto255_sub(unsigned char *r, const unsigned char *p, const unsigned char *q);
    int  crypto_core_ristretto255_from_hash(unsigned char *p, const unsigned char *r);
    void crypto_core_ristretto255_random(unsigned char *p);

    int  crypto_scalarmult_ristretto255(unsigned char *q, const unsigned char *n, const unsigned char *p);
    int  crypto_scalarmult_ristretto255_base(unsigned char *q, const unsigned char *n);

    void crypto_core_ristretto255_scalar_random(unsigned char *r);
    void crypto_core_ristretto255_scalar_reduce(unsigned char *r, const unsigned char *s);
    int  crypto_core_ristretto255_scalar_invert(unsigned char *recip, const unsigned char *s);
    void crypto_core_ristretto255_scalar_negate(unsigned char *neg, const unsigned char *s);
    void crypto_core_ristretto255_scalar_add(unsigned char *z, const unsigned char *x, const unsigned char *y);
    void crypto_core_ristretto255_scalar_sub(unsigned char *z, const unsigned char *x, const unsigned char *y);
    void crypto_core_ristretto255_scalar_mul(unsigned char *z, const unsigned char *x, const unsigned char *y);
    """
)

POINT_BYTES = 32
SCALAR_BYTES = 32
NONREDUCED_BYTES = 64

IDENTITY = b"\x00" * POINT_BYTES
SCALAR_ZERO = b"\x00" * SCALAR_BYTES

GROUP_ORDER = 2**252 + 27742317777372353535851937790883648493


def _load_libsodium():  # type: ignore[no-untyped-def]
    candidates = []
    env_path = os.environ.get("LIBSODIUM_PATH")
    if env_path:
        candidates.append(env_path)
    candidates += [
        "libsodium.so.26",
        "libsodium.so.23",
        "libsodium.so",
        "libsodium.dylib",
        "libsodium.dll",
        "libsodium",
    ]
    last_error: OSError | None = None
    for candidate in candidates:
        try:
            return ffi.dlopen(candidate)
        except OSError as exc:  # noqa: PERF203
            last_error = exc
    raise OSError(
        "No se pudo cargar libsodium del sistema (requerido por el esquema "
        "elgamal-ristretto-v1). Instala libsodium o define LIBSODIUM_PATH. "
        f"Último error: {last_error}"
    )


lib = _load_libsodium()
if lib.sodium_init() < 0:
    raise RuntimeError("sodium_init() falló")


def version() -> str:
    return ffi.string(lib.sodium_version_string()).decode()


class InvalidPoint(ValueError):
    """Encoding que la decodificación canónica de Ristretto rechaza."""


class InvalidScalar(ValueError):
    """Escalar con longitud incorrecta o no canónico (>= l)."""


def _check_point(p: bytes) -> None:
    if len(p) != POINT_BYTES:
        raise InvalidPoint("longitud distinta de 32 bytes")


def _check_scalar(s: bytes) -> None:
    if len(s) != SCALAR_BYTES:
        raise InvalidScalar("escalar de longitud distinta de 32 bytes")


def is_valid_point(p: bytes) -> bool:
    if len(p) != POINT_BYTES:
        return False
    return lib.crypto_core_ristretto255_is_valid_point(p) == 1


def scalar_is_canonical(s: bytes) -> bool:
    if len(s) != SCALAR_BYTES:
        return False
    return int.from_bytes(s, "little") < GROUP_ORDER


def point_add(p: bytes, q: bytes) -> bytes:
    _check_point(p)
    _check_point(q)
    out = ffi.new("unsigned char[32]")
    if lib.crypto_core_ristretto255_add(out, p, q) != 0:
        raise InvalidPoint("add: punto inválido")
    return bytes(ffi.buffer(out, POINT_BYTES))


def point_sub(p: bytes, q: bytes) -> bytes:
    _check_point(p)
    _check_point(q)
    out = ffi.new("unsigned char[32]")
    if lib.crypto_core_ristretto255_sub(out, p, q) != 0:
        raise InvalidPoint("sub: punto inválido")
    return bytes(ffi.buffer(out, POINT_BYTES))


def point_from_hash(h64: bytes) -> bytes:
    if len(h64) != NONREDUCED_BYTES:
        raise ValueError("from_hash espera 64 bytes")
    out = ffi.new("unsigned char[32]")
    if lib.crypto_core_ristretto255_from_hash(out, h64) != 0:
        raise RuntimeError("from_hash falló")
    return bytes(ffi.buffer(out, POINT_BYTES))


def point_random() -> bytes:
    out = ffi.new("unsigned char[32]")
    lib.crypto_core_ristretto255_random(out)
    return bytes(ffi.buffer(out, POINT_BYTES))


def scalarmult(n: bytes, p: bytes) -> bytes:
    """[n]P. Identidad si n = 0 (libsodium la rechaza)."""
    _check_scalar(n)
    _check_point(p)
    if n == SCALAR_ZERO:
        if not is_valid_point(p):
            raise InvalidPoint("scalarmult: punto inválido")
        return IDENTITY
    out = ffi.new("unsigned char[32]")
    if lib.crypto_scalarmult_ristretto255(out, n, p) != 0:
        if not is_valid_point(p):
            raise InvalidPoint("scalarmult: punto inválido")
        return IDENTITY
    return bytes(ffi.buffer(out, POINT_BYTES))


def scalarmult_base(n: bytes) -> bytes:
    _check_scalar(n)
    if n == SCALAR_ZERO:
        return IDENTITY
    out = ffi.new("unsigned char[32]")
    if lib.crypto_scalarmult_ristretto255_base(out, n) != 0:
        return IDENTITY
    return bytes(ffi.buffer(out, POINT_BYTES))


def scalar_random() -> bytes:
    out = ffi.new("unsigned char[32]")
    lib.crypto_core_ristretto255_scalar_random(out)
    return bytes(ffi.buffer(out, SCALAR_BYTES))


def scalar_reduce(nonreduced64: bytes) -> bytes:
    if len(nonreduced64) != NONREDUCED_BYTES:
        raise ValueError("scalar_reduce espera 64 bytes")
    out = ffi.new("unsigned char[32]")
    lib.crypto_core_ristretto255_scalar_reduce(out, nonreduced64)
    return bytes(ffi.buffer(out, SCALAR_BYTES))


def scalar_from_int(value: int) -> bytes:
    if not 0 <= value < GROUP_ORDER:
        raise InvalidScalar("entero fuera del rango [0, l)")
    return value.to_bytes(SCALAR_BYTES, "little")


def scalar_invert(s: bytes) -> bytes:
    _check_scalar(s)
    out = ffi.new("unsigned char[32]")
    if lib.crypto_core_ristretto255_scalar_invert(out, s) != 0:
        raise InvalidScalar("no se puede invertir 0")
    return bytes(ffi.buffer(out, SCALAR_BYTES))


def scalar_negate(s: bytes) -> bytes:
    _check_scalar(s)
    out = ffi.new("unsigned char[32]")
    lib.crypto_core_ristretto255_scalar_negate(out, s)
    return bytes(ffi.buffer(out, SCALAR_BYTES))


def scalar_add(x: bytes, y: bytes) -> bytes:
    _check_scalar(x)
    _check_scalar(y)
    out = ffi.new("unsigned char[32]")
    lib.crypto_core_ristretto255_scalar_add(out, x, y)
    return bytes(ffi.buffer(out, SCALAR_BYTES))


def scalar_sub(x: bytes, y: bytes) -> bytes:
    _check_scalar(x)
    _check_scalar(y)
    out = ffi.new("unsigned char[32]")
    lib.crypto_core_ristretto255_scalar_sub(out, x, y)
    return bytes(ffi.buffer(out, SCALAR_BYTES))


def scalar_mul(x: bytes, y: bytes) -> bytes:
    _check_scalar(x)
    _check_scalar(y)
    out = ffi.new("unsigned char[32]")
    lib.crypto_core_ristretto255_scalar_mul(out, x, y)
    return bytes(ffi.buffer(out, SCALAR_BYTES))
