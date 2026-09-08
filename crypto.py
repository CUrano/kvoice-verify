"""Primitivas criptográficas del esquema elgamal-ristretto-v1 (verificador).

Segunda implementación, independiente de `kvoice_api`. Replica byte a byte
CRYPTOGRAPHIC_REVIEW.md §6.2/§6.5/§6.6/§6.9: ElGamal exponencial, pruebas
CDS 0∨1 + suma, Chaum-Pedersen de descifrado parcial, Lagrange y BSGS.

Los verificadores son fail-closed: malformación → False, nunca excepción
de protocolo. Las funciones `prove_*` existen para que los tests del
verificador generen vectores sin importar el backend.
"""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass
from math import isqrt

from ristretto import (
    IDENTITY,
    POINT_BYTES,
    SCALAR_BYTES,
    InvalidPoint,
    InvalidScalar,
    is_valid_point,
    point_add,
    point_from_hash,
    point_sub,
    scalar_add,
    scalar_from_int,
    scalar_invert,
    scalar_is_canonical,
    scalar_mul,
    scalar_reduce,
    scalar_sub,
    scalarmult,
    scalarmult_base,
)

SCHEME_ID = "elgamal-ristretto-v1"
CIPHERTEXT_BYTES = 64
CDS_BIT_PROOF_BYTES = 7 * 32
MAX_PLAINTEXT = 2**32

DOMAIN_CDS_BIT = b"KVOICE_CDS_BIT_V1"
DOMAIN_SUM_RANGE = b"KVOICE_SUM_RANGE_V1"
DOMAIN_DLOG_EQ = b"KVOICE_CHAUM_PEDERSEN_V1"
DOMAIN_PEDERSEN_H = b"KVOICE_PEDERSEN_H_V1"
DOMAIN_PARTIAL_DEC = b"KVOICE_PARTIAL_DEC_V1"
DOMAIN_DKG_MSG = b"KVOICE_DKG_MSG_V1"

BALLOT_PAYLOAD_ELGAMAL = 3
MAX_QUESTIONS_V2 = 10
MAX_OPTIONS_PER_QUESTION_V2 = 32
MAX_PAYLOAD_BYTES_V2 = 65536

AGGREGATE_HASH_DOMAIN = b"kvoice-tally2-aggregate-v1"

_G: bytes | None = None


class CryptoError(ValueError):
    """Error de protocolo del esquema elgamal-ristretto-v1."""


class DlogNotFound(CryptoError):
    """El logaritmo discreto no está en el rango [0, max_value]."""


def generator() -> bytes:
    global _G
    if _G is None:
        _G = scalarmult_base(scalar_from_int(1))
    return _G


def lp(part: bytes) -> bytes:
    return len(part).to_bytes(4, "little") + part


def hash_to_scalar(domain: bytes, *parts: bytes) -> bytes:
    h = hashlib.sha512(domain)
    for part in parts:
        h.update(lp(part))
    return scalar_reduce(h.digest())


def pedersen_h() -> bytes:
    material = hashlib.sha512(DOMAIN_PEDERSEN_H + generator()).digest()
    return point_from_hash(material)


def scalar_random() -> bytes:
    """CSPRNG del SO, reducido a Z_l. Nunca cero (reintenta)."""
    while True:
        raw = os.urandom(64)
        s = scalar_reduce(raw)
        if s != b"\x00" * SCALAR_BYTES:
            return s


# ------------------------------------------------------------------ ElGamal


@dataclass(frozen=True)
class Ciphertext:
    a: bytes
    b: bytes

    def serialize(self) -> bytes:
        return self.a + self.b

    @classmethod
    def deserialize(cls, data: bytes) -> Ciphertext:
        if len(data) != CIPHERTEXT_BYTES:
            raise CryptoError("ciphertext debe medir exactamente 64 bytes")
        a, b = data[:32], data[32:]
        if not is_valid_point(a) or not is_valid_point(b):
            raise CryptoError("punto con encoding no canónico o inválido")
        return cls(a=a, b=b)


def encrypt(pk: bytes, message: int, *, randomness: bytes | None = None) -> tuple[Ciphertext, bytes]:
    if not is_valid_point(pk):
        raise CryptoError("clave pública inválida")
    if not 0 <= message <= MAX_PLAINTEXT:
        raise CryptoError(f"mensaje fuera del rango [0, {MAX_PLAINTEXT}]")
    r = randomness if randomness is not None else scalar_random()
    if not scalar_is_canonical(r):
        raise CryptoError("randomness no es un escalar canónico")
    a = scalarmult_base(r)
    b = scalarmult(r, pk)
    if message > 0:
        b = point_add(scalarmult_base(scalar_from_int(message)), b)
    return Ciphertext(a=a, b=b), r


def add_ciphertexts(ct1: Ciphertext, ct2: Ciphertext) -> Ciphertext:
    return Ciphertext(a=point_add(ct1.a, ct2.a), b=point_add(ct1.b, ct2.b))


def _baby_table(steps: int) -> dict[bytes, int]:
    table: dict[bytes, int] = {}
    point = IDENTITY
    g = generator()
    for j in range(steps):
        table[point] = j
        point = point_add(point, g)
    return table


def decode_dlog(point: bytes, max_value: int) -> int:
    if max_value < 0:
        raise CryptoError("max_value debe ser >= 0")
    if not is_valid_point(point):
        raise CryptoError("punto inválido")
    if point == IDENTITY:
        return 0
    steps = isqrt(max_value) + 1
    table = _baby_table(steps)
    giant = scalarmult_base(scalar_from_int(steps))
    gamma = point
    for i in range((max_value // steps) + 1):
        j = table.get(gamma)
        if j is not None:
            m = i * steps + j
            if m <= max_value:
                return m
            break
        gamma = point_sub(gamma, giant)
    raise DlogNotFound(f"el logaritmo discreto no está en [0, {max_value}]")


# ------------------------------------------------------------------ contexto ZK


@dataclass(frozen=True)
class QuestionContext:
    voting_id: str
    question_id: str
    min_selections: int
    max_selections: int
    allow_blank: bool

    def __post_init__(self) -> None:
        if not 0 <= self.min_selections <= self.max_selections:
            raise CryptoError("se requiere 0 <= min_selections <= max_selections")

    @property
    def branches(self) -> int:
        return self.max_selections - self.min_selections + 1


def base_transcript(ctx: QuestionContext, pk: bytes, cts: list[Ciphertext]) -> bytes:
    parts = [
        lp(ctx.voting_id.encode()),
        lp(ctx.question_id.encode()),
        lp(ctx.min_selections.to_bytes(4, "little")),
        lp(ctx.max_selections.to_bytes(4, "little")),
        lp(b"\x01" if ctx.allow_blank else b"\x00"),
        lp(pk),
        lp(generator()),
        lp(len(cts).to_bytes(4, "little")),
    ]
    parts += [lp(ct.serialize()) for ct in cts]
    return b"".join(parts)


# ----------------------------------------------------------- Chaum-Pedersen


@dataclass(frozen=True)
class DlogEqualityProof:
    t1: bytes
    t2: bytes
    z: bytes

    def serialize(self) -> bytes:
        return self.t1 + self.t2 + self.z

    @classmethod
    def deserialize(cls, data: bytes) -> DlogEqualityProof:
        if len(data) != 96:
            raise CryptoError("prueba Chaum-Pedersen debe medir 96 bytes")
        return cls(t1=data[:32], t2=data[32:64], z=data[64:])


def prove_dlog_equality(
    base1: bytes,
    base2: bytes,
    secret: bytes,
    context: bytes,
    *,
    domain: bytes = DOMAIN_DLOG_EQ,
) -> DlogEqualityProof:
    a = scalarmult(secret, base1)
    b = scalarmult(secret, base2)
    k = scalar_random()
    t1 = scalarmult(k, base1)
    t2 = scalarmult(k, base2)
    e = hash_to_scalar(domain, base1, base2, a, b, t1, t2, context)
    z = scalar_add(k, scalar_mul(e, secret))
    return DlogEqualityProof(t1=t1, t2=t2, z=z)


def verify_dlog_equality(
    base1: bytes,
    base2: bytes,
    a: bytes,
    b: bytes,
    proof: DlogEqualityProof,
    context: bytes,
    *,
    domain: bytes = DOMAIN_DLOG_EQ,
) -> bool:
    try:
        for point in (base1, base2, a, b, proof.t1, proof.t2):
            if not is_valid_point(point):
                return False
        if not scalar_is_canonical(proof.z):
            return False
        e = hash_to_scalar(domain, base1, base2, a, b, proof.t1, proof.t2, context)
        lhs1 = scalarmult(proof.z, base1)
        rhs1 = point_add(proof.t1, scalarmult(e, a))
        lhs2 = scalarmult(proof.z, base2)
        rhs2 = point_add(proof.t2, scalarmult(e, b))
        return lhs1 == rhs1 and lhs2 == rhs2
    except (InvalidPoint, InvalidScalar, ValueError):
        return False


# ---------------------------------------------------------------- CDS 0∨1


@dataclass(frozen=True)
class CdsBitProof:
    a0: bytes
    b0: bytes
    a1: bytes
    b1: bytes
    e0: bytes
    z0: bytes
    z1: bytes

    def serialize(self) -> bytes:
        return self.a0 + self.b0 + self.a1 + self.b1 + self.e0 + self.z0 + self.z1

    @classmethod
    def deserialize(cls, data: bytes) -> CdsBitProof:
        if len(data) != CDS_BIT_PROOF_BYTES:
            raise CryptoError("prueba CDS de bit debe medir 224 bytes")
        fields = [data[i * 32 : (i + 1) * 32] for i in range(7)]
        return cls(*fields)


def _cds_bit_challenge(
    pk: bytes, ct: Ciphertext, commitments: tuple[bytes, bytes, bytes, bytes], context: bytes
) -> bytes:
    a0, b0, a1, b1 = commitments
    return hash_to_scalar(
        DOMAIN_CDS_BIT, pk, generator(), ct.a, ct.b, a0, b0, a1, b1, context
    )


def _bit_target(ct: Ciphertext, bit: int) -> bytes:
    if bit == 0:
        return ct.b
    return point_sub(ct.b, generator())


def cds_prove_bit(pk: bytes, ct: Ciphertext, r: bytes, bit: int, context: bytes) -> CdsBitProof:
    if bit not in (0, 1):
        raise CryptoError("bit debe ser 0 o 1")
    if not scalar_is_canonical(r):
        raise CryptoError("r no es un escalar canónico")
    k = scalar_random()
    e_fake = scalar_random()
    z_fake = scalar_random()
    a_true = scalarmult_base(k)
    b_true = scalarmult(k, pk)
    other = 1 - bit
    d_other = _bit_target(ct, other)
    a_fake = point_sub(scalarmult_base(z_fake), scalarmult(e_fake, ct.a))
    b_fake = point_sub(scalarmult(z_fake, pk), scalarmult(e_fake, d_other))
    if bit == 0:
        a0, b0, a1, b1 = a_true, b_true, a_fake, b_fake
    else:
        a0, b0, a1, b1 = a_fake, b_fake, a_true, b_true
    e = _cds_bit_challenge(pk, ct, (a0, b0, a1, b1), context)
    e_true = scalar_sub(e, e_fake)
    z_true = scalar_add(k, scalar_mul(e_true, r))
    if bit == 0:
        e0, z0, z1 = e_true, z_true, z_fake
    else:
        e0, z0, z1 = e_fake, z_fake, z_true
    return CdsBitProof(a0=a0, b0=b0, a1=a1, b1=b1, e0=e0, z0=z0, z1=z1)


def cds_verify_bit(pk: bytes, ct: Ciphertext, proof: CdsBitProof, context: bytes) -> bool:
    try:
        points = (ct.a, ct.b, proof.a0, proof.b0, proof.a1, proof.b1, pk)
        if not all(is_valid_point(p) for p in points):
            return False
        if not all(scalar_is_canonical(s) for s in (proof.e0, proof.z0, proof.z1)):
            return False
        e = _cds_bit_challenge(pk, ct, (proof.a0, proof.b0, proof.a1, proof.b1), context)
        e1 = scalar_sub(e, proof.e0)
        for bit, a_i, b_i, e_i, z_i in (
            (0, proof.a0, proof.b0, proof.e0, proof.z0),
            (1, proof.a1, proof.b1, e1, proof.z1),
        ):
            d_i = _bit_target(ct, bit)
            if scalarmult_base(z_i) != point_add(a_i, scalarmult(e_i, ct.a)):
                return False
            if scalarmult(z_i, pk) != point_add(b_i, scalarmult(e_i, d_i)):
                return False
        return True
    except (InvalidPoint, InvalidScalar, ValueError):
        return False


# ----------------------------------------------------------- suma por pregunta


@dataclass(frozen=True)
class SumRangeProof:
    commitments: tuple[tuple[bytes, bytes], ...]
    challenges: tuple[bytes, ...]
    responses: tuple[bytes, ...]

    def serialize(self) -> bytes:
        out = b""
        for t1, t2 in self.commitments:
            out += t1 + t2
        for e_i in self.challenges:
            out += e_i
        for z_i in self.responses:
            out += z_i
        return out

    @classmethod
    def deserialize(cls, data: bytes, branches: int) -> SumRangeProof:
        if branches < 1:
            raise CryptoError("branches debe ser >= 1")
        expected = branches * 96 + (branches - 1) * 32
        if len(data) != expected:
            raise CryptoError(
                f"prueba de suma con {branches} ramas debe medir {expected} bytes"
            )
        commitments = []
        offset = 0
        for _ in range(branches):
            commitments.append((data[offset : offset + 32], data[offset + 32 : offset + 64]))
            offset += 64
        challenges = []
        for _ in range(branches - 1):
            challenges.append(data[offset : offset + 32])
            offset += 32
        responses = []
        for _ in range(branches):
            responses.append(data[offset : offset + 32])
            offset += 32
        return cls(
            commitments=tuple(commitments),
            challenges=tuple(challenges),
            responses=tuple(responses),
        )


def _aggregate(cts: list[Ciphertext]) -> tuple[bytes, bytes]:
    a_agg, b_agg = cts[0].a, cts[0].b
    for ct in cts[1:]:
        a_agg = point_add(a_agg, ct.a)
        b_agg = point_add(b_agg, ct.b)
    return a_agg, b_agg


def _sum_targets(b_agg: bytes, ctx: QuestionContext) -> list[bytes]:
    targets = []
    for s in range(ctx.min_selections, ctx.max_selections + 1):
        if s == 0:
            targets.append(b_agg)
        else:
            targets.append(point_sub(b_agg, scalarmult_base(scalar_from_int(s))))
    return targets


def _sum_challenge(
    pk: bytes,
    a_agg: bytes,
    b_agg: bytes,
    commitments: list[tuple[bytes, bytes]],
    context: bytes,
) -> bytes:
    parts = [pk, generator(), a_agg, b_agg]
    for t1, t2 in commitments:
        parts.append(t1)
        parts.append(t2)
    return hash_to_scalar(DOMAIN_SUM_RANGE, *parts, context)


def sum_prove(
    pk: bytes,
    cts: list[Ciphertext],
    r_values: list[bytes],
    total: int,
    ctx: QuestionContext,
    context: bytes,
) -> SumRangeProof:
    if not ctx.min_selections <= total <= ctx.max_selections:
        raise CryptoError("total fuera del intervalo declarado")
    if len(cts) != len(r_values):
        raise CryptoError("cts y r_values deben tener la misma longitud")
    r_sum = r_values[0]
    for r in r_values[1:]:
        r_sum = scalar_add(r_sum, r)
    a_agg, b_agg = _aggregate(cts)
    targets = _sum_targets(b_agg, ctx)
    true_idx = total - ctx.min_selections
    n = ctx.branches
    commitments: list[tuple[bytes, bytes] | None] = [None] * n
    challenges: list[bytes | None] = [None] * n
    responses: list[bytes | None] = [None] * n
    for i in range(n):
        if i == true_idx:
            continue
        e_i = scalar_random()
        z_i = scalar_random()
        t1 = point_sub(scalarmult_base(z_i), scalarmult(e_i, a_agg))
        t2 = point_sub(scalarmult(z_i, pk), scalarmult(e_i, targets[i]))
        commitments[i] = (t1, t2)
        challenges[i] = e_i
        responses[i] = z_i
    k = scalar_random()
    commitments[true_idx] = (scalarmult_base(k), scalarmult(k, pk))
    e = _sum_challenge(pk, a_agg, b_agg, commitments, context)  # type: ignore[arg-type]
    e_true = e
    for i in range(n):
        if i != true_idx:
            e_true = scalar_sub(e_true, challenges[i])  # type: ignore[arg-type]
    challenges[true_idx] = e_true
    responses[true_idx] = scalar_add(k, scalar_mul(e_true, r_sum))
    return SumRangeProof(
        commitments=tuple(commitments),  # type: ignore[arg-type]
        challenges=tuple(challenges[1:]),  # type: ignore[arg-type]
        responses=tuple(responses),  # type: ignore[arg-type]
    )


def sum_verify(
    pk: bytes,
    cts: list[Ciphertext],
    proof: SumRangeProof,
    ctx: QuestionContext,
    context: bytes,
) -> bool:
    try:
        n = ctx.branches
        if len(proof.commitments) != n or len(proof.responses) != n:
            return False
        if len(proof.challenges) != n - 1:
            return False
        if not cts:
            return False
        flat_points = [pk]
        for t1, t2 in proof.commitments:
            flat_points += [t1, t2]
        if not all(is_valid_point(p) for p in flat_points):
            return False
        scalars = list(proof.challenges) + list(proof.responses)
        if not all(scalar_is_canonical(s) for s in scalars):
            return False
        a_agg, b_agg = _aggregate(cts)
        targets = _sum_targets(b_agg, ctx)
        e = _sum_challenge(pk, a_agg, b_agg, list(proof.commitments), context)
        e0 = e
        for e_i in proof.challenges:
            e0 = scalar_sub(e0, e_i)
        all_challenges = [e0, *proof.challenges]
        for i in range(n):
            t1, t2 = proof.commitments[i]
            e_i = all_challenges[i]
            z_i = proof.responses[i]
            if scalarmult_base(z_i) != point_add(t1, scalarmult(e_i, a_agg)):
                return False
            if scalarmult(z_i, pk) != point_add(t2, scalarmult(e_i, targets[i])):
                return False
        return True
    except (InvalidPoint, InvalidScalar, ValueError):
        return False


@dataclass(frozen=True)
class QuestionProof:
    bit_proofs: tuple[CdsBitProof, ...]
    sum_proof: SumRangeProof


def prove_question(
    pk: bytes,
    bits: list[int],
    cts: list[Ciphertext],
    r_values: list[bytes],
    ctx: QuestionContext,
) -> QuestionProof:
    if not len(bits) == len(cts) == len(r_values):
        raise CryptoError("bits, cts y r_values deben tener la misma longitud")
    if not bits:
        raise CryptoError("la pregunta no tiene opciones")
    base = base_transcript(ctx, pk, cts)
    bit_proofs = []
    for i, (bit, ct, r) in enumerate(zip(bits, cts, r_values, strict=True)):
        option_context = base + lp(i.to_bytes(4, "little"))
        bit_proofs.append(cds_prove_bit(pk, ct, r, bit, option_context))
    total = sum(bits)
    sum_proof = sum_prove(pk, cts, r_values, total, ctx, base)
    return QuestionProof(bit_proofs=tuple(bit_proofs), sum_proof=sum_proof)


def verify_question(
    pk: bytes,
    cts: list[Ciphertext],
    proof: QuestionProof,
    ctx: QuestionContext,
) -> bool:
    try:
        if not cts or len(proof.bit_proofs) != len(cts):
            return False
        base = base_transcript(ctx, pk, cts)
        for i, (ct, bit_proof) in enumerate(zip(cts, proof.bit_proofs, strict=True)):
            option_context = base + lp(i.to_bytes(4, "little"))
            if not cds_verify_bit(pk, ct, bit_proof, option_context):
                return False
        return sum_verify(pk, cts, proof.sum_proof, ctx, base)
    except (InvalidPoint, InvalidScalar, ValueError):
        return False


# ------------------------------------------------------------------ papeleta


@dataclass(frozen=True)
class QuestionSpec:
    context: QuestionContext
    option_ids: tuple[str, ...]


@dataclass(frozen=True)
class ParsedQuestion:
    index: int
    ciphertexts: tuple[Ciphertext, ...]
    proof: QuestionProof


def encode_ballot(blocks: list[tuple[int, list[Ciphertext], QuestionProof]]) -> bytes:
    if not blocks or len(blocks) > MAX_QUESTIONS_V2:
        raise CryptoError("número de preguntas fuera de rango")
    parts: list[bytes] = [bytes([BALLOT_PAYLOAD_ELGAMAL, len(blocks)])]
    for q_idx, cts, proof in blocks:
        if not 0 <= q_idx < MAX_QUESTIONS_V2:
            raise CryptoError("question_index fuera de rango")
        if not cts or len(cts) > MAX_OPTIONS_PER_QUESTION_V2:
            raise CryptoError("número de opciones fuera de rango")
        if len(proof.bit_proofs) != len(cts):
            raise CryptoError("faltan pruebas CDS de bit")
        parts.append(bytes([q_idx, len(cts)]))
        for ct in cts:
            parts.append(ct.serialize())
        for bp in proof.bit_proofs:
            parts.append(bp.serialize())
        sum_raw = proof.sum_proof.serialize()
        parts.append(len(sum_raw).to_bytes(2, "little"))
        parts.append(sum_raw)
    payload = b"".join(parts)
    if len(payload) > MAX_PAYLOAD_BYTES_V2:
        raise CryptoError("papeleta v2 demasiado grande")
    return payload


def decode_ballot(payload: bytes) -> list[ParsedQuestion]:
    if len(payload) > MAX_PAYLOAD_BYTES_V2:
        raise CryptoError("papeleta v2 demasiado grande")
    if len(payload) < 2 or payload[0] != BALLOT_PAYLOAD_ELGAMAL:
        raise CryptoError("formato de papeleta desconocido")
    num_questions = payload[1]
    if not 1 <= num_questions <= MAX_QUESTIONS_V2:
        raise CryptoError("número de preguntas fuera de rango")
    offset = 2
    prev_q_idx = -1
    parsed: list[ParsedQuestion] = []
    for _ in range(num_questions):
        if offset + 2 > len(payload):
            raise CryptoError("papeleta v2 truncada")
        q_idx = payload[offset]
        num_opts = payload[offset + 1]
        offset += 2
        if q_idx >= MAX_QUESTIONS_V2:
            raise CryptoError("question_index fuera de rango")
        if q_idx <= prev_q_idx:
            raise CryptoError("índices de pregunta repetidos o fuera de orden canónico")
        prev_q_idx = q_idx
        if not 1 <= num_opts <= MAX_OPTIONS_PER_QUESTION_V2:
            raise CryptoError("número de opciones fuera de rango")
        end_cts = offset + num_opts * CIPHERTEXT_BYTES
        if end_cts > len(payload):
            raise CryptoError("papeleta v2 truncada en ciphertexts")
        cts: list[Ciphertext] = []
        for i in range(num_opts):
            start = offset + i * CIPHERTEXT_BYTES
            cts.append(Ciphertext.deserialize(payload[start : start + CIPHERTEXT_BYTES]))
        offset = end_cts
        end_bits = offset + num_opts * CDS_BIT_PROOF_BYTES
        if end_bits > len(payload):
            raise CryptoError("papeleta v2 truncada en pruebas CDS")
        bit_proofs: list[CdsBitProof] = []
        for i in range(num_opts):
            start = offset + i * CDS_BIT_PROOF_BYTES
            bit_proofs.append(
                CdsBitProof.deserialize(payload[start : start + CDS_BIT_PROOF_BYTES])
            )
        offset = end_bits
        if offset + 2 > len(payload):
            raise CryptoError("papeleta v2 truncada en prueba de suma")
        sum_len = int.from_bytes(payload[offset : offset + 2], "little")
        offset += 2
        if offset + sum_len > len(payload):
            raise CryptoError("papeleta v2 truncada en prueba de suma")
        sum_raw = payload[offset : offset + sum_len]
        offset += sum_len
        if sum_len < 96 or (sum_len + 32) % 128 != 0:
            raise CryptoError("longitud de prueba de suma incoherente")
        branches = (sum_len + 32) // 128
        sum_proof = SumRangeProof.deserialize(sum_raw, branches)
        parsed.append(
            ParsedQuestion(
                index=q_idx,
                ciphertexts=tuple(cts),
                proof=QuestionProof(bit_proofs=tuple(bit_proofs), sum_proof=sum_proof),
            )
        )
    if offset != len(payload):
        raise CryptoError("bytes sobrantes en papeleta v2")
    return parsed


def verify_ballot(payload: bytes, pk: bytes, specs: list[QuestionSpec]) -> list[ParsedQuestion]:
    if not specs:
        raise CryptoError("snapshot de preguntas vacío")
    parsed = decode_ballot(payload)
    if len(parsed) != len(specs):
        raise CryptoError(
            f"la papeleta responde {len(parsed)} preguntas, la votación tiene {len(specs)}"
        )
    for position, (block, spec) in enumerate(zip(parsed, specs, strict=True)):
        if block.index != position:
            raise CryptoError(
                f"bloque {position} declara question_index {block.index}"
            )
        if len(block.ciphertexts) != len(spec.option_ids):
            raise CryptoError(
                f"pregunta {position}: {len(block.ciphertexts)} ciphertexts "
                f"para {len(spec.option_ids)} opciones"
            )
        expected_branches = spec.context.branches
        if len(block.proof.sum_proof.responses) != expected_branches:
            raise CryptoError(
                f"pregunta {position}: prueba de suma con "
                f"{len(block.proof.sum_proof.responses)} ramas, "
                f"esperadas {expected_branches}"
            )
        if not verify_question(pk, list(block.ciphertexts), block.proof, spec.context):
            raise CryptoError(f"pregunta {position}: pruebas ZK inválidas")
    return parsed


# -------------------------------------------------------------- DKG / tally


def _poly_eval(coeffs: tuple[bytes, ...], x: int) -> bytes:
    x_scalar = scalar_from_int(x)
    acc = coeffs[-1]
    for coeff in reversed(coeffs[:-1]):
        acc = scalar_add(scalar_mul(acc, x_scalar), coeff)
    return acc


@dataclass(frozen=True)
class DealerSecret:
    coeffs_a: tuple[bytes, ...]
    coeffs_b: tuple[bytes, ...]


def deal(threshold: int, participants: int) -> tuple[DealerSecret, tuple[bytes, ...], dict[int, tuple[bytes, bytes]]]:
    """Rondas 1-2 de un dealer. Solo para fixtures del verificador."""
    h = pedersen_h()
    coeffs_a = tuple(scalar_random() for _ in range(threshold))
    coeffs_b = tuple(scalar_random() for _ in range(threshold))
    commitments = tuple(
        point_add(scalarmult_base(a), scalarmult(b, h))
        for a, b in zip(coeffs_a, coeffs_b, strict=True)
    )
    shares = {
        m: (_poly_eval(coeffs_a, m), _poly_eval(coeffs_b, m))
        for m in range(1, participants + 1)
    }
    return DealerSecret(coeffs_a=coeffs_a, coeffs_b=coeffs_b), commitments, shares


def feldman_commitments(secret: DealerSecret) -> tuple[bytes, ...]:
    return tuple(scalarmult_base(a) for a in secret.coeffs_a)


def combine_received_shares(values: list[bytes]) -> bytes:
    if not values:
        raise CryptoError("se necesita al menos una share")
    acc = values[0]
    for v in values[1:]:
        acc = scalar_add(acc, v)
    return acc


def commitment_eval(commitments: tuple[bytes, ...], x: int) -> bytes:
    acc = commitments[0]
    x_scalar = scalar_from_int(x)
    x_pow = x_scalar
    for c_j in commitments[1:]:
        acc = point_add(acc, scalarmult(x_pow, c_j))
        x_pow = scalar_mul(x_pow, x_scalar)
    return acc


def aggregate_public_key(feldman_list: list[tuple[bytes, ...]]) -> bytes:
    if not feldman_list:
        raise CryptoError("se necesita al menos un dealer cualificado")
    pk = feldman_list[0][0]
    for feldman in feldman_list[1:]:
        pk = point_add(pk, feldman[0])
    return pk


def verification_key(
    threshold: int,
    participants: int,
    index: int,
    feldman_list: list[tuple[bytes, ...]],
) -> bytes:
    if not 1 <= index <= participants:
        raise CryptoError("índice fuera de rango")
    acc = commitment_eval(feldman_list[0], index)
    for feldman in feldman_list[1:]:
        acc = point_add(acc, commitment_eval(feldman, index))
    return acc


def lagrange_coefficient(indices: list[int], i: int) -> bytes:
    if i not in indices or len(set(indices)) != len(indices):
        raise CryptoError("índices inválidos para Lagrange")
    num = scalar_from_int(1)
    den = scalar_from_int(1)
    i_scalar = scalar_from_int(i)
    for j in indices:
        if j == i:
            continue
        j_scalar = scalar_from_int(j)
        num = scalar_mul(num, j_scalar)
        den = scalar_mul(den, scalar_sub(j_scalar, i_scalar))
    return scalar_mul(num, scalar_invert(den))


def partial_decryption_context(
    voting_id: str, question_id: str, index: int, ct: Ciphertext
) -> bytes:
    return b"".join(
        [
            lp(voting_id.encode()),
            lp(question_id.encode()),
            lp(index.to_bytes(4, "little")),
            lp(ct.serialize()),
        ]
    )


@dataclass(frozen=True)
class PartialDecryption:
    index: int
    d: bytes
    proof: DlogEqualityProof


def partial_decrypt(
    share: bytes, ct: Ciphertext, index: int, context: bytes
) -> PartialDecryption:
    if not scalar_is_canonical(share):
        raise CryptoError("share no canónica")
    d = scalarmult(share, ct.a)
    proof = prove_dlog_equality(
        generator(), ct.a, share, context, domain=DOMAIN_PARTIAL_DEC
    )
    return PartialDecryption(index=index, d=d, proof=proof)


def verify_partial_decryption(
    vk: bytes, ct: Ciphertext, partial: PartialDecryption, context: bytes
) -> bool:
    return verify_dlog_equality(
        generator(),
        ct.a,
        vk,
        partial.d,
        partial.proof,
        context,
        domain=DOMAIN_PARTIAL_DEC,
    )


def combine_partial_decryptions(
    ct: Ciphertext, partials: list[PartialDecryption], max_value: int
) -> int:
    if not partials:
        raise CryptoError("se necesita al menos un descifrado parcial")
    indices = [p.index for p in partials]
    if len(set(indices)) != len(indices):
        raise CryptoError("descifrados parciales con índices repetidos")
    acc: bytes | None = None
    for p in partials:
        term = scalarmult(lagrange_coefficient(indices, p.index), p.d)
        acc = term if acc is None else point_add(acc, term)
    assert acc is not None
    s_point = point_sub(ct.b, acc)
    return decode_dlog(s_point, max_value)


@dataclass(frozen=True)
class AggregateEntry:
    question_id: str
    option_id: str
    ciphertext: Ciphertext


def hash_aggregates(
    voting_id: str, entries: list[AggregateEntry], ballots: int
) -> bytes:
    h = hashlib.sha256(AGGREGATE_HASH_DOMAIN)
    h.update(voting_id.encode())
    h.update(ballots.to_bytes(8, "little"))
    for e in entries:
        for part in (e.question_id.encode(), e.option_id.encode(), e.ciphertext.serialize()):
            h.update(len(part).to_bytes(4, "little"))
            h.update(part)
    return h.digest()


def dkg_message_payload(
    ceremony_id: str,
    voting_id: str,
    kind: str,
    sender: int,
    body: bytes,
) -> bytes:
    return b"".join(
        [
            DOMAIN_DKG_MSG,
            lp(ceremony_id.encode()),
            lp(voting_id.encode()),
            lp(kind.encode()),
            lp(sender.to_bytes(4, "little")),
            lp(body),
        ]
    )


def dkg_message_digest(payload: bytes, signature: bytes) -> bytes:
    return hashlib.sha256(payload + lp(signature)).digest()


def transcript_root(digests: list[bytes]) -> bytes:
    acc = b"\x00" * 32
    for digest in digests:
        acc = hashlib.sha256(acc + digest).digest()
    return acc


class _BodyReader:
    def __init__(self, body: bytes) -> None:
        self._body = body
        self._pos = 0

    def take(self) -> bytes:
        if self._pos + 4 > len(self._body):
            raise CryptoError("cuerpo de mensaje truncado")
        length = int.from_bytes(self._body[self._pos : self._pos + 4], "little")
        self._pos += 4
        if self._pos + length > len(self._body):
            raise CryptoError("cuerpo de mensaje truncado")
        part = self._body[self._pos : self._pos + length]
        self._pos += length
        return part

    def done(self) -> bool:
        return self._pos == len(self._body)


def decode_round3_feldman(body: bytes, threshold: int) -> tuple[bytes, ...]:
    reader = _BodyReader(body)
    points = []
    for _ in range(threshold):
        p = reader.take()
        if not is_valid_point(p):
            raise CryptoError("Feldman: punto inválido")
        points.append(p)
    if not reader.done():
        raise CryptoError("Feldman: bytes sobrantes")
    return tuple(points)


def encode_round3_body(feldman: tuple[bytes, ...]) -> bytes:
    return b"".join(lp(c) for c in feldman)


def b64u_decode(s: str) -> bytes:
    import base64
    import binascii

    padding = "=" * (-len(s) % 4)
    try:
        return base64.urlsafe_b64decode(s + padding)
    except (binascii.Error, ValueError) as exc:
        raise CryptoError("base64-url inválido") from exc


def b64u_encode(b: bytes) -> str:
    import base64

    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")
