"""Smoke de primitivas del verificador v2 (sin kvoice_api)."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import crypto as C  # noqa: E402


def test_elgamal_roundtrip_y_homomorfico():
    sk = C.scalar_random()
    pk = C.scalarmult_base(sk)
    ct1, _ = C.encrypt(pk, 2)
    ct2, _ = C.encrypt(pk, 5)
    acc = C.add_ciphertexts(ct1, ct2)
    s_point = C.point_sub(acc.b, C.scalarmult(sk, acc.a))
    assert C.decode_dlog(s_point, 16) == 7


def test_cds_y_suma_single_choice():
    sk = C.scalar_random()
    pk = C.scalarmult_base(sk)
    ctx = C.QuestionContext(
        voting_id="v",
        question_id="q",
        min_selections=1,
        max_selections=1,
        allow_blank=False,
    )
    bits = [0, 1, 0]
    cts, rs = [], []
    for bit in bits:
        ct, r = C.encrypt(pk, bit)
        cts.append(ct)
        rs.append(r)
    proof = C.prove_question(pk, bits, cts, rs, ctx)
    assert C.verify_question(pk, cts, proof, ctx)
    payload = C.encode_ballot([(0, cts, proof)])
    specs = [C.QuestionSpec(context=ctx, option_ids=("a", "b", "c"))]
    parsed = C.verify_ballot(payload, pk, specs)
    assert len(parsed) == 1
    assert len(parsed[0].ciphertexts) == 3


def test_cds_rechaza_bit_fuera_de_rango_declarado():
    sk = C.scalar_random()
    pk = C.scalarmult_base(sk)
    ctx = C.QuestionContext(
        voting_id="v",
        question_id="q",
        min_selections=1,
        max_selections=1,
        allow_blank=False,
    )
    bits = [1, 1, 0]
    cts, rs = [], []
    for bit in bits:
        ct, r = C.encrypt(pk, bit)
        cts.append(ct)
        rs.append(r)
    # prove_question lanza porque total=2 no está en [1,1]
    try:
        C.prove_question(pk, bits, cts, rs, ctx)
        raised = False
    except C.CryptoError:
        raised = True
    assert raised


def test_dkg_2_de_3_tally():
    k, n = 2, 3
    dealers = [C.deal(k, n) for _ in range(n)]
    all_shares: dict[int, list[bytes]] = {m: [] for m in range(1, n + 1)}
    feldmans = []
    for secret, _pedersen, shares in dealers:
        feldmans.append(C.feldman_commitments(secret))
        for m, (value, _blind) in shares.items():
            all_shares[m].append(value)
    pk = C.aggregate_public_key(feldmans)
    vks = {m: C.verification_key(k, n, m, feldmans) for m in range(1, n + 1)}
    final = {m: C.combine_received_shares(vals) for m, vals in all_shares.items()}
    for m, share in final.items():
        assert C.scalarmult_base(share) == vks[m]

    ct, _ = C.encrypt(pk, 4)
    context = C.partial_decryption_context("vot", "q", 1, ct)
    p1 = C.partial_decrypt(final[1], ct, 1, context)
    context2 = C.partial_decryption_context("vot", "q", 2, ct)
    p2 = C.partial_decrypt(final[2], ct, 2, context2)
    assert C.verify_partial_decryption(vks[1], ct, p1, context)
    assert C.verify_partial_decryption(vks[2], ct, p2, context2)
    assert C.combine_partial_decryptions(ct, [p1, p2], max_value=8) == 4


def test_parcial_falso_no_verifica():
    k, n = 2, 3
    dealers = [C.deal(k, n) for _ in range(n)]
    feldmans = [C.feldman_commitments(s) for s, _, _ in dealers]
    pk = C.aggregate_public_key(feldmans)
    vk1 = C.verification_key(k, n, 1, feldmans)
    share1 = C.combine_received_shares(
        [shares[1][0] for _s, _p, shares in dealers]
    )
    ct, _ = C.encrypt(pk, 1)
    context = C.partial_decryption_context("vot", "q", 1, ct)
    partial = C.partial_decrypt(share1, ct, 1, context)
    d = bytearray(partial.d)
    d[0] ^= 0x01
    tampered = C.PartialDecryption(index=1, d=bytes(d), proof=partial.proof)
    assert not C.verify_partial_decryption(vk1, ct, tampered, context)
