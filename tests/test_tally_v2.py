"""Tests del verificador independiente de recuento v2.

Dos objetivos:

1. **Happy path.** Un bundle honesto (DKG 2-de-3 + papeletas ZK +
   parciales Chaum-Pedersen) debe verificar. Las primitivas se generan
   con `verifier/crypto.py`, no con kvoice_api: segunda implementación.

2. **Rechazo adversarial.** Cada manipulación plausible (parcial falso,
   papeleta con prueba rota, transcript con firma ajena, recuento
   inflado, vk sustituida, urna distinta) debe hacer fallar el informe.
"""

from __future__ import annotations

import copy
import hashlib
import json
import sys
from pathlib import Path
from uuid import uuid4

import pytest
from nacl.signing import SigningKey

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import closure as CL  # noqa: E402
import crypto as C  # noqa: E402
import kvoice_verify as kv  # noqa: E402
import tally_v2 as T  # noqa: E402

VOTING_ID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
Q_ID = "11111111-1111-1111-1111-111111111111"
OPT_A = "aaaaaaaa-0000-0000-0000-000000000001"
OPT_B = "aaaaaaaa-0000-0000-0000-000000000002"
OPT_C = "aaaaaaaa-0000-0000-0000-000000000003"
CEREMONY_ID = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
K, N = 2, 3


def _encrypt_question(pk: bytes, bits: list[int], ctx: C.QuestionContext) -> tuple[list[C.Ciphertext], C.QuestionProof]:
    cts: list[C.Ciphertext] = []
    rs: list[bytes] = []
    for bit in bits:
        ct, r = C.encrypt(pk, bit)
        cts.append(ct)
        rs.append(r)
    proof = C.prove_question(pk, bits, cts, rs, ctx)
    return cts, proof


def _make_honest_bundle() -> dict:
    """Ceremonia 2-de-3 + 3 papeletas (recuento 2/1/0) + 2 parciales."""
    keys = [SigningKey.generate() for _ in range(N)]
    dealers = []
    all_shares: dict[int, list[bytes]] = {m: [] for m in range(1, N + 1)}
    feldmans: dict[int, tuple[bytes, ...]] = {}
    for i in range(1, N + 1):
        secret, _pedersen, shares = C.deal(K, N)
        feldman = C.feldman_commitments(secret)
        feldmans[i] = feldman
        dealers.append((i, secret, feldman, shares))
        for m, (value, _blind) in shares.items():
            all_shares[m].append(value)

    final_shares = {
        m: C.combine_received_shares(values) for m, values in all_shares.items()
    }
    feldman_list = [feldmans[i] for i in range(1, N + 1)]
    pk = C.aggregate_public_key(feldman_list)
    vks = {m: C.verification_key(K, N, m, feldman_list) for m in range(1, N + 1)}

    messages = []
    digests = []
    for i in range(1, N + 1):
        body = C.encode_round3_body(feldmans[i])
        payload = C.dkg_message_payload(
            CEREMONY_ID, VOTING_ID, "round3_feldman", i, body
        )
        signature = keys[i - 1].sign(payload).signature
        digest = C.dkg_message_digest(payload, signature)
        digests.append(digest)
        messages.append(
            {
                "seq": i,
                "kind": "round3_feldman",
                "sender": i,
                "body_b64": C.b64u_encode(body),
                "signature_b64": C.b64u_encode(signature),
                "digest_hex": digest.hex(),
            }
        )
    root = C.transcript_root(digests)

    ctx = C.QuestionContext(
        voting_id=VOTING_ID,
        question_id=Q_ID,
        min_selections=1,
        max_selections=1,
        allow_blank=False,
    )
    # 3 papeletas: A, A, B → 2 / 1 / 0
    choices = [[1, 0, 0], [1, 0, 0], [0, 1, 0]]
    ballots = []
    parsed_all = []
    specs = [C.QuestionSpec(context=ctx, option_ids=(OPT_A, OPT_B, OPT_C))]
    for bits in choices:
        cts, proof = _encrypt_question(pk, bits, ctx)
        payload = C.encode_ballot([(0, cts, proof)])
        parsed_all.append(C.verify_ballot(payload, pk, specs))
        ballots.append({"payload_hex": payload.hex()})

    entries = T._recompute_aggregates(parsed_all, specs, VOTING_ID)
    agg_hash = C.hash_aggregates(VOTING_ID, entries, len(parsed_all))

    contributions = []
    for idx in (1, 2):
        partials = []
        for entry in entries:
            context = C.partial_decryption_context(
                VOTING_ID, entry.question_id, idx, entry.ciphertext
            )
            partial = C.partial_decrypt(
                final_shares[idx], entry.ciphertext, idx, context
            )
            partials.append(
                {
                    "question_id": entry.question_id,
                    "option_id": entry.option_id,
                    "d_hex": partial.d.hex(),
                    "proof_hex": partial.proof.serialize().hex(),
                }
            )
        contributions.append(
            {
                "holder_index": idx,
                "aggregate_hash_hex": agg_hash.hex(),
                "partials": partials,
            }
        )

    custodians = [
        {
            "holder_index": i,
            "ed25519_pubkey_hex": bytes(keys[i - 1].verify_key).hex(),
            "x25519_pubkey_sha256_hex": hashlib.sha256(b"\x00" * 32).hexdigest(),
        }
        for i in range(1, N + 1)
    ]
    manifest_payload = {
        "protocol": "kvoice-manifest-v1",
        "definition": {
            "voting_id": VOTING_ID,
            "voting_type": "single_choice",
            "questions": [
                {
                    "id": Q_ID,
                    "position": 0,
                    "voting_type": "single_choice",
                    "max_selections": 1,
                    "options": [
                        {"id": OPT_A, "label": "A", "position": 0},
                        {"id": OPT_B, "label": "B", "position": 1},
                        {"id": OPT_C, "label": "C", "position": 2},
                    ],
                }
            ],
            "options": [],
        },
        "crypto": {
            "algorithm": "elgamal-ristretto-v1",
            "session_pubkey_hex": pk.hex(),
            "threshold_k": K,
            "threshold_n": N,
            "custodians": custodians,
            "dkg": {
                "ceremony_id": CEREMONY_ID,
                "transcript_root_hex": root.hex(),
                "verification_keys": {str(m): vks[m].hex() for m in range(1, N + 1)},
            },
        },
    }
    bundle = {
        "document_type": "tally-v2",
        "scheme": "elgamal-ristretto-v1",
        "manifest_payload": manifest_payload,
        "transcript": {"messages": messages},
        "ballots": ballots,
        "contributions": contributions,
        "aggregate_hash_hex": agg_hash.hex(),
        "option_counts": {OPT_A: 2, OPT_B: 1, OPT_C: 0},
        "_pk": pk.hex(),
        "_vks": {str(m): vks[m].hex() for m in range(1, N + 1)},
        "_shares": {str(m): final_shares[m].hex() for m in range(1, N + 1)},
    }
    _attach_closure(bundle)
    return bundle


def _attach_closure(bundle: dict) -> None:
    """Añade censo, emisiones y raíces coherentes con las papeletas."""
    import os
    from uuid import UUID

    vid = UUID(VOTING_ID)
    census = []
    issuances = []
    for ballot in bundle["ballots"]:
        sk = SigningKey.generate()
        pubkey = bytes(sk.verify_key)
        user_id = uuid4()
        blinded_raw = os.urandom(256)
        signature = sk.sign(CL.VOTER_BLIND_DOMAIN + vid.bytes + blinded_raw).signature
        ballot["signature_hex"] = os.urandom(256).hex()
        census.append({"user_id": str(user_id), "pubkey_hex": pubkey.hex()})
        issuances.append(
            {
                "user_id": str(user_id),
                "pubkey_hex": pubkey.hex(),
                "blinded_hex": blinded_raw.hex(),
                "blinded_sha256_hex": hashlib.sha256(blinded_raw).hexdigest(),
                "signature_hex": signature.hex(),
            }
        )
    issuances.sort(key=lambda row: UUID(row["user_id"]).bytes)
    commitments = []
    for ballot in bundle["ballots"]:
        payload = bytes.fromhex(ballot["payload_hex"])
        sig = int.from_bytes(bytes.fromhex(ballot["signature_hex"]), "big")
        commitments.append(CL.commitment_of(vid, payload, sig))
    vote_root = CL.compute_root([CL.hash_leaf(item) for item in commitments])
    leaves = []
    for row in issuances:
        uid = UUID(row["user_id"])
        pk = bytes.fromhex(row["pubkey_hex"])
        blinded_hash = bytes.fromhex(row["blinded_sha256_hex"])
        sig = bytes.fromhex(row["signature_hex"])
        leaves.append(
            CL.hash_leaf(
                CL.ISSUANCE_PREIMAGE_DOMAIN
                + vid.bytes
                + uid.bytes
                + pk
                + blinded_hash
                + sig
            )
        )
    iss_root = CL.compute_root(leaves)
    entries = [(UUID(row["user_id"]), bytes.fromhex(row["pubkey_hex"])) for row in census]
    root = CL.census_root(entries)
    bundle["manifest_payload"]["census"] = {
        "root_hex": root.hex(),
        "eligible_count": len(census),
        "scheme": "kvoice-census-leaf-v2",
    }
    bundle["closure"] = {
        "census": census,
        "issuances": issuances,
        "anchored_vote_root_hex": vote_root.hex(),
        "anchored_issuance_root_hex": iss_root.hex(),
        "anchor_authority": {"threshold": 2, "key_weights": [1, 1]},
    }


@pytest.fixture
def honest() -> dict:
    return _make_honest_bundle()


def _public(bundle: dict) -> dict:
    """Quita campos de fixture que no van en el documento público."""
    out = copy.deepcopy(bundle)
    for k in ("_pk", "_vks", "_shares"):
        out.pop(k, None)
    return out


def test_happy_path(honest):
    report = kv.Report()
    assert T.verify_tally_v2(_public(honest), report)
    assert report.ok
    assert report.facts["option_counts"] == {OPT_A: 2, OPT_B: 1, OPT_C: 0}
    names = {c.name for c in report.checks}
    assert names >= {"transcript", "papeletas", "agregados", "parciales", "recuento"}


def test_cli_offline_tally_v2(tmp_path, honest):
    keys = tmp_path / "keys.json"
    keys.write_text(json.dumps({"keys": {}}), encoding="utf-8")
    doc = tmp_path / "tally.json"
    doc.write_text(json.dumps(_public(honest)), encoding="utf-8")
    assert kv.main([str(doc), "--offline", "--keys", str(keys)]) == 0


def test_rechaza_parcial_con_d_alterado(honest):
    bundle = _public(honest)
    d = bytearray(bytes.fromhex(bundle["contributions"][0]["partials"][0]["d_hex"]))
    d[0] ^= 0x01
    bundle["contributions"][0]["partials"][0]["d_hex"] = bytes(d).hex()
    report = kv.Report()
    assert not T.verify_tally_v2(bundle, report)
    assert any(c.name == "parciales" and not c.passed for c in report.checks)


def test_rechaza_recuento_inflado(honest):
    bundle = _public(honest)
    bundle["option_counts"] = {OPT_A: 99, OPT_B: 0, OPT_C: 0}
    report = kv.Report()
    assert not T.verify_tally_v2(bundle, report)
    assert any(c.name == "recuento" and not c.passed for c in report.checks)


def test_rechaza_firma_transcript_ajena(honest):
    bundle = _public(honest)
    impostor = SigningKey.generate()
    msg = bundle["transcript"]["messages"][0]
    body = C.b64u_decode(msg["body_b64"])
    payload = C.dkg_message_payload(
        CEREMONY_ID, VOTING_ID, "round3_feldman", 1, body
    )
    msg["signature_b64"] = C.b64u_encode(impostor.sign(payload).signature)
    msg["digest_hex"] = C.dkg_message_digest(
        payload, C.b64u_decode(msg["signature_b64"])
    ).hex()
    report = kv.Report()
    assert not T.verify_tally_v2(bundle, report)
    assert any(c.name == "transcript" and not c.passed for c in report.checks)


def test_rechaza_election_pk_sustituida(honest):
    bundle = _public(honest)
    other_pk = C.scalarmult_base(C.scalar_random())
    bundle["manifest_payload"]["crypto"]["session_pubkey_hex"] = other_pk.hex()
    report = kv.Report()
    assert not T.verify_tally_v2(bundle, report)
    assert any(
        c.name in ("election_pk", "transcript") and not c.passed
        for c in report.checks
    )


def test_rechaza_papeleta_con_prueba_rota(honest):
    bundle = _public(honest)
    raw = bytearray(bytes.fromhex(bundle["ballots"][0]["payload_hex"]))
    # Flip a byte well inside the first CDS proof (after header + cts).
    raw[80] ^= 0x01
    bundle["ballots"][0]["payload_hex"] = bytes(raw).hex()
    report = kv.Report()
    assert not T.verify_tally_v2(bundle, report)
    assert any(c.name == "papeletas" and not c.passed for c in report.checks)


def test_rechaza_contribucion_de_otra_urna(honest):
    bundle = _public(honest)
    bundle["contributions"][0]["aggregate_hash_hex"] = "aa" * 32
    report = kv.Report()
    assert not T.verify_tally_v2(bundle, report)
    assert any(c.name == "parciales" and not c.passed for c in report.checks)


def test_rechaza_cobertura_parcial_incompleta(honest):
    bundle = _public(honest)
    bundle["contributions"][0]["partials"].pop()
    report = kv.Report()
    assert not T.verify_tally_v2(bundle, report)
    assert any(c.name == "parciales" and not c.passed for c in report.checks)


def test_rechaza_k_menos_uno(honest):
    bundle = _public(honest)
    bundle["contributions"] = bundle["contributions"][:1]
    report = kv.Report()
    assert not T.verify_tally_v2(bundle, report)
    assert any(c.name == "parciales" and not c.passed for c in report.checks)


def test_rechaza_scheme_ajeno(honest):
    bundle = _public(honest)
    bundle["scheme"] = "sealedbox-v1"
    report = kv.Report()
    assert not T.verify_tally_v2(bundle, report)


def test_detecta_tally_v2(honest):
    assert kv.detect_document(_public(honest)) == "tally-v2"


def test_cli_devuelve_1_si_el_recuento_esta_manipulado(tmp_path, honest):
    keys = tmp_path / "keys.json"
    keys.write_text(json.dumps({"keys": {}}), encoding="utf-8")
    bundle = _public(honest)
    bundle["option_counts"][OPT_A] = 7
    doc = tmp_path / "tally.json"
    doc.write_text(json.dumps(bundle), encoding="utf-8")
    assert kv.main([str(doc), "--offline", "--keys", str(keys)]) == 1


def test_vectores_cliente_parcial_y_papeleta():
    """Los vectores T-02a del cliente deben verificar con esta implementación."""
    path = (
        Path(__file__).resolve().parents[2]
        / "api"
        / "tests"
        / "vectors"
        / "client_cross_vectors.generated.json"
    )
    if not path.exists():
        pytest.skip("vectores cliente no generados")
    data = json.loads(path.read_text(encoding="utf-8"))
    pk = bytes.fromhex(data["pkHex"])
    vk = bytes.fromhex(data["vk1Hex"])
    tally = data["tally"]
    ct = C.Ciphertext.deserialize(bytes.fromhex(tally["ciphertextHex"]))
    partial = C.PartialDecryption(
        index=tally["index"],
        d=bytes.fromhex(tally["dHex"]),
        proof=C.DlogEqualityProof.deserialize(bytes.fromhex(tally["proofHex"])),
    )
    context = bytes.fromhex(tally["contextHex"])
    assert C.verify_partial_decryption(vk, ct, partial, context)

    for ballot in data["ballots"]:
        ctx = C.QuestionContext(
            voting_id=ballot["context"]["votingId"],
            question_id=ballot["context"]["questionId"],
            min_selections=ballot["context"]["minSelections"],
            max_selections=ballot["context"]["maxSelections"],
            allow_blank=ballot["context"]["allowBlank"],
        )
        cts = [C.Ciphertext.deserialize(bytes.fromhex(h)) for h in ballot["ciphertextsHex"]]
        bit_proofs = tuple(
            C.CdsBitProof.deserialize(bytes.fromhex(h)) for h in ballot["bitProofsHex"]
        )
        branches = ctx.branches
        sum_proof = C.SumRangeProof.deserialize(
            bytes.fromhex(ballot["sumProofHex"]), branches
        )
        proof = C.QuestionProof(bit_proofs=bit_proofs, sum_proof=sum_proof)
        assert C.verify_question(pk, cts, proof, ctx)


def test_rechaza_paquete_sin_cierre(honest):
    bundle = _public(honest)
    bundle.pop("closure")
    report = kv.Report()
    assert not T.verify_tally_v2(bundle, report)
    assert any(c.name == "conjunto" and not c.passed for c in report.checks)


def test_rechaza_papeleta_que_no_esta_en_la_raiz_anclada(honest):
    """La raíz anclada no es la de las papeletas que se cuentan."""
    bundle = _public(honest)
    root = bytearray(bytes.fromhex(bundle["closure"]["anchored_vote_root_hex"]))
    root[0] ^= 0x01
    bundle["closure"]["anchored_vote_root_hex"] = bytes(root).hex()
    report = kv.Report()
    assert not T.verify_tally_v2(bundle, report)
    assert any(c.name == "conjunto" and not c.passed for c in report.checks)


def test_rechaza_sello_sin_firma_de_votante(honest):
    bundle = _public(honest)
    bundle["closure"]["issuances"][0]["signature_hex"] = "ab" * 64
    report = kv.Report()
    assert not T.verify_tally_v2(bundle, report)
    assert any(c.name == "conjunto" and not c.passed for c in report.checks)


def test_acepta_sello_de_una_firma_en_votacion_normal(honest):
    """Decisión del 20/10/2026: las votaciones normales usan un sello."""
    bundle = _public(honest)
    bundle["closure"]["anchor_authority"] = {"threshold": 1, "key_weights": [1]}
    report = kv.Report()
    assert T.verify_tally_v2(bundle, report)
    assert any(c.name == "sello" and c.passed for c in report.checks)


def test_rechaza_mas_papeletas_que_emisiones(honest):
    bundle = _public(honest)
    bundle["closure"]["issuances"].pop()
    report = kv.Report()
    assert not T.verify_tally_v2(bundle, report)
    assert any(c.name == "conjunto" and not c.passed for c in report.checks)
