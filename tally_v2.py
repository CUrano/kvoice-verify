"""Verificación independiente del recuento elgamal-ristretto-v1 (P1-01 v2).

NO importa kvoice_api. Recibe un bundle JSON (export de urna + transcript
DKG + contribuciones de descifrado + recuento declarado) y comprueba:

    1. El manifest declara elgamal-ristretto-v1 y ancla transcript_root
       + verification_keys + election_pk.
    2. Cada mensaje del transcript lleva firma Ed25519 válida contra el
       roster anclado; el root encadenado coincide con el del manifest.
    3. Los Feldman de ronda 3 recomputan pk y vk; coinciden con el
       manifest (KVoice no puede sustituir la clave de mesa).
    4. Cada papeleta verifica CDS 0∨1 + suma contra esa pk y el snapshot
       de preguntas del manifest.
    5. Los agregados homomórficos se recomputan; su hash liga a los
       parciales.
    6. Cada descifrado parcial verifica Chaum-Pedersen contra la vk
       Feldman del índice.
    7. Lagrange + BSGS reproduce el recuento declarado, acotado por el
       número de papeletas.

Lo que esto NO demuestra: censo legítimo, identidad real de custodios,
ni que no se excluyeran papeletas que nunca llegaron a la urna. Eso
sigue siendo verificabilidad individual (recibo) + el bulletin board.
"""

from __future__ import annotations

import hashlib
from typing import Any

from nacl.exceptions import BadSignatureError
from nacl.signing import VerifyKey

import crypto as C
from kvoice_verify import Report, canonicalize_ascii

SCHEME_ID = "elgamal-ristretto-v1"
KIND_ROUND3 = "round3_feldman"


class TallyV2Error(ValueError):
    """Bundle malformado: no es un fallo de verificación, es de uso."""


def _hex(name: str, value: Any, size: int | None = None) -> bytes:
    if not isinstance(value, str):
        raise TallyV2Error(f"{name} debe ser hex")
    try:
        raw = bytes.fromhex(value)
    except ValueError as exc:
        raise TallyV2Error(f"{name} no es hex válido") from exc
    if size is not None and len(raw) != size:
        raise TallyV2Error(f"{name} debe medir {size} bytes")
    return raw


def _require_dict(obj: Any, name: str) -> dict[str, Any]:
    if not isinstance(obj, dict):
        raise TallyV2Error(f"{name} debe ser un objeto JSON")
    return obj


def _require_list(obj: Any, name: str) -> list[Any]:
    if not isinstance(obj, list):
        raise TallyV2Error(f"{name} debe ser una lista")
    return obj


def specs_from_manifest(payload: dict[str, Any]) -> tuple[str, list[C.QuestionSpec]]:
    """Snapshot canónico de preguntas a partir del manifest anclado."""
    definition = _require_dict(payload.get("definition"), "definition")
    voting_id = definition.get("voting_id")
    if not isinstance(voting_id, str) or not voting_id:
        raise TallyV2Error("definition.voting_id ausente")

    questions = definition.get("questions") or []
    if not isinstance(questions, list):
        raise TallyV2Error("definition.questions debe ser una lista")
    loose = definition.get("options") or []
    if not isinstance(loose, list):
        raise TallyV2Error("definition.options debe ser una lista")

    def _context(
        question_id: str, voting_type: str, max_selections: int | None, n_opts: int
    ) -> C.QuestionContext:
        if voting_type == "single_choice":
            lo, hi = 1, 1
        elif voting_type == "multi_choice":
            lo = 1
            hi = min(max_selections or n_opts, n_opts)
        else:
            raise TallyV2Error(
                f"voting_type {voting_type!r} no soportado en elgamal-ristretto-v1"
            )
        return C.QuestionContext(
            voting_id=voting_id,
            question_id=question_id,
            min_selections=lo,
            max_selections=hi,
            allow_blank=False,
        )

    def _sorted_opts(opts: list[Any]) -> list[dict[str, Any]]:
        parsed = []
        for o in opts:
            if not isinstance(o, dict) or "id" not in o:
                raise TallyV2Error("opción del manifest sin id")
            parsed.append(o)
        return sorted(
            parsed,
            key=lambda o: (int(o.get("position") or 0), str(o["id"])),
        )

    if not questions:
        if not loose:
            raise TallyV2Error("el manifest no declara opciones")
        opts = _sorted_opts(loose)
        vtype = str(definition.get("voting_type") or "single_choice")
        return voting_id, [
            C.QuestionSpec(
                context=_context(voting_id, vtype, None, len(opts)),
                option_ids=tuple(str(o["id"]) for o in opts),
            )
        ]

    ordered = sorted(questions, key=lambda q: int(q.get("position") or 0))
    specs: list[C.QuestionSpec] = []
    for q in ordered:
        if not isinstance(q, dict) or "id" not in q:
            raise TallyV2Error("pregunta del manifest sin id")
        q_opts = _sorted_opts(q.get("options") or [])
        if not q_opts:
            raise TallyV2Error(f"la pregunta {q['id']} no tiene opciones")
        vtype = str(q.get("voting_type") or "single_choice")
        max_sel = q.get("max_selections")
        specs.append(
            C.QuestionSpec(
                context=_context(
                    str(q["id"]),
                    vtype,
                    int(max_sel) if max_sel is not None else None,
                    len(q_opts),
                ),
                option_ids=tuple(str(o["id"]) for o in q_opts),
            )
        )
    return voting_id, specs


def extract_crypto(payload: dict[str, Any]) -> dict[str, Any]:
    crypto = payload.get("crypto") or payload.get("crypto_params")
    crypto = _require_dict(crypto, "crypto")
    if crypto.get("algorithm") != SCHEME_ID:
        raise TallyV2Error(
            f"el verificador v2 solo aplica a {SCHEME_ID}, "
            f"el manifest declara {crypto.get('algorithm')!r}"
        )
    dkg = _require_dict(crypto.get("dkg"), "crypto.dkg")
    return crypto | {"dkg": dkg}


def _verify_transcript(
    bundle: dict[str, Any],
    crypto: dict[str, Any],
    voting_id: str,
    report: Report,
) -> tuple[bytes, dict[int, bytes]] | None:
    """Recomputa root, firmas, pk y vk. Devuelve (pk, vks) o None si falla."""
    dkg = crypto["dkg"]
    expected_root = _hex("transcript_root_hex", dkg.get("transcript_root_hex"), 32)
    ceremony_id = dkg.get("ceremony_id")
    if not isinstance(ceremony_id, str) or not ceremony_id:
        report.add("transcript", False, "crypto.dkg.ceremony_id ausente")
        return None

    transcript = _require_dict(bundle.get("transcript"), "transcript")
    messages = _require_list(transcript.get("messages"), "transcript.messages")
    roster = _require_list(crypto.get("custodians"), "crypto.custodians")
    by_index: dict[int, bytes] = {}
    for entry in roster:
        if not isinstance(entry, dict):
            report.add("transcript", False, "custodio del manifest malformado")
            return None
        idx = int(entry["holder_index"])
        pk_hex = entry.get("ed25519_pubkey_hex")
        if not pk_hex:
            report.add(
                "transcript",
                False,
                f"custodio {idx} sin ed25519_pubkey_hex anclada",
            )
            return None
        by_index[idx] = _hex(f"custodio[{idx}].ed25519", pk_hex, 32)

    k = int(crypto["threshold_k"])
    n = int(crypto["threshold_n"])
    if sorted(by_index) != list(range(1, n + 1)):
        report.add(
            "transcript",
            False,
            "índices de custodios del manifest no son 1..n sin huecos",
        )
        return None

    digests: list[bytes] = []
    round3: dict[int, tuple[bytes, ...]] = {}
    for i, raw in enumerate(messages):
        msg = _require_dict(raw, f"transcript.messages[{i}]")
        kind = str(msg.get("kind") or "")
        sender = int(msg["sender"])
        body = C.b64u_decode(str(msg["body_b64"]))
        signature = C.b64u_decode(str(msg["signature_b64"]))
        if sender not in by_index:
            report.add("transcript", False, f"mensaje seq={msg.get('seq')} de emisor fuera del roster")
            return None
        payload = C.dkg_message_payload(ceremony_id, voting_id, kind, sender, body)
        try:
            VerifyKey(by_index[sender]).verify(payload, signature)
        except (BadSignatureError, ValueError, TypeError):
            report.add(
                "transcript",
                False,
                f"firma Ed25519 inválida en mensaje seq={msg.get('seq')} "
                f"(sender={sender}, kind={kind})",
                trust="claves Ed25519 ancladas en el manifest",
            )
            return None
        digest = C.dkg_message_digest(payload, signature)
        declared = msg.get("digest_hex")
        if declared and digest != _hex("digest_hex", declared, 32):
            report.add(
                "transcript",
                False,
                f"digest declarado distinto del recomputado en seq={msg.get('seq')}",
            )
            return None
        digests.append(digest)
        if kind == KIND_ROUND3:
            try:
                round3[sender] = C.decode_round3_feldman(body, k)
            except C.CryptoError as exc:
                report.add("transcript", False, f"Feldman inválido de sender={sender}: {exc}")
                return None

    root = C.transcript_root(digests)
    if root != expected_root:
        report.add(
            "transcript",
            False,
            "el root encadenado del transcript NO coincide con "
            "crypto.dkg.transcript_root_hex del manifest anclado",
            trust="manifest anclado (Telos) + transcript aportado",
        )
        return None
    if len(round3) != n:
        report.add(
            "transcript",
            False,
            f"ronda 3 incompleta: {len(round3)} Feldman, se esperaban {n}",
        )
        return None

    feldman_list = [round3[i] for i in range(1, n + 1)]
    pk = C.aggregate_public_key(feldman_list)
    vks = {
        m: C.verification_key(k, n, m, feldman_list) for m in range(1, n + 1)
    }
    declared_pk = _hex("session_pubkey_hex", crypto.get("session_pubkey_hex"), 32)
    if pk != declared_pk:
        report.add(
            "election_pk",
            False,
            "la election_pk del manifest NO es Σ Aᵢ₀ de los Feldman del transcript",
        )
        return None
    declared_vks = dkg.get("verification_keys") or {}
    for m, vk in vks.items():
        expected = _hex(f"vk[{m}]", declared_vks.get(str(m)), 32)
        if vk != expected:
            report.add(
                "verification_keys",
                False,
                f"vk del índice {m} no coincide con la anclada en el manifest",
            )
            return None

    report.add(
        "transcript",
        True,
        f"{len(messages)} mensajes, root coincidente, {n} Feldman, "
        "pk y vk recomputadas = manifest",
        trust="claves Ed25519 y transcript_root anclados en el manifest",
    )
    report.facts["election_pk_hex"] = pk.hex()
    report.facts["transcript_root_hex"] = root.hex()
    report.facts["threshold_k"] = k
    report.facts["threshold_n"] = n
    return pk, vks


def _verify_ballots(
    bundle: dict[str, Any],
    pk: bytes,
    specs: list[C.QuestionSpec],
    report: Report,
) -> list[list[C.ParsedQuestion]] | None:
    ballots = _require_list(bundle.get("ballots"), "ballots")
    parsed_all: list[list[C.ParsedQuestion]] = []
    for i, raw in enumerate(ballots):
        item = _require_dict(raw, f"ballots[{i}]")
        payload = _hex(f"ballots[{i}].payload_hex", item.get("payload_hex"))
        try:
            parsed = C.verify_ballot(payload, pk, specs)
        except C.CryptoError as exc:
            report.add(
                "papeletas",
                False,
                f"papeleta {i} rechazada: {exc}",
            )
            return None
        parsed_all.append(parsed)
    report.add(
        "papeletas",
        True,
        f"{len(parsed_all)} papeletas con CDS 0∨1 + suma válidas contra la election_pk",
        trust="pruebas ZK Fiat-Shamir (KVOICE_CDS_BIT_V1 / KVOICE_SUM_RANGE_V1)",
    )
    report.facts["ballots"] = len(parsed_all)
    return parsed_all


def _recompute_aggregates(
    parsed_ballots: list[list[C.ParsedQuestion]],
    specs: list[C.QuestionSpec],
    voting_id: str,
) -> list[C.AggregateEntry]:
    acc: list[list[C.Ciphertext | None]] = [
        [None] * len(spec.option_ids) for spec in specs
    ]
    for parsed in parsed_ballots:
        for i, (block, spec) in enumerate(zip(parsed, specs, strict=True)):
            for j, ct in enumerate(block.ciphertexts):
                acc[i][j] = ct if acc[i][j] is None else C.add_ciphertexts(acc[i][j], ct)
    entries: list[C.AggregateEntry] = []
    for spec, row in zip(specs, acc, strict=True):
        for option_id, ct in zip(spec.option_ids, row, strict=True):
            assert ct is not None
            entries.append(
                C.AggregateEntry(
                    question_id=spec.context.question_id,
                    option_id=option_id,
                    ciphertext=ct,
                )
            )
    return entries


def _verify_partials(
    bundle: dict[str, Any],
    entries: list[C.AggregateEntry],
    vks: dict[int, bytes],
    voting_id: str,
    k: int,
    aggregate_hash: bytes,
    report: Report,
) -> list[dict[str, Any]] | None:
    contribs = _require_list(bundle.get("contributions"), "contributions")
    accepted: list[dict[str, Any]] = []
    seen: set[int] = set()
    expected_keys = {(e.question_id, e.option_id) for e in entries}
    for raw in contribs:
        c = _require_dict(raw, "contribution")
        idx = int(c["holder_index"])
        if idx in seen:
            report.add("parciales", False, f"contribución duplicada del índice {idx}")
            return None
        if idx not in vks:
            report.add("parciales", False, f"índice {idx} sin verification key")
            return None
        declared_hash = _hex("aggregate_hash_hex", c.get("aggregate_hash_hex"), 32)
        if declared_hash != aggregate_hash:
            report.add(
                "parciales",
                False,
                f"contribución del índice {idx} ligada a otra urna (aggregate_hash distinto)",
            )
            return None
        partials = _require_list(c.get("partials"), f"contributions[{idx}].partials")
        by_key = {}
        for p in partials:
            item = _require_dict(p, "partial")
            key = (str(item["question_id"]), str(item["option_id"]))
            by_key[key] = item
        if set(by_key) != expected_keys:
            report.add(
                "parciales",
                False,
                f"contribución del índice {idx} no cubre exactamente todos los agregados",
            )
            return None
        parsed_partials: list[C.PartialDecryption] = []
        for entry in entries:
            item = by_key[(entry.question_id, entry.option_id)]
            d = _hex("d_hex", item.get("d_hex"), 32)
            proof = C.DlogEqualityProof.deserialize(
                _hex("proof_hex", item.get("proof_hex"), 96)
            )
            partial = C.PartialDecryption(index=idx, d=d, proof=proof)
            context = C.partial_decryption_context(
                voting_id, entry.question_id, idx, entry.ciphertext
            )
            if not C.verify_partial_decryption(vks[idx], entry.ciphertext, partial, context):
                report.add(
                    "parciales",
                    False,
                    f"Chaum-Pedersen inválida del índice {idx} "
                    f"en {entry.question_id}/{entry.option_id}",
                )
                return None
            parsed_partials.append(partial)
        seen.add(idx)
        accepted.append({"index": idx, "partials": parsed_partials})

    if len(accepted) < k:
        report.add(
            "parciales",
            False,
            f"solo {len(accepted)} contribuciones válidas, umbral k={k}",
        )
        return None
    report.add(
        "parciales",
        True,
        f"{len(accepted)} contribuciones Chaum-Pedersen válidas (k={k})",
        trust="verification keys Feldman ancladas en el manifest",
    )
    return accepted


def _combine_and_check(
    entries: list[C.AggregateEntry],
    accepted: list[dict[str, Any]],
    declared_counts: dict[str, int],
    ballots: int,
    k: int,
    report: Report,
) -> bool:
    chosen = accepted[:k]
    counts: dict[str, int] = {}
    for i, entry in enumerate(entries):
        partials = [row["partials"][i] for row in chosen]
        try:
            count = C.combine_partial_decryptions(
                entry.ciphertext, partials, max_value=ballots
            )
        except C.CryptoError as exc:
            report.add(
                "recuento",
                False,
                f"combinación Lagrange falló en {entry.option_id}: {exc}",
            )
            return False
        counts[entry.option_id] = count

    if counts != {str(k): int(v) for k, v in declared_counts.items()}:
        report.add(
            "recuento",
            False,
            f"el recuento declarado {declared_counts} no coincide con "
            f"el combinado {counts}",
        )
        return False
    report.add(
        "recuento",
        True,
        f"Lagrange + BSGS reproduce el recuento ({ballots} papeletas): {counts}",
        trust="parciales verificados + cota = nº de papeletas del bundle",
    )
    report.facts["option_counts"] = counts
    return True


def verify_tally_v2(bundle: dict[str, Any], report: Report) -> bool:
    """Verifica un bundle de recuento v2. Añade checks al report."""
    try:
        bundle = _require_dict(bundle, "bundle")
        if bundle.get("scheme") not in (None, SCHEME_ID, "tally-v2"):
            return report.add(
                "esquema",
                False,
                f"scheme inesperado: {bundle.get('scheme')!r}",
            )

        manifest_payload = bundle.get("manifest_payload") or bundle.get("manifest")
        manifest_payload = _require_dict(manifest_payload, "manifest_payload")
        voting_id, specs = specs_from_manifest(manifest_payload)
        crypto = extract_crypto(manifest_payload)
        k = int(crypto["threshold_k"])
        declared_mhash = bundle.get("manifest_hash_hex")
        if declared_mhash:
            recomputed_hash = hashlib.sha256(
                canonicalize_ascii(manifest_payload)
            ).digest()
            if recomputed_hash != _hex("manifest_hash_hex", declared_mhash, 32):
                return report.add(
                    "manifest",
                    False,
                    "manifest_hash_hex del bundle no coincide con el payload",
                )

        recomputed = _verify_transcript(bundle, crypto, voting_id, report)
        if recomputed is None:
            return False
        pk, vks = recomputed

        parsed = _verify_ballots(bundle, pk, specs, report)
        if parsed is None:
            return False
        if not parsed:
            return report.add(
                "papeletas", False, "urna vacía: no hay papeletas que recuentar"
            )

        entries = _recompute_aggregates(parsed, specs, voting_id)
        agg_hash = C.hash_aggregates(voting_id, entries, len(parsed))
        declared_hash = bundle.get("aggregate_hash_hex")
        if declared_hash and agg_hash != _hex("aggregate_hash_hex", declared_hash, 32):
            return report.add(
                "agregados",
                False,
                "aggregate_hash declarado distinto del recomputado sobre las papeletas",
            )
        report.add(
            "agregados",
            True,
            f"{len(entries)} agregados homomórficos, hash {agg_hash.hex()[:16]}…",
        )
        report.facts["aggregate_hash_hex"] = agg_hash.hex()

        accepted = _verify_partials(
            bundle, entries, vks, voting_id, k, agg_hash, report
        )
        if accepted is None:
            return False

        declared = bundle.get("option_counts")
        if not isinstance(declared, dict):
            return report.add("recuento", False, "falta option_counts declarado")
        if not _combine_and_check(
            entries, accepted, declared, len(parsed), k, report
        ):
            return False
        from closure import ClosureError, verify_closure
        from seal import SealError, verify_seal

        try:
            passed, detail = verify_closure(bundle, voting_id)
        except ClosureError as exc:
            return report.add("conjunto", False, str(exc))
        if not report.add("conjunto", passed, detail):
            return False
        try:
            seal_ok, seal_detail = verify_seal(bundle)
        except SealError as exc:
            return report.add("sello", False, str(exc))
        return report.add("sello", seal_ok, seal_detail)
    except TallyV2Error as exc:
        return report.add("bundle", False, str(exc))
    except C.CryptoError as exc:
        return report.add("bundle", False, f"error criptográfico: {exc}")
    except (KeyError, TypeError, ValueError) as exc:
        return report.add("bundle", False, f"bundle malformado: {exc}")



def is_tally_v2_document(doc: dict[str, Any]) -> bool:
    if not isinstance(doc, dict):
        return False
    if doc.get("document_type") == "tally-v2":
        return True
    if doc.get("scheme") == SCHEME_ID and "contributions" in doc and "ballots" in doc:
        return True
    return "transcript" in doc and "contributions" in doc and "ballots" in doc
