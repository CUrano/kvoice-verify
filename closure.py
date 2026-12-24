"""Cierre de la urna: papeletas, emisiones y censo son el mismo conjunto.

Independiente de la API. Las cadenas de bytes coinciden con
`api/kvoice_api/privacy/voter_stamp.py`.
"""

from __future__ import annotations

import hashlib
from typing import Any
from uuid import UUID, uuid5
from uuid import NAMESPACE_OID

from nacl.exceptions import BadSignatureError
from nacl.signing import VerifyKey

VOTER_BLIND_DOMAIN = b"kvoice-voter-blind-v1"
CENSUS_LEAF_DOMAIN_V2 = b"kvoice-census-leaf-v2"
ISSUANCE_PREIMAGE_DOMAIN = b"kvoice-issuance-leaf-v1"
COMMITMENT_DOMAIN = b"kvoice-commitment-v1"
LEAF_DOMAIN = b"\x00"
NODE_DOMAIN = b"\x01"


class ClosureError(Exception):
    pass


def _uuid(value: str) -> UUID:
    try:
        return UUID(value)
    except (TypeError, ValueError) as exc:
        raise ClosureError(f"uuid ilegible: {value!r}") from exc


def _hex(name: str, value: Any, size: int) -> bytes:
    if not isinstance(value, str):
        raise ClosureError(f"{name} debe ser hex")
    try:
        raw = bytes.fromhex(value)
    except ValueError as exc:
        raise ClosureError(f"{name} no es hex") from exc
    if len(raw) != size:
        raise ClosureError(f"{name} debe medir {size} bytes")
    return raw


def hash_leaf(raw: bytes) -> bytes:
    return hashlib.sha256(LEAF_DOMAIN + raw).digest()


def _hash_node(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(NODE_DOMAIN + left + right).digest()


def compute_root(leaves: list[bytes]) -> bytes:
    if not leaves:
        return hashlib.sha256(b"kvoice-empty-tree").digest()
    level = list(leaves)
    if len(level) == 1:
        return level[0]
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        level = [_hash_node(level[i], level[i + 1]) for i in range(0, len(level), 2)]
    return level[0]


def census_root(entries: list[tuple[UUID, bytes]]) -> bytes:
    leaves = sorted(
        hashlib.sha256(CENSUS_LEAF_DOMAIN_V2 + uid.bytes + pk).digest()
        for uid, pk in entries
    )
    acc = hashlib.sha256()
    for leaf in leaves:
        acc.update(leaf)
    return acc.digest()


def deposit_jti(signature: int, ciphertext: bytes) -> UUID:
    preimage = signature.to_bytes(256, "big") + ciphertext
    return uuid5(NAMESPACE_OID, "kvoice-chaum-jti-v1:" + preimage.hex())


def commitment_of(voting_id: UUID, ciphertext: bytes, signature: int) -> bytes:
    nonce = deposit_jti(signature, ciphertext)
    digest = hashlib.sha256()
    digest.update(COMMITMENT_DOMAIN)
    digest.update(voting_id.bytes)
    digest.update(ciphertext)
    digest.update(nonce.bytes)
    return digest.digest()


def anchor_authority_ok(*, threshold: int, weights: list[int]) -> bool:
    """Un sello de Kvoice basta en una votación normal.

    El umbral 1 con una clave es el permiso `anchor` de producción.
    Una elección no se decide aquí: hace falta la segunda firma, y eso
    lo comprueba `seal.py`.
    """
    if threshold < 1 or not weights:
        return False
    return sum(weights) >= threshold


def authority_from_account(account: dict[str, Any], permission: str = "anchor") -> tuple[int, list[int]]:
    """Lee el umbral de un `get_account` de Antelope."""
    perms = account.get("permissions")
    if not isinstance(perms, list):
        raise ClosureError("get_account sin permissions")
    match = None
    for perm in perms:
        if isinstance(perm, dict) and perm.get("perm_name") == permission:
            match = perm
            break
    if match is None:
        raise ClosureError(f"la cuenta no tiene el permiso {permission}")
    auth = match.get("required_auth") or {}
    try:
        threshold = int(auth.get("threshold"))
    except (TypeError, ValueError) as exc:
        raise ClosureError("umbral del permiso ilegible") from exc
    weights: list[int] = []
    for key in auth.get("keys") or []:
        weights.append(int(key.get("weight", 0)))
    for acc in auth.get("accounts") or []:
        weights.append(int(acc.get("weight", 0)))
    for wait in auth.get("waits") or []:
        weights.append(int(wait.get("weight", 0)))
    return threshold, weights


def verify_closure(bundle: dict[str, Any], voting_id: str) -> tuple[bool, str]:
    """Comprueba el conjunto. Devuelve (ok, detalle)."""
    closure = bundle.get("closure")
    if not isinstance(closure, dict):
        return False, "falta closure: el paquete no ata recuento, emisiones y anclaje"

    authority = closure.get("anchor_authority")
    if not isinstance(authority, dict):
        return False, "falta anchor_authority"
    try:
        threshold = int(authority.get("threshold"))
        weights = [int(w) for w in authority.get("key_weights") or []]
    except (TypeError, ValueError):
        return False, "anchor_authority ilegible"
    if not anchor_authority_ok(threshold=threshold, weights=weights):
        return False, "el permiso de anclaje no alcanza su umbral"

    vid = _uuid(voting_id)
    ballots = bundle.get("ballots")
    if not isinstance(ballots, list) or not ballots:
        return False, "no hay papeletas en el cierre"

    commitments: list[bytes] = []
    for i, ballot in enumerate(ballots):
        if not isinstance(ballot, dict):
            return False, f"papeleta {i} ilegible"
        try:
            payload = _hex("payload_hex", ballot.get("payload_hex"), None)  # type: ignore[arg-type]
        except ClosureError:
            raw = ballot.get("payload_hex")
            if not isinstance(raw, str):
                return False, f"papeleta {i} sin payload_hex"
            try:
                payload = bytes.fromhex(raw)
            except ValueError:
                return False, f"papeleta {i} con payload ilegible"
        sig_raw = ballot.get("signature_hex")
        if not isinstance(sig_raw, str):
            return False, f"papeleta {i} sin signature_hex"
        try:
            sig = bytes.fromhex(sig_raw)
        except ValueError:
            return False, f"papeleta {i} con firma ilegible"
        if len(sig) != 256:
            return False, f"papeleta {i} la firma Chaum debe medir 256 bytes"
        commitments.append(commitment_of(vid, payload, int.from_bytes(sig, "big")))

    vote_root = compute_root([hash_leaf(c) for c in commitments])
    try:
        declared_vote = _hex(
            "anchored_vote_root_hex", closure.get("anchored_vote_root_hex"), 32
        )
    except ClosureError as exc:
        return False, str(exc)
    if vote_root != declared_vote:
        return False, (
            "la raíz de las papeletas contadas no es la raíz anclada: "
            "falta o sobra una papeleta"
        )

    census = closure.get("census")
    issuances = closure.get("issuances")
    if not isinstance(census, list) or not isinstance(issuances, list):
        return False, "faltan census o issuances"
    keys: dict[UUID, bytes] = {}
    for row in census:
        if not isinstance(row, dict):
            return False, "fila de censo ilegible"
        uid = _uuid(str(row.get("user_id")))
        pk = _hex("pubkey_hex", row.get("pubkey_hex"), 32)
        if uid in keys:
            return False, "clave de censo repetida para la misma persona"
        keys[uid] = pk
    if not keys:
        return False, "el censo del cierre está vacío"

    seen: set[UUID] = set()
    iss_leaves: list[bytes] = []
    ordered: list[tuple[UUID, bytes]] = []
    for row in issuances:
        if not isinstance(row, dict):
            return False, "emisión ilegible"
        uid = _uuid(str(row.get("user_id")))
        if uid in seen:
            return False, "hay más de una emisión para la misma persona"
        seen.add(uid)
        pk = _hex("pubkey_hex", row.get("pubkey_hex"), 32)
        if keys.get(uid) != pk:
            return False, "la emisión no usa la clave pública del censo"
        blinded_hash = _hex("blinded_sha256_hex", row.get("blinded_sha256_hex"), 32)
        signature = _hex("signature_hex", row.get("signature_hex"), 64)
        # La firma cubre el mensaje cegado. El paquete guarda su hash, no m'.
        # Se comprueba que la firma es válida bajo la clave del censo sobre
        # el preimage que el emisor ancla: dominio ‖ voting ‖ user ‖ pk ‖ hash ‖ no.
        # La firma Ed25519 es sobre dominio ‖ voting_id ‖ m' (256 bytes).
        # Sin m' no se puede reabrir el hash. El paquete debe traer blinded_hex.
        blinded_hex = row.get("blinded_hex")
        if not isinstance(blinded_hex, str):
            return False, "la emisión no trae blinded_hex: no se puede comprobar la firma"
        try:
            blinded = int(blinded_hex, 16)
        except ValueError:
            return False, "blinded_hex ilegible"
        blinded_raw = blinded.to_bytes(256, "big")
        if hashlib.sha256(blinded_raw).digest() != blinded_hash:
            return False, "el hash del mensaje cegado no coincide"
        message = VOTER_BLIND_DOMAIN + vid.bytes + blinded_raw
        try:
            VerifyKey(pk).verify(message, signature)
        except BadSignatureError:
            return False, "firma de votante inválida en una emisión anclada"
        ordered.append((uid, pk))
        iss_leaves.append(
            hash_leaf(
                ISSUANCE_PREIMAGE_DOMAIN
                + vid.bytes
                + uid.bytes
                + pk
                + blinded_hash
                + signature
            )
        )

    if len(commitments) > len(iss_leaves):
        return False, "hay más papeletas activas que emisiones firmadas"
    iss_root = compute_root(iss_leaves)
    try:
        declared_iss = _hex(
            "anchored_issuance_root_hex",
            closure.get("anchored_issuance_root_hex"),
            32,
        )
    except ClosureError as exc:
        return False, str(exc)
    # El árbol de emisiones se ordena por user_id, igual que el anclaje.
    paired = sorted(
        zip(ordered, iss_leaves, strict=True),
        key=lambda item: item[0][0].bytes,
    )
    iss_root = compute_root([leaf for _entry, leaf in paired])
    if iss_root != declared_iss:
        return False, "la raíz de emisiones no coincide con la anclada"

    manifest = bundle.get("manifest_payload") or {}
    census_block = manifest.get("census") if isinstance(manifest, dict) else None
    if isinstance(census_block, dict) and census_block.get("root_hex"):
        try:
            manifest_root = _hex("census.root_hex", census_block.get("root_hex"), 32)
        except ClosureError as exc:
            return False, str(exc)
        if census_root(list(keys.items())) != manifest_root:
            return False, "la raíz del censo del manifiesto no sale de estas claves"

    return True, (
        f"{len(commitments)} papeletas, {len(iss_leaves)} emisiones, "
        f"umbral de anclaje {threshold}"
    )
