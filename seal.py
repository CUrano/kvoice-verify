"""Sello Telos del cierre: una firma en votación normal, dos en elección.

La elección se reconoce por `manifest_payload.definition.seal.mode == dual`.
Si ese bloque no está, es una votación normal aunque el permiso de la
cuenta de Kvoice tenga umbral 1.
"""

from __future__ import annotations

import hashlib
import struct
from typing import Any
from uuid import UUID

from k1sig import eos_public, recover_sig_k1

_NAME_CHARS = ".12345abcdefghijklmnopqrstuvwxyz"
SEAL_DOMAIN = b"kvoice-election-seal-v1"


class SealError(Exception):
    pass


def _name_to_u64(name: str) -> int:
    if len(name) > 13:
        raise SealError(f"nombre Antelope demasiado largo: {name}")
    value = 0
    for i, ch in enumerate(name):
        try:
            symbol = _NAME_CHARS.index(ch)
        except ValueError as exc:
            raise SealError(f"nombre Antelope inválido: {name}") from exc
        if i < 12:
            value |= (symbol & 0x1F) << (64 - 5 * (i + 1))
        else:
            value |= symbol & 0x0F
    return value


def _u64_to_name(value: int) -> str:
    chars = []
    for i in range(12):
        symbol = (value >> (64 - 5 * (i + 1))) & 0x1F
        chars.append(_NAME_CHARS[symbol])
    last = value & 0x0F
    chars.append(_NAME_CHARS[last])
    return "".join(chars).rstrip(".")


def _varuint(buf: bytes, offset: int) -> tuple[int, int]:
    value = 0
    shift = 0
    while True:
        if offset >= len(buf):
            raise SealError("transacción truncada")
        byte = buf[offset]
        offset += 1
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, offset
        shift += 7
        if shift > 28:
            raise SealError("varuint ilegible")


def parse_actions(packed: bytes) -> list[dict[str, Any]]:
    """Acciones de una transacción Antelope ya empaquetada."""
    if len(packed) < 10:
        raise SealError("transacción demasiado corta")
    offset = 10
    _net, offset = _varuint(packed, offset)
    offset += 1  # max_cpu_usage_ms
    _delay, offset = _varuint(packed, offset)
    cfa, offset = _varuint(packed, offset)
    if cfa:
        raise SealError("la transacción de sello no lleva context free actions")
    count, offset = _varuint(packed, offset)
    actions = []
    for _ in range(count):
        if offset + 16 > len(packed):
            raise SealError("acción truncada")
        account = _u64_to_name(struct.unpack_from("<Q", packed, offset)[0])
        name = _u64_to_name(struct.unpack_from("<Q", packed, offset + 8)[0])
        offset += 16
        n_auth, offset = _varuint(packed, offset)
        auths = []
        for _auth in range(n_auth):
            actor = _u64_to_name(struct.unpack_from("<Q", packed, offset)[0])
            perm = _u64_to_name(struct.unpack_from("<Q", packed, offset + 8)[0])
            offset += 16
            auths.append({"actor": actor, "permission": perm})
        data_len, offset = _varuint(packed, offset)
        data = packed[offset : offset + data_len]
        if len(data) != data_len:
            raise SealError("datos de acción truncados")
        offset += data_len
        actions.append({"account": account, "name": name, "authorizations": auths, "data": data})
    return actions


def election_id(voting_id_bytes: bytes) -> bytes:
    return hashlib.sha256(voting_id_bytes).digest()


def election_id_from_manifest(bundle: dict[str, Any]) -> bytes:
    """SHA-256 de los 16 bytes del UUID firmado. No se fía del cierre."""
    manifest = bundle.get("manifest_payload") or bundle.get("manifest") or {}
    definition = manifest.get("definition") if isinstance(manifest, dict) else None
    if not isinstance(definition, dict):
        raise SealError("el manifiesto de la elección no trae definition")
    voting_id = definition.get("voting_id")
    if not isinstance(voting_id, str):
        raise SealError("el manifiesto de la elección no trae voting_id")
    try:
        raw = UUID(voting_id).bytes
    except ValueError as exc:
        raise SealError("voting_id del manifiesto ilegible") from exc
    return election_id(raw)


def fingerprint(
    *,
    voting_id: bytes,
    vote_root: bytes,
    issuance_root: bytes,
    vote_leaves: int,
    issuance_leaves: int,
) -> bytes:
    return hashlib.sha256(
        SEAL_DOMAIN
        + voting_id
        + vote_root
        + issuance_root
        + struct.pack("<II", vote_leaves, issuance_leaves)
    ).digest()


def _manifest_seal(bundle: dict[str, Any]) -> dict[str, Any] | None:
    manifest = bundle.get("manifest_payload") or bundle.get("manifest") or {}
    if not isinstance(manifest, dict):
        return None
    definition = manifest.get("definition")
    if not isinstance(definition, dict):
        return None
    seal = definition.get("seal")
    if isinstance(seal, dict) and seal.get("mode") == "dual":
        return seal
    return None


def _digest(chain_id_hex: str, packed: bytes) -> bytes:
    chain = bytes.fromhex(chain_id_hex)
    if len(chain) != 32:
        raise SealError("chain_id ilegible")
    return hashlib.sha256(chain + packed + b"\x00" * 32).digest()


def verify_dual_transaction(
    *,
    packed: bytes,
    signatures: list[str],
    chain_id: str,
    contract: str,
    approver: str,
    election: bytes,
    vote_root: bytes,
    issuance_root: bytes,
    account_keys: dict[str, list[str]],
) -> tuple[bool, str]:
    """Las dos acciones `recorddual` autorizan a Kvoice y al cliente."""
    try:
        actions = parse_actions(packed)
    except SealError as exc:
        return False, str(exc)
    if len(actions) != 2:
        return False, "el doble sello es una transacción con dos anclajes"
    roots = []
    for action in actions:
        if action["account"] != contract or action["name"] != "recorddual":
            return False, "la transacción no llama a recorddual del contrato de Kvoice"
        auths = action["authorizations"]
        if len(auths) != 2:
            return False, "recorddual tiene que llevar las dos autorizaciones"
        if auths[0]["actor"] != contract:
            return False, "Kvoice tiene que ser el primer autorizador (paga el sello)"
        if auths[1]["actor"] != approver or auths[1]["permission"] != "active":
            return False, "la segunda autorización no es la cuenta del manifiesto"
        data = action["data"]
        if len(data) != 8 + 32 + 4 + 32:
            return False, "datos de recorddual ilegibles"
        root = data[8:40]
        eid = data[44:76]
        if eid != election:
            return False, "recorddual no usa el election_id del manifiesto"
        roots.append(root)
    if vote_root not in roots or issuance_root not in roots:
        return False, "las raíces de la transacción no son las del cierre"
    if len(signatures) != 2:
        return False, "hacen falta las dos firmas"
    try:
        digest = _digest(chain_id, packed)
        recovered = [eos_public(recover_sig_k1(sig, digest)) for sig in signatures]
    except (ValueError, SealError) as exc:
        return False, f"firma K1 ilegible: {exc}"
    for actor in (contract, approver):
        allowed = account_keys.get(actor) or []
        if not allowed:
            return False, f"no hay claves contrastadas de {actor}"
        if not any(key in allowed for key in recovered):
            return False, f"ninguna firma abre la cuenta {actor}"
    return True, "las dos firmas abren Kvoice y la cuenta registrada en el manifiesto"


def verify_seal(bundle: dict[str, Any]) -> tuple[bool, str]:
    """Comprueba el tipo de sello. No sustituye el conjunto de papeletas."""
    declared = _manifest_seal(bundle)
    closure = bundle.get("closure") if isinstance(bundle.get("closure"), dict) else {}
    claimed = closure.get("seal") if isinstance(closure.get("seal"), dict) else {}
    if declared is None:
        if claimed.get("mode") == "dual":
            return False, "el cierre anuncia doble sello y el manifiesto no"
        return True, "votación normal: basta la firma de Kvoice"
    approver = str(declared.get("approver_account") or "")
    if not approver:
        return False, "el manifiesto de la elección no trae la cuenta Telos"
    if claimed.get("mode") != "dual":
        return False, "el cierre de la elección no declara el doble sello"
    if claimed.get("approver_account") != approver:
        return False, "la cuenta del cierre no es la del manifiesto firmado"
    status = claimed.get("status")
    fingerprint_hex = claimed.get("fingerprint_hex") or ""
    if status != "sealed":
        return (
            False,
            "sello pendiente de la firma del cliente. "
            f"Huella a firmar: {fingerprint_hex}. "
            "No está publicado en Telos; no lo des por sellado.",
        )
    packed_hex = claimed.get("packed_trx_hex")
    signatures = claimed.get("signatures")
    chain_id = claimed.get("chain_id")
    account_keys = claimed.get("account_keys")
    if not isinstance(packed_hex, str) or not isinstance(signatures, list):
        return False, "el sello sellado no trae la transacción y las dos firmas"
    if not isinstance(chain_id, str) or not isinstance(account_keys, dict):
        return False, "faltan el chain_id o las claves contrastadas de las cuentas"
    try:
        packed = bytes.fromhex(packed_hex)
        vote_root = bytes.fromhex(str(closure.get("anchored_vote_root_hex")))
        issuance_root = bytes.fromhex(str(closure.get("anchored_issuance_root_hex")))
        election = election_id_from_manifest(bundle)
    except (ValueError, SealError) as exc:
        return False, str(exc) if isinstance(exc, SealError) else "raíces o transacción del sello ilegibles"
    claimed_election = str(claimed.get("election_id_hex") or "")
    if claimed_election.lower() != election.hex():
        return False, "election_id no es el hash del UUID del manifiesto"
    contract = str(claimed.get("contract") or "icaronutriti")
    return verify_dual_transaction(
        packed=packed,
        signatures=[str(item) for item in signatures],
        chain_id=chain_id,
        contract=contract,
        approver=approver,
        election=election,
        vote_root=vote_root,
        issuance_root=issuance_root,
        account_keys={str(k): [str(i) for i in v] for k, v in account_keys.items()},
    )
