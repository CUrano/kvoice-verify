/**
 * Cierre: las papeletas contadas, las emisiones y el censo son el mismo conjunto.
 * Bytes idénticos a verifier/closure.py.
 */
import { sha1 } from '@noble/hashes/legacy.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { ed25519 } from '@noble/curves/ed25519.js';

const VOTER_BLIND_DOMAIN = new TextEncoder().encode('kvoice-voter-blind-v1');
const CENSUS_LEAF_DOMAIN_V2 = new TextEncoder().encode('kvoice-census-leaf-v2');
const ISSUANCE_PREIMAGE_DOMAIN = new TextEncoder().encode('kvoice-issuance-leaf-v1');
const COMMITMENT_DOMAIN = new TextEncoder().encode('kvoice-commitment-v1');
const NAMESPACE_OID = hexToBytes('6ba7b8129dad11d180b400c04fd430c8');

function hexToBytes(hex: string): Uint8Array {
  const h = hex.trim().toLowerCase();
  if (h.length % 2 !== 0 || !/^[0-9a-f]*$/.test(h)) {
    throw new Error('hex inválido');
  }
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function concat(parts: Uint8Array[]): Uint8Array {
  let n = 0;
  for (const p of parts) n += p.length;
  const out = new Uint8Array(n);
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

function uuidToBytes(id: string): Uint8Array {
  return hexToBytes(id.replace(/-/g, ''));
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function sha256Of(bytes: Uint8Array): Uint8Array {
  return sha256(bytes);
}

function hashLeaf(raw: Uint8Array): Uint8Array {
  return sha256Of(concat([new Uint8Array([0x00]), raw]));
}

function hashNode(left: Uint8Array, right: Uint8Array): Uint8Array {
  return sha256Of(concat([new Uint8Array([0x01]), left, right]));
}

export function computeRoot(leaves: Uint8Array[]): Uint8Array {
  if (leaves.length === 0) return sha256Of(new TextEncoder().encode('kvoice-empty-tree'));
  let level = leaves.slice();
  if (level.length === 1) return level[0];
  while (level.length > 1) {
    if (level.length % 2 === 1) level.push(level[level.length - 1]);
    const next: Uint8Array[] = [];
    for (let i = 0; i < level.length; i += 2) next.push(hashNode(level[i], level[i + 1]));
    level = next;
  }
  return level[0];
}

function uuid5(namespace: Uint8Array, name: string): Uint8Array {
  const hash = sha1(concat([namespace, new TextEncoder().encode(name)]));
  const out = hash.slice(0, 16);
  out[6] = (out[6] & 0x0f) | 0x50;
  out[8] = (out[8] & 0x3f) | 0x80;
  return out;
}

function commitmentOf(votingId: string, ciphertext: Uint8Array, signature: Uint8Array): Uint8Array {
  const preimageHex = bytesToHex(concat([signature, ciphertext]));
  const nonce = uuid5(NAMESPACE_OID, `kvoice-chaum-jti-v1:${preimageHex}`);
  return sha256Of(concat([COMMITMENT_DOMAIN, uuidToBytes(votingId), ciphertext, nonce]));
}

function censusRoot(entries: Array<{ userId: string; pubkey: Uint8Array }>): Uint8Array {
  const leaves = entries
    .map((e) => sha256Of(concat([CENSUS_LEAF_DOMAIN_V2, uuidToBytes(e.userId), e.pubkey])))
    .sort((a, b) => {
      for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return a[i] - b[i];
      return 0;
    });
  return sha256Of(concat(leaves));
}

export function anchorAuthorityOk(threshold: number, weights: number[]): boolean {
  if (threshold < 1 || weights.length === 0) return false;
  return weights.reduce((sum, w) => sum + w, 0) >= threshold;
}

function asRecord(value: unknown): Record<string, unknown> | null {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return null;
  return value as Record<string, unknown>;
}

export function sealClosure(
  votingId: string,
  ballots: Array<{ payload_hex: string; signature_hex?: string }>,
): Record<string, unknown> {
  const census: Array<Record<string, string>> = [];
  const issuances: Array<Record<string, string>> = [];
  for (const ballot of ballots) {
    const secret = ed25519.utils.randomSecretKey();
    const pubkey = ed25519.getPublicKey(secret);
    const userId = crypto.randomUUID();
    const blinded = ed25519.utils.randomSecretKey();
    const blinded256 = new Uint8Array(256);
    blinded256.set(blinded, 256 - blinded.length);
    const message = concat([VOTER_BLIND_DOMAIN, uuidToBytes(votingId), blinded256]);
    const signature = ed25519.sign(message, secret);
    const chaum = new Uint8Array(256);
    crypto.getRandomValues(chaum);
    ballot.signature_hex = bytesToHex(chaum);
    const blindedHash = sha256Of(blinded256);
    census.push({ user_id: userId, pubkey_hex: bytesToHex(pubkey) });
    issuances.push({
      user_id: userId,
      pubkey_hex: bytesToHex(pubkey),
      blinded_hex: bytesToHex(blinded256),
      blinded_sha256_hex: bytesToHex(blindedHash),
      signature_hex: bytesToHex(signature),
    });
  }
  issuances.sort((a, b) => (a.user_id < b.user_id ? -1 : a.user_id > b.user_id ? 1 : 0));
  const commitments = ballots.map((ballot) =>
    commitmentOf(votingId, hexToBytes(ballot.payload_hex), hexToBytes(ballot.signature_hex ?? '')),
  );
  const voteRoot = computeRoot(commitments.map(hashLeaf));
  const issRoot = computeRoot(
    issuances.map((row) =>
      hashLeaf(
        concat([
          ISSUANCE_PREIMAGE_DOMAIN,
          uuidToBytes(votingId),
          uuidToBytes(row.user_id),
          hexToBytes(row.pubkey_hex),
          hexToBytes(row.blinded_sha256_hex),
          hexToBytes(row.signature_hex),
        ]),
      ),
    ),
  );
  const cRoot = censusRoot(
    census.map((row) => ({ userId: row.user_id, pubkey: hexToBytes(row.pubkey_hex) })),
  );
  return {
    census,
    issuances,
    anchored_vote_root_hex: bytesToHex(voteRoot),
    anchored_issuance_root_hex: bytesToHex(issRoot),
    anchor_authority: { threshold: 2, key_weights: [1, 1] },
    census_root_hex: bytesToHex(cRoot),
  };
}

export function verifyClosure(
  bundle: Record<string, unknown>,
  votingId: string,
): { ok: boolean; detail: string } {
  const closure = asRecord(bundle.closure);
  if (!closure) return { ok: false, detail: 'falta closure: el paquete no ata recuento, emisiones y anclaje' };
  const authority = asRecord(closure.anchor_authority);
  if (!authority) {
    return { ok: false, detail: 'falta anchor_authority' };
  }
  const threshold = Number(authority.threshold);
  const weights = Array.isArray(authority.key_weights) ? authority.key_weights.map((w) => Number(w)) : [];
  if (!anchorAuthorityOk(threshold, weights)) {
    return { ok: false, detail: 'el permiso de anclaje no alcanza su umbral' };
  }
  const ballots = bundle.ballots;
  if (!Array.isArray(ballots) || ballots.length === 0) {
    return { ok: false, detail: 'no hay papeletas en el cierre' };
  }
  const commitments: Uint8Array[] = [];
  for (let i = 0; i < ballots.length; i++) {
    const ballot = asRecord(ballots[i]);
    if (!ballot || typeof ballot.payload_hex !== 'string' || typeof ballot.signature_hex !== 'string') {
      return { ok: false, detail: `papeleta ${i} sin payload o firma` };
    }
    const payload = hexToBytes(ballot.payload_hex);
    const sig = hexToBytes(ballot.signature_hex);
    if (sig.length !== 256) return { ok: false, detail: `papeleta ${i} la firma Chaum debe medir 256 bytes` };
    commitments.push(commitmentOf(votingId, payload, sig));
  }
  const voteRoot = computeRoot(commitments.map(hashLeaf));
  if (typeof closure.anchored_vote_root_hex !== 'string') {
    return { ok: false, detail: 'falta anchored_vote_root_hex' };
  }
  if (bytesToHex(voteRoot) !== closure.anchored_vote_root_hex) {
    return { ok: false, detail: 'la raíz de las papeletas contadas no es la raíz anclada: falta o sobra una papeleta' };
  }
  if (!Array.isArray(closure.census) || !Array.isArray(closure.issuances)) {
    return { ok: false, detail: 'faltan census o issuances' };
  }
  const keys = new Map<string, Uint8Array>();
  for (const raw of closure.census) {
    const row = asRecord(raw);
    if (!row || typeof row.user_id !== 'string' || typeof row.pubkey_hex !== 'string') {
      return { ok: false, detail: 'fila de censo ilegible' };
    }
    if (keys.has(row.user_id)) return { ok: false, detail: 'clave de censo repetida para la misma persona' };
    keys.set(row.user_id, hexToBytes(row.pubkey_hex));
  }
  if (keys.size === 0) return { ok: false, detail: 'el censo del cierre está vacío' };

  const seen = new Set<string>();
  const issued: Array<{ userId: string; leaf: Uint8Array }> = [];
  for (const raw of closure.issuances) {
    const row = asRecord(raw);
    if (!row || typeof row.user_id !== 'string') return { ok: false, detail: 'emisión ilegible' };
    if (seen.has(row.user_id)) return { ok: false, detail: 'hay más de una emisión para la misma persona' };
    seen.add(row.user_id);
    if (typeof row.pubkey_hex !== 'string' || typeof row.blinded_hex !== 'string' || typeof row.signature_hex !== 'string' || typeof row.blinded_sha256_hex !== 'string') {
      return { ok: false, detail: 'la emisión no trae blinded_hex: no se puede comprobar la firma' };
    }
    const pk = hexToBytes(row.pubkey_hex);
    const censusPk = keys.get(row.user_id);
    if (!censusPk || bytesToHex(censusPk) !== bytesToHex(pk)) {
      return { ok: false, detail: 'la emisión no usa la clave pública del censo' };
    }
    const blinded = hexToBytes(row.blinded_hex);
    if (blinded.length !== 256) return { ok: false, detail: 'mensaje cegado debe medir 256 bytes' };
    const blindedHash = sha256Of(blinded);
    if (bytesToHex(blindedHash) !== row.blinded_sha256_hex) {
      return { ok: false, detail: 'el hash del mensaje cegado no coincide' };
    }
    const signature = hexToBytes(row.signature_hex);
    const message = concat([VOTER_BLIND_DOMAIN, uuidToBytes(votingId), blinded]);
    const valid = ed25519.verify(signature, message, pk);
    if (!valid) return { ok: false, detail: 'firma de votante inválida en una emisión anclada' };
    const leaf = hashLeaf(
      concat([
        ISSUANCE_PREIMAGE_DOMAIN,
        uuidToBytes(votingId),
        uuidToBytes(row.user_id),
        pk,
        blindedHash,
        signature,
      ]),
    );
    issued.push({ userId: row.user_id, leaf });
  }
  if (commitments.length > issued.length) {
    return { ok: false, detail: 'hay más papeletas activas que emisiones firmadas' };
  }
  issued.sort((a, b) => (a.userId < b.userId ? -1 : a.userId > b.userId ? 1 : 0));
  const issRoot = computeRoot(issued.map((row) => row.leaf));
  if (typeof closure.anchored_issuance_root_hex !== 'string' || bytesToHex(issRoot) !== closure.anchored_issuance_root_hex) {
    return { ok: false, detail: 'la raíz de emisiones no coincide con la anclada' };
  }
  const manifest = asRecord(bundle.manifest_payload);
  const censusBlock = manifest ? asRecord(manifest.census) : null;
  if (censusBlock && typeof censusBlock.root_hex === 'string') {
    const entries = [...keys.entries()].map(([userId, pubkey]) => ({ userId, pubkey }));
    if (bytesToHex(censusRoot(entries)) !== censusBlock.root_hex) {
      return { ok: false, detail: 'la raíz del censo del manifiesto no sale de estas claves' };
    }
  }
  return {
    ok: true,
    detail: `${commitments.length} papeletas, ${issued.length} emisiones, umbral de anclaje ${threshold}`,
  };
}
