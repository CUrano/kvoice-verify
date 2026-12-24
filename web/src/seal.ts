/**
 * Sello del cierre. Una votación normal pasa con la firma de Kvoice.
 * Una elección (`definition.seal.mode = dual`) exige las dos firmas.
 */
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { ripemd160 } from '@noble/hashes/legacy.js';
import { sha256 } from '@noble/hashes/sha2.js';

const NAME_CHARS = '.12345abcdefghijklmnopqrstuvwxyz';
const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

export interface SealResult {
  ok: boolean;
  detail: string;
}

function asRecord(value: unknown): Record<string, unknown> | null {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return null;
  return value as Record<string, unknown>;
}

function u64ToName(value: bigint): string {
  let chars = '';
  for (let i = 0; i < 12; i++) {
    const symbol = Number((value >> BigInt(64 - 5 * (i + 1))) & 31n);
    chars += NAME_CHARS[symbol] ?? '.';
  }
  chars += NAME_CHARS[Number(value & 15n)] ?? '.';
  return chars.replace(/\.+$/, '');
}

function readVaruint(buf: Uint8Array, offset: number): { value: number; offset: number } {
  let value = 0;
  let shift = 0;
  while (offset < buf.length && shift <= 28) {
    const byte = buf[offset++];
    value |= (byte & 0x7f) << shift;
    if ((byte & 0x80) === 0) return { value, offset };
    shift += 7;
  }
  throw new Error('varuint ilegible');
}

function readU64(buf: Uint8Array, offset: number): bigint {
  let value = 0n;
  for (let i = 0; i < 8; i++) value |= BigInt(buf[offset + i] ?? 0) << BigInt(8 * i);
  return value;
}

function parseActions(packed: Uint8Array): Array<{
  account: string;
  name: string;
  authorizations: Array<{ actor: string; permission: string }>;
  data: Uint8Array;
}> {
  let offset = 10;
  ({ offset } = readVaruint(packed, offset));
  offset += 1;
  ({ offset } = readVaruint(packed, offset));
  const cfa = readVaruint(packed, offset);
  offset = cfa.offset;
  if (cfa.value !== 0) throw new Error('context free actions inesperadas');
  const count = readVaruint(packed, offset);
  offset = count.offset;
  const actions = [];
  for (let i = 0; i < count.value; i++) {
    const account = u64ToName(readU64(packed, offset));
    const name = u64ToName(readU64(packed, offset + 8));
    offset += 16;
    const nAuth = readVaruint(packed, offset);
    offset = nAuth.offset;
    const authorizations = [];
    for (let a = 0; a < nAuth.value; a++) {
      authorizations.push({
        actor: u64ToName(readU64(packed, offset)),
        permission: u64ToName(readU64(packed, offset + 8)),
      });
      offset += 16;
    }
    const dataLen = readVaruint(packed, offset);
    offset = dataLen.offset;
    const data = packed.slice(offset, offset + dataLen.value);
    offset += dataLen.value;
    actions.push({ account, name, authorizations, data });
  }
  return actions;
}

function b58decode(text: string): Uint8Array {
  let value = 0n;
  for (const ch of text) {
    const digit = B58.indexOf(ch);
    if (digit < 0) throw new Error('base58 inválido');
    value = value * 58n + BigInt(digit);
  }
  let hex = value.toString(16);
  if (hex.length % 2) hex = `0${hex}`;
  const zeros = text.match(/^1*/)?.[0].length ?? 0;
  const body = hex.length ? Uint8Array.from(hex.match(/../g)!.map((b) => parseInt(b, 16))) : new Uint8Array();
  const out = new Uint8Array(zeros + body.length);
  out.set(body, zeros);
  return out;
}

function bytesToHex(bytes: Uint8Array): string {
  return [...bytes].map((b) => b.toString(16).padStart(2, '0')).join('');
}

function hexToBytes(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export function recoverEos(signature: string, digest: Uint8Array): string {
  if (!signature.startsWith('SIG_K1_')) throw new Error('se esperaba SIG_K1');
  const raw = b58decode(signature.slice('SIG_K1_'.length));
  const compact = raw.slice(0, -4);
  const checksum = raw.slice(-4);
  const expect = ripemd160(new Uint8Array([...compact, ..."K1".split('').map((c) => c.charCodeAt(0))])).slice(0, 4);
  if (bytesToHex(checksum) !== bytesToHex(expect) || compact.length !== 65) {
    throw new Error('firma SIG_K1 inválida');
  }
  const recid = compact[0] - 31;
  const sig = secp256k1.Signature.fromBytes(compact.slice(1), 'compact').addRecoveryBit(recid);
  const pub = sig.recoverPublicKey(digest).toBytes(true);
  const check = ripemd160(pub).slice(0, 4);
  return `EOS${b58encode(new Uint8Array([...pub, ...check]))}`;
}

function b58encode(bytes: Uint8Array): string {
  let value = 0n;
  for (const byte of bytes) value = (value << 8n) + BigInt(byte);
  let out = '';
  while (value > 0n) {
    out = B58[Number(value % 58n)] + out;
    value /= 58n;
  }
  for (const byte of bytes) {
    if (byte !== 0) break;
    out = `1${out}`;
  }
  return out;
}

function manifestSeal(bundle: Record<string, unknown>): Record<string, unknown> | null {
  const manifest = asRecord(bundle.manifest_payload) ?? asRecord(bundle.manifest);
  const definition = manifest ? asRecord(manifest.definition) : null;
  const seal = definition ? asRecord(definition.seal) : null;
  if (seal && seal.mode === 'dual') return seal;
  return null;
}

export function verifySeal(bundle: Record<string, unknown>): SealResult {
  const declared = manifestSeal(bundle);
  const closure = asRecord(bundle.closure) ?? {};
  const claimed = asRecord(closure.seal) ?? {};
  if (!declared) {
    if (claimed.mode === 'dual') {
      return { ok: false, detail: 'el cierre anuncia doble sello y el manifiesto no' };
    }
    return { ok: true, detail: 'votación normal: basta la firma de Kvoice' };
  }
  const approver = String(declared.approver_account ?? '');
  if (!approver) return { ok: false, detail: 'el manifiesto de la elección no trae la cuenta Telos' };
  if (claimed.mode !== 'dual') {
    return { ok: false, detail: 'el cierre de la elección no declara el doble sello' };
  }
  if (claimed.approver_account !== approver) {
    return { ok: false, detail: 'la cuenta del cierre no es la del manifiesto firmado' };
  }
  if (claimed.status !== 'sealed') {
    return {
      ok: false,
      detail:
        `sello pendiente de la firma del cliente. Huella a firmar: ${String(claimed.fingerprint_hex ?? '')}. ` +
        'No está publicado en Telos; no lo des por sellado.',
    };
  }
  const packedHex = claimed.packed_trx_hex;
  const signatures = claimed.signatures;
  const chainId = claimed.chain_id;
  const accountKeys = asRecord(claimed.account_keys);
  if (typeof packedHex !== 'string' || !Array.isArray(signatures)) {
    return { ok: false, detail: 'el sello sellado no trae la transacción y las dos firmas' };
  }
  if (typeof chainId !== 'string' || !accountKeys) {
    return { ok: false, detail: 'faltan el chain_id o las claves contrastadas de las cuentas' };
  }
  let actions;
  try {
    actions = parseActions(hexToBytes(packedHex));
  } catch (exc) {
    return { ok: false, detail: (exc as Error).message };
  }
  if (actions.length !== 2) return { ok: false, detail: 'el doble sello es una transacción con dos anclajes' };
  const contract = String(claimed.contract ?? 'icaronutriti');
  const definition = asRecord(
    (asRecord(bundle.manifest_payload) ?? asRecord(bundle.manifest) ?? {}).definition,
  );
  const votingId = String(definition?.voting_id ?? '');
  let election = '';
  try {
    const hex = votingId.replace(/-/g, '').toLowerCase();
    if (!/^[0-9a-f]{32}$/.test(hex)) throw new Error('voting_id');
    election = bytesToHex(sha256(hexToBytes(hex)));
  } catch {
    return { ok: false, detail: 'voting_id del manifiesto ilegible' };
  }
  if (String(claimed.election_id_hex ?? '').toLowerCase() !== election) {
    return { ok: false, detail: 'election_id no es el hash del UUID del manifiesto' };
  }
  const roots: string[] = [];
  for (const action of actions) {
    if (action.account !== contract || action.name !== 'recorddual') {
      return { ok: false, detail: 'la transacción no llama a recorddual del contrato de Kvoice' };
    }
    if (action.authorizations.length !== 2) {
      return { ok: false, detail: 'recorddual tiene que llevar las dos autorizaciones' };
    }
    if (action.authorizations[0].actor !== contract) {
      return { ok: false, detail: 'Kvoice tiene que ser el primer autorizador (paga el sello)' };
    }
    if (action.authorizations[1].actor !== approver || action.authorizations[1].permission !== 'active') {
      return { ok: false, detail: 'la segunda autorización no es la cuenta del manifiesto' };
    }
    if (action.data.length !== 76) return { ok: false, detail: 'datos de recorddual ilegibles' };
    const eid = bytesToHex(action.data.slice(44, 76));
    if (eid !== election) return { ok: false, detail: 'recorddual no usa el election_id del manifiesto' };
    roots.push(bytesToHex(action.data.slice(8, 40)));
  }
  const voteRoot = String(closure.anchored_vote_root_hex ?? '');
  const issRoot = String(closure.anchored_issuance_root_hex ?? '');
  if (!roots.includes(voteRoot) || !roots.includes(issRoot)) {
    return { ok: false, detail: 'las raíces de la transacción no son las del cierre' };
  }
  if (signatures.length !== 2) return { ok: false, detail: 'hacen falta las dos firmas' };
  const chain = hexToBytes(chainId);
  const packed = hexToBytes(packedHex);
  const digest = sha256(new Uint8Array([...chain, ...packed, ...new Uint8Array(32)]));
  let recovered: string[];
  try {
    recovered = signatures.map((sig) => recoverEos(String(sig), digest));
  } catch (exc) {
    return { ok: false, detail: `firma K1 ilegible: ${(exc as Error).message}` };
  }
  for (const actor of [contract, approver]) {
    const allowed = accountKeys[actor];
    if (!Array.isArray(allowed) || allowed.length === 0) {
      return { ok: false, detail: `no hay claves contrastadas de ${actor}` };
    }
    if (!recovered.some((key) => allowed.map(String).includes(key))) {
      return { ok: false, detail: `ninguna firma abre la cuenta ${actor}` };
    }
  }
  return { ok: true, detail: 'las dos firmas abren Kvoice y la cuenta registrada en el manifiesto' };
}
