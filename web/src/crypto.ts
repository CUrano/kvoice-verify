/**
 * Primitivas de verificación elgamal-ristretto-v1 — segunda implementación
 * en el navegador (@noble/curves). No importa kvoice_api ni el JS de la app.
 *
 * Réplica byte a byte de CRYPTOGRAPHIC_REVIEW.md §6 y de las funciones
 * de verificación de `elgamal-ristretto.ts` / `dkg-client.ts` (T-02a).
 * Fail-closed: malformación → false / excepción de protocolo, nunca «ok».
 */

import { ed25519, ristretto255, ristretto255_hasher } from '@noble/curves/ed25519.js';
import { sha256, sha512 } from '@noble/hashes/sha2.js';

type RPoint = InstanceType<typeof ristretto255.Point>;

export const SCHEME_ID = 'elgamal-ristretto-v1';
export const GROUP_ORDER: bigint =
  2n ** 252n + 27742317777372353535851937790883648493n;

export const DOMAIN_CDS_BIT = 'KVOICE_CDS_BIT_V1';
export const DOMAIN_SUM_RANGE = 'KVOICE_SUM_RANGE_V1';
export const DOMAIN_DLOG_EQ = 'KVOICE_CHAUM_PEDERSEN_V1';
export const DOMAIN_PARTIAL_DEC = 'KVOICE_PARTIAL_DEC_V1';
export const DOMAIN_DKG_MSG = 'KVOICE_DKG_MSG_V1';
export const DOMAIN_PEDERSEN_H = 'KVOICE_PEDERSEN_H_V1';
export const TALLY2_AGGREGATE_DOMAIN = 'kvoice-tally2-aggregate-v1';

export const POINT_BYTES = 32;
export const CIPHERTEXT_BYTES = 64;
export const CDS_BIT_PROOF_BYTES = 7 * 32;
export const DLOG_EQ_PROOF_BYTES = 3 * 32;
export const BALLOT_PAYLOAD_ELGAMAL = 3;
export const MAX_QUESTIONS_V2 = 10;
export const MAX_OPTIONS_PER_QUESTION_V2 = 32;
export const MAX_PAYLOAD_BYTES_V2 = 65536;

const G: RPoint = ristretto255.Point.BASE;
const ZERO: RPoint = ristretto255.Point.ZERO;

export class CryptoError extends Error {}
export class DlogNotFound extends CryptoError {}

export const utf8 = (s: string): Uint8Array => new TextEncoder().encode(s);

export function concatBytes(...parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return out;
}

export function lp(part: Uint8Array): Uint8Array {
  const out = new Uint8Array(4 + part.length);
  new DataView(out.buffer).setUint32(0, part.length, true);
  out.set(part, 4);
  return out;
}

export function uint32le(n: number): Uint8Array {
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, n, true);
  return out;
}

const mod = (v: bigint): bigint => ((v % GROUP_ORDER) + GROUP_ORDER) % GROUP_ORDER;

export function scalarToBytes(s: bigint): Uint8Array {
  if (s < 0n || s >= GROUP_ORDER) throw new CryptoError('escalar fuera de [0, l)');
  const out = new Uint8Array(32);
  let v = s;
  for (let i = 0; i < 32; i++) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

export function scalarFromBytes(b: Uint8Array): bigint {
  if (b.length !== 32) throw new CryptoError('escalar debe medir 32 bytes');
  let v = 0n;
  for (let i = 31; i >= 0; i--) v = (v << 8n) | BigInt(b[i]);
  if (v >= GROUP_ORDER) throw new CryptoError('escalar no canónico (>= l)');
  return v;
}

function scalarReduce64(b: Uint8Array): bigint {
  let v = 0n;
  for (let i = 63; i >= 0; i--) v = (v << 8n) | BigInt(b[i]);
  return v % GROUP_ORDER;
}

function scalarMult(s: bigint, p: RPoint): RPoint {
  return s === 0n ? ZERO : p.multiply(s);
}

export function pointFromBytes(b: Uint8Array): RPoint {
  if (b.length !== POINT_BYTES) throw new CryptoError('punto debe medir 32 bytes');
  try {
    return ristretto255.Point.fromBytes(b);
  } catch {
    throw new CryptoError('encoding de punto no canónico o inválido');
  }
}

export function hexToBytes(hex: string, size?: number): Uint8Array {
  if (typeof hex !== 'string' || hex.length % 2 !== 0) {
    throw new CryptoError('hex inválido');
  }
  if (!/^[0-9a-fA-F]*$/.test(hex)) throw new CryptoError('hex inválido');
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  if (size !== undefined && out.length !== size) {
    throw new CryptoError(`hex debe medir ${size} bytes`);
  }
  return out;
}

export function bytesToHex(b: Uint8Array): string {
  return Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
}

export function b64uDecode(s: string): Uint8Array {
  const pad = '='.repeat((4 - (s.length % 4)) % 4);
  const b64 = s.replace(/-/g, '+').replace(/_/g, '/') + pad;
  try {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  } catch {
    throw new CryptoError('base64-url inválido');
  }
}

export function b64uEncode(b: Uint8Array): string {
  let bin = '';
  for (const x of b) bin += String.fromCharCode(x);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function hashToScalar(domain: string, ...parts: Uint8Array[]): bigint {
  return scalarReduce64(sha512(concatBytes(utf8(domain), ...parts.map(lp))));
}

export function scalarRandom(): bigint {
  while (true) {
    const buf = new Uint8Array(64);
    crypto.getRandomValues(buf);
    const s = scalarReduce64(buf);
    if (s !== 0n) return s;
  }
}

export interface Ciphertext {
  readonly a: Uint8Array;
  readonly b: Uint8Array;
}

export function serializeCiphertext(ct: Ciphertext): Uint8Array {
  return concatBytes(ct.a, ct.b);
}

export function deserializeCiphertext(data: Uint8Array): Ciphertext {
  if (data.length !== CIPHERTEXT_BYTES) {
    throw new CryptoError('ciphertext debe medir exactamente 64 bytes');
  }
  const a = data.slice(0, 32);
  const b = data.slice(32);
  pointFromBytes(a);
  pointFromBytes(b);
  return { a, b };
}

export function addCiphertexts(ct1: Ciphertext, ct2: Ciphertext): Ciphertext {
  return {
    a: pointFromBytes(ct1.a).add(pointFromBytes(ct2.a)).toBytes(),
    b: pointFromBytes(ct1.b).add(pointFromBytes(ct2.b)).toBytes(),
  };
}

export interface QuestionContext {
  readonly votingId: string;
  readonly questionId: string;
  readonly minSelections: number;
  readonly maxSelections: number;
  readonly allowBlank: boolean;
}

function branches(ctx: QuestionContext): number {
  if (
    !Number.isInteger(ctx.minSelections) ||
    !Number.isInteger(ctx.maxSelections) ||
    ctx.minSelections < 0 ||
    ctx.minSelections > ctx.maxSelections
  ) {
    throw new CryptoError('se requiere 0 <= minSelections <= maxSelections');
  }
  return ctx.maxSelections - ctx.minSelections + 1;
}

function baseTranscript(ctx: QuestionContext, pk: Uint8Array, cts: Ciphertext[]): Uint8Array {
  const parts: Uint8Array[] = [
    lp(utf8(ctx.votingId)),
    lp(utf8(ctx.questionId)),
    lp(uint32le(ctx.minSelections)),
    lp(uint32le(ctx.maxSelections)),
    lp(new Uint8Array([ctx.allowBlank ? 1 : 0])),
    lp(pk),
    lp(G.toBytes()),
    lp(uint32le(cts.length)),
  ];
  for (const ct of cts) parts.push(lp(serializeCiphertext(ct)));
  return concatBytes(...parts);
}

export interface CdsBitProof {
  readonly a0: Uint8Array;
  readonly b0: Uint8Array;
  readonly a1: Uint8Array;
  readonly b1: Uint8Array;
  readonly e0: bigint;
  readonly z0: bigint;
  readonly z1: bigint;
}

export function deserializeCdsBitProof(data: Uint8Array): CdsBitProof {
  if (data.length !== CDS_BIT_PROOF_BYTES) {
    throw new CryptoError('prueba CDS de bit debe medir 224 bytes');
  }
  const f = (i: number): Uint8Array => data.slice(i * 32, (i + 1) * 32);
  return {
    a0: f(0),
    b0: f(1),
    a1: f(2),
    b1: f(3),
    e0: scalarFromBytes(f(4)),
    z0: scalarFromBytes(f(5)),
    z1: scalarFromBytes(f(6)),
  };
}

function bitTarget(ct: Ciphertext, bit: 0 | 1): RPoint {
  const b = pointFromBytes(ct.b);
  return bit === 0 ? b : b.subtract(G);
}

export function cdsVerifyBit(
  pk: Uint8Array,
  ct: Ciphertext,
  proof: CdsBitProof,
  context: Uint8Array,
): boolean {
  try {
    const pkPoint = pointFromBytes(pk);
    const aPoint = pointFromBytes(ct.a);
    pointFromBytes(ct.b);
    const commits = [proof.a0, proof.b0, proof.a1, proof.b1].map(pointFromBytes);
    for (const s of [proof.e0, proof.z0, proof.z1]) {
      if (s < 0n || s >= GROUP_ORDER) return false;
    }
    const e = hashToScalar(
      DOMAIN_CDS_BIT,
      pk,
      G.toBytes(),
      ct.a,
      ct.b,
      proof.a0,
      proof.b0,
      proof.a1,
      proof.b1,
      context,
    );
    const e1 = mod(e - proof.e0);
    const ramas: Array<[0 | 1, RPoint, RPoint, bigint, bigint]> = [
      [0, commits[0], commits[1], proof.e0, proof.z0],
      [1, commits[2], commits[3], e1, proof.z1],
    ];
    for (const [bit, aI, bI, eI, zI] of ramas) {
      const dI = bitTarget(ct, bit);
      if (!scalarMult(zI, G).equals(aI.add(scalarMult(eI, aPoint)))) return false;
      if (!scalarMult(zI, pkPoint).equals(bI.add(scalarMult(eI, dI)))) return false;
    }
    return true;
  } catch {
    return false;
  }
}

export interface SumRangeProof {
  readonly commitments: Array<[Uint8Array, Uint8Array]>;
  readonly challenges: bigint[];
  readonly responses: bigint[];
}

export function deserializeSumRangeProof(data: Uint8Array, numBranches: number): SumRangeProof {
  if (numBranches < 1) throw new CryptoError('branches debe ser >= 1');
  const expected = numBranches * 96 + (numBranches - 1) * 32;
  if (data.length !== expected) {
    throw new CryptoError(`prueba de suma con ${numBranches} ramas debe medir ${expected} bytes`);
  }
  let o = 0;
  const commitments: Array<[Uint8Array, Uint8Array]> = [];
  for (let i = 0; i < numBranches; i++) {
    commitments.push([data.slice(o, o + 32), data.slice(o + 32, o + 64)]);
    o += 64;
  }
  const challenges: bigint[] = [];
  for (let i = 0; i < numBranches - 1; i++) {
    challenges.push(scalarFromBytes(data.slice(o, o + 32)));
    o += 32;
  }
  const responses: bigint[] = [];
  for (let i = 0; i < numBranches; i++) {
    responses.push(scalarFromBytes(data.slice(o, o + 32)));
    o += 32;
  }
  return { commitments, challenges, responses };
}

function aggregate(cts: Ciphertext[]): [RPoint, RPoint] {
  let aAgg = pointFromBytes(cts[0].a);
  let bAgg = pointFromBytes(cts[0].b);
  for (let i = 1; i < cts.length; i++) {
    aAgg = aAgg.add(pointFromBytes(cts[i].a));
    bAgg = bAgg.add(pointFromBytes(cts[i].b));
  }
  return [aAgg, bAgg];
}

function sumTargets(bAgg: RPoint, ctx: QuestionContext): RPoint[] {
  const targets: RPoint[] = [];
  for (let s = ctx.minSelections; s <= ctx.maxSelections; s++) {
    targets.push(s === 0 ? bAgg : bAgg.subtract(scalarMult(BigInt(s), G)));
  }
  return targets;
}

export function sumVerify(
  pk: Uint8Array,
  cts: Ciphertext[],
  proof: SumRangeProof,
  ctx: QuestionContext,
  context: Uint8Array,
): boolean {
  try {
    const n = branches(ctx);
    if (
      proof.commitments.length !== n ||
      proof.responses.length !== n ||
      proof.challenges.length !== n - 1 ||
      cts.length === 0
    ) {
      return false;
    }
    const pkPoint = pointFromBytes(pk);
    const commitPoints = proof.commitments.map(
      ([t1, t2]) => [pointFromBytes(t1), pointFromBytes(t2)] as [RPoint, RPoint],
    );
    for (const s of [...proof.challenges, ...proof.responses]) {
      if (s < 0n || s >= GROUP_ORDER) return false;
    }
    const [aAgg, bAgg] = aggregate(cts);
    const targets = sumTargets(bAgg, ctx);
    const parts: Uint8Array[] = [pk, G.toBytes(), aAgg.toBytes(), bAgg.toBytes()];
    for (const [t1, t2] of proof.commitments) parts.push(t1, t2);
    parts.push(context);
    const e = hashToScalar(DOMAIN_SUM_RANGE, ...parts);
    let e0 = e;
    for (const eI of proof.challenges) e0 = mod(e0 - eI);
    const allChallenges = [e0, ...proof.challenges];
    for (let i = 0; i < n; i++) {
      const [t1, t2] = commitPoints[i];
      const eI = allChallenges[i];
      const zI = proof.responses[i];
      if (!scalarMult(zI, G).equals(t1.add(scalarMult(eI, aAgg)))) return false;
      if (!scalarMult(zI, pkPoint).equals(t2.add(scalarMult(eI, targets[i])))) return false;
    }
    return true;
  } catch {
    return false;
  }
}

export interface QuestionProof {
  readonly bitProofs: CdsBitProof[];
  readonly sumProof: SumRangeProof;
}

export function verifyQuestion(
  pk: Uint8Array,
  cts: Ciphertext[],
  proof: QuestionProof,
  ctx: QuestionContext,
): boolean {
  try {
    if (cts.length === 0 || proof.bitProofs.length !== cts.length) return false;
    const base = baseTranscript(ctx, pk, cts);
    for (let i = 0; i < cts.length; i++) {
      const optionContext = concatBytes(base, lp(uint32le(i)));
      if (!cdsVerifyBit(pk, cts[i], proof.bitProofs[i], optionContext)) return false;
    }
    return sumVerify(pk, cts, proof.sumProof, ctx, base);
  } catch {
    return false;
  }
}

export interface QuestionSpec {
  readonly context: QuestionContext;
  readonly optionIds: readonly string[];
}

export interface ParsedQuestion {
  readonly index: number;
  readonly ciphertexts: Ciphertext[];
  readonly proof: QuestionProof;
}

export function decodeBallot(payload: Uint8Array): ParsedQuestion[] {
  if (payload.length > MAX_PAYLOAD_BYTES_V2) throw new CryptoError('papeleta v2 demasiado grande');
  if (payload.length < 2 || payload[0] !== BALLOT_PAYLOAD_ELGAMAL) {
    throw new CryptoError('formato de papeleta desconocido');
  }
  const numQuestions = payload[1];
  if (numQuestions < 1 || numQuestions > MAX_QUESTIONS_V2) {
    throw new CryptoError('número de preguntas fuera de rango');
  }
  let offset = 2;
  let prevQ = -1;
  const parsed: ParsedQuestion[] = [];
  for (let q = 0; q < numQuestions; q++) {
    if (offset + 2 > payload.length) throw new CryptoError('papeleta v2 truncada');
    const qIdx = payload[offset];
    const numOpts = payload[offset + 1];
    offset += 2;
    if (qIdx >= MAX_QUESTIONS_V2) throw new CryptoError('question_index fuera de rango');
    if (qIdx <= prevQ) throw new CryptoError('índices de pregunta repetidos o fuera de orden');
    prevQ = qIdx;
    if (numOpts < 1 || numOpts > MAX_OPTIONS_PER_QUESTION_V2) {
      throw new CryptoError('número de opciones fuera de rango');
    }
    const endCts = offset + numOpts * CIPHERTEXT_BYTES;
    if (endCts > payload.length) throw new CryptoError('papeleta v2 truncada en ciphertexts');
    const cts: Ciphertext[] = [];
    for (let i = 0; i < numOpts; i++) {
      const start = offset + i * CIPHERTEXT_BYTES;
      cts.push(deserializeCiphertext(payload.slice(start, start + CIPHERTEXT_BYTES)));
    }
    offset = endCts;
    const endBits = offset + numOpts * CDS_BIT_PROOF_BYTES;
    if (endBits > payload.length) throw new CryptoError('papeleta v2 truncada en pruebas CDS');
    const bitProofs: CdsBitProof[] = [];
    for (let i = 0; i < numOpts; i++) {
      const start = offset + i * CDS_BIT_PROOF_BYTES;
      bitProofs.push(deserializeCdsBitProof(payload.slice(start, start + CDS_BIT_PROOF_BYTES)));
    }
    offset = endBits;
    if (offset + 2 > payload.length) throw new CryptoError('papeleta v2 truncada en prueba de suma');
    const sumLen = payload[offset] | (payload[offset + 1] << 8);
    offset += 2;
    if (offset + sumLen > payload.length) throw new CryptoError('papeleta v2 truncada en prueba de suma');
    const sumRaw = payload.slice(offset, offset + sumLen);
    offset += sumLen;
    if (sumLen < 96 || (sumLen + 32) % 128 !== 0) {
      throw new CryptoError('longitud de prueba de suma incoherente');
    }
    const nBranches = (sumLen + 32) / 128;
    parsed.push({
      index: qIdx,
      ciphertexts: cts,
      proof: { bitProofs, sumProof: deserializeSumRangeProof(sumRaw, nBranches) },
    });
  }
  if (offset !== payload.length) throw new CryptoError('bytes sobrantes en papeleta v2');
  return parsed;
}

export function verifyBallot(
  payload: Uint8Array,
  pk: Uint8Array,
  specs: QuestionSpec[],
): ParsedQuestion[] {
  if (specs.length === 0) throw new CryptoError('snapshot de preguntas vacío');
  const parsed = decodeBallot(payload);
  if (parsed.length !== specs.length) {
    throw new CryptoError(
      `la papeleta responde ${parsed.length} preguntas, la votación tiene ${specs.length}`,
    );
  }
  for (let position = 0; position < parsed.length; position++) {
    const block = parsed[position];
    const spec = specs[position];
    if (block.index !== position) {
      throw new CryptoError(`bloque ${position} declara question_index ${block.index}`);
    }
    if (block.ciphertexts.length !== spec.optionIds.length) {
      throw new CryptoError(
        `pregunta ${position}: ${block.ciphertexts.length} ciphertexts para ${spec.optionIds.length} opciones`,
      );
    }
    if (block.proof.sumProof.responses.length !== branches(spec.context)) {
      throw new CryptoError(`pregunta ${position}: ramas de suma distintas del snapshot`);
    }
    if (!verifyQuestion(pk, block.ciphertexts, block.proof, spec.context)) {
      throw new CryptoError(`pregunta ${position}: pruebas ZK inválidas`);
    }
  }
  return parsed;
}

export interface DlogEqualityProof {
  readonly t1: Uint8Array;
  readonly t2: Uint8Array;
  readonly z: bigint;
}

export function deserializeDlogEqualityProof(data: Uint8Array): DlogEqualityProof {
  if (data.length !== DLOG_EQ_PROOF_BYTES) {
    throw new CryptoError('prueba Chaum-Pedersen debe medir 96 bytes');
  }
  return {
    t1: data.slice(0, 32),
    t2: data.slice(32, 64),
    z: scalarFromBytes(data.slice(64)),
  };
}

export function verifyDlogEquality(
  base1: Uint8Array,
  base2: Uint8Array,
  a: Uint8Array,
  b: Uint8Array,
  proof: DlogEqualityProof,
  context: Uint8Array,
  domain: string = DOMAIN_DLOG_EQ,
): boolean {
  try {
    const p1 = pointFromBytes(base1);
    const p2 = pointFromBytes(base2);
    const aP = pointFromBytes(a);
    const bP = pointFromBytes(b);
    const t1 = pointFromBytes(proof.t1);
    const t2 = pointFromBytes(proof.t2);
    if (proof.z < 0n || proof.z >= GROUP_ORDER) return false;
    const e = hashToScalar(domain, base1, base2, a, b, proof.t1, proof.t2, context);
    if (!scalarMult(proof.z, p1).equals(t1.add(scalarMult(e, aP)))) return false;
    if (!scalarMult(proof.z, p2).equals(t2.add(scalarMult(e, bP)))) return false;
    return true;
  } catch {
    return false;
  }
}

export interface PartialDecryption {
  readonly index: number;
  readonly d: Uint8Array;
  readonly proof: DlogEqualityProof;
}

export function partialDecryptionContext(
  votingId: string,
  questionId: string,
  index: number,
  ct: Ciphertext,
): Uint8Array {
  return concatBytes(
    lp(utf8(votingId)),
    lp(utf8(questionId)),
    lp(uint32le(index)),
    lp(serializeCiphertext(ct)),
  );
}

export function verifyPartialDecryption(
  vk: Uint8Array,
  ct: Ciphertext,
  partial: PartialDecryption,
  context: Uint8Array,
): boolean {
  return verifyDlogEquality(
    G.toBytes(),
    ct.a,
    vk,
    partial.d,
    partial.proof,
    context,
    DOMAIN_PARTIAL_DEC,
  );
}

function commitmentEval(commitments: RPoint[], x: number): RPoint {
  const xs = BigInt(x);
  let acc = commitments[0];
  let xPow = mod(xs);
  for (let j = 1; j < commitments.length; j++) {
    acc = acc.add(scalarMult(xPow, commitments[j]));
    xPow = mod(xPow * xs);
  }
  return acc;
}

export function aggregatePublicKey(feldmanList: Uint8Array[][]): Uint8Array {
  if (feldmanList.length === 0) throw new CryptoError('se necesita al menos un dealer cualificado');
  let pk = pointFromBytes(feldmanList[0][0]);
  for (const feldman of feldmanList.slice(1)) pk = pk.add(pointFromBytes(feldman[0]));
  return pk.toBytes();
}

export function verificationKey(
  threshold: number,
  participants: number,
  index: number,
  feldmanList: Uint8Array[][],
): Uint8Array {
  if (index < 1 || index > participants) throw new CryptoError('índice fuera de rango');
  let acc = commitmentEval(feldmanList[0].map(pointFromBytes), index);
  for (const feldman of feldmanList.slice(1)) {
    acc = acc.add(commitmentEval(feldman.map(pointFromBytes), index));
  }
  return acc.toBytes();
}

function modPow(base: bigint, exp: bigint): bigint {
  let result = 1n;
  let b = mod(base);
  let e = exp;
  while (e > 0n) {
    if (e & 1n) result = mod(result * b);
    b = mod(b * b);
    e >>= 1n;
  }
  return result;
}

function modInv(a: bigint): bigint {
  const x = mod(a);
  if (x === 0n) throw new CryptoError('inverso de cero');
  return modPow(x, GROUP_ORDER - 2n);
}

export function lagrangeCoefficient(indices: number[], i: number): bigint {
  if (!indices.includes(i) || new Set(indices).size !== indices.length) {
    throw new CryptoError('índices inválidos para Lagrange');
  }
  let num = 1n;
  let den = 1n;
  const iS = BigInt(i);
  for (const j of indices) {
    if (j === i) continue;
    const jS = BigInt(j);
    num = mod(num * jS);
    den = mod(den * mod(jS - iS));
  }
  return mod(num * modInv(den));
}

function babyTable(steps: number): Map<string, number> {
  const table = new Map<string, number>();
  let point = ZERO;
  for (let j = 0; j < steps; j++) {
    table.set(bytesToHex(point.toBytes()), j);
    point = point.add(G);
  }
  return table;
}

export function decodeDlog(point: RPoint, maxValue: number): number {
  if (maxValue < 0) throw new CryptoError('max_value debe ser >= 0');
  if (point.equals(ZERO)) return 0;
  const steps = Math.floor(Math.sqrt(maxValue)) + 1;
  const table = babyTable(steps);
  const giant = scalarMult(BigInt(steps), G);
  let gamma = point;
  const rounds = Math.floor(maxValue / steps) + 1;
  for (let i = 0; i < rounds; i++) {
    const j = table.get(bytesToHex(gamma.toBytes()));
    if (j !== undefined) {
      const m = i * steps + j;
      if (m <= maxValue) return m;
      break;
    }
    gamma = gamma.subtract(giant);
  }
  throw new DlogNotFound(`el logaritmo discreto no está en [0, ${maxValue}]`);
}

export function combinePartialDecryptions(
  ct: Ciphertext,
  partials: PartialDecryption[],
  maxValue: number,
): number {
  if (partials.length === 0) throw new CryptoError('se necesita al menos un descifrado parcial');
  const indices = partials.map((p) => p.index);
  if (new Set(indices).size !== indices.length) {
    throw new CryptoError('descifrados parciales con índices repetidos');
  }
  let acc: RPoint | null = null;
  for (const p of partials) {
    const term = scalarMult(lagrangeCoefficient(indices, p.index), pointFromBytes(p.d));
    acc = acc === null ? term : acc.add(term);
  }
  const sPoint = pointFromBytes(ct.b).subtract(acc!);
  return decodeDlog(sPoint, maxValue);
}

export interface AggregateEntry {
  readonly questionId: string;
  readonly optionId: string;
  readonly ciphertext: Ciphertext;
}

export function hashAggregates(
  votingId: string,
  entries: AggregateEntry[],
  ballots: number,
): Uint8Array {
  const ballotsLe = new Uint8Array(8);
  new DataView(ballotsLe.buffer).setUint32(0, ballots >>> 0, true);
  new DataView(ballotsLe.buffer).setUint32(4, Math.floor(ballots / 0x1_0000_0000), true);
  const parts: Uint8Array[] = [utf8(TALLY2_AGGREGATE_DOMAIN), utf8(votingId), ballotsLe];
  for (const e of entries) {
    const q = utf8(e.questionId);
    const o = utf8(e.optionId);
    const ct = serializeCiphertext(e.ciphertext);
    parts.push(lp(q), lp(o), lp(ct));
  }
  return sha256(concatBytes(...parts));
}

export function dkgMessagePayload(
  ceremonyId: string,
  votingId: string,
  kind: string,
  sender: number,
  body: Uint8Array,
): Uint8Array {
  return concatBytes(
    utf8(DOMAIN_DKG_MSG),
    lp(utf8(ceremonyId)),
    lp(utf8(votingId)),
    lp(utf8(kind)),
    lp(uint32le(sender)),
    lp(body),
  );
}

export function dkgMessageDigest(payload: Uint8Array, signature: Uint8Array): Uint8Array {
  return sha256(concatBytes(payload, lp(signature)));
}

export function transcriptRoot(digests: Uint8Array[]): Uint8Array {
  let acc = new Uint8Array(32);
  for (const digest of digests) acc = sha256(concatBytes(acc, digest));
  return acc;
}

class BodyReader {
  private pos = 0;
  constructor(private readonly body: Uint8Array) {}
  take(): Uint8Array {
    if (this.pos + 4 > this.body.length) throw new CryptoError('cuerpo de mensaje truncado');
    const length = new DataView(this.body.buffer, this.body.byteOffset + this.pos, 4).getUint32(
      0,
      true,
    );
    this.pos += 4;
    if (this.pos + length > this.body.length) throw new CryptoError('cuerpo de mensaje truncado');
    const part = this.body.slice(this.pos, this.pos + length);
    this.pos += length;
    return part;
  }
  done(): boolean {
    return this.pos === this.body.length;
  }
}

export function decodeRound3Feldman(body: Uint8Array, threshold: number): Uint8Array[] {
  const reader = new BodyReader(body);
  const points: Uint8Array[] = [];
  for (let i = 0; i < threshold; i++) {
    const p = reader.take();
    pointFromBytes(p);
    points.push(p);
  }
  if (!reader.done()) throw new CryptoError('Feldman: bytes sobrantes');
  return points;
}

export function encodeRound3Body(feldman: Uint8Array[]): Uint8Array {
  return concatBytes(...feldman.map(lp));
}

export function encrypt(pk: Uint8Array, message: number, randomness?: bigint): {
  ciphertext: Ciphertext;
  r: bigint;
} {
  pointFromBytes(pk);
  const r = randomness ?? scalarRandom();
  const a = scalarMult(r, G).toBytes();
  let b = scalarMult(r, pointFromBytes(pk));
  if (message > 0) b = scalarMult(BigInt(message), G).add(b);
  return { ciphertext: { a, b: b.toBytes() }, r };
}

function bitTargetPoint(ct: Ciphertext, bit: 0 | 1): RPoint {
  const b = pointFromBytes(ct.b);
  return bit === 0 ? b : b.subtract(G);
}

export function cdsProveBit(
  pk: Uint8Array,
  ct: Ciphertext,
  r: bigint,
  bit: 0 | 1,
  context: Uint8Array,
): CdsBitProof {
  const pkP = pointFromBytes(pk);
  const k = scalarRandom();
  const eFake = scalarRandom();
  const zFake = scalarRandom();
  const aTrue = scalarMult(k, G).toBytes();
  const bTrue = scalarMult(k, pkP).toBytes();
  const other: 0 | 1 = bit === 0 ? 1 : 0;
  const dOther = bitTargetPoint(ct, other);
  const aFake = scalarMult(zFake, G).subtract(scalarMult(eFake, pointFromBytes(ct.a))).toBytes();
  const bFake = scalarMult(zFake, pkP).subtract(scalarMult(eFake, dOther)).toBytes();
  const a0 = bit === 0 ? aTrue : aFake;
  const b0 = bit === 0 ? bTrue : bFake;
  const a1 = bit === 0 ? aFake : aTrue;
  const b1 = bit === 0 ? bFake : bTrue;
  const e = hashToScalar(DOMAIN_CDS_BIT, pk, G.toBytes(), ct.a, ct.b, a0, b0, a1, b1, context);
  const eTrue = mod(e - eFake);
  const zTrue = mod(k + eTrue * r);
  return {
    a0,
    b0,
    a1,
    b1,
    e0: bit === 0 ? eTrue : eFake,
    z0: bit === 0 ? zTrue : zFake,
    z1: bit === 0 ? zFake : zTrue,
  };
}

export function serializeCdsBitProof(p: CdsBitProof): Uint8Array {
  return concatBytes(
    p.a0,
    p.b0,
    p.a1,
    p.b1,
    scalarToBytes(p.e0),
    scalarToBytes(p.z0),
    scalarToBytes(p.z1),
  );
}

export function serializeSumRangeProof(p: SumRangeProof): Uint8Array {
  const parts: Uint8Array[] = [];
  for (const [t1, t2] of p.commitments) parts.push(t1, t2);
  for (const e of p.challenges) parts.push(scalarToBytes(e));
  for (const z of p.responses) parts.push(scalarToBytes(z));
  return concatBytes(...parts);
}

export function sumProve(
  pk: Uint8Array,
  cts: Ciphertext[],
  rValues: bigint[],
  total: number,
  ctx: QuestionContext,
  context: Uint8Array,
): SumRangeProof {
  const n = branches(ctx);
  if (total < ctx.minSelections || total > ctx.maxSelections) {
    throw new CryptoError('total fuera del intervalo declarado');
  }
  let rSum = rValues[0];
  for (let i = 1; i < rValues.length; i++) rSum = mod(rSum + rValues[i]);
  const [aAgg, bAgg] = aggregate(cts);
  const targets = sumTargets(bAgg, ctx);
  const trueIdx = total - ctx.minSelections;
  const pkP = pointFromBytes(pk);
  const commitments: Array<[Uint8Array, Uint8Array] | null> = Array(n).fill(null);
  const challenges: Array<bigint | null> = Array(n).fill(null);
  const responses: Array<bigint | null> = Array(n).fill(null);
  for (let i = 0; i < n; i++) {
    if (i === trueIdx) continue;
    const eI = scalarRandom();
    const zI = scalarRandom();
    const t1 = scalarMult(zI, G).subtract(scalarMult(eI, aAgg)).toBytes();
    const t2 = scalarMult(zI, pkP).subtract(scalarMult(eI, targets[i])).toBytes();
    commitments[i] = [t1, t2];
    challenges[i] = eI;
    responses[i] = zI;
  }
  const k = scalarRandom();
  commitments[trueIdx] = [scalarMult(k, G).toBytes(), scalarMult(k, pkP).toBytes()];
  const parts: Uint8Array[] = [pk, G.toBytes(), aAgg.toBytes(), bAgg.toBytes()];
  for (const c of commitments) {
    if (c === null) throw new CryptoError('commitment nulo');
    parts.push(c[0], c[1]);
  }
  parts.push(context);
  const e = hashToScalar(DOMAIN_SUM_RANGE, ...parts);
  let eTrue = e;
  for (let i = 0; i < n; i++) {
    if (i !== trueIdx) eTrue = mod(eTrue - challenges[i]!);
  }
  challenges[trueIdx] = eTrue;
  responses[trueIdx] = mod(k + eTrue * rSum);
  return {
    commitments: commitments as Array<[Uint8Array, Uint8Array]>,
    challenges: challenges.slice(1) as bigint[],
    responses: responses as bigint[],
  };
}

export function proveQuestion(
  pk: Uint8Array,
  bits: number[],
  cts: Ciphertext[],
  rValues: bigint[],
  ctx: QuestionContext,
): QuestionProof {
  const base = baseTranscript(ctx, pk, cts);
  const bitProofs: CdsBitProof[] = [];
  for (let i = 0; i < bits.length; i++) {
    const optionContext = concatBytes(base, lp(uint32le(i)));
    bitProofs.push(cdsProveBit(pk, cts[i], rValues[i], bits[i] as 0 | 1, optionContext));
  }
  const total = bits.reduce((a, b) => a + b, 0);
  return { bitProofs, sumProof: sumProve(pk, cts, rValues, total, ctx, base) };
}

export function encodeBallot(
  blocks: Array<{ index: number; cts: Ciphertext[]; proof: QuestionProof }>,
): Uint8Array {
  const parts: Uint8Array[] = [new Uint8Array([BALLOT_PAYLOAD_ELGAMAL, blocks.length])];
  for (const block of blocks) {
    parts.push(new Uint8Array([block.index, block.cts.length]));
    for (const ct of block.cts) parts.push(serializeCiphertext(ct));
    for (const bp of block.proof.bitProofs) parts.push(serializeCdsBitProof(bp));
    const sumRaw = serializeSumRangeProof(block.proof.sumProof);
    const len = new Uint8Array(2);
    len[0] = sumRaw.length & 0xff;
    len[1] = (sumRaw.length >> 8) & 0xff;
    parts.push(len, sumRaw);
  }
  return concatBytes(...parts);
}

export function proveDlogEquality(
  base1: Uint8Array,
  base2: Uint8Array,
  secret: bigint,
  context: Uint8Array,
  domain: string = DOMAIN_DLOG_EQ,
): DlogEqualityProof {
  const p1 = pointFromBytes(base1);
  const p2 = pointFromBytes(base2);
  const a = scalarMult(secret, p1).toBytes();
  const b = scalarMult(secret, p2).toBytes();
  const k = scalarRandom();
  const t1 = scalarMult(k, p1).toBytes();
  const t2 = scalarMult(k, p2).toBytes();
  const e = hashToScalar(domain, base1, base2, a, b, t1, t2, context);
  return { t1, t2, z: mod(k + e * secret) };
}

export function serializeDlogEqualityProof(p: DlogEqualityProof): Uint8Array {
  return concatBytes(p.t1, p.t2, scalarToBytes(p.z));
}

export function partialDecrypt(
  share: Uint8Array,
  ct: Ciphertext,
  index: number,
  context: Uint8Array,
): PartialDecryption {
  const x = scalarFromBytes(share);
  const d = scalarMult(x, pointFromBytes(ct.a)).toBytes();
  const proof = proveDlogEquality(G.toBytes(), ct.a, x, context, DOMAIN_PARTIAL_DEC);
  return { index, d, proof };
}

function polyEval(coeffs: bigint[], x: number): bigint {
  const xs = BigInt(x);
  let acc = coeffs[coeffs.length - 1];
  for (let j = coeffs.length - 2; j >= 0; j--) acc = mod(acc * xs + coeffs[j]);
  return acc;
}

export function deal(
  threshold: number,
  participants: number,
): {
  coeffsA: bigint[];
  feldman: Uint8Array[];
  shares: Map<number, Uint8Array>;
} {
  const coeffsA = Array.from({ length: threshold }, scalarRandom);
  const feldman = coeffsA.map((a) => scalarMult(a, G).toBytes());
  const shares = new Map<number, Uint8Array>();
  for (let m = 1; m <= participants; m++) shares.set(m, scalarToBytes(polyEval(coeffsA, m)));
  return { coeffsA, feldman, shares };
}

export function combineReceivedShares(values: Uint8Array[]): Uint8Array {
  let acc = 0n;
  for (const v of values) acc = mod(acc + scalarFromBytes(v));
  return scalarToBytes(acc);
}

export function signEd25519(message: Uint8Array, secretKey: Uint8Array): Uint8Array {
  return ed25519.sign(message, secretKey);
}

export function generateEd25519Keypair(): { secretKey: Uint8Array; publicKey: Uint8Array } {
  const secretKey = ed25519.utils.randomSecretKey();
  return { secretKey, publicKey: ed25519.getPublicKey(secretKey) };
}

export function verifyEd25519(
  message: Uint8Array,
  signature: Uint8Array,
  publicKey: Uint8Array,
): boolean {
  try {
    if (signature.length !== 64 || publicKey.length !== 32) return false;
    return ed25519.verify(signature, message, publicKey);
  } catch {
    return false;
  }
}

/** JSON canónico del manifest: sort_keys, separators compactos, ensure_ascii. */
export function canonicalizeAscii(value: unknown): Uint8Array {
  return utf8(jsonCanonical(value));
}

function jsonCanonical(value: unknown): string {
  if (value === null) return 'null';
  if (typeof value === 'boolean') return value ? 'true' : 'false';
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new CryptoError('número JSON no finito');
    return JSON.stringify(value);
  }
  if (typeof value === 'string') return asciiEscape(JSON.stringify(value));
  if (Array.isArray(value)) return `[${value.map(jsonCanonical).join(',')}]`;
  if (typeof value === 'object') {
    const keys = Object.keys(value as Record<string, unknown>).sort();
    const parts = keys.map(
      (k) => `${asciiEscape(JSON.stringify(k))}:${jsonCanonical((value as Record<string, unknown>)[k])}`,
    );
    return `{${parts.join(',')}}`;
  }
  throw new CryptoError('valor JSON no serializable');
}

function asciiEscape(quoted: string): string {
  return quoted.replace(/[\u007f-\uffff]/g, (ch) => {
    const hex = ch.charCodeAt(0).toString(16).padStart(4, '0');
    return `\\u${hex}`;
  });
}

export function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

let cachedH: RPoint | null = null;

export function pedersenH(): RPoint {
  if (cachedH === null) {
    const material = sha512(concatBytes(utf8(DOMAIN_PEDERSEN_H), G.toBytes()));
    const derive = ristretto255_hasher.deriveToCurve;
    if (derive === undefined) {
      throw new CryptoError('deriveToCurve no disponible en @noble/curves');
    }
    cachedH = derive(material);
  }
  return cachedH;
}

export { G, ZERO };
